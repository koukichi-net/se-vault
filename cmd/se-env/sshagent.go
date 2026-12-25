package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"math/big"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// keyAgent is the ssh-agent endpoint `se-env ssh` serves to the one ssh it
// started: one key, list and sign only. Nothing can be added, removed or
// locked, and every other process is turned away (the listener tells the
// connecting pid; agentListener in ssh_*.go). The key is dropped after the
// first signature (the login) or after secretTTL, whichever is first, so a
// forwarded agent (ForwardAgent in the user's ssh config) is of little use
// on the remote side.
type keyAgent struct {
	l agentListener

	mu     sync.Mutex
	raw    any
	signer ssh.Signer
	closed bool
}

// agentListener accepts connections and says which process made each.
type agentListener interface {
	accept() (io.ReadWriteCloser, int, error)
	addr() string // what IdentityAgent is set to
	close()
}

var errAgentRefused = errors.New("se-env: refused")

func (a *app) newKeyAgent(pemBytes []byte) (*keyAgent, error) {
	raw, signer, err := parseHostKey(pemBytes)
	if err != nil {
		return nil, a.fail("err_host_key_invalid")
	}
	l, err := a.listenAgent()
	if err != nil {
		wipeKey(raw)
		return nil, err
	}
	return &keyAgent{l: l, raw: raw, signer: signer}, nil
}

func (k *keyAgent) addr() string { return k.l.addr() }

// serve answers the ssh process pid, and nobody else. A failed accept is
// retried for a short while (on Windows the pipe is made anew after each
// connection, which can fail while the client still holds its end); it stops
// for good once the agent is closed.
func (k *keyAgent) serve(pid int) {
	go func() {
		failures := 0
		for {
			c, peer, err := k.l.accept()
			if err != nil {
				k.mu.Lock()
				closed := k.closed
				k.mu.Unlock()
				if failures++; closed || failures > 40 {
					return
				}
				time.Sleep(50 * time.Millisecond)
				continue
			}
			failures = 0
			if peer != pid {
				c.Close()
				continue
			}
			go func() {
				defer c.Close()
				_ = sshagent.ServeAgent(k, c)
			}()
		}
	}()
}

func (k *keyAgent) drop() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.raw != nil {
		wipeKey(k.raw)
	}
	k.raw, k.signer = nil, nil
}

func (k *keyAgent) close() {
	k.mu.Lock()
	closed := k.closed
	k.closed = true
	k.mu.Unlock()
	if !closed {
		k.l.close()
	}
	k.drop()
}

// ---- agent.ExtendedAgent --------------------------------------------------------

func (k *keyAgent) List() ([]*sshagent.Key, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.signer == nil {
		return []*sshagent.Key{}, nil
	}
	pub := k.signer.PublicKey()
	return []*sshagent.Key{{Format: pub.Type(), Blob: pub.Marshal(), Comment: "se-env"}}, nil
}

func (k *keyAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return k.SignWithFlags(key, data, 0)
}

func (k *keyAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.signer == nil || !bytes.Equal(key.Marshal(), k.signer.PublicKey().Marshal()) {
		return nil, errAgentRefused
	}
	var sig *ssh.Signature
	var err error
	algo := ""
	switch {
	case flags&sshagent.SignatureFlagRsaSha256 != 0:
		algo = ssh.KeyAlgoRSASHA256
	case flags&sshagent.SignatureFlagRsaSha512 != 0:
		algo = ssh.KeyAlgoRSASHA512
	}
	if as, ok := k.signer.(ssh.AlgorithmSigner); ok && algo != "" {
		sig, err = as.SignWithAlgorithm(rand.Reader, data, algo)
	} else {
		sig, err = k.signer.Sign(rand.Reader, data)
	}
	if err == nil { // the login is done: the key is not needed any more
		wipeKey(k.raw)
		k.raw, k.signer = nil, nil
	}
	return sig, err
}

func (k *keyAgent) Add(sshagent.AddedKey) error    { return errAgentRefused }
func (k *keyAgent) Remove(ssh.PublicKey) error     { return errAgentRefused }
func (k *keyAgent) RemoveAll() error               { return errAgentRefused }
func (k *keyAgent) Lock([]byte) error              { return errAgentRefused }
func (k *keyAgent) Unlock([]byte) error            { return errAgentRefused }
func (k *keyAgent) Signers() ([]ssh.Signer, error) { return nil, errAgentRefused }
func (k *keyAgent) Extension(string, []byte) ([]byte, error) {
	return nil, sshagent.ErrExtensionUnsupported
}

// wipeKey overwrites a private key in memory (best effort: big.Int keeps its
// words where Bits shows them).
func wipeKey(key any) {
	zero := func(n *big.Int) {
		if n != nil {
			b := n.Bits()
			for i := range b {
				b[i] = 0
			}
		}
	}
	switch k := key.(type) {
	case *rsa.PrivateKey:
		zero(k.D)
		for _, p := range k.Primes {
			zero(p)
		}
		zero(k.Precomputed.Dp)
		zero(k.Precomputed.Dq)
		zero(k.Precomputed.Qinv)
	case *ecdsa.PrivateKey:
		zero(k.D)
	case ed25519.PrivateKey:
		wipe(k)
	case *ed25519.PrivateKey:
		wipe(*k)
	}
}
