package main

// Round 3: waitExited / procTree on macOS, by themselves.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func openFDCount() int {
	m, _ := os.ReadDir("/dev/fd")
	return len(m)
}

// A child that has already exited (a zombie) before waitExited registers
// its kevent is still detected; a running one is detected when it exits;
// no kqueue descriptor is left behind; the exit status is right.
func TestTesterWaitExitedNoMissNoLeak(t *testing.T) {
	before := openFDCount()
	for i := 0; i < 200; i++ {
		cmd := exec.Command("/bin/sh", "-c", "exit 7")
		tree, err := startTree(cmd)
		if err != nil {
			t.Fatal(err)
		}
		if i%2 == 0 {
			time.Sleep(5 * time.Millisecond)
		}
		select {
		case <-tree.exited():
		case <-time.After(10 * time.Second):
			t.Fatalf("call %d: exit not seen", i)
		}
		if code := tree.wait(); code != 7 {
			t.Fatalf("call %d: exit status %d", i, code)
		}
	}
	// A zombie before registration: call waitExited on it directly.
	cmd := exec.Command("/usr/bin/true")
	cmd.Start()
	time.Sleep(300 * time.Millisecond)
	done := make(chan struct{})
	go func() { waitExited(cmd.Process.Pid); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("waitExited hangs on a child that is already a zombie")
	}
	cmd.Wait()
	// Killed by a signal: -1.
	cmd = exec.Command("/bin/sleep", "30")
	tree, _ := startTree(cmd)
	tree.stop()
	if code := tree.wait(); code != -1 {
		t.Errorf("killed: %d", code)
	}
	if after := openFDCount(); after > before+3 {
		t.Errorf("descriptors grew from %d to %d", before, after)
	}
}

// Round 6: a key host with IdentitiesOnly=yes from the caller (command line)
// or -i: se-env's IdentitiesOnly=no comes first and wins, the agent's key
// logs in; nothing is decrypted for nothing.
func TestTesterKeyHostCallerIdentitiesOnly(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	kb := newTestServer(t, "bob")
	kb.pubKey = sshPub
	kb.start()
	a, cfg := sshTestEnv(t, kb)
	block, _ := ssh.MarshalPrivateKey(priv, "")
	keyFile := filepath.Join(a.home, "sshtest", "id_k")
	os.WriteFile(keyFile, pem.EncodeToMemory(block), 0o600)
	if _, e, code := seRun(t, a, nil, "", "host", "add", "lab", "box", "--host", "127.0.0.1", "--port", kb.port, "--user", "bob", "--key-file", keyFile); code != 0 {
		t.Fatal(e)
	}
	os.Remove(keyFile) // only the agent has the key now
	for _, extra := range [][]string{{"-o", "IdentitiesOnly=yes"}, {"-i", filepath.Join(a.home, "no-such-key")}, {"-o", "IdentitiesOnly=yes", "-i", filepath.Join(a.home, "no-such-key")}} {
		args := append(append([]string{"ssh", "-F", cfg}, extra...), "box", "echo", "ok")
		if out, e, code := seRun(t, a, nil, "", args...); code != 0 || out != "ok\n" {
			t.Errorf("%v: %d %q %q", extra, code, out, e)
		}
	}
}
