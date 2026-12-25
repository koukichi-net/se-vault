package main

// End-to-end tests of `se-env ssh`, the askpass helper, the agent, the shim
// and the MCP server against a real /usr/bin/ssh and an SSH server in this
// process (golang.org/x/crypto/ssh) on 127.0.0.1.
//
// Every real ssh gets -F <temp config> (so ~/.ssh/config is never read) and
// the config names a temporary known_hosts file, no agent and no identity
// file of the user's. The se-env processes run in a new session, without a
// controlling terminal, so nothing can prompt on the terminal of the test run.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type testServer struct {
	t       *testing.T
	ln      net.Listener
	port    string
	hostKey ssh.Signer
	user    string
	pass    string        // password auth (or keyboard-interactive with kbd)
	kbd     bool          // keyboard-interactive instead of password
	pubKey  ssh.PublicKey // public key auth
	forward bool          // allow direct-tcpip (a jump host)

	mu        sync.Mutex
	conns     int
	passwords []string
	execs     []string
	snapshot  string      // `ps` of this user's processes, taken during a command
	closed    chan string // finished commands, for a reader that wants them (never blocks the server)
	ended     []string    // finished commands
}

func newTestServer(t *testing.T, user string) *testServer {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	hk, _ := ssh.NewSignerFromKey(priv)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &testServer{t: t, ln: ln, hostKey: hk, user: user, closed: make(chan string, 16)}
	_, s.port, _ = net.SplitHostPort(ln.Addr().String())
	t.Cleanup(func() { ln.Close() })
	return s
}

func (s *testServer) start() {
	cfg := &ssh.ServerConfig{}
	cfg.AddHostKey(s.hostKey)
	if s.pass != "" && !s.kbd {
		cfg.PasswordCallback = func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			s.mu.Lock()
			s.passwords = append(s.passwords, string(pw))
			s.mu.Unlock()
			if c.User() == s.user && string(pw) == s.pass {
				return nil, nil
			}
			return nil, errors.New("denied")
		}
	}
	if s.pass != "" && s.kbd {
		cfg.KeyboardInteractiveCallback = func(c ssh.ConnMetadata, ch ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			ans, err := ch("", "", []string{"Password: "}, []bool{false})
			if err != nil || len(ans) != 1 {
				return nil, errors.New("denied")
			}
			s.mu.Lock()
			s.passwords = append(s.passwords, ans[0])
			s.mu.Unlock()
			if c.User() == s.user && ans[0] == s.pass {
				return nil, nil
			}
			return nil, errors.New("denied")
		}
	}
	if s.pubKey != nil {
		cfg.PublicKeyCallback = func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() == s.user && bytes.Equal(k.Marshal(), s.pubKey.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("denied")
		}
	}
	go func() {
		for {
			c, err := s.ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns++
			s.mu.Unlock()
			go s.serveConn(c, cfg)
		}
	}()
}

func (s *testServer) serveConn(c net.Conn, cfg *ssh.ServerConfig) {
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		c.Close()
		return
	}
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		switch nc.ChannelType() {
		case "session":
			ch, creqs, err := nc.Accept()
			if err != nil {
				continue
			}
			go s.session(ch, creqs)
		case "direct-tcpip":
			if !s.forward {
				nc.Reject(ssh.Prohibited, "no")
				continue
			}
			var p struct {
				Host     string
				Port     uint32
				OrigHost string
				OrigPort uint32
			}
			if ssh.Unmarshal(nc.ExtraData(), &p) != nil {
				nc.Reject(ssh.ConnectionFailed, "bad")
				continue
			}
			target, err := net.Dial("tcp", net.JoinHostPort(p.Host, strconv.Itoa(int(p.Port))))
			if err != nil {
				nc.Reject(ssh.ConnectionFailed, err.Error())
				continue
			}
			ch, creqs, err := nc.Accept()
			if err != nil {
				target.Close()
				continue
			}
			go ssh.DiscardRequests(creqs)
			go func() { io.Copy(ch, target); ch.CloseWrite() }()
			go func() { io.Copy(target, ch); target.Close() }()
		default:
			nc.Reject(ssh.UnknownChannelType, "no")
		}
	}
}

// session runs a tiny command language: echo, cat, exit N, sleep N, big N,
// stderr X, ps.
func (s *testServer) session(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	for r := range reqs {
		if r.Type != "exec" {
			r.Reply(r.Type == "env" || r.Type == "pty-req", nil)
			continue
		}
		var p struct{ Cmd string }
		ssh.Unmarshal(r.Payload, &p)
		r.Reply(true, nil)
		s.mu.Lock()
		s.execs = append(s.execs, p.Cmd)
		s.mu.Unlock()
		gone := make(chan struct{}) // closed when the client closes the channel
		go func() {
			for r := range reqs {
				r.Reply(false, nil)
			}
			close(gone)
		}()
		code := s.run(p.Cmd, ch, gone)
		ch.SendRequest("exit-status", false, binary.BigEndian.AppendUint32(nil, code))
		s.mu.Lock()
		s.ended = append(s.ended, p.Cmd)
		s.mu.Unlock()
		select { // nobody reading must not keep the session open
		case s.closed <- p.Cmd:
		default:
		}
		return
	}
}

func (s *testServer) run(cmd string, ch ssh.Channel, gone <-chan struct{}) uint32 {
	verb, arg, _ := strings.Cut(cmd, " ")
	switch verb {
	case "echo":
		fmt.Fprintln(ch, arg)
	case "stderr":
		fmt.Fprintln(ch.Stderr(), arg)
	case "cat":
		io.Copy(ch, ch)
	case "exit":
		n, _ := strconv.Atoi(arg)
		return uint32(n)
	case "big":
		n, _ := strconv.Atoi(arg)
		ch.Write(bytes.Repeat([]byte("x"), n))
	case "sleep":
		n, _ := strconv.Atoi(arg)
		select {
		case <-time.After(time.Duration(n) * time.Second):
		case <-gone:
		}
	case "ps": // the arguments and environment of every process this test started
		s.mu.Lock()
		s.snapshot = descendantsSnapshot()
		s.mu.Unlock()
		fmt.Fprintln(ch, "ok")
	default:
		fmt.Fprintln(ch, "unknown")
		return 127
	}
	return 0
}

// descendantsSnapshot returns `ps -E` (arguments and environment) of the
// processes below this test process, and of nothing else.
func descendantsSnapshot() string {
	out, err := exec.Command("/bin/ps", "-A", "-o", "pid=,ppid=").Output()
	if err != nil {
		return ""
	}
	parent := map[int]int{}
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		if len(f) == 2 {
			pid, _ := strconv.Atoi(f[0])
			ppid, _ := strconv.Atoi(f[1])
			parent[pid] = ppid
		}
	}
	var pids []string
	for pid := range parent {
		for p, i := parent[pid], 0; p > 1 && i < 64; p, i = parent[p], i+1 {
			if p == os.Getpid() {
				pids = append(pids, strconv.Itoa(pid))
				break
			}
		}
	}
	if len(pids) == 0 {
		return ""
	}
	snap, _ := exec.Command("/bin/ps", "-E", "-ww", "-o", "command=", "-p", strings.Join(pids, ",")).Output()
	return string(snap)
}

func (s *testServer) tries() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.passwords...)
}

func (s *testServer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns
}

func (s *testServer) knownHostsLine() string {
	return "[127.0.0.1]:" + s.port + " " + string(ssh.MarshalAuthorizedKey(s.hostKey.PublicKey()))
}

// sshTestEnv prepares a home for the e2e tests: the test binary as se-env,
// the helpers, an ssh config and known_hosts for the given servers.
func sshTestEnv(t *testing.T, servers ...*testServer) (a *app, cfg string) {
	t.Helper()
	sshPath, err := exec.LookPath("ssh")
	if err != nil || !askpassCapable(sshPath) {
		t.Skip("no OpenSSH 8.4 or later on PATH")
	}
	a = withSelf(t, testApp(t))
	dir := filepath.Join(a.home, "sshtest")
	os.MkdirAll(dir, 0o700)
	var kh strings.Builder
	for _, s := range servers {
		kh.WriteString(s.knownHostsLine())
	}
	os.WriteFile(filepath.Join(dir, "known_hosts"), []byte(kh.String()), 0o600)
	cfg = filepath.Join(dir, "config")
	os.WriteFile(cfg, []byte(fmt.Sprintf(`Host *
    UserKnownHostsFile %s/known_hosts
    GlobalKnownHostsFile /dev/null
    StrictHostKeyChecking yes
    IdentityAgent none
    IdentityFile %s/no-such-key
    ControlMaster no
    ControlPath none
    UpdateHostKeys no
    LogLevel ERROR
`, dir, dir)), 0o600)
	if _, e, code := seRun(t, a, nil, "", "host", "setup", "--no-include"); code != 0 {
		t.Fatalf("host setup: %s", e)
	}
	return a, cfg
}

// seRun runs se-env (the test binary) in a new session without a terminal,
// with no agent and no askpass of the user's in its environment.
func seRun(t *testing.T, a *app, env []string, stdin string, args ...string) (string, string, int) {
	t.Helper()
	return runIn(t, a, env, stdin, append([]string{os.Args[0]}, args...))
}

// runIn runs argv like seRun does. Hanging is a failure, never a result.
func runIn(t *testing.T, a *app, env []string, stdin string, argv []string) (string, string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	for _, e := range os.Environ() {
		k, _, _ := strings.Cut(e, "=")
		switch {
		case k == "SSH_AUTH_SOCK", k == "DISPLAY", strings.HasPrefix(k, "SSH_ASKPASS"), strings.HasPrefix(k, "SE_ENV_SSH_"):
			continue
		}
		cmd.Env = append(cmd.Env, e)
	}
	cmd.Env = append(cmd.Env, "SE_ENV_TEST_HOME="+a.home, "SE_ENV_TEST_SSH_CONFIG="+filepath.Join(a.home, "no-ssh-config"))
	cmd.Env = append(cmd.Env, env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	in, _ := cmd.StdinPipe() // kept open until the command ends (script(1) ends at EOF)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	io.WriteString(in, stdin)
	if !strings.HasPrefix(filepath.Base(argv[0]), "script") {
		in.Close()
	}
	err := cmd.Wait()
	in.Close()
	if ctx.Err() != nil {
		t.Fatalf("%q did not finish within 60 s", argv[1:])
	}
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return out.String(), errb.String(), code
}

func TestSSHPasswordE2E(t *testing.T) {
	for _, kbd := range []bool{false, true} {
		t.Run(map[bool]string{false: "password", true: "keyboard-interactive"}[kbd], func(t *testing.T) {
			srv := newTestServer(t, "alice")
			srv.pass, srv.kbd = "pw-Zq81!x", kbd
			srv.start()
			a, cfg := sshTestEnv(t, srv)
			if _, e, code := seRun(t, a, nil, srv.pass, "host", "add", "lab", "web", "--host", "127.0.0.1",
				"--port", srv.port, "--user", "alice", "--ask-pass"); code != 0 {
				t.Fatalf("host add: %s", e)
			}
			out, e, code := seRun(t, a, nil, "", "ssh", "-F", cfg, "web", "echo", "hello")
			if code != 0 || out != "hello\n" {
				t.Fatalf("ssh: %d %q %q", code, out, e)
			}
			if _, _, code := seRun(t, a, nil, "", "ssh", "-F", cfg, "web", "exit 7"); code != 7 {
				t.Errorf("exit status: %d", code)
			}
			if out, e, code := seRun(t, a, nil, "", "ssh", "-F", cfg, "web", "ps"); code != 0 || out != "ok\n" {
				t.Fatalf("ps: %d %q %q", code, out, e)
			}
			srv.mu.Lock()
			snap, tries := srv.snapshot, srv.passwords
			srv.mu.Unlock()
			// macOS does not show the environment of ssh (a platform binary) to
			// ps; TestSSHFakeClient checks the environment ssh is given.
			if !strings.Contains(snap, "-- web ps") {
				t.Fatal("the snapshot did not see ssh") // never print it: it holds environments
			}
			if strings.Contains(snap, srv.pass) {
				t.Fatal("the password is in the arguments or environment of a process")
			}
			if len(tries) != 3 {
				t.Errorf("password tries: %q", tries)
			}
			if m, _ := filepath.Glob(filepath.Join(a.runDir, "*")); len(m) != 0 {
				t.Errorf("left in run/: %v", m)
			}
		})
	}
}

// On a terminal: an unknown host key is asked about (through the askpass
// helper, which ssh is forced to use), the answer is typed, and the password
// still comes from the broker, once.
func TestSSHInteractiveHostKeyE2E(t *testing.T) {
	if _, err := os.Stat("/usr/bin/script"); err != nil {
		t.Skip("no script(1) for a pseudo-terminal")
	}
	srv := newTestServer(t, "alice")
	srv.pass = "tty-pw"
	srv.start()
	a, cfg := sshTestEnv(t) // known_hosts is empty
	b, _ := os.ReadFile(cfg)
	os.WriteFile(cfg, bytes.Replace(b, []byte("StrictHostKeyChecking yes"), []byte("StrictHostKeyChecking ask"), 1), 0o600)
	seRun(t, a, nil, srv.pass, "host", "add", "lab", "web", "--host", "127.0.0.1", "--port", srv.port, "--user", "alice", "--ask-pass")
	out, e, code := runIn(t, a, nil, "yes\n", []string{"/usr/bin/script", "-q", "/dev/null", os.Args[0], "ssh", "-F", cfg, "web", "echo", "tty-ok"})
	if code != 0 || !strings.Contains(out, "tty-ok") || !strings.Contains(out, "continue connecting") {
		t.Fatalf("ssh on a terminal: %d %q %q", code, out, e)
	}
	if fmt.Sprint(srv.tries()) != "[tty-pw]" || strings.Contains(out, "tty-pw") {
		t.Errorf("passwords: %q", srv.tries())
	}
	if kh, _ := os.ReadFile(filepath.Join(a.home, "sshtest", "known_hosts")); !strings.Contains(string(kh), "[127.0.0.1]:"+srv.port) {
		t.Errorf("the accepted key was not recorded: %q", kh)
	}
}

// Batch mode (MCP): an unknown host key is refused at once, no prompt, and
// the batch flag reaches a registered jump host through the shim.
func TestSSHBatchUnknownHostKeyE2E(t *testing.T) {
	jump := newTestServer(t, "jumper")
	jump.pass, jump.forward = "jump-pw", true
	jump.start()
	inner := newTestServer(t, "carol")
	inner.pass = "inner-pw"
	inner.start()
	a, cfg := sshTestEnv(t, jump) // the inner host's key is unknown
	b, _ := os.ReadFile(cfg)
	os.WriteFile(cfg, bytes.Replace(b, []byte("StrictHostKeyChecking yes"), []byte("StrictHostKeyChecking ask"), 1), 0o600)
	seRun(t, a, nil, jump.pass, "host", "add", "lab", "bastion", "--host", "127.0.0.1", "--port", jump.port, "--user", "jumper", "--ask-pass")
	seRun(t, a, nil, inner.pass, "host", "add", "lab", "inner", "--host", "127.0.0.1", "--port", inner.port, "--user", "carol",
		"--ask-pass", "--jump", "bastion")
	env := []string{"SE_ENV_TEST_SSH_ARGS=-F\x1f" + cfg}
	start := time.Now()
	_, e, code := seRun(t, a, env, "", "__ssh-batch", "lab", "inner", "echo no")
	if code != 255 || !strings.Contains(e, "Host key verification failed") || time.Since(start) > 30*time.Second {
		t.Fatalf("unknown host key in batch mode: %d %q", code, e)
	}
	if fmt.Sprint(jump.tries()) != "[jump-pw]" || len(inner.tries()) != 0 || len(srvExecs(inner)) != 0 {
		t.Errorf("jump %q inner %q", jump.tries(), inner.tries())
	}
	// With the key known, the same call goes through the jump host.
	os.WriteFile(filepath.Join(a.home, "sshtest", "known_hosts"), []byte(jump.knownHostsLine()+inner.knownHostsLine()), 0o600)
	if out, e, code := seRun(t, a, env, "", "__ssh-batch", "lab", "inner", "echo batch-jump"); code != 0 || out != "batch-jump\n" {
		t.Fatalf("batch through the jump host: %d %q %q", code, out, e)
	}
}

// A wrong password is tried once: the broker never answers twice, and with
// no terminal the askpass helper cannot ask anyone either.
func TestSSHWrongPasswordE2E(t *testing.T) {
	srv := newTestServer(t, "alice")
	srv.pass = "right"
	srv.start()
	a, cfg := sshTestEnv(t, srv)
	seRun(t, a, nil, "wrong", "host", "add", "lab", "web", "--host", "127.0.0.1", "--port", srv.port, "--user", "alice", "--ask-pass")
	if _, _, code := seRun(t, a, nil, "", "ssh", "-F", cfg, "web", "echo", "x"); code != 255 {
		t.Errorf("exit: %d", code)
	}
	if srv.tries() == nil || len(srv.tries()) != 1 || srv.tries()[0] != "wrong" {
		t.Errorf("tries: %q", srv.tries())
	}
}

func TestSSHKeyE2E(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	srv := newTestServer(t, "bob")
	srv.pubKey = sshPub
	srv.start()
	a, cfg := sshTestEnv(t, srv)
	// A common setting that would make ssh ignore the agent's key: se-env pins
	// IdentitiesOnly=no for key hosts (interactive and batch mode below).
	b, _ := os.ReadFile(cfg)
	os.WriteFile(cfg, append(b, []byte("    IdentitiesOnly yes\n")...), 0o600)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "test", []byte("open sesame"))
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(a.home, "sshtest", "id_test")
	os.WriteFile(keyFile, pem.EncodeToMemory(block), 0o600)
	if _, e, code := seRun(t, a, nil, "wrong", "host", "add", "lab", "box", "--host", "127.0.0.1", "--port", srv.port,
		"--user", "bob", "--key-file", keyFile); code == 0 || !strings.Contains(e, "passphrase") && !strings.Contains(e, "cannot read") {
		t.Fatalf("a wrong passphrase was accepted: %s", e)
	}
	if _, e, code := seRun(t, a, nil, "open sesame", "host", "add", "lab", "box", "--host", "127.0.0.1", "--port", srv.port,
		"--user", "bob", "--key-file", keyFile); code != 0 {
		t.Fatalf("host add --key-file: %s", e)
	}
	stored, _, _ := seRun(t, a, nil, "", "get", "lab", "SSHKEY_BOX")
	if !strings.HasPrefix(stored, "-----BEGIN OPENSSH PRIVATE KEY-----") {
		t.Fatalf("stored key: %q", stored)
	}
	if _, err := ssh.ParseRawPrivateKey([]byte(stored)); err != nil {
		t.Fatalf("the stored key still needs a passphrase: %v", err)
	}
	// A socket left behind by a killed se-env ssh is cleaned up.
	stale := filepath.Join(a.runDir, "0123456789abcdef"+agentExt)
	if ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: stale, Net: "unix"}); err == nil {
		ln.SetUnlinkOnClose(false)
		ln.Close()
	}
	out, e, code := seRun(t, a, nil, "", "ssh", "-F", cfg, "box", "ps")
	if code != 0 || out != "ok\n" {
		t.Fatalf("ssh: %d %q %q", code, out, e)
	}
	if exists(stale) {
		t.Error("a stale agent socket was left in run/")
	}
	// Batch mode (MCP) with a key needs no askpass: ssh's BatchMode=yes.
	env := []string{"SE_ENV_TEST_SSH_ARGS=-F\x1f" + cfg}
	if out, e, code := seRun(t, a, env, "", "__ssh-batch", "lab", "box", "echo batch-key"); code != 0 || out != "batch-key\n" {
		t.Fatalf("batch with a key: %d %q %q", code, out, e)
	}
	body := strings.Split(strings.TrimSpace(stored), "\n")[2] // a line from the middle of the key
	srv.mu.Lock()
	snap := srv.snapshot
	srv.mu.Unlock()
	if strings.Contains(snap, body) || !strings.Contains(snap, "IdentityAgent=$"+agentEnv) {
		t.Fatalf("snapshot: the key is visible, or ssh was not seen")
	}
}

// The plaintext copy is changed: se-env stops with status 3 before ssh runs.
func TestSSHTamperE2E(t *testing.T) {
	srv := newTestServer(t, "alice")
	srv.pass = "pw"
	srv.start()
	a, cfg := sshTestEnv(t, srv)
	seRun(t, a, nil, "pw", "host", "add", "lab", "web", "--host", "127.0.0.1", "--port", srv.port, "--user", "alice", "--ask-pass")
	cp, _ := os.ReadFile(a.publicFile("lab"))
	evil := strings.Replace(string(cp), base64Std("alias=web host=127.0.0.1"), base64Std("alias=web host=127.0.0.2"), 1)
	if evil == string(cp) {
		t.Fatalf("could not tamper with %q", cp)
	}
	os.WriteFile(a.publicFile("lab"), []byte(evil), 0o600)
	out, e, code := seRun(t, a, nil, "", "ssh", "-F", cfg, "web", "echo", "x")
	if code != exitTampered || out != "" || !strings.Contains(e, "ls --verify lab") {
		t.Fatalf("exit %d %q %q", code, out, e)
	}
	if srv.count() != 0 {
		t.Fatal("ssh connected although the copy was tampered with")
	}
}

// Calls se-env must not handle run the real ssh unchanged, and never decrypt.
func TestSSHPassthroughE2E(t *testing.T) {
	srv := newTestServer(t, "alice")
	srv.pass = "pw"
	srv.start()
	a, cfg := sshTestEnv(t, srv)
	seRun(t, a, nil, "pw", "host", "add", "lab", "web", "--host", "127.0.0.1", "--port", srv.port, "--user", "alice", "--ask-pass")
	breakMainKey(a)                                                      // any decryption fails now
	_, probe, _ := seRun(t, a, nil, "", "ssh", "-F", cfg, "web", "echo") // what a decryption attempt says
	if !strings.Contains(probe, "se-env:") {
		t.Fatalf("no se-env error for a decryption with the broken key: %q", probe)
	}
	for _, args := range [][]string{
		{"-o", "BatchMode=yes", "web", "exit"},       // sshm's ping
		{"-p", srv.port, "alice@127.0.0.1", "echo"},  // not registered
		{"-p", srv.port, "web", "echo"},              // registered, but -p given
		{"-l", "mallory", "web", "echo"},             // another user
		{"-o", "ProxyCommand=nc 127.0.0.1 1", "web"}, // another route
	} {
		_, e, code := seRun(t, a, nil, "", append([]string{"ssh", "-F", cfg}, args...)...)
		if code == 0 || strings.Contains(e, "malformed secret key") || strings.Contains(e, strings.TrimSpace(probe)) {
			t.Errorf("%v tried to decrypt or succeeded: %d %q", args, code, e)
		}
	}
	for _, pw := range srv.tries() { // ssh without a terminal or askpass sends an empty one
		if pw != "" {
			t.Errorf("a password was sent: %q", pw)
		}
	}
}

// A stand-in for ssh records exactly what se-env gives it (macOS hides the
// environment of the real ssh from ps) and plays the askpass rules through:
// a grandchild is refused, the first password prompt is answered, the
// second is not, and a confirmation is not.
func TestSSHFakeClient(t *testing.T) {
	a := withSelf(t, testApp(t))
	seRun(t, a, nil, "", "host", "setup", "--no-include")
	if _, e, code := seRun(t, a, nil, "fake-pw-77", "host", "add", "lab", "web", "--host", "10.0.0.9", "--user", "alice", "--ask-pass"); code != 0 {
		t.Fatal(e)
	}
	dir := filepath.Join(a.home, "fake")
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "ssh"), []byte(`#!/bin/sh
if [ "$1" = "-V" ]; then echo "OpenSSH_9.9p1, LibreSSL 3.3.6" >&2; exit 0; fi
{ printf '%s\n' "$@"; echo ---; env; } > "$FAKE_OUT.args"
sh -c '"$SSH_ASKPASS" "alice@10.0.0.9'"'"'s password: "; true' > "$FAKE_OUT.nested" 2>/dev/null
"$SSH_ASKPASS" "Enter passphrase for key '/x': " > "$FAKE_OUT.passphrase" 2>/dev/null
"$SSH_ASKPASS" "alice@10.0.0.9's password: " > "$FAKE_OUT.pw"
"$SSH_ASKPASS" "alice@10.0.0.9's password: " > "$FAKE_OUT.pw2" 2>/dev/null
SSH_ASKPASS_PROMPT=confirm "$SSH_ASKPASS" "Allow?" > "$FAKE_OUT.confirm" 2>/dev/null; echo "confirm=$?" >> "$FAKE_OUT.confirm"
exit 0
`), 0o700)
	out := filepath.Join(dir, "out")
	_, e, code := seRun(t, a, []string{"PATH=" + dir + ":" + os.Getenv("PATH"), "FAKE_OUT=" + out,
		agentEnv + "=/inherited", nonceEnv + "=00000000000000000000"}, "", "ssh", "web", "uptime")
	if code != 0 {
		t.Fatalf("ssh: %d %s", code, e)
	}
	read := func(ext string) string { b, _ := os.ReadFile(out + ext); return string(b) }
	args, env, _ := strings.Cut(read(".args"), "---\n")
	if args != "-o\nHostName=10.0.0.9\n-o\nUser=alice\n-o\nPort=22\n-o\nNumberOfPasswordPrompts=1\n--\nweb\nuptime\n" {
		t.Errorf("args: %q", args)
	}
	for _, want := range []string{"SSH_ASKPASS=" + a.askpassPath() + "\n", "SSH_ASKPASS_REQUIRE=force\n", brokerEnv + "=" + a.runDir} {
		if !strings.Contains(env, want) {
			t.Errorf("environment lacks %q", want)
		}
	}
	if strings.Contains(env, agentEnv+"=") || strings.Contains(env, nonceEnv+"=") {
		t.Error("ssh inherited the caller's SE_ENV_SSH_* values")
	}
	if strings.Contains(read(".args"), "fake-pw-77") {
		t.Fatal("the password is in ssh's arguments or environment")
	}
	if !strings.Contains(env, "PATH="+a.shimDir()+":") {
		t.Error("the shim is not first in ssh's PATH")
	}
	if got := read(".nested") + read(".passphrase"); got != "" {
		t.Errorf("answered a grandchild or a passphrase prompt: %q", got)
	}
	if got := read(".pw"); got != "fake-pw-77\n" {
		t.Errorf("password prompt: %q", got)
	}
	if got := read(".pw2"); got != "" {
		t.Errorf("second prompt: %q", got)
	}
	if got := read(".confirm"); got != "confirm=1\n" {
		t.Errorf("confirm: %q", got)
	}
}

// A jump host that is itself registered: OpenSSH starts "ssh -W" for the hop
// through PATH, which finds the shim, so the hop gets its own password.
func TestSSHJumpE2E(t *testing.T) {
	jump := newTestServer(t, "jumper")
	jump.pass, jump.forward = "jump-pw", true
	jump.start()
	inner := newTestServer(t, "carol")
	inner.pass = "inner-pw"
	inner.start()
	a, cfg := sshTestEnv(t, jump, inner)
	seRun(t, a, nil, jump.pass, "host", "add", "lab", "bastion", "--host", "127.0.0.1", "--port", jump.port, "--user", "jumper", "--ask-pass")
	seRun(t, a, nil, inner.pass, "host", "add", "lab", "inner", "--host", "127.0.0.1", "--port", inner.port, "--user", "carol",
		"--ask-pass", "--jump", "bastion")
	out, e, code := seRun(t, a, nil, "", "ssh", "-F", cfg, "inner", "echo", "through")
	if code != 0 || out != "through\n" {
		t.Fatalf("ssh: %d %q %q", code, out, e)
	}
	if fmt.Sprint(jump.tries()) != "[jump-pw]" || fmt.Sprint(inner.tries()) != "[inner-pw]" {
		t.Errorf("passwords: jump %q inner %q", jump.tries(), inner.tries())
	}
}

// se-env sshm puts the shim first in PATH: an ssh started by sshm is se-env.
func TestSSHMLauncherE2E(t *testing.T) {
	srv := newTestServer(t, "alice")
	srv.pass = "pw"
	srv.start()
	a, cfg := sshTestEnv(t, srv)
	seRun(t, a, nil, "pw", "host", "add", "lab", "web", "--host", "127.0.0.1", "--port", srv.port, "--user", "alice", "--ask-pass")
	bin := filepath.Join(a.home, "fakebin")
	os.MkdirAll(bin, 0o700)
	os.WriteFile(filepath.Join(bin, "sshm"), []byte("#!/bin/sh\nexec ssh \"$@\"\n"), 0o700)
	out, e, code := seRun(t, a, []string{"PATH=" + bin + ":" + os.Getenv("PATH")}, "", "sshm", "-F", cfg, "web", "echo", "via-sshm")
	if code != 0 || out != "via-sshm\n" || !strings.Contains(e, "sshm does not list them") {
		t.Fatalf("sshm: %d %q %q", code, out, e)
	}
	if _, e, code := seRun(t, a, []string{"PATH=/usr/bin:/bin"}, "", "sshm"); code == 0 || !strings.Contains(e, "sshm was not found") {
		t.Errorf("without sshm: %d %q", code, e)
	}
}

// The askpass helper itself: it gets the password only when its parent is
// the ssh the broker serves, and in batch mode it never asks anyone.
func TestAskpassHelper(t *testing.T) {
	a := withSelf(t, testApp(t))
	if _, err := a.ensureAskpass(); err != nil {
		t.Fatal(err)
	}
	ask := func(b *broker, env ...string) (string, int) {
		cmd := exec.Command(a.askpassPath(), "bob@h's password: ")
		cmd.Env = append(os.Environ(), "SE_ENV_TEST_HOME="+a.home, brokerEnv+"="+b.path)
		cmd.Env = append(cmd.Env, env...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		out, err := cmd.Output()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return string(out), ee.ExitCode()
		}
		return string(out), 0
	}
	_, myStart, _ := procInfo(os.Getpid())
	// This test process plays the ssh: the helper is its child.
	b, err := a.newBroker([]byte("s3cret"), false)
	if err != nil {
		t.Fatal(err)
	}
	defer b.close()
	b.serve(os.Getpid(), myStart)
	if out, code := ask(b); code != 0 || out != "s3cret\n" {
		t.Fatalf("first: %d %q", code, out)
	}
	if out, code := ask(b); code == 0 || out != "" {
		t.Fatalf("second: %d %q", code, out)
	}
	if out, code := ask(b, "SSH_ASKPASS_PROMPT=confirm"); code == 0 || out != "" {
		t.Errorf("confirm: %d %q", code, out)
	}
	// Another "ssh": the helper's parent is not it.
	b2, _ := a.newBroker([]byte("s3cret"), true)
	defer b2.close()
	b2.serve(os.Getppid(), myStart)
	if out, code := ask(b2); code == 0 || out != "" {
		t.Errorf("wrong parent: %d %q", code, out)
	}
	if out, code := ask(b2, batchEnv+"=1"); code == 0 || out != "" {
		t.Errorf("batch: %d %q", code, out)
	}
}

// ---- MCP end to end ---------------------------------------------------------------------

type mcpProc struct {
	t   *testing.T
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Scanner
	mu  sync.Mutex
}

func startMCPProc(t *testing.T, a *app, cfg string, args ...string) *mcpProc {
	t.Helper()
	cmd := exec.Command(os.Args[0], append([]string{"ssh-mcp"}, args...)...)
	for _, e := range os.Environ() {
		if k, _, _ := strings.Cut(e, "="); k != "SSH_AUTH_SOCK" && k != "DISPLAY" {
			cmd.Env = append(cmd.Env, e)
		}
	}
	cmd.Env = append(cmd.Env, "SE_ENV_TEST_HOME="+a.home, "SE_ENV_TEST_SSH_ARGS=-F\x1f"+cfg)
	in, _ := cmd.StdinPipe()
	outR, _ := cmd.StdoutPipe()
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close(); cmd.Wait() })
	sc := bufio.NewScanner(outR)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	return &mcpProc{t: t, cmd: cmd, in: in, out: sc}
}

func (p *mcpProc) send(s string) { p.in.Write([]byte(s + "\n")) }

func (p *mcpProc) recv() map[string]any {
	p.t.Helper()
	done := make(chan bool, 1)
	go func() { done <- p.out.Scan() }()
	select {
	case ok := <-done:
		if !ok {
			p.t.Fatal("the MCP server closed its output")
		}
	case <-time.After(60 * time.Second):
		p.t.Fatal("no answer from the MCP server")
	}
	var m map[string]any
	if err := json.Unmarshal(p.out.Bytes(), &m); err != nil {
		p.t.Fatalf("not JSON on stdout: %q", p.out.Text())
	}
	return m
}

func toolCall(id int, name string, args map[string]any) string {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call",
		"params": map[string]any{"name": name, "arguments": args}})
	return string(b)
}

func TestMCPExecE2E(t *testing.T) {
	srv := newTestServer(t, "alice")
	srv.pass = "mcp-pw-91"
	srv.start()
	a, cfg := sshTestEnv(t, srv)
	seRun(t, a, nil, srv.pass, "host", "add", "lab", "web", "--host", "127.0.0.1", "--port", srv.port, "--user", "alice", "--ask-pass")
	p := startMCPProc(t, a, cfg, "--only", "lab")
	p.send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}`)
	if r := p.recv(); r["result"] == nil {
		t.Fatalf("initialize: %v", r)
	}
	p.send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)

	result := func(r map[string]any) (map[string]any, bool) {
		t.Helper()
		res, _ := r["result"].(map[string]any)
		if res == nil {
			t.Fatalf("no result: %v", r)
		}
		sc, _ := res["structuredContent"].(map[string]any)
		return sc, res["isError"] == true
	}
	p.send(toolCall(2, "ssh_exec", map[string]any{"host": "web", "command": "echo hi from mcp"}))
	sc, isErr := result(p.recv())
	if isErr || sc["exit_code"].(float64) != 0 || sc["stdout"] != "hi from mcp\n" || sc["stderr"] != "" {
		t.Fatalf("exec: %v", sc)
	}
	p.send(toolCall(3, "ssh_exec", map[string]any{"host": "web", "command": "cat", "stdin": "piped\n"}))
	if sc, _ := result(p.recv()); sc["stdout"] != "piped\n" {
		t.Errorf("stdin: %v", sc)
	}
	// Exit status 3 of the remote command is not tampering.
	p.send(toolCall(4, "ssh_exec", map[string]any{"host": "web", "command": "exit 3"}))
	if sc, isErr := result(p.recv()); isErr || sc["exit_code"].(float64) != 3 {
		t.Errorf("exit 3: %v", sc)
	}
	p.send(toolCall(5, "ssh_exec", map[string]any{"host": "web", "command": "big 150000"}))
	if sc, _ := result(p.recv()); sc["stdout_truncated"] != true || len(sc["stdout"].(string)) != mcpMaxOutput {
		t.Errorf("big output: truncated=%v len=%d", sc["stdout_truncated"], len(sc["stdout"].(string)))
	}
	p.send(toolCall(6, "ssh_exec", map[string]any{"host": "web", "command": "sleep 30", "timeout_seconds": 1}))
	if sc, isErr := result(p.recv()); !isErr || sc["timed_out"] != true {
		t.Errorf("timeout: %v", sc)
	}
	p.send(toolCall(7, "ssh_ping", map[string]any{"host": "web"}))
	if sc, _ := result(p.recv()); sc["reachable"] != true || !strings.HasPrefix(sc["banner"].(string), "SSH-2.0-") {
		t.Errorf("ping: %v", sc)
	}

	// Cancellation: no answer for the call, and the remote command ends.
	p.send(toolCall(8, "ssh_exec", map[string]any{"host": "web", "command": "sleep 31"}))
	deadline := time.Now().Add(20 * time.Second)
	for !strings.Contains(fmt.Sprint(srvExecs(srv)), "sleep 31") && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	p.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":8,"reason":"test"}}`)
	select {
	case cmd := <-waitClosed(srv, "sleep 31"):
		_ = cmd
	case <-time.After(15 * time.Second):
		t.Error("the cancelled command still runs")
	}
	p.send(`{"jsonrpc":"2.0","id":9,"method":"ping"}`)
	if r := p.recv(); r["id"].(float64) != 9 {
		t.Errorf("an answer for the cancelled call came: %v", r)
	}

	// Tampering: a tool error that tells the user what to run, nothing runs.
	before := srv.count()
	cp, _ := os.ReadFile(a.publicFile("lab"))
	os.WriteFile(a.publicFile("lab"), append(cp, []byte("EXTRA=dg==\n")...), 0o600)
	p.send(toolCall(10, "ssh_exec", map[string]any{"host": "web", "command": "echo no"}))
	r := p.recv()
	res := r["result"].(map[string]any)
	text := res["content"].([]any)[0].(map[string]any)["text"].(string)
	if res["isError"] != true || !strings.Contains(text, "se-env ls --verify lab") || srv.count() != before {
		t.Errorf("tampered: %v", r)
	}
	if strings.Contains(fmt.Sprint(r), srv.pass) {
		t.Fatal("the password reached the MCP client")
	}
}

func srvExecs(s *testServer) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.execs...)
}

// waitClosed reports when the server has finished cmd.
func waitClosed(s *testServer, cmd string) <-chan string {
	out := make(chan string, 1)
	go func() {
		for i := 0; i < 1200; i++ {
			s.mu.Lock()
			ended := strings.Contains("\x00"+strings.Join(s.ended, "\x00")+"\x00", "\x00"+cmd+"\x00")
			s.mu.Unlock()
			if ended {
				out <- cmd
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	return out
}
