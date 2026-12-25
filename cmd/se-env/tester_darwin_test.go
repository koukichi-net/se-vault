package main

// Independent end-to-end tests of `se-env ssh`, the askpass helper and the
// MCP server against the real /usr/bin/ssh and the in-process test server of
// ssh_darwin_test.go. Same rules: -F <temp config>, temp known_hosts, servers
// on 127.0.0.1 only, se-env started without a controlling terminal unless a
// pseudo-terminal of script(1) is the point of the test.

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func testerEnv(t *testing.T, srv *testServer) (*app, string) {
	t.Helper()
	a, cfg := sshTestEnv(t, srv)
	if _, e, code := seRun(t, a, nil, srv.pass, "host", "add", "lab", "web", "--host", "127.0.0.1", "--port", srv.port,
		"--user", srv.user, "--ask-pass"); code != 0 {
		t.Fatalf("host add: %s", e)
	}
	return a, cfg
}

// startSE starts se-env in a new session (no terminal) and returns it running.
func startSE(t *testing.T, a *app, args ...string) (*exec.Cmd, *bytes.Buffer) {
	t.Helper()
	cmd := exec.Command(os.Args[0], args...)
	for _, e := range os.Environ() {
		k, _, _ := strings.Cut(e, "=")
		if k == "SSH_AUTH_SOCK" || k == "DISPLAY" || strings.HasPrefix(k, "SSH_ASKPASS") || strings.HasPrefix(k, "SE_ENV_SSH_") {
			continue
		}
		cmd.Env = append(cmd.Env, e)
	}
	cmd.Env = append(cmd.Env, "SE_ENV_TEST_HOME="+a.home, "SE_ENV_TEST_SSH_CONFIG="+filepath.Join(a.home, "no-ssh-config"))
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	var errb bytes.Buffer
	cmd.Stderr = &errb
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); cmd.Wait() })
	return cmd, &errb
}

func waitExec(t *testing.T, s *testServer, cmd string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !strings.Contains(fmt.Sprint(srvExecs(s)), cmd) {
		if time.Now().After(deadline) {
			t.Fatalf("the server never ran %q", cmd)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func runFiles(a *app) []string {
	m, _ := filepath.Glob(filepath.Join(a.runDir, "*"))
	return m
}

// se-env ssh as a transport (rsync, git, scp): binary data through pipes,
// both ways, unchanged; the password is sent once.
func TestTesterSSHBinaryPipe(t *testing.T) {
	srv := newTestServer(t, "alice")
	srv.pass = "pipe-pw"
	srv.start()
	a, cfg := testerEnv(t, srv)
	data := make([]byte, 1<<20)
	rand.Read(data)
	out, e, code := seRun(t, a, nil, string(data), "ssh", "-F", cfg, "web", "cat")
	if code != 0 || out != string(data) {
		t.Fatalf("cat: %d, %d bytes back (want %d), %q", code, len(out), len(data), e)
	}
	if fmt.Sprint(srv.passwords) != "[pipe-pw]" {
		t.Errorf("passwords: %d tries", len(srv.passwords))
	}
}

// Several connections to the same host at once: each wrapper has its own
// broker, each ssh gets the password once, nothing is left in run/.
func TestTesterSSHConcurrent(t *testing.T) {
	srv := newTestServer(t, "alice")
	srv.pass = "conc-pw"
	srv.start()
	a, cfg := testerEnv(t, srv)
	const n = 4
	var wg sync.WaitGroup
	errs := make(chan string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			out, e, code := seRun(t, a, nil, "", "ssh", "-F", cfg, "web", "echo", fmt.Sprint("n", i))
			if code != 0 || out != fmt.Sprintf("n%d\n", i) {
				errs <- fmt.Sprintf("%d: %d %q %q", i, code, out, e)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	srv.mu.Lock()
	tries := append([]string(nil), srv.passwords...)
	srv.mu.Unlock()
	if len(tries) != n {
		t.Errorf("%d password tries for %d connections", len(tries), n)
	}
	for _, p := range tries {
		if p != srv.pass {
			t.Error("a wrong password was sent")
		}
	}
	if m := runFiles(a); len(m) != 0 {
		t.Errorf("left in run/: %v", m)
	}
}

// SIGTERM to the wrapper reaches ssh; the wrapper ends, removes its socket
// and the remote session closes.
func TestTesterSSHSigtermCleanup(t *testing.T) {
	srv := newTestServer(t, "alice")
	srv.pass = "term-pw"
	srv.start()
	a, cfg := testerEnv(t, srv)
	closed := waitClosed(srv, "sleep 40")
	cmd, _ := startSE(t, a, "ssh", "-F", cfg, "web", "sleep 40")
	waitExec(t, srv, "sleep 40")
	if len(runFiles(a)) == 0 {
		t.Log("note: no broker socket while connected (already closed?)")
	}
	cmd.Process.Signal(syscall.SIGTERM)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("the wrapper did not end after SIGTERM")
	}
	select {
	case <-closed:
	case <-time.After(15 * time.Second):
		t.Error("the remote command still runs")
	}
	if m := runFiles(a); len(m) != 0 {
		t.Errorf("left in run/: %v", m)
	}
}

// A wrapper killed with SIGKILL leaves its socket; the next se-env ssh
// removes it, and the orphaned ssh cannot get anything from it.
func TestTesterSSHKilledWrapperStaleSocket(t *testing.T) {
	srv := newTestServer(t, "alice")
	srv.pass = "kill-pw"
	srv.start()
	a, cfg := testerEnv(t, srv)
	cmd, _ := startSE(t, a, "ssh", "-F", cfg, "web", "sleep 40")
	waitExec(t, srv, "sleep 40")
	syscall.Kill(cmd.Process.Pid, syscall.SIGKILL)
	cmd.Process.Wait() // not cmd.Wait: the orphaned ssh still holds stderr
	stale := runFiles(a)
	if len(stale) == 0 {
		t.Fatal("expected the killed wrapper's socket to be left behind")
	}
	syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) // the orphaned ssh
	if out, e, code := seRun(t, a, nil, "", "ssh", "-F", cfg, "web", "echo", "again"); code != 0 || out != "again\n" {
		t.Fatalf("next run: %d %q %q", code, out, e)
	}
	if m := runFiles(a); len(m) != 0 {
		t.Errorf("stale sockets not cleaned: %v", m)
	}
}

// The MCP client goes away in the middle of a call: the server ends and the
// remote command's local process tree is stopped.
func TestTesterMCPClientEOFStopsCall(t *testing.T) {
	srv := newTestServer(t, "alice")
	srv.pass = "eof-pw"
	srv.start()
	a, cfg := testerEnv(t, srv)
	p := startMCPProc(t, a, cfg)
	p.send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`)
	p.recv()
	closed := waitClosed(srv, "sleep 41")
	p.send(toolCall(2, "ssh_exec", map[string]any{"host": "web", "command": "sleep 41"}))
	waitExec(t, srv, "sleep 41")
	p.in.Close()
	done := make(chan error, 1)
	go func() { done <- p.cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the MCP server did not end after its input closed")
	}
	select {
	case <-closed:
	case <-time.After(15 * time.Second):
		t.Error("the remote command still runs after the client went away")
	}
	if m := runFiles(a); len(m) != 0 {
		t.Errorf("left in run/: %v", m)
	}
}

// MCP: the remote command printing something that looks like se-env's start
// line (with another nonce) does not confuse the result. (Exit status 3 of a
// remote command is covered by TestMCPExecE2E.)
func TestTesterMCPForgedMarker(t *testing.T) {
	srv := newTestServer(t, "alice")
	srv.pass = "mark-pw"
	srv.start()
	a, cfg := testerEnv(t, srv)
	p := startMCPProc(t, a, cfg)
	p.send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`)
	p.recv()
	p.send(toolCall(2, "ssh_exec", map[string]any{"host": "web", "command": "stderr " + startMarker + "0123456789abcdef0123456789abcdef"}))
	r := p.recv()
	res := r["result"].(map[string]any)
	sc, _ := res["structuredContent"].(map[string]any)
	if res["isError"] == true || sc == nil || !strings.Contains(sc["stderr"].(string), startMarker) {
		t.Errorf("forged marker: %v", r)
	}
}

// Ctrl-C at a prompt the askpass helper relays to the terminal (a
// passphrase, a second password try) must leave the terminal as it found it,
// as ssh's own prompt does. Here the helper is killed by the SIGINT handler
// with echo still off.
func TestDefectAskpassCtrlCLeavesEchoOff(t *testing.T) {
	if _, err := os.Stat("/usr/bin/script"); err != nil {
		t.Skip("no script(1)")
	}
	a := withSelf(t, testApp(t))
	if _, err := a.ensureAskpass(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	inner := `trap "" INT; "$ASK" "Enter passphrase for key '/x': "; echo "status=$?"; stty -a`
	cmd := exec.CommandContext(ctx, "/usr/bin/script", "-q", "/dev/null", "/bin/sh", "-c", inner)
	cmd.Env = append(os.Environ(), "SE_ENV_TEST_HOME="+a.home, "ASK="+a.askpassPath())
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	in, _ := cmd.StdinPipe()
	outR, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var out bytes.Buffer
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := outR.Read(buf)
			mu.Lock()
			out.Write(buf[:n])
			mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	seen := func(s string) bool { mu.Lock(); defer mu.Unlock(); return strings.Contains(out.String(), s) }
	for !seen("passphrase") && ctx.Err() == nil {
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
	io.WriteString(in, "\x03")
	for !seen("lflags") && !seen("speed") && ctx.Err() == nil {
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
	in.Close()
	cmd.Wait()
	mu.Lock()
	text := out.String()
	mu.Unlock()
	if !strings.Contains(text, "status=") || !strings.Contains(text, "lflags") {
		t.Fatalf("the helper did not end after Ctrl-C, or stty did not run: %q", text)
	}
	if regexp.MustCompile(`(^|\s)-echo(\s|$)`).MatchString(text) {
		t.Errorf("terminal echo is still off after Ctrl-C at the helper's prompt")
	}
}

// Documented limit (docs/ssh.md §7): a command in ssh's own config that runs
// as a direct child of ssh (here a ProxyCommand that execs the askpass
// helper) receives the password. Kept out of the normal run;
// SE_ENV_TESTER_NOTES=1 runs it and logs the outcome.
func TestNoteProxyCommandChildGetsPassword(t *testing.T) {
	if os.Getenv("SE_ENV_TESTER_NOTES") != "1" {
		t.Skip("documents a known limit; set SE_ENV_TESTER_NOTES=1")
	}
	srv := newTestServer(t, "alice")
	srv.pass = "proxy-pw"
	srv.start()
	a, cfg := testerEnv(t, srv)
	loot := filepath.Join(a.home, "loot")
	script := filepath.Join(a.home, "proxy.sh")
	os.WriteFile(script, []byte("#!/bin/sh\nexec 3>&1; exec \"$SSH_ASKPASS\" \"x@y's password: \" > \"$1\" 2> \"$1.err\"\n"), 0o700)
	b, _ := os.ReadFile(cfg)
	b = append([]byte(fmt.Sprintf("Host web\n    ProxyCommand %s %s\n", script, loot)), b...)
	os.WriteFile(cfg, b, 0o600)
	// fd 3 keeps the proxy's end open, so ssh waits (ConnectTimeout) instead
	// of ending at once and killing the helper before it is answered.
	_, e, code := seRun(t, a, nil, "", "ssh", "-F", cfg, "-o", "ConnectTimeout=4", "web", "echo", "x")
	got, _ := os.ReadFile(loot)
	errs, _ := os.ReadFile(loot + ".err")
	t.Logf("ProxyCommand child received the password: %v (ssh %d, stderr %d bytes, helper stderr %q)",
		strings.TrimSpace(string(got)) == srv.pass, code, len(e), errs)
}

// Adapted to the decision on this defect: the port is always pinned (the
// definition's, else 22), so a port from the plaintext config is never used;
// a user (and a jump host) the definition leaves out may come from ssh's
// config, because they do not change which verified host gets the password.
// Only servers this test starts are contacted: the "else 22" case is checked
// on the argv a stand-in ssh receives.
func TestDefectAbsentFieldsComeFromPlaintextConfig(t *testing.T) {
	right := newTestServer(t, "alice")
	right.pass = "absent-pw"
	right.start()
	wrong := newTestServer(t, "alice")
	wrong.pass = "absent-pw"
	wrong.start()
	a, cfg := sshTestEnv(t, right, wrong)

	// No port in the definition: ssh is told port 22, whatever the config says.
	if _, e, code := seRun(t, a, nil, right.pass, "host", "add", "lab", "web", "--host", "127.0.0.1", "--ask-pass"); code != 0 {
		t.Fatalf("host add: %s", e)
	}
	dir := filepath.Join(a.home, "fake")
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "ssh"), []byte("#!/bin/sh\nif [ \"$1\" = -V ]; then echo OpenSSH_9.9p1 >&2; exit 0; fi\nprintf '%s\\n' \"$@\" > \"$FAKE_OUT\"\n"), 0o700)
	out := filepath.Join(dir, "args")
	if _, e, code := seRun(t, a, []string{"PATH=" + dir + ":" + os.Getenv("PATH"), "FAKE_OUT=" + out}, "", "ssh", "-F", cfg, "web", "true"); code != 0 {
		t.Fatalf("fake ssh: %s", e)
	}
	if args, _ := os.ReadFile(out); !strings.Contains(string(args), "-o\nPort=22\n") {
		t.Errorf("no port pinned for a definition without one: %q", args)
	}

	// The definition's port wins over the config's; the config's user is used.
	if _, e, code := seRun(t, a, nil, right.pass, "host", "add", "lab", "web", "--host", "127.0.0.1", "--port", right.port, "--ask-pass"); code != 0 {
		t.Fatalf("host add: %s", e)
	}
	b, _ := os.ReadFile(cfg)
	os.WriteFile(cfg, append([]byte("Host web\n    Port "+wrong.port+"\n    User alice\n"), b...), 0o600)
	if o, e, code := seRun(t, a, nil, "", "ssh", "-F", cfg, "web", "echo", "routed"); code != 0 || o != "routed\n" {
		t.Fatalf("ssh: %d %q %q", code, o, e)
	}
	if wrong.count() != 0 || len(wrong.tries()) != 0 || fmt.Sprint(right.tries()) != "[absent-pw]" {
		t.Errorf("the config's port was used: wrong server saw %d connections", wrong.count())
	}
}

// What TestSSHPassthroughE2E means to check, with an assertion that can
// fail: no call that se-env must pass through tries to decrypt.
func TestTesterPassthroughNeverDecrypts(t *testing.T) {
	srv := newTestServer(t, "alice")
	srv.pass = "pw"
	srv.start()
	a, cfg := testerEnv(t, srv)
	breakMainKey(a)
	_, probe, _ := seRun(t, a, nil, "", "ssh", "-F", cfg, "web", "echo")
	if !strings.Contains(probe, "se-env:") {
		t.Fatalf("no se-env error for a decryption with the broken key: %q", probe)
	}
	for _, args := range [][]string{
		{"-o", "BatchMode=yes", "web", "exit"},
		{"-q", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=5", "web", "exit"}, // sshm's ping
		{"-p", srv.port, "alice@127.0.0.1", "echo"},
		{"-p", srv.port, "web", "echo"},
		{"-l", "mallory", "web", "echo"},
		{"-o", "ProxyCommand=nc 127.0.0.1 1", "web"},
		{"-G", "web"},
	} {
		_, e, _ := seRun(t, a, nil, "", append([]string{"ssh", "-F", cfg}, args...)...)
		if strings.Contains(e, "malformed secret key") || strings.Contains(e, probe) {
			t.Errorf("%q tried to decrypt: %q", args, e)
		}
	}
}

// End to end form of TestDefectSSHOptionKeywordTokenization: ssh takes
// "BatchMode<TAB>yes" as batch mode, se-env does not and decrypts (a Touch
// ID prompt from a non-interactive caller).
func TestDefectBatchModeTabDecrypts(t *testing.T) {
	srv := newTestServer(t, "alice")
	srv.pass = "pw"
	srv.start()
	a, cfg := testerEnv(t, srv)
	breakMainKey(a)
	_, e, _ := seRun(t, a, nil, "", "ssh", "-F", cfg, "-o", "BatchMode\tyes", "web", "exit")
	if strings.Contains(e, "malformed secret key") {
		t.Errorf("BatchMode<TAB>yes made se-env decrypt: %q", e)
	}
}
