package main

// Round 2: the MCP server's new process handling (startPiped, procTree)
// against the real ssh. Only processes these tests start are looked at, by
// pid.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func mcpInit(p *mcpProc) {
	p.send(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`)
	p.recv()
}

func execResult(t *testing.T, r map[string]any) (map[string]any, bool, string) {
	t.Helper()
	res, _ := r["result"].(map[string]any)
	if res == nil {
		t.Fatalf("no result: %v", r)
	}
	sc, _ := res["structuredContent"].(map[string]any)
	text := ""
	if c, _ := res["content"].([]any); len(c) > 0 {
		text, _ = c[0].(map[string]any)["text"].(string)
	}
	return sc, res["isError"] == true, text
}

// childrenOf lists the pids whose parent is pid (a process this test started).
func childrenOf(pid int) []string {
	out, _ := exec.Command("/usr/bin/pgrep", "-P", strconv.Itoa(pid)).Output()
	return strings.Fields(string(out))
}

func openFDs(pid int) int {
	out, _ := exec.Command("/usr/sbin/lsof", "-n", "-P", "-p", strconv.Itoa(pid)).Output()
	return strings.Count(string(out), "\n")
}

// Many calls: no zombie or leftover child of the server, no growing number
// of open descriptors, every answer complete.
func TestTesterMCPManyCallsNoLeaks(t *testing.T) {
	srv := newTestServer(t, "alice")
	srv.pass = "many-pw"
	srv.start()
	// The test server reports each finished command on a channel of 16; past
	// that its sessions never close unless someone reads it.
	go func() {
		for range srv.closed {
		}
	}()
	a, cfg := testerEnv(t, srv)
	p := startMCPProc(t, a, cfg)
	mcpInit(p)
	call := func(id int, cmd string) map[string]any {
		p.send(toolCall(id, "ssh_exec", map[string]any{"host": "web", "command": cmd}))
		sc, isErr, text := execResult(t, p.recv())
		if isErr {
			t.Fatalf("%q: %s %v", cmd, text, sc)
		}
		return sc
	}
	for i := 1; i <= 3; i++ {
		call(i, "echo warm")
	}
	before := openFDs(p.cmd.Process.Pid)
	for i := 10; i < 22; i++ {
		sc := call(i, fmt.Sprintf("big %d", 30000+i))
		if len(sc["stdout"].(string)) != 30000+i || sc["stdout_truncated"] != false || sc["exit_code"].(float64) != 0 {
			t.Fatalf("call %d: %d bytes, %v %v", i, len(sc["stdout"].(string)), sc["stdout_truncated"], sc["exit_code"])
		}
	}
	after := openFDs(p.cmd.Process.Pid)
	if after > before+2 {
		t.Errorf("open descriptors grew from %d to %d over 12 calls", before, after)
	}
	time.Sleep(200 * time.Millisecond)
	if kids := childrenOf(p.cmd.Process.Pid); len(kids) != 0 {
		t.Errorf("children of the MCP server left after the calls (zombies or leftovers): %v", kids)
	}
}

// Exit status: ssh's own 255 (nothing listening) is a result with ssh
// started, not "se-env did not start ssh"; stderr's last line arrives.
func TestTesterMCPExitStatus255(t *testing.T) {
	srv := newTestServer(t, "alice")
	srv.pass = "st-pw"
	srv.start()
	a, cfg := testerEnv(t, srv)
	closed := newTestServer(t, "alice") // its port, then closed
	port := closed.port
	closed.ln.Close()
	if _, e, code := seRun(t, a, nil, "x", "host", "add", "lab", "dead", "--host", "127.0.0.1", "--port", port, "--user", "alice", "--ask-pass"); code != 0 {
		t.Fatal(e)
	}
	p := startMCPProc(t, a, cfg)
	mcpInit(p)
	p.send(toolCall(1, "ssh_exec", map[string]any{"host": "dead", "command": "echo x"}))
	sc, _, text := execResult(t, p.recv())
	if sc == nil || sc["exit_code"].(float64) != 255 || !strings.Contains(sc["stderr"].(string), "onnect") {
		t.Errorf("unreachable host: %v %q", sc, text)
	}
	p.send(toolCall(2, "ssh_exec", map[string]any{"host": "web", "command": "stderr last-line-no-newline"}))
	if sc, _, text := execResult(t, p.recv()); sc == nil || !strings.Contains(sc["stderr"].(string), "last-line-no-newline") {
		t.Errorf("stderr: %v %q", sc, text)
	}
}

// A local process started by ssh (here by a ProxyCommand) that keeps the
// output pipes open does not hang the call; the answer comes after the
// grace period, and the process is ended with the call.
func TestTesterMCPLocalPipeHolder(t *testing.T) {
	srv := newTestServer(t, "alice")
	srv.pass = "hold-pw"
	srv.start()
	a, cfg := testerEnv(t, srv)
	pidFile := filepath.Join(a.home, "holder.pid")
	b, _ := os.ReadFile(cfg)
	proxy := fmt.Sprintf("Host web\n    ProxyCommand /bin/sh -c '/bin/sh -c \"echo \\$\\$ > %s; exec sleep 25\" >&2 & exec /usr/bin/nc 127.0.0.1 %%p'\n", pidFile)
	os.WriteFile(cfg, append([]byte(proxy), b...), 0o600)
	p := startMCPProc(t, a, cfg)
	mcpInit(p)
	start := time.Now()
	p.send(toolCall(1, "ssh_exec", map[string]any{"host": "web", "command": "echo held"}))
	sc, isErr, text := execResult(t, p.recv())
	took := time.Since(start)
	if isErr || sc["stdout"] != "held\n" || sc["exit_code"].(float64) != 0 {
		t.Fatalf("call: %v %q", sc, text)
	}
	if took > 15*time.Second {
		t.Errorf("the call took %v with a local process holding the pipes", took)
	}
	raw, _ := os.ReadFile(pidFile)
	pid, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
	// Updated for the fix: as on Windows (closing the job), what the call
	// left behind in its process group is ended once the call is over.
	if pid <= 1 {
		t.Fatalf("the ProxyCommand did not record its pid: %q", raw)
	}
	deadline := time.Now().Add(5 * time.Second)
	for syscall.Kill(pid, 0) == nil && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if syscall.Kill(pid, 0) == nil {
		t.Errorf("the local process ssh's ProxyCommand left behind still runs after the call (took %v)", took.Round(100*time.Millisecond))
		syscall.Kill(pid, syscall.SIGKILL)
	}
}

// Timeout with a local process holding the pipes: the whole tree goes.
func TestTesterMCPTimeoutKillsLocalTree(t *testing.T) {
	srv := newTestServer(t, "alice")
	srv.pass = "to-pw"
	srv.start()
	a, cfg := testerEnv(t, srv)
	pidFile := filepath.Join(a.home, "holder.pid")
	b, _ := os.ReadFile(cfg)
	proxy := fmt.Sprintf("Host web\n    ProxyCommand /bin/sh -c '/bin/sh -c \"echo \\$\\$ > %s; exec sleep 40\" >&2 & exec /usr/bin/nc 127.0.0.1 %%p'\n", pidFile)
	os.WriteFile(cfg, append([]byte(proxy), b...), 0o600)
	p := startMCPProc(t, a, cfg)
	mcpInit(p)
	p.send(toolCall(1, "ssh_exec", map[string]any{"host": "web", "command": "sleep 30", "timeout_seconds": 3}))
	sc, isErr, _ := execResult(t, p.recv())
	if !isErr || sc["timed_out"] != true {
		t.Errorf("timeout: %v", sc)
	}
	raw, _ := os.ReadFile(pidFile)
	if pid, _ := strconv.Atoi(strings.TrimSpace(string(raw))); pid > 1 {
		time.Sleep(500 * time.Millisecond)
		if syscall.Kill(pid, 0) == nil {
			t.Errorf("a local process of the timed-out call still runs")
			syscall.Kill(pid, syscall.SIGKILL)
		}
	}
	if kids := childrenOf(p.cmd.Process.Pid); len(kids) != 0 {
		t.Errorf("children left: %v", kids)
	}
}

// Batch mode with a key host now uses ssh's BatchMode=yes and no askpass:
// the key works, directly and behind a registered password jump host (the
// hop is not in BatchMode and gets its password), and an unknown host key
// fails at once instead of prompting.
func TestTesterMCPKeyHostBatch(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	kb := newTestServer(t, "bob")
	kb.pubKey = sshPub
	kb.start()
	jump := newTestServer(t, "jumper")
	jump.pass, jump.forward = "jump-pw", true
	jump.start()
	stranger := newTestServer(t, "bob") // key not in known_hosts
	stranger.pubKey = sshPub
	stranger.start()
	a, cfg := sshTestEnv(t, kb, jump)
	block, _ := ssh.MarshalPrivateKey(priv, "")
	keyFile := filepath.Join(a.home, "sshtest", "id_k")
	os.WriteFile(keyFile, pem.EncodeToMemory(block), 0o600)
	for _, args := range [][]string{
		{"", "box", "--host", "127.0.0.1", "--port", kb.port, "--user", "bob", "--key-file", keyFile},
		{"jump-pw", "bastion", "--host", "127.0.0.1", "--port", jump.port, "--user", "jumper", "--ask-pass"},
		{"", "deep", "--host", "127.0.0.1", "--port", kb.port, "--user", "bob", "--key-key", "SSHKEY_BOX", "--jump", "bastion"},
		{"", "strange", "--host", "127.0.0.1", "--port", stranger.port, "--user", "bob", "--key-key", "SSHKEY_BOX"},
	} {
		if _, e, code := seRun(t, a, nil, args[0], append([]string{"host", "add", "lab"}, args[1:]...)...); code != 0 {
			t.Fatalf("host add %v: %s", args[1:], e)
		}
	}
	p := startMCPProc(t, a, cfg)
	mcpInit(p)
	for i, c := range []struct{ host, want string }{{"box", "k1"}, {"deep", "k2"}} {
		p.send(toolCall(i+1, "ssh_exec", map[string]any{"host": c.host, "command": "echo " + c.want}))
		if sc, isErr, text := execResult(t, p.recv()); isErr || sc["stdout"] != c.want+"\n" {
			t.Errorf("%s: %v %q", c.host, sc, text)
		}
	}
	start := time.Now()
	p.send(toolCall(9, "ssh_exec", map[string]any{"host": "strange", "command": "echo no"}))
	sc, _, text := execResult(t, p.recv())
	if sc == nil || sc["exit_code"].(float64) != 255 || !strings.Contains(sc["stderr"].(string), "Host key verification failed") || time.Since(start) > 20*time.Second {
		t.Errorf("unknown host key: %v %q", sc, text)
	}
	if len(srvExecs(stranger)) != 0 {
		t.Error("ran on a host whose key is unknown")
	}
}
