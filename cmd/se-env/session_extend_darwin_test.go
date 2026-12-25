package main

// Tests of `se-env session extend` that need macOS process semantics:
// membership by ancestry (a non-member is any process outside the session's
// tree, an orphan is re-parented to launchd) and process names taken from
// the path a program was started as (kern.procargs2), which a program
// chooses itself through a symlink. See session_extend_test.go for the rest.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
)

// A process outside the session's tree is refused without a dialog.
func TestExtendRefusesNonMember(t *testing.T) {
	a := testApp(t)
	sleeper := exec.Command(os.Args[0])
	sleeper.Env = append(os.Environ(), "SE_ENV_TEST_SLEEP=1")
	if err := sleeper.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { sleeper.Process.Kill(); sleeper.Wait() }()
	p := &proofLog{ok: true}
	ag := extendAgent(t, a, 10*time.Minute, nil, sleeper.Process.Pid, p.prove)
	old := ag.expiry()
	for _, ttl := range []int64{3600, -1, 0, 1 << 40} {
		if rs, err := testClient.ask(ag.path, request{Op: "extend", TTL: ttl}, anyAgent); err != nil || rs.OK || rs.Err != extNotMember || rs.Info != nil {
			t.Errorf("ttl %d from an outsider: %+v %v", ttl, rs, err)
		}
	}
	t.Setenv("SE_ENV_SESSION", ag.id)
	if err := client(a).cmdSession([]string{"extend", "1h"}); err == nil || !strings.Contains(err.Error(), "not inside a session") {
		t.Errorf("client outside: %v", err)
	}
	if p.count() != 0 || !ag.expiry().Equal(old) {
		t.Fatalf("proofs %d, expiry %v (was %v)", p.count(), ag.expiry(), old)
	}
}

// ---- who the dialog names ------------------------------------------------------

// linkTo makes dir/rel a symlink to target (a program started through it is
// named after the link).
func linkTo(t *testing.T, dir, rel, target string) string {
	t.Helper()
	p := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	return p
}

// startGroup starts cmd in its own process group, killed at the end of the test.
func startGroup(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); cmd.Wait() })
}

// waitProof waits until the agent has shown n dialogs.
func waitProof(t *testing.T, p *proofLog, n int) string {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for p.count() < n {
		if time.Now().After(deadline) {
			t.Fatalf("no dialog (%d shown)", p.count())
		}
		time.Sleep(20 * time.Millisecond)
	}
	return p.last()
}

// requester returns the "Requested by" line of an English dialog.
func requester(r string) string {
	for _, l := range strings.Split(r, "\n") {
		if strings.HasPrefix(l, "Requested by: ") {
			return strings.TrimPrefix(l, "Requested by: ")
		}
	}
	return ""
}

// seClientUnder runs `se-env session extend 1h` (the test binary acting as
// se-env) as a child of the program at prog (started as `prog -c script`).
func seClientUnder(t *testing.T, a *app, ag *agent, prog string, extra ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(prog, "-c", `"$SE_ENV_BIN" session extend 1h; true`)
	cmd.Env = append(os.Environ(), "SE_ENV_TEST_HOME="+a.home, "SE_ENV_BIN="+os.Args[0],
		"SE_ENV_SESSION="+ag.id, "SE_ENV_LANG=en")
	cmd.Env = append(cmd.Env, extra...)
	startGroup(t, cmd)
	return cmd
}

// The requester chain is made of names the processes chose themselves. What
// the session's agent knows on its own (the session's command and PID, the
// expiry) is what the user can rely on; this test documents that a member
// can make the chain claim any application.
func TestNoteExtendChainNamesAreClaims(t *testing.T) {
	if _, err := os.Stat("/bin/bash"); err != nil {
		t.Skip("no /bin/bash")
	}
	a := testApp(t)
	p := &proofLog{ok: false}
	ag := extendAgent(t, a, 10*time.Minute, nil, os.Getpid(), p.prove)
	dir := t.TempDir()
	term := linkTo(t, dir, "Terminal.app/Contents/MacOS/Terminal", "/bin/bash")
	seClientUnder(t, a, ag, term)
	r := waitProof(t, p, 1)
	if !strings.HasSuffix(requester(r), " › Terminal › "+filepath.Base(os.Args[0])) { // the test binary acts as se-env
		t.Errorf("requester: %q", requester(r))
	}
	if !strings.Contains(r, "\nTarget: the session of test (PID "+strconv.Itoa(os.Getpid())+")\n") {
		t.Errorf("the session is not named from the agent's own data:\n%s", r)
	}
}

// DEFECT: the dialog always names the requester "se-env", whatever process
// wrote the request to the socket. peerChain (reason.go) names the peer's
// parents and then appends the literal "se-env" (callerChain), so a request
// written by nc, python or anything else is shown as coming from se-env.
// The dialog should name the process that asked.
func TestDefectExtendDialogCallsAnyClientSeEnv(t *testing.T) {
	if _, err := os.Stat("/usr/bin/nc"); err != nil {
		t.Skip("no /usr/bin/nc")
	}
	a := testApp(t)
	p := &proofLog{ok: false}
	ag := extendAgent(t, a, 10*time.Minute, nil, os.Getpid(), p.prove)
	cmd := exec.Command("/bin/sh", "-c", `(printf '%s\n' '{"op":"extend","ttl":86400}'; sleep 3) | /usr/bin/nc -U "$SOCK"; true`)
	cmd.Env = append(os.Environ(), "SOCK="+ag.path)
	startGroup(t, cmd)
	r := waitProof(t, p, 1)
	if got := requester(r); !strings.HasSuffix(got, " › nc") {
		t.Errorf("a request written by nc is shown as %q (want the chain to end with nc)", got)
	}
}

// DEFECT: process names in the requester chain keep characters that render
// as blank space (Hangul filler U+3164, Braille blank U+2800, ...). A member
// started through a symlink named "zsh" + fillers + "Target: ..." can pad
// its name so that the dialog wraps and shows text of its choosing as if it
// were a line of the dialog. sshCommandText already drops such characters
// (blankRune); the names in callerChain go only through printable().
func TestDefectExtendChainBlankFillers(t *testing.T) {
	if _, err := os.Stat("/bin/bash"); err != nil {
		t.Skip("no /bin/bash")
	}
	a := testApp(t)
	p := &proofLog{ok: false}
	ag := extendAgent(t, a, 10*time.Minute, nil, os.Getpid(), p.prove)
	dir := t.TempDir()
	name := "zsh" + strings.Repeat("\u3164", 24) + "Target:" + strings.Repeat("\u2800", 4) + "x"
	prog := linkTo(t, dir, name, "/bin/bash")
	seClientUnder(t, a, ag, prog)
	got := requester(waitProof(t, p, 1))
	for _, r := range got {
		if blankRune(r) {
			t.Fatalf("a blank-looking character U+%04X reached the dialog: %q", r, got)
		}
	}
}

// A hostile member builds a deep chain of long names in 4-byte characters.
// The dialog stays within maxReason and still shows the expiry change, the
// scope and the closing warning, in Japanese (the longest texts). The real
// ancestors are pushed out of view ("…" says so).
func TestExtendHostileChainKeepsExpiryVisible(t *testing.T) {
	if _, err := os.Stat("/bin/bash"); err != nil {
		t.Skip("no /bin/bash")
	}
	base := testApp(t)
	t.Setenv("SE_ENV_LANG", "ja")
	a := appAt(base.home)
	p := &proofLog{ok: false}
	ag := extendAgent(t, a, 10*time.Minute, []string{"work", "prod"}, os.Getpid(), p.prove)
	dir := t.TempDir()
	long := linkTo(t, dir, strings.Repeat("\U0001D400", 40), "/bin/bash")
	script := `if [ "$D" -gt 0 ]; then D=$((D-1)) "$L" -c "$S"; true; else "$SE_ENV_BIN" session extend 1h; true; fi`
	cmd := exec.Command(long, "-c", script)
	cmd.Env = append(os.Environ(), "SE_ENV_TEST_HOME="+a.home, "SE_ENV_BIN="+os.Args[0],
		"SE_ENV_SESSION="+ag.id, "SE_ENV_LANG=ja", "D=10", "L="+long, "S="+script)
	startGroup(t, cmd)
	r := waitProof(t, p, 1)
	from := ag.expiry()
	to := from.Add(time.Hour)
	now := time.Now()
	if len(r) > maxReason || !utf8.ValidString(r) {
		t.Fatalf("dialog: %d bytes, valid %v", len(r), utf8.ValidString(r))
	}
	for _, s := range []string{
		"\n要求元: …",
		"\n操作: 期限を " + whenText(from, now) + " から " + whenText(to, now) + " に延ばす（se-env session extend）\n",
		"\n許可後: " + whenText(to, now) + " まで、",
		"対象: プロファイル work, prod。",
		"\n\n実行するには認証してください",
	} {
		if !strings.Contains(r, s) {
			t.Errorf("dialog lacks %q:\n%s", s, r)
		}
	}
	// The asking process (the test binary acting as se-env) ends the chain; the
	// test process above it must not be shown.
	if self := filepath.Base(os.Args[0]); strings.Contains(strings.Replace(r, " › "+self+"\n", "\n", 1), self) {
		t.Errorf("expected the real ancestors to be pushed out of view, found %q:\n%s", self, r)
	}
}

// DEFECT (minor): membership is decided once, when the connection is
// accepted. A member that connects and then leaves the session's tree (its
// parents exit, it is re-parented to launchd, which by design "no longer
// counts") can still ask for an extension on that connection: the dialog is
// shown, naming the requester "?". For extend the agent should check again
// and refuse a process that is no longer a member.
func TestDefectExtendFromOrphanedConnection(t *testing.T) {
	if _, err := os.Stat("/usr/bin/nc"); err != nil {
		t.Skip("no /usr/bin/nc")
	}
	a := testApp(t)
	p := &proofLog{ok: false}
	ag := extendAgent(t, a, 10*time.Minute, nil, os.Getpid(), p.prove)
	out := filepath.Join(t.TempDir(), "out")
	// nc connects at once (a member: under this test process), the subshell
	// exits after 1 s (nc is orphaned), and the request is sent after 2 s.
	cmd := exec.Command("/bin/sh", "-c",
		`( (sleep 2; printf '%s\n' '{"op":"extend","ttl":3600}'; sleep 3) | /usr/bin/nc -U "$SOCK" >"$OUT" & sleep 1 ); exit 0`)
	cmd.Env = append(os.Environ(), "SOCK="+ag.path, "OUT="+out)
	startGroup(t, cmd)
	deadline := time.Now().Add(15 * time.Second)
	var got []byte
	for len(got) == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		got, _ = os.ReadFile(out)
	}
	if len(got) == 0 {
		t.Fatal("no answer")
	}
	if p.count() != 0 || !strings.Contains(string(got), `"err":"not_member"`) {
		t.Errorf("an orphaned process got a dialog (requester %q) and answer %s", requester(p.last()), got)
	}
}
