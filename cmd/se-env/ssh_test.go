package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// ---- host definitions ------------------------------------------------------------

func TestParseHostDef(t *testing.T) {
	d, err := parseHostDef("noc", "SSHHOST_CORE_RT01",
		"alias=core-rt01 host=10.0.0.1 user=@ADMIN_ID port=22 pass=@ROUTER_PASS key=@MY_KEY jump=bastion tags=noc,router")
	if err != nil {
		t.Fatal(err)
	}
	want := &hostDef{Profile: "noc", Key: "SSHHOST_CORE_RT01", Alias: "core-rt01", Host: "10.0.0.1", User: "@ADMIN_ID",
		Port: "22", Jump: "bastion", Pass: "ROUTER_PASS", SSHKey: "MY_KEY", Tags: []string{"noc", "router"}}
	if !reflect.DeepEqual(d, want) {
		t.Fatalf("got %+v", d)
	}
	if d.String() != "alias=core-rt01 host=10.0.0.1 user=@ADMIN_ID port=22 jump=bastion pass=@ROUTER_PASS key=@MY_KEY tags=noc,router" {
		t.Errorf("String: %q", d.String())
	}
	if again, err := parseHostDef("noc", d.Key, d.String()); err != nil || !reflect.DeepEqual(again, d) {
		t.Errorf("round trip: %+v %v", again, err)
	}
	if !reflect.DeepEqual(d.refs(), []string{"ADMIN_ID", "ROUTER_PASS", "MY_KEY"}) {
		t.Errorf("refs: %v", d.refs())
	}
	for _, ok := range []string{
		"alias=a host=h",
		"alias=web.prod_1 host=2001:db8::1 port=@PORT",
		"alias=x host=@IP user=root jump=u@j1:2222,j2,[2001:db8::2]:22",
	} {
		if _, err := parseHostDef("p", "SSHHOST_X", ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"host=h",                        // no alias
		"alias=a",                       // no host
		"alias=a host=h host=h",         // twice
		"alias=-oProxyCommand=x host=h", // an option as alias
		"alias=a* host=h",               // a pattern
		"alias=a host=-oProxyCommand=x", // an option as host
		"alias=a host=h%h",              // ssh token
		"alias=a host=h user=a'b",       // quote
		"alias=a host=h port=0",         // out of range
		"alias=a host=h port=65536",     // out of range
		"alias=a host=h port=22x",       // not a number
		"alias=a host=h pass=literal",   // a password must be a reference
		"alias=a host=h key=@PATH",      // refused key name
		"alias=a host=h pass=@bad-name", // not a key name
		"alias=a host=h jump=a,,b",      // empty hop
		"alias=a host=h jump=-J",        // an option
		"alias=a host=h tags=a;b",       // bad tag
		"alias=a host=h color=red",      // unknown field
		"alias=a host=h junk",           // not name=value
		"alias=a host=h#x",              // comment char
		"alias=a host=@",                // empty reference
	} {
		if _, err := parseHostDef("p", "SSHHOST_X", bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if hostID("core-rt01.example") != "CORE_RT01_EXAMPLE" || hostID("a") != "A" {
		t.Error("hostID")
	}
}

func TestResolveHostChecksReferencedValues(t *testing.T) {
	a := testApp(t)
	d, _ := parseHostDef("p", "SSHHOST_A", "alias=a host=@IP user=@U port=@P pass=@PW")
	kv := map[string]string{"IP": "10.1.1.1", "U": "bob", "P": "2222", "PW": "pw"}
	pub := map[string]bool{"IP": true}
	h, err := a.resolveHost(d, kv, pub)
	if err != nil || h.Host != "10.1.1.1" || h.User != "bob" || h.Port != "2222" || string(h.Pass) != "pw" {
		t.Fatalf("%+v %v", h, err)
	}
	for k, v := range map[string]string{"IP": "evil -oProxyCommand=x", "U": "a b", "P": "22;", "IP ": ""} {
		kv2 := map[string]string{"IP": "10.1.1.1", "U": "bob", "P": "2222", "PW": "pw"}
		if v == "" {
			delete(kv2, "IP")
		} else {
			kv2[k] = v
		}
		if _, err := a.resolveHost(d, kv2, pub); err == nil {
			t.Errorf("accepted %s=%q", k, v)
		}
	}
	// A password must come from a secret key.
	if _, err := a.resolveHost(d, kv, map[string]bool{"PW": true}); err == nil {
		t.Error("a public password was used")
	}
}

// ---- ssh's command line ------------------------------------------------------------

func TestParseSSHArgs(t *testing.T) {
	cases := []struct {
		args []string
		dest string
		opts []string
		cmd  []string
		bad  bool
	}{
		{[]string{"host"}, "host", nil, []string{}, false},
		{[]string{"-F", "cfg", "host"}, "host", []string{"-F", "cfg"}, []string{}, false},
		{[]string{"-Fcfg", "-t", "host", "ls", "-l"}, "host", []string{"-Fcfg", "-t"}, []string{"ls", "-l"}, false},
		{[]string{"host", "-l", "bob", "-p", "2", "uptime"}, "host", []string{"-l", "bob", "-p", "2"}, []string{"uptime"}, false},
		{[]string{"-qtL", "8080:localhost:80", "host"}, "host", []string{"-qtL", "8080:localhost:80"}, []string{}, false},
		{[]string{"--", "host", "-oProxyCommand=x"}, "host", nil, []string{"-oProxyCommand=x"}, false},
		{[]string{"host", "--", "-x"}, "host", nil, []string{"-x"}, false},
		{[]string{"-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "host", "exit"}, "host",
			[]string{"-o", "BatchMode=yes", "-o", "ConnectTimeout=5"}, []string{"exit"}, false},
		{[]string{"-Z", "host"}, "host", []string{"-Z"}, []string{}, true},
		{[]string{"-o"}, "", []string{"-o"}, []string{}, true},
	}
	for _, c := range cases {
		got := parseSSHArgs(c.args)
		if got.dest != c.dest || !reflect.DeepEqual(got.opts, c.opts) || !reflect.DeepEqual(got.cmd, c.cmd) || got.bad != c.bad {
			t.Errorf("%q: dest=%q opts=%q cmd=%q bad=%v", c.args, got.dest, got.opts, got.cmd, got.bad)
		}
	}
	c := parseSSHArgs([]string{"-o", "batchmode yes", "-l", "u", "-oUser=v", "x@h"})
	if !c.batchMode() || !reflect.DeepEqual(c.users("x"), []string{"x", "u", "v"}) {
		t.Errorf("batchMode/users: %v %v", c.batchMode(), c.users("x"))
	}
	for args, want := range map[string]string{
		"-p 2 h": "-p", "-J j h": "-J", "-o HostName=x h": "-o HostName", "-oProxyCommand=nc h": "-o ProxyCommand",
		"-o port=1 h": "-o Port", "-t h": "",
	} {
		c := parseSSHArgs(strings.Fields(args))
		if got := c.conflict(""); got != want {
			t.Errorf("conflict(%q) = %q, want %q", args, got, want)
		}
	}
	for d, want := range map[string][3]string{
		"h": {"", "h", ""}, "u@h": {"u", "h", ""}, "a@b@h": {"a@b", "h", ""},
		"ssh://u@h:2222": {"u", "h", "2222"}, "ssh://h": {"", "h", ""},
	} {
		u, h, p := splitDest(d)
		if [3]string{u, h, p} != want {
			t.Errorf("splitDest(%q) = %q %q %q", d, u, h, p)
		}
	}
}

// The authenticated values come first and the alias only after "--".
func TestSSHArgv(t *testing.T) {
	keep := testSSHArgs
	testSSHArgs = nil
	defer func() { testSSHArgs = keep }()
	h := &hostTarget{Alias: "rt1", Host: "10.0.0.1", User: "bob", Port: "2222", Jump: "bastion"}
	c := parseSSHArgs([]string{"-t", "-o", "HostKeyAlias=x", "rt1", "uptime", "-a"})
	got := sshArgv(c, h, sshMode{}, true, true)
	want := []string{"-o", "HostName=10.0.0.1", "-o", "User=bob", "-o", "Port=2222", "-o", "ProxyJump=bastion",
		"-o", "NumberOfPasswordPrompts=1", "-o", "IdentityAgent=$" + agentEnv, "-o", "IdentitiesOnly=no",
		"-t", "-o", "HostKeyAlias=x", "--", "rt1", "uptime", "-a"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("argv:\n%q\n%q", got, want)
	}
	got = sshArgv(parseSSHArgs([]string{"--", "rt1", "ls"}), &hostTarget{Alias: "rt1", Host: "h"}, sshMode{batch: true}, false, false)
	if strings.Join(got, " ") != "-o HostName=h -o Port=22 -o BatchMode=yes -T -o ForwardAgent=no -o ForwardX11=no -o ConnectTimeout=15 -o PermitLocalCommand=no -o ClearAllForwardings=yes -- rt1 ls" {
		t.Errorf("batch argv: %q", got)
	}
}

func TestPasswordPrompts(t *testing.T) {
	for _, p := range []string{"bob@10.0.0.1's password: ", "Password: ", "password:", "(bob@host) Password: ", "(bob@[::1]:22) Password:"} {
		if !isPasswordPrompt(p) {
			t.Errorf("refused %q", p)
		}
	}
	for _, p := range []string{
		"Enter passphrase for key '/home/u/.ssh/id_ed25519': ", "New password: ", "Retype new password: ",
		"(bob@host) Verification code: ", "Enter PIN for ECDSA-SK key: ", "One-time password (OTP): ",
		"Password again: ", "(current) UNIX password: ", "Current password: ",
		"The authenticity of host 'h (1.2.3.4)' can't be established.\nAre you sure you want to continue connecting (yes/no/[fingerprint])? ",
		"Are you sure (yes/no)? password: ", "Token code password: ", "", "Pass: ", "bob's password: extra",
	} {
		if isPasswordPrompt(p) {
			t.Errorf("accepted %q", p)
		}
	}
}

// ---- the broker's rules --------------------------------------------------------------

// The broker answers by the asking process's parent. Here this test process
// asks, so "the ssh" is set to this process's parent (or not).
func TestBrokerAnswer(t *testing.T) {
	_, parentStart, err := procInfo(os.Getppid())
	if err != nil {
		t.Skip("cannot read the parent process")
	}
	newB := func(sshPid int) *broker {
		b := &broker{pass: []byte("pw"), ready: make(chan struct{})}
		b.sshPid, b.sshStart = sshPid, parentStart
		return b
	}
	now := time.Now()
	pw := askpassRequest{Prompt: "bob@h's password: "}
	b := newB(os.Getppid())
	if got := b.answer(os.Getpid(), now, askpassRequest{Prompt: "Enter passphrase for key 'x': "}); got != nil {
		t.Error("answered a passphrase prompt")
	}
	if got := b.answer(os.Getpid(), now, askpassRequest{Prompt: "bob@h's password: ", Hint: "confirm", Hinted: true}); got != nil {
		t.Error("answered a prompt with SSH_ASKPASS_PROMPT set")
	}
	if got := b.answer(os.Getpid(), now, pw); string(got) != "pw" {
		t.Fatalf("first password prompt: %q", got)
	}
	if got := b.answer(os.Getpid(), now, pw); got != nil {
		t.Error("answered a second time")
	}
	if got := newB(os.Getpid()).answer(os.Getpid(), now, pw); got != nil {
		t.Error("answered an askpass whose parent is not the ssh")
	}
	if got := newB(os.Getppid()).answer(os.Getpid(), now.Add(-time.Hour), pw); got != nil {
		t.Error("answered a process that started after the connection (reused pid)")
	}
	b = newB(os.Getppid())
	b.drop()
	if got := b.answer(os.Getpid(), now, pw); got != nil {
		t.Error("answered after the password was dropped")
	}
}

// ---- the generated ssh config --------------------------------------------------------

func TestFragment(t *testing.T) {
	a := testApp(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(a.saveProfile("noc", map[string]string{
		"SSHHOST_RT1":  "alias=rt1 host=10.0.0.1 user=@NOC_USER port=2222 pass=@NOC_PASS tags=router",
		"SSHHOST_RT2":  "alias=rt2 host=@SECRET_IP user=admin jump=rt1",
		"SSHHOST_BAD":  "alias=bad host=-oProxyCommand=x",
		"NOC_USER":     "netops",
		"NOC_PASS":     "pw",
		"SECRET_IP":    "10.9.9.9",
		"SSHHOST_DUP1": "alias=dup host=1.1.1.1",
	}, map[string]bool{"SSHHOST_RT1": true, "SSHHOST_RT2": true, "SSHHOST_BAD": true, "NOC_USER": true, "SSHHOST_DUP1": true}))
	must(a.saveProfile("web", map[string]string{"SSHHOST_DUP": "alias=dup host=2.2.2.2"}, map[string]bool{"SSHHOST_DUP": true}))
	must(a.hostSync())
	b, err := os.ReadFile(a.sshFragment())
	must(err)
	got := string(b)
	for _, want := range []string{
		"# Tags: se-env, noc, router\nHost rt1\n    HostName 10.0.0.1\n    User netops\n    Port 2222\n",
		"# Tags: se-env, noc\nHost rt2\n    User admin\n    ProxyJump rt1\n",
		"# dup: defined in more than one profile, left out",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	for _, bad := range []string{"10.9.9.9", "pw\n", "ProxyCommand", "Host dup", "Host bad"} {
		if strings.Contains(got, bad) {
			t.Errorf("%q in:\n%s", bad, got)
		}
	}
	if fi, _ := os.Stat(a.sshFragment()); fi == nil || (isUnix() && fi.Mode().Perm() != 0o600) {
		t.Errorf("fragment mode: %v", fi)
	}
}

func isUnix() bool { return os.PathSeparator == '/' }

// Settings sshm's config gives a registered host that se-env ssh replaces
// with the definition's are reported, so an edit in sshm is not silently lost.
func TestSSHMConfigOverrides(t *testing.T) {
	a := testApp(t)
	if err := a.saveProfile("noc", map[string]string{
		"SSHHOST_RT1": "alias=rt1 host=rt1.example.net user=@NOC_USER pass=@NOC_PASS",
		"SSHHOST_RT2": "alias=rt2 host=@SECRET_IP user=admin port=2222 jump=rt1",
		"NOC_USER":    "netops",
		"NOC_PASS":    "pw",
		"SECRET_IP":   "10.9.9.9",
	}, map[string]bool{"SSHHOST_RT1": true, "SSHHOST_RT2": true, "NOC_USER": true}); err != nil {
		t.Fatal(err)
	}
	cfg := `Include ~/.local/share/se-env/ssh/config
Host rt1
    HostName RT1.example.net
    User otherops
    User ignored-second
    Port 2200
    ProxyJump bastion

Host rt2 other
    HostName 10.0.0.2
    User admin
    Port 2222
    ProxyJump rt9

Host *
    User everyone

Match host rt1
    User from-match

Host unregistered
    User someone
`
	var got []string
	for _, o := range a.knownHosts().overridden([]byte(cfg)) {
		got = append(got, o.Alias+" "+o.Field+" "+o.Value+" -> "+o.Real+" ("+o.Profile+")")
	}
	want := []string{
		"rt1 User otherops -> netops (noc)", // the first value counts, as in ssh
		"rt1 Port 2200 -> 22 (noc)",         // no port in the definition: se-env ssh passes 22
		"rt2 ProxyJump rt9 -> rt1 (noc)",
	}
	// Not reported: HostName differing only in case, rt1's ProxyJump (the
	// definition has none, so ssh's config decides), rt2's secret HostName,
	// values equal to the definition, Host * and Match blocks, other hosts.
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestSSHMConfigPath(t *testing.T) {
	home, _ := os.UserHomeDir()
	def, _ := userSSHConfig()
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, def},
		{[]string{"-c", "/x/conf"}, "/x/conf"},
		{[]string{"-c/x/conf"}, "/x/conf"},
		{[]string{"-c=/x/conf"}, "/x/conf"},
		{[]string{"--config", "~/conf"}, filepath.Join(home, "conf")},
		{[]string{"--config=/x/conf", "rt1"}, "/x/conf"},
		{[]string{"rt1", "-s"}, def},
		{[]string{"--", "-c", "/x/conf"}, def},
		{[]string{"-c"}, def},
	} {
		if got, _ := sshmConfig(c.args); got != c.want {
			t.Errorf("%q: %q, want %q", c.args, got, c.want)
		}
	}
}

// ---- host commands -----------------------------------------------------------------

func TestHostCLI(t *testing.T) {
	a := testApp(t)
	cfg := filepath.Join(a.home, "user-ssh", "config")
	env := []string{"SE_ENV_TEST_SSH_CONFIG=" + cfg}
	run := func(stdin string, args ...string) (string, string, int) {
		t.Helper()
		return se(t, a, env, stdin, args...)
	}
	run("shared-pass", "set", "noc", "NOC_PASS")
	run("", "set", "--public", "noc", "NOC_USER", "netops")
	if _, e, code := run("", "host", "add", "noc", "rt1", "--host", "10.0.0.1", "--user", "@NOC_USER", "--pass-key", "NOC_PASS", "--tags", "router,core"); code != 0 {
		t.Fatalf("host add: %s", e)
	}
	if _, e, code := run("own-pass", "host", "add", "noc", "rt2", "--host", "10.0.0.2", "--user", "admin", "--ask-pass", "--jump", "rt1"); code != 0 {
		t.Fatalf("host add --ask-pass: %s", e)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"host", "add", "noc", "rt3", "--host", "h", "--pass-key", "MISSING"}, "MISSING"},
		{[]string{"host", "add", "noc", "rt3", "--host", "h", "--pass-key", "NOC_USER"}, "public"},
		{[]string{"host", "add", "noc", "rt3", "--host", "-oProxyCommand=x"}, "invalid"},
		{[]string{"host", "add", "noc", "-oProxyCommand=x", "--host", "h"}, "usage"},
		{[]string{"host", "add", "noc", "rt3"}, "usage"},
		{[]string{"host", "add", "other", "rt1", "--host", "h"}, "already defined"},
		{[]string{"host", "add", "noc", "rt3", "--host", "h", "--ask-pass", "--pass-key", "NOC_PASS"}, "usage"},
	} {
		if _, e, code := run("x", c.args...); code == 0 || !strings.Contains(e, c.want) {
			t.Errorf("%v: %d %q", c.args, code, e)
		}
	}
	out, _, _ := run("", "ls", "noc")
	if out != "NOC_PASS\nNOC_USER=netops\nSSHHOST_RT1=alias=rt1 host=10.0.0.1 user=@NOC_USER pass=@NOC_PASS tags=router,core\n"+
		"SSHHOST_RT2=alias=rt2 host=10.0.0.2 user=admin jump=rt1 pass=@SSHPASS_RT2\nSSHPASS_RT2\n" {
		t.Fatalf("ls: %q", out)
	}
	if v, _, _ := run("", "get", "noc", "SSHPASS_RT2"); v != "own-pass\n" {
		t.Fatalf("stored password: %q", v)
	}
	out, _, _ = run("", "host", "ls")
	if !strings.Contains(out, "rt1") || !strings.Contains(out, "netops") || !strings.Contains(out, "router,core") ||
		strings.Contains(out, "pass") && strings.Contains(out, "shared-pass") {
		t.Errorf("host ls: %q", out)
	}
	var views []hostView
	out, _, _ = run("", "host", "ls", "--json")
	if err := json.Unmarshal([]byte(out), &views); err != nil || len(views) != 2 || *views[0].User != "netops" ||
		!reflect.DeepEqual(views[1].Auth, []string{"password"}) {
		t.Fatalf("host ls --json: %v %q", err, out)
	}
	// A user kept in a secret key is shown as hidden, never its value.
	run("secret-user", "set", "noc", "HIDDEN_USER")
	run("", "host", "add", "noc", "rt4", "--host", "10.0.0.4", "--user", "@HIDDEN_USER")
	out, _, _ = run("", "host", "ls", "--json")
	if strings.Contains(out, "secret-user") || !strings.Contains(out, `"hidden": [`) {
		t.Errorf("hidden user: %q", out)
	}
	if out, _, _ := run("", "__complete", "hosts", "noc"); !strings.Contains(out, "rt1:noc 10.0.0.1\n") || !strings.Contains(out, "rt4:noc 10.0.0.4") {
		t.Errorf("__complete hosts: %q", out)
	}
	if out, _, _ := run("", "__complete", "hosts", ""); !strings.Contains(out, "rt1:noc") {
		t.Errorf("__complete hosts '': %q", out)
	}
	// Re-adding updates in place.
	if _, e, code := run("", "host", "add", "noc", "rt1", "--host", "10.0.0.11", "--pass-key", "NOC_PASS"); code != 0 || !strings.Contains(e, "updated") {
		t.Fatalf("update: %d %s", code, e)
	}
	frag, _ := os.ReadFile(a.sshFragment())
	if !strings.Contains(string(frag), "HostName 10.0.0.11") {
		t.Errorf("fragment not rewritten: %s", frag)
	}
	// host rm removes the host's own keys, never shared ones.
	if _, e, code := run("", "host", "rm", "noc", "rt2"); code != 0 {
		t.Fatalf("host rm: %s", e)
	}
	if _, e, code := run("", "host", "rm", "noc", "rt1"); code != 0 {
		t.Fatalf("host rm: %s", e)
	}
	if out, _, _ := run("", "ls", "noc"); out != "HIDDEN_USER\nNOC_PASS\nNOC_USER=netops\nSSHHOST_RT4=alias=rt4 host=10.0.0.4 user=@HIDDEN_USER\n" {
		t.Fatalf("after host rm: %q", out)
	}
	breakMainKey(a) // host rm must use the key itself
	if _, _, code := run("", "host", "rm", "noc", "rt4"); code == 0 {
		t.Error("host rm worked without the main key")
	}
}

// withSelf makes <home>/bin/se-env the test binary, so the helpers that
// `host setup` creates (and the MCP server's children) run it.
func withSelf(t *testing.T, a *app) *app {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if os.Symlink(exe, a.self) != nil && os.Link(exe, a.self) != nil {
		t.Skip("cannot link the test binary")
	}
	return a
}

func TestHostSetupInclude(t *testing.T) {
	a := withSelf(t, testApp(t))
	cfg := filepath.Join(a.home, "dotssh", "config")
	os.MkdirAll(filepath.Dir(cfg), 0o700)
	os.WriteFile(cfg, []byte("Host old\n    HostName 1.2.3.4\n"), 0o600)
	env := []string{"SE_ENV_TEST_SSH_CONFIG=" + cfg}
	if _, e, code := se(t, a, env, "", "host", "setup", "--no-include"); code != 0 || !strings.Contains(e, "not changed") {
		t.Fatalf("setup --no-include: %d %s", code, e)
	}
	if b, _ := os.ReadFile(cfg); string(b) != "Host old\n    HostName 1.2.3.4\n" {
		t.Fatalf("--no-include changed the config: %q", b)
	}
	if _, e, code := se(t, a, env, "", "host", "setup", "--include"); code != 0 {
		t.Fatalf("setup: %s", e)
	}
	b, _ := os.ReadFile(cfg)
	if !strings.HasPrefix(string(b), "# Added by se-env") || !strings.Contains(string(b), "Include ") ||
		!strings.HasSuffix(string(b), "Host old\n    HostName 1.2.3.4\n") || !a.hasInclude(b) {
		t.Fatalf("config: %q", b)
	}
	if bak, _ := os.ReadFile(cfg + ".se-env.bak"); string(bak) != "Host old\n    HostName 1.2.3.4\n" {
		t.Errorf("backup: %q", bak)
	}
	if _, e, _ := se(t, a, env, "", "host", "setup"); !strings.Contains(e, "already includes") {
		t.Errorf("second setup: %s", e)
	}
	if b2, _ := os.ReadFile(cfg); string(b2) != string(b) {
		t.Error("second setup changed the config")
	}
	for _, p := range []string{a.askpassPath(), a.shimPath(), a.sshFragment()} {
		if !exists(p) {
			t.Errorf("missing %s", p)
		}
	}
	if !a.hasInclude([]byte("Include "+a.sshFragment()+"\n")) || a.hasInclude([]byte("# Include "+a.sshFragment())) {
		t.Error("hasInclude")
	}
	// ssh's parser takes a backslash as an escape: the line never has one.
	if line := a.includeLine(); strings.Contains(line, `\`) || !a.hasInclude([]byte(line)) {
		t.Errorf("include line %q", line)
	}
}

func TestDispatchArgs(t *testing.T) {
	for argv0, want := range map[string][]string{
		"/x/bin/se-env":               {"a"},
		"/x/bin/se-env-askpass":       {"__askpass", "a"},
		`C:\x\bin\se-env-askpass.exe`: {"__askpass", "a"},
		"ssh":                         {"ssh", "a"},
		"/x/shim/ssh":                 {"ssh", "a"},
	} {
		if got := dispatchArgs(argv0, []string{"a"}); !reflect.DeepEqual(got, want) && !(strings.Contains(argv0, `\`) && isUnix()) {
			t.Errorf("%s: %q", argv0, got)
		}
	}
}

// ---- MCP (protocol only; ssh_exec is tested end to end) ----------------------------------

type mcpClient struct {
	t   *testing.T
	in  *io.PipeWriter
	out *bufio.Scanner
}

func startMCP(t *testing.T, a *app, only map[string]bool) *mcpClient {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	s := newMCPServer(a, only, outW)
	go func() { s.serve(inR); outW.Close() }()
	t.Cleanup(func() { inW.Close() })
	sc := bufio.NewScanner(outR)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	return &mcpClient{t: t, in: inW, out: sc}
}

func (c *mcpClient) send(msg string) { c.in.Write([]byte(msg + "\n")) }

func (c *mcpClient) recv() map[string]any {
	c.t.Helper()
	if !c.out.Scan() {
		c.t.Fatal("no answer from the MCP server")
	}
	var m map[string]any
	if err := json.Unmarshal(c.out.Bytes(), &m); err != nil {
		c.t.Fatalf("not JSON: %q", c.out.Text())
	}
	return m
}

func (c *mcpClient) call(msg string) map[string]any {
	c.t.Helper()
	c.send(msg)
	return c.recv()
}

func structured(t *testing.T, m map[string]any) map[string]any {
	t.Helper()
	res, _ := m["result"].(map[string]any)
	sc, _ := res["structuredContent"].(map[string]any)
	if sc == nil {
		t.Fatalf("no structured content: %v", m)
	}
	return sc
}

func TestMCPProtocol(t *testing.T) {
	a := testApp(t)
	a.saveProfile("noc", map[string]string{"SSHHOST_RT1": "alias=rt1 host=127.0.0.1 port=1 user=@U tags=router", "U": "secret-user",
		"PW": "pw", "SSHHOST_RT2": "alias=rt2 host=10.0.0.2 pass=@PW"}, map[string]bool{"SSHHOST_RT1": true, "SSHHOST_RT2": true})
	a.saveProfile("web", map[string]string{"SSHHOST_W": "alias=w1 host=10.1.0.1"}, map[string]bool{"SSHHOST_W": true})
	c := startMCP(t, a, map[string]bool{"noc": true})

	r := c.call(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`)
	res := r["result"].(map[string]any)
	if res["protocolVersion"] != "2025-06-18" || res["instructions"] == nil || res["capabilities"].(map[string]any)["tools"] == nil {
		t.Fatalf("initialize: %v", r)
	}
	r = c.call(`{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"1999-01-01","capabilities":{}}}`)
	if r["result"].(map[string]any)["protocolVersion"] != mcpLegacyVersions[0] {
		t.Errorf("unknown version: %v", r)
	}
	c.send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	r = c.call(`{"jsonrpc":"2.0","id":"p","method":"ping"}`)
	if r["id"] != "p" || r["result"] == nil {
		t.Errorf("ping: %v", r)
	}
	r = c.call(`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
	tools := r["result"].(map[string]any)["tools"].([]any)
	var names []string
	for _, x := range tools {
		names = append(names, x.(map[string]any)["name"].(string))
	}
	if !reflect.DeepEqual(names, []string{"ssh_list_hosts", "ssh_host_info", "ssh_exec", "ssh_ping"}) {
		t.Errorf("tools: %v", names)
	}
	if _, ok := r["result"].(map[string]any)["resultType"]; ok {
		t.Error("resultType in a legacy answer")
	}

	sc := structured(t, c.call(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ssh_list_hosts","arguments":{}}}`))
	hosts := sc["hosts"].([]any)
	if len(hosts) != 2 || hosts[0].(map[string]any)["alias"] != "rt1" { // w1 is outside --only
		t.Fatalf("list: %v", sc)
	}
	b, _ := json.Marshal(sc)
	if strings.Contains(string(b), "secret-user") || strings.Contains(string(b), `"pw"`) {
		t.Fatalf("a secret in the list: %s", b)
	}
	sc = structured(t, c.call(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ssh_list_hosts","arguments":{"tag":"router"}}}`))
	if sc["count"].(float64) != 1 {
		t.Errorf("tag filter: %v", sc)
	}
	sc = structured(t, c.call(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"ssh_host_info","arguments":{"host":"rt1"}}}`))
	tgt := sc["result"].(map[string]any)["target"].(map[string]any)
	if sc["ok"] != true || sc["schema"] != "se-env.ssh.info.v1" || tgt["hostname"] != "127.0.0.1" || tgt["user"] != nil || tgt["port"].(float64) != 1 {
		t.Errorf("info: %v", sc)
	}
	for _, bad := range []string{
		`{"name":"ssh_host_info","arguments":{"host":"w1"}}`,                        // outside --only
		`{"name":"ssh_host_info","arguments":{"host":"-oProxyCommand=x"}}`,          // not an alias
		`{"name":"ssh_exec","arguments":{"host":"nope","command":"id"}}`,            // not registered
		`{"name":"ssh_exec","arguments":{"host":"rt1","command":"id","opts":"-v"}}`, // unknown argument
		`{"name":"ssh_exec","arguments":{"host":"rt1","command":"id","timeout_seconds":0}}`,
		`{"name":"ssh_exec","arguments":{"host":"rt1","command":""}}`,
		`{"name":"ssh_ping","arguments":{"host":"rt1","timeout_seconds":99}}`,
	} {
		r := c.call(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":` + bad + `}`)
		if res, _ := r["result"].(map[string]any); res == nil || res["isError"] != true {
			t.Errorf("%s: %v", bad, r)
		}
	}
	r = c.call(`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"ssh_shell","arguments":{}}}`)
	if e, _ := r["error"].(map[string]any); e == nil || e["code"].(float64) != codeBadParams {
		t.Errorf("unknown tool: %v", r)
	}
	r = c.call(`{"jsonrpc":"2.0","id":9,"method":"resources/list"}`)
	if e, _ := r["error"].(map[string]any); e == nil || e["code"].(float64) != codeNoMethod {
		t.Errorf("unknown method: %v", r)
	}
	r = c.call(`{"jsonrpc":"2.0","id":10,"method":`)
	if e, _ := r["error"].(map[string]any); e == nil || e["code"].(float64) != codeParse {
		t.Errorf("parse error: %v", r)
	}
	r = c.call(`{"jsonrpc":"2.0","id":{"x":1},"method":"ping"}`)
	if e, _ := r["error"].(map[string]any); e == nil || r["id"] != nil {
		t.Errorf("an object id was echoed: %v", r)
	}
	r = c.call(`[{"jsonrpc":"2.0","id":11,"method":"ping"}]`)
	if e, _ := r["error"].(map[string]any); e == nil || e["code"].(float64) != codeInvalidReq {
		t.Errorf("batch: %v", r)
	}
	// rt2's ping reaches a TEST-NET address that does not answer; rt1's port 1 refuses.
	sc = structured(t, c.call(`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"ssh_ping","arguments":{"host":"rt1","timeout_seconds":2}}}`))
	if sc["reachable"] != false || sc["error"] == nil {
		t.Errorf("ping of a closed port: %v", sc)
	}

	// The stateless protocol: per-request _meta, server/discover, resultType.
	meta := `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`
	r = c.call(`{"jsonrpc":"2.0","id":20,"method":"server/discover","params":{` + meta + `}}`)
	res = r["result"].(map[string]any)
	if res["resultType"] != "complete" || res["supportedVersions"].([]any)[0] != "2026-07-28" {
		t.Errorf("discover: %v", r)
	}
	r = c.call(`{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"ssh_list_hosts","arguments":{},` + meta + `}}`)
	if res := r["result"].(map[string]any); res["resultType"] != "complete" || res["_meta"] == nil {
		t.Errorf("modern tools/call: %v", r)
	}
	r = c.call(`{"jsonrpc":"2.0","id":22,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"1900-01-01","io.modelcontextprotocol/clientCapabilities":{}}}}`)
	if e, _ := r["error"].(map[string]any); e == nil || e["code"].(float64) != codeUnsupported {
		t.Errorf("unsupported version: %v", r)
	}
	r = c.call(`{"jsonrpc":"2.0","id":23,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`)
	if e, _ := r["error"].(map[string]any); e == nil || e["code"].(float64) != codeBadParams {
		t.Errorf("missing capabilities: %v", r)
	}
}

func TestSplitMarker(t *testing.T) {
	got, ok := splitMarker("a\n"+startMarker+"abc\nb\n", "abc")
	if !ok || got != "a\nb\n" {
		t.Errorf("%q %v", got, ok)
	}
	if _, ok := splitMarker(startMarker+"other\n", "abc"); ok {
		t.Error("another nonce was accepted")
	}
	cb := &cappedBuffer{n: 4}
	cb.Write([]byte("ab"))
	cb.Write([]byte("cdef"))
	if s, cut := cb.result(); s != "abcd" || !cut {
		t.Errorf("capped: %q %v", s, cut)
	}
	// Invalid bytes earlier do not cost the complete character at the end;
	// an incomplete one at the cut is dropped.
	cb = &cappedBuffer{n: 5}
	cb.Write([]byte("\xffaé!x"))
	if s, _ := cb.result(); s != "\uFFFDaé!" {
		t.Errorf("capped after invalid bytes: %q", s)
	}
	cb = &cappedBuffer{n: 4}
	cb.Write([]byte("\xffa日x"))
	if s, _ := cb.result(); s != "\uFFFDa" {
		t.Errorf("capped in a character: %q", s)
	}
}

// The agent signs with RSA (SHA-2), ECDSA and Ed25519 keys, once, and
// refuses everything else.
func TestKeyAgent(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	for name, key := range map[string]any{"rsa": rsaKey, "ecdsa": ecKey, "ed25519": edKey} {
		block, err := ssh.MarshalPrivateKey(key, "")
		if err != nil {
			t.Fatal(err)
		}
		raw, signer, err := parseHostKey(pem.EncodeToMemory(block))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		k := &keyAgent{raw: raw, signer: signer}
		keys, _ := k.List()
		if len(keys) != 1 {
			t.Fatalf("%s: list %v", name, keys)
		}
		other, _, _ := ed25519.GenerateKey(rand.Reader)
		otherPub, _ := ssh.NewPublicKey(other)
		if _, err := k.Sign(otherPub, []byte("data")); err == nil {
			t.Errorf("%s: signed for another key", name)
		}
		if k.Add(sshagent.AddedKey{PrivateKey: edKey}) == nil || k.RemoveAll() == nil || k.Lock([]byte("x")) == nil {
			t.Errorf("%s: add, remove or lock was accepted", name)
		}
		flags := sshagent.SignatureFlags(0)
		if name == "rsa" {
			flags = sshagent.SignatureFlagRsaSha256
		}
		sig, err := k.SignWithFlags(signer.PublicKey(), []byte("data"), flags)
		if err != nil || signer.PublicKey().Verify([]byte("data"), sig) != nil {
			t.Fatalf("%s: sign: %v", name, err)
		}
		if name == "rsa" && sig.Format != ssh.KeyAlgoRSASHA256 {
			t.Errorf("rsa signature format %s", sig.Format)
		}
		if _, err := k.Sign(signer.PublicKey(), []byte("again")); err == nil {
			t.Errorf("%s: signed a second time", name)
		}
		if keys, _ := k.List(); len(keys) != 0 {
			t.Errorf("%s: key still listed after the login", name)
		}
	}
}

// Runs of 4 or more identical characters are shown as the character and ×N,
// before the length limit, so padding cannot hide the tail.
func TestShortenRuns(t *testing.T) {
	a := testApp(t)
	for in, want := range map[string]string{
		"echo =====":                             "echo =×5",
		"a\u2591\u2591\u2591\u2591\u2591\u2591b": "a\u2591×6b",
		"x===y":                                  "x===y",
		"ls -la /tmp && echo done!!!!":           "ls -la /tmp && echo done!×4",
		"aaaabbbccccc":                           "a×4bbbc×5",
	} {
		if got := a.sshCommandText([]string{in}); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	for _, pad := range []string{"x", "\u2591", "\U0001D159", "\u3164", "."} {
		cmd := "uptime" + strings.Repeat(pad, 5000) + "; rm -rf ~"
		got := a.sshCommandText([]string{cmd})
		if !strings.HasSuffix(got, "; rm -rf ~") || len([]rune(got)) > 40 {
			t.Errorf("pad %+q: %q", pad, got)
		}
	}
}

// Combining marks on a gap (or at the start) are part of the gap; on a
// visible character they stay, and a repeated base+mark is a run.
func TestCombiningMarksInApproval(t *testing.T) {
	a := testApp(t)
	for in, want := range map[string]string{
		"uptime" + strings.Repeat(" \u0323", 140) + "; rm -rf ~": "uptime ; rm -rf ~",
		"\u0323\u0300ls -l":                "ls -l",
		"echo cafe\u0301":                  "echo cafe\u0301",
		"x" + strings.Repeat("e\u0301", 5): "xe\u0301×5",
		"a\u3164\u0323b":                   "a b",
	} {
		if got := a.sshCommandText([]string{in}); got != want {
			t.Errorf("%+q: %+q, want %+q", in, got, want)
		}
	}
}

// exec never hands out the passwords and keys host add stores (SSHPASS_,
// SSHKEY_): they reach ssh only through the broker and the agent. Other keys,
// the public host definitions included, are passed as before; get still
// returns everything. Only names are printed, never values.
func TestExecLeavesOutSSHSecrets(t *testing.T) {
	a := testApp(t)
	if err := a.saveProfile("lab", map[string]string{
		"SSHPASS_X": "pw-value", "SSHKEY_X": "key-value", "SSHHOST_X": "alias=x host=10.0.0.1 pass=@SSHPASS_X",
		"ORDINARY": "plain", "NOC_PASS": "shared",
	}, map[string]bool{"SSHHOST_X": true}); err != nil {
		t.Fatal(err)
	}
	script := `for k in SSHPASS_X SSHKEY_X SSHHOST_X ORDINARY NOC_PASS; do eval "v=\${$k+set}"; [ "$v" = set ] && echo "$k"; done; true`
	out, e, code := se(t, a, nil, "", "exec", "lab", "--", testShell(), "-c", script)
	if code != 0 || out != "SSHHOST_X\nORDINARY\nNOC_PASS\n" {
		t.Fatalf("exec passed these keys: %q (exit %d, %s)", out, code, e)
	}
	for k, want := range map[string]string{"SSHPASS_X": "pw-value\n", "SSHKEY_X": "key-value\n"} {
		if v, _, code := se(t, a, nil, "", "get", "lab", k); code != 0 || v != want {
			t.Errorf("get %s no longer returns the stored value", k)
		}
	}
}
