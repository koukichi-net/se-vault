package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// prompts returns the texts of the Touch ID dialogs so far and forgets them.
func prompts(a *app) []string {
	f := filepath.Join(a.home, "prompts")
	b, _ := os.ReadFile(f)
	os.Remove(f)
	if len(b) == 0 {
		return nil
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
}

// ---- unlock in `se-env session` ----------------------------------------------------

// After the TTL nothing is served; one Touch ID brings every profile back.
func TestUnlockReopensSession(t *testing.T) {
	a := testApp(t)
	a.save("work", map[string]string{"K": "w"})
	a.save("home", map[string]string{"K": "h"})
	ag := startAgent(t, a, 2*time.Second, nil, os.Getpid())
	t.Setenv("SE_ENV_SESSION", ag.id)
	fresh(a).load("work")
	fresh(a).load("home")
	time.Sleep(2500 * time.Millisecond)
	if s := fresh(a).activeSession(); s == nil || !s.expired() || len(ag.info(true).Cached) != 0 {
		t.Fatalf("after the TTL: %+v", s)
	}
	prompts(a)
	if err := fresh(a).cmdUnlock(nil); err != nil {
		t.Fatal(err)
	}
	if p := prompts(a); len(p) != 1 || !strings.Contains(p[0], "home, work") || !strings.Contains(p[0], "se-env unlock") {
		t.Fatalf("prompts: %q", p)
	}
	breakMainKey(a)
	for p, want := range map[string]string{"work": "w", "home": "h"} {
		if kv, err := fresh(a).load(p); err != nil || kv["K"] != want {
			t.Errorf("%s after unlock: %v %v", p, kv, err)
		}
	}
	if p := prompts(a); len(p) != 0 {
		t.Fatalf("asked again: %q", p)
	}
}

// Without the user's approval a member cannot get an expired session back.
func TestUnlockNeedsApproval(t *testing.T) {
	a := testApp(t)
	a.save("work", map[string]string{"K": "w"})
	for _, load := range []bool{true, false} { // with and without something to decrypt
		refuse := filepath.Join(a.home, "refuse")
		ag := startAgent(t, a, time.Second, nil, os.Getpid())
		t.Setenv("SE_ENV_SESSION", ag.id)
		if load {
			fresh(a).load("work")
		}
		time.Sleep(1500 * time.Millisecond)
		os.WriteFile(refuse, nil, 0o600)
		prompts(a)
		if err := fresh(a).cmdUnlock(nil); err == nil {
			t.Fatal("unlocked without approval")
		}
		if s := fresh(a).activeSession(); len(prompts(a)) != 1 || s == nil || !s.expired() || len(ag.info(true).Cached) != 0 {
			t.Fatalf("after a refused unlock: %+v", s)
		}
		os.Remove(refuse)
		if err := fresh(a).cmdUnlock(nil); err != nil { // the refusal does not block the user
			t.Fatal(err)
		}
		if fresh(a).activeSession().expired() {
			t.Fatal("still expired")
		}
	}
}

func TestUnlockOutside(t *testing.T) {
	a := testApp(t)
	if _, e, code := se(t, a, nil, "", "unlock"); code == 0 || !strings.Contains(e, "app add") {
		t.Fatalf("%d %q", code, e)
	}
}

// ---- bundles ---------------------------------------------------------------------

func TestBundle(t *testing.T) {
	a := testApp(t)
	names := []string{"a", "b", "c"}
	for _, p := range names {
		a.save(p, map[string]string{"K": p})
	}
	got, asked, err := a.openProfiles(names, nil, "t")
	if err != nil || !asked || len(got) != 3 || len(prompts(a)) != 3 {
		t.Fatalf("without a bundle: %v %v", got, err)
	}
	keys := map[string][]byte{}
	for _, o := range got {
		keys[o.sum] = o.key
	}
	b := a.newBundle(keys)
	if b == nil || bytes.Contains(b.Data, []byte(got["a"].sum)) {
		t.Fatal("bundle missing or not encrypted")
	}
	if got, _, err = a.openProfiles(names, b, "t"); err != nil || len(got) != 3 || len(prompts(a)) != 1 {
		t.Fatalf("with a bundle: %v %v", got, err)
	}
	// A changed profile needs the key itself; a missing one is left out.
	a.save("b", map[string]string{"K": "new"})
	os.Remove(a.profileFile("c"))
	a.save("d", map[string]string{"K": "d"})
	got, _, err = a.openProfiles(append(names, "d"), b, "t")
	if err != nil || len(got) != 3 || !strings.Contains(string(got["b"].plain), base64Std("new")) {
		t.Fatalf("changed profile: %v %v", got, err)
	}
	prompts(a)
	// Wrong file keys (a forged bundle) are found out: age checks the header.
	sums := map[string][]byte{}
	for _, o := range got {
		sums[o.sum] = make([]byte, fileKeySize)
	}
	if got, _, err = a.openProfiles([]string{"a", "b"}, a.newBundle(sums), "t"); err != nil || len(got) != 2 ||
		!strings.Contains(string(got["a"].plain), base64Std("a")) {
		t.Fatalf("forged bundle: %v %v", got, err)
	}
	if p := prompts(a); len(p) != 3 {
		t.Fatalf("prompts with a forged bundle: %d", len(p))
	}
}

// ---- applications ------------------------------------------------------------------

func TestAppRegistration(t *testing.T) {
	for _, r := range []appReg{
		{Path: "Claude.app", Profiles: []string{"p"}, TTL: 60},
		{Path: "/A/Claude", Profiles: []string{"p"}, TTL: 60},
		{Path: "/A/../Claude.app", Profiles: []string{"p"}, TTL: 60},
		{Path: "/A/Claude.app", TTL: 60},
		{Path: "/A/Claude.app", Profiles: []string{"../p"}, TTL: 60},
		{Path: "/A/Claude.app", Profiles: []string{"p"}},
		{Path: "/A/Claude.app", Profiles: []string{"p"}, TTL: int64(maxAppTTL/time.Second) + 1},
	} {
		if r.valid() {
			t.Errorf("accepted: %+v", r)
		}
	}
	r := appReg{Path: "/A/Claude.app", Profiles: []string{"p"}, TTL: 60}
	if !r.valid() || r.name() != "Claude" || !r.runs("/A/Claude.app/Contents/MacOS/Claude") {
		t.Error("a good registration was refused")
	}
	for _, exe := range []string{"", "/A/Claude.app/Contents/Helpers/x", "/B/Claude.app/Contents/MacOS/Claude", "/A/Claude.app/Contents/MacOS/x/y"} {
		if r.runs(exe) {
			t.Errorf("%q taken for the application", exe)
		}
	}
	if !appSessions {
		return
	}
	a := testApp(t)
	fakeApp(t, a, "Fake")
	a.save("work", map[string]string{"K": "v"})
	path := filepath.Join(a.home, "Fake.app")
	if _, _, code := se(t, a, nil, "", "app", "add", "--ttl", "9h", path, "work"); code == 0 {
		t.Error("a TTL over the limit was accepted")
	}
	if _, _, code := se(t, a, nil, "", "app", "add", path, "nosuch"); code == 0 {
		t.Error("a missing profile was accepted")
	}
	key, _ := os.ReadFile(a.identityPath)
	breakMainKey(a)
	if _, _, code := se(t, a, nil, "", "app", "add", path, "work"); code == 0 || exists(a.appsFile()) {
		t.Error("registered without the user's approval")
	}
	os.WriteFile(a.identityPath, key, 0o600)
	prompts(a)
	if _, e, code := se(t, a, nil, "", "app", "add", path, "work"); code != 0 {
		t.Fatal(e)
	}
	if p := prompts(a); len(p) != 1 || !strings.Contains(p[0], "Fake.app") || !strings.Contains(p[0], "60 minutes") {
		t.Errorf("prompts: %q", p)
	}
	if out, _, _ := se(t, a, nil, "", "app"); !strings.Contains(out, "Fake") || !strings.Contains(out, "work") {
		t.Errorf("app list: %q", out)
	}
	if _, e, code := se(t, a, nil, "", "app", "rm", "Fake"); code != 0 || exists(a.appsFile()) {
		t.Errorf("app rm: %s", e)
	}
	// A damaged file never opens anything.
	os.WriteFile(a.appsFile(), []byte(`[{"path":"/x.app","profiles":["../w"],"ttl":1}]`), 0o600)
	if _, err := a.apps(); err == nil {
		t.Error("a bad apps.json was accepted")
	}
}

// fakeApp makes <home>/<name>.app, whose program is a copy of the test binary.
func fakeApp(t *testing.T, a *app, name string) string {
	t.Helper()
	dir := filepath.Join(a.home, name+".app", "Contents", "MacOS")
	os.MkdirAll(dir, 0o700)
	src, err := os.Open(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	p := filepath.Join(dir, name)
	dst, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		t.Fatal(err)
	}
	dst.Close()
	return p
}

// appCmd is the application running a script.
func appCmd(a *app, program, script string) (*exec.Cmd, *bytes.Buffer) {
	cmd := exec.Command(program)
	cmd.Env = append(os.Environ(), "SE_ENV_TEST_HOME="+a.home, "SE_ENV_BIN="+os.Args[0], "SE_ENV_TEST_APP="+script)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	return cmd, &out
}

func appSetup(t *testing.T, ttl string) (*app, string) {
	t.Helper()
	if !appSessions {
		t.Skip("macOS only")
	}
	a := testApp(t)
	prog := fakeApp(t, a, "Fake")
	a.save("work", map[string]string{"K": "w"})
	a.save("mail", map[string]string{"K": "m"})
	a.save("other", map[string]string{"K": "o"})
	if _, e, code := se(t, a, nil, "", "app", "add", "--ttl", ttl, filepath.Join(a.home, "Fake.app"), "work", "mail"); code != 0 {
		t.Fatal(e)
	}
	if n := len(prompts(a)); n != 2 { // once per profile, at registration only
		t.Fatalf("%d prompts at registration", n)
	}
	return a, prog
}

// Many se-env processes at once, for two profiles, need one Touch ID. The
// session serves the application's descendants only, never widens to other
// profiles, does not change profiles, and ends with the application.
func TestAppSessionEndToEnd(t *testing.T) {
	a, prog := appSetup(t, "1m")
	cmd, out := appCmd(a, prog, `
for i in 1 2 3 4 5 6; do
  "$SE_ENV_BIN" get work K > "$SE_ENV_TEST_HOME/w$i" & "$SE_ENV_BIN" header mail K > "$SE_ENV_TEST_HOME/m$i" &
done; wait
touch "$SE_ENV_TEST_HOME/ready"
i=0; while [ ! -e "$SE_ENV_TEST_HOME/go" ] && [ $i -lt 200 ]; do sleep 0.1; i=$((i+1)); done`)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	for i := 0; !exists(filepath.Join(a.home, "ready")); i++ {
		if i > 300 {
			cmd.Process.Kill()
			t.Fatalf("not ready: %s", out)
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, n := range []string{"1", "2", "3", "4", "5", "6"} {
		w, _ := os.ReadFile(filepath.Join(a.home, "w"+n))
		m, _ := os.ReadFile(filepath.Join(a.home, "m"+n))
		if string(w) != "w\n" || !strings.Contains(string(m), "Bearer m") {
			t.Errorf("%s: %q %q", n, w, m)
		}
	}
	if p := prompts(a); len(p) != 1 || !strings.Contains(p[0], "work, mail") ||
		!strings.Contains(p[0], "every program started from Fake") || !strings.Contains(p[0], "Fake.app") {
		t.Errorf("prompts: %q", p)
	}
	all := a.sessions()
	if len(all) != 1 || all[0].Pid != cmd.Process.Pid || len(all[0].Cached) != 2 || all[0].Member {
		t.Fatalf("sessions: %+v", all)
	}
	// This test process does not run under the application.
	for _, op := range []string{"acquire", "open"} {
		rs, err := a.ask(a.sockPath(all[0].ID), request{Op: op, Profile: "work"}, anyAgent)
		if err != nil || rs.OK || len(rs.Data) != 0 {
			t.Errorf("%s from outside: %+v %v", op, rs, err)
		}
	}
	se(t, a, []string{"SE_ENV_SESSION=" + all[0].ID}, "", "get", "work", "K")
	if n := len(prompts(a)); n != 1 { // its own dialog; the attempts above showed none
		t.Errorf("outside: %d prompts", n)
	}
	// Another instance of the same application has a session of its own.
	cmd2, out2 := appCmd(a, prog, `"$SE_ENV_BIN" get work K`)
	if err := cmd2.Run(); err != nil || !strings.Contains(out2.String(), "w") || len(prompts(a)) != 1 {
		t.Errorf("second instance: %v %s", err, out2)
	}
	os.WriteFile(filepath.Join(a.home, "go"), nil, 0o600)
	cmd.Wait()
	for i := 0; len(a.sessions()) != 0; i++ {
		if i > 100 {
			t.Fatalf("still there after the application ended: %+v", a.sessions())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestAppSessionScopeAndChanges(t *testing.T) {
	a, prog := appSetup(t, "1m")
	cmd, out := appCmd(a, prog, `
n() { c=$(cat "$SE_ENV_TEST_HOME/prompts" 2>/dev/null | wc -l); rm -f "$SE_ENV_TEST_HOME/prompts"; [ $c -eq $1 ] || { echo "$2: $c prompts, want $1"; exit 1; }; }
"$SE_ENV_BIN" get work K; n 1 open
"$SE_ENV_BIN" get other K; "$SE_ENV_BIN" get other K; n 2 unregistered-profile
echo w2 | "$SE_ENV_BIN" set work K; n 1 set-asks
"$SE_ENV_BIN" get mail K; n 0 other-profile-stays
[ "$("$SE_ENV_BIN" get work K)" = w2 ] || { echo stale; exit 1; }; n 1 changed-profile
"$SE_ENV_BIN" get work K; n 0 changed-profile-kept
"$SE_ENV_BIN" cache | grep Fake || exit 1
"$SE_ENV_BIN" unlock || exit 1; n 1 unlock-extends
"$SE_ENV_BIN" lock || exit 1; n 0 lock
"$SE_ENV_BIN" get work K; "$SE_ENV_BIN" get mail K; n 1 after-lock
"$SE_ENV_BIN" session --only other -- "$SE_ENV_BIN" get work K; n 1 only-is-not-widened`)
	if err := cmd.Run(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

// After the TTL the application gets nothing until the user approves again,
// and a refusal is shared: it does not turn into one dialog per process.
func TestAppSessionExpiryAndRefusal(t *testing.T) {
	a, prog := appSetup(t, "2s")
	cmd, out := appCmd(a, prog, `
n() { c=$(cat "$SE_ENV_TEST_HOME/prompts" 2>/dev/null | wc -l); rm -f "$SE_ENV_TEST_HOME/prompts"; [ $c -eq $1 ] || { echo "$2: $c prompts, want $1"; exit 1; }; }
cd "$SE_ENV_TEST_HOME"
"$SE_ENV_BIN" get work K; n 1 open
sleep 3
touch refuse
for i in 1 2 3 4 5; do "$SE_ENV_BIN" get work K >>leak 2>/dev/null & done; wait
[ -s leak ] && { echo leaked; exit 1; }
n 1 refusal-is-shared
"$SE_ENV_BIN" get mail K && exit 1; n 0 pause-after-refusal
rm refuse
"$SE_ENV_BIN" unlock || exit 1; n 1 unlock-after-refusal
"$SE_ENV_BIN" get mail K || exit 1; n 0 open-again`)
	if err := cmd.Run(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

// app rm ends the session at once.
func TestAppRemovalEndsSession(t *testing.T) {
	a, prog := appSetup(t, "1m")
	cmd, out := appCmd(a, prog, `
"$SE_ENV_BIN" get work K || exit 1
"$SE_ENV_BIN" app rm Fake || exit 1
rm -f "$SE_ENV_TEST_HOME/prompts"
"$SE_ENV_BIN" get work K || exit 1
"$SE_ENV_BIN" get work K || exit 1`)
	if err := cmd.Run(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if n := len(prompts(a)); n != 2 || len(a.sessions()) != 0 {
		t.Errorf("after app rm: %d prompts, sessions %+v", n, a.sessions())
	}
}

// A process of this user that is not se-env cannot pose as the agent of an
// application's session.
func TestAppAgentIsSeEnv(t *testing.T) {
	if !appSessions {
		t.Skip("macOS only")
	}
	a := testApp(t)
	prog := fakeApp(t, a, "Other") // the same code, but another file
	os.MkdirAll(a.runDir, 0o700)
	path := a.sockPath("00000000deadbeef")
	fake := exec.Command(prog)
	fake.Env = append(os.Environ(), "SE_ENV_TEST_FAKE_AGENT="+path)
	if err := fake.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { fake.Process.Kill(); fake.Wait() }()
	for i := 0; !exists(path); i++ {
		if i > 100 {
			t.Fatal("fake agent did not start")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := a.ask(path, request{Op: "status"}, anyAgent); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ask(path, request{Op: "status"}, appAgent); err == nil {
		t.Fatal("accepted as an application's agent")
	}
}

// Claude Code starts each MCP server on its own (also when the user connects
// them again one by one): `exec` for a local server, `header` for a remote
// one, with different profiles. One Touch ID covers all of them, as it covers
// `ssh` hosts; changing a profile still asks.
func TestAppSessionMCPServersOneByOne(t *testing.T) {
	a, prog := appSetup(t, "1m")
	cmd, out := appCmd(a, prog, `
n() { c=$(cat "$SE_ENV_TEST_HOME/prompts" 2>/dev/null | wc -l); rm -f "$SE_ENV_TEST_HOME/prompts"; [ $c -eq $1 ] || { echo "$2: $c prompts, want $1"; exit 1; }; }
"$SE_ENV_BIN" exec work -- /bin/sh -c '[ "$K" = w ]' || exit 1; n 1 first
for i in 1 2 3; do
  sleep 0.3
  /bin/sh -c '"$SE_ENV_BIN" header mail K >/dev/null; exit $?' || exit 1; n 0 "header $i"
  /bin/sh -c '"$SE_ENV_BIN" exec work -- /bin/sh -c "[ \"\$K\" = w ]"; exit $?' || exit 1; n 0 "exec $i"
done
"$SE_ENV_BIN" host add work web --host 192.0.2.1 --pass-key K || exit 1; n 1 host-add-asks`)
	if err := cmd.Run(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}
