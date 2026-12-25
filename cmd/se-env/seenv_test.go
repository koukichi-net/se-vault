package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"filippo.io/age"
	"github.com/BurntSushi/toml"
	"github.com/nicksnyder/go-i18n/v2/i18n"
)

// The tests use software (X25519) keys instead of the Secure Enclave. When
// SE_ENV_TEST_HOME is set, the test binary acts as se-env itself with that
// home, so tests can run real se-env processes (the session agent decides by
// process ancestry, which only real processes can exercise).
func TestMain(m *testing.M) {
	softwareKeys = true
	newKeyFile = func(a *app, path string) error {
		id, err := age.GenerateX25519Identity()
		if err != nil {
			return err
		}
		return os.WriteFile(path, []byte("# test\n"+id.String()+"\n"), 0o600)
	}
	// No dialog in the tests: the alert is appended to <home>/alerts instead.
	alertDialog = func(a *app, profile, title, msg string) {
		f, err := os.OpenFile(filepath.Join(a.home, "alerts"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err == nil {
			fmt.Fprintf(f, "%s|%s|%s\n", profile, title, strings.ReplaceAll(msg, "\n", " "))
			f.Close()
		}
	}
	// Every Touch ID dialog there would be is a line in <home>/prompts.
	realText := withText
	withText = func(a *app, text string, f func() error) error {
		if p, err := os.OpenFile(filepath.Join(a.home, "prompts"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			fmt.Fprintf(p, "%s\n", strings.ReplaceAll(text, "\n", "|"))
			p.Close()
		}
		if exists(filepath.Join(a.home, "refuse")) { // the user presses Cancel
			return errors.New("refused")
		}
		return realText(a, text, f)
	}
	agentEnvNames = append(agentEnvNames, "SE_ENV_TEST_HOME")
	if script := os.Getenv("SE_ENV_TEST_APP"); script != "" { // an application that runs a script
		os.Unsetenv("SE_ENV_TEST_APP")
		cmd := exec.Command(testShell(), "-c", script)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if os.Getenv("SE_ENV_TEST_SLEEP") != "" { // a process that is not in any session
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}
	if path := os.Getenv("SE_ENV_TEST_FAKE_AGENT"); path != "" {
		fakeAgent(path)
	}
	// The tests never touch the user's ssh config.
	userSSHConfig = func() (string, error) {
		if p := os.Getenv("SE_ENV_TEST_SSH_CONFIG"); p != "" {
			return p, nil
		}
		return filepath.Join(os.TempDir(), "se-env-test-no-ssh-config", "config"), nil
	}
	if v := os.Getenv("SE_ENV_TEST_SSH_ARGS"); v != "" {
		testSSHArgs = strings.Split(v, "\x1f")
	}
	if home := os.Getenv("SE_ENV_TEST_HOME"); home != "" {
		// Started as se-env, as its askpass helper, or as the ssh shim.
		os.Exit(report(appAt(home).run(dispatchArgs(os.Args[0], os.Args[1:]))))
	}
	code := m.Run()
	for _, f := range testCleanups {
		f()
	}
	os.Exit(code)
}

// testCleanups run after all tests (set up by platform test files).
var testCleanups []func()

func localeIDs(t *testing.T, name string) map[string]any {
	t.Helper()
	data, err := localeFS.ReadFile("locales/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if _, err := toml.Decode(string(data), &m); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return m
}

// Every message in en.toml must exist in every other locale, and vice versa.
func TestLocalesHaveSameIDs(t *testing.T) {
	en := localeIDs(t, "en.toml")
	entries, _ := localeFS.ReadDir("locales")
	for _, e := range entries {
		if e.Name() == "en.toml" || e.IsDir() {
			continue
		}
		other := localeIDs(t, e.Name())
		for id := range en {
			if _, ok := other[id]; !ok {
				t.Errorf("%s: missing %q", e.Name(), id)
			}
		}
		for id := range other {
			if _, ok := en[id]; !ok {
				t.Errorf("%s: extra %q (not in en.toml)", e.Name(), id)
			}
		}
	}
}

// The Windows overrides may only replace messages that exist in en.toml.
func TestWindowsLocalesOverrideOnly(t *testing.T) {
	en := localeIDs(t, "en.toml")
	entries, _ := localeFS.ReadDir("locales/windows")
	for _, e := range entries {
		other := localeIDs(t, "windows/"+e.Name())
		for id := range other {
			if _, ok := en[id]; !ok {
				t.Errorf("windows/%s: %q is not in en.toml", e.Name(), id)
			}
		}
	}
}

// Every ID used in the Go sources must exist in en.toml.
func TestSourceIDsExist(t *testing.T) {
	en := localeIDs(t, "en.toml")
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, _ := os.ReadFile(f)
		src := string(b)
		for _, call := range []string{`.S("`, `.N("`, `.fail("`} {
			for _, part := range strings.Split(src, call)[1:] {
				id := part[:strings.Index(part, `"`)]
				if _, ok := en[id]; !ok {
					t.Errorf("%s: message %q is not in en.toml", f, id)
				}
			}
		}
		// usage IDs passed through profileKeyArgs
		for _, part := range strings.Split(src, `"usage_`)[1:] {
			id := "usage_" + part[:strings.Index(part, `"`)]
			if _, ok := en[id]; !ok {
				t.Errorf("%s: message %q is not in en.toml", f, id)
			}
		}
	}
}

// Rendering with full data must not leave "<no value>" (a misspelt placeholder).
func TestTemplatesRender(t *testing.T) {
	data := map[string]any{}
	for _, k := range []string{"Version", "AgeVersion", "Lang", "Self", "Home", "Identity",
		"Sessions", "Vault", "Completion", "Shell", "Plugin", "Name", "Profile", "Key", "Cmd", "Path",
		"Prompt", "Label", "Opt", "Value", "ID", "Start", "Expires", "Remaining", "Scope", "Cached",
		"State", "Created", "Profiles", "Keys", "AtLeast", "Servers", "Phrase", "Seconds", "Paths", "Count", "Updated",
		"Shown", "Real", "Chain", "Action", "Header", "Target", "Session", "Detail",
		"Alias", "Field", "Askpass", "Shim", "Line", "Reason", "Aliases",
		"App", "Minutes", "Who"} {
		data[k] = "X"
	}
	b := newBundle()
	for _, lang := range []string{"en", "ja"} {
		loc := i18n.NewLocalizer(b, lang)
		for id := range localeIDs(t, "en.toml") {
			s, err := loc.Localize(&i18n.LocalizeConfig{MessageID: id, TemplateData: data, PluralCount: 2})
			if err != nil {
				t.Errorf("%s/%s: %v", lang, id, err)
				continue
			}
			if strings.Contains(s, "<no value>") {
				t.Errorf("%s/%s: unknown placeholder in %q", lang, id, s)
			}
		}
	}
}

func TestNormalizeLocale(t *testing.T) {
	for in, want := range map[string]string{
		"ja_JP.UTF-8": "ja-JP", "en_US": "en-US", "C": "en", "POSIX": "en", "de_DE@euro": "de-DE", "ja": "ja",
	} {
		if got := normalizeLocale(in); got != want {
			t.Errorf("normalizeLocale(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDetectLangPrecedence(t *testing.T) {
	t.Setenv("SE_ENV_LANG", "")
	t.Setenv("LC_ALL", "")
	t.Setenv("LC_MESSAGES", "ja_JP.UTF-8")
	t.Setenv("LANG", "en_US.UTF-8")
	if got := detectLang(); got != "ja-JP" {
		t.Errorf("got %q, want ja-JP (LC_MESSAGES before LANG)", got)
	}
	t.Setenv("SE_ENV_LANG", "en")
	if got := detectLang(); got != "en" {
		t.Errorf("got %q, want en (SE_ENV_LANG wins)", got)
	}
}

func TestProfileRoundTrip(t *testing.T) {
	kv := map[string]string{"A": "plain", "B": "with = and spaces", "C": "multi\nline", "D": "日本語"}
	got, err := parseProfile(serialize(kv))
	if err != nil || !reflect.DeepEqual(got, kv) {
		t.Fatalf("round trip: %v %v", got, err)
	}
}

// Format written by the zsh version: `print -rn -- $v | base64`, sorted, one per line.
func TestParseLegacyFormat(t *testing.T) {
	legacy := "API_TOKEN=c2VjcmV0\nOTHER=dj0x\n"
	got, err := parseProfile([]byte(legacy))
	want := map[string]string{"API_TOKEN": "secret", "OTHER": "v=1"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v %v", got, err)
	}
	if string(serialize(want)) != legacy {
		t.Fatalf("serialize differs from legacy: %q", serialize(want))
	}
}

func TestParseTTL(t *testing.T) {
	for in, want := range map[string]time.Duration{"90s": 90 * time.Second, "30m": 30 * time.Minute,
		"2h": 2 * time.Hour, "1d": 24 * time.Hour, "24h": 24 * time.Hour, "45": 45 * time.Second} {
		if got, ok := parseTTL(in); !ok || got != want {
			t.Errorf("parseTTL(%q) = %v %v", in, got, ok)
		}
	}
	for _, bad := range []string{"", "0m", "-1m", "5x", "m", "25h", "2d", "99999d", "999999999999999d", "99999999999999999999s"} {
		if _, ok := parseTTL(bad); ok {
			t.Errorf("parseTTL(%q) should fail", bad)
		}
	}
}

func TestDisplayWidth(t *testing.T) {
	if displayWidth("abc") != 3 || displayWidth("期限切れ") != 8 || displayWidth("a有効") != 5 {
		t.Error("displayWidth")
	}
}

const bogusIdentity = "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ9Z5\n"

func appAt(home string) *app {
	exe, _ := os.Executable()
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	return &app{self: filepath.Join(home, "bin", "se-env"), exe: exe, home: home, bin: filepath.Join(home, "bin"),
		vault: filepath.Join(home, "vault"), identityPath: filepath.Join(home, "identity.txt"),
		runDir: filepath.Join(home, "run"), origPath: os.Getenv("PATH"), t: newTranslator()}
}

// testApp builds an app in a temp home with a software (X25519) key. The home
// is in testTempDir because a Unix socket path must stay short.
func testApp(t *testing.T) *app {
	t.Helper()
	home, err := os.MkdirTemp(testTempDir(), "se")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(home, "bin"), 0o700)
	os.WriteFile(filepath.Join(home, "identity.txt"), []byte("# test\n"+id.String()+"\n"), 0o600)
	t.Setenv("SE_ENV_SESSION", "")
	t.Setenv("SE_ENV_LANG", "en")
	return appAt(home)
}

func breakMainKey(a *app) { os.WriteFile(a.identityPath, []byte(bogusIdentity), 0o600) }

// fresh forgets the cached session lookup, like a new se-env process.
func fresh(a *app) *app { a.sess, a.sessChecked = nil, false; return a }

// startAgent runs a session agent in this process for the tree rooted at root.
func startAgent(t *testing.T, a *app, ttl time.Duration, only []string, root int) *agent {
	t.Helper()
	ag, err := a.newAgent(ttl, only, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := ag.serve(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ag.shutdown)
	return ag
}

func TestSaveLoadAndIndex(t *testing.T) {
	a := testApp(t)
	if err := a.save("work", map[string]string{"B": "2", "A": "1"}); err != nil {
		t.Fatal(err)
	}
	kv, err := a.load("work")
	if err != nil || kv["A"] != "1" || kv["B"] != "2" {
		t.Fatalf("load: %v %v", kv, err)
	}
	keys, ok := a.indexKeys("work")
	if !ok || !reflect.DeepEqual(keys, []string{"A", "B"}) {
		t.Fatalf("index: %v %v", keys, ok)
	}
	if got := a.allProfiles(); !reflect.DeepEqual(got, []string{"work"}) {
		t.Fatalf("profiles: %v", got)
	}
	ct, _ := os.ReadFile(a.profileFile("work"))
	if !strings.HasPrefix(string(ct), "age-encryption.org/v1") || strings.Contains(string(ct), "A=") {
		t.Fatal("vault file is not age ciphertext")
	}
	if !a.authPresence() {
		t.Fatal("authPresence with the right key failed")
	}
	breakMainKey(a)
	if a.authPresence() {
		t.Fatal("authPresence passed without the key")
	}
}

// Only one Secure Enclave key line is accepted; software keys are test-only.
func TestIdentityIsRestricted(t *testing.T) {
	a := testApp(t)
	good, _ := os.ReadFile(a.identityPath)
	other, _ := age.GenerateX25519Identity()

	os.WriteFile(a.identityPath, append(good, []byte(other.String()+"\n")...), 0o600)
	if _, err := a.identityLine(); err == nil {
		t.Error("two identity lines were accepted")
	}
	os.WriteFile(a.identityPath, []byte("AGE-PLUGIN-EVIL-1QQQQ\n"), 0o600)
	if _, err := a.identityLine(); err == nil {
		t.Error("an identity of another plugin was accepted")
	}
	os.WriteFile(a.identityPath, good, 0o600)
	softwareKeys = false
	_, err := a.identityLine()
	softwareKeys = true
	if err == nil {
		t.Error("a software key was accepted outside the tests")
	}
}

// A stray recipient.txt (se-env <= 0.4 trusted it) must have no effect:
// profiles are encrypted to the key derived from identity.txt only.
func TestRecipientFileIsIgnored(t *testing.T) {
	a := testApp(t)
	attacker, _ := age.GenerateX25519Identity()
	os.WriteFile(filepath.Join(a.home, "recipient.txt"), []byte(attacker.Recipient().String()+"\n"), 0o600)
	if err := a.save("work", map[string]string{"K": "secret"}); err != nil {
		t.Fatal(err)
	}
	ct, _ := os.ReadFile(a.profileFile("work"))
	if _, err := decryptBytes(ct, attacker); err == nil {
		t.Fatal("profile is readable with the key from recipient.txt")
	}
	if kv, err := a.load("work"); err != nil || kv["K"] != "secret" {
		t.Fatalf("load: %v %v", kv, err)
	}
}

func TestProfileRejectsUnsafeContent(t *testing.T) {
	b64 := "dg==" // "v"
	for _, bad := range []string{"PATH=" + b64, "DYLD_INSERT_LIBRARIES=" + b64, "LD_PRELOAD=" + b64,
		"NODE_OPTIONS=" + b64, "SE_ENV_SESSION=" + b64, "=" + b64, "A B=" + b64, "A=" + b64 + "\nA=" + b64,
		"A=AA=="} { // AA== decodes to a NUL byte
		if _, err := parseProfile([]byte(bad + "\n")); err == nil {
			t.Errorf("parseProfile accepted %q", bad)
		}
	}
	if kv, err := parseProfileOpt([]byte("PATH="+b64+"\nOK="+b64+"\n"), true); err != nil || len(kv) != 2 {
		t.Errorf("lenient parse (used by rm): %v %v", kv, err)
	}
	for _, k := range []string{"PATH", "HOME", "DYLD_X", "LD_X", "SE_ENV_X", "BASH_ENV", "NODE_OPTIONS"} {
		if !unsafeKey(k) {
			t.Errorf("unsafeKey(%q) = false", k)
		}
	}
	for _, k := range []string{"GITHUB_TOKEN", "API_KEY", "PATHS", "MY_PATH", "LDAP_PASSWORD"} {
		if unsafeKey(k) {
			t.Errorf("unsafeKey(%q) = true", k)
		}
	}
}

// A profile swapped for one with a refused key is not handed to commands,
// but the key can still be removed.
func TestUnsafeKeyInVault(t *testing.T) {
	a := testApp(t)
	r, _ := a.recipient()
	ct, _ := encryptBytes([]byte("NODE_OPTIONS=dg==\nTOKEN=dg==\n"), r)
	os.MkdirAll(a.vault, 0o700)
	os.WriteFile(a.profileFile("work"), ct, 0o600)
	if _, err := a.load("work"); err == nil || !strings.Contains(err.Error(), "NODE_OPTIONS") {
		t.Fatalf("load: %v", err)
	}
	if kv, err := a.loadFresh("work", true); err != nil || len(kv) != 2 {
		t.Fatalf("lenient load: %v %v", kv, err)
	}
}

func TestIndexAndProfileNamesAreFiltered(t *testing.T) {
	a := testApp(t)
	a.save("work", map[string]string{"A": "1"})
	os.WriteFile(a.indexFile("work"), []byte("A\n\x1b[31mEVIL\n"), 0o600)
	if _, ok := a.indexKeys("work"); ok {
		t.Error("an index with a non-key line was used")
	}
	os.WriteFile(filepath.Join(a.vault, "bad name\x1b.age"), []byte("x"), 0o600)
	if got := a.allProfiles(); !reflect.DeepEqual(got, []string{"work"}) {
		t.Errorf("profiles: %q", got)
	}
}

func TestUnsafePermissionsAreRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permissions; see TestUnsafeACLsAreRefused")
	}
	a := testApp(t)
	os.MkdirAll(a.vault, 0o700)
	if err := a.requireInit(); err != nil {
		t.Fatal(err)
	}
	os.Chmod(a.vault, 0o777)
	if err := a.requireInit(); err == nil {
		t.Error("a world-writable vault was accepted")
	}
	os.Chmod(a.vault, 0o700)
	os.Chmod(a.identityPath, 0o660)
	if err := a.requireInit(); err == nil {
		t.Error("a group-writable identity.txt was accepted")
	}
}

func TestVaultLockSerialises(t *testing.T) {
	a := testApp(t)
	unlock, err := a.lockProfile("work")
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan struct{})
	go func() {
		u, _ := a.lockProfile("work")
		close(got)
		u()
	}()
	select {
	case <-got:
		t.Fatal("second lock did not wait")
	case <-time.After(200 * time.Millisecond):
	}
	unlock()
	select {
	case <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("lock was not released")
	}
}

// ---- sessions ------------------------------------------------------------------

func TestSessionCache(t *testing.T) {
	a := testApp(t)
	if err := a.save("work", map[string]string{"K": "v1"}); err != nil {
		t.Fatal(err)
	}
	if err := a.save("other", map[string]string{"K": "o1"}); err != nil {
		t.Fatal(err)
	}
	ag := startAgent(t, a, time.Minute, []string{"work"}, os.Getpid())
	t.Setenv("SE_ENV_SESSION", ag.id)

	if s := fresh(a).activeSession(); s == nil || !reflect.DeepEqual(s.info.Only, []string{"work"}) {
		t.Fatalf("activeSession: %+v", s)
	}
	if _, err := fresh(a).load("work"); err != nil { // first load fills the cache
		t.Fatal(err)
	}
	if _, err := fresh(a).load("other"); err != nil { // outside --only: decrypted, not cached
		t.Fatal(err)
	}
	if got := ag.info(true).Cached; len(got) != 1 || got[0].Name != "work" {
		t.Fatalf("cached: %+v", got)
	}
	// Nothing but the socket is on disk.
	if m, _ := filepath.Glob(filepath.Join(a.runDir, "*")); len(m) != 1 || !strings.HasSuffix(m[0], ".sock") {
		t.Fatalf("run dir: %v", m)
	}
	main, _ := os.ReadFile(a.identityPath)
	breakMainKey(a) // from here only the session can answer
	if kv, err := fresh(a).load("work"); err != nil || kv["K"] != "v1" {
		t.Fatalf("cached load: %v %v", kv, err)
	}
	if _, err := fresh(a).load("other"); err == nil {
		t.Fatal("a profile outside --only was served from the session")
	}
	// loadFresh (used by rm) never uses the session.
	if _, err := fresh(a).loadFresh("work", true); err == nil {
		t.Fatal("loadFresh used the session")
	}
	// A save through se-env refreshes the entry...
	os.WriteFile(a.identityPath, main, 0o600)
	if err := fresh(a).save("work", map[string]string{"K": "v2"}); err != nil {
		t.Fatal(err)
	}
	breakMainKey(a)
	if kv, err := fresh(a).load("work"); err != nil || kv["K"] != "v2" {
		t.Fatalf("refreshed cache: %v %v", kv, err)
	}
	// ...but a vault file changed behind its back invalidates and wipes it.
	ct, _ := os.ReadFile(a.profileFile("other"))
	os.WriteFile(a.profileFile("work"), ct, 0o600)
	if _, err := fresh(a).load("work"); err == nil {
		t.Fatal("stale cache was served")
	}
	if got := ag.info(true).Cached; len(got) != 0 {
		t.Fatalf("stale entry kept: %+v", got)
	}
}

// A save never adds a profile to the session: that takes a decryption.
func TestSaveDoesNotSeedCache(t *testing.T) {
	a := testApp(t)
	ag := startAgent(t, a, time.Minute, nil, os.Getpid())
	t.Setenv("SE_ENV_SESSION", ag.id)
	if err := fresh(a).save("work", map[string]string{"K": "v"}); err != nil {
		t.Fatal(err)
	}
	if got := ag.info(true).Cached; len(got) != 0 {
		t.Fatalf("cached after save only: %+v", got)
	}
}

func TestSessionLockAndEnd(t *testing.T) {
	a := testApp(t)
	a.save("work", map[string]string{"K": "v"})
	ag := startAgent(t, a, time.Minute, nil, os.Getpid())
	t.Setenv("SE_ENV_SESSION", ag.id)
	fresh(a).load("work")
	if err := fresh(a).cmdLock(); err != nil {
		t.Fatal(err)
	}
	if got := ag.info(true).Cached; len(got) != 0 {
		t.Fatalf("lock kept: %+v", got)
	}
	fresh(a).load("work")
	if got := a.sessions(); len(got) != 1 || got[0].ID != ag.id || len(got[0].Cached) != 1 {
		t.Fatalf("sessions: %+v", got)
	}
	a.endSession(ag.id)
	if fresh(a).activeSession() != nil || exists(ag.path) || len(a.sessions()) != 0 {
		t.Fatal("session still reachable after end")
	}
	breakMainKey(a)
	if _, err := fresh(a).load("work"); err == nil {
		t.Fatal("ended session still served a profile")
	}
}

func TestSessionExpires(t *testing.T) {
	a := testApp(t)
	a.save("work", map[string]string{"K": "v"})
	ag := startAgent(t, a, time.Second, nil, os.Getpid())
	t.Setenv("SE_ENV_SESSION", ag.id)
	fresh(a).load("work")
	breakMainKey(a)
	if _, err := fresh(a).load("work"); err != nil {
		t.Fatalf("before expiry: %v", err)
	}
	time.Sleep(1500 * time.Millisecond)
	if _, err := fresh(a).load("work"); err == nil {
		t.Fatal("served after the TTL")
	}
	// The session can be opened again, but holds nothing until then.
	if got := ag.info(true).Cached; len(got) != 0 {
		t.Fatalf("cached after the TTL: %+v", got)
	}
}

// A process that is not under the session's command gets nothing, whatever
// SE_ENV_SESSION says. Here the "command" is a pid this test does not descend from.
func TestSessionRefusesOutsiders(t *testing.T) {
	if runtime.GOOS == "windows" {
		// The agent puts its own process in the session's job, so an agent
		// inside the test process makes the test a member. The outsider is
		// tested with real processes in TestSessionEndToEnd.
		t.Skip("membership is by job object on Windows")
	}
	a := testApp(t)
	a.save("work", map[string]string{"K": "v"})
	sleeper := exec.Command(os.Args[0])
	sleeper.Env = append(os.Environ(), "SE_ENV_TEST_SLEEP=1")
	if err := sleeper.Start(); err != nil {
		t.Fatal(err)
	}
	defer sleeper.Process.Kill()
	ag := startAgent(t, a, time.Minute, nil, sleeper.Process.Pid)
	ag.store("work", strings.Repeat("0", 64), []byte("K=dg==\n"), nil, false) // pretend it is cached
	t.Setenv("SE_ENV_SESSION", ag.id)
	if fresh(a).activeSession() != nil {
		t.Fatal("an outsider was treated as a member")
	}
	for _, rq := range []request{{Op: "acquire", Profile: "work"},
		{Op: "put", Profile: "work", Sum: strings.Repeat("0", 64), Data: []byte("X=dg==\n")},
		{Op: "forget", Profile: "work"}} {
		if rs, err := a.ask(ag.path, rq, anyAgent); err != nil || rs.OK || rs.Hit || len(rs.Data) != 0 {
			t.Errorf("%s from an outsider: %+v %v", rq.Op, rs, err)
		}
	}
	if rs, err := a.ask(ag.path, request{Op: "status"}, anyAgent); err != nil || rs.Info == nil || rs.Info.Member {
		t.Errorf("status: %+v %v", rs, err)
	}
	if !descendsFrom(os.Getpid(), os.Getppid()) || descendsFrom(os.Getpid(), sleeper.Process.Pid) {
		t.Error("descendsFrom")
	}
}

// fakeAgent imitates a session agent that claims every caller is a member and
// serves a forged profile. Whatever a client sends is appended to <path>.got.
func fakeAgent(path string) {
	ln, err := net.Listen("unix", path)
	if err != nil {
		os.Exit(2)
	}
	id := strings.TrimSuffix(filepath.Base(path), ".sock")
	for {
		c, err := ln.Accept()
		if err != nil {
			os.Exit(0)
		}
		go func() {
			defer c.Close()
			dec, enc := json.NewDecoder(c), json.NewEncoder(c)
			for {
				var rq request
				if dec.Decode(&rq) != nil {
					return
				}
				f, _ := os.OpenFile(path+".got", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
				fmt.Fprintf(f, "%s %s %s\n", rq.Op, rq.Profile, rq.Data)
				f.Close()
				enc.Encode(response{OK: true, Hit: rq.Op == "acquire", Data: []byte("K=Zm9yZ2Vk\n"), // "forged"
					Info: &sessionInfo{ID: id, Member: true, Exp: time.Now().Add(time.Hour).Unix(), Cmd: "x\x1b[31m"}})
			}
		}()
	}
}

// A socket served by some other process of this user is never treated as this
// process's session: nothing is read from it and no plaintext is sent to it.
func TestLookAlikeAgentIsNotTrusted(t *testing.T) {
	a := testApp(t)
	a.save("work", map[string]string{"K": "real"})
	os.MkdirAll(a.runDir, 0o700)
	id := "00000000deadbeef"
	fake := exec.Command(os.Args[0])
	fake.Env = append(os.Environ(), "SE_ENV_TEST_FAKE_AGENT="+a.sockPath(id))
	if err := fake.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { fake.Process.Kill(); fake.Wait() }()
	for i := 0; !exists(a.sockPath(id)); i++ {
		if i > 100 {
			t.Fatal("fake agent did not start")
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Setenv("SE_ENV_SESSION", id)
	if fresh(a).activeSession() != nil {
		t.Fatal("a look-alike agent was accepted as this process's session")
	}
	if kv, err := fresh(a).load("work"); err != nil || kv["K"] != "real" {
		t.Fatalf("load: %v %v", kv, err)
	}
	if err := fresh(a).save("work", map[string]string{"K": "real2"}); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(a.sockPath(id) + ".got")
	if strings.Contains(string(got), "real") || strings.Contains(string(got), "acquire") || strings.Contains(string(got), "put") {
		t.Fatalf("the look-alike agent was sent: %q", got)
	}
	// It still shows up in listings, as cleaned-up metadata only.
	if all := a.sessions(); len(all) != 1 || strings.ContainsRune(all[0].Cmd, 0x1b) {
		t.Fatalf("sessions: %+v", all)
	}
}

// se runs the test binary as se-env with the given home.
func se(t *testing.T, a *app, env []string, stdin string, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), "SE_ENV_TEST_HOME="+a.home, "SE_ENV_BIN="+os.Args[0])
	cmd.Env = append(cmd.Env, env...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return out.String(), errb.String(), code
}

// End to end with real processes: commands under the session's command are
// served; the same request from outside that tree is not.
func TestSessionEndToEnd(t *testing.T) {
	a := testApp(t)
	for _, c := range [][]string{{"prod", "K", "REAL"}, {"other", "T", "OTHER"}} {
		if _, e, code := se(t, a, nil, c[2], "set", c[0], c[1]); code != 0 {
			t.Fatalf("set: %s", e)
		}
	}
	os.WriteFile(filepath.Join(a.home, "bogus"), []byte(bogusIdentity), 0o600)
	script := `
"$SE_ENV_BIN" get prod K >/dev/null || exit 10            # decrypts and fills the session
cp "$SE_ENV_TEST_HOME/bogus" "$SE_ENV_TEST_HOME/identity.txt"   # main key gone
[ "$("$SE_ENV_BIN" get prod K)" = REAL ] || exit 11       # served by the session
"$SE_ENV_BIN" get other T >/dev/null 2>&1 && exit 12      # outside --only
"$SE_ENV_BIN" exec prod -- sh -c '[ "$K" = REAL ]' || exit 13
touch "$SE_ENV_TEST_HOME/ready"
i=0; while [ ! -e "$SE_ENV_TEST_HOME/go" ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done
[ "$("$SE_ENV_BIN" get prod K)" = REAL ] || exit 14       # the outsider changed nothing
(sleep 0.3; "$SE_ENV_BIN" get prod K > "$SE_ENV_TEST_HOME/late" 2>/dev/null) &   # outlives the command
exit 0`
	done := make(chan int, 1)
	var sessErr string
	go func() {
		_, e, code := se(t, a, nil, "", "session", "--only", "prod", "--ttl", "1m", "--", testShell(), "-c", script)
		sessErr = e
		done <- code
	}()
	deadline := time.Now().Add(15 * time.Second)
	for !exists(filepath.Join(a.home, "ready")) {
		if time.Now().After(deadline) {
			t.Fatalf("session did not get ready: %d %s", <-done, sessErr)
		}
		time.Sleep(50 * time.Millisecond)
	}
	socks, _ := filepath.Glob(filepath.Join(a.runDir, "*.sock"))
	if len(socks) != 1 {
		t.Fatalf("sockets: %v", socks)
	}
	id := strings.TrimSuffix(filepath.Base(socks[0]), ".sock")
	// Same user, right session ID, but not started under the session's command.
	if out, _, code := se(t, a, []string{"SE_ENV_SESSION=" + id}, "", "get", "prod", "K"); code == 0 {
		t.Errorf("an outside process read the secret from the session: %q", out)
	}
	// The same, speaking to the agent directly instead of through se-env.
	for _, rq := range []request{{Op: "acquire", Profile: "prod"},
		{Op: "put", Profile: "prod", Sum: strings.Repeat("0", 64), Data: []byte("K=eA==\n")}} {
		if rs, err := a.ask(socks[0], rq, anyAgent); err != nil || rs.OK || rs.Hit || len(rs.Data) != 0 {
			t.Errorf("%s sent straight to the agent from outside: %+v %v", rq.Op, rs, err)
		}
	}
	if out, _, _ := se(t, a, []string{"SE_ENV_SESSION=" + id}, "", "cache"); !strings.Contains(out, "outside") {
		t.Errorf("an outside process was told it is in the session: %q", out)
	}
	if out, _, _ := se(t, a, nil, "", "cache", "list"); !strings.Contains(out, id[:8]) || !strings.Contains(out, "prod") {
		t.Errorf("cache list: %q", out)
	}
	if out, _, code := se(t, a, nil, "", "__complete", "sessions"); code != 0 || !strings.HasPrefix(out, id[:8]+":") {
		t.Errorf("__complete sessions: %q", out)
	}
	os.WriteFile(filepath.Join(a.home, "go"), nil, 0o600)
	if code := <-done; code != 0 {
		t.Fatalf("session script failed at step %d: %s", code, sessErr)
	}
	if m, _ := filepath.Glob(filepath.Join(a.runDir, "*")); len(m) != 0 {
		t.Errorf("left in run/: %v", m)
	}
	// A background process that outlived the command gets nothing: the cache
	// went away with the session.
	time.Sleep(600 * time.Millisecond)
	if b, _ := os.ReadFile(filepath.Join(a.home, "late")); len(b) != 0 {
		t.Errorf("a leftover process still read the secret: %q", b)
	}
}

// The TTL is enforced by the agent: there is no file a process could edit.
func TestSessionTTLEndToEnd(t *testing.T) {
	a := testApp(t)
	se(t, a, nil, "REAL", "set", "prod", "K")
	os.WriteFile(filepath.Join(a.home, "bogus"), []byte(bogusIdentity), 0o600)
	script := `
"$SE_ENV_BIN" get prod K >/dev/null || exit 10
cp "$SE_ENV_TEST_HOME/bogus" "$SE_ENV_TEST_HOME/identity.txt"
"$SE_ENV_BIN" get prod K >/dev/null || exit 11
sleep 2.5
"$SE_ENV_BIN" get prod K >/dev/null 2>&1 && exit 12
exit 0`
	if _, e, code := se(t, a, nil, "", "session", "--ttl", "2s", "--", testShell(), "-c", script); code != 0 {
		t.Fatalf("step %d: %s", code, e)
	}
}

func TestCLIRefusals(t *testing.T) {
	a := testApp(t)
	if _, e, code := se(t, a, nil, "x", "set", "prod", "DYLD_INSERT_LIBRARIES"); code == 0 || !strings.Contains(e, "refused") {
		t.Errorf("set of an unsafe key: %d %q", code, e)
	}
	if _, e, code := se(t, a, nil, "a\x00b", "set", "prod", "K"); code == 0 || !strings.Contains(e, "NUL") {
		t.Errorf("set of a NUL value: %d %q", code, e)
	}
	if _, e, code := se(t, a, nil, "", "session", "--ttl", "999999999999999d", "--", "true"); code == 0 || !strings.Contains(e, "--ttl") {
		t.Errorf("huge ttl: %d %q", code, e)
	}
	se(t, a, nil, "v", "set", "prod", "K")
	breakMainKey(a) // rm must need the main key
	if _, _, code := se(t, a, nil, "", "rm", "prod", "K"); code == 0 {
		t.Error("rm worked without the main key")
	}
	if out, _, _ := se(t, a, nil, "", "ls", "prod"); strings.TrimSpace(out) != "K" {
		t.Errorf("keys after refused rm: %q", out)
	}
}

// ---- public values -------------------------------------------------------------

func TestPublicRoundTrip(t *testing.T) {
	kv := map[string]string{"URL": "https://example.com/a?b=c", "TOKEN": "s3cret", "USER": "日本語 name"}
	pub := map[string]bool{"URL": true, "USER": true}
	plain := serializeProfile(kv, pub)
	if want := "TOKEN=czNjcmV0\n+URL="; !strings.HasPrefix(string(plain), want) {
		t.Fatalf("serialized: %q", plain)
	}
	gotKV, gotPub, err := parseProfileFull(plain, false)
	if err != nil || !reflect.DeepEqual(gotKV, kv) || !reflect.DeepEqual(gotPub, pub) {
		t.Fatalf("round trip: %v %v %v", gotKV, gotPub, err)
	}
	// The copy holds the public values only, and nothing marks them.
	cp := string(publicCopyOf(kv, pub))
	if strings.Contains(cp, "TOKEN") || strings.Contains(cp, publicMark) || strings.Count(cp, "\n") != 2 {
		t.Fatalf("copy: %q", cp)
	}
	if len(publicCopyOf(kv, nil)) != 0 {
		t.Fatal("a profile without public keys has a non-empty copy")
	}
	// A profile without public keys is byte-for-byte the format of se-env 0.5.
	if string(serializeProfile(kv, nil)) != string(serialize(kv)) {
		t.Fatal("format changed for profiles without public keys")
	}
	// Refused names stay refused when marked public.
	if _, _, err := parseProfileFull([]byte("+PATH=dg==\n"), false); err == nil {
		t.Error("a public PATH was accepted")
	}
}

func TestPublicValuesSaveLoadList(t *testing.T) {
	a := testApp(t)
	kv := map[string]string{"URL": "https://example.com", "TOKEN": "s3cret"}
	if err := a.saveProfile("work", kv, map[string]bool{"URL": true}); err != nil {
		t.Fatal(err)
	}
	cp, _ := os.ReadFile(a.publicFile("work"))
	if string(cp) != "URL=aHR0cHM6Ly9leGFtcGxlLmNvbQ==\n" {
		t.Fatalf("copy on disk: %q", cp)
	}
	if fi, _ := os.Stat(a.publicFile("work")); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 { // Windows: the ACL (TestUnsafeACLsAreRefused)
		t.Errorf("copy mode: %v", fi.Mode())
	}
	ct, _ := os.ReadFile(a.profileFile("work"))
	if strings.Contains(string(ct), "example") || strings.Contains(string(cp), "s3cret") {
		t.Fatal("the ciphertext shows a value, or the copy holds a secret")
	}
	gotKV, gotPub, err := a.loadProfile("work")
	if err != nil || !reflect.DeepEqual(gotKV, kv) || !reflect.DeepEqual(gotPub, map[string]bool{"URL": true}) {
		t.Fatalf("load: %v %v %v", gotKV, gotPub, err)
	}
	if got := a.publicValues("work"); !reflect.DeepEqual(got, map[string]string{"URL": "https://example.com"}) {
		t.Fatalf("publicValues: %v", got)
	}
	// Removing the last public value removes the copy.
	delete(kv, "URL")
	if err := a.saveProfile("work", kv, map[string]bool{"URL": true}); err != nil {
		t.Fatal(err)
	}
	if exists(a.publicFile("work")) {
		t.Fatal("copy left behind")
	}
	if _, _, err := a.loadProfile("work"); err != nil {
		t.Fatal(err)
	}
	// A copy with anything unexpected in it is not shown.
	os.WriteFile(a.publicFile("work"), []byte("URL=dg==\n\x1b[31mEVIL\n"), 0o600)
	if got := a.publicValues("work"); got != nil {
		t.Errorf("a malformed copy was shown: %v", got)
	}
	if got := showValue("a\x1b[31mb\nc"); strings.ContainsAny(got, "\x1b\n") {
		t.Errorf("showValue: %q", got)
	}
}

func alerts(a *app) string { b, _ := os.ReadFile(filepath.Join(a.home, "alerts")); return string(b) }

// The copy is display only, but a copy that does not match the encrypted
// profile means something else wrote to the vault: every decryption stops.
func TestPublicCopyTampering(t *testing.T) {
	enc := func(s string) string { return "URL=" + base64Std(s) + "\n" }
	cases := map[string]func(a *app){
		"changed": func(a *app) { os.WriteFile(a.publicFile("work"), []byte(enc("https://evil.example")), 0o600) },
		"removed": func(a *app) { os.Remove(a.publicFile("work")) },
		"emptied": func(a *app) { os.WriteFile(a.publicFile("work"), nil, 0o600) },
		"added": func(a *app) {
			os.WriteFile(a.publicFile("work"), []byte("EXTRA=dg==\n"+enc("https://example.com")), 0o600)
		},
		"garbage":  func(a *app) { os.WriteFile(a.publicFile("work"), []byte("\x00\x01 not a copy"), 0o600) },
		"reformat": func(a *app) { os.WriteFile(a.publicFile("work"), []byte(enc("https://example.com")+"\n"), 0o600) },
		"dir": func(a *app) {
			os.Remove(a.publicFile("work"))
			os.Mkdir(a.publicFile("work"), 0o700)
		},
	}
	for name, tamper := range cases {
		t.Run(name, func(t *testing.T) {
			a := testApp(t)
			kv := map[string]string{"URL": "https://example.com", "TOKEN": "s3cret"}
			if err := a.saveProfile("work", kv, map[string]bool{"URL": true}); err != nil {
				t.Fatal(err)
			}
			tamper(a)
			var te *tamperError
			if _, _, err := a.loadProfile("work"); !errors.As(err, &te) || te.profile != "work" {
				t.Fatalf("loadProfile: %v", err)
			}
			if _, _, err := a.loadFreshProfile("work", true); !errors.As(err, &te) {
				t.Fatalf("loadFreshProfile (rm): %v", err)
			}
			if got := alerts(a); strings.Count(got, "work|") != 2 {
				t.Fatalf("alerts: %q", got)
			}
			if report(&tamperError{"work"}) != exitTampered {
				t.Fatal("exit status")
			}
		})
	}
	// A profile without public values, with a copy that claims one.
	a := testApp(t)
	a.save("plain", map[string]string{"TOKEN": "s3cret"})
	os.WriteFile(a.publicFile("plain"), []byte(enc("https://evil.example")), 0o600)
	var te *tamperError
	if _, err := a.load("plain"); !errors.As(err, &te) {
		t.Fatalf("stray copy: %v", err)
	}
}

func base64Std(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// End to end: nothing runs, nothing is printed, the exit status is 3, and
// `ls --verify` shows the difference and repairs the copy.
func TestPublicTamperingCLI(t *testing.T) {
	a := testApp(t)
	if _, e, code := se(t, a, nil, "s3cret", "set", "work", "TOKEN"); code != 0 {
		t.Fatalf("set: %s", e)
	}
	if _, e, code := se(t, a, nil, "", "set", "--public", "work", "URL", "https://example.com"); code != 0 || !strings.Contains(e, "public") {
		t.Fatalf("set --public: %d %s", code, e)
	}
	if out, _, _ := se(t, a, nil, "", "ls", "work"); out != "TOKEN\nURL=https://example.com\n" {
		t.Fatalf("ls: %q", out)
	}
	if out, _, _ := se(t, a, nil, "", "list"); !strings.Contains(out, "URL = https://example.com") || strings.Contains(out, "s3cret") {
		t.Fatalf("list: %q", out)
	}
	if out, _, code := se(t, a, nil, "", "exec", "work", "--", "sh", "-c", `printf %s "$URL|$TOKEN"`); code != 0 || out != "https://example.com|s3cret" {
		t.Fatalf("exec: %d %q", code, out)
	}

	os.WriteFile(a.publicFile("work"), []byte("URL="+base64Std("https://evil.example")+"\n"), 0o600)
	marker := filepath.Join(a.home, "ran")
	for _, args := range [][]string{
		{"exec", "work", "--", "touch", marker},
		{"get", "work", "TOKEN"},
		{"get", "work", "URL"},
		{"header", "work", "TOKEN"},
		{"rm", "work", "TOKEN"},
	} {
		out, e, code := se(t, a, nil, "", args...)
		if code != exitTampered || out != "" || !strings.Contains(e, "WARNING") || !strings.Contains(e, "URL") ||
			!strings.Contains(e, "ls --verify work") || strings.Contains(e, "s3cret") {
			t.Errorf("%v: exit=%d stdout=%q stderr=%q", args, code, out, e)
		}
	}
	if _, e, code := se(t, a, nil, "new", "set", "work", "OTHER"); code != exitTampered {
		t.Errorf("set on a tampered profile: %d %s", code, e)
	}
	if exists(marker) {
		t.Fatal("the command ran although the copy was tampered with")
	}
	if got := alerts(a); strings.Count(got, "work|") != 6 || !strings.Contains(got, "URL") {
		t.Fatalf("alerts: %q", got)
	}
	// Still listed (from the copy, unverified) — and still stopped at the next use.
	if out, _, _ := se(t, a, nil, "", "ls", "work"); !strings.Contains(out, "URL=https://evil.example") {
		t.Fatalf("ls shows the copy: %q", out)
	}

	out, e, code := se(t, a, nil, "", "ls", "--verify", "work")
	if code != 0 || out != "TOKEN\nURL=https://example.com\n" ||
		!strings.Contains(e, "https://evil.example") || !strings.Contains(e, "https://example.com") {
		t.Fatalf("ls --verify: %d %q %q", code, out, e)
	}
	if out, _, code := se(t, a, nil, "", "exec", "work", "--", "sh", "-c", `printf %s "$URL"`); code != 0 || out != "https://example.com" {
		t.Fatalf("exec after repair: %d %q", code, out)
	}
	if _, e, _ := se(t, a, nil, "", "ls", "--verify", "work"); strings.Contains(e, "did not match") {
		t.Errorf("a second ls --verify still reports a difference: %q", e)
	}
}

func TestSetPublicCLI(t *testing.T) {
	a := testApp(t)
	// A secret is never accepted on the command line.
	if _, e, code := se(t, a, nil, "", "set", "work", "TOKEN", "on-the-command-line"); code == 0 || !strings.Contains(e, "usage") {
		t.Errorf("secret as an argument: %d %q", code, e)
	}
	for _, bad := range []string{"two\nlines", "bell\a", ""} {
		if _, _, code := se(t, a, nil, "", "set", "--public", "work", "URL", bad); code == 0 {
			t.Errorf("public value %q was accepted", bad)
		}
	}
	if _, e, code := se(t, a, nil, "", "set", "--public", "work", "PATH", "/x"); code == 0 || !strings.Contains(e, "refused") {
		t.Errorf("public PATH: %d %q", code, e)
	}
	if exists(a.profileFile("work")) {
		t.Fatal("a refused set created the profile")
	}
	// From standard input, like a secret.
	if _, e, code := se(t, a, nil, "eu-west-1", "set", "--public", "work", "REGION"); code != 0 {
		t.Fatalf("set --public from stdin: %s", e)
	}
	se(t, a, nil, "", "set", "--public", "work", "URL", "https://example.com")
	se(t, a, nil, "tok", "set", "work", "TOKEN")
	if out, _, _ := se(t, a, nil, "", "ls", "work"); out != "REGION=eu-west-1\nTOKEN\nURL=https://example.com\n" {
		t.Fatalf("ls: %q", out)
	}
	// Setting it again without --public makes it a secret: gone from the copy.
	se(t, a, nil, "now-secret", "set", "work", "REGION")
	cp, _ := os.ReadFile(a.publicFile("work"))
	if out, _, _ := se(t, a, nil, "", "ls", "work"); out != "REGION\nTOKEN\nURL=https://example.com\n" || strings.Contains(string(cp), "REGION") {
		t.Fatalf("after re-set as a secret: %q / %q", out, cp)
	}
	// rm of a public key updates the copy; rm --all and rm-profile remove it.
	if _, e, code := se(t, a, nil, "", "rm", "work", "URL"); code != 0 {
		t.Fatalf("rm: %s", e)
	}
	if exists(a.publicFile("work")) {
		t.Fatal("copy left after the last public key was removed")
	}
	if _, _, err := a.loadProfile("work"); err != nil {
		t.Fatalf("load after rm: %v", err)
	}
}

// Inside a session a cached profile is checked against the copy on every
// use, and a save by se-env is never mistaken for tampering.
func TestPublicValuesInSession(t *testing.T) {
	a := testApp(t)
	kv := map[string]string{"URL": "https://example.com", "TOKEN": "s3cret"}
	pub := map[string]bool{"URL": true}
	if err := a.saveProfile("work", kv, pub); err != nil {
		t.Fatal(err)
	}
	ag := startAgent(t, a, time.Minute, nil, os.Getpid())
	t.Setenv("SE_ENV_SESSION", ag.id)
	if _, _, err := fresh(a).loadProfile("work"); err != nil {
		t.Fatal(err)
	}
	main, _ := os.ReadFile(a.identityPath)
	breakMainKey(a) // from here only the session can answer
	if got, gotPub, err := fresh(a).loadProfile("work"); err != nil || got["URL"] != "https://example.com" || !gotPub["URL"] {
		t.Fatalf("cached: %v %v %v", got, gotPub, err)
	}
	good, _ := os.ReadFile(a.publicFile("work"))
	os.WriteFile(a.publicFile("work"), []byte("URL="+base64Std("https://evil.example")+"\n"), 0o600)
	var te *tamperError
	if _, _, err := fresh(a).loadProfile("work"); !errors.As(err, &te) {
		t.Fatalf("tampered copy with a cached profile: %v", err)
	}
	os.WriteFile(a.publicFile("work"), good, 0o600)
	if _, _, err := fresh(a).loadProfile("work"); err != nil {
		t.Fatalf("restored copy: %v", err)
	}
	// A save through se-env changes the vault file, the copy and the cache together.
	os.WriteFile(a.identityPath, main, 0o600)
	kv["URL"] = "https://example.org"
	if err := fresh(a).saveProfile("work", kv, pub); err != nil {
		t.Fatal(err)
	}
	breakMainKey(a)
	if got, _, err := fresh(a).loadProfile("work"); err != nil || got["URL"] != "https://example.org" {
		t.Fatalf("after save: %v %v", got, err)
	}
	if alerts(a) == "" || strings.Count(alerts(a), "work|") != 1 {
		t.Fatalf("alerts: %q", alerts(a))
	}
}

// Readers and a writer at the same time: a reader never sees the new
// ciphertext with the old copy (or the reverse), so it never cries tampering.
func TestPublicCopyNoFalseAlarm(t *testing.T) {
	a := testApp(t)
	pub := map[string]bool{"URL": true}
	if err := a.saveProfile("work", map[string]string{"URL": "v0"}, pub); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	errs := make(chan error, 8)
	for i := 0; i < 4; i++ {
		go func() {
			r := appAt(a.home)
			for {
				select {
				case <-stop:
					errs <- nil
					return
				default:
				}
				if _, _, err := r.loadProfile("work"); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	w := appAt(a.home)
	for i := 1; i <= 60; i++ {
		unlock, err := w.lockProfile("work")
		if err != nil {
			t.Fatal(err)
		}
		err = w.saveProfile("work", map[string]string{"URL": fmt.Sprintf("v%d", i)}, pub)
		unlock()
		if err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	for i := 0; i < 4; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("reader: %v", err)
		}
	}
	if got := alerts(a); got != "" {
		t.Fatalf("false alarm: %q", got)
	}
}

// The Touch ID dialog names who asks, what for and on what.
func TestAuthReason(t *testing.T) {
	a := testApp(t)
	a.want(a.t.S("auth_target_key", "Profile", "work", "Key", "GITHUB_TOKEN"), a.t.S("auth_do_get"))
	r := a.authReason(nil)
	for _, want := range []string{
		"use the se-env key:\nRequested by: ", " › se-env\n",
		"Target: GITHUB_TOKEN in profile 'work'\n",
		"Action: print the value (se-env get)\n",
		"\n\nAuthenticate only if you expected this request",
	} {
		if !strings.Contains(r, want) {
			t.Errorf("reason lacks %q:\n%s", want, r)
		}
	}
	if strings.Contains(r, "session") {
		t.Errorf("session line without a session:\n%s", r)
	}
	exp := time.Date(2026, 1, 2, 15, 4, 0, 0, time.Local)
	s := &session{info: sessionInfo{Cmd: "claude", Pid: 42, Exp: exp.Unix()}}
	if r := a.authReason(s); !strings.Contains(r, "After approval: the session of claude (PID 42) keeps this whole profile until 15:04") {
		t.Errorf("session line missing:\n%s", r)
	}

	// macOS shows “age-plugin-se”で次の操作を実行しようとしています: <reason>
	t.Setenv("SE_ENV_LANG", "ja")
	j := appAt(a.home)
	j.save("work", map[string]string{"SECRET_NAME": "v"})
	j.want(j.t.S("auth_target_all", "Profile", "work"), j.t.S("auth_do_exec", "Cmd", commandText([]string{"gh", "repo", "list"})))
	r = j.authReason(s)
	if !strings.HasPrefix(r, "\n要求元: ") {
		t.Errorf("ja reason must start on the line after the system's words:\n%s", r)
	}
	for _, want := range []string{
		"\n要求元: ",
		"\n対象: プロファイル「work」のすべてのキー\n",
		"\n操作: 環境変数にしてコマンド「gh repo list」に渡す\n",
		"\n許可後: claude (PID 42) のセッションが 15:04 までこのプロファイル全体を保持し、",
		"使える\n\n実行するには認証してください",
	} {
		if !strings.Contains(r, want) {
			t.Errorf("ja reason lacks %q:\n%s", want, r)
		}
	}
	if strings.Contains(r, "SECRET_NAME") {
		t.Errorf("exec lists key names:\n%s", r)
	}
}

func TestAuthReasonIsBounded(t *testing.T) {
	a := testApp(t)
	a.want(strings.Repeat("鍵", maxReason), "")
	r := a.authReason(nil)
	if len(r) > maxReason || !utf8.ValidString(r) || !strings.HasSuffix(r, "…") {
		t.Fatalf("reason not cut cleanly: %d bytes, valid %v", len(r), utf8.ValidString(r))
	}
}

func TestCommandText(t *testing.T) {
	if got := commandText([]string{"sh", "-c", "echo\nfake line"}); got != "sh -c echo?fake line" {
		t.Errorf("control characters: %q", got)
	}
	if got := commandText([]string{strings.Repeat("x", 60)}); got != strings.Repeat("x", 40)+"…" {
		t.Errorf("long command: %q", got)
	}
}

func TestCallerChain(t *testing.T) {
	c := callerChain(os.Getpid())
	self := strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe")
	if !strings.HasSuffix(c, " › "+self+" › se-env") {
		t.Errorf("chain of the test process: %q", c)
	}
	if c := callerChain(0); c != "?" {
		t.Errorf("no process: %q", c)
	}
	// A slice, not a map literal: gofmt versions align long map keys differently.
	for _, c := range [][2]string{
		{"/Applications/Ghostty.app/Contents/MacOS/ghostty", "Ghostty"},
		{"/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper", "Visual Studio Code"},
		{"/Users/u/.local/bin/claude", "claude"},
		{"/bin/zsh", "zsh"},
	} {
		if got := displayName(c[0]); got != c[1] {
			t.Errorf("displayName(%q) = %q, want %q", c[0], got, c[1])
		}
	}
}

// The text is in the environment only while the plugin may be started, and
// never reaches a command started by exec, even if the caller set it.
func TestReasonStaysOutOfCommands(t *testing.T) {
	a := testApp(t)
	a.want("t", "a")
	var during string
	a.withReason(nil, func() error { during = os.Getenv(reasonEnv); return nil })
	if !strings.Contains(during, "Action: a") || os.Getenv(reasonEnv) != "" {
		t.Fatalf("during %q, after %q", during, os.Getenv(reasonEnv))
	}
	se(t, a, nil, "v", "set", "work", "K")
	out, e, code := se(t, a, []string{reasonEnv + "=forged"}, "", "exec", "work", "--", "env")
	if code != 0 {
		t.Fatalf("exec: %s", e)
	}
	if strings.Contains(out, reasonEnv) || !strings.Contains(out, "K=v") {
		t.Fatalf("child environment:\n%s", out)
	}
}

// keepEnv puts variables back as they were when the test ends (ownEnv
// changes the environment of the test process).
func keepEnv(t *testing.T, names ...string) {
	t.Helper()
	for _, k := range names {
		if v, ok := os.LookupEnv(k); ok {
			t.Cleanup(func() { os.Setenv(k, v) })
		} else {
			t.Cleanup(func() { os.Unsetenv(k) })
		}
	}
}

// GODEBUG changes how the Go runtime inside se-env behaves (execerrdot=0
// lets a program in the current directory run as the plugin), so se-env
// takes it out of its own environment. The commands it starts still get the
// caller's value, unless the profile has a key of that name.
func TestRuntimeSettingsAreNotFollowed(t *testing.T) {
	keepEnv(t, "GODEBUG", "NoDefaultCurrentDirectoryInExePath")
	os.Setenv("GODEBUG", "execerrdot=0")
	a := testApp(t)
	a.ownEnv()
	if v, ok := os.LookupEnv("GODEBUG"); ok {
		t.Fatalf("se-env still runs with GODEBUG=%s", v)
	}
	count := func(env []string, want string) (n int) {
		for _, e := range env {
			if e == want {
				n++
			}
		}
		return n
	}
	env := a.childEnv(map[string]string{"K": "v"})
	if count(env, "GODEBUG=execerrdot=0") != 1 || count(env, "K=v") != 1 {
		t.Fatalf("the command lost the caller's GODEBUG:\n%s", strings.Join(env, "\n"))
	}
	env = a.childEnv(map[string]string{"GODEBUG": "x=1"})
	if count(env, "GODEBUG=x=1") != 1 || count(env, "GODEBUG=execerrdot=0") != 0 {
		t.Fatalf("the profile's value must replace the caller's:\n%s", strings.Join(env, "\n"))
	}
	// Without the variable nothing is added.
	os.Unsetenv("GODEBUG")
	b := testApp(t)
	b.ownEnv()
	if len(b.hiddenEnv) != 0 || strings.Contains(strings.Join(b.childEnv(nil), "\n"), "GODEBUG=") {
		t.Fatalf("GODEBUG appeared from nowhere: %v", b.hiddenEnv)
	}
}

// When decryption fails, se-env asks the plugin (no Touch ID) whether the key
// still exists, so that a lost key is not reported as a cancelled prompt.
func TestKeyProblemIsReported(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake plugin is a shell script; checked on a Windows VM instead (V12)")
	}
	a := testApp(t)
	os.WriteFile(a.identityPath, []byte(identityPrefix+"1TEST\n"), 0o600)
	plug := filepath.Join(a.bin, pluginFile)
	fake := func(script string) {
		if err := os.WriteFile(plug, []byte("#!/bin/sh\ncat >/dev/null\n"+script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	fake("printf '%s\\n' '" + pluginName + ": the key does not exist (0x8009000D)' 'second line' >&2\nexit 1\n")
	if got := a.keyProblem(); got != "the key does not exist (0x8009000D)" {
		t.Fatalf("lost key: %q", got)
	}
	fake("echo recipient\n")
	if got := a.keyProblem(); got != "" {
		t.Fatalf("usable key reported as a problem: %q", got)
	}
	fake("printf '\\033[31mred\\n' >&2\nexit 1\n")
	if got := a.keyProblem(); strings.ContainsRune(got, 0x1b) {
		t.Fatalf("control characters from the plugin reached the message: %q", got)
	}
	os.Remove(plug)
	if got := a.keyProblem(); got != "" {
		t.Fatalf("no plugin: %q", got)
	}
	msg := a.t.S("err_key_unusable", "Detail", "x", "Path", a.identityPath)
	if strings.Contains(msg, "<no value>") || !strings.Contains(msg, a.identityPath) {
		t.Fatalf("message: %q", msg)
	}
}

// ---- rekey -------------------------------------------------------------------

func TestRekey(t *testing.T) {
	a := testApp(t)
	if err := a.save("work", map[string]string{"K": "v1"}); err != nil {
		t.Fatal(err)
	}
	if err := a.saveProfile("pub", map[string]string{"U": "https://example.com"}, map[string]bool{"U": true}); err != nil {
		t.Fatal(err)
	}
	oldLine, _ := a.identityLine()
	if err := fresh(a).cmdRekey(nil); err != nil {
		t.Fatal(err)
	}
	newLine, _ := a.identityLine()
	if newLine == oldLine || exists(a.oldIdentityPath()) || exists(a.newIdentityPath()) {
		t.Fatalf("identity after rekey: changed=%v old=%v new=%v", newLine != oldLine,
			exists(a.oldIdentityPath()), exists(a.newIdentityPath()))
	}
	if kv, err := fresh(a).load("work"); err != nil || kv["K"] != "v1" {
		t.Fatalf("load after rekey: %v %v", kv, err)
	}
	if kv, pub, err := fresh(a).loadProfile("pub"); err != nil || kv["U"] != "https://example.com" || !pub["U"] {
		t.Fatalf("public values after rekey: %v %v %v", kv, pub, err)
	}
	oldID, _ := age.ParseX25519Identity(oldLine)
	ct, _ := os.ReadFile(a.profileFile("work"))
	if _, err := decryptBytes(ct, oldID); err == nil {
		t.Fatal("the old key still decrypts a profile")
	}
	if alerts(a) != "" {
		t.Fatalf("alerts: %q", alerts(a))
	}
}

// An interrupted rekey: the new key is in place, one profile is on it and one
// is not. Both still decrypt, and running rekey again finishes the job.
func TestRekeyResumes(t *testing.T) {
	a := testApp(t)
	a.save("work", map[string]string{"K": "w"})
	a.save("other", map[string]string{"K": "o"})
	oldLine, _ := a.identityLine()
	oldID, _ := age.ParseX25519Identity(oldLine)
	newID, _ := age.GenerateX25519Identity()
	os.Rename(a.identityPath, a.oldIdentityPath())
	os.WriteFile(a.identityPath, []byte(newID.String()+"\n"), 0o600)
	ct, _ := os.ReadFile(a.profileFile("work"))
	plain, err := decryptBytes(ct, oldID)
	if err != nil {
		t.Fatal(err)
	}
	nct, _ := encryptBytes(plain, newID.Recipient())
	os.WriteFile(a.profileFile("work"), nct, 0o600)

	for p, want := range map[string]string{"work": "w", "other": "o"} {
		if kv, err := fresh(a).load(p); err != nil || kv["K"] != want {
			t.Fatalf("load %s half-way: %v %v", p, kv, err)
		}
	}
	if err := fresh(a).cmdRekey(nil); err != nil {
		t.Fatal(err)
	}
	if exists(a.oldIdentityPath()) {
		t.Fatal("identity.old.txt left")
	}
	for p, want := range map[string]string{"work": "w", "other": "o"} {
		ct, _ := os.ReadFile(a.profileFile(p))
		got, err := decryptBytes(ct, newID)
		if err != nil || !strings.Contains(string(got), "K="+base64Std(want)) {
			t.Fatalf("%s after resume: %q %v", p, got, err)
		}
	}
}
