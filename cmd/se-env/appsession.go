package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"
)

// Sessions for applications, and opening a session again.
//
// `se-env session` covers what it starts. A desktop application or an editor
// (Claude, Visual Studio Code) is started by macOS, so nothing it runs is
// inside such a session. `se-env app add` registers an application instead:
// the first se-env below its process starts an agent for that process, the
// agent asks for Touch ID once, and until the TTL ends it serves the
// registered profiles to the descendants of that process.
//
// Differences from the agent of `se-env session`:
//   - It is not an ancestor of its clients. A client accepts it only if it runs
//     the same se-env program (dialAgent).
//   - It decrypts by itself. A client never hands it a plaintext, and the
//     dialog's text does not depend on anything a client says.
//   - It only reads: `set` asks for Touch ID (cmdSet).

const (
	defaultAppTTL = "1h"
	maxAppTTL     = 8 * time.Hour
	// After a refused Touch ID, requests that come by themselves are refused
	// for this long. An application often starts many helpers in a row.
	deniedPause = 10 * time.Second
	fileKeySize = 16
)

// ---- registered applications ---------------------------------------------------

// appReg is one registered application.
type appReg struct {
	Path     string   `json:"path"` // the bundle: /Applications/Claude.app
	Profiles []string `json:"profiles"`
	TTL      int64    `json:"ttl"`            // seconds
	Lang     string   `json:"lang,omitempty"` // the dialog's language: applications do not see the shell's settings
}

func (r *appReg) name() string { return printable(strings.TrimSuffix(filepath.Base(r.Path), ".app")) }

func (r *appReg) valid() bool {
	if !filepath.IsAbs(r.Path) || filepath.Clean(r.Path) != r.Path || !strings.HasSuffix(r.Path, ".app") ||
		len(r.Profiles) == 0 || r.TTL <= 0 || r.TTL > int64(maxAppTTL/time.Second) {
		return false
	}
	for _, p := range r.Profiles {
		if !reProfile.MatchString(p) {
			return false
		}
	}
	return true
}

// runs reports whether exe is the application's own program.
func (r *appReg) runs(exe string) bool {
	return exe != "" && filepath.Dir(exe) == filepath.Join(r.Path, "Contents", "MacOS")
}

func (a *app) appsFile() string { return filepath.Join(a.home, "apps.json") }

// apps reads the registered applications. The file is not authenticated; what
// it leads to is shown in the Touch ID dialog before anything is decrypted.
func (a *app) apps() ([]appReg, error) {
	b, err := os.ReadFile(a.appsFile())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var regs []appReg
	if err == nil {
		err = json.Unmarshal(b, &regs)
	}
	if err != nil {
		return nil, a.fail("err_apps_file", "Path", a.appsFile())
	}
	for i := range regs {
		if !regs[i].valid() {
			return nil, a.fail("err_apps_file", "Path", a.appsFile())
		}
	}
	return regs, nil
}

func (a *app) saveApps(regs []appReg) error {
	b, err := json.MarshalIndent(regs, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(a.appsFile(), append(b, '\n'))
}

// appOf finds the registered application that pid runs under: the outermost
// ancestor that is one.
func (a *app) appOf(pid int) (reg *appReg, root int, started time.Time) {
	if !appSessions {
		return nil, 0, time.Time{}
	}
	regs, err := a.apps()
	if err != nil || len(regs) == 0 {
		return nil, 0, time.Time{}
	}
	for i := 0; i < 256 && pid > 1; i++ {
		ppid, st, err := procInfo(pid)
		if err != nil {
			break
		}
		exe := procExe(pid)
		for j := range regs {
			if regs[j].runs(exe) {
				reg, root, started = &regs[j], pid, st
			}
		}
		pid = ppid
	}
	return reg, root, started
}

// appSessionID names the session of one running application. Another instance
// of it, or the same one after a restart, has another session.
func appSessionID(root int, started time.Time) string {
	return sumHex([]byte(fmt.Sprintf("app %d %d", root, started.UnixNano())))[:16]
}

// ---- client --------------------------------------------------------------------

// appSession returns the session of the application this process runs under,
// or nil. With start, an agent is started if there is none.
func (a *app) appSession(start bool) *session {
	reg, root, started := a.appOf(os.Getpid())
	if reg == nil {
		return nil
	}
	id := appSessionID(root, started)
	s := a.dialAppSession(id, reg)
	if s != nil || !start {
		return s
	}
	if secureDir(a.runDir) != nil {
		return nil
	}
	f, err := os.OpenFile(filepath.Join(a.runDir, ".app.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil
	}
	defer f.Close()
	if lockFile(f, true) != nil {
		return nil
	}
	if s = a.dialAppSession(id, reg); s != nil { // another se-env started it meanwhile
		return s
	}
	cmd := exec.Command(a.exe, "__app-agent", strconv.Itoa(root))
	cmd.Env = a.agentEnv(reg)
	if cmd.Run() != nil {
		return nil
	}
	return a.dialAppSession(id, reg)
}

func (a *app) dialAppSession(id string, reg *appReg) *session {
	path := a.sockPath(id)
	rs, err := a.ask(path, request{Op: "status"}, appAgent)
	if err != nil || !rs.OK || rs.Info == nil || rs.Info.ID != id || !rs.Info.Member || rs.Info.App != reg.Path {
		return nil
	}
	return &session{a: a, id: id, path: path, info: *rs.Info, kind: appAgent}
}

// currentSession is the session se-env uses here: the one it was started in,
// otherwise the application's.
func (a *app) currentSession(start bool) *session {
	if s := a.activeSession(); s != nil {
		return s
	}
	return a.appSession(start)
}

// agentEnv is the environment of an application's agent: only what it needs,
// not what the program that happens to ask first was started with.
func (a *app) agentEnv(reg *appReg) []string {
	env := []string{"PATH=" + a.origPath}
	for _, k := range agentEnvNames {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return append(env, "SE_ENV_LANG="+reg.Lang)
}

var agentEnvNames = []string{"HOME", "USER", "LOGNAME", "TMPDIR"}

// loadFromApp gets a profile from the application's session. done is false
// when that session does not cover it: decrypt as if there were none.
func (a *app) loadFromApp(p string, allowUnsafe bool) (l *loaded, done bool, err error) {
	for try := 0; try < 3; try++ {
		s := a.appSession(true)
		if s == nil {
			return nil, false, nil
		}
		covered := false
		for _, o := range s.info.Only {
			covered = covered || o == p
		}
		if !covered {
			return nil, false, nil
		}
		ac, err := a.dialAgent(s.path, appAgent)
		if err != nil {
			continue // the agent has just stopped
		}
		rs, err := ac.call(request{Op: "acquire", Profile: p}, 0)
		ac.c.Close()
		if err != nil {
			continue
		}
		if rs.Denied {
			return nil, true, a.decryptError()
		}
		if !rs.OK || !rs.Hit {
			return nil, false, nil
		}
		ct, pubCopy, err := a.snapshot(p)
		if err == nil && rs.Sum != sumHex(ct) { // the vault changed after the agent answered
			wipe(rs.Data)
			continue
		}
		if err == nil {
			l, err = a.parseLoaded(p, rs.Data, pubCopy, allowUnsafe)
		}
		wipe(rs.Data)
		return l, true, err
	}
	return nil, false, nil
}

// unlock — open the session again, or for another full TTL, with Touch ID.
func (a *app) cmdUnlock(args []string) error {
	if len(args) != 0 {
		return a.fail("usage_unlock")
	}
	if err := a.requireInit(); err != nil {
		return err
	}
	s := a.currentSession(true)
	if s == nil {
		return a.fail("err_unlock_no_session")
	}
	ac, err := a.dialAgent(s.path, s.kind)
	if err != nil {
		return a.fail("err_session_unreachable")
	}
	defer ac.c.Close()
	rs, err := ac.call(request{Op: "open"}, 0)
	switch {
	case err != nil:
		return a.fail("err_session_unreachable")
	case !rs.OK || rs.Info == nil:
		return a.decryptError()
	}
	cleanInfo(rs.Info)
	fmt.Fprintln(os.Stderr, "se-env: "+a.t.S("msg_unlocked",
		"Expires", whenText(time.Unix(rs.Info.Exp, 0), time.Now()), "Scope", a.scopeText(*rs.Info)))
	return nil
}

// ---- file keys: several profiles with one Touch ID -------------------------------

// Each use of the Secure Enclave key asks for Touch ID, and each profile is a
// file of its own. A bundle holds the age file keys of several profiles,
// encrypted to the same Secure Enclave key, so decrypting it is one use. A
// file key opens exactly the ciphertext it belongs to, and age checks that; a
// profile that changed since is decrypted with the key as usual.
type bundle struct {
	Sums []string `json:"sums"` // SHA-256 of the vault files whose keys are inside; a hint
	Data []byte   `json:"data"` // age: JSON object, SHA-256 -> file key
}

func wipeKeys(keys map[string][]byte) {
	for _, k := range keys {
		wipe(k)
	}
}

// newBundle encrypts file keys (no Touch ID). nil if there is nothing to gain.
func (a *app) newBundle(keys map[string][]byte) *bundle {
	if len(keys) < 2 {
		return nil
	}
	r, err := a.recipient()
	if err != nil {
		return nil
	}
	plain, err := json.Marshal(keys)
	if err != nil {
		return nil
	}
	defer wipe(plain)
	b := &bundle{}
	for sum := range keys {
		b.Sums = append(b.Sums, sum)
	}
	sort.Strings(b.Sums)
	if b.Data, err = encryptBytes(plain, r); err != nil {
		return nil
	}
	return b
}

func (b *bundle) covers(sums map[string]bool) (n int) {
	if b != nil {
		for _, s := range b.Sums {
			if sums[s] {
				n++
			}
		}
	}
	return n
}

// bundleFile keeps the bundle of a registered application.
func (a *app) bundleFile(reg *appReg) string {
	return filepath.Join(a.vault, "."+sumHex([]byte(reg.Path))[:16]+".bundle")
}

func (a *app) readBundle(reg *appReg) *bundle {
	raw, err := os.ReadFile(a.bundleFile(reg))
	if err != nil {
		return nil
	}
	var b bundle
	if json.Unmarshal(raw, &b) != nil {
		return nil
	}
	return &b
}

func (a *app) writeBundle(reg *appReg, b *bundle) {
	if b == nil {
		os.Remove(a.bundleFile(reg))
		return
	}
	if raw, err := json.Marshal(b); err == nil {
		_ = writeAtomic(a.bundleFile(reg), raw) // without it, the next open asks more often
	}
}

type opened struct {
	sum        string
	plain, key []byte
}

func wipeOpened(m map[string]opened) {
	for _, o := range m {
		wipe(o.plain)
		wipe(o.key)
	}
}

// openProfiles decrypts several profiles, with one Touch ID when b holds their
// file keys. A profile that does not exist or is damaged is left out. An error
// means Touch ID was refused or the key failed. asked tells whether the user
// was asked at all.
func (a *app) openProfiles(names []string, b *bundle, text string) (out map[string]opened, asked bool, err error) {
	out = map[string]opened{}
	cts, sums := map[string][]byte{}, map[string]bool{}
	for _, p := range names {
		if !exists(a.profileFile(p)) {
			continue
		}
		ct, _, err := a.snapshot(p)
		if err != nil {
			continue
		}
		if _, err := age.ExtractHeader(bytes.NewReader(ct)); err != nil {
			continue
		}
		cts[p] = ct
		sums[sumHex(ct)] = true
	}
	keys := map[string][]byte{}
	defer func() {
		wipeKeys(keys)
		if err != nil {
			wipeOpened(out)
			out = nil
		}
	}()
	if b.covers(sums) >= 2 {
		if _, herr := age.ExtractHeader(bytes.NewReader(b.Data)); herr == nil {
			plain, fk, derr := a.decryptText(b.Data, text)
			if derr != nil {
				return out, true, derr
			}
			asked = true
			_ = json.Unmarshal(plain, &keys)
			wipe(plain)
			wipe(fk)
		}
	}
	for _, p := range names {
		ct := cts[p]
		if _, done := out[p]; ct == nil || done {
			continue
		}
		sum := sumHex(ct)
		if k := keys[sum]; len(k) == fileKeySize {
			if plain, kerr := decryptBytes(ct, age.NewInjectedFileKeyIdentity(k)); kerr == nil {
				out[p] = opened{sum, plain, append([]byte(nil), k...)}
				continue
			}
		}
		asked = true
		plain, fk, derr := a.decryptText(ct, text)
		if derr != nil {
			return out, true, derr
		}
		out[p] = opened{sum, plain, fk}
	}
	return out, asked, nil
}

// ---- agent: opening ----------------------------------------------------------------

// flight is one open in progress; whoever asks meanwhile shares its outcome.
type flight struct {
	done chan struct{}
	ok   bool
}

func (ag *agent) rootAlive() bool {
	_, started, err := procInfo(ag.root)
	return err == nil && started.Equal(ag.rootStart)
}

// idle: past the TTL and not asking for Touch ID.
func (ag *agent) idle() bool {
	ag.mu.Lock()
	defer ag.mu.Unlock()
	return ag.flight == nil && !time.Now().Before(ag.exp)
}

// acquireApp answers "acquire" in the session of an application.
func (ag *agent) acquireApp(peer int, p string) response {
	for try := 0; try < 2; try++ {
		if data, sum, ok := ag.lookup(p); ok {
			return response{OK: true, Hit: true, Sum: sum, Data: data}
		}
		if try == 0 && !ag.open(peer, false) {
			return response{Denied: true}
		}
	}
	return response{} // damaged, or gone: the client finds out by itself
}

// open asks for Touch ID and fills the cache. peer is the process that asked.
// With force the user is asked even if nothing is missing, and the TTL starts
// again (`se-env unlock`).
func (ag *agent) open(peer int, force bool) bool {
	ag.mu.Lock()
	if f := ag.flight; f != nil {
		ag.mu.Unlock()
		<-f.done
		return f.ok
	}
	if ag.closed || (!force && time.Now().Before(ag.deniedUntil)) {
		ag.mu.Unlock()
		return false
	}
	f := &flight{done: make(chan struct{})}
	ag.flight = f
	ag.mu.Unlock()

	ag.extending.Lock() // after an extension that is asking now
	f.ok = ag.fill(peer, force)
	ag.extending.Unlock()

	ag.mu.Lock()
	ag.flight = nil
	ag.deniedUntil = time.Time{}
	if !f.ok {
		ag.deniedUntil = time.Now().Add(deniedPause)
	}
	ag.mu.Unlock()
	close(f.done)
	return f.ok
}

// fill does the work of open. Only one runs at a time.
func (ag *agent) fill(peer int, force bool) bool {
	a := ag.a
	names, b := ag.only, (*bundle)(nil)
	if ag.app == nil || ag.over() {
		ag.wipeAll() // `se-env session`: seals the file keys, so that one Touch ID is enough
	}
	if ag.app != nil {
		b = a.readBundle(ag.app)
	} else {
		ag.mu.Lock()
		names, b = ag.names, ag.bundle
		ag.mu.Unlock()
	}

	var need []string
	for _, p := range names {
		data, _, ok := ag.lookup(p)
		wipe(data)
		if force || !ok {
			need = append(need, p)
		}
	}
	ag.mu.Lock()
	exp := ag.exp
	if force || len(ag.entries) == 0 { // not when only a changed profile is read again
		if e := time.Now().Add(ag.ttl).Round(0); e.After(exp) { // never shortens what `session extend` gave
			exp = e
		}
	}
	ag.mu.Unlock()

	text := ag.openText(peer, need, exp)
	got, asked, err := a.openProfiles(need, b, text)
	if err != nil {
		return false
	}
	defer wipeOpened(got)
	if !asked && force && !ag.prove(text) { // nothing to decrypt: still the user's decision
		return false
	}
	ag.mu.Lock()
	if ag.closed {
		ag.mu.Unlock()
		return false
	}
	ag.exp = exp
	for p, o := range got {
		ag.storeLocked(p, o.sum, o.plain, o.key, false)
	}
	keys, sums := map[string][]byte{}, map[string]bool{}
	for _, e := range ag.entries {
		if k, ok := openSecret(e.key); ok && len(k) == fileKeySize {
			keys[e.sum], sums[e.sum] = k, true
		}
	}
	ag.mu.Unlock()
	if ag.app != nil && (b.covers(sums) != len(sums) || len(b.Sums) != len(sums)) {
		a.writeBundle(ag.app, a.newBundle(keys))
	}
	wipeKeys(keys)
	return true
}

// openText is the dialog's text for open. It uses only what the agent knows
// itself: the kernel's view of who asks, and this session's own settings.
func (ag *agent) openText(peer int, names []string, exp time.Time) string {
	a := ag.a
	target := a.t.S("auth_target_unlock")
	if len(names) > 0 {
		target = a.t.S("auth_target_all", "Profile", strings.Join(names, ", "))
	}
	who, action := a.cmdText(*ag.info(false), " "), a.t.S("auth_do_unlock")
	if ag.app != nil {
		who, action = ag.app.name(), a.t.S("auth_do_open_app", "App", ag.app.name(), "Path", showValue(ag.app.Path))
	}
	return a.reasonText(peerChain(peer), target, action,
		"\n"+a.t.S("auth_reason_open", "Who", who, "Expires", whenText(exp, time.Now())))
}

// __app-agent <pid>      start the agent of an application, wait until it listens
// __app-agent <pid> run  be that agent
//
// Two steps, so that the agent does not stay a child of the se-env that asked
// first: that one may be killed when its caller stops waiting, and the user
// can still approve.
func (a *app) cmdAppAgent(args []string) error {
	if len(args) == 0 || !appSessions {
		return exitCode(1)
	}
	pid, err := strconv.Atoi(args[0])
	if err != nil {
		return exitCode(1)
	}
	if len(args) == 1 {
		r, w, err := os.Pipe()
		if err != nil {
			return err
		}
		cmd := exec.Command(a.exe, "__app-agent", args[0], "run")
		cmd.Env = a.childEnv(nil)
		cmd.Dir = "/"
		cmd.ExtraFiles = []*os.File{w}
		detach(cmd)
		if err := cmd.Start(); err != nil {
			return err
		}
		w.Close()
		if n, _ := r.Read(make([]byte, 1)); n != 1 {
			return exitCode(1)
		}
		return nil
	}

	ready := os.NewFile(3, "ready")
	if err := a.requireInit(); err != nil {
		return err
	}
	reg, root, started := a.appOf(pid)
	if reg == nil || root != pid {
		return exitCode(1)
	}
	ag, err := a.newAgentID(appSessionID(root, started), time.Duration(reg.TTL)*time.Second, reg.Profiles, reg.name())
	if err != nil {
		return err
	}
	ag.app, ag.root, ag.rootStart = reg, root, started
	if err := ag.serve(root); err != nil {
		return err
	}
	if _, err := ready.Write([]byte("1")); err != nil {
		ag.shutdown()
		return err
	}
	ready.Close()
	<-ag.done
	stopChildren()                     // a Touch ID dialog nobody waits for any more
	time.Sleep(200 * time.Millisecond) // answers being written
	return nil
}

// ---- app add / list / rm -----------------------------------------------------------

func (a *app) cmdApp(args []string) error {
	if !appSessions {
		return a.fail("err_app_unsupported")
	}
	sub := "list"
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "list", "ls":
		return a.appList()
	case "add":
		return a.appAdd(args)
	case "rm":
		return a.appRm(args)
	}
	return a.fail("usage_app")
}

// findApp turns "Claude" or a path into the path of an application bundle.
func (a *app) findApp(name string) (string, error) {
	var try []string
	if strings.Contains(name, "/") {
		p, err := filepath.Abs(name)
		if err != nil {
			return "", err
		}
		try = []string{p}
	} else {
		n := strings.TrimSuffix(name, ".app") + ".app"
		try = []string{filepath.Join("/Applications", n)}
		if h, err := os.UserHomeDir(); err == nil {
			try = append(try, filepath.Join(h, "Applications", n))
		}
	}
	for _, p := range try {
		r, err := filepath.EvalSymlinks(p)
		if err == nil && strings.HasSuffix(r, ".app") && exists(filepath.Join(r, "Contents", "MacOS")) {
			return r, nil
		}
	}
	return "", a.fail("err_app_not_found", "Name", showValue(name))
}

// app add [--ttl 1h] <app> <profile>...
func (a *app) appAdd(args []string) error {
	ttl := defaultAppTTL
	var pos []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--ttl" {
			if i+1 >= len(args) {
				return a.fail("err_option_value", "Opt", args[i])
			}
			i++
			ttl = args[i]
		} else {
			pos = append(pos, args[i])
		}
	}
	if len(pos) < 2 {
		return a.fail("usage_app")
	}
	if err := a.requireInit(); err != nil {
		return err
	}
	d, ok := parseTTL(ttl)
	if !ok || d > maxAppTTL {
		return a.fail("err_invalid_app_ttl", "Value", ttl)
	}
	path, err := a.findApp(pos[0])
	if err != nil {
		return err
	}
	reg := appReg{Path: path, TTL: int64(d / time.Second), Lang: a.t.lang}
	seen := map[string]bool{}
	for _, p := range pos[1:] {
		if err := a.checkProfile(p); err != nil {
			return err
		}
		if err := a.requireProfile(p); err != nil {
			return err
		}
		if !seen[p] {
			seen[p] = true
			reg.Profiles = append(reg.Profiles, p)
		}
	}
	if !reg.valid() {
		return a.fail("err_app_not_found", "Name", showValue(pos[0]))
	}
	regs, err := a.apps()
	if err != nil {
		return err
	}
	// Decrypting each profile once is the user's approval, and gives the file
	// keys that let the application open all of them with one Touch ID.
	if len(reg.Profiles) > 1 {
		fmt.Fprintln(os.Stderr, a.t.S("msg_app_add_prompts", "Count", len(reg.Profiles)))
	}
	minutes := int(d / time.Minute)
	if minutes == 0 {
		minutes = 1
	}
	scope := strings.Join(reg.Profiles, ", ")
	text := a.reasonText(callerChain(os.Getppid()), a.t.S("auth_target_all", "Profile", scope),
		a.t.S("auth_do_app_add", "App", reg.name(), "Path", showValue(path), "Minutes", minutes), "")
	got, asked, err := a.openProfiles(reg.Profiles, nil, text)
	if err != nil {
		return err
	}
	if !asked {
		return a.fail("err_decrypt_failed")
	}
	keys := map[string][]byte{}
	for _, o := range got {
		keys[o.sum] = o.key
	}
	b := a.newBundle(keys)
	wipeOpened(got)

	out := []appReg{reg}
	for _, r := range regs {
		if r.Path != path {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	if err := a.saveApps(out); err != nil {
		return err
	}
	a.writeBundle(&reg, b)
	a.endAppSessions(path)
	fmt.Fprintln(os.Stderr, a.t.S("msg_app_added", "App", reg.name(), "Path", showValue(path), "Scope", scope, "Minutes", minutes))
	return nil
}

func (a *app) appList() error {
	regs, err := a.apps()
	if err != nil {
		return err
	}
	if len(regs) == 0 {
		fmt.Println(a.t.S("app_none"))
		return nil
	}
	for i := range regs {
		fmt.Println(a.t.S("app_item", "App", regs[i].name(), "Path", showValue(regs[i].Path),
			"Scope", strings.Join(regs[i].Profiles, ", "), "Minutes", (regs[i].TTL+59)/60))
	}
	return nil
}

// app rm <app> — no Touch ID: it only takes access away.
func (a *app) appRm(args []string) error {
	if len(args) != 1 {
		return a.fail("usage_app")
	}
	regs, err := a.apps()
	if err != nil {
		return err
	}
	// By name too, for an application that is not installed any more.
	abs, _ := filepath.Abs(args[0])
	if p, err := a.findApp(args[0]); err == nil {
		abs = p
	}
	var keep, gone []appReg
	for _, r := range regs {
		if r.Path == abs || strings.TrimSuffix(filepath.Base(r.Path), ".app") == args[0] {
			gone = append(gone, r)
		} else {
			keep = append(keep, r)
		}
	}
	if len(gone) != 1 {
		return a.fail("err_app_not_registered", "Name", showValue(args[0]), "Count", len(gone))
	}
	if len(keep) == 0 {
		err = os.Remove(a.appsFile())
	} else {
		err = a.saveApps(keep)
	}
	if err != nil {
		return err
	}
	os.Remove(a.bundleFile(&gone[0]))
	a.endAppSessions(gone[0].Path)
	fmt.Fprintln(os.Stderr, a.t.S("msg_app_removed", "App", gone[0].name()))
	return nil
}

func (a *app) endAppSessions(path string) {
	for _, si := range a.sessions() {
		if si.App == path {
			a.endSession(si.ID)
		}
	}
}
