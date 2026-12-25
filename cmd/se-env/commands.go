package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
)

func (a *app) cmdInit() error {
	if exists(a.identityPath) {
		return a.fail("err_already_initialized", "Path", a.identityPath)
	}
	if err := secureDir(a.vault); err != nil {
		return err
	}
	if err := a.checkPerms(); err != nil {
		return err
	}
	if err := newKeyFile(a, a.identityPath); err != nil {
		return err
	}
	if _, err := a.recipient(); err != nil { // the public key must be derivable from the new key
		os.Remove(a.identityPath)
		return a.fail("err_keygen_failed")
	}
	fmt.Println(a.t.S("msg_initialized", "Home", a.home))
	return nil
}

func (a *app) cmdList(args []string) error {
	profiles := a.allProfiles()
	if len(args) > 0 {
		if err := a.checkProfile(args[0]); err != nil {
			return err
		}
		if err := a.requireProfile(args[0]); err != nil {
			return err
		}
		profiles = []string{args[0]}
	}
	if len(profiles) == 0 {
		fmt.Fprintln(os.Stderr, a.t.S("msg_no_profiles"))
		return nil
	}
	for _, p := range profiles {
		updated := ""
		if fi, err := os.Stat(a.profileFile(p)); err == nil {
			updated = fi.ModTime().Format("2006-01-02 15:04")
		}
		keys, ok := a.indexKeys(p)
		if !ok {
			fmt.Println(a.t.S("list_no_index", "Name", p, "Updated", updated))
			fmt.Println("  └─ " + a.t.S("list_no_index_hint", "Name", p))
			continue
		}
		fmt.Println(a.t.N("list_profile", len(keys), "Name", p, "Updated", updated))
		shown := a.publicValues(p)
		for i, k := range keys {
			branch := "├─"
			if i == len(keys)-1 {
				branch = "└─"
			}
			if v, ok := shown[k]; ok {
				fmt.Printf("  %s %s = %s\n", branch, k, showValue(v))
			} else {
				fmt.Printf("  %s %s\n", branch, k)
			}
		}
	}
	return nil
}

func (a *app) cmdProfiles() error {
	for _, p := range a.allProfiles() {
		fmt.Println(p)
	}
	return nil
}

func (a *app) cmdLs(args []string) error {
	verify := false
	if len(args) > 0 && args[0] == "--verify" {
		verify, args = true, args[1:]
	}
	if len(args) != 1 {
		return a.fail("usage_ls")
	}
	p := args[0]
	if err := a.checkProfile(p); err != nil {
		return err
	}
	if err := a.requireProfile(p); err != nil {
		return err
	}
	keys, ok := a.indexKeys(p)
	shown := a.publicValues(p)
	switch {
	case verify:
		// Always the Secure Enclave key, never a session: this is how the
		// user sees for themselves what the encrypted profile holds, and how
		// a copy that was changed outside se-env is put right.
		if err := a.requireInit(); err != nil {
			return err
		}
		unlock, err := a.lockProfile(p)
		if err != nil {
			return err
		}
		defer unlock()
		a.want(a.t.S("auth_target_profile", "Profile", p), a.t.S("auth_do_verify"))
		l, err := a.loadRaw(p, false, false)
		if err != nil {
			return err
		}
		if diff := publicDiff(l); len(diff) > 0 {
			was, _, perr := parseProfileFull(l.pubCopy, true)
			if perr != nil {
				was = nil
			}
			side := func(v string, ok bool) string {
				if !ok {
					return a.t.S("word_none")
				}
				return showValue(v)
			}
			fmt.Fprintln(os.Stderr, "se-env: "+a.t.S("verify_public_differs", "Name", p))
			for _, k := range diff {
				wv, wok := was[k]
				fmt.Fprintln(os.Stderr, "  "+a.t.S("verify_public_diff", "Key", k,
					"Shown", side(wv, wok), "Real", side(l.kv[k], l.pub[k])))
			}
			fmt.Fprintln(os.Stderr, "se-env: "+a.t.S("verify_public_repaired", "Name", p))
		}
		if err := a.writePublicCopy(p, publicCopyOf(l.kv, l.pub)); err != nil {
			return err
		}
		keys = sortedKeys(l.kv)
		if err := a.writeIndex(p, keys); err != nil {
			return err
		}
		shown = map[string]string{}
		for k := range l.pub {
			shown[k] = l.kv[k]
		}
	case !ok:
		if err := a.requireInit(); err != nil {
			return err
		}
		a.want(a.t.S("auth_target_names", "Profile", p), a.t.S("auth_do_ls"))
		kv, _, err := a.loadProfile(p)
		if err != nil {
			return err
		}
		keys = sortedKeys(kv)
		if err := a.writeIndex(p, keys); err != nil {
			return err
		}
	}
	for _, k := range keys {
		if v, ok := shown[k]; ok {
			fmt.Println(k + "=" + showValue(v))
		} else {
			fmt.Println(k)
		}
	}
	return nil
}

// showValue makes a public value safe to print: it may come from the
// plaintext copy, which anything running as the user can write.
func showValue(v string) string {
	v = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, v)
	if r := []rune(v); len(r) > 200 {
		v = string(r[:200]) + "…"
	}
	return v
}

func (a *app) profileKeyArgs(args []string, usage string) (string, string, error) {
	if len(args) != 2 {
		return "", "", a.fail(usage)
	}
	if err := a.checkProfile(args[0]); err != nil {
		return "", "", err
	}
	if err := a.checkKey(args[1]); err != nil {
		return "", "", err
	}
	return args[0], args[1], nil
}

// set <profile> <KEY>  |  set --public <profile> <KEY> [<value>]
//
// A secret is never taken from the command line. A public value may be: it
// is kept in plaintext next to the vault anyway.
func (a *app) cmdSet(args []string) error {
	public := false
	if len(args) > 0 && args[0] == "--public" {
		public, args = true, args[1:]
	}
	value, given := "", false
	if public && len(args) == 3 {
		value, given, args = args[2], true, args[:2]
	}
	p, k, err := a.profileKeyArgs(args, "usage_set")
	if err != nil {
		return err
	}
	if unsafeKey(k) {
		return a.fail("err_unsafe_key", "Name", k)
	}
	if err := a.requireInit(); err != nil {
		return err
	}
	if !given {
		if value, err = a.readSecret(p + "/" + k); err != nil {
			return err
		}
	}
	if value == "" {
		return a.fail("err_empty_value")
	}
	if strings.ContainsRune(value, 0) {
		return a.fail("err_value_nul")
	}
	if public && strings.IndexFunc(value, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return a.fail("err_public_value")
	}
	unlock, err := a.lockProfile(p)
	if err != nil {
		return err
	}
	defer unlock()
	if public {
		a.want(a.t.S("auth_target_key", "Profile", p, "Key", k), a.t.S("auth_do_set_public"))
	} else {
		a.want(a.t.S("auth_target_key", "Profile", p, "Key", k), a.t.S("auth_do_set"))
	}
	kv, pub, err := a.loadForChange(p)
	if err != nil {
		return err
	}
	kv[k] = value
	if public {
		pub[k] = true
	} else {
		delete(pub, k)
	}
	if err := a.saveProfile(p, kv, pub); err != nil {
		return err
	}
	if public {
		fmt.Fprintln(os.Stderr, a.t.S("msg_set_public", "Profile", p, "Key", k))
	} else {
		fmt.Fprintln(os.Stderr, a.t.S("msg_set", "Profile", p, "Key", k))
	}
	return nil
}

func (a *app) getValue(p, k string) (string, error) {
	if err := a.requireInit(); err != nil {
		return "", err
	}
	if err := a.requireProfile(p); err != nil {
		return "", err
	}
	kv, err := a.load(p)
	if err != nil {
		return "", err
	}
	v, ok := kv[k]
	if !ok {
		return "", a.fail("err_no_key", "Profile", p, "Key", k)
	}
	return v, nil
}

func (a *app) cmdGet(args []string) error {
	p, k, err := a.profileKeyArgs(args, "usage_get")
	if err != nil {
		return err
	}
	a.want(a.t.S("auth_target_key", "Profile", p, "Key", k), a.t.S("auth_do_get"))
	v, err := a.getValue(p, k)
	if err != nil {
		return err
	}
	fmt.Println(v)
	return nil
}

// header <profile> <KEY> [--name H] [--prefix P] — one HTTP header as a JSON object.
func (a *app) cmdHeader(args []string) error {
	name, prefix := "Authorization", "Bearer "
	var pos []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--name", "--prefix":
			if i+1 >= len(args) {
				return a.fail("err_option_value", "Opt", args[i])
			}
			if args[i] == "--name" {
				name = args[i+1]
			} else {
				prefix = args[i+1]
			}
			i++
		default:
			pos = append(pos, args[i])
		}
	}
	p, k, err := a.profileKeyArgs(pos, "usage_header")
	if err != nil {
		return err
	}
	a.want(a.t.S("auth_target_key", "Profile", p, "Key", k), a.t.S("auth_do_header", "Header", printable(name)))
	v, err := a.getValue(p, k)
	if err != nil {
		return err
	}
	out, err := json.Marshal(map[string]string{name: prefix + v})
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	return nil
}

// childEnv returns the caller's environment with extra variables set: what
// a command started by exec or session gets. PATH is the caller's again, the
// variables se-env took out of its own environment are back (ownEnv), and
// those it set for itself are gone.
func (a *app) childEnv(extra map[string]string) []string {
	drop := map[string]bool{envKey("PATH"): true, envKey(reasonEnv): true}
	for _, k := range a.addedEnv {
		drop[envKey(k)] = true
	}
	for k := range extra {
		drop[envKey(k)] = true
	}
	var env []string
	for _, e := range append(os.Environ(), a.hiddenEnv...) {
		k, _, _ := strings.Cut(e, "=")
		if k != "" && drop[envKey(k)] { // Windows also has "=C:=C:\\..." entries
			continue
		}
		env = append(env, e)
	}
	env = append(env, "PATH="+a.origPath)
	added := map[string]bool{}
	for _, k := range sortedKeys(extra) {
		if added[envKey(k)] { // Windows: a name differing only in case is the same variable
			continue
		}
		added[envKey(k)] = true
		env = append(env, k+"="+extra[k])
	}
	return env
}

func (a *app) cmdExec(args []string) error {
	if len(args) < 1 {
		return a.fail("usage_exec")
	}
	p := args[0]
	if err := a.checkProfile(p); err != nil {
		return err
	}
	if err := a.requireInit(); err != nil {
		return err
	}
	args = args[1:]
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return a.fail("usage_exec")
	}
	if err := a.requireProfile(p); err != nil {
		return err
	}
	a.want(a.t.S("auth_target_all", "Profile", p), a.t.S("auth_do_exec", "Cmd", commandText(args)))
	kv, err := a.load(p)
	if err != nil {
		return err
	}
	path, err := lookPathIn(args[0], a.origPath)
	if err != nil {
		return a.fail("err_command_not_found", "Cmd", args[0])
	}
	for k := range kv { // SSH passwords and keys never go into an environment
		if reservedSSHSecret(k) {
			delete(kv, k)
		}
	}
	return runCommand(path, args, a.childEnv(kv))
}

// rm <profile> <KEY>...  |  rm --all <profile>
//
// Deleting always needs the Secure Enclave key (Touch ID), never a session:
// a session lets programs read secrets, not destroy them unattended.
func (a *app) cmdRm(args []string) error {
	all := false
	if len(args) > 0 && args[0] == "--all" {
		all, args = true, args[1:]
	}
	if len(args) == 0 {
		return a.fail("usage_rm")
	}
	p := args[0]
	if err := a.checkProfile(p); err != nil {
		return err
	}
	if err := a.requireInit(); err != nil {
		return err
	}
	if err := a.requireProfile(p); err != nil {
		return err
	}
	keys := args[1:]
	if all {
		if len(keys) != 0 {
			return a.fail("usage_rm_all")
		}
		n := "?"
		if ks, ok := a.indexKeys(p); ok {
			n = strconv.Itoa(len(ks))
		}
		if err := a.confirm(a.t.S("confirm_rm_all", "Count", n, "Name", p)); err != nil {
			return err
		}
		a.want(a.t.S("auth_target_all_count", "Profile", p, "Count", n), a.t.S("auth_do_rm"))
		if err := a.presence(); err != nil {
			return err
		}
		unlock, err := a.lockProfile(p)
		if err != nil {
			return err
		}
		defer unlock()
		if err := a.save(p, map[string]string{}); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, a.t.S("msg_removed_all", "Name", p))
		return nil
	}
	if len(keys) == 0 {
		return a.fail("usage_rm")
	}
	for _, k := range keys {
		if err := a.checkKey(k); err != nil {
			return err
		}
	}
	unlock, err := a.lockProfile(p)
	if err != nil {
		return err
	}
	defer unlock()
	a.want(a.t.S("auth_target_keys", "Profile", p, "Keys", strings.Join(keys, ", ")), a.t.S("auth_do_rm"))
	kv, pub, err := a.loadFreshProfile(p, true) // Touch ID; refused key names stay removable
	if err != nil {
		return err
	}
	for _, k := range keys {
		if _, ok := kv[k]; !ok {
			return a.fail("err_no_key_nothing_removed", "Profile", p, "Key", k)
		}
	}
	for _, k := range keys {
		delete(kv, k)
		delete(pub, k)
	}
	if err := a.saveProfile(p, kv, pub); err != nil {
		return err
	}
	for _, k := range keys {
		fmt.Fprintln(os.Stderr, a.t.S("msg_removed_key", "Profile", p, "Key", k))
	}
	return nil
}

// presence asks for Touch ID with the Secure Enclave key.
func (a *app) presence() error {
	fmt.Fprintln(os.Stderr, a.t.S("prompt_auth"))
	if !a.authPresence() {
		return a.fail("err_auth_failed_nothing")
	}
	return nil
}

// rm-profile [--force] <profile>
func (a *app) cmdRmProfile(args []string) error {
	force := false
	if len(args) > 0 && args[0] == "--force" {
		force, args = true, args[1:]
	}
	if len(args) != 1 {
		return a.fail("usage_rm_profile")
	}
	p := args[0]
	if err := a.checkProfile(p); err != nil {
		return err
	}
	if err := a.requireInit(); err != nil {
		return err
	}
	if err := a.requireProfile(p); err != nil {
		return err
	}
	hasKeys := func(keys []string) error {
		fmt.Fprintln(os.Stderr, "se-env: "+a.t.N("err_rm_profile_has_keys", len(keys), "Name", p))
		for _, k := range keys {
			fmt.Fprintln(os.Stderr, "  "+k)
		}
		return a.fail("hint_rm_profile", "Name", p)
	}
	keys, ok := a.indexKeys(p)
	if !force {
		if !ok {
			return a.fail("err_rm_profile_no_index", "Name", p)
		}
		if len(keys) > 0 {
			return hasKeys(keys)
		}
		if err := a.confirm(a.t.S("confirm_rm_empty_profile", "Name", p)); err != nil {
			return err
		}
		// The index is only a hint. Decrypt (Touch ID) to see that the
		// profile really is empty before deleting it.
		a.want(a.t.S("auth_target_empty_profile", "Profile", p), a.t.S("auth_do_rm_empty"))
		kv, err := a.loadFresh(p, true)
		if err != nil {
			return err
		}
		if len(kv) > 0 {
			_ = a.writeIndex(p, sortedKeys(kv))
			return hasKeys(sortedKeys(kv))
		}
	} else {
		n := "?"
		if ok {
			n = strconv.Itoa(len(keys))
		}
		if err := a.confirm(a.t.S("confirm_rm_profile_force", "Name", p, "Count", n)); err != nil {
			return err
		}
		a.want(a.t.S("auth_target_profile", "Profile", p), a.t.S("auth_do_rm_profile", "Count", n))
		if err := a.presence(); err != nil {
			return err
		}
	}
	os.Remove(a.profileFile(p))
	os.Remove(a.indexFile(p))
	os.Remove(a.publicFile(p))
	os.Remove(a.lockFile(p))
	os.Remove(a.alertFile(p))
	if s := a.activeSession(); s != nil {
		s.forget(p)
	}
	fmt.Fprintln(os.Stderr, a.t.S("msg_removed_profile", "Name", p))
	return nil
}

// ---- session -----------------------------------------------------------------

const maxTTL = 24 * time.Hour

func parseTTL(s string) (time.Duration, bool) {
	if s == "" {
		return 0, false
	}
	unit := time.Second
	switch s[len(s)-1] {
	case 's':
		s = s[:len(s)-1]
	case 'm':
		unit, s = time.Minute, s[:len(s)-1]
	case 'h':
		unit, s = time.Hour, s[:len(s)-1]
	case 'd':
		unit, s = 24*time.Hour, s[:len(s)-1]
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 || n > int(maxTTL/unit) {
		return 0, false
	}
	return time.Duration(n) * unit, true
}

// printable makes text from outside safe to show on a terminal.
func printable(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s)
	if r := []rune(s); len(r) > 40 {
		s = string(r[:40])
	}
	return s
}

func (a *app) cmdSession(args []string) error {
	if len(args) > 0 && args[0] == "status" {
		return a.cacheInfo()
	}
	if len(args) > 0 && args[0] == "extend" { // a command named extend: se-env session -- extend
		return a.sessionExtend(args[1:])
	}
	ttl, only := "30m", ""
loop:
	for len(args) > 0 {
		switch args[0] {
		case "--ttl", "--only":
			if len(args) < 2 {
				return a.fail("err_option_value", "Opt", args[0])
			}
			if args[0] == "--ttl" {
				ttl = args[1]
			} else {
				only = args[1]
			}
			args = args[2:]
		case "--":
			args = args[1:]
			break loop
		default:
			break loop
		}
	}
	if err := a.requireInit(); err != nil {
		return err
	}
	if s := a.activeSession(); s != nil && !s.expired() {
		return a.fail("err_in_session")
	}
	d, ok := parseTTL(ttl)
	if !ok {
		return a.fail("err_invalid_ttl", "Value", ttl)
	}
	var onlyList []string
	if only != "" {
		for _, p := range strings.Split(only, ",") {
			if err := a.checkProfile(p); err != nil {
				return err
			}
			onlyList = append(onlyList, p)
		}
	}
	if len(args) == 0 {
		args = []string{defaultShell()}
	}
	path, err := lookPathIn(args[0], a.origPath)
	if err != nil {
		return a.fail("err_command_not_found", "Cmd", args[0])
	}
	a.sessions() // clears sockets left behind by killed sessions

	ag, err := a.newAgent(d, onlyList, printable(filepath.Base(args[0])))
	if err != nil {
		return err
	}
	defer ag.shutdown()

	scope := only
	if scope == "" {
		scope = a.t.S("word_all")
	}
	fmt.Fprintln(os.Stderr, "se-env: "+a.t.S("msg_session_started", "Expires", ag.expiry().Format("15:04"), "Scope", scope))

	cmd := exec.Command(path, args[1:]...)
	cmd.Args[0] = args[0]
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = a.childEnv(map[string]string{"SE_ENV_SESSION": ag.id}) // an ID, not a secret
	sigs := catchSessionSignals()
	defer sigs.stop()
	a.quiet = true // from here on the terminal belongs to the command
	if err := cmd.Start(); err != nil {
		return err
	}
	sigs.forward(cmd.Process)
	if err := ag.serve(cmd.Process.Pid); err != nil {
		fmt.Fprintln(os.Stderr, "se-env:", err) // the command runs without a session
	}
	return childExit(cmd.Wait())
}

// sessionExtend: session extend <duration>. Only asks: the session's agent
// shows Touch ID itself and decides (agent.extend).
func (a *app) sessionExtend(args []string) error {
	if len(args) != 1 {
		return a.fail("usage_session_extend")
	}
	d, ok := parseTTL(args[0])
	if !ok {
		return a.fail("err_invalid_duration", "Value", args[0])
	}
	s := a.activeSession()
	if s == nil {
		return a.fail("err_outside_session")
	}
	secs := int64(d / time.Second)
	now := time.Now()
	// Already at the limit: say so without announcing a dialog that will not
	// come. The agent checks this again and decides.
	if min(s.info.Exp+secs, now.Add(maxTTL).Unix())-s.info.Exp < int64(minExtension/time.Second) {
		return a.fail("err_extend_at_max", "Expires", whenText(time.Unix(s.info.Exp, 0), now))
	}
	ac, err := a.dialAgent(s.path, ownAgent)
	if err != nil {
		return a.fail("err_session_unreachable")
	}
	defer ac.c.Close()
	fmt.Fprintln(os.Stderr, a.t.S("prompt_auth"))
	rs, err := ac.call(request{Op: "extend", TTL: secs}, 0) // Touch ID may take a while
	if err != nil {
		return a.fail("err_session_unreachable")
	}
	now = time.Now()
	if !rs.OK || rs.Info == nil {
		switch rs.Err {
		case "":
			return a.fail("err_extend_old_agent")
		case extNotMember:
			return a.fail("err_extend_not_member")
		case extBusy:
			return a.fail("err_extend_busy")
		case extDenied:
			return a.fail("err_extend_denied")
		case extExpired:
			return a.fail("err_extend_expired")
		case extAtMax:
			return a.fail("err_extend_at_max", "Expires", whenText(time.Unix(s.info.Exp, 0), now))
		case extInvalid:
			return a.fail("err_extend_invalid")
		}
		return a.fail("err_extend_refused", "Value", printable(rs.Err))
	}
	cleanInfo(rs.Info)
	exp := rs.Info.Exp
	msg := "msg_session_extended"
	if exp < s.info.Exp+secs { // cut to 24 hours from now
		msg = "msg_session_extended_capped"
	}
	fmt.Fprintln(os.Stderr, "se-env: "+a.t.S(msg, "Expires", whenText(time.Unix(exp, 0), now),
		"Remaining", a.remaining(exp)))
	return nil
}

func (a *app) cmdLock() error {
	s := a.currentSession(false)
	if s == nil {
		fmt.Fprintln(os.Stderr, "se-env: "+a.t.S("msg_no_session"))
		return nil
	}
	if rs, err := a.ask(s.path, request{Op: "lock"}, s.kind); err != nil || !rs.OK {
		return a.fail("err_session_unreachable")
	}
	fmt.Fprintln(os.Stderr, "se-env: "+a.t.S("msg_locked"))
	return nil
}

// ---- cache info / list / rm --------------------------------------------------

func (a *app) cmdCache(args []string) error {
	sub := "info"
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "info":
		return a.cacheInfo()
	case "list", "ls":
		return a.cacheList()
	case "rm":
		return a.cacheRm(args)
	}
	return a.fail("usage_cache")
}

func (a *app) cmdText(si sessionInfo, sep string) string {
	cmd := printable(si.Cmd)
	if cmd == "" {
		cmd = "-"
	}
	if si.Pid > 0 {
		if sep == ":" {
			return cmd + ":" + strconv.Itoa(si.Pid)
		}
		return cmd + " (PID " + strconv.Itoa(si.Pid) + ")"
	}
	return cmd
}

func (a *app) cacheInfo() error {
	s := a.currentSession(false)
	if s == nil {
		fmt.Println(a.t.S("cache_outside"))
		return nil
	}
	si := s.info
	fmt.Print(a.t.S("cache_info", "ID", si.ID[:8], "Cmd", a.cmdText(si, " "),
		"Start", time.Unix(si.Start, 0).Format("2006-01-02 15:04"),
		"Expires", time.Unix(si.Exp, 0).Format("2006-01-02 15:04"), "Remaining", a.remaining(si.Exp),
		"Scope", a.scopeText(si), "Cached", a.cachedText(si, "word_none_yet")))
	fmt.Println()
	return nil
}

func (a *app) cacheList() error {
	all := a.sessions()
	if len(all) == 0 {
		fmt.Println(a.t.S("cache_none"))
		return nil
	}
	cur := ""
	if s := a.currentSession(false); s != nil {
		cur = s.id
	}
	widths := []int{9, 12, 20, 16, 19}
	row := func(mark string, cols ...string) {
		var b strings.Builder
		b.WriteString(mark)
		for i, c := range cols {
			b.WriteByte(' ')
			b.WriteString(c)
			if i < len(widths) {
				pad := widths[i] - displayWidth(c)
				if pad < 1 {
					pad = 1
				}
				b.WriteString(strings.Repeat(" ", pad))
			}
		}
		fmt.Println(strings.TrimRight(b.String(), " "))
	}
	row(" ", a.t.S("col_id"), a.t.S("col_started"), a.t.S("col_expires"),
		a.t.S("col_cmd"), a.t.S("col_scope"), a.t.S("col_cached"))
	for _, si := range all {
		mark := " "
		if si.ID == cur {
			mark = "*"
		}
		row(mark, si.ID[:8], time.Unix(si.Start, 0).Format("01-02 15:04"),
			time.Unix(si.Exp, 0).Format("15:04")+"("+a.remaining(si.Exp)+")",
			a.cmdText(si, ":"), a.scopeText(si), a.cachedText(si, "word_none"))
	}
	fmt.Println(a.t.S("cache_list_footer"))
	return nil
}

func (a *app) cacheRm(args []string) error {
	if err := a.requireInit(); err != nil {
		return err
	}
	if len(args) == 0 {
		return a.fail("usage_cache_rm")
	}
	all := a.sessions()
	seen := map[string]bool{}
	var targets []sessionInfo
	add := func(si sessionInfo) {
		if !seen[si.ID] {
			seen[si.ID] = true
			targets = append(targets, si)
		}
	}
	for _, arg := range args {
		switch arg {
		case "--all":
			for _, si := range all {
				add(si)
			}
		case "--current":
			s := a.currentSession(false)
			if s == nil {
				return a.fail("err_outside_session")
			}
			add(s.info)
		default:
			if len(arg) < 4 || len(arg) > 16 || strings.Trim(arg, "0123456789abcdef") != "" {
				return a.fail("err_invalid_id", "ID", arg)
			}
			var matches []sessionInfo
			for _, si := range all {
				if strings.HasPrefix(si.ID, arg) {
					matches = append(matches, si)
				}
			}
			if len(matches) != 1 {
				return a.fail("err_id_matches", "ID", arg, "Count", len(matches))
			}
			add(matches[0])
		}
	}
	if len(targets) == 0 {
		fmt.Println(a.t.S("cache_nothing_to_remove"))
		return nil
	}
	fmt.Fprintln(os.Stderr, a.t.S("cache_rm_header"))
	for _, si := range targets {
		fmt.Fprintln(os.Stderr, "  "+a.t.S("cache_rm_item", "ID", si.ID[:8], "Cmd", a.cmdText(si, ":"),
			"Scope", a.scopeText(si), "Cached", a.cachedText(si, "word_none")))
	}
	if err := a.presence(); err != nil {
		return err
	}
	for _, si := range targets {
		a.endSession(si.ID)
	}
	fmt.Fprintln(os.Stderr, a.t.N("msg_cache_removed", len(targets)))
	return nil
}
