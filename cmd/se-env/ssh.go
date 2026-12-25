package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

// `se-env ssh` runs the system's ssh for a host registered in a profile.
//
// Where a secret goes comes from the decrypted profile only: the wrapper
// passes the authenticated HostName, User, Port and ProxyJump as the first
// -o options (ssh keeps the first value it gets, so neither ~/.ssh/config nor
// the generated fragment can change them), then the caller's options, then
// "--" and the alias (after "--" ssh parses no more options).
//
// No secret is put in ssh's arguments or environment, or on disk:
//   - a password reaches ssh through SSH_ASKPASS: the helper (se-env under
//     the name se-env-askpass) asks the broker in this process, which hands
//     the password out once, only to an askpass whose parent is the ssh this
//     process started, and only for a plain password prompt.
//   - a private key stays in this process: ssh talks to an ssh-agent
//     endpoint here that holds only that key, answers only that ssh, and
//     only lists and signs.
// Both forget the secret after it was used once, or after secretTTL.

const (
	brokerEnv   = "SE_ENV_SSH_BROKER" // the broker's socket (a path, not a secret)
	agentEnv    = "SE_ENV_SSH_AGENT"  // the agent endpoint (IdentityAgent=$SE_ENV_SSH_AGENT)
	batchEnv    = "SE_ENV_SSH_BATCH"  // "1": nobody to ask (MCP); prompts fail
	nonceEnv    = "SE_ENV_SSH_NONCE"  // set by the MCP server: say on stderr when ssh has started
	brokerExt   = ".ask"              // not ".sock": the session listing must not see it
	startMarker = "se-env-ssh-started:"
	secretTTL   = 2 * time.Minute
	maxPrompt   = 1024
)

var reNonce = regexp.MustCompile(`^[0-9a-f]{16,64}$`)

// testSSHArgs are added to every real ssh started for a registered host.
// Only the tests set it (their own -F file and known_hosts).
var testSSHArgs []string

// ---- ssh's own argument syntax ---------------------------------------------------

// Options of OpenSSH's ssh (optstring of ssh.c): these take an argument,
// the others do not.
const (
	sshArgFlags   = "BbcDEeFIiJLlmOoPpQRSWw"
	sshNoArgFlags = "12346AaCfGgKkMNnqsTtVvXxYy"
)

type sshOpt struct {
	flag byte
	val  string
}

// sshCall is an ssh command line split the way ssh splits it.
type sshCall struct {
	opts   []string // option words, as given (before and after the destination)
	parsed []sshOpt
	dest   string
	cmd    []string // the remote command
	bad    bool     // an option ssh does not know, or one without its argument
}

// parseSSHArgs follows ssh: options, the destination, options again (unless
// "--" came before the destination), then the command.
func parseSSHArgs(args []string) sshCall {
	var c sshCall
	i, terminated := 0, false
	options := func() {
		for i < len(args) {
			arg := args[i]
			if arg == "--" {
				i++
				terminated = true
				return
			}
			if len(arg) < 2 || arg[0] != '-' {
				return
			}
			start := i
			i++
			for j := 1; j < len(arg); j++ {
				f := arg[j]
				if strings.IndexByte(sshArgFlags, f) >= 0 {
					v := arg[j+1:]
					if v == "" {
						if i >= len(args) {
							c.bad = true
							break
						}
						v = args[i]
						i++
					}
					c.parsed = append(c.parsed, sshOpt{f, v})
					break
				}
				if strings.IndexByte(sshNoArgFlags, f) < 0 {
					c.bad = true
				}
				c.parsed = append(c.parsed, sshOpt{f, ""})
			}
			c.opts = append(c.opts, args[start:i]...)
		}
	}
	options()
	if i < len(args) {
		c.dest = args[i]
		i++
		if !terminated {
			options()
		}
	}
	c.cmd = args[i:]
	return c
}

func (c *sshCall) has(flags string) bool {
	for _, o := range c.parsed {
		if strings.IndexByte(flags, o.flag) >= 0 {
			return true
		}
	}
	return false
}

// option returns the values of -o <name> (case-insensitive; "Name=v" or "Name v").
func (c *sshCall) option(name string) []string {
	var out []string
	for _, o := range c.parsed {
		if o.flag != 'o' {
			continue
		}
		if k, v := splitSSHOption(o.val); strings.EqualFold(k, name) {
			out = append(out, strings.Trim(v, `"'`))
		}
	}
	return out
}

// splitSSHOption splits an -o argument the way ssh's config parser does: the
// keyword ends at the first space, tab or '=' (then one '=' may follow,
// with whitespace around it); keywords are case-insensitive.
func splitSSHOption(arg string) (keyword, value string) {
	const ws = " \t\r\n"
	arg = strings.TrimLeft(arg, ws)
	i := strings.IndexAny(arg, ws+"=")
	if i < 0 {
		return arg, ""
	}
	keyword, rest := arg[:i], strings.TrimLeft(arg[i:], ws)
	if strings.HasPrefix(rest, "=") {
		rest = strings.TrimLeft(rest[1:], ws)
	}
	return keyword, strings.TrimRight(rest, ws)
}

// users lists the users the caller asked for: user@, -l, -o User.
func (c *sshCall) users(destUser string) []string {
	var out []string
	if destUser != "" {
		out = append(out, destUser)
	}
	for _, o := range c.parsed {
		if o.flag == 'l' {
			out = append(out, o.val)
		}
	}
	return append(out, c.option("User")...)
}

// splitDest splits [user@]host or ssh://[user@]host[:port].
func splitDest(d string) (user, host, port string) {
	if rest, ok := strings.CutPrefix(d, "ssh://"); ok {
		if i := strings.LastIndexByte(rest, '@'); i >= 0 {
			user, rest = rest[:i], rest[i+1:]
		}
		if h, p, err := net.SplitHostPort(rest); err == nil {
			return user, h, p
		}
		return user, strings.TrimSuffix(rest, "/"), ""
	}
	if i := strings.LastIndexByte(d, '@'); i >= 0 {
		return d[:i], d[i+1:], ""
	}
	return "", d, ""
}

// conflict names what the caller passed that would change where ssh
// connects: se-env does not mix that with a registered host's secrets.
func (c *sshCall) conflict(destPort string) string {
	if destPort != "" {
		return "ssh://…:" + destPort
	}
	for _, f := range []byte{'p', 'J'} {
		if c.has(string(f)) {
			return "-" + string(f)
		}
	}
	for _, name := range []string{"HostName", "Port", "ProxyJump", "ProxyCommand"} {
		if len(c.option(name)) > 0 {
			return "-o " + name
		}
	}
	return ""
}

func (c *sshCall) batchMode() bool {
	for _, v := range c.option("BatchMode") {
		if strings.EqualFold(v, "yes") || strings.EqualFold(v, "true") {
			return true
		}
	}
	return false
}

// ---- the system's ssh ------------------------------------------------------------------

// realSSH finds the system's ssh in the caller's PATH: absolute entries only,
// never the shim directory, never se-env itself.
func (a *app) realSSH() (string, error) {
	self, _ := os.Stat(a.self)
	shim, _ := os.Stat(a.shimDir())
	for _, dir := range filepath.SplitList(a.origPath) {
		if !filepath.IsAbs(dir) {
			continue
		}
		if fi, err := os.Stat(dir); err != nil || (shim != nil && os.SameFile(fi, shim)) {
			continue
		}
		p, err := lookPathIn(sshFile, dir)
		if err != nil {
			continue
		}
		if fi, err := os.Stat(p); err != nil || (self != nil && os.SameFile(fi, self)) {
			continue
		}
		return p, nil
	}
	return "", a.fail("err_ssh_not_found")
}

var reSSHVersion = regexp.MustCompile(`OpenSSH_(?:for_Windows_)?([0-9]+)\.([0-9]+)`)

// sshVersion reads `ssh -V` ("OpenSSH_10.2p1, ..." or "OpenSSH_for_Windows_9.5p1, ...").
func sshVersion(path string) (major, minor int, ok bool) {
	out, _ := exec.Command(path, "-V").CombinedOutput()
	m := reSSHVersion.FindSubmatch(out)
	if m == nil {
		return 0, 0, false
	}
	major, _ = strconv.Atoi(string(m[1]))
	minor, _ = strconv.Atoi(string(m[2]))
	return major, minor, true
}

// askpassCapable: SSH_ASKPASS_REQUIRE=force needs OpenSSH 8.4 or later.
func askpassCapable(path string) bool {
	major, minor, ok := sshVersion(path)
	return ok && (major > 8 || (major == 8 && minor >= 4))
}

// setPath returns env with PATH replaced.
func setPath(env []string, path string) []string {
	out := make([]string, 0, len(env)+1)
	for _, e := range env {
		k, _, _ := strings.Cut(e, "=")
		if envKey(k) != envKey("PATH") {
			out = append(out, e)
		}
	}
	return append(out, "PATH="+path)
}

// sshOwnedEnv are the variables se-env sets for ssh. A child never inherits
// the caller's values for them: it gets se-env's, or none.
var sshOwnedEnv = []string{"SSH_ASKPASS", "SSH_ASKPASS_REQUIRE", brokerEnv, agentEnv, batchEnv, nonceEnv}

// sshChildEnv is childEnv for ssh and sshm: se-env's own SSH variables are
// the ones in extra, never leftovers from the caller.
func (a *app) sshChildEnv(extra map[string]string) []string {
	drop := map[string]bool{}
	for _, k := range sshOwnedEnv {
		if _, set := extra[k]; !set {
			drop[envKey(k)] = true
		}
	}
	var out []string
	for _, e := range a.childEnv(extra) {
		if k, _, _ := strings.Cut(e, "="); !drop[envKey(k)] {
			out = append(out, e)
		}
	}
	return out
}

// pathWith puts the shim directory first (if it exists), or takes it out.
func (a *app) pathWith(shim bool) string {
	var dirs []string
	sfi, _ := os.Stat(a.shimDir())
	for _, d := range filepath.SplitList(a.origPath) {
		if fi, err := os.Stat(d); err == nil && sfi != nil && os.SameFile(fi, sfi) {
			continue
		}
		dirs = append(dirs, d)
	}
	if shim && sfi != nil {
		dirs = append([]string{a.shimDir()}, dirs...)
	}
	return strings.Join(dirs, string(os.PathListSeparator))
}

// passthrough runs the real ssh unchanged. noShim: as sshm's ping does
// (BatchMode=yes), nothing it starts may come back to se-env and ask for
// Touch ID; ssh's ProxyJump uses ssh's own path when argv[0] has one.
func (a *app) passthrough(real string, args []string, noShim bool) error {
	argv0 := "ssh"
	env := a.childEnv(nil)
	if noShim {
		argv0 = real
		env = setPath(env, a.pathWith(false))
	}
	return runCommand(real, append([]string{argv0}, args...), env)
}

// ---- se-env ssh ------------------------------------------------------------------------

type sshMode struct {
	batch   bool   // nobody to ask: prompts fail, no terminal
	strict  bool   // started by the MCP server: never run ssh without se-env
	profile string // the profile the host must be in (MCP), or ""
}

func (a *app) cmdSSH(args []string) error {
	return a.runSSH(args, sshMode{batch: os.Getenv(batchEnv) == "1"})
}

// cmdSSHBatch: __ssh-batch <profile> <alias> <command>. What the MCP server
// runs for ssh_exec; it passes no ssh option.
func (a *app) cmdSSHBatch(args []string) error {
	if len(args) != 3 || !reAlias.MatchString(args[1]) || args[2] == "" {
		return a.fail("usage_ssh_batch")
	}
	if err := a.checkProfile(args[0]); err != nil {
		return err
	}
	return a.runSSH([]string{"--", args[1], args[2]}, sshMode{batch: true, strict: true, profile: args[0]})
}

func (a *app) runSSH(args []string, mode sshMode) error {
	stopInterrupt := installInterruptHandler() // until ssh runs: stops a waiting Touch ID prompt
	defer stopInterrupt()
	c := parseSSHArgs(args)
	real, err := a.realSSH()
	if err != nil {
		return err
	}
	pass := func(noShim bool, alias, why string) error {
		if mode.strict {
			return a.fail("err_ssh_not_registered", "Alias", printable(alias))
		}
		if why != "" {
			fmt.Fprintln(os.Stderr, "se-env: "+a.t.S("msg_ssh_passthrough", "Alias", alias, "Reason", why))
		}
		return a.passthrough(real, args, noShim)
	}
	if c.bad || c.dest == "" || c.has("GVQO") {
		return pass(false, c.dest, "")
	}
	if c.batchMode() {
		return pass(true, c.dest, "")
	}
	destUser, alias, destPort := splitDest(c.dest)
	if !reAlias.MatchString(alias) {
		return pass(false, alias, "")
	}
	kh := a.knownHosts()
	var defs []*hostDef
	for _, d := range kh.find(alias) {
		if mode.profile == "" || d.Profile == mode.profile {
			defs = append(defs, d)
		}
	}
	switch {
	case len(defs) == 0:
		return pass(false, alias, "")
	case len(defs) > 1:
		return a.fail("err_host_ambiguous", "Alias", alias)
	}
	d := defs[0]
	if why := c.conflict(destPort); why != "" {
		return pass(false, alias, why)
	}
	if users := c.users(destUser); len(users) > 0 {
		known, hidden := kh.shown(d, "user", d.User)
		for _, u := range users {
			if hidden || u != known {
				return pass(false, alias, "user "+printable(u))
			}
		}
	}

	if err := a.requireInit(); err != nil {
		return err
	}
	if err := a.requireProfile(d.Profile); err != nil {
		return err
	}
	action := a.t.S("auth_do_ssh_login")
	switch {
	case mode.strict:
		action = a.t.S("auth_do_ssh_ai", "Cmd", a.sshCommandText(c.cmd))
	case len(c.cmd) > 0:
		action = a.t.S("auth_do_ssh_cmd", "Cmd", a.sshCommandText(c.cmd))
	}
	a.want(a.t.S("auth_target_host", "Alias", alias, "Profile", d.Profile), action)
	kv, pub, err := a.loadProfile(d.Profile)
	if err != nil {
		return err
	}
	var dd *hostDef
	decrypted, _ := hostDefsIn(d.Profile, kv, pub)
	for _, x := range decrypted {
		if x.Alias == alias {
			dd = x
		}
	}
	if dd == nil {
		return a.fail("err_host_not_found", "Alias", alias, "Profile", d.Profile)
	}
	t, err := a.resolveHost(dd, kv, pub)
	kv = nil
	if err != nil {
		return err
	}
	defer t.wipe()
	return a.connect(real, c, t, mode, stopInterrupt)
}

// sshArgv is the real ssh's command line (without argv[0]): the
// authenticated values first (ssh keeps the first value it gets), then the
// caller's options, then "--" and the alias, after which ssh reads no option.
//
// The port is always given (22 when the definition has none), so a port in a
// plaintext config cannot send the password elsewhere on the same address.
// User and ProxyJump are left to ssh when the definition has none: a jump
// host only carries the encrypted connection, and another user at the same
// verified host is not another recipient of the secret.
func sshArgv(c sshCall, t *hostTarget, mode sshMode, password, key bool) []string {
	argv := []string{"-o", "HostName=" + t.Host}
	if t.User != "" {
		argv = append(argv, "-o", "User="+t.User)
	}
	port := t.Port
	if port == "" {
		port = "22"
	}
	argv = append(argv, "-o", "Port="+port)
	if t.Jump != "" {
		argv = append(argv, "-o", "ProxyJump="+t.Jump)
	}
	if password {
		argv = append(argv, "-o", "NumberOfPasswordPrompts=1")
	}
	if key {
		// IdentitiesOnly=yes (often under "Host *") would make ssh ignore the
		// agent's key. ssh then also tries the user's default identity files.
		argv = append(argv, "-o", "IdentityAgent=$"+agentEnv, "-o", "IdentitiesOnly=no")
	}
	if mode.batch && !password { // nothing to ask for: ssh's own batch mode refuses every prompt
		argv = append(argv, "-o", "BatchMode=yes")
	}
	if mode.batch {
		argv = append(argv, "-T", "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "ConnectTimeout=15",
			"-o", "PermitLocalCommand=no")
		if !c.has("W") { // a ProxyJump hop (-W) is itself a forwarding
			argv = append(argv, "-o", "ClearAllForwardings=yes")
		}
	}
	argv = append(argv, testSSHArgs...)
	argv = append(argv, c.opts...)
	argv = append(argv, "--", t.Alias)
	return append(argv, c.cmd...)
}

// connect starts the real ssh for a resolved host and serves it the
// password and the key.
func (a *app) connect(real string, c sshCall, t *hostTarget, mode sshMode, stopInterrupt func()) error {
	a.cleanStale()
	// A shim copied before an upgrade of se-env is replaced (Windows); a
	// failure only means a ProxyJump hop may run the old one.
	if exists(a.shimDir()) {
		_ = helperLink(a.shimPath(), a.self)
	}
	// With a password ssh must use the askpass helper (OpenSSH 8.4 or later).
	// In batch mode without one, ssh's BatchMode=yes refuses every prompt, so
	// a key host works with older clients too (Windows 10 has 8.1).
	useAskpass := t.Pass != nil
	if useAskpass && !askpassCapable(real) {
		return a.fail("err_ssh_too_old", "Path", real)
	}
	argv := sshArgv(c, t, mode, t.Pass != nil, t.Key != nil)
	extra := map[string]string{}
	if mode.batch {
		extra[batchEnv] = "1"
	}
	var b *broker
	if useAskpass {
		askpass, err := a.ensureAskpass()
		if err != nil {
			return err
		}
		if b, err = a.newBroker(t.Pass, mode.batch); err != nil {
			return err
		}
		defer b.close()
		extra["SSH_ASKPASS"] = askpass
		extra["SSH_ASKPASS_REQUIRE"] = "force"
		extra[brokerEnv] = b.path
	}
	var ka *keyAgent
	if t.Key != nil {
		var err error
		if ka, err = a.newKeyAgent(t.Key); err != nil {
			return err
		}
		defer ka.close()
		extra[agentEnv] = ka.addr()
	}
	t.wipe() // the broker and the agent hold their own copies now

	cmd := exec.Command(real, argv...)
	cmd.Args[0] = "ssh" // a ProxyJump hop then finds ssh through PATH: the shim, for a registered jump host
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = setPath(a.sshChildEnv(extra), a.pathWith(true))
	prepareSSH(cmd, mode.batch)
	sigs := catchSessionSignals() // before the interrupt handler goes, so no signal finds neither
	defer sigs.stop()
	stopInterrupt()
	if err := cmd.Start(); err != nil {
		return err
	}
	sigs.forward(cmd.Process)
	afterSSHStart(cmd.Process, mode.batch)
	pid := cmd.Process.Pid
	_, started, _ := procInfo(pid)
	if n := os.Getenv(nonceEnv); mode.strict && reNonce.MatchString(n) {
		fmt.Fprintln(os.Stderr, startMarker+n)
	}
	if b != nil {
		b.serve(pid, started)
	}
	if ka != nil {
		ka.serve(pid)
	}
	drop := time.AfterFunc(secretTTL, func() {
		if b != nil {
			b.drop()
		}
		if ka != nil {
			ka.drop()
		}
	})
	defer drop.Stop()
	return childExit(cmd.Wait())
}

// ---- the broker (askpass side of this process) -------------------------------------

type askpassRequest struct {
	Prompt string `json:"prompt"`
	Hint   string `json:"hint,omitempty"`
	Hinted bool   `json:"hinted"` // SSH_ASKPASS_PROMPT was set
}

type askpassResponse struct {
	OK     bool   `json:"ok"`
	Secret []byte `json:"secret,omitempty"`
	Batch  bool   `json:"batch,omitempty"` // nobody to ask: do not prompt either
}

type broker struct {
	path  string
	ln    *net.UnixListener
	batch bool

	mu       sync.Mutex
	pass     []byte
	given    bool
	sshPid   int
	sshStart time.Time
	ready    chan struct{}
}

func (a *app) newBroker(pass []byte, batch bool) (*broker, error) {
	if err := secureDir(a.runDir); err != nil {
		return nil, err
	}
	path := filepath.Join(a.runDir, randomHex(8)+brokerExt)
	if len(path) > sockPathMax {
		return nil, a.fail("err_socket_path", "Path", path)
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := restrictSocket(path); err != nil {
		ln.Close()
		os.Remove(path)
		return nil, err
	}
	b := &broker{path: path, ln: ln, batch: batch, ready: make(chan struct{})}
	if pass != nil {
		b.pass = append([]byte(nil), pass...)
	}
	go b.acceptLoop()
	return b, nil
}

// serve tells the broker which ssh it serves; connections wait until then.
func (b *broker) serve(pid int, started time.Time) {
	b.mu.Lock()
	b.sshPid, b.sshStart = pid, started
	b.mu.Unlock()
	close(b.ready)
}

func (b *broker) acceptLoop() {
	for {
		c, err := b.ln.AcceptUnix()
		if err != nil {
			return
		}
		go b.handle(c, time.Now())
	}
}

func (b *broker) handle(c *net.UnixConn, accepted time.Time) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(idleTimeout))
	same, pid, err := peerOf(c)
	if err != nil || !same {
		return
	}
	select {
	case <-b.ready:
	case <-time.After(idleTimeout):
		return
	}
	var rq askpassRequest
	if json.NewDecoder(io.LimitReader(c, 4*maxPrompt)).Decode(&rq) != nil {
		return
	}
	rs := askpassResponse{Batch: b.batch}
	if secret := b.answer(pid, accepted, rq); secret != nil {
		rs.OK, rs.Secret = true, secret
	}
	_ = json.NewEncoder(c).Encode(rs)
	wipe(rs.Secret)
}

// answer hands out the password, once, to the askpass that the ssh started
// by this process runs for a plain password prompt. Anything else (a host
// key question, a passphrase, a one-time code, a second try, an askpass of
// another ssh such as a ProxyJump hop) gets nothing.
func (b *broker) answer(pid int, accepted time.Time, rq askpassRequest) []byte {
	ppid, started, err := procInfo(pid)
	if err != nil || started.After(accepted) { // a reused pid
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if ppid != b.sshPid || started.Before(b.sshStart) {
		return nil
	}
	if rq.Hinted || !isPasswordPrompt(rq.Prompt) || b.given || b.pass == nil {
		return nil
	}
	b.given = true
	out := b.pass
	b.pass = nil
	return out
}

func (b *broker) drop() {
	b.mu.Lock()
	defer b.mu.Unlock()
	wipe(b.pass)
	b.pass = nil
}

func (b *broker) close() {
	b.ln.Close()
	os.Remove(b.path)
	b.drop()
}

// rePasswordPrompt is the one prompt the password is given for: ssh's own
// "user@host's password: " and a keyboard-interactive "Password: ", which
// OpenSSH shows as "(user@host) Password: ".
var rePasswordPrompt = regexp.MustCompile(`(?i)^(\(\S+\) )?(\S+'s )?password: ?$`)

// isPasswordPrompt is deliberately narrow: whatever else a server or ssh may
// ask (passphrase, new password, PIN, one-time or verification code, a host
// key question) is not answered with the password.
func isPasswordPrompt(p string) bool {
	p = strings.TrimSpace(p)
	if len(p) > 300 || strings.ContainsAny(p, "\r\n") {
		return false
	}
	low := strings.ToLower(p)
	for _, w := range []string{"passphrase", "new ", "again", "retype", "confirm", "current", "old ", "pin",
		"otp", "one-time", "one time", "verification", "code", "token", "yes/no"} {
		if strings.Contains(low, w) {
			return false
		}
	}
	return rePasswordPrompt.MatchString(p)
}

// cleanStale removes broker and agent sockets whose process is gone.
func (a *app) cleanStale() {
	for _, ext := range []string{brokerExt, agentExt} {
		m, _ := filepath.Glob(filepath.Join(a.runDir, "*"+ext))
		for _, p := range m {
			c, err := net.DialTimeout("unix", p, time.Second)
			if err == nil {
				c.Close()
				continue
			}
			if isConnRefused(err) {
				os.Remove(p)
			}
		}
	}
}

// ---- the askpass helper (se-env-askpass) ------------------------------------------------

// cmdAskpass is what ssh runs as SSH_ASKPASS. It asks the broker of the
// se-env that started this ssh; when the broker has nothing for this prompt,
// it asks the person at the terminal itself (never in batch mode). It prints
// the answer on stdout, as ssh expects, or exits with 1.
func (a *app) cmdAskpass(args []string) error {
	prompt := strings.Join(args, " ")
	if len(prompt) > maxPrompt {
		prompt = prompt[:maxPrompt]
	}
	hint, hinted := os.LookupEnv("SSH_ASKPASS_PROMPT")
	batch := os.Getenv(batchEnv) == "1"
	if path := os.Getenv(brokerEnv); path != "" && filepath.Dir(path) == a.runDir && strings.HasSuffix(path, brokerExt) {
		if rs, ok := a.askBroker(path, askpassRequest{Prompt: prompt, Hint: hint, Hinted: hinted}); ok {
			if rs.OK {
				_, err := os.Stdout.Write(append(rs.Secret, '\n'))
				wipe(rs.Secret)
				return err
			}
			batch = batch || rs.Batch
		}
	}
	if batch {
		return exitCode(1)
	}
	return askTerminal(prompt, hint, hinted)
}

// askBroker asks the broker. Like a session client, it talks only to a
// socket served by a process of this user that is its own ancestor.
func (a *app) askBroker(path string, rq askpassRequest) (askpassResponse, bool) {
	var rs askpassResponse
	ac, err := a.dialAgent(path, ownAgent)
	if err != nil {
		return rs, false
	}
	defer ac.c.Close()
	ac.c.SetDeadline(time.Now().Add(idleTimeout))
	if json.NewEncoder(ac.c).Encode(rq) != nil {
		return rs, false
	}
	if json.NewDecoder(io.LimitReader(ac.c, 64<<10)).Decode(&rs) != nil {
		return rs, false
	}
	return rs, true
}

// shownPrompt keeps a prompt (partly server-controlled) from driving the terminal.
func shownPrompt(p string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || (r >= 0x20 && r != 0x7f && !(r >= 0x80 && r < 0xa0)) {
			return r
		}
		return '?'
	}, p)
}

// askTerminal asks on the controlling terminal, the way ssh itself would.
func askTerminal(prompt, hint string, hinted bool) error {
	in, out, err := openTerminal()
	if err != nil {
		return exitCode(1)
	}
	defer in.Close()
	if out != in {
		defer out.Close()
	}
	prompt = shownPrompt(prompt)
	switch {
	case hinted && hint == "none": // a notice ("confirm user presence"); ssh ends it
		fmt.Fprintln(out, prompt)
		return nil
	case hinted && hint == "confirm":
		fmt.Fprint(out, prompt+" [y/N] ")
		line, _ := readLine(in)
		if l := strings.ToLower(strings.TrimSpace(line)); l == "y" || l == "yes" {
			return nil
		}
		return exitCode(1)
	}
	fmt.Fprint(out, prompt)
	var answer []byte
	// A host key question and ssh's repeat of it ("Please type 'yes', 'no' or
	// the fingerprint") are questions, not secrets: echo the answer.
	if low := strings.ToLower(prompt); strings.Contains(low, "yes/no") || strings.Contains(low, "please type 'yes'") {
		line, err := readLine(in)
		if err != nil && line == "" {
			return exitCode(1)
		}
		answer = []byte(strings.TrimRight(line, "\r\n"))
	} else {
		fd := int(in.Fd())
		if st, err := term.GetState(fd); err == nil {
			defer restoreOnSignal(fd, st, out)()
		}
		answer, err = term.ReadPassword(fd)
		fmt.Fprintln(out)
		if err != nil {
			return exitCode(1)
		}
	}
	_, err = os.Stdout.Write(append(answer, '\n'))
	wipe(answer)
	return err
}

// restoreOnSignal puts the terminal back as it was (echo on) when the
// helper is interrupted while echo is off, as ssh's own prompt does. The
// returned function removes the handler.
func restoreOnSignal(fd int, st *term.State, out *os.File) func() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	done := make(chan struct{})
	go func() {
		select {
		case <-ch:
			_ = term.Restore(fd, st)
			fmt.Fprintln(out)
			os.Exit(130)
		case <-done:
		}
	}()
	return func() {
		signal.Stop(ch)
		close(done)
	}
}

// readLine reads one line byte by byte, so nothing after it is consumed.
func readLine(f *os.File) (string, error) {
	var b strings.Builder
	buf := make([]byte, 1)
	for b.Len() < 4096 {
		n, err := f.Read(buf)
		if n == 1 {
			if buf[0] == '\n' {
				return b.String(), nil
			}
			b.WriteByte(buf[0])
		}
		if err != nil {
			return b.String(), err
		}
	}
	return b.String(), nil
}

// ---- helper executables ------------------------------------------------------------------

func (a *app) askpassPath() string { return filepath.Join(a.bin, askpassFile) }
func (a *app) shimDir() string     { return filepath.Join(a.home, "shim") }
func (a *app) shimPath() string    { return filepath.Join(a.shimDir(), sshFile) }

// installHelpers creates (or refreshes) se-env-askpass in bin and the ssh
// shim in shim/: se-env under other names (helperLink in sys_*.go).
func (a *app) installHelpers() error {
	if _, err := a.ensureAskpass(); err != nil {
		return err
	}
	if err := secureDir(a.shimDir()); err != nil {
		return err
	}
	if err := helperLink(a.shimPath(), a.self); err != nil {
		return a.fail("err_helper", "Path", a.shimPath(), "Detail", err.Error())
	}
	return nil
}

// ensureAskpass makes sure SSH_ASKPASS can be the helper next to se-env.
func (a *app) ensureAskpass() (string, error) {
	p := a.askpassPath()
	if err := helperLink(p, a.self); err != nil {
		return "", a.fail("err_helper", "Path", p, "Detail", err.Error())
	}
	return p, nil
}

// ---- sshm --------------------------------------------------------------------------------

// cmdSSHM runs sshm with the shim first in PATH, so every ssh it starts goes
// through `se-env ssh`. sshm itself never sees a secret.
func (a *app) cmdSSHM(args []string) error {
	if err := a.platformReady(); err != nil {
		return err
	}
	if err := a.checkPerms(); err != nil {
		return err
	}
	if err := a.installHelpers(); err != nil {
		return err
	}
	a.syncQuietly()
	if cfg, err := sshmConfig(args); err == nil {
		b, _ := os.ReadFile(cfg)
		if !a.hasInclude(b) {
			fmt.Fprintln(os.Stderr, "se-env: "+a.t.S("hint_sshm_include", "Path", cfg))
		}
		for _, o := range a.knownHosts().overridden(b) {
			fmt.Fprintln(os.Stderr, "se-env: "+a.t.S("warn_sshm_override", "Path", cfg, "Alias", o.Alias,
				"Profile", o.Profile, "Field", o.Field, "Value", o.Value, "Real", o.Real))
		}
	}
	path, err := lookPathIn(sshmFile, a.origPath)
	if err != nil {
		return a.fail("err_sshm_not_found")
	}
	env := setPath(a.sshChildEnv(nil), a.pathWith(true))
	return runCommand(path, append([]string{"sshm"}, args...), env)
}

// ---- keys --------------------------------------------------------------------------------

// parseHostKey parses the private key of a host (OpenSSH or PEM, unencrypted).
func parseHostKey(pemBytes []byte) (any, ssh.Signer, error) {
	raw, err := ssh.ParseRawPrivateKey(pemBytes)
	if err != nil {
		return nil, nil, err
	}
	s, err := ssh.NewSignerFromKey(raw)
	if err != nil {
		wipeKey(raw)
		return nil, nil, err
	}
	return raw, s, nil
}
