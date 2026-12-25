package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
)

// SSH hosts live in profiles. A host is one public key, SSHHOST_<ID>, whose
// value is a line of space-separated name=value fields:
//
//	alias=core-rt01 host=10.0.0.1 user=@ADMIN_ID port=22 pass=@NOC_PASS key=@MY_SSHKEY jump=bastion tags=noc,router
//
// "@NAME" refers to another key of the same profile. Existing key names are
// often irregular and shared by many hosts (one password for a whole
// network), so a host refers to them instead of copying them. pass and key
// are always references to secret keys; host, user, port and jump are a
// literal or a reference. <ID> only makes the key name unique: hosts are
// always looked up by their alias.
//
// The definition is a public value, so the plaintext copy (vault/<p>.public)
// lets `host ls`, the generated ssh config and completion show it without
// Touch ID. Like every public value, that copy is for display only: `se-env
// ssh` takes the address, user, port and jump host from the decrypted profile.

const (
	hostKeyPrefix = "SSHHOST_"
	passKeyPrefix = "SSHPASS_" // created by `host add --ask-pass`
	sshKeyPrefix  = "SSHKEY_"  // created by `host add --key-file`
	maxKeyFile    = 64 << 10
)

// reservedSSHSecret reports a key `host add` creates for a password or a
// private key (SSHPASS_<ID>, SSHKEY_<ID>). These reach ssh only through the
// askpass broker and the agent: `exec` never puts them in a command's
// environment. A key a host merely refers to (--pass-key) is an ordinary key.
func reservedSSHSecret(k string) bool {
	return strings.HasPrefix(k, passKeyPrefix) || strings.HasPrefix(k, sshKeyPrefix)
}

var (
	reAlias   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$`)
	reHostVal = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,252}$`)
	reUserVal = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,99}$`)
	reJumpHop = regexp.MustCompile(`^([A-Za-z0-9_][A-Za-z0-9_.-]{0,99}@)?(\[[0-9A-Fa-f:.]{2,45}\]|[A-Za-z0-9_][A-Za-z0-9_.-]{0,252})(:[0-9]{1,5})?$`)
	reTag     = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}$`)
)

// The checks below are strict on purpose: a value ends up in ssh's command
// line (-o HostName=...) and in the generated ssh config, so it must never
// hold a space, a quote, '%' (ssh's tokens), '#' or a leading '-'.

func validHost(v string) bool { return reHostVal.MatchString(v) }
func validUser(v string) bool { return reUserVal.MatchString(v) }

func validPort(v string) bool {
	if len(v) == 0 || len(v) > 5 || strings.Trim(v, "0123456789") != "" {
		return false
	}
	n, err := strconv.Atoi(v)
	return err == nil && n >= 1 && n <= 65535
}

// validJump accepts ssh's ProxyJump syntax: [user@]host[:port], hops separated by commas.
func validJump(v string) bool {
	if v == "" || len(v) > 1000 {
		return false
	}
	for _, hop := range strings.Split(v, ",") {
		m := reJumpHop.FindStringSubmatch(hop)
		if m == nil || (m[3] != "" && !validPort(m[3][1:])) {
			return false
		}
	}
	return true
}

// hostField says how a field of a definition is checked.
var hostFields = map[string]func(string) bool{
	"host": validHost, "user": validUser, "port": validPort, "jump": validJump,
}

// hostDef is a host definition as written in SSHHOST_<ID>.
type hostDef struct {
	Profile, Key string // where it is stored
	Alias        string
	Host, User   string // literal or "@KEY"
	Port, Jump   string // literal or "@KEY"
	Pass, SSHKey string // key names (without "@"), or ""
	Tags         []string
}

// hostFieldError names the field of a definition that is wrong.
type hostFieldError struct{ field, value string }

func (e *hostFieldError) Error() string { return "invalid " + e.field + ": " + e.value }

func refName(v string) (string, bool) {
	if strings.HasPrefix(v, "@") {
		return v[1:], true
	}
	return "", false
}

func validRef(k string) bool { return reKey.MatchString(k) && !unsafeKey(k) }

// checkHostValue checks a literal or a reference for one of host, user, port, jump.
func checkHostValue(field, v string) error {
	if k, ok := refName(v); ok {
		if !validRef(k) {
			return &hostFieldError{field, v}
		}
		return nil
	}
	if !hostFields[field](v) {
		return &hostFieldError{field, v}
	}
	return nil
}

// parseHostDef parses the value of an SSHHOST_ key.
func parseHostDef(profile, key, value string) (*hostDef, error) {
	d := &hostDef{Profile: profile, Key: key}
	seen := map[string]bool{}
	for _, f := range strings.Fields(value) {
		name, v, ok := strings.Cut(f, "=")
		if !ok || v == "" || seen[name] {
			return nil, &hostFieldError{"field", f}
		}
		seen[name] = true
		switch name {
		case "alias":
			if !reAlias.MatchString(v) {
				return nil, &hostFieldError{name, v}
			}
			d.Alias = v
		case "host", "user", "port", "jump":
			if err := checkHostValue(name, v); err != nil {
				return nil, err
			}
			switch name {
			case "host":
				d.Host = v
			case "user":
				d.User = v
			case "port":
				d.Port = v
			case "jump":
				d.Jump = v
			}
		case "pass", "key":
			k, ok := refName(v)
			if !ok || !validRef(k) {
				return nil, &hostFieldError{name, v}
			}
			if name == "pass" {
				d.Pass = k
			} else {
				d.SSHKey = k
			}
		case "tags":
			for _, t := range strings.Split(v, ",") {
				if !reTag.MatchString(t) {
					return nil, &hostFieldError{name, v}
				}
				d.Tags = append(d.Tags, t)
			}
		default:
			return nil, &hostFieldError{"field", f}
		}
	}
	if d.Alias == "" {
		return nil, &hostFieldError{"alias", ""}
	}
	if d.Host == "" {
		return nil, &hostFieldError{"host", ""}
	}
	return d, nil
}

// String is the value stored in SSHHOST_<ID>, fields in a fixed order.
func (d *hostDef) String() string {
	parts := []string{"alias=" + d.Alias, "host=" + d.Host}
	add := func(name, v string) {
		if v != "" {
			parts = append(parts, name+"="+v)
		}
	}
	add("user", d.User)
	add("port", d.Port)
	add("jump", d.Jump)
	if d.Pass != "" {
		add("pass", "@"+d.Pass)
	}
	if d.SSHKey != "" {
		add("key", "@"+d.SSHKey)
	}
	add("tags", strings.Join(d.Tags, ","))
	return strings.Join(parts, " ")
}

func (d *hostDef) id() string { return strings.TrimPrefix(d.Key, hostKeyPrefix) }

// refs lists the keys a definition refers to.
func (d *hostDef) refs() []string {
	var out []string
	for _, v := range []string{d.Host, d.User, d.Port, d.Jump} {
		if k, ok := refName(v); ok {
			out = append(out, k)
		}
	}
	for _, k := range []string{d.Pass, d.SSHKey} {
		if k != "" {
			out = append(out, k)
		}
	}
	return out
}

// hostDefsIn returns the definitions among the public keys of a profile (the
// decrypted one, or the plaintext copy for display). Malformed ones are left
// out; bad lists them by key name.
func hostDefsIn(profile string, kv map[string]string, pub map[string]bool) (defs []*hostDef, bad []string) {
	for _, k := range sortedKeys(kv) {
		if !strings.HasPrefix(k, hostKeyPrefix) || (pub != nil && !pub[k]) {
			continue
		}
		d, err := parseHostDef(profile, k, kv[k])
		if err != nil {
			bad = append(bad, k)
			continue
		}
		defs = append(defs, d)
	}
	return defs, bad
}

// knownHosts are the host definitions as the plaintext copies of every
// profile show them: for display, completion and finding which profile to
// decrypt. Never for a value that is used.
type knownHosts struct {
	defs   []*hostDef
	public map[string]map[string]string // profile -> public values (from the copy)
	keys   map[string]map[string]bool   // profile -> key names (from the index)
}

func (a *app) knownHosts() *knownHosts {
	kh := &knownHosts{public: map[string]map[string]string{}, keys: map[string]map[string]bool{}}
	for _, p := range a.allProfiles() {
		pv := a.publicValues(p)
		kh.public[p] = pv
		names := map[string]bool{}
		if ks, ok := a.indexKeys(p); ok {
			for _, k := range ks {
				names[k] = true
			}
		}
		kh.keys[p] = names
		defs, _ := hostDefsIn(p, pv, nil)
		kh.defs = append(kh.defs, defs...)
	}
	sort.SliceStable(kh.defs, func(i, j int) bool {
		if kh.defs[i].Alias != kh.defs[j].Alias {
			return kh.defs[i].Alias < kh.defs[j].Alias
		}
		return kh.defs[i].Profile < kh.defs[j].Profile
	})
	return kh
}

// find returns the definitions with this alias (more than one is an error the
// caller reports: an alias must be unique across profiles).
func (kh *knownHosts) find(alias string) []*hostDef {
	var out []*hostDef
	for _, d := range kh.defs {
		if d.Alias == alias {
			out = append(out, d)
		}
	}
	return out
}

// shown is a field as far as the plaintext copy tells it: a literal, or the
// value of a referenced public key. hidden: the field refers to a secret key
// (or to a key the copy does not have).
func (kh *knownHosts) shown(d *hostDef, field, raw string) (val string, hidden bool) {
	if raw == "" {
		return "", false
	}
	k, isRef := refName(raw)
	if !isRef {
		return raw, false
	}
	v, ok := kh.public[d.Profile][k]
	if !ok || !hostFields[field](v) {
		return "", true
	}
	return v, false
}

// hostTarget is a definition resolved against the decrypted profile: what
// `se-env ssh` actually uses.
type hostTarget struct {
	Profile, Alias         string
	Host, User, Port, Jump string
	Pass                   []byte // the password, or nil
	Key                    []byte // the private key (PEM), or nil
}

func (t *hostTarget) wipe() {
	wipe(t.Pass)
	wipe(t.Key)
	t.Pass, t.Key = nil, nil
}

// resolveHost resolves a definition taken from the decrypted profile. Every
// value is checked again after resolving: a reference may point at any key.
func (a *app) resolveHost(d *hostDef, kv map[string]string, pub map[string]bool) (*hostTarget, error) {
	t := &hostTarget{Profile: d.Profile, Alias: d.Alias}
	get := func(field, raw string) (string, error) {
		if raw == "" {
			return "", nil
		}
		v := raw
		if k, ok := refName(raw); ok {
			var found bool
			if v, found = kv[k]; !found {
				return "", a.fail("err_host_missing_ref", "Alias", d.Alias, "Key", k, "Profile", d.Profile)
			}
		}
		if !hostFields[field](v) {
			return "", a.fail("err_host_bad_value", "Alias", d.Alias, "Field", field, "Profile", d.Profile)
		}
		return v, nil
	}
	var err error
	if t.Host, err = get("host", d.Host); err != nil {
		return nil, err
	}
	if t.User, err = get("user", d.User); err != nil {
		return nil, err
	}
	if t.Port, err = get("port", d.Port); err != nil {
		return nil, err
	}
	if t.Jump, err = get("jump", d.Jump); err != nil {
		return nil, err
	}
	secret := func(k string) ([]byte, error) {
		if k == "" {
			return nil, nil
		}
		v, ok := kv[k]
		if !ok {
			return nil, a.fail("err_host_missing_ref", "Alias", d.Alias, "Key", k, "Profile", d.Profile)
		}
		if pub[k] {
			return nil, a.fail("err_host_ref_public", "Key", k, "Profile", d.Profile)
		}
		return []byte(v), nil
	}
	if t.Pass, err = secret(d.Pass); err != nil {
		return nil, err
	}
	if t.Key, err = secret(d.SSHKey); err != nil {
		t.wipe()
		return nil, err
	}
	return t, nil
}

// hostID turns an alias into the <ID> of its key names.
func hostID(alias string) string {
	id := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return r - 'a' + 'A'
		case r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			return r
		}
		return '_'
	}, alias)
	if len(id) > 40 {
		id = id[:40]
	}
	return id
}

// ---- host add ------------------------------------------------------------------

type hostAddOpts struct {
	profile, alias           string
	host, user, port, jump   string
	tags                     []string
	passKey, keyKey, keyFile string
	askPass                  bool
}

func (a *app) parseHostAdd(args []string) (*hostAddOpts, error) {
	o := &hostAddOpts{}
	var pos []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "--ask-pass":
			o.askPass = true
			continue
		case "--host", "--user", "--port", "--jump", "--tags", "--pass-key", "--key-key", "--key-file":
		default:
			if strings.HasPrefix(arg, "-") {
				return nil, a.fail("usage_host_add")
			}
			pos = append(pos, arg)
			continue
		}
		if i+1 >= len(args) {
			return nil, a.fail("err_option_value", "Opt", arg)
		}
		v := args[i+1]
		i++
		switch arg {
		case "--host":
			o.host = v
		case "--user":
			o.user = v
		case "--port":
			o.port = v
		case "--jump":
			o.jump = v
		case "--tags":
			for _, t := range strings.Split(v, ",") {
				if t = strings.TrimSpace(t); t != "" {
					o.tags = append(o.tags, t)
				}
			}
		case "--pass-key":
			o.passKey = strings.TrimPrefix(v, "@")
		case "--key-key":
			o.keyKey = strings.TrimPrefix(v, "@")
		case "--key-file":
			o.keyFile = v
		}
	}
	if len(pos) != 2 || o.host == "" || (o.askPass && o.passKey != "") || (o.keyKey != "" && o.keyFile != "") {
		return nil, a.fail("usage_host_add")
	}
	o.profile, o.alias = pos[0], pos[1]
	if err := a.checkProfile(o.profile); err != nil {
		return nil, err
	}
	if !reAlias.MatchString(o.alias) {
		return nil, a.fail("err_host_alias", "Alias", orEmpty(o.alias))
	}
	for _, f := range []struct{ name, v string }{{"host", o.host}, {"user", o.user}, {"port", o.port}, {"jump", o.jump}} {
		if f.v == "" {
			continue
		}
		if err := checkHostValue(f.name, f.v); err != nil {
			return nil, a.fail("err_host_field", "Field", "--"+f.name, "Value", printable(f.v))
		}
	}
	for _, t := range o.tags {
		if !reTag.MatchString(t) {
			return nil, a.fail("err_host_field", "Field", "--tags", "Value", printable(t))
		}
	}
	for _, k := range []string{o.passKey, o.keyKey} {
		if k != "" && !validRef(k) {
			return nil, a.fail("err_invalid_key", "Name", k)
		}
	}
	return o, nil
}

// readKeyFile reads a private key file and returns it unencrypted in OpenSSH
// format. A passphrase is asked for (hidden) when the file needs one: se-env's
// own encryption takes its place.
func (a *app) readKeyFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, a.fail("err_key_file", "Path", path)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil || len(raw) > maxKeyFile {
		return nil, a.fail("err_key_file", "Path", path)
	}
	defer wipe(raw)
	key, err := ssh.ParseRawPrivateKey(raw)
	var pm *ssh.PassphraseMissingError
	if errors.As(err, &pm) {
		pass, perr := a.readSecret(a.t.S("label_key_passphrase", "Path", path))
		if perr != nil {
			return nil, perr
		}
		pb := []byte(pass)
		key, err = ssh.ParseRawPrivateKeyWithPassphrase(raw, pb)
		wipe(pb)
	}
	if err != nil {
		return nil, a.fail("err_key_file", "Path", path)
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	wipeKey(key)
	if err != nil {
		return nil, a.fail("err_key_file", "Path", path)
	}
	enc := pem.EncodeToMemory(block)
	wipe(block.Bytes)
	out := append([]byte(nil), bytes.TrimRight(enc, "\n")...)
	wipe(enc)
	return out, nil
}

// cmdHostAdd: host add <profile> <alias> --host <v|@KEY> [...]
func (a *app) cmdHostAdd(args []string) error {
	o, err := a.parseHostAdd(args)
	if err != nil {
		return err
	}
	if err := a.requireInit(); err != nil {
		return err
	}
	for _, d := range a.knownHosts().find(o.alias) {
		if d.Profile != o.profile {
			return a.fail("err_host_alias_taken", "Alias", o.alias, "Profile", d.Profile)
		}
	}
	// Secrets are read before the profile is locked, like `set`.
	var pass, keyPEM []byte
	defer func() { wipe(pass); wipe(keyPEM) }()
	if o.askPass {
		v, err := a.readSecret(a.t.S("label_ssh_password", "Alias", o.alias, "Profile", o.profile))
		if err != nil {
			return err
		}
		if strings.ContainsRune(v, 0) {
			return a.fail("err_value_nul")
		}
		pass = []byte(v)
	}
	if o.keyFile != "" {
		if keyPEM, err = a.readKeyFile(o.keyFile); err != nil {
			return err
		}
	}
	unlock, err := a.lockProfile(o.profile)
	if err != nil {
		return err
	}
	defer unlock()
	a.want(a.t.S("auth_target_host", "Alias", o.alias, "Profile", o.profile), a.t.S("auth_do_host_add"))
	kv, pub, err := a.loadForChange(o.profile)
	if err != nil {
		return err
	}
	defs, _ := hostDefsIn(o.profile, kv, pub)
	var old *hostDef
	for _, d := range defs {
		if d.Alias == o.alias {
			old = d
		}
	}
	d := &hostDef{Profile: o.profile, Alias: o.alias, Host: o.host, User: o.user, Port: o.port, Jump: o.jump,
		Pass: o.passKey, SSHKey: o.keyKey, Tags: o.tags}
	if old != nil {
		d.Key = old.Key
	} else {
		d.Key = a.newHostKey(o, kv)
	}
	id := d.id()
	// The keys `host add` creates are named after the definition. One that
	// exists already is overwritten only if it is this definition's own.
	owned := func(k string) error {
		if _, exists := kv[k]; exists && (old == nil || (old.Pass != k && old.SSHKey != k)) {
			return a.fail("err_host_key_exists", "Key", k, "Profile", o.profile)
		}
		return nil
	}
	if pass != nil {
		d.Pass = passKeyPrefix + id
		if err := owned(d.Pass); err != nil {
			return err
		}
	}
	if keyPEM != nil {
		d.SSHKey = sshKeyPrefix + id
		if err := owned(d.SSHKey); err != nil {
			return err
		}
	}
	// Every reference must point at a key that exists (or is being created);
	// a password or a private key must be a secret.
	for _, k := range d.refs() {
		if (k == d.Pass && pass != nil) || (k == d.SSHKey && keyPEM != nil) {
			continue
		}
		if _, ok := kv[k]; !ok {
			return a.fail("err_host_missing_ref", "Alias", o.alias, "Key", k, "Profile", o.profile)
		}
	}
	for _, k := range []string{o.passKey, o.keyKey} {
		if k != "" && pub[k] {
			return a.fail("err_host_ref_public", "Key", k, "Profile", o.profile)
		}
	}
	if pass != nil {
		kv[d.Pass] = string(pass)
		delete(pub, d.Pass)
	}
	if keyPEM != nil {
		kv[d.SSHKey] = string(keyPEM)
		delete(pub, d.SSHKey)
	}
	kv[d.Key] = d.String()
	pub[d.Key] = true
	if _, err := a.resolveHost(d, kv, pub); err != nil { // the referenced values must be usable
		return err
	}
	if err := a.saveProfile(o.profile, kv, pub); err != nil {
		return err
	}
	if old != nil {
		fmt.Fprintln(os.Stderr, a.t.S("msg_host_updated", "Alias", o.alias, "Profile", o.profile, "Key", d.Key))
	} else {
		fmt.Fprintln(os.Stderr, a.t.S("msg_host_added", "Alias", o.alias, "Profile", o.profile, "Key", d.Key))
	}
	a.syncQuietly()
	return nil
}

// newHostKey picks SSHHOST_<ID> for a new alias: <ID> from the alias, with a
// suffix when it, or a key host add would create with it, is taken.
func (a *app) newHostKey(o *hostAddOpts, kv map[string]string) string {
	base := hostID(o.alias)
	for n := 1; ; n++ {
		id := base
		if n > 1 {
			id = base + "_" + strconv.Itoa(n)
		}
		taken := func(k string) bool { _, ok := kv[k]; return ok }
		if taken(hostKeyPrefix+id) || (o.askPass && taken(passKeyPrefix+id)) || (o.keyFile != "" && taken(sshKeyPrefix+id)) {
			continue
		}
		return hostKeyPrefix + id
	}
}

// ---- host rm -------------------------------------------------------------------

// cmdHostRm: host rm <profile> <alias>. Like `rm`, always the real key, never
// a session. The keys host add created for this host go with it, unless
// another host refers to them; other referenced keys stay.
func (a *app) cmdHostRm(args []string) error {
	if len(args) != 2 {
		return a.fail("usage_host_rm")
	}
	p, alias := args[0], args[1]
	if err := a.checkProfile(p); err != nil {
		return err
	}
	if !reAlias.MatchString(alias) {
		return a.fail("err_host_alias", "Alias", orEmpty(alias))
	}
	if err := a.requireInit(); err != nil {
		return err
	}
	if err := a.requireProfile(p); err != nil {
		return err
	}
	unlock, err := a.lockProfile(p)
	if err != nil {
		return err
	}
	defer unlock()
	a.want(a.t.S("auth_target_host", "Alias", alias, "Profile", p), a.t.S("auth_do_host_rm"))
	kv, pub, err := a.loadFreshProfile(p, true)
	if err != nil {
		return err
	}
	defs, _ := hostDefsIn(p, kv, pub)
	var target *hostDef
	var others []*hostDef
	for _, d := range defs {
		if d.Alias == alias && target == nil {
			target = d
		} else {
			others = append(others, d)
		}
	}
	if target == nil {
		return a.fail("err_host_not_found", "Alias", alias, "Profile", p)
	}
	used := map[string]bool{}
	for _, d := range others {
		for _, k := range d.refs() {
			used[k] = true
		}
	}
	removed := []string{target.Key}
	delete(kv, target.Key)
	delete(pub, target.Key)
	// Only the keys this host refers to under host add's names: a key that
	// merely has such a name is the user's own.
	for _, k := range []string{passKeyPrefix + target.id(), sshKeyPrefix + target.id()} {
		if _, ok := kv[k]; ok && !used[k] && (k == target.Pass || k == target.SSHKey) {
			delete(kv, k)
			delete(pub, k)
			removed = append(removed, k)
		}
	}
	if err := a.saveProfile(p, kv, pub); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, a.t.S("msg_host_removed", "Alias", alias, "Profile", p, "Keys", strings.Join(removed, ", ")))
	a.syncQuietly()
	return nil
}

// ---- host ls -------------------------------------------------------------------

// hostView is a definition as `host ls`, the MCP server and completion show
// it: from the plaintext copy, with values of secret keys left out.
type hostView struct {
	Alias   string   `json:"alias"`
	Profile string   `json:"profile"`
	Host    *string  `json:"host"`
	User    *string  `json:"user"`
	Port    *int     `json:"port"`
	Jump    *string  `json:"jump"`
	Auth    []string `json:"auth"`
	Tags    []string `json:"tags"`
	Hidden  []string `json:"hidden,omitempty"` // fields whose value is a secret
	Key     string   `json:"key"`              // SSHHOST_<ID>
}

func (kh *knownHosts) view(d *hostDef) hostView {
	v := hostView{Alias: d.Alias, Profile: d.Profile, Key: d.Key, Tags: d.Tags, Auth: []string{}}
	if v.Tags == nil {
		v.Tags = []string{}
	}
	str := func(field, raw string) *string {
		s, hidden := kh.shown(d, field, raw)
		if hidden {
			v.Hidden = append(v.Hidden, field)
		}
		if s == "" {
			return nil
		}
		return &s
	}
	v.Host = str("host", d.Host)
	v.User = str("user", d.User)
	if p := str("port", d.Port); p != nil {
		n, _ := strconv.Atoi(*p)
		v.Port = &n
	}
	v.Jump = str("jump", d.Jump)
	if d.Pass != "" {
		v.Auth = append(v.Auth, "password")
	}
	if d.SSHKey != "" {
		v.Auth = append(v.Auth, "key")
	}
	return v
}

// duplicates are aliases defined in more than one profile.
func (kh *knownHosts) duplicates() map[string]bool {
	seen, dup := map[string]bool{}, map[string]bool{}
	for _, d := range kh.defs {
		if seen[d.Alias] {
			dup[d.Alias] = true
		}
		seen[d.Alias] = true
	}
	return dup
}

func (a *app) cmdHostLs(args []string) error {
	asJSON, profile := false, ""
	for _, arg := range args {
		switch {
		case arg == "--json":
			asJSON = true
		case profile == "" && !strings.HasPrefix(arg, "-"):
			profile = arg
		default:
			return a.fail("usage_host_ls")
		}
	}
	if profile != "" {
		if err := a.checkProfile(profile); err != nil {
			return err
		}
		if err := a.requireProfile(profile); err != nil {
			return err
		}
	}
	kh := a.knownHosts()
	var views []hostView
	for _, d := range kh.defs {
		if profile == "" || d.Profile == profile {
			views = append(views, kh.view(d))
		}
	}
	if asJSON {
		if views == nil {
			views = []hostView{}
		}
		out, err := json.MarshalIndent(views, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(out))
		return nil
	}
	if len(views) == 0 {
		fmt.Fprintln(os.Stderr, a.t.S("msg_no_hosts"))
		return nil
	}
	hidden := a.t.S("word_hidden")
	cell := func(v *string, field string, hv hostView) string {
		for _, h := range hv.Hidden {
			if h == field {
				return hidden
			}
		}
		if v == nil {
			return "-"
		}
		return showValue(*v)
	}
	rows := [][]string{{a.t.S("col_alias"), a.t.S("col_profile"), a.t.S("col_host"), a.t.S("col_user"),
		a.t.S("col_port"), a.t.S("col_auth"), a.t.S("col_jump"), a.t.S("col_tags")}}
	for _, hv := range views {
		port := "-"
		if hv.Port != nil {
			port = strconv.Itoa(*hv.Port)
		}
		for _, h := range hv.Hidden {
			if h == "port" {
				port = hidden
			}
		}
		auth := "-"
		if len(hv.Auth) > 0 {
			kind := map[string]string{"password": a.t.S("auth_kind_password"), "key": a.t.S("auth_kind_key")}
			var words []string
			for _, w := range hv.Auth {
				words = append(words, kind[w])
			}
			auth = strings.Join(words, "+")
		}
		tags := "-"
		if len(hv.Tags) > 0 {
			tags = strings.Join(hv.Tags, ",")
		}
		rows = append(rows, []string{hv.Alias, hv.Profile, cell(hv.Host, "host", hv), cell(hv.User, "user", hv),
			port, auth, cell(hv.Jump, "jump", hv), tags})
	}
	printTable(rows)
	if dup := kh.duplicates(); len(dup) > 0 {
		var names []string
		for n := range dup {
			names = append(names, n)
		}
		sort.Strings(names)
		fmt.Fprintln(os.Stderr, "se-env: "+a.t.S("warn_host_duplicates", "Aliases", strings.Join(names, ", ")))
	}
	return nil
}

// printTable prints rows with columns padded to the widest cell.
func printTable(rows [][]string) {
	var widths []int
	for _, r := range rows {
		for i, c := range r {
			if i >= len(widths) {
				widths = append(widths, 0)
			}
			widths[i] = max(widths[i], displayWidth(c))
		}
	}
	for _, r := range rows {
		var b strings.Builder
		for i, c := range r {
			b.WriteString(c)
			if i < len(r)-1 {
				b.WriteString(strings.Repeat(" ", widths[i]-displayWidth(c)+2))
			}
		}
		fmt.Println(strings.TrimRight(b.String(), " "))
	}
}

// ---- the generated ssh config ----------------------------------------------------

func (a *app) sshDir() string      { return filepath.Join(a.home, "ssh") }
func (a *app) sshFragment() string { return filepath.Join(a.sshDir(), "config") }

// fragment is the ssh config for the registered hosts. Only what the
// plaintext copy shows publicly is written; the values in it are hints for
// ssh and sshm (`se-env ssh` passes the authenticated ones on the command
// line). Aliases defined in more than one profile are left out.
func (kh *knownHosts) fragment() []byte {
	var b strings.Builder
	b.WriteString("# Written by se-env (se-env host sync). Do not edit: it is rewritten from the\n")
	b.WriteString("# host definitions in the vault. `se-env ssh` takes the real values from the\n")
	b.WriteString("# encrypted profile; this file is only a hint for ssh and sshm.\n")
	dup := kh.duplicates()
	for _, d := range kh.defs {
		if dup[d.Alias] {
			fmt.Fprintf(&b, "\n# %s: defined in more than one profile, left out\n", d.Alias)
			continue
		}
		tags := append([]string{"se-env", d.Profile}, d.Tags...)
		fmt.Fprintf(&b, "\n# Tags: %s\nHost %s\n", strings.Join(tags, ", "), d.Alias)
		for _, f := range []struct{ name, field, raw string }{
			{"HostName", "host", d.Host}, {"User", "user", d.User}, {"Port", "port", d.Port}, {"ProxyJump", "jump", d.Jump}} {
			if v, hidden := kh.shown(d, f.field, f.raw); v != "" && !hidden {
				fmt.Fprintf(&b, "    %s %s\n", f.name, v)
			}
		}
	}
	return []byte(b.String())
}

// hostSync rewrites the fragment. It reads only the plaintext copies, so it
// never asks for Touch ID.
func (a *app) hostSync() error {
	if err := secureDir(a.sshDir()); err != nil {
		return err
	}
	data := a.knownHosts().fragment()
	if old, err := os.ReadFile(a.sshFragment()); err == nil && bytes.Equal(old, data) {
		return nil
	}
	return writeAtomic(a.sshFragment(), data) // 0600: ssh refuses a config others may write
}

// syncQuietly rewrites the fragment after add/rm; a failure is only reported.
func (a *app) syncQuietly() {
	if err := a.hostSync(); err != nil {
		fmt.Fprintln(os.Stderr, "se-env: "+a.t.S("warn_host_sync", "Path", a.sshFragment(), "Detail", err.Error()))
	}
}

func (a *app) cmdHostSync(args []string) error {
	if len(args) != 0 {
		return a.fail("usage_host_sync")
	}
	if err := a.hostSync(); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, a.t.S("msg_host_synced", "Path", a.sshFragment()))
	return nil
}

// ---- host setup -------------------------------------------------------------------

// userSSHConfig is the ssh config `host setup` adds the Include line to. A
// variable so the tests never touch the real one.
var userSSHConfig = func() (string, error) {
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, ".ssh", "config"), nil
}

// includeLine is the line that makes ssh and sshm read the fragment: "~/..."
// when it is under the home directory, quoted when it holds a space. It uses
// forward slashes: ssh's config parser takes a backslash as an escape, so a
// Windows path like D:\x would not survive it.
func (a *app) includeLine() string {
	p := filepath.ToSlash(a.sshFragment())
	if h, err := os.UserHomeDir(); err == nil {
		if rel, err := filepath.Rel(h, p); err == nil && !strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel) {
			p = "~/" + filepath.ToSlash(rel)
		}
	}
	if strings.ContainsAny(p, " \t") {
		p = `"` + p + `"`
	}
	return "Include " + p
}

// hasInclude reports whether an ssh config includes the fragment.
func (a *app) hasInclude(cfg []byte) bool {
	want := filepath.ToSlash(filepath.Clean(a.sshFragment()))
	home, _ := os.UserHomeDir()
	sc := bufio.NewScanner(bytes.NewReader(cfg))
	for sc.Scan() {
		keyword, rest := splitSSHOption(sc.Text())
		if !strings.EqualFold(keyword, "include") {
			continue
		}
		for _, arg := range configArgs(rest) {
			if strings.HasPrefix(arg, "~/") && home != "" {
				arg = filepath.Join(home, arg[2:])
			}
			if samePath(filepath.ToSlash(filepath.Clean(filepath.FromSlash(arg))), want) {
				return true
			}
		}
	}
	return false
}

// configArgs splits the arguments of an ssh config line as ssh does
// (argv_split): whitespace separates, "..." and '...' quote, a backslash
// escapes the next character, and an unquoted '#' starts a comment.
func configArgs(s string) []string {
	var out []string
	var cur strings.Builder
	in, quote, esc := false, rune(0), false
	for _, r := range s {
		switch {
		case esc:
			cur.WriteRune(r)
			esc = false
		case r == '\\':
			esc, in = true, true
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote, in = r, true
		case r == ' ' || r == '\t' || r == '\r' || r == '\n':
			if in {
				out = append(out, cur.String())
				cur.Reset()
				in = false
			}
		case r == '#' && !in:
			return out
		default:
			cur.WriteRune(r)
			in = true
		}
	}
	if in {
		out = append(out, cur.String())
	}
	return out
}

// samePath compares paths as the file system does (case-insensitive on Windows).
func samePath(x, y string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(x, y)
	}
	return x == y
}

// includeState: the ssh config's path and whether it includes the fragment.
func (a *app) includeState() (string, bool) {
	cfg, err := userSSHConfig()
	if err != nil {
		return "", false
	}
	b, err := os.ReadFile(cfg)
	return cfg, err == nil && a.hasInclude(b)
}

// sshmConfig is the ssh config sshm reads and edits: -c/--config among its
// arguments, otherwise the user's ssh config.
func sshmConfig(args []string) (string, error) {
	for i, arg := range args {
		var p string
		switch {
		case arg == "--":
			return userSSHConfig()
		case arg == "-c" || arg == "--config":
			if i+1 >= len(args) {
				return userSSHConfig()
			}
			p = args[i+1]
		case strings.HasPrefix(arg, "--config="):
			p = arg[len("--config="):]
		case strings.HasPrefix(arg, "-c") && len(arg) > 2:
			p = strings.TrimPrefix(arg[2:], "=")
		default:
			continue
		}
		if home, err := os.UserHomeDir(); err == nil && strings.HasPrefix(p, "~/") {
			p = filepath.Join(home, p[2:])
		}
		return p, nil
	}
	return userSSHConfig()
}

// hostOverride is a setting an ssh config gives a registered host that
// `se-env ssh` does not use.
type hostOverride struct {
	Alias, Profile string
	Field          string // ssh's keyword: HostName, User, Port, ProxyJump
	Value, Real    string // in the config; in the definition
}

// overridden lists the settings an ssh config gives registered hosts that
// `se-env ssh` replaces with the definition's (sshArgv): HostName, and User,
// Port (22 when the definition has none) and ProxyJump when the definition
// has them. An edit made there, by hand or in sshm, has no effect on such a
// host. Only this file is read, not the files it includes. A field that
// refers to a secret key cannot be compared and is skipped.
func (kh *knownHosts) overridden(cfg []byte) []hostOverride {
	fields := map[string]string{"hostname": "HostName", "user": "User", "port": "Port", "proxyjump": "ProxyJump"}
	var out []hostOverride
	var hosts []string        // patterns of the current Host block
	seen := map[string]bool{} // alias + field: ssh keeps the first value
	sc := bufio.NewScanner(bytes.NewReader(cfg))
	for sc.Scan() {
		keyword, rest := splitSSHOption(sc.Text())
		kw := strings.ToLower(keyword)
		switch kw {
		case "host":
			hosts = configArgs(rest)
			continue
		case "match":
			hosts = nil
			continue
		}
		field, ok := fields[kw]
		args := configArgs(rest)
		if !ok || len(args) == 0 {
			continue
		}
		for _, h := range hosts {
			defs := kh.find(h) // a pattern with * or ! matches no alias
			if len(defs) != 1 || seen[h+" "+kw] {
				continue
			}
			seen[h+" "+kw] = true
			real, ok := kh.used(defs[0], kw)
			same := args[0] == real || (kw == "hostname" && strings.EqualFold(args[0], real))
			if ok && !same {
				out = append(out, hostOverride{Alias: h, Profile: defs[0].Profile, Field: field,
					Value: printable(args[0]), Real: real})
			}
		}
	}
	return out
}

// used is the value `se-env ssh` passes for an ssh keyword (sshArgv). ok is
// false when it passes none (ssh's config decides) or when the value is
// secret.
func (kh *knownHosts) used(d *hostDef, keyword string) (string, bool) {
	var field, raw string
	switch keyword {
	case "hostname":
		field, raw = "host", d.Host
	case "user":
		field, raw = "user", d.User
	case "port":
		if d.Port == "" {
			return "22", true
		}
		field, raw = "port", d.Port
	case "proxyjump":
		field, raw = "jump", d.Jump
	}
	v, hidden := kh.shown(d, field, raw)
	return v, v != "" && !hidden
}

// addInclude puts the Include line at the top of the user's ssh config
// (ssh takes the first value it finds, so the registered hosts come first).
// The file as it was before the first change is kept as <config>.se-env.bak. A symlinked config is
// followed, so a dotfiles link stays a link.
func (a *app) addInclude(cfg string) error {
	if real, err := filepath.EvalSymlinks(cfg); err == nil {
		cfg = real
	}
	old, err := os.ReadFile(cfg)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(cfg), 0o700); err != nil {
		return err
	}
	// The first backup is kept: a later one could only hold an already
	// changed file.
	if len(old) > 0 && !exists(cfg+".se-env.bak") {
		if err := writeAtomic(cfg+".se-env.bak", old); err != nil {
			return err
		}
	}
	var b bytes.Buffer
	b.WriteString("# Added by se-env host setup: the hosts registered with se-env (se-env host ls)\n")
	b.WriteString(a.includeLine() + "\n\n")
	b.Write(old)
	return writeAtomic(cfg, b.Bytes())
}

// cmdHostSetup: host setup [--include | --no-include]. Idempotent.
func (a *app) cmdHostSetup(args []string) error {
	mode := "ask"
	for _, arg := range args {
		switch arg {
		case "--include":
			mode = "yes"
		case "--no-include":
			mode = "no"
		default:
			return a.fail("usage_host_setup")
		}
	}
	if err := a.platformReady(); err != nil {
		return err
	}
	if err := a.checkPerms(); err != nil {
		return err
	}
	if err := a.installHelpers(); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, a.t.S("msg_helpers_ready", "Askpass", a.askpassPath(), "Shim", a.shimPath()))
	if err := a.hostSync(); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, a.t.S("msg_host_synced", "Path", a.sshFragment()))
	cfg, ok := a.includeState()
	switch {
	case cfg == "":
	case ok:
		fmt.Fprintln(os.Stderr, a.t.S("msg_include_present", "Path", cfg))
	case mode == "no":
		fmt.Fprintln(os.Stderr, a.t.S("hint_include", "Path", cfg, "Line", a.includeLine()))
	default:
		if mode == "ask" {
			if err := a.confirm(a.t.S("confirm_include", "Path", cfg, "Line", a.includeLine())); err != nil {
				fmt.Fprintln(os.Stderr, a.t.S("hint_include", "Path", cfg, "Line", a.includeLine()))
				break
			}
		}
		if err := a.addInclude(cfg); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, a.t.S("msg_include_added", "Path", cfg))
	}
	fmt.Fprintln(os.Stderr, a.t.S("msg_host_setup_next", "Self", a.self))
	return nil
}

// ---- host --------------------------------------------------------------------------

func (a *app) cmdHost(args []string) error {
	if len(args) == 0 {
		return a.fail("usage_host")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "add":
		return a.cmdHostAdd(rest)
	case "ls", "list":
		return a.cmdHostLs(rest)
	case "rm":
		return a.cmdHostRm(rest)
	case "sync":
		return a.cmdHostSync(rest)
	case "setup":
		return a.cmdHostSetup(rest)
	}
	return a.fail("usage_host")
}
