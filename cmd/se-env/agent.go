package main

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// A session keeps decrypted profiles in the memory of the `se-env session`
// process (the agent) and nowhere else: nothing is written to disk and no key
// is put in the environment. se-env processes started under the session's
// command ask the agent over a Unix socket. The agent answers only peers that
//   - run as the same user, and
//   - descend from the session's command (checked through the kernel's
//     process table, so it cannot be claimed by setting a variable).
// Lifetime (TTL) and scope (--only) are held and enforced by the agent. After
// the TTL nothing is served until a member asks to open the session again and
// the user approves it: the agent itself asks for Touch ID (open).
//
// The session of an application (appsession.go) uses the same agent in a
// process of its own. There the agent does every decryption itself.

const (
	maxMessage   = 32 << 20 // bytes per connection
	idleTimeout  = 10 * time.Second
	touchTimeout = 5 * time.Minute // a client holding a profile lock while Touch ID is shown
)

type request struct {
	Op      string `json:"op"` // status | acquire | put | forget | lock | end | open
	Profile string `json:"profile,omitempty"`
	Sum     string `json:"sum,omitempty"`  // SHA-256 of the vault file the data came from
	Data    []byte `json:"data,omitempty"` // decrypted profile
	Key     []byte `json:"key,omitempty"`  // age file key of that vault file
}

type response struct {
	OK   bool         `json:"ok"`
	Hit  bool         `json:"hit,omitempty"`
	Sum  string       `json:"sum,omitempty"` // with a hit: SHA-256 of the vault file the data came from
	Data []byte       `json:"data,omitempty"`
	Info *sessionInfo `json:"info,omitempty"`

	Denied bool `json:"denied,omitempty"` // the agent asked for Touch ID and did not get it
}

type cachedInfo struct {
	Name string `json:"name"`
	At   int64  `json:"at"`
}

type sessionInfo struct {
	ID     string       `json:"id"`
	Cmd    string       `json:"cmd"`
	App    string       `json:"app,omitempty"` // the application's path, for an application's session
	Pid    int          `json:"pid"`           // the agent (se-env session) process; the application for its session
	Start  int64        `json:"start"`
	Exp    int64        `json:"exp"`
	Only   []string     `json:"only,omitempty"`
	Cached []cachedInfo `json:"cached,omitempty"`
	Member bool         `json:"member"` // the asking process belongs to this session
}

type cacheEntry struct {
	sum  string
	data []byte // sealed (sealSecret): on Windows encrypted while it is not being served
	key  []byte // sealed like data; nil after a save
	at   time.Time
}

func (e *cacheEntry) wipe() {
	wipe(e.data)
	wipe(e.key)
}

type agent struct {
	a          *app
	id, path   string
	ln         *net.UnixListener
	sys        sessionSys // how members are recognised (sys_*.go)
	only       []string
	cmd        string
	ttl        time.Duration
	start, exp time.Time // exp carries no monotonic reading: sleep counts towards the TTL
	app        *appReg   // set for the session of an application
	root       int       // app only: the application's process...
	rootStart  time.Time // ...and when it started, so a reused pid is not taken for it

	mu      sync.Mutex
	entries map[string]*cacheEntry
	locks   map[string]chan struct{}
	closed  bool
	done    chan struct{}

	names       []string // profiles the session held when it was last wiped (open)
	bundle      *bundle  // their file keys, encrypted to the Secure Enclave key
	flight      *flight  // an open that is asking for Touch ID now
	deniedUntil time.Time
}

func (a *app) sockPath(id string) string { return filepath.Join(a.runDir, id+".sock") }

// newAgent creates the listening socket under a temporary name. Nothing can
// reach it until serve() publishes it.
func (a *app) newAgent(ttl time.Duration, only []string, cmdName string) (*agent, error) {
	return a.newAgentID(randomHex(8), ttl, only, cmdName)
}

func (a *app) newAgentID(id string, ttl time.Duration, only []string, cmdName string) (*agent, error) {
	if err := secureDir(a.runDir); err != nil {
		return nil, err
	}
	os.RemoveAll(filepath.Join(a.runDir, "sessions")) // on-disk caches of se-env 0.4 and earlier
	ag := &agent{a: a, id: id, path: a.sockPath(id), only: only, cmd: cmdName, ttl: ttl,
		entries: map[string]*cacheEntry{}, locks: map[string]chan struct{}{}, done: make(chan struct{})}
	if len(ag.path) > sockPathMax {
		return nil, a.fail("err_socket_path", "Path", ag.path)
	}
	if err := ag.prepare(); err != nil {
		return nil, err
	}
	tmp := ag.tmpPath()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: tmp, Net: "unix"})
	if err != nil {
		return nil, err
	}
	ln.SetUnlinkOnClose(false)
	ag.ln = ln
	if err := restrictSocket(tmp); err != nil {
		ln.Close()
		os.Remove(tmp)
		return nil, err
	}
	now := time.Now()
	ag.start, ag.exp = now, now.Add(ttl).Round(0)
	return ag, nil
}

// tmpPath is where the socket is bound. Where the platform can tell members
// before the command starts (bindDirect), that is its final name.
func (ag *agent) tmpPath() string {
	if bindDirect {
		return ag.path
	}
	return filepath.Join(ag.a.runDir, "."+ag.id+".tmp")
}

// serve starts answering for the process tree rooted at pid and publishes the
// socket. The accept loop runs before the socket has its final name, so no
// connection ever waits unexamined.
func (ag *agent) serve(root int) error {
	ag.setRoot(root)
	go ag.acceptLoop()
	go ag.expiryLoop()
	if bindDirect {
		return nil
	}
	if err := os.Rename(ag.tmpPath(), ag.path); err != nil {
		ag.shutdown()
		return err
	}
	return nil
}

func (ag *agent) acceptLoop() {
	for {
		c, err := ag.ln.AcceptUnix()
		if err != nil {
			return
		}
		go ag.handle(c, time.Now())
	}
}

func (ag *agent) expiryLoop() {
	for {
		platformTick()
		if ag.app != nil && (!ag.rootAlive() || ag.idle()) {
			ag.shutdown() // the next se-env in the application starts a new agent
			return
		}
		ag.mu.Lock()
		left := time.Until(ag.exp)
		expired := left <= 0 && len(ag.entries) > 0
		ag.mu.Unlock()
		if expired {
			ag.wipeAll()
		}
		if left <= 0 {
			left = 5 * time.Second
		}
		select {
		case <-ag.done:
			return
		case <-time.After(min(left, 5*time.Second)): // short steps: timers pause while the Mac sleeps
		}
	}
}

// shutdown ends the session for good: the cache is wiped and the socket disappears.
// The command keeps running; se-env inside it asks for Touch ID again.
func (ag *agent) shutdown() {
	ag.mu.Lock()
	defer ag.mu.Unlock()
	if ag.closed {
		return
	}
	ag.closed = true
	ag.wipeAllLocked()
	close(ag.done)
	ag.ln.Close()
	os.Remove(ag.path)
	os.Remove(ag.tmpPath())
	ag.release()
}

func (ag *agent) wipeAllLocked() {
	for p, e := range ag.entries {
		e.wipe()
		delete(ag.entries, p)
	}
}

// wipeAll drops every decrypted profile. What stays is their names and their
// file keys, encrypted to the Secure Enclave key: `se-env unlock` gets them
// back with one Touch ID.
func (ag *agent) wipeAll() {
	ag.mu.Lock()
	keys := map[string][]byte{}
	var names []string
	for p, e := range ag.entries {
		names = append(names, p)
		if k, ok := openSecret(e.key); ok && len(k) == fileKeySize {
			keys[e.sum] = k
		}
	}
	ag.wipeAllLocked()
	if len(names) > 0 {
		sort.Strings(names)
		ag.names, ag.bundle = names, nil
	}
	ag.mu.Unlock()
	if ag.app != nil || len(names) == 0 { // an application's bundle is a file
		wipeKeys(keys)
		return
	}
	b := ag.a.newBundle(keys)
	wipeKeys(keys)
	ag.mu.Lock()
	if ag.bundle == nil {
		ag.bundle = b
	}
	ag.mu.Unlock()
}

func (ag *agent) over() bool {
	ag.mu.Lock()
	defer ag.mu.Unlock()
	return ag.closed || !time.Now().Before(ag.exp)
}

func (ag *agent) allows(p string) bool {
	if !reProfile.MatchString(p) {
		return false
	}
	if len(ag.only) == 0 {
		return true
	}
	for _, o := range ag.only {
		if o == p {
			return true
		}
	}
	return false
}

// lock takes the per-profile lock; false if the session ended while waiting.
func (ag *agent) lock(p string) bool {
	ag.mu.Lock()
	ch := ag.locks[p]
	if ch == nil {
		ch = make(chan struct{}, 1)
		ag.locks[p] = ch
	}
	ag.mu.Unlock()
	select {
	case ch <- struct{}{}:
		return true
	case <-ag.done:
		return false
	}
}

func (ag *agent) unlock(p string) {
	ag.mu.Lock()
	ch := ag.locks[p]
	ag.mu.Unlock()
	if ch != nil {
		select {
		case <-ch:
		default:
		}
	}
}

func (ag *agent) info(member bool) *sessionInfo {
	ag.mu.Lock()
	defer ag.mu.Unlock()
	si := &sessionInfo{ID: ag.id, Cmd: ag.cmd, Pid: os.Getpid(), Start: ag.start.Unix(), Exp: ag.exp.Unix(),
		Only: ag.only, Member: member}
	if ag.app != nil {
		si.App, si.Pid = ag.app.Path, ag.root
	}
	for p, e := range ag.entries {
		si.Cached = append(si.Cached, cachedInfo{Name: p, At: e.at.Unix()})
	}
	sort.Slice(si.Cached, func(i, j int) bool { return si.Cached[i].Name < si.Cached[j].Name })
	return si
}

// descendsFrom reports whether pid is root or one of its descendants. A
// process whose ancestors have exited is re-parented to launchd (macOS) and
// so no longer counts. Windows keeps the dead parent's pid, which another
// process may reuse: a parent that started after its child is not the
// parent, so the walk stops there.
func descendsFrom(pid, root int) bool {
	var child time.Time
	for i := 0; i < 256 && pid > 1; i++ {
		ppid, started, err := procInfo(pid)
		if err != nil || (!child.IsZero() && started.After(child)) {
			return false
		}
		if pid == root {
			return true
		}
		pid, child = ppid, started
	}
	return false
}

func (ag *agent) handle(c *net.UnixConn, accepted time.Time) {
	defer c.Close()
	same, pid, err := peerOf(c)
	if err != nil || !same {
		return
	}
	member := ag.isMember(pid, accepted) && (ag.app == nil || ag.rootAlive())
	dec := json.NewDecoder(io.LimitReader(c, maxMessage))
	enc := json.NewEncoder(c)
	held := "" // profile whose lock this connection holds after a miss
	defer func() {
		if held != "" {
			ag.unlock(held)
		}
	}()
	reply := func(r response) bool {
		c.SetWriteDeadline(time.Now().Add(idleTimeout))
		err := enc.Encode(r)
		wipe(r.Data)
		return err == nil
	}
	for {
		wait := idleTimeout
		if held != "" {
			wait = touchTimeout
		}
		c.SetReadDeadline(time.Now().Add(wait))
		var rq request
		if dec.Decode(&rq) != nil {
			return
		}
		c.SetReadDeadline(time.Time{})
		var rs response
		switch rq.Op {
		case "status": // metadata only; any process of this user may ask
			rs = response{OK: true, Info: ag.info(member)}
		case "lock", "end": // dropping the cache only ever makes se-env ask again
			if rq.Op == "end" {
				ag.shutdown()
			} else {
				ag.wipeAll()
			}
			rs.OK = true
		case "open": // a member may ask; the user decides (Touch ID)
			if !member || held != "" {
				break
			}
			if rs.OK = ag.open(pid, true); rs.OK {
				rs.Info = ag.info(member)
			} else {
				rs.Denied = true
			}
		case "acquire":
			if ag.app != nil { // the agent decrypts; the client never holds a lock
				if member && ag.allows(rq.Profile) {
					rs = ag.acquireApp(pid, rq.Profile)
				}
				break
			}
			if held != "" || !member || !ag.allows(rq.Profile) || ag.over() || !ag.lock(rq.Profile) {
				break
			}
			if data, sum, ok := ag.lookup(rq.Profile); ok {
				ag.unlock(rq.Profile)
				rs = response{OK: true, Hit: true, Sum: sum, Data: data}
			} else {
				held = rq.Profile
				rs.OK = true
			}
		case "put":
			if !member || ag.app != nil || !ag.allows(rq.Profile) || len(rq.Sum) != 64 || ag.over() {
				break
			}
			if held == rq.Profile { // after a miss: this client decrypted the profile
				ag.store(rq.Profile, rq.Sum, rq.Data, rq.Key, false)
				ag.unlock(held)
				held, rs.OK = "", true
			} else if held == "" && ag.lock(rq.Profile) { // after a save: refresh only
				rs.OK = ag.store(rq.Profile, rq.Sum, rq.Data, nil, true)
				ag.unlock(rq.Profile)
			}
		case "forget":
			if member && held == "" && ag.allows(rq.Profile) && ag.lock(rq.Profile) {
				ag.drop(rq.Profile)
				ag.unlock(rq.Profile)
				rs.OK = true
			}
		}
		wipe(rq.Data)
		wipe(rq.Key)
		if !reply(rs) {
			return
		}
	}
}

// lookup returns a copy of the cached profile if it still matches the vault
// file. A stale entry is wiped at once.
func (ag *agent) lookup(p string) (data []byte, sum string, ok bool) {
	sum, err := fileSHA256(ag.a.profileFile(p))
	ag.mu.Lock()
	defer ag.mu.Unlock()
	e := ag.entries[p]
	if e == nil {
		return nil, "", false
	}
	if err != nil || e.sum != sum || !time.Now().Before(ag.exp) {
		e.wipe()
		delete(ag.entries, p)
		return nil, "", false
	}
	// An entry that cannot be opened is a miss, never an empty profile: a
	// client that took it for one would save over the real profile.
	data, ok = openSecret(e.data)
	if !ok {
		e.wipe()
		delete(ag.entries, p)
		return nil, "", false
	}
	return data, sum, true
}

// store keeps a profile. With refreshOnly it replaces an existing entry and
// never adds one: a profile enters the cache only after a decryption.
func (ag *agent) store(p, sum string, data, key []byte, refreshOnly bool) bool {
	ag.mu.Lock()
	defer ag.mu.Unlock()
	return ag.storeLocked(p, sum, data, key, refreshOnly)
}

func (ag *agent) storeLocked(p, sum string, data, key []byte, refreshOnly bool) bool {
	old := ag.entries[p]
	if ag.closed || (refreshOnly && old == nil) {
		return false
	}
	if old != nil {
		old.wipe()
		delete(ag.entries, p)
	}
	// What cannot be protected in memory is not kept: se-env asks again.
	sealed, ok := sealSecret(data)
	if !ok {
		return false
	}
	var sealedKey []byte
	if len(key) == fileKeySize {
		sealedKey, _ = sealSecret(key) // without it, unlock asks once more
	}
	ag.entries[p] = &cacheEntry{sum: sum, data: sealed, key: sealedKey, at: time.Now()}
	return true
}

func (ag *agent) drop(p string) {
	ag.mu.Lock()
	defer ag.mu.Unlock()
	if e := ag.entries[p]; e != nil {
		e.wipe()
		delete(ag.entries, p)
	}
}
