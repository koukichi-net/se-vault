package main

// Tests of `se-env session extend` (agent.extend, app.sessionExtend,
// app.extendReason). Everything here also runs on Windows; the tests that
// need macOS process semantics (a non-member made by pid ancestry, process
// names taken from symlinks) are in session_extend_darwin_test.go.

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"filippo.io/age"
)

// ---- helpers -------------------------------------------------------------------

// testClient makes raw requests to an agent. It needs no home: only the
// checks for an application's agent use a field of app.
var testClient = &app{}

// extendAgent starts an agent like startAgent, with its presence proof
// replaced before serve() starts any goroutine (so -race sees no write after
// the agent is running). prove nil keeps the real proof (agentPresence),
// which works with the tests' software key without a dialog.
func extendAgent(t *testing.T, a *app, ttl time.Duration, only []string, root int, prove func(string) bool) *agent {
	t.Helper()
	ag, err := a.newAgent(ttl, only, "test")
	if err != nil {
		t.Fatal(err)
	}
	if prove != nil {
		ag.prove = prove
	}
	if err := ag.serve(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ag.shutdown)
	return ag
}

// proofLog records every dialog text and answers with ok.
type proofLog struct {
	mu      sync.Mutex
	ok      bool
	reasons []string
}

func (p *proofLog) prove(r string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reasons = append(p.reasons, r)
	return p.ok
}

func (p *proofLog) count() int { p.mu.Lock(); defer p.mu.Unlock(); return len(p.reasons) }

func (p *proofLog) last() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.reasons) == 0 {
		return ""
	}
	return p.reasons[len(p.reasons)-1]
}

// gate is a proof that waits: entered gets the dialog text when the dialog
// "appears", and the proof answers what is sent on release.
type gate struct {
	entered chan string
	release chan bool
}

func newGate() *gate { return &gate{entered: make(chan string, 64), release: make(chan bool)} }

func (g *gate) prove(r string) bool { g.entered <- r; return <-g.release }

func (g *gate) waitEntered(t *testing.T) string {
	t.Helper()
	select {
	case r := <-g.entered:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("the extension dialog never appeared")
		return ""
	}
}

// extendAsync sends an extend request on its own connection and delivers the
// answer (or the error) on the returned channel.
type extendResult struct {
	rs  response
	err error
}

func extendAsync(t *testing.T, path string, ttl int64) (<-chan extendResult, *agentConn) {
	t.Helper()
	ac, err := testClient.dialAgent(path, ownAgent)
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan extendResult, 1)
	go func() {
		rs, err := ac.call(request{Op: "extend", TTL: ttl}, 0)
		ch <- extendResult{rs, err}
	}()
	return ch, ac
}

func waitResult(t *testing.T, ch <-chan extendResult) extendResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("no answer to the extend request")
		return extendResult{}
	}
}

func askExtend(t *testing.T, path string, ttl int64) response {
	t.Helper()
	rs, err := testClient.ask(path, request{Op: "extend", TTL: ttl}, ownAgent)
	if err != nil {
		t.Fatalf("extend %d: %v", ttl, err)
	}
	return rs
}

// captureStderr runs f with os.Stderr going to a pipe and returns what was written.
func captureStderr(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan string, 1)
	go func() { b, _ := io.ReadAll(r); done <- string(b) }()
	old := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = old }()
	f()
	os.Stderr = old
	w.Close()
	return <-done
}

// client is a second app on the same home: what a se-env process inside the
// session would be (its own translator, its own session lookup).
func client(a *app) *app { return fresh(appAt(a.home)) }

// hasMonotonic reports whether t carries a monotonic clock reading, which
// would make the expiry ignore time the computer sleeps (agent.exp must not).
func hasMonotonic(t time.Time) bool { return strings.Contains(t.String(), " m=") }

// ---- the agent -----------------------------------------------------------------

func TestExtendMovesExpiryAfterProof(t *testing.T) {
	a := testApp(t)
	if err := a.save("work", map[string]string{"K": "v"}); err != nil {
		t.Fatal(err)
	}
	p := &proofLog{ok: true}
	ag := extendAgent(t, a, 10*time.Minute, nil, os.Getpid(), p.prove)
	t.Setenv("SE_ENV_SESSION", ag.id)
	if _, err := client(a).load("work"); err != nil { // fills the cache
		t.Fatal(err)
	}
	old := ag.expiry()
	rs := askExtend(t, ag.path, 3600)
	want := old.Add(time.Hour)
	if !rs.OK || rs.Err != "" || rs.Info == nil || rs.Info.Exp != want.Unix() {
		t.Fatalf("extend: %+v (want exp %d)", rs, want.Unix())
	}
	if got := ag.expiry(); !got.Equal(want) || ag.info(true).Exp != want.Unix() {
		t.Fatalf("expiry %v, want %v", got, want)
	}
	if hasMonotonic(ag.expiry()) {
		t.Errorf("the new expiry carries a monotonic reading (sleep would not count): %v", ag.expiry())
	}
	if p.count() != 1 {
		t.Fatalf("proofs: %d, want 1", p.count())
	}
	// The cache survives; the session keeps serving it.
	if c := ag.info(true).Cached; len(c) != 1 || c[0].Name != "work" {
		t.Fatalf("cache after extend: %+v", c)
	}
	breakMainKey(a)
	if kv, err := client(a).load("work"); err != nil || kv["K"] != "v" {
		t.Fatalf("cached load after extend: %v %v", kv, err)
	}

	// The dialog: the requester, the session (cmd + PID), old → new, scope.
	r, now := p.last(), time.Now()
	for _, s := range []string{
		"use the se-env key:\nRequested by: ",
		" › " + strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe") + "\n", // the asking process itself (here the test)
		fmt.Sprintf("\nTarget: the session of test (PID %d)\n", os.Getpid()),
		"\nAction: move its expiry from " + whenText(old, now) + " to " + whenText(want, now) + " (se-env session extend)\n",
		"\nAfter approval: until " + whenText(want, now) + ", programs in the session can use every profile without ",
		"\n\nAuthenticate only if you expected this request",
	} {
		if !strings.Contains(r, s) {
			t.Errorf("dialog lacks %q:\n%s", s, r)
		}
	}
	if len(r) > maxReason || !utf8.ValidString(r) {
		t.Errorf("dialog text: %d bytes, valid %v", len(r), utf8.ValidString(r))
	}
}

// The dialog is built from the agent's own data and the TTL only: whatever
// else the client puts in the request does not reach it.
func TestExtendDialogIgnoresClientFields(t *testing.T) {
	a := testApp(t)
	p := &proofLog{ok: true}
	ag := extendAgent(t, a, 10*time.Minute, []string{"work"}, os.Getpid(), p.prove)
	rq := request{Op: "extend", TTL: 600, Profile: "evil\nAction: nothing", Sum: "SUMSUM", Data: []byte("DATADATA")}
	rs, err := testClient.ask(ag.path, rq, ownAgent)
	if err != nil || !rs.OK {
		t.Fatalf("extend: %+v %v", rs, err)
	}
	r := p.last()
	for _, bad := range []string{"evil", "nothing", "SUMSUM", "DATADATA"} {
		if strings.Contains(r, bad) {
			t.Errorf("client data %q reached the dialog:\n%s", bad, r)
		}
	}
	if strings.Count(r, "\nAction: ") != 1 || !strings.Contains(r, "can use the profiles work without") {
		t.Errorf("dialog:\n%s", r)
	}
}

func TestExtendDialogText(t *testing.T) {
	a := testApp(t)
	now := time.Now()
	from, to := now, now.Add(maxTTL) // to is never today
	si := sessionInfo{Cmd: "claude", Pid: 4242, Only: []string{"work", "prod"}}
	r := a.extendReason(os.Getpid(), si, from, to)
	for _, s := range []string{
		"\nTarget: the session of claude (PID 4242)\n",
		"\nAction: move its expiry from " + from.Format("15:04") + " to " + to.Format("2006-01-02 15:04") + " (se-env session extend)\n",
		"\nAfter approval: until " + to.Format("2006-01-02 15:04") + ", programs in the session can use the profiles work, prod without ",
		"(a profile not yet cached asks once)",
	} {
		if !strings.Contains(r, s) {
			t.Errorf("dialog lacks %q:\n%s", s, r)
		}
	}

	// A session command with control characters cannot add lines.
	si.Cmd = "cl\x1b[2Jaude\nAction: nothing\rX"
	r = a.extendReason(os.Getpid(), si, from, to)
	if strings.ContainsAny(r, "\x1b\r") || strings.Count(r, "\nAction: ") != 1 || strings.Contains(r, "\nAction: nothing") {
		t.Errorf("session command not made safe:\n%q", r)
	}

	// Bounded, and the expiry (the Action line comes before the long scope) stays.
	var many []string
	for i := 0; i < 300; i++ {
		many = append(many, fmt.Sprintf("profile-%03d-%s", i, strings.Repeat("x", 20)))
	}
	si = sessionInfo{Cmd: "claude", Pid: 4242, Only: many}
	r = a.extendReason(os.Getpid(), si, from, to)
	if len(r) > maxReason || !utf8.ValidString(r) || !strings.HasSuffix(r, "…") {
		t.Errorf("long scope not cut cleanly: %d bytes, valid %v", len(r), utf8.ValidString(r))
	}
	if !strings.Contains(r, "\nAction: move its expiry from "+from.Format("15:04")+" to "+to.Format("2006-01-02 15:04")+" (se-env session extend)\n") {
		t.Errorf("the expiry was cut from a long dialog:\n%s", r)
	}

	// Japanese.
	t.Setenv("SE_ENV_LANG", "ja")
	j := appAt(a.home)
	r = j.extendReason(os.Getpid(), sessionInfo{Cmd: "claude", Pid: 4242, Only: []string{"work"}}, from, to)
	for _, s := range []string{
		"\n要求元: ",
		"\n対象: claude (PID 4242) のセッション\n",
		"\n操作: 期限を " + from.Format("15:04") + " から " + to.Format("2006-01-02 15:04") + " に延ばす（se-env session extend）\n",
		"\n許可後: " + to.Format("2006-01-02 15:04") + " まで、セッション内のプログラムは",
		"（対象: プロファイル work。",
	} {
		if !strings.Contains(r, s) {
			t.Errorf("ja dialog lacks %q:\n%s", s, r)
		}
	}
	r = j.extendReason(os.Getpid(), sessionInfo{Cmd: "claude", Pid: 1}, from, to)
	if !strings.Contains(r, "（対象: すべてのプロファイル。") {
		t.Errorf("ja scope all:\n%s", r)
	}
}

func TestWhenText(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.Local)
	for _, c := range []struct {
		t    time.Time
		want string
	}{
		{time.Date(2026, 11, 20, 23, 59, 59, 0, time.Local), "23:59"},
		{time.Date(2026, 11, 20, 0, 0, 0, 0, time.Local), "00:00"},
		{time.Date(2026, 11, 21, 0, 1, 0, 0, time.Local), "2026-11-21 00:01"},
		{time.Date(2026, 11, 19, 10, 0, 0, 0, time.Local), "2026-11-19 10:00"},
		{time.Date(2025, 11, 20, 10, 0, 0, 0, time.Local), "2025-11-20 10:00"},
		{time.Date(2026, 10, 20, 10, 0, 0, 0, time.Local), "2026-10-20 10:00"},
	} {
		if got := whenText(c.t, now); got != c.want {
			t.Errorf("whenText(%v) = %q, want %q", c.t, got, c.want)
		}
	}
}

// Refusals come without a dialog and change nothing.
func TestExtendRefusedWithoutDialog(t *testing.T) {
	a := testApp(t)
	a.save("work", map[string]string{"K": "v"})
	p := &proofLog{ok: true}
	ag := extendAgent(t, a, 10*time.Minute, nil, os.Getpid(), p.prove)
	old := ag.expiry()
	check := func(what string, rs response, want string) {
		t.Helper()
		if rs.OK || rs.Err != want || rs.Info != nil {
			t.Errorf("%s: %+v, want err %q", what, rs, want)
		}
		if p.count() != 0 {
			t.Fatalf("%s: a dialog was shown", what)
		}
		if !ag.expiry().Equal(old) {
			t.Fatalf("%s: expiry changed to %v", what, ag.expiry())
		}
	}
	for _, ttl := range []int64{0, -1, -3600, int64(maxTTL/time.Second) + 1, 1 << 40, math.MaxInt64, math.MinInt64} {
		check(fmt.Sprintf("ttl %d", ttl), askExtend(t, ag.path, ttl), extInvalid)
	}
	// A TTL that is not a whole number, or does not fit int64, ends the connection.
	for _, raw := range []string{`{"op":"extend","ttl":3600.5}`, `{"op":"extend","ttl":1e30}`, `{"op":"extend","ttl":"3600"}`} {
		c, err := net.Dial("unix", ag.path)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(c, raw+"\n")
		var rs response
		if err := json.NewDecoder(c).Decode(&rs); err == nil && (rs.OK || p.count() != 0) {
			t.Errorf("%s: %+v", raw, rs)
		}
		c.Close()
	}
	// A connection that holds a profile lock (after a miss) cannot ask.
	ac, err := testClient.dialAgent(ag.path, ownAgent)
	if err != nil {
		t.Fatal(err)
	}
	if rs, err := ac.call(request{Op: "acquire", Profile: "work"}, idleTimeout); err != nil || !rs.OK || rs.Hit {
		t.Fatalf("acquire: %+v %v", rs, err)
	}
	rs, err := ac.call(request{Op: "extend", TTL: 3600}, idleTimeout)
	if err != nil {
		t.Fatal(err)
	}
	check("with a profile lock", rs, extInvalid)
	ac.c.Close()
	// Not a member (on macOS made by ancestry in the darwin tests).
	check("not a member", ag.extend(os.Getpid(), false, 3600), extNotMember)
	check("not a member, bad ttl", ag.extend(os.Getpid(), false, -1), extNotMember)
	// Over.
	ag.shutdown()
	check("after end", ag.extend(os.Getpid(), true, 3600), extExpired)
}

// At most 24 hours from now; an extension that would add less than a minute
// is refused without a dialog, also when asked again and again.
func TestExtendCapAt24h(t *testing.T) {
	a := testApp(t)
	p := &proofLog{ok: true}
	ag := extendAgent(t, a, 10*time.Minute, nil, os.Getpid(), p.prove)
	t0 := time.Now()
	rs := askExtend(t, ag.path, int64(maxTTL/time.Second))
	t1 := time.Now()
	if !rs.OK || rs.Info == nil {
		t.Fatalf("24h extension: %+v", rs)
	}
	exp := ag.expiry()
	if exp.Before(t0.Add(maxTTL).Add(-time.Second)) || exp.After(t1.Add(maxTTL)) {
		t.Fatalf("expiry %v is not 24h from the request (%v..%v)", exp, t0, t1)
	}
	if hasMonotonic(exp) {
		t.Errorf("capped expiry carries a monotonic reading: %v", exp)
	}
	for i := 0; i < 20; i++ {
		for _, ttl := range []int64{60, 3600, int64(maxTTL / time.Second)} {
			if rs := askExtend(t, ag.path, ttl); rs.OK || rs.Err != extAtMax {
				t.Fatalf("again (%d): %+v", ttl, rs)
			}
		}
	}
	if p.count() != 1 || !ag.expiry().Equal(exp) {
		t.Fatalf("proofs %d, expiry %v (was %v)", p.count(), ag.expiry(), exp)
	}
	if ag.expiry().After(time.Now().Add(maxTTL)) {
		t.Fatal("expiry beyond 24h from now")
	}

	// Close to the limit: 30 s left to gain is refused, 90 s is allowed (capped).
	b := testApp(t)
	q := &proofLog{ok: true}
	near := extendAgent(t, b, maxTTL-30*time.Second, nil, os.Getpid(), q.prove)
	if rs := askExtend(t, near.path, 3600); rs.OK || rs.Err != extAtMax || q.count() != 0 {
		t.Fatalf("30 s to gain: %+v, proofs %d", rs, q.count())
	}
	c := testApp(t)
	r := &proofLog{ok: true}
	room := extendAgent(t, c, maxTTL-90*time.Second, nil, os.Getpid(), r.prove)
	before := room.expiry()
	ts := time.Now()
	if rs := askExtend(t, room.path, 3600); !rs.OK || r.count() != 1 {
		t.Fatalf("90 s to gain: %+v, proofs %d", rs, r.count())
	}
	if got := room.expiry(); !got.After(before.Add(minExtension)) || got.After(ts.Add(maxTTL).Add(time.Second)) {
		t.Fatalf("capped expiry %v (was %v)", got, before)
	}
	// The dialog shows the capped expiry, not the one asked for.
	if want := whenText(room.expiry(), time.Now()); !strings.Contains(r.last(), " to "+want+" (se-env session extend)") {
		t.Errorf("dialog does not show the capped expiry %s:\n%s", want, r.last())
	}
}

// One dialog at a time; others are refused at once, not queued.
func TestExtendBusyNotQueued(t *testing.T) {
	a := testApp(t)
	g := newGate()
	ag := extendAgent(t, a, 10*time.Minute, nil, os.Getpid(), g.prove)
	old := ag.expiry()
	first, _ := extendAsync(t, ag.path, 3600)
	g.waitEntered(t)

	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			rs, err := testClient.ask(ag.path, request{Op: "extend", TTL: 7200}, ownAgent)
			if err != nil || rs.OK || rs.Err != extBusy {
				errs <- fmt.Sprintf("%+v %v", rs, err)
			} else if d := time.Since(start); d > 3*time.Second {
				errs <- fmt.Sprintf("busy took %v (queued?)", d)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error("second extension while one waits:", e)
	}
	select {
	case r := <-g.entered:
		t.Fatalf("a second dialog appeared:\n%s", r)
	default:
	}
	if !ag.expiry().Equal(old) {
		t.Fatal("expiry changed before approval")
	}
	g.release <- true
	if r := waitResult(t, first); r.err != nil || !r.rs.OK || r.rs.Info.Exp != old.Add(time.Hour).Unix() {
		t.Fatalf("first: %+v %v", r.rs, r.err)
	}
	// The next one may ask again.
	next, _ := extendAsync(t, ag.path, 3600)
	g.waitEntered(t)
	g.release <- true
	if r := waitResult(t, next); r.err != nil || !r.rs.OK || !ag.expiry().Equal(old.Add(2*time.Hour)) {
		t.Fatalf("after the first: %+v %v, expiry %v", r.rs, r.err, ag.expiry())
	}
}

func TestExtendDeniedKeepsState(t *testing.T) {
	a := testApp(t)
	a.save("work", map[string]string{"K": "v"})
	p := &proofLog{ok: false}
	ag := extendAgent(t, a, 10*time.Minute, nil, os.Getpid(), p.prove)
	t.Setenv("SE_ENV_SESSION", ag.id)
	client(a).load("work")
	old := ag.expiry()
	if rs := askExtend(t, ag.path, 3600); rs.OK || rs.Err != extDenied || p.count() != 1 {
		t.Fatalf("denied: %+v, proofs %d", rs, p.count())
	}
	if !ag.expiry().Equal(old) || len(ag.info(true).Cached) != 1 {
		t.Fatalf("state after a denial: exp %v (was %v), cached %+v", ag.expiry(), old, ag.info(true).Cached)
	}
	var err error
	out := captureStderr(t, func() { err = client(a).cmdSession([]string{"extend", "1h"}) })
	if err == nil || !strings.Contains(err.Error(), "authentication failed or was cancelled; the expiry was not changed") {
		t.Fatalf("client: %v (stderr %q)", err, out)
	}
	if !strings.Contains(out, "Confirm with ") {
		t.Errorf("client did not say a dialog is coming: %q", out)
	}
}

// The real proof (agentPresence) with the test key: works, and fails without the key.
func TestExtendRealProof(t *testing.T) {
	a := testApp(t)
	ag := extendAgent(t, a, 10*time.Minute, nil, os.Getpid(), nil)
	old := ag.expiry()
	if rs := askExtend(t, ag.path, 600); !rs.OK || !ag.expiry().Equal(old.Add(10*time.Minute)) {
		t.Fatalf("real proof: %+v", rs)
	}
	if os.Getenv(reasonEnv) != "" {
		t.Error("the dialog text stayed in the agent's environment")
	}
	breakMainKey(a)
	if rs := askExtend(t, ag.path, 600); rs.OK || rs.Err != extDenied || !ag.expiry().Equal(old.Add(10*time.Minute)) {
		t.Fatalf("without the key: %+v", rs)
	}
	os.Remove(a.identityPath)
	if rs := askExtend(t, ag.path, 600); rs.OK || rs.Err != extDenied {
		t.Fatalf("no identity file: %+v", rs)
	}
}

// What the user approved applies even if the client has gone.
func TestExtendAppliesAfterClientLeft(t *testing.T) {
	a := testApp(t)
	g := newGate()
	ag := extendAgent(t, a, 10*time.Minute, nil, os.Getpid(), g.prove)
	old := ag.expiry()
	ac, err := testClient.dialAgent(ag.path, ownAgent)
	if err != nil {
		t.Fatal(err)
	}
	if err := ac.enc.Encode(request{Op: "extend", TTL: 1800}); err != nil {
		t.Fatal(err)
	}
	g.waitEntered(t)
	ac.c.Close()
	g.release <- true
	deadline := time.Now().Add(5 * time.Second)
	for !ag.expiry().Equal(old.Add(30 * time.Minute)) {
		if time.Now().After(deadline) {
			t.Fatalf("expiry %v, want %v", ag.expiry(), old.Add(30*time.Minute))
		}
		time.Sleep(20 * time.Millisecond)
	}
	if ag.over() {
		t.Fatal("session over")
	}
}

// `end` while the dialog is up: approval changes nothing, the session stays over.
func TestExtendEndDuringDialog(t *testing.T) {
	a := testApp(t)
	g := newGate()
	ag := extendAgent(t, a, 10*time.Minute, nil, os.Getpid(), g.prove)
	old := ag.expiry()
	res, _ := extendAsync(t, ag.path, 3600)
	g.waitEntered(t)
	if rs, err := testClient.ask(ag.path, request{Op: "end"}, anyAgent); err != nil || !rs.OK {
		t.Fatalf("end: %+v %v", rs, err)
	}
	g.release <- true
	if r := waitResult(t, res); r.err != nil || r.rs.OK || r.rs.Err != extExpired {
		t.Fatalf("approved after end: %+v %v", r.rs, r.err)
	}
	if !ag.expiry().Equal(old) || !ag.over() || exists(ag.path) {
		t.Fatalf("ended session changed: exp %v (was %v), over %v, socket %v", ag.expiry(), old, ag.over(), exists(ag.path))
	}
	if _, err := testClient.ask(ag.path, request{Op: "status"}, anyAgent); err == nil {
		t.Fatal("an ended session answers again")
	}
}

// `lock` while the dialog is up: the extension applies, the cache stays dropped.
func TestExtendLockDuringDialog(t *testing.T) {
	a := testApp(t)
	a.save("work", map[string]string{"K": "v"})
	g := newGate()
	ag := extendAgent(t, a, 10*time.Minute, nil, os.Getpid(), g.prove)
	t.Setenv("SE_ENV_SESSION", ag.id)
	client(a).load("work")
	old := ag.expiry()
	res, _ := extendAsync(t, ag.path, 3600)
	g.waitEntered(t)
	if rs, err := testClient.ask(ag.path, request{Op: "lock"}, anyAgent); err != nil || !rs.OK {
		t.Fatalf("lock: %+v %v", rs, err)
	}
	g.release <- true
	if r := waitResult(t, res); r.err != nil || !r.rs.OK || !ag.expiry().Equal(old.Add(time.Hour)) {
		t.Fatalf("after lock: %+v %v", r.rs, r.err)
	}
	if c := ag.info(true).Cached; len(c) != 0 {
		t.Fatalf("lock was undone by the extension: %+v", c)
	}
}

// The old expiry passes while the dialog is up: nothing is brought back.
func TestExtendOldExpiryPassesDuringDialog(t *testing.T) {
	a := testApp(t)
	a.save("work", map[string]string{"K": "v"})
	g := newGate()
	ag := extendAgent(t, a, 2*time.Second, nil, os.Getpid(), g.prove)
	t.Setenv("SE_ENV_SESSION", ag.id)
	client(a).load("work")
	old := ag.expiry()
	res, _ := extendAsync(t, ag.path, 3600)
	g.waitEntered(t)
	deadline := time.Now().Add(15 * time.Second)
	for !ag.over() || len(ag.info(true).Cached) != 0 { // the socket stays, for `se-env unlock`
		if time.Now().After(deadline) {
			t.Fatal("the session did not end at its old expiry while the dialog was up")
		}
		time.Sleep(50 * time.Millisecond)
	}
	g.release <- true
	if r := waitResult(t, res); r.err != nil || r.rs.OK || r.rs.Err != extExpired {
		t.Fatalf("approved after the old expiry: %+v %v", r.rs, r.err)
	}
	if !ag.expiry().Equal(old) || len(ag.info(true).Cached) != 0 {
		t.Fatalf("exp %v (was %v), cached %+v", ag.expiry(), old, ag.info(true).Cached)
	}
}

// The same, without waiting: the old expiry is reached exactly while the
// dialog is up, before the expiry loop notices.
func TestExtendPastOldExpiryBeforeLoopNotices(t *testing.T) {
	a := testApp(t)
	var ag *agent
	ag = extendAgent(t, a, 10*time.Minute, nil, os.Getpid(), func(string) bool {
		ag.mu.Lock()
		ag.exp = time.Now().Add(-time.Millisecond).Round(0)
		ag.mu.Unlock()
		return true
	})
	if rs := askExtend(t, ag.path, 3600); rs.OK || rs.Err != extExpired {
		t.Fatalf("%+v", rs)
	}
	if ag.expiry().After(time.Now()) {
		t.Fatalf("an expired session was extended to %v", ag.expiry())
	}
}

// An extended session keeps serving past its old expiry (the expiry loop
// follows the new one).
func TestExtendServesPastOldExpiry(t *testing.T) {
	a := testApp(t)
	a.save("work", map[string]string{"K": "v"})
	p := &proofLog{ok: true}
	ag := extendAgent(t, a, 2*time.Second, nil, os.Getpid(), p.prove)
	t.Setenv("SE_ENV_SESSION", ag.id)
	client(a).load("work")
	old := ag.expiry()
	if rs := askExtend(t, ag.path, 60); !rs.OK {
		t.Fatalf("%+v", rs)
	}
	breakMainKey(a)
	time.Sleep(time.Until(old) + 1500*time.Millisecond)
	if !exists(ag.path) || ag.over() {
		t.Fatal("the session ended at its old expiry")
	}
	if kv, err := client(a).load("work"); err != nil || kv["K"] != "v" {
		t.Fatalf("not served past the old expiry: %v %v", kv, err)
	}
	if s := client(a).activeSession(); s == nil || s.info.Exp != old.Add(time.Minute).Unix() {
		t.Fatalf("status: %+v", s)
	}
}

// Many members at once: no data race (run with -race), one dialog at a time,
// and the expiry only ever moves later and stays within 24 hours from now.
func TestExtendConcurrentRequests(t *testing.T) {
	a := testApp(t)
	var proofs, inside int32
	var mu sync.Mutex
	ag := extendAgent(t, a, 10*time.Minute, nil, os.Getpid(), func(string) bool {
		mu.Lock()
		inside++
		proofs++
		n := inside
		mu.Unlock()
		if n != 1 {
			t.Error("two dialogs at once")
		}
		time.Sleep(2 * time.Millisecond)
		mu.Lock()
		inside--
		mu.Unlock()
		return true
	})
	var wg sync.WaitGroup
	var ok, busy, atMax, other int32
	var cmu sync.Mutex
	stop := make(chan struct{})
	go func() { // readers of the expiry
		for {
			select {
			case <-stop:
				return
			default:
				_ = ag.expiry()
				_ = ag.info(true)
				_ = ag.over()
				testClient.ask(ag.path, request{Op: "status"}, anyAgent)
			}
		}
	}()
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			last := int64(0)
			for j := 0; j < 20; j++ {
				rs, err := testClient.ask(ag.path, request{Op: "extend", TTL: int64(60 + (i*37+j*91)%7200)}, ownAgent)
				cmu.Lock()
				switch {
				case err != nil:
					other++
				case rs.OK:
					ok++
					if rs.Info.Exp < last {
						t.Errorf("expiry moved back: %d < %d", rs.Info.Exp, last)
					}
					last = rs.Info.Exp
				case rs.Err == extBusy:
					busy++
				case rs.Err == extAtMax:
					atMax++
				default:
					other++
				}
				cmu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	close(stop)
	mu.Lock()
	defer mu.Unlock()
	if other != 0 || ok == 0 || ok != proofs {
		t.Fatalf("ok %d busy %d at_max %d other %d, proofs %d", ok, busy, atMax, other, proofs)
	}
	if ag.expiry().After(time.Now().Add(maxTTL)) {
		t.Fatalf("expiry %v beyond 24h", ag.expiry())
	}
}

// ---- the client ----------------------------------------------------------------

func TestExtendClientUsage(t *testing.T) {
	a := testApp(t)
	for _, args := range [][]string{{"extend"}, {"extend", "1h", "2h"}} {
		if err := client(a).cmdSession(args); err == nil || !strings.Contains(err.Error(), "usage: se-env session extend <duration>") {
			t.Errorf("%q: %v", args, err)
		}
	}
	for _, bad := range []string{"0", "0m", "-5m", "25h", "2d", "1y", "abc", "", "1h30m", "99999999999999999999s", "1e3s"} {
		if err := client(a).cmdSession([]string{"extend", bad}); err == nil || !strings.Contains(err.Error(), "invalid duration: "+bad) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	// Outside a session (no variable, a bad one, one without an agent).
	for _, id := range []string{"", "nonsense", "0123456789abcdef"} {
		t.Setenv("SE_ENV_SESSION", id)
		if err := client(a).cmdSession([]string{"extend", "1h"}); err == nil || !strings.Contains(err.Error(), "not inside a session") {
			t.Errorf("SE_ENV_SESSION=%q: %v", id, err)
		}
	}
}

func TestExtendClientMessages(t *testing.T) {
	a := testApp(t)
	p := &proofLog{ok: true}
	ag := extendAgent(t, a, 10*time.Minute, nil, os.Getpid(), p.prove)
	t.Setenv("SE_ENV_SESSION", ag.id)
	var err error
	out := captureStderr(t, func() { err = client(a).cmdSession([]string{"extend", "1h"}) })
	want := whenText(ag.expiry(), time.Now())
	if err != nil || !strings.Contains(out, "se-env: session extended: expires "+want+" (") || strings.Contains(out, "less than you asked for") {
		t.Fatalf("extend: %v %q", err, out)
	}

	// Capped at 24 hours from now.
	b := testApp(t)
	q := &proofLog{ok: true}
	capped := extendAgent(t, b, maxTTL-30*time.Minute, nil, os.Getpid(), q.prove)
	t.Setenv("SE_ENV_SESSION", capped.id)
	out = captureStderr(t, func() { err = client(b).cmdSession([]string{"extend", "1h"}) })
	if err != nil || !strings.Contains(out, "se-env: session extended: expires ") || !strings.Contains(out, "less than you asked for") {
		t.Fatalf("capped: %v %q", err, out)
	}
	// Then at the limit: refused by the client, without announcing a dialog.
	out = captureStderr(t, func() { err = client(b).cmdSession([]string{"extend", "1h"}) })
	if err == nil || !strings.Contains(err.Error(), "cannot be extended further") || q.count() != 1 || strings.Contains(out, "Confirm") {
		t.Fatalf("at max: %v %q, proofs %d", err, out, q.count())
	}
}

// fakeExtendAgent serves a session socket from this process (so it is an
// ancestor of the client, as a real agent is) and answers extend with
// answer(). It records the TTLs it was sent.
func fakeExtendAgent(t *testing.T, a *app, answer func() (response, bool)) (string, *[]int64, *sync.Mutex) {
	t.Helper()
	if err := os.MkdirAll(a.runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	id := randomHex(8)
	ln, err := net.Listen("unix", a.sockPath(id))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close(); os.Remove(a.sockPath(id)) })
	var mu sync.Mutex
	var ttls []int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				dec, enc := json.NewDecoder(c), json.NewEncoder(c)
				for {
					var rq request
					if dec.Decode(&rq) != nil {
						return
					}
					now := time.Now()
					info := &sessionInfo{ID: id, Cmd: "fake", Pid: os.Getpid(), Start: now.Unix(), Exp: now.Add(time.Hour).Unix(), Member: true}
					switch rq.Op {
					case "status":
						enc.Encode(response{OK: true, Info: info})
					case "extend":
						mu.Lock()
						ttls = append(ttls, rq.TTL)
						mu.Unlock()
						rs, keep := answer()
						if !keep {
							return
						}
						enc.Encode(rs)
					default:
						enc.Encode(response{})
					}
				}
			}()
		}
	}()
	return id, &ttls, &mu
}

// Every refusal code has its own message; an agent without extend (OK=false,
// no code) is reported as an older se-env.
func TestExtendClientErrorCodes(t *testing.T) {
	a := testApp(t)
	for _, c := range []struct {
		rs   response
		keep bool
		want string
	}{
		{response{Err: extNotMember}, true, "does not count this process as one of its own; the expiry was not changed"},
		{response{Err: extBusy}, true, "this session is waiting for "},
		{response{Err: extDenied}, true, "authentication failed or was cancelled; the expiry was not changed"},
		{response{Err: extExpired}, true, "the session has already expired, and an expired session cannot be extended"},
		{response{Err: extAtMax}, true, "cannot be extended further"},
		{response{Err: extInvalid}, true, "the session refused the request (invalid duration)"},
		{response{}, true, "this session was started by an older se-env and cannot be extended"},
		{response{OK: true}, true, "started by an older se-env"}, // OK without Info: not trusted as success
		{response{Err: "weird\x1b[2J\nX"}, true, "the session refused the extension (weird?[2J?X); the expiry was not changed"},
		{response{}, false, "the session did not answer"},
	} {
		c := c
		id, ttls, mu := fakeExtendAgent(t, a, func() (response, bool) { return c.rs, c.keep })
		t.Setenv("SE_ENV_SESSION", id)
		var err error
		out := captureStderr(t, func() { err = client(a).cmdSession([]string{"extend", "90m"}) })
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: got %v, want %q", c.rs, err, c.want)
		}
		if err != nil && strings.ContainsAny(err.Error(), "\x1b\n") {
			t.Errorf("unsafe text from the agent printed: %q", err.Error())
		}
		if strings.Contains(out, "session extended") {
			t.Errorf("%+v: success printed: %q", c.rs, out)
		}
		mu.Lock()
		if len(*ttls) != 1 || (*ttls)[0] != 5400 {
			t.Errorf("TTL sent: %v, want [5400]", *ttls)
		}
		mu.Unlock()
	}
}

// startFakeAgentProcess runs fakeAgent (seenv_test.go) in another process.
func startFakeAgentProcess(t *testing.T, a *app, id string) *exec.Cmd {
	t.Helper()
	fake := exec.Command(os.Args[0])
	fake.Env = append(os.Environ(), "SE_ENV_TEST_FAKE_AGENT="+a.sockPath(id))
	if err := fake.Start(); err != nil {
		t.Fatal(err)
	}
	for i := 0; !exists(a.sockPath(id)); i++ {
		if i > 100 {
			fake.Process.Kill()
			t.Fatal("fake agent did not start")
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fake
}

// A socket served by another process of this user (a look-alike agent) is
// never asked to extend.
func TestExtendLookAlikeAgentIsNotAsked(t *testing.T) {
	a := testApp(t)
	os.MkdirAll(a.runDir, 0o700)
	id := "00000000feedface"
	fake := startFakeAgentProcess(t, a, id)
	defer func() { fake.Process.Kill(); fake.Wait() }()
	t.Setenv("SE_ENV_SESSION", id)
	err := client(a).cmdSession([]string{"extend", "1h"})
	if err == nil || !strings.Contains(err.Error(), "not inside a session") {
		t.Fatalf("look-alike: %v", err)
	}
	if got, _ := os.ReadFile(a.sockPath(id) + ".got"); strings.Contains(string(got), "extend") {
		t.Fatalf("the look-alike agent was asked to extend: %q", got)
	}
}

// ---- help, locales -------------------------------------------------------------

func TestExtendHelpAndLocales(t *testing.T) {
	a := testApp(t)
	for lang, want := range map[string]string{"en": "session extend <duration>", "ja": "session extend <期間>"} {
		out, e, code := se(t, a, []string{"SE_ENV_LANG=" + lang}, "", "help")
		if code != 0 || !strings.Contains(out+e, want) {
			t.Errorf("help (%s) lacks %q: %d\n%s%s", lang, want, code, out, e)
		}
	}
	for _, f := range []string{"en.toml", "ja.toml", "windows/en.toml", "windows/ja.toml"} {
		m := localeIDs(t, f)
		if h, ok := m["help"].(string); !ok || !strings.Contains(h, "session extend") {
			t.Errorf("%s: help does not mention session extend", f)
		}
	}
	ids := []string{"usage_session_extend", "err_extend_not_member", "err_extend_busy", "err_extend_denied",
		"err_extend_expired", "err_extend_at_max", "err_extend_invalid", "err_extend_old_agent", "err_extend_refused",
		"auth_target_session", "auth_do_extend", "auth_reason_extend", "auth_extend_scope_all", "auth_extend_scope_only",
		"msg_session_extended", "msg_session_extended_capped", "comp_session_extend"}
	for _, f := range []string{"en.toml", "ja.toml"} {
		m := localeIDs(t, f)
		for _, id := range ids {
			if s, ok := m[id].(string); !ok || s == "" {
				t.Errorf("%s: %s missing", f, id)
			}
		}
	}
	// Rendered with the data the code passes: nothing left unfilled.
	for _, lang := range []string{"en", "ja"} {
		t.Setenv("SE_ENV_LANG", lang)
		tr := newTranslator()
		for _, s := range []string{
			tr.S("err_extend_at_max", "Expires", "12:00"),
			tr.S("err_extend_refused", "Value", "x"),
			tr.S("msg_session_extended", "Expires", "12:00", "Remaining", "r"),
			tr.S("msg_session_extended_capped", "Expires", "12:00", "Remaining", "r"),
			tr.S("auth_reason_extend", "Expires", "12:00", "Scope", "s"),
			tr.S("auth_do_extend", "Value", "11:00", "Expires", "12:00"),
			tr.S("auth_target_session", "Cmd", "c"),
			tr.S("auth_extend_scope_only", "Profiles", "p"),
		} {
			if strings.Contains(s, "<no value>") || strings.Contains(s, "{{") {
				t.Errorf("%s: %q", lang, s)
			}
		}
	}
}

// ---- end to end ----------------------------------------------------------------

// parallelApp is testApp without t.Setenv (not allowed in parallel tests):
// the environment is passed to each se-env process instead.
func parallelApp(t *testing.T) *app {
	t.Helper()
	home, err := os.MkdirTemp(testTempDir(), "se")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	os.MkdirAll(filepath.Join(home, "bin"), 0o700)
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(home, "identity.txt"), []byte("# test\n"+id.String()+"\n"), 0o600)
	return appAt(home)
}

// Through real processes: a session of 3 s is extended by 1 minute from
// inside, keeps serving its cache after the 3 s, refuses an extension it
// cannot prove, and really ends at the new expiry. Runs in parallel (about
// 65 s, most of it waiting; skipped with -short). The TTL counts wall-clock
// time, so the Mac going to sleep during the run ends the session early and
// fails this test (as it would TestSessionTTLEndToEnd): run under
// `caffeinate -i` on a machine that may idle-sleep.
func TestExtendEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("about 65 s of waiting for the session's expiry")
	}
	t.Parallel()
	a := parallelApp(t)
	env := []string{"SE_ENV_SESSION=", "SE_ENV_LANG=en"}
	if _, e, code := se(t, a, env, "REAL", "set", "prod", "K"); code != 0 {
		t.Fatalf("set: %s", e)
	}
	os.WriteFile(filepath.Join(a.home, "bogus"), []byte(bogusIdentity), 0o600)
	h := func(n string) string { return filepath.Join(a.home, n) }
	script := `
H="$SE_ENV_TEST_HOME"
wait_for() { i=0; while [ ! -e "$H/$1" ] && [ $i -lt 600 ]; do sleep 0.1; i=$((i+1)); done; [ -e "$H/$1" ]; }
"$SE_ENV_BIN" get prod K >/dev/null || exit 10                  # fills the session
"$SE_ENV_BIN" session extend 1m 2>"$H/ext1" || exit 11           # proof with the (good) key
cp "$H/bogus" "$H/identity.txt"                                  # from here no proof is possible
touch "$H/extended"
wait_for go || exit 20
"$SE_ENV_BIN" cache >"$H/status" 2>&1; date +%s >>"$H/status"
[ "$("$SE_ENV_BIN" get prod K)" = REAL ] || exit 12              # past the old expiry: still served
"$SE_ENV_BIN" session extend 1m 2>"$H/ext2" && exit 13           # no key: refused
touch "$H/checked"
i=0; while "$SE_ENV_BIN" get prod K >/dev/null 2>&1 && [ $i -lt 1500 ]; do sleep 0.1; i=$((i+1)); done
touch "$H/ended"
"$SE_ENV_BIN" session extend 1m 2>"$H/ext3" && exit 14           # over: nothing to extend
exit 0`
	done := make(chan int, 1)
	var sessErr string
	go func() {
		_, e, code := se(t, a, env, "", "session", "--ttl", "3s", "--", testShell(), "-c", script)
		sessErr = e
		done <- code
	}()
	waitFile := func(name string, d time.Duration) {
		t.Helper()
		deadline := time.Now().Add(d)
		for !exists(h(name)) {
			select {
			case code := <-done:
				st, _ := os.ReadFile(h("status"))
				t.Fatalf("session ended before %s: step %d: %s\nstatus inside: %s", name, code, sessErr, st)
			default:
			}
			if time.Now().After(deadline) {
				t.Fatalf("no %s after %v", name, d)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	waitFile("extended", 30*time.Second)
	if b, _ := os.ReadFile(h("ext1")); !strings.Contains(string(b), "session extended: expires ") {
		t.Errorf("extend output: %q", b)
	}
	socks, _ := filepath.Glob(filepath.Join(a.runDir, "*.sock"))
	if len(socks) != 1 {
		t.Fatalf("sockets: %v", socks)
	}
	id := strings.TrimSuffix(filepath.Base(socks[0]), ".sock")
	rs, err := testClient.ask(socks[0], request{Op: "status"}, anyAgent)
	if err != nil || rs.Info == nil || rs.Info.Member {
		t.Fatalf("status: %+v %v", rs, err)
	}
	info := *rs.Info
	if info.Exp-info.Start != 63 {
		t.Fatalf("expiry %d s after the start, want 3+60", info.Exp-info.Start)
	}
	// Outsiders: same user, right ID, not under the session's command.
	if _, e, code := se(t, a, []string{"SE_ENV_SESSION=" + id, "SE_ENV_LANG=en"}, "", "session", "extend", "1h"); code == 0 || !strings.Contains(e, "not inside a session") {
		t.Errorf("an outsider's extend: %d %q", code, e)
	}
	if rs, err := testClient.ask(socks[0], request{Op: "extend", TTL: 3600}, anyAgent); err != nil || rs.OK || rs.Err != extNotMember {
		t.Errorf("an outsider's raw extend: %+v %v", rs, err)
	}
	if rs, _ := testClient.ask(socks[0], request{Op: "status"}, anyAgent); rs.Info == nil || rs.Info.Exp != info.Exp {
		t.Fatalf("expiry changed by an outsider: %+v", rs.Info)
	}
	// Past the old expiry (start + 3 s) with room to spare.
	time.Sleep(time.Until(time.Unix(info.Start+5, 0)))
	os.WriteFile(h("go"), nil, 0o600)
	waitFile("checked", 30*time.Second)
	if b, _ := os.ReadFile(h("ext2")); !strings.Contains(string(b), "authentication failed or was cancelled") {
		t.Errorf("extend without the key: %q", b)
	}
	if rs, _ := testClient.ask(socks[0], request{Op: "status"}, anyAgent); rs.Info == nil || rs.Info.Exp != info.Exp {
		t.Fatalf("expiry changed by a failed proof: %+v", rs.Info)
	}
	waitFile("ended", 120*time.Second)
	end := time.Now()
	if end.Before(time.Unix(info.Exp, 0)) {
		t.Errorf("the session stopped serving at %v, before its new expiry %v", end, time.Unix(info.Exp, 0))
	}
	if end.After(time.Unix(info.Exp, 0).Add(20 * time.Second)) {
		t.Errorf("the session served until %v, long after its new expiry %v", end, time.Unix(info.Exp, 0))
	}
	if code := <-done; code != 0 {
		t.Fatalf("session script failed at step %d: %s", code, sessErr)
	}
	if b, _ := os.ReadFile(h("ext3")); !strings.Contains(string(b), "the session has already expired") {
		t.Errorf("extend after the end: %q", b)
	}
	if m, _ := filepath.Glob(filepath.Join(a.runDir, "*")); len(m) != 0 {
		t.Errorf("left in run/: %v", m)
	}
}

// ---- together with `se-env unlock` -----------------------------------------------

// An expired session cannot be extended but can be opened again, and unlock
// never takes away time that an extension gave.
func TestExtendAndUnlock(t *testing.T) {
	a := testApp(t)
	a.save("work", map[string]string{"K": "v"})
	p := &proofLog{ok: true}
	ag := extendAgent(t, a, time.Second, nil, os.Getpid(), p.prove)
	t.Setenv("SE_ENV_SESSION", ag.id)
	client(a).load("work")
	time.Sleep(time.Until(ag.expiry()) + 10*time.Millisecond)
	if err := client(a).cmdSession([]string{"extend", "1h"}); err == nil || !strings.Contains(err.Error(), "se-env unlock") {
		t.Fatalf("extend after the end: %v", err)
	}
	if err := client(a).cmdUnlock(nil); err != nil {
		t.Fatal(err)
	}
	if rs := askExtend(t, ag.path, 3600); !rs.OK {
		t.Fatalf("extend after unlock: %+v", rs)
	}
	long := ag.expiry()
	if err := client(a).cmdUnlock(nil); err != nil {
		t.Fatal(err)
	}
	if !ag.expiry().Equal(long) {
		t.Fatalf("unlock moved the expiry from %v to %v", long, ag.expiry())
	}
}

// One dialog at a time: unlock waits for an extension that is asking, and an
// extension is refused while unlock asks.
func TestExtendAndUnlockTakeTurns(t *testing.T) {
	a := testApp(t)
	g := newGate()
	ag := extendAgent(t, a, 10*time.Minute, nil, os.Getpid(), g.prove)
	res, _ := extendAsync(t, ag.path, 3600)
	g.waitEntered(t)
	opened := make(chan response, 1)
	go func() { rs, _ := testClient.dialOpen(ag.path); opened <- rs }()
	select {
	case <-g.entered:
		t.Fatal("two dialogs at once")
	case <-time.After(300 * time.Millisecond):
	}
	g.release <- true
	waitResult(t, res)
	if r := g.waitEntered(t); !strings.Contains(r, "nothing is decrypted now") {
		t.Errorf("unlock's dialog: %s", r)
	}
	if rs := askExtend(t, ag.path, 3600); rs.Err != extBusy {
		t.Errorf("extend while unlock asks: %+v", rs)
	}
	g.release <- true
	if rs := <-opened; !rs.OK {
		t.Errorf("unlock: %+v", rs)
	}
}

func (a *app) dialOpen(path string) (response, error) {
	ac, err := a.dialAgent(path, ownAgent)
	if err != nil {
		return response{}, err
	}
	defer ac.c.Close()
	return ac.call(request{Op: "open"}, 0)
}

// The session of an application keeps its own, shorter limit.
func TestExtendRefusedForApplications(t *testing.T) {
	a := testApp(t)
	p := &proofLog{ok: true}
	ag, err := a.newAgent(time.Minute, []string{"work"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	_, started, err := procInfo(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	ag.prove, ag.app, ag.root, ag.rootStart = p.prove, &appReg{Path: "/A/Test.app"}, os.Getpid(), started
	if err := ag.serve(os.Getpid()); err != nil {
		t.Fatal(err)
	}
	defer ag.shutdown()
	if rs := askExtend(t, ag.path, 24*3600); rs.OK || rs.Err != extInvalid || p.count() != 0 {
		t.Fatalf("%+v, %d dialogs", rs, p.count())
	}
}
