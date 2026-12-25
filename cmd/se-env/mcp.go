package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// `se-env ssh-mcp` is an MCP server (stdio, newline-delimited JSON-RPC 2.0)
// that lets an AI agent run commands on the hosts registered with
// `se-env host add`.
//
// The server process never holds a secret. Listing, info and ping read the
// plaintext copies only (no Touch ID). Each ssh_exec starts a new se-env
// (`se-env __ssh-batch <profile> <alias> <command>`) that decrypts the
// profile for that one call: outside a session, every call shows Touch ID
// with the command in the dialog; inside `se-env session`, the session
// answers. The model chooses a registered alias and a command, never an ssh
// option.
//
// Both eras of the protocol are served: a client that starts with
// `initialize` gets the handshake-based protocol;
// a request that carries io.modelcontextprotocol/protocolVersion in _meta is
// served statelessly (2026-07-28). The handshake-based versions are
// 2025-11-25 and 2025-06-18.

var (
	mcpModernVersions = []string{"2026-07-28"}
	// 2025-03-26 required JSON-RPC batches, which MCP dropped again in
	// 2025-06-18; this server does not take batches, so it stops there.
	mcpLegacyVersions = []string{"2025-11-25", "2025-06-18"}
)

const (
	mcpMetaVersion  = "io.modelcontextprotocol/protocolVersion"
	mcpMetaCaps     = "io.modelcontextprotocol/clientCapabilities"
	mcpMetaServer   = "io.modelcontextprotocol/serverInfo"
	mcpMaxLine      = 4 << 20
	mcpMaxOutput    = 100_000 // bytes kept of stdout and of stderr
	mcpMaxStdin     = 1 << 20
	mcpDefTimeout   = 60
	mcpMaxTimeout   = 600
	mcpMaxParallel  = 4
	mcpServerName   = "se-env-ssh"
	codeParse       = -32700
	codeInvalidReq  = -32600
	codeNoMethod    = -32601
	codeBadParams   = -32602
	codeUnsupported = -32022
)

const mcpInstructions = `This server runs commands over SSH on hosts the user registered with se-env (a secret manager protected by Touch ID / Windows Hello).
- Use ssh_list_hosts to see the hosts you may use, ssh_host_info for one host, ssh_ping to check that a host answers, ssh_exec to run a command.
- You can only use registered hosts (by alias). You cannot add hosts or pass ssh options: the user registers hosts with "se-env host add".
- Passwords and keys never reach you: se-env hands them to ssh directly. No tool returns a secret.
- Outside a se-env session, every ssh_exec asks the user to approve with Touch ID (or Windows Hello) and shows them the command. If the user cancels, the call fails; do not retry it in a loop. Inside "se-env session", calls run without asking.
- ssh_exec runs without a terminal and cannot answer prompts. If a host's key is not yet known (or has changed), the call fails: ask the user to connect once with "se-env ssh <alias>" to check the host key.
- Output is cut at 100 kB per stream; stdout_truncated / stderr_truncated say so. Prefer commands with short, non-interactive output.`

type rpcMsg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type mcpServer struct {
	a    *app
	only map[string]bool // profiles the server may use; nil: all

	outMu sync.Mutex
	out   io.Writer

	mu       sync.Mutex
	inflight map[string]context.CancelFunc
	wg       sync.WaitGroup
	slots    chan struct{}
}

// cmdSSHMCP: ssh-mcp [--only p1,p2]
func (a *app) cmdSSHMCP(args []string) error {
	var only map[string]bool
	for i := 0; i < len(args); i++ {
		if args[i] != "--only" || i+1 >= len(args) {
			return a.fail("usage_ssh_mcp")
		}
		only = map[string]bool{}
		for _, p := range strings.Split(args[i+1], ",") {
			if err := a.checkProfile(p); err != nil {
				return err
			}
			only[p] = true
		}
		i++
	}
	out := os.Stdout
	os.Stdout = os.Stderr // stdout carries protocol messages only
	return newMCPServer(a, only, out).serve(os.Stdin)
}

func newMCPServer(a *app, only map[string]bool, out io.Writer) *mcpServer {
	return &mcpServer{a: a, only: only, out: out, inflight: map[string]context.CancelFunc{},
		slots: make(chan struct{}, mcpMaxParallel)}
}

// serve reads requests until the input ends, then stops what still runs.
func (s *mcpServer) serve(in io.Reader) error {
	r := bufio.NewReaderSize(in, 64<<10)
	for {
		line, err := readMsgLine(r)
		if len(bytes.TrimSpace(line)) > 0 {
			s.handleLine(line)
		}
		if err != nil {
			break
		}
	}
	s.mu.Lock()
	for _, cancel := range s.inflight {
		cancel()
	}
	s.mu.Unlock()
	s.wg.Wait()
	return nil
}

// readMsgLine reads one line; a line longer than mcpMaxLine is returned cut
// (it then fails to parse and is answered as such).
func readMsgLine(r *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		chunk, isPrefix, err := r.ReadLine()
		if len(line) < mcpMaxLine {
			line = append(line, chunk...)
		}
		if err != nil || !isPrefix {
			return line, err
		}
	}
}

func (s *mcpServer) send(v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	s.outMu.Lock()
	defer s.outMu.Unlock()
	s.out.Write(append(b, '\n'))
}

func (s *mcpServer) reply(id json.RawMessage, result any) {
	s.send(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func (s *mcpServer) replyErr(id json.RawMessage, code int, msg string, data any) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	s.send(map[string]any{"jsonrpc": "2.0", "id": id, "error": rpcError{Code: code, Message: msg, Data: data}})
}

func validID(id json.RawMessage) bool {
	var v any
	if json.Unmarshal(id, &v) != nil {
		return false
	}
	switch v.(type) {
	case string, float64:
		return true
	}
	return false
}

func (s *mcpServer) handleLine(line []byte) {
	trimmed := bytes.TrimSpace(line)
	if trimmed[0] == '[' { // JSON-RPC batches are not part of MCP
		s.replyErr(nil, codeInvalidReq, "batches are not supported", nil)
		return
	}
	if !json.Valid(trimmed) {
		s.replyErr(nil, codeParse, "parse error", nil)
		return
	}
	// Only an object can be a message; null, numbers and strings are not.
	var fields map[string]json.RawMessage
	if json.Unmarshal(trimmed, &fields) != nil || fields == nil {
		s.replyErr(nil, codeInvalidReq, "invalid request", nil)
		return
	}
	var m rpcMsg
	if err := json.Unmarshal(trimmed, &m); err != nil {
		s.replyErr(nil, codeInvalidReq, "invalid request", nil)
		return
	}
	_, hasResult := fields["result"]
	_, hasError := fields["error"]
	if m.Method == "" && (hasResult || hasError) { // a response: this server sends no requests
		return
	}
	isRequest := len(m.ID) > 0 && string(m.ID) != "null"
	if m.Method == "" || m.JSONRPC != "2.0" || (isRequest && !validID(m.ID)) {
		id := m.ID
		if !isRequest || !validID(id) { // never echo an id that is not a string or a number
			id = nil
		}
		s.replyErr(id, codeInvalidReq, "invalid request", nil)
		return
	}
	if !isRequest {
		s.notification(m)
		return
	}
	switch m.Method {
	case "initialize":
		s.initialize(m)
	case "ping":
		s.respond(m, func(meta) (any, *rpcError) { return map[string]any{}, nil })
	case "server/discover":
		s.respond(m, func(meta) (any, *rpcError) { return s.discover(), nil })
	case "tools/list":
		s.respond(m, func(meta) (any, *rpcError) { return map[string]any{"tools": mcpTools()}, nil })
	case "tools/call":
		s.call(m)
	default:
		s.replyErr(m.ID, codeNoMethod, "method not found: "+m.Method, nil)
	}
}

func (s *mcpServer) notification(m rpcMsg) {
	if m.Method != "notifications/cancelled" {
		return // notifications/initialized and others need nothing
	}
	var p struct {
		RequestID json.RawMessage `json:"requestId"`
	}
	if json.Unmarshal(m.Params, &p) != nil || len(p.RequestID) == 0 {
		return
	}
	s.mu.Lock()
	cancel := s.inflight[string(p.RequestID)]
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// meta is what a request says about its protocol era.
type meta struct {
	modern  bool
	version string
}

// era reads _meta: a request with a protocol version in it is modern, and
// must name a version this server supports and the client's capabilities.
func (s *mcpServer) era(params json.RawMessage) (meta, *rpcError) {
	var p struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	_ = json.Unmarshal(params, &p)
	raw, ok := p.Meta[mcpMetaVersion]
	if !ok {
		return meta{}, nil
	}
	var v string
	if json.Unmarshal(raw, &v) != nil {
		return meta{}, &rpcError{Code: codeBadParams, Message: "invalid " + mcpMetaVersion}
	}
	if !contains(mcpModernVersions, v) {
		return meta{}, &rpcError{Code: codeUnsupported, Message: "Unsupported protocol version",
			Data: map[string]any{"supported": append(append([]string{}, mcpModernVersions...), mcpLegacyVersions...), "requested": v}}
	}
	if _, ok := p.Meta[mcpMetaCaps]; !ok {
		return meta{}, &rpcError{Code: codeBadParams, Message: "missing " + mcpMetaCaps}
	}
	return meta{modern: true, version: v}, nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func (s *mcpServer) serverInfo() map[string]any {
	return map[string]any{"name": mcpServerName, "title": "se-env SSH", "version": version}
}

// complete adds what a modern result carries.
func (s *mcpServer) complete(md meta, result map[string]any) map[string]any {
	if md.modern {
		result["resultType"] = "complete"
		result["_meta"] = map[string]any{mcpMetaServer: s.serverInfo()}
	}
	return result
}

// respond answers a request whose result does not depend on the era beyond
// the modern fields.
func (s *mcpServer) respond(m rpcMsg, f func(meta) (any, *rpcError)) {
	md, rerr := s.era(m.Params)
	if rerr != nil {
		s.replyErr(m.ID, rerr.Code, rerr.Message, rerr.Data)
		return
	}
	res, rerr := f(md)
	if rerr != nil {
		s.replyErr(m.ID, rerr.Code, rerr.Message, rerr.Data)
		return
	}
	if mres, ok := res.(map[string]any); ok {
		res = s.complete(md, mres)
	}
	s.reply(m.ID, res)
}

func (s *mcpServer) initialize(m rpcMsg) {
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if json.Unmarshal(m.Params, &p) != nil {
		s.replyErr(m.ID, codeBadParams, "invalid initialize params", nil)
		return
	}
	v := p.ProtocolVersion
	if !contains(mcpLegacyVersions, v) {
		v = mcpLegacyVersions[0]
	}
	s.reply(m.ID, map[string]any{
		"protocolVersion": v,
		"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
		"serverInfo":      s.serverInfo(),
		"instructions":    mcpInstructions,
	})
}

func (s *mcpServer) discover() map[string]any {
	return map[string]any{
		"supportedVersions": mcpModernVersions,
		"capabilities":      map[string]any{"tools": map[string]any{"listChanged": false}},
		"instructions":      mcpInstructions,
	}
}

// ---- tools ---------------------------------------------------------------------------

func mcpTools() []map[string]any {
	str := func(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
	obj := func(props map[string]any, required ...string) map[string]any {
		o := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
		if len(required) > 0 {
			o["required"] = required
		}
		return o
	}
	hostArg := str("Alias of a registered host (see ssh_list_hosts)")
	return []map[string]any{
		{
			"name":        "ssh_list_hosts",
			"title":       "List SSH hosts",
			"description": "List the SSH hosts registered with se-env that this server may use: alias, profile, address, user, port, jump host, tags and the kind of authentication. Values that are secrets are not shown (listed in \"hidden\"). Needs no approval.",
			"inputSchema": obj(map[string]any{
				"query":   str("Only hosts whose alias, address, profile or tags contain this text (case-insensitive)"),
				"profile": str("Only hosts of this se-env profile"),
				"tag":     str("Only hosts with this tag"),
			}),
			"annotations": map[string]any{"readOnlyHint": true, "openWorldHint": false},
		},
		{
			"name":        "ssh_host_info",
			"title":       "SSH host details",
			"description": "Details of one registered host, in the shape of `sshm info` (schema se-env.ssh.info.v1). Needs no approval.",
			"inputSchema": obj(map[string]any{"host": hostArg}, "host"),
			"annotations": map[string]any{"readOnlyHint": true, "openWorldHint": false},
		},
		{
			"name":  "ssh_exec",
			"title": "Run a command over SSH",
			"description": "Run a shell command on a registered host and return its exit code, stdout and stderr. " +
				"Outside a se-env session the user approves each call with Touch ID / Windows Hello. No terminal is allocated and prompts cannot be answered. " +
				"stdout and stderr are each cut at 100 kB.",
			"inputSchema": obj(map[string]any{
				"host":            hostArg,
				"command":         str("The command line, run by the remote user's shell"),
				"timeout_seconds": map[string]any{"type": "integer", "minimum": 1, "maximum": mcpMaxTimeout, "description": "Stop the command after this many seconds (default 60)"},
				"stdin":           str("Text given to the command on standard input (at most 1 MB). Without it, standard input is empty"),
			}, "host", "command"),
			"annotations": map[string]any{"readOnlyHint": false, "destructiveHint": true, "openWorldHint": true},
		},
		{
			"name":        "ssh_ping",
			"title":       "Check that an SSH host answers",
			"description": "Open a TCP connection to the host's SSH port and read the server's banner. Uses no secret and needs no approval. Hosts reached through a jump host, or whose address is a secret, cannot be checked this way.",
			"inputSchema": obj(map[string]any{
				"host":            hostArg,
				"timeout_seconds": map[string]any{"type": "integer", "minimum": 1, "maximum": 30, "description": "default 5"},
			}, "host"),
			"annotations": map[string]any{"readOnlyHint": true, "openWorldHint": true},
		},
	}
}

// toolResult is a tool's answer: the JSON as text, and as structured content.
func toolResult(v any, isError bool) map[string]any {
	b, _ := json.Marshal(v)
	return map[string]any{
		"content":           []map[string]any{{"type": "text", "text": string(b)}},
		"structuredContent": v,
		"isError":           isError,
	}
}

func toolError(msg string) map[string]any {
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": msg}},
		"isError": true,
	}
}

func (s *mcpServer) call(m rpcMsg) {
	md, rerr := s.era(m.Params)
	if rerr != nil {
		s.replyErr(m.ID, rerr.Code, rerr.Message, rerr.Data)
		return
	}
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if json.Unmarshal(m.Params, &p) != nil || p.Name == "" {
		s.replyErr(m.ID, codeBadParams, "invalid tools/call params", nil)
		return
	}
	var run func(ctx context.Context, args json.RawMessage) map[string]any
	switch p.Name {
	case "ssh_list_hosts":
		run = s.listHosts
	case "ssh_host_info":
		run = s.hostInfo
	case "ssh_exec":
		run = s.execTool
	case "ssh_ping":
		run = s.ping
	default:
		s.replyErr(m.ID, codeBadParams, "Unknown tool: "+p.Name, nil)
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	key := string(m.ID)
	s.mu.Lock()
	s.inflight[key] = cancel
	s.mu.Unlock()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() {
			s.mu.Lock()
			delete(s.inflight, key)
			s.mu.Unlock()
			cancel()
		}()
		res := run(ctx, p.Arguments)
		if ctx.Err() != nil { // cancelled: no response for it
			return
		}
		s.reply(m.ID, s.complete(md, res))
	}()
}

// decodeArgs decodes tool arguments strictly; the error is for the model.
func decodeArgs(raw json.RawMessage, v any) error {
	if len(raw) == 0 || string(raw) == "null" {
		raw = json.RawMessage("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid arguments: %v", err)
	}
	return nil
}

// hosts returns what the server may use, from the plaintext copies.
func (s *mcpServer) hosts() (*knownHosts, []*hostDef) {
	kh := s.a.knownHosts()
	dup := kh.duplicates()
	var out []*hostDef
	for _, d := range kh.defs {
		if (s.only == nil || s.only[d.Profile]) && !dup[d.Alias] {
			out = append(out, d)
		}
	}
	return kh, out
}

// lookup validates an alias from the model against the registered hosts.
func (s *mcpServer) lookup(alias string) (*knownHosts, *hostDef, string) {
	if !reAlias.MatchString(alias) {
		return nil, nil, "invalid host alias"
	}
	kh, defs := s.hosts()
	for _, d := range defs {
		if d.Alias == alias {
			return kh, d, ""
		}
	}
	return nil, nil, fmt.Sprintf("no registered host %q that this server may use (see ssh_list_hosts; the user registers hosts with \"se-env host add\")", alias)
}

func (s *mcpServer) listHosts(_ context.Context, raw json.RawMessage) map[string]any {
	var args struct {
		Query   string `json:"query"`
		Profile string `json:"profile"`
		Tag     string `json:"tag"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	kh, defs := s.hosts()
	q := strings.ToLower(args.Query)
	views := []hostView{}
	for _, d := range defs {
		v := kh.view(d)
		if args.Profile != "" && d.Profile != args.Profile {
			continue
		}
		if args.Tag != "" && !contains(d.Tags, args.Tag) {
			continue
		}
		if q != "" {
			hay := strings.ToLower(strings.Join(append([]string{d.Alias, d.Profile, deref(v.Host), deref(v.User)}, d.Tags...), " "))
			if !strings.Contains(hay, q) {
				continue
			}
		}
		views = append(views, v)
	}
	return toolResult(map[string]any{"hosts": views, "count": len(views)}, false)
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func (s *mcpServer) hostInfo(_ context.Context, raw json.RawMessage) map[string]any {
	var args struct {
		Host string `json:"host"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	kh, d, why := s.lookup(args.Host)
	if d == nil {
		return toolResult(map[string]any{"schema": "se-env.ssh.info.v1", "ok": false, "hostname": args.Host, "result": nil,
			"error": map[string]any{"code": "NOT_FOUND", "message": why}}, true)
	}
	v := kh.view(d)
	return toolResult(map[string]any{
		"schema": "se-env.ssh.info.v1", "ok": true, "hostname": args.Host, "error": nil,
		"result": map[string]any{
			"canonical_name": d.Alias,
			"target":         map[string]any{"host": d.Alias, "hostname": v.Host, "user": v.User, "port": v.Port},
			"proxy_jump":     v.Jump,
			"tags":           v.Tags,
			"auth":           v.Auth,
			"hidden":         v.Hidden,
			"source":         map[string]any{"profile": d.Profile, "key": d.Key},
		},
	}, false)
}

// cappedBuffer keeps the first n bytes and counts the rest.
type cappedBuffer struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	n     int
	total int64
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.total += int64(len(p))
	if room := c.n - c.buf.Len(); room > 0 {
		c.buf.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

func (c *cappedBuffer) result() (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.buf.Bytes()
	truncated := c.total > int64(len(b))
	if truncated { // do not end in the middle of a character: drop only an incomplete last one
		for i := 1; i <= utf8.UTFMax && i <= len(b); i++ {
			if utf8.RuneStart(b[len(b)-i]) {
				if !utf8.FullRune(b[len(b)-i:]) {
					b = b[:len(b)-i]
				}
				break
			}
		}
	}
	return strings.ToValidUTF8(string(b), "�"), truncated
}

// pipedRun is a command whose output this process reads through pipes of
// its own (not os/exec's copying), so the process tree can be waited for
// and stopped independently of the reading.
type pipedRun struct {
	tree    *procTree
	readers sync.WaitGroup
	rs      []*os.File
}

// startPiped starts cmd with stdin from text (or empty) and stdout/stderr
// into the given writers.
func startPiped(cmd *exec.Cmd, stdin *string, stdout, stderr io.Writer) (*pipedRun, error) {
	r := &pipedRun{}
	var files []*os.File // the child's ends, closed here once it has them
	closeAll := func() {
		for _, f := range append(files, r.rs...) {
			f.Close()
		}
	}
	var inW *os.File
	if stdin != nil {
		inR, w, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		cmd.Stdin, inW = inR, w
		files = append(files, inR)
	}
	for _, dst := range []*io.Writer{&cmd.Stdout, &cmd.Stderr} {
		pr, pw, err := os.Pipe()
		if err != nil {
			closeAll()
			return nil, err
		}
		*dst = pw
		files = append(files, pw)
		r.rs = append(r.rs, pr)
	}
	tree, err := startTree(cmd)
	for _, f := range files {
		f.Close()
	}
	if err != nil {
		for _, f := range r.rs {
			f.Close()
		}
		if inW != nil {
			inW.Close()
		}
		return nil, err
	}
	r.tree = tree
	if inW != nil {
		go func() { io.WriteString(inW, *stdin); inW.Close() }()
	}
	for i, dst := range []io.Writer{stdout, stderr} {
		r.readers.Add(1)
		go func(f *os.File, w io.Writer) { defer r.readers.Done(); io.Copy(w, f) }(r.rs[i], dst)
	}
	return r, nil
}

// finish waits for the process (stop it first to end it early), then for
// its output; anything still holding the pipes open gets 5 seconds.
func (r *pipedRun) finish() int {
	code := r.tree.wait()
	done := make(chan struct{})
	go func() { r.readers.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		for _, f := range r.rs {
			f.Close()
		}
		<-done
	}
	for _, f := range r.rs {
		f.Close()
	}
	return code
}

// splitMarker takes the line se-env writes once ssh has started out of the
// stderr text. Without it, ssh never ran: whatever failed was se-env's.
func splitMarker(stderr, nonce string) (string, bool) {
	mark := startMarker + nonce
	lines := strings.SplitAfter(stderr, "\n")
	for i, l := range lines {
		if strings.TrimRight(l, "\r\n") == mark {
			return strings.Join(append(lines[:i:i], lines[i+1:]...), ""), true
		}
	}
	return stderr, false
}

func (s *mcpServer) execTool(ctx context.Context, raw json.RawMessage) map[string]any {
	var args struct {
		Host    string  `json:"host"`
		Command string  `json:"command"`
		Timeout *int    `json:"timeout_seconds"`
		Stdin   *string `json:"stdin"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	_, d, why := s.lookup(args.Host)
	if d == nil {
		return toolError(why)
	}
	if strings.TrimSpace(args.Command) == "" || strings.ContainsRune(args.Command, 0) {
		return toolError("command must be a non-empty string without NUL bytes")
	}
	timeout := mcpDefTimeout
	if args.Timeout != nil {
		if *args.Timeout < 1 || *args.Timeout > mcpMaxTimeout {
			return toolError(fmt.Sprintf("timeout_seconds must be between 1 and %d", mcpMaxTimeout))
		}
		timeout = *args.Timeout
	}
	if args.Stdin != nil && len(*args.Stdin) > mcpMaxStdin {
		return toolError("stdin is larger than 1 MB")
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-ctx.Done():
		return nil
	}

	nonce := randomHex(16)
	cmd := exec.Command(s.a.self, "__ssh-batch", d.Profile, d.Alias, args.Command)
	cmd.Env = s.a.sshChildEnv(map[string]string{nonceEnv: nonce})
	stdout, stderr := &cappedBuffer{n: mcpMaxOutput}, &cappedBuffer{n: mcpMaxOutput + 200}
	start := time.Now()
	run, err := startPiped(cmd, args.Stdin, stdout, stderr)
	if err != nil {
		return toolError("could not start se-env: " + err.Error())
	}
	timedOut := false
	select {
	case <-run.tree.exited():
	case <-time.After(time.Duration(timeout) * time.Second):
		timedOut = true
		run.tree.stop()
	case <-ctx.Done():
		run.tree.stop()
		run.finish()
		return nil
	}
	code := run.finish()
	errText, _ := stderr.result()
	errText, started := splitMarker(errText, nonce)
	outText, outCut := stdout.result()
	errCut := stderr.total > int64(mcpMaxOutput+200)
	if len(errText) > mcpMaxOutput {
		errText, errCut = errText[:mcpMaxOutput], true
		errText = strings.ToValidUTF8(errText, "")
	}
	if !started && !timedOut {
		if code == exitTampered {
			return toolError(fmt.Sprintf("se-env refused: the public values of profile %q were changed outside se-env (possible tampering). Nothing was run. Tell the user to check it with: se-env ls --verify %s", d.Profile, d.Profile))
		}
		return toolError("se-env did not start ssh (nothing was run on the host): " + strings.TrimSpace(errText))
	}
	res := map[string]any{
		"host":             d.Alias,
		"exit_code":        code,
		"stdout":           outText,
		"stderr":           errText,
		"stdout_truncated": outCut,
		"stderr_truncated": errCut,
		"timed_out":        timedOut,
		"duration_ms":      time.Since(start).Milliseconds(),
	}
	if strings.Contains(errText, "Host key verification failed") || strings.Contains(errText, "REMOTE HOST IDENTIFICATION HAS CHANGED") {
		res["hint"] = fmt.Sprintf("ssh could not verify the host key. Ask the user to connect once with \"se-env ssh %s\" and check the key.", d.Alias)
	}
	return toolResult(res, timedOut)
}

func (s *mcpServer) ping(ctx context.Context, raw json.RawMessage) map[string]any {
	var args struct {
		Host    string `json:"host"`
		Timeout *int   `json:"timeout_seconds"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return toolError(err.Error())
	}
	kh, d, why := s.lookup(args.Host)
	if d == nil {
		return toolError(why)
	}
	timeout := 5
	if args.Timeout != nil {
		if *args.Timeout < 1 || *args.Timeout > 30 {
			return toolError("timeout_seconds must be between 1 and 30")
		}
		timeout = *args.Timeout
	}
	v := kh.view(d)
	if v.Jump != nil || contains(v.Hidden, "jump") {
		return toolResult(map[string]any{"host": d.Alias, "reachable": nil,
			"note": "reached through a jump host: not checked (use ssh_exec with a harmless command such as \"true\")"}, false)
	}
	if v.Host == nil || contains(v.Hidden, "host") || contains(v.Hidden, "port") {
		return toolError("the address or port of this host is a secret, so it cannot be checked without approval (use ssh_exec)")
	}
	port := 22
	if v.Port != nil {
		port = *v.Port
	}
	addr := net.JoinHostPort(*v.Host, fmt.Sprint(port))
	res := map[string]any{"host": d.Alias, "address": addr, "reachable": false}
	start := time.Now()
	dctx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(dctx, "tcp", addr)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		res["error"] = err.Error()
		return toolResult(res, false)
	}
	defer c.Close()
	deadline, _ := dctx.Deadline()
	c.SetReadDeadline(deadline)
	line, err := bufio.NewReaderSize(c, 512).ReadString('\n')
	res["latency_ms"] = time.Since(start).Milliseconds()
	if !strings.HasPrefix(line, "SSH-") {
		if err == nil {
			err = errors.New("no SSH banner")
		}
		res["error"] = "connected, but " + err.Error()
		return toolResult(res, false)
	}
	res["reachable"] = true
	res["banner"] = showValue(strings.TrimRight(line, "\r\n"))
	return toolResult(res, false)
}
