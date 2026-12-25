package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// The Touch ID dialog is shown by age-plugin-se, so by default macOS names
// only the plugin. se-env puts what it is asking for in reasonEnv just for
// the moment it starts the plugin; a plugin built with
// patches/age-plugin-se-reason.patch shows it in the dialog
// (LAContext.localizedReason), and only when its parent process is the
// se-env next to it. Other plugins ignore the variable.
//
// macOS puts the reason after its own words: "“age-plugin-se” is trying to
// <reason>." / "“age-plugin-se”で次の操作を実行しようとしています: <reason>"
// (APP_ASKING_AUTH in LocalAuthentication's UIAgent.loctable). Line breaks
// are kept.
const reasonEnv = "SE_ENV_AUTH_REASON"

// maxReason bounds the text the plugin accepts (the patch refuses longer).
const maxReason = 2000

// want records what this invocation needs Touch ID for: the dialog's
// "target" and "action" lines. Commands call it before they decrypt.
func (a *app) want(target, action string) { a.target, a.purpose = target, action }

// authReason is the text of the Touch ID dialog. s is the session that will
// keep the decrypted profile, or nil.
func (a *app) authReason(s *session) string {
	sess := ""
	if s != nil {
		sess = "\n" + a.t.S("auth_reason_session",
			"Cmd", a.cmdText(s.info, " "), "Expires", time.Unix(s.info.Exp, 0).Format("15:04"))
	}
	return a.reasonText(callerChain(os.Getppid()), a.target, a.purpose, sess)
}

// reasonText fills in the dialog's template. after is empty or a line,
// starting with a line break, that says what the approval leads to.
func (a *app) reasonText(chain, target, action, after string) string {
	or := func(v string) string {
		if v == "" {
			return "?"
		}
		return v
	}
	return clampReason(a.t.S("auth_reason", "Chain", chain, "Target", or(target), "Action", or(action), "Session", after))
}

// clampReason cuts a dialog text to what the plugin accepts.
func clampReason(r string) string {
	if len(r) > maxReason {
		r = strings.ToValidUTF8(r[:maxReason-len("…")], "") + "…"
	}
	return r
}

// extendReason is the text of the Touch ID dialog the session's agent shows
// when a process of the session (peer) asks to move its expiry from from to
// to. si describes the session. Built by the agent, never by the client.
func (a *app) extendReason(peer int, si sessionInfo, from, to time.Time) string {
	now := time.Now()
	scope := a.t.S("auth_extend_scope_all")
	if len(si.Only) > 0 {
		scope = a.t.S("auth_extend_scope_only", "Profiles", strings.Join(si.Only, ", "))
	}
	sess := "\n" + a.t.S("auth_reason_extend", "Expires", whenText(to, now), "Scope", scope)
	return clampReason(a.t.S("auth_reason", "Chain", peerChain(peer),
		"Target", a.t.S("auth_target_session", "Cmd", a.cmdText(si, " ")),
		"Action", a.t.S("auth_do_extend", "Value", whenText(from, now), "Expires", whenText(to, now)),
		"Session", sess))
}

// withReason runs f (which starts the plugin) with the dialog text in the
// environment, and takes it out again so no command started later sees it.
func (a *app) withReason(s *session, f func() error) error { return withText(a, a.authReason(s), f) }

// withText is withReason for a text that is already made. A variable so the
// tests can count the dialogs.
var withText = func(a *app, text string, f func() error) error {
	platformTick()
	os.Setenv(reasonEnv, text)
	defer os.Unsetenv(reasonEnv)
	return f()
}

// callerChain names the processes that led to this se-env, outermost first:
// "Ghostty › login › zsh › claude › zsh › se-env". The names are what those
// processes were started as. Any program running as this user can choose its
// own name, so they tell the user who is asking, not prove it.
func callerChain(pid int) string {
	return processChain(pid, "se-env")
}

// peerChain names the process that asked the session's agent (pid) and the
// processes that led to it. The asking process is named like the others,
// by what it was started as: whatever wrote to the socket, se-env or not.
func peerChain(pid int) string { return processChain(pid, "") }

// processChain names pid and its ancestors, outermost first, then last if
// it is not empty. Each name is cleaned with chainName.
func processChain(pid int, last string) string {
	const maxDepth = 8
	var names []string
	for len(names) < maxDepth && pid > 1 {
		ppid, name, ok := procName(pid)
		if !ok {
			break
		}
		names = append(names, chainName(name))
		pid = ppid
	}
	if len(names) == 0 {
		return "?"
	}
	out := make([]string, 0, len(names)+2)
	if pid > 1 { // more ancestors than shown
		out = append(out, "…")
	}
	for i := len(names) - 1; i >= 0; i-- {
		out = append(out, names[i])
	}
	if last != "" {
		out = append(out, last)
	}
	return strings.Join(out, " › ")
}

// chainName makes a process name safe to show in a dialog. A program chooses
// its own name (the path it is started as), so blank-looking padding could
// push text of its choosing onto what looks like a line of the dialog: runs
// of blanks collapse as in sshCommandText.
func chainName(name string) string {
	if s := string(collapseBlanks(name)); s != "" {
		return s
	}
	return "?"
}

// displayName turns an executable path into the name shown in the dialog.
func displayName(exe string) string {
	if i := strings.Index(exe, ".app/"); i > 0 {
		return filepath.Base(exe[:i])
	}
	return filepath.Base(exe)
}

// commandText shows the command exec is about to run, cut short and safe to
// display (printable keeps it to one line).
func commandText(args []string) string {
	s := printable(strings.Join(args, " "))
	if len([]rune(strings.Join(args, " "))) > len([]rune(s)) {
		s += "…"
	}
	return s
}

// blankRune reports characters that are printable but render as nothing or
// as blank space, so they could pad a command like spaces: the Hangul and
// Braille fillers, and the default-ignorable code points that are not
// already control or format characters (variation selectors, the combining
// grapheme joiner, Khmer inherent vowels, Mongolian selectors, musical
// formatting marks, shorthand format controls, tags).
func blankRune(r rune) bool {
	switch r {
	case 0x115F, 0x1160, 0x3164, 0xFFA0, // Hangul fillers
		0x2800,         // Braille pattern blank
		0x1D159,        // musical symbol null notehead
		0x16FE4,        // Khitan small script filler
		0x034F,         // combining grapheme joiner
		0x17B4, 0x17B5, // Khmer inherent vowels
		0x180E: // Mongolian vowel separator
		return true
	}
	return (r >= 0x180B && r <= 0x180F) || // Mongolian free variation selectors
		(r >= 0xFE00 && r <= 0xFE0F) || // variation selectors
		(r >= 0xFFF0 && r <= 0xFFF8) || // unassigned specials
		(r >= 0x1BCA0 && r <= 0x1BCA3) || // shorthand format controls
		(r >= 0x1D173 && r <= 0x1D17A) || // musical formatting
		(r >= 0xE0000 && r <= 0xE0FFF) // tags and variation selectors supplement
}

// maxShownCommand is how much of a remote command the dialog shows.
const maxShownCommand = 300

// sshCommandText shows the command `se-env ssh` runs on a host. The dialog
// is the only check of what an AI runs there, so no 40-character cut: every
// run of whitespace and control or format characters becomes one space
// (padding cannot push text out of view), up to maxShownCommand characters
// are shown, and the dialog says how many more there are.
func (a *app) sshCommandText(args []string) string {
	s := collapseBlanks(strings.Join(args, " "))
	if len(s) <= maxShownCommand {
		return string(s)
	}
	return string(s[:maxShownCommand]) + a.t.N("auth_cmd_cut", len(s)-maxShownCommand)
}

// collapseBlanks turns every run of whitespace, control, format and
// blank-looking characters into one space (none at either end), and runs of
// one repeated character into "c×N" (shortenRuns).
func collapseBlanks(text string) []rune {
	var b strings.Builder
	gap := false
	for _, r := range text {
		if unicode.IsSpace(r) || !unicode.IsPrint(r) || blankRune(r) {
			gap = true
			continue
		}
		// A combining mark belongs to the character before it: on a gap (or at
		// the start) it is part of the gap, so " \u0323" repeated collapses like
		// spaces. On a visible character it stays (e + U+0301 is é).
		if isMark(r) && (gap || b.Len() == 0) {
			gap = true
			continue
		}
		if gap && b.Len() > 0 {
			b.WriteByte(' ')
		}
		gap = false
		b.WriteRune(r)
	}
	return shortenRuns([]rune(b.String()))
}

// isMark reports combining marks (Mn, Mc, Me).
func isMark(r rune) bool { return unicode.In(r, unicode.Mn, unicode.Mc, unicode.Me) }

// shortenRuns writes a run of 4 or more identical characters as the
// character once and "×N". A character here is a base with the combining
// marks that follow it, so "x\u0323" repeated is a run too. No list of
// blank-looking characters is complete; this way filling with any one
// character, blank or not, takes no room.
func shortenRuns(s []rune) []rune {
	var clusters []string
	for i := 0; i < len(s); {
		j := i + 1
		for j < len(s) && isMark(s[j]) {
			j++
		}
		clusters = append(clusters, string(s[i:j]))
		i = j
	}
	out := make([]rune, 0, len(s))
	for i := 0; i < len(clusters); {
		j := i
		for j < len(clusters) && clusters[j] == clusters[i] {
			j++
		}
		if n := j - i; n >= 4 {
			out = append(out, []rune(clusters[i])...)
			out = append(out, '×')
			out = append(out, []rune(strconv.Itoa(n))...)
		} else {
			for _, c := range clusters[i:j] {
				out = append(out, []rune(c)...)
			}
		}
		i = j
	}
	return out
}
