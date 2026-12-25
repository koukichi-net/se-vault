package main

// macOS parts of `se-env ssh`, the helpers and the MCP server. The Windows
// counterparts are in ssh_windows.go.

import (
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	askpassFile = "se-env-askpass"
	sshFile     = "ssh"
	sshmFile    = "sshm"
	agentExt    = ".agt"
)

// helperLink makes path a symlink to se-env. It is relative when both are
// in one directory tree, so moving the home keeps it working. se-env resolves
// symlinks to find its home, so the helper is se-env in every respect but
// its name (dispatch in main.go).
func helperLink(path, target string) error {
	rel, err := filepath.Rel(filepath.Dir(path), target)
	if err != nil {
		rel = target
	}
	if cur, err := os.Readlink(path); err == nil && cur == rel {
		return nil
	}
	tmp := path + ".new-" + randomHex(4)
	if err := os.Symlink(rel, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// shimRelay: on macOS the shim is a symlink, so se-env runs as itself.
func shimRelay() (int, bool) { return 0, false }

// unixAgent serves the agent protocol on a socket in run/.
type unixAgent struct {
	path string
	ln   *net.UnixListener
}

func (a *app) listenAgent() (agentListener, error) {
	if err := secureDir(a.runDir); err != nil {
		return nil, err
	}
	path := filepath.Join(a.runDir, randomHex(8)+agentExt)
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
	return &unixAgent{path: path, ln: ln}, nil
}

func (u *unixAgent) accept() (io.ReadWriteCloser, int, error) {
	c, err := u.ln.AcceptUnix()
	if err != nil {
		return nil, 0, err
	}
	same, pid, err := peerOf(c)
	if err != nil || !same {
		return c, -1, nil
	}
	return c, pid, nil
}

func (u *unixAgent) addr() string { return u.path }

func (u *unixAgent) close() {
	u.ln.Close()
	os.Remove(u.path)
}

// openTerminal opens the controlling terminal, as ssh does for its prompts.
func openTerminal() (in, out *os.File, err error) {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, err
	}
	return f, f, nil
}

// prepareSSH: nothing on macOS (in batch mode the MCP server already started
// se-env without a controlling terminal).
func prepareSSH(*exec.Cmd, bool) {}

// afterSSHStart: nothing on macOS; the MCP server stops the whole process
// group (startTree).
func afterSSHStart(*os.Process, bool) {}

// procTree is a command the MCP server started in a session of its own: no
// controlling terminal (ssh and the askpass helper cannot prompt on the
// terminal of the MCP client) and its own process group, which stop ends.
//
// The group's id is the leader's pid, which can belong to another process
// only once the leader has been reaped. So this process reaps the leader
// itself, under the same lock it signals with, and only after it has ended
// what is left of the group: when the leader exits (kqueue NOTE_EXIT, which
// does not reap), it is a zombie that still holds the id, the group gets
// SIGKILL, and only then is the leader reaped. Like the job object on
// Windows, nothing the call started outlives it.
type procTree struct {
	pid  int
	mu   sync.Mutex
	gone bool
	code int
	done chan struct{}
}

func startTree(cmd *exec.Cmd) (*procTree, error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	t := &procTree{pid: cmd.Process.Pid, code: -1, done: make(chan struct{})}
	go t.reap()
	return t, nil
}

func (t *procTree) reap() {
	waitExited(t.pid)
	t.mu.Lock()
	_ = syscall.Kill(-t.pid, syscall.SIGKILL) // leftovers; the zombie leader keeps the id ours
	var ws syscall.WaitStatus
	for {
		wpid, err := syscall.Wait4(t.pid, &ws, 0, nil)
		if err == syscall.EINTR {
			continue
		}
		if wpid == t.pid && ws.Exited() {
			t.code = ws.ExitStatus()
		}
		break
	}
	t.gone = true
	t.mu.Unlock()
	close(t.done)
}

// waitExited returns once the child pid has exited, without reaping it.
func waitExited(pid int) {
	if kq, err := unix.Kqueue(); err == nil {
		defer unix.Close(kq)
		ev := unix.Kevent_t{Ident: uint64(pid), Filter: unix.EVFILT_PROC, Flags: unix.EV_ADD | unix.EV_ONESHOT, Fflags: unix.NOTE_EXIT}
		if _, err := unix.Kevent(kq, []unix.Kevent_t{ev}, nil, nil); err != nil {
			return // ESRCH: it has exited already (an unreaped child cannot be gone)
		}
		out := make([]unix.Kevent_t, 1)
		for {
			n, err := unix.Kevent(kq, nil, out, nil)
			if err == unix.EINTR {
				continue
			}
			if n > 0 || err != nil {
				return
			}
		}
	}
	// Without kqueue: watch for the zombie state in the process table.
	const sZomb = 5
	for {
		kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
		if err != nil || int(kp.Proc.P_pid) != pid || kp.Proc.P_stat == sZomb {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (t *procTree) signal(sig syscall.Signal) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.gone {
		_ = syscall.Kill(-t.pid, sig)
	}
}

func (t *procTree) exited() <-chan struct{} { return t.done }

// stop sends TERM (se-env passes it on to ssh), and KILL to the whole group
// if it has not ended within 2 seconds.
func (t *procTree) stop() {
	t.signal(syscall.SIGTERM)
	select {
	case <-t.done:
	case <-time.After(2 * time.Second):
		t.signal(syscall.SIGKILL)
	}
}

// wait returns the exit status (-1 when ended by a signal).
func (t *procTree) wait() int {
	<-t.done
	return t.code
}
