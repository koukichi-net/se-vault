package main

// Windows parts of `se-env ssh`, the helpers and the MCP server (see
// ssh_darwin.go for macOS).
//
// These call the Windows API through golang.org/x/sys/windows instead of
// se_env_win.dll: named pipes, pipe client pids and job objects live in
// kernel32, a Microsoft-signed system DLL that the hardened process may load
// (docs/windows.md §10), and keeping them out of the DLL leaves its ABI
// unchanged. None of it handles a secret except the agent pipe, whose bytes
// go through this process's own (hardened) memory.

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	askpassFile = "se-env-askpass.exe"
	sshFile     = "ssh.exe"
	sshmFile    = "sshm.exe"
	agentExt    = ".agt" // unused on Windows: the agent is a named pipe
)

// helperLink makes path a hard link to se-env.exe, or a copy where a link is
// not possible. A link or copy made before an upgrade of se-env no longer
// matches it, and is replaced. It runs on every `se-env ssh`, so the check is
// cheap: the same file, or a copy with the same size and modification time
// (a copy is given se-env.exe's time); the contents are hashed only when the
// size is the same and the time is not.
func helperLink(path, target string) error {
	tfi, err := os.Stat(target)
	if err != nil {
		return err
	}
	if old, _ := filepath.Glob(path + ".old-*"); len(old) > 0 {
		for _, o := range old {
			os.Remove(o) // fails while that copy still runs
		}
	}
	if fi, err := os.Stat(path); err == nil && fi.Size() == tfi.Size() {
		if os.SameFile(fi, tfi) || fi.ModTime().Equal(tfi.ModTime()) {
			return nil
		}
		if sameContent(path, target) {
			_ = os.Chtimes(path, tfi.ModTime(), tfi.ModTime())
			return nil
		}
	}
	tmp := path + ".new"
	os.Remove(tmp)
	if err := os.Link(target, tmp); err != nil {
		if err := copyFile(target, tmp); err != nil {
			return err
		}
		_ = os.Chtimes(tmp, tfi.ModTime(), tfi.ModTime())
	}
	if err := os.Rename(tmp, path); err != nil {
		// A program that runs cannot be replaced, but it can be renamed.
		old := path + ".old-" + randomHex(4)
		if os.Rename(path, old) == nil {
			os.Remove(old)
		}
		if err := os.Rename(tmp, path); err != nil {
			os.Remove(tmp)
			return err
		}
	}
	return nil
}

func sameContent(a, b string) bool {
	ha, ea := fileSum(a)
	hb, eb := fileSum(b)
	return ea == nil && eb == nil && bytes.Equal(ha, hb)
}

func fileSum(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

func copyFile(from, to string) error {
	src, err := os.Open(from)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		os.Remove(to)
		return err
	}
	return dst.Close()
}

// shimRelay: the shim (<home>\shim\ssh.exe) is a copy of se-env.exe, but
// se-env must run from <home>\bin: the DLL, the dialogs and the plugin's
// parent check (docs/windows.md §7) all go by the directory of the program.
// So the shim only starts <home>\bin\se-env.exe ssh <args> and passes its
// exit status on. It runs before anything else and handles no secret.
func shimRelay() (int, bool) {
	exe, err := os.Executable()
	if err != nil || !strings.EqualFold(filepath.Base(exe), sshFile) ||
		!strings.EqualFold(filepath.Base(filepath.Dir(exe)), "shim") {
		return 0, false
	}
	target := filepath.Join(filepath.Dir(filepath.Dir(exe)), "bin", "se-env.exe")
	cmd := exec.Command(target, append([]string{"ssh"}, os.Args[1:]...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	signal.Ignore(os.Interrupt) // Ctrl-C reaches se-env and ssh through the console
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode(), true
		}
		os.Stderr.WriteString("se-env: " + err.Error() + "\n")
		return 255, true
	}
	return 0, true
}

// ---- the agent: a named pipe ---------------------------------------------------------

// Win32-OpenSSH talks to an agent over a named pipe. The pipe has a fresh
// random name and exists as one instance at a time:
//   - every instance is created with FILE_FLAG_FIRST_PIPE_INSTANCE, so this
//     process made the pipe and nobody had taken the name;
//   - the DACL grants this user only read and write (0x12019b, what
//     Win32-OpenSSH's own agent grants its clients), not
//     FILE_CREATE_PIPE_INSTANCE: nobody, this process included, can add an
//     instance next to it, so after one connection ends the pipe is made
//     anew;
//   - remote clients are refused, and the client's pid must be the ssh this
//     process started (keyAgent.serve).
//
// ssh opens the agent once per login, so serving one connection at a time
// is enough.
type pipeAgent struct {
	name string
	sa   *windows.SecurityAttributes

	mu      sync.Mutex
	cur     windows.Handle // the instance being listened on, or 0
	busy    chan struct{}  // open while a served connection lasts
	closed  bool
	closing chan struct{}
}

const pipeClientAccess = "0x12019b" // FILE_GENERIC_READ | FILE_GENERIC_WRITE without FILE_CREATE_PIPE_INSTANCE

func (a *app) listenAgent() (agentListener, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sid := u.User.Sid.String()
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;" + pipeClientAccess + ";;;" + sid + ")")
	if err != nil {
		return nil, err
	}
	return &pipeAgent{
		name:    `\\.\pipe\se-env-agent-` + randomHex(16),
		sa:      &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd},
		closing: make(chan struct{}),
	}, nil
}

func (p *pipeAgent) create() (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(p.name)
	if err != nil {
		return 0, err
	}
	mode := uint32(windows.PIPE_TYPE_BYTE | windows.PIPE_READMODE_BYTE | windows.PIPE_WAIT | windows.PIPE_REJECT_REMOTE_CLIENTS)
	return windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
		mode, 1, 64<<10, 64<<10, 0, p.sa)
}

var errPipeClosed = errors.New("agent pipe closed")

// accept waits for the previous connection to end, makes the pipe, and
// waits for a client.
func (p *pipeAgent) accept() (io.ReadWriteCloser, int, error) {
	p.mu.Lock()
	busy := p.busy
	p.mu.Unlock()
	if busy != nil {
		select {
		case <-busy:
		case <-p.closing:
			return nil, 0, errPipeClosed
		}
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, 0, errPipeClosed
	}
	h, err := p.create()
	if err != nil {
		p.mu.Unlock()
		return nil, 0, err
	}
	p.cur = h
	p.mu.Unlock()

	err = windows.ConnectNamedPipe(h, nil)

	p.mu.Lock()
	defer p.mu.Unlock()
	p.cur = 0
	if p.closed || (err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED)) {
		windows.CloseHandle(h)
		if err == nil || p.closed {
			err = errPipeClosed
		}
		return nil, 0, err
	}
	var pid uint32
	if windows.GetNamedPipeClientProcessId(h, &pid) != nil {
		pid = 0
	}
	done := make(chan struct{})
	p.busy = done
	return &pipeConn{File: os.NewFile(uintptr(h), p.name), done: done}, int(pid), nil
}

// pipeConn tells the listener when a connection is over.
type pipeConn struct {
	*os.File
	once sync.Once
	done chan struct{}
}

func (c *pipeConn) Close() error {
	err := c.File.Close()
	c.once.Do(func() { close(c.done) })
	return err
}

func (p *pipeAgent) addr() string { return p.name }

// close stops the listener. A ConnectNamedPipe that waits is released by
// connecting to the instance once from here (read access only); accept then
// closes the handle itself, so no handle is closed twice or left open.
func (p *pipeAgent) close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	close(p.closing)
	waiting := p.cur != 0
	p.mu.Unlock()
	if !waiting {
		return
	}
	if name, err := windows.UTF16PtrFromString(p.name); err == nil {
		c, err := windows.CreateFile(name, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0)
		if err == nil {
			windows.CloseHandle(c)
		}
	}
}

// ---- terminal and process trees ----------------------------------------------------------

// openTerminal opens the console, as ssh does for its prompts.
func openTerminal() (in, out *os.File, err error) {
	in, err = os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, err
	}
	out, err = os.OpenFile("CONOUT$", os.O_WRONLY, 0)
	if err != nil {
		in.Close()
		return nil, nil, err
	}
	return in, out, nil
}

// killOnCloseJob creates a job object whose processes end when its last
// handle closes (when this process ends, however it ends).
func killOnCloseJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

func assignJob(job windows.Handle, pid int) error {
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return windows.AssignProcessToJobObject(job, h)
}

// Processes that must run inside a job are created suspended, put in the
// job, and only then resumed: nothing they start can escape the job.
const createNoWindow = 0x08000000

// resumeProcess resumes the threads of a process created suspended (os/exec
// does not keep the thread handle).
func resumeProcess(pid int) error {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snap)
	var te windows.ThreadEntry32
	te.Size = uint32(unsafe.Sizeof(te))
	resumed := 0
	for err = windows.Thread32First(snap, &te); err == nil; err = windows.Thread32Next(snap, &te) {
		if te.OwnerProcessID != uint32(pid) {
			continue
		}
		h, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, te.ThreadID)
		if err != nil {
			continue
		}
		if _, err := windows.ResumeThread(h); err == nil {
			resumed++
		}
		windows.CloseHandle(h)
	}
	if resumed == 0 {
		return errors.New("could not resume the process")
	}
	return nil
}

// prepareSSH: in batch mode (MCP) se-env runs without a console window, and
// ssh.exe, a console program, would otherwise get a window of its own. It is
// started suspended so it can be put in a job first (afterSSHStart).
func prepareSSH(cmd *exec.Cmd, batch bool) {
	if batch {
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow | windows.CREATE_SUSPENDED}
	}
}

// afterSSHStart: in batch mode ssh must not outlive this process, which the
// MCP server may end on a timeout. ssh goes in a kill-on-close job whose
// handle stays open until this process exits, then runs. It is resumed even
// if the job could not be made: ssh then only lacks that guarantee.
func afterSSHStart(p *os.Process, batch bool) {
	if !batch {
		return
	}
	if job, err := killOnCloseJob(); err == nil {
		if assignJob(job, p.Pid) != nil {
			windows.CloseHandle(job)
		}
	}
	if resumeProcess(p.Pid) != nil {
		_ = p.Kill() // a suspended ssh would never end
	}
}

// procTree is a command the MCP server started in a kill-on-close job of
// its own, without a console window.
type procTree struct {
	cmd    *exec.Cmd
	job    windows.Handle
	hasJob bool
	code   int
	done   chan struct{}
	once   sync.Once
}

func startTree(cmd *exec.Cmd) (*procTree, error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow | windows.CREATE_SUSPENDED}
	job, jerr := killOnCloseJob()
	if err := cmd.Start(); err != nil {
		if jerr == nil {
			windows.CloseHandle(job)
		}
		return nil, err
	}
	t := &procTree{cmd: cmd, code: -1, done: make(chan struct{})}
	if jerr == nil {
		if assignJob(job, cmd.Process.Pid) == nil {
			t.job, t.hasJob = job, true
		} else {
			windows.CloseHandle(job)
		}
	}
	if err := resumeProcess(cmd.Process.Pid); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		t.release()
		return nil, err
	}
	go func() {
		_ = cmd.Wait()
		if cmd.ProcessState != nil {
			t.code = cmd.ProcessState.ExitCode()
		}
		close(t.done)
	}()
	return t, nil
}

func (t *procTree) exited() <-chan struct{} { return t.done }

// stop ends everything in the job (only the command without one).
func (t *procTree) stop() {
	if t.hasJob {
		_ = windows.TerminateJobObject(t.job, 1)
	} else {
		_ = t.cmd.Process.Kill()
	}
}

func (t *procTree) release() {
	t.once.Do(func() {
		if t.hasJob {
			windows.CloseHandle(t.job) // kill on close: ends what the command left behind
		}
	})
}

func (t *procTree) wait() int {
	<-t.done
	t.release()
	return t.code
}
