package rsyscall

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"integration/trio"
)

// Monitor ("Child processes / monitor"): ChildProcessMonitor
// spawns child processes by cloning a thread and execing in the clone, and
// is then the single reaper of those processes. Waiting runs over the
// forking thread's monitor connection (OpWaitpid) while its server is
// alive, and falls back to local waiting once the forker is gone and the
// orphaned process has reparented to this one (PR_SET_CHILD_SUBREAPER, set
// at init on the parent only). All kernel-level waiting funnels through one
// drain loop per process (childReaper); callers consume its recorded
// states, so no two waiters ever race on the same child and os.Process is
// never waited on.
//
// Op numbers ("Op number registry"): 0x02 waitpid (monitor
// connection only); 0x01 spawn and 0x03 exit serve Clone and Exit (see
// spawn.go for the server side).

// pollInterval is the waitid poll period for both the server-side poll
// loop of OpWaitpid and the client-side fallback loop.
const pollInterval = 25 * time.Millisecond

// waitP_PID is the waitid idtype for waiting on one process; the Go
// syscall package does not export the P_* constants.
const waitP_PID = 1

// Kernel CLD_* si_code values for a SIGCHLD siginfo.
const (
	cldExited    = 1
	cldKilled    = 2
	cldDumped    = 3
	cldTrapped   = 4
	cldStopped   = 5
	cldContinued = 6
)

// WFlag mirrors the sys/wait.h waitid flags for the documented surface.
type WFlag int

const (
	WNOHANG    WFlag = 0x1
	WSTOPPED   WFlag = 0x2
	WUNTRACED  WFlag = 0x2 // alias of WSTOPPED
	WEXITED    WFlag = 0x4
	WCONTINUED WFlag = 0x8
	WNOWAIT    WFlag = 0x1000000
)

// ChildStateKind says which kind of state change a ChildState reports.
type ChildStateKind int

const (
	ChildExited ChildStateKind = iota
	ChildStopped
	ChildContinued
)

// ChildState is one state change of a child process: exit (ExitCode is the
// exit status, or the negative signal number when killed by a signal),
// stop, or continuation.
type ChildState struct {
	Pid      int
	Kind     ChildStateKind
	ExitCode int
	Signal   int
}

// UncleanExit is returned by Check when a child process exits uncleanly:
// with a nonzero status or killed by a signal (Returncode negative).
type UncleanExit struct {
	Pid        int
	Returncode int
}

func (e *UncleanExit) Error() string {
	return fmt.Sprintf("child process %d exited uncleanly: returncode %d", e.Pid, e.Returncode)
}

// marshal serializes a ChildState for the OpWaitpid reply: pid, kind,
// exit code (negative signal number for signal deaths), and signal, all
// little-endian u32.
func (st ChildState) marshal() []byte {
	out := binary.LittleEndian.AppendUint32(nil, uint32(st.Pid))
	out = binary.LittleEndian.AppendUint32(out, uint32(st.Kind))
	out = binary.LittleEndian.AppendUint32(out, uint32(int32(st.ExitCode)))
	out = binary.LittleEndian.AppendUint32(out, uint32(st.Signal))
	return out
}

// parseChildState decodes a marshal'd ChildState from an OpWaitpid reply.
func parseChildState(body []byte) (ChildState, error) {
	if len(body) != 16 {
		return ChildState{}, errors.New("rsyscall: waitpid op returned malformed reply")
	}
	return ChildState{
		Pid:      int(binary.LittleEndian.Uint32(body[0:4])),
		Kind:     ChildStateKind(binary.LittleEndian.Uint32(body[4:8])),
		ExitCode: int(int32(binary.LittleEndian.Uint32(body[8:12]))),
		Signal:   int(binary.LittleEndian.Uint32(body[12:16])),
	}, nil
}

// checkError maps a final exit state to the Check error convention.
func checkError(st ChildState) error {
	if st.Kind == ChildExited && st.ExitCode == 0 && st.Signal == 0 {
		return nil
	}
	return &UncleanExit{Pid: st.Pid, Returncode: st.ExitCode}
}

// The raw waitid interface: the Go syscall package has no Waitid, so the
// server-side OpWaitpid handler and the local fallback both go through
// SYS_WAITID directly with a 128-byte siginfo buffer.

type waitSiginfo [128]byte

// waitidRaw issues one waitid(P_PID, pid) call with the given flags.
func waitidRaw(pid int, flags int) (waitSiginfo, syscall.Errno) {
	var si waitSiginfo
	_, _, errno := syscall.Syscall6(syscall.SYS_WAITID, waitP_PID, uintptr(pid), uintptr(unsafe.Pointer(&si[0])), uintptr(flags), 0, 0)
	return si, errno
}

// sigchldFields extracts the si_code and si_status of a SIGCHLD siginfo.
// si_code lives at offset 8, but the offset of the _sigchld fields differs
// between kernels (the union is 4- or 8-byte aligned), so si_pid is located
// by matching it against the waited pid; si_pid, si_uid, and si_status are
// consecutive ints in every layout.
func sigchldFields(si *waitSiginfo, pid int) (code, status int32, ok bool) {
	for off := 12; off+12 <= 64; off += 4 {
		if int32(binary.LittleEndian.Uint32(si[off:off+4])) == int32(pid) {
			code = int32(binary.LittleEndian.Uint32(si[8:12]))
			status = int32(binary.LittleEndian.Uint32(si[off+8 : off+12]))
			return code, status, true
		}
	}
	return 0, 0, false
}

// stateFromSiginfo converts a SIGCHLD siginfo into a ChildState. A
// signal death reports ExitCode as the negative signal number.
func stateFromSiginfo(pid int, code, status int32) ChildState {
	switch code {
	case cldExited:
		return ChildState{Pid: pid, Kind: ChildExited, ExitCode: int(status)}
	case cldKilled, cldDumped:
		return ChildState{Pid: pid, Kind: ChildExited, ExitCode: -int(status), Signal: int(status)}
	case cldContinued:
		return ChildState{Pid: pid, Kind: ChildContinued, Signal: int(status)}
	default: // cldStopped, cldTrapped
		return ChildState{Pid: pid, Kind: ChildStopped, Signal: int(status)}
	}
}

// waitidPeek makes one non-blocking waitid pass with WNOWAIT: a pending
// state is reported and left waitable. ok is false when the process has no
// pending state (EAGAIN on kernels that report it that way, a zeroed
// siginfo otherwise) or was interrupted; a nonzero errno other than EINTR
// or EAGAIN is returned as such (ECHILD, EINVAL, ...).
func waitidPeek(pid int, flags int) (st ChildState, ok bool, errno syscall.Errno) {
	si, errno := waitidRaw(pid, flags|int(WNOHANG)|int(WNOWAIT))
	switch errno {
	case 0:
	case syscall.EINTR, syscall.EAGAIN:
		return ChildState{}, false, errno
	default:
		return ChildState{}, false, errno
	}
	code, status, found := sigchldFields(&si, pid)
	if !found || code == 0 {
		// No pending state: the kernel zeroes the siginfo.
		return ChildState{}, false, 0
	}
	return stateFromSiginfo(pid, code, status), true, 0
}

// waitidTake blocks until pid has a reportable state and consumes it.
func waitidTake(pid int, flags int) (ChildState, syscall.Errno) {
	flags &^= int(WNOHANG) | int(WNOWAIT)
	for {
		si, errno := waitidRaw(pid, flags)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return ChildState{}, errno
		}
		code, status, ok := sigchldFields(&si, pid)
		if !ok || code == 0 {
			return ChildState{}, syscall.ECHILD
		}
		return stateFromSiginfo(pid, code, status), 0
	}
}

// waitpidLocal waits for the next state change of one of this process's
// children, polling every 25 ms. This is the fallback path for processes
// orphaned by an exiting forker: they reparent to this process (the
// subreaper) and are reaped here. The Go syscall package has no wait4
// WNOWAIT either, so local waiting shares the raw waitid of the server
// path.
func waitpidLocal(pid int) (ChildState, error) {
	const events = int(WEXITED | WSTOPPED | WCONTINUED)
	for {
		_, ok, errno := waitidPeek(pid, events)
		switch errno {
		case 0:
		case syscall.EINTR:
			continue
		case syscall.ECHILD:
			// The forker's server may outlive its connections briefly:
			// its children reparent to this process (the nearest subreaper
			// ancestor) only once the server process actually dies. While
			// the pid still exists, the ECHILD is that transient; once it
			// is gone the process was reaped elsewhere and ECHILD is real.
			if pidAlive(pid) {
				time.Sleep(pollInterval)
				continue
			}
			return ChildState{}, errno
		default:
			return ChildState{}, errno
		}
		if ok {
			st, terrno := waitidTake(pid, events)
			if terrno != 0 {
				return ChildState{}, terrno
			}
			return st, nil
		}
		time.Sleep(pollInterval)
	}
}

// pidAlive reports whether the pid currently names a process.
func pidAlive(pid int) bool {
	var st syscall.Stat_t
	return syscall.Stat(fmt.Sprintf("/proc/%d/stat", pid), &st) == nil
}

// isConnDead reports whether err means the connection to a thread's server
// is gone: the server exited (or exec'd) and the process has reparented.
func isConnDead(err error) bool {
	return errors.Is(err, errThreadDead) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNRESET)
}

// childReaper owns the kernel-level waiting for one child process: the
// single-reaper rule is enforced by running exactly one drain loop per
// process, started once, whose recorded states every waiter consumes.
// Reparented orphans and pid reuse both land on distinct reaper objects;
// the entry for a reaped process keeps its final state so late Check calls
// stay answerable.
type childReaper struct {
	pid    int
	forker *Thread

	once   sync.Once
	mu     sync.Mutex
	cond   *sync.Cond
	states []ChildState
	final  ChildState
	exited bool
	err    error
}

// waitChild returns the reaper owning waits for a process forked by t's
// server (or by this process, for the local thread).
func (t *Thread) waitChild(pid int) *childReaper {
	t.waitMu.Lock()
	defer t.waitMu.Unlock()
	if t.waits == nil {
		t.waits = make(map[int]*childReaper)
	}
	cw, ok := t.waits[pid]
	if !ok {
		cw = &childReaper{pid: pid, forker: t}
		cw.cond = sync.NewCond(&cw.mu)
		t.waits[pid] = cw
	}
	return cw
}

// start launches the drain loop, as a nursery task when a nursery is given.
func (cw *childReaper) start(nursery *trio.Nursery) {
	cw.once.Do(func() {
		if nursery != nil {
			nursery.StartSoon(func() error {
				cw.drain()
				return nil
			})
		} else {
			go cw.drain()
		}
	})
}

// drain records every state change until the process exits or waiting
// fails, waking the waiters after each.
func (cw *childReaper) drain() {
	for {
		st, err := cw.waitKernel()
		cw.mu.Lock()
		if err != nil {
			if cw.err == nil {
				cw.err = err
			}
			cw.cond.Broadcast()
			cw.mu.Unlock()
			return
		}
		cw.states = append(cw.states, st)
		if st.Kind == ChildExited {
			cw.final, cw.exited = st, true
		}
		cw.cond.Broadcast()
		cw.mu.Unlock()
		if st.Kind == ChildExited {
			return
		}
	}
}

// waitKernel blocks until the forker reports the next state change over its
// monitor connection, polling every 25 ms, or switches to local waiting
// once the forker's server is gone and the process has reparented here.
func (cw *childReaper) waitKernel() (ChildState, error) {
	f := cw.forker
	if f == nil || f.IsLocal() {
		return waitpidLocal(cw.pid)
	}
	const events = int(WEXITED | WSTOPPED | WCONTINUED)
	for {
		payload := binary.LittleEndian.AppendUint32(nil, uint32(cw.pid))
		payload = binary.LittleEndian.AppendUint32(payload, uint32(events|int(WNOHANG)))
		body, err := f.monitorCall(OpWaitpid, payload)
		if err == nil {
			return parseChildState(body)
		}
		if isConnDead(err) {
			return waitpidLocal(cw.pid)
		}
		if errors.Is(err, syscall.EAGAIN) {
			time.Sleep(pollInterval)
			continue
		}
		return ChildState{}, err
	}
}

// wait returns the next recorded state matching the wait flags; a zero
// mask means exited-only, as in POSIX waitpid. WNOWAIT reports the state
// without consuming it from the record. WNOHANG returns EAGAIN when nothing
// matches yet; after the exit state was consumed, further waits return
// ECHILD.
func (cw *childReaper) wait(mask int) (ChildState, error) {
	if mask == 0 {
		mask = int(WEXITED)
	}
	cw.mu.Lock()
	defer cw.mu.Unlock()
	for {
		for i, st := range cw.states {
			if stateMatches(st, mask) {
				if mask&int(WNOWAIT) == 0 {
					cw.states = append(cw.states[:i], cw.states[i+1:]...)
				}
				return st, nil
			}
		}
		if cw.err != nil {
			return ChildState{}, cw.err
		}
		if cw.exited {
			return ChildState{}, syscall.ECHILD
		}
		if mask&int(WNOHANG) != 0 {
			return ChildState{}, syscall.EAGAIN
		}
		cw.cond.Wait()
	}
}

func stateMatches(st ChildState, mask int) bool {
	switch st.Kind {
	case ChildExited:
		return mask&int(WEXITED) != 0
	case ChildStopped:
		return mask&(int(WSTOPPED)|int(WUNTRACED)) != 0
	default:
		return mask&int(WCONTINUED) != 0
	}
}

// waitExit waits for the process to exit. The final state is retained, so
// every caller gets the same answer and only one kernel-level wait runs.
func (cw *childReaper) waitExit() (ChildState, error) {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	for {
		if cw.exited {
			return cw.final, nil
		}
		if cw.err != nil {
			return ChildState{}, cw.err
		}
		cw.cond.Wait()
	}
}

// reapAndReturn starts the drain if needed and returns the exit state.
func (cw *childReaper) reapAndReturn() (ChildState, error) {
	cw.start(nil)
	return cw.waitExit()
}

// ChildProcessMonitor spawns child processes and is their single reaper.
// Its background reaping tasks run in the nursery given to NewMonitor.
type ChildProcessMonitor struct {
	nursery *trio.Nursery
}

// NewMonitor returns a monitor whose spawned processes are reaped by tasks
// started in the nursery.
func NewMonitor(nursery *trio.Nursery) *ChildProcessMonitor {
	return &ChildProcessMonitor{nursery: nursery}
}

// Spawn clones t, execs cmd in the clone, and monitors the resulting
// process. The clone's server is forked from t's server (or, for the local
// thread, from this process) and then execs cmd, so the process is a child
// of t's server: it is waited over t's monitor connection, or locally once
// t's server is gone and the process has reparented to this one.
func (m *ChildProcessMonitor) Spawn(t *Thread, cmd Command) (*AsyncChildProcess, error) {
	child, err := t.Clone()
	if err != nil {
		return nil, fmt.Errorf("spawning %s: %w", cmd.Path, err)
	}
	if _, err := child.Exec(cmd); err != nil {
		child.dispose()
		return nil, fmt.Errorf("spawning %s: %w", cmd.Path, err)
	}
	p := &AsyncChildProcess{pw: t.waitChild(child.c.pid), pid: child.c.pid, forker: t}
	p.pw.start(m.nursery)
	return p, nil
}

// AsyncChildProcess is a child process monitored in the background: its
// exit state is being reaped continuously, and Waitpid and Check consume
// the recorded states.
type AsyncChildProcess struct {
	pw     *childReaper
	pid    int
	forker *Thread
}

// Waitpid returns the next state change of the process, honoring the given
// sys/wait.h flags (WNOHANG, WSTOPPED, WCONTINUED, WNOWAIT; with no flags
// or WEXITED only, the next exit). A zero mask waits for the exit only.
func (p *AsyncChildProcess) Waitpid(flags ...WFlag) (ChildState, error) {
	mask := 0
	for _, f := range flags {
		mask |= int(f)
	}
	return p.pw.wait(mask)
}

// Check waits for the process to exit and returns nil on a clean exit or
// *UncleanExit otherwise.
func (p *AsyncChildProcess) Check() error {
	st, err := p.pw.waitExit()
	if err != nil {
		return err
	}
	return checkError(st)
}

// Kill sends SIGKILL to the process.
func (p *AsyncChildProcess) Kill() error {
	return signalPid(p.pw.pid, syscall.SIGKILL)
}

// Killpg sends SIGKILL to the process group of the process. It refuses to
// run when the process shares its group with the forker, since that would
// signal the forker's server too; start such children in their own group
// (e.g. via setsid).
func (p *AsyncChildProcess) Killpg() error {
	return killpg(p.pw.forker, p.pw.pid)
}

// killpg signals the process group of pid, guarding against taking out the
// forker's own group with it.
func killpg(forker *Thread, pid int) error {
	pgid, err := getpgid(pid)
	if err != nil {
		return err
	}
	if forker != nil {
		// The forker's process is this process for the local thread,
		// else the forker's server; c.pid is immutable after Clone.
		forkerPid := os.Getpid()
		if !forker.IsLocal() {
			forkerPid = forker.c.pid
		}
		fpgid, err := getpgid(forkerPid)
		if err != nil {
			return err
		}
		if pgid == fpgid {
			return fmt.Errorf("rsyscall: refusing to kill process group %d: it contains the forker (pid %d)", pgid, forkerPid)
		}
	}
	return syscall.Kill(-pgid, syscall.SIGKILL)
}

// ChildProcess is a monitorable child process: the program a thread exec'd,
// replacing its server. The process is a child of the exec'd thread's
// forker and is reaped through it, or locally once reparented.
type ChildProcess struct {
	pw *childReaper
}

// Check waits for the child process to exit and returns *UncleanExit on
// unclean exit.
func (c *ChildProcess) Check() error {
	st, err := c.pw.waitExit()
	if err != nil {
		return err
	}
	return checkError(st)
}

// signalPid sends sig to a pid. os.Process is used only for signaling; the
// single-reaper rule forbids ever waiting on it.
func signalPid(pid int, sig syscall.Signal) error {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return proc.Signal(sig)
}

// getpgid returns the process group of pid; the Go syscall package does
// not export getpgid, so the raw syscall is used.
func getpgid(pid int) (int, error) {
	pgid, _, errno := syscall.RawSyscall(syscall.SYS_GETPGID, uintptr(pid), 0, 0)
	if errno != 0 {
		return 0, errno
	}
	return int(pgid), nil
}
