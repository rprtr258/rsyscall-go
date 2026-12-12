package rsyscall

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

// Command is a program to exec, with its argument vector (not including the
// program path), extra environment entries, and file descriptors to pass to
// it: the exec'd program receives Fds as file descriptors 3, 4, 5, ... in
// order, and Env entries are layered over the inherited environment, later
// entries winning.
type Command struct {
	Path Path
	Args []string
	Env  []string
	Fds  []*FileDescriptor
}

// InShellForm returns a command that runs cmd through /bin/sh -c, so shell
// syntax in the argument vector works (variable expansion, redirection,
// multiple commands) and non-absolute paths resolve via the shell's PATH.
// The shell string is the program path and args joined with spaces, unquoted.
func (c Command) InShellForm() Command {
	parts := make([]string, 0, len(c.Args)+1)
	parts = append(parts, string(c.Path))
	parts = append(parts, c.Args...)
	return Command{Path: "/bin/sh", Args: []string{"-c", strings.Join(parts, " ")}, Env: c.Env, Fds: c.Fds}
}

// errThreadDead is returned when a thread's connection is gone: the thread
// exec'd a program or exited.
var errThreadDead = errors.New("thread is no longer usable: it exec'd a program")

// threadConn is the client side of one connection to a syscall server. The
// main connection is strictly request/reply, serialized by mu: one request
// is sent and its reply fully read before the next request may start. The
// monitor connection (added at Clone) carries only opWaitpid polling for
// the thread's children, serialized independently by monitorMu.
type threadConn struct {
	mu   sync.Mutex
	file *os.File
	fd   int
	// pid is the server process; immutable after Clone.
	pid int

	monitorMu sync.Mutex
	monitor   *os.File
	monitorFD int
}

// Thread is a thread under our control: syscalls issued on it run in its
// context. The local thread (LocalThread) is this process itself and runs
// syscalls directly; every other thread was cloned and talks the wire
// protocol to its server. A thread's fd table is private to it, so fds are
// addressed by their near number in the owning task.
type Thread struct {
	c   *threadConn // nil for the local thread
	cwd Path
	// parent is the thread this one was cloned from; the local thread has
	// none. The thread's server process is a child of the parent's server
	// (or of this process), so it is waited via the parent.
	parent *Thread
	// execed records that the thread exec'd a program, replacing its
	// server: the process is owned by the reaper created at exec time.
	execed bool
	// gen is the thread generation counter, bumped whenever the thread's
	// program is replaced or it exits. Handles created before a bump are
	// stale; validating against it is wired up as handles land.
	gen uint64
	// waits holds one reaper per child process forked by this thread's
	// server; waitMu guards it.
	waitMu sync.Mutex
	waits  map[int]*childReaper
	// arena holds the local thread's memory chunks, mirroring the server's
	// per-connection arena for the local paths of the mem ops.
	arena   []memChunk
	arenaMu sync.Mutex
	// alloc is the parent-side bump allocator over the thread's arena
	// chunks (see Malloc); allocMu guards it.
	alloc   arenaAlloc
	allocMu sync.Mutex
	// memXport replaces the default mem-read/mem-write ops when set —
	// the ssh data-channel memory transport; guarded by allocMu.
	memXport MemoryTransport
}

// LocalThread is the thread for this process.
var LocalThread = func() *Thread {
	wd, err := os.Getwd()
	if err != nil {
		panic(fmt.Sprintf("rsyscall: getting working directory: %v", err))
	}
	return &Thread{cwd: Path(wd)}
}()

// Clone starts a new thread as a child process of this one. From the local
// thread the new server is a direct child of this process (os/exec
// re-exec); from a remote thread the new server is forked+exec'd in that
// thread's context (opSpawn), making it a child of the forker's server,
// which is what its process gets waited through. The child inherits the
// working directory but not the fd table: fds created in a cloned thread
// are transported to this process when created. Every cloned thread gets a
// monitor connection (op 0x09 attach-monitor) for waiting on its own
// children.
func (t *Thread) Clone() (*Thread, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("locating executable for new thread: %w", err)
	}
	socks, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return nil, fmt.Errorf("creating command socket: %w", err)
	}
	parent := os.NewFile(uintptr(socks[0]), "rsyscall-command")
	child := os.NewFile(uintptr(socks[1]), "rsyscall-command-child")
	// without CLOEXEC on these ends, the raw fds leak into programs this
	// process or the servers exec; the new server's copy of the child end
	// is installed by the exec path, which clears the flag on the dup
	if err := SetCloexec(socks[0]); err != nil {
		parent.Close()
		child.Close()
		return nil, fmt.Errorf("setting up command socket: %w", err)
	}
	if err := SetCloexec(socks[1]); err != nil {
		parent.Close()
		child.Close()
		return nil, fmt.Errorf("setting up command socket: %w", err)
	}
	var pid int
	if t.IsLocal() {
		// ForkExec rather than exec.Cmd: os.StartProcess opens a pidfd per
		// process (Go 1.23+) that nothing here closes — we wait via our own
		// reaper, never os.Process.Wait — so cloning through exec.Cmd leaks
		// one pidfd per clone. handleSpawn uses the same call on the server
		// side; stdio 0-2 stay attached so the child is never without them.
		env := append(envWithout(serverEnvVar), serverEnvVar+"=1")
		// Stdin/stdout/stderr travel as the current os.Std* fds, not the
		// raw 0-2: tests swap os.Stdout to redirect a spawned server's
		// stdio, and exec.Cmd preserved that via cmd.Stdout = os.Stdout.
		pid, err = syscall.ForkExec(exe, []string{exe}, &syscall.ProcAttr{
			Dir:   string(t.cwd),
			Env:   env,
			Files: []uintptr{os.Stdin.Fd(), os.Stdout.Fd(), os.Stderr.Fd(), uintptr(socks[1])},
		})
		if err != nil {
			parent.Close()
			child.Close()
			return nil, fmt.Errorf("starting syscall server: %w", err)
		}
	} else {
		body, _, err := t.call(opSpawn, []byte(exe), []int{socks[1]})
		if err != nil {
			parent.Close()
			child.Close()
			return nil, fmt.Errorf("spawning server thread: %w", err)
		}
		if len(body) < 4 {
			parent.Close()
			child.Close()
			return nil, errors.New("rsyscall: spawn op returned malformed reply")
		}
		pid = int(binary.LittleEndian.Uint32(body))
	}
	child.Close()
	thread := &Thread{
		c:      &threadConn{file: parent, fd: socks[0], pid: pid},
		cwd:    t.cwd,
		parent: t,
	}
	if err := thread.attachMonitorConn(); err != nil {
		// Tear down the half-started server: it exits once its connection
		// drops, and a direct child may still need a kill to get there.
		thread.c.closeConns()
		if t.IsLocal() {
			_ = signalPid(pid, syscall.SIGKILL)
		}
		_, _ = t.waitChild(pid).reapAndReturn()
		return nil, fmt.Errorf("attaching monitor connection: %w", err)
	}
	return thread, nil
}

// NewRemoteThread wraps an existing command connection to a server process
// that this process does not own — started by ssh or another supervisor —
// as a full Thread. The server must speak this module's protocol on the
// other end of file and support the core ops, which every binary built on
// rsyscall does once ServeIfServer runs. The thread's server exits when the
// connection drops; the process is nobody's child here, so there is no
// reaping. Relative paths resolve in the server's working directory.
func NewRemoteThread(file *os.File) (*Thread, error) {
	// No monitor connection: the monitor arrives via SCM_RIGHTS, which
	// transports like ssh stdio cannot carry — and such transports cannot
	// spawn children either (the spawn op needs descriptor arguments), so
	// there is nothing for a monitor to reap. Child-wait ops report their
	// dead monitor on their own.
	return &Thread{
		c:      &threadConn{file: file, fd: int(file.Fd()), pid: -1},
		cwd:    "",
		parent: LocalThread,
		execed: true,
	}, nil
}

// call sends one request over the thread's connection and reads the full
// reply: errno, side-channel message, returned fds, and reply body. Calls
// on a thread are serialized by its connection mutex.
func (t *Thread) call(op byte, payload []byte, fdArgs []int) ([]byte, []int, error) {
	if t.IsLocal() {
		return nil, nil, fmt.Errorf("rsyscall: op %s on local thread runs directly, not over the wire", opName(op))
	}
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	return t.c.roundtrip(op, payload, fdArgs)
}

// Call issues one registered op on the thread's server over the wire and
// returns the reply body plus any fds the op returned via SCM_RIGHTS;
// errors arrive wrapped with syscall.Errno preserved per the wire protocol.
// Domain packages dispatch their own registered ops through it
// ("core extension points"); on the local thread there is no wire, so they
// run their syscalls directly and this returns an error.
func (t *Thread) Call(op byte, payload []byte, fdArgs []int) ([]byte, []int, error) {
	return t.call(op, payload, fdArgs)
}

// IsLocal reports whether t is this process.
func (t *Thread) IsLocal() bool { return t.c == nil }

// roundtrip performs one serialized request/reply exchange on the main
// connection.
func (c *threadConn) roundtrip(op byte, payload []byte, fdArgs []int) ([]byte, []int, error) {
	return c.roundtripConn(c.file, c.fd, op, payload, fdArgs)
}

// roundtripConn performs one serialized request/reply exchange over the
// given connection: the request with its fds via SCM_RIGHTS, then the reply
// with its errno, side-channel, returned fds, and body. Received fds get
// close-on-exec set so stray copies do not leak into programs this process
// starts.
func (c *threadConn) roundtripConn(file *os.File, connFd int, op byte, payload []byte, fdArgs []int) ([]byte, []int, error) {
	if file == nil {
		return nil, nil, errThreadDead
	}
	if len(fdArgs) > SCMMaxFd {
		return nil, nil, fmt.Errorf("rsyscall: %d fds exceed the %d-fd SCM limit", len(fdArgs), SCMMaxFd)
	}
	req := BuildRequest(op, len(fdArgs), payload)
	var err error
	if len(fdArgs) == 0 {
		_, err = file.Write(req)
	} else {
		err = syscall.Sendmsg(connFd, req, syscall.UnixRights(fdArgs...), nil, 0)
	}
	if err != nil {
		return nil, nil, err
	}
	// The returned fds ride the first bytes of the reply, so the first
	// recvmsg captures them regardless of how the reply splits.
	var head [4]byte
	oob := make([]byte, CmsgSpaceMax)
	n, oobn, _, _, err := syscall.Recvmsg(connFd, head[:], oob, 0)
	if err != nil {
		return nil, nil, err
	}
	if n < len(head) {
		if _, err = io.ReadFull(file, head[n:]); err != nil {
			return nil, nil, err
		}
	}
	retFds, err := ParseRights(oob[:oobn])
	if err != nil {
		return nil, nil, err
	}
	for _, rcvFd := range retFds {
		if err := SetCloexec(rcvFd); err != nil {
			CloseFds(retFds)
			return nil, nil, err
		}
	}
	errno := int32(binary.LittleEndian.Uint32(head[0:4]))
	var lbuf [2]byte
	if _, err = io.ReadFull(file, lbuf[:]); err != nil {
		CloseFds(retFds)
		return nil, nil, err
	}
	body := make([]byte, binary.LittleEndian.Uint16(lbuf[:]))
	if _, err = io.ReadFull(file, body); err != nil {
		CloseFds(retFds)
		return nil, nil, err
	}
	if errno != 0 {
		CloseFds(retFds)
		return nil, nil, WrapErrno(errno, body)
	}
	return body, retFds, nil
}

// ping checks that the thread's server is alive. On the local thread there
// is no server to ping.
func (t *Thread) ping() error {
	if t.IsLocal() {
		return nil
	}
	_, _, err := t.call(opPing, nil, nil)
	return err
}

// Mkdir creates a directory in the thread's context.
func (t *Thread) Mkdir(p Path) error {
	if t.IsLocal() {
		return syscall.Mkdir(string(p), 0o777)
	}
	_, _, err := t.call(opMkdir, []byte(p), nil)
	return err
}

// Chdir changes the thread's working directory; it is inherited over exec.
func (t *Thread) Chdir(p Path) error {
	if t.IsLocal() {
		if err := syscall.Chdir(string(p)); err != nil {
			return err
		}
		t.cwd = t.resolve(p)
		return nil
	}
	// The server resolves the path against its own cwd, which this
	// thread's cwd tracks.
	if _, _, err := t.call(opChdir, []byte(p), nil); err != nil {
		return err
	}
	t.cwd = t.resolve(p)
	return nil
}

// Mkdtemp creates a temporary directory and returns its path.
func (t *Thread) Mkdtemp() (Path, error) {
	if t.IsLocal() {
		path, err := os.MkdirTemp("", "")
		if err != nil {
			return "", err
		}
		return Path(path), nil
	}
	body, _, err := t.call(opMkdtemp, nil, nil)
	if err != nil {
		return "", err
	}
	return Path(body), nil
}

// Exec execs the command in the thread's context, replacing the thread; the
// returned process can be monitored: it is a child of the thread's forker
// (or of this process) and is reaped through ChildProcess.Check. Execing
// from LocalThread replaces this process, so on success that call never
// returns. If the exec itself fails, the error is returned; the connection
// is dropped either way, so the thread is unusable after an Exec attempt.
func (t *Thread) Exec(cmd Command) (*ChildProcess, error) {
	argv := append([]string{string(cmd.Path)}, cmd.Args...)
	if t.IsLocal() {
		// Clear close-on-exec on the passed fds so the exec'd program
		// inherits them at their current numbers.
		for _, fd := range cmd.Fds {
			n, err := fd.scmFD()
			if err != nil {
				return nil, err
			}
			if err := SetFD(n, 0); err != nil {
				return nil, err
			}
		}
		return nil, syscall.Exec(string(cmd.Path), argv, envLayered(os.Environ(), cmd.Env))
	}
	c := t.c
	if c.file == nil {
		return nil, errThreadDead
	}
	// Wire payload: argc u16 LE, then the argv entries, then the Env
	// entries, each NUL-terminated; the server layers Env over its own
	// environment (minus the server marker) at exec time.
	payload := binary.LittleEndian.AppendUint16(nil, uint16(len(argv)))
	for _, arg := range argv {
		payload = append(append(payload, arg...), 0)
	}
	for _, kv := range cmd.Env {
		payload = append(append(payload, kv...), 0)
	}
	if len(payload) > MaxPayload {
		return nil, fmt.Errorf("exec %s: argument vector too long", cmd.Path)
	}
	fds := make([]int, len(cmd.Fds))
	for i, fd := range cmd.Fds {
		n, err := fd.scmFD()
		if err != nil {
			return nil, err
		}
		fds[i] = n
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.sendRequest(opExec, payload, fds); err != nil {
		return nil, err
	}
	// A successful exec closes the connection, so the reply read fails with
	// EOF; a failed exec replies with an errno and a side-channel message.
	var head [4]byte
	_, rerr := io.ReadFull(c.file, head[:])
	if rerr == nil {
		errno := int32(binary.LittleEndian.Uint32(head[0:4]))
		msg := c.readSideChannel()
		c.closeConns()
		return nil, fmt.Errorf("exec %s: %w", cmd.Path, WrapErrno(errno, msg))
	}
	c.closeConns()
	if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
		// The exec replaced the thread's program, so its arena is gone:
		// old Pointers must fail the stale check and new Mallocs the
		// dead connection.
		t.gen++
		t.alloc = arenaAlloc{}
		t.execed = true
		// The process is a child of the forker's server (or of this
		// process); start its reaper so it is reaped even if never
		// checked, and answer Checks from the recorded state.
		pw := t.parent.waitChild(c.pid)
		pw.start(nil)
		return &ChildProcess{pw: pw}, nil
	}
	return nil, rerr
}

// sendRequest writes one request and its fds, without reading the reply.
// The caller holds the connection mutex.
func (c *threadConn) sendRequest(op byte, payload []byte, fdArgs []int) error {
	if c.file == nil {
		return errThreadDead
	}
	if len(fdArgs) > SCMMaxFd {
		return fmt.Errorf("rsyscall: %d fds exceed the %d-fd SCM limit", len(fdArgs), SCMMaxFd)
	}
	req := BuildRequest(op, len(fdArgs), payload)
	if len(fdArgs) == 0 {
		_, err := c.file.Write(req)
		return err
	}
	return syscall.Sendmsg(c.fd, req, syscall.UnixRights(fdArgs...), nil, 0)
}

// readSideChannel reads the framed error message of a failed reply,
// best-effort: a short read degrades to a bare errno.
func (c *threadConn) readSideChannel() []byte {
	var lbuf [2]byte
	if _, err := io.ReadFull(c.file, lbuf[:]); err != nil {
		return nil
	}
	msg := make([]byte, binary.LittleEndian.Uint16(lbuf[:]))
	if _, err := io.ReadFull(c.file, msg); err != nil {
		return nil
	}
	return msg
}

// closeConns closes the main and monitor connections and marks the thread
// dead. The caller holds the connection mutex.
func (c *threadConn) closeConns() {
	c.disposeConn()
	c.monitorMu.Lock()
	if c.monitor != nil {
		c.monitor.Close()
		c.monitor = nil
	}
	c.monitorMu.Unlock()
}

// disposeConn closes the connection and marks the thread dead. The caller
// holds the connection mutex.
func (c *threadConn) disposeConn() {
	if c.file != nil {
		c.file.Close()
		c.file = nil
	}
}

// attachMonitor adds a monitor connection to the thread's server and
// returns the parent-side end. Monitor traffic flows over it independently
// of the main connection. Local threads have no server to monitor.
func (t *Thread) attachMonitor() (*os.File, error) {
	if t.IsLocal() {
		return nil, fmt.Errorf("rsyscall: local thread has no monitor connection")
	}
	socks, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return nil, fmt.Errorf("creating monitor socketpair: %w", err)
	}
	if err := SetCloexec(socks[0]); err != nil {
		syscall.Close(socks[0])
		syscall.Close(socks[1])
		return nil, fmt.Errorf("setting up monitor socket: %w", err)
	}
	if err := SetCloexec(socks[1]); err != nil {
		syscall.Close(socks[0])
		syscall.Close(socks[1])
		return nil, fmt.Errorf("setting up monitor socket: %w", err)
	}
	if _, _, err := t.call(opAttachMonitor, nil, []int{socks[0]}); err != nil {
		syscall.Close(socks[0])
		syscall.Close(socks[1])
		return nil, err
	}
	syscall.Close(socks[0])
	return os.NewFile(uintptr(socks[1]), "rsyscall-monitor"), nil
}

// attachMonitorConn attaches a monitor connection and stores it on the
// thread for opWaitpid polling.
func (t *Thread) attachMonitorConn() error {
	mon, err := t.attachMonitor()
	if err != nil {
		return err
	}
	t.c.monitorMu.Lock()
	t.c.monitor = mon
	t.c.monitorFD = int(mon.Fd())
	t.c.monitorMu.Unlock()
	return nil
}

// monitorCall sends one request over the thread's monitor connection.
// Monitor calls are serialized independently of the main connection.
func (t *Thread) monitorCall(op byte, payload []byte) ([]byte, error) {
	if t.IsLocal() {
		return nil, errThreadDead
	}
	t.c.monitorMu.Lock()
	defer t.c.monitorMu.Unlock()
	if t.c.monitor == nil {
		return nil, errThreadDead
	}
	body, _, err := t.c.roundtripConn(t.c.monitor, t.c.monitorFD, op, payload, nil)
	return body, err
}

// Run clones a child thread, execs cmd in it, and waits for the exec'd
// program to exit, returning *UncleanExit on unclean exit.
// Gen returns the thread's generation counter: it increments whenever the
// thread's program is replaced by Exec, which invalidates every pointer
// into the thread's old address space. Memory handles capture it at
// creation and validate on use (see ram.Pointer).
func (t *Thread) Gen() uint64 { return t.gen }

func (t *Thread) Run(cmd Command) error {
	child, err := t.Clone()
	if err != nil {
		return fmt.Errorf("running %s: %w", cmd.Path, err)
	}
	defer child.dispose()
	proc, err := child.Exec(cmd)
	if err != nil {
		return fmt.Errorf("running %s: %w", cmd.Path, err)
	}
	return proc.Check()
}

// Exit asks the thread's server to exit; the thread is unusable afterward
// and its process is reaped through its forker. The local thread cannot be
// exited: it is this process.
func (t *Thread) Exit() error {
	if t.IsLocal() {
		return errors.New("rsyscall: cannot exit the local thread: it is this process")
	}
	_, _, err := t.call(opExit, nil, nil)
	t.c.mu.Lock()
	t.c.closeConns()
	t.c.mu.Unlock()
	return err
}

// Stdin returns a handle on the thread's standard input (fd 0).
func (t *Thread) Stdin() *FileDescriptor { return t.InheritFD(0) }

// Stdout returns a handle on the thread's standard output (fd 1).
func (t *Thread) Stdout() *FileDescriptor { return t.InheritFD(1) }

// Stderr returns a handle on the thread's standard error (fd 2).
func (t *Thread) Stderr() *FileDescriptor { return t.InheritFD(2) }

// resolve turns p into an absolute path relative to the thread's cwd.
func (t *Thread) resolve(p Path) Path {
	if filepath.IsAbs(string(p)) {
		return p
	}
	return t.cwd.Join(string(p))
}
