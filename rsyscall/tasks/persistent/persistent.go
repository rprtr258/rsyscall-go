package persistent

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"
	"time"

	"integration/rsyscall"
)

// The client side: a PersistentThread is one client connection to a
// persistent server, speaking the same wire protocol v2 as core's threads.
// Unlike a core Thread, a PersistentThread can be dropped and re-established
// with Dial without losing the server's state: fds, arena memory and the
// arena addresses handed out by Malloc stay valid across reconnects.

// allocAlign aligns arena allocations, so values written into them work as
// aligned syscall arguments.
const allocAlign = 8

// u32le encodes n as a little-endian u32 payload.
func u32le(n int) []byte {
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], uint32(n))
	return buf[:]
}

// alignUp rounds n up to a multiple of allocAlign.
func alignUp(n int) int { return (n + allocAlign - 1) &^ (allocAlign - 1) }

// errConnClosed is returned by any operation on a PersistentThread whose
// connection has been dropped by Close, Detach, or Shutdown.
var errConnClosed = errors.New("persistent: connection to the server is closed")

// spawnRetryBudget bounds how long Spawn waits for the freshly fork-exec'd
// server to bind its socket.
const spawnRetryBudget = 2 * time.Second

// spawnPollStep is the retry interval of Spawn's dial loop.
const spawnPollStep = 5 * time.Millisecond

// PersistentThread is a client of a persistent server. All state the server
// keeps — near fds, arena memory — is server-side and shared by every
// connection, so a Pointer allocated over one connection stays readable over
// a later Dial. Each connection serializes its roundtrips with a mutex,
// like a core Thread.
type PersistentThread struct {
	path    string
	c       *clientConn
	allocMu sync.Mutex
	alloc   allocState
}

// allocState is the client-side bump allocator state over the server's
// shared arena: allocations are carved front to back out of the current 1
// MiB chunk, and an allocation that does not fit maps the next chunk with a
// mem-arena op. There is no free list, matching core's arena model.
type allocState struct {
	base uintptr
	used int
}

// Pointer is a region of the persistent server's shared arena: Malloc hands
// out its address, and Read and Write move bytes between this process and
// it. A Pointer survives disconnects: any connection to the server can
// address it.
type Pointer struct {
	addr uintptr
	size int
}

// clientConn is one connection to a persistent server; roundtrip
// serializes requests with mu, like core's threadConn.
type clientConn struct {
	mu   sync.Mutex
	fd   int
	file *os.File
}

// Spawn starts a persistent server as a child of this process — the current
// executable, which must enter the --serve-unix mode via ServeIfServer (test
// binaries via TestMain) — and attaches to it. The caller owns the child's
// lifetime: the server survives this process's exit once detached, and is
// stopped with Shutdown.
func Spawn(path string) (*PersistentThread, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	argv := []string{exe, serveUnixFlag + path}
	pid, err := syscall.ForkExec(exe, argv, &syscall.ProcAttr{
		Dir:   "",
		Env:   os.Environ(),
		Files: []uintptr{0, 1, 2},
	})
	if err != nil {
		return nil, err
	}
	pt, err := dialUntilBound(path, func() bool {
		// Fail fast instead of retrying when the server died before it
		// could bind; reaping it here owns the exit.
		var ws syscall.WaitStatus
		wpid, werr := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil)
		return werr == nil && wpid == pid
	})
	if err != nil {
		// Kill and reap the server so a failed Spawn leaks nothing; the
		// dial error is the report, so the exit status is not inspected.
		syscall.Kill(pid, syscall.SIGKILL)
		var ws syscall.WaitStatus
		syscall.Wait4(pid, &ws, 0, nil)
		return nil, err
	}
	return pt, nil
}

// SpawnOnThread execs the persistent server in the thread's context: the
// thread's server process is replaced by the persistent server, which
// inherits the thread's working directory and receives fds at file
// descriptors 3, 4, 5, ... in order. The thread is consumed either way —
// its connection closes when the exec succeeds or fails — and the exec'd
// process is reaped by the core reaper. The fds must be handles valid in
// th, such as th.InheritFD or fd.MoveTo results.
func SpawnOnThread(th *rsyscall.Thread, path string, fds ...*rsyscall.FileDescriptor) (*PersistentThread, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := rsyscall.Command{
		Path: rsyscall.Path(exe),
		Args: []string{serveUnixFlag + path},
		Fds:  fds,
	}
	if _, err := th.Exec(cmd); err != nil {
		return nil, err
	}
	return dialUntilBound(path, func() bool { return false })
}

// Dial attaches to an existing persistent server serving at path. One dial
// attempt: a server that is not there is reported as the connect error.
func Dial(path string) (*PersistentThread, error) {
	pt, err := dialOnce(path)
	if err != nil {
		return nil, err
	}
	if err := pt.ping(); err != nil {
		pt.Close()
		return nil, err
	}
	return pt, nil
}

// dialUntilBound dials path until the server answers a ping, within
// spawnRetryBudget, or until dead reports that the server exited.
func dialUntilBound(path string, dead func() bool) (*PersistentThread, error) {
	deadline := time.Now().Add(spawnRetryBudget)
	for {
		pt, err := Dial(path)
		if err == nil {
			return pt, nil
		}
		if dead() {
			return nil, fmt.Errorf("persistent server at %s exited before accepting connections", path)
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("timed out dialing persistent server at %s: %w", path, err)
		}
		time.Sleep(spawnPollStep)
	}
}

// dialOnce connects to the persistent server's socket.
func dialOnce(path string) (*PersistentThread, error) {
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return nil, err
	}
	if err := syscall.Connect(fd, &syscall.SockaddrUnix{Name: path}); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "rsyscall-persistent-conn")
	return &PersistentThread{path: path, c: &clientConn{fd: fd, file: file}}, nil
}

// swapConn claims the connection, leaving the PersistentThread closed.
func (pt *PersistentThread) swapConn() *clientConn {
	c := pt.c
	pt.c = nil
	return c
}

// Detach tells the server to outlive its connections, then drops this
// connection, which the server now survives. Reconnect with Dial. A
// detached server keeps serving until Shutdown or kill, in particular
// surviving its spawner's exit.
func (pt *PersistentThread) Detach() error {
	return pt.dropAfter(opDetach)
}

// Shutdown asks the server to stop serving and exit after the reply, and
// drops this connection. The server removes its socket node on the way out.
func (pt *PersistentThread) Shutdown() error {
	return pt.dropAfter(opShutdown)
}

// dropAfter sends op, then drops the connection regardless of the reply:
// both lifecycle ops leave the connection behind, detach by design and
// shutdown by the server exiting.
func (pt *PersistentThread) dropAfter(op byte) error {
	c := pt.swapConn()
	if c == nil {
		return errConnClosed
	}
	_, _, err := c.roundtrip(op, nil, nil)
	c.close()
	return err
}

// Close drops this connection without an op. An undetached server treats
// the end of its served connection as the end of its lifetime and exits; a
// detached server keeps serving.
func (pt *PersistentThread) Close() error {
	c := pt.swapConn()
	if c == nil {
		return errConnClosed
	}
	c.close()
	return nil
}

// Getpid returns the server's process id.
func (pt *PersistentThread) Getpid() (int, error) {
	body, _, err := pt.roundtrip(opGetpid, nil, nil)
	if err != nil {
		return 0, err
	}
	if len(body) < 4 {
		return 0, fmt.Errorf("persistent: getpid returned a malformed reply")
	}
	return int(binary.LittleEndian.Uint32(body)), nil
}

// ping checks that the connection is alive.
func (pt *PersistentThread) ping() error {
	_, _, err := pt.roundtrip(opPing, nil, nil)
	return err
}

// InstallFDs passes the process's file descriptors to the server via
// SCM_RIGHTS and returns their near numbers there, in order. The server
// holds its own dup of each descriptor; the originals stay owned by the
// caller.
func (pt *PersistentThread) InstallFDs(files []*os.File) ([]int, error) {
	if len(files) > rsyscall.SCMMaxFd {
		return nil, fmt.Errorf("persistent: %d fds exceed the %d-fd SCM limit", len(files), rsyscall.SCMMaxFd)
	}
	fds := make([]int, len(files))
	for i, f := range files {
		fds[i] = int(f.Fd())
	}
	body, _, err := pt.roundtrip(opFdInstall, nil, fds)
	if err != nil {
		return nil, err
	}
	if len(body) != 4*len(files) {
		return nil, fmt.Errorf("persistent: fd-install returned a malformed reply")
	}
	nears := make([]int, len(files))
	for i := range files {
		nears[i] = int(binary.LittleEndian.Uint32(body[4*i:]))
	}
	return nears, nil
}

// DupFD dups the near fd in the server and returns an SCM copy of the
// duplicate as a file in this process. The copy shares the open file
// description with the server's fd, so writes through it land in the same
// pipe or file the server's fd refers to.
func (pt *PersistentThread) DupFD(near int) (*os.File, error) {
	body, retFds, err := pt.roundtrip(opFdDup, u32le(near), nil)
	if err != nil {
		return nil, err
	}
	if len(body) < 4 || len(retFds) != 1 {
		rsyscall.CloseFds(retFds)
		return nil, fmt.Errorf("persistent: fd-dup returned a malformed reply")
	}
	return os.NewFile(uintptr(retFds[0]), "rsyscall-persistent-dup"), nil
}

// CloseFD closes the near fd in the server.
func (pt *PersistentThread) CloseFD(near int) error {
	_, _, err := pt.roundtrip(opFdClose, u32le(near), nil)
	return err
}

// Malloc allocates n bytes in the server's shared arena and returns a
// pointer to them: a bump allocator over 1 MiB chunks, mapping the next
// chunk with a mem-arena op when the current one cannot fit the allocation.
// There is no free list, matching core's arena model. The allocation
// survives disconnects and reconnects.
func (pt *PersistentThread) Malloc(n int) (*Pointer, error) {
	if n < 0 {
		return nil, syscall.EINVAL
	}
	if n > rsyscall.ArenaChunkSize {
		return nil, fmt.Errorf("persistent: allocation of %d bytes exceeds the %d-byte arena chunk size", n, rsyscall.ArenaChunkSize)
	}
	pt.allocMu.Lock()
	defer pt.allocMu.Unlock()
	need := alignUp(n)
	if pt.alloc.base == 0 || pt.alloc.used+need > rsyscall.ArenaChunkSize {
		body, _, err := pt.roundtrip(opMemArena, nil, nil)
		if err != nil {
			return nil, err
		}
		if len(body) < 8 {
			return nil, fmt.Errorf("persistent: mem-arena returned a malformed reply")
		}
		pt.alloc = allocState{base: uintptr(binary.LittleEndian.Uint64(body))}
	}
	addr := pt.alloc.base + uintptr(pt.alloc.used)
	pt.alloc.used += need
	return &Pointer{addr: addr, size: n}, nil
}

// Write copies b into the pointer's memory. Writing past the pointer's
// size fails rather than spilling into neighboring arena allocations.
func (pt *PersistentThread) Write(p *Pointer, b []byte) error {
	if len(b) > p.size {
		return syscall.EFAULT
	}
	// The addr field leaves room for the data inside the u16 payload limit.
	const chunk = rsyscall.MaxPayload - 8
	addr := p.addr
	for len(b) > 0 {
		n := chunk
		if n > len(b) {
			n = len(b)
		}
		payload := binary.LittleEndian.AppendUint64(nil, uint64(addr))
		payload = append(payload, b[:n]...)
		if _, _, err := pt.roundtrip(opMemWrite, payload, nil); err != nil {
			return err
		}
		addr += uintptr(n)
		b = b[n:]
	}
	return nil
}

// Read returns the first n bytes of the pointer's memory.
func (pt *PersistentThread) Read(p *Pointer, n int) ([]byte, error) {
	if n < 0 {
		return nil, syscall.EINVAL
	}
	if n > p.size {
		return nil, syscall.EFAULT
	}
	out := make([]byte, 0, n)
	// Reply bodies are bounded by the u16 reply length field.
	addr := p.addr
	for remaining := n; remaining > 0; {
		chunk := rsyscall.MaxBody
		if chunk > remaining {
			chunk = remaining
		}
		payload := binary.LittleEndian.AppendUint64(nil, uint64(addr))
		payload = binary.LittleEndian.AppendUint32(payload, uint32(chunk))
		body, _, err := pt.roundtrip(opMemRead, payload, nil)
		if err != nil {
			return nil, err
		}
		if len(body) != chunk {
			return nil, fmt.Errorf("persistent: mem-read returned the wrong number of bytes")
		}
		out = append(out, body...)
		addr += uintptr(chunk)
		remaining -= chunk
	}
	return out, nil
}

// roundtrip performs one serialized request/reply exchange on the
// connection, which is nil after Close, Detach, or Shutdown.
func (pt *PersistentThread) roundtrip(op byte, payload []byte, fdArgs []int) ([]byte, []int, error) {
	c := pt.c
	if c == nil {
		return nil, nil, errConnClosed
	}
	return c.roundtrip(op, payload, fdArgs)
}

// roundtrip sends one request with its fds via SCM_RIGHTS and reads the
// reply with its errno, returned fds, and body. Received fds get
// close-on-exec set so stray copies do not leak into programs this process
// starts.
func (c *clientConn) roundtrip(op byte, payload []byte, fdArgs []int) ([]byte, []int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.file == nil {
		return nil, nil, errConnClosed
	}
	if len(fdArgs) > rsyscall.SCMMaxFd {
		return nil, nil, fmt.Errorf("persistent: %d fds exceed the %d-fd SCM limit", len(fdArgs), rsyscall.SCMMaxFd)
	}
	req := rsyscall.BuildRequest(op, len(fdArgs), payload)
	var err error
	if len(fdArgs) == 0 {
		_, err = c.file.Write(req)
	} else {
		err = syscall.Sendmsg(c.fd, req, syscall.UnixRights(fdArgs...), nil, 0)
	}
	if err != nil {
		return nil, nil, err
	}
	// The returned fds ride the first bytes of the reply, so the first
	// recvmsg captures them regardless of how the reply splits.
	var head [6]byte
	oob := make([]byte, rsyscall.CmsgSpaceMax)
	n, oobn, _, _, err := syscall.Recvmsg(c.fd, head[:], oob, 0)
	if err != nil {
		return nil, nil, err
	}
	retFds, err := rsyscall.ParseRights(oob[:oobn])
	if err != nil {
		return nil, nil, err
	}
	for _, rcvFd := range retFds {
		if err := rsyscall.SetCloexec(rcvFd); err != nil {
			rsyscall.CloseFds(retFds)
			return nil, nil, err
		}
	}
	if n < len(head) {
		if _, err = io.ReadFull(c.file, head[n:]); err != nil {
			rsyscall.CloseFds(retFds)
			return nil, nil, err
		}
	}
	errno := int32(binary.LittleEndian.Uint32(head[0:4]))
	body := make([]byte, binary.LittleEndian.Uint16(head[4:6]))
	if _, err = io.ReadFull(c.file, body); err != nil {
		rsyscall.CloseFds(retFds)
		return nil, nil, err
	}
	if errno != 0 {
		rsyscall.CloseFds(retFds)
		return nil, nil, rsyscall.WrapErrno(errno, body)
	}
	return body, retFds, nil
}

// close closes the connection socket. The file nil-check doubles as the
// closed-connection marker for roundtrip; the close is idempotent for the
// double close of Dial's ping-failure path.
func (c *clientConn) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.file != nil {
		c.file.Close()
		c.file = nil
	}
}
