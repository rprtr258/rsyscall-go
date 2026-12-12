package persistent

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"syscall"
	"unsafe"

	"integration/rsyscall"
)

// The persistent server serves the rsyscall protocol over a unix socket
// from one process: one accepted connection at a time, one serving
// goroutine, shared state across connections. The next connection waits in
// the listen backlog while the current one is being served.

// Op numbers of the persistent range (design.md "Op number registry").
const (
	opDetach   byte = 0x70
	opShutdown byte = 0x71
	opGetpid   byte = 0x72
	// 0x73–0x77 are reserved for this range, unregistered.
)

// Core op numbers the persistent wire mirrors with identical payload
// formats. They are not registered here — core registers them — but the
// serving loop dispatches them itself, because its handlers must run
// against the shared server state rather than core's per-connection
// ServerConn.
const (
	opPing      = rsyscall.OpPing
	opMemArena  = rsyscall.OpMemArena
	opMemRead   = rsyscall.OpMemRead
	opMemWrite  = rsyscall.OpMemWrite
	opFdDup     = rsyscall.OpFdDup
	opFdClose   = rsyscall.OpFdClose
	opFdInstall = rsyscall.OpFdInstall
)

// Argv flags understood by ServeIfServer.
const (
	serveUnixFlag   = "--serve-unix="
	detachProbeFlag = "--persistent-detach-probe="
)

// ServeIfServer enters one of the package's server modes and exits the
// process from there. It must be the first call in main of every binary
// that can be started as a persistent server — and in a test binary's
// TestMain, before m.Run, so the mode flags are handled before testing.Main
// parses the flag set. It returns immediately in a regular process. Running
// from here means every package imported by the binary has finished its
// init, so each package's ops are registered on the server side too.
func ServeIfServer() {
	if path, ok := serveUnixPath(os.Args); ok {
		os.Exit(runPersistentServer(path))
	}
	if path, ok := detachProbePath(os.Args); ok {
		os.Exit(runDetachProbe(path))
	}
}

// serveUnixPath extracts the --serve-unix=PATH mode flag from argv.
func serveUnixPath(args []string) (string, bool) {
	for _, arg := range args {
		if p, ok := trimFlag(arg, serveUnixFlag); ok {
			return p, true
		}
	}
	return "", false
}

// detachProbePath extracts the --persistent-detach-probe=PATH mode flag.
func detachProbePath(args []string) (string, bool) {
	for _, arg := range args {
		if p, ok := trimFlag(arg, detachProbeFlag); ok {
			return p, true
		}
	}
	return "", false
}

func trimFlag(arg, flag string) (string, bool) {
	if len(arg) > len(flag) && arg[:len(flag)] == flag {
		return arg[len(flag):], true
	}
	return "", false
}

// runningServer is the shared state of the persistent server this process
// runs, if any. Registry handlers only see it when this process serves
// persistent connections; in a plain rsyscall server process it is nil and
// the persistent ops answer as documented no-ops.
var runningServer *serverState

// serverState is everything a persistent server keeps across connections:
// the arena chunks mem ops map, and the lifecycle flags. It is touched only
// by the single serving goroutine, so it needs no locks.
type serverState struct {
	arena    []memChunk
	detached bool
	stop     bool
}

// memChunk is one mapped arena chunk; base is the address the chunk starts
// at, and the parent-side allocator refers to memory by these addresses.
type memChunk struct {
	base uintptr
	data []byte
}

// findMemChunk returns the bytes of the chunk containing [addr, addr+n).
func findMemChunk(chunks []memChunk, addr uintptr, n int) ([]byte, bool) {
	for _, chunk := range chunks {
		end := chunk.base + uintptr(len(chunk.data))
		if addr >= chunk.base && addr+uintptr(n) <= end {
			offset := addr - chunk.base
			return chunk.data[offset : offset+uintptr(n)], true
		}
	}
	return nil, false
}

// persistentHandler serves one op against the shared server state. The
// handler owns fdArgs and must consume or close them.
type persistentHandler func(st *serverState, payload []byte, fdArgs []int) (body []byte, retFds []int, errno int32)

// persistentHandlers is the serving loop's dispatch table: this package's
// ops plus the mirrored core ops. The shared registry cannot serve as the
// table because its handlers are bound to core's per-connection
// ServerConn, which has no shared arena.
var persistentHandlers = map[byte]persistentHandler{
	opPing:      handlePing,
	opMemArena:  handleMemArena,
	opMemRead:   handleMemRead,
	opMemWrite:  handleMemWrite,
	opFdDup:     handleFdDup,
	opFdClose:   handleFdClose,
	opFdInstall: handleFdInstall,
	opDetach:    handleDetach,
	opShutdown:  handleShutdown,
	opGetpid:    handleGetpid,
}

// init registers this package's ops in the shared registry with the exact
// numbers from design.md, so test servers re-exec'd as plain rsyscall
// servers know them too: they run every package init before serving.
func init() {
	rsyscall.RegisterOp(opDetach, "persistent-detach", registryHandler(handleDetach))
	rsyscall.RegisterOp(opShutdown, "persistent-shutdown", registryHandler(handleShutdown))
	rsyscall.RegisterOp(opGetpid, "persistent-getpid", registryHandler(handleGetpid))
}

// registryHandler adapts a stateful persistent handler to the shared op
// registry's signature. The *rsyscall.ServerConn is core's per-connection
// state and does not carry the persistent server's shared state, so the
// handler runs against runningServer, nil when this process runs no
// persistent server.
func registryHandler(h persistentHandler) rsyscall.OpHandler {
	return func(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
		body, retFds, errno := h(runningServer, payload, fdArgs)
		return body, retFds, errno
	}
}

// runPersistentServer binds the unix socket at path and serves connections
// on it until the server stops (shutdown op) or, undetached, its served
// connection ends. It returns the process exit code for ServeIfServer.
func runPersistentServer(path string) int {
	// A crashed predecessor leaves its socket node behind; bind needs
	// the path free.
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "persistent server: removing stale socket: %v\n", err)
		return 1
	}
	lfd, err := listenUnix(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "persistent server: %v\n", err)
		return 1
	}
	defer syscall.Close(lfd)
	st := &serverState{}
	runningServer = st
	for {
		cfd, _, err := syscall.Accept(lfd)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			fmt.Fprintf(os.Stderr, "persistent server: accept: %v\n", err)
			return 1
		}
		// servePersistentConn owns the connection fd and closes it; a
		// second close here could hit a descriptor the server opened in
		// between, e.g. a fresh arena mmap or accepted connection.
		servePersistentConn(st, cfd)
		if st.stop {
			break
		}
		if !st.detached {
			// The served connection ended without a detach, so the
			// server's lifetime tie to its connection holds: exit like
			// a plain thread server does when its command socket dies.
			break
		}
	}
	// A clean exit removes the socket node so the path is free for a
	// successor; a crashed server leaves it to the next spawn.
	os.Remove(path)
	return 0
}

// servePersistentConn serves one connection to completion, sequentially:
// the accept loop starts the next connection only after this returns.
func servePersistentConn(st *serverState, fd int) {
	file := os.NewFile(uintptr(fd), "rsyscall-persistent-conn")
	defer file.Close()
	for {
		op, payload, fdArgs, err := readRequest(fd, file)
		if err != nil {
			return
		}
		h, ok := persistentHandlers[op]
		if !ok {
			// The near fds were never handed to a handler, so they must
			// not leak into the server's fd table.
			rsyscall.CloseFds(fdArgs)
			msg := []byte(fmt.Sprintf("unregistered op %#02x", op))
			if sendReply(fd, file, int32(syscall.EINVAL), msg, nil) != nil {
				return
			}
			continue
		}
		body, retFds, errno := h(st, payload, fdArgs)
		if sendErr := sendReply(fd, file, errno, body, retFds); sendErr != nil {
			// The reply was lost, so the fds it carried are unreferenced.
			rsyscall.CloseFds(retFds)
			return
		}
		if st.stop {
			return
		}
	}
}

// readRequest reads one request from a connection. The received fdArgs are
// dup'd to fresh near numbers >= 10 before the handler runs and the
// originals are closed; the handler owns the near fds afterward.
func readRequest(fd int, file *os.File) (op byte, payload []byte, fdArgs []int, err error) {
	var head [4]byte
	oob := make([]byte, rsyscall.CmsgSpaceMax)
	n, oobn, _, _, rerr := syscall.Recvmsg(fd, head[:], oob, 0)
	if rerr != nil {
		return 0, nil, nil, rerr
	}
	rcvFds, perr := rsyscall.ParseRights(oob[:oobn])
	if perr != nil {
		return 0, nil, nil, perr
	}
	if n < len(head) {
		if _, err = io.ReadFull(file, head[n:]); err != nil {
			rsyscall.CloseFds(rcvFds)
			return 0, nil, nil, err
		}
	}
	op = head[0]
	fdcount := int(head[1])
	plen := binary.LittleEndian.Uint16(head[2:4])
	payload = make([]byte, plen)
	if _, err = io.ReadFull(file, payload); err != nil {
		rsyscall.CloseFds(rcvFds)
		return 0, nil, nil, err
	}
	if fdcount != len(rcvFds) || fdcount > rsyscall.SCMMaxFd {
		rsyscall.CloseFds(rcvFds)
		return 0, nil, nil, fmt.Errorf("persistent server: request fdcount does not match transmitted fds")
	}
	nears := make([]int, len(rcvFds))
	for i, rcvFd := range rcvFds {
		near, errno := rsyscall.DupFD(rcvFd, 10)
		if errno != 0 {
			rsyscall.CloseFds(rcvFds)
			rsyscall.CloseFds(nears[:i])
			return 0, nil, nil, errno
		}
		nears[i] = near
	}
	rsyscall.CloseFds(rcvFds)
	return op, payload, nears, nil
}

// sendReply writes one reply: errno, the framed body, and any returned fds
// via SCM_RIGHTS.
func sendReply(fd int, file *os.File, errno int32, body []byte, retFds []int) error {
	buf := make([]byte, 6, 6+len(body))
	binary.LittleEndian.PutUint32(buf[0:4], uint32(errno))
	binary.LittleEndian.PutUint16(buf[4:6], uint16(len(body)))
	buf = append(buf, body...)
	if len(retFds) == 0 {
		_, err := file.Write(buf)
		return err
	}
	return syscall.Sendmsg(fd, buf, syscall.UnixRights(retFds...), nil, 0)
}

// listenUnix binds and listens on a filesystem unix socket at path.
func listenUnix(path string) (int, error) {
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return -1, err
	}
	if err := syscall.Bind(fd, &syscall.SockaddrUnix{Name: path}); err != nil {
		syscall.Close(fd)
		return -1, err
	}
	if err := syscall.Listen(fd, 16); err != nil {
		syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

// The handlers below mirror core's payload formats exactly, with the
// persistent server's shared state instead of per-connection state.

func handlePing(st *serverState, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	return nil, nil, 0
}

// handleMemArena maps a fresh arena chunk in the shared arena and returns
// its base address. Unlike core's per-connection arena, these chunks
// survive reconnects — that is the point of a persistent server.
func handleMemArena(st *serverState, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	data, err := syscall.Mmap(-1, 0, rsyscall.ArenaChunkSize, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANONYMOUS)
	if err != nil {
		return nil, nil, rsyscall.Errnum(err)
	}
	base := uintptr(unsafe.Pointer(&data[0]))
	st.arena = append(st.arena, memChunk{base: base, data: data})
	return binary.LittleEndian.AppendUint64(nil, uint64(base)), nil, 0
}

// handleMemRead returns the memory at [addr, addr+len) from the shared
// arena. The client chunks reads at rsyscall.MaxBody, so larger requests are
// invalid.
func handleMemRead(st *serverState, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) != 12 {
		return nil, nil, int32(syscall.EINVAL)
	}
	addr := uintptr(binary.LittleEndian.Uint64(payload[0:8]))
	length := binary.LittleEndian.Uint32(payload[8:12])
	if length > rsyscall.MaxBody {
		return nil, nil, int32(syscall.EINVAL)
	}
	data, ok := findMemChunk(st.arena, addr, int(length))
	if !ok {
		return nil, nil, int32(syscall.EFAULT)
	}
	return data, nil, 0
}

// handleMemWrite writes the payload bytes at addr in the shared arena.
func handleMemWrite(st *serverState, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) < 8 {
		return nil, nil, int32(syscall.EINVAL)
	}
	addr := uintptr(binary.LittleEndian.Uint64(payload[0:8]))
	data := payload[8:]
	mem, ok := findMemChunk(st.arena, addr, len(data))
	if !ok {
		return nil, nil, int32(syscall.EFAULT)
	}
	copy(mem, data)
	return nil, nil, 0
}

// handleFdDup dups a near fd and sends a copy to the client, returning the
// dup's near number.
func handleFdDup(st *serverState, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) != 4 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := int(binary.LittleEndian.Uint32(payload[0:4]))
	dup, errno := rsyscall.DupFD(near, 10)
	if errno != 0 {
		return nil, nil, int32(errno)
	}
	return binary.LittleEndian.AppendUint32(nil, uint32(dup)), []int{dup}, 0
}

// handleFdClose closes a near fd in the server.
func handleFdClose(st *serverState, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) != 4 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := int(binary.LittleEndian.Uint32(payload[0:4]))
	if err := syscall.Close(near); err != nil {
		return nil, nil, rsyscall.Errnum(err)
	}
	return nil, nil, 0
}

// handleFdInstall registers the request's fdArgs as near fds and returns
// their near numbers in position order. The readRequest layer has already
// dup'd them to fresh numbers >= 10, so installation is just naming them.
func handleFdInstall(st *serverState, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	var body []byte
	for _, fd := range fdArgs {
		body = binary.LittleEndian.AppendUint32(body, uint32(fd))
	}
	return body, nil, 0
}

// handleDetach cuts the server's lifetime tie to its connections: from now
// on the server keeps serving after its connections end, until shutdown or
// kill. Detaching a process that runs no persistent serving loop (st ==
// nil) is a no-op, since a plain rsyscall server's lifecycle is core's.
func handleDetach(st *serverState, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if st != nil {
		st.detached = true
	}
	return nil, nil, 0
}

// handleShutdown asks the server to stop serving and exit after the reply.
// On a process that runs no persistent serving loop this is a no-op: that
// server's lifecycle is core's.
func handleShutdown(st *serverState, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if st != nil {
		st.stop = true
	}
	return nil, nil, 0
}

// handleGetpid answers the server's pid.
func handleGetpid(st *serverState, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	return binary.LittleEndian.AppendUint32(nil, uint32(os.Getpid())), nil, 0
}

// runDetachProbe is the --persistent-detach-probe=PATH mode: spawn a
// persistent server at path, detach it, and exit. The detached server
// survives this process's exit — that is the property the flag's users
// verify.
func runDetachProbe(path string) int {
	pt, err := Spawn(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "persistent detach probe: %v\n", err)
		return 1
	}
	if err := pt.Detach(); err != nil {
		fmt.Fprintf(os.Stderr, "persistent detach probe: %v\n", err)
		return 1
	}
	return 0
}
