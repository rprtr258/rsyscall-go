package rsyscall

import (
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

// serverEnvVar marks a process as a syscall server; the re-exec'd binary
// serves syscalls on the socketpair passed as extra file descriptor 3.
const serverEnvVar = "RSYSCALL_SERVER"

// serverCommandFD is the extra file descriptor carrying the command socket.
const serverCommandFD = 3

// ArenaChunkSize is the size of one memory arena chunk mapped by mem-arena.
const ArenaChunkSize = 1 << 20

// prSetChildSubreaper is PR_SET_CHILD_SUBREAPER: making this process a
// subreaper reparents orphaned descendants to it instead of init, which is
// what lets the parent monitor threads whose forker exited.
const prSetChildSubreaper = 36

func init() {
	registerCoreOps()
	if os.Getenv(serverEnvVar) == "1" {
		// Serving starts from ServeIfServer, never from init: an init that
		// serves or exits would run before every importer's init, whose
		// op registrations ("Op number registry") would then be
		// missing in every server process.
		return
	}
	// Only the top-level process is a child subreaper: threads orphaned by
	// an exiting forker reparent to it, where the monitor can reap them
	// locally. Servers must not become subreapers, or orphans would stop at
	// the first living ancestor server instead of reaching the parent.
	setSubreaper()
}

// ServeIfServer serves the syscall protocol on the command socket and
// exits the process when the connection ends. It must be the first call in
// main of every binary that can be started as a syscall server — any
// binary whose threads get cloned, and test binaries via TestMain — and
// returns immediately in a regular process. Serving from here means every
// package imported by the binary has finished its init, so each package's
// ops are registered on the server side too.
func ServeIfServer() {
	if os.Getenv(serverEnvVar) == "1" {
		os.Exit(runServer())
	}
}

// registerCoreOps registers every op core owns. Domain packages register
// their own ops in their init.
func registerCoreOps() {
	RegisterOp(OpPing, "ping", handlePing)
	RegisterOp(OpSpawn, "spawn", handleSpawn)
	RegisterOp(OpWaitpid, "waitpid", handleWaitpid)
	RegisterOp(OpExit, "exit", handleExit)
	RegisterOp(OpMemArena, "mem-arena", handleMemArena)
	RegisterOp(OpMemRead, "mem-read", handleMemRead)
	RegisterOp(OpMemWrite, "mem-write", handleMemWrite)
	RegisterOp(OpFdDup, "fd-dup", handleFdDup)
	RegisterOp(OpFdClose, "fd-close", handleFdClose)
	RegisterOp(OpAttachMonitor, "attach-monitor", handleAttachMonitor)
	RegisterOp(OpExec, "exec", handleExec)
	RegisterOp(OpFdInstall, "fd-install", handleFdInstall)
	RegisterOp(OpMkdir, "mkdir", handleMkdir)
	RegisterOp(OpChdir, "chdir", handleChdir)
	RegisterOp(OpMkdtemp, "mkdtemp", handleMkdtemp)
	RegisterOp(OpMemsockRead, "memsock-read", handleMemsockRead)
	RegisterOp(OpMemsockSend, "memsock-send", handleMemsockSend)
}

// setSubreaper makes this process a child subreaper: orphaned descendants
// reparent to it instead of init. Best-effort, since on a kernel without
// subreapers the failure mode is orphaned threads reparenting to init,
// which monitoring tolerates.
func setSubreaper() {
	syscall.RawSyscall(syscall.SYS_PRCTL, prSetChildSubreaper, 1, 0)
}

// ServerConn is the server-side handle for one client connection. Handlers
// run syscalls directly in this process; s carries the connection socket
// and per-connection state.
type ServerConn struct {
	fd    int
	file  *os.File
	arena []memChunk
	// exitAfterReply makes serveConn return after the next reply, which
	// exits the server (op 0x03 exit).
	exitAfterReply bool
}

// memChunk is one mapped arena chunk. Base is the address the chunk starts
// at; the parent-side allocator refers to memory by these addresses.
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

// ConnFD returns the near number of this connection's socket in this
// process: the activity fd the epoll package registers on root epollers so
// a blocking epoll-wait wakes when new ops arrive.
func (s *ServerConn) ConnFD() int { return s.fd }

// AddArenaChunk records a server-side mapping in this connection's arena,
// so mem-read/mem-write reach it; the mmach mmap handler registers every
// anonymous mapping it makes.
func (s *ServerConn) AddArenaChunk(base uintptr, data []byte) {
	s.arena = append(s.arena, memChunk{base: base, data: data})
}

// DropArenaChunksBefore removes arena chunks at or above base: the munmap
// handler forgets unmapped ranges so stale mem ops fail with EFAULT
// instead of scribbling on dead memory.
func (s *ServerConn) DropArenaChunk(addr, length uintptr) {
	kept := s.arena[:0]
	for _, chunk := range s.arena {
		end := chunk.base + uintptr(len(chunk.data))
		if addr >= chunk.base && end <= addr+length {
			continue
		}
		kept = append(kept, chunk)
	}
	s.arena = kept
}

// runServer serves the main connection until the client disconnects.
func runServer() int {
	conn := os.NewFile(serverCommandFD, "rsyscall-command")
	if conn == nil {
		return 1
	}
	defer conn.Close()
	if err := SetCloexec(serverCommandFD); err != nil {
		return 1
	}
	serveConn(&ServerConn{fd: serverCommandFD, file: conn})
	return 0
}

// serveConn serves requests on one connection until the client disconnects
// or a protocol error occurs. Each connection runs in its own goroutine.
func serveConn(s *ServerConn) {
	for {
		op, payload, fdArgs, err := readRequest(s)
		if err != nil {
			return
		}
		handler, ok := lookupOp(op)
		if !ok {
			// The near fds were never handed to a handler, so they must
			// not leak into the server's fd table.
			CloseFds(fdArgs)
			msg := []byte(fmt.Sprintf("unregistered op %#02x", op))
			if sendReply(s, int32(syscall.EINVAL), msg, nil) != nil {
				return
			}
			continue
		}
		body, retFds, errno := handler(s, payload, fdArgs)
		if sendErr := sendReply(s, errno, body, retFds); sendErr != nil {
			// The reply was lost, so the fds it carried are unreferenced.
			CloseFds(retFds)
			return
		}
		if s.exitAfterReply {
			return
		}
	}
}

// Errnum reduces an error to a wire errno: known errnos pass through,
// anything else becomes 255 and the handler should send the error text as
// the reply body so it survives the wire.
func Errnum(err error) int32 {
	if errno, ok := err.(syscall.Errno); ok {
		return int32(errno)
	}
	return 255
}

// handlePing serves a ping: an empty success reply proves the connection is alive.
func handlePing(s *ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	return nil, nil, 0
}

// handleMemArena maps a fresh arena chunk and returns its base address.
func handleMemArena(s *ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	data, err := syscall.Mmap(-1, 0, ArenaChunkSize, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANONYMOUS)
	if err != nil {
		return nil, nil, Errnum(err)
	}
	base := uintptr(unsafe.Pointer(&data[0]))
	s.arena = append(s.arena, memChunk{base: base, data: data})
	return binary.LittleEndian.AppendUint64(nil, uint64(base)), nil, 0
}

// handleMemRead returns the memory at [addr, addr+len) from the arena. The
// client chunks reads at MaxBody, so larger requests are invalid.
func handleMemRead(s *ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) != 12 {
		return nil, nil, int32(syscall.EINVAL)
	}
	addr := uintptr(binary.LittleEndian.Uint64(payload[0:8]))
	length := binary.LittleEndian.Uint32(payload[8:12])
	if length > MaxBody {
		return nil, nil, int32(syscall.EINVAL)
	}
	data, ok := findMemChunk(s.arena, uintptr(addr), int(length))
	if !ok {
		return nil, nil, int32(syscall.EFAULT)
	}
	return data, nil, 0
}

// handleMemWrite writes the payload bytes at addr in the arena.
func handleMemWrite(s *ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) < 8 {
		return nil, nil, int32(syscall.EINVAL)
	}
	addr := uintptr(binary.LittleEndian.Uint64(payload[0:8]))
	data := payload[8:]
	mem, ok := findMemChunk(s.arena, addr, len(data))
	if !ok {
		return nil, nil, int32(syscall.EFAULT)
	}
	copy(mem, data)
	return nil, nil, 0
}

// handleMemsockRead reads exactly count bytes from the near fd into arena
// memory at addr: the remote half of the socket memory transport, its
// MSG_WAITALL. Payload: [near u32][addr u64][count u32].
func handleMemsockRead(s *ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 0 || len(payload) != 16 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := int(binary.LittleEndian.Uint32(payload[0:4]))
	addr := uintptr(binary.LittleEndian.Uint64(payload[4:12]))
	count := int(binary.LittleEndian.Uint32(payload[12:16]))
	mem, ok := findMemChunk(s.arena, addr, count)
	if !ok {
		return nil, nil, int32(syscall.EFAULT)
	}
	total := 0
	for total < count {
		n, err := syscall.Read(near, mem[total:])
		if n > 0 {
			total += n
		}
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return nil, nil, Errnum(err)
		}
		if n == 0 {
			return nil, nil, int32(syscall.EIO) // peer closed mid-transfer
		}
	}
	return binary.LittleEndian.AppendUint32(nil, uint32(total)), nil, 0
}

// handleMemsockSend writes exactly count bytes of arena memory at addr to
// the near fd: the remote half of the socket memory transport. Payload:
// [near u32][addr u64][count u32].
func handleMemsockSend(s *ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 0 || len(payload) != 16 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := int(binary.LittleEndian.Uint32(payload[0:4]))
	addr := uintptr(binary.LittleEndian.Uint64(payload[4:12]))
	count := int(binary.LittleEndian.Uint32(payload[12:16]))
	mem, ok := findMemChunk(s.arena, addr, count)
	if !ok {
		return nil, nil, int32(syscall.EFAULT)
	}
	total := 0
	for total < count {
		n, err := syscall.Write(near, mem[total:])
		if n > 0 {
			total += n
		}
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return nil, nil, Errnum(err)
		}
		if n == 0 {
			return nil, nil, int32(syscall.EIO)
		}
	}
	return binary.LittleEndian.AppendUint32(nil, uint32(total)), nil, 0
}

// handleFdDup dups a near fd and sends a copy to the parent, returning the
// dup's near number.
func handleFdDup(s *ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) != 4 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := int(binary.LittleEndian.Uint32(payload[0:4]))
	dup, errno := DupFD(near, 10)
	if errno != 0 {
		return nil, nil, int32(errno)
	}
	return binary.LittleEndian.AppendUint32(nil, uint32(dup)), []int{dup}, 0
}

// handleFdClose closes a near fd in the server.
func handleFdClose(s *ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) != 4 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := int(binary.LittleEndian.Uint32(payload[0:4]))
	if err := syscall.Close(near); err != nil {
		return nil, nil, Errnum(err)
	}
	return nil, nil, 0
}

// handleFdInstall registers the request's fdArgs as near fds and returns their
// near numbers in position order. The readRequest layer has already dup'd
// them to fresh numbers >= 10, so installation is just naming them.
func handleFdInstall(s *ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	var body []byte
	for _, fd := range fdArgs {
		body = binary.LittleEndian.AppendUint32(body, uint32(fd))
	}
	return body, nil, 0
}

// handleAttachMonitor turns the transmitted socketpair end into an additional
// served connection, on which the monitor traffic flows independently of
// the main connection.
func handleAttachMonitor(s *ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 1 {
		return nil, nil, int32(syscall.EINVAL)
	}
	conn := os.NewFile(uintptr(fdArgs[0]), "rsyscall-monitor")
	go serveConn(&ServerConn{fd: fdArgs[0], file: conn})
	return nil, nil, 0
}

// handleExec execs a program in this server, installing the transmitted
// fds at 3, 4, 5, ... The payload is argc u16 LE followed by the argv
// entries and then the caller's extra environment entries, each
// NUL-terminated; Env is layered over this server's environment minus the
// server marker. On success the process is replaced and the connection
// closes under the client; on failure the thread stays usable and the
// errno is returned.
func handleExec(s *ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) < 2 {
		CloseFds(fdArgs)
		return []byte("empty exec payload"), nil, 255
	}
	argc := int(binary.LittleEndian.Uint16(payload[0:2]))
	rest := payload[2:]
	argv := make([]string, 0, argc)
	for i := 0; i < argc; i++ {
		arg, rem, errno := nextNulString(rest)
		if errno != 0 {
			CloseFds(fdArgs)
			return nil, nil, errno
		}
		argv = append(argv, arg)
		rest = rem
	}
	var extraEnv []string
	for len(rest) > 0 {
		kv, rem, errno := nextNulString(rest)
		if errno != 0 {
			CloseFds(fdArgs)
			return nil, nil, errno
		}
		extraEnv = append(extraEnv, kv)
		rest = rem
	}
	if len(argv) == 0 || argv[0] == "" {
		CloseFds(fdArgs)
		return []byte("empty exec path"), nil, 255
	}
	if len(fdArgs) > 0 {
		if errno := installExecFds(s, fdArgs); errno != 0 {
			return nil, nil, errno
		}
	}
	env := envLayered(envWithout(serverEnvVar), extraEnv)
	err := syscall.Exec(argv[0], argv, env)
	// syscall.Exec only returns on failure.
	return []byte(err.Error()), nil, Errnum(err)
}

// execFdSlot records one exec fd target: aside holds the fd the server had
// there before the install (relocated out of the way), or -1 when the slot
// was free. flags are the relocated fd's F_GETFD flags, restored with it.
type execFdSlot struct {
	target int
	aside  int
	flags  int
}

// installExecFds installs the transmitted fds at 3, 4, 5, ... in order,
// clearing the command socket out of the way first. The server's runtime
// keeps bookkeeping fds in the low range (netpoll pipes, cgroup files),
// which must neither fail the exec nor be lost: each occupant of a target
// moves to a dup above the whole target range, and if the exec fails,
// undoExecFds puts every relocation back so the server keeps running as
// before the attempt. The command socket stays at its new number after a
// failed exec; its ServerConn already points there. On any failure every
// transmitted fd is closed and the errno is returned.
func installExecFds(s *ServerConn, fdArgs []int) int32 {
	// Targets run 3..3+252 and near fds live at >= 10, so relocating the
	// socket above both keeps it out of every target's way.
	dupfd, errno := DupFD(s.fd, 512)
	if errno != 0 {
		CloseFds(fdArgs)
		return int32(errno)
	}
	s.file.Close()
	s.file = os.NewFile(uintptr(dupfd), "rsyscall-command")
	s.fd = dupfd

	var slots []execFdSlot
	for i, near := range fdArgs {
		target := 3 + i
		slot := execFdSlot{target: target, aside: -1}
		if r1, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(target), syscall.F_GETFD, 0); errno == 0 {
			// A runtime fd occupies the target; move it aside so the
			// program's fd can take the number.
			aside, derrno := DupFD(int(r1), 512)
			if derrno != 0 {
				undoExecFds(slots)
				CloseFds(fdArgs[i:])
				return int32(derrno)
			}
			slot.aside = aside
			slot.flags = int(r1)
			syscall.Close(target)
		} else if errno != syscall.EBADF {
			undoExecFds(slots)
			CloseFds(fdArgs[i:])
			return int32(errno)
		}
		if err := syscall.Dup3(near, target, 0); err != nil {
			// The failed target's slot is free again, so its recorded
			// state undoes to the same place; the near fd is unconsumed.
			undoExecFds(append(slots, slot))
			CloseFds(fdArgs[i:])
			return Errnum(err)
		}
		slots = append(slots, slot)
		syscall.Close(near)
	}
	return 0
}

// undoExecFds rolls installExecFds back: the program's fds leave their
// targets and relocated fds return to them with their original fd flags,
// so the server's fd table matches the state before the attempt.
func undoExecFds(slots []execFdSlot) {
	for i := len(slots) - 1; i >= 0; i-- {
		slot := slots[i]
		syscall.Close(slot.target)
		if slot.aside >= 0 {
			syscall.Dup3(slot.aside, slot.target, slot.flags)
			syscall.Close(slot.aside)
		}
	}
}

// nextNulString parses one NUL-terminated string from the head of buf and
// returns it with the remainder.
func nextNulString(buf []byte) (string, []byte, int32) {
	for i, b := range buf {
		if b == 0 {
			return string(buf[:i]), buf[i+1:], 0
		}
	}
	return "", nil, int32(syscall.EINVAL)
}

// envWithout returns the environment without the named variable, so an
// exec'd program does not itself run as a syscall server.
func envWithout(name string) []string {
	env := make([]string, 0, len(os.Environ()))
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, name+"=") {
			continue
		}
		env = append(env, kv)
	}
	return env
}

// envLayered layers extra over base, later entries winning: an extra entry
// replaces any base or earlier extra entry with the same name, and the
// result carries no duplicate names — so first-match environments (glibc
// getenv, Go's copyenv) and last-match ones (shell imports) both see the
// layered value.
func envLayered(base, extra []string) []string {
	if len(extra) == 0 {
		return base
	}
	last := make(map[string]int, len(extra))
	for i, kv := range extra {
		last[envKey(kv)] = i
	}
	out := make([]string, 0, len(base)+len(extra))
	for _, kv := range base {
		if _, overridden := last[envKey(kv)]; !overridden {
			out = append(out, kv)
		}
	}
	for i, kv := range extra {
		if last[envKey(kv)] == i {
			out = append(out, kv)
		}
	}
	return out
}

// envKey returns the variable name of an environ entry.
func envKey(kv string) string {
	if i := strings.IndexByte(kv, '='); i >= 0 {
		return kv[:i]
	}
	return kv
}

func handleMkdir(s *ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if err := syscall.Mkdir(string(payload), 0o777); err != nil {
		return nil, nil, Errnum(err)
	}
	return nil, nil, 0
}

func handleChdir(s *ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if err := syscall.Chdir(string(payload)); err != nil {
		return nil, nil, Errnum(err)
	}
	return nil, nil, 0
}

func handleMkdtemp(s *ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	path, err := os.MkdirTemp("", "")
	if err != nil {
		return nil, nil, Errnum(err)
	}
	return []byte(path), nil, 0
}

// ServeFd serves the syscall protocol on one connection until the
// connection ends: the same loop a command socket gets. Packages that
// bootstrap a transport other than the command socketpair — stdio under
// ssh, a persistent supervisor's accepted socket — call this after the
// handover. fd and file refer to the same descriptor.
func ServeFd(fd int, file *os.File) {
	serveConn(&ServerConn{fd: fd, file: file})
}
