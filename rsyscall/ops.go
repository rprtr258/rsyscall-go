package rsyscall

import (
	"fmt"
	"sync"
)

// OpHandler serves one request inside the syscall server. It runs in the
// server process, does its syscalls directly there, and returns the reply
// body (the error side-channel message when errno != 0, otherwise the op's
// reply data), the fds to send back via SCM_RIGHTS, and an errno. The
// fdArgs are the near fds (numbers >= 10) created for the request's
// transmitted fds; the handler owns them and must consume or close them.
type OpHandler func(s *ServerConn, payload []byte, fdArgs []int) (reply []byte, retFds []int, errno int32)

type registeredOp struct {
	name string
	h    OpHandler
}

var (
	opRegistryMu sync.Mutex
	opRegistry   = map[byte]registeredOp{}
)

// RegisterOp registers a handler for op. Each package registers its ops in
// its init; registering the same op number twice panics, so op numbers must
// match the registry exactly.
func RegisterOp(op byte, name string, h OpHandler) {
	opRegistryMu.Lock()
	defer opRegistryMu.Unlock()
	if h == nil {
		panic(fmt.Sprintf("rsyscall: op %#02x (%s) registered with nil handler", op, name))
	}
	if existing, dup := opRegistry[op]; dup {
		panic(fmt.Sprintf("rsyscall: op %#02x registered twice: %s and %s", op, existing.name, name))
	}
	opRegistry[op] = registeredOp{name: name, h: h}
}

// lookupOp returns the handler registered for op.
func lookupOp(op byte) (OpHandler, bool) {
	opRegistryMu.Lock()
	defer opRegistryMu.Unlock()
	reg, ok := opRegistry[op]
	return reg.h, ok
}

// opName returns the registered name of op, for error messages.
func opName(op byte) string {
	opRegistryMu.Lock()
	defer opRegistryMu.Unlock()
	if reg, ok := opRegistry[op]; ok {
		return reg.name
	}
	return "unregistered"
}

// Op numbers owned by core, "Op number registry". spawn,
// waitpid, and exit are reserved here and registered by the thread
// lifecycle step; exec and fd-install are core-owned numbers that extend
// the registry table.
const (
	OpPing          byte = 0x00
	OpSpawn         byte = 0x01 // reserved, registered in the lifecycle step
	OpWaitpid       byte = 0x02 // reserved, registered in the lifecycle step
	OpExit          byte = 0x03 // reserved, registered in the lifecycle step
	OpMemArena      byte = 0x04
	OpMemRead       byte = 0x05
	OpMemWrite      byte = 0x06
	OpFdDup         byte = 0x07
	OpFdClose       byte = 0x08
	OpAttachMonitor byte = 0x09
	OpExec          byte = 0x0A // core-owned, unlisted in the registry table
	OpFdInstall     byte = 0x0B // core-owned, unlisted in the registry table
)

// mkdir/chdir/mkdtemp are re-expressed here and permanently core-owned at
// 0x0C-0x0E (core range); see the package comment.
const (
	OpMkdir   byte = 0x0C
	OpChdir   byte = 0x0D
	OpMkdtemp byte = 0x0E
)

// Socket memory transport (ram package, range 0x98-0x9F): the server moves
// bytes between a near fd and its arena, so a parent-side socketpair end
// becomes a memory transport into the thread's address space.
const (
	OpMemsockRead byte = 0x98 // read from fd into arena memory
	OpMemsockSend byte = 0x99 // write arena memory to fd
)
