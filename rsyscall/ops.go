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
	opPing          byte = 0x00
	opSpawn         byte = 0x01 // reserved, registered in the lifecycle step
	opWaitpid       byte = 0x02 // reserved, registered in the lifecycle step
	opExit          byte = 0x03 // reserved, registered in the lifecycle step
	opMemArena      byte = 0x04
	opMemRead       byte = 0x05
	opMemWrite      byte = 0x06
	opFdDup         byte = 0x07
	opFdClose       byte = 0x08
	opAttachMonitor byte = 0x09
	opExec          byte = 0x0A // core-owned, unlisted in the registry table
	opFdInstall     byte = 0x0B // core-owned, unlisted in the registry table
)

// Ops re-expressed here whose numbers live in a domain package's range;
// core owns them as placeholders until that package lands.
const (
	opMkdir       byte = 0x0C // core-owned, unlisted in the registry table
	opChdir       byte = 0x0D // core-owned, unlisted in the registry table
	opMkdtemp     byte = 0x0E // core-owned, unlisted in the registry table
	opSocket      byte = 0x28 // socket range
	opBind        byte = 0x2A // socket range
	opListen      byte = 0x2B // socket range
	opGetSockname byte = 0x2E // socket range
)
