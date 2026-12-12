package loader

import (
	"encoding/binary"
	"syscall"
	"time"
	"unsafe"

	"integration/rsyscall"
)

// handleLookup serves op 0x88: validate the name against the function
// table. Reply: empty (the name is validated by succeeding).
func handleLookup(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 0 || len(payload) < 1 || len(payload) != 1+int(payload[0]) {
		rsyscall.CloseFds(fdArgs)
		return nil, nil, int32(syscall.EINVAL)
	}
	name := string(payload[1:])
	for _, k := range knownFunctions {
		if k == name {
			return nil, nil, 0
		}
	}
	return nil, nil, int32(syscall.EINVAL)
}

// handleFutexWait serves op 0x89: block this context on the futex word at
// addr, with the expected value and timeout. Payload:
// [addr u64][expected u32][timeout-ns u64]; a zero timeout waits forever.
func handleFutexWait(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 0 || len(payload) != 20 {
		rsyscall.CloseFds(fdArgs)
		return nil, nil, int32(syscall.EINVAL)
	}
	addr := uintptr(binary.LittleEndian.Uint64(payload[0:8]))
	expected := binary.LittleEndian.Uint32(payload[8:12])
	timeout := time.Duration(binary.LittleEndian.Uint64(payload[12:20]))
	var tsp unsafe.Pointer
	var ts [2]int64
	if timeout > 0 {
		ts[0] = int64(timeout / time.Second)
		ts[1] = int64(timeout % time.Second)
		tsp = unsafe.Pointer(&ts[0])
	}
	_, _, errno := syscall.Syscall6(syscall.SYS_FUTEX, addr,
		uintptr(futexWaitPrivate), uintptr(expected), uintptr(tsp), 0, 0)
	if errno != 0 && errno != syscall.EAGAIN && errno != syscall.EINTR && errno != syscall.ETIMEDOUT {
		return nil, nil, int32(errno)
	}
	return nil, nil, 0
}

// init registers this package's ops; the re-exec'd test binary runs every
// package init before serving, so servers always know them.
func init() {
	rsyscall.RegisterOp(opLookup, "loader-lookup", handleLookup)
	rsyscall.RegisterOp(opFutexWait, "futex-wait", handleFutexWait)
}
