package siglib

import (
	"encoding/binary"
	"syscall"
	"unsafe"

	"integration/rsyscall"
)

// ClockGettime reads the clock clock in t's context and returns its
// current time: ClockRealtime for the wall clock (jumps with
// settimeofday), ClockMonotonic for the uptime clock that never goes
// backwards. It ports rsyscall's time ClockGettime.
func ClockGettime(t *rsyscall.Thread, clock Clock) (Timespec, error) {
	if localThread(t) {
		var ts Timespec
		if errno := clockGettime(uint32(clock), &ts); errno != 0 {
			return Timespec{}, errno
		}
		return ts, nil
	}
	payload := binary.LittleEndian.AppendUint32(nil, uint32(clock))
	body, _, err := t.Call(opClockGettime, payload, nil)
	if err != nil {
		return Timespec{}, err
	}
	var ts Timespec
	if err := ts.Unmarshal(body); err != nil {
		return Timespec{}, err
	}
	return ts, nil
}

// clockGettime is the shared client and server path for ClockGettime.
func clockGettime(clock uint32, ts *Timespec) syscall.Errno {
	var kts [2]int64
	_, _, errno := syscall.RawSyscall6(syscall.SYS_CLOCK_GETTIME, uintptr(clock), uintptr(unsafe.Pointer(&kts[0])), 0, 0, 0, 0)
	if errno != 0 {
		return errno
	}
	ts.Sec, ts.Nsec = kts[0], kts[1]
	return 0
}

// handleClockGettime serves the clock-gettime op: payload is the clock id;
// the reply is the timespec.
func handleClockGettime(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) != 4 {
		return nil, nil, int32(syscall.EINVAL)
	}
	var ts Timespec
	if errno := clockGettime(binary.LittleEndian.Uint32(payload), &ts); errno != 0 {
		return nil, nil, int32(errno)
	}
	return ts.Marshal(), nil, 0
}
