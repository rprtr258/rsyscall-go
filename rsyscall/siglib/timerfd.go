package siglib

import (
	"encoding/binary"
	"syscall"
	"unsafe"

	"integration/rsyscall"
)

// Clock identifies a kernel clock, per clock_gettime(2).
type Clock uint32

// Clocks supported by ClockGettime and TimerfdCreate.
const (
	ClockRealtime  Clock = 0 // wall clock, settable, jumps with settimeofday
	ClockMonotonic Clock = 1 // uptime clock, never goes backwards
)

// Flags of timerfd_settime, per timerfd_create(2).
const (
	TfdTimerAbstime = 0o1       // Value is an absolute clock reading, not a delay
	TfdNonblock     = 0o4000    // O_NONBLOCK on the descriptor
	TfdCloexec      = 0o2000000 // close-on-exec on the descriptor
)

// Timespec is a time value: seconds plus nanoseconds, the kernel's
// timespec and the wire form of clock_gettime results and itimerspec
// fields.
type Timespec struct {
	Sec  int64
	Nsec int64
}

// Itimerspec is the setting of a timerfd: Interval is the reload period
// (zero for one-shot timers) and Value the time until the next expiry.
type Itimerspec struct {
	Interval Timespec
	Value    Timespec
}

// Size returns the wire size of a Timespec: the kernel's 16-byte timespec.
func (ts Timespec) Size() int { return 16 }

// Marshal serializes the timespec little-endian, seconds first, matching
// the kernel timespec layout.
func (ts Timespec) Marshal() []byte {
	buf := make([]byte, 16)
	binary.LittleEndian.PutUint64(buf[0:8], uint64(ts.Sec))
	binary.LittleEndian.PutUint64(buf[8:16], uint64(ts.Nsec))
	return buf
}

// Unmarshal parses a marshaled Timespec.
func (ts *Timespec) Unmarshal(b []byte) error {
	if len(b) < 16 {
		return syscall.EINVAL
	}
	ts.Sec = int64(binary.LittleEndian.Uint64(b[0:8]))
	ts.Nsec = int64(binary.LittleEndian.Uint64(b[8:16]))
	return nil
}

// Size returns the wire size of an Itimerspec: two 16-byte timespecs.
func (its Itimerspec) Size() int { return 32 }

// Marshal serializes the itimerspec little-endian, interval first.
func (its Itimerspec) Marshal() []byte {
	return append(its.Interval.Marshal(), its.Value.Marshal()...)
}

// Unmarshal parses a marshaled Itimerspec, interval first.
func (its *Itimerspec) Unmarshal(b []byte) error {
	if len(b) < 32 {
		return syscall.EINVAL
	}
	if err := its.Interval.Unmarshal(b[0:16]); err != nil {
		return err
	}
	return its.Value.Unmarshal(b[16:32])
}

// TimerfdCreate creates a timerfd in t's context: a descriptor that turns
// readable each time the clock it was created with passes the expirations
// armed with (*TimerFD).Settime, each readable event carrying the number
// of expirations as an unsigned 64-bit count. It ports rsyscall's
// sys.timerfd TimerfdCreate.
func TimerfdCreate(t *rsyscall.Thread, clock Clock, flags uint32) (*TimerFD, error) {
	if localThread(t) {
		fd, _, errno := syscall.RawSyscall(syscall.SYS_TIMERFD_CREATE, uintptr(clock), uintptr(flags), 0)
		if errno != 0 {
			return nil, errno
		}
		return &TimerFD{t: t, near: int(fd), fd: t.InheritFD(int(fd))}, nil
	}
	payload := binary.LittleEndian.AppendUint32(nil, uint32(clock))
	payload = binary.LittleEndian.AppendUint32(payload, flags)
	body, retFds, err := t.Call(opTimerfdCreate, payload, nil)
	if err != nil {
		return nil, err
	}
	fd, err := createdFD(t, body, retFds)
	if err != nil {
		return nil, err
	}
	return &TimerFD{t: t, near: int(binary.LittleEndian.Uint32(body[0:4])), fd: fd}, nil
}

// TimerFD is a timerfd descriptor in its owning task. Settime arms the
// timer where the descriptor lives, and FD yields the core handle for
// Dup, MoveTo, Close, and exec use. The wrapper ports rsyscall's
// sys.timerfd TimerFD handle; Settime must address the descriptor inside
// its owning task, which the core handle does not expose, so the wrapper
// records the near number at creation.
type TimerFD struct {
	t    *rsyscall.Thread         // owning task
	near int                      // descriptor number in the owning task
	fd   *rsyscall.FileDescriptor // core handle on the same descriptor
}

// FD returns the core handle on the timerfd, for Dup, MoveTo, Close, and
// for passing the descriptor to a program with Command.Fds.
func (tf *TimerFD) FD() *rsyscall.FileDescriptor { return tf.fd }

// Settime arms the timer: with flags TfdTimerAbstime, Value is an absolute
// reading of the timerfd's clock; otherwise it is a delay from now.
// Interval reloads the timer after each expiry. The previous setting is
// returned. It ports rsyscall's TimerFD.Settime, which the registry lists
// as the timerfd-settime op.
func (tf *TimerFD) Settime(flags uint32, newValue Itimerspec) (Itimerspec, error) {
	if localThread(tf.t) {
		var old Itimerspec
		if errno := timerfdSettime(tf.near, flags, newValue, &old); errno != 0 {
			return Itimerspec{}, errno
		}
		return old, nil
	}
	payload := binary.LittleEndian.AppendUint32(nil, uint32(tf.near))
	payload = binary.LittleEndian.AppendUint32(payload, flags)
	payload = append(payload, newValue.Marshal()...)
	body, _, err := tf.t.Call(opTimerfdSettime, payload, nil)
	if err != nil {
		return Itimerspec{}, err
	}
	var old Itimerspec
	if err := old.Unmarshal(body); err != nil {
		return Itimerspec{}, err
	}
	return old, nil
}

// Close closes the timerfd in its owning task and releases the handle.
func (tf *TimerFD) Close() error {
	tf.near = -1
	return tf.fd.Close()
}

// timerfdSettime is the shared client and server path for Settime: the
// itimerspecs go over as four little-endian int64s, interval then value.
func timerfdSettime(fd int, flags uint32, newValue Itimerspec, old *Itimerspec) syscall.Errno {
	var newbuf [4]int64
	newbuf[0], newbuf[1] = newValue.Interval.Sec, newValue.Interval.Nsec
	newbuf[2], newbuf[3] = newValue.Value.Sec, newValue.Value.Nsec
	var oldbuf [4]int64
	_, _, errno := syscall.RawSyscall6(syscall.SYS_TIMERFD_SETTIME, uintptr(fd), uintptr(flags), uintptr(unsafe.Pointer(&newbuf[0])), uintptr(unsafe.Pointer(&oldbuf[0])), 0, 0)
	if errno != 0 {
		return errno
	}
	if old != nil {
		*old = Itimerspec{
			Interval: Timespec{Sec: oldbuf[0], Nsec: oldbuf[1]},
			Value:    Timespec{Sec: oldbuf[2], Nsec: oldbuf[3]},
		}
	}
	return 0
}

// handleTimerfdCreate serves the timerfd-create op: payload is the clock
// id and the flags; the reply is the near number and the SCM copy of the
// new descriptor.
func handleTimerfdCreate(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) != 8 {
		return nil, nil, int32(syscall.EINVAL)
	}
	fd, _, errno := syscall.RawSyscall(syscall.SYS_TIMERFD_CREATE, uintptr(binary.LittleEndian.Uint32(payload[0:4])), uintptr(binary.LittleEndian.Uint32(payload[4:8])), 0)
	if errno != 0 {
		return nil, nil, int32(errno)
	}
	return binary.LittleEndian.AppendUint32(nil, uint32(fd)), []int{int(fd)}, 0
}

// handleTimerfdSettime serves the timerfd-settime op: payload is the near
// number of the timerfd in this server, the flags, and the new setting;
// the reply is the old setting.
func handleTimerfdSettime(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) != 40 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := int(binary.LittleEndian.Uint32(payload[0:4]))
	flags := binary.LittleEndian.Uint32(payload[4:8])
	var newValue Itimerspec
	if err := newValue.Unmarshal(payload[8:40]); err != nil {
		return nil, nil, int32(syscall.EINVAL)
	}
	var old Itimerspec
	if errno := timerfdSettime(near, flags, newValue, &old); errno != 0 {
		return nil, nil, int32(errno)
	}
	return old.Marshal(), nil, 0
}
