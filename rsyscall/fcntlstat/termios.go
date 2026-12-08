package fcntlstat

import (
	"encoding/binary"
	"fmt"
	"syscall"
	"unsafe"

	"integration/rsyscall"
	"integration/rsyscall/structs"
)

// Termios is the terminal state of tcgetattr/tcsetattr, mirroring the
// kernel's struct termios: four flag words, the line discipline, the 32
// control characters, and the input and output speeds.
type Termios struct {
	Iflag  Tcflag
	Oflag  Tcflag
	Cflag  Tcflag
	Lflag  Tcflag
	Line   uint8
	Cc     [NCCS]uint8
	Ispeed uint32
	Ospeed uint32
}

// NCCS is the size of the control-character array (kernel NCCS).
const NCCS = 32

// Tcflag is one termios flag word (an c_iflag/c_oflag/c_cflag/c_lflag
// value).
type Tcflag uint32

// TermiosAction is how tcsetattr applies the new state: immediately, once
// pending output drains, or once pending output drains and pending input
// is discarded.
type TermiosAction uint32

const (
	TCSANOW   TermiosAction = 0
	TCSADRAIN TermiosAction = 1
	TCSAFLUSH TermiosAction = 2
)

// termios flag constants (linux/termios.h values), the subset the getters
// and setters need to be exercised with.
const (
	// c_iflag: map CR to NL on input.
	ICRNL Tcflag = syscall.ICRNL
	// c_oflag: post-process output.
	OPOST Tcflag = syscall.OPOST
	// c_cflag: 8-bit characters, enable receiver, ignore modem control lines.
	CS8    Tcflag = syscall.CS8
	CREAD  Tcflag = syscall.CREAD
	CLOCAL Tcflag = syscall.CLOCAL
	// c_lflag: signals, canonical mode, echo.
	ISIG   Tcflag = syscall.ISIG
	ICANON Tcflag = syscall.ICANON
	ECHO   Tcflag = syscall.ECHO
	ECHONL Tcflag = syscall.ECHONL
)

// Control-character indices into Termios.Cc (linux values).
const (
	VTIME = 5
	VMIN  = 6
)

// termiosWireSize is the wire size of Termios: four flag words, the line
// byte, the control characters, and the two speeds. No padding: the wire
// format is this package's own.
const termiosWireSize = 4*4 + 1 + NCCS + 4 + 4

// Size returns the wire size of the termios state.
func (t Termios) Size() int { return termiosWireSize }

// Marshal serializes the state to the wire format, little-endian.
func (t Termios) Marshal() []byte {
	b := make([]byte, t.Size())
	binary.LittleEndian.PutUint32(b[0:4], uint32(t.Iflag))
	binary.LittleEndian.PutUint32(b[4:8], uint32(t.Oflag))
	binary.LittleEndian.PutUint32(b[8:12], uint32(t.Cflag))
	binary.LittleEndian.PutUint32(b[12:16], uint32(t.Lflag))
	b[16] = t.Line
	copy(b[17:17+NCCS], t.Cc[:])
	binary.LittleEndian.PutUint32(b[17+NCCS:17+NCCS+4], t.Ispeed)
	binary.LittleEndian.PutUint32(b[17+NCCS+4:], t.Ospeed)
	return b
}

// Unmarshal parses b as a serialized Termios, rejecting short input.
func (t *Termios) Unmarshal(b []byte) error {
	if len(b) < t.Size() {
		return fmt.Errorf("fcntlstat: Termios needs %d bytes, got %d", t.Size(), len(b))
	}
	t.Iflag = Tcflag(binary.LittleEndian.Uint32(b[0:4]))
	t.Oflag = Tcflag(binary.LittleEndian.Uint32(b[4:8]))
	t.Cflag = Tcflag(binary.LittleEndian.Uint32(b[8:12]))
	t.Lflag = Tcflag(binary.LittleEndian.Uint32(b[12:16]))
	t.Line = b[16]
	copy(t.Cc[:], b[17:17+NCCS])
	t.Ispeed = binary.LittleEndian.Uint32(b[17+NCCS : 17+NCCS+4])
	t.Ospeed = binary.LittleEndian.Uint32(b[17+NCCS+4:])
	return nil
}

var _ structs.Serializable = (*Termios)(nil)

// Tcgetattr returns the terminal state of fd. Non-terminal fds fail with
// ENOTTY, on local and remote threads alike.
func Tcgetattr(fd *rsyscall.FileDescriptor) (Termios, error) {
	task, near, err := fdTask(fd)
	if err != nil {
		return Termios{}, err
	}
	if task == nil {
		st, errno := ioctlGetTermios(near)
		if errno != 0 {
			return Termios{}, errno
		}
		return termiosOf(st), nil
	}
	body, _, err := task.Call(OpTcgetattr, u32le(uint32(near)), nil)
	if err != nil {
		return Termios{}, err
	}
	var t Termios
	if err := t.Unmarshal(body); err != nil {
		return Termios{}, fmt.Errorf("fcntlstat: tcgetattr reply: %w", err)
	}
	return t, nil
}

// Tcsetattr sets the terminal state of fd; action selects when the change
// takes effect (TCSANOW/TCSADRAIN/TCSAFLUSH).
func Tcsetattr(fd *rsyscall.FileDescriptor, action TermiosAction, t Termios) error {
	task, near, err := fdTask(fd)
	if err != nil {
		return err
	}
	if action > TCSAFLUSH {
		return syscall.EINVAL
	}
	if task == nil {
		if errno := ioctlSetTermios(near, syscall.TCSETS+int(action), t.toSyscall()); errno != 0 {
			return errno
		}
		return nil
	}
	payload := make([]byte, 0, 8+termiosWireSize)
	payload = binary.LittleEndian.AppendUint32(payload, uint32(near))
	payload = binary.LittleEndian.AppendUint32(payload, uint32(action))
	payload = append(payload, t.Marshal()...)
	_, _, err = task.Call(OpTcsetattr, payload, nil)
	return err
}

// handleTcgetattr serves op 0x25: TCGETS on the near fd.
func handleTcgetattr(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	closeStrayFds(fdArgs)
	if len(payload) != 4 {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := int(binary.LittleEndian.Uint32(payload[0:4]))
	st, errno := ioctlGetTermios(near)
	if errno != 0 {
		return nil, nil, int32(errno)
	}
	return termiosOf(st).Marshal(), nil, 0
}

// handleTcsetattr serves op 0x26: TCSETS(+action) on the near fd.
func handleTcsetattr(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	closeStrayFds(fdArgs)
	if len(payload) != 8+termiosWireSize {
		return nil, nil, int32(syscall.EINVAL)
	}
	near := int(binary.LittleEndian.Uint32(payload[0:4]))
	action := binary.LittleEndian.Uint32(payload[4:8])
	if action > uint32(TCSAFLUSH) {
		return nil, nil, int32(syscall.EINVAL)
	}
	var t Termios
	if err := t.Unmarshal(payload[8:]); err != nil {
		return nil, nil, int32(syscall.EINVAL)
	}
	if errno := ioctlSetTermios(near, syscall.TCSETS+int(action), t.toSyscall()); errno != 0 {
		return nil, nil, int32(errno)
	}
	return nil, nil, 0
}

// ioctlGetTermios runs TCGETS on fd; the syscall package lacks a
// Tcgetter, so this goes through SYS_IOCTL.
func ioctlGetTermios(fd int) (syscall.Termios, syscall.Errno) {
	var st syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.TCGETS, uintptr(unsafe.Pointer(&st)))
	return st, errno
}

// ioctlSetTermios runs a TCSETS-family ioctl (TCSETS + action).
func ioctlSetTermios(fd int, cmd int, st syscall.Termios) syscall.Errno {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(cmd), uintptr(unsafe.Pointer(&st)))
	return errno
}

// termiosOf converts the ioctl target type to the serializable type.
func termiosOf(st syscall.Termios) Termios {
	t := Termios{
		Iflag:  Tcflag(st.Iflag),
		Oflag:  Tcflag(st.Oflag),
		Cflag:  Tcflag(st.Cflag),
		Lflag:  Tcflag(st.Lflag),
		Line:   st.Line,
		Ispeed: st.Ispeed,
		Ospeed: st.Ospeed,
	}
	copy(t.Cc[:], st.Cc[:])
	return t
}

// toSyscall converts to the ioctl target type.
func (t Termios) toSyscall() syscall.Termios {
	st := syscall.Termios{
		Iflag:  uint32(t.Iflag),
		Oflag:  uint32(t.Oflag),
		Cflag:  uint32(t.Cflag),
		Lflag:  uint32(t.Lflag),
		Line:   t.Line,
		Ispeed: t.Ispeed,
		Ospeed: t.Ospeed,
	}
	copy(st.Cc[:], t.Cc[:])
	return st
}
