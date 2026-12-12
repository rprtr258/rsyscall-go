package siglib

import (
	"encoding/binary"
	"syscall"
	"unsafe"

	"integration/rsyscall"
)

// Sigprocmask changes the signal mask of t's thread: SigBlock adds set to
// the blocked signals, SigUnblock removes them, and SigSetmask replaces the
// mask with set. The previous mask is returned, so a mask change can be
// undone exactly by setting it back. It ports rsyscall's
// thread.sigprocmask.
//
// The mask is per OS thread. In a remote thread the op runs on its
// server's serving thread, so other threads of the same server keep their
// own masks; a signal stays pending for signalfd only while every thread
// of the task blocks it (see the package comment).
func Sigprocmask(t *rsyscall.Thread, how int, set Sigset) (Sigset, error) {
	if localThread(t) {
		old, errno := rtSigprocmask(how, uint64(set))
		if errno != 0 {
			return 0, errno
		}
		return Sigset(old), nil
	}
	payload := binary.LittleEndian.AppendUint32(nil, uint32(how))
	payload = binary.LittleEndian.AppendUint64(payload, uint64(set))
	body, _, err := t.Call(opSigprocmask, payload, nil)
	if err != nil {
		return 0, err
	}
	var old Sigset
	if err := old.Unmarshal(body); err != nil {
		return 0, err
	}
	return old, nil
}

// Kill sends sig to the task t: the server process representing t sends
// the signal to itself. A signal whose default action terminates or stops
// the task may prevent the reply, so the returned error then reflects the
// dead connection rather than the kill failing; with a blocked or ignored
// signal, and for sig 0 (existence check), the reply flows normally. It
// ports rsyscall's thread.kill.
func Kill(t *rsyscall.Thread, sig syscall.Signal) error {
	if localThread(t) {
		return syscall.Kill(syscall.Getpid(), sig)
	}
	payload := binary.LittleEndian.AppendUint32(nil, uint32(sig))
	_, _, err := t.Call(opKill, payload, nil)
	return err
}

// rtSigprocmask runs rt_sigprocmask with an 8-byte sigset word and returns
// the old word; the shared client and server path for Sigprocmask.
func rtSigprocmask(how int, set uint64) (uint64, syscall.Errno) {
	var newset, oldset [1]uint64
	newset[0] = set
	_, _, errno := syscall.RawSyscall6(syscall.SYS_RT_SIGPROCMASK, uintptr(how), uintptr(unsafe.Pointer(&newset[0])), uintptr(unsafe.Pointer(&oldset[0])), 8, 0, 0)
	if errno != 0 {
		return 0, errno
	}
	return oldset[0], 0
}

// handleSigprocmask serves the sigprocmask op: payload is the how argument
// followed by the new sigset word; the reply is the old sigset word.
func handleSigprocmask(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) != 12 {
		return nil, nil, int32(syscall.EINVAL)
	}
	old, errno := rtSigprocmask(int(binary.LittleEndian.Uint32(payload[0:4])), binary.LittleEndian.Uint64(payload[4:12]))
	if errno != 0 {
		return nil, nil, int32(errno)
	}
	return binary.LittleEndian.AppendUint64(nil, old), nil, 0
}

// handleKill serves the kill op: the payload is the signal, and the server
// sends it to itself — the task the request came for.
func handleKill(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) != 4 {
		return nil, nil, int32(syscall.EINVAL)
	}
	sig := syscall.Signal(binary.LittleEndian.Uint32(payload[0:4]))
	if err := syscall.Kill(syscall.Getpid(), sig); err != nil {
		errno, ok := err.(syscall.Errno)
		if !ok {
			return nil, nil, int32(syscall.EINVAL)
		}
		return nil, nil, int32(errno)
	}
	return nil, nil, 0
}
