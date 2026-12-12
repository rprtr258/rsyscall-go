// Package loader ports rsyscall.org's loader.py: typed access to the named
// functions the rsyscall server provides, the original's NativeLoader over
// the C bootstrap library's exported symbols.
//
// The original loads a C library into processes and hands out
// NativeFunction code pointers, used for trampolines (run a native
// function at exec), the persistent server, and the futex helper. A Go
// server cannot inject code into other binaries without cgo, so the
// mechanism inverts: the server binary IS the loaded library, and a
// NativeFunction is a name validated against the live server's function
// table (op loader-lookup). The names and what they do here:
//
//	rsyscall_server            — the ops-serving loop every thread runs
//	rsyscall_persistent_server — the serve-forever loop tasks/persistent starts
//	rsyscall_trampoline        — a stack action record: function plus six
//	                             register arguments, the shape the original
//	                             writes for exec-time actions
//	rsyscall_futex_helper      — a real callable: FutexWait blocks the
//	                             thread's context on a futex word in its
//	                             memory until woken or timed out
package loader

import (
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
	"time"
	"unsafe"

	"integration/rsyscall"
)

// Op numbers (design.md "Op number registry", loader range 0x88-0x8F):
//
//	0x88 loader-lookup — validate a function name against the server's table
//	0x89 futex-wait    — block the server's context on a futex word
const (
	opLookup    byte = 0x88
	opFutexWait byte = 0x89
)

// Function names the server side of this module provides. Lookup validates
// against the live server; these constants are the table's contents.
const (
	FnServer           = "rsyscall_server"
	FnPersistentServer = "rsyscall_persistent_server"
	FnTrampoline       = "rsyscall_trampoline"
	FnFutexHelper      = "rsyscall_futex_helper"
)

// futex op flags (FUTEX_*_PRIVATE); Go's syscall package on linux/amd64
// omits these constants.
const (
	futexWaitPrivate = 0x80
	futexWakePrivate = 0x81
)

// knownFunctions is the function table: every server built on this module
// provides these.
var knownFunctions = []string{FnServer, FnPersistentServer, FnTrampoline, FnFutexHelper}

// ErrUnknownFunction is returned by Lookup for a name outside the
// function table.
var ErrUnknownFunction = errors.New("loader: unknown function")

// Loader resolves native functions against a thread's server.
type Loader struct {
	task *rsyscall.Thread
}

// NewLoader returns a Loader for the thread's server.
func NewLoader(t *rsyscall.Thread) *Loader { return &Loader{task: t} }

// NativeFunction is one named function of the thread's server: a handle
// the server understands, like the original's pointer into the loaded
// library.
type NativeFunction struct {
	Name string
	task *rsyscall.Thread
}

// Lookup validates name against the server's function table and returns
// the function. A thread whose server was built without this module fails
// with an unknown-op error instead.
func (l *Loader) Lookup(name string) (*NativeFunction, error) {
	if name == "" {
		return nil, fmt.Errorf("%w: empty name", ErrUnknownFunction)
	}
	known := false
	for _, k := range knownFunctions {
		if k == name {
			known = true
			break
		}
	}
	if !known {
		return nil, fmt.Errorf("%w: %q", ErrUnknownFunction, name)
	}
	if !l.task.IsLocal() {
		payload := append([]byte{byte(len(name))}, name...)
		if _, _, err := l.task.Call(opLookup, payload, nil); err != nil {
			return nil, fmt.Errorf("loader: lookup %s: %w", name, err)
		}
	}
	return &NativeFunction{Name: name, task: l.task}, nil
}

// Trampoline is a stack action: one function and its six register
// arguments, the shape the original's rsyscall_trampoline_stack carries
// onto a new program's stack so the bootstrap can act at exec time.
type Trampoline struct {
	Function string
	Args     [6]uint64
}

// TrampolineSer serializes Trampolines: [name-len u32][name][args 6×u64].
type TrampolineSer struct{}

// Size returns the trampoline's wire size.
func (TrampolineSer) Size(v Trampoline) int { return 4 + len(v.Function) + 48 }

// ToBytes serializes the trampoline.
func (TrampolineSer) ToBytes(v Trampoline) ([]byte, error) {
	out := binary.LittleEndian.AppendUint32(nil, uint32(len(v.Function)))
	out = append(out, v.Function...)
	for _, a := range v.Args {
		out = binary.LittleEndian.AppendUint64(out, a)
	}
	return out, nil
}

// FromBytes parses a trampoline.
func (TrampolineSer) FromBytes(b []byte) (Trampoline, error) {
	var t Trampoline
	if len(b) < 4 {
		return t, errors.New("loader: short trampoline")
	}
	n := int(binary.LittleEndian.Uint32(b[0:4]))
	if n > 255 || len(b) < 4+n+48 {
		return t, errors.New("loader: short trampoline")
	}
	t.Function = string(b[4 : 4+n])
	for i := 0; i < 6; i++ {
		t.Args[i] = binary.LittleEndian.Uint64(b[4+n+i*8:])
	}
	return t, nil
}

// FutexWait blocks the thread's context on the futex word at addr in its
// own memory: the futex helper issues futex(FUTEX_WAIT_PRIVATE) with the
// expected value and timeout in the thread's context, which is how
// client-side code blocks a remote context. A timeout of 0 waits forever;
// a changed word (EAGAIN) returns nil like a wake.
func FutexWait(t *rsyscall.Thread, addr uintptr, expected uint32, timeout time.Duration) error {
	if t == nil {
		return syscall.EINVAL
	}
	if t.IsLocal() {
		return futexWaitLocal(addr, expected, timeout)
	}
	payload := binary.LittleEndian.AppendUint64(nil, uint64(addr))
	payload = binary.LittleEndian.AppendUint32(payload, expected)
	payload = binary.LittleEndian.AppendUint64(payload, uint64(timeout))
	if _, _, err := t.Call(opFutexWait, payload, nil); err != nil {
		return err
	}
	return nil
}

// FutexWake wakes waiters on the futex word at addr in the thread's
// memory, returning how many woke.
func FutexWake(t *rsyscall.Thread, addr uintptr, n int) (int, error) {
	if t == nil {
		return 0, syscall.EINVAL
	}
	if t.IsLocal() {
		woken, _, errno := syscall.RawSyscall6(syscall.SYS_FUTEX, addr,
			uintptr(futexWakePrivate), uintptr(n), 0, 0, 0)
		if errno != 0 {
			return 0, errno
		}
		return int(woken), nil
	}
	return 0, syscall.ENOSYS
}

// futexWaitLocal issues the local futex wait, with a timespec when timed.
func futexWaitLocal(addr uintptr, expected uint32, timeout time.Duration) error {
	var tsp unsafe.Pointer
	var ts [2]int64
	if timeout > 0 {
		ts[0] = int64(timeout / time.Second)
		ts[1] = int64(timeout % time.Second)
		tsp = unsafe.Pointer(&ts[0])
	}
	_, _, errno := syscall.Syscall6(syscall.SYS_FUTEX, addr,
		uintptr(futexWaitPrivate), uintptr(expected), uintptr(tsp), 0, 0)
	// EAGAIN: the word changed before we slept. EINTR: interrupted.
	// ETIMEDOUT: the timeout passed — a normal end for a timed wait.
	if errno != 0 && errno != syscall.EAGAIN && errno != syscall.EINTR && errno != syscall.ETIMEDOUT {
		return errno
	}
	return nil
}
