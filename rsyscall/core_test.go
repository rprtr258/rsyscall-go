package rsyscall

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"syscall"
	"testing"
)

func TestPing(t *testing.T) {
	thread := UseThread(t)
	if err := thread.ping(); err != nil {
		t.Fatalf("ping remote thread: %v", err)
	}
	if err := LocalThread.ping(); err != nil {
		t.Fatalf("ping local thread: %v", err)
	}
}

func TestRegisterOpDuplicatePanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("duplicate registration did not panic")
		}
	}()
	RegisterOp(0xFE, "test-op", handlePing)
	RegisterOp(0xFE, "test-op-again", handlePing)
}

func TestUnknownOp(t *testing.T) {
	thread := UseThread(t)
	_, _, err := thread.call(0x7F, nil, nil)
	if !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("unknown op: got %v, want EINVAL", err)
	}
}

func TestMemArenaReadWrite(t *testing.T) {
	thread := UseThread(t)
	base, err := thread.memArena()
	if err != nil {
		t.Fatalf("mem-arena: %v", err)
	}
	if base == 0 {
		t.Fatal("mem-arena returned a null base")
	}
	memWriteMust(t, thread, base, []byte("hello arena"))
	got := memReadMust(t, thread, base, 11)
	if !bytes.Equal(got, []byte("hello arena")) {
		t.Fatalf("mem-read: got %q", got)
	}

	// A second arena call maps a distinct chunk.
	other, err := thread.memArena()
	if err != nil {
		t.Fatalf("second mem-arena: %v", err)
	}
	if other == base {
		t.Fatal("second arena chunk overlaps the first")
	}
}

func TestMemChunkedTransfer(t *testing.T) {
	thread := UseThread(t)
	base, err := thread.memArena()
	if err != nil {
		t.Fatalf("mem-arena: %v", err)
	}
	// > 64 KiB, so the client must chunk both directions.
	data := make([]byte, 70000)
	for i := range data {
		data[i] = byte(i)
	}
	memWriteMust(t, thread, base, data)
	got := memReadMust(t, thread, base, len(data))
	if !bytes.Equal(got, data) {
		t.Fatal("chunked mem transfer mismatch")
	}
}

func TestMemReadForeignAddress(t *testing.T) {
	thread := UseThread(t)
	if _, err := thread.memRead(0xDEADBEEF000, 8); !errors.Is(err, syscall.EFAULT) {
		t.Fatalf("mem-read of unmapped address: got %v, want EFAULT", err)
	}
}

func TestFdDupAndClose(t *testing.T) {
	thread := UseThread(t)
	sock := installSocketFD(t, thread)
	if sock.near < 10 {
		t.Fatalf("near fd %d below the >= 10 floor", sock.near)
	}
	dup, err := sock.Dup()
	if err != nil {
		t.Fatalf("dup: %v", err)
	}
	if dup.near == sock.near {
		t.Fatal("dup got the same near fd")
	}
	if dup.local < 0 {
		t.Fatal("op-created fd must carry an SCM copy")
	}
	if err := dup.Close(); err != nil {
		t.Fatalf("close dup: %v", err)
	}
	if err := sock.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}

// installSocketFD installs a fresh local socket fd into the thread's server
// via the core fd-install op, replacing the socket package's socket op for
// tests of fd semantics.
func installSocketFD(t *testing.T, thread *Thread) *FileDescriptor {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("local socket: %v", err)
	}
	body, _, err := thread.call(opFdInstall, nil, []int{fd})
	if err != nil {
		t.Fatalf("fd-install: %v", err)
	}
	syscall.Close(fd)
	if len(body) < 4 {
		t.Fatal("fd-install returned malformed reply")
	}
	return thread.InheritFD(int(binary.LittleEndian.Uint32(body)))
}

func TestFdCloseIsIdempotent(t *testing.T) {
	thread := UseThread(t)
	sock := installSocketFD(t, thread)
	if err := sock.Close(); err != nil {
		t.Fatalf("first close: %v", err)
	}
	if err := sock.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
}

func TestUseAfterClose(t *testing.T) {
	thread := UseThread(t)
	sock := installSocketFD(t, thread)
	if err := sock.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := sock.Dup(); !errors.Is(err, ErrClosedHandle) {
		t.Fatalf("Dup after close: got %v, want ErrClosedHandle", err)
	}
	if _, err := sock.MoveTo(thread); !errors.Is(err, ErrClosedHandle) {
		t.Fatalf("MoveTo after close: got %v, want ErrClosedHandle", err)
	}
	if err := sock.Close(); err != nil {
		t.Fatalf("idempotent close after use attempts: %v", err)
	}
}

func TestInheritFD(t *testing.T) {
	thread := UseThread(t)
	// The server starts with stdio inherited, so fd 1 exists there.
	handle := thread.InheritFD(1)
	if handle.local != -1 {
		t.Fatal("InheritFD handle must start without a local copy")
	}
	dup, err := handle.Dup()
	if err != nil {
		t.Fatalf("dup of inherited fd: %v", err)
	}
	if dup.local < 0 {
		t.Fatal("dup must fetch an SCM copy")
	}
	if err := dup.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := handle.Close(); err != nil {
		t.Fatalf("close handle: %v", err)
	}
}

func TestMoveToRemoteFromRemote(t *testing.T) {
	a := UseThread(t)
	b := UseThread(t)
	sock := installSocketFD(t, a)
	oldNear := sock.near
	moved, err := sock.MoveTo(b)
	if err != nil {
		t.Fatalf("move: %v", err)
	}
	if moved.task != b {
		t.Fatal("moved handle does not point at the target thread")
	}
	// The old near fd is gone from a.
	_, _, err = a.call(opFdClose, u32le(oldNear), nil)
	if !errors.Is(err, syscall.EBADF) {
		t.Fatalf("old near fd in a: got %v, want EBADF", err)
	}
	// The moved fd works from b.
	dup, err := moved.Dup()
	if err != nil {
		t.Fatalf("dup from b: %v", err)
	}
	if err := dup.Close(); err != nil {
		t.Fatalf("close dup: %v", err)
	}
}

func TestMoveToRemoteFromLocal(t *testing.T) {
	b := UseThread(t)
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("local socket: %v", err)
	}
	sock := LocalThread.InheritFD(fd)
	moved, err := sock.MoveTo(b)
	if err != nil {
		t.Fatalf("move: %v", err)
	}
	if moved.task != b {
		t.Fatal("moved handle does not point at the target thread")
	}
	// The local fd was moved away and closed here.
	if _, errno := dupFD(fd, 3); !errors.Is(errno, syscall.EBADF) {
		t.Fatalf("moved-away local fd: got %v, want EBADF", errno)
	}
	if err := moved.Close(); err != nil {
		t.Fatalf("close moved fd in b: %v", err)
	}
}

func TestMoveToLocalFromRemote(t *testing.T) {
	a := UseThread(t)
	sock := installSocketFD(t, a)
	moved, err := sock.MoveTo(LocalThread)
	if err != nil {
		t.Fatalf("move: %v", err)
	}
	if moved.task != nil {
		t.Fatal("moved handle should be local")
	}
	if _, errno := dupFD(moved.near, 3); errno != 0 {
		t.Fatalf("moved fd not usable locally: %v", errno)
	}
	if err := moved.Close(); err != nil {
		t.Fatalf("close moved fd: %v", err)
	}
}

func TestMoveToWithFetchedCopy(t *testing.T) {
	// An InheritFD handle has no SCM copy; MoveTo must fetch one itself.
	a := UseThread(t)
	b := UseThread(t)
	handle := a.InheritFD(1)
	moved, err := handle.MoveTo(b)
	if err != nil {
		t.Fatalf("move of handle without local copy: %v", err)
	}
	if moved.task != b {
		t.Fatal("moved handle does not point at the target thread")
	}
	if err := moved.Close(); err != nil {
		t.Fatalf("close moved fd: %v", err)
	}
}

func TestMoveToSameTask(t *testing.T) {
	thread := UseThread(t)
	sock := installSocketFD(t, thread)
	moved, err := sock.MoveTo(thread)
	if err != nil {
		t.Fatalf("move to same thread: %v", err)
	}
	if moved != sock {
		t.Fatal("move to the owning thread should return the handle")
	}
	if err := sock.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}

func TestAttachMonitor(t *testing.T) {
	thread := UseThread(t)
	mon, err := thread.attachMonitor()
	if err != nil {
		t.Fatalf("attach-monitor: %v", err)
	}
	defer mon.Close()
	// The monitor connection is served independently; prove it round trips.
	monitorThread := &Thread{c: &threadConn{file: mon, fd: int(mon.Fd())}}
	if err := monitorThread.ping(); err != nil {
		t.Fatalf("ping over monitor connection: %v", err)
	}
}

func TestExecReplacesRemoteThread(t *testing.T) {
	thread := UseThread(t)
	child, err := thread.Exec(Command{Path: "/bin/sh", Args: []string{"-c", "exit 0"}})
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if err := child.Check(); err != nil {
		t.Fatalf("child process check: %v", err)
	}
	// The thread is dead after a successful exec.
	if _, _, err := thread.call(opPing, nil, nil); !errors.Is(err, errThreadDead) {
		t.Fatalf("call after exec: got %v, want thread-dead error", err)
	}
	if thread.gen == 0 {
		t.Fatal("generation counter not bumped by exec")
	}
}

func TestExecFailureKeepsErrno(t *testing.T) {
	thread := UseThread(t)
	if _, err := thread.Exec(Command{Path: "/nonexistent/program"}); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("exec of missing program: got %v, want ENOENT", err)
	}
}

func memWriteMust(t *testing.T, thread *Thread, addr uintptr, data []byte) {
	t.Helper()
	if err := thread.memWrite(addr, data); err != nil {
		t.Fatalf("mem-write: %v", err)
	}
}

func memReadMust(t *testing.T, thread *Thread, addr uintptr, n int) []byte {
	t.Helper()
	got, err := thread.memRead(addr, n)
	if err != nil {
		t.Fatalf("mem-read: %v", err)
	}
	return got
}

// The local-thread paths of the mem ops run against in-process chunks.
func TestMemLocalThread(t *testing.T) {
	base, err := LocalThread.memArena()
	if err != nil {
		t.Fatalf("local mem-arena: %v", err)
	}
	if err := LocalThread.memWrite(base, []byte("local")); err != nil {
		t.Fatalf("local mem-write: %v", err)
	}
	got, err := LocalThread.memRead(base, 5)
	if err != nil {
		t.Fatalf("local mem-read: %v", err)
	}
	if !bytes.Equal(got, []byte("local")) {
		t.Fatalf("local mem-read: got %q", got)
	}
}

// A thread's server exits when the connection closes.
func TestServerExitsOnDisconnect(t *testing.T) {
	thread := UseThread(t)
	pid := thread.c.pid
	// NewTestThread registered dispose; simulate an early disconnect.
	thread.c.mu.Lock()
	thread.c.closeConns()
	thread.c.mu.Unlock()
	cw := LocalThread.waitChild(pid)
	cw.start(nil)
	st, err := cw.waitExit()
	if err != nil {
		t.Fatalf("waiting for server: %v", err)
	}
	if st.Kind != ChildExited || st.ExitCode != 0 {
		t.Fatalf("server exit state %+v, want clean exit", st)
	}
}

// TestEnvLayered layers extra over base last-wins with no duplicate keys:
// a duplicate-key environ would make Go and glibc children see the
// inherited value while shell children see the override.
func TestEnvLayered(t *testing.T) {
	base := []string{"A=1", "B=2", "C=x=y"}
	got := envLayered(base, []string{"B=9", "D=4", "B=8"})
	want := []string{"A=1", "C=x=y", "D=4", "B=8"}
	if !slices.Equal(got, want) {
		t.Fatalf("envLayered = %q, want %q", got, want)
	}
	if got := envLayered(base, nil); !slices.Equal(got, base) {
		t.Fatalf("envLayered with empty extra = %q, want %q", got, base)
	}
}
