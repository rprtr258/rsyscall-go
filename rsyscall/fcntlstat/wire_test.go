package fcntlstat

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"testing"
	"unsafe"

	"integration/rsyscall"
)

// installAsRemote hands the local descriptor to the server thread, so the
// fcntlstat ops exercise the full wire path against it.
func installLocal(t *testing.T, thread *rsyscall.Thread, f *os.File) *rsyscall.FileDescriptor {
	t.Helper()
	handle := rsyscall.LocalThread.InheritFD(int(f.Fd()))
	moved, err := handle.MoveTo(thread)
	if err != nil {
		t.Fatalf("moving fd into the test thread: %v", err)
	}
	return moved
}

func writeTempFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := dir + "/" + name
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
	return path
}

// TestFcntlFdRemote rounds F_SETFD/F_GETFD through the server, then checks
// the local direct-syscall path.
func TestFcntlFd(t *testing.T) {
	path := writeTempFile(t, t.TempDir(), "flags", "x")
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer f.Close()

	// Local fd: Go opens with CLOEXEC, so clear it and verify both ways.
	local := rsyscall.LocalThread.InheritFD(int(f.Fd()))
	if err := FcntlSetFd(local, 0); err != nil {
		t.Fatalf("FcntlSetFd(local, 0): %v", err)
	}
	flags, err := FcntlGetFd(local)
	if err != nil {
		t.Fatalf("FcntlGetFd(local): %v", err)
	}
	if flags&FD_CLOEXEC != 0 {
		t.Fatalf("fd flags after clearing CLOEXEC: %#x", flags)
	}
	if err := FcntlSetFd(local, FD_CLOEXEC); err != nil {
		t.Fatalf("FcntlSetFd(local, FD_CLOEXEC): %v", err)
	}
	if flags, err = FcntlGetFd(local); flags&FD_CLOEXEC == 0 || err != nil {
		t.Fatalf("fd flags after setting CLOEXEC: %#x, %v", flags, err)
	}

	// Remote fd: a separate open description moved into the server.
	f2, err := os.Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer f2.Close()
	thread := rsyscall.UseThread(t)
	remote := installLocal(t, thread, f2)
	if err := FcntlSetFd(remote, FD_CLOEXEC); err != nil {
		t.Fatalf("FcntlSetFd(remote): %v", err)
	}
	if flags, err = FcntlGetFd(remote); err != nil {
		t.Fatalf("FcntlGetFd(remote): %v", err)
	}
	if flags&FD_CLOEXEC == 0 {
		t.Fatalf("remote fd flags lack FD_CLOEXEC: %#x", flags)
	}

	// A closed fd fails with EBADF, through the wire.
	dead, err := os.Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	n := int(dead.Fd())
	dead.Close()
	deadHandle := rsyscall.LocalThread.InheritFD(n)
	if _, err := FcntlGetFd(deadHandle); !errors.Is(err, syscall.EBADF) {
		t.Fatalf("FcntlGetFd on closed fd: got %v, want EBADF", err)
	}
}

// TestFcntlFl reads and mutates the status flags on a local and a remote
// fd. O_NONBLOCK is in the F_SETFL-mutable subset.
func TestFcntlFl(t *testing.T) {
	path := writeTempFile(t, t.TempDir(), "status", "status flags")
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer f.Close()
	local := rsyscall.LocalThread.InheritFD(int(f.Fd()))

	flags, err := FcntlGetFl(local)
	if err != nil {
		t.Fatalf("FcntlGetFl(local): %v", err)
	}
	if flags&O_ACCMODE != O_RDONLY {
		t.Fatalf("access mode of a read-only fd: %#x", flags&O_ACCMODE)
	}
	if err := FcntlSetFl(local, flags|O_NONBLOCK); err != nil {
		t.Fatalf("FcntlSetFl(local): %v", err)
	}
	if flags, err = FcntlGetFl(local); err != nil || flags&O_NONBLOCK == 0 {
		t.Fatalf("O_NONBLOCK not readable after F_SETFL: %#x, %v", flags, err)
	}

	thread := rsyscall.UseThread(t)
	remote := installLocal(t, thread, f)
	remoteFlags, err := FcntlGetFl(remote)
	if err != nil {
		t.Fatalf("FcntlGetFl(remote): %v", err)
	}
	if remoteFlags&O_NONBLOCK == 0 {
		// The dup'd fd in the server shares this open file description,
		// so the locally set flag is visible remotely.
		t.Fatalf("remote F_GETFL misses O_NONBLOCK set locally: %#x", remoteFlags)
	}
	if err := FcntlSetFl(remote, remoteFlags&^O_NONBLOCK); err != nil {
		t.Fatalf("FcntlSetFl(remote): %v", err)
	}
	// The remote handle shares the open file description the local flag
	// was set on, so clearing it there must read back gone.
	if flags, err = FcntlGetFl(remote); err != nil || flags&O_NONBLOCK != 0 {
		t.Fatalf("O_NONBLOCK not cleared through the wire: %#x, %v", flags, err)
	}
}

// TestFlockLocal pins the direct-syscall path: two open file descriptions
// on one file conflict.
func TestFlockLocal(t *testing.T) {
	path := writeTempFile(t, t.TempDir(), "locked", "flock me")
	f1, err := os.Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer f1.Close()
	f2, err := os.Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer f2.Close()
	h1 := rsyscall.LocalThread.InheritFD(int(f1.Fd()))
	h2 := rsyscall.LocalThread.InheritFD(int(f2.Fd()))
	flockContends(t, h1, h2)
}

// TestFlockRemote runs the same conflict through the server: the two
// descriptions live in the server's fd table and the locks still conflict.
func TestFlockRemote(t *testing.T) {
	path := writeTempFile(t, t.TempDir(), "locked-remote", "flock me remotely")
	f1, err := os.Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer f1.Close()
	f2, err := os.Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer f2.Close()
	thread := rsyscall.UseThread(t)
	r1 := installLocal(t, thread, f1)
	r2 := installLocal(t, thread, f2)
	flockContends(t, r1, r2)
}

// flockContends asserts exclusive-lock conflicts and unlock between two
// handles on different open file descriptions of the same file.
func flockContends(t *testing.T, h1, h2 *rsyscall.FileDescriptor) {
	t.Helper()
	if err := Flock(h1, LOCK_EX|LOCK_NB); err != nil {
		t.Fatalf("first LOCK_EX: %v", err)
	}
	if err := Flock(h2, LOCK_EX|LOCK_NB); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatalf("second LOCK_EX: got %v, want EWOULDBLOCK", err)
	}
	if err := Flock(h2, LOCK_SH|LOCK_NB); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatalf("LOCK_SH against LOCK_EX: got %v, want EWOULDBLOCK", err)
	}
	if err := Flock(h1, LOCK_UN); err != nil {
		t.Fatalf("LOCK_UN: %v", err)
	}
	if err := Flock(h2, LOCK_EX|LOCK_NB); err != nil {
		t.Fatalf("LOCK_EX after unlock: %v", err)
	}
	if err := Flock(h1, LOCK_SH|LOCK_NB); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatalf("LOCK_SH against held LOCK_EX: got %v, want EWOULDBLOCK", err)
	}
}

// TestFstatRemote stats a file installed in the server thread and compares
// against the local stat; also stats the thread's stdout (a handle with no
// local copy) to exercise the pure-wire path.
func TestFstatRemote(t *testing.T) {
	path := writeTempFile(t, t.TempDir(), "statted", "12345")
	content := "12345"
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer f.Close()
	var local syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &local); err != nil {
		t.Fatalf("local fstat: %v", err)
	}

	thread := rsyscall.UseThread(t)
	remote := installLocal(t, thread, f)
	st, err := Fstat(remote)
	if err != nil {
		t.Fatalf("Fstat(remote): %v", err)
	}
	if !st.IsRegular() {
		t.Fatalf("regular file reported mode %#o", st.Mode)
	}
	if st.Size != int64(len(content)) || st.Ino != local.Ino || st.Dev != local.Dev || st.Nlink != local.Nlink {
		t.Fatalf("Fstat mismatch: size %d/%d ino %d/%d dev %d/%d nlink %d/%d",
			st.Size, local.Size, st.Ino, local.Ino, st.Dev, local.Dev, st.Nlink, local.Nlink)
	}
	if st.Mtim.Sec == 0 {
		t.Fatalf("unrealistic mtime: %+v", st.Mtim)
	}

	// Thread stdout: an InheritFD handle with no local copy, so the stat
	// can only happen server-side.
	st, err = Fstat(thread.Stdout())
	if err != nil {
		t.Fatalf("Fstat(thread stdout): %v", err)
	}
	if st.Mode&syscall.S_IFMT == 0 {
		t.Fatalf("stdout stat has no file type bits: %#o", st.Mode)
	}
}

// TestFstatatRemote checks Stat/Lstat in the server thread's context,
// including symlink behavior and errno passthrough.
func TestFstatatRemote(t *testing.T) {
	dir := t.TempDir()
	path := writeTempFile(t, dir, "target", "stat via fstatat")
	link := dir + "/link"
	if err := os.Symlink(path, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	var local syscall.Stat_t
	if err := syscall.Stat(path, &local); err != nil {
		t.Fatalf("local stat: %v", err)
	}

	thread := rsyscall.UseThread(t)
	st, err := Stat(thread, rsyscall.Path(path))
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if !st.IsRegular() || st.Size != int64(len("stat via fstatat")) || st.Ino != local.Ino {
		t.Fatalf("Stat mismatch: regular=%v size=%d ino=%d/%d", st.IsRegular(), st.Size, st.Ino, local.Ino)
	}

	ls, err := Lstat(thread, rsyscall.Path(link))
	if err != nil {
		t.Fatalf("Lstat: %v", err)
	}
	if !ls.IsSymlink() {
		t.Fatalf("symlink reported mode %#o", ls.Mode)
	}
	if follow, err := Stat(thread, rsyscall.Path(link)); err != nil || follow.Ino != local.Ino {
		t.Fatalf("Stat through symlink: ino %d/%d, %v", follow.Ino, local.Ino, err)
	}

	ds, err := Stat(thread, rsyscall.Path(dir))
	if err != nil {
		t.Fatalf("Stat(dir): %v", err)
	}
	if !ds.IsDir() {
		t.Fatalf("directory reported mode %#o", ds.Mode)
	}

	if _, err := Stat(thread, rsyscall.Path(dir+"/missing")); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("Stat(missing): got %v, want ENOENT", err)
	}

	// The local thread resolves the same paths directly.
	st, err = Stat(rsyscall.LocalThread, rsyscall.Path(path))
	if err != nil || st.Ino != local.Ino {
		t.Fatalf("Stat(local): ino %d/%d, %v", st.Ino, local.Ino, err)
	}
}

// TestTcgetattrEnotty checks that non-terminal fds fail with ENOTTY on
// both the local and the remote path.
func TestTcgetattrEnotty(t *testing.T) {
	path := writeTempFile(t, t.TempDir(), "plain", "not a tty")
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer f.Close()
	local := rsyscall.LocalThread.InheritFD(int(f.Fd()))
	if _, err := Tcgetattr(local); !errors.Is(err, syscall.ENOTTY) {
		t.Fatalf("Tcgetattr(local file): got %v, want ENOTTY", err)
	}
	thread := rsyscall.UseThread(t)
	remote := installLocal(t, thread, f)
	if _, err := Tcgetattr(remote); !errors.Is(err, syscall.ENOTTY) {
		t.Fatalf("Tcgetattr(remote file): got %v, want ENOTTY", err)
	}
	if err := Tcsetattr(remote, TCSANOW, Termios{}); !errors.Is(err, syscall.ENOTTY) {
		t.Fatalf("Tcsetattr(remote file): got %v, want ENOTTY", err)
	}
}

// asm-generic ioctl encoding for the pty allocation, used only on arches
// that follow it (mips/ppc/s390x encode ioctl directions differently).
const (
	tiocgptn   = 2<<30 | 4<<16 | 0x54<<8 | 0x30 // _IOR('T', 0x30, uint32)
	tiocsptlck = 1<<30 | 4<<16 | 0x54<<8 | 0x31 // _IOW('T', 0x31, uint32)
)

// openPty allocates a pty pair; it skips where ptmx is unavailable or the
// arch does not use the asm-generic ioctl encoding.
func openPty(t *testing.T) (master, slave *os.File, slavePath string) {
	t.Helper()
	switch runtime.GOARCH {
	case "amd64", "arm64", "riscv64", "loong64":
	default:
		t.Skipf("pty ioctl numbers not known for %s", runtime.GOARCH)
	}
	mfd, err := syscall.Open("/dev/ptmx", syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Skipf("no /dev/ptmx: %v", err)
	}
	master = os.NewFile(uintptr(mfd), "/dev/ptmx")
	var n uint32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(mfd), tiocgptn, uintptr(unsafe.Pointer(&n))); errno != 0 {
		master.Close()
		t.Skipf("TIOCGPTN: %v", errno)
	}
	unlocked := uint32(0)
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(mfd), tiocsptlck, uintptr(unsafe.Pointer(&unlocked))); errno != 0 {
		master.Close()
		t.Skipf("TIOCSPTLCK: %v", errno)
	}
	slavePath = fmt.Sprintf("/dev/pts/%d", n)
	sfd, err := syscall.Open(slavePath, syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		master.Close()
		t.Skipf("opening %s: %v", slavePath, err)
	}
	return master, os.NewFile(uintptr(sfd), slavePath), slavePath
}

// TestTermiosOnPty exercises tcgetattr/tcsetattr on a real terminal: flip
// ECHO locally, verify, then flip it through the wire and verify the
// change landed on the tty device.
func TestTermiosOnPty(t *testing.T) {
	master, slave, slavePath := openPty(t)
	defer master.Close()
	defer slave.Close()

	local := rsyscall.LocalThread.InheritFD(int(slave.Fd()))
	got, err := Tcgetattr(local)
	if err != nil {
		t.Fatalf("Tcgetattr(local pty): %v", err)
	}
	changed := got
	changed.Lflag &^= ECHO
	if err := Tcsetattr(local, TCSANOW, changed); err != nil {
		t.Fatalf("Tcsetattr(local pty): %v", err)
	}
	after, err := Tcgetattr(local)
	if err != nil {
		t.Fatalf("re-reading termios: %v", err)
	}
	if after.Lflag&ECHO != 0 {
		t.Fatalf("ECHO still set after Tcsetattr cleared it: %#x", after.Lflag)
	}

	// Now change the state from inside the server thread (a dup of the
	// slave shares the tty's termios) and read it back through a fresh
	// open of the slave.
	thread := rsyscall.UseThread(t)
	remote := installLocal(t, thread, slave)
	remoteState, err := Tcgetattr(remote)
	if err != nil {
		t.Fatalf("Tcgetattr(remote pty): %v", err)
	}
	if remoteState.Lflag&ECHO != 0 {
		t.Fatalf("remote termios sees ECHO, expected it cleared: %#x", remoteState.Lflag)
	}
	remoteState.Lflag |= ECHO
	if err := Tcsetattr(remote, TCSADRAIN, remoteState); err != nil {
		t.Fatalf("Tcsetattr(remote pty, TCSADRAIN): %v", err)
	}
	fresh, err := syscall.Open(slavePath, syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("re-opening %s: %v", slavePath, err)
	}
	defer syscall.Close(fresh)
	var verify syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fresh), syscall.TCGETS, uintptr(unsafe.Pointer(&verify))); errno != 0 {
		t.Fatalf("TCGETS on fresh slave: %v", errno)
	}
	if verify.Lflag&uint32(ECHO) == 0 {
		t.Fatalf("ECHO not set after remote Tcsetattr: %#x", verify.Lflag)
	}
}

// TestSysinfo checks system statistics from the server thread and from the
// local thread.
func TestSysinfo(t *testing.T) {
	thread := rsyscall.UseThread(t)
	remote, err := Sysinfo(thread)
	if err != nil {
		t.Fatalf("Sysinfo(remote): %v", err)
	}
	if remote.Uptime <= 0 || remote.Totalram == 0 || remote.Procs == 0 || remote.Unit == 0 {
		t.Fatalf("implausible sysinfo from server: %+v", remote)
	}
	local, err := Sysinfo(rsyscall.LocalThread)
	if err != nil {
		t.Fatalf("Sysinfo(local): %v", err)
	}
	if local.Uptime <= 0 || local.Totalram == 0 || local.Procs == 0 {
		t.Fatalf("implausible sysinfo from local thread: %+v", local)
	}
	// Same host, so the reported process counts should roughly agree.
	if diff := int(local.Procs) - int(remote.Procs); diff < -5 || diff > 5 {
		t.Fatalf("process counts diverge between processes: local %d, remote %d", local.Procs, remote.Procs)
	}
}
