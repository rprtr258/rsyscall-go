package mmach_test

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"integration/rsyscall"
	"integration/rsyscall/mmach"
)

// requireErrno asserts that err wraps the given errno.
func requireErrno(t *testing.T, want syscall.Errno, err error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want errno %v", err, want)
	}
}

// testPattern fills b with a deterministic byte pattern.
func testPattern(b []byte) {
	for i := range b {
		b[i] = byte(i*7 + 3)
	}
}

// TestMmapLocalAnonymous maps anonymous memory in this process, verifies it
// is writable and re-protectable, and that munmap really unmapped it.
func TestMmapLocalAnonymous(t *testing.T) {
	m, err := mmach.Mmap(rsyscall.LocalThread, nil, 8192, mmach.PROT_READ|mmach.PROT_WRITE, mmach.MAP_PRIVATE|mmach.MAP_ANONYMOUS, nil, 0)
	if err != nil {
		t.Fatalf("mmap: %v", err)
	}
	if m.Addr() == 0 {
		t.Fatal("mmap returned address 0")
	}
	mem := m.Bytes()
	if mem == nil {
		t.Fatal("local mapping exposed no bytes")
	}
	mem[42] = 0xAB
	mem[8000] = 0x5A
	if mem[42] != 0xAB || mem[8000] != 0x5A {
		t.Fatal("anonymous memory did not retain written bytes")
	}
	if err := m.Mprotect(mmach.PROT_READ); err != nil {
		t.Fatalf("mprotect: %v", err)
	}
	if m.Prot() != mmach.PROT_READ {
		t.Fatalf("mapping protection = %v, want PROT_READ", m.Prot())
	}
	if err := m.Munmap(); err != nil {
		t.Fatalf("munmap: %v", err)
	}
	// The range is gone: mprotect must hit ENOMEM. (A second munmap is not
	// a reliable probe — Linux reports success for fully-unmapped ranges.)
	requireErrno(t, syscall.ENOMEM, mmach.Mprotect(rsyscall.LocalThread, m.Addr(), m.Length(), mmach.PROT_READ))
}

// TestMmapLocalFileBacked maps a file at a nonzero offset and checks the
// mapping against the file's bytes.
func TestMmapLocalFileBacked(t *testing.T) {
	const size = 8192
	f, err := os.CreateTemp(t.TempDir(), "mmach-map")
	if err != nil {
		t.Fatalf("temp file: %v", err)
	}
	defer f.Close()
	pattern := make([]byte, size)
	testPattern(pattern)
	if _, err := f.Write(pattern); err != nil {
		t.Fatalf("writing pattern: %v", err)
	}
	fd := rsyscall.LocalThread.InheritFD(int(f.Fd()))
	m, err := mmach.Mmap(rsyscall.LocalThread, nil, 4096, mmach.PROT_READ, mmach.MAP_PRIVATE, fd, 4096)
	if err != nil {
		t.Fatalf("mmap: %v", err)
	}
	defer m.Munmap()
	mem := m.Bytes()
	if mem == nil {
		t.Fatal("local mapping exposed no bytes")
	}
	if string(mem) != string(pattern[4096:8192]) {
		t.Fatal("mapped file content does not match the file at the given offset")
	}
}

// TestMmapArgumentValidation checks the client-side argument checks.
func TestMmapArgumentValidation(t *testing.T) {
	if _, err := mmach.Mmap(rsyscall.LocalThread, nil, 0, mmach.PROT_READ, mmach.MAP_PRIVATE|mmach.MAP_ANONYMOUS, nil, 0); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("zero-length mmap error = %v, want EINVAL", err)
	}
	if _, err := mmach.Mmap(rsyscall.LocalThread, nil, 4096, mmach.PROT_READ, mmach.MAP_PRIVATE|mmach.MAP_ANONYMOUS, nil, -1); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("negative-offset mmap error = %v, want EINVAL", err)
	}
	closed := rsyscall.LocalThread.InheritFD(999)
	// Closing a descriptor that does not exist reports EBADF; the handle is
	// marked closed either way, which is what the mmap check below needs.
	_ = closed.Close()
	if _, err := mmach.Mmap(rsyscall.LocalThread, nil, 4096, mmach.PROT_READ, mmach.MAP_PRIVATE|mmach.MAP_ANONYMOUS, closed, 0); !errors.Is(err, rsyscall.ErrClosedHandle) {
		t.Fatalf("mmap with closed fd error = %v, want ErrClosedHandle", err)
	}
}

// TestMmapRemoteAnonymous maps anonymous memory in a server thread,
// verifies mprotect and munmap run there, and that a second munmap hits
// ENOMEM because the mapping is gone.
func TestMmapRemoteAnonymous(t *testing.T) {
	thread := rsyscall.UseThread(t)
	m, err := mmach.Mmap(thread, nil, 8192, mmach.PROT_READ|mmach.PROT_WRITE, mmach.MAP_PRIVATE|mmach.MAP_ANONYMOUS, nil, 0)
	if err != nil {
		t.Fatalf("mmap: %v", err)
	}
	if m.Addr() == 0 {
		t.Fatal("mmap returned address 0")
	}
	if m.Task() != thread {
		t.Fatal("mapping does not track its owning thread")
	}
	if err := m.Mprotect(mmach.PROT_READ); err != nil {
		t.Fatalf("mprotect: %v", err)
	}
	if err := mmach.Mprotect(thread, m.Addr(), m.Length(), mmach.PROT_READ|mmach.PROT_WRITE); err != nil {
		t.Fatalf("mprotect back: %v", err)
	}
	if err := m.Munmap(); err != nil {
		t.Fatalf("munmap: %v", err)
	}
	// The range is gone: mprotect must hit ENOMEM. (A second munmap is not
	// a reliable probe — Linux reports success for fully-unmapped ranges.)
	requireErrno(t, syscall.ENOMEM, mmach.Mprotect(thread, m.Addr(), m.Length(), mmach.PROT_READ))
}

// TestMmapRemoteFileBacked gives the server a regular file as its stdout,
// then maps it through a near-fd handle: success proves the fd number
// crossed the wire and mmap used it. A nil fd without MAP_ANONYMOUS must
// fail with EBADF.
func TestMmapRemoteFileBacked(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "mmach-stdio")
	if err != nil {
		t.Fatalf("temp file: %v", err)
	}
	defer f.Close()
	if _, err := f.Write(make([]byte, 8192)); err != nil {
		t.Fatalf("sizing file: %v", err)
	}
	old := os.Stdout
	os.Stdout = f
	t.Cleanup(func() { os.Stdout = old })
	thread := rsyscall.UseThread(t)
	m, err := mmach.Mmap(thread, nil, 8192, mmach.PROT_READ, mmach.MAP_PRIVATE, thread.InheritFD(1), 0)
	if err != nil {
		t.Fatalf("mmap of the server's stdout file: %v", err)
	}
	if err := m.Munmap(); err != nil {
		t.Fatalf("munmap: %v", err)
	}
	_, err = mmach.Mmap(thread, nil, 8192, mmach.PROT_READ, mmach.MAP_PRIVATE, nil, 0)
	requireErrno(t, syscall.EBADF, err)
}

// TestMountUmount mounts tmpfs on a temp directory and verifies the mount
// took effect by the target's device identity changing, then restores it.
func TestMountUmount(t *testing.T) {
	thread := rsyscall.UseThread(t)
	target := filepath.Join(t.TempDir(), "mnt")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	before := statDev(t, target)
	err := mmach.Mount(thread, "tmpfs", target, "tmpfs", 0, "")
	if errors.Is(err, syscall.EPERM) {
		t.Skip("mount requires privileges")
	}
	if err != nil {
		t.Fatalf("mount: %v", err)
	}
	t.Cleanup(func() { _ = mmach.Umount2(thread, target, mmach.MNT_DETACH) })
	if after := statDev(t, target); after == before {
		t.Fatal("target device unchanged after tmpfs mount")
	}
	if err := mmach.Umount2(thread, target, 0); err != nil {
		t.Fatalf("umount2: %v", err)
	}
	if after := statDev(t, target); after != before {
		t.Fatal("target device still changed after umount")
	}
}

// statDev reads the device id of a path.
func statDev(t *testing.T, path string) uint64 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	return fi.Sys().(*syscall.Stat_t).Dev
}

// TestChroot chroots a server into a fresh directory and proves it by
// creating a directory through the chrooted thread that becomes visible at
// the expected real path.
func TestChroot(t *testing.T) {
	thread := rsyscall.UseThread(t)
	root := filepath.Join(t.TempDir(), "jail")
	if err := thread.Mkdir(rsyscall.Path(root)); err != nil {
		t.Fatalf("mkdir of the jail root: %v", err)
	}
	err := mmach.Chroot(thread, root)
	if errors.Is(err, syscall.EPERM) {
		t.Skip("chroot requires privileges")
	}
	if err != nil {
		t.Fatalf("chroot: %v", err)
	}
	if err := thread.Chdir(rsyscall.Path("/")); err != nil {
		t.Fatalf("chdir inside the jail: %v", err)
	}
	if err := thread.Mkdir(rsyscall.Path("/inside")); err != nil {
		t.Fatalf("mkdir inside the jail: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "inside")); err != nil {
		t.Fatalf("directory created in the chroot is not at %s: %v", filepath.Join(root, "inside"), err)
	}
}

// TestPivotRoot checks that pivot_root executes and reports a kernel errno;
// unprivileged callers get EPERM, privileged callers without a suitable
// mount layout get EINVAL or EBUSY.
func TestPivotRoot(t *testing.T) {
	thread := rsyscall.UseThread(t)
	tmp := t.TempDir()
	newRoot := filepath.Join(tmp, "newroot")
	putOld := filepath.Join(newRoot, "old")
	if err := os.MkdirAll(putOld, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	err := mmach.PivotRoot(thread, newRoot, putOld)
	if err == nil {
		// Privileged: the pivot really happened; the thread's mount tree is
		// pivoted, so nothing further is asserted on it.
		return
	}
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		t.Fatalf("pivot_root error is not a syscall errno: %v", err)
	}
	switch errno {
	case syscall.EPERM:
		t.Skip("pivot_root requires privileges")
	case syscall.EINVAL, syscall.EBUSY:
		// Expected without a prepared mount tree.
	default:
		t.Fatalf("pivot_root returned unexpected errno: %v", err)
	}
}

// TestPrctlName round-trips the comm name on the local thread with the test
// goroutine locked to one OS thread, since comm is a per-thread property.
func TestPrctlNameLocal(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := mmach.PrctlGetName(rsyscall.LocalThread)
	if err != nil {
		t.Fatalf("prctl get name: %v", err)
	}
	t.Cleanup(func() { _ = mmach.PrctlSetName(rsyscall.LocalThread, orig) })
	if err := mmach.PrctlSetName(rsyscall.LocalThread, "mmach-local"); err != nil {
		t.Fatalf("prctl set name: %v", err)
	}
	got, err := mmach.PrctlGetName(rsyscall.LocalThread)
	if err != nil {
		t.Fatalf("prctl get name: %v", err)
	}
	if got != "mmach-local" {
		t.Fatalf("comm name = %q, want %q", got, "mmach-local")
	}
	if err := mmach.PrctlSetName(rsyscall.LocalThread, strings.Repeat("x", 16)); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("oversized name error = %v, want EINVAL", err)
	}
}

// TestPrctlGeneric runs a value-argument option round trip on a remote
// thread: dumpable is a process-wide property, so the multithreaded server
// answers it consistently.
func TestPrctlGeneric(t *testing.T) {
	thread := rsyscall.UseThread(t)
	setDumpable := func(v uintptr) {
		t.Helper()
		if _, err := mmach.Prctl(thread, mmach.PR_SET_DUMPABLE, v); err != nil {
			t.Fatalf("prctl set dumpable: %v", err)
		}
	}
	getDumpable := func() uintptr {
		t.Helper()
		v, err := mmach.Prctl(thread, mmach.PR_GET_DUMPABLE)
		if err != nil {
			t.Fatalf("prctl get dumpable: %v", err)
		}
		return v
	}
	setDumpable(0)
	if got := getDumpable(); got != 0 {
		t.Fatalf("dumpable = %d, want 0", got)
	}
	setDumpable(1)
	if got := getDumpable(); got != 1 {
		t.Fatalf("dumpable = %d, want 1", got)
	}
	if _, err := mmach.Prctl(thread, mmach.PR_SET_NAME); err == nil {
		t.Fatal("generic prctl accepted the comm option; want an error pointing at the name helpers")
	}
	if _, err := mmach.Prctl(thread, mmach.PR_GET_DUMPABLE, 1, 2, 3, 4, 5); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("prctl with five args error = %v, want EINVAL", err)
	}
}

// TestPrctlGenericLocal runs the same dumpable round trip locally.
func TestPrctlGenericLocal(t *testing.T) {
	if _, err := mmach.Prctl(rsyscall.LocalThread, mmach.PR_SET_DUMPABLE, 1); err != nil {
		t.Fatalf("prctl set dumpable: %v", err)
	}
	t.Cleanup(func() { _, _ = mmach.Prctl(rsyscall.LocalThread, mmach.PR_SET_DUMPABLE, 1) })
	v, err := mmach.Prctl(rsyscall.LocalThread, mmach.PR_GET_DUMPABLE)
	if err != nil || v != 1 {
		t.Fatalf("dumpable = (%d, %v), want 1, nil", v, err)
	}
}

// TestPrlimitRemote reads RLIMIT_NOFILE, sets it back unchanged, and
// verifies the old values round-trip.
func TestPrlimitRemote(t *testing.T) {
	thread := rsyscall.UseThread(t)
	var old mmach.Rlimit
	if err := mmach.Prlimit(thread, mmach.RLIMIT_NOFILE, nil, &old); err != nil {
		t.Fatalf("prlimit get: %v", err)
	}
	if old.Cur == 0 || old.Max < old.Cur {
		t.Fatalf("nofile limit looks wrong: soft=%d hard=%d", old.Cur, old.Max)
	}
	same := mmach.Rlimit{Cur: old.Cur, Max: old.Max}
	if err := mmach.Prlimit(thread, mmach.RLIMIT_NOFILE, &same, nil); err != nil {
		t.Fatalf("prlimit set: %v", err)
	}
	var again mmach.Rlimit
	if err := mmach.Prlimit(thread, mmach.RLIMIT_NOFILE, nil, &again); err != nil {
		t.Fatalf("prlimit get: %v", err)
	}
	if again != same {
		t.Fatalf("limit after set = %+v, want %+v", again, same)
	}
}

// TestPrlimitLocal mirrors the remote round trip on this process.
func TestPrlimitLocal(t *testing.T) {
	var old mmach.Rlimit
	if err := mmach.Prlimit(rsyscall.LocalThread, mmach.RLIMIT_NOFILE, nil, &old); err != nil {
		t.Fatalf("prlimit get: %v", err)
	}
	same := mmach.Rlimit{Cur: old.Cur, Max: old.Max}
	if err := mmach.Prlimit(rsyscall.LocalThread, mmach.RLIMIT_NOFILE, &same, nil); err != nil {
		t.Fatalf("prlimit set: %v", err)
	}
	var again mmach.Rlimit
	if err := mmach.Prlimit(rsyscall.LocalThread, mmach.RLIMIT_NOFILE, nil, &again); err != nil {
		t.Fatalf("prlimit get: %v", err)
	}
	if again != same {
		t.Fatalf("limit after set = %+v, want %+v", again, same)
	}
}

// TestSchedAffinityRemote reads the server's CPU mask, sets the same mask
// back, and reads it again; every server thread starts with the same
// inherited mask, so the comparison is stable across thread migration. An
// empty set is rejected by the kernel.
func TestSchedAffinityRemote(t *testing.T) {
	thread := rsyscall.UseThread(t)
	cpus, err := mmach.SchedGetAffinity(thread)
	if err != nil {
		t.Fatalf("sched_getaffinity: %v", err)
	}
	if len(cpus) == 0 {
		t.Fatal("empty affinity mask")
	}
	if err := mmach.SchedSetAffinity(thread, cpus); err != nil {
		t.Fatalf("sched_setaffinity: %v", err)
	}
	again, err := mmach.SchedGetAffinity(thread)
	if err != nil {
		t.Fatalf("sched_getaffinity: %v", err)
	}
	if len(again) != len(cpus) {
		t.Fatalf("affinity mask after set = %v, want %v", again, cpus)
	}
	for i := range cpus {
		if again[i] != cpus[i] {
			t.Fatalf("affinity mask after set = %v, want %v", again, cpus)
		}
	}
	requireErrno(t, syscall.EINVAL, mmach.SchedSetAffinity(thread, nil))
	requireErrno(t, syscall.EINVAL, mmach.SchedSetAffinity(thread, mmach.CPUSet{1 << 20}))
}

// TestSchedAffinityLocal round-trips this process's affinity mask.
func TestSchedAffinityLocal(t *testing.T) {
	cpus, err := mmach.SchedGetAffinity(rsyscall.LocalThread)
	if err != nil {
		t.Fatalf("sched_getaffinity: %v", err)
	}
	if len(cpus) == 0 {
		t.Fatal("empty affinity mask")
	}
	if err := mmach.SchedSetAffinity(rsyscall.LocalThread, cpus); err != nil {
		t.Fatalf("sched_setaffinity: %v", err)
	}
	again, err := mmach.SchedGetAffinity(rsyscall.LocalThread)
	if err != nil {
		t.Fatalf("sched_getaffinity: %v", err)
	}
	if len(again) != len(cpus) {
		t.Fatalf("affinity mask after set = %v, want %v", again, cpus)
	}
	for i := range cpus {
		if again[i] != cpus[i] {
			t.Fatalf("affinity mask after set = %v, want %v", again, cpus)
		}
	}
}

// TestSchedYield yields on both the local thread and a server thread.
func TestSchedYield(t *testing.T) {
	if err := mmach.SchedYield(rsyscall.LocalThread); err != nil {
		t.Fatalf("sched_yield local: %v", err)
	}
	thread := rsyscall.UseThread(t)
	if err := mmach.SchedYield(thread); err != nil {
		t.Fatalf("sched_yield remote: %v", err)
	}
}

// TestNice raises the server's nice value by one; each Nice call performs
// its set and read on one server thread, so the returned value is that
// thread's previous nice plus the increment.
func TestNiceRemote(t *testing.T) {
	thread := rsyscall.UseThread(t)
	base, err := mmach.Nice(thread, 0)
	if err != nil {
		t.Fatalf("nice: %v", err)
	}
	raised, err := mmach.Nice(thread, 1)
	if err != nil {
		t.Fatalf("nice: %v", err)
	}
	if raised != base+1 {
		t.Fatalf("nice after +1 = %d, want %d", raised, base+1)
	}
	again, err := mmach.Nice(thread, 0)
	if err != nil {
		t.Fatalf("nice: %v", err)
	}
	if again < base {
		t.Fatalf("nice = %d, must not have dropped below %d", again, base)
	}
}

// TestNiceLocal checks the same increment on the local thread.
func TestNiceLocal(t *testing.T) {
	base, err := mmach.Nice(rsyscall.LocalThread, 0)
	if err != nil {
		t.Fatalf("nice: %v", err)
	}
	raised, err := mmach.Nice(rsyscall.LocalThread, 1)
	if err != nil {
		t.Fatalf("nice: %v", err)
	}
	if raised != base+1 {
		t.Fatalf("nice after +1 = %d, want %d", raised, base+1)
	}
}

// TestNilThread checks the nil-thread guards.
func TestNilThread(t *testing.T) {
	want := "rsyscall/mmach: nil thread"
	if _, err := mmach.Mmap(nil, nil, 4096, mmach.PROT_READ, mmach.MAP_PRIVATE|mmach.MAP_ANONYMOUS, nil, 0); err == nil || err.Error() != want {
		t.Fatalf("Mmap(nil) error = %v, want %q", err, want)
	}
	if err := mmach.Munmap(nil, 0, 4096); err == nil || err.Error() != want {
		t.Fatalf("Munmap(nil) error = %v, want %q", err, want)
	}
	if err := mmach.Chroot(nil, "/"); err == nil || err.Error() != want {
		t.Fatalf("Chroot(nil) error = %v, want %q", err, want)
	}
	if _, err := mmach.Clone(nil); err == nil || err.Error() != want {
		t.Fatalf("Clone(nil) error = %v, want %q", err, want)
	}
}
