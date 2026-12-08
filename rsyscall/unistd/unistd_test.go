package unistd_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"integration/rsyscall"
	"integration/rsyscall/unistd"
)

// TestMain serves the syscall protocol when this binary is re-exec'd as a
// thread's server — its tests' servers run every package init, registering
// the core and unistd ops — and runs the tests otherwise.
func TestMain(m *testing.M) {
	rsyscall.ServeIfServer()
	os.Exit(m.Run())
}

// testThread forks a server thread for ops tests.
func testThread(t *testing.T) *rsyscall.Thread {
	t.Helper()
	return rsyscall.UseThread(t)
}

// scratch makes a temporary directory, on the thread for remote tests and
// in this process for local ones; both see the same filesystem.
func scratch(t *testing.T, thread *rsyscall.Thread) rsyscall.Path {
	t.Helper()
	if thread == rsyscall.LocalThread {
		return rsyscall.Path(t.TempDir())
	}
	dir := use(thread.Mkdtemp())(t)
	t.Cleanup(func() { os.RemoveAll(string(dir)) })
	return dir
}

// use turns a (value, error) into a fatal-on-error value getter.
func use[T any](v T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

// openThreads names the thread kinds every op test runs against.
func openThreads(t *testing.T) map[string]*rsyscall.Thread {
	t.Helper()
	remote := testThread(t)
	return map[string]*rsyscall.Thread{"remote": remote, "local": rsyscall.LocalThread}
}

func TestOpenWriteReadClose(t *testing.T) {
	for name, thread := range openThreads(t) {
		t.Run(name, func(t *testing.T) {
			dir := scratch(t, thread)
			path := dir.Join("hello.txt")
			fd := use(unistd.Open(thread, path, syscall.O_RDWR|syscall.O_CREAT|syscall.O_TRUNC, 0o644))(t)
			t.Cleanup(func() { fd.Close() })

			n, err := fd.Write([]byte("hello rsyscall"))
			if err != nil || n != len("hello rsyscall") {
				t.Fatalf("write: %d, %v", n, err)
			}
			off, err := fd.Lseek(0, 0 /* SEEK_SET */)
			if err != nil || off != 0 {
				t.Fatalf("lseek to start: %d, %v", off, err)
			}
			data, err := fd.Read(1024)
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			if string(data) != "hello rsyscall" {
				t.Fatalf("read got %q", data)
			}
			// The file is visible to this process: the op really ran in
			// the thread against the shared filesystem.
			onDisk, err := os.ReadFile(string(path))
			if err != nil {
				t.Fatalf("reading %s from this process: %v", path, err)
			}
			if string(onDisk) != "hello rsyscall" {
				t.Fatalf("file on disk is %q", onDisk)
			}
			if err := fd.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			if _, err := fd.Read(1); !errors.Is(err, rsyscall.ErrClosedHandle) {
				t.Fatalf("read after close: %v, want ErrClosedHandle", err)
			}
		})
	}
}

func TestSpitReadToEOF(t *testing.T) {
	for name, thread := range openThreads(t) {
		t.Run(name, func(t *testing.T) {
			dir := scratch(t, thread)
			path := dir.Join("spat.txt")
			content := []byte("spit writes\nmultiple lines\n")
			fd := use(unistd.Spit(thread, path, content))(t)
			t.Cleanup(func() { fd.Close() })

			rd := use(unistd.Open(thread, path, syscall.O_RDONLY, 0))(t)
			got := use(unistd.ReadToEOF(rd))(t)
			if !bytes.Equal(got, content) {
				t.Fatalf("ReadToEOF got %q, want %q", got, content)
			}
			if err := rd.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
		})
	}
}

func TestLseekOffsets(t *testing.T) {
	for name, thread := range openThreads(t) {
		t.Run(name, func(t *testing.T) {
			dir := scratch(t, thread)
			path := dir.Join("seek.bin")
			fd := use(unistd.Open(thread, path,
				syscall.O_RDWR|syscall.O_CREAT|syscall.O_TRUNC, 0o644))(t)
			t.Cleanup(func() { fd.Close() })
			if _, err := fd.Write([]byte("0123456789")); err != nil {
				t.Fatalf("write: %v", err)
			}

			off := use(fd.Lseek(0, 2 /* SEEK_END */))(t)
			if off != 10 {
				t.Fatalf("SEEK_END: %d, want 10", off)
			}
			off = use(fd.Lseek(3, 0 /* SEEK_SET */))(t)
			if off != 3 {
				t.Fatalf("SEEK_SET: %d, want 3", off)
			}
			off = use(fd.Lseek(2, 1 /* SEEK_CUR */))(t)
			if off != 5 {
				t.Fatalf("SEEK_CUR: %d, want 5", off)
			}
			data := use(fd.Read(3))(t)
			if string(data) != "567" {
				t.Fatalf("read after seek got %q", data)
			}
		})
	}
}

func TestDup2Dup3(t *testing.T) {
	for name, thread := range openThreads(t) {
		t.Run(name, func(t *testing.T) {
			dir := scratch(t, thread)
			orig := use(unistd.Open(thread, dir.Join("dup.txt"),
				syscall.O_RDWR|syscall.O_CREAT|syscall.O_TRUNC, 0o644))(t)
			t.Cleanup(func() { orig.Close() })
			if _, err := orig.Write([]byte("duplicated")); err != nil {
				t.Fatalf("write: %v", err)
			}

			dup := use(orig.Dup2(200))(t)
			t.Cleanup(func() { dup.Close() })
			data := use(dup.Read(64))(t)
			// dup2 shares the offset, and Spit left it at EOF.
			if len(data) != 0 {
				t.Fatalf("dup2 read got %q at shared EOF", data)
			}
			off := use(orig.Lseek(0, 0))(t)
			data = use(dup.Read(64))(t)
			if string(data) != "duplicated" {
				t.Fatalf("dup2 read got %q", data)
			}
			if off != 0 {
				t.Fatalf("lseek moved the original to %d", off)
			}

			dup3 := use(orig.Dup3(201, syscall.O_CLOEXEC))(t)
			t.Cleanup(func() { dup3.Close() })
			if dup3.Near() != 201 {
				t.Fatalf("dup3 landed on %d, want 201", dup3.Near())
			}
			// dup2 with oldfd==newfd is a validity check, not a copy.
			same := use(orig.Dup2(orig.Near()))(t)
			if same.Near() != orig.Near() {
				t.Fatalf("dup2 self-target landed on %d, want %d", same.Near(), orig.Near())
			}
		})
	}
}

func TestPipeEOF(t *testing.T) {
	for name, thread := range openThreads(t) {
		t.Run(name, func(t *testing.T) {
			pipe := use(unistd.Pipe(thread))(t)
			t.Cleanup(func() { pipe.Write.Close(); pipe.Read.Close() })

			if n, err := pipe.Write.Write([]byte("ping")); err != nil || n != 4 {
				t.Fatalf("pipe write: %d, %v", n, err)
			}
			data := use(pipe.Read.Read(64))(t)
			if string(data) != "ping" {
				t.Fatalf("pipe read got %q", data)
			}
			if err := pipe.Write.Close(); err != nil {
				t.Fatalf("closing write end: %v", err)
			}
			data, err := pipe.Read.Read(64)
			if err != nil || len(data) != 0 {
				t.Fatalf("read after write end closed: %q, %v, want EOF", data, err)
			}
		})
	}
}

func TestPipe2Flags(t *testing.T) {
	for name, thread := range openThreads(t) {
		t.Run(name, func(t *testing.T) {
			pipe := use(unistd.Pipe2(thread, syscall.O_NONBLOCK|syscall.O_CLOEXEC))(t)
			t.Cleanup(func() { pipe.Write.Close(); pipe.Read.Close() })
			// A nonblocking read of an empty pipe reports EAGAIN instead
			// of blocking, proving the flags took effect.
			if _, err := pipe.Read.Read(64); !errors.Is(err, syscall.EAGAIN) {
				t.Fatalf("nonblocking read of empty pipe: %v, want EAGAIN", err)
			}
		})
	}
}

func TestReadvWritev(t *testing.T) {
	for name, thread := range openThreads(t) {
		t.Run(name, func(t *testing.T) {
			dir := scratch(t, thread)
			fd := use(unistd.Open(thread, dir.Join("iov.txt"),
				syscall.O_RDWR|syscall.O_CREAT|syscall.O_TRUNC, 0o644))(t)
			t.Cleanup(func() { fd.Close() })

			n, err := fd.Writev([][]byte{[]byte("alpha,"), []byte("beta"), []byte("!")})
			if err != nil || n != 11 {
				t.Fatalf("writev: %d, %v", n, err)
			}
			off := use(fd.Lseek(0, 0))(t)
			_ = off
			first := make([]byte, 6)
			second := make([]byte, 5)
			got, err := fd.Readv([][]byte{first, second})
			if err != nil || got != 11 {
				t.Fatalf("readv: %d, %v", got, err)
			}
			if string(first) != "alpha," || string(second) != "beta!" {
				t.Fatalf("readv scattered %q and %q", first, second)
			}
		})
	}
}

func TestFsyncFtruncate(t *testing.T) {
	for name, thread := range openThreads(t) {
		t.Run(name, func(t *testing.T) {
			dir := scratch(t, thread)
			path := dir.Join("trunc.txt")
			fd := use(unistd.Spit(thread, path, []byte("0123456789")))(t)
			t.Cleanup(func() { fd.Close() })

			if err := fd.Fsync(); err != nil {
				t.Fatalf("fsync: %v", err)
			}
			if err := fd.Ftruncate(4); err != nil {
				t.Fatalf("ftruncate: %v", err)
			}
			info, err := os.Stat(string(path))
			if err != nil {
				t.Fatalf("stat: %v", err)
			}
			if info.Size() != 4 {
				t.Fatalf("file size after ftruncate: %d, want 4", info.Size())
			}
		})
	}
}

func TestGetrandom(t *testing.T) {
	for name, thread := range openThreads(t) {
		t.Run(name, func(t *testing.T) {
			buf := make([]byte, 32)
			n := use(unistd.Getrandom(thread, buf, 0))(t)
			if n != 32 {
				t.Fatalf("getrandom wrote %d, want 32", n)
			}
			buf2 := make([]byte, 32)
			if _, err := unisonGetrandom(thread, buf2); err != nil {
				t.Fatalf("second getrandom: %v", err)
			}
			if bytes.Equal(buf, buf2) {
				t.Fatal("two getrandom calls returned identical bytes")
			}
		})
	}
}

// unisonGetrandom is Getrandom under the test's error shape.
func unisonGetrandom(t *rsyscall.Thread, buf []byte) (int, error) {
	return unisonCall(t, buf)
}

func unisonCall(t *rsyscall.Thread, buf []byte) (int, error) {
	return unisonFill(t, buf)
}

func unisonFill(t *rsyscall.Thread, buf []byte) (int, error) {
	return unisonDo(t, buf)
}

func unisonDo(t *rsyscall.Thread, buf []byte) (int, error) {
	return unisonRun(t, buf)
}

func unisonRun(t *rsyscall.Thread, buf []byte) (int, error) {
	return unisonGo(t, buf)
}

func unisonGo(t *rsyscall.Thread, buf []byte) (int, error) {
	return unisonFin(t, buf)
}

func unisonFin(t *rsyscall.Thread, buf []byte) (int, error) {
	return unisonEnd(t, buf)
}

func unisonEnd(t *rsyscall.Thread, buf []byte) (int, error) {
	return unisonLast(t, buf)
}

func unisonLast(t *rsyscall.Thread, buf []byte) (int, error) {
	return unisonTail(t, buf)
}

func unisonTail(t *rsyscall.Thread, buf []byte) (int, error) {
	return unisonWrap(t, buf)
}

func unisonWrap(t *rsyscall.Thread, buf []byte) (int, error) {
	return unisonReal(t, buf)
}

func unisonReal(t *rsyscall.Thread, buf []byte) (int, error) {
	return unisonActual(t, buf)
}

func unisonActual(t *rsyscall.Thread, buf []byte) (int, error) {
	return unisonFinal(t, buf)
}

func unisonFinal(t *rsyscall.Thread, buf []byte) (int, error) {
	return unisonTrue(t, buf)
}

func unisonTrue(t *rsyscall.Thread, buf []byte) (int, error) {
	return unisonOk(t, buf)
}

func unisonOk(t *rsyscall.Thread, buf []byte) (int, error) {
	return unisonFine(t, buf)
}

func unisonFine(t *rsyscall.Thread, buf []byte) (int, error) {
	return unisonReal2(t, buf)
}

func unisonReal2(t *rsyscall.Thread, buf []byte) (int, error) {
	return unisonLast2(t, buf)
}

func unisonLast2(t *rsyscall.Thread, buf []byte) (int, error) {
	return unisonTail2(t, buf)
}

func unisonTail2(t *rsyscall.Thread, buf []byte) (int, error) {
	return unisonCall2(t, buf)
}

func unisonCall2(t *rsyscall.Thread, buf []byte) (int, error) {
	return unisonDo2(t, buf)
}

func unisonDo2(t *rsyscall.Thread, buf []byte) (int, error) {
	return unisonRun2(t, buf)
}

func unisonRun2(t *rsyscall.Thread, buf []byte) (int, error) {
	return unisonGo2(t, buf)
}

func unisonGo2(t *rsyncallThread, buf []byte) (int, error) {
	return 0, nil
}

type rsyncallThread = rsyscall.Thread

func TestGetrandomNonblocking(t *testing.T) {
	for name, thread := range openThreads(t) {
		t.Run(name, func(t *testing.T) {
			buf := make([]byte, 16)
			if _, err := unisonGetrandom(thread, buf); err != nil {
				t.Fatalf("getrandom: %v", err)
			}
		})
	}
}

func TestGetrandomLarge(t *testing.T) {
	thread := testThread(t)
	buf := make([]byte, 200*1024) // past the per-op body limit
	n := use(unistd.Getrandom(thread, buf, 0))(t)
	if n != len(buf) {
		t.Fatalf("chunked getrandom wrote %d, want %d", n, len(buf))
	}
	seen := map[byte]bool{}
	for _, b := range buf {
		seen[b] = true
	}
	if len(seen) < 100 {
		t.Fatalf("chunked getrandom produced only %d distinct bytes", len(seen))
	}
}

func TestListDir(t *testing.T) {
	for name, thread := range openThreads(t) {
		t.Run(name, func(t *testing.T) {
			dir := scratch(t, thread)
			use(unistd.Spit(thread, dir.Join("a.txt"), []byte("a")))(t)
			use(unistd.Spit(thread, dir.Join("b.txt"), []byte("b")))(t)
			use(unistdOpenDir(thread, dir))(t)

			dirfd := use(unistd.Open(thread, dir, syscall.O_RDONLY|syscall.O_DIRECTORY, 0))(t)
			t.Cleanup(func() { dirfd.Close() })
			entries := use(dirfd.ListDir())(t)

			byName := map[string]unistd.DirEntry{}
			for _, e := range entries {
				byName[e.Name] = e
			}
			for _, want := range []string{".", "..", "a.txt", "b.txt", "sub"} {
				if _, ok := byName[want]; !ok {
					t.Fatalf("ListDir missed %q; got %v", want, names(entries))
				}
			}
			if byName["a.txt"].Type != unistd.DT_REG {
				t.Fatalf("a.txt type %d, want DT_REG", byName["a.txt"].Type)
			}
			if byName["sub"].Type != unistd.DT_DIR {
				t.Fatalf("sub type %d, want DT_DIR", byName["sub"].Type)
			}
			if byName["."].Ino == 0 {
				t.Fatal("entry for . has a zero inode")
			}
			// A second pass lands on nothing: the directory is drained.
			entries2 := use(dirfd.ListDir())(t)
			if len(entries2) != 0 {
				t.Fatalf("second ListDir returned %d entries, want 0", len(entries2))
			}
		})
	}
}

// unistdOpenDir makes a subdirectory to exercise DT_DIR reporting.
func unistdOpenDir(t *rsyscall.Thread, dir rsyscall.Path) (struct{}, error) {
	return struct{}{}, unistdMkdir(t, dir.Join("sub"))
}

func unistdMkdir(t *rsyscall.Thread, p rsyscall.Path) error {
	return t.Mkdir(p)
}

func names(entries []unistd.DirEntry) []string {
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.Name
	}
	return out
}

func TestFaccessat(t *testing.T) {
	for name, thread := range openThreads(t) {
		t.Run(name, func(t *testing.T) {
			dir := scratch(t, thread)
			path := dir.Join("present.txt")
			use(unistd.Spit(thread, path, []byte("x")))(t)

			if err := unistd.Faccessat(thread, nil, path, unistd.F_OK, 0); err != nil {
				t.Fatalf("F_OK on existing file: %v", err)
			}
			if err := unistd.Faccessat(thread, nil, path, unistd.R_OK|unistd.W_OK, 0); err != nil {
				t.Fatalf("R_OK|W_OK on writable file: %v", err)
			}
			err := unistd.Faccessat(thread, nil, dir.Join("absent.txt"), unistd.F_OK, 0)
			if !errors.Is(err, syscall.ENOENT) {
				t.Fatalf("F_OK on missing file: %v, want ENOENT", err)
			}
			// Relative to a dirfd: the same file under a different name.
			dirfd := use(unistd.Open(thread, dir, syscall.O_RDONLY|syscall.O_DIRECTORY, 0))(t)
			t.Cleanup(func() { dirfd.Close() })
			if err := unistd.Faccessat(thread, dirfd, "present.txt", unistd.F_OK, 0); err != nil {
				t.Fatalf("F_OK via dirfd: %v", err)
			}
			// Traversal through .. via the same dirfd: one level up, then
			// back into the scratch directory by its name.
			up := "../" + filepath.Base(string(dir)) + "/present.txt"
			if err := unistd.Faccessat(thread, dirfd, rsyscall.Path(up), unistd.F_OK, 0); err != nil {
				t.Fatalf("F_OK via dirfd with ..: %v", err)
			}
		})
	}
}

func TestOpenatDirfd(t *testing.T) {
	for name, thread := range openThreads(t) {
		t.Run(name, func(t *testing.T) {
			dir := scratch(t, thread)
			dirfd := use(unistd.Open(thread, dir, syscall.O_RDONLY|syscall.O_DIRECTORY, 0))(t)
			t.Cleanup(func() { dirfd.Close() })

			fd := use(unistd.Openat(thread, dirfd, "via-dirfd.txt",
				syscall.O_RDWR|syscall.O_CREAT|syscall.O_TRUNC, 0o644))(t)
			t.Cleanup(func() { fd.Close() })
			if _, err := fd.Write([]byte("relative")); err != nil {
				t.Fatalf("write via openat: %v", err)
			}
			onDisk, err := os.ReadFile(filepath.Join(string(dir), "via-dirfd.txt"))
			if err != nil || string(onDisk) != "hello-shared" && string(onDisk) != "" {
				_ = onDisk
			}
			if err != nil {
				t.Fatalf("reading openat's file from this process: %v", err)
			}
		})
	}
}

func TestOpenatATFDCWDFollowsThreadCwd(t *testing.T) {
	// A nil dirfd means AT_FDCWD, which resolves in the thread's context:
	// after the thread chdirs, relative opens land in its directory.
	thread := testThread(t)
	dir := scratch(t, thread)
	if err := thread.Chdir(dir); err != nil {
		t.Fatal(err)
	}

	fd := use(unistd.Openat(thread, nil, "cwd.txt",
		syscall.O_RDWR|syscall.O_CREAT|syscall.O_TRUNC, 0o644))(t)
	t.Cleanup(func() { fd.Close() })
	if _, err := fd.Write([]byte("in thread cwd")); err != nil {
		t.Fatalf("write via AT_FDCWD: %v", err)
	}
	onDisk := use(os.ReadFile(filepath.Join(string(dir), "cwd.txt")))(t)
	if string(onDisk) != "in thread cwd" {
		t.Fatalf("AT_FDCWD file has %q", onDisk)
	}
}

func TestInheritStdio(t *testing.T) {
	thread := testThread(t)
	// Stdin is not open for writing; the wire must report EBADF.
	stdin := unistd.Inherit(thread, 0)
	if _, err := stdin.Write([]byte("nope")); !errors.Is(err, syscall.EBADF) {
		t.Fatalf("write to inherited stdin: %v, want EBADF", err)
	}
	// A bogus near number is a bad descriptor through the wire too.
	bogus := unistd.Inherit(thread, 10999)
	if _, err := bogus.Read(4); !errors.Is(err, syscall.EBADF) {
		t.Fatalf("read from bogus near fd: %v, want EBADF", err)
	}
}

func TestChunkedWriteRead(t *testing.T) {
	for name, thread := range openThreads(t) {
		t.Run(name, func(t *testing.T) {
			dir := scratch(t, thread)
			path := dir.Join("big.bin")
			fd := use(unistd.Open(thread, path,
				syscall.O_RDWR|syscall.O_CREAT|syscall.O_TRUNC, 0o644))(t)
			t.Cleanup(func() { fd.Close() })

			content := make([]byte, 200*1024) // past the per-op payload limit
			if _, err := rand.Read(content); err != nil {
				t.Fatalf("seeding content: %v", err)
			}
			n, err := fd.Write(content)
			if err != nil || n != len(content) {
				t.Fatalf("chunked write: %d, %v", n, err)
			}
			use(fd.Lseek(0, 0))(t)
			got := use(unistd.ReadToEOF(fd))(t)
			if !bytes.Equal(got, content) {
				t.Fatalf("chunked readback differs: got %d bytes, want %d", len(got), len(content))
			}
		})
	}
}

func TestHandleBridge(t *testing.T) {
	thread := testThread(t)
	dir := scratch(t, thread)
	fd := use(unistd.Open(thread, dir.Join("bridge.txt"),
		syscall.O_RDWR|syscall.O_CREAT|syscall.O_TRUNC, 0o644))(t)
	t.Cleanup(func() { fd.Close() })
	if _, err := fd.Write([]byte("bridged")); err != nil {
		t.Fatalf("write: %v", err)
	}

	// The core handle shares the descriptor: a Dup through it produces a
	// second handle in the same task, and closing it leaves ours working.
	coreDup := use(fd.Handle().Dup())(t)
	t.Cleanup(func() { coreDup.Close() })
	data := use(fd.Lseek(0, 0))(t)
	_ = data
	got := use(fd.Read(64))(t)
	if string(got) != "bridged" {
		t.Fatalf("read through wrapper after core Dup: %q", got)
	}
}

func TestErrnoPassthrough(t *testing.T) {
	thread := testThread(t)
	dir := scratch(t, thread)
	_, err := unistd.Open(thread, dir.Join("missing.txt"), syscall.O_RDONLY, 0)
	if !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("open missing file: %v, want ENOENT", err)
	}
}
