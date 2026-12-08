//go:build linux

package inotify_test

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"integration/rsyscall"
	"integration/rsyscall/inotify"
)

// waitForEvent receives one event or fails after a generous timeout.
func waitForEvent(t *testing.T, ch <-chan inotify.Event) inotify.Event {
	t.Helper()
	select {
	case ev := <-ch:
		return ev
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for an inotify event")
		return inotify.Event{}
	}
}

func TestWatchCreateDelete(t *testing.T) {
	dir := t.TempDir()
	w, err := inotify.Watch(dir, inotify.IN_CREATE|inotify.IN_DELETE)
	if err != nil {
		t.Fatalf("watch: %v", err)
	}
	defer w.Close()

	if err := os.WriteFile(filepath.Join(dir, "a"), []byte("x"), 0o644); err != nil {
		t.Fatalf("creating file: %v", err)
	}
	ev := waitForEvent(t, w.Events())
	if ev.Mask != inotify.IN_CREATE || ev.Name != "a" {
		t.Fatalf("create event: got mask %#x name %q, want IN_CREATE \"a\"", ev.Mask, ev.Name)
	}

	if err := os.Remove(filepath.Join(dir, "a")); err != nil {
		t.Fatalf("removing file: %v", err)
	}
	ev = waitForEvent(t, w.Events())
	if ev.Mask != inotify.IN_DELETE || ev.Name != "a" {
		t.Fatalf("delete event: got mask %#x name %q, want IN_DELETE \"a\"", ev.Mask, ev.Name)
	}
}

func TestWatchIsdirFlag(t *testing.T) {
	dir := t.TempDir()
	w, err := inotify.Watch(dir, inotify.IN_CREATE|inotify.IN_ISDIR)
	if err != nil {
		t.Fatalf("watch: %v", err)
	}
	defer w.Close()

	sub := filepath.Join(dir, "subdir")
	if err := os.Mkdir(sub, 0o777); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	ev := waitForEvent(t, w.Events())
	if ev.Mask != inotify.IN_CREATE|inotify.IN_ISDIR || ev.Name != "subdir" {
		t.Fatalf("mkdir event: got mask %#x name %q, want IN_CREATE|IN_ISDIR \"subdir\"", ev.Mask, ev.Name)
	}
}

func TestWatchMoveCookie(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	w, err := inotify.Watch(dir, inotify.IN_MOVED_FROM|inotify.IN_MOVED_TO)
	if err != nil {
		t.Fatalf("watch: %v", err)
	}
	defer w.Close()

	if err := os.Rename(filepath.Join(dir, "a"), filepath.Join(dir, "b")); err != nil {
		t.Fatalf("rename: %v", err)
	}
	from := waitForEvent(t, w.Events())
	to := waitForEvent(t, w.Events())
	if from.Mask != inotify.IN_MOVED_FROM || from.Name != "a" || to.Mask != inotify.IN_MOVED_TO || to.Name != "b" {
		t.Fatalf("move events: from %+v, to %+v", from, to)
	}
	if from.Cookie == 0 || from.Cookie != to.Cookie {
		t.Fatalf("move cookies not linked: %d vs %d", from.Cookie, to.Cookie)
	}
}

func TestWatchNonexistentPathErrno(t *testing.T) {
	if _, err := inotify.Watch(filepath.Join(t.TempDir(), "missing"), inotify.IN_CREATE); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("watch on missing path: got %v, want ENOENT", err)
	}
	// IN_ONLYDIR rejects non-directories with ENOTDIR.
	file := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := inotify.Watch(file, inotify.IN_OPEN|inotify.IN_ONLYDIR); !errors.Is(err, syscall.ENOTDIR) {
		t.Fatalf("watch on file with IN_ONLYDIR: got %v, want ENOTDIR", err)
	}
}

func TestOneshotRemovesWatch(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "f")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	w, err := inotify.Watch(dir, inotify.IN_OPEN|inotify.IN_ONESHOT)
	if err != nil {
		t.Fatalf("watch: %v", err)
	}
	defer w.Close()

	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	ev := waitForEvent(t, w.Events())
	if ev.Mask != inotify.IN_OPEN {
		t.Fatalf("open event: got mask %#x, want IN_OPEN", ev.Mask)
	}
	// The watch removed itself after the first event, so the kernel queues
	// IN_IGNORED for it.
	ev = waitForEvent(t, w.Events())
	if ev.Mask != inotify.IN_IGNORED || ev.Wd != 1 {
		t.Fatalf("post-oneshot event: got %+v, want IN_IGNORED on wd 1", ev)
	}
}

func TestWatchCloseStopsPump(t *testing.T) {
	w, err := inotify.Watch(t.TempDir(), inotify.IN_OPEN)
	if err != nil {
		t.Fatalf("watch: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	// Close is idempotent, and the event channel is closed afterwards.
	if err := w.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	select {
	case ev, ok := <-w.Events():
		if ok {
			t.Fatalf("event after close: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("event channel still open after close")
	}
}

func TestInit1UseAfterClose(t *testing.T) {
	inst, err := inotify.Init1(nil, inotify.IN_NONBLOCK)
	if err != nil {
		t.Fatalf("init1: %v", err)
	}
	if err := inst.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := inst.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if _, err := inst.AddWatch(t.TempDir(), inotify.IN_OPEN); !errors.Is(err, rsyscall.ErrClosedHandle) {
		t.Fatalf("add watch after close: got %v, want ErrClosedHandle", err)
	}
}

func TestRemoteThreadRefused(t *testing.T) {
	thread := rsyscall.UseThread(t)
	if _, err := inotify.Init1(thread, 0); !errors.Is(err, inotify.ErrRemoteThread) {
		t.Fatalf("init1 on remote thread: got %v, want ErrRemoteThread", err)
	}
}

func TestThreadContextDirWatchedLocally(t *testing.T) {
	// The watched directory is created in a thread's context via the
	// core's ops; the inotify fd itself lives in this process, which sees
	// the thread's filesystem operations on it.
	thread := rsyscall.UseThread(t)
	dir, err := thread.Mkdtemp()
	if err != nil {
		t.Fatalf("mkdtemp in thread: %v", err)
	}
	w, err := inotify.Watch(string(dir), inotify.IN_CREATE)
	if err != nil {
		t.Fatalf("watch: %v", err)
	}
	defer w.Close()

	if err := thread.Mkdir(dir.Join("made-by-thread")); err != nil {
		t.Fatalf("mkdir in thread: %v", err)
	}
	ev := waitForEvent(t, w.Events())
	if ev.Mask&inotify.IN_CREATE == 0 || ev.Name != "made-by-thread" {
		t.Fatalf("thread mkdir event: got mask %#x name %q", ev.Mask, ev.Name)
	}
	if ev.Mask&inotify.IN_ISDIR == 0 {
		t.Fatalf("mkdir event missing IN_ISDIR: mask %#x", ev.Mask)
	}
}
