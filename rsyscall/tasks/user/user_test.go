//go:build linux

package user_test

import (
	"errors"
	"os"
	"reflect"
	"syscall"
	"testing"

	"integration/rsyscall"
	"integration/rsyscall/tasks/user"
)

// newServerThread hands the test a cloned server thread of its own, to
// keep the unshare's effects off the base thread NewTestThread hands out.
func newServerThread(t *testing.T) *rsyscall.Thread {
	t.Helper()
	thread := rsyscall.UseThread(t)
	child, err := thread.Clone()
	if err != nil {
		t.Fatalf("cloning server thread: %v", err)
	}
	t.Cleanup(func() { _ = child.Exit() })
	return child
}

// unprivilegedUsernsUnavailable reports whether err means this environment
// offers no unprivileged user namespaces, as opposed to a bug in the flow:
// EPERM when sysctl-gated off, ENOSPC when the namespace quota is zero,
// ENOSYS on ancient kernels, EACCES under restrictive seccomp policies.
func unprivilegedUsernsUnavailable(err error) bool {
	return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) ||
		errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.ENOSPC)
}

func TestUnshareUserMapsRootInsideNamespace(t *testing.T) {
	thread := newServerThread(t)
	realUID, realGID := os.Getuid(), os.Getgid()

	if err := user.UnshareUser(thread); err != nil {
		if unprivilegedUsernsUnavailable(err) {
			t.Skipf("unprivileged user namespaces unavailable: %v", err)
		}
		t.Fatalf("unshare-user: %v", err)
	}

	// A successful reply for this request can only come from the
	// re-exec'd server — the pre-unshare server sent no reply, it handed
	// the connection to its child and exited — so the server's identity
	// below is also the proof of the re-exec.
	info, err := user.Info(thread)
	if err != nil {
		t.Fatalf("info after unshare-user: %v", err)
	}
	if info.UID != 0 || info.GID != 0 {
		t.Fatalf("server inside the namespace runs as uid %d gid %d, want 0/0", info.UID, info.GID)
	}
	if want := []user.MapLine{{Inside: 0, Outside: uint32(realUID), Count: 1}}; !reflect.DeepEqual(info.UIDMap, want) {
		t.Fatalf("uid map inside the namespace is %v, want %v", info.UIDMap, want)
	}
	if want := []user.MapLine{{Inside: 0, Outside: uint32(realGID), Count: 1}}; !reflect.DeepEqual(info.GIDMap, want) {
		t.Fatalf("gid map inside the namespace is %v, want %v", info.GIDMap, want)
	}

	// The re-exec'd server serves normal traffic; the directory it creates
	// lands on disk owned by the real uid, through the 0 → real-uid map.
	if p, err := thread.Mkdtemp(); err != nil {
		t.Fatalf("mkdtemp on the re-exec'd server: %v", err)
	} else {
		t.Logf("mkdtemp inside the namespace: %v", p)
	}
}

func TestUnshareUserIsOneShot(t *testing.T) {
	thread := newServerThread(t)
	if err := user.UnshareUser(thread); err != nil {
		if unprivilegedUsernsUnavailable(err) {
			t.Skipf("unprivileged user namespaces unavailable: %v", err)
		}
		t.Fatalf("unshare-user: %v", err)
	}
	// A second call nests a namespace whose parent is the first one, where
	// the outside id is no longer mapped, so the map write fails cleanly
	// and the thread stays usable on its current server.
	if err := user.UnshareUser(thread); err == nil {
		t.Fatal("second unshare-user succeeded; want a clean failure at the map write")
	}
	if _, err := user.Info(thread); err != nil {
		t.Fatalf("thread unusable after the failed second unshare: %v", err)
	}
}

func TestInfoOnFreshThreadMatchesThisNamespace(t *testing.T) {
	thread := newServerThread(t)
	info, err := user.Info(thread)
	if err != nil {
		t.Fatalf("info on a fresh thread: %v", err)
	}
	if info.UID != os.Getuid() || info.GID != os.Getgid() {
		t.Fatalf("fresh server runs as uid %d gid %d, want %d/%d", info.UID, info.GID, os.Getuid(), os.Getgid())
	}
	local, err := user.Info(rsyscall.LocalThread)
	if err != nil {
		t.Fatalf("local info: %v", err)
	}
	// The fresh server was fork+exec'd from this process, so it reports
	// this process's namespace — whatever mapping this environment runs in.
	if !reflect.DeepEqual(info.UIDMap, local.UIDMap) || !reflect.DeepEqual(info.GIDMap, local.GIDMap) {
		t.Fatalf("fresh server maps %+v/%+v, want this process's %+v/%+v",
			info.UIDMap, info.GIDMap, local.UIDMap, local.GIDMap)
	}
}

func TestUnshareUserOnLocalThreadFails(t *testing.T) {
	if err := user.UnshareUser(rsyscall.LocalThread); err == nil {
		t.Fatal("unshare-user on the local thread succeeded; want an error: it has no server to re-exec")
	}
}

func TestInfoOnLocalThread(t *testing.T) {
	info, err := user.Info(rsyscall.LocalThread)
	if err != nil {
		t.Fatalf("local info: %v", err)
	}
	if info.UID != os.Getuid() || info.GID != os.Getgid() {
		t.Fatalf("local info reports uid %d gid %d, want %d/%d", info.UID, info.GID, os.Getuid(), os.Getgid())
	}
}
