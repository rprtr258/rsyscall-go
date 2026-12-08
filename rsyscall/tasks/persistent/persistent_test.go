package persistent_test

import (
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"integration/rsyscall"
	"integration/rsyscall/tasks/persistent"
)

// TestMain starts serving for every way this test binary is re-exec'd: as a
// plain rsyscall server (RSYSCALL_SERVER=1, for NewTestThread), as a
// persistent server (--serve-unix=PATH), and as the detach probe. All
// package inits have run by the time ServeIfServer serves, so the op
// registrations of every imported package are in place. The persistent
// modes run first: a --serve-unix process must enter its own mode even if a
// server env marker is present.
func TestMain(m *testing.M) {
	persistent.ServeIfServer()
	rsyscall.ServeIfServer()
	os.Exit(m.Run())
}

// reapWithin waits for the child to exit and reaps it, failing the test
// when it takes too long. Only children of the test process may be passed:
// threads' servers are reaped by their core reaper instead.
func reapWithin(t *testing.T, pid int, d time.Duration) syscall.WaitStatus {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		var ws syscall.WaitStatus
		wpid, werr := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil)
		if werr == syscall.EINTR {
			continue
		}
		if werr != nil {
			t.Fatalf("waiting for pid %d: %v", pid, werr)
		}
		if wpid == pid {
			return ws
		}
		if time.Now().After(deadline) {
			syscall.Kill(pid, syscall.SIGKILL)
			syscall.Wait4(pid, &ws, 0, nil)
			t.Fatalf("pid %d did not exit within %v", pid, d)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestSpawnDetachReconnect covers the package's headline flow: spawn a
// persistent server, detach it, reconnect, and find the state from before
// the detach — the server pid, the arena memory, and the installed file
// descriptor — intact and usable.
func TestSpawnDetachReconnect(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.sock")
	pt, err := persistent.Spawn(path)
	if err != nil {
		t.Fatalf("spawning persistent server: %v", err)
	}
	pid1, err := pt.Getpid()
	if err != nil {
		t.Fatalf("getpid: %v", err)
	}

	// Arena memory written over the first connection must be readable
	// after the reconnect.
	p, err := pt.Malloc(16)
	if err != nil {
		t.Fatalf("malloc: %v", err)
	}
	if err := pt.Write(p, []byte("persistent-state")); err != nil {
		t.Fatalf("mem write: %v", err)
	}

	// The server gets its own dup of the pipe's write end.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	defer r.Close()
	nears, err := pt.InstallFDs([]*os.File{w})
	if err != nil {
		t.Fatalf("fd install: %v", err)
	}
	w.Close() // the server's dup now owns the pipe's write end
	nearW := nears[0]

	if err := pt.Detach(); err != nil {
		t.Fatalf("detach: %v", err)
	}

	pt2, err := persistent.Dial(path)
	if err != nil {
		t.Fatalf("reconnect after detach: %v", err)
	}
	pid2, err := pt2.Getpid()
	if err != nil {
		t.Fatalf("getpid after reconnect: %v", err)
	}
	if pid2 != pid1 {
		t.Fatalf("reconnected to pid %d, want the same server %d", pid2, pid1)
	}

	got, err := pt2.Read(p, 16)
	if err != nil {
		t.Fatalf("mem read after reconnect: %v", err)
	}
	if string(got) != "persistent-state" {
		t.Fatalf("arena state did not survive reconnect: got %q", got)
	}

	localW, err := pt2.DupFD(nearW)
	if err != nil {
		t.Fatalf("dup of the inherited fd after reconnect: %v", err)
	}
	msg := []byte("via-reconnected-fd")
	if _, err := localW.Write(msg); err != nil {
		t.Fatalf("write through the inherited fd: %v", err)
	}
	localW.Close()
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(r, buf); err != nil {
		t.Fatalf("reading the pipe: %v", err)
	}
	if string(buf) != string(msg) {
		t.Fatalf("inherited fd wrote %q, want %q", buf, msg)
	}

	if err := pt2.Shutdown(); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	ws := reapWithin(t, pid1, 5*time.Second)
	if !ws.Exited() || ws.ExitStatus() != 0 {
		t.Fatalf("server exited %v, want a clean exit", ws)
	}
}

// TestSpawnOnThreadInheritedFD spawns the persistent server by execing it
// on a cloned thread, with the thread carrying a pipe end into the exec'd
// server at fd 3; after reconnecting the fd must still be usable.
func TestSpawnOnThreadInheritedFD(t *testing.T) {
	th := rsyscall.UseThread(t)
	path := filepath.Join(t.TempDir(), "p.sock")

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	defer r.Close()
	// Move the pipe's write end into the thread, so the exec carries it
	// into the server as fd 3; the move closes this process's copy.
	handle, err := rsyscall.LocalThread.InheritFD(int(w.Fd())).MoveTo(th)
	if err != nil {
		t.Fatalf("moving the pipe end into the thread: %v", err)
	}

	pt, err := persistent.SpawnOnThread(th, path, handle)
	if err != nil {
		t.Fatalf("spawn on thread: %v", err)
	}
	if _, err := pt.Getpid(); err != nil {
		t.Fatalf("getpid: %v", err)
	}

	// The exec'd server inherits the pipe end as fd 3; a dup of it must
	// still write into the pipe after the connection died with the exec.
	localW, err := pt.DupFD(3)
	if err != nil {
		t.Fatalf("dup of the exec-inherited fd: %v", err)
	}
	msg := []byte("from-exec-inherited-fd")
	if _, err := localW.Write(msg); err != nil {
		t.Fatalf("write through the inherited fd: %v", err)
	}
	localW.Close()
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(r, buf); err != nil {
		t.Fatalf("reading the pipe: %v", err)
	}
	if string(buf) != string(msg) {
		t.Fatalf("inherited fd wrote %q, want %q", buf, msg)
	}

	if err := pt.Shutdown(); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
}

// TestUndetachedServerExitsOnDisconnect is the negative control for the
// detach op: without a detach, the server's lifetime stays tied to its
// connection, so dropping the connection exits the server and removes its
// socket.
func TestUndetachedServerExitsOnDisconnect(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.sock")
	pt, err := persistent.Spawn(path)
	if err != nil {
		t.Fatalf("spawning persistent server: %v", err)
	}
	pid, err := pt.Getpid()
	if err != nil {
		t.Fatalf("getpid: %v", err)
	}
	if err := pt.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	ws := reapWithin(t, pid, 5*time.Second)
	if !ws.Exited() || ws.ExitStatus() != 0 {
		t.Fatalf("server exited %v, want a clean exit", ws)
	}
	if _, err := persistent.Dial(path); err == nil {
		t.Fatal("dial after the undetached server exited succeeded, want a connect error")
	}
}

// TestDetachedServerSurvivesSpawnerExit runs the --persistent-detach-probe
// mode in a child process: the probe spawns a persistent server, detaches
// it, and exits. The detached server must still be there afterwards,
// serving a fresh connection, and shut down cleanly.
func TestDetachedServerSurvivesSpawnerExit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.sock")
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("executable: %v", err)
	}
	probePid, err := syscall.ForkExec(exe, []string{exe, "--persistent-detach-probe=" + path}, &syscall.ProcAttr{
		Dir:   "",
		Env:   os.Environ(),
		Files: []uintptr{0, 1, 2},
	})
	if err != nil {
		t.Fatalf("fork-exec probe: %v", err)
	}
	ws := reapWithin(t, probePid, 5*time.Second)
	if !ws.Exited() || ws.ExitStatus() != 0 {
		t.Fatalf("probe exited %v, want a clean exit", ws)
	}

	pt, err := persistent.Dial(path)
	if err != nil {
		t.Fatalf("dial after the spawner exited: %v", err)
	}
	pid, err := pt.Getpid()
	if err != nil {
		t.Fatalf("getpid: %v", err)
	}
	if pid == probePid {
		t.Fatal("dial reached the probe process instead of a surviving server")
	}
	if err := pt.Shutdown(); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	reapWithin(t, pid, 5*time.Second)
}

// TestSpawnUnregistersStaleSocket checks that a spawn over a stale socket
// node left by a crashed server binds the path anyway.
func TestSpawnUnregistersStaleSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.sock")
	if err := os.WriteFile(path, []byte("stale"), 0o600); err != nil {
		t.Fatalf("creating a stale socket node: %v", err)
	}
	pt, err := persistent.Spawn(path)
	if err != nil {
		t.Fatalf("spawn over a stale socket node: %v", err)
	}
	pid, err := pt.Getpid()
	if err != nil {
		t.Fatalf("getpid: %v", err)
	}
	if err := pt.Shutdown(); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	reapWithin(t, pid, 5*time.Second)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("clean shutdown left the socket node behind: %v", err)
	}
}
