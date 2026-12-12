package rsyscall

import "testing"

// UseThread forks a server thread for use in tests and registers
// cleanup that disconnects the server (exiting it) and reaps it. Tests
// calling it skip automatically on non-Linux platforms.
func UseThread(t *testing.T) *Thread {
	t.Helper()
	thread, err := LocalThread.Clone()
	if err != nil {
		t.Fatalf("cloning test thread: %v", err)
	}
	t.Cleanup(func() { thread.dispose() })
	return thread
}

// dispose disconnects the thread's server, which exits on the closed
// connection, and reaps it through its forker's monitor connection (or
// locally once it reparented to this process). For a thread that exec'd a
// program, the process is owned by the reaper created at exec time and
// only the connections are dropped.
func (t *Thread) dispose() {
	if t.IsLocal() {
		return
	}
	t.c.mu.Lock()
	t.c.closeConns()
	t.c.mu.Unlock()
	if t.execed {
		return
	}
	// ECHILD here means the process was already reaped through this
	// thread's reaper; either way nothing is left to wait for.
	_, _ = t.parent.waitChild(t.c.pid).reapAndReturn()
}
