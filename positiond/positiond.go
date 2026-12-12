// Package positiond provides the positiond service: it keeps track of
// positions, as updated over its socket by services like orderd, persisting
// them to disk in its workdir.
package positiond

import (
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"integration/internal/daemonbuild"
	"integration/result"
	"integration/rsyscall"
	"integration/rsyscall/inotify"
	"integration/trio"
)

// Positiond is a handle on a running positiond daemon.
type Positiond struct {
	// SocketPath is the path of positiond's unix socket, the mechanism used
	// to communicate with it.
	SocketPath rsyscall.Path
}

// New starts positiond in workdir, monitoring it from the nursery: if it
// exits uncleanly, the nursery's Wait returns the error. It returns only
// once positiond's socket has been created, so the returned handle can be
// used immediately to communicate with positiond.
func New(
	nursery *trio.Nursery,
	thread *rsyscall.Thread,
	workdir rsyscall.Path,
) (*Positiond, error) {
	// this child thread is a process under our control
	childThread := result.New(thread.Clone()).Wrap("cloning thread")
	child, err := childThread.Unpack()
	if err != nil {
		return nil, err
	}
	// a failure between the clone and the exec leaves the child thread's
	// server process running; exit it before returning the error
	serving := false
	defer func() {
		if !serving {
			_ = child.Exit()
		}
	}()
	// CWD is inherited over exec, so positiond will use workdir.
	if err := childThread.Call0((*rsyscall.Thread).Mkdir, workdir); err != nil {
		return nil, fmt.Errorf("creating %s: %w", workdir, err)
	}
	bin, err := daemonbuild.Build(workdir, "positiond")
	if err != nil {
		return nil, err
	}
	if err := childThread.Call0((*rsyscall.Thread).Chdir, workdir); err != nil {
		return nil, fmt.Errorf("chdir %s: %w", workdir, err)
	}
	// positiond must outlive orderd's startup, which includes building the
	// orderd binary, hence the generous serve window; it exits once its
	// clients disconnect
	childProcess, err := childThread.Call1E((*rsyscall.Thread).Exec, rsyscall.Command{
		Path: bin,
		Args: []string{"--serve-for=5m"},
	}).Wrapf("exec %s", bin).Unpack()
	if err != nil {
		return nil, err
	}
	serving = true
	// monitor the child process in the background
	nursery.StartSoon(childProcess.Check)
	socketPath := workdir.Join("positiond.sock")
	if err := waitFor(socketPath, 30*time.Second); err != nil {
		return nil, err
	}
	return &Positiond{SocketPath: socketPath}, nil
}

// waitFor waits for path to appear with inotify: the watch on the containing
// directory delivers an event the moment the file is created or moved in, so
// startup latency tracks positiond itself.
func waitFor(path rsyscall.Path, timeout time.Duration) error {
	dir := filepath.Dir(string(path))
	w, err := inotify.Watch(dir, inotify.IN_CREATE|inotify.IN_MOVED_TO)
	if err != nil {
		return fmt.Errorf("watching %s: %w", dir, err)
	}
	defer w.Close()
	name := filepath.Base(string(path))
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case ev, ok := <-w.Events():
			if !ok {
				return errors.New("watch stopped")
			}
			if ev.Name == name {
				return nil
			}
		case <-timer.C:
			return fmt.Errorf("timed out waiting for %s", path)
		}
	}
}
