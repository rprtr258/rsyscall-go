// Package positiond provides the positiond service: it keeps track of
// positions, as updated over its socket by services like orderd, persisting
// them to disk in its workdir.
package positiond

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"integration/result"
	"integration/rsyscall"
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
	// CWD is inherited over exec, so positiond will use workdir.
	if err := childThread.Call0((*rsyscall.Thread).Mkdir, workdir); err != nil {
		return nil, fmt.Errorf("creating %s: %w", workdir, err)
	}
	bin, err := build(workdir).Unpack()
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
	// monitor the child process in the background
	nursery.StartSoon(childProcess.Check)
	socketPath := workdir.Join("positiond.sock")
	if err := waitFor(socketPath, 30*time.Second); err != nil {
		return nil, err
	}
	return &Positiond{SocketPath: socketPath}, nil
}

// waitFor polls until path exists or the timeout passes.
func waitFor(path rsyscall.Path, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if _, err := os.Stat(string(path)); err == nil {
			return nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for %s", path)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// build builds the positiond daemon from this module into workdir.
func build(workdir rsyscall.Path) result.Result[rsyscall.Path] {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		return result.Err[rsyscall.Path](errors.New("cannot locate this module to build positiond"))
	}
	root := filepath.Dir(filepath.Dir(thisFile))
	bin := workdir.Join("positiond")
	cmd := exec.Command("go", "build", "-o", string(bin), filepath.Join(root, "cmd", "positiond"))
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return result.Err[rsyscall.Path](fmt.Errorf("building positiond: %w", err))
	}
	return result.Ok(bin)
}
