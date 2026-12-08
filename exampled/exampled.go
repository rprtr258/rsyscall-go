package exampled

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"integration/result"
	"integration/rsyscall"
	"integration/trio"
)

// Exampled is a handle on a running exampled daemon.
type Exampled struct {
	workdir rsyscall.Path
}

// New builds the exampled daemon, starts it in a cloned thread with
// its working directory set to workdir, and monitors it from the nursery:
// if it exits uncleanly, the nursery's Wait returns the error.
func New(
	nursery *trio.Nursery,
	thread *rsyscall.Thread,
	workdir rsyscall.Path,
) (*Exampled, error) {
	// this child thread is a process under our control
	childThread := result.New(thread.Clone()).Wrap("cloning thread")
	// CWD is inherited over exec, so exampled will use workdir.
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
	childProcess, err := childThread.Call1E((*rsyscall.Thread).Exec, rsyscall.Command{
		Path: bin,
		Args: []string{"--verbose", "--do-stuff-fast"},
	}).Wrapf("exec %s", bin).Unpack()
	if err != nil {
		return nil, err
	}
	// monitor the child process in the background
	nursery.StartSoon(childProcess.Check)
	return &Exampled{workdir: workdir}, nil
}

// build builds the exampled daemon from this module into workdir.
func build(workdir rsyscall.Path) result.Result[rsyscall.Path] {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		return result.Err[rsyscall.Path](errors.New("cannot locate this module to build exampled"))
	}
	root := filepath.Dir(filepath.Dir(thisFile))
	bin := workdir.Join("exampled")
	cmd := exec.Command("go", "build", "-o", string(bin), filepath.Join(root, "cmd", "exampled"))
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return result.Err[rsyscall.Path](fmt.Errorf("building exampled: %w", err))
	}
	return result.Ok(bin)
}
