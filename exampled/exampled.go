package exampled

import (
	"fmt"

	"integration/internal/daemonbuild"
	"integration/result"
	"integration/rsyscall"
	"integration/trio"
)

// Exampled is a handle on a running exampled daemon.
type Exampled struct{}

// New builds the exampled daemon, starts it in a cloned thread with
// its working directory set to workdir, and monitors it from the nursery:
// if it exits uncleanly, the nursery's Wait returns the error.
func New(
	nursery *trio.Nursery,
	thread *rsyscall.Thread,
	workdir rsyscall.Path,
) (*Exampled, error) {
	// this child thread is a process under our control
	child, err := result.New(thread.Clone()).Wrap("cloning thread").Unpack()
	if err != nil {
		return nil, err
	}
	// CWD is inherited over exec, so exampled will use workdir.
	if err := child.Mkdir(workdir); err != nil {
		return nil, fmt.Errorf("creating %s: %w", workdir, err)
	}
	bin, err := daemonbuild.Build(workdir, "exampled")
	if err != nil {
		return nil, err
	}
	if err := child.Chdir(workdir); err != nil {
		return nil, fmt.Errorf("chdir %s: %w", workdir, err)
	}
	childProcess, err := child.Exec(rsyscall.Command{
		Path: bin,
		Args: []string{"--verbose", "--do-stuff-fast"},
	})
	if err != nil {
		return nil, fmt.Errorf("exec %s: %w", bin, err)
	}
	// monitor the child process in the background
	nursery.StartSoon(childProcess.Check)
	return &Exampled{}, nil
}
