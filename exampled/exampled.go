package exampled

import (
	"fmt"

	"integration/internal/daemonbuild"
	"integration/result"
	"integration/rsyscall"
	"integration/rsyscall/unistd"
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
	// a failure between the clone and the exec leaves the child thread's
	// server process running; exit it before returning the error
	serving := false
	defer func() {
		if !serving {
			_ = child.Exit()
		}
	}()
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
	// the daemon reads its iteration count from config, written into the
	// working directory through unistd.Spit: an atomic create, write, and
	// close in the thread's context, before the exec happens
	cfg, err := unistd.Spit(child, workdir.Join("config"), []byte("10"))
	if err != nil {
		return nil, fmt.Errorf("writing exampled config: %w", err)
	}
	if err := cfg.Close(); err != nil {
		return nil, fmt.Errorf("closing exampled config: %w", err)
	}
	childProcess, err := child.Exec(rsyscall.Command{
		Path: bin,
		Args: []string{"--verbose", "--do-stuff-fast"},
	})
	if err != nil {
		return nil, fmt.Errorf("exec %s: %w", bin, err)
	}
	serving = true
	// monitor the child process in the background
	nursery.StartSoon(childProcess.Check)
	return &Exampled{}, nil
}
