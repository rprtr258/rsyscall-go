// Package daemonbuild builds a daemon binary from this module's cmd/
// tree into a work directory, the way the daemon client packages start
// their servers before exec'ing them in a cloned thread.
package daemonbuild

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"integration/rsyscall"
)

// Build compiles cmd/<name> from this module into workdir and returns the
// binary's path.
func Build(workdir rsyscall.Path, name string) (rsyscall.Path, error) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		return "", fmt.Errorf("cannot locate this module to build %s", name)
	}
	// thisFile is <root>/internal/daemonbuild/daemonbuild.go
	root := filepath.Dir(filepath.Dir(filepath.Dir(thisFile)))
	bin := workdir.Join(name)
	cmd := exec.Command("go", "build", "-o", string(bin), filepath.Join(root, "cmd", name))
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("building %s: %w", name, err)
	}
	return bin, nil
}
