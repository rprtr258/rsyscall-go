package environ

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"integration/rsyscall"
)

// Which resolves name the way which(1) does, in the thread's context: a
// name containing a slash is checked for accessibility directly, otherwise
// the thread's PATH (from its environment snapshot; "/bin:/usr/bin" when
// unset) is searched in order and the first candidate that is executable is
// returned. Candidate accessibility is checked with the package's private
// faccessat op (0x69), so the check runs in the server for remote threads.
// Candidates that cannot be accessed (ENOENT, EACCES, ENOTDIR) are skipped;
// other errors fail the call. Relative candidates resolve against the
// thread's working directory.
func Which(t *rsyscall.Thread, name string) (rsyscall.Path, error) {
	if name == "" {
		return "", errors.New("environ: which: empty name")
	}
	if strings.ContainsRune(name, '/') {
		if err := checkAccess(t, name, xOK); err != nil {
			return "", fmt.Errorf("environ: which %s: %w", name, err)
		}
		return rsyscall.Path(name), nil
	}
	env, err := InheritFromThread(t)
	if err != nil {
		return "", fmt.Errorf("environ: which %s: %w", name, err)
	}
	searchPath, ok := env.Get("PATH")
	if !ok {
		searchPath = "/bin:/usr/bin"
	}
	for _, dir := range filepath.SplitList(searchPath) {
		if dir == "" {
			dir = "."
		}
		candidate := filepath.Join(dir, name)
		err := checkAccess(t, candidate, xOK)
		switch {
		case err == nil:
			return rsyscall.Path(candidate), nil
		case errors.Is(err, syscall.ENOENT), errors.Is(err, syscall.EACCES), errors.Is(err, syscall.ENOTDIR):
			// not a usable candidate; keep searching
		default:
			return "", fmt.Errorf("environ: which %s: checking %s: %w", name, candidate, err)
		}
	}
	return "", fmt.Errorf("environ: %w: %q not found in PATH %q", exec.ErrNotFound, name, searchPath)
}

// checkAccess tests path for mode accessibility (one of the F_OK/R_OK/
// W_OK/X_OK families) in the thread's context.
func checkAccess(t *rsyscall.Thread, path string, mode uint32) error {
	if t.IsLocal() {
		return syscall.Faccessat(unixAtFdcwd, path, mode, 0)
	}
	payload := append(u32le(mode), path...)
	_, _, err := t.Call(opFaccessat, payload, nil)
	return err
}

// handleFaccessat serves op 0x69: faccessat(AT_FDCWD, path, mode) on the
// payload's [mode u32 LE][path].
func handleFaccessat(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(payload) < 4 {
		return nil, nil, int32(syscall.EINVAL)
	}
	mode := binary.LittleEndian.Uint32(payload[:4])
	if err := syscall.Faccessat(unixAtFdcwd, string(payload[4:]), mode, 0); err != nil {
		return nil, nil, rsyscall.Errnum(err)
	}
	return nil, nil, 0
}

func init() {
	rsyscall.RegisterOp(opFaccessat, "faccessat", handleFaccessat)
}
