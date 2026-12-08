package user_test

import (
	"os"
	"testing"

	"integration/rsyscall"
)

// TestMain starts serving when this test binary is re-exec'd as a syscall
// server — NewTestThread re-execs this binary with RSYSCALL_SERVER=1, and
// without serving here the binary would run its whole test suite again,
// recursing on every clone. After all package inits have registered the
// package's ops, the server serves; regular runs fall through to the tests.
func TestMain(m *testing.M) {
	rsyscall.ServeIfServer()
	os.Exit(m.Run())
}
