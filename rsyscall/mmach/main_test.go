package mmach_test

import (
	"os"
	"testing"

	"integration/rsyscall"
)

// TestMain starts serving when this test binary is re-exec'd as a syscall
// server — its tests' thread servers are re-execs of this binary, which
// run every package init (registering mmach's ops) before serving — and
// runs the tests otherwise.
func TestMain(m *testing.M) {
	rsyscall.ServeIfServer()
	os.Exit(m.Run())
}
