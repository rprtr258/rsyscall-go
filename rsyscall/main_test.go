package rsyscall

import (
	"os"
	"testing"
)

// TestMain starts serving when this test binary is re-exec'd as a syscall
// server — its tests' thread servers are re-execs of this binary — after
// all package inits have registered their ops, and runs the tests
// otherwise.
func TestMain(m *testing.M) {
	ServeIfServer()
	os.Exit(m.Run())
}
