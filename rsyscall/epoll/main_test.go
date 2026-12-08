package epoll_test

import (
	"os"
	"testing"

	"integration/rsyscall"
)

func TestMain(m *testing.M) {
	// Test binaries double as servers in other packages' tests when re-exec'd
	// with a serve flag; without this the re-executed binary would rerun the
	// whole suite and fork-bomb.
	rsyscall.ServeIfServer()
	os.Exit(m.Run())
}
