package rsyscall

import (
	"fmt"
	"os"
	"testing"
)

func fdCount() int {
	entries, _ := os.ReadDir("/proc/self/fd")
	return len(entries)
}

// TestFdLeakProbe is a temporary diagnostic: many clone/ping/dispose cycles
// with periodic fd counts, to catch leaks that only show at scale.
func TestFdLeakProbe(t *testing.T) {
	for i := 0; i < 100; i++ {
		thread, err := LocalThread.Clone()
		if err != nil {
			t.Fatalf("cycle %d: clone: %v", i, err)
		}
		if _, _, err := thread.Call(0x00, nil, nil); err != nil { // ping
			t.Fatalf("cycle %d: ping: %v", i, err)
		}
		thread.dispose()
		if i%10 == 0 {
			fmt.Printf("PROBE cycle %d: open fds = %d\n", i, fdCount())
		}
	}
}
