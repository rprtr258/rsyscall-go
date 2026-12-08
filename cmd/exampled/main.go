// Command exampled is a trivial daemon: it communicates with the world only
// by creating files in its working directory, doing its stuff either fast or
// at a leisurely pace, and then exiting.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"strconv"
	"time"

	"integration/rsyscall"
)

var (
	verbose = flag.Bool("verbose", false, "log actions to stdout")
	fast    = flag.Bool("do-stuff-fast", false, "do stuff fast")
)

func logf(format string, args ...any) {
	if *verbose {
		fmt.Printf("exampled: "+format+"\n", args...)
	}
}

func run() error {
	flag.Parse()

	interval := func() time.Duration {
		if *fast {
			return 10 * time.Millisecond
		}
		return time.Second
	}()

	// iterations come from the config file written into the working
	// directory before startup; the default applies without one
	iterations := 10
	if data, err := os.ReadFile("config"); err == nil {
		if n, err := strconv.Atoi(string(bytes.TrimSpace(data))); err == nil && n > 0 {
			iterations = n
		}
	}

	for i := range iterations {
		data := fmt.Sprintf("did stuff %d\n", i)
		if err := os.WriteFile("stuff", []byte(data), 0o644); err != nil {
			return err
		}
		logf("did stuff %d", i)
		time.Sleep(interval)
	}
	logf("done, exiting")
	return nil
}

func main() {
	// First call in main, per rsyscall.ServeIfServer's contract: this
	// binary clones threads, so re-exec'd copies with RSYSCALL_SERVER=1
	// become servers instead of re-running main.
	rsyscall.ServeIfServer()
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
