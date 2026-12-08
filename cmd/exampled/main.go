// Command exampled is a trivial daemon: it communicates with the world only
// by creating files in its working directory, doing its stuff either fast or
// at a leisurely pace, and then exiting.
package main

import (
	"flag"
	"fmt"
	"os"
	"time"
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

	for i := range 10 {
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
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
