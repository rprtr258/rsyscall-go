// Command positiond is a trivial daemon: it keeps track of positions as
// updated by clients over a unix socket in its working directory,
// persisting them to a file there, and then exiting.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"integration/rsyscall"
)

var serveFor = flag.Duration("serve-for", time.Minute, "how long to wait for a first client before exiting")

const (
	socketName    = "positiond.sock"
	positionsName = "positions"
)

// positions maps a symbol to the quantity held of it.
type positions struct {
	mu sync.Mutex
	m  map[string]int64
}

// loadPositions loads the persisted positions, if any.
func loadPositions() (*positions, error) {
	p := &positions{m: map[string]int64{}}
	data, err := os.ReadFile(positionsName)
	if errors.Is(err, fs.ErrNotExist) {
		return p, nil
	} else if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		symbol, qty, found := strings.Cut(line, " ")
		q, err := strconv.ParseInt(qty, 10, 64)
		if !found || err != nil {
			return nil, fmt.Errorf("malformed line in %s: %q", positionsName, line)
		}
		p.m[symbol] = q
	}
	return p, nil
}

// get returns the current position of symbol.
func (p *positions) get(symbol string) int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.m[symbol]
}

// update applies delta to the position of symbol and persists all positions.
func (p *positions) update(symbol string, delta int64) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.m[symbol] += delta
	var b strings.Builder
	for _, symbol := range slices.Sorted(maps.Keys(p.m)) {
		fmt.Fprintf(&b, "%s %d\n", symbol, p.m[symbol])
	}
	tmp := positionsName + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, positionsName)
}

func run() error {
	flag.Parse()
	pos, err := loadPositions()
	if err != nil {
		return err
	}
	// remove a socket left over by a previous run
	if err := os.Remove(socketName); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	ln, err := net.Listen("unix", socketName)
	if err != nil {
		return err
	}
	defer ln.Close()
	fmt.Printf("positiond: listening on %s\n", socketName)

	var mu sync.Mutex
	active := 0
	servedAny := false
	var once sync.Once
	allClientsDone := make(chan struct{})

	serveDeadline := time.Now().Add(*serveFor)
	unixLn := ln.(*net.UnixListener)
	for {
		select {
		case <-allClientsDone:
			fmt.Println("positiond: all clients done, exiting")
			return nil
		default:
		}
		if err := unixLn.SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
			return err
		}
		conn, err := ln.Accept()
		if err != nil {
			if isTimeout(err) {
				mu.Lock()
				any := servedAny
				mu.Unlock()
				if !any && time.Now().After(serveDeadline) {
					return fmt.Errorf("no client connected within %s", *serveFor)
				}
				continue
			}
			return err
		}
		mu.Lock()
		active++
		servedAny = true
		mu.Unlock()
		go func() {
			defer func() {
				conn.Close()
				mu.Lock()
				active--
				finished := active == 0 && servedAny
				mu.Unlock()
				if finished {
					once.Do(func() { close(allClientsDone) })
				}
			}()
			handleConn(conn, pos)
		}()
	}
}

// handleConn serves position updates and queries from one client until it
// disconnects.
func handleConn(conn net.Conn, pos *positions) {
	scanner := bufio.NewScanner(conn)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		switch {
		case len(fields) == 2 && fields[0] == "GET":
			fmt.Fprintf(conn, "POS %d\n", pos.get(fields[1]))
		case len(fields) == 3 && fields[0] == "UPDATE":
			delta, err := strconv.ParseInt(fields[2], 10, 64)
			if err != nil {
				fmt.Fprintf(conn, "ERR %v\n", err)
				continue
			}
			if err := pos.update(fields[1], delta); err != nil {
				fmt.Fprintf(conn, "ERR %v\n", err)
				continue
			}
			fmt.Fprintf(conn, "OK\n")
		default:
			fmt.Fprintf(conn, "ERR malformed command\n")
		}
	}
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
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
