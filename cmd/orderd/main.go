// Command orderd is a trivial daemon: it accepts or rejects orders sent
// over a TCP listening socket inherited as file descriptor 3, stores order
// data in a SQLite database, and updates positiond with the positions.
package main

import (
	"bufio"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"integration/positiond"
	"integration/rsyscall"

	_ "modernc.org/sqlite"
)

var (
	positiondPath = flag.String("positiond", "positiond.sock", "path to positiond's unix socket")
	databasePath  = flag.String("database", "orders.db", "path to the SQLite database")
	serveFor      = flag.Duration("serve-for", 10*time.Second, "how long to accept orders before exiting")
)

// listenFD is the fd at which the listening socket is inherited from the
// orderd component library.
const listenFD = 3

const schema = `CREATE TABLE IF NOT EXISTS orders (
	id INTEGER PRIMARY KEY,
	created TEXT NOT NULL,
	side TEXT NOT NULL CHECK (side IN ('BUY', 'SELL')),
	symbol TEXT NOT NULL,
	qty INTEGER NOT NULL CHECK (qty > 0)
)`

func run() error {
	flag.Parse()
	db, err := sql.Open("sqlite", *databasePath)
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.Exec(schema); err != nil {
		return fmt.Errorf("initializing %s: %w", *databasePath, err)
	}

	ln, err := net.FileListener(os.NewFile(listenFD, "listening socket"))
	if err != nil {
		return fmt.Errorf("using inherited listening socket: %w", err)
	}
	defer ln.Close()

	posCl, err := positiond.NewClient(rsyscall.Path(*positiondPath))
	if err != nil {
		return fmt.Errorf("connecting to positiond at %s: %w", *positiondPath, err)
	}

	fmt.Printf("orderd: accepting orders, storing them in %s\n", *databasePath)
	deadline := time.Now().Add(*serveFor)
	tln := ln.(*net.TCPListener)
	if err := tln.SetDeadline(deadline); err != nil {
		return err
	}
	for {
		conn, err := tln.Accept()
		if err != nil {
			if isTimeout(err) {
				break
			}
			return err
		}
		if err := handleOrders(conn, posCl, db, deadline); err != nil {
			return err
		}
	}
	fmt.Println("orderd: done, exiting")
	return nil
}

// handleOrders processes orders from conn until it closes or the deadline
// passes, validating each one and updating positiond with accepted ones.
func handleOrders(conn net.Conn, posCl *positiond.Client, db *sql.DB, deadline time.Time) error {
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	scanner := bufio.NewScanner(conn)
	for scanner.Scan() {
		side, symbol, qty, err := parseOrder(scanner.Text())
		if err != nil {
			fmt.Fprintf(conn, "REJECT %v\n", err)
			continue
		}
		if side == "SELL" {
			// reject selling more of a symbol than the current position
			held, err := posCl.CallGet(symbol)
			if err != nil {
				return fmt.Errorf("getting position of %s: %w", symbol, err)
			}
			if held < qty {
				fmt.Fprintf(conn, "REJECT insufficient position of %s\n", symbol)
				continue
			}
		}
		if _, err := db.Exec(
			"INSERT INTO orders (created, side, symbol, qty) VALUES (?, ?, ?, ?)",
			time.Now().UTC().Format(time.RFC3339), side, symbol, qty,
		); err != nil {
			return fmt.Errorf("recording order: %w", err)
		}
		delta := qty
		if side == "SELL" {
			delta = -qty
		}
		if err := posCl.CallUpdate(symbol, delta); err != nil {
			return fmt.Errorf("updating position of %s: %w", symbol, err)
		}
		fmt.Fprintf(conn, "OK\n")
		fmt.Printf("orderd: accepted %s %s %d\n", side, symbol, qty)
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		return err
	}
	return nil
}

// parseOrder parses an order like "BUY ACME 100".
func parseOrder(line string) (side, symbol string, qty int64, err error) {
	fields := strings.Fields(line)
	if len(fields) != 3 {
		return "", "", 0, fmt.Errorf("malformed order %q", line)
	}
	side = strings.ToUpper(fields[0])
	if side != "BUY" && side != "SELL" {
		return "", "", 0, fmt.Errorf("unknown side %q", fields[0])
	}
	qty, err = strconv.ParseInt(fields[2], 10, 64)
	if err != nil || qty <= 0 {
		return "", "", 0, fmt.Errorf("quantity %q must be a positive integer", fields[2])
	}
	return side, fields[1], qty, nil
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
