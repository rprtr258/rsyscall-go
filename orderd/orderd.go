// Package orderd provides the orderd service: it accepts or rejects orders
// sent over a TCP listening socket, updates the positiond service with the
// positions, and stores order data in a SQLite database.
package orderd

import (
	"database/sql"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"time"

	_ "modernc.org/sqlite"

	"integration/internal/daemonbuild"
	"integration/positiond"
	"integration/result"
	"integration/rsyscall"
	"integration/rsyscall/socket"
	"integration/rsyscall/structs"
	"integration/trio"
)

const schema = `CREATE TABLE IF NOT EXISTS orders (
	id INTEGER PRIMARY KEY,
	created TEXT NOT NULL,
	side TEXT NOT NULL CHECK (side IN ('BUY', 'SELL')),
	symbol TEXT NOT NULL,
	qty INTEGER NOT NULL CHECK (qty > 0)
)`

// Database is a handle on an orderd database.
type Database struct {
	path rsyscall.Path
	db   *sql.DB
}

// NewDatabase makes a fresh orderd database at fname, initialized with the
// orderd schema.
func NewDatabase(fname rsyscall.Path) (*Database, error) {
	db, err := sql.Open("sqlite", string(fname))
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		return nil, fmt.Errorf("initializing schema in %s: %w", fname, err)
	}
	return &Database{path: fname, db: db}, nil
}

func (db Database) Close() error {
	return db.db.Close()
}

func (db Database) Insert(side, symbol string, qty int64) error {
	if _, err := db.db.Exec(
		"INSERT INTO orders (created, side, symbol, qty) VALUES (?, ?, ?, ?)",
		time.Now().UTC().Format(time.RFC3339), side, symbol, qty,
	); err != nil {
		return fmt.Errorf("recording order: %w", err)
	}
	return nil
}

// Orderd is a handle on a running orderd daemon.
type Orderd struct {
	// Addr is the TCP address on which orderd accepts orders.
	Addr string
}

// New starts orderd, accepting connections on listeningSock and using pos
// and database, monitoring it from the nursery: if it exits uncleanly, the
// nursery's Wait returns the error.
func New(
	nursery *trio.Nursery,
	thread *rsyscall.Thread,
	pos *positiond.Positiond,
	listeningSock *rsyscall.FileDescriptor,
	database *Database,
) (*Orderd, error) {
	sa, err := socket.Getsockname(listeningSock)
	if err != nil {
		return nil, fmt.Errorf("getting listening socket address: %w", err)
	}
	sockname, ok := sa.(*structs.SockaddrIn)
	if !ok {
		return nil, fmt.Errorf("listening socket address: got %T, wanted an IPv4 address", sa)
	}
	bin, err := daemonbuild.Build(rsyscall.Path(filepath.Dir(string(database.path))), "orderd")
	if err != nil {
		return nil, err
	}
	// this child thread is a process under our control
	childThread := result.New(thread.Clone()).Wrap("cloning thread")
	child, err := childThread.Unpack()
	if err != nil {
		return nil, err
	}
	// a failure between the clone and the exec leaves the child thread's
	// server process running; exit it before returning the error
	serving := false
	defer func() {
		if !serving {
			_ = child.Exit()
		}
	}()
	// the listening socket is passed down to the orderd subprocess through
	// file descriptor inheritance
	childProcess, err := childThread.Call1E((*rsyscall.Thread).Exec, rsyscall.Command{
		Path: bin,
		Args: []string{
			"--positiond=" + string(pos.SocketPath),
			"--database=" + string(database.path),
			"--serve-for=1s",
		},
		Fds: []*rsyscall.FileDescriptor{listeningSock},
	}).Wrapf("exec %s", bin).Unpack()
	if err != nil {
		return nil, err
	}
	serving = true
	// monitor the child process in the background
	nursery.StartSoon(childProcess.Check)
	return &Orderd{
		Addr: net.JoinHostPort(net.IP(sockname.IP[:]).String(), strconv.Itoa(int(sockname.Port))),
	}, nil
}
