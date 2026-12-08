// Package orderd provides the orderd service: it accepts or rejects orders
// sent over a TCP listening socket, updates the positiond service with the
// positions, and stores order data in a SQLite database.
package orderd

import (
	"database/sql"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"

	"integration/positiond"
	"integration/result"
	"integration/rsyscall"
	"integration/trio"

	_ "modernc.org/sqlite"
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
}

// NewDatabase makes a fresh orderd database at fname, initialized with the
// orderd schema.
func NewDatabase(fname rsyscall.Path) (*Database, error) {
	db, err := sql.Open("sqlite", string(fname))
	if err != nil {
		return nil, err
	}
	defer db.Close()
	if _, err := db.Exec(schema); err != nil {
		return nil, fmt.Errorf("initializing schema in %s: %w", fname, err)
	}
	return &Database{path: fname}, nil
}

// Recover recovers the orderd database stored at fname by a previous run.
func Recover(fname rsyscall.Path) (*Database, error) {
	db, err := sql.Open("sqlite", string(fname))
	if err != nil {
		return nil, err
	}
	defer db.Close()
	var count int
	if err := db.QueryRow("SELECT count(*) FROM orders").Scan(&count); err != nil {
		return nil, fmt.Errorf("recovering database at %s: %w", fname, err)
	}
	return &Database{path: fname}, nil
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
	sockname, err := listeningSock.Sockname()
	if err != nil {
		return nil, fmt.Errorf("getting listening socket address: %w", err)
	}
	bin, err := build(rsyscall.Path(filepath.Dir(string(database.path)))).Unpack()
	if err != nil {
		return nil, err
	}
	// this child thread is a process under our control
	childThread := result.New(thread.Clone()).Wrap("cloning thread")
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
	// monitor the child process in the background
	nursery.StartSoon(childProcess.Check)
	return &Orderd{
		Addr: net.JoinHostPort(sockname.IP, strconv.Itoa(int(sockname.Port))),
	}, nil
}

// build builds the orderd daemon from this module into workdir.
func build(workdir rsyscall.Path) result.Result[rsyscall.Path] {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		return result.Err[rsyscall.Path](errors.New("cannot locate this module to build orderd"))
	}
	root := filepath.Dir(filepath.Dir(thisFile))
	bin := workdir.Join("orderd")
	cmd := exec.Command("go", "build", "-o", string(bin), filepath.Join(root, "cmd", "orderd"))
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return result.Err[rsyscall.Path](fmt.Errorf("building orderd: %w", err))
	}
	return result.Ok(bin)
}
