package integration_test

import (
	"database/sql"
	"fmt"
	"net"
	"os"
	"slices"
	"testing"

	"integration/exampled"
	"integration/orderd"
	"integration/positiond"
	"integration/rsyscall"
	"integration/trio"
)

func assertNoError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func use[T any](v T, err error) func(t *testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		assertNoError(t, err)
		return v
	}
}

func useMkdtemp(t *testing.T, thread *rsyscall.Thread) rsyscall.Path {
	t.Helper()
	tmpdir := use(thread.Mkdtemp())(t)
	t.Cleanup(func() { os.RemoveAll(string(tmpdir)) })
	return tmpdir
}

func assertEqual[T comparable](t *testing.T, got, want T) {
	if got != want {
		t.Fatalf("expected %v; got %v", want, got)
	}
}

func assertCall[
	Request any,
	Response comparable,
	Client interface {
		Call(Request) (Response, error)
	},
](
	t *testing.T,
	cl Client,
	req Request,
	want Response,
) {
	t.Helper()
	got := use(cl.Call(req))(t)
	assertEqual(t, got, want)
}

func useListenSock(t *testing.T, thread *rsyscall.Thread) *rsyscall.FileDescriptor {
	// make a TCP socket, bind it to a random port on localhost, and listen
	sock := use(thread.Socket(rsyscall.AF_INET, rsyscall.SOCK_STREAM))(t)
	assertNoError(t, sock.Bind(rsyscall.SockaddrIn{Port: 0, IP: "127.0.0.1"}))
	assertNoError(t, sock.Listen(1024))
	return sock
}

func TestOrderd(t *testing.T) {
	t.Parallel()
	thread := rsyscall.LocalThread
	tmpdir := useMkdtemp(t, thread)
	sock := useListenSock(t, thread)

	nursery := trio.New()
	posddir := tmpdir.Join("positiond")
	posd := use(positiond.New(nursery, thread, posddir))(t)
	db := use(orderd.NewDatabase(tmpdir.Join("db")))(t)
	ord := use(orderd.New(nursery, thread, posd, sock, db))(t)

	// orderd accepts orders for a short window and then self-terminates so
	// that nursery.Wait returns; place the orders right away
	ordersClient := use(orderd.NewClient(ord))(t)
	assertCall(t, ordersClient, orderd.Request{Side: "BUY", Symbol: "AAPL", Qty: 10}, "OK")
	assertCall(t, ordersClient, orderd.Request{Side: "BUY", Symbol: "AAPL", Qty: -1}, `REJECT quantity "-1" must be a positive integer`)
	assertCall(t, ordersClient, orderd.Request{Side: "FROB", Symbol: "AAPL", Qty: 5}, `REJECT unknown side "FROB"`)
	// rejected because orderd asks positiond for the held quantity first
	assertCall(t, ordersClient, orderd.Request{Side: "SELL", Symbol: "AAPL", Qty: 11}, "REJECT insufficient position of AAPL")
	assertCall(t, ordersClient, orderd.Request{Side: "SELL", Symbol: "AAPL", Qty: 4}, "OK")
	assertCall(t, ordersClient, orderd.Request{Side: "SELL", Symbol: "MSFT", Qty: 1}, "REJECT insufficient position of MSFT")
	ordersClient.Close()

	// positiond holds the positions updated by the accepted orders only
	positionClient := use(positiond.NewClient(posd.SocketPath))(t)
	assertEqual(t, use(positionClient.CallGet("AAPL"))(t), 6)
	assertEqual(t, use(positionClient.CallGet("MSFT"))(t), 0)
	positionClient.Close()

	assertNoError(t, nursery.Wait())

	// the database recorded exactly the accepted orders
	dbr := use(sql.Open("sqlite", string(tmpdir.Join("db"))))(t)
	defer dbr.Close()
	rows := use(dbr.Query("SELECT side, symbol, qty FROM orders ORDER BY id"))(t)
	defer rows.Close()
	var recorded []string
	for rows.Next() {
		var side, symbol string
		var qty int64
		assertNoError(t, rows.Scan(&side, &symbol, &qty))
		recorded = append(recorded, fmt.Sprintf("%s %s %d", side, symbol, qty))
	}
	assertNoError(t, rows.Err())
	want := []string{"BUY AAPL 10", "SELL AAPL 4"}
	if !slices.Equal(recorded, want) {
		t.Fatalf("recorded orders: got %v, want %v", recorded, want)
	}

	// positiond persisted the positions for its next run
	positions := use(os.ReadFile(string(posddir.Join("positions"))))(t)
	assertEqual(t, string(positions), "AAPL 6\n")
}

func TestOrderAndPositionClients(t *testing.T) {
	t.Parallel()
	thread := rsyscall.LocalThread
	tmpdir := useMkdtemp(t, thread)
	nursery := trio.New()
	sock := useListenSock(t, thread)

	posddir := tmpdir.Join("positiond")
	posd := use(positiond.New(nursery, thread, posddir))(t)
	db := use(orderd.NewDatabase(tmpdir.Join("db")))(t)
	ord := use(orderd.New(nursery, thread, posd, sock, db))(t)

	ordersClient := use(orderd.NewClient(ord))(t)
	defer ordersClient.Close()
	assertCall(t, ordersClient, orderd.Request{Side: "BUY", Symbol: "AAPL", Qty: 10}, "OK")
	assertCall(t, ordersClient, orderd.Request{Side: "BUY", Symbol: "AAPL", Qty: -1}, `REJECT quantity "-1" must be a positive integer`)
	assertCall(t, ordersClient, orderd.Request{Side: "SELL", Symbol: "AAPL", Qty: 11}, "REJECT insufficient position of AAPL")
	assertCall(t, ordersClient, orderd.Request{Side: "SELL", Symbol: "AAPL", Qty: 4}, "OK")

	positionClient := use(positiond.NewClient(posd.SocketPath))(t)
	defer positionClient.Close()
	assertEqual(t, use(positionClient.CallGet("AAPL"))(t), 6)
	assertEqual(t, use(positionClient.CallGet("MSFT"))(t), 0)

	// the daemons exit only once their clients disconnect, so close the
	// clients before waiting on the nursery
	ordersClient.Close()
	positionClient.Close()
	assertNoError(t, nursery.Wait())

	// the client's accepted orders are recorded in the database and
	// reflected in the positions persisted by positiond
	dbr := use(sql.Open("sqlite", string(tmpdir.Join("db"))))(t)
	defer dbr.Close()
	rows := use(dbr.Query("SELECT side, symbol, qty FROM orders ORDER BY id"))(t)
	defer rows.Close()
	var recorded []string
	for rows.Next() {
		var side, symbol string
		var qty int64
		assertNoError(t, rows.Scan(&side, &symbol, &qty))
		recorded = append(recorded, fmt.Sprintf("%s %s %d", side, symbol, qty))
	}
	assertNoError(t, rows.Err())
	if !slices.Equal(recorded, []string{"BUY AAPL 10", "SELL AAPL 4"}) {
		t.Fatalf("recorded orders: got %v, want [BUY AAPL 10 SELL AAPL 4]", recorded)
	}

	positions := use(os.ReadFile(string(posddir.Join("positions"))))(t)
	assertEqual(t, string(positions), "AAPL 6\n")
}

func TestTwoClients(t *testing.T) {
	t.Parallel()
	thread := rsyscall.LocalThread
	tmpdir := useMkdtemp(t, thread)
	sock := useListenSock(t, thread)

	nursery := trio.New()
	posd := use(positiond.New(nursery, thread, tmpdir.Join("positiond")))(t)
	db := use(orderd.NewDatabase(tmpdir.Join("db")))(t)
	ord := use(orderd.New(nursery, thread, posd, sock, db))(t)

	// the first client acquires stocks and sells some of them, then
	// disconnects; the buy is needed for the sell to be accepted, since a
	// fresh positiond holds nothing
	firstClient := use(orderd.NewClient(ord))(t)
	assertCall(t, firstClient, orderd.Request{Side: "BUY", Symbol: "AAPL", Qty: 10}, "OK")
	assertCall(t, firstClient, orderd.Request{Side: "SELL", Symbol: "AAPL", Qty: 4}, "OK")
	firstClient.Close()

	// the second client buys the stocks the first one sold, checks the
	// count through positiond, and disconnects
	secondClient := use(orderd.NewClient(ord))(t)
	assertCall(t, secondClient, orderd.Request{Side: "BUY", Symbol: "AAPL", Qty: 4}, "OK")
	secondClient.Close()

	positionClient := use(positiond.NewClient(posd.SocketPath))(t)
	assertEqual(t, use(positionClient.CallGet("AAPL"))(t), 10)
	positionClient.Close()

	// the daemons exit only once their clients disconnect, so close the
	// clients before waiting on the nursery
	assertNoError(t, nursery.Wait())
}

func TestClientFailure(t *testing.T) {
	t.Parallel()
	// a listener that accepts and immediately closes: the connection is
	// established, so the client is created, and its exchange then fails
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	assertNoError(t, err)
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			conn.Close()
		}
	}()

	ord := &orderd.Orderd{Addr: ln.Addr().String()}
	orderClient := use(orderd.NewClient(ord))(t)
	defer orderClient.Close()
	if _, err := orderClient.Call(orderd.Request{Side: "BUY", Symbol: "AAPL", Qty: 1}); err == nil {
		t.Fatal("expected the exchange with a closed connection to fail")
	}
}

func TestExampled(t *testing.T) {
	t.Parallel()
	nursery := trio.New()
	thread := rsyscall.LocalThread
	workdir := useMkdtemp(t, thread).Join("exampled")
	_ = use(exampled.New(nursery, thread, workdir))(t)
	assertNoError(t, nursery.Wait())
	// exampled communicates only by creating files under its workdir; each
	// iteration overwrites stuff, so a clean full run leaves the final write
	stuff := use(os.ReadFile(string(workdir.Join("stuff"))))(t)
	assertEqual(t, string(stuff), "did stuff 9\n")
}
