package positiond

import (
	"bufio"
	"fmt"
	"net"
	"strconv"
	"strings"

	"integration/rsyscall"
)

// Client is a handle on a client querying and updating a running positiond.
type Client struct {
	conn   net.Conn
	reader *bufio.Reader
}

// NewClient connects to pos and starts a task in the nursery that
// sends each request and reads one reply line per request. thread is part
// of the common component signature; a client runs in this program and uses
// no thread of its own. It returns once the connection is established, so
// the returned handle can be used immediately; the replies arrive on
// Replies in order. If an exchange fails, the task's error fails the
// nursery's Wait and Replies is closed with the replies received so far.
func NewClient(addr rsyscall.Path) (*Client, error) {
	conn, err := net.Dial("unix", string(addr))
	if err != nil {
		return nil, fmt.Errorf("connecting to positiond at %s: %w", addr, err)
	}
	reader := bufio.NewReader(conn)
	return &Client{conn, reader}, nil
}

func (c *Client) Close() {
	c.conn.Close()
}

// Request is one request to positiond: it applies Delta to the
// position of Symbol when Update is true, otherwise it queries the current
// position of Symbol.
type Request struct {
	Symbol string
	Update bool
	Delta  int64
}

// String renders the request in positiond's wire format, like "GET AAPL".
func (r Request) String() string {
	if r.Update {
		return fmt.Sprintf("UPDATE %s %d", r.Symbol, r.Delta)
	}
	return fmt.Sprintf("GET %s", r.Symbol)
}

func (c *Client) Call(request Request) (string, error) {
	if _, err := fmt.Fprintln(c.conn, request.String()); err != nil {
		return "", fmt.Errorf("sending %q: %w", request, err)
	}
	line, err := c.reader.ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("reading reply to %q: %w", request, err)
	}
	return strings.TrimSuffix(line, "\n"), nil
}

// CallGet asks positiond for the current position of symbol.
func (c *Client) CallGet(symbol string) (int64, error) {
	res, err := c.Call(Request{Symbol: symbol})
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(res)
	if len(fields) != 2 || fields[0] != "POS" {
		return 0, fmt.Errorf("malformed positiond reply %q", res)
	}
	return strconv.ParseInt(fields[1], 10, 64)
}

// CallUpdate tells positiond to apply delta to the position of symbol.
func (c *Client) CallUpdate(symbol string, delta int64) error {
	res, err := c.Call(Request{Update: true, Symbol: symbol, Delta: delta})
	if err != nil {
		return err
	}
	if res != "OK" {
		return fmt.Errorf("positiond rejected update: %q", res)
	}
	return nil
}
