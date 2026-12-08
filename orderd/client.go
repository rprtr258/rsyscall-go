package orderd

import (
	"bufio"
	"fmt"
	"net"
	"strings"
)

// Request is one order to submit to orderd. orderd decides whether to accept
// it; the client merely submits it.
type Request struct {
	Side   string // "BUY" or "SELL"
	Symbol string
	Qty    int64
}

// String renders the order in orderd's wire format, like "BUY AAPL 10".
func (o Request) String() string {
	return fmt.Sprintf("%s %s %d", o.Side, o.Symbol, o.Qty)
}

// OrderClient is a handle on a client submitting orders to a running orderd.
type OrderClient struct {
	conn   net.Conn
	reader *bufio.Reader
}

// NewClient connects to the running orderd at ord's address. A client
// runs in this program and uses no thread of its own. Call submits one
// request and reads one reply line.
func NewClient(ord *Orderd) (*OrderClient, error) {
	conn, err := net.Dial("tcp", ord.Addr)
	if err != nil {
		return nil, fmt.Errorf("connecting to orderd at %s: %w", ord.Addr, err)
	}
	return &OrderClient{conn, bufio.NewReader(conn)}, nil
}

func (c *OrderClient) Close() {
	c.conn.Close()
}

func (c *OrderClient) Call(request Request) (string, error) {
	if _, err := fmt.Fprintln(c.conn, request); err != nil {
		return "", fmt.Errorf("sending %q: %w", request, err)
	}
	line, err := c.reader.ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("reading reply to %q: %w", request, err)
	}
	return strings.TrimSuffix(line, "\n"), nil
}
