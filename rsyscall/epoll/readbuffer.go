package epoll

import (
	"bytes"
	"errors"
	"fmt"
	"io"
)

// AsyncReadBuffer is a buffered reader over an AsyncFD, with the parsing
// helpers async protocols need: fixed lengths, delimiters, lines, and
// netstrings. It mirrors the original's AsyncReadBuffer over Go buffers.
type AsyncReadBuffer struct {
	afd *AsyncFD
	buf []byte
}

// NewAsyncReadBuffer wraps afd with a read buffer of the given capacity.
func NewAsyncReadBuffer(afd *AsyncFD, bufSize int) *AsyncReadBuffer {
	if bufSize <= 0 {
		bufSize = 4096
	}
	return &AsyncReadBuffer{afd: afd, buf: make([]byte, 0, bufSize)}
}

// fill reads more bytes into the buffer, waiting for readability.
func (b *AsyncReadBuffer) fill() error {
	data, err := b.afd.Read(cap(b.buf))
	if err != nil {
		return err
	}
	if len(data) == 0 {
		// A 0-byte successful read on a nonblocking fd is EOF; without
		// this the buffered reads would spin on empty reads forever.
		return io.EOF
	}
	b.buf = append(b.buf, data...)
	return nil
}

// ReadSomeBytes returns whatever is available now, reading only if the
// buffer is empty.
func (b *AsyncReadBuffer) ReadSomeBytes() ([]byte, error) {
	if len(b.buf) == 0 {
		if err := b.fill(); err != nil {
			return nil, err
		}
	}
	out := b.buf
	b.buf = nil
	return out, nil
}

// ReadLength returns exactly n bytes.
func (b *AsyncReadBuffer) ReadLength(n int) ([]byte, error) {
	if n < 0 {
		return nil, errors.New("epoll: negative read length")
	}
	for len(b.buf) < n {
		if err := b.fill(); err != nil {
			return nil, err
		}
	}
	out := b.buf[:n]
	b.buf = b.buf[n:]
	return out, nil
}

// ReadUntilDelimiter returns the buffered bytes before the next delimiter,
// consuming the delimiter.
func (b *AsyncReadBuffer) ReadUntilDelimiter(delim byte) ([]byte, error) {
	for {
		if i := bytes.IndexByte(b.buf, delim); i >= 0 {
			out := b.buf[:i]
			b.buf = b.buf[i+1:]
			return out, nil
		}
		if err := b.fill(); err != nil {
			return nil, err
		}
	}
}

// ReadLine returns one newline-terminated line, without the newline.
func (b *AsyncReadBuffer) ReadLine() ([]byte, error) {
	return b.ReadUntilDelimiter('\n')
}

// ReadNetstring returns the contents of one netstring:
// "LEN:DATA," per the netstring convention.
func (b *AsyncReadBuffer) ReadNetstring() ([]byte, error) {
	head, err := b.ReadUntilDelimiter(':')
	if err != nil {
		return nil, err
	}
	var n int
	if _, err := fmt.Sscanf(string(head), "%d", &n); err != nil {
		return nil, fmt.Errorf("epoll: bad netstring length %q: %w", head, err)
	}
	body, err := b.ReadLength(n)
	if err != nil {
		return nil, err
	}
	if _, err := b.ReadLength(1); err != nil {
		return nil, err
	}
	if b.buf[len(b.buf)-1] != ',' {
		return nil, errors.New("epoll: netstring missing trailing comma")
	}
	return body, nil
}
