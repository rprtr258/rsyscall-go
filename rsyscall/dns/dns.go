// Package dns ports rsyscall.org's DNS-on-threads story: name resolution
// whose transport lives in a thread's context, so queries follow the
// thread's network namespace instead of this process's. The original gets
// there with the clib's getaddrinfo running on a thread; Go owns
// resolution in stdlib net, so the port plugs thread-dialed sockets into
// net.Resolver's Dial hook instead: every lookup connects to the resolver
// through a socket created and connected in the thread's context.
//
// Nameserver addresses come from this process's /etc/resolv.conf — Go's
// resolver reads its own config — but the query transport is the thread's.
//
// Also here is the LUA rdata class ported from the original's
// rsysapps/dnspython_LUA.py: the RFC 852 "LUA" record type, a DNS record
// holding a script, parseable from and renderable to zone text.
package dns

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"

	"integration/rsyscall"
	"integration/rsyscall/socket"
	"integration/rsyscall/structs"
)

// DialerOnThread returns a net.Dialer whose connections are sockets
// created and connected in t's context: the connection lives in the
// thread's network namespace, whatever it is.
func DialerOnThread(t *rsyscall.Thread) *net.Dialer {
	return &net.Dialer{Resolver: ResolverOnThread(t)}
}

// ResolverOnThread returns a resolver whose queries travel over sockets in
// t's context.
func ResolverOnThread(t *rsyscall.Thread) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return DialThread(ctx, t, network, address)
		},
	}
}

// DialThread dials network/address with a socket created and connected in
// t's context, wrapped as a net.Conn through a parent-side copy: the
// connection's endpoints are the thread's, the wrapper is this process's
// handle on it. Only IPv4 destinations are supported, since the struct
// package carries no Inet6 sockaddr.
func DialThread(ctx context.Context, t *rsyscall.Thread, network, address string) (net.Conn, error) {
	fd, err := socketOnThread(t, network)
	if err != nil {
		return nil, err
	}
	sa, err := sockaddrFor(address)
	if err != nil {
		fd.Close()
		return nil, err
	}
	if err := socket.Connect(fd, sa); err != nil {
		fd.Close()
		return nil, err
	}
	// A parent-side copy makes the thread's socket wrappable here: the
	// dup'd fd is the same open socket description.
	local, err := fd.Dup()
	if err != nil {
		fd.Close()
		return nil, err
	}
	n, err := local.LocalFD()
	if err != nil {
		fd.Close()
		local.Close()
		return nil, err
	}
	file := os.NewFile(uintptr(n), "dns-on-thread:"+address)
	conn, err := net.FileConn(file)
	file.Close()
	if err != nil {
		fd.Close()
		local.Close()
		return nil, err
	}
	fd.Close()
	local.Close()
	go func() {
		<-ctx.Done()
		conn.Close()
	}()
	return conn, nil
}

// socketOnThread creates a blocking socket of the network's type in t's
// context. IPv4 only: the struct package has no Inet6 sockaddr. The
// connect blocks (no EINPROGRESS dance); os.NewFile hands the fd to Go's
// netpoller when wrapping it as a net.Conn, which switches it to
// nonblocking itself.
func socketOnThread(t *rsyscall.Thread, network string) (*rsyscall.FileDescriptor, error) {
	switch network {
	case "tcp", "tcp4":
		return socket.Socket(t, structs.AF_INET,
			structs.SocketType(int(structs.SOCK_STREAM)|syscall.SOCK_CLOEXEC), 0)
	case "udp", "udp4":
		return socket.Socket(t, structs.AF_INET,
			structs.SocketType(syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC), 0)
	default:
		return nil, fmt.Errorf("dns: unsupported network %q (IPv4 only)", network)
	}
}

// LUA is the RFC 852 LUA record: a DNS record whose rdata holds a script.
// Ported from the original's rsysapps/dnspython_LUA.py.
type LUA struct {
	// Type is the record type the script covers, such as "A" or "AAAA".
	Type string
	// Lua is the script's source text.
	Lua string
}

// String renders the record in zone-file form: TYPE "code".
func (l LUA) String() string { return l.Type + ` "` + l.Lua + `"` }

// ParseLUA parses one LUA record from zone text: the record type, then the
// quoted (or bare) script, whitespace-separated like dnspython's tokenizer
// collects them.
func ParseLUA(text string) (*LUA, error) {
	fields := strings.Fields(text)
	if len(fields) < 2 {
		return nil, fmt.Errorf("dns: LUA record needs a type and a script, got %q", text)
	}
	lua := strings.Join(fields[1:], " ")
	lua = strings.TrimPrefix(lua, `"`)
	lua = strings.TrimSuffix(lua, `"`)
	return &LUA{Type: fields[0], Lua: lua}, nil
}

// sockaddrFor builds the wire sockaddr for a host:port address. Only IPv4:
// the struct package carries no Inet6 sockaddr.
func sockaddrFor(address string) (structs.Sockaddr, error) {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, fmt.Errorf("dns: bad address %q: %w", address, err)
	}
	if !ap.Addr().Is4() {
		return nil, fmt.Errorf("dns: only IPv4 addresses supported, got %q", address)
	}
	return &structs.SockaddrIn{Port: uint16(ap.Port()), IP: ap.Addr().As4()}, nil
}
