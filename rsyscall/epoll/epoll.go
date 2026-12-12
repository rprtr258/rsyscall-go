// Package epoll adds non-blocking readiness observation to descriptors: an
// Epoller watches any number of descriptors in its thread's context and
// delivers readiness as Go channel values through AsyncFD handles.
//
// The epoll instance lives in the thread's context like every other
// resource; the pump goroutine runs one blocking epoll-wait op at a time on
// the thread's connection (50 ms server-side timeout), so other ops on the
// same thread queue behind each wait — dedicated threads keep latency low
// for hot paths, matching the rsyscall pattern.
package epoll

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"syscall"

	"integration/rsyscall"
	"integration/rsyscall/socket"
	"integration/rsyscall/structs"
)

// Op numbers ("Op number registry", range 0x38-0x3F):
//
//	0x38 epoll-create1 — a new epoll instance in the server
//	0x39 epoll-ctl     — ADD/MOD/DEL with a near fd and a u64 id
//	0x3a epoll-wait    — up to 32 events, one blocking wait of timeout ms
//	0x3b read          — read up to n bytes from a near fd
//	0x3c write         — write bytes to a near fd
const (
	opEpollCreate1 byte = 0x38
	opEpollCtl     byte = 0x39
	opEpollWait    byte = 0x3A
	opRead         byte = 0x3B
	opWrite        byte = 0x3C
)

// maxWaitEvents bounds one epoll-wait reply: 32 × (events u32 | id u64).
const maxWaitEvents = 32

// waitTimeoutMs is the server-side block per epoll-wait call.
const waitTimeoutMs = 50

// Epoller watches descriptors in its thread's context and delivers their
// readiness through the AsyncFD handles Add returned. Stop ends the pump.
type Epoller struct {
	t *rsyscall.Thread
	// epfd is the epoll instance's descriptor: a real fd here for a local
	// thread, a near number in the server otherwise.
	epfd    int
	isLocal bool

	mu   sync.Mutex
	next uint64
	afds map[uint64]*AsyncFD

	stopOnce sync.Once
	stopped  chan struct{}
}

// AsyncFD is one descriptor under the Epoller's watch. Readiness arrives
// on the channel Wait returns; Read, Write, Accept, and Connect wait for
// the matching readiness themselves.
type AsyncFD struct {
	e  *Epoller
	fd *rsyscall.FileDescriptor
	id uint64

	mu       sync.Mutex
	events   chan uint32
	unmapped bool
}

// Event masks (EPOLL*).
const (
	EventIn    uint32 = 0x1
	EventPri   uint32 = 0x2
	EventOut   uint32 = 0x4
	EventErr   uint32 = 0x8
	EventHup   uint32 = 0x10
	EventRdhup uint32 = 0x2000
)

// NewEpoller creates an epoll instance in t's context and starts the event
// pump goroutine. The Epoller watches descriptors of the same thread; a
// descriptor of another thread is rejected.
func NewEpoller(t *rsyscall.Thread) (*Epoller, error) {
	if t == nil {
		return nil, errors.New("epoll: nil thread")
	}
	var near int
	isLocal := t.IsLocal()
	if isLocal {
		fd, err := syscall.EpollCreate1(syscall.EPOLL_CLOEXEC)
		if err != nil {
			return nil, err
		}
		near = fd
	} else {
		body, _, err := t.Call(opEpollCreate1, nil, nil)
		if err != nil {
			return nil, fmt.Errorf("epoll: create1: %w", err)
		}
		if len(body) < 4 {
			return nil, errors.New("epoll: malformed create1 reply")
		}
		near = int(binary.LittleEndian.Uint32(body))
	}
	e := &Epoller{
		t:       t,
		epfd:    near,
		isLocal: isLocal,
		afds:    map[uint64]*AsyncFD{},
		stopped: make(chan struct{}),
	}
	go e.pump()
	return e, nil
}

// Add starts watching fd for the event mask and returns its handle. The
// caller keeps ownership of fd; Close on the AsyncFD only stops watching.
func (e *Epoller) Add(fd *rsyscall.FileDescriptor, mask uint32) (*AsyncFD, error) {
	if fd == nil {
		return nil, errors.New("epoll: nil fd")
	}
	// Local descriptors live in this process no matter how they were made
	// (Task() is nil for them); remote ones must belong to the Epoller's
	// own thread.
	if fd.IsLocal() != e.t.IsLocal() || (!fd.IsLocal() && fd.Task() != e.t) {
		return nil, errors.New("epoll: the fd belongs to another thread")
	}
	near, err := fd.Near()
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	e.next++
	id := e.next
	afd := &AsyncFD{
		e:      e,
		fd:     fd,
		id:     id,
		events: make(chan uint32, 1),
	}
	e.afds[id] = afd
	e.mu.Unlock()
	if err := e.ctl(syscall.EPOLL_CTL_ADD, near, mask, id); err != nil {
		e.mu.Lock()
		delete(e.afds, id)
		e.mu.Unlock()
		return nil, fmt.Errorf("epoll: add: %w", err)
	}
	return afd, nil
}

// MakeNewAfd wraps an fd that just appeared — an accepted connection, a
// signalfd read, anything — as an AsyncFD under the same watch: the
// AsyncFD-making step of the rsyscall accept flow, named for it.
func (e *Epoller) MakeNewAfd(fd *rsyscall.FileDescriptor, mask uint32) (*AsyncFD, error) {
	return e.Add(fd, mask)
}

// Stop stops the pump and unregisters every AsyncFD; the watched
// descriptors themselves stay open and are closed by their owners.
func (e *Epoller) Stop() {
	e.stopOnce.Do(func() {
		close(e.stopped)
		e.mu.Lock()
		for id, afd := range e.afds {
			afd.mu.Lock()
			afd.unmapped = true
			afd.mu.Unlock()
			if near, err := afd.fd.Near(); err == nil {
				_ = e.ctl(syscall.EPOLL_CTL_DEL, near, 0, id)
			}
			afd.deliver(0)
		}
		e.afds = map[uint64]*AsyncFD{}
		e.mu.Unlock()
		if e.isLocal {
			syscall.Close(e.epfd)
		}
	})
}

// ctl issues one epoll-ctl op for the near fd.
func (e *Epoller) ctl(ctlOp int, near int, mask uint32, id uint64) error {
	if e.isLocal {
		ev := syscall.EpollEvent{Events: mask, Fd: int32(id)}
		return syscall.EpollCtl(e.epfd, ctlOp, near, &ev)
	}
	payload := binary.LittleEndian.AppendUint32(nil, uint32(e.epfd))
	payload = binary.LittleEndian.AppendUint32(payload, uint32(ctlOp))
	payload = binary.LittleEndian.AppendUint32(payload, uint32(near))
	payload = binary.LittleEndian.AppendUint32(payload, mask)
	payload = binary.LittleEndian.AppendUint64(payload, id)
	_, _, err := e.t.Call(opEpollCtl, payload, nil)
	return err
}

// pump delivers events until Stop: one blocking epoll-wait per turn, then
// dispatch to the matching AsyncFD channels (coalescing, non-blocking).
func (e *Epoller) pump() {
	for {
		select {
		case <-e.stopped:
			return
		default:
		}
		events, err := e.wait()
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return // the thread or its epoll instance is gone
		}
		for _, ev := range events {
			e.mu.Lock()
			afd := e.afds[ev.id]
			e.mu.Unlock()
			if afd != nil {
				afd.deliver(ev.events)
			}
		}
	}
}

// waitEvent is one epoll event in pump form.
type waitEvent struct {
	events uint32
	id     uint64
}

// wait issues one epoll-wait with the pump's timeout and decodes the
// reply: [count u32] then count × [events u32][pad u32][id u64].
func (e *Epoller) wait() ([]waitEvent, error) {
	if e.isLocal {
		evs := make([]syscall.EpollEvent, maxWaitEvents)
		n, err := syscall.EpollWait(e.epfd, evs, waitTimeoutMs)
		if err != nil {
			return nil, err
		}
		out := make([]waitEvent, 0, n)
		for i := 0; i < n; i++ {
			out = append(out, waitEvent{events: evs[i].Events, id: uint64(evs[i].Fd)})
		}
		return out, nil
	}
	payload := binary.LittleEndian.AppendUint32(nil, uint32(e.epfd))
	payload = binary.LittleEndian.AppendUint32(payload, maxWaitEvents)
	payload = binary.LittleEndian.AppendUint32(payload, waitTimeoutMs)
	body, _, err := e.t.Call(opEpollWait, payload, nil)
	if err != nil {
		return nil, err
	}
	if len(body) < 4 {
		return nil, errors.New("epoll: malformed wait reply")
	}
	count := int(binary.LittleEndian.Uint32(body))
	if count > maxWaitEvents || len(body) < 4+count*16 {
		return nil, errors.New("epoll: malformed wait reply")
	}
	out := make([]waitEvent, 0, count)
	for i := 0; i < count; i++ {
		rec := body[4+i*16:]
		out = append(out, waitEvent{
			events: binary.LittleEndian.Uint32(rec),
			id:     binary.LittleEndian.Uint64(rec[8:]),
		})
	}
	return out, nil
}

// deliver pushes the event mask onto the AsyncFD's channel without
// blocking: one pending mask is coalesced, which is the right semantics
// for level-triggered readiness.
func (afd *AsyncFD) deliver(mask uint32) {
	select {
	case afd.events <- mask:
	default:
	}
}

// Wait returns a channel delivering the next readiness mask that matches
// wanted, however many events arrive meanwhile. A zero mask matches
// anything. After Stop, the channel closes.
func (afd *AsyncFD) Wait(mask uint32) <-chan uint32 {
	out := make(chan uint32, 1)
	go func() {
		defer close(out)
		for {
			select {
			case got := <-afd.events:
				// rsyscall wait_for semantics: any of the wanted bits, not all.
				if got&mask != 0 || (mask == 0 && got != 0) {
					out <- got
					return
				}
			case <-afd.e.stopped:
				return
			}
		}
	}()
	return out
}

// WaitForRdhup reports when the peer half-closed its write side, on the
// channel the caller can select on.
func (afd *AsyncFD) WaitForRdhup() <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		for got := range afd.Wait(EventRdhup | EventHup | EventErr) {
			if got&(EventRdhup|EventHup|EventErr) != 0 {
				return
			}
		}
	}()
	return done
}

// Read waits until the descriptor is readable and reads up to n bytes.
func (afd *AsyncFD) Read(n int) ([]byte, error) {
	<-afd.Wait(EventIn)
	return afd.readNow(n)
}

// readNow issues one read op without waiting for readiness.
func (afd *AsyncFD) readNow(n int) ([]byte, error) {
	near, err := afd.fd.Near()
	if err != nil {
		return nil, err
	}
	t := afd.e.t
	if t.IsLocal() {
		buf := make([]byte, n)
		m, err := syscall.Read(near, buf)
		if err != nil {
			return nil, err
		}
		return buf[:m], nil
	}
	payload := binary.LittleEndian.AppendUint32(nil, uint32(near))
	payload = binary.LittleEndian.AppendUint32(payload, uint32(n))
	body, _, err := t.Call(opRead, payload, nil)
	if err != nil {
		return nil, err
	}
	return body, nil
}

// Write waits until the descriptor is writable and writes all of b,
// chunked at the wire's body limit.
func (afd *AsyncFD) Write(b []byte) (int, error) {
	<-afd.Wait(EventOut)
	near, err := afd.fd.Near()
	if err != nil {
		return 0, err
	}
	t := afd.e.t
	if t.IsLocal() {
		return syscall.Write(near, b)
	}
	total := 0
	const chunk = rsyscall.MaxBody - 8 // near u32 + len u32
	for len(b) > 0 {
		chunk := chunk
		if chunk > len(b) {
			chunk = len(b)
		}
		payload := binary.LittleEndian.AppendUint32(nil, uint32(near))
		payload = binary.LittleEndian.AppendUint32(payload, uint32(chunk))
		payload = append(payload, b[:chunk]...)
		body, _, err := t.Call(opWrite, payload, nil)
		if err != nil {
			return total, err
		}
		if len(body) < 4 {
			return total, errors.New("epoll: malformed write reply")
		}
		written := int(binary.LittleEndian.Uint32(body))
		total += written
		b = b[written:]
		if written == 0 {
			return total, errors.New("epoll: write made no progress")
		}
	}
	return total, nil
}

// Accept waits until the descriptor is readable and accepts one pending
// connection, returning the new descriptor without registering it — wrap
// the result in MakeNewAfd to watch it.
func (afd *AsyncFD) Accept() (*rsyscall.FileDescriptor, structs.Sockaddr, error) {
	<-afd.Wait(EventIn)
	return socket.Accept(afd.fd)
}

// Connect issues socket.Connect on the wrapped descriptor: the readiness
// of a nonblocking connect shows up as EventOut on this AsyncFD's Wait.
func (afd *AsyncFD) Connect(sa structs.Sockaddr) error {
	return socket.Connect(afd.fd, sa)
}

// Close stops watching the descriptor; the descriptor itself stays open
// and is closed by its owner.
func (afd *AsyncFD) Close() error {
	afd.e.mu.Lock()
	_, ok := afd.e.afds[afd.id]
	delete(afd.e.afds, afd.id)
	afd.e.mu.Unlock()
	if !ok {
		return nil
	}
	near, err := afd.fd.Near()
	if err == nil {
		_ = afd.e.ctl(syscall.EPOLL_CTL_DEL, near, 0, afd.id)
	}
	afd.mu.Lock()
	afd.unmapped = true
	afd.mu.Unlock()
	afd.deliver(0)
	return nil
}

func init() {
	rsyscall.RegisterOp(opEpollCreate1, "epoll-create1", handleEpollCreate1)
	rsyscall.RegisterOp(opEpollCtl, "epoll-ctl", handleEpollCtl)
	rsyscall.RegisterOp(opEpollWait, "epoll-wait", handleEpollWait)
	rsyscall.RegisterOp(opRead, "epoll-read", handleRead)
	rsyscall.RegisterOp(opWrite, "epoll-write", handleWrite)
}
