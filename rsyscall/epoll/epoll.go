// Package epoll ports rsyscall.org's epoller: non-blocking IO operations
// over an epoll instance living in a thread's context, with the original's
// edge-triggered design.
//
// The design, from the original's epoller.py:
//
//   - Descriptors are registered edge-triggered (EPOLLET). The EpolledFileDescriptor
//     (EFD) tracks readiness itself with posedge/negedge bookkeeping (FDStatus):
//     every epoll event is a posedge, every EAGAIN an explicit negedge. A
//     registration starts with optimistic posedges for IN and OUT, so the
//     first op never waits for an edge that already passed.
//   - One root event loop per process blocks in epoll_wait; to keep other
//     ops flowing while it blocks, the thread's activity fd — the
//     connection the server reads ops from — is registered on the epfd, so
//     any incoming op wakes the wait. Other Epollers are subsidiary: their
//     pump never blocks, it waits until another event loop reports the
//     epfd readable and then drains.
//   - AsyncFD wraps an EFD with the io helpers: Read/Write/Accept loop
//     wait-for-posedge, try, and negedge on EAGAIN.
package epoll

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"syscall"
	"unsafe"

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
//	0x3d epoll-activity — register the server's connection fd on an epfd
//	0x3e epoll-close    — close an epfd in the server
const (
	opEpollCreate1  byte = 0x38
	opEpollCtl      byte = 0x39
	opEpollWait     byte = 0x3A
	opRead          byte = 0x3B
	opWrite         byte = 0x3C
	opEpollActivity byte = 0x3D
	opEpollClose    byte = 0x3E
)

// maxWaitEvents bounds one epoll-wait reply: 32 × (events u32 | id u64).
const maxWaitEvents = 32

// waitTimeoutMs is the server-side block per epoll-wait call in poll mode.
const waitTimeoutMs = 50

// waitForever is the wire encoding of an infinite timeout.
const waitForever = 0xFFFFFFFF

// idActivity is the reserved registration id of the activity fd; the pump
// ignores its events (they only say new ops arrived).
const idActivity = 0

// Event masks (EPOLL*).
const (
	EventIn    uint32 = 0x1
	EventPri   uint32 = 0x2
	EventOut   uint32 = 0x4
	EventErr   uint32 = 0x8
	EventHup   uint32 = 0x10
	EventRdhup uint32 = 0x2000

	// EventET is EPOLLET, the edge-triggered flag every registration
	// carries.
	EventET uint32 = 1 << 31
)

// mode is how the pump finds work: poll loops with a short timeout, root
// blocks until the activity fd or a watched fd wakes it, subsidiary waits
// for another event loop to call it.
type mode int

const (
	modePoll mode = iota
	modeRoot
	modeSubsidiary
)

// ErrRemovedFromEpoll is returned by a waited EFD after Delete: its
// registration is gone, so its readiness will never arrive.
var ErrRemovedFromEpoll = errors.New("epoll: descriptor was removed from the epoll")

// ErrStopped is returned by waiters when the Epoller stops.
var ErrStopped = errors.New("epoll: epoller stopped")

// Epoller watches descriptors in its thread's context and delivers their
// readiness through the EFD and AsyncFD handles Register and Add returned.
// Stop ends the pump.
type Epoller struct {
	t *rsyscall.Thread
	// epfd is the epoll instance's descriptor: a real fd here for a local
	// thread, a near number in the server otherwise.
	epfd    int
	isLocal bool
	mode    mode
	// waitReadable serves subsidiary mode: called before each drain, it
	// returns when another event loop considers the epfd ready.
	waitReadable func() error

	mu   sync.Mutex
	next uint64
	afds map[uint64]*AsyncFD

	stopOnce sync.Once
	stopped  chan struct{}
}

// AsyncFD is one descriptor under the Epoller's watch: an EFD plus the io
// helpers Read, Write, Accept, and Connect, which wait for their readiness
// edge themselves and negedge on EAGAIN.
type AsyncFD struct {
	efd *EFD

	unmapped bool
}

// EFD is one edge-triggered registration: the FDStatus of posedges and
// negedges per event bit, with WaitFor consuming them. Register returns
// one; AsyncFD wraps it.
type EFD struct {
	e  *Epoller
	fd *rsyscall.FileDescriptor
	id uint64

	mu      sync.Mutex
	status  *FDStatus
	events  uint32 // registered mask, EPOLLET included
	removed bool
	pending []uint32 // recent raw real deliveries, replayed to late Waits

	waiters []*afdWaiter // one-shot Wait registrations, retired after delivery
}

// afdWaiter is one AsyncFD.Wait registration: the wanted mask (zero
// matches anything) and the buffered channel the caller selects on.
type afdWaiter struct {
	mask uint32
	ch   chan uint32
}

// pendingCap bounds the per-registration raw-event log; it matches the
// old shared events channel's buffer.
const pendingCap = 8

// matchesWaiter reports whether a raw event mask satisfies a waiter's
// wanted mask: any of the wanted bits, or anything for a zero mask.
func matchesWaiter(ev, mask uint32) bool {
	return ev&mask != 0 || (mask == 0 && ev != 0)
}

// FDStatus tracks readiness per event bit as posedge/negedge counts: each
// epoll delivery is a posedge, each EAGAIN an explicit negedge. A dropped
// negedge costs an EAGAIN next time; a dropped posedge would deadlock, so
// optimistic IO that succeeds must posedge too.
type FDStatus struct {
	mu     sync.Mutex
	counts map[uint32]int
	wake   chan struct{}
}

func newFDStatus(initial ...uint32) *FDStatus {
	s := &FDStatus{counts: map[uint32]int{}, wake: make(chan struct{})}
	for _, ev := range initial {
		s.counts[ev]++
	}
	return s
}

// posedge records that an event became ready; a composite mask posedges
// every bit in it, matching the per-bit bookkeeping consumeAny reads.
func (s *FDStatus) posedge(ev uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for bit := uint32(1); bit != 0; bit <<= 1 {
		if ev&bit != 0 {
			s.counts[bit]++
		}
	}
	select {
	case <-s.wake:
	default:
	}
	close(s.wake)
	s.wake = make(chan struct{})
}

// negedge records that an event stopped being ready (an EAGAIN happened).
func (s *FDStatus) negedge(ev uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for bit := uint32(1); bit != 0; bit <<= 1 {
		if ev&bit != 0 {
			if s.counts[bit] > 0 {
				s.counts[bit]--
			}
		}
	}
	select {
	case <-s.wake:
	default:
	}
	close(s.wake)
	s.wake = make(chan struct{})
}

// consumeAny takes one posedge of any bit in flags and returns the bit, or
// 0 when none are ready.
func (s *FDStatus) consumeAny(flags uint32) uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.consumeAnyLocked(flags)
}

// consumeAnyLocked is consumeAny without taking the mutex; callers
// holding s.mu use it to consume and capture atomically.
func (s *FDStatus) consumeAnyLocked(flags uint32) uint32 {
	for bit := uint32(1); bit != 0; bit <<= 1 {
		if flags&bit != 0 && s.counts[bit] > 0 {
			s.counts[bit]--
			return bit
		}
	}
	return 0
}

// waitStep consumes one posedge of any bit in flags; when none are ready
// it returns 0 plus the wake channel to park on. Consuming and capturing
// happen under one mutex hold, so a posedge either lands in the counts
// before the consume or closes the returned channel — a waiter can never
// miss one by parking after it fired.
func (s *FDStatus) waitStep(flags uint32) (uint32, <-chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ev := s.consumeAnyLocked(flags); ev != 0 {
		return ev, nil
	}
	return 0, s.wake
}

// current returns the ready bits among flags without consuming them.
func (s *FDStatus) current(flags uint32) uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out uint32
	for bit := uint32(1); bit != 0; bit <<= 1 {
		if flags&bit != 0 && s.counts[bit] > 0 {
			out |= bit
		}
	}
	return out
}

// wakeCh returns the channel closed on the next posedge or negedge.
func (s *FDStatus) wakeCh() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.wake
}

// woke broadcasts without changing counts, waking every waiter once.
func (s *FDStatus) woke() {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.wake:
	default:
	}
	close(s.wake)
	s.wake = make(chan struct{})
}

// NewEpoller creates an epoll instance in t's context and starts the event
// pump goroutine. The pump loops one short blocking wait at a time, so
// other ops on the same thread queue behind each wait — dedicated threads
// keep latency low, matching the rsyscall pattern. For a thread that
// should block instead, use MakeRoot.
func NewEpoller(t *rsyscall.Thread) (*Epoller, error) {
	return newEpoller(t, modePoll, nil)
}

// MakeRoot creates an epoller that may block in epoll_wait: it registers
// the thread's activity fd — the connection the server reads ops from — on
// the epfd, so incoming ops wake any wait. This is the original's
// "approach 2": everything that can do work is registered on the epfd, so
// blocking in it is safe.
func MakeRoot(t *rsyscall.Thread) (*Epoller, error) {
	e, err := newEpoller(t, modeRoot, nil)
	if err != nil {
		return nil, err
	}
	// Ask the server for its connection fd and register it edge-triggered
	// under the reserved activity id.
	body, _, err := e.t.Call(opEpollActivity, u32le(e.epfd), nil)
	if err != nil {
		e.Stop()
		return nil, fmt.Errorf("epoll: activity fd: %w", err)
	}
	if len(body) < 4 {
		e.Stop()
		return nil, errors.New("epoll: malformed activity reply")
	}
	near := int(int32(binary.LittleEndian.Uint32(body)))
	if err := e.ctl(syscall.EPOLL_CTL_ADD, near,
		EventIn|EventPri|EventErr|EventHup|EventRdhup|EventET, idActivity); err != nil {
		e.Stop()
		return nil, fmt.Errorf("epoll: registering the activity fd: %w", err)
	}
	return e, nil
}

// MakeSubsidiary wraps an existing epoll instance — usually one owned by
// another event loop — into an Epoller whose pump never blocks: it calls
// waitReadable, which must return when the epfd is readable, then drains
// with a zero timeout. This is the original's "approach 1", for threads
// that interoperate with an event loop that owns blocking.
func MakeSubsidiary(t *rsyscall.Thread, epfd *rsyscall.FileDescriptor, waitReadable func() error) (*Epoller, error) {
	if waitReadable == nil {
		return nil, errors.New("epoll: nil waitReadable")
	}
	near, err := epfd.Near()
	if err != nil {
		return nil, err
	}
	return newEpoller(t, modeSubsidiary, waitReadable, withEpfd(near, t.IsLocal()))
}

// withEpfd overrides the epfd for MakeSubsidiary.
type epfdOpt struct{ near int }

func withEpfd(near int, _ bool) epfdOpt { return epfdOpt{near: near} }

func newEpoller(t *rsyscall.Thread, m mode, waitReadable func() error, opts ...epfdOpt) (*Epoller, error) {
	if t == nil {
		return nil, errors.New("epoll: nil thread")
	}
	var near int
	isLocal := t.IsLocal()
	if len(opts) > 0 {
		near = opts[0].near
	} else if isLocal {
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
		t:            t,
		epfd:         near,
		isLocal:      isLocal,
		mode:         m,
		waitReadable: waitReadable,
		afds:         map[uint64]*AsyncFD{},
		stopped:      make(chan struct{}),
	}
	go e.pump()
	return e, nil
}

// fdOwnershipErr rejects descriptors of other threads: an Epoller watches
// descriptors of its own thread only.
func (e *Epoller) fdOwnershipErr(fd *rsyscall.FileDescriptor) error {
	if fd.IsLocal() != e.t.IsLocal() || (!fd.IsLocal() && fd.Task() != e.t) {
		return errors.New("epoll: descriptor does not belong to the epoller's thread")
	}
	return nil
}

// Add starts watching fd for the event mask and returns its handle. The
// caller keeps ownership of fd; Close on the AsyncFD only stops watching.
// Registration is edge-triggered; the handle starts with optimistic posedges
// for IN and OUT, so the first read or write never waits.
func (e *Epoller) Add(fd *rsyscall.FileDescriptor, mask uint32) (*AsyncFD, error) {
	e.mu.Lock()
	e.next++
	id := e.next
	e.mu.Unlock()
	efd := &EFD{
		e:      e,
		fd:     fd,
		id:     id,
		status: newFDStatus(EventIn, EventOut),
		events: mask | EventET,
	}
	a := &AsyncFD{efd: efd}
	// Register the handle before EPOLL_CTL_ADD: the fd may already be
	// ready (data queued before registration), and edge-triggered epoll
	// reports that initial readiness exactly once — a dispatch landing
	// before the handle exists would drop it forever.
	e.mu.Lock()
	e.afds[id] = a
	e.mu.Unlock()
	if err := e.ctlRemote(syscall.EPOLL_CTL_ADD, fd, efd.events, id); err != nil {
		e.mu.Lock()
		delete(e.afds, id)
		e.mu.Unlock()
		return nil, err
	}
	return a, nil
}

// Register starts watching fd edge-triggered for events and returns its
// EFD. The initial status carries posedges for IN and OUT: until the first
// event arrives, the descriptor is assumed ready for both, matching the
// original's optimistic start.
func (e *Epoller) Register(fd *rsyscall.FileDescriptor, events uint32) (*EFD, error) {
	if fd == nil {
		return nil, errors.New("epoll: nil fd")
	}
	if err := e.fdOwnershipErr(fd); err != nil {
		return nil, err
	}
	e.mu.Lock()
	e.next++
	id := e.next
	e.mu.Unlock()
	mask := events | EventET
	if err := e.ctlRemote(syscall.EPOLL_CTL_ADD, fd, mask, id); err != nil {
		return nil, err
	}
	return &EFD{
		e:      e,
		fd:     fd,
		id:     id,
		status: newFDStatus(EventIn, EventOut),
		events: mask,
	}, nil
}

// Add's registration path dispatches to the server for remote fds.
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
	if _, _, err := e.t.Call(opEpollCtl, payload, nil); err != nil {
		return fmt.Errorf("epoll: ctl: %w", err)
	}
	return nil
}

func (e *Epoller) ctlRemote(ctlOp int, fd *rsyscall.FileDescriptor, mask uint32, id uint64) error {
	near, err := fd.Near()
	if err != nil {
		return err
	}
	return e.ctl(ctlOp, near, mask, id)
}

// Status returns the descriptor's posedge/negedge bookkeeping.
func (efd *EFD) Status() *FDStatus { return efd.status }

// FD returns the watched descriptor.
func (efd *EFD) FD() *rsyscall.FileDescriptor { return efd.fd }

// Modify changes the watched event mask.
func (efd *EFD) Modify(events uint32) error {
	efd.mu.Lock()
	defer efd.mu.Unlock()
	if err := efd.e.ctlRemote(syscall.EPOLL_CTL_MOD, efd.fd, events|EventET, efd.id); err != nil {
		return err
	}
	efd.events = events | EventET
	return nil
}

// Delete stops watching the descriptor. Waiters receive
// ErrRemovedFromEpoll; an event still in flight for the id is dropped.
func (efd *EFD) Delete() error {
	efd.mu.Lock()
	defer efd.mu.Unlock()
	if err := efd.e.ctlRemote(syscall.EPOLL_CTL_DEL, efd.fd, 0, efd.id); err != nil {
		return err
	}
	efd.removed = true
	efd.status.woke()
	return nil
}

// waitFor blocks until one of flags is ready, consumes its posedge, and
// returns the bit consumed.
func (efd *EFD) waitFor(flags uint32) (uint32, error) {
	for {
		ev, wake := efd.status.waitStep(flags)
		if ev != 0 {
			return ev, nil
		}
		// The removed check runs after capturing wake: if Delete lands
		// later, its woke() closes exactly the captured channel, waking
		// this waiter into the check below; if it landed earlier, the
		// check fires without parking.
		efd.mu.Lock()
		removed := efd.removed
		efd.mu.Unlock()
		if removed {
			return 0, ErrRemovedFromEpoll
		}
		select {
		case <-wake:
		case <-efd.e.stopped:
			return 0, ErrStopped
		}
	}
}

// WaitFor blocks until one of flags becomes ready, consuming its posedge,
// and returns the bit consumed.
func (efd *EFD) WaitFor(flags uint32) (uint32, error) { return efd.waitFor(flags) }

// Close stops watching the descriptor and releases the handle's channel.
func (a *AsyncFD) Close() error {
	a.efd.mu.Lock()
	removed := a.efd.removed
	a.efd.mu.Unlock()
	if !removed {
		if err := a.efd.Delete(); err != nil {
			return err
		}
	}
	a.efd.e.mu.Lock()
	delete(a.efd.e.afds, a.efd.id)
	a.efd.e.mu.Unlock()
	a.unmapped = true
	return nil
}

// ID returns the registration id, also delivered in raw event records.
func (a *AsyncFD) ID() uint64 { return a.efd.id }

// Wait returns a channel delivering the next real readiness mask that
// matches wanted, however many events arrive meanwhile. A zero mask
// matches anything. Each raw event is fanned out to every registered
// waiter, and an event delivered before a Wait registered is replayed
// from the pending log — so an abandoned Wait never steals an event from
// an active one, and a late Wait still sees what already arrived. Events
// dispatched before any real readiness (the optimistic IN+OUT start) are
// never logged, so a fresh registration sees nothing until the epoller
// actually reports. After Stop, the channel closes.
func (a *AsyncFD) Wait(mask uint32) <-chan uint32 {
	out := make(chan uint32, 1)
	a.efd.mu.Lock()
	defer a.efd.mu.Unlock()
	select {
	case <-a.efd.e.stopped:
		close(out)
		return out
	default:
	}
	for _, ev := range a.efd.pending {
		if matchesWaiter(ev, mask) {
			out <- ev
			return out
		}
	}
	a.efd.waiters = append(a.efd.waiters, &afdWaiter{mask: mask, ch: out})
	return out
}

// WaitForRdhup reports when the peer half-closed its write side, on the
// channel the caller can select on.
func (a *AsyncFD) WaitForRdhup() <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		for got := range a.Wait(EventRdhup | EventHup | EventErr) {
			if got&(EventRdhup|EventHup|EventErr) != 0 {
				return
			}
		}
	}()
	return done
}

// isEAGAIN reports whether err is the would-block errno, in either
// spelling.
func isEAGAIN(err error) bool {
	return errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK)
}

// Read reads up to n bytes, waiting for an IN edge first: on EAGAIN the
// readiness is negedged and the wait repeats; any other error posedges
// ERR. The fd must be nonblocking.
func (a *AsyncFD) Read(n int) ([]byte, error) {
	for {
		if _, err := a.efd.waitFor(EventIn | EventRdhup | EventHup | EventErr); err != nil {
			return nil, err
		}
		data, err := a.readNow(n)
		if err == nil {
			a.efd.status.posedge(EventIn | EventRdhup | EventHup)
			return data, nil
		}
		if isEAGAIN(err) {
			a.efd.status.negedge(EventIn | EventRdhup | EventHup | EventErr)
			continue
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		a.efd.status.posedge(EventErr)
		return nil, err
	}
}

// readNow performs one read of up to n bytes without waiting.
func (a *AsyncFD) readNow(n int) ([]byte, error) {
	near, err := a.efd.fd.Near()
	if err != nil {
		return nil, err
	}
	if a.efd.e.isLocal {
		buf := make([]byte, n)
		m, err := readLocal(near, buf)
		if err != nil {
			return nil, err
		}
		return buf[:m], nil
	}
	payload := binary.LittleEndian.AppendUint32(nil, uint32(near))
	payload = binary.LittleEndian.AppendUint32(payload, uint32(n))
	body, _, err := a.efd.e.t.Call(opRead, payload, nil)
	if err != nil {
		return nil, err
	}
	return body, nil
}

// Write writes all of b, waiting for writability between chunks: on EAGAIN
// the readiness is negedged and the wait repeats. It returns the number of
// bytes written (all of them on success). The fd must be nonblocking.
func (a *AsyncFD) Write(b []byte) (int, error) {
	total := 0
	for len(b) > 0 {
		if _, err := a.efd.waitFor(EventOut | EventErr); err != nil {
			return total, err
		}
		n, err := a.writeNow(b)
		if err == nil {
			a.efd.status.posedge(EventOut)
			b = b[n:]
			total += n
			continue
		}
		if isEAGAIN(err) {
			a.efd.status.negedge(EventOut | EventErr)
			continue
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		a.efd.status.posedge(EventErr)
		return total, err
	}
	return total, nil
}

// writeNow performs one write of the leading chunk of b, sized to the
// wire payload limit.
func (a *AsyncFD) writeNow(b []byte) (int, error) {
	near, err := a.efd.fd.Near()
	if err != nil {
		return 0, err
	}
	if a.efd.e.isLocal {
		return writeLocal(near, b)
	}
	const chunk = rsyscall.MaxBody - 8 // near u32 + len u32
	n := chunk
	if n > len(b) {
		n = len(b)
	}
	payload := binary.LittleEndian.AppendUint32(nil, uint32(near))
	payload = binary.LittleEndian.AppendUint32(payload, uint32(n))
	payload = append(payload, b[:n]...)
	body, _, err := a.efd.e.t.Call(opWrite, payload, nil)
	if err != nil {
		return 0, err
	}
	if len(body) < 4 {
		return 0, errors.New("epoll: malformed write reply")
	}
	return int(binary.LittleEndian.Uint32(body)), nil
}

// Accept accepts one connection, waiting for readability first: on EAGAIN
// the readiness is negedged and the wait repeats. The listener must be
// nonblocking.
func (a *AsyncFD) Accept() (*rsyscall.FileDescriptor, structs.Sockaddr, error) {
	for {
		if _, err := a.efd.waitFor(EventIn | EventErr); err != nil {
			return nil, nil, err
		}
		fd, sa, err := socket.Accept(a.efd.fd)
		if err == nil {
			a.efd.status.posedge(EventIn)
			return fd, sa, nil
		}
		if isEAGAIN(err) {
			a.efd.status.negedge(EventIn | EventErr)
			continue
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		a.efd.status.posedge(EventErr)
		return nil, nil, err
	}
}

// Connect connects the descriptor, waiting for the connect to finish: an
// EINPROGRESS waits for the OUT edge (or an error edge) and reports
// success once the socket is writable.
func (a *AsyncFD) Connect(sa structs.Sockaddr) error {
	err := socket.Connect(a.efd.fd, sa)
	if err == nil || !errors.Is(err, syscall.EINPROGRESS) {
		return err
	}
	for {
		if _, err := a.efd.waitFor(EventOut | EventErr | EventHup); err != nil {
			return err
		}
		got := a.efd.status.current(EventOut | EventErr | EventHup)
		if got&EventOut != 0 {
			a.efd.status.consumeAny(EventOut)
			return nil
		}
		a.efd.status.consumeAny(EventErr | EventHup)
		return errors.New("epoll: connect failed")
	}
}

// MakeNewAfd registers another descriptor — usually an accepted
// connection — under the given event mask and returns its handle.
func (a *AsyncFD) MakeNewAfd(fd *rsyscall.FileDescriptor, mask uint32) (*AsyncFD, error) {
	return a.efd.e.Add(fd, mask)
}

// MakeNewAfd registers fd under the given event mask and returns its
// handle: the accepted-side companion of Accept, which returns the new
// descriptor unregistered.
func (e *Epoller) MakeNewAfd(fd *rsyscall.FileDescriptor, mask uint32) (*AsyncFD, error) {
	return e.Add(fd, mask)
}

// pump delivers events until Stop: one wait at a time on the thread's
// connection, dispatching to the matching handles.
func (e *Epoller) pump() {
	for {
		select {
		case <-e.stopped:
			return
		default:
		}
		got, err := e.waitOnce()
		if err != nil {
			// The thread is gone (or Stop closed the epfd): end delivery.
			return
		}
		e.dispatch(got)
	}
}

// waitOnce performs one epoll wait and returns the events; the timeout
// depends on the mode: root blocks until activity, subsidiary drains after
// its callback reports readiness, poll blocks for the short slice.
func (e *Epoller) waitOnce() ([]waitEvent, error) {
	if e.mode == modeSubsidiary {
		if err := e.waitReadable(); err != nil {
			return nil, err
		}
	}
	timeout := uint32(waitTimeoutMs)
	if e.mode == modeRoot {
		timeout = waitForever
	}
	if e.isLocal {
		evs := make([]syscall.EpollEvent, maxWaitEvents)
		for {
			n, err := syscall.EpollWait(e.epfd, evs, int(timeout))
			if errors.Is(err, syscall.EINTR) {
				// epoll_wait cannot restart itself after a signal
				// (SIGCHLD from spawned children, for instance); retry.
				continue
			}
			if err != nil {
				return nil, err
			}
			out := make([]waitEvent, n)
			for i := 0; i < n; i++ {
				out[i] = waitEvent{events: evs[i].Events, id: uint64(evs[i].Fd)}
			}
			return out, nil
		}
	}
	payload := binary.LittleEndian.AppendUint32(nil, uint32(e.epfd))
	payload = binary.LittleEndian.AppendUint32(payload, maxWaitEvents)
	payload = binary.LittleEndian.AppendUint32(payload, timeout)
	body, _, err := e.t.Call(opEpollWait, payload, nil)
	if err != nil {
		return nil, err
	}
	return decodeWaitReply(body)
}

// waitEvent is one delivered event record.
type waitEvent struct {
	events uint32
	id     uint64
}

// decodeWaitReply parses [count u32] + count × [events u32][pad u32][id u64].
func decodeWaitReply(body []byte) ([]waitEvent, error) {
	if len(body) < 4 {
		return nil, errors.New("epoll: malformed wait reply")
	}
	count := int(binary.LittleEndian.Uint32(body))
	if len(body) < 4+count*16 {
		return nil, errors.New("epoll: short wait reply")
	}
	out := make([]waitEvent, count)
	for i := 0; i < count; i++ {
		rec := body[4+i*16 : 4+(i+1)*16]
		out[i] = waitEvent{
			events: binary.LittleEndian.Uint32(rec[0:4]),
			id:     binary.LittleEndian.Uint64(rec[8:16]),
		}
	}
	return out, nil
}

// dispatch delivers one batch of events: posedges into the status
// bookkeeping, raw masks appended to the pending log and fanned out to
// every matching waiter (a full buffer keeps its older undelivered mask
// and drops this one). Activity events (id 0) only say new ops arrived
// and are dropped.
func (e *Epoller) dispatch(got []waitEvent) {
	for _, ev := range got {
		if ev.id == idActivity {
			continue
		}
		e.mu.Lock()
		a := e.afds[ev.id]
		e.mu.Unlock()
		if a == nil {
			continue
		}
		a.efd.status.posedge(ev.events)
		a.efd.mu.Lock()
		select {
		case <-e.stopped:
			a.efd.mu.Unlock()
			continue
		default:
		}
		a.efd.pending = append(a.efd.pending, ev.events)
		if len(a.efd.pending) > pendingCap {
			a.efd.pending = a.efd.pending[len(a.efd.pending)-pendingCap:]
		}
		remaining := a.efd.waiters[:0]
		for _, w := range a.efd.waiters {
			if matchesWaiter(ev.events, w.mask) {
				select {
				case w.ch <- ev.events:
					continue // delivered: one-shot waiter retires
				default:
					remaining = append(remaining, w)
				}
			} else {
				remaining = append(remaining, w)
			}
		}
		a.efd.waiters = remaining
		a.efd.mu.Unlock()
	}
}

// Stop ends delivery and releases the epoll instance: the epfd is closed
// in its thread's context, which also breaks a root pump blocked in
// epoll-wait.
func (e *Epoller) Stop() {
	e.stopOnce.Do(func() {
		close(e.stopped)
		// Close every outstanding Wait channel so their callers unblock.
		// stopped is already closed, so dispatch can no longer send, and
		// a fresh Wait returns a closed channel instead of registering.
		e.mu.Lock()
		afds := make([]*AsyncFD, 0, len(e.afds))
		for _, a := range e.afds {
			afds = append(afds, a)
		}
		e.mu.Unlock()
		for _, a := range afds {
			a.efd.mu.Lock()
			waiters := a.efd.waiters
			a.efd.waiters = nil
			a.efd.mu.Unlock()
			for _, w := range waiters {
				close(w.ch)
			}
		}
		if e.isLocal {
			syscall.Close(e.epfd)
			return
		}
		payload := binary.LittleEndian.AppendUint32(nil, uint32(e.epfd))
		e.t.Call(opEpollClose, payload, nil)
	})
}

// readLocal performs one local read for local-thread epollers; a zero
// errno converts to a nil error, since syscall.Errno(0) would be a typed
// non-nil error.
func readLocal(near int, buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	m, _, errno := syscall.Syscall(syscall.SYS_READ, uintptr(near),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if errno != 0 {
		return int(m), errno
	}
	return int(m), nil
}

// writeLocal performs one local write for local-thread epollers.
func writeLocal(near int, b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	m, _, errno := syscall.Syscall(syscall.SYS_WRITE, uintptr(near),
		uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	if errno != 0 {
		return int(m), errno
	}
	return int(m), nil
}

func u32le(v int) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], uint32(v))
	return b[:]
}

// init registers this package's ops; the re-exec'd test binary runs every
// package init before serving, so servers always know them.
func init() {
	rsyscall.RegisterOp(opEpollCreate1, "epoll-create1", handleEpollCreate1)
	rsyscall.RegisterOp(opEpollCtl, "epoll-ctl", handleEpollCtl)
	rsyscall.RegisterOp(opEpollWait, "epoll-wait", handleEpollWait)
	rsyscall.RegisterOp(opRead, "epoll-read", handleRead)
	rsyscall.RegisterOp(opWrite, "epoll-write", handleWrite)
	rsyscall.RegisterOp(opEpollActivity, "epoll-activity", handleEpollActivity)
	rsyscall.RegisterOp(opEpollClose, "epoll-close", handleEpollClose)
}
