//go:build linux

package inotify

import (
	"sync"
	"syscall"
	"time"
)

// pollInterval bounds both the wait for a queued event and how quickly the
// pump notices a stop: the pump drains the fd, then sleeps until either.
const pollInterval = 20 * time.Millisecond

// readBufSize is larger than any single inotify event (16 header bytes +
// name up to PATH_MAX), so a kernel read never fails with EINVAL.
const readBufSize = 8192

// Watch watches path with the given event mask in this process and returns
// parsed events on w.Events(). Relative paths resolve against this
// process's working directory. The instance is created IN_NONBLOCK and
// IN_CLOEXEC; the kernel queues events until they are delivered, so a slow
// consumer eventually sees IN_Q_OVERFLOW rather than losing events.
func Watch(path string, mask uint32) (*Watcher, error) {
	inst, err := Init1(nil, IN_NONBLOCK|IN_CLOEXEC)
	if err != nil {
		return nil, err
	}
	if _, err := inst.AddWatch(path, mask); err != nil {
		inst.Close()
		return nil, err
	}
	w := &Watcher{
		inst:   inst,
		events: make(chan Event),
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
	}
	go w.pump()
	return w, nil
}

// Watcher is a live inotify watch on one path.
type Watcher struct {
	inst      *Instance
	events    chan Event
	stop      chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

// Events returns the channel the watcher's events are delivered on. The
// channel is unbuffered and closes when the watch stops; consumers must
// keep receiving or call Close, since the pump blocks on delivery and the
// kernel queue grows in the meantime.
func (w *Watcher) Events() <-chan Event {
	return w.events
}

// Close stops the pump and closes the instance, removing all its watches.
// Close is idempotent and waits for the pump to stop, so no event is
// delivered after it returns.
func (w *Watcher) Close() error {
	w.closeOnce.Do(func() { close(w.stop) })
	<-w.done
	return w.inst.Close()
}

// pump reads events until the watch is stopped or the instance fails. It
// owns w.events and w.done: the channel closes exactly when the pump
// exits.
func (w *Watcher) pump() {
	defer close(w.done)
	defer close(w.events)
	for {
		select {
		case <-w.stop:
			return
		default:
		}
		if !w.drain() {
			return
		}
		select {
		case <-w.stop:
			return
		case <-time.After(pollInterval):
		}
	}
}

// drain reads all currently queued events and delivers them. It reports
// false when the pump must stop; a stop during delivery drops the
// remaining events.
func (w *Watcher) drain() bool {
	var buf [readBufSize]byte
	for {
		n, err := syscall.Read(w.inst.fd, buf[:])
		if err == syscall.EINTR {
			continue
		}
		if err == syscall.EAGAIN {
			return true
		}
		if err != nil {
			return false
		}
		evs, err := ParseEvents(buf[:n])
		if err != nil {
			return false
		}
		for _, ev := range evs {
			select {
			case w.events <- ev:
			case <-w.stop:
				return false
			}
		}
	}
}
