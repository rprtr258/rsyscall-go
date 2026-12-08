// Package trio provides structured concurrency with nurseries: tasks started
// in a nursery are guaranteed to complete before Wait returns, and their
// errors and panics propagate to the caller of Wait.
package trio

import "sync"

// Nursery collects goroutines started with StartSoon.
type Nursery struct {
	wg       sync.WaitGroup
	mu       sync.Mutex
	err      error
	panicked any
}

// New returns an empty nursery.
func New() *Nursery {
	return &Nursery{}
}

// StartSoon runs fn in a new goroutine.
func (n *Nursery) StartSoon(fn func() error) {
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		defer func() {
			if r := recover(); r != nil {
				n.mu.Lock()
				if n.panicked == nil {
					n.panicked = r
				}
				n.mu.Unlock()
			}
		}()
		if err := fn(); err != nil {
			n.mu.Lock()
			if n.err == nil {
				n.err = err
			}
			n.mu.Unlock()
		}
	}()
}

// Wait blocks until every task started in this nursery has finished, then
// returns the first error from a task, re-panicking a task panic if there
// was one.
func (n *Nursery) Wait() error {
	n.wg.Wait()
	if n.panicked != nil {
		panic(n.panicked)
	}
	return n.err
}
