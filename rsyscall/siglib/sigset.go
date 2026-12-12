package siglib

import (
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
)

// Sigset is a set of signals: one 8-byte kernel sigset word, with bit n-1
// set for signal n. It covers signals 1–64, which is every signal on the
// 64-bit Linux ports this module targets, and is the wire form of the
// sigset arguments of sigprocmask and signalfd (kernel sigsetsize 8).
type Sigset uint64

// How arguments of Sigprocmask, per sigprocmask(2).
const (
	SigBlock   = 0 // add set to the blocked signals
	SigUnblock = 1 // remove set from the blocked signals
	SigSetmask = 2 // set the blocked signals to set
)

// EmptySigset is the empty signal set.
func EmptySigset() Sigset { return 0 }

// FullSigset is the set of all 64 signals.
func FullSigset() Sigset { return ^Sigset(0) }

// NewSigset builds a set from sigs.
func NewSigset(sigs ...syscall.Signal) Sigset {
	var s Sigset
	for _, sig := range sigs {
		s = s.Add(sig)
	}
	return s
}

// checkSig panics for signals outside the 1–64 range a Sigset can hold,
// so a mutator never silently drops a bit.
func (s Sigset) checkSig(sig syscall.Signal) {
	if sig < 1 || sig > 64 {
		panic(fmt.Sprintf("siglib: signal %d outside the 1–64 range a Sigset holds", sig))
	}
}

// Add returns the set with sig added.
func (s Sigset) Add(sig syscall.Signal) Sigset {
	s.checkSig(sig)
	return s | (1 << (sig - 1))
}

// Delete returns the set without sig.
func (s Sigset) Delete(sig syscall.Signal) Sigset {
	s.checkSig(sig)
	return s &^ (1 << (sig - 1))
}

// Contains reports whether sig is in the set; out-of-range signals are
// never in it.
func (s Sigset) Contains(sig syscall.Signal) bool {
	if sig < 1 || sig > 64 {
		return false
	}
	return s&(1<<(sig-1)) != 0
}

// Empty reports whether the set holds no signals.
func (s Sigset) Empty() bool { return s == 0 }

// Size returns the wire size of a Sigset: one 8-byte sigset word.
func (s Sigset) Size() int { return 8 }

// Marshal serializes the set, little-endian, as the kernel sigset word.
func (s Sigset) Marshal() []byte {
	return binary.LittleEndian.AppendUint64(nil, uint64(s))
}

// Unmarshal parses a marshaled Sigset.
func (s *Sigset) Unmarshal(b []byte) error {
	if len(b) < 8 {
		return errors.New("siglib: sigset too short for an 8-byte kernel sigset word")
	}
	*s = Sigset(binary.LittleEndian.Uint64(b))
	return nil
}
