//go:build linux

package inotify

import (
	"encoding/binary"
	"syscall"
	"testing"
	"time"
)

// The wire ops run in the thread's server, so their server side is tested
// by invoking the handlers like the dispatcher would, with real fds.

func TestHandleInit1(t *testing.T) {
	payload := make([]byte, 4)
	binary.LittleEndian.PutUint32(payload, uint32(IN_CLOEXEC))
	reply, retFds, errno := handleInotifyInit1(nil, payload, nil)
	if errno != 0 {
		t.Fatalf("handle init1: errno %d", errno)
	}
	if len(reply) != 4 || len(retFds) != 1 {
		t.Fatalf("malformed reply: body %d bytes, %d returned fds", len(reply), len(retFds))
	}
	near := int(int32(binary.LittleEndian.Uint32(reply)))
	if near < 10 {
		t.Fatalf("near fd %d below the >= 10 convention", near)
	}
	// The returned fd is a live inotify instance; verify and close it. In a
	// direct invocation the SCM copy is the same fd as near — over the wire
	// the dispatcher transmits it to the client, which receives its own
	// number.
	if _, err := syscall.InotifyAddWatch(retFds[0], t.TempDir(), IN_OPEN); err != nil {
		t.Fatalf("returned fd unusable: %v", err)
	}
	if err := syscall.Close(near); err != nil {
		t.Fatalf("closing fd %d: %v", near, err)
	}
}

func TestHandleInit1BadPayload(t *testing.T) {
	if _, _, errno := handleInotifyInit1(nil, nil, nil); errno != int32(syscall.EINVAL) {
		t.Fatalf("empty payload: errno %d, want EINVAL", errno)
	}
}

func TestHandleAddWatchRmWatch(t *testing.T) {
	inst, err := Init1(nil, IN_NONBLOCK)
	if err != nil {
		t.Fatalf("init1: %v", err)
	}
	defer inst.Close()

	payload := make([]byte, 8)
	binary.LittleEndian.PutUint32(payload[0:4], uint32(inst.fd))
	binary.LittleEndian.PutUint32(payload[4:8], uint32(IN_OPEN))
	payload = append(payload, t.TempDir()...)
	reply, _, errno := handleInotifyAddWatch(nil, payload, nil)
	if errno != 0 {
		t.Fatalf("handle add watch: errno %d", errno)
	}
	wd := int32(binary.LittleEndian.Uint32(reply))
	if wd <= 0 {
		t.Fatalf("add watch returned wd %d", wd)
	}

	rm := make([]byte, 8)
	binary.LittleEndian.PutUint32(rm[0:4], uint32(inst.fd))
	binary.LittleEndian.PutUint32(rm[4:8], uint32(wd))
	if _, _, errno := handleInotifyRmWatch(nil, rm, nil); errno != 0 {
		t.Fatalf("handle rm watch: errno %d", errno)
	}
	// Removing an unknown watch fails with EINVAL, per inotify_rm_watch(2).
	if _, _, errno := handleInotifyRmWatch(nil, rm, nil); errno != int32(syscall.EINVAL) {
		t.Fatalf("second rm watch: errno %d, want EINVAL", errno)
	}
}

func TestRmWatchQueuesIgnored(t *testing.T) {
	inst, err := Init1(nil, IN_NONBLOCK|IN_CLOEXEC)
	if err != nil {
		t.Fatalf("init1: %v", err)
	}
	defer inst.Close()
	wd, err := inst.AddWatch(t.TempDir(), IN_OPEN)
	if err != nil {
		t.Fatalf("add watch: %v", err)
	}
	if err := inst.RmWatch(wd); err != nil {
		t.Fatalf("rm watch: %v", err)
	}
	// The kernel queues IN_IGNORED for the removed watch.
	var buf [256]byte
	deadline := time.Now().Add(5 * time.Second)
	for {
		n, err := syscall.Read(inst.fd, buf[:])
		if err == syscall.EINTR {
			continue
		}
		if err == syscall.EAGAIN {
			if time.Now().After(deadline) {
				t.Fatal("timed out waiting for IN_IGNORED")
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		evs, err := ParseEvents(buf[:n])
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if len(evs) != 1 || evs[0].Wd != wd || evs[0].Mask != IN_IGNORED {
			t.Fatalf("got %+v, want IN_IGNORED on wd %d", evs, wd)
		}
		return
	}
}
