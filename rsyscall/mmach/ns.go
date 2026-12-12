package mmach

import (
	"encoding/binary"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"integration/rsyscall"
)

// Namespace identity tags name the namespaces a thread runs in, the way
// tasks carry pidns/userns/address_space identities: tags
// compare equal exactly when the threads share that namespace. In this
// port every thread is a fork+exec'd server process, so a clone inherits
// its forker's pid and user namespaces while every thread owns its own
// address space; after an unshare a thread's tags would change the same
// way. Zero is not a valid tag value: it marks a thread as untagged.
type (
	// PidNS is the identity of a pid namespace.
	PidNS uint64
	// UserNS is the identity of a user namespace.
	UserNS uint64
	// AddressSpace is the identity of a memory address space.
	AddressSpace uint64
)

// nsTags carries the recorded namespace identities of one thread.
type nsTags struct {
	pidns     PidNS
	userns    UserNS
	addrspace AddressSpace
}

// nsMu guards both the tag registry and the address-space counter. Entries
// accumulate for the lifetime of the process — a thread that exits leaves
// its entry behind, which costs a few dozen bytes per cloned thread.
var (
	nsMu         sync.Mutex
	nsTagsByTask              = map[*rsyscall.Thread]nsTags{}
	nsAddrSpace  AddressSpace = 1 // 0 marks untagged
)

// Clone clones t like rsyscall.Thread.Clone and records the clone's
// namespace identity tags at clone time: the fork+exec'd server inherits
// the forker's pid and user namespaces and owns a fresh address space.
func Clone(t *rsyscall.Thread) (*rsyscall.Thread, error) {
	if t == nil {
		return nil, errNilThread
	}
	parentTags, err := ensureTags(t)
	if err != nil {
		return nil, err
	}
	clone, err := t.Clone()
	if err != nil {
		return nil, err
	}
	nsMu.Lock()
	defer nsMu.Unlock()
	nsAddrSpace++
	nsTagsByTask[clone] = nsTags{pidns: parentTags.pidns, userns: parentTags.userns, addrspace: nsAddrSpace}
	return clone, nil
}

// PidNSTag returns the pid namespace identity recorded for t, or 0 when the
// thread is untagged. Tags are recorded by Clone (and memoized for an
// untagged thread the first time it is cloned through this package).
func PidNSTag(t *rsyscall.Thread) PidNS {
	nsMu.Lock()
	defer nsMu.Unlock()
	return nsTagsByTask[t].pidns
}

// UserNSTag returns the user namespace identity recorded for t, or 0 when
// the thread is untagged.
func UserNSTag(t *rsyscall.Thread) UserNS {
	nsMu.Lock()
	defer nsMu.Unlock()
	return nsTagsByTask[t].userns
}

// AddressSpaceTag returns the address space identity recorded for t, or 0
// when the thread is untagged. Identities are unique per thread because
// this port's threads never share their address space.
func AddressSpaceTag(t *rsyscall.Thread) AddressSpace {
	nsMu.Lock()
	defer nsMu.Unlock()
	return nsTagsByTask[t].addrspace
}

// ensureTags returns t's recorded tags, discovering them on first use: the
// local thread reads its own /proc/self/ns files, a remote thread asks its
// server with the ns-ident op. Both recordings are memoized.
func ensureTags(t *rsyscall.Thread) (nsTags, error) {
	nsMu.Lock()
	if tags, ok := nsTagsByTask[t]; ok {
		nsMu.Unlock()
		return tags, nil
	}
	nsMu.Unlock()
	pidInode, userInode, err := namespaceInodes(t)
	if err != nil {
		return nsTags{}, err
	}
	nsMu.Lock()
	defer nsMu.Unlock()
	nsAddrSpace++
	tags := nsTags{pidns: PidNS(pidInode), userns: UserNS(userInode), addrspace: nsAddrSpace}
	nsTagsByTask[t] = tags
	return tags, nil
}

// namespaceInodes returns the inode identities of the thread's pid and
// user namespaces: this process's for the local thread, the server's via
// the ns-ident op for remote threads.
func namespaceInodes(t *rsyscall.Thread) (uint64, uint64, error) {
	if t.IsLocal() {
		pid, err := procNSInode("/proc/self/ns/pid")
		if err != nil {
			return 0, 0, err
		}
		user, err := procNSInode("/proc/self/ns/user")
		if err != nil {
			return 0, 0, err
		}
		return pid, user, nil
	}
	body, err := wireCall(t, opNamespaceIdentify, nil)
	if err != nil {
		return 0, 0, err
	}
	if len(body) < 16 {
		return 0, 0, errors.New("rsyscall/mmach: ns-ident returned a malformed reply")
	}
	return binary.LittleEndian.Uint64(body), binary.LittleEndian.Uint64(body[8:16]), nil
}

// procNSInode extracts the inode from a /proc/self/ns/<kind> symlink such
// as "pid:[4026531836]".
func procNSInode(path string) (uint64, error) {
	link, err := os.Readlink(path)
	if err != nil {
		return 0, err
	}
	openIdx := strings.IndexByte(link, '[')
	closeIdx := strings.LastIndexByte(link, ']')
	if openIdx < 0 || closeIdx < openIdx+2 {
		return 0, errors.New("rsyscall/mmach: unexpected namespace link " + link)
	}
	return strconv.ParseUint(link[openIdx+1:closeIdx], 10, 64)
}

// handleNamespaceIdentify reports the server process's pid and user
// namespace inodes so the parent can tag threads cloned without this
// package.
func handleNamespaceIdentify(s *rsyscall.ServerConn, payload []byte, fdArgs []int) ([]byte, []int, int32) {
	if len(fdArgs) != 0 || len(payload) != 0 {
		return nil, nil, rejectFds(fdArgs)
	}
	pid, err := procNSInode("/proc/self/ns/pid")
	if err != nil {
		return []byte(err.Error()), nil, int32(syscall.EINVAL)
	}
	user, err := procNSInode("/proc/self/ns/user")
	if err != nil {
		return []byte(err.Error()), nil, int32(syscall.EINVAL)
	}
	body := binary.LittleEndian.AppendUint64(nil, pid)
	body = binary.LittleEndian.AppendUint64(body, user)
	return body, nil, 0
}
