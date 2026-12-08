package mmach_test

import (
	"os"
	"strconv"
	"strings"
	"testing"

	"integration/rsyscall"
	"integration/rsyscall/mmach"
)

// nsInodeOf extracts the inode number from a namespace link like
// "pid:[4026531836]".
func nsInodeOf(t *testing.T, kind string) uint64 {
	t.Helper()
	link, err := os.Readlink("/proc/self/ns/" + kind)
	if err != nil {
		t.Fatalf("readlink /proc/self/ns/%s: %v", kind, err)
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(link, kind+":["), "]")
	inode, err := strconv.ParseUint(inner, 10, 64)
	if err != nil {
		t.Fatalf("parsing inode from %q: %v", link, err)
	}
	return inode
}

// TestNamespaceTagsInherit checks that mmach.Clone records namespace
// identity tags at clone time: a fresh test thread is untagged, cloning
// discovers the forker's pid and user namespaces (which the fork+exec'd
// server inherits) and mints a fresh address-space identity, and
// grandchildren chain the same way.
func TestNamespaceTagsInherit(t *testing.T) {
	thread := rsyscall.UseThread(t)
	if got := mmach.PidNSTag(thread); got != 0 {
		t.Fatalf("fresh thread has pidns tag %d, want untagged 0", got)
	}
	c1, err := mmach.Clone(thread)
	if err != nil {
		t.Fatalf("clone: %v", err)
	}
	t.Cleanup(func() { _ = c1.Exit() })
	if mmach.PidNSTag(thread) == 0 {
		t.Fatal("cloning did not memoize the forker's tags")
	}
	if mmach.PidNSTag(c1) != mmach.PidNSTag(thread) {
		t.Fatalf("clone pidns = %d, want forker's %d", mmach.PidNSTag(c1), mmach.PidNSTag(thread))
	}
	if mmach.UserNSTag(c1) != mmach.UserNSTag(thread) {
		t.Fatalf("clone userns = %d, want forker's %d", mmach.UserNSTag(c1), mmach.UserNSTag(thread))
	}
	if mmach.AddressSpaceTag(c1) == 0 || mmach.AddressSpaceTag(c1) == mmach.AddressSpaceTag(thread) {
		t.Fatalf("clone address space tag = %d, want a fresh identity (forker: %d)",
			mmach.AddressSpaceTag(c1), mmach.AddressSpaceTag(thread))
	}
	c2, err := mmach.Clone(c1)
	if err != nil {
		t.Fatalf("clone: %v", err)
	}
	t.Cleanup(func() { _ = c2.Exit() })
	if mmach.PidNSTag(c2) != mmach.PidNSTag(c1) || mmach.UserNSTag(c2) != mmach.UserNSTag(c1) {
		t.Fatal("grandchild did not inherit the parent's namespace tags")
	}
	if mmach.AddressSpaceTag(c2) == mmach.AddressSpaceTag(c1) {
		t.Fatal("grandchild shares the parent's address space identity")
	}
}

// TestNamespaceTagsLocal verifies that a local clone's recorded pid and
// user namespace identities match this process's own /proc/self/ns inodes.
func TestNamespaceTagsLocal(t *testing.T) {
	local, err := mmach.Clone(rsyscall.LocalThread)
	if err != nil {
		t.Fatalf("clone: %v", err)
	}
	t.Cleanup(func() { _ = local.Exit() })
	if uint64(mmach.PidNSTag(local)) != nsInodeOf(t, "pid") {
		t.Fatalf("local pidns tag = %d, want /proc inode %d", mmach.PidNSTag(local), nsInodeOf(t, "pid"))
	}
	if uint64(mmach.UserNSTag(local)) != nsInodeOf(t, "user") {
		t.Fatalf("local userns tag = %d, want /proc inode %d", mmach.UserNSTag(local), nsInodeOf(t, "user"))
	}
	if mmach.AddressSpaceTag(local) == 0 {
		t.Fatal("local clone has no address space tag")
	}
}
