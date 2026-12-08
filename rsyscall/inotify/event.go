package inotify

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// Mask bits for watches and events, from <sys/inotify.h>.
const (
	IN_ACCESS        uint32 = 0x00000001
	IN_MODIFY        uint32 = 0x00000002
	IN_ATTRIB        uint32 = 0x00000004
	IN_CLOSE_WRITE   uint32 = 0x00000008
	IN_CLOSE_NOWRITE uint32 = 0x00000010
	IN_OPEN          uint32 = 0x00000020
	IN_MOVED_FROM    uint32 = 0x00000040
	IN_MOVED_TO      uint32 = 0x00000080
	IN_CREATE        uint32 = 0x00000100
	IN_DELETE        uint32 = 0x00000200
	IN_DELETE_SELF   uint32 = 0x00000400
	IN_MOVE_SELF     uint32 = 0x00000800
	IN_UNMOUNT       uint32 = 0x00002000
	IN_Q_OVERFLOW    uint32 = 0x00004000
	IN_IGNORED       uint32 = 0x00008000
	IN_ONESHOT       uint32 = 0x80000000
	IN_ONLYDIR       uint32 = 0x01000000
	IN_DONT_FOLLOW   uint32 = 0x02000000
	IN_EXCL_UNLINK   uint32 = 0x04000000
	IN_MASK_CREATE   uint32 = 0x10000000
	IN_MASK_ADD      uint32 = 0x20000000
	IN_ISDIR         uint32 = 0x40000000
)

// Flags for inotify_init1, from <sys/inotify.h>.
const (
	IN_CLOEXEC  uint32 = 0x00080000
	IN_NONBLOCK uint32 = 0x00000800
)

// eventHeader is the fixed size of struct inotify_event before the name.
const eventHeader = 16

// Event is one inotify event: the watch descriptor that produced it, the
// event mask, a cookie linking IN_MOVED_FROM/IN_MOVED_TO pairs, and the
// filename relative to the watched directory. The name is empty for events
// on the watched object itself, such as the IN_Q_OVERFLOW overflow marker
// (wd -1) and IN_IGNORED.
type Event struct {
	Wd     int32
	Mask   uint32
	Cookie uint32
	Name   string
}

// ParseEvents parses a buffer of struct inotify_event as read from an
// inotify fd: each event is wd i32, mask u32, cookie u32, name length u32,
// then the NUL-padded name. Trailing NULs are trimmed from the name; a
// truncated trailing event fails the parse rather than yielding a corrupt
// event.
func ParseEvents(buf []byte) ([]Event, error) {
	var out []Event
	for len(buf) > 0 {
		if len(buf) < eventHeader {
			return nil, fmt.Errorf("inotify: %d trailing bytes after the last event", len(buf))
		}
		wd := int32(binary.LittleEndian.Uint32(buf[0:4]))
		mask := binary.LittleEndian.Uint32(buf[4:8])
		cookie := binary.LittleEndian.Uint32(buf[8:12])
		nameLen := int(binary.LittleEndian.Uint32(buf[12:16]))
		end := eventHeader + nameLen
		if nameLen > len(buf)-eventHeader {
			return nil, fmt.Errorf("inotify: event name length %d exceeds the remaining %d bytes", nameLen, len(buf)-eventHeader)
		}
		name := strings.TrimRight(string(buf[eventHeader:end]), "\x00")
		out = append(out, Event{Wd: wd, Mask: mask, Cookie: cookie, Name: name})
		buf = buf[end:]
	}
	return out, nil
}
