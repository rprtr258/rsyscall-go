package rsyscall

import "path/filepath"

// Path is a filesystem path.
type Path string

// Join appends elems to p with separators, like the / operator on
// rsyscall paths.
func (p Path) Join(elems ...string) Path {
	return Path(filepath.Join(append([]string{string(p)}, elems...)...))
}
