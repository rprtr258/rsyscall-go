package integration_test

// Architecture rules, enforced. Each test encodes a settled governance
// decision as a check that fails when the rule regresses; the rules and
// their rationale live in TASKS.md and docs/adr/0001-governance-base.md.
//
// The tests parse this module's Go sources with go/parser, rooted at the
// module directory (the parent of the directory holding this file).

import (
	"bytes"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// moduleRoot returns the directory of this module, derived from this
// file's location.
func moduleRoot(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate the module root from this test's source path")
	}
	return filepath.Dir(thisFile)
}

// parsedPackages walks the module and parses every non-test Go file,
// keyed by package directory relative to the module root.
func parsedPackages(t *testing.T) map[string][]*ast.File {
	t.Helper()
	root := moduleRoot(t)
	files := make(map[string][]*ast.File)
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".jj", ".git", "plans", "docs":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		files[rel] = append(files[rel], file)
		return nil
	})
	if err != nil {
		t.Fatalf("walking the module: %v", err)
	}
	return files
}

// declaredOps returns every package-level constant declared with an
// explicit byte type, an integer value, and an op/Op name prefix — the
// naming convention design.md sets for wire op constants — keyed by value
// with the declaring "directory/Name" sites. Constants without the prefix
// (e.g. fcntlstat's fcntlSubGet sub-command codes) are not wire ops.
// Aliases without their own literal (e.g. `opPing = rsyscall.OpPing`) are
// not declarations of a new number.
func declaredOps(files map[string][]*ast.File) map[byte][]string {
	found := make(map[byte][]string)
	for dir, pkgFiles := range files {
		for _, file := range pkgFiles {
			for _, decl := range file.Decls {
				gen, ok := decl.(*ast.GenDecl)
				if !ok || gen.Tok != token.CONST {
					continue
				}
				for _, spec := range gen.Specs {
					vs := spec.(*ast.ValueSpec)
					if vs.Type == nil {
						continue
					}
					id, ok := vs.Type.(*ast.Ident)
					if !ok || id.Name != "byte" {
						continue
					}
					for i, name := range vs.Names {
						if !strings.HasPrefix(name.Name, "op") && !strings.HasPrefix(name.Name, "Op") {
							continue
						}
						if len(vs.Values) <= i {
							continue
						}
						lit, ok := vs.Values[i].(*ast.BasicLit)
						if !ok || lit.Kind != token.INT {
							continue
						}
						v, err := strconv.ParseInt(lit.Value, 0, 64)
						if err != nil || v < 0 || v > 0xFF {
							continue
						}
						found[byte(v)] = append(found[byte(v)], dir+"/"+name.Name)
					}
				}
			}
		}
	}
	return found
}

// testOpNumbersAreUnique fails when two packages declare the same op
// number: each wire op belongs to exactly one owner, and a duplicate
// declaration is either a parallel client (the deleted core sock.go) or a
// silent collision.
func TestOpNumbersAreUnique(t *testing.T) {
	for value, sites := range declaredOps(parsedPackages(t)) {
		if len(sites) > 1 {
			t.Errorf("op %#02x declared %d times: %s", value, len(sites), strings.Join(sites, ", "))
		}
	}
}

// opRanges is the settled op-number registry (design.md "Op number
// registry"), as the ranges each package may declare. Core owns the
// protocol range, the mkdir/chdir/mkdtemp placeholders, and the memsock
// ops.
var opRanges = map[string][][2]byte{
	"rsyscall":                  {{0x00, 0x0E}, {0x98, 0x99}},
	"rsyscall/unistd":           {{0x10, 0x1F}},
	"rsyscall/fcntlstat":        {{0x20, 0x27}},
	"rsyscall/socket":           {{0x28, 0x37}},
	"rsyscall/epoll":            {{0x38, 0x3F}},
	"rsyscall/siglib":           {{0x40, 0x4F}},
	"rsyscall/mmach":            {{0x50, 0x5F}},
	"rsyscall/inotify":          {{0x60, 0x67}},
	"rsyscall/environ":          {{0x68, 0x6F}},
	"rsyscall/tasks/persistent": {{0x70, 0x77}},
	"rsyscall/tasks/user":       {{0x78, 0x7F}},
	"rsyscall/tasks/ssh":        {{0x80, 0x87}},
	"rsyscall/loader":           {{0x88, 0x8F}},
	"rsyscall/nix":              {{0x90, 0x97}},
}

// testOpNumbersStayInRange fails when a package declares an op number
// outside the range design.md assigns to it.
func TestOpNumbersStayInRange(t *testing.T) {
	for value, sites := range declaredOps(parsedPackages(t)) {
		for _, site := range sites {
			dir := site[:strings.LastIndex(site, "/")]
			ranges, ok := opRanges[dir]
			if !ok {
				t.Errorf("%s declares op %#02x but owns no op range", dir, value)
				continue
			}
			inRange := false
			for _, r := range ranges {
				if value >= r[0] && value <= r[1] {
					inRange = true
					break
				}
			}
			if !inRange {
				t.Errorf("%s declares op %#02x outside its design.md range(s)", dir, value)
			}
		}
	}
}

// wireHelperNames are the wire-scaffolding helpers consolidated into core
// exports (round 2). A package redefining any of them is a fresh clone of
// plumbing that already has a single home.
var wireHelperNames = map[string]bool{
	"errnum": true, "errnumOf": true, "errnoOf": true, "wireErrno": true,
	"dupFD": true, "dupToNear": true, "dupNear": true, "closeFds": true,
	"closeAll": true, "setCloexec": true, "parseRights": true,
	"scmMaxFd": true, "cmsgSpaceMax": true, "buildRequest": true,
	"maxPayload": true, "maxBody": true, "arenaChunkSize": true,
}

// testWireHelpersStayInCore fails when a package outside core defines a
// helper that core already exports.
func TestWireHelpersStayInCore(t *testing.T) {
	for dir, pkgFiles := range parsedPackages(t) {
		if dir == "rsyscall" {
			continue
		}
		for _, file := range pkgFiles {
			for _, decl := range file.Decls {
				switch d := decl.(type) {
				case *ast.FuncDecl:
					if wireHelperNames[d.Name.Name] {
						t.Errorf("%s defines %s; the core export owns it", dir, d.Name.Name)
					}
				case *ast.GenDecl:
					if d.Tok != token.CONST && d.Tok != token.VAR {
						continue
					}
					for _, spec := range d.Specs {
						for _, name := range spec.(*ast.ValueSpec).Names {
							if wireHelperNames[name.Name] {
								t.Errorf("%s declares %s; the core export owns it", dir, name.Name)
							}
						}
					}
				}
			}
		}
	}
}

// gofmtQuirkFiles are files go1.27.0's gofmt CLI rejects outright
// ("method must have no type parameters", a toolchain quirk recorded in
// GOVERNANCE.md); format.Source accepts and rewrites them, so they are
// exempt from the gofmt-clean check until the toolchain is fixed.
var gofmtQuirkFiles = map[string]bool{
	"result/result.go":      true,
	"rsyscall/ram/batch.go": true,
	"rsyscall/ram/ram.go":   true,
}

// TestGofmtClean fails on any file gofmt would rewrite.
func TestGofmtClean(t *testing.T) {
	root := moduleRoot(t)
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".jj", ".git":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if gofmtQuirkFiles[rel] {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		formatted, err := format.Source(src)
		if err != nil {
			// a file that does not parse fails the build anyway
			return nil
		}
		if !bytes.Equal(src, formatted) {
			t.Errorf("%s is not gofmt-clean", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking the module: %v", err)
	}
}
