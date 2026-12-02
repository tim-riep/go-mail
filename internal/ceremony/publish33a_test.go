package ceremony

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestNofileOnlyThroughSetNofile (task 33 A point 1; backlog 118,
// review of task 29 C, H2): every Go file of this package, of every
// build tag and test or not, changes a resource limit only through
// setNofile, and every function that calls setNofile calls keepNofile
// as well, which fails the test when the limit is not back afterwards.
// A file that calls Setrlimit or Prlimit of any package directly
// (syscall.Setrlimit sets RLIMIT_NOFILE so that every child started
// later inherits it: review of task 28 A2, robustness H1) or names
// SYS_SETRLIMIT or SYS_PRLIMIT64 outside setNofile is reported with its
// position. The files are parsed, not built, so that a file of another
// system counts as well. setNofile must be called by its name: any
// other use of it (a function value, as in f := setNofile; task 41
// package A point 2, review of task 33 A) is reported, since a call
// through the value would escape the check of its callers.
//
// What the check does not see: a call of prlimit64 or setrlimit by its
// number instead of the name of the constant, by go:linkname, through
// cgo or assembly, or in a file of another package; a keepNofile that
// is called in the declaration but not on the path that changes the
// limit, or with the t of another test (keepNofile: subtests); a
// setNofile that lowers the hard limit (keepNofile).
//
// As go/build, the check passes over files whose names begin with "."
// or "_", which the go tool never builds (task 46 A point 1, review of
// task 41 A): an editor's lock link .#publish.go, a dangling symbolic
// link, or a _scratch.go that is no Go would fail it otherwise. Every
// other file must be read and parsed, or the test fails.
func TestNofileOnlyThroughSetNofile(t *testing.T) {
	matches, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var names, ignored []string
	for _, n := range matches {
		if strings.HasPrefix(n, ".") || strings.HasPrefix(n, "_") {
			ignored = append(ignored, n)
			continue
		}
		names = append(names, n)
	}
	if len(ignored) != 0 {
		t.Logf("passed over as the go tool does: %q", ignored)
	}
	fset := token.NewFileSet()
	var bad []string
	var callers []string
	defined := false
	for _, n := range names {
		src, err := os.ReadFile(n)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, n, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		// fn is the function declaration that holds the node, "" outside
		// one; declared is its name.
		for _, d := range f.Decls {
			fn := ""
			var declared *ast.Ident
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil {
				fn, declared = fd.Name.Name, fd.Name
			}
			calls := map[string]bool{}
			// callee holds the names called directly; ast.Inspect visits a
			// call before the name it calls.
			callee := map[*ast.Ident]bool{}
			ast.Inspect(d, func(x ast.Node) bool {
				switch x := x.(type) {
				case *ast.Ident:
					switch x.Name {
					case "Setrlimit", "Prlimit":
						bad = append(bad, fset.Position(x.Pos()).String()+": "+x.Name+" sets a limit directly; use setNofile and keepNofile")
					case "SYS_SETRLIMIT", "SYS_PRLIMIT64":
						if fn != "setNofile" {
							bad = append(bad, fset.Position(x.Pos()).String()+": "+x.Name+" outside setNofile")
						}
					case "setNofile":
						if x != declared && !callee[x] {
							bad = append(bad, fset.Position(x.Pos()).String()+": setNofile used other than in a call by its name (a function value escapes this check)")
						}
					}
				case *ast.CallExpr:
					if id, ok := x.Fun.(*ast.Ident); ok {
						calls[id.Name] = true
						callee[id] = true
					}
				}
				return true
			})
			if fn == "setNofile" {
				defined = true
				continue
			}
			if calls["setNofile"] && fn != "keepNofile" {
				callers = append(callers, fn)
				if !calls["keepNofile"] {
					bad = append(bad, n+": "+fn+" calls setNofile without keepNofile")
				}
			}
		}
	}
	slices.Sort(callers)
	t.Logf("%d files; functions that call setNofile: %s", len(names), strings.Join(callers, ", "))
	// The scan must have seen setNofile and its callers (a scan of the
	// wrong directory would find nothing and pass).
	if !defined || len(callers) == 0 {
		t.Fatalf("setNofile not found (%v) or never called (%q) in %d files", defined, callers, len(names))
	}
	for _, b := range bad {
		t.Error(b)
	}
}
