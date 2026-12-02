package store

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"path/filepath"
	"syscall"
	"testing"
)

// TestReadErrNamesFile (backlog 116, task 45 A): the error of
// ReadFileLimited for a buffer that is full before the limit names the
// file, as its other messages with ErrTooLarge do; it is ErrTooLarge
// and nothing else that it was not before (not ErrUnreadable, no
// *fs.PathError). readAtMostCap keeps its message without a path. Every
// other error of readAtMost is what unreadable made of it before: an
// *fs.PathError is ErrUnreadable with its text, any other error is
// returned as it is. ReadFileLimited reaches the buffer only on 386 with
// a limit of 2 GiB or more (none of the callers), so the test calls
// readErr with the error of readAtMostCap; that ReadFileLimited passes
// the error of readAtMost through readErr is checked in the source by
// TestReadErrLockFailedCalled.
func TestReadErrNamesFile(t *testing.T) {
	r := &noEmptyRead29a{n: 10000, limit: 1 << 30}
	_, full := readAtMostCap(r, 0, 10000, 4096)
	const inner = "store: file too large: the buffer is full at 4096 bytes before the limit"
	if full == nil || full.Error() != inner || !errors.Is(full, ErrTooLarge) {
		t.Fatalf("readAtMostCap: %v, want %q", full, inner)
	}
	err := readErr(filepath.Join(t.TempDir(), "epoch.rec"), full)
	const msg = "store: file too large: epoch.rec: the buffer is full at 4096 bytes before the limit"
	var pe *fs.PathError
	if err == nil || err.Error() != msg || !errors.Is(err, ErrTooLarge) || errors.Is(err, ErrUnreadable) ||
		errors.Is(err, ErrNotFound) || errors.Is(err, ErrNotRegular) || errors.As(err, &pe) {
		t.Fatalf("readErr: %v, want %q, only ErrTooLarge", err, msg)
	}

	read := &fs.PathError{Op: "read", Path: "/data/epoch.rec", Err: syscall.EIO}
	err = readErr("/data/epoch.rec", read)
	if err == nil || err.Error() != read.Error() || !errors.Is(err, ErrUnreadable) || !errors.Is(err, syscall.EIO) ||
		errors.Is(err, ErrTooLarge) || !errors.As(err, &pe) || pe != read {
		t.Fatalf("readErr of a read error: %v, want %q as ErrUnreadable", err, read)
	}
	if err := readErr("/data/epoch.rec", io.ErrUnexpectedEOF); err != io.ErrUnexpectedEOF {
		t.Fatalf("readErr of another error: %v, want it as it is", err)
	}
}

// TestReadErrLockFailedCalled (task 45 A): in the source, the error of
// readAtMost in ReadFileLimited goes through readErr, the only call of
// it, and unreadable is called there once only (for the open), so the
// message with the name of the file is the one ReadFileLimited gives
// (TestReadErrNamesFile cannot reach it through ReadFileLimited). In
// lock_unix.go, lockPath gives the error of fcntl only through
// lockFailed and formats no error itself (TestLockFailedMarked).
func TestReadErrLockFailedCalled(t *testing.T) {
	calls := func(file, fn string) map[string]int {
		t.Helper()
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		var decl *ast.FuncDecl
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil && fd.Name.Name == fn {
				decl = fd
			}
		}
		if decl == nil {
			t.Fatalf("%s does not declare %s", file, fn)
		}
		n := map[string]int{}
		ast.Inspect(decl.Body, func(x ast.Node) bool {
			if call, ok := x.(*ast.CallExpr); ok {
				switch f := call.Fun.(type) {
				case *ast.Ident:
					n[f.Name]++
				case *ast.SelectorExpr:
					if id, ok := f.X.(*ast.Ident); ok {
						n[id.Name+"."+f.Sel.Name]++
					}
				}
			}
			return true
		})
		return n
	}
	if n := calls("fs.go", "ReadFileLimited"); n["readErr"] != 1 || n["unreadable"] != 1 || n["readAtMost"] != 1 {
		t.Fatalf("ReadFileLimited calls readErr %d, unreadable %d, readAtMost %d times; want 1, 1, 1",
			n["readErr"], n["unreadable"], n["readAtMost"])
	}
	if n := calls("lock_unix.go", "lockPath"); n["lockFailed"] != 1 || n["fmt.Errorf"] != 0 || n["errors.New"] != 0 {
		t.Fatalf("lockPath calls lockFailed %d, fmt.Errorf %d, errors.New %d times; want 1, 0, 0",
			n["lockFailed"], n["fmt.Errorf"], n["errors.New"])
	}
}
