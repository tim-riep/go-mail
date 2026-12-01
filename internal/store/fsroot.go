package store

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// The functions of this file work on a directory held by an os.Root
// instead of a path (backlog 72: gomail-ceremony publish opens
// platform/ of the data directory once and does everything after that
// relative to it). A name is a name in that directory, never a path
// with separators. os.Root follows a symbolic link inside the directory
// and refuses one that leaves it; the callers that must not follow a
// link look at the name with Root.Lstat first and compare it with what
// they opened (os.SameFile), as they do for a path.
//
// The errors are those of the functions on a path (OpenRegular,
// ReadDir, WriteFileAtomic, CreateFileAtomic, SyncDir): os.Root names
// only the name in the directory and its own operation ("openat
// ingest-1.cert", "renameat .tmp-... witnesses.rec"), and a file opened
// through a root opened as "<dir>/." is named "<dir>/./<name>". pathErrIn
// gives every fs.PathError and os.LinkError the path
// filepath.Join(root.Name(), name) and the operation of the os function
// on a path (open, rename, link), as removeNameIn does (review of task
// 26 package B, N2).

// pathOps maps an operation of os.Root to that of the os function on a
// path.
var pathOps = map[string]string{"openat": "open", "renameat": "rename", "linkat": "link"}

// underlying is the error inside an fs.PathError, an os.LinkError or an
// os.SyscallError, for an error that removeNameIn reports with its own
// path; any other error is returned as it is.
func underlying(err error) error {
	var pe *fs.PathError
	var le *os.LinkError
	var se *os.SyscallError
	switch {
	case errors.As(err, &pe):
		return pe.Err
	case errors.As(err, &le):
		return le.Err
	case errors.As(err, &se):
		return se.Err
	}
	return err
}

// pathErrIn is err of an os.Root call for name in the directory root
// holds, or of a file opened through it, with the path of name and the
// operation of the os function on a path: an fs.PathError gets the path
// filepath.Join(root.Name(), name), an os.LinkError the paths of its
// two names, which os.Root reports relative to the directory. Any other
// error is returned as it is.
func pathErrIn(root *os.Root, name string, err error) error {
	var le *os.LinkError
	if errors.As(err, &le) {
		if op, ok := pathOps[le.Op]; ok {
			le.Op = op
		}
		le.Old, le.New = filepath.Join(root.Name(), le.Old), filepath.Join(root.Name(), le.New)
		return err
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		if op, ok := pathOps[pe.Op]; ok {
			pe.Op = op
		}
		pe.Path = filepath.Join(root.Name(), name)
	}
	return err
}

// OpenRegularIn is OpenRegular for the file name in the directory that
// root holds: opened with O_NONBLOCK (and O_NOCTTY on Unix), checked
// with fstat after the open; a FIFO, a device or a directory is
// ErrNotRegular, a missing name ErrNotFound. The messages name the file
// as OpenRegular does ("open <dir>/<name>: ...", pathErrIn).
func OpenRegularIn(root *os.Root, name string) (*os.File, fs.FileInfo, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|openNoCTTY, 0)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, fmt.Errorf("%w: %s", ErrNotFound, filepath.Base(name))
		}
		return nil, nil, pathErrIn(root, name, err)
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, pathErrIn(root, name, err)
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, nil, fmt.Errorf("store: %s is %w", filepath.Base(name), ErrNotRegular)
	}
	return f, fi, nil
}

// ReadDirIn is ReadDir for the directory that root holds: its entries
// sorted by name, wherever its path is now. File.ReadDir of a directory
// opened through an os.Root looks at every entry with fstatat(2)
// relative to that descriptor (AT_SYMLINK_NOFOLLOW; os.Root on Unix),
// never by a path, also on a file system that reports no type in the
// listing (DT_UNKNOWN): the type of an entry is that in the directory
// root holds. An entry gone between the listing and its fstatat is left
// out, as by os.ReadDir. The errors name the directory as ReadDir does
// (root.Name() without a trailing "/.", pathErrIn), not the name
// "<dir>/./." of the descriptor.
func ReadDirIn(root *os.Root) ([]fs.DirEntry, error) {
	d, err := root.Open(".")
	if err != nil {
		return nil, pathErrIn(root, ".", err)
	}
	defer d.Close()
	entries, err := d.ReadDir(-1)
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	if err != nil {
		err = pathErrIn(root, ".", err)
	}
	return entries, err
}

// ErrReplacedMeanwhile reports that a name the functions of this file
// wrote through a temporary file is not that file when they look at it
// again with Root.Lstat (backlog 108, review of task 33 A, H1): after
// the rename or link, name is missing, is not a regular file or is
// another file than the one written (os.SameFile against the fstat of
// the temporary file); or, when the temporary name is to be removed, it
// is missing or is not the file written any more (written.dropTemp).
// Another process changed the directory meanwhile. Nothing that is not
// the file written is removed: such an entry stays where it is, or under
// the name the temporary name was moved to (written.dropTemp), and the
// error names it.
var ErrReplacedMeanwhile = errors.New("another process changed the directory meanwhile")

// errIsDirIn reports a directory under a name that removeNameIn must
// remove with unlink (removenamein_other.go; unlinkat(2) reports
// EISDIR itself).
var errIsDirIn = errors.New("is a directory")

// isDirErr tells whether err of removeNameIn reports a directory under
// the name: EISDIR of unlinkat(2) on Linux, errIsDirIn on the systems of
// removenamein_other.go. On AIX unlinkat(2) of a directory may report
// EPERM instead (POSIX allows both); that error is returned as it is,
// and the directory stays all the same.
func isDirErr(err error) bool {
	return errors.Is(err, syscall.EISDIR) || errors.Is(err, errIsDirIn)
}

// newTempName returns a new name for a temporary file in a directory:
// tmpPrefix and 16 hexadecimal digits from crypto/rand, so that no
// other process can know it before it is there.
func newTempName() (string, error) {
	var rnd [8]byte
	if _, err := io.ReadFull(rand.Reader, rnd[:]); err != nil {
		return "", err
	}
	return tmpPrefix + hex.EncodeToString(rnd[:]), nil
}

// tempInHook, if set, is called by the functions of this file that
// write through a temporary file, with the root, the temporary name and
// the point: "opened" after the open of the temporary file, its fstat
// and the duplicate of its descriptor, before anything is written;
// "written" after the data are written and synced, before the close;
// "rename" or "link" before the rename or link to the name; "renamed"
// or "linked" after it, before the name is looked at again; "unlink"
// with the name the temporary name was moved to (written.dropTemp), or
// with the temporary name itself when that rename failed
// (written.dropTempInPlace), after it was looked at, before its unlink.
// Only tests set it (SetTempInHook, in a build with the tag gomail_test
// only, for the tests of gomail-ceremony publish): it stands for
// another process that changes the directory at that point.
var tempInHook func(root *os.Root, tmp, point string)

func callTempInHook(root *os.Root, tmp, point string) {
	if tempInHook != nil {
		tempInHook(root, tmp, point)
	}
}

// written is a temporary file that writeTempIn wrote: its name in the
// directory, the FileInfo of fstat on its descriptor right after the
// open, and held, a second descriptor of the same open file (a
// duplicate, holdFile; never an open of the name), kept until the
// caller is done. held keeps the inode in use after the close, so that
// its number is not given to another file meanwhile: ext4 gives the
// number of an inode freed by an unlink at once to the next file
// created, and a file of another process could then look like the file
// written to os.SameFile (review of task 34 A, M4). Where there is no
// duplicate (Windows, Plan 9, js and wasip1: holdFile), held is nil;
// on Windows a second handle opened without FILE_SHARE_DELETE would
// make the rename fail, and the comparison rests on the file ID of
// NTFS, which carries a sequence number.
type written struct {
	tmp  string
	fi   fs.FileInfo
	held *os.File
}

// release closes held.
func (w *written) release() {
	if w.held != nil {
		w.held.Close()
	}
}

// differs looks at name in the directory that root holds with
// Root.Lstat (never an open: a FIFO or a device under the name is not
// opened) and returns "" if it is the file written, a regular file that
// os.SameFile takes for it, and otherwise what it is instead: "missing",
// "not a regular file", "another file", or that it cannot be looked at,
// with the error of Root.Lstat.
func (w *written) differs(root *os.Root, name string) string {
	fi, err := root.Lstat(name)
	switch {
	case err != nil && errors.Is(err, fs.ErrNotExist):
		return "missing"
	case err != nil:
		return "not to be looked at (" + underlying(err).Error() + ")"
	case !fi.Mode().IsRegular():
		return "not a regular file"
	case !os.SameFile(fi, w.fi):
		return "another file"
	}
	return ""
}

// meanwhileErr is ErrReplacedMeanwhile for name of the directory that
// root holds, which is what instead of the file written (differs);
// step is the step after which it was looked at ("rename", "link"), or
// "" for the temporary name on an error, which stays as it is.
func meanwhileErr(root *os.Root, name, what, step string) error {
	p := filepath.Join(root.Name(), name)
	switch {
	case step != "" && what == "missing":
		return fmt.Errorf("store: after the %s, %s is missing: %w", step, p, ErrReplacedMeanwhile)
	case step != "":
		return fmt.Errorf("store: after the %s, %s is %s, not the file written: %w", step, p, what, ErrReplacedMeanwhile)
	case what == "missing":
		return fmt.Errorf("store: %s is missing: %w", p, ErrReplacedMeanwhile)
	}
	return fmt.Errorf("store: %s is %s, not the file written, and stays: %w", p, what, ErrReplacedMeanwhile)
}

// check returns nil if name is the file written after step (the rename
// or link to it), and ErrReplacedMeanwhile otherwise. The window left
// is between the rename or link and the Root.Lstat of the check:
// another process that changes name in it and puts the file written
// back before the Root.Lstat goes unseen, as does any change after the
// Root.Lstat; what a reader of name finds in that window is not this
// function's to tell.
func (w *written) check(root *os.Root, name, step string) error {
	if what := w.differs(root, name); what != "" {
		return meanwhileErr(root, name, what, step)
	}
	return nil
}

// asideErr is ErrReplacedMeanwhile for the temporary name tmp that
// written.dropTemp moved to aside, where it found what instead of the
// file written (differs; "missing" also for an unlink that found aside
// gone, "not a regular file" for one that found a directory there).
func asideErr(root *os.Root, tmp, aside, what string) error {
	t, a := filepath.Join(root.Name(), tmp), filepath.Join(root.Name(), aside)
	if what == "missing" {
		return fmt.Errorf("store: %s, moved to %s, is missing: %w", t, a, ErrReplacedMeanwhile)
	}
	return fmt.Errorf("store: %s, moved to %s, is %s, not the file written, and stays there: %w", t, a, what, ErrReplacedMeanwhile)
}

// dropTemp removes the temporary name if it is still the file written,
// and never removes an entry that another process put under it (task 36
// package A point 1, review of task 34 A, H1 of the second reviewer):
// it renames the temporary name to a new name of its own first (aside,
// newTempName; renameat(2) through root), looks at aside with
// Root.Lstat (differs) and removes aside (removeNameIn, unlink) only if
// it is the file written. Whatever is under the temporary name at the
// rename moves to aside; an entry of another process is thus at most
// renamed, never removed, and stays under aside, which the error names.
//
// If the rename fails, for whatever reason (the temporary name missing,
// a full file system with no room for the entry of aside, a directory
// with chattr +a, ...), dropTemp falls back to the way before task 36
// package A (dropTempInPlace, task 36 package A2 point 1): it looks at
// the temporary name itself and removes it only if it is the file
// written. The error of the rename is not reported: the file written
// was never under aside (aside itself may be there: a directory that
// another process put under it makes os.Root refuse the rename), and
// the outcome is that of the unlink, as before. So a full file system
// or chattr +a refuses nothing that succeeded before.
//
// It returns nil when the file written is removed. It returns
// ErrReplacedMeanwhile (asideErr, meanwhileErr) when the temporary name
// or aside is missing or not the file written, or when the unlink finds
// it missing (ENOENT) or a directory (EISDIR, task 36 package A point
// 2): another process changed the directory meanwhile, and nothing of it
// is removed. Any other error of the unlink is returned as it is (the
// file written stays, under aside or the temporary name; a later
// RemoveTempReportIn removes it).
//
// The windows left:
//   - between the Root.Lstat of aside and its unlink: an entry that
//     another process puts under aside in it is removed (unlink removes
//     a name, whatever it is then; no system call removes a name only
//     if it is a given inode); a directory never on Linux and AIX
//     (unlinkat(2) without AT_REMOVEDIR), elsewhere an empty one in the
//     window of removenamein_other.go. aside is a name that no other
//     process can know before the rename puts it there: it has to see
//     the new name and act inside this window, while the temporary name
//     is there from the open on. The window is narrower than the one
//     between a Root.Lstat of the temporary name and its unlink (the
//     directory is opened for the unlink before the Root.Lstat on Linux
//     and AIX, openDirIn), but it is not closed, and it is announced:
//     inotify reports the rename to aside (IN_MOVED_TO with its name),
//     and a process that waits for it with an entry at hand hits the
//     window in a fair share of the calls (review of task 36 A, H1 of
//     the second reviewer: 12-36 %). Only a process that may change the
//     directory can do this, and it gains nothing it could not do with
//     its own entries; a subdirectory of mode 0700 for aside would shut
//     out other users, but it is not done (task 36 package A2 point 2):
//     an empty directory would stay in a directory with chattr +a, where
//     RemoveTempReportIn does not remove it; on a full file system its
//     mkdir fails sooner than a rename, so the fallback would come more
//     often; os.Root has no renameat between two descriptors, so the
//     subdirectory is reached by name: a member of the group of the
//     directory could swap it (a window of its own), and its rmdir by
//     name would remove an empty directory that another process put
//     under its name; against the same user and root 0700 does not help
//     at all;
//   - on the fallback, the window of dropTempInPlace;
//   - the rename replaces an entry that another process put under aside
//     before it (a directory makes os.Root refuse it, and dropTemp falls
//     back): that process would have to guess 64 random bits.
//     renameat2(2) with RENAME_NOREPLACE is not in package syscall.
func (w *written) dropTemp(root *os.Root) error {
	aside, err := newTempName()
	if err == nil {
		err = root.Rename(w.tmp, aside)
	}
	if err != nil {
		return w.dropTempInPlace(root)
	}
	return w.dropName(root, aside, func(what string) error { return asideErr(root, w.tmp, aside, what) })
}

// dropTempInPlace is the fallback of dropTemp when the rename to aside
// fails: it looks at the temporary name itself with Root.Lstat and
// removes it (unlink) only if it is the file written, as the functions
// of this file did before task 36 package A. Its window is between that
// Root.Lstat and the unlink (window 2 of the review of task 34 A): an
// entry that another process puts under the temporary name in it is
// removed (on Linux and AIX never a directory).
func (w *written) dropTempInPlace(root *os.Root) error {
	return w.dropName(root, w.tmp, func(what string) error { return meanwhileErr(root, w.tmp, what, "") })
}

// dropName removes name, which is the temporary name or the name aside
// that dropTemp moved it to, only if it is the file written (differs),
// and returns gone(what) for what is there instead, or for an unlink
// that finds name missing or a directory; any other error of the unlink
// is returned as it is.
func (w *written) dropName(root *os.Root, name string, gone func(what string) error) error {
	// The directory is opened before the Root.Lstat, so that the window
	// up to the unlink holds no open (Linux and AIX; elsewhere d is nil,
	// and an error leaves it nil: removeNameIn opens it then and reports
	// the error).
	d, _ := openDirIn(root)
	if d != nil {
		defer d.Close()
	}
	if what := w.differs(root, name); what != "" {
		return gone(what)
	}
	callTempInHook(root, name, "unlink")
	if err := removeNameInDir(root, d, name); err != nil {
		switch {
		case errors.Is(err, fs.ErrNotExist):
			// Gone between the Root.Lstat and the unlink: removed or
			// renamed by another process.
			return gone("missing")
		case isDirErr(err):
			// A directory put under name in that window; it stays.
			return gone("not a regular file")
		}
		return err
	}
	return nil
}

// removeTemp removes the temporary name on an error (cause) if it is
// still the file written (dropTemp) and returns cause; any other error
// of the removal is not reported, as before. If the temporary name is
// anything else, or missing, nothing of it is removed: the entry
// belongs to another process and stays (under the name dropTemp moved
// it to, or under the temporary name), and the error is cause and
// ErrReplacedMeanwhile (errors.Is holds for both). The windows left are
// those of dropTemp.
func (w *written) removeTemp(root *os.Root, cause error) error {
	if err := w.dropTemp(root); errors.Is(err, ErrReplacedMeanwhile) {
		return fmt.Errorf("%w; %w", cause, err)
	}
	return cause
}

// writeTempIn writes data to a new temporary file with mode perm in the
// directory that root holds, syncs and closes it, and returns it
// (written; the caller releases it). On an error it removes the name
// again where that is possible (not in a directory with chattr +a, for
// example), and only if it is still the file it created
// (written.removeTemp, written.dropTemp): an entry that another process
// put under the name is at most renamed and stays (outside the windows
// of written.dropTemp), and the error is ErrReplacedMeanwhile as well.
// If the fstat right after the open fails, the name cannot be compared
// and stays. The errors name the temporary file as writeTemp does ("open
// <dir>/.tmp-...: ...", pathErrIn).
func writeTempIn(root *os.Root, data []byte, perm fs.FileMode) (*written, error) {
	tmp, err := newTempName()
	if err != nil {
		return nil, err
	}
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, pathErrIn(root, tmp, err)
	}
	w := &written{tmp: tmp}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, pathErrIn(root, tmp, err)
	}
	w.fi = fi
	w.held, err = holdFile(f)
	if err == nil {
		callTempInHook(root, tmp, "opened")
		err = f.Chmod(perm)
	}
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if err == nil {
		callTempInHook(root, tmp, "written")
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		err = w.removeTemp(root, pathErrIn(root, tmp, err))
		w.release()
		return nil, err
	}
	return w, nil
}

// ReplaceFileIn is WriteFileAtomicIn without its last step: it writes
// data to a temporary file (mode FilePerm) in the directory that root
// holds, syncs it and renames it to name, but does not sync the
// directory. The caller does that with SyncDirIn. A caller that must act
// once name is replaced, whether or not the sync of the directory
// succeeds, uses it (gomail-ceremony publish reports a replaced
// witnesses.rec: backlog 83). The rename replaces a symbolic link
// itself, never its target; a directory under name is an error.
//
// After the rename, name is looked at again with Root.Lstat
// (written.check; backlog 108, review of task 33 A, H1): it must be a
// regular file that os.SameFile takes for the temporary file written
// (fstat on its descriptor, whose duplicate held keeps the inode).
// Otherwise the error is ErrReplacedMeanwhile: another process put
// something else under the temporary name before the rename (a
// directory, which renameat(2) puts over a missing name or an empty
// directory, a FIFO, a link, another file), or changed name after it.
// That entry is left under name; nothing is removed. There is no check
// before the rename: the one after it sees every such change up to its
// Root.Lstat (the window left is written.check's).
//
// When the temporary file or the rename fails, the temporary name is
// removed again where that is possible (not in a directory with
// chattr +a, for example: it stays there) and only if it is still the
// file written (written.removeTemp, which moves it to a name of its own
// first and removes it there, or removes it in place when that rename
// fails; an entry of another process is at most renamed outside the
// windows of written.dropTemp, and the error is ErrReplacedMeanwhile
// then), and this function has not replaced name; it does not say that name
// is as it was before, since its error may come from another process
// that changed name or the temporary file meanwhile (a directory put
// under name, for example; backlog 118). A failing rename is "rename
// <dir>/.tmp-... <dir>/<name>: ...", an *os.LinkError, as for
// WriteFileAtomic; the errors of the temporary file name it as
// writeTempIn does, an *fs.PathError (or, for crypto/rand, no path).
// So an ErrReplacedMeanwhile carries an *os.LinkError when the rename
// failed, an *fs.PathError when the temporary file failed, and neither
// when the rename happened and name is not the file written
// (gomail-ceremony publish tells these apart).
//
// Plan 9 differs (os.Root there has no openat: it checks the names by
// path and calls os.Rename; task 41 package A point 3, review of task
// 33 A): a rename on a closed root fails with an *fs.PathError, and
// os.Rename removes a file under name before it renames, so a rename
// that fails there may have removed name. Neither matters to
// internal/ceremony, the package that tells the errors apart: it does
// not build there (ceremony.go). js, the other system with that
// os.Root, builds neither package (syscall.O_NONBLOCK is missing there,
// as on wasip1).
func ReplaceFileIn(root *os.Root, name string, data []byte) error {
	w, err := writeTempIn(root, data, FilePerm)
	if err != nil {
		return err
	}
	defer w.release()
	callTempInHook(root, w.tmp, "rename")
	if err := root.Rename(w.tmp, name); err != nil {
		return w.removeTemp(root, pathErrIn(root, name, err))
	}
	callTempInHook(root, w.tmp, "renamed")
	return w.check(root, name, "rename")
}

// WriteFileAtomicIn is WriteFileAtomic for the file name in the
// directory that root holds (backlog 72): temporary file, fsync, rename
// and fsync of the directory all go through root, so the file lands in
// that directory even if its path names another directory by now, or a
// symbolic link. Its errors are those of ReplaceFileIn
// (ErrReplacedMeanwhile included) and of SyncDirIn; the directory is
// not synced after an error of ReplaceFileIn.
func WriteFileAtomicIn(root *os.Root, name string, data []byte) error {
	if err := ReplaceFileIn(root, name, data); err != nil {
		return err
	}
	return SyncDirIn(root)
}

// CreateFileAtomicIn is CreateFileAtomic for the file name in the
// directory that root holds (backlog 72): it creates name with data and
// mode FilePerm only if the name is free (ErrExists otherwise, also for
// a symbolic link, a dangling one as well); temporary file, hard link
// to name and fsync of the directory all go through root. A failing
// link is "link <dir>/.tmp-... <dir>/<name>: ...", as for
// CreateFileAtomic.
//
// After the link, name is looked at again as by ReplaceFileIn
// (written.check): a link of something else that another process put
// under the temporary name (link(2) links a FIFO, a socket or a
// symbolic link itself), or a change of name after the link, is
// ErrReplacedMeanwhile, and the entry stays under name. The temporary
// name is removed after the link, and on every error, only if it is
// still the file written (written.dropTemp, written.removeTemp: moved
// to a name of its own first and looked at there, or looked at in place
// when that rename fails); otherwise that entry stays, under the name it
// was moved to, and the error is ErrReplacedMeanwhile (errors.Is holds
// for ErrExists as well when the link found name present; after a link
// of that entry to name the error names what is under name and where the
// entry was moved to). An error of the removal after a link that
// succeeded and was checked is returned as before 36A (an error of the
// unlink, never one of the rename to aside, which falls back: task 36
// package A2 point 1), and is ErrReplacedMeanwhile when the temporary
// name is gone or not the file written by then, or when the unlink finds
// it gone (ENOENT) or a directory (EISDIR; task 36 package A point 2):
// name is the file written then, but the directory is not synced. The
// windows of written.dropTemp are on this path also after a link that
// succeeded.
func CreateFileAtomicIn(root *os.Root, name string, data []byte) error {
	w, err := writeTempIn(root, data, FilePerm)
	if err != nil {
		return err
	}
	defer w.release()
	callTempInHook(root, w.tmp, "link")
	if err := root.Link(w.tmp, name); err != nil {
		if errors.Is(err, fs.ErrExist) {
			err = fmt.Errorf("%w: %s", ErrExists, filepath.Base(name))
		} else {
			err = pathErrIn(root, name, err)
		}
		return w.removeTemp(root, err)
	}
	callTempInHook(root, w.tmp, "linked")
	cerr := w.check(root, name, "link")
	if err := w.dropTemp(root); err != nil {
		switch {
		case cerr == nil:
			cerr = err
		case errors.Is(err, ErrReplacedMeanwhile):
			// Both: what is under name, and where the entry under the
			// temporary name (linked to name as well) is now.
			cerr = fmt.Errorf("%w; %w", cerr, err)
		}
	}
	if cerr != nil {
		return cerr
	}
	return SyncDirIn(root)
}

// SyncDirIn is SyncRoot with the messages of SyncDir: it fsyncs the
// directory that root holds, wherever its path is now, and an error
// names the directory as root.Name() without a trailing "/." ("open
// <dir>: ...", "sync <dir>: ...", pathErrIn), not as "<dir>/./.", the
// name of the descriptor of a root opened as "<dir>/.". SyncRoot is
// unchanged for its other callers.
func SyncDirIn(root *os.Root) error {
	return pathErrIn(root, ".", SyncRoot(root))
}

// RemoveTempReportIn is RemoveTempReport for the directory that root
// holds (backlog 72): listing, unlink and fsync go through root, so
// nothing is removed in another directory that its path names by now,
// or through a symbolic link in its place. The rules are those of
// RemoveTempReport: a temporary file is an entry that is a regular file
// when the directory is listed and whose name starts with ".tmp-"; its
// name is removed with unlink (removeNameIn), never with rmdir, so that
// a directory put under the name meanwhile stays and is an error (on
// Linux and AIX; elsewhere an empty one is removed in the window of
// removenamein_other.go); a name
// that is gone meanwhile is skipped and not reported.
func RemoveTempReportIn(root *os.Root, removed func(name string)) error {
	entries, err := ReadDirIn(root)
	if err != nil {
		return err
	}
	gone := false
	for _, e := range entries {
		if len(e.Name()) > len(tmpPrefix) && e.Name()[:len(tmpPrefix)] == tmpPrefix && e.Type().IsRegular() {
			if err := removeNameIn(root, e.Name()); err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					continue
				}
				return err
			}
			gone = true
			if removed != nil {
				removed(e.Name())
			}
		}
	}
	if gone {
		return SyncDirIn(root)
	}
	return nil
}

// errNameInRoot reports a name for removeNameIn that is no single name
// in the directory.
var errNameInRoot = errors.New("not a name in the directory")

// checkNameIn refuses a name that is not a single entry of the
// directory: empty, ".", ".." or with a separator.
func checkNameIn(root *os.Root, name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, '/') || strings.ContainsRune(name, filepath.Separator) {
		return &fs.PathError{Op: "unlink", Path: filepath.Join(root.Name(), name), Err: errNameInRoot}
	}
	return nil
}
