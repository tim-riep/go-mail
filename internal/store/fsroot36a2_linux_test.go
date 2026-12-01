package store

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Tests of task 36 package A2 (review of task 36 A, N1 and N2 of both
// reviewers): written.dropTemp falls back to the temporary name itself
// when its rename to aside fails, and aside is new in every call.

// tempEntries lists the entries of dir whose names start with ".tmp-".
func tempEntries(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), tmpPrefix) {
			names = append(names, e.Name())
		}
	}
	return names
}

// TestDropTempAppendOnly (task 36 package A2 points 1 and 3): in a
// directory with chattr +a a link and a create succeed, a rename and an
// unlink fail with EPERM. The rename to aside fails, and dropTemp falls
// back to the temporary name: CreateFileAtomicIn reports the unlink of
// the temporary name as before task 36 package A, never a rename to a
// name that does not exist; ReplaceFileIn reports its failing rename to
// name only. The temporary file stays under its own name, and
// RemoveTempReportIn removes it once chattr -a is back. Skipped where
// chattr +a is not possible (not root, or a file system without it).
func TestDropTempAppendOnly(t *testing.T) {
	chattr, err := exec.LookPath("chattr")
	if err != nil {
		t.Skip("no chattr")
	}
	for _, fn := range []string{"create", "replace"} {
		t.Run(fn, func(t *testing.T) {
			dir := t.TempDir()
			if fn == "replace" {
				// A full directory under name: the rename to it fails.
				if err := os.MkdirAll(filepath.Join(dir, "w", "x"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if out, err := exec.Command(chattr, "+a", dir).CombinedOutput(); err != nil {
				t.Skipf("chattr +a not possible here: %v %s", err, bytes.TrimSpace(out))
			}
			appendOnly := true
			unset := func() {
				if appendOnly {
					if out, err := exec.Command(chattr, "-a", dir).CombinedOutput(); err != nil {
						t.Errorf("chattr -a: %v %s", err, out)
					}
					appendOnly = false
				}
			}
			t.Cleanup(unset)
			root := openDotRoot(t, dir)
			var tmpPath string
			withTempInHook(t, func(_ *os.Root, tmp, pt string) {
				if pt == "opened" {
					tmpPath = filepath.Join(dir, tmp)
				}
			})
			fds := fdCount(t)
			if fn == "create" {
				err = CreateFileAtomicIn(root, "w", []byte("new"))
			} else {
				err = ReplaceFileIn(root, "w", []byte("new"))
			}
			tempInHook = nil
			if n := fdCount(t); n != fds {
				t.Errorf("descriptors %d before, %d after", fds, n)
			}
			if errors.Is(err, ErrReplacedMeanwhile) {
				t.Fatalf("err %v is ErrReplacedMeanwhile", err)
			}
			if fn == "create" {
				want := "unlink " + tmpPath + ": " + syscall.EPERM.Error()
				var pe *fs.PathError
				if err == nil || err.Error() != want || !errors.As(err, &pe) || !errors.Is(err, syscall.EPERM) {
					t.Fatalf("err %v, want %s", err, want)
				}
				if b, err := os.ReadFile(filepath.Join(dir, "w")); err != nil || string(b) != "new" {
					t.Fatalf("name: %q %v", b, err)
				}
			} else {
				var le *os.LinkError
				if !errors.As(err, &le) || le.Op != "rename" || le.Old != tmpPath || le.New != filepath.Join(dir, "w") {
					t.Fatalf("err %v, want the *os.LinkError of the rename of %s", err, tmpPath)
				}
			}
			if got := tempEntries(t, dir); len(got) != 1 || got[0] != filepath.Base(tmpPath) {
				t.Fatalf("temporary entries %q, want %s under its own name", got, filepath.Base(tmpPath))
			}
			unset()
			var removed []string
			if err := RemoveTempReportIn(root, func(n string) { removed = append(removed, n) }); err != nil || len(removed) != 1 {
				t.Fatalf("RemoveTempReportIn: %q %v", removed, err)
			}
		})
	}
}

// mountSmallExt4 mounts a new ext4 file system of 8 MiB (blocks of 1 KiB,
// no reserved blocks) from an image in a new directory of the test and
// returns its root; the test unmounts it when it ends. Skipped where
// that is not possible: not root, no mkfs.ext4 or mount, no loop device,
// a mkfs.ext4 that does not know the features below.
//
// The features that change where a directory keeps its entries are
// turned off whatever mke2fs.conf turns on (review of task 36 A2, H1 of
// the second reviewer): with inline_data a new directory keeps its
// first entries in its inode and needs a block of its own after a few
// of them, and with bigalloc a directory grows inside its cluster after
// the file system is full, to more blocks with an index (dir_index), so
// that where a new name goes depends on its hash (fillExt4 checks both
// all the same).
func mountSmallExt4(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("a full file system of its own needs a loop mount, as root only")
	}
	var tools [3]string
	for i, name := range []string{"mkfs.ext4", "mount", "umount"} {
		p, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("no %s", name)
		}
		tools[i] = p
	}
	base := t.TempDir()
	img, mnt := filepath.Join(base, "img"), filepath.Join(base, "mnt")
	if err := os.Mkdir(mnt, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(img, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(img, 8<<20); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(tools[0], "-q", "-F", "-m", "0", "-b", "1024", "-N", "2048", "-O", "^inline_data,^bigalloc", img).CombinedOutput(); err != nil {
		t.Skipf("mkfs.ext4: %v %s", err, bytes.TrimSpace(out))
	}
	if out, err := exec.Command(tools[1], "-o", "loop", img, mnt).CombinedOutput(); err != nil {
		t.Skipf("loop mount not possible here: %v %s", err, bytes.TrimSpace(out))
	}
	t.Cleanup(func() {
		if out, err := exec.Command(tools[2], mnt).CombinedOutput(); err != nil {
			t.Errorf("umount: %v %s", err, out)
		}
	})
	return mnt
}

// fillExt4 fills the file system of mnt: one big file until ENOSPC,
// then empty files with names as long as a temporary name in sub until
// its directory has no room for another entry; then it removes free of
// them, which leaves room for free entries in sub and none for a new
// block of the directory. It skips t, with the reason, where the file
// system is not as the test needs it (fillExt4Why).
func fillExt4(t *testing.T, mnt, sub string, free int) {
	t.Helper()
	if why := fillExt4Why(t, mnt, sub, free, nil); why != "" {
		t.Skip("file system not as needed: " + why)
	}
}

// fillExt4Why fills the file system of mnt as fillExt4 and returns why
// it is not as mountSmallExt4 means it to be, or "" if it is; during,
// if not nil, runs after each entry of the fill with the number of
// entries so far (TestFillExt4BlockFreed).
//
// It probes what the test needs: sub is one block of 1 KiB (no entries
// in the inode, no index, no second block), and it has room for free
// entries of that length again and then none for a rename to another
// name of that length (aside). The entries of the probe are removed
// again. A block that becomes free after the big file filled the file
// system (seen with make_hugefiles in mke2fs.conf, after writeback;
// review of task 39 C, N1 of the second reviewer) can give sub a second
// block:
//   - during the fill: sub, one block before it, has more after it; a
//     directory of one block grows only into a free block (bigalloc is
//     off, mountSmallExt4), and the reason says so (task 43 C point 2;
//     review of task 40 A, L1 of the second reviewer). With one free
//     block the fill ends at the entries of one full block, and sub has
//     2048 bytes: the block became its second, and the one more that
//     its index needs was not there (TestFillExt4BlockFreed);
//   - between the fill and the probe: the rename of the probe gives sub
//     a second block and fails all the same, so the size of sub is
//     checked again after the probe.
//
// A block that becomes free after that check is not seen.
func fillExt4Why(t *testing.T, mnt, sub string, free int, during func(n int)) string {
	t.Helper()
	fi, err := os.Lstat(sub)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() != 1024 {
		return fmt.Sprintf("its directory has %d bytes before the fill, "+
			"not one block of 1 KiB (inline data?)", fi.Size())
	}
	f, err := os.Create(filepath.Join(mnt, "big"))
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1<<16)
	for _, n := range []int{len(buf), 512} {
		for {
			if _, err := f.Write(buf[:n]); err != nil {
				break
			}
		}
	}
	if err := f.Close(); err != nil && !errors.Is(err, syscall.ENOSPC) {
		t.Fatal(err)
	}
	name := func(i int) string { return filepath.Join(sub, fmt.Sprintf("f%020d", i)) }
	i := 0
	for ; ; i++ {
		g, err := os.OpenFile(name(i), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			if !errors.Is(err, syscall.ENOSPC) {
				t.Fatalf("fill: %v", err)
			}
			break
		}
		g.Close()
		if during != nil {
			during(i + 1)
		}
	}
	if fi, err := os.Lstat(sub); err != nil {
		t.Fatal(err)
	} else if fi.Size() != 1024 {
		return fmt.Sprintf("its directory grew from one block of 1 KiB to %d bytes during the fill "+
			"(%d entries): a block became free after the big file filled the file system", fi.Size(), i)
	}
	if i < 2*free+10 {
		return fmt.Sprintf("its directory of one block took only %d entries before ENOSPC, "+
			"fewer than the %d the test needs", i, 2*free+10)
	}
	for j := 0; j < free; j++ {
		if err := os.Remove(name(2 + 2*j)); err != nil {
			t.Fatal(err)
		}
	}
	probe := func(j int) string { return filepath.Join(sub, fmt.Sprintf("p%020d", j)) }
	for j := 0; j < free; j++ {
		g, err := os.OpenFile(probe(j), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if errors.Is(err, syscall.ENOSPC) {
			return fmt.Sprintf("its directory has room for %d entries, not %d", j, free)
		}
		if err != nil {
			t.Fatalf("probe: %v", err)
		}
		g.Close()
	}
	switch err := os.Rename(probe(0), probe(free)); {
	case err == nil:
		return fmt.Sprintf("its directory has room for more than %d entries", free)
	case !errors.Is(err, syscall.ENOSPC):
		t.Fatalf("probe: %v", err)
	}
	for j := 0; j < free; j++ {
		if err := os.Remove(probe(j)); err != nil {
			t.Fatal(err)
		}
	}
	if fi, err := os.Lstat(sub); err != nil {
		t.Fatal(err)
	} else if fi.Size() != 1024 {
		return fmt.Sprintf("its directory has %d bytes after the probe, "+
			"not one block of 1 KiB (a block became free after the fill?)", fi.Size())
	}
	return ""
}

// TestFillExt4BlockFreed (task 43 C point 2): when a block becomes free
// during the fill of fillExt4 (here: the end of the big file is cut off
// by one block after the first entry), the reason names that cause, not
// inline data or an index. Skipped, with the reason, where
// mountSmallExt4 skips.
func TestFillExt4BlockFreed(t *testing.T) {
	mnt := mountSmallExt4(t)
	sub := filepath.Join(mnt, "d")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	big := filepath.Join(mnt, "big")
	why := fillExt4Why(t, mnt, sub, 2, func(n int) {
		if n != 1 {
			return
		}
		fi, err := os.Stat(big)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(big, (fi.Size()-1)/1024*1024); err != nil {
			t.Fatal(err)
		}
	})
	t.Log(why)
	const start = "its directory grew from one block of 1 KiB to "
	const end = ": a block became free after the big file filled the file system"
	if !strings.HasPrefix(why, start) || !strings.HasSuffix(why, end) {
		t.Fatalf("reason %q, want %q…%q", why, start, end)
	}
}

// TestDropTempNoSpace (task 36 package A2 points 1 and 3; review of
// task 36 A, N1 and N2 of the second reviewer, F1 of the review of
// task 36 g): a full file system whose directory has room for the
// entries a call makes but not for aside. The rename to aside fails
// with ENOSPC and dropTemp falls back to the temporary name:
//   - "link": CreateFileAtomicIn with empty data succeeds, as before
//     task 36 package A (no new refusal on its way to success), and
//     leaves no temporary file;
//   - "link-fifo": the same, but another process put a FIFO under the
//     temporary name after the link: ErrReplacedMeanwhile, and the FIFO
//     stays (the fallback looks at the name before its unlink);
//   - "write-create", "write-replace": the write fails with ENOSPC, and
//     the temporary file is removed (it stayed in 558ce2b).
//
// Skipped, with the reason, where the file system cannot be made as the
// test needs it (mountSmallExt4, fillExt4).
func TestDropTempNoSpace(t *testing.T) {
	// A name as long as a temporary name: its entry takes a slot as
	// large as that of aside.
	const name = "w00000000000000000000"
	for _, c := range []string{"link", "link-fifo", "write-create", "write-replace"} {
		t.Run(c, func(t *testing.T) {
			mnt := mountSmallExt4(t)
			sub := filepath.Join(mnt, "d")
			if err := os.Mkdir(sub, 0o700); err != nil {
				t.Fatal(err)
			}
			data := []byte{}
			free := 2
			if strings.HasPrefix(c, "write-") {
				if err := os.WriteFile(filepath.Join(sub, name), []byte("old"), 0o600); err != nil {
					t.Fatal(err)
				}
				data = make([]byte, 1<<16)
				free = 1
			}
			fillExt4(t, mnt, sub, free)
			root := openDotRoot(t, sub)
			var tmpPath, unlinked string
			withTempInHook(t, func(_ *os.Root, tmp, pt string) {
				switch pt {
				case "opened":
					tmpPath = filepath.Join(sub, tmp)
				case "unlink":
					unlinked = tmp
				case "linked":
					if c == "link-fifo" {
						if err := os.Remove(tmpPath); err != nil {
							t.Error(err)
						}
						if err := syscall.Mkfifo(tmpPath, 0o644); err != nil {
							t.Error(err)
						}
					}
				}
			})
			fds := fdCount(t)
			var err error
			if c == "write-replace" {
				err = callWithin(t, func() error { return ReplaceFileIn(root, name, data) })
			} else {
				err = callWithin(t, func() error { return CreateFileAtomicIn(root, name, data) })
			}
			tempInHook = nil
			if n := fdCount(t); n != fds {
				t.Errorf("descriptors %d before, %d after", fds, n)
			}
			wantName := ""
			switch c {
			case "link":
				if err != nil {
					t.Fatalf("err %v, want nil", err)
				}
			case "link-fifo":
				want := "store: " + tmpPath + " is not a regular file, not the file written, and stays: " + ErrReplacedMeanwhile.Error()
				if err == nil || err.Error() != want {
					t.Fatalf("err %v, want %s", err, want)
				}
				if fi, err := os.Lstat(tmpPath); err != nil || fi.Mode().Type() != fs.ModeNamedPipe {
					t.Fatalf("the FIFO: %v %v", fi, err)
				}
			default:
				wantName = "old"
				var pe *fs.PathError
				if !errors.As(err, &pe) || pe.Op != "write" || pe.Path != tmpPath || !errors.Is(err, syscall.ENOSPC) || errors.Is(err, ErrReplacedMeanwhile) {
					t.Fatalf("err %v, want the ENOSPC of the write to %s", err, tmpPath)
				}
			}
			if c != "link-fifo" && unlinked != filepath.Base(tmpPath) {
				// The rename to aside must have failed (the fallback
				// unlinks the temporary name itself).
				t.Fatalf("unlink of %q, want the fallback to %s", unlinked, tmpPath)
			}
			if b, err := os.ReadFile(filepath.Join(sub, name)); err != nil || string(b) != wantName {
				t.Fatalf("name: %q %v, want %q", b, err, wantName)
			}
			got := tempEntries(t, sub)
			if c == "link-fifo" {
				if len(got) != 1 || got[0] != filepath.Base(tmpPath) {
					t.Fatalf("temporary entries %q, want the FIFO only", got)
				}
			} else if len(got) != 0 {
				t.Fatalf("temporary entries %q left", got)
			}
		})
	}
}

// TestDropTempAsideNew (task 36 package A2 point 3; review of task
// 36 A, N2 of the first reviewer): two calls move their temporary names
// to two different names aside, each a name of newTempName and none of
// them a temporary name of either call.
func TestDropTempAsideNew(t *testing.T) {
	dir := t.TempDir()
	root := openDotRoot(t, dir)
	var tmps, asides []string
	withTempInHook(t, func(_ *os.Root, tmp, pt string) {
		switch pt {
		case "opened":
			tmps = append(tmps, tmp)
		case "unlink":
			asides = append(asides, tmp)
		}
	})
	for _, name := range []string{"a", "b"} {
		if err := CreateFileAtomicIn(root, name, []byte(name)); err != nil {
			t.Fatal(err)
		}
	}
	tempInHook = nil
	if len(tmps) != 2 || len(asides) != 2 || asides[0] == asides[1] {
		t.Fatalf("temporary names %q, aside %q", tmps, asides)
	}
	for _, a := range asides {
		if !tempNameRE.MatchString(a) || a == tmps[0] || a == tmps[1] {
			t.Fatalf("aside %q: temporary names %q", asides, tmps)
		}
	}
	if got := tempEntries(t, dir); len(got) != 0 {
		t.Fatalf("temporary entries %q left", got)
	}
}
