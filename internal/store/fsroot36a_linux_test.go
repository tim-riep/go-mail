package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Tests of task 36 package A (reviews of task 34 A, N1 and N2 of the
// first reviewer): the error path of writeTempIn with a temporary name
// swapped by another process, and FD_CLOEXEC of held.

// fsizeChildEnv and the flag fsizeChildFlag (-gomail.fsizechild) mark
// the child process of inFsizeChild: the test process passes both with
// the same token, made by crypto/rand for each child (task 37 A point
// 6). The flag is only on the command line of the child; a variable
// fsizeChildEnv set from outside (with go test, the flag is empty)
// never makes the test process take itself for the child, and the
// child is not told apart by a value anyone can guess. The check at
// the start of the test binary (init in fs28d_test.go) tells the child
// by the same two, from the arguments as they are (task 43 C point 1).
const (
	fsizeChildEnv  = "GOMAIL_STORE_TEST_FSIZE_CHILD"
	fsizeChildFlag = "gomail.fsizechild"
)

var fsizeChildToken = flag.String(fsizeChildFlag, "",
	"token of the child of inFsizeChild (store tests only)")

// Limits of the child of inFsizeChild: it gets at most fsizeChildMax as
// its own -test.timeout, and three times fsizeChildGrace lie between
// that timeout and the deadline of the test process (task 39 A point
// 3): one for the child to report its timeout before the context kills
// it, one for WaitDelay (another process may hold the pipe of the
// output open after the kill), and one for the test process to report
// the case. So the test process stops waiting for the child
// fsizeChildGrace before its deadline at the latest.
const (
	fsizeChildMax   = 3 * time.Minute
	fsizeChildGrace = 10 * time.Second
)

// isFsizeChild reports whether this process is the child of
// inFsizeChild: the flag carries a token and the variable the same.
func isFsizeChild() bool {
	return *fsizeChildToken != "" && os.Getenv(fsizeChildEnv) == *fsizeChildToken
}

// fsizeMark is the line that limitFileSize logs in the child once it
// has lowered the limit; the test process requires it with the token
// of the child on a PASS and on a SKIP, as proof that the body ran
// there.
func fsizeMark(token string) string {
	return "RLIMIT_FSIZE lowered in the child " + token
}

// raceBuild reports whether this test binary was built with -race (its
// build settings).
func raceBuild() bool {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	for _, s := range bi.Settings {
		if s.Key == "-race" {
			return s.Value == "true"
		}
	}
	return false
}

// fsizeChildEnviron returns the environment of the child of
// inFsizeChild with token: that of this process without fsizeChildEnv,
// and fsizeChildEnv with token. With race, GORACE starts with
// atexit_sleep_ms=0, followed by GORACE of this process if set (task
// 39 A point 2): the race runtime of the child does not sleep a second
// before it exits (the default, to let reports of other goroutines
// through; a race during the test fails it in the child anyway). What
// can be lost so is the report of a race in a goroutine that still runs
// when the child exits. That is fair here: the production code of store
// starts no goroutine, and the tests start one only in callWithin,
// which outlives the case only when the call hangs, and then the case
// fails (review of task 39 A, H1 of the first reviewer). The values of
// this process stay; since a later value wins, so does an
// atexit_sleep_ms set here.
func fsizeChildEnviron(token string, race bool) []string {
	var env []string
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, fsizeChildEnv+"=") && (!race || !strings.HasPrefix(e, "GORACE=")) {
			env = append(env, e)
		}
	}
	if race {
		gorace := "atexit_sleep_ms=0"
		if v := os.Getenv("GORACE"); v != "" {
			gorace += " " + v
		}
		env = append(env, "GORACE="+gorace)
	}
	return append(env, fsizeChildEnv+"="+token)
}

// inFsizeChild reports whether this process is the child of
// inFsizeChild, in which the test t runs itself. In the test process
// itself it runs t in a child process (this test binary, running only
// t) and fails t with the output of the child unless the child passed
// t with the mark of limitFileSize, or skipped t with that mark and
// mayskip is true; it skips t then with the SKIP line and the reason,
// and returns false. A test that lowers RLIMIT_FSIZE (limitFileSize)
// runs only in such a child: the limit holds for the whole process, and
// with the test cache on, go test makes the test process write each
// file it opens or stats and each variable it reads to a log file of
// its own (-test.testlogfile); under the lowered limit that write fails
// and the package fails although every test passed (task 36 A3). The
// child gets no -test.testlogfile, writes its output only to a pipe,
// and gets the environment of this process (fsizeChildEnviron), so the
// variables it reads are those read here; it gets -test.gocoverdir of
// this process if set, so that what runs only in the child counts for
// -cover and -coverprofile, and -test.short and -test.cpu as below. The
// child has its own -test.timeout and a deadline of its context, both
// before that of t (fsizeChildGrace), and gets SIGKILL when the thread
// that started it ends (Pdeathsig; this goroutine keeps the thread
// until the child is waited for). The caller sets mayskip only where
// this process found itself that t may skip (deviceSkips). In the
// child it fails t if the check at the start of the test binary ran
// there (startChecked43c, task 43 C point 1).
func inFsizeChild(t *testing.T, mayskip bool) bool {
	t.Helper()
	if isFsizeChild() {
		// init leaves out its check here (leaveOutStartCheck43c) by
		// the variable and the flag as passed below.
		if startChecked43c {
			t.Fatal("the check at the start of the test binary ran in the child of inFsizeChild")
		}
		return true
	}
	parts := strings.Split(t.Name(), "/")
	for i, p := range parts {
		parts[i] = "^" + regexp.QuoteMeta(p) + "$"
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	token := hex.EncodeToString(b[:])
	budget := fsizeChildMax
	if d, ok := t.Deadline(); ok {
		left := time.Until(d)
		if left-3*fsizeChildGrace <= 0 {
			t.Fatalf("%v left until the deadline, too little for the child", left)
		}
		budget = min(budget, left-3*fsizeChildGrace)
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget+fsizeChildGrace)
	defer cancel()
	// -test.v=test2json marks the framing lines of the child for
	// fsizeChildVerdict.
	args := []string{"-test.run=" + strings.Join(parts, "/"), "-test.count=1", "-test.v=test2json",
		"-test.timeout=" + budget.String(), "-" + fsizeChildFlag + "=" + token}
	if f := flag.Lookup("test.gocoverdir"); f != nil && f.Value.String() != "" {
		args = append(args, "-test.gocoverdir="+f.Value.String())
	}
	// -test.short as here, and of -test.cpu only the value of this run
	// (task 39 A point 4): the test process runs t once for each value,
	// and the child runs t once.
	if testing.Short() {
		args = append(args, "-test.short")
	}
	if f := flag.Lookup("test.cpu"); f != nil && f.Value.String() != "" {
		args = append(args, "-test.cpu="+strconv.Itoa(runtime.GOMAXPROCS(0)))
	}
	cmd := exec.CommandContext(ctx, os.Args[0], args...)
	cmd.Env = fsizeChildEnviron(token, raceBuild())
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	cmd.WaitDelay = fsizeChildGrace
	start := time.Now()
	runtime.LockOSThread()
	out, err := cmd.CombinedOutput()
	runtime.UnlockOSThread()
	if err != nil && ctx.Err() != nil {
		// After the kill at the end of the context, Wait waits up to
		// WaitDelay more for the pipe of the output (review of task
		// 39 A, H2 of the second reviewer): the message names both
		// and the time actually waited.
		err = fmt.Errorf("%w (%w after %v; waited for the child %v in all, with a WaitDelay of %v)",
			err, ctx.Err(), (budget + fsizeChildGrace).Round(time.Millisecond),
			time.Since(start).Round(time.Millisecond), cmd.WaitDelay)
	}
	skip, verr := fsizeChildVerdict(t.Name(), token, mayskip, out, err)
	switch {
	case verr != nil:
		t.Fatal(verr)
	case skip != "":
		t.Skip(skip)
	}
	return false
}

// fsizeLogLine is the start of a log line of a test (t.Log, t.Skip and
// so on) in the output of the child; the further lines of a log of
// several lines are indented by four more spaces.
var fsizeLogLine = regexp.MustCompile(`^    [^ \t:]+\.go:[0-9]+: `)

// fsizeChildVerdict judges the output out and the error runErr of the
// child of inFsizeChild that ran the test name with token; mayskip
// tells whether name may skip. The child runs with -test.v=test2json:
// each line of the framing of testing (=== RUN, --- PASS, --- SKIP and
// so on) starts with the marker of test2json (^V), and no log line of
// the child does, nor a further line of a log of several lines (task
// 39 A point 5). So only the child itself, not a log, makes a PASS or
// SKIP line. The verdict is an error with the output of the child
// unless the child passed name, with its PASS line and the mark of
// limitFileSize with token as a log line of its own; or, when the child
// skipped name, the SKIP line and the reason (skipReason), and no error
// if the mark is there and name may skip (task 39 A point 1: the body
// ran up to limitFileSize; a child that skips without it, or a test
// that skips but may not, fails).
func fsizeChildVerdict(name, token string, mayskip bool, out []byte,
	runErr error) (skip string, err error) {
	if runErr != nil {
		return "", fmt.Errorf("child: %v\n%s", runErr, quoteChild(out))
	}
	result := func(r string) []byte {
		q := regexp.QuoteMeta(name)
		return regexp.MustCompile(`(?m)^\x16--- ` + r + `: ` + q + ` \([^)\n]*\)$`).Find(out)
	}
	m := regexp.QuoteMeta(fsizeMark(token))
	mark := regexp.MustCompile(`(?m)^    [^ \t:]+\.go:[0-9]+: ` + m + `$`).Match(out)
	if line := result("SKIP"); line != nil {
		switch {
		case !mayskip:
			return "", fmt.Errorf("child skipped %s, which may not skip:\n%s", name, quoteChild(out))
		case !mark:
			return "", fmt.Errorf("child skipped %s without the mark of limitFileSize:\n%s",
				name, quoteChild(out))
		}
		return "child: " + string(line[1:]) + skipReason(token, out), nil
	}
	if result("PASS") == nil {
		return "", fmt.Errorf("child did not pass %s:\n%s", name, quoteChild(out))
	}
	if !mark {
		return "", fmt.Errorf("child passed %s without the mark of limitFileSize:\n%s",
			name, quoteChild(out))
	}
	return "", nil
}

// skipReason returns the reason of a SKIP in out, the output of the
// child of inFsizeChild with token: each log line of the child but the
// mark, with its further lines, each line behind "\n| " without the
// indent of four spaces of testing and, as in quoteChild, without the
// marker of test2json (^V): test2json takes a marker also in the middle
// of a line for the start of a line of the framing (review of task
// 39 A, L2 of the first reviewer).
func skipReason(token string, out []byte) string {
	var b strings.Builder
	keep := false
	for _, l := range strings.Split(string(out), "\n") {
		switch {
		case fsizeLogLine.MatchString(l):
			keep = !strings.HasSuffix(l, ": "+fsizeMark(token))
		case !strings.HasPrefix(l, "        "):
			keep = false
		}
		if keep {
			b.WriteString("\n| " + strings.ReplaceAll(l[4:], "\x16", ""))
		}
	}
	return b.String()
}

// quoteChild returns out, the output of the child of inFsizeChild, with
// each line behind "| " and without the markers of test2json (task 39
// A point 6): test2json reads a line "--- PASS: " or "--- FAIL: " (also
// indented) or "=== RUN" in the output of this process as an event of
// the tests of this process, unless it requires a marker (go test
// -json, once it has seen one); behind "| ", no line of the child is.
func quoteChild(out []byte) string {
	s := strings.TrimSuffix(strings.ReplaceAll(string(out), "\x16", ""), "\n")
	return "| " + strings.ReplaceAll(s, "\n", "\n| ")
}

// requireFsizeChild fails t at once unless this process is the child
// of inFsizeChild: the guard on the goroutine of the test before
// anything can call limitFileSize (task 37 A point 1).
func requireFsizeChild(t *testing.T) {
	t.Helper()
	if !isFsizeChild() {
		t.Fatal("the body of the test outside the child of inFsizeChild")
	}
}

// limitFileSize sets RLIMIT_FSIZE to 0 (the hard limit stays), so that
// the next write to a regular file fails with EFBIG (the runtime
// ignores SIGXFSZ), logs the mark of the child (fsizeMark), and returns
// the function that puts the limit before back; the test puts it back
// as well when it ends. Only tests that do not run in parallel call it,
// and only in the child of inFsizeChild, after requireFsizeChild. It
// may run on another goroutine (a hook of the call), so it fails t with
// t.Errorf only and returns a restore that does nothing when it did
// not lower the limit.
func limitFileSize(t *testing.T) (restore func()) {
	t.Helper()
	if !isFsizeChild() {
		t.Error("limitFileSize outside the child of inFsizeChild")
		return func() {}
	}
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Error(err)
		return func() {}
	}
	done := false
	restore = func() {
		if done {
			return
		}
		done = true
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
			t.Errorf("RLIMIT_FSIZE not put back: %v", err)
		}
	}
	limit := syscall.Rlimit{Cur: 0, Max: old.Max}
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
		t.Error(err)
		return func() {}
	}
	t.Cleanup(restore)
	t.Log(fsizeMark(*fsizeChildToken))
	return restore
}

// TestFsizeChildVerdict (task 37 A points 3, 4 and 7; task 39 A points
// 1, 5 and 6; review of task 39 A, L2 of the first reviewer): the test
// process takes a PASS or a SKIP of the child only from a line of the
// framing (with the marker of test2json) and with the mark of the token
// as a log line of its own, a SKIP only from a test that may skip, and
// shows on a SKIP only the SKIP line and the reason, also of several
// lines. The output of the child is in the error and in the reason only
// behind "| ", and neither has a marker of test2json anywhere.
func TestFsizeChildVerdict(t *testing.T) {
	const name, tok, m = "TestX/create/device", "0123abcd", "\x16"
	run := m + "=== RUN   TestX\n" + m + "=== RUN   TestX/create\n" + m + "=== RUN   " + name + "\n"
	mark := "    fsroot36a_linux_test.go:300: " + fsizeMark(tok) + "\n"
	end := m + "=== NAME  TestX/create\n" + m + "--- PASS: TestX/create (0.01s)\n" +
		m + "=== NAME  TestX\n" + m + "--- PASS: TestX (0.01s)\n" + m + "=== NAME  \n" + m + "PASS\n"
	pass := m + "--- PASS: " + name + " (0.01s)\n" + end
	skipped := m + "--- SKIP: " + name + " (0.00s)\n" + end
	reason := "    fsroot36a_linux_test.go:322: no device without CAP_MKNOD\n"
	const skipLine = "child: --- SKIP: " + name + " (0.00s)"
	framing := regexp.MustCompile(`(?m)^(\x16| *--- | *=== )`)
	for _, c := range []struct {
		what, out string
		runErr    error
		mayskip   bool
		skip      string
		ok        bool
	}{
		{"pass", run + mark + pass, nil, false, "", true},
		{"pass of a test that may skip", run + mark + pass, nil, true, "", true},
		{"exit error", run + mark + pass, errors.New("exit status 1"), true, "", false},
		{"no PASS line", run + mark + end, nil, true, "", false},
		{"PASS line without the marker", run + mark + "--- PASS: " + name + " (0.01s)\n" + end,
			nil, true, "", false},
		{"PASS line in a log",
			run + mark + "    x_test.go:1: " + m + "--- PASS: " + name + " (0.01s)\n" + end,
			nil, true, "", false},
		{"PASS line in a further line of a log",
			run + mark + "    x_test.go:1: a\n        --- PASS: " + name + " (0.01s)\n" + end,
			nil, true, "", false},
		{"PASS of another test", run + mark + m + "--- PASS: " + name + "2 (0.01s)\n" + end,
			nil, true, "", false},
		{"no mark", run + pass, nil, true, "", false},
		{"mark of another token",
			run + "    fsroot36a_linux_test.go:300: " + fsizeMark("ffff") + "\n" + pass,
			nil, true, "", false},
		{"mark not a log line", run + fsizeMark(tok) + "\n" + pass, nil, true, "", false},
		{"mark in a further line of a log",
			run + "    x_test.go:1: a\n        fsroot36a_linux_test.go:300: " + fsizeMark(tok) + "\n" + pass,
			nil, true, "", false},
		{"skip", run + mark + reason + skipped, nil, true,
			skipLine + "\n| fsroot36a_linux_test.go:322: no device without CAP_MKNOD", true},
		{"skip of several lines",
			run + mark + "    x_test.go:1: no device\n        without CAP_MKNOD\n" +
				"    x_test.go:2: and\n        --- PASS: " + name + " (0.01s)\n" + skipped, nil, true,
			skipLine + "\n| x_test.go:1: no device\n|     without CAP_MKNOD\n| x_test.go:2: and\n" +
				"|     --- PASS: " + name + " (0.01s)", true},
		{"skip with markers in the middle of log lines",
			run + mark + "    x_test.go:1: no device" + m + "--- FAIL: TestX/create/none (0.00s)\n" +
				"        a" + m + "=== RUN   TestY\n" + skipped, nil, true,
			skipLine + "\n| x_test.go:1: no device--- FAIL: TestX/create/none (0.00s)" +
				"\n|     a=== RUN   TestY", true},
		{"skip without the mark", run + reason + skipped, nil, true, "", false},
		{"skip of a test that may not skip", run + mark + reason + skipped, nil, false, "", false},
		{"SKIP line in a log",
			run + mark + "    x_test.go:1: " + m + "--- SKIP: " + name + " (0.00s)\n" + pass,
			nil, true, "", true},
		{"SKIP line in a further line of a log",
			run + mark + "    x_test.go:1: a\n        --- SKIP: " + name + " (0.00s)\n" + pass,
			nil, true, "", true},
	} {
		skip, err := fsizeChildVerdict(name, tok, c.mayskip, []byte(c.out), c.runErr)
		if (err == nil) != c.ok || skip != c.skip {
			t.Errorf("%s: skip %q, err %v; want skip %q, ok %v", c.what, skip, err, c.skip, c.ok)
		}
		if err != nil && !strings.Contains(err.Error(), "\n"+quoteChild([]byte(c.out))) {
			t.Errorf("%s: the output of the child is not in the error: %v", c.what, err)
		}
		// No line of the error or of the reason is one of the framing
		// for test2json, also not without a marker, and neither has a
		// marker anywhere (test2json starts a line at it).
		if err != nil && framing.MatchString(err.Error()) || framing.MatchString(skip) {
			t.Errorf("%s: a line of the framing in the error or the reason: %q, %q", c.what, err, skip)
		}
		if err != nil && strings.Contains(err.Error(), m) || strings.Contains(skip, m) {
			t.Errorf("%s: a marker of test2json in the error or the reason: %q, %q", c.what, err, skip)
		}
	}
}

// TestFsizeChildEnviron (task 39 A point 2): the child gets the
// environment of this process with fsizeChildEnv set to its token
// only, and with race GORACE with atexit_sleep_ms=0 first and the
// values of this process behind.
func TestFsizeChildEnviron(t *testing.T) {
	t.Setenv(fsizeChildEnv, "1")
	for _, c := range []struct {
		gorace string
		race   bool
		want   string
	}{
		{"halt_on_error=1 atexit_sleep_ms=10", false, "halt_on_error=1 atexit_sleep_ms=10"},
		{"halt_on_error=1 atexit_sleep_ms=10", true,
			"atexit_sleep_ms=0 halt_on_error=1 atexit_sleep_ms=10"},
		{"", true, "atexit_sleep_ms=0"},
	} {
		t.Setenv("GORACE", c.gorace)
		env := fsizeChildEnviron("tok", c.race)
		got := map[string][]string{}
		for _, e := range env {
			k, v, _ := strings.Cut(e, "=")
			got[k] = append(got[k], v)
		}
		if len(env) != len(os.Environ()) || !slices.Equal(got[fsizeChildEnv], []string{"tok"}) ||
			!slices.Equal(got["GORACE"], []string{c.want}) ||
			!slices.Equal(got["PATH"], []string{os.Getenv("PATH")}) {
			t.Errorf("GORACE %q, race %v: %q", c.gorace, c.race, env)
		}
	}
}

// deviceSkips reports whether the kind "device" of foreignKinds skips in
// this process: its make, run in a new directory of t, returns
// errSkipKind (mknod fails with EPERM: no CAP_MKNOD, or a user
// namespace). The test process asks it before it starts the child, so
// that a SKIP of the child counts only where this process cannot make
// a device either. The child runs as the same user with the same
// bounding set; should it still lose CAP_MKNOD across the exec (a user
// other than root that has it, but not as an ambient capability), its
// SKIP fails the case, which is loud.
func deviceSkips(t *testing.T) bool {
	t.Helper()
	for _, k := range foreignKinds {
		if k.name != "device" {
			continue
		}
		dir := t.TempDir()
		switch err := k.make(dir, filepath.Join(dir, "device")); {
		case err == errSkipKind:
			return true
		case err != nil:
			t.Fatalf("probe of the kind device: %v", err)
		}
		return false
	}
	t.Fatal("no kind device in foreignKinds")
	return false
}

// TestWriteTempInErrorSwapped (task 36 package A point 3; review of
// task 34 A, N1 of the first reviewer): the temporary file fails to be
// written (EFBIG under RLIMIT_FSIZE 0, set at the point "opened") after
// another process moved it away and put a foreign entry under its name,
// or removed it, or did nothing. The error is the *fs.PathError of the
// write; with a swap it is ErrReplacedMeanwhile as well, and the foreign
// entry is still there (at most moved to a name the message names);
// without one the temporary file is removed and nothing is left. A
// mutant that removes the temporary name on the error without looking
// at it removes the foreign entry. Each case runs in a child process
// (inFsizeChild), and its body only there (requireFsizeChild); only the
// kind "device" may skip (a device without CAP_MKNOD), and only where
// the test process found itself that it cannot make one (deviceSkips;
// review of task 39 A, L1 of the first reviewer).
func TestWriteTempInErrorSwapped(t *testing.T) {
	kinds := []string{"none", "removed"}
	for _, k := range foreignKinds {
		kinds = append(kinds, k.name)
	}
	for _, fn := range []string{"replace", "write", "create"} {
		for ki, kind := range kinds {
			t.Run(fn+"/"+kind, func(t *testing.T) {
				mayskip := kind == "device" && !isFsizeChild() && deviceSkips(t)
				if !inFsizeChild(t, mayskip) {
					return
				}
				requireFsizeChild(t)
				dir := t.TempDir()
				if err := os.WriteFile(filepath.Join(dir, "other"), []byte("other"), 0o660); err != nil {
					t.Fatal(err)
				}
				root := openDotRoot(t, dir)
				var tmpPath string
				var foreign entryID
				var restore func()
				skip := false
				withTempInHook(t, func(_ *os.Root, tmp, pt string) {
					if pt != "opened" {
						return
					}
					tmpPath = filepath.Join(dir, tmp)
					if kind != "none" {
						if err := os.Rename(tmpPath, filepath.Join(dir, "away")); err != nil {
							t.Error(err)
						}
					}
					if ki >= 2 {
						if err := foreignKinds[ki-2].make(dir, tmpPath); err != nil {
							if err == errSkipKind {
								skip = true
							} else {
								t.Error(err)
							}
						}
						foreign, _ = lstatID(t, tmpPath)
					}
					restore = limitFileSize(t)
				})
				fds := fdCount(t)
				err := callWithin(t, func() error {
					switch fn {
					case "replace":
						return ReplaceFileIn(root, "w", []byte("new"))
					case "write":
						return WriteFileAtomicIn(root, "w", []byte("new"))
					}
					return CreateFileAtomicIn(root, "w", []byte("new"))
				})
				if restore != nil {
					restore()
				}
				tempInHook = nil
				if skip {
					t.Skip("no device without CAP_MKNOD")
				}
				if t.Failed() || tmpPath == "" {
					t.Fatalf("hook: %q, err %v", tmpPath, err)
				}
				if n := fdCount(t); n != fds {
					t.Errorf("descriptors %d before, %d after", fds, n)
				}
				var pe *fs.PathError
				if !errors.Is(err, syscall.EFBIG) || !errors.As(err, &pe) || pe.Op != "write" || pe.Path != tmpPath {
					t.Fatalf("not the error of the write of %s: %v", tmpPath, err)
				}
				if strings.Contains(err.Error(), "new") {
					t.Fatalf("content in the message: %v", err)
				}
				if _, ok := lstatID(t, filepath.Join(dir, "w")); ok {
					t.Fatal("name written")
				}
				switch {
				case kind == "none":
					if errors.Is(err, ErrReplacedMeanwhile) {
						t.Fatalf("ErrReplacedMeanwhile without a swap: %v", err)
					}
				case kind == "removed":
					if want := "; store: " + tmpPath + " is missing: " + ErrReplacedMeanwhile.Error(); !strings.HasSuffix(err.Error(), want) {
						t.Fatalf("err %v, want ...%s", err, want)
					}
				default:
					if !errors.Is(err, ErrReplacedMeanwhile) {
						t.Fatalf("not ErrReplacedMeanwhile: %v", err)
					}
					at := findID(t, dir, foreign)
					if len(at) == 0 {
						t.Fatalf("the foreign entry %s is gone: %v", kind, err)
					}
					for _, n := range at {
						if n != "other" && !strings.Contains(err.Error(), "store: "+tmpPath+", moved to "+filepath.Join(dir, n)+", is ") {
							t.Fatalf("the foreign entry %s is under %s, which the message does not name: %v", kind, n, err)
						}
					}
				}
				// Nothing of the call is left: the entries are those of
				// the test ("other", "away") and the foreign one.
				ents, rerr := os.ReadDir(dir)
				if rerr != nil {
					t.Fatal(rerr)
				}
				want := map[string]bool{"other": true, "away": kind != "none"}
				for _, e := range ents {
					if want[e.Name()] {
						continue
					}
					if id, ok := lstatID(t, filepath.Join(dir, e.Name())); ki >= 2 && ok && id == foreign {
						continue
					}
					t.Fatalf("left in the directory: %s (%v)", e.Name(), err)
				}
			})
		}
	}
}

// fdsOn returns the descriptors of the process on path (/proc/self/fd)
// and whether each has FD_CLOEXEC.
func fdsOn(t *testing.T, path string) map[int]bool {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	fds := map[int]bool{}
	for _, e := range ents {
		l, err := os.Readlink("/proc/self/fd/" + e.Name())
		if err != nil || l != path {
			continue
		}
		fd, err := strconv.Atoi(e.Name())
		if err != nil {
			t.Fatal(err)
		}
		fl, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
		if errno != 0 {
			t.Fatalf("F_GETFD %d: %v", fd, errno)
		}
		fds[fd] = fl&syscall.FD_CLOEXEC != 0
	}
	return fds
}

// TestHeldCloseOnExec (task 36 package A point 3; review of task 34 A,
// N2 of the first reviewer, after its probe): the duplicate held has
// FD_CLOEXEC, as the descriptor of the open has, so that no child
// started meanwhile inherits the temporary file. At "opened" there are
// two descriptors on the temporary file (the file and held), at
// "rename" one (held; the file is closed); each has FD_CLOEXEC.
func TestHeldCloseOnExec(t *testing.T) {
	dir := t.TempDir()
	root := openDotRoot(t, dir)
	got := map[string]int{}
	withTempInHook(t, func(_ *os.Root, tmp, pt string) {
		if pt != "opened" && pt != "rename" {
			return
		}
		for fd, cloexec := range fdsOn(t, filepath.Join(dir, tmp)) {
			if !cloexec {
				t.Errorf("at %s descriptor %d on the temporary file without FD_CLOEXEC", pt, fd)
			}
			got[pt]++
		}
	})
	if err := ReplaceFileIn(root, "w", []byte("new")); err != nil {
		t.Fatal(err)
	}
	tempInHook = nil
	if got["opened"] != 2 || got["rename"] != 1 {
		t.Fatalf("descriptors on the temporary file: %v", got)
	}
}
