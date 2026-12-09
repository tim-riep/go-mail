// Command gomail-server is the SMTP server of go-mail (9.2) and the
// operator of the transparency log (2.7, task 11):
//
//	gomail-server init --data <dir> --pin <file> [--witnesses <file>]
//	gomail-server serve --data <dir> --listen 127.0.0.1:2525 --ingest-key <file>
//	                    --pin <file> --log-listen 127.0.0.1:<port> [--head-interval 1h]
//	                    [--require-client-lock]
//	gomail-server invite create --data <dir>
//	gomail-server address add <address> --mailbox <id> --data <dir> --admin-key <file> --pin <file>
//	gomail-server log repair --data <dir> --pin <file>
//
// init (task 15h, init.go) creates an empty data directory after
// section 4 with the rights of 9.1 and platform/witnesses.rec from the
// pin, and nothing else; "gomail-ceremony publish" then writes the
// certificates into it and its log, and serve starts on it. It is the
// only way of a production build to create a data directory. It follows
// no symbolic link at --data or the last element of its parent and
// works relative to descriptors (task 15k).
//
// A development pin (gomail-ceremony init --dev) is refused by every
// command of a build without the tag gomail_dev with exit status 2,
// before any lock or log (readPin, checkDevPin, task 15k); a build with
// it warns.
//
// serve always runs with the transparency log (task 15: there is no
// switch to run without it; tests use package testenv and
// translogtest). --pin (identity-<gen>.pin, outside the data directory)
// and --log-listen are required. At the start serve checks, in this
// order (RUNBOOK 1.6), and refuses to start when a check fails; before
// them come the checks of the invocation (flags, loopback addresses):
//
//  1. the pin (readPin): readable and valid, outside the data directory
//     with symbolic links resolved, and no development pin in a build
//     without the tag gomail_dev (both exit status 2, task 15k);
//  2. the rights of 9.1 on the data directory and its top-level entries
//     only (checkDataDir: nothing open to others; a directory without
//     setgid, missing group rights and a foreign group are warnings;
//     deeper entries are not walked, they inherit the group through the
//     setgid bit);
//  3. the server lock locks/server: a second server refuses here, before
//     it reads the ingest key (task 14 addendum);
//  4. the ingest key (ceremony.ReadKey): outside the data directory,
//     role ingest, and its generation not revoked by pin field 7 (D93,
//     task 21b: exit status 2 with the fixed message ingestRevoked;
//     ingest.New refuses it as well, ingest.ErrRevoked, and also a
//     generation whose certificate a revoked identity generation issued,
//     the cascade of D93, mapped to ingestRevoked as well);
//  5. the log side (openLogSide): the pin against platform/
//     (checkPlatformPin, translog.ErrMismatch: no identity generation
//     the pin does not know, operating rule after a succession, Q10
//     point 5, no contradiction to its identity list),
//     platform/witnesses.rec, the working copy of the witnesses (a
//     warning when it differs from the pin), and the operator log of the
//     data directory opened against the pin's identity list, revocation
//     list (field 7, D93) and origin (translog.Open checks the tiles
//     against tree.rec and the quorum);
//  6. ingest.New: the server lock locks/server, held exclusively until
//     the end (a second server fails), the ingest key against its
//     certificate, the certificate in the log, valid at the start (a
//     valid_from after the clock of this computer is exit status 2 with
//     a fixed message, ingest.ErrNotYetValid, task 20a point 1) and not
//     superseded; with --require-client-lock also a client lock
//     locks/client that is in force (ingest.Config.PeerCheck,
//     store.CheckPeerLock(RoleClient));
//  7. the start test of the locks (checkLocks, 9.1 "Testsperre");
//  8. the log head (checkHead: Operator.SignHead without publishing).
//
// Between 7 and 8 it says whether it can tell the free space
// (checkDiskSpace, a warning only).
//
// --require-client-lock (task 15c finding 3, reading D70 of 9.1 "each
// side checks the lock of the other"): off by default, because a
// long-running server cannot assume a running client at its start; the
// test of two machines (task 16) turns it on to show both directions.
// A server whose platform cannot tell the free space of the data
// directory (NetBSD, Windows) starts, but says that it accepts no mail
// (5.1, ingest.Ingest.DiskSpace). The free space limit of 5.1 has no
// switch in this program; only a test build (go build -tags gomail_test,
// as internal/e2e builds it) reads GOMAIL_TEST_MIN_FREE
// (testconfig_tagged.go, task 15c finding 7).
//
// Then it signs heads with the ingest key (Q4) on the cadence of package
// loghttp, serves the witness protocol on --log-listen and SMTP on
// --listen; ingest checks every delivery against the same operator log.
// "address add" logs the signed assignment with Append(KindAddress)
// before it changes addresses.json, and only when the address is free
// or already assigned to that mailbox (exit status 2 otherwise), and
// only with an admin key whose generation pin field 7 does not revoke,
// nor the identity generation that issued its certificate (exit status 2
// with the fixed message adminRevoked, D93 and its addendum). The
// assignment's valid_from is the clock of this computer, raised to 1 ms
// after the newest valid assignment of the address in the log while that
// lies less than translog.MaxClockSkew ahead of the clock; further ahead,
// the log refuses it as before (assignmentValidFrom, backlog item 41). On
// success it prints the normalized address and the mailbox on standard
// output ("<address> -> <mailbox>"); no message on standard error names
// the address, an error names the mailbox only (failAddr,
// checkAddressFree). "log repair" rebuilds tree.rec, the tiles
// and keys/ from the entries and the signed heads (translog.RepairTree)
// while no server runs. It removes nothing: entries beyond the size the
// entries give (translog.OrphanEntriesError, task 15d) are reported
// with their count and nothing is written (exit status 1); the operator
// removes them on purpose and repairs again. On success it says that
// no entry was reported or dropped. A head signed by an ingest
// generation the pin revokes at its time (pin field 7, D93,
// translog.ErrRevokedHead: after a ceremony that revokes it, also the
// heads a thief signed) blocks SignHead and PublishHead; log repair moves
// it to log/heads-revoked/ (translog.RepairTreeResult), names every
// moved file and its new place on standard output, and counts them. A running server never accepts the
// repaired tree; it is restarted afterwards.
//
// Both listeners accept only a loopback address unless
// --isolated-test-network is given (5.1). Pin, ingest key and admin key
// must lie outside the data directory, compared with symbolic links
// resolved (pin or admin key inside it: exit status 2). Logs contain
// IDs, sizes, hash prefixes and status codes only.
package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/tim-riep/go-mail/internal/ceremony"
	"github.com/tim-riep/go-mail/internal/ingest"
	"github.com/tim-riep/go-mail/internal/keys"
	"github.com/tim-riep/go-mail/internal/loghttp"
	"github.com/tim-riep/go-mail/internal/smtpd"
	"github.com/tim-riep/go-mail/internal/store"
	"github.com/tim-riep/go-mail/internal/translog"
	"github.com/tim-riep/go-mail/internal/witness"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr, nil))
}

const usage = `Aufruf:
  gomail-server init --data <dir> --pin <datei> [--witnesses <witnesses.rec>]
  gomail-server serve --data <dir> [--listen 127.0.0.1:2525] --ingest-key <datei>
                      --pin <datei> --log-listen <adresse> [--head-interval 1h]
                      [--hostname <name>] [--isolated-test-network] [--require-client-lock]
  gomail-server invite create --data <dir>
  gomail-server address add <adresse> --mailbox <postfach-id> --data <dir> --admin-key <datei> --pin <datei>
  gomail-server log repair --data <dir> --pin <datei>
`

// parse parses flags that may appear before, between or after the
// positional arguments.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

// ready receives the listening addresses of SMTP and of the log (tests).
type ready func(smtp, log string)

func run(ctx context.Context, args []string, stdout, stderr io.Writer, onReady ready) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "init":
		return initCmd(ctx, args[1:], stdout, stderr)
	case "serve":
		return serve(ctx, args[1:], stderr, onReady)
	case "invite":
		return invite(args[1:], stdout, stderr)
	case "address":
		return address(args[1:], stdout, stderr)
	case "log":
		return logCmd(args[1:], stdout, stderr)
	}
	fmt.Fprint(stderr, usage)
	return 2
}

func fail(stderr io.Writer, err error) int {
	fmt.Fprintln(stderr, "gomail-server:", err)
	if errors.As(err, new(usageError)) {
		return 2
	}
	return 1
}

// usageError is a wrong invocation that is only found after the flags
// are parsed (a pin inside the data directory, an address already
// assigned): exit status 2, as for a usage error.
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

// resolve returns the absolute path p with every symbolic link resolved;
// p must exist.
func resolve(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

// outsideData resolves file and the data directory root with their
// symbolic links (as translog resolves Options.IndexFile, task 07c
// finding 4) and returns the resolved file; inside reports a file inside
// root, also one reached through a link or in a data directory reached
// through one (task 11b finding 6).
func outsideData(file, root, what string) (resolved string, inside bool, err error) {
	rf, err := resolve(file)
	if err != nil {
		return "", false, fmt.Errorf("%s: %w", what, err)
	}
	rr, err := resolve(root)
	if err != nil {
		return "", false, fmt.Errorf("Datenverzeichnis: %w", err)
	}
	return rf, isInside(rf, rr), nil
}

// checkListen enforces 5.1: loopback only, unless the operator states
// that the network is an isolated test network.
func checkListen(addr string, isolated bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if isolated {
		return nil
	}
	ip := net.ParseIP(host)
	if host == "localhost" || ip != nil && ip.IsLoopback() {
		return nil
	}
	return errors.New("--listen und --log-listen müssen Loopback-Adressen sein (etwa 127.0.0.1:2525); ein anderes Netz nur mit --isolated-test-network (5.1)")
}

// readPin reads the server's pin (identity-<gen>.pin), which must lie
// outside the data directory (translog Options.Identities: never from
// files in the data directory). Pin and data directory are compared with
// their symbolic links resolved; a pin inside it is a usageError, and
// the pin is read through its resolved path (readPinFile: a FIFO or a
// device is refused, never waited for). A development pin is a
// usageError in a build without the development ceremony (checkDevPin,
// task 15k finding 1); every server command reads its pin here before it
// takes a lock or opens the log. It returns the pin with its identity
// list (field 8) and its revocation list (field 7, D93; empty without
// field 7), with which every command opens the operator log
// (translog.Options.Identities and Revoked), so that server, ceremony and
// clients with the same pin judge every entry alike.
func readPin(path, root string) (*store.PlatformPin, []translog.Identity, []translog.Revoked, error) {
	rp, inside, err := outsideData(path, root, "Pin")
	if err != nil {
		return nil, nil, nil, err
	}
	if inside {
		return nil, nil, nil, usageError{"der Pin darf nicht im Datenverzeichnis liegen"}
	}
	pin, err := readPinFile(rp)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := checkDevPin(pin); err != nil {
		return nil, nil, nil, err
	}
	ids, rev := translog.AnchorFromPin(pin)
	return pin, ids, rev, nil
}

// devPinRefused is the message for a development pin in a build without
// the development ceremony (task 15k finding 1).
const devPinRefused = "der Pin ist ein Entwicklungs-Pin (gomail-ceremony init --dev); ein Produktionsbuild (ohne Build-Tag gomail_dev) verweigert ihn"

// ingestNotYetValid is the message of serve for an ingest key whose
// certificate is valid only from a time after the start
// (ingest.ErrNotYetValid, task 20a point 1, RUNBOOK 6 step 4).
const ingestNotYetValid = "der Ingest-Schlüssel ist noch nicht gültig (valid_from seines Zertifikats liegt nach der Uhr dieses Rechners); " +
	"den Server mit diesem Schlüssel erst ab valid_from starten, bis dahin mit dem bisherigen"

// ingestRevoked is the message of serve for an ingest key whose
// generation pin field 7 revokes, directly or through the identity
// generation that issued its certificate (D93, task 21b;
// ingest.ErrRevoked).
const ingestRevoked = "der Ingest-Schlüssel gehört zu einer Generation, die der Pin widerruft (Feld 7); " +
	"den Server nur mit dem Schlüssel einer neu ausgestellten Ingest-Generation starten"

// adminRevoked is the message of "address add" for an admin key whose
// generation pin field 7 revokes, directly or through the identity
// generation that issued its certificate (D93, task 21b): every
// assignment it signs now is logged from revoked_at_size on and invalid.
const adminRevoked = "der Admin-Schlüssel gehört zu einer Generation, die der Pin widerruft (Feld 7); " +
	"Zuordnungen nur mit dem Schlüssel einer neu ausgestellten Admin-Generation"

// adminCertInvalid is the message of "address add" for an
// admin-<gen>.cert that the platform identity of its identity_gen did not
// sign or that is not a valid entry of the log (backlog item 63, D93
// addendum 23, AUDIT R48).
const adminCertInvalid = "admin-<gen>.cert ist nicht von der Plattformidentität seiner identity_gen signiert oder kein gültiger Eintrag des Logs"

// notValidEntry reports whether err of the log says that the log does
// not hold a platform file as a valid entry with these bytes
// (ErrNotInLog, ErrMismatch, ErrEntry): for admin-<gen>.cert and for an
// identity-<g>.succ above the pin that is adminCertInvalid in "address
// add". Any other error of the log (ErrConsistency, ErrIO, ...) says
// nothing about either file (task 64, decision 3; task 66).
func notValidEntry(err error) bool {
	return errors.Is(err, translog.ErrNotInLog) || errors.Is(err, translog.ErrMismatch) || errors.Is(err, translog.ErrEntry)
}

// logError is an error of the log that identityKey met and that says
// nothing about the succession it looked up (not notValidEntry); "address
// add" reports err as it is.
type logError struct{ err error }

func (e logError) Error() string { return e.err.Error() }
func (e logError) Unwrap() error { return e.err }

// adminKeyMismatch is the message of "address add" when admin-<gen>.cert
// of the admin key's generation cannot be read, together with
// admin-<gen>.pub, or certifies another key; a failed read adds its cause.
const adminKeyMismatch = "der Admin-Schlüssel passt nicht zu admin-<gen>.cert"

// identityKey returns the key of platform identity generation gen: from
// the pin's identity list ids, or, above it, from the chain of valid
// successions identity-<g>.succ in the log, each verified with the key
// of generation g-1 (translog doc.go "Validity rules", "Pin"); never from
// the data directory alone. It is the derivation of client/read.go
// identityKey.
//
// It returns an Ed25519 key, with which "address add" checks the Ed25519
// certificate of its admin key. A hybrid identity (ids of a hybrid pin)
// is refused (keys.ErrForm): its Ed25519 part alone must never verify
// anything (3.5 rule 8). Until the hybrid delivery (P4) the server
// refuses every hybrid pin anyway (readPinFile, errHybridPin).
//
// An error of the log's Lookup that says the succession is missing or
// invalid (notValidEntry) is returned as it is; any other error of the
// log (ErrConsistency, ErrIO, ...) says nothing about the succession and
// is returned as a logError, which "address add" reports as it is, not
// under adminCertInvalid (task 66, as decision 3 of task 64). Its own
// findings (generation unknown, succession not in the log, of another
// form, generation or signature) are not log errors.
func identityKey(tl translog.Log, ids []translog.Identity, gen uint32) (ed25519.PublicKey, error) {
	if len(ids) > 0 && ids[len(ids)-1].PubMLDSA != nil {
		return nil, fmt.Errorf("%w: hybrid platform identity", keys.ErrForm)
	}
	if k, ok := translog.IdentityKey(ids, gen); ok {
		return k, nil
	}
	if gen == 0 || len(ids) == 0 || uint64(gen) > uint64(len(ids))+translog.MaxIdentities {
		return nil, fmt.Errorf("identity generation %d unknown", gen)
	}
	key := ids[len(ids)-1].Pub
	for g := uint32(len(ids)) + 1; g <= gen; g++ {
		ents, err := tl.Lookup(translog.KindPlatform, []byte(store.PlatformFileName("identity", g, "succ")))
		if err != nil {
			// On the operator log that the server opens this branch is
			// only a precaution: its Lookup fails in practice only with
			// ErrConsistency (ErrNotInLog, ErrPending and ErrStale come
			// from a client log only, ErrMismatch and ErrEntry not from
			// Lookup) and leaves an invalid succession out of its result
			// (len(ents) == 0 below).
			if notValidEntry(err) {
				return nil, err
			}
			return nil, logError{err}
		}
		if len(ents) == 0 {
			return nil, fmt.Errorf("succession to identity generation %d not in the log", g)
		}
		sc, err := keys.DecodePlatformSuccession(ents[0].Content)
		if err != nil || sc.Gen != g || sc.Verify(key, g-1) != nil {
			return nil, fmt.Errorf("succession to identity generation %d", g)
		}
		key = sc.Pub
	}
	return key, nil
}

// devPinWarning is printed by a build with the development ceremony when
// it runs with a development pin.
const devPinWarning = "WARNUNG: Entwicklungs-Pin (gomail-ceremony init --dev), nur in einem Testbuild; nie mit echten Mails verwenden."

// checkDevPin refuses a development pin (dev = 1) with a usageError
// unless this build has the development ceremony (ceremony.DevBuild, tag
// gomail_dev). Such a pin names a platform whose root key was generated
// in one piece by "gomail-ceremony init --dev"; a production build never
// serves, assigns addresses or repairs a log under it (fail closed, no
// warning only).
func checkDevPin(pin *store.PlatformPin) error {
	if pin.Dev && !ceremony.DevBuild {
		return usageError{devPinRefused}
	}
	return nil
}

// errHybridPin refuses a hybrid pin (field 9, version 1.5). Every
// command that reads a pin reads it with readPinFile (init, serve,
// address add, log repair; invite create reads none), and until the
// server delivers and signs in hybrid form (P4) each of them refuses a
// hybrid pin here, by the form of the pin, not by a key file or a
// certificate (PLAN 17 "Umsetzung", Entwurf Vorgabe 4).
var errHybridPin = errors.New("der Pin ist hybrid (ML-DSA-Schlüssel, Version 1.5); gomail-server nimmt einen hybriden Pin noch nicht an")

// readPinFile reads and decodes a pin file (readRegular, store.MaxPinFile:
// the read limit of either form; store.DecodePlatformPin refuses a pin
// without ML-DSA keys above store.MaxPinFileEd25519). A hybrid pin is
// refused (errHybridPin).
func readPinFile(path string) (*store.PlatformPin, error) {
	data, err := readRegular(path, store.MaxPinFile)
	if err != nil {
		return nil, fmt.Errorf("Pin: %w", err)
	}
	pin, err := store.DecodePlatformPin(data)
	if err != nil {
		return nil, fmt.Errorf("Pin: %w", err)
	}
	if pin.IsHybrid() {
		return nil, fmt.Errorf("Pin: %w", errHybridPin)
	}
	return pin, nil
}

// readRegular reads path, which must be a regular file of at most max
// bytes, as store.ReadFileLimited does, with the message of this
// program. Both open with O_NONBLOCK (task 15k finding 3, task 20a point
// 2): a FIFO or a device given as --pin or --witnesses is refused as not
// regular after the open, which returns at once, and never blocks the
// program. The size is checked before anything is allocated.
func readRegular(path string, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", store.ErrNotFound, filepath.Base(path))
		}
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s ist keine reguläre Datei", filepath.Base(path))
	}
	if fi.Size() > max {
		return nil, fmt.Errorf("%w: %s has %d bytes, at most %d", store.ErrTooLarge, filepath.Base(path), fi.Size(), max)
	}
	// Read at most max+1 bytes: the file may grow after Stat.
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%w: %s grew beyond %d bytes", store.ErrTooLarge, filepath.Base(path), max)
	}
	return data, nil
}

// errWitnessForm stops the server when platform/witnesses.rec does not
// have the form of the pin (hybrid or not; 2.7 "Alle Zeugen eines Logs
// haben die Form des Pins", Entwurf 2.10 "Eine Form je Log"). A
// difference in the members alone stays a warning.
var errWitnessForm = errors.New("platform/witnesses.rec hat nicht die Form des Pins (hybride und nicht hybride Zeugen gemischt)")

// readWitnesses reads platform/witnesses.rec, the server's working copy
// of the witnesses, and reports whether it differs from the pin: a
// witness counts as the same only with its name and both parts of its
// key (witness.Key.Same), so a list that differs only in an ML-DSA key
// differs. A list whose form is not that of the pin is errWitnessForm.
func readWitnesses(st *store.Store, pin *store.PlatformPin) (*witness.Witnesses, bool, error) {
	data, err := st.ReadPlatformFile("witnesses.rec")
	if err != nil {
		return nil, false, fmt.Errorf("platform/witnesses.rec: %w", err)
	}
	w, err := witness.DecodeWitnesses(data)
	if err != nil {
		return nil, false, err
	}
	if w.IsHybrid() != pin.IsHybrid() {
		return nil, false, errWitnessForm
	}
	same := w.Min == pin.MinWitnesses && len(w.List) == len(pin.Witnesses)
	for _, k := range w.List {
		found := false
		for _, p := range pin.Witnesses {
			found = found || k.Same(witness.Key{Name: p.Name, Pub: p.Pub, PubMLDSA: p.PubMLDSA})
		}
		same = same && found
	}
	return w, !same, nil
}

func serve(ctx context.Context, args []string, stderr io.Writer, onReady ready) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	data := fs.String("data", "", "Datenverzeichnis")
	listen := fs.String("listen", "127.0.0.1:2525", "Adresse für SMTP")
	keyFile := fs.String("ingest-key", "", "privater Ingest-Schlüssel (nicht im Datenverzeichnis)")
	hostname := fs.String("hostname", "localhost", "Name im SMTP-Gruß")
	isolated := fs.Bool("isolated-test-network", false, "erlaubt eine Adresse außerhalb von Loopback in einem isolierten Testnetz")
	pinFile := fs.String("pin", "", "Pin der Plattform (identity-<gen>.pin, nicht im Datenverzeichnis)")
	logListen := fs.String("log-listen", "", "Adresse für das Zeugenprotokoll (HTTP)")
	headInterval := fs.Duration("head-interval", translog.HeadInterval, "längster Abstand zweier signierter Köpfe")
	requireClient := fs.Bool("require-client-lock", false, "beim Start eine wirksame Client-Sperre locks/client verlangen (9.1, Testsperre)")
	if pos, err := parse(fs, args); err != nil || len(pos) != 0 || *data == "" || *keyFile == "" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	if *pinFile == "" || *logListen == "" {
		fmt.Fprintln(stderr, "gomail-server: --pin und --log-listen sind erforderlich (der Server läuft nur mit Transparenzlog, 2.7)")
		fmt.Fprint(stderr, usage)
		return 2
	}
	if err := checkListen(*listen, *isolated); err != nil {
		return fail(stderr, err)
	}
	if err := checkListen(*logListen, *isolated); err != nil {
		return fail(stderr, err)
	}
	st, err := store.Open(*data)
	if err != nil {
		return fail(stderr, err)
	}
	// The pin first (task 15k finding 1): a development pin in a
	// production build stops serve before any check, lock or log.
	pin, ids, rev, err := readPin(*pinFile, st.Root)
	if err != nil {
		return fail(stderr, err)
	}
	logger := slog.New(slog.NewTextHandler(stderr, nil))
	if err := checkDataDir(st, logger); err != nil {
		return fail(stderr, err)
	}
	// The server lock before the ingest key is read (task 14 addendum,
	// finding of the verification of task 16): a second server on the
	// data directory stops here without touching the key. ingest.New
	// takes the lock itself below and refuses as well should another
	// server start in between.
	if err := st.CheckPeerLock(store.RoleServer); err == nil {
		return fail(stderr, fmt.Errorf("ein anderer Server hält die Serversperre locks/server (9.1): %w", store.ErrLocked))
	} else if !errors.Is(err, store.ErrPeerLock) {
		return fail(stderr, fmt.Errorf("Serversperre locks/server (9.1): %w", err))
	}
	kf, inside, err := outsideData(*keyFile, st.Root, "Ingest-Schlüssel")
	if err != nil {
		return fail(stderr, err)
	}
	if inside {
		return fail(stderr, errors.New("der Ingest-Schlüssel darf nicht im Datenverzeichnis liegen (Abschnitt 4)"))
	}
	key, gen, err := ceremony.ReadKey(kf, store.KeyRoleIngest)
	if err != nil {
		return fail(stderr, err)
	}
	defer keys.Wipe(key)
	// D93, task 21b: a generation the pin revokes signs nothing a client
	// with that pin accepts from revoked_at_time on.
	if _, ok := translog.FindRevoked(rev, store.KeyRoleIngest, gen); ok {
		return fail(stderr, usageError{ingestRevoked})
	}
	op, side, signer, err := openLogSide(st, pin, ids, rev, key, *headInterval, logger)
	if err != nil {
		return fail(stderr, err)
	}
	// ingest.New takes the server lock (9.1, D70) and holds it until
	// Close. PeerCheck only with --require-client-lock (D70: by default a
	// server cannot require a running client; the client refuses without
	// an effective server lock).
	cfg := ingest.Config{Store: st, Log: op, IngestKey: key, IngestGen: gen, Logger: logger, PeerCheck: *requireClient, Revoked: rev}
	if err := testConfig(&cfg); err != nil {
		return fail(stderr, err)
	}
	in, err := ingest.New(cfg)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrLocked):
			err = fmt.Errorf("ein anderer Server hält die Serversperre locks/server (9.1): %w", err)
		case errors.Is(err, store.ErrPeerLock):
			err = fmt.Errorf("Testsperre: --require-client-lock verlangt eine wirksame Client-Sperre locks/client (9.1): %w", err)
		case errors.Is(err, ingest.ErrNotYetValid):
			// Task 20a point 1: an operating error, refused like a usage
			// error (exit status 2) with a fixed message.
			err = usageError{ingestNotYetValid}
		case errors.Is(err, ingest.ErrRevoked):
			err = usageError{ingestRevoked}
		}
		return fail(stderr, err)
	}
	defer in.Close()
	if err := checkLocks(st, *requireClient, logger); err != nil {
		return fail(stderr, err)
	}
	checkDiskSpace(in.DiskSpace, logger)
	if err := checkHead(op, signer, time.Now(), logger); err != nil {
		return fail(stderr, err)
	}
	if err := in.Recover(); err != nil {
		return fail(stderr, err)
	}
	in.Start()
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return fail(stderr, err)
	}
	var backend smtpd.Backend = in
	if serveHook != nil {
		backend = serveHook(ln, backend)
	}
	srv := smtpd.NewServer(smtpd.Config{Hostname: *hostname, Logger: logger}, backend)
	logger.Info("smtp listening", "addr", ln.Addr().String())
	served := make(chan error, 1)
	lln, err := net.Listen("tcp", *logListen)
	if err != nil {
		ln.Close()
		return fail(stderr, err)
	}
	if logListenHook != nil {
		logListenHook(lln)
	}
	logAddr := lln.Addr().String()
	logger.Info("log listening", "addr", logAddr)
	hs := loghttp.NewHTTPServer(side)
	go func() { served <- hs.Serve(lln) }()
	logCtx, stopLog := context.WithCancel(ctx)
	ran := make(chan struct{})
	go func() { side.Run(logCtx); close(ran) }()
	// The signer refers to key: the log side stops before the deferred
	// Wipe of key runs, and before the deferred in.Close releases the
	// server lock. Shutdown lets running handlers (a POST /cosign waits
	// up to loghttp.SlotWait for a slot) finish for that long; Close then
	// closes the listener and the connections that are left. A handler
	// still running past that deadline is not waited for: it may go on
	// while in.Close releases the server lock and key is wiped, until
	// the process ends (what remains of the loghttp note of task 51).
	defer func() {
		stopLog()
		sctx, cancel := context.WithTimeout(context.Background(), loghttp.SlotWait)
		hs.Shutdown(sctx)
		cancel()
		hs.Close()
		<-ran
	}()
	if onReady != nil {
		onReady(ln.Addr().String(), logAddr)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	// Every way out closes the SMTP server first: its sessions end and
	// abort their deliveries before the deferred calls stop the log side
	// and in.Close releases the server lock (9.1).
	select {
	case <-ctx.Done():
		srv.Close()
		<-done
		logger.Info("smtp stopped")
		return 0
	case err := <-done:
		// Serve ends only after Close or when the listener is gone.
		srv.Close()
		return fail(stderr, err)
	case err := <-served:
		srv.Close()
		<-done
		return fail(stderr, err)
	}
}

// serveHook, if set, sees the SMTP listener of serve and may wrap the
// backend of the SMTP sessions; nil in production, set only by tests of
// this package (task 52b: a listener closed from outside, a delivery
// that ends slowly).
var serveHook func(ln net.Listener, b smtpd.Backend) smtpd.Backend

// logListenHook, if set, sees the listener of the log side of serve; nil
// in production, set only by tests of this package (task 55: a log
// listener closed from outside).
var logListenHook func(lln net.Listener)

// openLogSide checks platform/ against the pin read by readPin
// (checkPlatformPin), opens the operator log of the pin (identity list
// ids, revocation list rev) and the log
// side of the server (task 11) and returns the log signer of key. A
// development pin reaches it only in a build with the development
// ceremony, which warns. The log signer and verifier are those of the
// Ed25519 key: a hybrid pin, whose heads are signed in hybrid form
// (translog.NewHybridLogSigner), is refused here as in readPinFile
// (errHybridPin) until P4. platform/witnesses.rec must have the form
// of the pin (errWitnessForm, readWitnesses).
func openLogSide(st *store.Store, pin *store.PlatformPin, ids []translog.Identity, rev []translog.Revoked, key ed25519.PrivateKey, interval time.Duration, logger *slog.Logger) (translog.Operator, *loghttp.Server, note.Signer, error) {
	if pin.IsHybrid() {
		return nil, nil, nil, errHybridPin
	}
	if pin.Dev {
		logger.Warn("development pin (gomail-ceremony init --dev)")
	}
	if err := checkPlatformPin(st, pin); err != nil {
		return nil, nil, nil, err
	}
	ws, differs, err := readWitnesses(st, pin)
	if err != nil {
		return nil, nil, nil, err
	}
	if differs {
		logger.Warn("platform/witnesses.rec differs from the pin; heads need the quorum of witnesses.rec, clients that of the pin")
	}
	wvs, err := ws.Verifiers()
	if err != nil {
		return nil, nil, nil, err
	}
	l, err := translog.Open(translog.Options{Store: st, Identities: ids, Revoked: rev, Origin: pin.Origin, Known: note.VerifierList(wvs...),
		Witnesses: wvs, MinWitnesses: ws.Min})
	if err != nil {
		return nil, nil, nil, err
	}
	op := l.(translog.Operator)
	signer, err := translog.NewLogSigner(key)
	if err != nil {
		return nil, nil, nil, err
	}
	lk, err := translog.NewLogVerifier(key.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, nil, nil, err
	}
	side, err := loghttp.New(loghttp.Config{Log: op, Signer: signer, LogKey: lk, Witnesses: wvs, HeadInterval: interval, MinGap: testMinGap(),
		Logger: logger})
	if err != nil {
		return nil, nil, nil, err
	}
	return op, side, signer, nil
}

func invite(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("invite", flag.ContinueOnError)
	fs.SetOutput(stderr)
	data := fs.String("data", "", "Datenverzeichnis")
	pos, err := parse(fs, args)
	if err != nil || len(pos) != 1 || pos[0] != "create" || *data == "" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	st, err := store.Open(*data)
	if err != nil {
		return fail(stderr, err)
	}
	code, err := st.CreateInvite(time.Now().UnixMilli())
	if err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintln(stdout, code.String())
	return 0
}

func address(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("address", flag.ContinueOnError)
	fs.SetOutput(stderr)
	data := fs.String("data", "", "Datenverzeichnis")
	mailbox := fs.String("mailbox", "", "Postfach-ID")
	keyFile := fs.String("admin-key", "", "privater Admin-Schlüssel (nicht im Datenverzeichnis)")
	pinFile := fs.String("pin", "", "Pin der Plattform (identity-<gen>.pin, nicht im Datenverzeichnis)")
	pos, err := parse(fs, args)
	if err != nil || len(pos) != 2 || pos[0] != "add" || *data == "" || *mailbox == "" || *keyFile == "" || *pinFile == "" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	st, err := store.Open(*data)
	if err != nil {
		return fail(stderr, err)
	}
	pin, ids, rev, err := readPin(*pinFile, st.Root)
	if err != nil {
		return fail(stderr, err)
	}
	if pin.Dev {
		fmt.Fprintln(stderr, devPinWarning)
	}
	tl, err := translog.Open(translog.Options{Store: st, Identities: ids, Revoked: rev, Origin: pin.Origin})
	if err != nil {
		return fail(stderr, err)
	}
	// The admin key lies outside the data directory like pin and ingest
	// key (section 4, 9.1), compared with symbolic links resolved and read
	// through its resolved path (task 11b finding 6).
	akf, inside, err := outsideData(*keyFile, st.Root, "Admin-Schlüssel")
	if err != nil {
		return fail(stderr, err)
	}
	if inside {
		return fail(stderr, usageError{"der Admin-Schlüssel darf nicht im Datenverzeichnis liegen (Abschnitt 4)"})
	}
	mbx, err := store.ParseID(*mailbox)
	if err != nil {
		return fail(stderr, err)
	}
	if _, err := st.ReadMailbox(mbx); err != nil {
		return fail(stderr, fmt.Errorf("Postfach %s: %w", mbx, err))
	}
	addr, err := store.NormalizeAddress(pos[1])
	if err != nil {
		return failAddr(stderr, err, pos[1], "")
	}
	admin, gen, err := ceremony.ReadKey(akf, store.KeyRoleAdmin)
	if err != nil {
		return failAddr(stderr, err, pos[1], addr)
	}
	defer keys.Wipe(admin)
	if _, ok := translog.FindRevoked(rev, store.KeyRoleAdmin, gen); ok {
		return fail(stderr, usageError{adminRevoked})
	}
	// One read of admin-<gen>.cert (store.ReadPlatformCertRaw, task 23,
	// backlog item 63): the key, the signature, identity_gen for the
	// cascade and the comparison with the log all work on raw.
	// A failed read carries its cause after the fixed message, as
	// adminCertInvalid does.
	cert, raw, err := st.ReadPlatformCertRaw(keys.RoleAdmin, gen)
	if err != nil {
		return fail(stderr, fmt.Errorf("%s: %w", adminKeyMismatch, err))
	}
	if !cert.Pub.Equal(admin.Public()) {
		return fail(stderr, errors.New(adminKeyMismatch))
	}
	// The signature with the key of identity_gen (the pin's identity
	// list, above it the valid logged successions, as client/read.go
	// identityKey): before it, identity_gen is not authenticated and the
	// cascade check below could be bypassed by a forged identity_gen.
	// The cause follows the fixed message (backlog item 63, rework F3).
	// An error of the log that says nothing about the succession
	// (logError) is reported as it is (task 66).
	idKey, err := identityKey(tl, ids, cert.IdentityGen)
	if err == nil {
		err = cert.Verify(idKey)
	}
	if err != nil {
		var le logError
		if errors.As(err, &le) {
			return fail(stderr, le.err)
		}
		return fail(stderr, fmt.Errorf("%s: %w", adminCertInvalid, err))
	}
	// The cascade (D93, addendum on task 21a): an assignment logged from
	// revoked_at_size of the identity generation that issued
	// admin-<gen>.cert on is invalid as well (translog
	// RevokedCertAtIndex).
	if _, ok := translog.FindRevoked(rev, store.KeyRoleIdentity, cert.IdentityGen); ok {
		return fail(stderr, usageError{adminRevoked})
	}
	// The certificate in the log (2.3, translog doc.go "Platform
	// generations"), on the same bytes: Append checks the assignment
	// against the logged certificate (admitAddress) and would refuse
	// later with a less clear error. Only a certificate that the log does
	// not hold as a valid entry with these bytes (notValidEntry:
	// ErrNotInLog, ErrMismatch, ErrEntry) is adminCertInvalid; any other
	// error of the log (ErrConsistency, ErrIO, ...) says nothing about the
	// certificate and is reported as it is (task 64).
	if err := tl.CheckPlatform(store.PlatformFileName("admin", gen, "cert"), raw); err != nil {
		if notValidEntry(err) {
			return fail(stderr, fmt.Errorf("%s: %w", adminCertInvalid, err))
		}
		return fail(stderr, err)
	}
	// The signed assignment goes into the log before the working copy
	// addresses.json changes (2.3, translog doc.go "Who writes"). Under
	// addresses.lock (lock order addresses.lock, log/lock: Append takes
	// log/lock inside) the address must be free or already assigned to
	// this mailbox, in addresses.json and in the log, before anything is
	// logged (task 11b finding 2): otherwise the log would name this
	// mailbox from valid_from on while addresses.json, which AddAddress
	// never changes for an assigned address, keeps the other one.
	// TODO(ask): no reassignment of an address to another mailbox in
	// the PoC (strictest reading; proposal for SPEC-ISSUES in the report
	// of task 11b: how a reassignment is logged and applied).
	//
	// Reading (task 15, instead of a store function that writes
	// addresses.json under the same hold of addresses.lock): the lock is
	// released after Append, because AddAddress takes it itself. That
	// is safe because the log entry decides: from the Append on, every
	// concurrent "address add" for another mailbox finds it under
	// addresses.lock in checkAddressFree and refuses, and ingest accepts
	// mail only for an assignment the log holds (Log.CheckAddress); a
	// crash before AddAddress leaves the address unassigned in
	// addresses.json, and "address add" for the same mailbox repeats.
	// TestAddressAddParallel pins it.
	unlock, err := store.LockPath(st.Path("addresses.lock"))
	if err != nil {
		return failAddr(stderr, err, pos[1], addr)
	}
	last, logged, err := checkAddressFree(st, tl, addr, mbx)
	if err != nil {
		unlock()
		return failAddr(stderr, err, pos[1], addr)
	}
	// Signed assignment for the log (2.3); addresses.json is the working
	// copy. Its valid_from comes from the log under addresses.lock
	// (assignmentValidFrom, backlog item 41, D80 addendum 20j).
	a := &store.AddressAssignment{Address: addr, MailboxID: mbx, ValidFrom: assignmentValidFrom(addressNow().UnixMilli(), last, logged), AdminGen: gen}
	if err := a.Sign(admin); err != nil {
		unlock()
		return failAddr(stderr, err, pos[1], addr)
	}
	enc, err := a.Encode()
	if err != nil {
		unlock()
		return failAddr(stderr, err, pos[1], addr)
	}
	if addressHook != nil {
		addressHook()
	}
	_, err = tl.Append(translog.KindAddress, enc)
	unlock()
	if err != nil {
		return failAddr(stderr, err, pos[1], addr)
	}
	if _, err := st.AddAddress(addr, mbx); err != nil {
		if errors.Is(err, store.ErrExists) {
			err = fmt.Errorf("Postfach %s: Adresse inzwischen anders zugeordnet; der Logeintrag ist geschrieben, addresses.json unverändert", mbx)
		}
		return failAddr(stderr, err, pos[1], addr)
	}
	fmt.Fprintf(stdout, "%s -> %s\n", addr, mbx)
	return 0
}

// addressHook is the injection point of "address add" between the check
// under addresses.lock and the Append (task 11b finding 2); nil in
// production, set only by tests of this package.
var addressHook func()

// checkAddressFree reports a usageError unless addr is unassigned or
// assigned to mbx in addresses.json and in every valid entry of the log
// for it. The message names the mailbox only, never the address. It
// returns the largest valid_from of those entries (backlog item 41;
// Lookup returns them in log order, where it increases, admitAddress), and
// whether there is one.
func checkAddressFree(st *store.Store, tl translog.Log, addr string, mbx store.ID) (last int64, logged bool, err error) {
	assigned := usageError{fmt.Sprintf("Postfach %s: Adresse bereits zugeordnet", mbx)}
	cur, err := st.LoadAddresses()
	if err != nil {
		return 0, false, err
	}
	if old, ok := cur[addr]; ok && old != mbx {
		return 0, false, assigned
	}
	es, err := tl.Lookup(translog.KindAddress, []byte(addr))
	if err != nil {
		return 0, false, err
	}
	for _, e := range es {
		a, err := store.DecodeAddressAssignment(e.Content)
		if err != nil {
			return 0, false, fmt.Errorf("Logeintrag %d: %w", e.Index, err)
		}
		if a.MailboxID != mbx {
			return 0, false, assigned
		}
		if !logged || a.ValidFrom > last {
			last, logged = a.ValidFrom, true
		}
	}
	return last, logged, nil
}

// addressNow is the clock of "address add" for valid_from; time.Now in
// production, set only by tests of this package.
var addressNow = time.Now

// assignmentValidFrom returns the valid_from of a new assignment of an
// address at the time now (backlog item 41, D80 addendum 20j, RUNBOOK
// 4.2): now, or, when the largest valid_from of the valid assignments of
// the address in the log (last, if logged) is not before now, last plus
// 1 ms. So a clock that went back since the last assignment, or that runs
// behind the one of the computer that made it, no longer ends in
// ErrOrder ("valid_from does not increase", admitAddress), which needs
// valid_from to increase per address.
//
// Bound: only while last + 1 ms is at most translog.MaxClockSkew after
// now. Beyond it the result is now, and Append refuses with ErrOrder as
// before (exit status 1, nothing written): an assignment dated far into
// the future, such as one a thief of the admin key logged (Q9, F3 of the
// attack review of task 21a), is never carried on silently. Whatever
// this returns, Append decides (fail closed).
func assignmentValidFrom(now, last int64, logged bool) int64 {
	// last >= now, so the difference fits in a uint64 exactly; last+1
	// cannot overflow (last < math.MaxInt64).
	if !logged || last < now || last == math.MaxInt64 || uint64(last)-uint64(now) >= uint64(translog.MaxClockSkew.Milliseconds()) {
		return now
	}
	return last + 1
}

// failAddr is fail for "address add": the address, as given (raw) or
// normalized, never appears in the message (task 11b finding 2).
func failAddr(stderr io.Writer, err error, raw, addr string) int {
	msg := err.Error()
	for _, a := range []string{raw, addr} {
		if a != "" {
			msg = regexp.MustCompile("(?i)"+regexp.QuoteMeta(a)).ReplaceAllString(msg, "<Adresse>")
		}
	}
	fmt.Fprintln(stderr, "gomail-server:", msg)
	if errors.As(err, new(usageError)) {
		return 2
	}
	return 1
}

func logCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("log", flag.ContinueOnError)
	fs.SetOutput(stderr)
	data := fs.String("data", "", "Datenverzeichnis")
	pinFile := fs.String("pin", "", "Pin der Plattform (identity-<gen>.pin, nicht im Datenverzeichnis)")
	pos, err := parse(fs, args)
	if err != nil || len(pos) != 1 || pos[0] != "repair" || *data == "" || *pinFile == "" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	st, err := store.Open(*data)
	if err != nil {
		return fail(stderr, err)
	}
	pin, ids, rev, err := readPin(*pinFile, st.Root)
	if err != nil {
		return fail(stderr, err)
	}
	if pin.Dev {
		fmt.Fprintln(stderr, devPinWarning)
	}
	// No server may run meanwhile (9.1: the server lock).
	release, err := st.HoldRoleLock(store.RoleServer)
	if err != nil {
		return fail(stderr, fmt.Errorf("Server-Sperre: %w", err))
	}
	defer release()
	res, err := translog.RepairTreeResult(translog.Options{Store: st, Identities: ids, Revoked: rev, Origin: pin.Origin})
	// Heads of a generation the pin revokes (translog.ErrRevokedHead,
	// D93): moved aside, never deleted; each is named with its new place.
	for _, m := range res.RevokedHeads {
		fmt.Fprintf(stdout, "%s von einer widerrufenen Generation signiert (Pin-Feld 7), verschoben nach %s\n", m.From, m.To)
	}
	if err != nil {
		code := fail(stderr, err)
		// Orphaned entries (task 15d point 2): reported, never removed.
		var oe *translog.OrphanEntriesError
		if errors.As(err, &oe) {
			where := fmt.Sprintf("log/entries/%d.rec", oe.First)
			if oe.Last != oe.First {
				where += fmt.Sprintf(" bis log/entries/%d.rec", oe.Last)
			}
			fmt.Fprintf(stderr, "gomail-server: %d verwaiste Einträge jenseits von %d gemeldet, 0 verworfen; nichts geschrieben. "+
				"Nach Prüfung %s bewusst entfernen und log repair erneut ausführen\n", oe.Count, oe.Size, where)
		}
		return code
	}
	fmt.Fprintf(stdout, "log/tree.rec, Kacheln und keys/ aus den Einträgen und Köpfen neu gebaut; 0 verwaiste Einträge gemeldet, 0 verworfen; "+
		"%d Köpfe einer widerrufenen Generation nach %s verschoben\n", len(res.RevokedHeads), translog.RevokedHeadsDir)
	return 0
}
