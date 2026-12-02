package client

import (
	"errors"

	"github.com/tim-riep/go-mail/internal/envelope"
	"github.com/tim-riep/go-mail/internal/keys"
	"github.com/tim-riep/go-mail/internal/store"
	"github.com/tim-riep/go-mail/internal/translog"
)

// causeUnreadable is the fixed cause for a file that cannot be read: not
// a regular file (store.ErrNotRegular) or an error of the system on its
// open, fstat or read (store.ErrUnreadable, from store.ReadFileLimited),
// in warnCause; for a mail file of an entry marked unprocessed also any
// other *fs.PathError (unreadableCause).
const causeUnreadable = "Datei nicht lesbar"

// causeLockFile is the fixed cause for a lock file that cannot be used
// (store.ErrLockFile): no regular file, or an error of the system on its
// create, chmod, open or fstat. It names the lock file, so that a warning
// about the file to be read or written under the lock does not point at
// that file (backlog 113, task 44 A). folders.gml that cannot be signed
// again for this reason has a warning of its own, which names the lock
// file mailboxes/<id>/lock (inbox, task 44 A2).
const causeLockFile = "Sperrdatei nicht verwendbar"

// causeLockFailed is the fixed cause for a lock that cannot be taken on a
// lock file that could be opened (store.ErrLockFailed): an error of fcntl
// such as ENOLCK, where the file system of the data directory has no
// lock service (backlog 113, task 45 A, L2 of the review of 44 A; before,
// that was "Prüfung fehlgeschlagen"). folders.gml that cannot be signed
// again for this reason has a warning of its own (foldersWarning).
const causeLockFailed = "Sperre nicht möglich"

// warnCause returns a fixed description of err for a warning. A warning
// names IDs, numbers and this cause only, never the text of an error: it
// may name files of the data directory or carry text of other parties
// (task 06g). The error itself is still returned to the caller.
func warnCause(err error) string {
	switch {
	case err == nil:
		return "ohne Angabe"
	case errors.Is(err, errResign):
		return "die neue Datei, die Postfachsperre oder der lokale Zustand konnte nicht geschrieben werden"
	case errors.Is(err, errChanged):
		return "die Datei wurde zwischen Lesen und Sperren ersetzt oder entfernt"
	case errors.Is(err, errOwnGen):
		return "die aktuelle Generation dieses Benutzers ist durch user.rec und das Transparenzlog nicht bestätigt"
	case errors.Is(err, errVersionLimit):
		return "die Versionsnummer der Metadaten ist erschöpft"
	case errors.Is(err, errSegmentLimit):
		return "mehr Indexsegmente in der Epoche, als ein Lauf liest"
	case errors.Is(err, errNotChecked):
		return "von einer widerrufenen Generation signiert und vorher nicht geprüft"
	case errors.Is(err, ErrPlatformRevoked), errors.Is(err, translog.ErrRevoked):
		return "Generation widerrufen"
	case errors.Is(err, ErrRevoked):
		return "von einer widerrufenen Generation signiert und nicht gegengezeichnet"
	case errors.Is(err, ErrDiscardedEpoch):
		return "die Epoche ist verworfen"
	case errors.Is(err, ErrStaleEpoch):
		return "für eine Epoche nach dem Beginn einer neueren verschlüsselt"
	case errors.Is(err, ErrEpoch):
		return "die Epoche liegt außerhalb der geprüften Kette"
	case errors.Is(err, ErrReplay):
		return "ältere Version als bereits gesehen"
	case errors.Is(err, ErrMailHash):
		return "die Mail passt nicht zu ihren Metadaten"
	case errors.Is(err, errHeader):
		return "Kopf der Mail nicht auswertbar"
	case errors.Is(err, ErrMismatch):
		return "die Datei passt nicht zu ihrem Ort oder ihren Metadaten"
	case errors.Is(err, ErrPlatform):
		return "Plattformzertifikat oder Annahmeschlüssel nicht gültig"
	case errors.Is(err, ErrSigner), errors.Is(err, envelope.ErrSigner), errors.Is(err, envelope.ErrSignature),
		errors.Is(err, envelope.ErrUnsigned), errors.Is(err, keys.ErrSignature):
		return "Signatur ungültig oder Unterzeichner nicht zugelassen"
	case errors.Is(err, ErrWrap):
		return "Epochenschlüssel nicht verfügbar"
	case errors.Is(err, envelope.ErrNoRecipient), errors.Is(err, envelope.ErrUnwrap), errors.Is(err, envelope.ErrDecrypt):
		return "Entschlüsselung fehlgeschlagen"
	case errors.Is(err, envelope.ErrSuite):
		return "Algorithmensatz passt nicht"
	case errors.Is(err, ErrAddressSuperseded):
		return "Zuordnung einer abgelösten Admin-Generation"
	case errors.Is(err, ErrAddress):
		return "Adresse nicht zugeordnet"
	case errors.Is(err, ErrSuperseded):
		return "user.rec ist veraltet"
	case errors.Is(err, ErrLog), errors.Is(err, translog.ErrStale), errors.Is(err, translog.ErrConsistency):
		return "das Transparenzlog bestätigt den Zustand nicht"
	case errors.Is(err, translog.ErrNotInLog), errors.Is(err, translog.ErrMismatch), errors.Is(err, translog.ErrOrder),
		errors.Is(err, translog.ErrSuperseded), errors.Is(err, translog.ErrPrerequisite):
		return "nicht im Transparenzlog oder im Widerspruch dazu"
	case errors.Is(err, store.ErrChain):
		return "die Epochenkette prüft nicht"
	case errors.Is(err, store.ErrNotFound), errors.Is(err, ErrNotFound):
		return "Datei fehlt"
	case errors.Is(err, store.ErrRecord), errors.Is(err, store.ErrTooLarge), errors.Is(err, envelope.ErrTooLarge),
		errors.Is(err, envelope.ErrMagic), errors.Is(err, envelope.ErrVersion), errors.Is(err, envelope.ErrTruncated),
		errors.Is(err, envelope.ErrHeader), errors.Is(err, envelope.ErrHeaderVersion), errors.Is(err, envelope.ErrHeaderSize),
		errors.Is(err, envelope.ErrRecipients), errors.Is(err, envelope.ErrRecipientsSize), errors.Is(err, envelope.ErrBlockSize),
		errors.Is(err, envelope.ErrEmptyBlock), errors.Is(err, envelope.ErrElementType), errors.Is(err, envelope.ErrElement),
		errors.Is(err, envelope.ErrTrailer), errors.Is(err, envelope.ErrTrailerSize):
		return "Format ungültig"
	case errors.Is(err, store.ErrLockFile):
		// A lock file that cannot be used (store: openExistingLock and
		// openLockFile): a FIFO or a device with a driver in its place
		// (then store.ErrNotRegular as well, so this case comes before
		// that one), a directory or a socket (EISDIR, ENXIO on the
		// open), permissions; the lock of a mailbox
		// (mailboxes/<id>/lock), for example while a file is signed
		// again. An error of the lock of the log (log/lock) never comes
		// here: translog wraps it with %v under translog.ErrConsistency
		// ("log lock: ..."), so the mark is lost, and the case of ErrLog
		// and translog.ErrConsistency above names it.
		// Before task 44 that was "Datei nicht lesbar" for a lock file
		// that is no regular file, which pointed at the file to be read
		// under the lock, and "Prüfung fehlgeschlagen" for any other.
		return causeLockFile
	case errors.Is(err, store.ErrLockFailed):
		// An error of fcntl on a lock file that could be opened (store:
		// lockPath), such as ENOLCK; never together with
		// store.ErrLockFile, which ends lockPath before fcntl. As for
		// that case only the lock of a mailbox comes here; an error of
		// log/lock loses the mark in translog (%v). Before task 45 that
		// was "Prüfung fehlgeschlagen".
		return causeLockFailed
	case errors.Is(err, store.ErrNotRegular), errors.Is(err, store.ErrUnreadable):
		// store.ErrNotRegular: a directory, a FIFO or a device with a
		// driver in place of a file that is read, opened and found so
		// by fstat (store.OpenRegular, store.OpenRegularIn).
		// store.ErrUnreadable: an error of the system on the open,
		// fstat or read of a file read by store.ReadFileLimited
		// (epoch.rec, folders.gml, index segments, ...): permissions,
		// an I/O error, ENXIO for a socket or a device without a
		// driver in its place, ELOOP (task 44, Nr. 113; before, that
		// was "Prüfung fehlgeschlagen"). These two cases, after every
		// other cause, only name what was "Prüfung fehlgeschlagen"
		// before (task 28, Nr. 104), and a cause of the step, such as
		// errResign, wins (TestWarnCause, TestWarnCauseSystem).
		return causeUnreadable
	default:
		return "Prüfung fehlgeschlagen"
	}
}
