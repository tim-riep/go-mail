# Auftrag 64: Leser ohne Sperre sieht gleichzeitiges Anhängen als Rollback (Behebung zu Befund 63)

## Grundlage

- Befund 63 (`docs/tasks/63-befund-parallel-address-add.md`, Notizen und Patches in `scratchpad/impl63/`): `translog` `view()` (`impl.go:671-683`) liest `tree.rec` und ruft `refuse(tree)` nur unter `l.mu`, nicht unter `log/lock`. Ein anderer Schreiber (andere Instanz, anderer Prozess) kann dazwischen committen und den Eintrag S+1 bzw. einen Kopf S+1 schreiben; `refuse` meldet dann fälschlich `ErrConsistency` „… beyond the committed size exists (tree.rec rolled back?)“.
- Betroffen: `checkRecord` (CheckUser, CheckEpoch, CheckPlatform, CheckRevokedSignature), `CheckGeneration`, `CheckAddress`, `Lookup`, `logKeys`/`Head`, `Invalid`, `LogKeys`. Folgen im Betrieb (fail closed, vorübergehend): `address add` bricht ab, `serve` antwortet 451 oder startet nicht (`ingest.New`), irreführender Rollback-Alarm.
- Schweregrad mittel.

## Entscheidungen des Orchestrators

1. **Behebung: Urteil nur unter `log/lock`, Sperre nur im Fehlerfall** (Variante „gewählt“ aus Befund 63, `scratchpad/impl63/63.patch`). Findet `view` ohne Sperre einen „beyond“-Befund, liest es `tree.rec` unter `log/lock` neu und urteilt mit `refuse` wie Append; lässt sich die Sperre nicht nehmen, bleibt der ursprüngliche Befund (fail closed). Die Wiederholung ohne Sperre ist verworfen, weil sie das Urteil auf die Schreibreihenfolge statt auf die Sperre stützt. Ein echter Rollback scheitert weiter.
2. **Test-Haken** `viewHook` in `impl.go` ist zulässig, nach dem Muster von `crashHook` (nil in Produktion, nur Tests setzen ihn).
3. **Meldung in `address add`** (`cmd/gomail-server/main.go`, CheckPlatform des admin-Zertifikats): nur `ErrNotInLog` und `ErrMismatch` (und was heute fachlich „nicht signiert / kein gültiger Eintrag“ bedeutet) unter `adminCertInvalid`; andere Logfehler (Konsistenz, E/A) unverfälscht weitergeben. Exit-Code bleibt ungleich 0; kein neuer Befehl, keine neue Option.

## Umfang

1. Behebung nach Entscheidung 1 in `internal/translog/impl.go` (`refuse` markiert die beiden Befunde zusätzlich, Meldung byte-gleich; `view` prüft im Fehlerfall unter `log/lock` nach). Sperrreihenfolge (`addresses.lock` → `log/lock`, Postfachsperre → `log/lock`, `l.mu` → `log/lock`) begründen und in `translog/doc.go` festhalten, wenn dort Sperren beschrieben sind.
2. Test `TestOperatorViewConcurrentAppend` (zwei Instanzen, Haken hängt zwei Einträge bzw. Eintrag plus Kopf an; CheckPlatform, Lookup, LogKeys), rot ohne Behebung, grün mit. Bestehende Rollback-Tests (`TestOperatorRefuseInView`, `TestOperatorShrunkTree`, `ForkedGrownTree` u. a.) bleiben grün; zusätzlich ein Test, dass ein echter Rollback auch über den neuen Weg (Nachprüfung unter Sperre) scheitert.
3. Meldung in `address add` nach Entscheidung 3, mit Test.
4. HANDOFF/AUDIT nicht ändern (Doku-Nachzug später); Kurzbeschreibung in den Notizen.

## Grenzen

- Basis: Kopf des Arbeitszweigs zum Start. P3b (Auftrag 60) ändert `view`/`refuse` nicht; der Commit muss sich auf den Stand nach P3b übertragen lassen.
- Keine Änderung an Formaten, Prüfregeln oder Fehlerwerten außer der Meldung aus Entscheidung 3.
- Kein Modellname.

## Ablauf und Umgebung

- Worktree `scratchpad/wt64`, Zweig `work64`; genau ein Commit mit `Task: docs/tasks/64-view-gleichzeitig.md`, ohne Co-Authored-By und Claude-Session. Patch nach `scratchpad/patches/64-<hash>.patch`, Notizen nach `scratchpad/impl64/notes.md` mit Zwischenständen.
- go: `GOTOOLCHAIN=go1.27.5 GOPROXY=off GOFLAGS= GOCACHE=scratchpad/impl64/gocache TMPDIR=scratchpad/impl64/tmp nice -n 19 go …`, höchstens `-p 2`, keine Lastprozesse, `GOMAIL_TEST_MIN_FREE` nicht setzen; client mit `-timeout 60m`.
- Pflichtläufe: gofmt, vet mit und ohne Tags; `translog/...`, `cmd/gomail-server`, `ingest`, `loghttp`, `ceremony`, `client` mit Tags `gomail_dev,gomail_test`; `translog` mit `-race` und `GOARCH=386`; `TestAddressAddParallelUnderLock` mit `GOARCH=386 -count=20`.
- Mutanten (in einer Kopie): Nachprüfung entfernt; Nachprüfung ohne Sperre; Fehlerfall der Sperre gibt nil; Markierung in `refuse` fehlt.

## Prüfung

Zwei Prüfer (translog):
- **Angreifer:** Kann die Nachprüfung einen echten Rollback oder eine Manipulation verdecken (Wettlauf zwischen Nachprüfung und `getCur`, Baum aus der Nachprüfung weitergegeben, Sperre fehlschlagend)? Selbstblockade, Sperrreihenfolge, Client-Logs unberührt.
- **Spezifikation und Tests:** roter Test vorher, Mutanten, Meldung in `address add`, alle Läufe.
