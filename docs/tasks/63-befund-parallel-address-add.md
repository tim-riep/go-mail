# Auftrag 63: Befund, `address add` parallel sieht unvollständiges Log

## Anlass

Volllauf `fr-m59` (Stand 51b717b), Schritt `386-cmd_gomail-server` (GOARCH=386, Tags `gomail_dev,gomail_test`), unter hoher Last (zwei Volllauf-Prozesse liefen versehentlich gleichzeitig):

```
validfrom41_test.go:221: run 4: exit status 1: "WARNUNG: Entwicklungs-Pin …
gomail-server: admin-<gen>.cert ist nicht von der Plattformidentität seiner identity_gen signiert oder kein gültiger Eintrag des Logs: translog: log is inconsistent: an entry beyond the committed size exists (tree.rec rolled back?)"
```

Test `TestAddressAddParallelUnderLock`: acht parallele `address add` im selben Prozess. Einzeln (`-count=30`, 386) nicht nachgestellt.

## Ziel

Ein Befund, kein Code im Hauptzweig:
1. Ursache: Welcher Lesepfad von `address add` (oder ein anderer Befehl, auch `serve`) liest das Log, während ein anderer Schreiber gerade anhängt, und hält dabei welche Sperre nicht? Ist „Eintrag jenseits der festgeschriebenen Größe“ für einen gleichzeitigen Leser ein erwarteter Zwischenzustand (dann ist das Urteil „inkonsistent“ falsch) oder nur nach einem Absturz möglich?
2. Reichweite: Kann das im Betrieb auftreten (z. B. `serve` liest, während `address add` oder Ingest anhängt)? Folge: Abbruch, falsche Ablehnung, fail open?
3. Nachstellung: deterministisch per Test (Haken, Barrieren, `GOMAXPROCS=1`, `-count`, `-cpu`), ohne Lastprozesse. Ein Test, der auf dem heutigen Stand rot ist.
4. Vorschlag für die Behebung (Stelle, Art: Sperre, Lesen nur bis `tree.rec`, Wiederholung), mit Abwägung gegen fail closed. Prüfen, ob P3b (Commit 5a9fe87 auf work60) daran etwas ändert.

## Grenzen

- Worktree `scratchpad/wt63` (detached auf 51b717b), keine Commits nötig; Test und Vorschlag als Patch in `scratchpad/impl63/`.
- go wie üblich: `GOTOOLCHAIN=go1.27.5 GOPROXY=off GOFLAGS= GOCACHE=scratchpad/impl63/gocache TMPDIR=scratchpad/impl63/tmp nice -n 19 go …`, höchstens `-p 2`, keine Lastprozesse, `GOMAIL_TEST_MIN_FREE` nicht setzen.
- Bei Fragen zum gewollten Verhalten `TODO(ask)` in die Notizen.
