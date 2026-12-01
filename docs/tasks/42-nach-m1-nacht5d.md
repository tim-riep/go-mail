# Auftrag 42: Testreste aus Nr. 121, 125 und den Prüfungen von 40B (Nacht 01./02.12.2026)

Es gilt der Kopf von `docs/tasks/39-nach-m1-nacht5.md` (Vorgaben, Läufe, Ergebnis), mit Commit-Zeile `Task: docs/tasks/42-nach-m1-nacht5d.md (Paket 42X)`, Notizen in `scratchpad/impl42<x>/notes.md`, Patch `scratchpad/patches/42<x>-<hash>.patch`. Basis: aktueller Arbeitsbranch (Code gleich eedccc7). Nur Testcode; jede neue Prüfung mit Mutanten belegt; was eine Verhaltensänderung bräuchte, bleibt mit Grund offen.

## Paket 42A: Seed- und Anteilstests, Nr. 121

`internal/ceremony`, `cmd/gomail-ceremony`, `cmd/gomailctl` (nur Testdateien). **`internal/shamir` und `internal/keys` nicht ändern** (auch nicht ihre Tests; Phase 0).

Aus der Zeile Nr. 121 (`docs/tasks/backlog-nach-m1.md`) und den dort genannten Abschnitten in 20-notes (33C, 30B, 32A):

1. `TestShareFromWordsRejects` (offen seit 30B): was dort fehlt, ergänzen.
2. Hinweise (2) bis (4) der Prüfung von 30B und der Hinweis der Prüfung von 32A, soweit Testcode.
3. Hinweise aus 33C: der Kommentar von `seedTypoEveryWord` („about 270 seeds“ → die wirkliche Zahl); `TestSwapWords` für alle Stellen i, nicht nur {0, 3}, falls billig; ein fester Abstand in der Wortliste (442 von 2047 ungedeckt): Bewertung in den Notizen, Test nur, wenn billig.
4. Laufzeit von `TestSeedTypo` unter `-race` (14 s statt 2,4 s): wenn ohne Verlust an Strenge möglich, verkürzen (etwa parallele Teiltests); sonst Grund.

Läufe für die drei Pakete wie üblich. Zwei Prüfer (`internal/ceremony`).

## Paket 42B: `internal/e2e`, Nr. 125 Rest und Funde der Prüfungen von 40B

Nur Testdateien von `internal/e2e`.

1. **Nr. 125:** ein Fall für den Text eines Problems mit beiden Tags (`build constraint names gomail_test and gomail_dev`, Mutant T20 aus der ersten Prüfung von 33B); ein Fall für eine Datei `*.go` unter `.git` (heute geparst und als Problem gemeldet, fail closed: als Test festhalten, nicht ändern); `vendor`: Verhalten als Test festhalten, wie es heute ist.
2. **40B L1 (Prüfer 1):** `errors.Join(err, …)` in `asUser` darf `errUserSwitch` nicht weitergeben, wenn der Thread nicht endet (Laufzeitanomalie muss scheitern, nicht überspringen).
3. **40B L2 (Prüfer 1):** Frist für `<-done` und `<-tid` in `asUser`.
4. **40B L1 (Prüfer 2):** Kommentar „t.TempDir makes dir … with mode 0700“ berichtigen; Hinweis H1: den Pfad im `*fs.PathError` prüfen.
5. **40B H1 (Prüfer 1), optional:** euid aller Threads über `/proc/self/task/*/status` während `f` prüfen (genau einer 65534, danach keiner).

Läufe für `internal/e2e` wie üblich, dazu `-count=50` für den Test von 40B. Ein Prüfer (Testcode; wegen `asUser` mit Blick auf die Sicherheit des Thread-Griffs).

## Nacharbeit 42B2

Ausgangspunkt 1247159 (`docs/tasks/patches/42b-1247159.patch` auf f4f4085). Ergebnis: genau ein Commit auf f4f4085 mit 42B insgesamt. Quelle: `scratchpad/rev42b-1/notes.md`, `rev42b-2/notes.md`.

1. **Prüfer 1, L2:** Der Teiltest „f blocks“ von `TestReleaseSwitchesAsUser` verlangt mit `default: t.Error("f did not start")`, dass `f` binnen 1 s startet; unter starker Last scheitert er falsch. Auf `started` mit einer großzügigen Frist warten.
2. **Prüfer 1, L1:** Ist das Dumpable-Flag vor `asUser` schon 0 (nach einer Zeitüberschreitung eines früheren Laufs), scheitert der Test, statt 0 mit 0 zu vergleichen.
3. **Prüfer 2, niedrig:** die Prüfung von `*fs.PathError` (Op „stat“, Path `_x`) auch im Fall `EACCES` von `TestReleaseSwitchesLinkStat` (Nicht-root); Mutant S2 muss dort als 65534 scheitern; den Kommentar „the case of TestReleaseSwitchesLinkStat does the same“ angleichen.
4. Hinweise nach Wahl: Kommentar an `tid` (Pfad, auf dem nach der Rückkehr noch umgeschaltet wird); Umweg über den Haupt-Thread nach Zeitüberschreitung im Kommentar; WalkRest: Fälle ohne Links nicht überspringen, wenn `os.Symlink` scheitert.

Läufe wie in Paket 42B, dazu als 65534 (setpriv). Commit-Zeile zusätzlich `Task: docs/tasks/42-nach-m1-nacht5d.md (Nacharbeit 42B2)`.
