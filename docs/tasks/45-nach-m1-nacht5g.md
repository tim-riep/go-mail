# Auftrag 45: Meldungstexte, Kommentare und Testreste (Nacht 01./02.12.2026)

Es gilt der Kopf von `docs/tasks/39-nach-m1-nacht5.md` (Vorgaben, Läufe, Ergebnis) und die „Grenze (Haltepunkt)“ aus `docs/tasks/44-nach-m1-nacht5f.md` (nur Text und Einordnung von Meldungen; nichts an Annahme, Ablehnung, Lesen, Schreiben, Markerlöschung, Formaten, Befehlen). Commit-Zeile `Task: docs/tasks/45-nach-m1-nacht5g.md (Paket 45X)`, Notizen `scratchpad/impl45<x>/notes.md`, Patch `scratchpad/patches/45<x>-<hash>.patch`. Basis: aktueller Arbeitsbranch nach dem Merge von Auftrag 44 (der Orchestrator nennt den Commit beim Start). TMPDIR immer im eigenen Scratchpad-Ordner.

## Paket 45A: Texte und Kommentare in `store`, `client`, `translog`

1. **Nr. 116, Meldung ohne Pfad:** `ErrTooLarge` mit „the buffer is full at N bytes before the limit“ in `store.ReadFileLimited` trägt keinen Pfad. Den Pfad in die Meldung aufnehmen (wie bei den anderen Meldungen von `ReadFileLimited`), ohne `errors.Is`-Ergebnisse zu ändern; prüfen, ob ein Aufrufer den Text vergleicht oder weiterreicht (RUNBOOK zitiert ihn?).
2. **Nr. 113 L2 (Prüfung 44A):** fcntl-Fehler auf der Postfachsperre (etwa `ENOLCK`) heißen in Warnungen weiter „Prüfung fehlgeschlagen“. Prüfen, ob eine passende Ursache (etwa „Sperre nicht möglich“) ohne Verhaltensänderung möglich ist; sonst Grund in den Notizen.
3. **Kommentare zu Epoche 1** (Prüfung 44B): `internal/translog/doc.go` (Schritt 3 von „Unlogged epoch.rec“, etwa Zeilen 413–416, und 1241–1243) und der Kommentar an `chain.unloggableHead` in `internal/client/mailbox.go` (etwa 906–909) ohne Ausnahme für Epoche 1: Ausnahme nennen.

Zwei Prüfer.

## Paket 45B: Testreste

Nur Testdateien.

1. **43A H1:** in `internal/client/typo30a_test.go` ein Wächter, dass die parallelen Teiltests jede gesammelte Seed geprüft haben (etwa atomarer Zähler gegen `len(checks)` in einem `t.Cleanup` des Elterntests); Mutant „geteiltes part“ muss scheitern. `internal/client` nur mit `-run '^TestSeedTypo$'`.
2. **43C L1:** zwei Kommentare in `internal/store/fs28d_test.go` (an `leaveOutStartCheck43c` und `TestNoEmptyReadChildEnv`) sagen, eine andere Schreibweise koste nur Zeit; heute scheitert jeder Fall im Kind. Berichtigen.
3. **44B Hinweis:** in `TestLogUnloggableEpochOneTexts` die Klammer „(ein regulär angelegtes Postfach …)“ festhalten (Mutant m2 der Nachprüfung übersteht heute); negative Prüfung in `TestLogUnloggableHeadTextsAfterOne` so, dass sie auch bei n = 2 nicht falsch anschlägt.

Ein Prüfer (`internal/client` und `internal/store` nur Tests).
