# Auftrag 46: Quelltext lesende Tests (Nacht 01./02.12.2026)

Es gilt der Kopf von `docs/tasks/39-nach-m1-nacht5.md` (Vorgaben, Läufe, Ergebnis), mit Commit-Zeile `Task: docs/tasks/46-nach-m1-nacht5h.md (Paket 46A)`, Notizen `scratchpad/impl46a/notes.md`, Patch `scratchpad/patches/46a-<hash>.patch`. Basis: 7470d4d. Nur Testdateien. TMPDIR im eigenen Scratchpad-Ordner.

## Paket 46A

1. **`internal/ceremony`, `TestNofileOnlyThroughSetNofile`** (Hinweis aus der Prüfung von 41A, Prüfer 2): `filepath.Glob("*.go")` liest auch Dateien, die das go-Werkzeug ignoriert; ein hängender Editor-Link `.#publish.go` oder eine `_scratch.go` lassen den Test scheitern. Wie go/build: Namen mit `.` oder `_` vorn überspringen (sonst unverändert streng).
2. **`internal/store`, `TestReadAtMostPassesMaxInt` und `TestNoEmptyReadChildEnv`** (F3 der Nachprüfung 41B2): dasselbe für die dort geparsten Dateien.
3. **`TestReadAtMostPassesMaxInt`** (F2 der Nachprüfung 41B2): auch `//go:linkname`-Kommentare zählen, die `readAtMostCap` nennen (Mutant C der Nachprüfung muss scheitern).

Beleg: für 1 und 2 je ein Mutant bzw. eine Probe mit einer solchen Datei in einer Kopie (scheitert vorher, besteht nachher); für 3 Mutant C. Läufe: `internal/store` und `internal/ceremony` wie üblich. Zwei Prüfer.
