# Auftrag 45g2: kleiner Doku-Nachzug (Funde der Prüfung von 45g, Auftrag 46)

Es gelten die festen Vorgaben aus `docs/tasks/00-vorgaben.md` wörtlich. Ausnahme wie bei 45g; dazu `docs/SPEC-ISSUES.md` (nur S89, ein Wort).

- **Basis:** 7482ba3, eigener Worktree, nur Dokumentation, keine `go`-Befehle. Ein Commit mit `Task: docs/tasks/45g2-docs.md`, ohne Co-Authored-By und Claude-Session. Patch nach `scratchpad/patches/45g2-<hash>.patch`; Notizen `scratchpad/impl45g2/notes.md`.
- **Quellen:** 20-notes „45g“, „Auftrag 46, Paket 46A“; `scratchpad/rev45g/notes.md`, `rev46a-1/`, `rev46a-2/`; `docs/tasks/46-nach-m1-nacht5h.md`. Code 46A: `git show 48f3045:<pfad>`.

## Umfang

1. **L1 (45g):** RUNBOOK 8.10 Schritt 2 wörtlich nach dem Vorschlag der Prüfung von 44g mit `ls -ld`: „… dann `<datenverzeichnis>/users/<signer_id>/user.rec` mit `ls -ld` und `gomailctl inspect` ansehen: Fehlt sie, lässt sie sich nicht lesen oder dekodieren, passt `user_id` nicht oder fehlt in `generations` die Generation `signer_gen`? `inspect` prüft keine Signatur; dass sie gültig ist, zeigt es nicht (es dekodiert nur und prüft auch weder die Kette der Generationen noch das Log).“
2. **L2 (45g):** Nr. 121, Satz zum Wächter: „Dass der Teiltest eines Blocks nicht startete, nimmt der Wächter nur hin, wenn `-run` Teiltests nennt oder `-skip` gesetzt ist; sonst muss jeder Block starten.“
3. **Hinweise (45g):** 8.6 Epoche-1-Zeile (Vorschlag in `rev45g/notes.md`), S89 „nicht mehr die Abhilfe „share, revoke oder sync““, Spalte von Nr. 116, EINVAL in der Abhilfe der neuen 8.6-Zeile.
4. **Auftrag 46:** Nr. 116 (Pin erkennt `//go:linkname`; ignorierte Dateien übersprungen) und Nr. 123 (`TestNofileOnlyThroughSetNofile` überspringt wie go/build); AUDIT 6.2. 46A zusammengeführt als 48f3045 (Teillauf `fr-n46` grün).
5. **Köpfe:** kurzer Nachtrag 45g2 in HANDOFF, AUDIT, Liste (45g zusammengeführt als 560ea86, ein Prüfer; Volllauf `fr-n46full` auf 7482ba3 läuft).
