# Auftrag 44g: Doku-Nachzug zu den Aufträgen 43 (43A, 43B) und 44, Funde der Prüfung von 42g

Es gelten die festen Vorgaben aus `docs/tasks/00-vorgaben.md` wörtlich. Ausnahme wie bei 36g bis 42g: Nachträge an bestehende D-Einträge und in HANDOFF sind erlaubt; dazu `docs/SPEC-ISSUES.md` (nur Stand-Nachträge bei S89).

- **Basis:** 1779d37, eigener Worktree, nur Dokumentation, keine `go`-Befehle. Ein Commit mit `Task: docs/tasks/44g-docs.md`, ohne Co-Authored-By und Claude-Session. Notizen `scratchpad/impl44g/notes.md`; Patch nach `scratchpad/patches/44g-<hash>.patch`.
- **Code (zusammengeführt):** 43A 622f44f, 43B 239a38e (mit 43B2), 44A a52e271 (mit 44A2), 44B ecf7170 (mit 44B2). Code mit `git show <commit>:<pfad>`.
- **Quellen:** `docs/tasks/43-nach-m1-nacht5e.md`, `44-nach-m1-nacht5f.md`; 20-notes „42g“, „Auftrag 43, Paket 43A/43B“, „43B2“, „Auftrag 44, Paket 44A/44B“, „44A2“, „44B2“; ORCHESTRATION Abschnitt 16; Prüfnotizen `scratchpad/rev43a-1|2/`, `rev43b/`, `rev43b2/`, `rev44a-1|2/`, `rev44a2/`, `rev44b-1|2/`, `rev44b2/`, `rev42g/`.
- **Nicht dazu:** Auftrag 45 (läuft).

## Umfang

1. **Funde der Prüfung von 42g** (L1, L2, Hinweise; 20-notes „42g“).
2. **Nr. 121:** mit 43A und 43B erledigt (Kommentar 262 Seeds, alle 2047 Abstände, parallele Teiltests; Hinweise 30B (2)–(4) und 32A); Reste.
3. **Nr. 129:** Rest aus 42B2 mit 43B erledigt (Wiederholung „f blocks“); `makeSocket` (43B/43B2), `releaseStatErr` für alle Fälle; Reste.
4. **Nr. 113:** mit 44A/44A2 erledigt: neue Ursachen „Datei nicht lesbar“ (Systemfehler) und „Sperrdatei nicht verwendbar“, eigener Satz für `folders.gml` bei Fehler der Sperrdatei (wörtlich). Offen L2 (fcntl, in Auftrag 45). Hinweis der Prüfung: die Ursache ist kein Urteil über den Inhalt; Manipulation kann sich dahinter verbergen (vertretbar, mit Grund).
5. **Nr. 39:** mit 44B/44B2 erledigt (eigene Warnung und eigener Fehler für Epoche 1, wörtlich); offen der niedrige Rest (user.rec-Fall „kann nie eingetragen werden“) und die Abhilfe „Verzeichnis entfernen“ (S89 offen). **SPEC-ISSUES S89:** Stand nach Auftrag 44 nachtragen.
6. **RUNBOOK 4.5, 8.6, 8.10** (Liste in `scratchpad/rev44a-2/notes.md`, „Doc places“, und `rev44b-2/notes.md`): neue Texte wörtlich; ein Verfahren für „Epoche … ist nicht loggbar“ (Eigentümer mit `ls -l`, `gomailctl inspect` für `signer_id`/`signer_gen`, Dateien als Beleg aufheben, Entfernen erst nach Entscheidung zu S89; `sync` des Benutzers scheitert weiter).
7. **DECISIONS D91:** Nachtrag 44 A (und in Nachtrag 28 C die überholten Sätze markieren); Entscheidung aus Auftrag 14 (4) nur Hinweis auf Epoche 1, falls passend.
8. **AUDIT** R24, R27 (b), R35, 6.1 (setpriv-Lauf), 6.2 (neue Tests).
9. **Köpfe:** Nachtrag 44g in HANDOFF, AUDIT, Liste (42g zusammengeführt als 0289c79, ein Prüfer; Volllauf `fr-n42` 67/67 auf dem Code der Aufträge 39 bis 42; `fr-n44` läuft). Zählzeile fortschreiben.
