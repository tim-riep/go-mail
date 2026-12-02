# Auftrag 45g: Doku-Nachzug zu Auftrag 45 und Funde der Prüfung von 44g

Es gelten die festen Vorgaben aus `docs/tasks/00-vorgaben.md` wörtlich. Ausnahme wie bei 36g bis 44g: Nachträge an bestehende D-Einträge und in HANDOFF sind erlaubt.

- **Basis:** b171c4a, eigener Worktree, nur Dokumentation, keine `go`-Befehle. Ein Commit mit `Task: docs/tasks/45g-docs.md`, ohne Co-Authored-By und Claude-Session. Notizen `scratchpad/impl45g/notes.md`; Patch nach `scratchpad/patches/45g-<hash>.patch`.
- **Code:** 45A Endstand 2e46e19, 45B Endstand fc8b177 (mit 45B2), je auf 27cc64f; mit `git show <commit>:<pfad>` lesen. **Die Merge-Hashes und den Lauf `fr-n45` trägt der Orchestrator ein** (Platzhalter „die Commits und den Lauf trägt der Orchestrator ein“).
- **Quellen:** `docs/tasks/45-nach-m1-nacht5g.md`; 20-notes „44g“, „Auftrag 45, Paket 45A“, „Auftrag 45, Paket 45B“, „45B2“; ORCHESTRATION Abschnitt 16; Prüfnotizen `scratchpad/rev44g/`, `rev45a-1|2/`, `rev45b/`, `rev45b2/`.

## Umfang

1. **Funde der Prüfung von 44g, vorrangig L1:** RUNBOOK 8.10 Schritt 2: `gomailctl inspect` prüft keine Signatur; Textvorschlag der Prüfung wörtlich übernehmen (fehlt, lässt sich nicht lesen oder dekodieren, passt `user_id` nicht, fehlt `signer_gen` in `generations`; `inspect` zeigt die Gültigkeit nicht). L2 (`ls -ld` statt `ls -l` für einen Eintrag), H1–H4.
2. **45A:** Nr. 116 (Meldung mit Dateinamen, wörtlich; D48 Nachträge 29 A, 41 B, 43 C angleichen, neuer Nachtrag 45 A), Nr. 113 L2 (`store.ErrLockFailed`, Ursache „Sperre nicht möglich“, folders.gml-Satz wörtlich; RUNBOOK 8.6 neue Zeile mit Abhilfe: erst wiederholen, dann Einhängung prüfen, Abschnitt 9 – L1 der Prüfung 2; welche errnos; nur die Postfachsperre), Kommentare zu Epoche 1 (Nr. 39); D91 Nachtrag 45 A; HANDOFF Zeilen mit der alten Meldung; AUDIT R27 (b), 6.2. Liste der Stellen in `scratchpad/rev45a-2/notes.md`.
3. **45B:** Nr. 121 (Wächter für jede Seed), Nr. 116/130 (Kommentare 43C L1), Nr. 39 (Klammer festgehalten, Teiltest „epoch 2“). Reste der Prüfungen (L2 von 45A Prüfer 2: Quelltext-Pin; Hinweise).
4. **Köpfe:** Nachtrag 45g in HANDOFF, AUDIT, Liste (44g zusammengeführt als c7876f9, ein Prüfer; Auftrag 45 nur Texte, Kommentare und Tests). Zählzeile.
