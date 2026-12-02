# Auftrag 49g: letzter kleiner Doku-Nachzug der Nacht (Volllauf, Hinweise der Prüfung von 48g)

Es gelten die festen Vorgaben aus `docs/tasks/00-vorgaben.md` wörtlich. Ausnahme wie bei 48g: nur Dokumentation.

- **Basis:** der Commit, der diese Datei anlegt, eigener Worktree, nur Dokumentation, keine `go`-Befehle. Ein Commit mit `Task: docs/tasks/49g-docs.md`, ohne Co-Authored-By und Claude-Session. Patch nach `scratchpad/patches/49g-<hash>.patch`; Notizen `scratchpad/impl49g/notes.md`.
- **Quellen:** 20-notes „Auftrag 48g“, „Volllauf `fr-n46full`“, „47b“; `scratchpad/rev48g/notes.md` (Hinweise 2, 3), `scratchpad/rev47b/notes.md` (Hinweis 2); ORCHESTRATION Abschnitt 16.
- **Grenze:** nur Wortlaut und Stand. `docs/ENTSCHEIDUNGEN-OFFEN.md` nicht ändern. Was sich nicht belegen lässt, nicht ändern, sondern in den Notizen nennen.

## Umfang

1. **Volllauf:** in HANDOFF, AUDIT und Liste (`docs/tasks/backlog-nach-m1.md`) die Angabe „`fr-n46full` auf 7482ba3 läuft“ durch das Ergebnis ersetzen bzw. ergänzen: 67/67 grün, Code 7482ba3 (alle Aufträge 39–46), fertig 04:41 UTC am 02.12.; `fr-n44full` überholt. Nur dort, wo der Stand des Volllaufs genannt ist; frühere Köpfe als Geschichte stehen lassen und nur im neuen Kopf berichtigen, wenn sie in der zeitlichen Folge stehen.
2. **Hinweis 2 (48g):** im neuen Kopf nennen, dass 45g2 als 256dc30 zusammengeführt wurde (ein Prüfer; ORCHESTRATION 16) und 48g als 2b53547 (ein Prüfer).
3. **Hinweis 3 (48g):** RUNBOOK 8.10, Absatz nach Schritt 4: „Liegt dort wieder …“ mit klarem Ort (`users/<signer_id>/`), am Text prüfen.
4. **Hinweis 2 (47b):** im M1-Bericht der Verweis auf „HANDOFF Punkt 7“, der heute Punkt 8 ist: nicht den Bericht umschreiben (er ist ein Stand), sondern prüfen, ob eine Fußnote/Anmerkung „heute Punkt 8“ nach dem Muster früherer Berichtigungen dort üblich ist; wenn ja, so ergänzen, sonst nur in den Notizen nennen.
5. **Köpfe:** kurzer Nachtrag 49g in HANDOFF, AUDIT, Liste.
