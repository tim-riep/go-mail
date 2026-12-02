# Auftrag 48g: kleiner Doku-Nachzug (Hinweise der Prüfungen von 45g2 und 47b)

Es gelten die festen Vorgaben aus `docs/tasks/00-vorgaben.md` wörtlich. Ausnahme wie bei 45g2: nur Dokumentation; dazu `docs/ENTSCHEIDUNGEN-OFFEN.md` (nur die unten genannten Stellen).

- **Basis:** der Commit, der diese Datei anlegt, eigener Worktree, nur Dokumentation, keine `go`-Befehle. Ein Commit mit `Task: docs/tasks/48g-docs.md`, ohne Co-Authored-By und Claude-Session. Patch nach `scratchpad/patches/48g-<hash>.patch`; Notizen `scratchpad/impl48g/notes.md`.
- **Quellen:** 20-notes „45g2“, „Auftrag 47“, „47b“; `scratchpad/rev45g2/notes.md` (H1–H4), `scratchpad/rev47b/notes.md` (N1, Hinweis 1); ORCHESTRATION Abschnitte 10–16.
- **Grenze:** nur Wortlaut. Keine Empfehlung, keine Entscheidung, keine Bewertung in der Vorlage ändern; Teil D (Antwortbogen) unverändert lassen. Was sich nicht am Text belegen lässt, nicht ändern, sondern in den Notizen nennen.

## Umfang

1. **N1 (47b):** Kopf der Fragetabelle in Teil B: „…; Q3 zusätzlich Haltepunkt 4 (Umfang), Q9 zusätzlich Haltepunkt 2 (Fund der Verifikation des Log-Entwurfs)“ (Fassung nach QUESTIONS prüfen).
2. **Hinweis 1 (47b):** Einleitung „Worum es geht“: Daten eindeutig machen. Entweder je „seit dem Bericht vom …“ (11.11., 18.11., 25.11.) oder die genauen Daten (27g teils seit 10.11., V2 seit 24.11., Nr. 128 seit 25.11.), jeweils mit Fundstelle in ORCHESTRATION. Eine Form für alle.
3. **H1 (45g2):** „wieder dort liegt“ in der 8.6-Zeile (RUNBOOK) und in den Köpfen: klarer Ort (Vorschlag „in `users/<signer_id>/`“; am Text prüfen).
4. **H2 (45g2):** Nr. 116 (Liste): der Satz „die Hinweise unten ohne den zu Dateien, die das go-Werkzeug übergeht“ so fassen, dass der Hinweis „brauchen das Paketverzeichnis als Arbeitsverzeichnis“ sichtbar offen bleibt.
5. **H3 (45g2):** HANDOFF Punkt 7: den erledigten Umweg über `//go:linkname` (Auftrag 46, Paket 46A) aus der Aufzählung des Offenen nehmen und als erledigt nennen.
6. **H4 (45g2):** AUDIT 6.2: Satz „nur es nennt readAtMostCap; … auch in keiner Direktive“ glätten, gleicher Inhalt.
7. **Köpfe:** kurzer Nachtrag 48g in HANDOFF, AUDIT, Liste (47 als 101899d zusammengeführt, ein Prüfer plus Nachprüfung; Volllauf `fr-n46full` auf 7482ba3 läuft). Keine Ergebnisse des Volllaufs vorwegnehmen.
