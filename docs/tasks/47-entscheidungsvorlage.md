# Auftrag 47: Entscheidungsvorlage für den Auftraggeber (nur Dokumentation)

Es gelten die festen Vorgaben aus `docs/tasks/00-vorgaben.md`. Nur eine neue Datei `docs/ENTSCHEIDUNGEN-OFFEN.md`; keine andere Datei ändern; keine `go`-Befehle. Ein Commit mit `Task: docs/tasks/47-entscheidungsvorlage.md`, ohne Co-Authored-By und Claude-Session. Patch nach `scratchpad/patches/47-<hash>.patch`; Notizen `scratchpad/impl47/notes.md`.

## Ziel

Eine kurze, vollständige Vorlage aller offenen Entscheidungen des Auftraggebers (Haltepunkte), damit er sie in einem Durchgang treffen kann. Je Entscheidung:

- **Frage** in einem Satz;
- **Hintergrund** knapp (was heute gilt, warum es eine Entscheidung ist, Verweis auf die Fundstelle: Nr. der Liste, D-Eintrag, S-Nummer, 20-notes, ORCHESTRATION);
- **Wege** (a), (b), … mit Folgen (Verhalten, Aufwand, Risiko), wie in den Quellen beschrieben;
- **Empfehlung**, nur wenn eine Prüfung oder der Orchestrator sie in den Quellen ausgesprochen hat (mit Quelle); sonst „keine Empfehlung in den Quellen“;
- **Was danach passiert** (welcher Auftrag, welche Prüfung).

## Umfang (mindestens)

1. Nr. 128, `store.WriteAccept` ohne Postfachsperre (Wege: unter die Postfachsperre legen oder nur den Typ prüfen).
2. V2 aus der Messung 33D (Argon2 in Testbuilds zwischenspeichern; berührt `internal/keys`, Phase 0).
3. 29B H1 (Löschregel des Markers; Wege a–c; 29B muss danach neu umgesetzt werden).
4. Die offenen Entscheidungen aus 27g: Nr. 7, 40, 88, 92, 98 (`TODO(ask)`), 99, 100 — je aus der Liste.
5. S89 (Abhilfe bei nicht loggbarer Epoche 1: Verzeichnis nach Prüfung des Logs entfernen?).
6. Weitere Haltepunkte, die die Liste nach M1, HANDOFF Punkt 9 oder SPEC-ISSUES als „Entscheidung des Auftraggebers“ führen (vollständig suchen).

Quellen: `docs/tasks/backlog-nach-m1.md`, `docs/HANDOFF.md` (Punkt 9, „Bekannte Grenzen“), `docs/DECISIONS.md`, `docs/SPEC-ISSUES.md`, `docs/ORCHESTRATION.md` (Abschnitte 13, 15, 16), `docs/tasks/20-notes.md`. Nichts erfinden; jede Aussage mit Fundstelle. Deutsch, knapp, im Stil der übrigen Dokumente.

## Nacharbeit 47b

Ausgangspunkt ba01716 (`docs/tasks/patches/47-ba01716.patch` auf ba25ee1). Ergebnis: genau ein Commit auf ba25ee1 mit 47 insgesamt. Quelle: `scratchpad/rev47/notes.md` (Textvorschläge). Umzusetzen: L1–L8 (Laufzeit in A2 als frühere Messung, Startdaten der Haltepunkte, Reihenfolge, Quelle HANDOFF Punkt 2 bei A12, Satz in Teil B, Kennzeichnung „Haltepunkt 1“, eindeutige Antwortzeilen 5 und 12, Antwortzeilen 13–15 „zur Kenntnis/Erlaubnis, hält nichts an“) und die Hinweise H1–H6. Für H6 die Entscheidungen des Orchestrators aus ORCHESTRATION Abschnitt 10 und 16 in Teil C nennen. Commit-Zeile zusätzlich `Task: docs/tasks/47-entscheidungsvorlage.md (Nacharbeit 47b)`.
