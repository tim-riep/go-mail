# Auftrag 44: Warnungstexte des Clients, Nr. 39 und Nr. 113 (Nacht 01./02.12.2026)

Es gilt der Kopf von `docs/tasks/39-nach-m1-nacht5.md` (Vorgaben, Läufe, Ergebnis), mit Commit-Zeile `Task: docs/tasks/44-nach-m1-nacht5f.md (Paket 44X)`, Notizen in `scratchpad/impl44<x>/notes.md`, Patch `scratchpad/patches/44<x>-<hash>.patch`. Basis: aktueller Arbeitsbranch (Code gleich 239a38e).

**Grenze (Haltepunkt):** Nur der **Text** von Warnungen und Fehlermeldungen und ihre Zuordnung zu Ursachen ändern sich. Was der Client annimmt oder ablehnt, wann er einen Marker löscht, welche Datei er liest oder schreibt, bleibt gleich; ebenso Formate, signierte Datensätze, Signaturdomänen und Befehle/Optionen. Ein Punkt, der doch eine solche Änderung bräuchte, bleibt offen mit Grund (das ist ein Haltepunkt für den Auftraggeber). `internal/client` nur mit `-run` testen. Meldungstexte, die RUNBOOK zitiert, im Bericht wörtlich nennen (für den Doku-Nachzug).

## Paket 44A: Nr. 113, Ursachen bei Lesefehlern des Systems

Aus Zeile Nr. 113 (`docs/tasks/backlog-nach-m1.md`):

1. Rechte- und E/A-Fehler und `ENXIO` (Socket, Gerät ohne Treiber) an `epoch.rec`, `folders.gml` oder Indexsegmenten sollen in der Warnung nicht „Prüfung fehlgeschlagen“ heißen, sondern eine Ursache „Datei nicht lesbar“ (oder eine eigene, passende) bekommen. Vorschlag der Zeile: ein Sentinel für Lesefehler des Systems in `internal/store`, den `warnCause` kennt. Prüfe, dass jeder Pfad, der heute ablehnt, weiter ablehnt (nur der Text ändert sich).
2. Kommentar am Fall in `warncause.go` (Socket) berichtigen.
3. `openExistingLock`: bei einer Sperrdatei, die keine reguläre Datei ist, nennt die Warnung `folders.gml … Datei nicht lesbar` die falsche Datei; die Meldung soll die Sperrdatei nennen.
4. Tests für jeden neuen Zweig (Mutanten: Zuordnung vertauscht, Sentinel fehlt).

Zwei Prüfer.

## Paket 44B: Nr. 39, nicht loggbare Epoche 1

1. Die Warnung in `internal/client/mailbox.go` (um Zeile 1163) und `errUnloggableHead` nennen „share, revoke oder sync“ als Abhilfe; für Epoche 1 gibt es keine Vorgängerin, die Abhilfe trifft nicht zu. Für Epoche 1 einen zutreffenden Text (was der Betreiber tun kann, etwa: das Postfach ist so nicht reparierbar; Ursache ist ein Schreibzugriff ins Datenverzeichnis), ohne das Verhalten zu ändern.
2. Ein Test für den Fall Epoche 1 (heute keiner).

Zwei Prüfer.

## Nacharbeit 44B2

Ausgangspunkt 8e14e73 (`docs/tasks/patches/44b-8e14e73.patch` auf 1d01c60). Ergebnis: genau ein Commit auf 1d01c60 mit 44B insgesamt. Quelle: `scratchpad/rev44b-2/notes.md` (und `rev44b-1/notes.md`). Weiter nur Text.

1. **Ursache nicht als sicher hinstellen** (Prüfer 2, niedrig): „Ursache ist ein Schreibzugriff ins Datenverzeichnis“ trifft in zwei Randfällen nicht zu (verlorener Logeintrag mit späterem Widerruf; fehlende oder kaputte `users/<signer>/user.rec`). Text etwa „in aller Regel ein Schreibzugriff …; seltener ein verlorener Logeintrag oder eine fehlende user.rec des Signierers“, knapp.
2. **Stil:** nach Doppelpunkt klein weiter wie in den anderen Warnungen; wenn passend, das Muster „Abhilfe (Betreiber): …“ wie in `warnContradicts`.
3. **Fehlertext:** „which the operator checks: translog: …“ missverständlich, doppeltes „epoch 1“, Komma-Verbindung; knapp und eindeutig fassen.
4. **Test:** die negative Prüfung `strings.Contains(err.Error(), "epoch 1")` in `TestLogUnloggableHeadTextsAfterOne` genauer (passt sonst auf n = 10 bis 19).

Läufe und Mutanten wie in Paket 44B. Commit-Zeile zusätzlich `Task: docs/tasks/44-nach-m1-nacht5f.md (Nacharbeit 44B2)`. Bericht mit den neuen Texten wörtlich.

## Nacharbeit 44A2

Ausgangspunkt 64f6d8d (`docs/tasks/patches/44a-64f6d8d.patch` auf 1d01c60). Ergebnis: genau ein Commit auf 1d01c60 mit 44A insgesamt. Quelle: `scratchpad/rev44a-1/notes.md`, `rev44a-2/notes.md`. Weiter nur Text.

1. **L1 (Prüfer 2):** Scheitert das neue Signieren von `folders.gml` an der Sperrdatei (`store.ErrLockFile`), lautet die Warnung heute `WARNUNG: folders.gml von <id> ist ungültig: Sperrdatei nicht verwendbar.`, obwohl `folders.gml` gültig und geprüft ist. Entscheidung des Orchestrators: ein eigener Satz für diesen Fall in `inbox()` (etwa `WARNUNG: folders.gml von <id> wurde nicht neu signiert: die Sperrdatei mailboxes/<id>/lock ist nicht verwendbar.`), ohne Änderung des Verhaltens. Test dafür; Mutant (alter Satz) scheitert.
2. **H1 (beide Prüfer):** Kommentar am Fall `ErrLockFile` in `warncause.go` („or of the log“) berichtigen: Fehler von `log/lock` kommen über `ErrConsistency` mit `%v` und erreichen den Fall nie.
3. **MR4 (Prüfer 1):** im Kommentar von `lockFileErr` festhalten, dass fcntl-Fehler (außer `ErrLocked`) nicht als `ErrLockFile` markiert werden.

Läufe und Mutanten wie in Paket 44A. Commit-Zeile zusätzlich `Task: docs/tasks/44-nach-m1-nacht5f.md (Nacharbeit 44A2)`. Bericht mit den Texten wörtlich.
