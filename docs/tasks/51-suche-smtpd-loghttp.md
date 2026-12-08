# Auftrag 51: Suche nach Verbesserungen in `internal/smtpd` und `internal/loghttp` (nur Befund)

Anweisung des Auftraggebers (08.12.2026): „Suche weiter verbesserungen“. Diese beiden Pakete berührt die Post-Quanten-Umstellung (Auftrag 50) kaum; sie stehen am Netz.

Es gelten die festen Vorgaben aus `docs/tasks/00-vorgaben.md` wörtlich, mit dieser Ausnahme: Ergebnis ist nur ein Befundbericht `scratchpad/impl51/befund.md`, kein Commit, keine Änderung im Repository.

- **Basis:** 62643eb (lesend im Haupt-Checkout oder eigener Worktree). Tests nur mit `-run` gezielt, `GOTOOLCHAIN=go1.26.10`, `GOCACHE`/`TMPDIR` im eigenen Scratchpad-Ordner, `GOFLAGS=` leer, `nice -n 19`. Mutanten nur in Kopien unter dem eigenen Scratchpad-Ordner.
- **Vorher lesen:** `docs/AUDIT.md` (alles zu SMTP, R-Punkte), `docs/tasks/backlog-nach-m1.md` (Nr. 8, 23 und weitere zu SMTP/HTTP), `docs/PLAN.md` 5.x, damit nichts Bekanntes als neu gemeldet wird.

## Gesucht

Fehler in Korrektheit und Robustheit, die ein Angreifer am Netz oder ein Fehlerfall auslösen kann: Grenzen (Zeilenlänge, Größe, Zahl der Empfänger, Zeit), Zustandsfehler im SMTP-Dialog, Teil-Schreiben, Ressourcenlecks (Goroutinen, Dateien, Verbindungen), falsche Antwortcodes, Fehlerpfade, die still durchgehen (fail open), Wettläufe. Für jeden Fund: Stelle (`pfad:zeile`), konkreter Ablauf (Eingabe → falsches Verhalten), Schwere (hoch/mittel/niedrig), ob schon bekannt (mit Fundstelle), Vorschlag für Behebung und Test. Funde möglichst mit einem gezielten Test oder Mutanten in einer Kopie belegen. Keine Funde erfinden; „kein Fund“ ist ein gültiges Ergebnis.
