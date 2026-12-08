# Nacharbeit 53b: Wechsel auf Go 1.27.5, Folgen für Unicode und die Doku

Ausgangspunkt: e23a4dc (Worktree `wt53`, Zweig `work53`; Patch `docs/tasks/patches/53-e23a4dc.patch`). Prüfung: `scratchpad/rev53/notes.md` (nicht abnahmefähig: M1, M2 mittel; N1, N2 niedrig; H1–H4). Es gelten die festen Vorgaben aus `docs/tasks/00-vorgaben.md` wörtlich. Nur Doku; kein Code, keine Tests.

- **Basis:** neuer Commit auf e23a4dc mit `Task: docs/tasks/53b-toolchain-nacharbeit.md`, ohne Co-Authored-By und Claude-Session. Patch nach `scratchpad/patches/53b-<hash>.patch`; Notizen `scratchpad/impl53b/notes.md` (je Fund: wie umgesetzt oder warum nicht; die Notizen aus `impl53` dort berichtigen, wo sie „nichts übersetzt anders“ sagen).

## Entscheidung des Orchestrators (in DECISIONS als neuer Eintrag D-Nummer fortlaufend, „Entscheidung des Orchestrators, zur Prüfung durch den Auftraggeber“)

Unicode 17 wird mit dem Wechsel auf Go 1.27 hingenommen (Rev-53 M1, N1): `x/text` v0.43.0 wählt die Normalisierungstabellen per Build-Tag (`go1.27` → 17.0.0), `unicode` der Standardbibliothek ist 17.0.0. Folge: Datensätze und Logeinträge mit Zeichen, die erst in Unicode 16/17 zusammensetzbar wurden, die ein Build mit Go 1.26 geschrieben hat, lehnt ein Build mit Go 1.27 ab (fail closed); `CleanText`, `words` und `strings.ToLower` in `terms.Normalize` ändern sich für Zeichen neuer Schriften. Begründung: kein produktiver Bestand (Entscheidung des Auftraggebers 08.12.), Go 1.27 ist für `crypto/mldsa` nötig, eine eigene Tabellenversion hieße Fremdcode. Künftige Wechsel der Werkzeugkette prüfen die Unicode-Version ausdrücklich.

## Umfang

1. Rev-53 M1/N1: `docs/HANDOFF.md:329` (Unicode-Version und Abhängigkeit vom Build-Tag), DECISIONS D9 (Nachtrag mit Verweis auf den neuen Eintrag), neuer DECISIONS-Eintrag (oben), Commit-Text über die Notizen berichtigen (der Commit e23a4dc bleibt; der neue Commit nennt den Fund).
2. Rev-53 M2: `docs/AUDIT.md:294` und `docs/MEASUREMENTS.md:24` auf go1.27.5; `docs/MEASUREMENTS.md:46` bleibt (Messumgebung der damaligen Messung), mit kurzem Satz, dass die Werte unter 1.26.10 gemessen sind. DECISIONS D1 („go.mod nennt go 1.26.0“) mit Nachtrag. Ganze Doku nach weiteren Befehlen mit `go1.26` durchsuchen und jede Fundstelle nennen (anpassen, wo es ein Befehl ist; historische Angaben stehen lassen).
3. Rev-53 H1: Befehl „Lauf 2“ für `cmd/gomailctl` in HANDOFF und AUDIT 6.1 so berichtigen, dass er grün läuft (Ursache: `testenv` überspringt nur ohne `gomail_dev`, der Dev-Pin braucht `gomail_test`); vorher den berichtigten Befehl selbst ausführen.
4. Rev-53 N2 (Fehlertext von `encoding/json` unter JSONv2 enthält Map-Schlüssel, `store.go:298` reicht ihn weiter): nur in den Notizen beschreiben, welche Stellen betroffen sind (alle `json.Unmarshal` mit `%v` des Fehlers im Modul) und wohin die Texte gelangen (Protokoll, Antwort an Clients, Ausgabe von Befehlen); die Behebung ist ein eigener Auftrag.
5. Rev-53 H2, H3 nach eigenem Ermessen.

go-Befehle: `GOTOOLCHAIN=go1.27.5 GOPROXY=off GOFLAGS= GOCACHE=scratchpad/impl53b/gocache TMPDIR=scratchpad/impl53b/tmp nice -n 19 go …`.
