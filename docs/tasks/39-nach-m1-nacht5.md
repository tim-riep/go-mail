# Auftrag 39: Reste aus Nr. 127, 129 und 130 (Nacht 01./02.12.2026)

Es gelten die festen Vorgaben aus `docs/tasks/00-vorgaben.md` wörtlich, dazu die allgemeinen Regeln aus `docs/tasks/24-nach-m1-nacht1.md` (Abschnitt vor „Paket A“) und der Kopf von `docs/tasks/29-nach-m1-nacht3.md` (Haltepunkte, Sicherheit der Umgebung, Last). Neu bzw. abweichend gilt:

- **Basis:** aktueller Arbeitsbranch (Code gleich 2671814).
- **Commit-Zeile:** `Task: docs/tasks/39-nach-m1-nacht5.md (Paket 39X)`.
- **Notizen:** `/tmp/claude-0/-home-user-go-mail/531d5185-783f-5990-a7a5-eb0759016cf4/scratchpad/impl39<x>/notes.md`.
- **Läufe:** nur die berührten Pakete; `go` immer mit `nice -n 19`, `GOTOOLCHAIN=go1.26.10`, eigener `GOCACHE` im eigenen Scratchpad-Ordner, `GOFLAGS` leer; nie `internal/client`, nie das ganze Modul; Testläufe ohne `-count=1` (Testcache an) und zusätzlich mit `-count=1`. Den Volllauf macht der Orchestrator.
- **Ergebnis:** genau ein Commit auf der Basis, nicht pushen; Patch mit `git format-patch -1` nach `scratchpad/patches/39<x>-<hash>.patch`; Bericht mit Läufen, Mutanten (nur in Kopien) und Offenem.

## Paket 39A: Testgerüst von `TestWriteTempInErrorSwapped`, Rest von Nr. 130

Nur `internal/store/fsroot36a_linux_test.go`. Aus der Liste, Nr. 130, Teil „Offen“ (und 20-notes „Auftrag 37, Paket 37A“):

1. **SKIP nur mit Beleg:** Ein SKIP des Kinds zählt nur, wenn die Marke mit dem Token im Ausgabetext steht und der Fall einer ist, der überspringen darf (heute nur `create/device` ohne `CAP_MKNOD`); sonst scheitert der Fall. Mutant „Kind überspringt ohne Rumpf“ muss scheitern.
2. **`atexit_sleep_ms`:** Unter race bekommt das Kind `GORACE` mit `atexit_sleep_ms=0` zusätzlich zu einem vorhandenen `GORACE` des Elternprozesses (dessen Werte bleiben). Zeitgewinn messen.
3. **`WaitDelay`:** Die Rechnung so, dass Kontext plus `WaitDelay` sicher vor der Frist des Elternprozesses endet.
4. **Flags:** `-test.short` und `-test.cpu` (soweit sinnvoll) an das Kind weitergeben, oder Grund.
5. **SKIP-Grund mehrzeilig** und die Hinweise zu Fortsetzungszeilen eines mehrzeiligen `t.Log` (Muster am Zeilenanfang); `TestFsizeChildVerdict` um diese Fälle ergänzen.
6. **Ausgabe unter `-json`:** Die Ausgabe des Kinds bei einem Fehler so einrücken oder kennzeichnen, dass `test2json` ihre `--- PASS/FAIL`-Zeilen nicht als Ergebnisse liest; Beleg mit `go test -json`.

Zwei Prüfer.

## Paket 39B: `TestReleaseSwitches`, Nr. 129 H2 und Reste aus 38A

Nur `internal/e2e/release28b_test.go`.

1. **H2:** ein deterministischer Test für FIXB (ein echtes Verzeichnis `_*`, `.*` oder `testdata`, das zwischen dem Besuch und dem Lesen verschwindet, wird übersprungen, nicht als gewöhnliches Verzeichnis gelesen): ein Testhaken im Testcode zwischen dem Besuch und `skippedTagged`, über den der Test das Verzeichnis wegnimmt bzw. tauscht. Die zwei Mutanten aus der Prüfung von 36B, die das alte Verhalten zurückbringen (Beschreibung in 20-notes „36B“), scheitern ohne Dauertausch.
2. **Reste aus 38A:** ein eigener Fall für `ENAMETOOLONG` (Link mit eigenem Pfad über `PATH_MAX`), falls ohne root-Besonderheiten baubar; `EACCES` als Nicht-root: prüfen, ob der Fall sich ohne Neustart des Testprogramms unter einem anderen Benutzer zeigen lässt, sonst Grund.

Ein Prüfer.

## Paket 39C: `store`, Rest von Nr. 127 (Kommentare und `TestDropTempNoSpace`)

`internal/store/fsroot.go` (nur Kommentare) und die Tests von 36A2.

1. **Kommentar an `dropTemp`** (Rückfall, `internal/store/fsroot.go` um Zeile 296): „aside never existed“ ist ungenau (H2 der Spezifikationsprüfung von 36A2): Im Rückfall lag die geschriebene Datei nie unter `aside`; `aside` selbst kann bestehen (fremdes Verzeichnis). Berichtigen.
2. **Gründe gegen einen Unterordner 0700** im Kommentar an `dropTemp` vervollständigen (H4: `mkdir` scheitert bei `ENOSPC` eher, `os.Root` kennt kein `renameat` zwischen zwei Deskriptoren, gegen denselben Benutzer und root hilft 0700 nicht), kurz.
3. **Zeilenlänge:** die Kommentarzeile an `removeTemp` mit 98 Zeichen (H1) und weitere Kommentarzeilen über 100 Zeichen in `fsroot.go` nur, soweit sie Kommentare sind und von 34A/36A stammen; Code nicht umbrechen.
4. **`TestDropTempNoSpace`** hängt von den Voreinstellungen von `mke2fs` ab (H1 der Robustheitsprüfung von 36A2): `-O ^inline_data` setzen oder eine Probe, die mit Grund überspringt, wenn die Voraussetzung fehlt; auf Linux kein stiller Wegfall.

Kein Verhalten des Produktionscodes ändern (nur Kommentare); `go build` und `go vet` für alle Ziele, die das Paket vorher baute (auch js/wasip1-Stand wie vorher). Zwei Prüfer.

## Fertig

Wie oben; jedes Paket ein eigener Commit auf der Basis.
