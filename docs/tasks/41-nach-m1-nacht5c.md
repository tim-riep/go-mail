# Auftrag 41: Test- und Kommentarreste aus Nr. 114, 116 und 123 (Nacht 01./02.12.2026)

Es gilt der Kopf von `docs/tasks/39-nach-m1-nacht5.md` (Vorgaben, Läufe, Ergebnis), mit Commit-Zeile `Task: docs/tasks/41-nach-m1-nacht5c.md (Paket 41X)`, Notizen in `scratchpad/impl41<x>/notes.md`, Patch `scratchpad/patches/41<x>-<hash>.patch`. Basis: aktueller Arbeitsbranch (Code gleich 8d3446f). Quelle je Paket: die genannte Zeile in `docs/tasks/backlog-nach-m1.md` und die dort genannten Abschnitte in 20-notes.

**Für alle Pakete:** Kein Verhalten des Produktionscodes ändern; im Produktionscode höchstens Kommentare. Jeder Punkt, der doch eine Verhaltensänderung bräuchte, kommt mit Begründung in die Notizen und bleibt offen. Mutanten belegen jede neue Prüfung.

## Paket 41A: `publish`, Nr. 123

`internal/ceremony` (Tests; in `publish.go` und `internal/store/fsroot.go` nur Kommentare).

1. **Testlücke A3:** ein Fall mit `TempRemoved: nil` (etwa in `TestPublishPlatformGoneBeforeLog`), der den Mutanten A3 (Entfernen nur bei gesetztem Rückruf vermerkt) tötet.
2. **`keepNofile` (H4):** Kommentar richtigstellen („the last one of the test“ gilt nur gegenüber den danach registrierten Aufräumfunktionen); die Grenzen (hartes Limit ohne `CAP_SYS_RESOURCE`, Untertests) im Kommentar nennen; die statische Prüfung von `TestNofileOnlyThroughSetNofile` gegen die Umgehung „`setNofile` als Funktionswert“ härten, soweit mit vertretbarem Aufwand, sonst Grenze im Kommentar.
3. **Kommentare:** „those removals are the only change“ vor der Meldung vor dem Loggen um `chattr +a` ergänzen; der Kommentar in `store`, der plan9 und js betrifft, wo `internal/ceremony` nicht baut, berichtigen.
4. H2 und H3 nur in den Notizen bewerten (H3 ist Verhalten: bleibt offen).

Läufe: `internal/ceremony` unter race mit Tags und 386 mit Tags (ohne und mit `-count=1`), `internal/store` race mit Tags, falls dort Kommentare geändert; vet für alle Ziele, die `internal/ceremony` und `internal/store` vorher bauten. Zwei Prüfer.

## Paket 41B: `store.ReadFileLimited`, Nr. 116

`internal/store/fs.go` (nur Kommentare), `fs28d_test.go`, `fs29a_test.go`.

1. Kommentar: „requested bytes“ bei der Schranke von 2 × der Grenze; „short result“ beim nicht kopierten Ergebnis.
2. Kopf von `TestReadAtMostFirstRead` auf die geprüften Grenzen einschränken (pagemap).
3. `TestReadAtMostNoEmptyRead` so, dass er auch unter `-shuffle` vor einem Hänger scheitert (eigene Frist im Test), oder Grund.
4. Ein Test, dass `readAtMost` als Obergrenze des Puffers `math.MaxInt` übergibt (über einen Test-Haken oder eine reine Hilfsfunktion, ohne 2 GiB), falls ohne Verhaltensänderung möglich; sonst Grund.

Läufe: `internal/store` wie üblich; dazu `-shuffle on` für die geänderten Tests. Zwei Prüfer.

## Paket 41C: Tests aus 28C, Nr. 114

`internal/client/unprocessed28c_linux_test.go`, `unprocessed28c_test.go` (nur Tests).

1. Wächter mit `time.AfterFunc` gegen ein nie beantwortetes fanotify-Ereignis; `t.Cleanup` für `g.close()`.
2. Vorprüfung: nur `EPERM`/`EINVAL`/`ENOSYS` (fehlende Rechte bzw. Kernel) werden zum SKIP mit Grund; jeder andere Fehler, auch ein Schreibfehler beim Anhängen, ist ein Fehler des Tests.
3. pid des Ereignisses prüfen (eigener Prozess).
4. Ein Test, dass die Sammelwarnung je Aufruf und nicht je Epoche zählt (Mutant P8 aus der Prüfung von 28C muss scheitern; Beschreibung in 20-notes zu 28C bzw. in der Zeile).

Läufe: `internal/client` **nur mit `-run`** auf die geänderten Tests (race mit Tags, ohne und mit `-count=1`, dazu `-count=20` für den fanotify-Test) und vet für `internal/client` mit und ohne Tags. Zwei Prüfer.

## Nacharbeit 41B2

Ausgangspunkt 5a2b864 (`docs/tasks/patches/41b-5a2b864.patch` auf 0f02b9c). Ergebnis: genau ein Commit auf 0f02b9c mit 41B insgesamt. Quelle: 20-notes „Auftrag 41, Paket 41B“; `scratchpad/rev41b-1/notes.md` und `rev41b-2/notes.md`.

1. **Zahl 3,4 ×** im Kommentar von `readAtMost`/`ReadFileLimited`: Höchstwert etwa 3,7 × (Grenzen knapp über 32 KiB; für die Grenzen der Aufrufer höchstens etwa 3,4 ×). Selbst nachrechnen.
2. **„16,6 KiB über 2 × Grenze“** ist keine Schranke: wörtlich wie Prüfer 1 vorschlägt oder genauer („wenige KiB bei kleinen Grenzen, über 32 KiB bis zu einer Seite je Puffer mehr; etwa 34 KiB bei 256 KiB, 64 KiB bei 4 MiB“). Selbst nachmessen.
3. **Lücke im Pin:** `TestReadAtMostPassesMaxInt` verlangt zusätzlich, dass `readAtMostCap` außerhalb von `readAtMost` in keiner Nicht-Test-Datei des Pakets gerufen wird (oder dass `ReadFileLimited` `readAtMost(f, fi.Size(), max+1)` ruft). Mutant A von Prüfer 1 muss scheitern.
4. Hinweise: „ab 8 MiB“ → „über 8 MiB“; die Prüfung im `init()` in den Kindprozessen von `TestWriteTempInErrorSwapped` überspringen (die Variable des Kinds ist gesetzt; Flags sind im `init` noch nicht gelesen), falls einfach und sicher; die Notizen zum Grund gegen TestMain berichtigen.

Produktionscode weiter nur Kommentare (Token-Vergleich). Läufe wie in Paket 41B. Commit-Zeile zusätzlich `Task: docs/tasks/41-nach-m1-nacht5c.md (Nacharbeit 41B2)`.
