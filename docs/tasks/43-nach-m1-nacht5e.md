# Auftrag 43: verbleibende Testreste der Nacht (01./02.12.2026)

Es gilt der Kopf von `docs/tasks/39-nach-m1-nacht5.md` (Vorgaben, Läufe, Ergebnis), mit Commit-Zeile `Task: docs/tasks/43-nach-m1-nacht5e.md (Paket 43X)`, Notizen in `scratchpad/impl43<x>/notes.md`, Patch `scratchpad/patches/43<x>-<hash>.patch`. Basis: aktueller Arbeitsbranch (Code gleich ed2000e). Nur Testdateien der genannten Pakete; `internal/shamir` und `internal/keys` nie. Quellen: 20-notes ab „Auftrag 39 und Doku (Nacht 01./02.12.): Prüfungen“, besonders „Auftrag 42, Paket 42A“, „42B2“, „41B2“, „Auftrag 40, Paket 40A“.

## Paket 43A: `internal/client`, Reste aus 42A (Nr. 121)

Nur Testdateien von `internal/client`; Läufe nur mit `-run` auf die geänderten Tests.

1. Kommentar von `seedTypoEveryWord`: „about 270 seeds“ → die wirkliche Zahl (262; Vorschlag `scratchpad/impl42a/keep/client-comment-proposal.diff`).
2. Feste Abstände in der Wortliste (442 von 2047 ungedeckt, −1 ungedeckt): mit etwa 89 zusätzlichen Seeds alle Abstände decken, wenn die Laufzeit (auch unter race) vertretbar bleibt; sonst nur −1 und die häufigsten, mit Begründung.
3. `TestSeedTypo` unter race (etwa 14 s statt 2,4 s): wenn ohne Verlust an Strenge möglich, verkürzen (etwa parallele Teiltests) und messen; sonst Grund.

Zwei Prüfer.

## Paket 43B: `internal/e2e`, Hinweise 30B/32A und Rest aus 42B2

Nur Testdateien von `internal/e2e`.

1. Hinweise (2) bis (4) der Prüfung von 30B und der Hinweis der Prüfung von 32A (Vorschläge in `scratchpad/impl42a/notes.md`; 32A: nach gescheitertem `listen` nach `bind` bleibt die Socket-Datei liegen, go1.26.10 `net/sock_posix.go`).
2. Rest aus 42B2 (Nachprüfer): Teiltest „f blocks“ von `TestReleaseSwitchesAsUser` bis zu drei Versuche, bei „no thread locked“ protokollieren und wiederholen (geprüfter Vorschlag in `scratchpad/rev42b2/fix/`).
3. Nach Wahl: `releaseStatErr` auch für die Fälle `ELOOP`, `ENAMETOOLONG`, `ENOTDIR` von `TestReleaseSwitchesLinkStat`.

Ein Prüfer.

## Paket 43C: `internal/store` und `internal/ceremony`, Reste aus 40A, 41B2, 42A

Nur Testdateien.

1. **41B2 N1:** Die Startprüfung im `init()` überspringt nur, wenn `os.Args` das Flag `-gomail.fsizechild=<Wert der Variable>` enthält (geprüfter Vorschlag in `scratchpad/rev41b2-2/notes.md`); `TestNoEmptyReadChildEnv` vergleicht auch den Flag-Namen; `vs.Values[i]` mit Längenprüfung.
2. **40A Prüfer 2, niedrig:** die erste Skip-Meldung von `fillExt4` nennt bei Freiwerden eines Blocks während des Füllens die wahre Ursache (mindestens wenn die Eintragszahl genau einem vollen Block entspricht).
3. **42A L1 (beide Prüfer):** Kommentar von `TestSwapWords` (im Volllauf prüft nur der Schritt 386 die volle Matrix); ein kleiner Test, dass `raceEnabled` zum Build passt (etwa über `debug.ReadBuildInfo`, wie in 39A `raceBuild`), in `internal/ceremony`; Kommentar „0x01“ berichtigen.

Zwei Prüfer.

## Nacharbeit 43B2

Ausgangspunkt 2857eb7 (`docs/tasks/patches/43b-2857eb7.patch` auf a2a7087). Ergebnis: genau ein Commit auf a2a7087 mit 43B insgesamt. Quelle: `scratchpad/rev43b/notes.md`.

1. **N1 (niedrig):** `makeSocket` entfernt nach jedem Fehler außer `bind` den Pfad, auch wenn `socket` oder `setsockopt` scheitern (EMFILE), und damit einen Eintrag, der vorher dort lag. Abhilfe (vom Prüfer geprüft): vor dem `t.Chdir` `os.Lstat(path)`; nur entfernen, wenn vorher nichts dort lag; Doc-Satz angleichen. Ein Test mit vorhandenem Eintrag und scheiterndem `socket` (etwa über den Haken `socketListen` oder ein enges `RLIMIT_NOFILE` in einem Kindprozess), der den alten Fehler zeigt.
2. Hinweise nach Wahl: `TestCheckRelease` mit relativem TMPDIR (`release27b_test.go`, nur wenn billig).

Läufe wie in Paket 43B. Commit-Zeile zusätzlich `Task: docs/tasks/43-nach-m1-nacht5e.md (Nacharbeit 43B2)`.
