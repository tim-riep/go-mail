# Auftrag 40: Reste aus den Prüfungen von Auftrag 39 (Nacht 01./02.12.2026)

Es gilt der Kopf von `docs/tasks/39-nach-m1-nacht5.md` (Vorgaben, Läufe, Ergebnis), mit Commit-Zeile `Task: docs/tasks/40-nach-m1-nacht5b.md (Paket 40X)`, Notizen in `scratchpad/impl40<x>/notes.md`, Patch `scratchpad/patches/40<x>-<hash>.patch`. Basis: aktueller Arbeitsbranch (Code gleich 0007f50). Quellen: 20-notes, Abschnitt „Auftrag 39 und Doku (Nacht 01./02.12.): Prüfungen“, und die dort genannten Prüfnotizen.

## Paket 40A: `internal/store`, Testgerüst und `TestDropTempNoSpace`

Nur Testdateien von `internal/store`.

1. **39A L1:** Ein SKIP der Art `device` zählt nur, wenn der Elternprozess selbst festgestellt hat, dass `mknod` hier nicht geht (etwa ein Versuch in `t.TempDir()` vor dem Start des Kinds, oder `CapEff`); sonst scheitert der Fall. Mutant MA aus `scratchpad/rev39a-1/` (Kind überspringt `device` nach dem Rumpf auch mit `CAP_MKNOD`) muss scheitern.
2. **39A L2:** `skipReason` entfernt ^V wie `quoteChild`; `TestFsizeChildVerdict` verlangt, dass Fehlertext und Grund kein ^V enthalten (nicht nur am Zeilenanfang). Mutant MB scheitert.
3. **39A Hinweise:** die Meldung bei Ablauf des Kontexts nennt die tatsächliche Wartezeit (mit `WaitDelay`); der Kommentar zum Konstantenblock sauber umbrechen; ein Satz zu `atexit_sleep_ms=0` (was verloren gehen kann und warum es hier vertretbar ist).
4. **39C N1:** In `fillExt4` nach dem Entfernen der Proben die Größe des Verzeichnisses erneut prüfen und sonst mit Grund überspringen; Kommentar „which leaves the room as it was“ berichtigen. Die Skip-Meldung bei falscher Größe bzw. zu wenigen Einträgen nennt die zutreffende Ursache. Beleg wie in `scratchpad/rev39c-2/notes.md` (ein `syscall.Sync()` im Fenster in einer Kopie, Konfiguration mit `make_hugefiles`).

Zwei Prüfer.

## Paket 40B: `internal/e2e`, `EACCES` als Nicht-root und Kommentar

1. **`EACCES` wirklich prüfen:** eine neue Datei `internal/e2e/release40_linux_test.go` (Build-Bedingung Linux) mit einer Hilfe, die eine Funktion auf einem gesperrten Thread unter einem anderen effektiven Benutzer (65534) ausführt (`runtime.LockOSThread` ohne Entsperren, roher `setresuid` nur für diesen Thread), und ein Test, der damit den Fall `EACCES` von `TestReleaseSwitchesLinkStat` als Nicht-root prüft. Läuft der Test nicht als root, genügt der bestehende Fall. Andere Tests und Server dürfen nicht betroffen sein (der Thread wird nie wieder benutzt). Begründe die Sicherheit im Kommentar; prüfe unter `-race`.
2. **39B H1:** Testkommentar „the directories a before it and z after it“ berichtigen (WalkDir sortiert bytweise; `.x` und `_x` kommen vor `a`).
3. **39B L1:** im Kommentar von `TestReleaseSwitchesVanishSearch` sagen, dass die Aufrufzahl die Regel von FIXB prüft und auch sichere Varianten (Mutant Q1) ablehnt.

`GOOS=windows`, `darwin` und `openbsd` `go vet` für `internal/e2e` mit und ohne Tags wie vorher. Ein Prüfer.
