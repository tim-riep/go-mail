# Auftrag 62: P6, hybride Zeugen und Köpfe

## Grundlage

- `docs/PLAN.md` Version 1.5: 2.7 (Zeugen), „Hybride Zeugen und Köpfe“ (ab Zeile 337), 3.7 (`note`, Präfix `gomail/v1/hsig/`) und 17.
- `docs/PQ-ENTWURF.md` Fassung 5:
  - 2.4 (hybride Signatur), 2.5 (Regel gegen Herabstufung), 2.10 (ganz, besonders „Eindeutigkeit hybrider Zeugen“, „Zwischenstand bis P6“, Zeugenschlüsselzeilen, `--log-key`), 2.13, 2.14 (Grenzen der Köpfe je Form);
  - Abschnitt 4 mit den Vorgaben 1 bis 5 und der Zeile **P6** (Inhalt, betroffene Dateien, Szenarien vollständig);
  - 4.1 und 4.2, jeweils P6.
- `docs/DECISIONS.md` D96 bis D98.
- `docs/tasks/50-restpunkte.md`: alle Zeilen P6.
- Stand von P3b (Auftrag 60): `translog.NewWitnessEntryVerifier`, `ErrHybridWitness`, `witness.Key.Same`, `Witnesses.IsHybrid`, hybrider Note-Schlüssel des Logs (`NewHybridLogSigner`, `NewHybridLogVerifier`, `NewLogVerifierFor`), `translog/doc.go`.

P6 hängt von P3b (Auftrag 60) ab. Basis ist der Kopf des Arbeitszweigs nach dem Merge von 60.

## Ziel

Ein Log mit hybridem Pin kann hybride Gegensignaturen von hybriden Zeugen prüfen und zählen. Eine Ed25519-Gegensignatur eines hybriden Zeugen zählt nie (Regel 8). Hybride Köpfe dürfen bis 96 KiB groß sein, nicht hybride bleiben bei 16 KiB.

Im Betrieb ändert sich nichts (Vorgabe 3, Entwurf 4.1 Zeile P6): `gomail-witness keygen` erzeugt weiter Ed25519-Schlüssel, `witness.Keygen` bleibt dauerhaft Ed25519, `MaxHeadNote` bleibt 16 KiB. Alle neuen Wege greifen nur bei hybrider Form.

## Umfang

Der Umfang ist genau Entwurf 4, Zeile P6, mit den Spalten „Inhalt“, „betroffene Dateien“ und „Szenarien“:

1. **Hybride Gegensignaturen:** eigener `note.Signer`/`Verifier` mit Algorithmusbyte 0xff und Kennung `gomail/v1/note/ed25519-mldsa65` (2.10), Signatur nach 2.4 im Präfix `gomail/v1/hsig/`; `witnessKey` (`translog/verifier.go`). Der Konstruktor aus P3b baut für einen hybriden Eintrag nur einen hybriden Prüfer und lehnt ihn nicht mehr ab; `ErrHybridWitness` entfällt dort, wo P6 die Prüfung bringt.
2. **Grenze der Köpfe je Form:** `MaxHeadNote` bleibt 16 KiB, neu `MaxHeadNoteHybrid` 96 KiB, an allen Prüfstellen aus 2.14 nach der vorher bekannten Form (nie aus der Größe des Kopfs), dazu `translog/doc.go` und `client/log.go`. Restpunkt P6 aus Auftrag 60.
3. **Zeugenschlüsseldatei mit zwei Seeds:** `loadKey` (`witness/key.go`), eigener Prüfer des Zeugen aus der hybriden Schlüsseldatei. `KeygenHybrid` additiv; `Keygen` bleibt Ed25519.
4. **Zeugenschlüsselzeilen lesen:** 0xff mit genau verglichener Kennung, kanonisches Base64, Hash nachgerechnet; der Hash der privaten Zeile wird über den öffentlichen Schlüssel gebildet (2.10). Längen: öffentlicher Schlüssel 2.015 Byte, private Zeile 95 Byte Nutzlast.
5. **`logVerifiers`** (`witness/witness.go`): eine Form für alle `--log-key`, gleich der Form des eigenen Schlüssels, sonst Fehler beim Start. Keine neue Option.
6. **Eindeutigkeit und Quorum:** Kein Teil eines Zeugenschlüssels doppelt in `checkWitnessSet`; das Quorum zählt je Zeuge nur, wenn weder der Ed25519- noch der ML-DSA-Teil schon gezählt ist (2.10).
7. **`internal/loghttp`:** Grenzen und Weitergabe hybrider Köpfe nach 2.14.
8. **Testdaten:** hybride Köpfe mit hybriden Gegensignaturen (Vektor mit festem Seed, wie `TestHybridHeadVector` aus P3b).
9. **Szenarien:** alle aus Entwurf 4, Zeile P6, jeweils mit Prüfung des Fehlerwerts:
   - Ed25519-Gegensignatur eines hybriden Zeugen zählt nicht;
   - `--log-key` in zwei Formen abgelehnt;
   - Zeile mit nicht kanonischem Base64, falschem Hash oder falscher Kennung abgelehnt;
   - Zeugenliste mit zwei Einträgen, die einen Teil teilen, abgelehnt;
   - hybrider Kopf bis 96 KiB angenommen, nicht hybrider über 16 KiB weiter abgelehnt.
10. **Restpunkte:** alle Zeilen P6 in `docs/tasks/50-restpunkte.md`.

## Grenzen

- **Dateien:** die aus Entwurf 4, Zeile P6, Spalte „betroffene Dateien“. Bei mechanischen Anpassungen weiterer Aufrufer die Begründung in den Notizen. Eine Verhaltensänderung außerhalb dieser Liste ist ein Halt.
- **Nicht in P6:**
  - Zeremonie-Erzeugung hybrider Plattformen und `maxVerifierKey`/`parseWitness` in `cmd/gomail-ceremony` (P7/P8);
  - `gomail-witness keygen` hybrid (P8);
  - Aufheben der Sperre hybrider Pins im Server (P4);
  - Client-Abläufe (P7b, P5).
- **Format- und Domänenänderungen** nur nach PLAN 1.5. Bei Unklarheit `TODO(ask)` in die Notizen und halten. Das gilt besonders für die Kodierung der hybriden Gegensignatur in der Note und den Hash der Zeugenzeilen.
- **Vektoren:** Alle bisherigen bleiben byte-gleich, ebenso jeder nicht hybride Kopf und jede Ed25519-Zeugenzeile. Bestehende Tests an `MaxHeadNote` (Entwurf 4.2, Zeile P6) bleiben unverändert grün.
- Keine neuen Befehle oder Optionen. Kein Modellname.

## Ablauf und Umgebung

- **Worktree:** `scratchpad/wt62`, Zweig `work62`.
- **Commit:** genau einer, mit `Task: docs/tasks/62-p6-zeugen.md`, ohne Co-Authored-By und Claude-Session.
- **Ablage:**
  - Patch: `scratchpad/patches/62-<hash>.patch`;
  - Notizen: `scratchpad/impl62/notes.md`, mit Zwischenständen, denn der Container kann neu starten.
- **go-Befehle:**
  ```
  GOTOOLCHAIN=go1.27.5 GOPROXY=off GOFLAGS= GOCACHE=scratchpad/impl62/gocache TMPDIR=scratchpad/impl62/tmp nice -n 19 go …
  ```
  - höchstens `-p 2`, keine Lastprozesse;
  - `GOMAIL_TEST_MIN_FREE` nicht setzen.
- **Pflichtläufe:**
  - `gofmt -l .`;
  - `go vet` mit und ohne Tags;
  - `translog`, `witness`, `loghttp`, `client`, `cmd/gomail-witness`, `cmd/gomail-server` mit Tags `gomail_dev,gomail_test`;
  - `translog`, `witness` und `loghttp` mit `-race` und mit `GOARCH=386`;
  - einmal `go test -p 2 -tags gomail_dev,gomail_test ./...`;
  - der Produktionsbuild.
- **Mutanten:** nur in Kopien.

## Prüfung

Zwei Prüfer:
- **Angreifer und Protokoll:** Herabstufung (Ed25519-Gegensignatur eines hybriden Zeugen, gemischte `--log-key`, geteilte Schlüsselteile im Quorum), Form nie aus Länge oder Größe, Zeilen kanonisch, fail closed;
- **Spezifikation und Tests:** PLAN-Treue, alle Szenarien, Byte-Gleichheit nicht hybrider Köpfe und Zeilen, Mutanten.
