# Auftrag 60: P3b, gemeinsamer Log-Zustand, Pin und Sperren (O9, O13)

## Grundlage

- `docs/PLAN.md` Version 1.5: 2.3, 2.7, 3.5 (Regeln 1 bis 9), 3.8 (`platform-pin`, `platform-identity`, `witness`) und 17.
- `docs/PQ-ENTWURF.md` Fassung 5:
  - 2.5, 2.8 (ganz, besonders „Wo geprüft wird“), 2.10, 2.14 (Pin, Prüfindex);
  - Abschnitt 4 mit den Vorgaben 1 bis 5 und der Zeile **P3b** (Inhalt, Dateien, Szenarien vollständig);
  - 4.1 und 4.2, jeweils P3b.
- `docs/DECISIONS.md` D96 bis D98.
- `docs/tasks/50-restpunkte.md`: alle Zeilen P3b und P3/P3b.

P3b hängt von P3 (Auftrag 59) ab. Basis ist der Kopf des Arbeitszweigs nach dem Merge von 59.

## Ziel

Der gemeinsame Log-Zustand urteilt nach den Regeln 8 und 9:
- Ein Log mit hybridem Pin nimmt nur hybride Benutzer, Epochen der Suite 2 und Plattformeinträge in hybrider Form an.
- Ein Log mit nicht hybridem Pin nimmt nur die alte Form an.

Der Pin ist ganz hybrid oder gar nicht. Sein Fingerabdruck (`anchorHash`) bindet bei hybridem Pin die ML-DSA-Schlüssel (D98).

Was erst später geht, lehnt dieser Stand ab (Vorgabe 4, O13):
- jeden Pin und jedes `witnesses.rec` mit hybriden Zeugen, bis P6;
- jeden hybriden Pin in `gomail-server`, bis P4 (Sperre in `readPinFile`).

Im Betrieb ändert sich nichts, weil noch kein Programm einen hybriden Pin erzeugt (Vorgabe 3).

## Umfang

Der Umfang ist genau Entwurf 4, Zeile P3b, mit Spalten „Inhalt“, „betroffene Dateien“ und „Szenarien“:

1. **Prüfindex:**
   - `userState` mit ML-DSA-Root, ML-DSA-Identitäten und Kennzeichen „hybrid“;
   - `certState` und `succState` mit ML-DSA-Schlüssel;
   - `checkStructure` mit Längen;
   - `stateVersion` erhöht.

   Ein Index nach einem Wechsel nur der ML-DSA-Schlüssel des Pins wird neu aufgebaut.
2. **Urteile:**
   - `admitUser`: Regel 9 und Bindung von Feld 5 an den ersten Eintrag (S16).
   - `admitEpoch`: Regel 9 und Form des Unterzeichners. Auf Log-Ebene genügt Regel 9; es gibt keine neue Vorbedingung „jedes Mitglied eingetragen“.
   - `admitCert` und `admitSucc`: Diese vergleichen auch ML-DSA gegen den Pin, `state.go:709`.
   - `admitAddress`: voller Schlüssel.
   - `identityKey`, `CheckPlatform`, `CheckEpoch`, `CheckRevokedSignature`.
   - Prüfschlüssel der Köpfe aus `candidates`/`idk`, `logKeysOf`/`coveringKey`, `revokedCerts`. Aus einem hybriden Zertifikat bzw. einer hybriden Nachfolge entsteht nur ein hybrider Prüfschlüssel. Ein Eintrag in `platform/` in falscher Form wird nicht übernommen.
3. **Pin:**
   - Typen ganz oder gar nicht hybrid, Bindung von Feld 9 nach PLAN 3.8.
   - Kein Teil eines Zeugenschlüssels wiederholt sich.
   - `translog.Identity` additiv, `AnchorFromPin`, `CheckIdentities` mit Feld 9, `anchorHash` nach D98.
   - `store.MaxPinFile` und `translog.MaxPinFile` gemeinsam mit beiden Lesestellen (640 KiB Lesegrenze; nicht hybrider Pin nach dem Dekodieren höchstens 64 KiB).
4. **Kopfsignatur des Logs:**
   - Hybrider `note.Signer`/`Verifier`, Algorithmusbyte 0xff mit Kennung `gomail/v1/note/ed25519-mldsa65` (PLAN 2.7, 3.7).
   - Die Grenze `MaxHeadNoteHybrid` (96 KiB) gilt nur für hybride Köpfe (Entwurf 2.14). `MaxHeadNote` bleibt.
   - Gegensignaturen hybrider Zeugen kommen erst in P6. Bis dahin werden hybride Zeugen abgelehnt.
5. **Kopier- und Vergleichsstellen** von Pin- und Zeugeneinträgen tragen bzw. vergleichen den ML-DSA-Schlüssel. Betroffen sind `sameWitnesses`, `sameWitnessSet`, `readWitnesses` und `witness.Witnesses`.
   - **Neuer Konstruktor für Zeugenprüfer** aus dem vollständigen Eintrag: Er lehnt hybride Einträge bis P6 mit eigenem Fehler ab und ersetzt den Aufbau aus Name und Ed25519 überall, auch in `witness.Key.Verifier`.
6. **Server, Log-Seite:**
   - Additiv neben `ceremony.ReadKey` eine Lesefunktion mit ML-DSA-Seed.
   - `identityKey`, `readPinFile`, `openLogSide` und `checkPlatformPin`.
   - **Sperre in `readPinFile`:** Jeder Befehl, der einen Pin liest, lehnt bis P4 einen hybriden Pin ab. `invite create` liest keinen Pin (Rev-50e-1 H3).
   - `witnesses.rec` hat die Form des Pins, sonst bricht der Server ab, statt nur zu warnen.
7. **Dokumentation:** `translog/doc.go` (Gültigkeitsregeln, Pin, `MaxPinFile`) und der Kommentar in `store/records.go:543-552`.
8. **Restpunkte:**
   - 50e-1 H5 und 50e-2 H3: Szenarien „Unterschied nur im ML-DSA-Schlüssel“ auf Funktionsebene.
   - 50e-2 H4: `ingest.New` lehnt ein hybrides Zertifikat schon jetzt ab.
   - 57-1 N4: `IdentityKey` liefert für einen hybriden Eintrag `ok = false`, der volle Schlüssel kommt über eine neue Funktion. Dazu ein Test.
9. **Szenarien:** alle aus Entwurf 4, Zeile P3b, jeweils mit Prüfung des Fehlerwerts.
10. **Restpunkte aus den Prüfungen von 59** (alle Zeilen P3b in `50-restpunkte.md`):
   - Rev-59-1 H1, Teil P3b: `admitAddress` und jede Prüfung einer Adresszuordnung unter hybridem Pin prüfen mit dem vollen hybriden Schlüssel; die alte Ed25519-Prüfung darf eine Signatur nur vom Ed25519-Teil eines hybriden Unterzeichners nicht annehmen. Test dazu.
   - Rev-59-1 H2/H3: `%w` statt `%v` in `store/chain.go:118` und `translog/state.go:606`; Klassenreihenfolge gegenüber dem Eintrag.
   - Rev-59-2 N1–N3, N5: Testschliff in `internal/store/*_test.go` (erlaubt).

## Grenzen

- **Dateien:** die aus Entwurf 4, Zeile P3b, Spalte „betroffene Dateien“. Bei mechanischen Anpassungen weiterer Aufrufer die Begründung in den Notizen. Eine Verhaltensänderung außerhalb dieser Liste ist ein Halt.
- **Nicht in P3b:**
  - Verschlüsselung im Ingest (P4);
  - Gegensignaturen hybrider Zeugen (P6);
  - Zeremonie-Erzeugung (P7);
  - Client-Abläufe (P7b, P5).
- **Format- und Domänenänderungen** nur nach PLAN 1.5. Bei Unklarheit `TODO(ask)` in die Notizen und halten. Das gilt besonders für:
  - die genaue Kodierung des hybriden Note-Schlüssels;
  - die Kodierung von `anchorHash`;
  - `stateVersion`.
- **Vektoren:** Alle bisherigen bleiben byte-gleich, ebenso der Fingerabdruck jedes nicht hybriden Pins. Das ist ausdrücklich zu testen.
- Kein Modellname.

## Ablauf und Umgebung

- **Worktree:** `scratchpad/wt60`, Zweig `work60`.
- **Commit:** genau einer, mit `Task: docs/tasks/60-p3b-log-zustand.md`, ohne Co-Authored-By und Claude-Session.
- **Ablage:**
  - Patch: `scratchpad/patches/60-<hash>.patch`;
  - Notizen: `scratchpad/impl60/notes.md`, mit Zwischenständen, denn der Container kann neu starten.
- **go-Befehle:**
  ```
  GOTOOLCHAIN=go1.27.5 GOPROXY=off GOFLAGS= GOCACHE=scratchpad/impl60/gocache TMPDIR=scratchpad/impl60/tmp nice -n 19 go …
  ```
  - höchstens `-p 2`;
  - `GOMAIL_TEST_MIN_FREE` nicht setzen.
- **Pflichtläufe:**
  - `gofmt -l .`;
  - `go vet` mit und ohne Tags;
  - `translog`, `store`, `witness`, `ceremony`, `client`, `ingest`, `cmd/gomail-server` und `cmd/gomail-ceremony` mit Tags `gomail_dev,gomail_test`;
  - `translog` und `store` mit `-race` und mit `GOARCH=386`;
  - einmal `go test -p 2 -tags gomail_dev,gomail_test ./...`;
  - der Produktionsbuild.
- **Mutanten:** nur in Kopien.

## Prüfung

Zwei Prüfer:
- **Angreifer und Protokoll:** Herabstufung, Form nie aus Länge oder Typ, fail closed in jedem Zwischenstand, Bindung von Feld 5 und Feld 9, `anchorHash`;
- **Spezifikation und Tests:** PLAN-Treue, alle Szenarien, Byte-Gleichheit nicht hybrider Pins und Köpfe, Mutanten.
