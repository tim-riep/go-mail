# Auftrag 57: P1, `internal/keys` hybrid (additiv)

Grundlage:
- `docs/PLAN.md` Version 1.5 (nach Auftrag 56/56b): 2.2, 2.4, 3.5, 3.7, 3.8 und 17;
- `docs/PQ-ENTWURF.md` Fassung 5: 2.1 bis 2.4, 2.7, 2.9 und Abschnitt 4, Zeile P1 mit den Vorgaben 1 bis 5;
- `docs/tasks/50-restpunkte.md`.

Wo PLAN und Entwurf voneinander abweichen, gilt PLAN 1.5. Paketfolge: P0 → **P1** → P2 → … (Entwurf 4). P1 ist die Grundlage beider Stufen und ändert nichts am Verhalten im Betrieb, weil noch niemand die neue API aufruft.

## Ziel

`internal/keys` kann alles Hybride, was spätere Pakete brauchen:
- Ableitungen;
- hybride Signatur;
- hybride Zertifikate und Nachfolgen;
- Schlüsselspeicher Version 2.

Alles ist streng nach PLAN 1.5 und fail closed. Die bestehende API und alle Phase-0-Vektoren bleiben byte-gleich.

## Umfang

1. **Ableitungen (PLAN 2.2, Entwurf 2.2).**
   - Alle neuen Labels genau wie in PLAN.
   - `info = label || 0x00 || uint32(gen)`, bei Root ohne Generation `label` allein.
   - Umwandlung über `hpke.MLKEM768X25519().NewPrivateKey(b)` bzw. `mldsa.NewPrivateKey(mldsa.MLDSA65(), b)`.
   - Muster „ableiten, dann `Wipe(b)`“ wie in `derive.go`.
   - Gebraucht werden:
     - Benutzer: hybrider Entpackschlüssel und ML-DSA-Identität je Generation, ML-DSA-Root ohne Generation;
     - Plattform: ML-DSA-Identität, -Admin und -Ingest je Generation;
     - Wiederherstellungsempfänger: hybrider Entpackschlüssel mit `RecoveryGen`, über dieselbe Ableitung wie beim Benutzer.
   - Funktionsnamen legst du fest. Neue Funktionen kommen neben die bestehenden, bestehende Signaturen bleiben unverändert.
2. **Hybride Signatur (PLAN 3.7, Entwurf 2.4).**
   - Typen `HybridPrivateKey`, `HybridPublicKey`.
   - `SignHybrid(priv, domain, body)` signiert immer mit `SignDeterministic`, also reines ML-DSA nach FIPS 204, Kontext `gomail/v1/hsig`, rnd = 32 Nullbytes.
   - `VerifyHybrid(pub, domain, body, sig)`:
     - Länge genau 3.373;
     - beide Teile über `M' = "gomail/v1/hsig/" || d || 0x00 || B`;
     - kein Teil genügt allein.
   - Kurznamen: Liste aus 3.7 plus reserviertes `note`.
   - `Sign`/`Verify` alter Form nehmen `note` nicht an. Prüfe das, und falls es heute schon zutrifft, sichere es mit einem Test.
3. **Zertifikate (PLAN 3.8, Entwurf 2.7).**
   - `GenerationCert` (`user-gen`):
     - Felder 7 `unwrap_hybrid_pub` (1.216) und 8 `identity_mldsa_pub` (1.952), mitsigniert;
     - entweder beide oder keines;
     - mit 7 und 8 ist die Signatur hybrid (3.373), sonst Ed25519 (64);
     - Feld 3 bleibt Pflicht.
   - `PlatformCert` mit Feld 7 `pub_mldsa`, `PlatformSuccession` mit Feld 5 `pub_mldsa`; die Signatur folgt dem Unterzeichner.
   - **Form nach Vorgabe 1:** Prüfen leitet die erwartete Signaturform aus dem schon geprüften Schlüssel des Unterzeichners ab, den der Aufrufer übergibt (Ed25519 allein oder hybrid), nie aus der Länge der Signatur.
     - Ein hybrider Unterzeichner bekommt nur eine hybride Signatur.
     - Ein Ed25519-Unterzeichner bekommt nur eine Ed25519-Signatur.
     - Jede Abweichung ist ein Fehler.
   - Ob eine Generation selbst hybrid sein muss (Regel 9, Form des `user.rec`), entscheiden spätere Pakete. Biete dafür eine Abfrage an, z. B. `IsHybrid()`.
   - Die neuen Prüffunktionen sind additiv. Die bestehenden Prüffunktionen lehnen jedes hybride Zertifikat und jeden hybriden Unterzeichner ausdrücklich ab (Vorgabe 5), statt still nur den Ed25519-Teil zu prüfen.
4. **Schlüsselspeicher (PLAN 3.8, `keystore-content`).**
   - Version 2 hat die Felder 4 `unwrap_hybrid` und 5 `identity_mldsa` (je 32, Seeds) im selben Schema.
   - Version 1 hat sie nie. Jede Abweichung wird abgelehnt.
   - Neue API zum Schreiben und Öffnen von v2.
   - **Restpunkt (Prüfung 56-1, N6):** Das bestehende `OpenKeystore` liest weiter v1 und lehnt v2 mit einem klaren Fehler ab, statt hybride Seeds still fallen zu lassen. `keys/keystore_test.go:138` erwartet heute die Ablehnung von „version 2“; den Test passt du an die neue Regel an.
   - Die Verschlüsselung des Speichers bleibt unverändert.
5. **Private Schlüssel (Entwurf 2.3, Vorgabe 1 bis 3).**
   - Das Ergebnis von `hpke.PrivateKey.Bytes()` wird nie selbst überschrieben, nur eine Kopie über `bytes.Clone`.
   - Pflichttest „zweimal kodieren“: zweimal byte-gleich, danach passt der Schlüssel noch zu seinem öffentlichen Teil. Das gilt für jede Stelle in `keys`, die private Schlüssel kodiert, mindestens den Schlüsselspeicher v2.
6. **Vektoren.**
   - Neue Dateien in `internal/keys/testdata`, erzeugt über `testdata/gen/main.go`:
     - Ableitungen aller neuen Labels für feste Seeds und Generationen 1 bis 3;
     - hybride Signaturen je Kurzname, auch `note`;
     - hybride `user-gen`, `platform-cert` und `platform-succ`;
     - Schlüsselspeicher v2.
   - Regressionstest: `NewPrivateKey` gegen den Vektor `hpke-pq.json` (KEM 0x647a, `skRm` → `pkRm`). Den Fundort im GOROOT der Toolchain go1.27.5 nennst du in den Notizen. Liegt der Vektor nicht vor, entnimm einen Fall und lege ihn mit Quellenangabe in `testdata` ab.
   - **Die bestehenden Vektordateien ändern sich nicht.** Prüfung:
     ```
     git diff --stat 526cb21 HEAD -- internal/rec/testdata internal/keys/testdata internal/shamir/testdata internal/envelope/testdata
     ```
     Die Ausgabe darf nur neue Dateien zeigen und keine geänderte alte Datei.
7. **Negativtests** mindestens für:
   - falsche Länge der Signatur;
   - nur ein gültiger Teil;
   - vertauschte Teile;
   - Ed25519-Teil einer hybriden Signatur als alte Signatur (muss scheitern);
   - Signatur alter Form unter hybridem Unterzeichner und umgekehrt;
   - Feld 7 ohne 8 und umgekehrt;
   - falsche Feldlängen;
   - v1 mit Feld 4 oder 5, v2 ohne eines davon;
   - alter `OpenKeystore` auf v2;
   - falscher Kurzname;
   - `note` in `Sign`/`Verify`.
8. **Fuzzing:** Korpus und Fuzz-Ziele für hybride Zertifikate und den Schlüsselspeicher v2, angelehnt an `fuzz_test.go`. Je Ziel ein kurzer Lauf, Dauer in den Notizen.

## Grenzen

- Nur `internal/keys/**`. Musst du außerhalb etwas ändern, weil ein Test oder Vet sonst bricht, halte an und begründe es in den Notizen.
- Keine Änderung an Formaten, Labels, Domänen oder Prüfregeln über PLAN 1.5 hinaus. Ist PLAN unklar oder widersprüchlich: `TODO(ask)` in den Notizen und halten, nicht selbst festlegen.
- Kein Modellname in Code, Kommentaren, Notizen oder Commit.

## Ablauf und Umgebung

- **Basis:** aktueller Kopf des Arbeitszweigs `claude/quirky-keller-hjsl5i` (enthält PLAN 1.5).
- **Arbeitsort:** eigener Worktree `scratchpad/wt57`, Zweig `work57`.
- **Commit:** ein Commit mit Zeile `Task: docs/tasks/57-p1-keys-hybrid.md`, ohne Co-Authored-By und Claude-Session.
- **Ablage:** Patch nach `scratchpad/patches/57-<hash>.patch`, Notizen nach `scratchpad/impl57/notes.md`. Die Notizen enthalten Funktionsliste, Umsetzung der Restpunkte, Läufe mit Ergebnis, Abweichungen und offene Fragen.
- **go-Befehle:**
  ```
  GOTOOLCHAIN=go1.27.5 GOPROXY=off GOFLAGS= GOCACHE=scratchpad/impl57/gocache TMPDIR=scratchpad/impl57/tmp nice -n 19 go …
  ```
  `GOMAIL_TEST_MIN_FREE` nicht setzen.
- **Pflichtläufe:**
  - `gofmt -l .`;
  - `go vet ./...` und `go vet -tags gomail_dev,gomail_test ./...`;
  - `go test -tags gomail_dev,gomail_test ./internal/keys/...`, auch mit `-race` und mit `GOARCH=386`;
  - `go test ./...` im Produktionsbuild (kurz, überspringt fast alles);
  - die kurzen Fuzz-Läufe.

  Den vollen Modullauf macht der Orchestrator nach dem Merge.
- Mutanten nur in Kopien. Nie nach `/usr/local/go`, `/root/go/pkg/mod` oder in PATH-Pfade schreiben.

## Prüfung

Zwei Prüfer:
- **Krypto und Protokoll:** Konstruktion, Variante, Trennbarkeit, Form nach Vorgabe 1, Speicher, Umgang mit Seeds;
- **Spezifikation und Tests:** PLAN-Treue Feld für Feld, Vektoren, Negativtests, Mutanten in Kopien.

Abnahme nur ohne offenen Fund über „niedrig“.
