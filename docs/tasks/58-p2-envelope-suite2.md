# Auftrag 58: P2, `internal/envelope` Suite 2 (additiv)

Grundlage:
- `docs/PLAN.md` Version 1.5: 3.1, 3.2 bis 3.5 (Regeln 1 bis 3 und 7), 3.7, 3.8 und 17;
- `docs/PQ-ENTWURF.md` Fassung 5: 2.1, 2.3, 2.4, 2.6, 2.14, 2.15 und Abschnitt 4 mit den Vorgaben 1 bis 5, den Zeilen P2 und 4.2 P2;
- `docs/DECISIONS.md` D04 mit Nachtrag und D96;
- `docs/tasks/50-restpunkte.md`, Zeile P2.

Wo PLAN und Entwurf voneinander abweichen, gilt PLAN 1.5.

P2 hängt von P1 ab (Auftrag 57): Die hybride Signatur des Trailers kommt aus `keys.SignHybrid`/`VerifyHybrid`. Basis ist der Kopf des Arbeitszweigs **nach** dem Merge von 57.

## Ziel

`envelope` schreibt und liest Dateien der Suite 2:
- HPKE MLKEM768X25519 (KEM 0x647a), HKDF-SHA256, AES-256-GCM;
- hybride Signatur im Trailer.

Suite 1 bleibt byte-gleich: alle Vektoren, alle bestehenden Aufrufer, Tests, Erzeuger und Fuzzer. Kein Aufrufer außerhalb von `envelope` nutzt Suite 2 schon, die Aktivierung kommt erst mit späteren Paketen.

## Umfang

1. **`Suite2`** und die additive API nach Entwurf 2.15:
   - `Recipient`/`RecipientKey` mit Feld für den hybriden Schlüssel neben dem X25519-Feld;
   - `Signer` mit ML-DSA-Teil;
   - `SealOptions.Suite` (Nullwert = Suite 1);
   - `OpenOptions.ResolveHybridSigner`.

   Die Namen nimmst du aus dem Entwurf, wo er sie nennt.
2. **Ein Schema für beide Suiten (Entwurf 2.6).**
   - Feld 4 `enc` des Empfängers wird variabel mit `MaxLen` 1.120.
   - Feld 4 `sig` des Trailers wird variabel mit `MaxLen` 3.373.
   - Nach dem Dekodieren prüft `Parse` die genaue Länge je Suite der Präambel (32/1.120 bzw. 64/3.373), vor jeder weiteren Verwendung.
   - Kein zweites Schema mit gleichem Typ-String.
   - `TestAllSchemasListed` und `TestRecordVectors` bleiben grün.
3. **Grenzen (Entwurf 2.14).**
   - `MaxTrailerSize` gilt je Suite: 1.024 bzw. 4.096, gewählt aus dem Suite-Byte der Präambel, vor jeder Speicherreservierung.
   - `MaxFileSize` wächst entsprechend. Die Erwartungswerte in `internal/store/fs29a_test.go:164,167` änderst du mit (einzige Datei außerhalb von `envelope`, Vorgabe 2).
4. **`Parse` nimmt die Suiten 1 und 2.** `CheckSuiteTransition` und `ErrSuite` behalten ihr Verhalten für Suite 1. `ExpectedSuite` wirkt wie heute, `envelope_test.go:399` bleibt gültig.
5. **Schreiben:**
   - `NewWriter` prüft, dass jeder Empfänger und der Unterzeichner zur Suite passen.
   - Eine Datei der Suite 2 hat nur hybride Empfänger und eine hybride Signatur, eine Datei der Suite 1 nur X25519 und Ed25519.
   - Bei Abweichung schlägt der Aufruf fehl, bevor irgendetwas geschrieben ist.
   - Die Kapselung nutzt `crypto/hpke` (internen Zufall wie heute).
6. **Lesen:**
   - Regel 2: eine S1-Verpackung in einer S2-Datei wird abgelehnt und umgekehrt.
   - Regel 7: Die Signaturform folgt der Suite, nie der Länge.
   - **Restpunkt P2 (Prüfung 50e-1 H2):** `File.VerifySignature` (`open.go:31`) und jede andere alte Funktion, die die Suite sieht, lehnen Suite 2 ausdrücklich ab (Vorgabe 5). Hybride Prüfung gibt es nur über die neue API.
7. **Private Schlüssel (Entwurf 2.3, D04-Nachtrag):** Kein `Bytes()` eines `hpke.PrivateKey` wird selbst überschrieben. Wo `envelope` private Schlüssel kodiert, gilt der Pflichttest „zweimal kodieren“.
8. **Vektoren:**
   - neu `internal/envelope/testdata/suite2/` mit denselben Fällen wie Suite 1, hybride Signaturen deterministisch;
   - HPKE-Regressionsvektor 0x647a (KDF 1, AEAD 3) aus dem Vektorbestand der Toolchain, Fundort in den Notizen;
   - ein eigener fester S2-Vektor (PQ-Q3, PQ-Q4);
   - der Erzeuger `testdata/gen/main.go` wird additiv erweitert. Die bestehenden Dateien bleiben byte-gleich. Prüfung:
     ```
     git diff --stat 526cb21 HEAD -- internal/rec/testdata internal/keys/testdata internal/shamir/testdata internal/envelope/testdata
     ```
     Die Ausgabe darf nur neue Dateien zeigen.
9. **Negativtests** nach Entwurf 2.6:
   - S2-Datei mit X25519-Empfänger oder 64-Byte-Trailer;
   - S1-Datei mit 3.373-Byte-Trailer;
   - Kapselung falscher Länge;
   - Suite ungleich `ExpectedSuite`;
   - Ed25519-Teil einer hybriden Signatur als S1-Trailer;
   - vertauschte Teile;
   - Trailer über 1.024 Byte bei S1;
   - Wechsel des Suite-Bytes in einer S2-Datei.

   `parse_test.go:135` (Fall „suite 2“ erwartet heute Ablehnung) passt du an.
10. **Fuzzing:** Korpus der Suite 2 für die bestehenden Fuzz-Ziele, kurze Läufe, Dauer in den Notizen.

## Grenzen

- Nur `internal/envelope/**` und die beiden Erwartungswerte in `internal/store/fs29a_test.go`.
- Ein Bruch außerhalb davon ist ein Halt mit Begründung in den Notizen.
- Formate, Labels, Domänen und Prüfregeln nur nach PLAN 1.5. Bei Unklarheit `TODO(ask)` und halten.
- Kein Modellname.

## Ablauf und Umgebung

- **Arbeitsort:** eigener Worktree `scratchpad/wt58`, Zweig `work58`.
- **Commit:** ein Commit mit `Task: docs/tasks/58-p2-envelope-suite2.md`, ohne Co-Authored-By und Claude-Session.
- **Ablage:** Patch `scratchpad/patches/58-<hash>.patch`, Notizen `scratchpad/impl58/notes.md`.
- **go-Befehle:**
  ```
  GOTOOLCHAIN=go1.27.5 GOPROXY=off GOFLAGS= GOCACHE=scratchpad/impl58/gocache TMPDIR=scratchpad/impl58/tmp nice -n 19 go …
  ```
  `GOMAIL_TEST_MIN_FREE` nicht setzen.
- **Pflichtläufe:**
  - `gofmt -l .`, `go vet` mit und ohne Tags;
  - `envelope`, `rec` und `store` mit Tags `gomail_dev,gomail_test`, mit `-race` und mit `GOARCH=386`;
  - `go test ./...` im Produktionsbuild;
  - kurze Fuzz-Läufe.

  Den vollen Modullauf macht der Orchestrator nach dem Merge.
- Mutanten nur in Kopien.

## Prüfung

Zwei Prüfer:
- **Krypto und Format:** Bindung der Suite, Grenzen vor Reservierung, Trennbarkeit, Regel 2 und 7;
- **Spezifikation und Tests:** PLAN-Treue, Vektoren, Negativtests, Mutanten.
