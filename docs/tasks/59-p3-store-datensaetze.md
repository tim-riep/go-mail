# Auftrag 59: P3, `store` Datensätze hybrid (Grundlage)

Grundlage:
- `docs/PLAN.md` Version 1.5: 2.2, 2.4, 3.5 (Regeln 1 bis 9), 3.7, 3.8 und 17;
- `docs/PQ-ENTWURF.md` Fassung 5: 2.3, 2.5, 2.7, 2.8, 2.9, 2.14 und 2.15, dazu Abschnitt 4 mit den Vorgaben 1 bis 5 und den Zeilen P3, 4.1 P3 und 4.2 P3;
- `docs/DECISIONS.md`: D04 mit Nachtrag sowie D96 bis D98;
- `docs/tasks/50-restpunkte.md`: alle Zeilen P3 und P3/P3b.

P3 hängt von P1 (`keys`, 85921d7) und P2 (`envelope`, Auftrag 58) ab. Basis ist der Kopf des Arbeitszweigs nach dem Merge von 58.

## Ziel

Alle Datensätze in `store` außer dem Pin kennen die hybride Form (Entwurf 2.7). Die Pflichtfelder sind feste Regeln beim Dekodieren, keine Schalter.

Die Zulassung im Log (Regel 9, Bindung von Feld 5) entscheidet erst P3b. P3 dekodiert und prüft beide Formen, ändert aber kein Verhalten im Betrieb, weil noch niemand hybride Datensätze erzeugt.

Einzige Ausnahme: `recovery-pub` ohne Feld 4 wird ab P3 abgelehnt, und `RecoveryKeygen` schreibt Feld 4 im selben Schritt (Vorgabe 2, einzige Abweichung von A2).

## Umfang (nach Entwurf 4, Zeile P3)

1. **`epoch.rec`:**
   - Felder 6 und 7 variabel, `MaxLen` 1.216. `Epoch.check` verlangt die genaue Länge je Feld 5: 32 bei S1, 1.216 bei S2.
   - Feld 13 `sig` hat 64 oder 3.373 Byte nach Feld 5 (Regel 7), nie nach der Länge.
   - `DecodeEpoch` nimmt beide Formen an.
   - `Epoch.VerifySignature` (`epoch.go:245`) lehnt Feld 5 = 2 ab (Vorgabe 5). Für S2 gibt es eine neue Prüffunktion mit hybridem Unterzeichner.
2. **`content.pub` und `meta.pub`:** Länge je Suite.
3. **`epoch-keys`:** `DecodeEpochKeys` bekommt die Suite. `Matches` vergleicht die abgeleiteten öffentlichen Schlüssel mit `epoch.rec`. `Encode` folgt Entwurf 2.3: `bytes.Clone`, nie das Ergebnis von `Bytes()` eines `hpke.PrivateKey` wischen. Pflichttest „zweimal kodieren“.
4. **`recovery-pub`:**
   - Feld 4 `unwrap_hybrid_pub` (1.216) ist Pflicht.
   - `RecoveryKeygen` (`client/recovery.go:40`) schreibt es über `keys`, aus `UnwrapKeyHybrid(RecoveryGen)`.
   - Die Tests aus 4.2 P3 passen sich an.
5. **`user.rec`:**
   - Feld 5 `root_mldsa_pub` (1.952) ist optional.
   - Mit Feld 5 ist jede Generation hybrid (Felder 7/8 von `user-gen`, hybride Signatur). Ohne Feld 5 ist keine Generation hybrid. Eine abweichende Generation macht den ganzen Datensatz ungültig.
   - Feld 4 `sig` folgt der Form.
   - Bei hybriden Benutzern sind höchstens 64 Generationen erlaubt, mit eigenem Fehler vor `ReplaceUser`.
   - `ReplaceUser` verlangt für Feld 5 Gleichheit wie bei `root_pub`.
   - `User.Verify` (`user.go:99`) lehnt einen hybriden `user.rec` ab (Vorgabe 5); dazu kommt eine neue hybride Prüfung.
   - **Restpunkt Rev-50e-1 H1:** `DecodeUser`, `Encode` und `check` (mit `VerifyGenerationChain`) verzweigen nach Feld 5 auf die hybride Prüfung (`keys.VerifyGenerationChainBy`).
   - **Restpunkt Rev-57-1 N3:** `store/user.go:43` reicht `keys.ErrForm` weiter, mit `%w` für beide Fehler oder mit `errors.Join`; dazu ein Test.
6. **`wrap-accept`, `checkpoint`, `address`:** Signaturfeld nach Entwurf 2.5. Die erwartete Form folgt aus der Suite der Epoche bzw. aus dem Unterzeichner, nie aus der Länge.
7. **Plattformschlüsseldatei `platform-key`:** Feld 4 `seed_mldsa` ist Pflicht genau bei hybridem Pin und sonst verboten (PLAN 3.8). Weil P3 den Pin noch nicht kennt, bekommt der Leser die erwartete Form vom Aufrufer, additiv. Der bestehende Leser lehnt Feld 4 ab.
8. **Plattformdateien `.pub`** (`store/store.go:390-413`): Bei hybriden Schlüsseln ist der Inhalt Ed25519 ‖ ML-DSA-65 (1.984 Byte) und wird mit beiden Schlüsseln verglichen, sonst wie heute mit 32 Byte.
9. **Restpunkt P3/P3b (Rev-57-1 N4):** Die Sperre gegen hybride Unterzeichner in `User.Verify` und `Epoch.VerifySignature` testest du ausdrücklich.
10. **Kettentests:** S1 → S2 → S1 wird abgelehnt, auch über verworfene Epochen. `store/epoch_test.go:72` und der Kommentar `:403-404` ändern sich (4.2 P3).

11. **Restpunkte aus Prüfung 58 (nur Tests in `envelope`):**
    - 58-2 N1 (niedrig): In `internal/envelope/suite2_test.go` (`TestSuite2TrailerLimit`) den Fall „Suite 1, Trailer genau 1.024 Byte Müll“ → `ErrTrailer` ergänzen; dazu 1.023/1.025 als Rand, falls noch nicht da.
    - 58-2 H1: Test „Suite 3 mit kaputtem Kopf“ → `ErrSuite`.
    - Mutante R21 (Grenze S1 = 1.023) wird damit rot.
12. **Restpunkt `CheckSuiteTransition`** (siehe `50-restpunkte.md`, Impl-58): unbekannte Suite (z. B. 1 → 3) ablehnen oder begründen, warum jeder Aufrufer sie schon abfängt; Test.

## Grenzen

- Dateien: die aus Entwurf 4, Zeile P3, also `internal/store/{epoch,records,recovery,user,store,accept,checkpoint,chain}.go` mit Tests, `internal/client/recovery.go` (nur `RecoveryKeygen`) und `recovery_test.go`, dazu rein mechanische Anpassungen von Aufrufern, `internal/envelope/suite2_test.go` (Punkt 11) und, nur für Punkt 12, `internal/envelope/envelope.go` (`CheckSuiteTransition`) mit Test. Jede andere Änderung am Verhalten außerhalb von `store` ist ein Halt.
- **Nicht in P3:** Pin (`platform-pin`, `MaxPinFile`), Prüfindex und `admit*` (alles P3b); `ingest` (P4); Client-Abläufe außer `RecoveryKeygen` (P5/P7b).
- Formate, Labels und Prüfregeln nur nach PLAN 1.5. Bei Unklarheit `TODO(ask)` und halten.
- Die Vektoren aus Phase 0 und die neuen Vektoren aus P1/P2 bleiben byte-gleich.
- Kein Modellname.

## Ablauf und Umgebung

- **Arbeitsort:** eigener Worktree `scratchpad/wt59`, Zweig `work59`.
- **Commit:** ein Commit mit `Task: docs/tasks/59-p3-store-datensaetze.md`, ohne Co-Authored-By und Claude-Session.
- **Ablage:** Patch nach `scratchpad/patches/59-<hash>.patch`, Notizen nach `scratchpad/impl59/notes.md`.
- **go-Befehle:**
  ```
  GOTOOLCHAIN=go1.27.5 GOPROXY=off GOFLAGS= GOCACHE=scratchpad/impl59/gocache TMPDIR=scratchpad/impl59/tmp nice -n 19 go …
  ```
  `GOMAIL_TEST_MIN_FREE` nicht setzen.
- **Pflichtläufe:**
  - `gofmt -l .`;
  - `go vet` mit und ohne Tags;
  - `store` und `client` mit Tags `gomail_dev,gomail_test`, mit `-race` und mit `GOARCH=386`;
  - `go test -tags gomail_dev,gomail_test ./...` einmal ganz, weil P3 viele Aufrufer berührt;
  - Produktionsbuild `go test ./...`.
- Mutanten nur in Kopien.

## Prüfung

Zwei Prüfer:
- **Angreifer/Krypto:** Form nie aus der Länge, fail closed, Regel 7, `bytes.Clone`;
- **Spezifikation/Tests:** PLAN-Treue Feld für Feld, Negativtests, Mutanten.
