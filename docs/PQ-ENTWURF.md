# Post-Quanten-Umstellung: Bestandsaufnahme und Entwurf

Fassung 5, Stand 08.12.2026. Auftrag 50 (`docs/tasks/50-pq-analyse.md`) mit den Nacharbeiten 50b (`docs/tasks/50b-pq-entwurf-nacharbeit.md`), 50c (`docs/tasks/50c-pq-entwurf-fassung3.md`), 50d (`docs/tasks/50d-pq-entwurf-fassung4.md`) und 50e (`docs/tasks/50e-pq-entwurf-fassung5.md`). Fassung 1 ist 4999fea, Fassung 2 ist b2d5242, Fassung 3 ist cf1c8e5, Fassung 4 ist 3056758. Anlass ist die Anweisung des Auftraggebers vom 08.12.2026: „unbedingt auch auf quanten secure crypto umstellen“. Dieses Dokument ändert weder Code noch Spezifikation. Es ist die Grundlage, auf der die Umsetzung in Pakete geschnitten wird.

Zeilenangaben `pfad:zeile` beziehen sich auf den Basiscommit 6649c89. Der Code ist in 4999fea, b2d5242, cf1c8e5 und 3056758 unverändert. GOROOT-Angaben gelten für go1.27.5; `crypto/hpke` ist in go1.26.10 und go1.27.5 byte-gleich (`diff -r` leer). Größen in Byte sind aus den Kodierregeln von 3.6 berechnet. Ein Wegwerfprogramm mit einer Kopie des Pakets `rec` hat sie unter go1.27.5 nachgeprüft, ebenso die API-Aussagen zu `crypto/hpke` und `crypto/mldsa`. Das Programm liegt nicht im Repository.

**Kennzeichnung.**
- **[A]**: Entscheidung des Auftraggebers vom 08.12.2026 (ORCHESTRATION Abschnitt 18), dazu E9 bis E11 (5.1).
- **[O]**: Entscheidung des Orchestrators aus den Nacharbeiten 50b (O1 bis O7), 50c (O8 bis O10, E12, E13) und 50d (O11 bis O13), zur Prüfung durch den Auftraggeber (5.2).
- **[V]**: Vorschlag dieses Entwurfs. P0 legt ihn fest. Wo er eine Abwägung enthält, die dem Auftraggeber zusteht, steht er zusätzlich in 5.3.

**Abkürzungen.**
- S1, S2 = Suite 1, Suite 2 nach PLAN 3.5.
- CRQC = ein Quantenrechner, der X25519 und Ed25519 bricht.
- HNDL = „harvest now, decrypt later“: heute kopieren, später entschlüsseln.
- Hybrides KEM = MLKEM768-X25519 (X-Wing) nach `crypto/hpke`.
- Hybride Signatur = Ed25519 und ML-DSA-65 nach 2.4.
- Hybrider Benutzer = Benutzer, dessen `user.rec` einen ML-DSA-Root trägt (2.2).
- Hybrider Pin, hybride Plattform = Pin, dessen Identitäten und Zeugen ML-DSA-Schlüssel tragen (2.10, Regel 9).
- „Phase 0“ = die Pakete `rec`, `keys`, `shamir`, `envelope` (`docs/tasks/00-vorgaben.md`).
- Offene Fragen heißen PQ-Q1 bis PQ-Q25 (Abschnitt 7), Entscheidungen E9 bis E13 (Abschnitt 5; E1 bis E8 aus Fassung 1 sind durch A1 bis A6 ersetzt), Haltepunkte HP1 bis HP30 (Abschnitt 8).

---

## 0. Kurzfassung

1. **HNDL-gefährdet ist alles, was im Datenverzeichnis liegt.** Jeder Empfängereintrag einer `.gml`-Datei ist heute eine DHKEM(X25519)-Kapselung. `content_pub` und `meta_pub` stehen offen in `epoch.rec`, in `content.pub`/`meta.pub` und im Transparenzlog. Ein CRQC berechnet daraus den privaten Epochenschlüssel und liest jede Datei der Epoche, ohne eine Verpackung anzufassen. Signaturen sind nur zur Zeit des Angriffs gefährdet. Eine gefälschte Generation kann aber Vertraulichkeit kosten (1.6).
2. **Es gibt keinen Bestand [A].** Das System ist nicht produktiv. Deshalb gibt es weder Aufrüstbefehl noch Migration. Neue Benutzer, Generationen, Wiederherstellungsempfänger und Plattformschlüssel sind von Anfang an hybrid. Suite 1 bleibt lesbar, Phase-0-Vektoren bleiben byte-gleich [A].
3. **Eine neue Suite für beides [O]:** Suite 2 = HPKE mit `MLKEM768X25519` (KEM-ID 0x647a), HKDF-SHA256, AES-256-GCM und **hybride Signatur Ed25519 + ML-DSA-65** aus `crypto/mldsa` (Go 1.27.5). Es gibt keine Suite 3. Das Format der Suite 2 ist von Anfang an vollständig.
4. **Hybride Signatur [O]:**
   - Beide Teile signieren `"gomail/v1/hsig/" || Kurzname || 0x00 || Bytes`. ML-DSA bekommt den festen Kontext `gomail/v1/hsig`.
   - Kodierung: `Ed25519 || ML-DSA-65`, 3.373 Byte.
   - Deterministisch als Pflicht beim Signieren [V]; der Prüfer kann das nicht erzwingen.
   - Der Ed25519-Teil gilt nie als Signatur alter Form, weil sich das Präfix unterscheidet.
   - Hat ein Unterzeichner einen hybriden Schlüssel, gilt von ihm nur eine hybride Signatur, ohne Ausnahme (E9 (D) [A], 2.5).
5. **Eine Generation trägt beide hybriden Schlüssel [O]:**
   - den hybriden Entpackschlüssel (Feld 7 von `user-gen`, 1.216 Byte);
   - den ML-DSA-Identitätsschlüssel (Feld 8, 1.952 Byte).
   - Beide sind deterministisch aus dem Seed abgeleitet, mit eigenen Labels und über `NewPrivateKey` (2.2).
6. **Keine neuen Epochen der Suite 1 (E9 (D) [A]), durchgesetzt über die Plattform [O8]:**
   - Ein Log mit hybridem Pin nimmt nur hybride Benutzer und nur Epochen der Suite 2 an, ein Log mit nicht hybridem Pin nur nicht hybride Benutzer und nur Epochen der Suite 1 (Regel 9). Ein Pin ist ganz hybrid oder gar nicht.
   - Eine Epoche, die einen hybriden Benutzer nennt, hat Suite 2 (Regel 6); eine Epoche der Suite 2 nennt nur hybride Benutzer (Regel 5). Gemischte Epochen gibt es nicht.
   - Ob ein Benutzer hybrid ist, steht unveränderlich in seinem `user.rec` im Log. Wiederherstellungsempfänger sind ab Version 1.5 immer hybrid.
   - Geprüft wird ohne Stichtag im gemeinsamen Log-Zustand (`translog/state.go`), also im Server-Log, im Prüfindex des Clients und vor jeder Zustellung (P3b).
   - Alte Test- und Entwicklungsplattformen mit nicht hybridem Pin bleiben ganz in Suite 1. Eine hybride Plattform entsteht nur durch eine neue Zeremonie, mit neuem Datenverzeichnis und eigenem Log (O12, 2.16).
7. **Berichtigung zu Fassung 1:** `Bytes()` des hybriden privaten Schlüssels gibt den **internen** Seed ohne Kopie zurück (GOROOT `crypto/hpke/pq.go:318-323`, selbst nachgeprüft). Jeder Aufrufer kopiert mit `bytes.Clone`, bevor er überschreibt (2.3).
8. **API von `keys` und `envelope` nur additiv (2.15).** Neue Typen, Felder und Funktionen kommen neben die bestehenden. `SealOptions.Suite` mit dem Nullwert lässt Suite 1 unverändert.
9. **Grenzen je Suite [A], Werte [V] (2.14):**
   - Trailer 4 KiB;
   - Baumkopf 96 KiB;
   - Pin 640 KiB als Lesegrenze für jeden Pin, 64 KiB für einen nicht hybriden Pin nach dem Dekodieren;
   - höchstens 64 Generationen je hybridem Benutzer bei unverändert 512 KiB für `user.rec`;
   - `epoch.rec` bleibt mit höchstens 52.252 Byte unter 64 KiB.
10. **Schnitt (Abschnitt 4) [O11]:**
   - Reihenfolge P0 → P1 → P2 → P3 → P3b → P6 → P7 → P7b → P5 → P4 → P8 → P9, streng nacheinander.
   - P0 Spezifikation; P1 bis P3 Grundlagen (`keys`, `envelope`, `store`); P3b gemeinsamer Log-Zustand [O9].
   - Danach die hybride Testplattform: P6 Zeugen, P7 Zeremonie und `testenv`, P7b Benutzer in der Form des Pins. Dann P5 und P4 (Postfachdaten in Client und Server), P8 Aktivierung im Betrieb, P9 Betrieb und Messung.
   - Bis P8 erzeugt kein Befehl im Betrieb eine hybride Form, und kein Befehl kommt hinzu oder ändert seine Optionen. Der einzige Schalter ist die Form des Pins, und einen hybriden Pin erzeugt im Betrieb erst P8. Kleinere Betriebsfolgen vor P8 (P3: `recovery-pub` ohne Feld 4; P3b: Neuaufbau des Prüfindex, Lesegrenze des Pins, `witnesses.rec` anderer Form als der Pin) nennt die Tabelle „Was nach jedem Schritt gilt“ (Abschnitt 4).
   - Jeder Schritt lässt das Modul grün, einschließlich `internal/e2e` und der Läufe mit Build-Tags; gekoppelte Konstanten und Pflichtfelder liegen im selben Paket [O10]. Bis ein späteres Paket eine hybride Form prüfen kann, lehnen frühere sie ab [O13].
   - Alle außer P9 bekommen zwei Prüfer. Die Werkzeugkette ist Auftrag 53.

### 0.1 Geprüfte Fakten zur Werkzeugkette

| Aussage | Befund | Beleg |
|---|---|---|
| `crypto/hpke` hat `MLKEM768X25519()`, KEM-ID 0x647a | bestätigt, in 1.26.10 und 1.27.5 byte-gleich; eine Kapselung aus 1.26.10 entschlüsselt unter 1.27.5 (Prüfung 50-1) | `crypto/hpke/pq.go:20-43`, `kem.go:46-70` |
| Kapselung 1.120 Byte, öffentlicher Schlüssel 1.216 Byte | bestätigt: 1.088 + 32 bzw. 1.184 + 32 | `pq.go:109-111,164-180`, `crypto/mlkem/mlkem.go:19-37` |
| privater Schlüssel des hybriden KEM | 32-Byte-Seed. `NewPrivateKey(seed)` ist deterministisch. **`Bytes()` gibt das interne Slice zurück, keine Kopie.** Nach dem Nullen des Rückgabewerts liefert ein zweites `Bytes()` 32 Nullbytes. | `pq.go:254-281,318-323`; selbst nachgeprüft |
| `DeriveKeyPair` | vorhanden: SHAKE256 `labeledDerive`, danach `NewPrivateKey`. Liefert ein anderes Paar als `NewPrivateKey` mit derselben Eingabe. | `pq.go:305-312` |
| Testvektoren für 0x647a | nur (KDF 1, AEAD 3) und (KDF 0x11, AEAD 3); **keiner für (0x647a, HKDF-SHA256, AES-256-GCM)** | `crypto/hpke/testdata/hpke-pq.json` (13 Vektoren, zwei mit `kem_id` 25722) |
| `crypto/mldsa` ab Go 1.27 | vorhanden in 1.27.5, Einzelheiten in der Liste unter der Tabelle; in 1.26.10 gibt es ML-DSA nur intern | GOROOT 1.27.5 `crypto/mldsa/mldsa.go:18-27,86-93`, `mldsa_fips140v1.26.go:43,90,105,128,215`, `crypto/internal/fips140/mldsa/mldsa.go:337-341`; selbst nachgeprüft |
| Build gegen das FIPS-Modul v1.0.0 | `crypto/mldsa` ist dort nur ein Rumpf, jede Funktion liefert einen Fehler | `mldsa_fips140v1.0.go:5,18-20` (PQ-Q18) |
| Werkzeugkette und Module | Wechsel auf Go 1.27.5 ist Auftrag 53 [A]. `golang.org/x/crypto` bleibt v0.58.0 [O]: die Angabe v0.60.0 im Auftrag 50 ist gegenstandslos. In v0.58.0 kommt ML-DSA nur in `ssh/mldsa.go` vor, mit `//go:build go1.27 && !fips140v1.0`. | `go.mod:6`; `x/crypto@v0.58.0/ssh/mldsa.go:5` |
| Phase 0 unter 1.27.5 | `go test ./internal/{keys,envelope,rec,shamir}/...` grün, Vektoren byte-gleich (Prüfung 50-1) | – |
| Format der Baumköpfe | `x/mod/sumdb/note` kennt nur Ed25519 (Algorithmus 1). `Verifier` und `Signer` sind Schnittstellen. Keine Längengrenze je Signaturzeile, höchstens 100 Signaturen je Note. | `x/mod@v0.42.0/sumdb/note/note.go:192-213,232,550-560` |
| reproduzierbarer Zufall in Tests | `testing/cryptotest.SetGlobalRandom` gibt es seit 1.26. Go sagt aber nicht zu, wie Algorithmen Zufall verbrauchen. | GOROOT `testing/cryptotest/rand.go:33-45` |
| TLS (für später, 5.1) | `crypto/tls` nutzt `X25519MLKEM768` standardmäßig | GOROOT `crypto/tls/defaults.go` |

`crypto/mldsa` in Go 1.27.5 im Einzelnen:

- `MLDSA65()`, `PrivateKeySize` 32;
- `MLDSA65PublicKeySize` 1.952, `MLDSA65SignatureSize` 3.309;
- `NewPrivateKey(params, seed)` ist deterministisch;
- `PrivateKey.Bytes()` gibt eine Kopie;
- `Sign` ist hedged: der `io.Reader` wird ignoriert, der Zufall kommt aus dem internen DRBG wie bei `crypto/rand`;
- `SignDeterministic` ist vorhanden;
- `Options.Context` hat höchstens 255 Byte. Ein abweichender oder fehlender Kontext prüft nicht, 256 Byte werden abgelehnt.

### 0.2 Rahmen dieser Fassung

| Nr. | Vorgabe | Quelle | wo umgesetzt |
|---|---|---|---|
| A1 | Beides, Go 1.27: erst hybrides KEM, dann hybride Signaturen Ed25519 + ML-DSA-65 mit `crypto/mldsa`, keine Fremdbibliothek | [A] | 2, 4 |
| A2 | Phase 0 additiv änderbar. Phase-0-Vektoren byte-gleich, neue Suite mit neuen Vektoren, bestehende Daten lesbar. | [A] | 2.15 |
| A3 | Kein Bestand, keine Migration, kein Aufrüstbefehl. Neue Generationen von Anfang an hybrid. | [A] | 2.16 |
| A4 | Wechsel automatisch auf die höchste Suite aller Empfänger, mit Warnung, ohne automatisches Entfernen | [A] | 2.8 |
| A5 | Altbestand hinnehmen und dokumentieren | [A] | 2.17, 6 |
| A6 | Grenzen der Stufe 2 je Suite anheben; Grenzen und Vektoren der Suite 1 bleiben | [A] | 2.14 |
| E9 | (D): keine neuen Epochen der Suite 1, keine Ausnahme bei Signaturen | [A], nach Fassung 2 | 2.5, 2.8 |
| E10 | (a): `user.rec` bleibt bei 512 KiB, höchstens 64 hybride Generationen | [A], nach Fassung 2 | 2.14 |
| E11 | (a): Zeugen mit eigenem hybridem Format, `gomail-witness` wird angepasst | [A], nach Fassung 2 | 2.10 |
| O1 | Keine Migration, E5 entfällt, Einführung und Wechsel vereinfacht; S1 für neue Daten nicht mehr erzeugt, sobald alle Empfänger hybrid sind (mit E9 (D) und O8: auf einer hybriden Plattform nie) | [O] | 2.8, 2.16 |
| O2 | Eine Suite 2 mit KEM und Signatur, keine Suite 3; Umsetzung in Stufen, Format vollständig | [O] | 2, 4 |
| O3 | Eine Generation trägt beide hybriden Schlüssel, beide aus dem Seed mit eigenen Labels, `NewPrivateKey` | [O] | 2.2 |
| O4 | Hybride Signatur mit eigenem Präfix, festem Kontext, fester Kodierung, nicht trennbar, Regel gegen Herabstufung; deterministisch oder randomisiert begründet | [O] | 2.4, 2.5 |
| O5 | Regel 6 prüfbar; Wiederherstellungsempfänger so, dass Regel 5 prüfbar ist; einfachster prüfbarer Weg | [O] | 2.8 |
| O6 | Hybride Vertrauensanker aus der Zeremonie; konkrete Grenzen je Suite | [O] | 2.10, 2.14 |
| O7 | Go 1.27.5 (Auftrag 53), `x/crypto` v0.58.0, fester S2-Vektor Pflicht | [O] | 0.1, 4 |
| O8 | E9 über die Plattform durchsetzen, nicht über einen Stichtag: hybrider Pin nur hybride Benutzer und Suite 2, nicht hybrider Pin wie bisher nur Suite 1; Regel 6 prüfbar neu | [O], 50c | 2.5, 2.8, 2.10 |
| O9 | Paket P3b „gemeinsamer Log-Zustand“ direkt nach P3; Form der Signatur immer aus dem schon geprüften Schlüssel | [O], 50c | 2.13, 4 |
| O10 | Jeder Schritt lässt das Modul grün; gekoppelte Konstanten und Pflichtfelder im selben Paket | [O], 50c | 4 |
| O11 | Schnitt der Stufe 2: hybride Testplattform vor P4 und P5; Aktivierung im Betrieb nur in P8; Modul einschließlich `internal/e2e` in jedem Schritt grün; Abweichung von A1 in 5.3 | [O], 50d | 4, 5.3 |
| O12 | Form von Zeremonie und Zeugen: auf einer bestehenden Plattform folgen alle Befehle dem Pin; `init` und `gomail-witness keygen` ab P8 nur hybrid, ohne Option; eine Form für `witnesses.rec` und `--log-key`; hybride Plattform = neues Log | [O], 50d | 2.10, 2.16, 5.3, 6 (9.2), HP29, HP30 |
| O13 | Zeugen-Aufrufer einem Paket zugeordnet; bis zur hybriden Prüfung der Gegensignaturen lehnt jede Prüfstelle einen Pin mit hybriden Zeugen ab; eine Ed25519-Gegensignatur eines hybriden Zeugen zählt nie | [O], 50d | 2.10, 2.13, 4 |

### 0.3 Änderungen gegenüber Fassung 1

- Stufe 2 ist jetzt Teil der Suite 2 und vollständig entworfen (2.4, 2.5, 2.10). Die alten Abschnitte 3.1 bis 3.4 sind in Abschnitt 3 nur noch als Begründung zusammengefasst.
- Der Weg über `device lost`, der Aufrüstbefehl, die Seed-Eingabe zum Aufrüsten und der hybride Root mit Bestätigung durch den Ed25519-Root entfallen (A3). Ebenso E5 und die Frage, ob zweimal aufgerüstet wird.
- „Überschreiben“ ist berichtigt (2.3).
- Die API ist additiv (2.15).
- Regeln 5 und 6 sind prüfbar. Wiederherstellungsempfänger sind immer hybrid (2.8).
- Neu im Bestand: `content.pub`/`meta.pub` und die Ed25519-Stellen für Stufe 2 (1.1, 1.2).
- Paketschnitt, Entscheidungen, Spezifikationstext und offene Fragen sind neu. Die Liste der Haltepunkte ist neu (Abschnitt 8).

### 0.4 Änderungen gegenüber Fassung 2 (Nacharbeit 50c)

Gezielte Nacharbeit nach den Prüfungen 50b-1 (Kryptografie und Protokoll) und 50b-2 (Spezifikation und Code) und nach den Entscheidungen E9 bis E11 des Auftraggebers. Nicht genannte Abschnitte sind unverändert.
- **E9 (D) eingearbeitet [A, O8]:** Die Ausnahme (C) entfällt. Durchgesetzt wird E9 über die Form des Pins (Regel 9), Regel 6 ist neu gefasst (2.5, 2.8, 2.9, 2.10, 2.11, 2.16, Abschnitt 6). Feld 3 (X25519) hybrider Generationen bleibt Pflicht, mit Begründung (2.7). Prüfung 50b-1, M1, N2; Prüfung 50b-2, M1.
- **Schnitt berichtigt [O9]:** Die Prüfregeln für Logeinträge liegen in `translog/state.go`. Sie kommen mit Pin-Typen, `translog.Identity` und der Kopfsignatur des Logs in das neue Paket P3b, von dem P4 bis P6 abhängen. 2.13 ist berichtigt (Prüfung 50b-1, M2; Prüfung 50b-2, M2).
- **Modul in jedem Schritt grün [O10]:** gekoppelte Konstanten und Pflichtfelder in einem Paket (Abschnitt 4; Prüfung 50b-1, N3; Prüfung 50b-2, L2).
- `anchorHash` deckt die ML-DSA-Schlüssel des Pins ab (1.3, P3b; Prüfung 50b-1, N1). Feld 5 von `user.rec` steht ausdrücklich in der Bindung nach S16 (2.7; H1).
- Ein Schema je Datensatz mit `MaxLen`, Längen je Suite nach dem Dekodieren (2.6; Prüfung 50b-2, L1). Pin immer mit 640 KiB gelesen (2.14; L3, Prüfung 50b-1, H5). Format und Grenze der Zeugenschlüsselzeile (2.10, 2.14; L4). Spezifikationstext zu 9.2, 3.7, PLAN 4 und 2.7 berichtigt (Abschnitt 6; L5). Prüfliste für P5 und P8 (Abschnitt 4; L6).
- Hinweise beider Prüfungen eingearbeitet (Prüfung 50b-1, H1 bis H5; Prüfung 50b-2, H1 bis H9). Neue Haltepunkte HP25 bis HP28, Stand von HP9, HP16, HP20 nach E9 bis E11.

### 0.5 Änderungen gegenüber Fassung 3 (Nacharbeit 50d)

Gezielte Nacharbeit nach den Prüfungen 50c-1 (Kryptografie und Protokoll) und 50c-2 (Spezifikation und Code) und nach den Entscheidungen O11 bis O13 des Orchestrators. Nicht genannte Abschnitte sind unverändert.
- **Schnitt neu [O11]** (Abschnitt 4; Prüfung 50c-1, M1; Prüfung 50c-2, M1):
  - Die hybride Testplattform (P6, P7, neues P7b) kommt vor P5 und P4, nach Weg (a) der Prüfung 50c-1.
  - Die Aktivierung im Betrieb liegt allein in P8.
  - „Grün“ schließt `internal/e2e`, Skripte und die Läufe mit Build-Tags ein. 4.2 nennt je Paket die bestehenden Tests, die sich ändern.
  - Die Abweichung von der Stufenfolge aus A1 steht in 5.3.
- **Form von Zeremonie und Zeugen [O12]** (2.10, 2.16, Text zu 9.2, HP29, HP30; Prüfung 50c-2, M2; Prüfung 50c-1, H2, H5).
- **Zeugen-Aufrufer und Zwischenstand [O13]** (2.10, 2.13, P3b, P6; Prüfung 50c-2, M3, H4; Prüfung 50c-1, N2).
- Urteilsstellen vollständig: Prüfschlüssel der Köpfe, Plattformeinträge des Prüfindex, `admitSucc`, `CheckIdentities` (2.8, P3b; Prüfung 50c-1, N1; Prüfung 50c-2, L2). Auf Log-Ebene genügt Regel 9 (2.8; Prüfung 50c-1, N3). Checkpoints in der Prüfliste (P5; Prüfung 50c-1, N4).
- 2.8 zu `Epoch.check` berichtigt (Prüfung 50c-2, L1). 5.3 vollständig; eigene Festlegungen des Verfassers als [V] gekennzeichnet (Prüfung 50c-2, L3).
- Hinweise:
  - Prüfung 50c-1: Form = Form des Pins (2.5; H1), Zeugenschlüsselzeile kanonisch und Algorithmusbyte (2.10, PQ-Q12; H3), Kopfgröße (2.10; H4), `keygen.go` in der Prüfliste (P7b; H6).
  - Prüfung 50c-2: `envelope_test.go:399` bleibt (2.15; H1), `translog/doc.go` (P3b, P6; H2), `.pub`-Vergleiche (2.7; H3), Zwischenstand der Zeugen (2.10; H4).
- Neue Haltepunkte HP29 und HP30; HP11, HP24, HP25 und HP26 angepasst.

### 0.6 Änderungen gegenüber Fassung 4 (Nacharbeit 50e)

Enge Nacharbeit nach den Prüfungen 50d-1 (Kryptografie und Protokoll, abnahmefähig) und 50d-2 (Spezifikation und Code, abnahmefähig mit M1). Nicht genannte Abschnitte sind unverändert.
- **Tests von P8 vollständig (Prüfung 50d-2, M1)** (4.2, P8):
  - `witness.Keygen` bleibt dauerhaft Ed25519; P8 stellt nur `cmd/gomail-witness/main.go:87` auf `KeygenHybrid` um, `internal/witness/key.go` ist nicht mehr in P8. Die Tests von `internal/witness` und `internal/loghttp` bleiben damit grün (2.10, Vorgaben 3 und 5).
  - Nachgetragen: `TestCeremony` (`main_test.go:357-358,397-398`), `staleIngest` (`runbook_test.go:388-431`), `UnlockOptions` in `runbook_test.go:766,812` und `revoke21c_test.go:276-279`, `signHead` (`revoke21c_test.go:32-90`), `TestProgramsRefuse` (`cli_test.go:298-322`), `main_test.go:598`.
  - Pfad berichtigt: `internal/e2e/succession_test.go`; `startWitnessGen` behält beide Formen.
  - Vollständige Suche nach `note.NewVerifier`, `ReadKey`, `.Verify(pin.Pub…)`, `Keygen`, `InitDev`, `init --dev` und `parseWitness` in allen Tests, jeder Fund einem Paket zugeordnet (4.2).
- **Niedrige Funde der Prüfung 50d-2:** `client.go` (`ingestKey`) in P5 (L1); Läufe nach HANDOFF in der Fassung nach 53b (Vorgabe 2; L2); Grenze der Köpfe je Form, `MaxHeadNote` bleibt 16 KiB, vollständige Liste der Prüfstellen (2.14, P6, 4.2; L3).
- **Algorithmusbyte (Prüfung 50d-1, N1):** 0xff mit fester Kennung `gomail/v1/note/ed25519-mldsa65` nach C2SP „signed-note“, Register berichtigt und nachgelesen, Längen nachgerechnet (Zeile 2.699 bis 2.762 Zeichen, private Zeile höchstens 214) (2.10, 2.14, PQ-Q12, Abschnitt 6).
- **Zwischenstände (Prüfung 50d-1, N2 bis N4):**
  - `gomail-server` lehnt bis P4 jeden hybriden Pin ab, an der Form des Pins; die Formregel für `witnesses.rec` kommt schon mit P3b; P4 vergleicht in `ingest.go:213` den vollen Schlüssel (2.10, Vorgabe 4, P3b, P4).
  - Der Client sperrt von P7b bis P5 unter hybridem Pin jede Postfach- und Generationsoperation; bestehende Ed25519-Funktionen, die die Form sehen, lehnen hybride Eingaben ab (Vorgaben 4 und 5, 2.15).
  - Vergleichsstellen `ceremony/pin.go:106-121`, `cmd/gomail-server/init.go:195-209`, `translog/impl.go:951-962` und `publish.go:713` zugeordnet (2.8, 2.10, P3b).
- **Hinweise:**
  - Prüfung 50d-1: Eindeutigkeit beider Teile hybrider Zeugen (2.10, P3b, P6; H1); „bis P8 wie heute“ genau gefasst, Betriebsfolgen vor P8 in der Tabelle (0, Abschnitt 4; H2); `UnlockOptions` mit der Form des Pins (2.10, P7; H3); `succeed` mit Zeugen anderer Form (P7, P8; H4); Aufrufer von `Key.Verifier` (2.10; H5); C2SP 0x06 (PQ-Q12; H6).
  - Prüfung 50d-2: `revoke21c_test.go:32-90` (H1), `TestProgramsRefuse` (H2), `main_test.go:598` (H3), Warnung und `TestPtyKeygen` (P8; H4), Betriebsfolgen vor P8 (H5), Grenze vier Umsetzer (4.1; H6), `anchorHash` in P0, `publish.go:713`, Konstruktor `witnesses.go:53` (HP26, 2.10; H7). Der Fall „hybrider Pin über bestehendem Datenverzeichnis“ wird wegen der Sperre in P4 statt in P3b getestet.

---

## 1. Bestand

Gesucht wurde in allen Nicht-Testdateien unter `internal/` und `cmd/` nach:
- `crypto/ecdh`, `crypto/hpke`, `crypto/ed25519`, `crypto/hkdf`, `mlkem`;
- `keys.Sign`/`keys.Verify`, `note.NewEd25519*`;
- Schemafeldern fester Länge 32 oder 64, `bytes32`, `PublicKeySize`, `SignatureSize`, `SeedSize`;
- allen `"gomail/v1/…"`-Literalen und `Suite1`/`ExpectedSuite`.

Tests und `testdata/gen` sind nur genannt, wo sie Vektoren erzeugen. Die Prüfung 50-2 hat diese Suche unabhängig wiederholt. Ihre Ergänzungen sind eingearbeitet.

### 1.1 Schlüsseleinigung: X25519 und DHKEM(X25519)

| Stelle | Funktion | Datensatz, Datei | Ausgesetzt |
|---|---|---|---|
| `internal/envelope/seal.go:22-27` | `Recipient.PublicKey *ecdh.PublicKey` | Empfängerteil jeder `.gml` | HNDL |
| `internal/envelope/seal.go:137` | `NewWriter`: Empfänger muss X25519 sein | – | – |
| `internal/envelope/seal.go:168` | Präambel mit fest `Suite1` | Präambel (3.1) | – |
| `internal/envelope/seal.go:174-187` | `hpke.NewDHKEMPublicKey`, `hpke.NewSender(…, HKDFSHA256, AES256GCM, wrapInfo)` | `enc`, `wrapped_key` | HNDL |
| `internal/envelope/open.go:15-20` | `RecipientKey.PrivateKey *ecdh.PrivateKey` | – | – |
| `internal/envelope/open.go:52,70-80` | `Decrypt`: Kurvenprüfung, `hpke.NewDHKEMPrivateKey`, `hpke.NewRecipient`, `Open` | – | – |
| `internal/envelope/parse.go:51,55` | `Parse` lehnt jede Suite außer 1 ab | Präambel | – |
| `internal/envelope/envelope.go:124-142` | `Suite`, `Suite1`, `CheckSuiteTransition` (Regel 3 aus 3.5) | – | – |
| `internal/envelope/envelope.go:311-317` | `RecipientSchema`: `enc` fest `encSize` = 32 (Zeile 78), `wrapped_key` fest 48 (Zeile 79) | `gomail/v1/rec/recipient` | HNDL |
| `internal/keys/derive.go:81-92` | `x25519Key`: HKDF-Ausgabe an `ecdh.X25519().NewPrivateKey` | – | – |
| `internal/keys/derive.go:127-133` | `UserRoot.UnwrapKey(gen)` | Entpackschlüssel je Generation (2.2) | HNDL über `unwrap_pub` |
| `internal/keys/cert.go:114-121,125-132,172-174,224` | `GenerationCertSchema` Feld 3 `unwrap_pub` fest 32, Prüfung auf X25519 | `gomail/v1/rec/user-gen`, in `user.rec` und im Log | öffentlicher Schlüssel; HNDL über Verpackungen |
| `internal/keys/keystore.go:91-95,99-103,186-190,315` | `KeystoreContentSchema` Feld 3 `unwrap_priv` fest 32, `Keystore.Unwrap *ecdh.PrivateKey` | `~/.config/gomailctl/keystore` | lokal, AES-256-GCM/Argon2id, nicht HNDL |
| `internal/store/epoch.go:95-109,118-119,138,276-281` | `EpochSchema` Felder 6, 7 `content_pub`, `meta_pub` fest 32; `Epoch.check` verlangt X25519; `DecodeEpoch` | `epochs/<n>/epoch.rec`, im Log | **HNDL, kritisch**: öffentlich und dauerhaft im Log |
| `internal/store/store.go:489-546` | `WriteEpoch`/`writeEpochKeys`: Kopien von Feld 6 und 7 als `epochs/<n>/content.pub` und `meta.pub` (PLAN 4); Tests prüfen sie (`store_test.go`, `client/review_test.go`, `invalid_epoch_test.go`) | `content.pub`, `meta.pub` | **HNDL, kritisch** wie `epoch.rec` |
| `internal/store/epoch.go:136-137` | `Epoch.check`: nur `Suite1` | `epoch.rec` Feld 5 | – |
| `internal/store/records.go:48-54,57-63,66-75,77-97` | `EpochKeysSchema`: `content`, `meta`, `index` je 32; `EpochKeys.Encode` (`Bytes()`, dann `Wipe`, Zeilen 70-73); `DecodeEpochKeys` mit `ecdh.X25519().NewPrivateKey` (87, 90) | Klartext von `members/<id>.wrap`, `recovery.wrap` | HNDL (über die Verpackung) |
| `internal/store/records.go:118-121` | `EpochKeys.Matches`: öffentliche Schlüssel gleich `epoch.rec` | – | – |
| `internal/store/recovery.go:37-41,47-51,53-61,78,117-137` | `RecoveryPubSchema` Feld 2 `unwrap_pub` fest 32; `WriteRecoveryPub` ersetzt nie eine Datei derselben `recovery_id` | `gomail/v1/rec/recovery-pub` | HNDL über `recovery.wrap` |
| `internal/store/chain.go:118` | `CheckSuiteTransition` in der Kettenprüfung | Epochenkette | – |
| `internal/client/mailbox.go:103-106` | `newMember.unwrap *ecdh.PublicKey` | – | – |
| `internal/client/mailbox.go:250-254,268` | `createEpoch`: `ecdh.X25519().GenerateKey`, `Suite: envelope.Suite1` | neue `epoch.rec` | HNDL |
| `internal/client/mailbox.go:546-561` | `prepareMailbox`: dasselbe für Epoche 1 | – | HNDL |
| `internal/client/mailbox.go:68,368` | `sealMeta`, `sealWrap` | `meta.gml`, `members/<id>.wrap` | HNDL |
| `internal/client/mailbox.go:1574,1638,1997` | `openOwnWrap`, `readOwnWrap` (`RecipientKey` mit `ks.Unwrap`), `openUserMetaChecked` | – | – |
| `internal/client/members.go:114-131,155` | `currentGeneration` liefert `*ecdh.PublicKey`; `resolveMembers` (Wiederherstellungsempfänger) | – | – |
| `internal/client/keygen.go:128-135` | Generation 1: `UnwrapKey(1)`, `NewGenerationCert` | `user.rec` | – |
| `internal/client/devicelost.go:441-448,639-669,1228,1257-1265,1362,1566` | `seedGenerations`, `nextGeneration` (`NewGenerationCert` in 657), `sealOwn`, `cachedGeneration`, `checkTemplate` (Suite der Verpackung = Suite der Epoche), `reissueRecovery` | – | – |
| `internal/client/restore.go:118-125`, `internal/client/client.go:781` | Abgleich der abgeleiteten Schlüssel mit `user.rec` | – | – |
| `internal/client/recovery.go:31,56,64,73-80,162,318,348` | `RecoveryKeygen` (`UnwrapKey(RecoveryGen)`), `confirmedRecovery` (nur bestätigte Bytes je `rid`), `SetRecovery`, `RecoverRead` | `recovery-pub` | – |
| `internal/client/index.go:522,583`, `flags.go:186`, `read.go:254,660,724` | Segmente, Metadaten nach Flag-Änderung, Prüfung Suite der Datei = Suite der Epoche | `index/<n>/*.gml`, `meta.gml`, `pending/` | HNDL |
| `internal/client/inspect.go:103` | Ausgabe der Suite | – | – |
| `internal/ingest/delivery.go:413,710,772` | Server verschlüsselt Mail (`ContentPub`), Metadaten und Begriffslisten (`MetaPub`) | `mail.gml`, `meta.gml`, `pending/<n>/*.gml` | HNDL |
| `internal/ingest/queue.go:25,41` | `job.metaPub`, `batch.metaPub *ecdh.PublicKey` | – | – |
| `internal/testenv/testenv.go:468-472,616-648` | Testumgebung: Generationen, `ForgeEpoch` | – | – |

Die Plattform (`ceremony`, `cmd/gomail-ceremony`, `witness`, `translog`) hat keine Schlüsseleinigung.

### 1.2 Signaturen: Ed25519

Alle Signaturen über Datensätze und `.gml`-Dateien laufen durch `keys.Sign` (`internal/keys/cert.go:86-95`) und `keys.Verify` (`cert.go:99-108`). Die Nachricht ist `"gomail/v1/sig/" || Kurzname || 0x00 || Bytes` (`cert.go:74-83`). Die Kurznamen stehen in `cert.go:22-47`. Das ist der zentrale Ansatzpunkt der hybriden Signatur (2.4).

| Kurzname (3.7) | signiert in | geprüft in | Datensatz, Signaturfeld | Schlüssel |
|---|---|---|---|---|
| `platform-cert` | `keys.NewPlatformCert` `cert.go:315` | `cert.go:405` | `PlatformCertSchema` `cert.go:291-298` (`pub` 32, `sig` 64) | Plattformidentität |
| `platform-succ` | `cert.go:443` | `cert.go:518` | `PlatformSuccessionSchema` `cert.go:424-429` | vorige Identitätsgeneration |
| `user-gen` | `cert.go:135-154` | `cert.go:243-258`, `VerifyGenerationChain` `cert.go:260` | `GenerationCertSchema` `cert.go:114-121` (`identity_pub` 32, `sig` 64) | Benutzer-Root |
| `user` | `store/user.go:89` | `store/user.go:107` | `UserSchema` `user.go:21-26` (`root_pub` 32, `sig` 64) | Benutzer-Root |
| `epoch` | `store/epoch.go:224` | `store/epoch.go:250` | `EpochSchema` Feld 13 | Identität des Mitglieds |
| `address` | `store/records.go:1017` | `records.go:1038` | `AddressSchema` `records.go:973-979` | Admin |
| `checkpoint` | `store/checkpoint.go:86` | `checkpoint.go:100` | `CheckpointSchema` `checkpoint.go:31-40` | Identität |
| `wrap-accept` | `store/accept.go:65` | `accept.go:79` | `WrapAcceptSchema` `accept.go:20-27` | Identität |
| `invite` | Kurzname in der Liste; signierte Einladungen sind nicht gebaut (Q2, AUDIT 1.3) | – | – | Admin |
| `mail`, `meta`, `pending`, `wrap`, `index` | `envelope/seal.go:360` (`Writer.Close`) | `envelope/open.go:31-46` | `TrailerSchema` `envelope.go:389-394` (`sig` 64), `SignedSchema` `envelope.go:441-447` | Ingest oder Identität |

Außerhalb von 3.7 und weitere Stellen mit Ed25519-Schlüsseln oder festen Längen:

| Stelle | Was | Format |
|---|---|---|
| `internal/translog/head.go:258-264,276-300` | Baumköpfe: `NewLogVerifier`, `NewLogSigner`, `ed25519.Sign` | `x/mod/sumdb/note`, Algorithmus 1 |
| `internal/translog/verifier.go:335,1011,1031` | Längenprüfung der Identitäten im Pin; Prüfschlüssel der Zeugen (`note.NewEd25519VerifierKey`) | – |
| `internal/translog/operator.go:119,294` | Prüfschlüssel aus Ingest-Zertifikaten (Köpfe signiert der Ingest-Schlüssel) | dto. |
| `internal/translog/impl.go:1210-1274` | Schlüsseltabelle der Identitäten und Zertifikate | – |
| `internal/translog/state.go:263-295` | Längenprüfung gespeicherter Schlüssel im Prüfindex (32 Byte) | Prüfindex im Client |
| `internal/witness/key.go:84-89` | Schlüsseldatei des Zeugen: Algorithmusbyte 1 und 32-Byte-Seed | eigene Datei, `MaxKeyFile` 512 (`witness/witness.go:233`) |
| `internal/witness/witnesses.go:45,91,133`, `store/records.go:575-578` | Zeugenliste `witnesses.rec`, `WitnessSchema` `pub` 32 | Datensatz ohne Signatur |
| `internal/store/records.go:582-585,617-626,784,809,826` | Pin: `PlatformIdentitySchema` `pub` 32, `PlatformPinSchema` Feld 2 `pub` 32, Längenprüfungen | Pin, unsigniert, außerhalb der Plattform verteilt |
| `internal/store/records.go:514-539` | private Plattformschlüsseldatei (32-Byte-Seed Ed25519) | `gomail/v1/rec/platform-key` |
| `internal/store/store.go:412` | Vergleich des Zertifikatsschlüssels | – |
| `internal/keys/derive.go:71-79,113-117,119-125,151-173` | Ableitung Root, Identität, Plattform-Identität, Admin, Ingest mit `ed25519.NewKeyFromSeed` | – |
| `internal/ingest/ingest.go:49,89-90,187`, `ingest/selfcheck.go:34-65` | Ingest-Schlüssel des Servers, Selbstprüfung der Signaturen | – |
| `internal/client/accept.go:381-429` | `revokedKey`, `wrapSignerKey`, `seedProof` | – |
| `cmd/gomail-server/checks.go:49`, `cmd/gomail-server/main.go:638` | Prüfung der Plattformschlüssel beim Start, Log-Prüfschlüssel | – |
| `cmd/gomail-ceremony/main.go:488,492` | öffentliche Zeugendatei: Algorithmusbyte 1 und 32 Byte; Prüfschlüsselzeile | – |
| `cmd/gomail-ceremony/main.go:452,472-495` | `maxVerifierKey` = 256 begrenzt einen Wert von `--witness` vor dem Dekodieren; `parseWitness` nimmt nur Algorithmus 1 mit 32 Byte (`NewEd25519VerifierKey`) | Zeugenschlüsselzeile `<name>+<hash>+<base64>` (Ausgabe von `gomail-witness keygen`) |
| `internal/witness/key.go:29-47,52-99` | `Keygen` (`note.GenerateKey`), `loadKey` (`note.NewSigner`, Algorithmusbyte 1 und 32-Byte-Seed) | Schlüsseldatei `PRIVATE+KEY+<name>+<hash>+<base64>` |
| `internal/witness/witness.go:402-422` | `logVerifiers`: `note.NewVerifier` für jeden Wert von `--log-key` | Prüfschlüsselzeile des Logs |
| `internal/store/store.go:390-413`, `ceremony/init.go:53,206,433`, `ceremony/initdev_dev.go:150,165` | Plattformdateien `platform/{identity,admin,ingest}-<gen>.pub` (PLAN 4): 32 Byte roh, geschrieben von der Zeremonie, verglichen mit dem Zertifikat | – |
| `internal/ceremony/init.go:34-40`, `unlock.go:78-101`, `publish.go:445-1064`, `pin.go:81`, `api.go:350,401`, `ceremony.go:77,91`, `files.go:160`, `revoke.go:117`, `initdev_dev.go:138-217` | Zeremonie: Ableitungen, Zertifikate, Nachfolgen, Pins, Schlüsseldateien, Prüfung der Plattformdateien | – |
| `internal/testenv/testenv.go:178` | Testumgebung: Zeugenschlüssel (1 + 32 Byte) | – |

### 1.3 HKDF-Kontexte und andere feste Bezeichner

| Bezeichner | Stelle | Zweck | Suite 2 |
|---|---|---|---|
| Salt `gomail/v1/user-seed`, `gomail/v1/platform-root` | `keys/derive.go:14-15,32-41` | HKDF-Extract aus dem Seed | bleibt |
| Labels `gomail/v1/user/{root,identity,unwrap}`, `gomail/v1/platform/{identity,admin,ingest}` | `keys/derive.go:17-22,47-64` | HKDF-Expand, 32 Byte | bleiben; **neue Labels** (2.2) |
| HPKE-`info` `gomail/v1/wrap` ‖ 0x00 ‖ Typ ‖ ID ‖ Generation | `envelope.go:81,467-473` | HPKE-Schlüsselplan | bleibt |
| AAD `gomail/v1/aad/wrap`, `gomail/v1/aad/block` | `envelope.go:82-83,477-484` | SHA-256 über Präambel und Kopf | bleibt; die Präambel enthält die Suite |
| HKDF `info` `gomail/v1/content`, Salt `nonce_prefix` | `envelope.go:84`, `seal.go:229-244` | Inhaltsschlüssel | bleibt |
| `gomail/v1/sig/` | `keys/cert.go:22` | Präfix der Signaturdomänen (3.7) | bleibt; dazu `gomail/v1/hsig/` (2.4) |
| `gomail/v1/aad/keystore` | `keys/keystore.go:42` | AAD des Schlüsselspeichers | bleibt |
| `gomail/v1/work` | `ingest/queue.go:135` | AAD der Auslagerung nach `work/` | bleibt, symmetrisch |
| `gomail/v1/share` | `shamir/share.go:44` | Prüfsumme der Anteile | bleibt |
| `gomail/v1/translog-anchor`, `…-revoked` | `translog/state.go:123-146` | Fingerabdruck des Prüfindex über Identitäten (Generation, Ed25519-Schlüssel) und Widerrufe des Pins | bleibt; neu ein eigener Trenner für die ML-DSA-Schlüssel der Identitäten [V] (2.10, P3b) |
| Suchmarke `HMAC-SHA256(index, begriff)` | `client/index.go:159-160` | 6.1 | bleibt, symmetrisch |

### 1.4 Feste Längen und Grenzen

| Konstante | Wert | Stelle | Suite 2 |
|---|---|---|---|
| `encSize` | 32 | `envelope.go:78` | je Suite: 32 oder 1.120 |
| `wrappedKeySize` | 48 | `envelope.go:79` | bleibt |
| `MaxRecipientsSize` | 16 KiB | `envelope.go:53` | bleibt (5.002 Byte bei 4 Einträgen) |
| `MaxRecipients` | 4 | `envelope.go:55` | bleibt (S12) |
| `MaxTrailerSize` | 1.024 | `envelope.go:54` | je Suite: 1.024 oder 4.096 (Trailer 3.436) |
| `MaxHeaderSize` | 4 KiB | `envelope.go:52` | bleibt |
| `sig` im Trailer und in Datensätzen | 64 | `envelope.go:393`, `cert.go:120,297,428`, `user.go:25`, `epoch.go:108`, `accept.go:26`, `checkpoint.go:39`, `records.go:978` | 64 oder 3.373 nach 2.5 |
| öffentliche Ed25519-Schlüssel | 32 | `cert.go:116,294,426`, `user.go:23`, `recovery.go:40`, `records.go:577,584,619` | bleiben; ML-DSA-Schlüssel 1.952 in eigenem Feld |
| `content_pub`, `meta_pub` | 32 (`bytes32`, `records.go:40-42`) | `epoch.go:101-102` | je Suite: 32 oder 1.216 |
| `unwrap_pub` (Generation, Wiederherstellung) | 32 | `cert.go:117`, `recovery.go:39` | bleibt, dazu hybrides Feld 1.216 |
| `unwrap_priv` (Schlüsselspeicher) | 32 | `keystore.go:94` | bleibt, dazu zwei Seeds je 32 |
| `MaxGenerations` | 1.024 | `store/records.go:24` | 64 für hybride Benutzer [V] |
| `MaxUserFile` (= `translog.MaxContent`) | 512 KiB | `store/store.go:22`, `translog/entry.go:64` | bleibt [V] (E10) |
| `rec.MaxRecordSize` | 1 MiB | `rec/rec.go:37` | bleibt |
| `MaxRecordFile` | 64 KiB | `store/store.go:23` | bleibt (`epoch.rec` S2 höchstens 52.252) |
| `MaxWrapFile` | 16 KiB | `store/store.go:24` | bleibt (Verpackung S2 etwa 5 KiB) |
| `MaxKeystoreSize` | 64 KiB | `keystore.go:37` | bleibt |
| `MaxHeadNote` | 16 KiB | `translog/head.go:52` | bleibt; für hybride Köpfe eigene Grenze 96 KiB [V] (2.14) |
| `MaxPinFile` | 64 KiB | `translog/verifier.go:312` (nur in Tests verwendet), `store/records.go:552`; gelesen in `store/store.go:591-592` (`ReadPlatformPin`) und `cmd/gomail-server/main.go:381` | Lesegrenze 640 KiB für jeden Pin; 64 KiB für einen nicht hybriden Pin nach dem Dekodieren [V] |
| `maxVerifierKey` | 256 | `cmd/gomail-ceremony/main.go:452` | 4 KiB [V] (hybride Zeile höchstens 2.762 Zeichen) |
| `MaxIndexFile` (Prüfindex) | 256 MiB | `translog/state.go:114` | bleibt; reicht für etwa 48.000 hybride Benutzer mit einer Generation (2.14) |
| `MaxKeyFile` (Zeuge) | 512 | `witness/witness.go:233` | bleibt (zwei Seeds und Kennung, Zeile höchstens 214 Zeichen, 2.10) |

### 1.5 Testvektoren

| Datei | Inhalt | Suite 2 |
|---|---|---|
| `internal/keys/testdata/derive_vectors.json` | HKDF-Ableitung Ed25519/X25519 aus festen Seeds (10.1) | byte-gleich; neue Vektoren in neue Dateien |
| `internal/keys/testdata/cert_vectors.json` | `user-gen`, `platform-cert`, `platform-succ` | byte-gleich; hybride Zertifikate in eine neue Datei |
| `internal/keys/testdata/keystore_vector.json` | Schlüsselspeicher Version 1 | byte-gleich; muss weiter öffnen |
| `internal/keys/testdata/bip39_vectors.json` | Wortliste | unberührt |
| `internal/keys/testdata/fuzz/FuzzDecodeGenerationCert` | Fuzz-Korpus | bleibt; neue Einträge für hybride Zertifikate kommen hinzu |
| `internal/envelope/testdata/*.gml`, `vectors.json` | Dateien der Version 1.4, Suite 1 | byte-gleich |
| `internal/envelope/testdata/phase0/`, `v12/` | Ablehnungsfälle | byte-gleich |
| `internal/envelope/testdata/hpke/rfc9180_x25519_hkdfsha256_aes256gcm_base.json`, Test `hpke_test.go:19` | Regressionstest der HPKE-Einbindung Suite 1 | byte-gleich; Suite 2 bekommt einen eigenen |
| `internal/rec/testdata/records.json` | kanonische Kodierung | unberührt |
| `internal/shamir/testdata/vectors.json` | Shamir | unberührt |

Die Erzeuger (`keys/testdata/gen/main.go`, `envelope/testdata/gen/main.go`) behalten bestehende Dateien, solange sie noch prüfen (`envelope/testdata/gen/main.go:16-21`).

Kapselungen sind nicht reproduzierbar:
- Die HPKE-Kapselung zieht ihren flüchtigen Schlüssel innerhalb von `crypto/hpke` aus dem Zufall der Standardbibliothek. `testingOnlyEncapsulate` ist nicht exportiert (`pq.go:190,200`, `kem.go:233`).
- `testing/cryptotest.SetGlobalRandom` macht `enc` in einem Testlauf reproduzierbar. Go sagt aber nicht zu, dass der Zufallsverbrauch gleich bleibt.

Vektoren der Suite 2 vergleichen deshalb wie heute die deterministischen Teile byte-genau: Ableitungen, öffentliche Schlüssel, Signaturen nach 2.4, Kopf, Empfänger-Metadaten. Den Rest entschlüsseln sie. Ein fester S2-Vektor wird bei jedem Wechsel der Werkzeugkette entschlüsselt (PQ-Q4).

### 1.6 Bewertung: was ein CRQC wann bricht

| Gut | Schutz heute | HNDL? | Begründung |
|---|---|---|---|
| Mails, Metadaten, Begriffslisten, Indexsegmente, Volltextindex, `folders.gml` | HPKE an `content_pub`/`meta_pub` der Epoche (X25519) | **ja** | `content_pub` und `meta_pub` stehen offen in `epoch.rec`, in `content.pub`/`meta.pub` und für immer im Log. Ein CRQC berechnet daraus den privaten Schlüssel, ohne dass der Angreifer eine Verpackung braucht. |
| Epochenschlüssel in `members/<id>.wrap`, `recovery.wrap` | HPKE an `unwrap_pub` (X25519) der Generation, offen in `user.rec` | **ja** | dto. Zusätzlich enthält die Verpackung den symmetrischen Indexschlüssel, der sonst nirgends steht. |
| Crypto-Shredding (2.6) | Löschen aller Verpackungen | **wirkt nicht** gegen CRQC bei Suite 1 | Der private Epochenschlüssel ist aus `content_pub` berechenbar. Bei Suite 2 wirkt es weiter, weil der ML-KEM-Teil nicht aus dem öffentlichen Schlüssel folgt. |
| NFS-Verkehr zwischen Client und Server (9.1) | wie Datenverzeichnis | ja | Ein Mitschnitt entspricht einem Abbild der Platte. |
| SMTP ohne TLS (5.1) | keiner | – | Klartext auf dem Weg, unabhängig von PQ. |
| Schlüsselspeicher | Argon2id + AES-256-GCM | nein | symmetrisch; AES-256 bleibt ausreichend. |
| Flüchtiger Schlüssel `work/` | AES-256, nur im Speicher | nein | symmetrisch, nie auf der Platte. |
| Seeds, Shamir-Anteile | informationstheoretisch, offline | nein | – |
| Suchmarken | HMAC-SHA256 mit symmetrischem Indexschlüssel | nein, solange der Indexschlüssel geschützt ist | Er steht nur in Verpackungen. |
| Merkle-Baum, Hashes | SHA-256 | nein | – |
| Alle Ed25519-Signaturen | Ed25519 | **nein, Fälschung nur zur Zeit des Angriffs** | Wirkung erst ab dem CRQC, siehe unten. |

Weitere Empfängertypen gibt es nicht. Typ 3 (`user-unwrap`) kommt nur in Verpackungen vor, keine andere Datei geht direkt an einen X25519-Benutzerschlüssel (Prüfung 50-1).

**Folgen einer Fälschung von Ed25519:**
- **Benutzer-Root:** Der Angreifer signiert eine neue Generation mit eigenem Entpackschlüssel. Andere Mitglieder verpacken beim nächsten Sync die Epochen für ihn (2.2 Punkt 5). Das Log macht das sichtbar, verhindert es aber nicht.
- **Plattformidentität und Admin:** falsche Adresszuordnungen und Zertifikate.
- **Ingest:** gefälschte Metadaten mit beliebiger Empfangszeit.
- **Log und Zeugen:** gespaltene Sichten. Ohne Schutz der Zeugensignaturen fällt die Garantie aus 2.7.

**Bestand nach A3.** Produktive Daten gibt es nicht. HNDL-ausgesetzt sind nur Test- und Entwicklungsdaten der Suite 1.

---

## 2. Suite 2: Entwurf

Suite 2 nach PLAN 3.5 in der Fassung dieses Entwurfs [O]:

| | Suite 1 | Suite 2 |
|---|---|---|
| Schlüsseleinigung | HPKE, DHKEM(X25519, HKDF-SHA256), 0x0020 | HPKE mit `MLKEM768X25519`, 0x647a |
| Ableitung | HKDF-SHA256 | HKDF-SHA256 |
| Verschlüsselung | AES-256-GCM | AES-256-GCM |
| Signatur | Ed25519 | Ed25519 + ML-DSA-65 (hybrid, 2.4) |

### 2.1 Primitive und Größen

| | Suite 1 | Suite 2 | Quelle oder Rechnung |
|---|---|---|---|
| öffentlicher KEM-Schlüssel | 32 | 1.216 | `pq.go:164-180` |
| `enc` | 32 | 1.120 | `pq.go:109-111` |
| privater KEM-Schlüssel (`Bytes()`) | 32 (Skalar) | 32 (Seed, internes Slice, 2.3) | `kem.go:341`, `pq.go:318` |
| `wrapped_key` | 48 | 48 | |
| Empfängereintrag kodiert | 150 (+4 Listenrahmen) | 1.238 (+4) | 24 Typ + 6 + 21 + 9 + (5+enc) + 53 |
| Empfängerteil mit 4 Einträgen | 650 | 5.002 | 25 Typ + 5 + 4 Anzahl + 4·(4+Eintrag) |
| Signatur | 64 | 3.373 = 64 + 3.309 | `mldsa.go:26` |
| öffentlicher Signaturschlüssel | 32 | 32 + 1.952 in zwei Feldern | `mldsa.go:22` |
| privater Signaturschlüssel | 32 (Seed) | 2 × 32 (Seeds) | `mldsa.go:19` |
| Trailer | 127 | 3.436 | 22 + 6 + 21 + 9 + (5+sig) |
| `user-gen` (Generation 1 / ab 2) | 188 / 197 | 6.675 / 6.684 | 2.7 |
| `user.rec` mit n Generationen | 146 + 201·n | 5.412 + 6.688·n | 2.7 |
| `epoch.rec` mit 2 Mitgliedern / Maximalfall (64 Mitglieder, 1.024 `discards`) | 428 / 46.575 | 6.105 / 52.252 | 2.7 |
| `recovery-pub` | 122 | 1.343 | 2.7 |
| `platform-cert` / `platform-succ` | 171 / 156 | 5.437 / 5.422 | 2.7 |
| `checkpoint` (Origin 128 Byte) | 341 | 3.650 | 2.7 |
| Inhalt des Schlüsselspeichers | 114 | 188 | 2.7 |
| Pin im Maximalfall (256 Identitäten, 16 Zeugen, 512 Widerrufe) | 62.264 | 596.525 | 2.10 |
| Baumkopf im Maximalfall (Log und 16 Zeugen) | 2.924 | 77.928 | 2.10 |

Die Suite ist an den Inhalt gebunden, ohne dass sich `info` oder AAD ändern. Der HPKE-Schlüsselplan enthält die KEM-ID in `suite_id` (`hpke.go:43-44,255`), und beide AAD-Hashes enthalten die Präambel mit dem Suite-Byte (`envelope.go:477-484`). Eine S2-Datei mit auf 1 gesetztem Suite-Byte scheitert an Längenprüfung, Entpacken und jedem Block.

**Größenzuwachs je Mail** (nicht gemessen, Rechnung):
- `mail.gml`: +1.088 Byte (ein Empfängereintrag, unsigniert);
- `meta.gml`: +1.088 + 3.309 = +4.397 Byte;
- zusammen etwa +5,5 KB je Mail;
- je Begriffsliste (bis 100 Mails) und je Indexsegment ebenfalls +4.397 Byte.

Beim Indexmaß aus MEASUREMENTS (1.000 Mails, 16 Segmente, 193.184 Byte) sind das +70.352 Byte (+36 %), zusammengefasst +4.397 Byte (etwa 2 %). P9 misst Größen und Rechenzeit.

### 2.2 Ableitungen aus dem Seed [O], Labels [V]

Alle neuen Schlüssel folgen deterministisch aus Benutzer-Seed bzw. Plattform-Root [O]. Das Verfahren ist das von 2.2: dasselbe `prk`, `info = label || 0x00 || uint32(gen)` bzw. `label` ohne Generation, 32 Byte aus HKDF-Expand. Neu ist je Schlüssel ein eigenes Label.

| Schlüssel | Label [V] | Generation | Umwandlung |
|---|---|---|---|
| Benutzer: hybrider Entpackschlüssel | `gomail/v1/user/unwrap-mlkem768x25519` | ja | `hpke.MLKEM768X25519().NewPrivateKey(b)` |
| Benutzer: ML-DSA-Identität | `gomail/v1/user/identity-mldsa65` | ja | `mldsa.NewPrivateKey(mldsa.MLDSA65(), b)` |
| Benutzer: ML-DSA-Root | `gomail/v1/user/root-mldsa65` | nein | dto. |
| Plattform: ML-DSA-Identität, -Admin, -Ingest | `gomail/v1/platform/identity-mldsa65`, `…/admin-mldsa65`, `…/ingest-mldsa65` | ja | dto. |
| Wiederherstellungsempfänger: hybrider Entpackschlüssel | wie Benutzer, Generation `RecoveryGen` = 1 | ja | wie Benutzer |

Eigenschaften der Labels:
- **Eindeutig.** Kein Label enthält ein Nullbyte. Labels mit Generation enden in `info` mit 0x00 und vier Byte. Zwei verschiedene Labels ergeben deshalb nie dasselbe `info`. Dieselben 32 Byte werden nie zugleich für zwei Algorithmen verwendet.
- **Endgültig.** Labels und Umwandlung sind fest, sobald der erste Schlüssel daraus im Log steht (Prüfung 50-1, H3).

**`NewPrivateKey`, nicht `DeriveKeyPair` [O].** Beide Prüfer sind einverstanden (Prüfung 50-1, H3). Die HKDF-Ausgabe ist gleichverteilt. `NewPrivateKey` entspricht der Umwandlungsregel von Suite 1. Prüfbar ist das gegen `hpke-pq.json` (`skRm` → `pkRm`). Für ML-DSA ist der 32-Byte-Seed die Eingabe von `NewPrivateKey` (FIPS 204 ξ).

**Seed-Format.** PLAN 2.2 verlangt einen neuen Versions-String (`v2`), wenn sich „das Ableitungsverfahren“ ändert. Neue Labels mit unverändertem HKDF sind nach Lesart dieses Entwurfs keine Änderung des Verfahrens. Das ist eine Auslegung, keine Feststellung (E12).

**Epochenschlüssel** bleiben zufällig. Vorschlag: 32 Byte aus `crypto/rand`, dann `NewPrivateKey`. Das erfüllt „Zufall nur aus `crypto/rand`“ wörtlich und ist in Tests injizierbar. `GenerateKey` zöge aus dem internen DRBG (`pq.go:248-252`).

**Zufall in der Standardbibliothek.** Die Kapselung in `crypto/hpke`, `mlkem.Encapsulate` und `mldsa.Sign` ziehen Zufall intern, wie heute DHKEM. Die Vorgabe „Zufall nur aus `crypto/rand`“ ist so zu lesen, dass keine eigene Zufallsquelle verwendet wird (Prüfung 50-1, H2).

### 2.3 Umgang mit privaten Schlüsseln (Berichtigung zu Fassung 1)

Fassung 1 sagte, `hpke.PrivateKey` lasse sich „wie `ecdh.PrivateKey` nicht überschreiben“. Das ist für den Seed falsch:
- `hybridPrivateKey.Bytes()` gibt `k.seed` zurück, **ohne Kopie** (`crypto/hpke/pq.go:318-323`, 1.26.10 und 1.27.5 gleich).
- Wer das Ergebnis überschreibt, nullt den Seed im Schlüsselobjekt. Ein zweites `Bytes()` liefert dann 32 Nullbytes (selbst nachgeprüft).
- `Open` funktioniert weiter, weil der ML-KEM- und der X25519-Teil getrennt gehalten werden.
- Der Bestand überschreibt die Ausgabe von `Bytes()` in `store/records.go:70-73` (`EpochKeys.Encode`: `Bytes()`, danach `defer keys.Wipe`). Der Schlüsselspeicher überschreibt dagegen nur den kodierten Inhalt `body` (`keystore.go:192-196`), nicht das Ergebnis von `Unwrap.Bytes()` (Prüfung 50b-2, H1). Die Vorgabe unten gilt für beide.
- Mit hybriden Schlüsseln wäre das erste `Encode` richtig. Jede weitere Verpackung derselben Epoche, etwa für ein weiteres Mitglied, enthielte Null-Seeds. `Matches` fängt das beim Empfänger ab (fail closed), aber das Mitglied verliert den Zugang.

**Vorgabe für alle Pakete [O]:**
1. Das Ergebnis von `Bytes()` eines `hpke.PrivateKey` wird nie selbst überschrieben. Wer die Bytes kodiert und danach löschen will, kopiert sie zuerst mit `bytes.Clone` und überschreibt nur die Kopie.
2. Dasselbe gilt vorsorglich für jedes `Bytes()`, dessen Kopiereigenschaft die Dokumentation nicht zusagt. `ecdh.PrivateKey.Bytes()` und `mldsa.PrivateKey.Bytes()` liefern Kopien (`mldsa_fips140v1.26.go:90`, nachgeprüft).
3. Pflichttest in jedem Paket, das private Schlüssel kodiert (P1, P3, P7b, P5): Dasselbe Objekt wird zweimal kodiert, beide Ergebnisse sind byte-gleich, und der Schlüssel passt danach noch zu seinem öffentlichen Teil.

**Die Eingabe von `NewPrivateKey` darf überschrieben werden** (Prüfung 50b-1, H4). Beide Konstruktoren kopieren den Seed: `hpke.MLKEM768X25519().NewPrivateKey` über `bytes.Clone(seed)` (GOROOT `crypto/hpke/pq.go:283-289`), `mldsa.NewPrivateKey` über `priv.seed = *seed` (`crypto/internal/fips140/mldsa/mldsa.go:172-176`; Prüfung 50b-1 hat das durch Nullen der Eingabe nachgeprüft). Das Muster des Bestands „ableiten, dann `Wipe(b)`“ (`keys/derive.go:81-92`) bleibt damit für die neuen Schlüssel sicher.

**Was sich nicht überschreiben lässt:** Das ML-KEM-Entkapselungsmaterial und der X25519-Teil in `hpke.PrivateKey` sowie das expandierte ML-DSA-Material in `mldsa.PrivateKey`. Keine der beiden APIs bietet dafür etwas. D04 ist entsprechend zu ergänzen (Vorschlag in 5.4, PQ-Q13).

### 2.4 Hybride Signatur [O], Einzelheiten [V]

**Konstruktion.** Für einen Kurznamen `d` aus 3.7 und signierte Bytes `B`:

```
M'    = "gomail/v1/hsig/" || d || 0x00 || B
sig_e = Ed25519(sk_ed, M')                                         64 Byte
sig_m = ML-DSA-65.SignDeterministic(sk_ml, M', Kontext "gomail/v1/hsig")   3.309 Byte
sig   = sig_e || sig_m                                             3.373 Byte, feste Reihenfolge
```

**Prüfen.**
- `sig` muss genau 3.373 Byte lang sein.
- Beide Teile müssen über `M'` gelten, ML-DSA mit genau diesem Kontext.
- Jeder Fehler aus `crypto/ed25519` oder `crypto/mldsa` ist eine ungültige Signatur.
- Es gibt keinen Fall, in dem ein Teil allein genügt.
- Welche Form erwartet wird, folgt nie aus der Länge der Signatur, sondern aus einem schon geprüften Schlüssel oder Datum (2.5).
- Ob deterministisch signiert wurde, prüft der Prüfer nicht und kann es nicht: Eine hedged Signatur (`Sign`) über `M'` prüft ebenfalls gültig (Prüfung 50b-1, H3, nachgeprüft).

**Nicht trennbar.**
- `M'` beginnt mit `gomail/v1/hsig/`, die Nachricht alter Form mit `gomail/v1/sig/`. Die beiden unterscheiden sich im elften Byte. Der Ed25519-Teil einer hybriden Signatur ist deshalb nie eine gültige Signatur alter Form, auch nicht unter demselben Ed25519-Schlüssel, und auch dann nicht, wenn jemand ihn in einen 64-Byte-Trailer umpackt (Prüfung 50-1, M4).
- Umgekehrt lässt sich eine Signatur alter Form nicht zu einer hybriden ergänzen, ohne `M'` mit beiden Schlüsseln zu signieren.
- Das Präfix steht für genau diese Kombination (Ed25519 und ML-DSA-65). Eine andere Kombination bräuchte ein anderes Präfix.
- Das Muster folgt den Composite-Signaturen der IETF: eigenes Präfix, beide Teile über dieselbe Nachricht. Es übernimmt deren Kodierung aber nicht (PQ-Q21).

**Kontext.**
- Fest `gomail/v1/hsig` (14 Byte, unter der Grenze von 255).
- Die Trennung nach Kurznamen leistet schon `M'`. Der Kontext trennt die ML-DSA-Signaturen von go-mail von jeder anderen Verwendung desselben Schlüssels.
- Ein Kontext je Kurzname wäre auch möglich, brächte aber keine zusätzliche Trennung.

**Kodierung.**
- Öffentliche Schlüssel stehen in getrennten Feldern: das bestehende Ed25519-Feld (32) und ein neues ML-DSA-Feld (1.952). Bestehende Felder behalten so Nummer, Länge und Bedeutung.
- Die Signatur ist ein Wert im bestehenden Signaturfeld. Die Länge (64 oder 3.373) ist durch 2.5 bestimmt, nie frei wählbar.
- Signiert wird wie heute der Datensatz ohne das Signaturfeld.

**Deterministisch als Pflicht beim Signieren [V], mit Begründung.** Das ist eine Regel für den Unterzeichner, keine Prüfregel, wie heute bei Ed25519 (Prüfung 50b-1, H3).
1. **Vektoren:** Ed25519 ist deterministisch, die Vektoren in `cert_vectors.json` und die signierten `.gml`-Vektoren sind byte-genau. Mit `SignDeterministic` gilt das auch für die hybriden Vektoren. Mit `Sign` ließe sich nur noch prüfen, nicht mehr vergleichen.
2. **Gleiches Verhalten wie heute:** Der Bestand setzt unterbrochene Schreibvorgänge mit dem Vergleich „gleiche Bytes gelten als geschrieben“ fort (`store/store.go:176-188` `createOrSame`, `store.go:513-530` `EnsureEpoch`, `translog/doc.go:452-458`). Mit Ed25519 ergibt ein erneutes Signieren dieselben Bytes. Mit randomisiertem ML-DSA bräche jeder Pfad, der beim Wiederaufsetzen neu signiert statt gespeicherte Bytes zu verwenden. Ob es solche Pfade gibt, ist nicht geprüft. Mit deterministischen Signaturen spielt es keine Rolle (PQ-Q19).
3. **Kein Zufall nötig:** Die Signatur hängt an keiner Zufallsquelle.
4. **Was dagegen spricht:** Hedged Signing (`Sign`) schützt besser gegen Fehlerinjektion und manche Seitenkanäle. Beides liegt außerhalb des Bedrohungsmodells: kompromittiertes Gerät und Seitenkanäle sind „nein“ in PLAN 8. FIPS 204 lässt die deterministische Variante zu.

**API in `keys` (additiv, [V]):**
- `HybridPrivateKey` (Ed25519 und `*mldsa.PrivateKey`), `HybridPublicKey`;
- `SignHybrid(priv, domain, body)` signiert immer mit `SignDeterministic`; `VerifyHybrid(pub, domain, body, sig)`;
- Kurznamen: die Liste aus 3.7 (`cert.go:22-47`) und zusätzlich der reservierte Kurzname `note`, nur für Baumköpfe und Gegensignaturen (Prüfung 50b-2, L5 (b));
- `Sign` und `Verify` bleiben unverändert und nehmen `note` nicht an. Eine Ed25519-Signatur alter Form über `note` gibt es damit nicht.

**Baumköpfe und Gegensignaturen.**
- Sie folgen dem Format von `x/mod/sumdb/note`. Ed25519-Zeilen fallen wie heute nicht unter 3.7.
- Vorschlag: eine hybride Signaturzeile nach derselben Konstruktion, mit dem reservierten Kurznamen `note` als `d` und dem Text der Note als `B`. `note` steht in der Tabelle von 3.7 als reserviert, ohne Datensatz (Abschnitt 6).
- Algorithmusbyte 0xff mit fester Kennung im Schlüssel der Note (2.10, „Algorithmusbyte“); P0 legt beides fest.
- Eigene `note.Signer`/`note.Verifier` in `translog`.
- Der Schlüssel-Hash der Note enthält das Algorithmusbyte und die Kennung. Ein hybrider Schlüssel hat deshalb nie denselben Hash wie der Ed25519-Teil allein.
- Das bricht die Verträglichkeit mit Zeugen aus dem Go-Ökosystem (E11, PQ-Q12).

### 2.5 Welche Signatur gilt: Regel gegen Herabstufung [O], ohne Ausnahme [A: E9 (D)]

**Grundregel [O].** Hat ein Unterzeichner einen hybriden Schlüssel, gilt von ihm nur eine hybride Signatur. Ein Unterzeichner hat einen hybriden Schlüssel, wenn:

| Unterzeichner | hybrid, wenn |
|---|---|
| Benutzer-Root | `user.rec` trägt Feld 5 (`root_mldsa_pub`) |
| Identität einer Benutzergeneration | der Benutzer hybrid ist (dann trägt jede Generation Feld 8) |
| Plattformidentität einer Generation | ihr Eintrag im Pin trägt den ML-DSA-Schlüssel bzw. die Nachfolge, die sie einführt, trägt ihn |
| Admin, Ingest | ihr Zertifikat trägt den ML-DSA-Schlüssel |
| Zeuge | sein Eintrag im Pin trägt den ML-DSA-Schlüssel |

Dazu gelten:
- Eine hybride Plattformidentität zertifiziert nur hybride Admin- und Ingest-Schlüssel und nur eine hybride Nachfolgerin. Eine nicht hybride Identität zertifiziert nur nicht hybride Schlüssel und Nachfolgerinnen; die Form einer Plattform ändert sich nie (Regel 9). Diese beiden Sätze sind eine Festlegung dieses Entwurfs [V, 5.3], nicht Teil von O8.
- Ein hybrider Benutzer hat nur hybride Generationen (2.7).

**Form = Form des Pins [V] (Prüfung 50c-1, H1).** Aus Regel 9 und „die Form einer Plattform ändert sich nie“ folgt: Jeder Plattform- und Benutzerschlüssel einer Plattform hat die Form ihres Pins. Jede Prüfstelle prüft deshalb „Form des Datensatzes bzw. Schlüssels = Form des Pins“ und erwartet die Signatur in dieser Form. Die Tabelle oben bleibt die Begründung; im Code genügt der Vergleich mit dem Pin, und er ist robuster als eine Ableitung je Eintrag.
- Bei `epoch.rec` heißt das: Feld 5 muss gleich der Suite der Pinform sein (Suite 2 bei hybridem, Suite 1 bei nicht hybridem Pin), erst dann wird die Signatur geprüft. Damit ist die Feinheit aus Prüfung 50b-1, H2 erledigt.
- Das Kennzeichen „hybrid“ in `userState` bleibt als Prüfung gegen den Index sinnvoll.

**Woraus die erwartete Form folgt [O9].** Für jede Prüfstelle in jedem Paket gilt: Die Form der Signatur folgt aus einem schon geprüften Schlüssel oder Datum, nie aus der Länge der Signatur.
- Bei Zertifikaten, Nachfolgen, Adressen, Vermerken, `user-gen`, Köpfen und Gegensignaturen aus dem geprüften Schlüssel des Unterzeichners (Tabelle oben).
- Bei `user.rec` aus Feld 5. Das ist der Schlüssel des Unterzeichners selbst; ab dem zweiten Eintrag bindet ihn der erste (S16, 2.7). Für den ersten Eintrag gilt Regel 9: Auf einer hybriden Plattform muss Feld 5 vorhanden sein.
- Bei `.gml`-Dateien aus der Suite der Epoche, also aus der schon geprüften `epoch.rec` (Regel 2).
- Bei `epoch.rec` aus Feld 5 des Datensatzes selbst, der noch nicht geprüft ist (Prüfung 50b-1, H2). Sicher ist das nur, weil in derselben Prüfung Feld 5 an geprüfte Daten gebunden wird: an die Form der genannten Benutzer (Regeln 5 und 6), an die Form des Pins (Regel 9) und an die Form des Schlüssels des Unterzeichners (Regel 8). Erst danach wird die Signatur geprüft. Eine Prüfstelle, die Feld 5 allein liest, ist unzulässig.

**Keine Ausnahme [A: E9 (D)].** Fassung 2 schlug für Objekte einer Epoche der Suite 1 eine Ausnahme vor: Ed25519 auch von hybriden Unterzeichnern (Vorschlag (C)). Der Auftraggeber hat E9 als (D) entschieden: keine neuen Epochen der Suite 1, keine Ausnahme bei Signaturen. Damit gilt die Grundregel ohne Ausnahme.

**Durchsetzung über die Plattform [O8].** „Keine neue S1-Epoche“ lässt sich ohne Stichtag nicht prüfen: Weder `user.rec` noch das Log tragen einen Versions- oder Zeitbezug (Prüfung 50b-1, M1). Prüfbar ist dagegen die Form des Pins, an dem jedes Log hängt:
- Ein Log mit hybridem Pin nimmt nur hybride Benutzer (`admitUser`) und nur Epochen der Suite 2 (`admitEpoch`) an. Nach A3 gibt es auf einer hybriden Plattform, die nur aus einer neuen Zeremonie entsteht (2.16), keinen rechtmäßigen nicht hybriden Benutzer.
- Ein Log mit nicht hybridem Pin bleibt, wie es ist: nur nicht hybride Benutzer, nur Epochen der Suite 1, nur Ed25519. Das sind die Test- und Entwicklungsplattformen von vor Version 1.5.
- Ein Pin ist ganz hybrid oder gar nicht (2.10).

Diese Regeln am Pin heißen im Folgenden Regel 9 (2.8). Mit ihnen gibt es keinen Ort mehr, an dem die Grundregel mit A6 kollidiert:
- Auf einer hybriden Plattform ist jede Epoche S2, jeder Unterzeichner hybrid, und jede Signatur hybrid.
- Auf einer nicht hybriden Plattform gibt es keinen hybriden Unterzeichner. Die Signaturform der Suite 1 und die S1-Grenzen (1.024-Byte-Trailer) gelten dort unverändert.
- Der Angriff aus Prüfung 50b-1, M1 (ein veränderter Client registriert einen nicht hybriden Benutzer auf einer hybriden Plattform und hält damit ein Postfach in Suite 1) scheitert an `admitUser`. Server, Prüfindex der Clients und Ingest benutzen denselben Code (P3b).
- Der Fall „nicht hybride Plattform mit hybriden Benutzern“ (Prüfung 50b-1, N2) kann nicht entstehen. Ein Ingest-Schlüssel ohne ML-DSA muss nie hybrid signieren, und eine neue SMTP-Antwort ist nicht nötig.

Die wörtliche Lesart von E9 („Suite 1 nur lesbar“) würde auch alte Testplattformen einfrieren. Dass sie stattdessen in Suite 1 weiterlaufen, ist eine Auslegung des Orchestrators (O8, zur Prüfung in 5.3).

### 2.6 Dateiformat `.gml`

- **Präambel:** Suite-Byte 0x02. Die Formatversion bleibt 0x01, weil sich der Aufbau nicht ändert.
- **Empfängerteil:** gleicher Aufbau, gleiche Feldnummern, gleicher Typ-String `gomail/v1/rec/recipient`.
  - Feste Längen je Suite: `enc` 32 oder 1.120, `wrapped_key` 48.
  - **Ein Schema für beide Suiten** (Prüfung 50b-2, L1): Feld 4 `enc` wird variabel mit `MaxLen` 1.120, wie Felder 6 und 7 von `epoch.rec` (2.7). Nach dem Dekodieren prüft `Parse` die genaue Länge je Suite aus der Präambel, vor jeder weiteren Verwendung. Zwei Schemata mit demselben Typ-String sind nicht möglich: `TestAllSchemasListed` (`internal/rec/allschemas_test.go:234-296`) meldet „type defined twice“, und `allSchemas` ist nach Typ geordnet. Das beträfe `recipient` und über `Elem` auch `recipients`.
  - Die S1-Kodierung bleibt byte-gleich, weil 3.6 jede Länge mitschreibt. `TestRecordVectors` (`internal/rec/records_test.go`) dekodiert die Phase-0-Vektoren mit den geänderten Schemata weiter.
  - Ein wirklich neues Schema (neuer Typ-String) ist nicht vorgesehen. Braucht ein Paket doch eines, trägt es dieses in `allSchemas` ein; `internal/rec/allschemas_test.go` steht dann in seiner Dateiliste (`rec` selbst ändert sich nicht).
- **Grenzen (S12):** `MaxRecipients` 4 und `MaxRecipientsSize` 16 KiB bleiben. Vier S2-Einträge belegen 5.002 Byte. S12 ist damit erledigt, sobald die Feldgrößen je Suite in 3.1 stehen.
- **Trailer:** gleiches Schema `gomail/v1/rec/trailer`, Feld 4 `sig` mit `MaxLen` 3.373; nach dem Dekodieren genau 64 oder 3.373 Byte je Suite der Präambel (2.5). `MaxTrailerSize` je Suite 1.024 oder 4.096 (2.14). Die signierte Struktur aus 3.4 ändert sich nicht, nur die Signatur nach 2.4.
- **Inhalt:** unverändert. Blöcke einer S2-Datei unterscheiden sich trotzdem von S1, weil die AAD die Präambel enthält.
- **Ablehnung:**
  - S2-Datei mit X25519-Empfänger oder 64-Byte-Trailer;
  - S1-Datei mit 3.373-Byte-Trailer;
  - Kapselung falscher Länge;
  - Suite ungleich der Epoche (Regel 2);
  - der Ed25519-Teil einer hybriden Signatur als S1-Trailer;
  - vertauschte Teile.

### 2.7 Datensätze

| Datensatz | Änderung [V] | S1 byte-gleich? | Größe S2 |
|---|---|---|---|
| `user-gen` (`keys/cert.go:114-121`) | neue optionale Felder 7 `unwrap_hybrid_pub` (1.216) und 8 `identity_mldsa_pub` (1.952), mitsigniert. Feld 6 `sig` 64 oder 3.373. Für einen hybriden Benutzer sind 7 und 8 Pflicht und die Signatur hybrid; für andere Benutzer sind 7 und 8 verboten. Feld 3 (X25519) bleibt Pflicht [V], Begründung unter der Tabelle. | ja | 6.675 / 6.684 |
| `user.rec` (`store/user.go:21-26`) | neues optionales Feld 5 `root_mldsa_pub` (1.952). Feld 4 `sig` 64 oder 3.373. Feld 5 entsteht bei der Registrierung und ändert sich nie: `ReplaceUser` verlangt wie heute bei `root_pub` Gleichheit, und `admitUser` bindet Feld 5 ausdrücklich wie `root_pub` an den ersten Logeintrag (S16, `translog/state.go:519-523`; Prüfung 50b-1, H1). Ob ein Benutzer hybrid ist, folgt damit allein aus dem Log. Höchstens 64 Generationen bei hybriden Benutzern (2.14, E10 (a)). | ja | 5.412 + 6.688·n |
| `epoch.rec` (`store/epoch.go:95-109`) | Felder 6, 7 mit variabler Länge im Schema (`MaxLen` 1.216); `Epoch.check` verlangt die genaue Länge je Feld 5: 32 bei S1, 1.216 bei S2. Feld 13 `sig` 64 oder 3.373 nach Feld 5 (2.5). | ja | 6.105 (2 Mitglieder), höchstens 52.252 |
| `content.pub`, `meta.pub` (`store/store.go:489-546`) | Kopien von Feld 6 und 7, Länge je Suite | ja | je 1.216 |
| `epoch-keys` (`store/records.go:48-54`) | Schema unverändert (drei Seeds/Schlüssel zu je 32). `DecodeEpochKeys` bekommt die Suite. `Matches` vergleicht die abgeleiteten öffentlichen Schlüssel mit `epoch.rec` und bindet die Deutung. `Encode` nach 2.3. | ja | 166 |
| `recovery-pub` (`store/recovery.go:37-41`) | neues Feld 4 `unwrap_hybrid_pub` (1.216), **Pflicht** [O, aus O5]. Ein Datensatz ohne Feld 4 wird abgelehnt (2.9). Feld 2 (X25519) bleibt Pflicht wie Feld 3 von `user-gen`. Pflicht wird Feld 4 im selben Paket, in dem `RecoveryKeygen` es schreibt (P3, O10). | nein: einzige Abweichung von A2, begründet mit A3 (2.15) | 1.343 |
| `wrap-accept` (`store/accept.go:20-27`) | Feld 6 `sig` nach Suite der Epoche (2.5) | ja | +3.309 |
| `checkpoint`, `address` | Signaturfeld nach Unterzeichner (2.5) | ja | `checkpoint` 3.650 |
| `keystore-content` (`keys/keystore.go:91-95`) | `KeystoreVersion` 2 mit Feldern 4 `unwrap_hybrid` (32) und 5 `identity_mldsa` (32): im selben Schema optional, Pflicht genau bei Version 2 (kein neuer Typ-String, 2.6). Feld 3 bleibt Pflicht. Version 1 wird weiter gelesen (Vektor). Eine eigene Version gibt alten Clients eine klare Meldung. | ja (v1) | 188 |
| `platform-cert` (`keys/cert.go:291-298`) | neues Feld 7 `pub_mldsa` (1.952); Feld 6 `sig` nach Unterzeichner (Identität) | ja | 5.437 |
| `platform-succ` (`keys/cert.go:424-429`) | neues Feld 5 `pub_mldsa` (1.952); Feld 4 `sig` nach Unterzeichner (vorige Identität) | ja | 5.422 |
| `platform-key` (`store/records.go:514-539`) | neues Feld 4 `seed_mldsa` (32), Pflicht für hybride Plattformen; nicht im Datenverzeichnis | ja | +37 |
| `platform-identity`, `witness` (`store/records.go:575-585`) | neues Feld 3 `pub_mldsa` (1.952) | ja | je +1.957 |
| `platform-pin` (`store/records.go:617-626`) | neues Feld 9 `pub_mldsa` der aktuellen Identität. Liste der Identitäten und Zeugen mit ihren ML-DSA-Schlüsseln. Ganz hybrid oder gar nicht (Regel 9). Lesegrenze 640 KiB für jeden Pin, 64 KiB für einen nicht hybriden Pin nach dem Dekodieren (2.14). | ja | höchstens 596.525 |
| Plattformdateien `platform/{identity,admin,ingest}-<gen>.pub` (PLAN 4; `store/store.go:390-413`) | bei hybriden Schlüsseln Ed25519 ‖ ML-DSA-65 (32 + 1.952 Byte), verglichen mit beiden Schlüsseln des Zertifikats bzw. des Pins; sonst wie heute 32 Byte [V] (Prüfung 50b-2, L5 (c)). Verglichen wird in `store/store.go:390-413`, in `cmd/gomail-server/checks.go:88` (`identity-<g>.pub` gegen den Pin, P3b) und in `ceremony/publish.go:1063` (Export der Zeremonie, P7) (Prüfung 50c-2, H3) | ja | 1.984 |
| `platform-revoked` | unverändert | ja | – |

Neue Signaturdomänen gibt es nicht: Die Kurznamen bleiben, neu ist nur das Präfix der hybriden Form (2.4) und der reservierte Kurzname `note` für hybride Köpfe. Ein neuer signierter Typ ist nicht nötig. Der „hybride Root mit Bestätigung“ aus Fassung 1 entfällt mit A3.

Pflichtfelder als feste Regel beim Dekodieren, nicht als Schalter:
- Ein hybrider Benutzer hat in jeder Generation Felder 7 und 8.
- Ein nicht hybrider Benutzer hat sie in keiner.
- Ein Zertifikat einer hybriden Identität hat `pub_mldsa`.
- Eine Generation, die von der Form ihres `user.rec` abweicht, macht den ganzen `user.rec` ungültig.

**Feld 3 (X25519) hybrider Generationen bleibt Pflicht [V].** Der Auftrag 50c hat das dem Verfasser überlassen; es steht zur Prüfung in 5.3 (Prüfung 50c-2, L3). Mit E9 (D) und Regel 9 nennt keine Epoche der Suite 1 einen hybriden Benutzer, also wird nie für den X25519-Entpackschlüssel einer hybriden Generation verpackt. Das Feld hat damit keinen Zweck mehr (Prüfung 50b-2, M1 (e)). Es bleibt trotzdem Pflicht:
- Feld 3 ist im Phase-0-Schema `user-gen` Pflicht mit fester Länge 32 (`keys/cert.go:117`). Es optional zu machen, änderte die Dekodierregeln eines Phase-0-Datensatzes auch für Suite 1. A2 erlaubt nur additive Änderungen.
- `GenerationCert`, Schlüsselspeicher (Feld 3), `Restore`, `seedGenerations` und der Abgleich in `client/client.go:781` behalten einen Weg für beide Formen. Ein Sonderfall „hybrid ohne X25519“ entfällt.
- Der Schlüssel wird wie heute aus dem Seed abgeleitet und gegen `user.rec` geprüft. Ein Angreifer mit CRQC gewinnt aus ihm nichts, weil kein Chiffrat an ihn geht.
- Kosten: 37 Byte je Generation.

Damit Feld 3 nicht doch benutzt wird, prüft `NewWriter`, dass eine S2-Datei nur hybride Empfänger hat (2.15), und Regel 2 lehnt beim Leser eine S1-Verpackung in einer S2-Epoche ab. Feld 2 von `recovery-pub` bleibt aus denselben Gründen Pflicht.

### 2.8 Regeln der Suite und ihre Prüfbarkeit

| Regel | heute | Suite 2 |
|---|---|---|
| 1 Nur bekannte Suiten | genau Suite 1 | Suiten 1 und 2; jede andere Nummer wird abgelehnt |
| 2 Datei-Suite = Epochen-Suite | `Open` (`open.go:140`), `client/read.go:254,660`, `devicelost.go:1362` | bleibt. Eine Verpackung für eine S2-Epoche ist eine S2-Datei und geht an den hybriden Entpackschlüssel. Eine Verpackung für eine S1-Epoche geht an X25519; einen hybriden Benutzer nennt eine S1-Epoche nicht (Regel 6). |
| 3 Suite steigt nie | `CheckSuiteTransition` (`envelope.go:134`), `store/chain.go:118` | bleibt. Ausdrücklich auch über verworfene Epochen: `prev` ist der Kopf der Kette einschließlich verworfener Epochen (`chain.go:32-37,103`). |
| 4 Kein Rückfall | strukturell | bleibt |
| 5 neu [O] | – | Eine S2-Epoche nennt in den Arten 1 (Mitglied) und 3 (Vertretung) nur hybride Benutzer. Wiederherstellungsempfänger (Art 2) sind immer hybrid (2.9). |
| 6 neu [O8] | – | Eine Epoche, die in den Arten 1 oder 3 einen hybriden Benutzer nennt, hat Suite 2. |
| 7 neu [A: E9] | – | Signaturen über Objekte einer Epoche haben die Form der Suite der Epoche. Das ist keine Ausnahme mehr, sondern folgt aus 5, 6, 8 und 9: In einer S2-Epoche sind alle Unterzeichner hybrid, in einer S1-Epoche (nur auf einer nicht hybriden Plattform) keiner. |
| 8 neu [O] | – | Jede Signatur hat die Form des Schlüssels des Unterzeichners (2.5, Grundregel). |
| 9 neu [O8, V] | – | Ein Pin ist ganz hybrid oder gar nicht. Ein Log mit hybridem Pin nimmt nur hybride Benutzer und nur Epochen der Suite 2 an, ein Log mit nicht hybridem Pin nur nicht hybride Benutzer und nur Epochen der Suite 1 [O8]. Die Form einer Plattform ändert sich nie: Eine Identität zertifiziert nur Schlüssel und eine Nachfolgerin ihrer eigenen Form [V]. |

**Prüfbarkeit (Prüfung 50-1, M2; Prüfung 50-2, M4 und L2; Prüfung 50b-1, M1; Prüfung 50b-2, M1 (a)).**
- Regeln 5 und 6 zusammen heißen: **Eine Epoche, die einen hybriden Benutzer nennt, hat Suite 2 und nennt nur hybride Benutzer.** Gemischte Epochen gibt es nicht. Jede gültige Epoche nennt mindestens einen Benutzer der Art 1: `Epoch.check` verlangt den Unterzeichner als Mitglied der Art 1 mit genau seiner Generation (`store/epoch.go:175-180`; Berichtigung, Prüfung 50c-2, L1). Regeln 5 und 6 bestimmen die Suite jeder gültigen Epoche damit schon allein aus der Form ihrer Benutzer. Regel 9 braucht es für die Zulassung der Benutzer und damit für „keine S1-Epoche auf einer hybriden Plattform“.
- Regel 9 macht daraus: Auf einer hybriden Plattform hat jede Epoche Suite 2, auf einer nicht hybriden jede Suite 1. „Keine neue S1-Epoche“ (E9 (D)) ist damit je Plattform prüfbar, ohne Stichtag. Eine S1-Epoche nur alter Benutzer auf einer alten Testplattform verhindert niemand; das ist gewollt (O8, 2.5).
- Die Mitgliederliste steht signiert in `epoch.rec`. Ob ein Benutzer hybrid ist, steht in Feld 5 seines `user.rec`. Das Feld ändert sich nie und ist im Log an den ersten Eintrag gebunden (2.7). Die Form des Pins kennt jeder, der das Log prüft.
- **Wo geprüft wird [O9]:** im gemeinsamen Log-Zustand `translog/state.go`, den Server-Log, Prüfindex des Clients und Ingest benutzen (Prüfung 50b-1, M2). Vollständige Liste der Urteilsstellen (Prüfung 50c-1, N1; Prüfung 50c-2, L2):
  - `admitUser` (`state.go:495-537`): Regel 9 für den Benutzer, Bindung von Feld 5 (S16).
  - `admitEpoch` (`state.go:573-604`): Regel 9 (Feld 5 gleich der Suite der Pinform) und die Form des Unterzeichners aus `userState`; danach die Signatur nach 2.5.
  - **Auf Log-Ebene genügt Regel 9 [V] (Prüfung 50c-1, N3).** Das Log verlangt nur den Unterzeichner als eingetragenen Benutzer (`translog/doc.go:219-235`), nicht die übrigen Mitglieder. `admitEpoch` prüft Regeln 5 und 6 nicht gegen deren `user.rec` und bekommt keine neue Vorbedingung „jedes Mitglied eingetragen“; die Gültigkeit bestehender S1-Logs bleibt damit unverändert (A2). Für jedes eingetragene Mitglied folgen 5 und 6 aus Regel 9, weil jeder zugelassene Benutzer die Form des Pins hat. Gegen die tatsächlichen `user.rec` prüft der Client beim Anlegen (P5).
  - `admitCert`, `admitSucc` (`state.go:666-715`) und `admitAddress` (`state.go:606-639`): Regel 8 und die Form der Plattform nach Regel 9. `admitSucc` vergleicht die Nachfolge auch im ML-DSA-Schlüssel mit dem Pin (heute nur Ed25519, `state.go:709`). Regel 8 in `admitAddress` prüft mit dem vollen Schlüssel des Zertifikats (`state.go:633`).
  - Plattformeinträge des Prüfindex: `certState` und `succState` (`state.go:77-90`) tragen den ML-DSA-Schlüssel, `checkStructure` (`state.go:288-298`) prüft seine Länge, `identityKey` (`state.go:656-664`) liefert den vollen Schlüssel.
  - Prüfschlüssel der Köpfe: `candidates` mit der Tabelle `idk` (`translog/impl.go:1219-1274`), `logKeysOf`/`coveringKey` (`operator.go:113-147`) und `revokedCerts` (`operator.go:276-300`). Regel: Aus einem hybriden Zertifikat oder einer hybriden Nachfolge entsteht nur ein hybrider Prüfschlüssel, nie einer aus dem Ed25519-Teil allein. Die Kette in `candidates` trägt den ML-DSA-Schlüssel jeder Nachfolge weiter; eine Nachfolge oder ein Zertifikat in `platform/`, dessen Form nicht die des Pins ist, wird nicht übernommen. Sonst könnte ein Angreifer mit CRQC eine Ed25519-Nachfolge unterschieben und Köpfe fälschen.
  - `CheckIdentities` (`verifier.go:327-349`): Das letzte Listenelement ist gleich der aktuellen Identität, im Ed25519-Schlüssel (Feld 2) und im ML-DSA-Schlüssel (Feld 9).
  - `CheckRevokedSignature` (`translog/impl.go:862-894`) über `checkRecord` mit denselben Regeln.
  - `CheckPlatform` (`translog/impl.go:951-962`): Die Vorprüfung einer Nachfolge gegen den Pin vergleicht heute nur den Ed25519-Teil (`IdentityKey`), dasselbe Muster wie `state.go:709`; sie vergleicht auch den ML-DSA-Schlüssel. Harmlos auch ohne das, weil `checkRecord` danach `admitSucc` aufruft (Prüfung 50d-1, N4).
  
  `CheckEpoch` (`impl.go:895-906`) verlangt eine zugelassene Epoche. Es wird vom Client (`client/logcheck.go:175-176` `epochLoggedErr`, aus `checkEpoch` in `client/mailbox.go:1462`) und vom Ingest (`ingest/delivery.go:138` in `verifyChainFull`, `ingest/chaincache.go:131`) aufgerufen. Der Ingest verschlüsselt deshalb nie für eine Epoche, die eine der Regeln verletzt. PQ-Q20 ist damit beantwortet.
- **Außerhalb des Logs** prüft der Client Regel 8 selbst: `accept.go` (`revokedKey`, `wrapSignerKey`, `seedProof`), Checkpoints (signiert in `client/logcheck.go:361-363`, geprüft in `:522-561` mit `cp.Verify(g.IdentityPub)`; Prüfung 50c-1, N4) und die Auflösung von Plattformschlüsseln aus dem Pin (`client/read.go:155-182`; ebenso `cmd/gomail-server/main.go:336-357`). Zeugen: 2.10.
- Der Client prüft dieselben Regeln zusätzlich beim Anlegen (`createEpoch`, `prepareMailbox`, `share`), damit er keine Epoche schreibt, die das Log ablehnt (P5). Eine Epoche, die eine Regel verletzt, wird wie jede andere ungültige Epoche behandelt: Warnung, die Datei wird nicht verarbeitet (PLAN 2.4, „Schutz gegen Zurückspielen“).
- Ein veralteter, fehlerhafter oder böswilliger Client kann so weder einen nicht hybriden Benutzer auf einer hybriden Plattform eintragen noch eine S1-Epoche dort anlegen. Ein Client vor Version 1.5 scheitert schon am hybriden Pin, weil `rec` unbekannte Feldnummern ablehnt (`rec/rec.go:246,502`; Prüfung 50b-1).

**Einfachster prüfbarer Weg für den Wiederherstellungsempfänger [O, aus O5].**
- Ohne Bestand und ohne gebaute `recovery`-Befehle (Q1, AUDIT 1.3) gibt es keinen nicht hybriden Wiederherstellungsempfänger, der zu erhalten wäre.
- Deshalb ist Feld 4 in `recovery-pub` Pflicht. Jeder gültige Wiederherstellungsempfänger ist hybrid.
- Regel 5 ist für ihn damit strukturell erfüllt, und Regel 6 hängt nicht von ihm ab. Andere Mitglieder brauchen dafür keine neuen Daten.
- Ein Format für die Bindung (Hash von `recovery-pub` im Mitgliedseintrag) ist für Regel 5 nicht nötig. Es bleibt eine Option gegen den Austausch der unsignierten Datei für nicht bestätigende Mitglieder (PQ-Q6).

**Folgen (Prüfung 50b-2, M1 (b) bis (d)).**
- Auf einer hybriden Plattform gibt es keine S1-Epoche und keinen nicht hybriden Benutzer. Der Ingest signiert immer hybrid; eine Annahme in S1-Epochen und eine eigene SMTP-Antwort dafür gibt es nicht (M1 (b) entfällt).
- Auf einer nicht hybriden Plattform läuft alles wie bisher, auch `generation-revoked` nach `device lost` und `member-removed`. S1-Postfächer bekommen dort weiter Epochen (M1 (c) entfällt).
- Die Warnung nach A4 wird eine Warnung über die Plattform (M1 (d)): Ein Client mit nicht hybridem Pin warnt, dass Daten dieser Plattform nur Suite 1 haben und gegen einen Quantenrechner nicht geschützt sind (A5). In einem Postfach gibt es kein Mitglied mehr, über das einzeln zu warnen wäre. Der „Wechsel auf die höchste Suite aller Empfänger“ (A4) ist je Plattform fest. Die Warnung schreibt `gomailctl` als eine Zeile auf stderr je Befehl (neben `client.Config.Warn`, `cmd/gomailctl/main.go:261-262`), nicht der Client selbst; so bleiben Tests des Clients, die Warnungen auswerten, unverändert (P8, HP11).
- `mailbox share` mit einem Benutzer, den das Log nicht zugelassen hat, scheitert wie heute am fehlenden `user.rec`. Eine eigene Meldung „nicht hybrid“ ist nur eine Erläuterung (P8, E13).
- Nach A3 gibt es kein Aufrüsten. Ein Benutzer einer alten Plattform wird nur hybrid, indem er sich auf einer hybriden Plattform neu registriert.

**Herabstufung durch Zurückhalten.** Ein Server kann einem Client `user.rec` nicht unbemerkt vorenthalten. Die Mitgliederliste nennt den Benutzer, und ohne seinen `user.rec` kann der Client weder verpacken noch prüfen. Fail closed.

### 2.9 Benutzer, Schlüsselspeicher, Wiederherstellung

- **Registrierung (`keygen`):** Ab Version 1.5 legt `keygen` den Benutzer in der Form des Pins an [V], abgeleitet aus A3/O1 und O8 (Prüfung 50c-2, L3). `KeygenWithOptions` hat den Pin in `cfg.Pin` (`client/client.go:140-144`). Gebaut wird das in P7b; im Betrieb wirkt es erst mit dem ersten hybriden Pin aus P8 (Abschnitt 4, Vorgabe 3).
  - Hybrider Pin: ML-DSA-Root (Feld 5), Generation 1 mit allen vier Schlüsseln, hybride Signaturen über `user-gen` und `user.rec`.
  - Nicht hybrider Pin: wie heute. Einen hybriden Benutzer nähme das Log dieser Plattform nicht an (Regel 9).
  Ein neuer Befehl oder eine neue Option kommt nicht hinzu.
- **Neue Generation (`device lost`):** Es entsteht dieselbe Generation wie heute, mit den hybriden Feldern. Abläufe und Regeln 2.2 Punkt 1 bis 5 bleiben.
- **Schlüsselspeicher:**
  - Version 2 hält Ed25519-Identität, X25519-Entpackschlüssel, hybriden Entpackschlüssel und ML-DSA-Identität der aktuellen Generation.
  - `Open` prüft alle vier gegen `user.rec`, wie heute in `client/client.go:781`.
  - Version 1 bleibt lesbar, gilt aber nur für nicht hybride Benutzer, also nur auf nicht hybriden Plattformen.
- **Wiederherstellung aus dem Seed** (`client/restore.go:118-125`, `devicelost.go:441-448`): Für jede Generation werden alle vier Schlüssel abgeleitet und gegen `user.rec` geprüft. Shamir bleibt unverändert.
- **Wiederherstellungsempfänger:**
  - `RecoveryKeygen` (`client/recovery.go:40`) leitet zusätzlich den hybriden Entpackschlüssel ab und schreibt Feld 4, auf jeder Plattform. Auf einer nicht hybriden Plattform bleibt Feld 4 ungenutzt, weil S1-Epochen an Feld 2 verpacken.
  - `recovery-pub` wird wie heute nie ersetzt (`recovery.go:117-137`, `ErrExists`). Ein neuer Seed ist ein neuer Empfänger mit neuer Kennung (`RecoveryGen`, `recovery.go:29`).
  - Ein Aufrüsten desselben Empfängers gibt es nach A3 nicht. Der Widerspruch zwischen Ersetzen und `WriteRecoveryPub` aus Fassung 1 entfällt damit (Prüfung 50-2, M3).
  - Die Identität des Wiederherstellungsempfängers (Feld 3) signiert im Code nichts. Ob sie einen ML-DSA-Teil braucht, hängt an Q1 (PQ-Q6).
  - Bestätigt wird weiter über den Fingerabdruck (K3 Punkt 3, `confirmedRecovery`).

### 2.10 Plattform, Zeremonie, Pins, Zeugen, Köpfe [O]

- **Zeremonie:** Für eine hybride Plattform leitet `init` aus dem Plattform-Root zusätzlich die ML-DSA-Schlüssel von Identität, Admin und Ingest ab (2.2) und schreibt:
  - Schlüsseldateien mit beiden Seeds;
  - hybride Zertifikate;
  - einen Pin mit hybrider Identität.
- **Form der Zeremonie [O12] (Prüfung 50c-2, M2):**
  - `ceremony.Init` und `InitDev` legen eine hybride Plattform genau dann an, wenn die übergebenen Zeugen hybrid sind; gemischte Zeugen sind ein Fehler (P7). Eine Option für die Form gibt es nicht.
  - Ab P8 nimmt `gomail-ceremony init` nur noch hybride Zeugenzeilen an und legt damit nur noch hybride Plattformen an. `init --dev` legt ab P8 eine hybride Entwicklungsplattform mit hybridem Entwicklungszeugen an. Bis P8 bleibt beides wie heute (Abschnitt 4, Vorgabe 3).
  - Auf einer bestehenden Plattform folgen alle Befehle der Form ihres Pins: `ingest-rotate`, `admin-rotate`, `succeed`, `revoke` und `publish` erzeugen auf einer hybriden Plattform hybride Schlüssel, Zertifikate und Nachfolgen, auf einer nicht hybriden wie heute nur Ed25519 (Regel 9). Sonst lehnte `admitCert` bzw. `admitSucc` das Ergebnis ab, und eine alte Plattform könnte nach einem Widerruf keine Ingest-Generation mehr neu ausstellen (PLAN 2.3). `publish` lehnt einen Export ab, dessen Form nicht die des Datenverzeichnisses ist.
  - Dafür braucht die Zeremonie die Form des Pins. `UnlockOptions` (`ceremony/api.go:344-353`) trägt heute nur `IdentityGen` und `IdentityPub` (Ed25519); `unlock` prüft den wiederhergestellten Root nur daran (`unlock.go:101,148-153`). `UnlockOptions` bekommt additiv den ML-DSA-Schlüssel der aktuellen Identität aus dem Pin; ist er gesetzt, ist die Plattform hybrid, und `unlock` vergleicht auch ihn (der Ed25519-Teil genügte, weil die Ableitung deterministisch ist; der zweite Vergleich kostet nichts). Das gilt für `ingest-rotate`, `admin-rotate`, `succeed`, `revoke` und `reshare`, die `UnlockOptions` teilen; `reshare` erzeugt selbst keine Schlüssel (P7; Prüfung 50d-1, H3).
  - `succeed` mit `--witness` bzw. mit Zeugen einer anderen Form als der Pin wird vor jeder Abfrage eines Anteils und vor jeder Signatur abgelehnt. Sonst bliebe die Plattform halb nachgefolgt: Nachfolge geschrieben, Pin ungültig (P7 für die API, P8 für die CLI; Prüfung 50d-1, H4).
  - Neue Befehle oder Optionen gibt es nicht.
  - **Folge [O12]:** Ab P8 erzeugt `gomail-witness keygen` nur hybride Schlüssel, und ein gemischter Pin ist ungültig. Eine nicht hybride Plattform bekommt deshalb keinen neuen Zeugenschlüssel mehr; ihre vorhandenen Zeugenschlüssel bleiben benutzbar, auch für `succeed --witness`. Hingenommen nach A3 und A5 (ersetzt E7 aus Fassung 1): Es gibt keinen Bestand (HP29, 5.3).
- **Neue Plattform = neues Log [O12] (Prüfung 50c-1, H2):** Eine hybride Plattform bekommt immer ein neues Datenverzeichnis mit eigenem Log, empfohlen mit neuem Origin.
  - Ein hybrider Pin über einem bestehenden nicht hybriden Datenverzeichnis (gleicher Plattform-Root, also gleiche Ed25519-Identitäten) wird nicht benutzt: Der Server startet nicht, weil `platform/identity-<g>.pub` nicht zum Pin passt (`cmd/gomail-server/checks.go:88`; 32 gegen 1.984 Byte). Bis P4 startet er unter einem hybriden Pin ohnehin nicht (Abschnitt 4, Vorgabe 4); der Fall wird deshalb in P4 getestet.
  - Ohne diese Sperre wären unter dem anderen Fingerabdruck alle alten Einträge ungültig (fail closed). Der Server würde aber über ungültige Einträge signieren bzw. alarmieren, und Benutzer-IDs und Epochennummern würden wieder frei.
  - Szenario in P4, Ablauf im RUNBOOK (P8, P9).
- **Pin:** Identitätsliste (Feld 8), aktuelle Identität (Felder 2 und 9) und Zeugen (Feld 5) tragen ML-DSA-Schlüssel. Feld 7 (Widerrufe) bleibt unverändert.
  - **Ganz oder gar nicht (Regel 9) [O8]:** Ist die aktuelle Identität hybrid, müssen alle Identitäten der Liste und, nach E11 (a), alle Zeugen hybrid sein. Ist sie es nicht, darf kein Eintrag einen ML-DSA-Schlüssel tragen. Ein gemischter Pin wird beim Dekodieren abgelehnt (`store.DecodePlatformPin`, `translog.CheckIdentities` `verifier.go:327-349`).
  - Zusammen mit „eine Identität zertifiziert nur eine Nachfolgerin ihrer Form“ [V] (2.5) ändert sich die Form einer Plattform nie. Jedes Log hängt damit an genau einer Form.
  - **Fingerabdruck des Prüfindex (Prüfung 50b-1, N1):** `anchorHash` (`translog/state.go:123-146`) hasht heute je Identität nur Generation und Ed25519-Schlüssel. Eine neue Zeremonie mit demselben Plattform-Root ergibt dieselben Ed25519-Identitäten, weil die Labels gleich sind. Ein Pin, der sich nur in den ML-DSA-Schlüsseln oder in der Form unterscheidet, verwürfe den Prüfindex sonst nicht. Vorschlag [V]: Bei einem hybriden Pin folgen nach den bisherigen Teilen ein eigener Trenner `"\x00gomail/v1/translog-anchor-mldsa\x00"` und die ML-DSA-Schlüssel der Identitäten in Listenreihenfolge, jeder mit fester Länge 1.952. Ein nicht hybrider Pin behält seinen Hash, ein für ihn gebauter Prüfindex bleibt gültig. P3b.
  - **Nicht hybride Pins (PQ-Q22):** Ein Client nach Version 1.5 nimmt einen nicht hybriden Pin weiter an. Die Plattform ist dann ganz Suite 1 (Regel 9), und der Client warnt (2.8, „Folgen“). Wird ein hybrider Pin durch einen nicht hybriden mit denselben Ed25519-Identitäten ersetzt, führt der andere Fingerabdruck zum Neuaufbau des Prüfindex. Unter dem nicht hybriden Pin sind dann alle hybriden Benutzer, Zertifikate und Epochen des Logs ungültig (Regel 9, fail closed). Eine Herabstufung über den Pin bringt also keine gültige Signatur alter Form hervor.
- **Kopier- und Vergleichsstellen von Pin- und Zeugeneinträgen [O13] (Prüfung 50c-2, M3; Prüfung 50c-1, N2; Prüfung 50d-1, N4):** Sie tragen ab P3b den ML-DSA-Schlüssel mit, damit kein Eintrag ihn still verliert, und jeder Vergleich vergleicht beide Schlüssel. Sonst gälte ein `witnesses.rec` mit anderen ML-DSA-Schlüsseln als „gleich“: `init` übernähme es still, `publish` ersetzte es nicht, und der Server rechnete mit falschen Zeugen.
  - `witness/witnesses.go` (Feld 3 in `Encode`/`DecodeWitnesses`);
  - `ceremony/pin.go:80-121` (`PinIdentities`, `pinWitnesses`; `sameWitnesses` `:106-121` entscheidet in `publish.go:583`, ob `witnesses.rec` vom Pin abweicht und `--replace-witnesses` nötig ist);
  - `cmd/gomail-server/init.go:165-209` (`initWitnesses`, heute nur `Name` und `Pub`, `:167`; `sameWitnessSet` `:195-209` vergleicht `init --witnesses` mit dem Pin);
  - `cmd/gomail-server/main.go:428-448` (`readWitnesses` vergleicht auch den ML-DSA-Schlüssel, heute nur Name und Ed25519, `:443`);
  - `client/log.go:111-122` (Zeugen und aktuelle Identität), `client/read.go:155-182`;
  - `testenv/testenv.go:285-289` (Identitäten über `AnchorFromPin` statt von Hand, `:288`);
  - `translog/impl.go:951-962` (`CheckPlatform`, 2.8).
- **Eindeutigkeit hybrider Zeugen (Prüfung 50d-1, H1):** Heute unterscheiden `checkWitnessSet` (`translog/verifier.go:719-731`) und die Quorumzählung (`:669-675`) Zeugen über `witnessKey`, die 32 Byte Ed25519. Unter einem hybriden Pin darf sich **keiner der beiden Teile** zwischen zwei Einträgen wiederholen: geprüft beim Dekodieren (`store.DecodePlatformPin`, `witness.Witnesses.check`, P3b) und in `checkWitnessSet` (P6). Das Quorum zählt je Teil: Eine Gegensignatur zählt nur, wenn weder der Ed25519- noch der ML-DSA-Schlüssel ihres Zeugen schon gezählt ist (P6). Zählte man den verketteten Schlüssel, zählte ein Ed25519-Schlüssel mit zwei ML-DSA-Schlüsseln doppelt, das Quorum ließe sich durch eine Partei aufblähen.
- **Zwischenstand bis P6 [O13] (Prüfung 50c-2, H4):** P3b gibt den Pin-Einträgen den ML-DSA-Schlüssel, die Prüfung hybrider Gegensignaturen kommt erst mit P6.
  - Bis dahin lehnt jede Prüfstelle einen Pin oder ein `witnesses.rec` mit hybriden Zeugen ab (fail closed). Dafür gibt es in P3b einen neuen Konstruktor für Zeugenprüfer aus einem vollständigen Eintrag (Name, Ed25519, ML-DSA). Er liefert für einen Eintrag mit ML-DSA-Schlüssel einen Fehler und ersetzt `NewWitnessVerifier(w.Name, w.Pub)` an allen Stellen, die Zeugen aus Pin oder `witnesses.rec` bauen: `client/log.go:114` und `witness.Key.Verifier` (`witness/witnesses.go:48-54`, Aufruf `:53`). `witness.Witnesses.Verifiers` (`:142-152`) ruft `Key.Verifier` für jeden Eintrag auf; `Verifiers` rufen `cmd/gomail-server/main.go:617-629` (`openLogSide`), `ceremony/publish.go:713` (`OpenLog`) und `testenv.go:298` auf. Andere Aufrufer von `Key.Verifier` außerhalb von Tests gibt es nicht. Der eigene Prüfer des Zeugen (`witness/key.go:92`) baut keinen Eintrag aus Pin oder `witnesses.rec`; er kommt mit der Schlüsseldatei in P6 (Prüfung 50d-1, H5; Prüfung 50d-2, H7).
  - **Server (Prüfung 50d-1, N2):** Der Konstruktor allein hielte den Server nicht auf. Er baut seine Zeugenprüfer nur aus `platform/witnesses.rec` (`main.go:617-624`) und vergleicht die Zeugen des Pins damit nur (`readWitnesses`, `main.go:428-448`). Deshalb gilt in P3b zweierlei: Von P3b bis P4 lehnt jeder Befehl von `gomail-server` einen hybriden Pin ab, an der Form des Pins und nicht an der Schlüsseldatei (Abschnitt 4, Vorgabe 4). Und die Formregel für `witnesses.rec` („Eine Form je Log“ unten) kommt schon mit P3b, das `readWitnesses` ohnehin ändert.
  - Bis P6 öffnet deshalb weder Client noch Server ein Log mit hybridem Pin, der Client wegen des Konstruktors, der Server wegen der Sperre (bis P4). Tests von P3b prüfen Regel 9 auf Ebene von `translog`, mit Zeugen außerhalb des Pins, und prüfen jeweils den Fehlerwert, nicht nur den Abbruch.
  - Eine Ed25519-Gegensignatur eines hybriden Zeugen zählt nie, auch nicht nach P6: P6 baut für einen hybriden Eintrag nur einen hybriden Prüfer (Regel 8). `NewWitnessVerifier(name, ed25519)` bleibt für nicht hybride Einträge.
- **Zeugen [A: E11 (a)]:**
  - Die Schlüsseldatei bekommt das Algorithmusbyte 0xff mit Kennung (siehe „Algorithmusbyte“ unten), den Ed25519-Seed und den ML-DSA-Seed: 1 + 30 + 32 + 32 = 95 Byte, Base64 128 Zeichen. Die Zeile `PRIVATE+KEY+<name>+<hash>+<base64>` hat damit höchstens 12 + 64 + 1 + 8 + 1 + 128 = 214 Zeichen; `MaxKeyFile` 512 reicht. `note.NewSigner` kennt das Algorithmusbyte nicht; `loadKey` (`witness/key.go:52-99`) liest die Zeile deshalb selbst.
  - Gegensignaturen sind hybride Signaturzeilen nach 2.4.
  - Ein Zeuge mit hybridem Pin-Eintrag zählt nur mit hybrider Gegensignatur.
  - `gomail-witness keygen` erzeugt bis P8 Ed25519-Schlüssel wie heute, ab P8 nur hybride [O12], ohne neue Option. P6 bringt `KeygenHybrid` additiv in die Bibliothek (`witness/key.go`). `witness.Keygen` (`witness/key.go:29-47`) bleibt dauerhaft Ed25519; P8 stellt nur den Aufruf in `cmd/gomail-witness/main.go:87` auf `KeygenHybrid` um. So bleiben die Tests von `internal/witness` und `internal/loghttp`, die `Keygen` und danach `note.NewVerifier` benutzen, grün (Prüfung 50d-2, M1 (a); 4.2).
- **Eine Form je Log [O12] (Prüfung 50c-1, H5):**
  - `platform/witnesses.rec` ist ganz hybrid oder gar nicht und hat die Form des Pins. Weicht die Form ab, startet der Server nicht (P3b, eigener Fehlerwert; Prüfung 50d-1, N2). Heute warnt er bei jeder Abweichung nur (`cmd/gomail-server/main.go:619-621`); eine Abweichung nur in den Mitgliedern bleibt eine Warnung.
  - `gomail-witness serve` nimmt für `--log-key` nur eine Form an, und zwar die seines eigenen Schlüssels [V]: Ein hybrider Zeuge gegensigniert nur für ein hybrides Log, ein Ed25519-Zeuge nur für ein nicht hybrides. Mehrere `--log-key` für den Wechsel des Ingest-Schlüssels bleiben möglich, alle in derselben Form. Eine Abweichung ist ein Fehler beim Start (`logVerifiers`, `witness/witness.go:402-422`; P6).
- **Zeugenschlüsselzeile (Prüfung 50b-2, L4) [V]:** Die öffentliche Zeile hat die Form von `x/mod/sumdb/note`: `<name>+<hash>+<base64(0xff ‖ Kennung (30) ‖ Ed25519 (32) ‖ ML-DSA-65 (1.952))>`, zusammen 2.015 Byte. Der Hash besteht wie bei `note` und nach C2SP aus den ersten vier Byte von SHA-256 über Name, Zeilenumbruch (0x0A), Typbyte und Schlüssel, hier also über Name, 0x0A, 0xff, Kennung, Ed25519 und ML-DSA. Base64 von 2.015 Byte hat 2.688 Zeichen; mit Name (1 bis 64 Zeichen, `witness.MaxName`), zwei `+` und acht Zeichen Hash ist die Zeile 2.699 bis 2.762 Zeichen lang.
  - Sie ist die Ausgabe von `gomail-witness keygen` und der Wert von `gomail-ceremony … --witness <name>=<zeile>` (`cmd/gomail-ceremony/main.go:2131,2314`) und `gomail-witness serve --log-key <zeile>` (`cmd/gomail-witness/main.go:102`). Die Optionen bleiben, ihr Wert bekommt ein zweites Format. Das ist eine Formatänderung bestehender Optionen (HP25).
  - **Kanonisch (Prüfung 50c-1, H3 (a)):** Jede Zeile wird nach dem Dekodieren neu kodiert und mit der Eingabe verglichen, wie heute `parseWitness` über `NewEd25519VerifierKey`; der Hash wird nachgerechnet. Base64 von 2.015 Byte (2.015 = 3 · 671 + 2) endet mit einem `=` und hat zwei freie Bits, die `StdEncoding` ohne `Strict` sonst in mehreren Schreibweisen annimmt.
  - **Private Zeile (H3 (b)):** Der Hash in `PRIVATE+KEY+<name>+<hash>+…` wird wie bei `note` über den öffentlichen Schlüssel (0xff ‖ Kennung ‖ Ed25519 ‖ ML-DSA) gebildet, nicht über die Seeds. Die private Zeile trägt 0xff und dieselbe Kennung vor den beiden Seeds.
  - **Algorithmusbyte (Prüfung 50c-1, H3 (c); Prüfung 50d-1, N1) [V]:** 0xff, direkt gefolgt von der festen ASCII-Kennung `gomail/v1/note/ed25519-mldsa65` (30 Byte), im öffentlichen und im privaten Schlüssel. Das C2SP-Register „signed-note“ (nachgelesen in Prüfung 50d-1 und für diese Fassung erneut) vergibt:
    - 0x01 Ed25519; 0x02 ECDSA (transparency-dev/witness); 0x03 reserviert; 0x04 Ed25519-Cosignature mit Zeitstempel (tlog-checkpoint); 0x05 RFC 6962 `TreeHeadSignature` (static-ct-api); 0x06 ML-DSA-44-Cosignature mit Zeitstempel (tlog-checkpoint);
    - 0xfa–0xfe reserviert für spätere Verwendung;
    - 0xff „reserved for signature types without an identifier byte assigned by this specification“, mit der Empfehlung, dahinter eine längere, kaum kollidierende Kennung zu setzen.
    - 0x07–0xf9 vergibt nur die Spezifikation selbst; ein selbst gewählter Wert dort könnte mit einer späteren Vergabe kollidieren. Die Regel „kein Wert aus dem Register“ aus Fassung 4 war deshalb falsch: Richtig ist der Wert, den das Register für Typen ohne eigenes Byte vorsieht, also 0xff mit Kennung.
    - Die Kennung beginnt bewusst nicht mit `gomail/v1/hsig/`: Kein String ist zugleich Kennung eines Schlüsseltyps und Präfix signierter Nachrichten (2.4).
    - Beim Parsen wird die Kennung byte-genau verglichen; danach folgen genau 32 + 1.952 Byte (öffentlich) bzw. 32 + 32 Byte (privat). Sie geht als Teil des Schlüssels in den Hash ein, ein Schlüssel mit anderer Kennung hat also einen anderen Hash.
    - Signaturzeilen enthalten die Kennung nicht (4 Byte Hash ‖ 3.373 Byte Signatur); die Größen der Köpfe ändern sich nicht.
    - P0 legt Byte und Kennung fest (PQ-Q12).
  - `maxVerifierKey` (`cmd/gomail-ceremony/main.go:452`) steigt in P8 von 256 auf 4 KiB [V]. `parseWitness` (`main.go:472-495`) nimmt dann Algorithmus 1 (33 Byte) oder 0xff mit Kennung (2.015 Byte) und prüft die Zeile wie oben; `init` verlangt die hybride Form, `succeed` die Form des Pins. `logVerifiers` liest ab P6 beide Formen, je Prozess eine; `note.NewVerifier` allein reicht nicht.
  - Die Zeile des Log-Schlüssels (Name `gomail-log`, Ausgabe der Zeremonie für `--log-key`) hat dieselbe Form.
- **Baumköpfe (Prüfung 50c-1, H4):** Der Ingest-Schlüssel signiert hybrid (2.4, „Baumköpfe“), sobald sein Zertifikat hybrid ist. Eine Zeile ist etwa 4,5 KB lang: Base64 von 4 + 3.373 Byte = 4.504 Zeichen plus Name. Kopftext höchstens 223 Byte (`MaxHeadText`), dazu die Log-Signatur und 16 Gegensignaturen mit Namen von 64 Byte: höchstens 77.928 Byte.
  - Mit hybriden Gegensignaturen trägt die bisherige Grenze `MaxHeadNote` 16 KiB höchstens zwei Zeugen (223 + 1 + 4.520 + 2 · 4.574 = 13.892 Byte; mit drei 18.466).
  - Bis P6 kommt ein hybrider Kopf nur in Tests von P3b vor: hybride Log-Signatur und Ed25519-Gegensignaturen von Testzeugen außerhalb des Pins, unter 16 KiB. Ein Log mit hybridem Pin lässt sich bis P6 nicht öffnen (Zwischenstand oben).
  - P6 führt zusammen mit den hybriden Gegensignaturen die Grenze 96 KiB für hybride Köpfe ein; `MaxHeadNote` bleibt 16 KiB für nicht hybride (2.14).
- **Prüfindex des Clients:**
  - Er speichert Schlüssel mit fester Länge 32 (`translog/state.go:263-295`) und das Urteil über jeden Eintrag nur einmal (`translog/doc.go:723-733`).
  - Neue Längen und eine erhöhte `stateVersion` (`state.go:102`) lösen einen Neuaufbau ab Eintrag 0 aus (`state.go:228-246`, Prüfung 50-2, N6).
  - `userState` (`state.go:65-69`) bekommt den ML-DSA-Root, die ML-DSA-Identitäten und damit das Kennzeichen „hybrid“ [V]: hybrid genau dann, wenn der ML-DSA-Root gesetzt ist. `certState` und `succState` (`state.go:77-90`) bekommen den ML-DSA-Schlüssel (Prüfung 50c-2, L2). `checkStructure` (`state.go:244-305`) prüft die neuen Längen.
  - Ohne Bestand betrifft das nur Test- und Entwicklungsinstallationen.
- **Verträglichkeit:** Zeugen aus dem Go-Ökosystem, die nur Ed25519 kennen, können für einen hybriden Pin nicht mehr gegensignieren (E11, PQ-Q12). Im PoC ist der Zeuge ein eigener Prozess (`gomail-witness`).
- **Nicht hybride Pins** aus Test- und Entwicklungsdaten bleiben lesbar und gültig, mit Regel 9 (siehe „Pin“, PQ-Q22).

### 2.11 Server (Ingest)

- `ingest` verschlüsselt Mail, Metadaten und Begriffslisten für die Schlüssel der Epoche (`delivery.go:413,710,772`). Die Suite übernimmt er aus `e.Suite` der signierten `epoch.rec`, nie aus eigener Wahl (Regel 2).
- `job.metaPub` und `batch.metaPub` (`queue.go:25,41`) werden zu Schlüsseln je Suite.
- Metadaten und Begriffslisten signiert er nach 2.5 in der Form seines Ingest-Schlüssels: auf einer hybriden Plattform hybrid (alle Epochen sind S2), auf einer nicht hybriden Ed25519 wie bisher (alle Epochen sind S1). Ein Fall „hybrider Schlüssel in einer S1-Epoche“ oder umgekehrt kommt wegen Regel 9 nicht vor; trifft er doch ein, lehnt der Ingest ab (fail closed).
- Die Selbstprüfung (`selfcheck.go:34-65`) prüft beide Formen. Den ML-DSA-Seed liest der Server aus Feld 4 der Ingest-Schlüsseldatei; gelesen wird er in P3b (additiv neben `ceremony.ReadKey`, `ceremony/ceremony.go:91`), weil die Kopfsignatur des Logs denselben Schlüssel braucht.
- Eine Epoche, die eine der Regeln verletzt, ist im Log nicht zugelassen. Der Ingest verschlüsselt nie für sie (`CheckEpoch`, 2.8).
- Ein Server vor Version 1.5 kann einen hybriden Pin nicht dekodieren und startet auf einer hybriden Plattform nicht (fail closed). Auf einer nicht hybriden Plattform gibt es keine S2-Epoche. Eine eigene SMTP-Antwort für eine unbekannte Suite ist deshalb nicht nötig (Prüfung 50b-1, N2; Prüfung 50b-2, M1 (b)).
- Kosten: eine ML-KEM-768-Kapselung je Empfängereintrag und eine ML-DSA-65-Signatur je Metadatendatei und Begriffsliste. Gemessen ist das nicht (P9).

### 2.12 Suche und Index

Kein Algorithmus ändert sich. Suchmarken bleiben HMAC-SHA256 mit dem symmetrischen Indexschlüssel aus der Verpackung. `pending/`, Indexsegmente, `fulltext.gml` und `folders.gml` werden für `meta` der Epoche verschlüsselt und nach 2.5 signiert. Sie gehen damit mit der Epoche in Suite 2 über.

### 2.13 Transparenzlog (berichtigt)

- Der Baum bleibt SHA-256. Köpfe und Gegensignaturen werden hybrid (2.10).
- Einträge werden größer (`user.rec`, `epoch.rec`). `translog.MaxContent` = `store.MaxUserFile` (`entry.go:64`) bleibt die Grenze (2.14).
- **Berichtigung zu Fassung 2 (Prüfung 50b-1, M2; Prüfung 50b-2, M2):** Fassung 2 sagte, das Log nehme hybride Benutzer und S2-Epochen an, „sobald P3 zusammengeführt ist“. Das stimmt nicht.
  - `store.DecodeUser`/`DecodeEpoch` (`entry.go:246,252`) nehmen nach P3 beide Formen an. Die Zulassung entscheidet aber erst `admit` im gemeinsamen Zustand (`translog/state.go:426-464`).
  - `admitEpoch` prüft die Epochensignatur mit dem Ed25519-Schlüssel aus `userState.Idents` (`state.go:592-594`). `userState` hält nur 32-Byte-Schlüssel (`state.go:65-69`). Eine S2-Epoche mit 3.373-Byte-Signatur lässt das Log deshalb erst nach P3b zu.
  - Dieselben Urteile brauchen Server-Log, Prüfindex des Clients und Ingest (2.8). Die Regeln gehören deshalb in `translog/state.go`, nicht in den Client, und ins neue Paket P3b direkt nach P3 [O9].
- P3b übernimmt außerdem die Pin-Typen, `translog.Identity`/`IdentityKey` (`verifier.go:291-294,355-360`; benutzt in `client/read.go:45-110,155-182` und `cmd/gomail-server/main.go:337`), Schlüsseltabellen (`impl.go:1210-1274`), Prüfschlüssel aus Ingest-Zertifikaten (`operator.go:119,294`) und die Kopfsignatur des Logs (`translog/head.go:258-285`, `cmd/gomail-server/main.go:610-638`).
- P3b übernimmt auch die Plattformeinträge des Prüfindex und alle Urteilsstellen aus 2.8 (Prüfung 50c-1, N1; Prüfung 50c-2, L2), die Kopierstellen von Pin- und Zeugeneinträgen und die Ablehnung hybrider Zeugen bis P6 (O13, 2.10), dazu `translog/doc.go` (Gültigkeitsregeln, Pin, `MaxPinFile` `doc.go:1054-1070`) und den Kommentar `store/records.go:543-552` (Prüfung 50c-2, H2).
- Die hybride Prüfung von Zeugenschlüsseln und Gegensignaturen (`verifier.go:1007-1031`) und die Grenze für hybride Köpfe (2.14, auch in `translog/doc.go:45`) kommen in P6.

### 2.14 Grenzen je Suite [A], Werte [V]

Grenzen und Vektoren der Suite 1 bleiben (A6). Für Suite 2 bzw. hybride Schlüssel gelten:

| Grenze | S1 (bleibt) | S2 / hybrid [V] | Bedarf (Rechnung) | Prüfstelle |
|---|---|---|---|---|
| `MaxTrailerSize` | 1.024 | 4.096 | 3.436 | `envelope/parse.go:121`; `MaxFileSize` (`envelope.go:74`) und damit `store.MaxMailFile` (`store/store.go:30`) wachsen um 3.072; die Erwartungswerte in `store/fs29a_test.go:164,167` ändern sich mit (P2, O10) |
| `MaxRecipientsSize`, `MaxRecipients` | 16 KiB, 4 | gleich | 5.002 | – |
| `MaxRecordFile` (`epoch.rec`, Zertifikate, Vermerke) | 64 KiB | gleich | `epoch.rec` höchstens 52.252, `platform-cert` 5.437, `checkpoint` 3.650 | – |
| `MaxWrapFile` | 16 KiB | gleich | etwa 5 KiB | – |
| `MaxUserFile` = `translog.MaxContent` | 512 KiB | gleich | – | – |
| Generationen in `user.rec` | 1.024 | **64** | 64 Generationen: 433.444 Byte; 77 ist die Höchstzahl in 512 KiB (520.388) | `store.DecodeUser`, vor `ReplaceUser` mit eigenem Fehler |
| Köpfe, HTTP Server–Zeuge | `MaxHeadNote` 16 KiB | **96 KiB** als eigene Konstante (`MaxHeadNoteHybrid`) [V]; `MaxHeadNote` bleibt | 77.928 | `MaxHeadNote` definiert `translog/head.go:52`; geprüft in `translog/head.go:235`, `verifier.go:641`, `operator.go:156,715`, gelesen mit der Grenze in `impl.go:1150`, `files.go:229,237`, `operator.go:240,318,872`; `witness/witness.go:482,637`, `witness/client.go:35`; `client/log.go:132`; `loghttp/loghttp.go:688,693` (Prüfung 50b-2, H3; vollständig nach Prüfung 50d-2, L3) |
| `MaxPinFile` | 64 KiB | **640 KiB** Lesegrenze für jeden Pin; 64 KiB für einen nicht hybriden Pin nach dem Dekodieren | 596.525 (256 Identitäten, 16 Zeugen, 512 Widerrufe; Prüfung 50-2, L7) | definiert `store/records.go:552` und `translog/verifier.go:312` (nur in Tests verwendet), gleich gehalten durch `translog/anchor_test.go:247`; gelesen in `store/store.go:591-592` (`ReadPlatformPin`) und `cmd/gomail-server/main.go:381`. Beide Konstanten und beide Lesestellen ändert P3b zusammen (O10) |
| `MaxIdentities`, `MaxWitnesses`, `MaxRevoked` | 256, 16, 512 | gleich | – | – |
| Zeugenschlüsseldatei `MaxKeyFile` | 512 | gleich | höchstens 214 Zeichen (2.10) | `witness/key.go:52-99` |
| Zeugenschlüsselzeile `maxVerifierKey` (`--witness`) | 256 | **4 KiB** | 2.762 Zeichen, mit `<name>=` höchstens 2.827 | `cmd/gomail-ceremony/main.go:452,472-495` (Prüfung 50b-2, L4) |
| Prüfindex `MaxIndexFile` | 256 MiB | gleich | etwa 5,5 KB je hybridem Benutzer mit einer Generation (zwei ML-DSA-Schlüssel in Base64) | `translog/state.go:114,229` |

Welche Grenze gilt, folgt aus Daten, die vorher geprüft sind:
- beim Trailer aus dem Suite-Byte der Präambel;
- beim Kopf aus dem gepinnten Schlüssel des Logs bzw. aus der Form des Pins; ein Kopf, der für die Form zu groß ist, wird vor jeder Speicherreservierung abgelehnt;
- bei `user.rec` aus Feld 5.

**Köpfe: Grenze je Form (Prüfung 50d-2, L3) [V].** Fassung 4 ließ offen, ob P6 `MaxHeadNote` für alle Formen auf 96 KiB hebt (dann änderte P6 schon im Betrieb die Grenze nicht hybrider Plattformen, gegen A6 und gegen „Aktivierung nur in P8“) oder je Form. Festgelegt ist die Grenze je Form, ohne Änderung des Bestehenden:
- `translog.MaxHeadNote` bleibt 16 KiB und gilt weiter für jeden nicht hybriden Kopf. Neu ist `translog.MaxHeadNoteHybrid` mit 96 KiB, nur für Köpfe eines hybriden Logs.
- Jede Stelle aus der Tabelle wählt die Grenze aus einer Form, die sie vor dem Lesen kennt: `translog` aus dem Pin bzw. den Identitäten, mit denen das Log geöffnet ist; der Zeuge (`witness.go`, `client.go`) aus der Form seines eigenen Schlüssels, die nach 2.10 auch die Form aller `--log-key` ist; der Client (`client/log.go:132`) aus dem Pin; `loghttp` aus `Config.LogKey` (hybrider Log-Prüfer). Wo eine Funktion die Form nicht kennt (`OpenHead` `head.go:235`, `splitNote` `operator.go:156`), bekommt sie die Grenze additiv übergeben bzw. eine hybride Variante; der bestehende Aufruf behält 16 KiB.
- Nicht hybride Wege bleiben damit byte-gleich, im Betrieb ändert sich vor P8 nichts, und kein bestehender Test ändert sich. Die Tests, die an `MaxHeadNote` hängen, laufen alle mit nicht hybriden Schlüsseln und bleiben grün (4.2, P6). Neue Tests in P6 prüfen 96 KiB für hybride und weiter 16 KiB für nicht hybride Köpfe.

**Pin (Prüfung 50b-1, H5; Prüfung 50b-2, L3).** Beim Pin gibt es keinen vorher geprüften Schlüssel: Die Form steht im Pin selbst. Jeder Pin wird deshalb mit 640 KiB gelesen. Nach dem Dekodieren wird ein nicht hybrider Pin über 64 KiB abgelehnt; so bleibt die Grenze der Suite 1 (A6) erhalten.

**Prüfindex (Prüfung 50b-2, H2).** Mit ML-DSA-Schlüsseln in `userState` passen bei `MaxIndexFile` 256 MiB etwa 48.000 hybride Benutzer mit einer Generation in den Prüfindex statt bisher etwa 1,7 Mio. Für den PoC reicht das. Vorschlag [V]: P3b speichert die Schlüssel; die Alternative, nur einen Hash zu speichern und den Schlüssel bei Bedarf aus dem Log zu lesen wie `chain` (`state.go:541-571`), bleibt für später. P9 misst die Größe.

Zu `user.rec`:
- „Je Suite anheben“ (A6) heißt hier eine eigene, niedrigere Höchstzahl von Generationen bei unveränderter Dateigrenze.
- Die Alternative ist eine größere Datei: `MaxUserFile` und `translog.MaxContent` auf knapp 1 MiB, dann höchstens 155 Generationen (1.042.052 Byte). Das liegt aber an der Phase-0-Grenze `rec.MaxRecordSize` und verdoppelt die Prüfkosten je Eintrag (`translog/doc.go:730-733`).
- 64 Geräteverluste je Benutzer sind kein realistischer Fall. Der Auftraggeber hat die Abwägung als E10 (a) entschieden: 512 KiB, höchstens 64 Generationen.

### 2.15 Suite 1 bleibt lesbar, API additiv [A]

- Kein bestehendes Feld ändert Nummer, Typ-String oder Bedeutung. Neue Felder sind optional im Schema. Ihre Pflicht ergibt sich aus Regeln über schon geprüfte Daten (2.7). Wo Längen künftig von Suite oder Form abhängen, bleibt die S1-Kodierung byte-gleich, weil 3.6 jede Länge mitschreibt.
- Die Vektoren aus 1.5 bleiben byte-gleich. Neue Vektoren kommen in **neue** Dateien. Ein Anhängen an bestehende JSON-Dateien würde deren Bytes ändern.
- `rec` und `shamir` ändern sich nicht. Nur falls ein Paket ein neues Schema einführt, bekommt `internal/rec/allschemas_test.go` den Eintrag (2.6).
- **Einzige Ausnahme von „bestehende Daten bleiben lesbar“ (A2): `recovery-pub` ohne Feld 4** (Prüfung 50b-1, N3). Begründung mit A3: Es gibt keinen Bestand, und einen Wiederherstellungsempfänger kann heute niemand anlegen, weil es keinen Befehl gibt (`cmd/gomailctl/commands.go:39-40`, Q1); `RecoveryKeygen` ist nur intern und in Tests erreichbar. Betroffen sind nur Testdaten. Die Ausnahme steht zur Prüfung in 5.3.
- **Tests, die sich ändern (keine Vektoren, Prüfung 50b-2, H9):** Bestehende Tests erwarten, dass Suite 2 abgelehnt wird: `envelope/parse_test.go:135` (P2) und `store/epoch_test.go:72` (P3). Sie ändern sich mit dem jeweiligen Paket. `envelope/envelope_test.go:399` bleibt gültig: `ExpectedSuite: 2` mit einer S1-Datei scheitert auch nach P2 mit `ErrSuite` (`open.go:140-141`; Prüfung 50c-2, H1). Die vollständige Liste je Paket steht in 4.2. `store/epoch_test.go:403-408` setzt Suite 2 nur für den Fall „Suite rückwärts“ und bleibt gültig; sein Kommentar („the PoC knows only suite 1“) wird mit P3 überholt.
- **API additiv (Prüfung 50-2, M1) [V]:**
  - `keys`:
    - neue Label-Konstanten;
    - `UserRoot.HybridUnwrapKey(gen)`, `UserRoot.IdentityKeyMLDSA(gen)`, `UserRoot.RootKeyMLDSA()`, Gegenstücke in `PlatformRoot`;
    - `SignHybrid`/`VerifyHybrid` (2.4);
    - `GenerationCert` bekommt Felder für die hybriden Schlüssel, dazu `NewHybridGenerationCert` und `VerifyHybrid`. `NewGenerationCert`, `Verify` und `VerifyGenerationChain` bleiben für nicht hybride Benutzer unverändert. `Verify` lehnt ein hybrides Zertifikat ab.
    - Ebenso `PlatformCert`, `PlatformSuccession` und `Keystore`.
  - **Bestehende Ed25519-Funktionen, die die Form sehen, lehnen die hybride Form ab** (Prüfung 50d-1, N3). So wird jeder vergessene Aufrufer fail closed, wie beim Konstruktor für Zeugenprüfer (2.10):
    - `GenerationCert.Verify` (`keys/cert.go:243`), `PlatformCert.Verify` (`:405`) und `PlatformSuccession.Verify` (`:518`) bei einem Datensatz mit ML-DSA-Schlüssel (P1);
    - `Epoch.VerifySignature` (`store/epoch.go:245`) bei Feld 5 = 2 und `User.Verify` (`store/user.go:99`) bei einem `user.rec` mit Feld 5 (P3);
    - `translog.IdentityKey` (`verifier.go:355-360`) liefert für einen Eintrag mit ML-DSA-Schlüssel `ok = false` (P3b); der volle Schlüssel kommt über eine neue Funktion.
    - `Checkpoint.Verify` und die Prüfung von `wrap-accept` sehen die Form nicht (kein Feld dafür); für sie gilt die Sperre im Client von P7b bis P5 (Abschnitt 4, Vorgabe 4).
  - `envelope`:
    - `Suite2`;
    - `Recipient` und `RecipientKey` bekommen ein Feld für den hybriden Schlüssel neben dem bestehenden X25519-Feld; `Signer` bekommt ein Feld für den ML-DSA-Schlüssel;
    - `SealOptions` bekommt `Suite`, der Nullwert bedeutet Suite 1;
    - `OpenOptions` bekommt `ResolveHybridSigner`.
    - `NewWriter` prüft, dass die Schlüssel jedes Empfängers und des Unterzeichners zur Suite passen. Vergisst ein Aufrufer bei einer S2-Epoche die Suite, scheitert das Schreiben am fehlenden X25519-Schlüssel. Ein Leser lehnt nach Regel 2 ohnehin ab. `Seal(…, nil)` und alle bestehenden Aufrufer, Tests, Erzeuger und Fuzzer bleiben unverändert gültig.
- Vor jedem Commit von P1 bis P8 werden die Vektoren aus 1.5 und, ab ihrer Entstehung, die neuen S2-Vektoren auf Byte-Gleichheit geprüft (`00-vorgaben.md`).

### 2.16 Einführung ohne Bestand [A3, O1]

- Es gibt keinen Aufrüstbefehl, keinen Weg über `device lost` und keine zweite Runde. E5 und die Frage „zweimal aufrüsten“ entfallen.
- Weil es kein produktives System gibt, gibt es auch keinen Betrieb mit gemischten Programmständen. Erst P8 erzeugt im Betrieb einen hybriden Pin (`gomail-ceremony init`, `init --dev`) und hybride Zeugenschlüssel. Erst damit legen Clients, deren Code seit P7b und P5 dem Pin folgt, hybride Benutzer und S2-Epochen an (Abschnitt 4, Vorgabe 3; O11). Bis dahin entsteht im Betrieb keine hybride Form; die kleineren Betriebsfolgen vor P8 nennt Abschnitt 4 („Was nach jedem Schritt gilt“).
- Damit gilt die Reihenfolge „erst lesen, dann schreiben“ (Prüfung 50-2, L1) durch den Paketschnitt. Frage PQ-Q5 (woran ein Client erkennt, dass alle so weit sind) entfällt.
- Test- und Entwicklungsinstallationen mit Daten von vor Version 1.5 bleiben lesbar und laufen ganz in Suite 1 weiter (Regel 9, O8):
  - S1-Epochen, nicht hybride Benutzer und Pins;
  - neue Benutzer dort sind ebenfalls nicht hybrid (`keygen` folgt dem Pin, 2.9); ein hybrider Benutzer wäre dort ungültig, und ein Ingest-Schlüssel ohne ML-DSA könnte für ihn nicht signieren (Prüfung 50b-1, N2);
  - der Client warnt, dass die Plattform nur Suite 1 hat (2.8).
- Eine hybride Plattform entsteht nur durch eine neue Zeremonie (`gomail-ceremony init` ab Version 1.5), mit neuem Datenverzeichnis und eigenem Log, empfohlen mit neuem Origin (O12, 2.10). Ihre Benutzer registrieren sich neu. Eine Mischung alter und neuer Benutzer auf einer Plattform gibt es nicht. Die Form einer Plattform ändert sich nie [V]; das gilt auch für jede spätere Suite.
- Nach P8 bekommen nicht hybride Plattformen keine neuen Zeugenschlüssel mehr (O12, HP29). Auf ihnen folgen alle Zeremoniebefehle weiter dem nicht hybriden Pin.
- **`recovery-pub` ohne Feld 4** wird auch auf alten Plattformen abgelehnt. Das ist die einzige Abweichung von A2 und mit A3 begründet (2.15).

### 2.17 Restrisiken

- **Entwurfsstand des KEM.** Go beschreibt `MLKEM768X25519` als „from draft-ietf-hpke-pq“ (`pq.go:39-40`). Gespeicherte S2-Dateien hängen an genau dieser Konstruktion. Ändert eine spätere Go-Version sie, wären gespeicherte Dateien nicht mehr lesbar. Der feste S2-Vektor macht das bei jedem Wechsel der Werkzeugkette sichtbar (PQ-Q4).
- **Kein veröffentlichter Vektor** für (0x647a, HKDF-SHA256, AES-256-GCM) (PQ-Q3).
- **Eigene Konstruktion der hybriden Signatur** (2.4). Sie ist einfach und folgt dem Muster der IETF, ist aber nicht extern geprüft (PQ-Q21).
- **Alte Testplattformen erzeugen weiter S1-Daten** (O8). Die wörtliche Lesart von E9 hätte sie eingefroren (5.3).
- **Altbestand (A5):** Test- und Entwicklungsdaten der Suite 1 bleiben HNDL-ausgesetzt. Crypto-Shredding wirkt bei S1-Epochen nicht gegen einen CRQC.
- **Kosten** von ML-DSA beim Empfang und beim Lesen sind ungemessen (P9).
- **Build gegen das FIPS-Modul v1.0.0** macht `crypto/mldsa` unbrauchbar (PQ-Q18). Der Fehler kommt fail closed, aber erst zur Laufzeit.

---

## 3. Wege für die Signaturen (entschieden)

Fassung 1 bewertete drei Wege:
- (a) hybrid mit `crypto/mldsa` unter Go 1.27;
- (b) mit einer Fremdbibliothek unter Go 1.26;
- (c) vorerst nur das KEM.

Sie empfahl (c) mit späterem (a), weil Go 1.27 nicht geprüft war. Der Auftraggeber hat (a) gewählt (A1). Prüfung 50-1 hat die Bedenken ausgeräumt: API von `crypto/mldsa` wie vermutet, `crypto/hpke` unverändert, Phase 0 unter 1.27.5 grün. (b) und (c) sind damit erledigt.

Die zeitkritische Frage aus Fassung 1, ob die Vertrauensanker hybrid werden, solange Ed25519 sicher ist, entfällt mit A3. Benutzer, Plattform und Zeugen sind von Anfang an hybrid. Der Ed25519-Root muss keinen hybriden Root bestätigen.

---

## 4. Schnitt in Pakete

Voraussetzung: Auftrag 53 (Werkzeugkette Go 1.27.5, `x/crypto` v0.58.0) ist zusammengeführt. `00-vorgaben.md` nennt dann `GOTOOLCHAIN=go1.27.5`.

Prüferzahl nach ORCHESTRATION Abschnitt 2: Pakete mit Schlüsseln, Signaturen, Formaten, Epochen, Log oder Prüfregeln im Client bekommen zwei Verifizierer (Spezifikation und Angreifer), alle anderen einen. Jedes Paket prüft vor dem Commit die Vektoren nach 2.15 auf Byte-Gleichheit. Erweiterungen von `internal/testenv` legt jedes Paket in eigene Dateien; `testenv.go` selbst ändern nur P3b und P7 an den genannten Stellen.

**Reihenfolge [O11; Wahl des Weges V]:**

```
P0 → P1 → P2 → P3 → P3b → P6 → P7 → P7b → P5 → P4 → P8 → P9
```

Die Nummern aus Fassung 3 bleiben, damit Verweise gültig bleiben; neu ist P7b. Die Kette läuft streng nacheinander.

**Warum die hybride Testplattform vor Stufe 1 kommt (Prüfung 50c-1, M1; Prüfung 50c-2, M1).** Regel 9 lässt hybride Benutzer und S2-Epochen nur unter einem hybriden Pin zu. Das prüft auch das Client-Log jedes Testclients (`testenv.go:122-131`). Ein S2-Test Ende zu Ende braucht deshalb:
- einen hybriden Pin aus einer Entwicklungszeremonie; `testenv` bekommt Pin und Plattform aus `ceremony.InitDev` (`testenv.go:187`);
- hybride Zeugen mit hybriden Gegensignaturen: Jeder Pin hat mindestens einen Zeugen (`CheckQuorum`, `verifier.go:965-969`), und ein hybrider Pin hat nur hybride Zeugen (Regel 9, E11 (a));
- hybride Benutzer; `testenv.NewUser` legt sie über `client.Keygen` an (`testenv.go:404`).

O11 verlangt diese Testplattform vor P4 und P5.

**Weg (a) statt (b) [V].** Prüfung 50c-1, M1 nennt zwei Wege: (a) P6 und P7 vor P4 und P5 ziehen; (b) ein eigenes Testplattform-Paket direkt nach P3b. Gewählt ist (a):
- Jedes Teil entsteht genau einmal und an seinem endgültigen Ort: hybride Gegensignaturen in `witness` und `translog` (P6), hybride Zeremonie in `ceremony` (P7), Registrierung in der Form des Pins im Client (P7b). Die Testplattform ist kein eigener Bau, sondern `testenv` über diesen Paketen.
- Bei (b) müsste das Testplattform-Paket den Teil von P6 (Signer und Prüfer der Gegensignaturen) und von P7 (Entwicklungszeremonie) vorwegnehmen, den Tests brauchen. P6 und P7 würden geteilt oder doppelt gebaut, und zwei Prüferpaare prüften denselben Code.
- Was (a) kostet: Nach P3b laufen keine Pakete parallel. Viel Parallelität gäbe es auch bei (b) nicht, weil P5 hybride Benutzer braucht und P4 Postfächer des Clients.

**P5 vor P4.** Zustellung braucht ein Postfach mit S2-Epoche, das der Client anlegt, und die Tests des Ingest lesen das Ergebnis mit dem Client (`ingest/ingest_test.go:11-26`). P5 testet S2 ohne Ingest: Die S2-Dateien eines Postfachs erzeugt der Test selbst. P4 schließt danach Zustellung und Lesen Ende zu Ende.

**Abweichung von der Stufenfolge aus A1 [O11, zur Prüfung in 5.3].** A1 nennt „erst hybrides KEM, dann hybride Signaturen“. Im Code liegen die Primitive beider Stufen schon in P1 bis P3. In der Reihenfolge der Pakete kommt Stufe 2 (P6, P7, P7b) jetzt vor Stufe 1 (P5, P4), weil Regel 9 Stufe 1 nur auf einer hybriden Plattform zulässt. Im Betrieb werden beide Stufen zusammen mit P8 wirksam.

**Warum nicht streng „erst KEM überall, dann Signaturen überall“ [V]** (unverändert):
- Das Format der Suite 2 ist von Anfang an vollständig (O2). Jedes Objekt einer S2-Epoche ist hybrid signiert.
- Ein Paket, das nur das KEM in `store` oder `client` einbaut, müsste S2-Daten mit Signaturen alter Form erzeugen, also ein Zwischenformat.

**Vorgaben für alle Pakete [O9 bis O13]:**
1. **Form aus dem geprüften Schlüssel [O9].** Jede Prüfstelle leitet die erwartete Form einer Signatur aus dem schon geprüften Schlüssel des Unterzeichners oder aus einem schon geprüften Datum ab, nie aus der Länge der Signatur. Auf einer Plattform ist das immer die Form ihres Pins (2.5). Bei `epoch.rec` folgt sie aus Feld 5, gebunden in derselben Prüfung an die Form des Pins und des Unterzeichners (2.5, 2.8). Die Regel „eine hybride Identität zertifiziert nur hybride Schlüssel“ gilt ab P1 (Zertifikate) und P3b (Log).
2. **Modul in jedem Schritt grün [O10, O11].** Nach jedem Paket laufen alle Läufe aus HANDOFF in der Fassung nach Auftrag 53b (b61f245, `docs/HANDOFF.md:250-258`; Prüfung 50d-2, L2):
   - `gofmt -l .`, `go vet ./...`, `go vet -tags gomail_dev,gomail_test ./...` und die `GOOS`-Läufe von `go vet`;
   - `go test ./...` (Lauf 1, Produktionsbuild);
   - `go test -tags gomail_dev -run '^TestKeygenPipeProduction$' ./cmd/gomailctl` (Lauf 2; ohne `-run` scheitern dort 17 Tests schon auf dem Ausgangsstand an den Tags, nicht am Code, `docs/HANDOFF.md:264`);
   - `go test -race -p 2 -tags gomail_dev,gomail_test -timeout 60m ./...` (Lauf 3);
   - `GOARCH=386 go test -p 2 -tags gomail_dev,gomail_test -timeout 60m ./...`.

   Ohne die Build-Tags überspringen sich alle Tests über `testenv` (`docs/HANDOFF.md:244`); „grün“ gilt nur mit ihnen. Dazu gehören `internal/e2e` und `scripts/two-host-test.sh`, das `TestTwoHostScript` ausführt (`internal/e2e/twohost_test.go:154`). Gekoppelte Konstanten, Pflichtfelder und Tests liegen im selben Paket:
   - `envelope.MaxFileSize` wächst mit `MaxTrailerSize` und damit `store.MaxMailFile` (`store/store.go:30`). Die Erwartungswerte in `store/fs29a_test.go:164,167` ändert P2 mit (Prüfung 50b-2, L2 (a)).
   - `store.MaxPinFile` und `translog.MaxPinFile` müssen gleich sein (`translog/anchor_test.go:247`). Beide ändert P3b zusammen mit den Lesestellen (L2 (b), L3).
   - `recovery-pub` Feld 4 wird in P3 Pflicht, und P3 stellt `RecoveryKeygen` (`client/recovery.go:40`) im selben Schritt auf Feld 4 um (Prüfung 50b-1, N3).
   - Ein neues Schema bringt seinen Eintrag in `allSchemas` mit (2.6).
   - Tests in `internal/e2e`, `cmd/*` und Skripte, die eine Änderung berührt, stehen in der Dateiliste des Pakets, das die Änderung macht (4.2).
3. **Aktivierung im Betrieb nur in P8 [O11].** Der einzige Schalter ist die Form des Pins. Bis P8 erzeugt kein Programm einen hybriden Pin:
   - `gomail-ceremony init` nimmt nur Ed25519-Zeugenzeilen an (`parseWitness`, `cmd/gomail-ceremony/main.go:472-495`), die Zeremonie leitet die Form aus den Zeugen ab (P7);
   - `init --dev` ruft `InitDev(…, nil, 0)` (`cmd/gomail-ceremony/dev_dev.go:51`) mit einem Ed25519-Entwicklungszeugen (`initdev_dev.go:132,203-220`);
   - `gomail-witness keygen` ruft `witness.Keygen` auf (`cmd/gomail-witness/main.go:87`), das Ed25519-Schlüssel erzeugt (`witness/key.go:29-47`) und auch nach P8 Ed25519 bleibt.

   Code, der dem Pin folgt (Zeremoniebefehle ab P7, `keygen` ab P7b, Anlegen von S2-Epochen ab P5), ist deshalb bis P8 im Betrieb ohne Wirkung. Erst P8 stellt die drei Erzeuger um (für den Zeugen nur den Aufruf in `cmd/gomail-witness/main.go:87`). Genau heißt „bis P8 wie heute“: Bis P8 erzeugt kein Befehl im Betrieb eine hybride Form, und kein Befehl und keine Option kommt hinzu. Kleinere Betriebsfolgen vor P8 nennt die Tabelle „Was nach jedem Schritt gilt“ (Prüfung 50d-1, H2; Prüfung 50d-2, H5). Eine hybride Plattform gibt es bis dahin nur in Tests (`testenv.NewHybrid`, P7). Tests über `testenv.New` laufen bis einschließlich P8 auf einer nicht hybriden Plattform.
4. **Zwischenstand fail closed [O13].** Was erst ein späteres Paket kann, lehnt ein früheres ab, statt eine schwächere Form anzunehmen:
   - von P3b bis P6 jeden Pin und jedes `witnesses.rec` mit hybriden Zeugen (2.10, „Zwischenstand“);
   - von P3b bis P4 jeden hybriden Pin in `gomail-server` (Prüfung 50d-1, N2): Die Sperre sitzt in `readPinFile` (`cmd/gomail-server/main.go:380`), über das jeder Befehl den Pin liest (`readPin` `:277-285` für `serve` und die übrigen Befehle, `init.go:147`); sie hängt an der Form des Pins, nicht an Schlüsseldatei oder Zertifikat, und hat einen eigenen Fehlerwert. `ingest.New` bekommt bis P4 nur Ed25519. In P4 entfällt die Sperre, und `ingest.New` vergleicht den vollen Schlüssel (Ed25519 und ML-DSA) mit dem Zertifikat (heute `cert.Pub.Equal(cfg.IngestKey.Public())`, `internal/ingest/ingest.go:213`);
   - von P7b bis P5 jede Postfach- und Generationsoperation unter hybridem Pin im Client (Prüfung 50d-1, N3). Erlaubt bleiben nur `Open`, `Close`, `UserID`, `Keygen`, `KeygenWithOptions`, `Register`, `Inspect` und `RecoveryKeygen`. Alle übrigen exportierten Funktionen des Clients liefern unter hybridem Pin einen eigenen Fehlerwert, bevor sie etwas lesen oder signieren: `CreateMailbox`, `Share`, `Revoke`, `Sync` (Einladungen annehmen, Checkpoints signieren und prüfen), `Mailboxes`, `MailboxName`, `Folders`, `SetFolders`, `Rename`, `SetFlags`, `List`, `Read`, `OpenPending`, `Index`, `Search`, `SetRecovery`, `ClearRecovery`, `ConfirmRecovery`, `RecoverRead`, `DeviceLost` und `Restore`. Sonst liefen bis P5 Wege eines hybriden Benutzers über die Ed25519-API: Checkpoints werden mit `cp.Sign(c.ks.Identity)` signiert (`client/logcheck.go:333-365`) und mit `cp.Verify(g.IdentityPub)` geprüft (`:561`), ebenso `accept.go`, `device lost` und `Restore`. P5 hebt die Sperre auf.

   Eine Ed25519-Gegensignatur eines hybriden Zeugen zählt nie, auch nicht nach P6.
5. **API additiv.** Neue Felder kommen neben die bestehenden: `translog.Identity`, `store.PlatformIdentity`, `store.Witness`, `witness.Key` und `ceremony.UnlockOptions` bekommen den ML-DSA-Schlüssel. `NewWitnessVerifier(name, ed25519)`, `IdentityKey`, `ceremony.ReadKey`, `ceremony.InitDev`, `witness.Keygen` (dauerhaft, auch nach P8) und `testenv.New` behalten Signatur und Verhalten für nicht hybride Eingaben. Bestehende Ed25519-Funktionen, die die Form sehen, lehnen eine hybride bzw. S2-Eingabe ab (2.15, Prüfung 50d-1, N3): `GenerationCert.Verify`, `PlatformCert.Verify`, `PlatformSuccession.Verify`, `Epoch.VerifySignature`, `User.Verify`, `IdentityKey` (`ok = false`). So ändern sich bis P8 nur die bestehenden Tests, die 4.2 nennt.

| Nr. | Paket | Inhalt | betroffene Dateien | neue Testvektoren, Szenarien | Prüfer | hängt ab von |
|---|---|---|---|---|---|---|
| P0 | Spezifikation 1.5 | Text aus Abschnitt 6 nach den Entscheidungen; Labels, Konstruktion und Kodierung der hybriden Signatur, Grenzen, Regeln 1 bis 9, Algorithmusbyte der Note (0xff mit fester Kennung nach C2SP „signed-note“, 2.10, PQ-Q12) und Format der Zeugenschlüsselzeile; `anchorHash` mit ML-DSA-Schlüsseln (2.10; technische Festlegung, Prüfung 50d-2, H7); E12, E13 und O11 bis O13 als Entscheidungen des Orchestrators; Vorschläge für DECISIONS (D04, neue Einträge) und SPEC-ISSUES (Nachtrag zu S12) | `docs/PLAN.md`, Vorschläge für `docs/DECISIONS.md`, `docs/SPEC-ISSUES.md` (durch den Orchestrator) | – | 2 | Bestätigung der Punkte in 5.3 |
| P1 | `keys` (Phase 0, additiv), Grundlage beider Stufen | alle Ableitungen aus 2.2; `SignHybrid`/`VerifyHybrid` (2.4) mit Kurzname `note`; `GenerationCert` Felder 7, 8 und hybride Signatur; `PlatformCert`, `PlatformSuccession` mit `pub_mldsa`, Form nach Vorgabe 1; Schlüsselspeicher Version 2 im selben Schema, Version 1 lesbar; `bytes.Clone` nach 2.3 mit Test „zweimal kodieren“; Fuzz-Korpus für hybride Zertifikate | `internal/keys/derive.go`, `cert.go`, `keystore.go`, neue Datei für die hybride Signatur, `testdata/gen/main.go`, Tests | neue Dateien: Ableitungen aller neuen Labels für feste Seeds und Generationen 1 bis 3; hybride Signaturen je Kurzname; hybride Zertifikate; Schlüsselspeicher v2; Regressionstest `NewPrivateKey` gegen `hpke-pq.json` (0x647a) | 2 | P0 |
| P2 | `envelope` (Phase 0, additiv), Grundlage | `Suite2`; additive API (2.15); ein Schema für Empfängerteil und Trailer, Längen je Suite nach dem Dekodieren (2.6); `MaxTrailerSize` je Suite; `Parse` nimmt 1 und 2; Negativtests aus 2.6; Fuzzing mit S2-Korpus | `internal/envelope/*.go`, `testdata/gen/main.go`; `internal/store/fs29a_test.go` (nur Erwartungswerte, Vorgabe 2) | `testdata/suite2/` (gleiche Fälle wie S1, hybride Signaturen deterministisch); HPKE-Regressionsvektor 0x647a (KDF 1, AEAD 3); eigener fester S2-Vektor (PQ-Q3, PQ-Q4) | 2 | P1 |
| P3 | `store`: Datensätze, Grundlage | Änderungen aus 2.7 außer Pin: `epoch.rec` Felder 6, 7, 13 je Suite (`DecodeEpoch` nimmt beide Formen, die Zulassung entscheidet P3b); `content.pub`/`meta.pub`; `epoch-keys` je Suite mit `bytes.Clone`; `recovery-pub` Feld 4 Pflicht zusammen mit `RecoveryKeygen` (Vorgabe 2); `user.rec` Feld 5, Form der Generationen, 64 Generationen; `wrap-accept`, `checkpoint`, `address` nach 2.5; Plattformschlüsseldatei Feld 4; Plattformdateien `.pub` (2.7); Kettentests (S1 → S2 → S1 abgelehnt, auch über verworfene Epochen) | `internal/store/epoch.go`, `records.go`, `recovery.go`, `user.go`, `store.go`, `accept.go`, `checkpoint.go`, `chain.go` (Tests); `internal/client/recovery.go` (nur `RecoveryKeygen`) und `recovery_test.go`; mechanisch Aufrufer | – (Testdaten im Code) | 2 | P1, P2 |
| **P3b** [O9, O13] | gemeinsamer Log-Zustand | **Prüfindex:** `userState` mit ML-DSA-Root, ML-DSA-Identitäten und Kennzeichen „hybrid“; `certState`, `succState` mit ML-DSA-Schlüssel; `checkStructure`, `stateVersion` erhöht. **Urteile** (2.8, „Wo geprüft wird“): `admitUser` (Regel 9, Bindung von Feld 5, S16), `admitEpoch` (Regel 9 und Form des Unterzeichners), `admitCert`, `admitSucc` (auch ML-DSA-Schlüssel gegen den Pin, `state.go:709`), `CheckPlatform` (`impl.go:951-962`), `admitAddress` (`state.go:633`), `identityKey` (`state.go:656-664`), damit `CheckEpoch` und `CheckRevokedSignature`; Prüfschlüssel der Köpfe aus `candidates`/`idk` (`impl.go:1219-1274`), `logKeysOf`/`coveringKey`, `revokedCerts` (`operator.go:113-147,276-300`): aus einem hybriden Zertifikat nur ein hybrider Prüfschlüssel. **Pin:** Typen ganz oder gar nicht hybrid; kein Teil eines Zeugenschlüssels wiederholt sich (`DecodePlatformPin`, `witness.Witnesses.check`; 2.10); `translog.Identity` (additiv), `AnchorFromPin`, `CheckIdentities` mit Feld 9; `anchorHash` (2.10); beide `MaxPinFile` und beide Lesestellen (2.14). **Kopfsignatur des Logs:** hybrider `note.Signer`/`Verifier`. **Kopier- und Vergleichsstellen** von Pin- und Zeugeneinträgen tragen bzw. vergleichen den ML-DSA-Schlüssel (2.10, auch `sameWitnesses`, `sameWitnessSet`), und ein neuer Konstruktor für Zeugenprüfer aus einem vollständigen Eintrag lehnt hybride Einträge bis P6 ab (O13, 2.10). **Server, Log-Seite:** additiv neben `ceremony.ReadKey` (`ceremony.go:91`) eine Lesefunktion mit ML-DSA-Seed; `identityKey` (`main.go:336-357`), `readPinFile`, `openLogSide`, `checkPlatformPin`; jeder Befehl lehnt bis P4 einen hybriden Pin ab (Sperre in `readPinFile`, Vorgabe 4); `witnesses.rec` hat die Form des Pins, sonst Abbruch statt Warnung (2.10, „Eine Form je Log“; in Fassung 4 erst P6, Prüfung 50d-1, N2). **Dokumentation:** `translog/doc.go` (Gültigkeitsregeln, Pin, `MaxPinFile` `doc.go:1054-1070`) und Kommentar `store/records.go:543-552` (Prüfung 50c-2, H2) | `internal/translog/state.go`, `verifier.go` (Pin, Identitäten, neuer Konstruktor), `head.go`, `operator.go`, `impl.go`, `entry.go`, `doc.go`, Tests; `internal/store/records.go` (Pin-Typen, `MaxPinFile`), `store.go` (`ReadPlatformPin`); `internal/witness/witnesses.go` (Feld 3, `Verifiers` `:142`); `internal/ceremony/ceremony.go` (Lesefunktion), `pin.go` (ganz: `PinIdentities`, `pinWitnesses`, `sameWitnesses`); `internal/client/log.go:111-122`, `read.go:155-182`; `internal/testenv/testenv.go:285-298` (Identitäten über `AnchorFromPin`, Verhalten unverändert); `cmd/gomail-server/main.go` (`identityKey`, `readPinFile`, `readWitnesses` `:428-448`, `openLogSide` `:604-648`), `init.go:165-209`, `checks.go` | hybride Köpfe des Logs als Testdaten. Szenarien: nicht hybrider Benutzer bzw. S1-Epoche unter hybridem Pin abgelehnt; hybrider Benutzer unter nicht hybridem Pin abgelehnt; gemischter Pin abgelehnt; Feld 5 in einem späteren `user.rec` geändert; Index nach Wechsel nur der ML-DSA-Schlüssel neu aufgebaut; Ed25519-Nachfolge bzw. Ed25519-Ingest-Zertifikat in `platform/` unter hybridem Pin von `candidates` nicht übernommen (Prüfung 50c-1, N1); Pin mit hybriden Zeugen im Client abgelehnt (Konstruktor) und jeder hybride Pin in `gomail-server` (Sperre), jeweils mit Prüfung des Fehlerwerts; nicht hybrider Pin mit hybridem `witnesses.rec`: Server startet nicht; `witnesses.rec` behält den ML-DSA-Schlüssel; `witnesses.rec` bzw. `init --witnesses`, das sich nur im ML-DSA-Schlüssel vom Pin unterscheidet, gilt nicht als gleich; Zeugen, die nur einen Teil gemeinsam haben, abgelehnt | 2 | P3 |
| P6 | Stufe 2: Zeugen | hybride Gegensignaturen: eigener `note.Signer`/`Verifier` mit Algorithmusbyte 0xff und Kennung (2.10), `witnessKey` (`verifier.go:1007-1031`); der Konstruktor aus P3b baut für einen hybriden Eintrag nur einen hybriden Prüfer (eine Ed25519-Gegensignatur eines hybriden Zeugen zählt nie); Grenze der Köpfe je Form: `MaxHeadNote` bleibt 16 KiB, neu `MaxHeadNoteHybrid` 96 KiB, an allen Prüfstellen aus 2.14 nach der vorher bekannten Form, dazu `translog/doc.go`; Zeugenschlüsseldatei mit zwei Seeds, `loadKey` (`witness/key.go:52-99`); eigener Prüfer des Zeugen aus der hybriden Schlüsseldatei (`witness/key.go:92`); `KeygenHybrid` additiv (`Keygen` bleibt dauerhaft Ed25519); Zeugenschlüsselzeile lesen: 0xff mit genau verglichener Kennung, kanonisch, Hash nachgerechnet, Hash der privaten Zeile über den öffentlichen Schlüssel (2.10); `logVerifiers` (`witness.go:402-422`): eine Form für alle `--log-key`, gleich der Form des eigenen Schlüssels, sonst Fehler beim Start; kein Teil eines Zeugenschlüssels doppelt in `checkWitnessSet` (`verifier.go:719-731`), Quorum je Teil (`:669-675`; 2.10). Die Formregel für `witnesses.rec` im Server liegt schon in P3b | `internal/translog/verifier.go` (Zeugen), `head.go`, `impl.go`, `files.go`, `operator.go` (Grenze der Köpfe), `doc.go`; `internal/witness/*.go`; `internal/loghttp`; `internal/client/log.go` (Grenze, `:132`) | hybride Köpfe mit hybriden Gegensignaturen als Testdaten. Szenarien: Ed25519-Gegensignatur eines hybriden Zeugen zählt nicht; `--log-key` in zwei Formen abgelehnt; Zeile mit nicht kanonischem Base64, falschem Hash oder falscher Kennung abgelehnt; Zeugenliste mit zwei Einträgen, die einen Teil teilen, abgelehnt; hybrider Kopf bis 96 KiB angenommen, nicht hybrider über 16 KiB weiter abgelehnt | 2 | P3b |
| P7 | Stufe 2: Zeremonie und hybride Testplattform | Ableitungen aus dem Plattform-Root; Schlüsseldateien mit zwei Seeds; hybride Zertifikate, Nachfolgen, Pins (ganz oder gar nicht) und öffentliche Zeugendatei; Plattformdateien `.pub` mit beiden Schlüsseln. **Form [O12]:** `Init` und `InitDev` leiten die Form aus den übergebenen Zeugen ab, gemischte Zeugen sind ein Fehler; `revoke`, `succeed`, `ingest-rotate`, `admin-rotate` und `publish` folgen der Form des Pins; `publish` lehnt einen Export anderer Form als das Datenverzeichnis ab (`publish.go:1063`); `UnlockOptions` bekommt den ML-DSA-Schlüssel der Identität, `unlock` vergleicht ihn mit (`unlock.go:101,148-153`; bei `succeed` und `revoke` muss die Form der Optionen die des übergebenen Pins sein; 2.10, Prüfung 50d-1, H3); `succeed` mit Zeugen anderer Form wird vor jeder Abfrage eines Anteils und vor jeder Signatur abgelehnt (H4). Additive Variante `InitDevHybrid` mit hybridem Entwicklungszeugen; `InitDev(…, nil, 0)` bleibt Ed25519. CLI unverändert (`parseWitness` bis P8 nur Ed25519). **`testenv`:** `NewHybrid`/`NewHybridLogged` in eigener Datei; `Env` bekommt hybride Schlüsselfelder neben `IngestKey`/`AdminKey`; `PublishHead`, `AssignAddress` und `openOperator` arbeiten in beiden Formen | `internal/ceremony/*.go` (u. a. `api.go`, `unlock.go`, `pin.go`, `publish.go`, `revoke.go`, `initdev.go`, `initdev_dev.go`); `internal/testenv` (neue Datei; `testenv.go` nur an `openOperator`, `PublishHead`, `AssignAddress`) | Szenarien: hybride Entwicklungsplattform, Log von `testenv` (`openOperator`) und Prüfindex öffnen den Pin, Kopf mit Quorum hybrider Gegensignaturen; `ingest-rotate`, `admin-rotate`, `succeed`, `revoke` in beiden Formen; gemischte Zeugen bei `Init` abgelehnt; Export anderer Form bei `publish` abgelehnt; `Succeed` mit Zeugen anderer Form als der Pin abgelehnt, ohne Abfrage eines Anteils und ohne Export; `UnlockOptions` ohne ML-DSA-Schlüssel unter hybridem Pin abgelehnt | 2 | P6 |
| **P7b** | Stufe 2: Benutzer in der Form des Pins | `keygen` folgt dem Pin (2.9): `KeygenWithOptions` (`keygen.go:83`, Generation 1 `:124-135`), `Register` (`:970`); Schlüsselspeicher v2 im Client, `Open` prüft alle vier Schlüssel gegen `user.rec` (`client.go:781`); bis P5 lehnt der Client unter hybridem Pin jede Postfach- und Generationsoperation ab (Vorgabe 4, mit der Liste der Funktionen). `testenv.NewUser` arbeitet damit ohne Änderung auf der hybriden Plattform. **Prüfliste:** `keygen.go` (Prüfung 50c-1, H6), `client.go:781`, `read.go:155-182` | `internal/client/keygen.go`, `client.go`; für die Sperre nur die Eingänge der gesperrten Funktionen in `client.go`, `mailbox.go`, `members.go`, `folders.go`, `flags.go`, `read.go`, `index.go`, `search.go`, `recovery.go`, `devicelost.go`, `restore.go`; Tests in neuen Dateien | Szenarien: hybrider Benutzer auf der hybriden Testplattform registriert, im Log zugelassen, Client öffnet; von Hand gebauter `user.rec` ohne Feld 5 dort abgelehnt; jede gesperrte Funktion liefert unter hybridem Pin den Fehlerwert, ohne zu lesen oder zu signieren; `keygen` auf nicht hybrider Plattform unverändert | 2 | P7 |
| P5 | Stufe 1, Client: Postfachdaten | `Restore`/`seedGenerations` mit allen vier Schlüsseln; `device lost` mit hybrider Generation; `currentGeneration` und `newMember` mit hybridem Schlüssel; S2-Epochen in der Form des Pins (`createEpoch`, `prepareMailbox`, `share`) mit Vorprüfung der Regeln 5, 6 und 9, die Sperre aus P7b entfällt; Verpacken je Epochen-Suite; Lesen von S2-Dateien; Signieren und Prüfen in S2-Epochen (Verpackungen, `folders.gml`, Flags, Index, `wrap-accept`); Regel 8 außerhalb des Logs (`accept.go`: `revokedKey`, `wrapSignerKey`, `seedProof`); Checkpoints signieren (`logcheck.go:361-363`) und prüfen (`:522-561`); `bytes.Clone`; `testenv`: `ForgeEpoch`, `ImmediateEpoch`, `Rotate` für die hybride Plattform (eigene Datei). **Prüfliste** (Prüfung 50b-2, L6; Prüfung 50c-1, N4): `client.go:670` (`ingestKey.pub`), `read.go:45-110` (`ingestKeyFor`), `read.go:155-182` (`identityKey`), `mailbox.go:1041` (`userKey`), `mailbox.go:1609` (`resolveWrapSigner`), `devicelost.go:1324-1345` (`templateKey`, `memberKey`, `oldGenKey`), `restore.go:83,210`, `index.go:585`, `envelope/open.go:31,121` (Aufrufer), `accept.go`, `logcheck.go:361-363,522-561`, `client/log.go:111-122`; `translog/verifier.go:275-360` und `state.go:656-664` (in P3b umgestellt; hier prüfen, dass jeder Aufrufer im Client die hybride Form nutzt) | `internal/client/client.go` (Struktur `ingestKey` `:669-679` und ihr Aufbau; Prüfung 50d-2, L1), `restore.go`, `devicelost.go`, `members.go`, `mailbox.go`, `read.go`, `index.go`, `flags.go`, `accept.go`, `logcheck.go`, dazu die Eingänge mit der Sperre aus P7b (`folders.go`, `search.go`, `recovery.go`); `internal/testenv` (eigene Datei) | Szenarien auf der hybriden Testplattform: S2-Postfach anlegen, teilen, `device lost`, vom Test erzeugte S2-Dateien lesen; gefälschte S1-Epoche abgelehnt; Epoche mit nicht hybridem Mitglied abgelehnt; Checkpoint mit Ed25519-Signatur eines hybriden Benutzers abgelehnt | 2 | P7b |
| P4 | Stufe 1, Server: `ingest` | Verschlüsselung je Epochen-Suite; `queue` mit Schlüsseln je Suite; Signatur von Metadaten und Begriffslisten in der Form des Ingest-Schlüssels (2.11); Selbstprüfung beider Formen; `ingest.New` mit dem hybriden Schlüssel aus P3b und Vergleich des vollen Schlüssels mit dem Zertifikat (`ingest.go:213`); die Sperre des hybriden Pins in `gomail-server` aus P3b entfällt; `address add` signiert in der Form des Admin-Schlüssels (`main.go:719`) | `internal/ingest/*.go`, `cmd/gomail-server/main.go` (`readPinFile`, Übergabe an `ingest.New`, `address add`) | Szenarien: Zustellung in ein S2-Postfach auf der hybriden Testplattform und Lesen mit dem Client, Ende zu Ende; Schlüsseldatei ohne ML-DSA-Seed zu hybridem Zertifikat abgelehnt; hybrider Pin über bestehendem nicht hybridem Datenverzeichnis: Server startet nicht (`checks.go:88`), Fehlerwert geprüft (aus P3b hierher, weil der Server vorher an der Sperre scheitert) | 2 | P5 |
| P8 | Aktivierung im Betrieb [O11, O12] | `gomail-ceremony init` nimmt nur hybride Zeugenzeilen an und legt damit nur hybride Plattformen an; `parseWitness` liest beide Formen (`succeed --witness` verlangt die Form des Pins), `maxVerifierKey` 4 KiB; `init --dev` benutzt `InitDevHybrid`; die CLI gibt `UnlockOptions` den ML-DSA-Schlüssel des Pins mit (`cmd/gomail-ceremony/main.go:2120`), `succeed --witness` mit Zeugen anderer Form wird vor jeder Abfrage abgelehnt; `gomail-witness keygen` erzeugt hybride Schlüssel, dafür wechselt nur der Aufruf `cmd/gomail-witness/main.go:87` auf `KeygenHybrid`, `witness.Keygen` bleibt (Prüfung 50d-2, M1 (a)); Warnung über eine nicht hybride Plattform in `gomailctl` (2.8), nicht zwischen dem letzten Löschen des Bildschirms und der Schlussmeldung von `keygen` (`TestPtyKeygen`, `cmd/gomailctl/pty_linux_test.go:312-315`; Prüfung 50d-2, H4); Meldung für nicht zugelassene Benutzer (E13); RUNBOOK 1.7: Rezept der Log-Schlüsselzeile; keine neue Option | `cmd/gomail-ceremony/main.go`, `dev_dev.go`; `cmd/gomail-witness/main.go` (nur `:87`); `cmd/gomailctl` (Meldungen); `internal/client` (nur Meldung E13, gleicher Fehlerwert); `docs/RUNBOOK.md` (1.7); `scripts/two-host-test.sh`; Tests nach 4.2 | Szenarien: hybride Plattform aus `init --dev` und aus der echten Zeremonie (`TestRunbook`, `TestInitProduction`, `TestTwoHostScript`); nicht hybrider Benutzer auf hybrider Plattform; `succeed --witness` mit Ed25519-Zeuge unter hybridem Pin abgelehnt, nichts geschrieben; nicht hybride Plattform aus `InitDev(…, nil, 0)` läuft mit Warnung weiter | 2 | P4 |
| P9 | Betrieb, Messung, Abnahme | RUNBOOK (hybride Zeremonie, Zeuge, neue Plattform = neues Datenverzeichnis); `inspect` zeigt Suite, Signaturform und Schlüssellängen (PQ-Q14); weitere e2e-Fälle mit S2; Messung Größe und Durchsatz S1 gegen S2 (ML-KEM, ML-DSA), Größe des Prüfindex; Entscheidung, ob `testenv.New` hybrid wird; HANDOFF | `docs/RUNBOOK.md`, `docs/MEASUREMENTS.md`, `docs/HANDOFF.md`, `internal/e2e`, `internal/bench`, `internal/client/inspect.go` | – | 1 | P8 |

**Was nach jedem Schritt gilt:**

| nach | im Betrieb | in Tests auf einer hybriden Plattform |
|---|---|---|
| P1, P2 | unverändert | Formate und Signaturen in `keys`, `envelope` |
| P3 | keine hybride Form; `recovery-pub` ohne Feld 4 wird abgelehnt (nur Testdaten, einzige Abweichung von A2, 2.15) | Datensätze in `store` |
| P3b | keine hybride Form. Betriebsfolgen: Jeder Client baut seinen Prüfindex einmal ab Eintrag 0 neu auf (`stateVersion`); Pins werden mit 640 KiB gelesen, ein nicht hybrider Pin über 64 KiB nach dem Dekodieren weiter abgelehnt; ein `witnesses.rec`, dessen Form nicht die des Pins ist, verhindert den Start des Servers statt einer Warnung (eine Abweichung nur in den Mitgliedern bleibt eine Warnung); ein hybrider Pin wird im Client (hybride Zeugen) und in `gomail-server` (Sperre bis P4) abgelehnt, wie heute schon beim Dekodieren | Urteile nach Regel 9 auf Ebene von `translog` (Prüfindex und Server-Log ohne Zeugen aus dem Pin) |
| P6 | unverändert (`gomail-witness keygen` Ed25519; `MaxHeadNote` bleibt 16 KiB) | hybride Zeugen und Köpfe |
| P7 | unverändert (Zeremonie folgt den Zeugen bzw. dem Pin; die CLI nimmt nur Ed25519) | hybride Entwicklungsplattform in `testenv`, ohne Benutzer |
| P7b | unverändert (kein hybrider Pin, `keygen` legt Benutzer alter Form an) | hybride Benutzer, noch ohne Postfach; jede Postfach- und Generationsoperation gesperrt |
| P5 | unverändert | S2-Postfächer ohne Zustellung |
| P4 | unverändert (die Sperre des hybriden Pins in `gomail-server` entfällt, einen hybriden Pin gibt es im Betrieb aber noch nicht) | Zustellung in S2 Ende zu Ende |
| P8 | **hybrid**: `init`, `init --dev` und `gomail-witness keygen` erzeugen hybride Schlüssel; Clients legen auf einer solchen Plattform hybride Benutzer und S2-Epochen an | e2e über die Programme |

### 4.1 Ablauf

1. P0.
2. P1, P2, P3 nacheinander; P2 braucht die hybride Signatur aus P1.
3. P3b.
4. P6, P7, P7b, P5, P4, P8 nacheinander. Jedes Paket beginnt erst, wenn das vorige zusammengeführt ist (O11).
5. P9.

Nach jeder Zusammenführung laufen alle Läufe aus Vorgabe 2. Es arbeitet immer nur ein Umsetzer an der Kette; die Grenze von vier gleichzeitigen Umsetzern (ORCHESTRATION Abschnitt 2) wird damit nie erreicht.

### 4.2 Bestehende Tests, die sich ändern, je Paket

Geprüft gegen den Code in 6649c89. Neue Tests kommen in neue Dateien und sind nicht aufgeführt.

| Paket | Tests, die sich ändern | bleiben ausdrücklich grün |
|---|---|---|
| P0 | – | – |
| P1 | `keys/keystore_test.go:138` (Fall „version 2“ erwartet heute Ablehnung); `:85` nur, falls sich `KeystoreVersion` ändert | Vektoren aus 1.5 |
| P2 | `envelope/parse_test.go:135` (Fall „suite 2“); `store/fs29a_test.go:164,167` (Erwartungswerte) | `envelope/envelope_test.go:399` (`ErrSuite` aus `open.go:140-141`, Prüfung 50c-2, H1); `parse_test.go:220-262` (801 Blöcke überschreiten `MaxFileSize` weiter) |
| P3 | `store/recovery_test.go:31` (`testRecoveryPub` ohne Feld 4; benutzt von `TestRecoveryPubRoundTrip`, `TestRecoveryPubRejected`, `TestRecoveryFiles`) und `:86-89` (Hilfsfunktion `enc`); `store/epoch_test.go:72` und Kommentar `:403-404`; `client/recovery_test.go` | `store/epoch_test.go:403-408` (Suite rückwärts) |
| P3b | keine, weil die API additiv bleibt (Vorgabe 5) | `translog/anchor_test.go:247` (beide `MaxPinFile` gleich); der Saatwert `translog/fuzz_test.go:136` (`stateVersion` 1) verliert seine Wirkung, scheitert aber nicht |
| P6, P7, P7b, P5, P4 | keine: Ed25519- und S1-Wege, `InitDev(…, nil, 0)`, `witness.Keygen`, `MaxHeadNote` und `testenv.New` bleiben, neue Felder und Sperren greifen nur bei hybrider Form (Vorgaben 3 bis 5, 2.14) | alle Tests über `testenv.New`, `cmd/gomail-ceremony`, `cmd/gomail-witness`, `internal/e2e`; die Tests, die an `MaxHeadNote` hängen, alle mit nicht hybriden Schlüsseln: `loghttp/fuzz_test.go:53,109`, `loghttp_test.go:413`, `limits_test.go:66,79,84,167,331`, `rework24d_test.go:59`, `translog/types_test.go:393`, `operator_test.go:607`, `audit_test.go:593`, `witness/config_test.go:308`, `server_test.go:296-297`, `rework_test.go:155`, `cosign_test.go:289,593,599` (Prüfung 50d-2, L3) |
| P8 | **`cmd/gomail-witness`:** `main_test.go` `TestKeygenAndServe` (`:95-110`, `note.NewVerifier` `:104`; `logServer` `:31-41` hat einen Ed25519-Log-Schlüssel). **`cmd/gomail-ceremony`:** `main_test.go:282-289` (`witnessArg`); `TestCeremony` `:357-358` (`cert.Verify(pin.Pub)`) und `:397-398` (`s.Verify(pin.Pub, 1)`): Nach P8 sind Zertifikat und Nachfolge hybrid, und `Verify` lehnt sie ab (2.15); die Prüfung geht auf `VerifyHybrid` (Prüfung 50d-2, M1 (b)); einzelne Fälle in `:582-613`, darunter `:598` (300 Zeichen scheitern dann nur noch am fehlenden `=`; die Länge steigt über 4.096, H3); `revoke21c_test.go:32-90` (`witnessSigner` und `signHead`, dort `ceremony.ReadKey` `:63`; H1) und `:276-279` (`UnlockOptions` unter dem nun hybriden Pin); über diese Hilfen `abort15m`, `blocked15n`, `exit20a`, `pty`, `publish25*` (darunter `publish25a4_unix_test.go:179`, `parseWitness`), `revoke21c`, `signals15b`, `sigpipe15i`, `stall20m`, `stderr15l`; `dev_dev_test.go` (`:37`, `:51`, Identitäten von Hand, `:62`). **`internal/e2e`:** `init15h_test.go:90-98`; `runbook_test.go:304-332` (Rezept der Log-Schlüsselzeile mit `\001`), `:388-431` (`staleIngest`: liest den Ingest-Schlüssel mit `ceremony.ReadKey` `:406` und startet `ingest.New` mit Ed25519-`IngestKey` auf der Plattform der echten Zeremonie, aufgerufen `:771-772`; braucht die Lesefunktion aus P3b und das hybride Feld aus P4; M1 (c)), `:461-469`, `:766` und `:812` (`UnlockOptions` mit dem ML-DSA-Schlüssel, 2.10); `cli_test.go:111` (`newPlatform` über `init --dev`), `:186-199` (`startWitnessGen`: leitet die Form aus der Länge von `ingest-<g>.pub` ab, 32 oder 1.984 Byte, und baut die Log-Schlüsselzeile in dieser Form; beide Formen bleiben, M1 (d)), `:298-322` (`TestProgramsRefuse`: den Pin mit verletztem Quorum in hybrider Form bauen, sonst scheitert er an Form bzw. `.pub` statt am Quorum; H2). **Skript:** `scripts/two-host-test.sh:875-878` (über `TestTwoHostScript`) | `internal/e2e/succession_test.go` (Zeremonie über die API mit Ed25519-Zeugen `:202`, `:335`, also nicht hybride Plattform; `succeed`/`publish` über die CLI; grün, weil `startWitnessGen` beide Formen behält; in Fassung 4 falscher Pfad, M1 (d)); `internal/witness` (u. a. `newFixture` `server_test.go:415-421` mit `mustVerifier` `:368-375`, `TestKeygen` `config_test.go:20-77`, `config_test.go:83,205,290`) und `internal/loghttp/harness_test.go:191`, weil `witness.Keygen` Ed25519 bleibt (M1 (a)); `cmd/gomailctl/main_test.go` und `cmd/gomail-server/log_test.go` (`InitDev(…, nil, 0)`, nicht hybrid; die Warnung ist eine zusätzliche Zeile auf stderr, kein Test in `cmd/gomailctl` oder `internal/e2e` verlangt dort leere Ausgabe; `TestPtyKeygen` bleibt grün, wenn die Warnung nicht nach dem letzten Löschen steht, H4) |
| P9 | nach Bedarf der neuen e2e-Fälle | – |

**Vollständige Suche (Prüfung 50d-2, M1).** Gesucht in allen `*_test.go` nach `note.NewVerifier`, `ceremony.ReadKey` (auch `ReadKey` im Paket `ceremony`), `.Verify(pin.Pub…)`, `witness.Keygen` (auch `Keygen` im Paket `witness`), `InitDev` und `parseWitness`; dazu nach `init --dev`, weil die CLI `InitDev` aufruft. Jeder Fund ist einem Paket zugeordnet:

| Fund | Stelle | Zuordnung |
|---|---|---|
| `note.NewVerifier` | `cmd/gomail-witness/main_test.go:104` | ändert sich in P8 (`keygen` hybrid) |
| | `internal/translog/rework_test.go:690` | grün: Ed25519-Zeuge ohne `NewWitnessVerifier`, wird weiter abgelehnt |
| | `internal/witness/server_test.go:370` (`mustVerifier`), `witness_test.go:50` | grün: `witness.Keygen` und `witnesses.rec` der Tests bleiben Ed25519 |
| `ReadKey` | `cmd/gomail-ceremony/revoke21c_test.go:63`, `internal/e2e/runbook_test.go:406` | ändern sich in P8 (Plattform aus `witnessArg` bzw. der echten Zeremonie wird hybrid) |
| | `cmd/gomail-server/revoke21b_test.go:166`, `rework11b_test.go:95` | grün: `newLogSetup` (`log_test.go:32-44`) mit `InitDev(…, nil, 0)` |
| | `internal/bench/platform_test.go:99` | grün: Plattform aus `testenv`, bis P9 nicht hybrid |
| | `internal/ceremony/api_test.go:322,664,669`, `keydir_test.go:156`, `publish_test.go:288`, `revoke21c_test.go:339,343` | grün: Zeremonie mit Ed25519-Zeugen (`api_test.go:107`), `ReadKey` bleibt (Vorgabe 5) |
| `.Verify(pin.Pub…)` | `cmd/gomail-ceremony/main_test.go:358,398` | ändert sich in P8 |
| `Keygen` | `internal/witness/config_test.go:23,52,59,63,66,69,73,74,83,205,290`, `server_test.go:415`, `internal/loghttp/harness_test.go:191` | grün: `witness.Keygen` bleibt Ed25519 |
| `InitDev` | `cmd/gomail-server/log_test.go:44`, `cmd/gomailctl/main_test.go:20,117,169`, `internal/ceremony/initdev_dev_test.go:24,87,92,95,107,150,156,166` (`:150,156` mit Ed25519-Zeugen), `initdev_test.go:19` | grün: `InitDev` behält Signatur und Verhalten |
| `init --dev` (CLI) | `cmd/gomail-ceremony/dev_dev_test.go:37,62`, `internal/e2e/cli_test.go:111`, `scripts/two-host-test.sh:757` | ändern sich in P8 (`init --dev` hybrid; im Skript ändert sich nur die Log-Schlüsselzeile `:875-878`) |
| | `cmd/gomail-ceremony/dev_test.go:20-23`, `internal/e2e/init15h_test.go:84`, `runbook_test.go:451` | grün: Produktionsbuild bzw. Aufruffehler, `init --dev` wird abgelehnt, bevor eine Form entsteht |
| `parseWitness` | `cmd/gomail-ceremony/publish25a4_unix_test.go:179` | ändert sich in P8 (über `witnessArg`) |

---

## 5. Entscheidungen

### 5.1 Getroffen vom Auftraggeber am 08.12.2026 [A]

| Nr. | Gegenstand | Entscheidung | ersetzt aus Fassung 1 |
|---|---|---|---|
| A1 | Umfang, Werkzeugkette | „Beides, Go 1.27“: hybrides KEM, dann hybride Signaturen Ed25519 + ML-DSA-65 mit `crypto/mldsa`; keine Fremdbibliothek | E1, E8; erledigt auch E2 (hybrid) und E3 (ML-KEM-768, ML-DSA-65) |
| A2 | Freigabe Phase 0 | „Ja, additiv“; Phase-0-Vektoren byte-gleich, neue Vektoren für die neue Suite, bestehende Daten lesbar | Erlaubnis für P1, P2 |
| A3 | Aufrüsten | „das alte system ist ja gar nicht produktiv“: kein Aufrüstbefehl, keine Migration, neue Generationen hybrid von Anfang an | E5 |
| A4 | Wechsel | automatisch, höchste Suite aller Empfänger, Warnung, kein automatisches Entfernen | E4 |
| A5 | Altbestand | hinnehmen und dokumentieren | E7 |
| A6 | Grenzen Stufe 2 | je Suite anheben; Grenzen und Vektoren der Suite 1 bleiben | E8 (Grenzen), Teil von E6 |

**Entschieden am 08.12.2026 nach Fassung 2** (ORCHESTRATION Abschnitt 18, ee146bb; Fassung 2 kannte diese Entscheidungen nicht):

| Nr. | Gegenstand | Entscheidung | Folge im Entwurf |
|---|---|---|---|
| E9 | Signaturen in Epochen der Suite 1 | **(D)**: keine neuen Epochen der Suite 1 mehr; Suite 2 für alles Neue, Suite 1 nur lesbar; keine Ausnahme bei Signaturen | Ausnahme (C) entfällt; Durchsetzung über die Plattform (O8, Regel 9); Regel 6 neu, Regel 7 ohne Ausnahme (2.5, 2.8) |
| E10 | Grenze `user.rec` hybrider Benutzer | **(a)**: 512 KiB bleiben, höchstens 64 hybride Generationen | 2.14 unverändert, HP9 gedeckt |
| E11 | Zeugen | **(a)**: eigenes hybrides Format (Ed25519 + ML-DSA-65), `gomail-witness` wird angepasst | 2.10, P6; Zeugen aus dem Go-Ökosystem sind für hybride Pins ausgeschlossen; HP20 gedeckt |

### 5.2 Vorgaben und Entscheidungen des Orchestrators [O], zur Prüfung durch den Auftraggeber

| Nr. | Vorgabe | im Entwurf |
|---|---|---|
| O1 | keine Migration; S1 für neue Daten nicht mehr, sobald alle Empfänger hybrid sind (mit E9 (D) und O8: auf einer hybriden Plattform nie) | 2.8, 2.16 |
| O2 | eine Suite 2 mit KEM und Signatur, keine Suite 3, Format vollständig, Umsetzung in Stufen | 2, 4 |
| O3 | eine Generation trägt beide hybriden Schlüssel, beide aus dem Seed, `NewPrivateKey` | 2.2, 2.7 |
| O4 | hybride Signatur mit Präfix `gomail/v1/hsig/`, festem Kontext, fester Kodierung, nicht trennbar; Regel gegen Herabstufung | 2.4, 2.5 |
| O5 | Regel 6 prüfbar; Regel 5 auch für Wiederherstellungsempfänger prüfbar; einfachster Weg | 2.8: Suite folgt aus der Mitgliederliste; `recovery-pub` Feld 4 Pflicht |
| O6 | hybride Vertrauensanker; Grenzen je Suite mit konkreten Werten | 2.10, 2.14 |
| O7 | Go 1.27.5 (Auftrag 53), `x/crypto` v0.58.0, fester S2-Vektor Pflicht | 0.1, 4 |
| O8 (50c) | **E9 über die Plattform, nicht über einen Stichtag:** Ein Log mit hybridem Pin nimmt nur hybride Benutzer (`admitUser`) und nur Epochen der Suite 2 (`admitEpoch`) an; auf einer Plattform mit nicht hybridem Pin bleibt alles wie bisher (nur Suite 1). Ein Pin ist ganz hybrid oder gar nicht. Regel 6 prüfbar neu: „eine Epoche, die einen hybriden Benutzer nennt, hat Suite 2“, dazu die Regeln am Pin (Regel 9). Die Ausnahme (C) ist leer, N2 entfällt, für den Ingest-Schlüssel braucht es keine neue SMTP-Antwort. (Feld 3, „eine Identität zertifiziert nur ihre eigene Form“ und „`keygen` folgt dem Pin“ sind Festlegungen dieses Entwurfs [V], siehe 5.3.) | 2.5, 2.8, 2.10, 2.11, 2.16, Abschnitt 6 |
| O9 (50c) | **Schnitt:** Paket P3b „gemeinsamer Log-Zustand“ direkt nach P3 mit `translog/state.go` (Regeln 5 bis 9 in `admit*`, `anchorHash`), Pin-Typen, `translog.Identity`/`IdentityKey` und der Log-Seite von `cmd/gomail-server/main.go`. Alle späteren Pakete hängen davon ab (Reihenfolge danach: O11). In allen Paketen folgt die Form einer Signatur aus dem schon geprüften Schlüssel, nie aus ihrer Länge. | 2.5, 2.13, 4 |
| O10 (50c) | **Jeder Schritt lässt das Modul grün:** gekoppelte Konstanten und Pflichtfelder im selben Paket (`MaxFileSize`/`store.MaxMailFile`/`fs29a_test.go` in P2; beide `MaxPinFile` in P3b; `recovery-pub` Feld 4 mit `RecoveryKeygen` in P3) | 4 |
| O11 (50d) | **Schnitt der Stufe 2:** Jeder Schritt lässt das Modul grün, einschließlich `internal/e2e`. Eine hybride Testplattform (hybrides `InitDev`, hybride Zeugen mit hybriden Gegensignaturen, hybride Benutzer in `testenv`) steht vor P4 und P5 bereit. Die Aktivierung im Betrieb (`gomail-ceremony init` und `gomail-witness keygen` hybrid, `keygen` folgt dem Pin, S2-Epochen) geschieht nur in P8; bis dahin verhalten sich alle Befehle im Betrieb wie heute. Reihenfolge nach Weg (a) oder (b) der Prüfung 50c-1, Abweichung von A1 in 5.3. | 4 (Weg (a), P7b), 5.3 |
| O12 (50d) | **Form von Zeremonie und Zeugen:** Auf einer bestehenden Plattform folgen alle Zeremoniebefehle der Form des Pins. `gomail-ceremony init` und `gomail-witness keygen` erzeugen ab P8 nur hybride Schlüssel, ohne neue Option; alte Plattformen bekommen danach keine neuen Zeugen (hingenommen, kein Bestand). Eine Form für `witnesses.rec` und `--log-key`. Eine hybride Plattform ist immer ein neues Log. | 2.10, 2.16, 6 (9.2), HP29, HP30 |
| O13 (50d) | **Zeugen-Aufrufer und Zwischenstand:** `cmd/gomail-server/main.go:428-448`, `:617-629`, `init.go:165-188`, `client/log.go:113-122` und `testenv.go:288` einem Paket zugeordnet. Bis zur hybriden Prüfung der Gegensignaturen lehnen alle Prüfstellen einen Pin mit hybriden Zeugen ab; eine Ed25519-Gegensignatur eines hybriden Zeugen zählt nie. | 2.10 (P3b für alle genannten Stellen, P6 für die hybride Prüfung), 4 |
| E12 (50c) | **Neue Labels unter `gomail/v1/…`**, kein `v2`, weil das Verfahren (HKDF) gleich bleibt (Weg (a) aus Fassung 2; Alternative (b): die neuen Schlüssel unter `v2`-Labels). Die Lesart steht in 2.2 als Auslegung. | 2.2, P0 |
| E13 (50c) | **Nicht hybride Benutzer** werden auf einer hybriden Plattform abgelehnt, beim Eintragen ins Log (`admitUser`, Regel 9) und damit bei jeder Verwendung, auch bei `mailbox share`. Ein Benutzer einer alten Plattform wird nur durch Registrierung auf einer hybriden Plattform hybrid. Folgt aus E9 (D) und O8; ohne Bestand betrifft es nur Test- und Entwicklungskonten. | 2.8, P3b, P8 |

Ebenfalls aus den Vorgaben abgeleitet: die Vorgabe `bytes.Clone` für alle Pakete (2.3) und die additive API (2.15).

### 5.3 Zur Prüfung durch den Auftraggeber

**Offen in der Sache** (Prüfung 50c-2, L3) sind vier Punkte. Keiner hält P0 auf; P0 legt jeweils den Vorschlag fest, wenn der Auftraggeber nichts anderes sagt:
- **HP23 / PQ-Q18:** kein Build gegen das FIPS-Modul v1.0.0. Soll `scripts/check-release.sh` das prüfen? Vorschlag: Satz in PLAN 1 (Abschnitt 6), Prüfung im Skript mit Auftrag 53.
- **PQ-Q21:** eigene hybride Konstruktion (2.4) oder genaue Übernahme eines Entwurfs der IETF für Composite-Signaturen. Vorschlag: die eigene, einfache Konstruktion.
- **PQ-Q3:** veröffentlichter Vektor für (0x647a, HKDF-SHA256, AES-256-GCM). Bis dahin Regressionstest mit (0x647a, 1, 3) und eigener fester Vektor (P2).
- **PQ-Q6:** ML-DSA-Teil der Identität des Wiederherstellungsempfängers und Bindung von `recovery-pub` im Mitgliedseintrag. Hängt an Q1; für Regel 5 nicht nötig (2.8).

**Auslegungen und Entscheidungen des Orchestrators [O]** aus 5.2, vor allem:
- **Auslegung von E9 (O8).** E9 sagt „Suite 1 nur lesbar“. O8 setzt das je Plattform durch: Auf einer hybriden Plattform entsteht keine S1-Epoche; alte Test- und Entwicklungsplattformen mit nicht hybridem Pin laufen dagegen ganz in Suite 1 weiter, mit Warnung. Die wörtliche Lesart (eine nicht hybride Plattform nimmt gar keine neuen Epochen mehr an) würde dort auch `device lost` und `member-removed` sperren; eine widerrufene Generation läse dann weiter mit (Prüfung 50b-2, M1 (c)). Ohne Bestand betrifft der Unterschied nur Test- und Entwicklungsdaten.
- **Abweichung von der Stufenfolge aus A1 (O11).** Im Schnitt kommt Stufe 2 (Zeugen, Zeremonie, Registrierung: P6, P7, P7b) vor Stufe 1 (Postfachdaten: P5, P4), weil Regel 9 Stufe 1 nur auf einer hybriden Plattform zulässt. Im Betrieb werden beide Stufen zusammen mit P8 wirksam; vorher gibt es im Betrieb keine hybride Plattform (Abschnitt 4).
- **Auslegung von O11 [V].** O11 nennt als Aktivierung in P8 auch „`keygen` folgt dem Pin“ und „Clients legen S2-Epochen an“. Der Entwurf baut diesen Code früher (`keygen` in P7b, S2-Epochen in P5), weil die Testplattform hybride Benutzer und S2-Postfächer braucht. Der einzige Schalter ist die Form des Pins; einen hybriden Pin erzeugt im Betrieb erst P8. Bis dahin hat der Code im Betrieb keine Wirkung; P8 ist das einzige Paket, das im Betrieb eine hybride Form erzeugt. Kleinere Betriebsfolgen früherer Pakete (P3, P3b) nennt die Tabelle „Was nach jedem Schritt gilt“; Befehle und Optionen bleiben dabei gleich. Die Alternative, eine Testoption in `keygen` und `createEpoch` bis P8, ergäbe einen zweiten Weg, den P8 wieder entfernen müsste.
- **Folge von O12: Alte Plattformen bekommen keine neuen Zeugenschlüssel.** Ab P8 erzeugen `gomail-ceremony init` und `gomail-witness keygen` nur hybride Schlüssel, ohne Option; ein gemischter Pin ist ungültig. Eine nicht hybride Plattform kann danach keinen neuen Zeugen aufnehmen, nur vorhandene behalten. Hingenommen, weil es keinen Bestand gibt (A3, A5; HP29).
- **Eine hybride Plattform ist immer ein neues Log (O12)**, mit neuem Datenverzeichnis, empfohlen mit neuem Origin; die Benutzer registrieren sich neu (2.10, 2.16).
- **P3b** als eigenes Paket (O9) statt Erweiterung von P6.
- E12 und E13 als Entscheidungen des Orchestrators in P0.

**Festlegungen dieses Entwurfs [V]**, die der Auftraggeber bestätigen sollte (Prüfung 50c-2, L3; in Fassung 3 fälschlich als [O8] gekennzeichnet):
- **Die Form einer Plattform ändert sich nie.** Eine Identität zertifiziert nur Schlüssel und eine Nachfolgerin ihrer eigenen Form (Regel 9, zweiter Teil). Folge für den Auftraggeber: Eine bestehende Plattform wird nie hybrid. Hybrid wird nur eine neue Zeremonie mit neuem Log, und die Benutzer registrieren sich neu. Das gilt auch für jede spätere Suite.
- **`keygen` folgt dem Pin** (2.9). Daraus folgt „Form = Form des Pins“ für jeden Schlüssel einer Plattform (2.5).
- **Feld 3 (X25519) hybrider Generationen bleibt Pflicht** (2.7), obwohl es nach E9 keinen Zweck mehr hat. Alternative: das Feld für hybride Generationen verbieten; das änderte die Dekodierregeln des Phase-0-Datensatzes `user-gen`.
- **Eine Form für die `--log-key` eines Zeugen, gleich der Form seines eigenen Schlüssels** (2.10). O12 verlangt eine Form je Log; dass sie an den Zeugenschlüssel gebunden ist, legt dieser Entwurf fest.
- **Auf Log-Ebene genügt Regel 9** (2.8): `admitEpoch` prüft Regeln 5 und 6 nicht gegen die `user.rec` nicht eingetragener Mitglieder; das prüft der Client beim Anlegen.

**Abweichung von A2:** `recovery-pub` ohne Feld 4 wird abgelehnt (2.15). Das ist die einzige Abweichung von „bestehende Daten lesbar“, begründet mit A3: kein Bestand, kein Befehl zum Anlegen (Q1).

### 5.4 Vorschläge für DECISIONS und SPEC-ISSUES (über P0)

- **D04 ergänzen:**
  - `Bytes()` eines `hpke.PrivateKey` des hybriden KEM ist das interne Slice. Es wird nie selbst überschrieben, nur eine Kopie (`bytes.Clone`).
  - Nicht überschreibbar sind das ML-KEM-Material in `hpke.PrivateKey` und das expandierte Material in `mldsa.PrivateKey`.
- **Neuer Eintrag „Hybride Signatur“:** Konstruktion, Kontext, Kodierung, deterministisch als Pflicht beim Signieren, reservierter Kurzname `note`, Regeln 7 und 8 (2.4, 2.5).
- **Neuer Eintrag „Hybride Benutzer“:** Feld 5 unveränderlich und im Log an den ersten Eintrag gebunden, alle Generationen hybrid, Feld 3 bleibt Pflicht; Wiederherstellungsempfänger immer hybrid (2.7, 2.8).
- **Neuer Eintrag „Form der Plattform“:** Regel 9, E9 über die Plattform (O8), Pin ganz oder gar nicht hybrid, `anchorHash` mit ML-DSA-Schlüsseln (2.5, 2.10).
- **SPEC-ISSUES S12:** S12 ist dort schon als erledigt markiert (Phase 0.1, Commit 53b92a0), mit dem Restpunkt „Feldgrößen je Suite erst beim Einführen von Suite 2 festlegen“ (Prüfung 50b-2, H6). Vorschlag: Nachtrag zu diesem Restpunkt, sobald 3.1 die Feldgrößen je Suite nennt.

---

## 6. Vorschlag für den Spezifikationstext (Version 1.5)

Nur Vorschlag. `docs/PLAN.md` ändert P0 nach den Entscheidungen. Werte in spitzen Klammern hängen an Entscheidungen oder offenen Fragen.

**Kopf**

> Version 1.5, Stand: <Datum> (Änderungen in den Abschnitten 13 bis 17)

**1 Grundsätze**, Satz zur Mindestversion:

> Mindestversion ist **Go 1.27**, weil erst diese ML-DSA (`crypto/mldsa`) mitbringt; HPKE mit dem hybriden KEM gibt es seit Go 1.26. Gebaut wird nicht gegen das FIPS-Modul v1.0.0 der Standardbibliothek, das kein ML-DSA enthält.

**2.1 Überblick**, Baum:

> ```
> Plattform-Root (offline, Shamir 3 von 5)
> ├── platform/identity/<gen>      Ed25519 + ML-DSA-65, signiert alle öffentlichen Plattformschlüssel
> ├── platform/admin/<gen>         Ed25519 + ML-DSA-65, signiert Adresszuordnungen und Einladungen
> └── platform/ingest/<gen>        Ed25519 + ML-DSA-65, signiert Metadaten beim Empfang
>
> Benutzer-Seed (nur auf Papier, nie dauerhaft auf einem Gerät)
> ├── user/root                    Ed25519 + ML-DSA-65, zertifiziert die Generationen
> ├── user/identity/<gen>          Ed25519 + ML-DSA-65, signiert Flags, Mitgliedschaften, Epochen
> └── user/unwrap/<gen>            X25519 und MLKEM768-X25519, entpackt Postfachschlüssel
>
> Postfach-Epoche (zufällig erzeugt, für jedes Mitglied verpackt)
> ├── content                      Suite 1: X25519, Suite 2: MLKEM768-X25519, für Mails
> ├── meta                         Suite 1: X25519, Suite 2: MLKEM768-X25519, für Metadaten und Begriffslisten
> └── index                        symmetrisch, für Suchmarken
> ```

**2.2 Tabelle der Teilschlüssel**, neue Zeilen:

> | Root ML-DSA | `gomail/v1/user/root-mldsa65` | nein | ML-DSA-65 | nirgends dauerhaft, wie Root |
> | Identität ML-DSA | `gomail/v1/user/identity-mldsa65` | ja | ML-DSA-65 | Schlüsselspeicher des Geräts |
> | Entpacken hybrid | `gomail/v1/user/unwrap-mlkem768x25519` | ja | MLKEM768-X25519 | Schlüsselspeicher des Geräts |

**2.2 Umwandlung in Schlüssel**, ergänzt:

> Für MLKEM768-X25519 werden die 32 Byte an `hpke.MLKEM768X25519().NewPrivateKey` übergeben (X-Wing-Seed), für ML-DSA-65 an `mldsa.NewPrivateKey(mldsa.MLDSA65(), …)`. Für jede neue Zeile werden Testvektoren aus festen Seeds festgeschrieben.

**2.2 Hybride Benutzer** (neuer Absatz nach „Generationen“):

> Ein Benutzer ist hybrid, wenn sein `user.rec` den öffentlichen ML-DSA-Root trägt. Auf einer Plattform mit hybridem Pin (2.3) sind alle Benutzer hybrid, auf einer anderen keiner; `gomailctl keygen` legt den Benutzer in der Form des Pins an. Der ML-DSA-Root entsteht bei der Registrierung und ändert sich nie; jeder spätere Eintrag des Benutzers im Log muss ihn unverändert tragen. Jede Generation eines hybriden Benutzers trägt beide hybriden Schlüssel (ML-DSA-Identität und hybriden Entpackschlüssel) neben den Schlüsseln aus der Tabelle, auch den X25519-Entpackschlüssel; Generationen anderer Benutzer tragen sie nie. Root und Identität eines hybriden Benutzers signieren nach 3.7 hybrid. Benutzer, die vor Version 1.5 registriert wurden, bleiben auf ihrer Plattform gültig, aber nicht hybrid; hybrid wird ein solcher Benutzer nur durch eine Registrierung auf einer Plattform mit hybridem Pin.

**2.2 Was auf dem Gerät liegt**, ergänzt:

> Bei hybriden Benutzern zusätzlich ML-DSA-Identität und hybrider Entpackschlüssel der aktuellen Generation (Schlüsselspeicher Version 2).

**2.2 Registrierung**, JSON ergänzt:

> `"root_mldsa_pub": "<ml-dsa-65, base64>"` und je Generation `"identity_mldsa_pub"`, `"unwrap_hybrid_pub": "<mlkem768x25519, base64>"`; `sig` jeweils hybrid nach 3.7.

**2.2 Lokale Ablage**, ergänzt:

> Private Schlüssel aus `crypto/hpke` werden nie über das Ergebnis von `Bytes()` überschrieben, nur über eine Kopie; `Bytes()` des hybriden KEM liefert den internen Seed.

**2.3 Abgeleitete Teilschlüssel**, Tabelle ergänzt:

> | Identität ML-DSA | `gomail/v1/platform/identity-mldsa65` + Generation | ML-DSA-65 | wie Identität |
> | Admin ML-DSA | `gomail/v1/platform/admin-mldsa65` + Generation | ML-DSA-65 | wie Admin |
> | Ingest ML-DSA | `gomail/v1/platform/ingest-mldsa65` + Generation | ML-DSA-65 | wie Ingest |

**2.3 Formate**, ergänzt:

> `platform-cert` und `platform-succ` tragen zusätzlich den öffentlichen ML-DSA-Schlüssel. Eine Identität mit ML-DSA-Schlüssel signiert hybrid und zertifiziert nur Schlüssel mit ML-DSA-Teil; eine Identität ohne ML-DSA-Schlüssel zertifiziert nur Schlüssel ohne. Ein hybrider Pin nennt zu jeder Identitätsgeneration und zu jedem Zeugen auch den ML-DSA-Schlüssel; ein Pin, der das nur für einen Teil tut, ist ungültig. Die Form einer Plattform ändert sich damit nie; eine hybride Plattform entsteht durch eine neue Zeremonie mit neuem Datenverzeichnis und eigenem Log. Auf einer bestehenden Plattform erzeugt die Zeremonie Schlüssel, Zertifikate und Nachfolgen in der Form ihres Pins. Für das Log einer Plattform gilt 3.5 Regel 9.

**2.4 Postfach-Epochen**, Schlüsselliste:

> - `content`: Schlüsselpaar für Mails, X25519 bei Suite 1, MLKEM768-X25519 bei Suite 2
> - `meta`: dasselbe für Metadaten und Begriffslisten

**2.4 Verpackung für Mitglieder**, ergänzt:

> Die Verpackung ist eine Datei in der Suite ihrer Epoche. Bei Suite 1 ist sie für den X25519-Entpackschlüssel verpackt, bei Suite 2 für den hybriden.

**2.4 Wiederherstellungsempfänger**, ergänzt:

> Sein öffentlicher Datensatz trägt beide Entpackschlüssel, X25519 und MLKEM768-X25519; ein Datensatz ohne den hybriden wird abgelehnt.

**2.6 Löschen**, neuer Absatz:

> Gegen einen Angreifer mit einem Quantenrechner, der X25519 bricht, wirkt Crypto-Shredding nur bei Epochen der Suite 2. Bei Suite 1 lässt sich der private Epochenschlüssel aus dem öffentlichen in `epoch.rec` berechnen. Daten in Epochen der Suite 1 bleiben gegen diesen Angreifer ungeschützt; sie werden nicht neu verschlüsselt.

**2.7 Zeugen**, ergänzt:

> Baumköpfe und Gegensignaturen eines Logs mit hybrider Plattform sind hybrid signiert (3.7, letzter Absatz). Ein Zeuge mit hybridem Schlüssel im Pin zählt nur mit hybrider Gegensignatur. Alle Zeugen eines Logs haben die Form des Pins, auch in `platform/witnesses.rec`; ein Zeuge gegensigniert nur Logs in der Form seines eigenen Schlüssels.

**2.7 Zeugen (verbindlich)**, Hinweis zum ersten Satz („nach dem Verfahren des Go-Checksum-Ökosystems“, Prüfung 50b-2, L5 (d)):

> Das Verfahren (Witness Cosigning, Format der Note) bleibt. Bei einer hybriden Plattform tragen die Schlüssel der Zeugen und des Logs das Algorithmusbyte 0xff mit der Kennung aus 3.7; Zeugen, die nur Ed25519 kennen, können für sie nicht gegensignieren. Die öffentliche Zeile eines hybriden Zeugen hat die Form `<name>+<hash>+<base64(0xff ‖ Kennung ‖ Ed25519 ‖ ML-DSA-65)>` und ist höchstens 2.762 Zeichen lang.

**3.1 Präambel, Empfängerteil, Trailer:**

> Präambel 6 Byte "GOML" || Formatversion (0x01) || Suite (0x01 oder 0x02)
>
> **Empfängerteil:** … Die Längen hängen von der Suite in der Präambel ab: `enc` 32 Byte bei Suite 1, 1.120 Byte bei Suite 2; `wrapped_key` 48 Byte bei beiden. Vier Einträge belegen bei Suite 2 5.002 Byte, die Grenze von 16 KiB bleibt.
>
> Der Trailer ist bei Suite 1 höchstens 1 KiB, bei Suite 2 höchstens 4 KiB groß.

**3.2 Verpacken des Dateischlüssels**, erster Absatz:

> … HPKE nach RFC 9180 im Base-Modus mit der KEM der Suite: DHKEM(X25519, HKDF-SHA256) bei Suite 1, MLKEM768-X25519 (KEM-ID 0x647a, `hpke.MLKEM768X25519`) bei Suite 2; KDF HKDF-SHA256 und AEAD AES-256-GCM bei beiden. `info` und AAD sind für beide Suiten gleich; die Suite ist über die KEM-ID im Schlüsselplan und über die Präambel in der AAD gebunden.

**3.2 Ungültige öffentliche Schlüssel**, ergänzt:

> Bei Suite 2 werden öffentliche Schlüssel und Kapselungen falscher Länge, ein ungültiger ML-KEM-Schlüssel und ein X25519-Teil kleiner Ordnung abgelehnt. Jeder Fehler aus `crypto/hpke` führt zum Abbruch.

**3.4 Signatur**, ergänzt:

> `sig` ist bei Suite 1 eine Ed25519-Signatur (64 Byte), bei Suite 2 eine hybride Signatur nach 3.7 (3.373 Byte).

**3.5 Algorithmen-Suite**, Tabelle und Absatz:

> | 1 | HPKE, DHKEM(X25519, HKDF-SHA256) | HKDF-SHA256 | AES-256-GCM | Ed25519 |
> | 2 | HPKE mit `MLKEM768X25519` (hybrid, KEM-ID 0x647a) | HKDF-SHA256 | AES-256-GCM | Ed25519 + ML-DSA-65 (hybrid, 3.7) |
>
> Alle Primitive stehen in der Standardbibliothek bereit (geprüft mit Go 1.27.5): … `crypto/mldsa` …

Regeln:

> 1. Es gibt die Suiten 1 und 2. Jede andere Nummer wird abgelehnt.
> 2. (unverändert)
> 3. (unverändert) Das gilt auch über verworfene Epochen hinweg.
> 4. (unverändert)
> 5. Eine Epoche mit Suite 2 nennt als Mitglieder und Vertretungen nur hybride Benutzer (2.2). Wiederherstellungsempfänger sind immer hybrid (2.4).
> 6. Eine Epoche, die als Mitglied oder Vertretung einen hybriden Benutzer nennt, hat Suite 2.
> 7. Signaturen über `epoch.rec`, `wrap-accept` und `.gml`-Dateien einer Epoche haben die Form ihrer Suite: Ed25519 bei Suite 1, hybrid bei Suite 2. Das folgt aus 5, 6, 8 und 9; eine Ausnahme gibt es nicht.
> 8. Jede Signatur hat die Form des Schlüssels: Hat ein Unterzeichner einen hybriden Schlüssel, gilt von ihm nur eine hybride Signatur. Welche Form erwartet wird, folgt aus dem schon geprüften Schlüssel, nie aus der Länge der Signatur; bei `epoch.rec` aus der Suite, nachdem 5, 6 und 9 sie an die Mitglieder und den Pin gebunden haben.
> 9. Das Log einer Plattform mit hybridem Pin (2.3) nimmt nur hybride Benutzer und nur Epochen mit Suite 2 auf, das Log einer Plattform mit nicht hybridem Pin nur nicht hybride Benutzer und nur Epochen mit Suite 1. Ab Version 1.5 entsteht damit auf einer hybriden Plattform keine Epoche mit Suite 1.
>
> Regeln 8 und 9 prüft jeder, der das Log prüft: der Server beim Eintragen, der Client in seinem Prüfindex und vor jeder Verwendung einer Epoche. Für jedes eingetragene Mitglied folgen Regeln 5 und 6 daraus, weil jeder zugelassene Benutzer die Form des Pins hat; das Log verlangt dafür nicht, dass jedes Mitglied eingetragen ist. Der Client prüft Regeln 5 und 6 zusätzlich beim Anlegen gegen die `user.rec` der Mitglieder. Eine Epoche oder ein Benutzer, der eine der Regeln verletzt, ist ungültig.

**3.7 Signaturdomänen**, neuer Absatz nach der Regel:

> **Hybride Signatur.** Für Unterzeichner mit Ed25519- und ML-DSA-65-Schlüssel gilt:
>
> ```
> M'  = "gomail/v1/hsig/" || Kurzname || 0x00 || signierte Bytes
> sig = Ed25519(M') || ML-DSA-65(M', Kontext "gomail/v1/hsig")
> ```
>
> Der Unterzeichner signiert ML-DSA deterministisch; der Prüfer prüft das nicht. Die Signatur ist genau 3.373 Byte lang; gültig ist sie nur, wenn beide Teile gelten. Welche Form gilt, regelt 3.5 Regeln 7 und 8. Baumköpfe und Gegensignaturen einer hybriden Plattform verwenden dieselbe Konstruktion mit dem reservierten Kurznamen `note` und dem Text der Note als signierten Bytes, mit dem Algorithmusbyte 0xff und der festen Kennung <`gomail/v1/note/ed25519-mldsa65`> im Schlüssel der Note (Typen ohne eigenes Byte nach C2SP „signed-note“); die Kennung geht in den Schlüssel-Hash ein.

**3.7 Tabelle**, neue Zeile (Prüfung 50b-2, L5 (b)):

> | `note` | reserviert: Baumköpfe und Gegensignaturen in hybrider Form, nur mit dem Präfix `gomail/v1/hsig/` | Log-Schlüssel (Ingest), Zeugen |

**3.7 Schlusssatz**, neu gefasst:

> Kurznamen sind eindeutig und kommen in genau einer Zeile vor. Ein neuer signierter Typ braucht einen neuen Kurznamen. Signaturen über den Baumkopf des Transparenzlogs und von Zeugen folgen dem Format von `golang.org/x/mod/sumdb/note`; in der Form Ed25519 fallen sie nicht unter diese Regel, in der hybriden Form verwenden sie den Kurznamen `note` nach dem Absatz „Hybride Signatur“. `note` gibt es nur in der hybriden Form.

**4 Ablage**, Kommentar:

> `content.pub`, `meta.pub` — Kopien der öffentlichen Epochenschlüssel, 32 Byte bei Suite 1, 1.216 Byte bei Suite 2
>
> `platform/{identity,admin,ingest}-<gen>.pub` — bei einer hybriden Plattform Ed25519-Schlüssel und ML-DSA-65-Schlüssel hintereinander (1.984 Byte), sonst 32 Byte (Prüfung 50b-2, L5 (c))

**8 Was wer sehen kann**, Fußnote zur Zeile „Zugriff auf die Platte“ und Sicherheitsversprechen (Prüfung 50-2, L4):

> Das gilt gegen Angreifer ohne Quantenrechner. Wer Daten aus Epochen der Suite 1 kopiert und später mit einem Quantenrechner bricht, liest sie. Epochen der Suite 2 sind auch dagegen geschützt.

Bedrohungsmodell, neue Zeile:

> | Angreifer kopiert heute verschlüsselte Daten und bricht sie später mit einem Quantenrechner | ja | vollständig für Epochen der Suite 2; keiner für Epochen der Suite 1 |
> | Angreifer mit Quantenrechner fälscht Signaturen | ja | vollständig auf einer Plattform mit hybridem Pin (alle Schlüssel hybrid, keine Epoche der Suite 1); keiner auf einer Plattform mit nicht hybridem Pin |

**9.2 Befehle:**

> Kein neuer Befehl, keine neue Option. Die Form neuer Schlüssel folgt aus dem Pin:
> - `keygen` und `device lost` erzeugen Schlüssel in der Form des Pins.
> - Auf einer bestehenden Plattform erzeugen `gomail-ceremony ingest-rotate`, `admin-rotate`, `succeed`, `revoke` und `publish` Schlüssel, Zertifikate und Nachfolgen in der Form ihres Pins; `succeed --witness` nimmt nur Zeugen in dieser Form.
> - `gomail-ceremony init` legt ab Version 1.5 nur hybride Plattformen an und nimmt dafür nur hybride Zeugenzeilen; eine hybride Plattform hat immer ein neues Datenverzeichnis und ein eigenes Log. `gomail-witness keygen` erzeugt nur hybride Zeugenschlüssel. Eine Plattform von vor Version 1.5 bekommt deshalb keinen neuen Zeugenschlüssel mehr.
> - Die Werte von `gomail-ceremony … --witness` und `gomail-witness serve --log-key` bekommen ein zweites Format, die hybride Schlüsselzeile (2.7). Die Zeugen in `platform/witnesses.rec` haben alle die Form des Pins, die `--log-key` eines Zeugen alle die Form seines eigenen Schlüssels; sonst starten Server bzw. Zeuge nicht.
> - Wiederherstellungsempfänger erzeugt nur die interne Funktion `RecoveryKeygen`, ein Befehl `recovery keygen` existiert nicht; sie erzeugt immer beide Entpackschlüssel.
> - Es gibt keinen Aufrüstbefehl.

Belege zum Text: `cmd/gomailctl/commands.go:39-40`, Q1 (Prüfung 50b-2, L5 (a)); Form der Zeremonie und Zeugen nach O12 (2.10, Prüfung 50c-2, M2).

**10.1 Pflichttests**, ergänzt:

> - HKDF-Ableitung zum hybriden Entpackschlüssel und zu den ML-DSA-Schlüsseln aus festen Seeds
> - `crypto/hpke` mit MLKEM768-X25519 gegen die Vektoren aus draft-ietf-hpke-pq (Regressionstest), dazu ein fester eigener Vektor der Suite 2
> - hybride Signaturen: feste Vektoren je Kurzname; abgelehnt werden ein fehlender oder falscher Teil, vertauschte Teile, falsche Länge, falscher Kontext und der Ed25519-Teil allein als Signatur alter Form
> - Negativtests: Datei der Suite 2 mit X25519-Empfänger oder Ed25519-Trailer, Kapselung falscher Länge, Epoche der Suite 2 mit einem nicht hybriden Mitglied, Epoche der Suite 1 mit einem hybriden Mitglied, Epoche der Suite 1 oder nicht hybrider Benutzer im Log einer Plattform mit hybridem Pin, hybrider Benutzer im Log einer Plattform mit nicht hybridem Pin, gemischter Pin, Suite 1 nach Suite 2 auch über verworfene Epochen, Ed25519-Signatur eines hybriden Unterzeichners, späterer `user.rec` ohne oder mit anderem ML-DSA-Root
> - private Schlüssel: zweimal kodieren ergibt dieselben Bytes

**17 Änderungen in Version 1.5** (neue Tabelle, Prüfung 50-2, L5):

> | Punkt | Änderung | Abschnitt | Auswirkung auf den Code |
> |---|---|---|---|
> | Auftrag 50, Werkzeugkette | Mindestversion Go 1.27, `crypto/mldsa` | 1, 3.5 | `go.mod` (Auftrag 53) |
> | Auftrag 50, S12 | Suite 2 mit hybridem KEM und hybrider Signatur; Feldgrößen des Empfängerteils und Trailer je Suite | 3.1, 3.2, 3.4, 3.5 | `envelope`: Suite 2, Schemata je Suite, neue Vektoren; bestehende byte-gleich |
> | Auftrag 50 | hybride Benutzer: ML-DSA-Root, je Generation ML-DSA-Identität und hybrider Entpackschlüssel; Schlüsselspeicher Version 2 | 2.1, 2.2 | `keys`, `store`, `client` |
> | Auftrag 50 | hybride Signatur mit eigenem Präfix; Regeln 7 und 8 | 3.5, 3.7 | `keys`, alle Unterzeichner und Prüfer |
> | Auftrag 50 | Epochenschlüssel je Suite, Regeln 5 und 6 | 2.4, 3.5 | `store`, `ingest`, `client` |
> | Auftrag 50 | Regel 3 ausdrücklich über verworfene Epochen | 3.5 | keine, entspricht dem Code |
> | Auftrag 50 | Wiederherstellungsempfänger immer hybrid | 2.4 | `store`, `client` |
> | Auftrag 50 | hybride Plattform: Ableitungen, Zertifikate, Pins, Zeugen, Köpfe; Grenzen je Form; Form der Plattform fest, Regel 9 | 2.3, 2.7, 3.5 | `ceremony`, `translog`, `witness`, `store` |
> | Auftrag 50 | Zeugen: hybrides Format der Schlüssel und Gegensignaturen, Zeugenschlüsselzeile | 2.7 | `witness`, `gomail-witness`, `gomail-ceremony` (`--witness`, `--log-key`) |
> | Auftrag 50 | `content.pub`/`meta.pub` und Plattformdateien `.pub` je Suite bzw. Form | 4 | `store`, `ceremony` |
> | Auftrag 50 | reservierter Kurzname `note` | 3.7 | `keys`, `translog` |
> | Auftrag 50 | Grenzen von Crypto-Shredding und Sicherheitsversprechen gegen einen Quantenrechner | 2.6, 8 | keine |
> | Auftrag 50 | Pflichttests | 10.1 | Tests |

---

## 7. Offene Fragen

| Nr. | Frage | Stand |
|---|---|---|
| PQ-Q1 | Texte der neuen Labels | Vorschlag in 2.2; P0 legt fest; endgültig mit dem ersten Logeintrag |
| PQ-Q2 | `NewPrivateKey` oder `DeriveKeyPair` | **erledigt**: `NewPrivateKey` (O3, beide Prüfer) |
| PQ-Q3 | Gibt es einen veröffentlichten Vektor für (0x647a, HKDF-SHA256, AES-256-GCM)? In `hpke-pq.json` von Go nicht; draft-ietf-hpke-pq ist hier nicht geprüft. | offen; bis dahin Regressionstest mit (0x647a, 1, 3) und eigener fester Vektor |
| PQ-Q4 | Ändert sich `MLKEM768X25519` in späteren Go-Versionen? | für 1.26.10 → 1.27.5 erledigt (byte-gleich, Kreuzentschlüsseln geprüft); für spätere Versionen offen, fester Vektor Pflicht (O7) |
| PQ-Q5 | Woran erkennt ein Client, dass alle Stufe 1 haben? | **entfällt** (A3, 2.16) |
| PQ-Q6 | Wiederherstellungsempfänger: Braucht seine Identität einen ML-DSA-Teil? Soll `recovery-pub` zusätzlich durch einen Hash im Mitgliedseintrag gebunden werden, gegen den Austausch für nicht bestätigende Mitglieder? | offen, hängt an Q1; für Regel 5 nicht nötig (2.8) |
| PQ-Q7 | Vertretungen (Q6, `MemberDelegate`) | Regeln 5, 6 wie für Mitglieder; nicht gebaut |
| PQ-Q8 | Neues Mitglied mit Zugriff auf alte S1-Epochen | **entfällt** mit E9 (D) und Regel 9: Auf einer hybriden Plattform gibt es keine S1-Epochen, auf einer nicht hybriden keine hybriden Mitglieder. Feld 3 bleibt aus anderen Gründen Pflicht (2.7). |
| PQ-Q9 | API von `crypto/mldsa`, Version von `x/crypto` | **erledigt** (0.1; O7) |
| PQ-Q10 | Aufbau der hybriden Signatur | Vorschlag 2.4 nach O4; P0 legt fest |
| PQ-Q11 | Neuaufbau des Prüfindex über `stateVersion` | Vorschlag P3b; ohne Bestand nur Test- und Entwicklungsinstallationen |
| PQ-Q12 | Zeugenformat und Verträglichkeit mit Zeugen im Go-Ökosystem; Algorithmusbyte der Note | Format entschieden (E11 (a)); Vorschlag [V]: 0xff mit fester Kennung `gomail/v1/note/ed25519-mldsa65`, wie C2SP „signed-note“ es für Typen ohne eigenes Byte vorsieht (vergeben sind dort 0x01–0x06, reserviert 0xfa–0xfe; Prüfung 50d-1, N1; 2.10); P0 legt fest. Zeile mit kanonischer Prüfung nach 2.10. Zur Information: C2SP hat inzwischen eine ML-DSA-44-Cosignature (0x06); das berührt E11 nicht (eigenes hybrides Format, ML-DSA-65), ein Zeuge nach 0x06 kann für einen hybriden Pin trotzdem nicht gegensignieren (Prüfung 50d-1, H6) |
| PQ-Q13 | D04 auf hybride private Schlüssel ausdehnen | Vorschlag 5.4 |
| PQ-Q14 | Ausgabe von `gomailctl inspect` für S2 | P9 |
| PQ-Q15 | Beweiswert alter Ingest-Signaturen über die Aufbewahrungsfrist | **entfällt**: Auf einer hybriden Plattform sind alle Ingest-Signaturen hybrid; S1-Daten gibt es nur auf alten Testplattformen (A5) |
| PQ-Q16 | eigener Grund für den Wechsel in 2.4 | **entfällt**: Ein Wechsel innerhalb eines Postfachs kommt nicht vor; die Suite ist je Plattform fest (Regel 9) |
| PQ-Q17 | Bleibt ein nicht hybrider Benutzer, der sich neu registriert, als alter Benutzer im Postfach, bis er entfernt wird? | **entfällt**: Er registriert sich auf einer anderen, hybriden Plattform; auf der alten bleibt alles, wie es ist (E13, 2.16). Ablauf im RUNBOOK (P9). |
| PQ-Q18 | Builds gegen das FIPS-Modul v1.0.0 (`GOFIPS140=v1.0.0`) machen `crypto/mldsa` unbrauchbar. Soll `scripts/check-release.sh` das prüfen? | offen; Text in PLAN 1 (Abschnitt 6) |
| PQ-Q19 | Gibt es Pfade, die beim Wiederaufsetzen neu signieren und Byte-Gleichheit erwarten? | nur relevant, falls randomisiert signiert würde (2.4); bei deterministischer Signatur gegenstandslos |
| PQ-Q20 | Prüft auch der Server Regeln 5 und 6 beim Eintragen ins Log? Er hat die `user.rec`. | **erledigt**: ja, im gemeinsamen Zustand `translog/state.go`, für Server, Prüfindex und Ingest, mit Regel 9 (P3b, O9) |
| PQ-Q21 | Eigene hybride Konstruktion oder genaue Übernahme eines Entwurfs der IETF für Composite-Signaturen? | offen; Vorschlag: eigene, einfache Konstruktion nach 2.4 |
| PQ-Q22 | Nimmt ein Client nach Version 1.5 noch einen nicht hybriden Pin an? | **erledigt** [O8]: ja, als Plattform ganz in Suite 1, mit Warnung; unter einem nicht hybriden Pin ist jeder hybride Eintrag ungültig (2.10). Haltepunkt HP27. |
| PQ-Q23 | Wo liegt der ML-DSA-Seed der Ingest-Schlüsseldatei beim Start des Servers? | wie heute getrennt übergeben (PLAN 4); Feld 4 der Datei |
| PQ-Q24 | Nummer 51 „Suite 2“ im Backlog | Hinweis der Prüfung 50-1: im Backlog ist Nr. 51 IMAP; betrifft den Auftrag 50, nicht den Entwurf |
| PQ-Q25 | Speichert der Prüfindex die ML-DSA-Schlüssel oder nur Hashes (Prüfung 50b-2, H2)? | Vorschlag: die Schlüssel (etwa 48.000 hybride Benutzer in 256 MiB); P9 misst (2.14) |

---

## 8. Haltepunkte

Liste der Prüfung 50-2 (HP1 bis HP13), ergänzt um die Haltepunkte der Fassung 2 (HP14 bis HP24), der Fassung 3 (HP25 bis HP28, Prüfung 50b-2, „fehlende Haltepunkte“) und der Fassung 4 (HP29, HP30, aus O12). Haltepunkte sind neue Befehle, Optionen, Prüfregeln, Formate und Signaturdomänen. Bedeutung der Spalte „gedeckt“:
- **ja**: durch eine Entscheidung des Auftraggebers vom 08.12. gedeckt (A1 bis A6, E9 bis E11).
- **Grundsatz**: der Grundsatz ist entschieden, die Ausgestaltung [O] oder [V] ist zu bestätigen.
- **entfällt**: der Haltepunkt ist durch eine Entscheidung gegenstandslos.
- **offen**: keine Entscheidung.

| Nr. | Haltepunkt | gedeckt | durch, bzw. offen in |
|---|---|---|---|
| HP1 | neuer Befehl zum Aufrüsten | entfällt | A3 |
| HP2 | Regel 1 nimmt Suite 2 an (`Parse`, `Epoch.check`, `DecodeEpoch`, Server, Client) | ja | A1 |
| HP3 | neue Regel 5; nicht hybride Benutzer auf einer hybriden Plattform abgelehnt | Grundsatz | E9 (D); Ausgestaltung O8, E13 |
| HP4 | neue Regel 6 („eine Epoche, die einen hybriden Benutzer nennt, hat Suite 2“) | Grundsatz | A4, E9 (D); Fassung der Regel O8 |
| HP5 | Regel 3 ausdrücklich über verworfene Epochen | ja | Klarstellung, entspricht dem Code; mit P0 |
| HP6 | Längenregeln je Suite (`epoch.rec` Felder 6, 7, 13; `enc`; Trailer; `NewWriter`; `Open`) | ja | A2, A6 |
| HP7 | neue Felder: `user-gen` 7 und 8, `user.rec` 5, `recovery-pub` 4, Schlüsselspeicher Version 2 | Grundsatz | A2 (additiv), O3; `recovery-pub` 4 als Pflicht nach O5 zu bestätigen |
| HP8 | neue Prüfungen beim Öffnen des Schlüsselspeichers und bei `Restore`/`seedGenerations` | Grundsatz | A2; Ausgestaltung O3 (Prüfung 50b-2, H4) |
| HP9 | Größenprüfung vor `ReplaceUser` mit eigenem Fehler; höchstens 64 hybride Generationen | ja | A6, E10 (a) |
| HP10 | Prüfindex: `stateVersion` erhöhen, Neuaufbau | ja | A3 (ohne Bestand ohne Wirkung im Betrieb) |
| HP11 | Ausgaben: Warnung über eine nicht hybride Plattform, eine Zeile auf stderr von `gomailctl` (Grundsatz: A4, A5; Ausgestaltung O8, Ort [V]); Ausgabe von `inspect` (offen, PQ-Q14); SMTP-Antwort bei unbekannter Suite (entfällt, 2.11) | teils | A4, A5, O8; PQ-Q14 |
| HP12 | neue Option in der Phase-0-API (`SealOptions.Suite` u. a., additiv) | ja | A2 |
| HP13 | Stufe 2: hybrider Root mit Bestätigung (entfällt mit A3); neue Signaturformate (Grundsatz: A1; Ausgestaltung O4); neue Grenzen (Grundsatz: A6; Wert für `user.rec` E10 (a), übrige Werte [V]) | teils | A1, A3, A6, E10; O4 |
| HP14 | Konstruktion der hybriden Signatur: Präfix `gomail/v1/hsig/`, Kontext, Kodierung, deterministisch | Grundsatz | A1; O4; Einzelheiten [V] in P0 |
| HP15 | Regel 8 (Herabstufung bei Signaturen) | Grundsatz | O4 |
| HP16 | Regel 7 ohne Ausnahme; Ausnahme (C) entfällt | ja | E9 (D) |
| HP17 | hybride Benutzer: Feld 5 unveränderlich und im Log gebunden, alle Generationen hybrid, Feld 3 bleibt Pflicht; nicht hybride Benutzer nur durch Neuregistrierung auf einer hybriden Plattform hybrid | Grundsatz | A3, O3, O8; E13 |
| HP18 | `recovery-pub` ohne Feld 4 wird abgelehnt (Abweichung von A2) | Grundsatz | A3, O5; zur Prüfung in 5.3 |
| HP19 | hybride Zeremonie: neue Labels, Schlüsseldateien mit zwei Seeds, hybride Zertifikate und Pins | Grundsatz | A1, O6; Labels E12 |
| HP20 | Zeugen und Köpfe: hybride Signaturzeilen, Algorithmusbyte 0xff mit Kennung, Schlüsseldatei des Zeugen, Verträglichkeit | ja für Format und Verträglichkeit; Grundsatz für Algorithmusbyte und Kodierung | E11 (a); Byte und Kennung [V] in P0 (PQ-Q12) |
| HP21 | Grenzen je Form: `MaxTrailerSize` 4 KiB, Köpfe 96 KiB (eigene Grenze, `MaxHeadNote` bleibt 16 KiB), Lesegrenze des Pins 640 KiB (64 KiB für nicht hybride Pins nach dem Dekodieren), `maxVerifierKey` 4 KiB | Grundsatz | A6; Werte [V] |
| HP22 | Mindestversion Go 1.27 in PLAN 1 und 3.5 | ja | A1 (Umsetzung Auftrag 53, Text P0) |
| HP23 | kein Build gegen das FIPS-Modul v1.0.0 | offen | PQ-Q18 |
| HP24 | Prüfung der Regeln 8 und 9 durch den Server, im gemeinsamen Log-Zustand (auch Prüfindex und Ingest); Regeln 5 und 6 folgen daraus für eingetragene Mitglieder und prüft der Client beim Anlegen, ohne neue Vorbedingung im Log (Prüfung 50c-1, N3) | Grundsatz | E9 (D); Ausgestaltung O8, O9 (PQ-Q20 erledigt); „Regel 9 genügt“ [V] |
| HP25 | Format der Zeugenschlüsselzeile `<name>+<hash>+<base64(0xff ‖ Kennung ‖ Ed25519 ‖ ML-DSA-65)>`; Formatänderung der Werte von `--witness` (`gomail-ceremony`) und `--log-key` (`gomail-witness serve`); `maxVerifierKey` 256 → 4 KiB (Prüfung 50b-2, L4); kanonische Prüfung, Hash der privaten Zeile über den öffentlichen Schlüssel (Prüfung 50c-1, H3) | Grundsatz | E11 (a); Ausgestaltung [V] in P0 |
| HP26 | Regel 9, die Regeln am Pin: Pin ganz hybrid oder gar nicht; hybrider Pin nur hybride Benutzer und Suite 2, nicht hybrider Pin nur nicht hybride Benutzer und Suite 1 (O8); eine Identität zertifiziert nur ihre eigene Form, die Form einer Plattform ändert sich nie [V]; `keygen` folgt dem Pin [V]; `anchorHash` mit ML-DSA-Schlüsseln [V] | Grundsatz | E9 (D); Ausgestaltung O8; „Form fest“ und „`keygen` folgt dem Pin“ [V] zur Prüfung in 5.3; `anchorHash` [V] ist technisch und wird in P0 festgelegt (Prüfung 50d-2, H7) |
| HP27 | PQ-Q22: Ein Client nach Version 1.5 nimmt einen nicht hybriden Pin als Plattform der Suite 1 an, mit Warnung; unter ihm ist jeder hybride Eintrag ungültig | Grundsatz | E9 (D); Auslegung O8, zur Prüfung in 5.3 |
| HP28 | Plattformdateien `platform/{identity,admin,ingest}-<gen>.pub` bei hybriden Schlüsseln 1.984 Byte (Ed25519 ‖ ML-DSA-65), verglichen mit beiden Schlüsseln (Prüfung 50b-2, L5 (c)) | Grundsatz | A1, O6; Format [V] |
| HP29 | Form der Zeremonie und Zeugenschlüssel: Auf einer bestehenden Plattform folgen alle Zeremoniebefehle dem Pin; `gomail-ceremony init` (auch `--dev`) und `gomail-witness keygen` erzeugen ab P8 nur hybride Schlüssel, ohne neue Option. Folge: Plattformen von vor Version 1.5 bekommen keine neuen Zeugenschlüssel. | Grundsatz | A3, A5 (kein Bestand); Ausgestaltung O12, zur Prüfung in 5.3 |
| HP30 | Eine Form je Log: `platform/witnesses.rec` ganz hybrid oder gar nicht und in der Form des Pins, sonst startet der Server nicht (bisher Warnung); `--log-key` eines Zeugen nur in der Form seines eigenen Schlüssels; eine hybride Plattform nur mit neuem Datenverzeichnis und eigenem Log | Grundsatz | E11 (a); Ausgestaltung O12; Bindung an den Zeugenschlüssel [V] |
