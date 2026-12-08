# Post-Quanten-Umstellung: Bestandsaufnahme und Entwurf

Fassung 2, Stand 08.12.2026. Auftrag 50 (`docs/tasks/50-pq-analyse.md`) mit Nacharbeit 50b (`docs/tasks/50b-pq-entwurf-nacharbeit.md`). Fassung 1 ist 4999fea. Anlass ist die Anweisung des Auftraggebers vom 08.12.2026: „unbedingt auch auf quanten secure crypto umstellen“. Dieses Dokument ändert weder Code noch Spezifikation. Es ist die Grundlage, auf der die Umsetzung in Pakete geschnitten wird.

Zeilenangaben `pfad:zeile` beziehen sich auf den Basiscommit 6649c89. Der Code ist in 4999fea unverändert. GOROOT-Angaben gelten für go1.27.5; `crypto/hpke` ist in go1.26.10 und go1.27.5 byte-gleich (`diff -r` leer). Größen in Byte sind aus den Kodierregeln von 3.6 berechnet. Ein Wegwerfprogramm mit einer Kopie des Pakets `rec` hat sie unter go1.27.5 nachgeprüft, ebenso die API-Aussagen zu `crypto/hpke` und `crypto/mldsa`. Das Programm liegt nicht im Repository.

**Kennzeichnung.**
- **[A]**: Entscheidung des Auftraggebers vom 08.12.2026 (ORCHESTRATION Abschnitt 18).
- **[O]**: Entscheidung des Orchestrators aus der Nacharbeit 50b, zur Prüfung durch den Auftraggeber.
- **[V]**: Vorschlag dieses Entwurfs. P0 legt ihn fest. Wo er eine Abwägung enthält, die dem Auftraggeber zusteht, steht er zusätzlich in 5.3.

**Abkürzungen.**
- S1, S2 = Suite 1, Suite 2 nach PLAN 3.5.
- CRQC = ein Quantenrechner, der X25519 und Ed25519 bricht.
- HNDL = „harvest now, decrypt later“: heute kopieren, später entschlüsseln.
- Hybrides KEM = MLKEM768-X25519 (X-Wing) nach `crypto/hpke`.
- Hybride Signatur = Ed25519 und ML-DSA-65 nach 2.4.
- Hybrider Benutzer = Benutzer, dessen `user.rec` einen ML-DSA-Root trägt (2.2).
- „Phase 0“ = die Pakete `rec`, `keys`, `shamir`, `envelope` (`docs/tasks/00-vorgaben.md`).
- Offene Fragen heißen PQ-Q1 bis PQ-Q24 (Abschnitt 7), Entscheidungen E9 bis E13 (Abschnitt 5; E1 bis E8 aus Fassung 1 sind durch A1 bis A6 ersetzt), Haltepunkte HP1 bis HP24 (Abschnitt 8).

---

## 0. Kurzfassung

1. **HNDL-gefährdet ist alles, was im Datenverzeichnis liegt.** Jeder Empfängereintrag einer `.gml`-Datei ist heute eine DHKEM(X25519)-Kapselung. `content_pub` und `meta_pub` stehen offen in `epoch.rec`, in `content.pub`/`meta.pub` und im Transparenzlog. Ein CRQC berechnet daraus den privaten Epochenschlüssel und liest jede Datei der Epoche, ohne eine Verpackung anzufassen. Signaturen sind nur zur Zeit des Angriffs gefährdet. Eine gefälschte Generation kann aber Vertraulichkeit kosten (1.6).
2. **Es gibt keinen Bestand [A].** Das System ist nicht produktiv. Deshalb gibt es weder Aufrüstbefehl noch Migration. Neue Benutzer, Generationen, Wiederherstellungsempfänger und Plattformschlüssel sind von Anfang an hybrid. Suite 1 bleibt lesbar, Phase-0-Vektoren bleiben byte-gleich [A].
3. **Eine neue Suite für beides [O]:** Suite 2 = HPKE mit `MLKEM768X25519` (KEM-ID 0x647a), HKDF-SHA256, AES-256-GCM und **hybride Signatur Ed25519 + ML-DSA-65** aus `crypto/mldsa` (Go 1.27.5). Es gibt keine Suite 3. Das Format der Suite 2 ist von Anfang an vollständig.
4. **Hybride Signatur [O]:**
   - Beide Teile signieren `"gomail/v1/hsig/" || Kurzname || 0x00 || Bytes`. ML-DSA bekommt den festen Kontext `gomail/v1/hsig`.
   - Kodierung: `Ed25519 || ML-DSA-65`, 3.373 Byte.
   - Deterministisch [V].
   - Der Ed25519-Teil gilt nie als Signatur alter Form, weil sich das Präfix unterscheidet.
   - Hat ein Unterzeichner einen hybriden Schlüssel, gilt von ihm nur eine hybride Signatur. Für Objekte einer Epoche der Suite 1 schlägt der Entwurf eine Ausnahme vor (2.5, E9).
5. **Eine Generation trägt beide hybriden Schlüssel [O]:**
   - den hybriden Entpackschlüssel (Feld 7 von `user-gen`, 1.216 Byte);
   - den ML-DSA-Identitätsschlüssel (Feld 8, 1.952 Byte).
   - Beide sind deterministisch aus dem Seed abgeleitet, mit eigenen Labels und über `NewPrivateKey` (2.2).
6. **Die Wahl der Suite ist prüfbar [O]:** Die Suite einer Epoche folgt aus ihrer signierten Mitgliederliste.
   - Suite 2 genau dann, wenn alle Benutzer unter den Mitgliedern hybrid sind (Regeln 5 und 6).
   - Ob ein Benutzer hybrid ist, steht unveränderlich in seinem `user.rec` im Log.
   - Wiederherstellungsempfänger sind ab Version 1.5 immer hybrid.
   - Jeder Client prüft das aus Kette und Log.
7. **Berichtigung zu Fassung 1:** `Bytes()` des hybriden privaten Schlüssels gibt den **internen** Seed ohne Kopie zurück (GOROOT `crypto/hpke/pq.go:318-323`, selbst nachgeprüft). Jeder Aufrufer kopiert mit `bytes.Clone`, bevor er überschreibt (2.3).
8. **API von `keys` und `envelope` nur additiv (2.15).** Neue Typen, Felder und Funktionen kommen neben die bestehenden. `SealOptions.Suite` mit dem Nullwert lässt Suite 1 unverändert.
9. **Grenzen je Suite [A], Werte [V] (2.14):**
   - Trailer 4 KiB;
   - Baumkopf 96 KiB;
   - Pin 640 KiB;
   - höchstens 64 Generationen je hybridem Benutzer bei unverändert 512 KiB für `user.rec`;
   - `epoch.rec` bleibt mit höchstens 52.252 Byte unter 64 KiB.
10. **Schnitt (Abschnitt 4):** P0 Spezifikation, P1 bis P3 Grundlagen (`keys`, `envelope`, `store`), P4 und P5 Stufe 1 (Postfachdaten in Server und Client), P6 bis P8 Stufe 2 (Log, Zeugen, Zeremonie, Vertrauenskette im Client, Aktivierung), P9 Betrieb und Messung. Alle außer P9 bekommen zwei Prüfer. Die Werkzeugkette ist Auftrag 53.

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
| O1 | Keine Migration, E5 entfällt, Einführung und Wechsel vereinfacht; S1 für neue Daten nicht mehr erzeugt, sobald alle Empfänger hybrid sind | [O] | 2.8, 2.16 |
| O2 | Eine Suite 2 mit KEM und Signatur, keine Suite 3; Umsetzung in Stufen, Format vollständig | [O] | 2, 4 |
| O3 | Eine Generation trägt beide hybriden Schlüssel, beide aus dem Seed mit eigenen Labels, `NewPrivateKey` | [O] | 2.2 |
| O4 | Hybride Signatur mit eigenem Präfix, festem Kontext, fester Kodierung, nicht trennbar, Regel gegen Herabstufung; deterministisch oder randomisiert begründet | [O] | 2.4, 2.5 |
| O5 | Regel 6 prüfbar; Wiederherstellungsempfänger so, dass Regel 5 prüfbar ist; einfachster prüfbarer Weg | [O] | 2.8 |
| O6 | Hybride Vertrauensanker aus der Zeremonie; konkrete Grenzen je Suite | [O] | 2.10, 2.14 |
| O7 | Go 1.27.5 (Auftrag 53), `x/crypto` v0.58.0, fester S2-Vektor Pflicht | [O] | 0.1, 4 |

### 0.3 Änderungen gegenüber Fassung 1

- Stufe 2 ist jetzt Teil der Suite 2 und vollständig entworfen (2.4, 2.5, 2.10). Die alten Abschnitte 3.1 bis 3.4 sind in Abschnitt 3 nur noch als Begründung zusammengefasst.
- Der Weg über `device lost`, der Aufrüstbefehl, die Seed-Eingabe zum Aufrüsten und der hybride Root mit Bestätigung durch den Ed25519-Root entfallen (A3). Ebenso E5 und die Frage, ob zweimal aufgerüstet wird.
- „Überschreiben“ ist berichtigt (2.3).
- Die API ist additiv (2.15).
- Regeln 5 und 6 sind prüfbar. Wiederherstellungsempfänger sind immer hybrid (2.8).
- Neu im Bestand: `content.pub`/`meta.pub` und die Ed25519-Stellen für Stufe 2 (1.1, 1.2).
- Paketschnitt, Entscheidungen, Spezifikationstext und offene Fragen sind neu. Die Liste der Haltepunkte ist neu (Abschnitt 8).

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
| `gomail/v1/translog-anchor`, `…-revoked` | `translog/state.go:125,133` | Fingerabdruck des Prüfindex | bleibt |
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
| `MaxHeadNote` | 16 KiB | `translog/head.go:52` | hybrid 96 KiB [V] |
| `MaxPinFile` | 64 KiB | `translog/verifier.go:312`, `store/records.go:552` | hybrid 640 KiB [V] |
| `MaxKeyFile` (Zeuge) | 512 | `witness/witness.go:233` | bleibt (zwei Seeds) |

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
- Der Bestand überschreibt die Ausgabe von `Bytes()` grundsätzlich: `store/records.go:70-73` (`EpochKeys.Encode`: `Bytes()`, danach `defer keys.Wipe`), ebenso der Schlüsselspeicher (`keystore.go:192`).
- Mit hybriden Schlüsseln wäre das erste `Encode` richtig. Jede weitere Verpackung derselben Epoche, etwa für ein weiteres Mitglied, enthielte Null-Seeds. `Matches` fängt das beim Empfänger ab (fail closed), aber das Mitglied verliert den Zugang.

**Vorgabe für alle Pakete [O]:**
1. Das Ergebnis von `Bytes()` eines `hpke.PrivateKey` wird nie selbst überschrieben. Wer die Bytes kodiert und danach löschen will, kopiert sie zuerst mit `bytes.Clone` und überschreibt nur die Kopie.
2. Dasselbe gilt vorsorglich für jedes `Bytes()`, dessen Kopiereigenschaft die Dokumentation nicht zusagt. `ecdh.PrivateKey.Bytes()` und `mldsa.PrivateKey.Bytes()` liefern Kopien (`mldsa_fips140v1.26.go:90`, nachgeprüft).
3. Pflichttest in jedem Paket, das private Schlüssel kodiert (P1, P3, P5): Dasselbe Objekt wird zweimal kodiert, beide Ergebnisse sind byte-gleich, und der Schlüssel passt danach noch zu seinem öffentlichen Teil.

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

**Deterministisch [V], mit Begründung:**
1. **Vektoren:** Ed25519 ist deterministisch, die Vektoren in `cert_vectors.json` und die signierten `.gml`-Vektoren sind byte-genau. Mit `SignDeterministic` gilt das auch für die hybriden Vektoren. Mit `Sign` ließe sich nur noch prüfen, nicht mehr vergleichen.
2. **Gleiches Verhalten wie heute:** Der Bestand setzt unterbrochene Schreibvorgänge mit dem Vergleich „gleiche Bytes gelten als geschrieben“ fort (`store/store.go:176-188` `createOrSame`, `store.go:513-530` `EnsureEpoch`, `translog/doc.go:452-458`). Mit Ed25519 ergibt ein erneutes Signieren dieselben Bytes. Mit randomisiertem ML-DSA bräche jeder Pfad, der beim Wiederaufsetzen neu signiert statt gespeicherte Bytes zu verwenden. Ob es solche Pfade gibt, ist nicht geprüft. Mit deterministischen Signaturen spielt es keine Rolle (PQ-Q19).
3. **Kein Zufall nötig:** Die Signatur hängt an keiner Zufallsquelle.
4. **Was dagegen spricht:** Hedged Signing (`Sign`) schützt besser gegen Fehlerinjektion und manche Seitenkanäle. Beides liegt außerhalb des Bedrohungsmodells: kompromittiertes Gerät und Seitenkanäle sind „nein“ in PLAN 8. FIPS 204 lässt die deterministische Variante zu.

**API in `keys` (additiv, [V]):**
- `HybridPrivateKey` (Ed25519 und `*mldsa.PrivateKey`), `HybridPublicKey`;
- `SignHybrid(priv, domain, body)`, `VerifyHybrid(pub, domain, body, sig)`;
- dieselbe Liste der Kurznamen wie `Sign`/`Verify`;
- `Sign` und `Verify` bleiben unverändert.

**Baumköpfe und Gegensignaturen.**
- Sie folgen dem Format von `x/mod/sumdb/note` und fallen nicht unter 3.7.
- Vorschlag: eine hybride Signaturzeile nach derselben Konstruktion, mit dem reservierten Namen `note` als `d` und dem Text der Note als `B`.
- Eigenes Algorithmusbyte im Schlüssel der Note; den Wert legt P0 fest.
- Eigene `note.Signer`/`note.Verifier` in `translog`.
- Der Schlüssel-Hash der Note enthält das Algorithmusbyte. Ein hybrider Schlüssel hat deshalb nie denselben Hash wie der Ed25519-Teil allein.
- Das bricht die Verträglichkeit mit Zeugen aus dem Go-Ökosystem (E11, PQ-Q12).

### 2.5 Welche Signatur gilt: Regel gegen Herabstufung [O], Ausnahme [V]

**Grundregel [O].** Hat ein Unterzeichner einen hybriden Schlüssel, gilt von ihm nur eine hybride Signatur. Ein Unterzeichner hat einen hybriden Schlüssel, wenn:

| Unterzeichner | hybrid, wenn |
|---|---|
| Benutzer-Root | `user.rec` trägt Feld 5 (`root_mldsa_pub`) |
| Identität einer Benutzergeneration | der Benutzer hybrid ist (dann trägt jede Generation Feld 8) |
| Plattformidentität einer Generation | ihr Eintrag im Pin trägt den ML-DSA-Schlüssel |
| Admin, Ingest | ihr Zertifikat trägt den ML-DSA-Schlüssel |
| Zeuge | sein Eintrag im Pin trägt den ML-DSA-Schlüssel |

Dazu gelten:
- Eine hybride Plattformidentität zertifiziert nur hybride Admin- und Ingest-Schlüssel und nur eine hybride Nachfolgerin.
- Ein hybrider Benutzer hat nur hybride Generationen (2.7).

Damit hängt die erwartete Form nie an der Signatur selbst, sondern immer an einem Schlüssel, der schon geprüft ist.

**Konflikt.** Die Grundregel kollidiert bei Objekten einer Epoche der Suite 1 mit A6 („Grenzen und Vektoren der Suite 1 bleiben“) und mit der Spalte „Signatur“ der Suite 1 in 3.5. Ein Beispiel:
- Ein Postfach hat ein hybrides Mitglied H und ein nicht hybrides Mitglied L. Es bleibt nach A4 in Suite 1.
- H signiert dort `epoch.rec`, Verpackungen, `folders.gml`, geänderte Metadaten, `wrap-accept`.
- Der Ingest-Schlüssel, der hybrid ist, signiert dort Metadaten und Begriffslisten.
- Eine hybride Signatur passt nicht in einen S1-Trailer (1.024 Byte).

**Vorschlag (C) [V]: Objekte einer Epoche tragen die Signaturform der Suite ihrer Epoche.**
- Bei Suite 1: Ed25519 über die Nachricht alter Form, auch von einem hybriden Unterzeichner.
- Bei Suite 2: hybrid. Regel 5 sorgt dafür, dass alle Unterzeichner einer S2-Epoche hybrid sind. Für den Ingest-Schlüssel prüft der Client das am Zertifikat.
- Für alle übrigen Objekte gilt die Grundregel ohne Ausnahme: `user.rec`, `user-gen`, `platform-cert`, `platform-succ`, `address`, `checkpoint`, Baumköpfe und Gegensignaturen.

Begründung und Restrisiko von (C):
- Eine S1-Epoche ist für einen CRQC ohnehin lesbar (1.6). Eine gefälschte Signatur in ihr bringt keine zusätzliche Vertraulichkeit.
- Nach der ersten S2-Epoche verhindert Regel 3 jede weitere S1-Epoche, auch eine gefälschte. Die Kettenprüfung schließt verworfene Epochen ein (`store/chain.go:32-37,103,118`).
- Ohne Bestand (A3) entstehen S1-Epochen nur noch mit Benutzern, die vor Version 1.5 registriert wurden, also mit Test- und Entwicklungsdaten.

Die Wege dazu stehen in E9.

### 2.6 Dateiformat `.gml`

- **Präambel:** Suite-Byte 0x02. Die Formatversion bleibt 0x01, weil sich der Aufbau nicht ändert.
- **Empfängerteil:** gleicher Aufbau, gleiche Feldnummern, gleicher Typ-String `gomail/v1/rec/recipient`.
  - Feste Längen je Suite: `enc` 32 oder 1.120, `wrapped_key` 48.
  - Je Suite ein Schema. Die Suite steht in der Präambel vor dem Empfängerteil, also wählt der Parser das Schema vor dem Dekodieren.
  - Die S1-Kodierung bleibt byte-gleich, weil 3.6 jede Länge mitschreibt.
- **Grenzen (S12):** `MaxRecipients` 4 und `MaxRecipientsSize` 16 KiB bleiben. Vier S2-Einträge belegen 5.002 Byte. S12 ist damit erledigt, sobald die Feldgrößen je Suite in 3.1 stehen.
- **Trailer:** gleiches Schema `gomail/v1/rec/trailer`, Feld 4 `sig` je Suite 64 oder 3.373 Byte (2.5). `MaxTrailerSize` je Suite 1.024 oder 4.096 (2.14). Die signierte Struktur aus 3.4 ändert sich nicht, nur die Signatur nach 2.4.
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
| `user-gen` (`keys/cert.go:114-121`) | neue optionale Felder 7 `unwrap_hybrid_pub` (1.216) und 8 `identity_mldsa_pub` (1.952), mitsigniert. Feld 6 `sig` 64 oder 3.373. Für einen hybriden Benutzer sind 7 und 8 Pflicht und die Signatur hybrid; für andere Benutzer sind 7 und 8 verboten. Feld 3 (X25519) bleibt Pflicht, weil S1-Epochen weiter für X25519 verpackt werden (Regel 2, PQ-Q8). | ja | 6.675 / 6.684 |
| `user.rec` (`store/user.go:21-26`) | neues optionales Feld 5 `root_mldsa_pub` (1.952). Feld 4 `sig` 64 oder 3.373. Feld 5 entsteht bei der Registrierung und ändert sich nie: `ReplaceUser` verlangt wie heute bei `root_pub` Gleichheit. Höchstens 64 Generationen bei hybriden Benutzern (2.14). | ja | 5.412 + 6.688·n |
| `epoch.rec` (`store/epoch.go:95-109`) | Felder 6, 7 mit variabler Länge im Schema (`MaxLen` 1.216); `Epoch.check` verlangt die genaue Länge je Feld 5: 32 bei S1, 1.216 bei S2. Feld 13 `sig` 64 oder 3.373 nach Feld 5 (2.5). | ja | 6.105 (2 Mitglieder), höchstens 52.252 |
| `content.pub`, `meta.pub` (`store/store.go:489-546`) | Kopien von Feld 6 und 7, Länge je Suite | ja | je 1.216 |
| `epoch-keys` (`store/records.go:48-54`) | Schema unverändert (drei Seeds/Schlüssel zu je 32). `DecodeEpochKeys` bekommt die Suite. `Matches` vergleicht die abgeleiteten öffentlichen Schlüssel mit `epoch.rec` und bindet die Deutung. `Encode` nach 2.3. | ja | 166 |
| `recovery-pub` (`store/recovery.go:37-41`) | neues Feld 4 `unwrap_hybrid_pub` (1.216), **Pflicht** [O, aus O5]. Ein Datensatz ohne Feld 4 wird abgelehnt (2.9). | nein, nach A3 ohne Bestand | 1.343 |
| `wrap-accept` (`store/accept.go:20-27`) | Feld 6 `sig` nach Suite der Epoche (2.5) | ja | +3.309 |
| `checkpoint`, `address` | Signaturfeld nach Unterzeichner (2.5) | ja | `checkpoint` 3.650 |
| `keystore-content` (`keys/keystore.go:91-95`) | `KeystoreVersion` 2 mit Feldern 4 `unwrap_hybrid` (32) und 5 `identity_mldsa` (32), beide Pflicht. Version 1 wird weiter gelesen (Vektor). Eine eigene Version gibt alten Clients eine klare Meldung. | ja (v1) | 188 |
| `platform-cert` (`keys/cert.go:291-298`) | neues Feld 7 `pub_mldsa` (1.952); Feld 6 `sig` nach Unterzeichner (Identität) | ja | 5.437 |
| `platform-succ` (`keys/cert.go:424-429`) | neues Feld 5 `pub_mldsa` (1.952); Feld 4 `sig` nach Unterzeichner (vorige Identität) | ja | 5.422 |
| `platform-key` (`store/records.go:514-539`) | neues Feld 4 `seed_mldsa` (32), Pflicht für hybride Plattformen; nicht im Datenverzeichnis | ja | +37 |
| `platform-identity`, `witness` (`store/records.go:575-585`) | neues Feld 3 `pub_mldsa` (1.952) | ja | je +1.957 |
| `platform-pin` (`store/records.go:617-626`) | neues Feld 9 `pub_mldsa` der aktuellen Identität. Liste der Identitäten und Zeugen mit ihren ML-DSA-Schlüsseln. Lesegrenze je Form (2.14). | ja | höchstens 596.525 |
| `platform-revoked` | unverändert | ja | – |

Neue Signaturdomänen gibt es nicht: Die Kurznamen bleiben, neu ist nur das Präfix der hybriden Form (2.4). Ein neuer signierter Typ ist nicht nötig. Der „hybride Root mit Bestätigung“ aus Fassung 1 entfällt mit A3.

Pflichtfelder als feste Regel beim Dekodieren, nicht als Schalter:
- Ein hybrider Benutzer hat in jeder Generation Felder 7 und 8.
- Ein nicht hybrider Benutzer hat sie in keiner.
- Ein Zertifikat einer hybriden Identität hat `pub_mldsa`.
- Eine Generation, die von der Form ihres `user.rec` abweicht, macht den ganzen `user.rec` ungültig.

### 2.8 Regeln der Suite und ihre Prüfbarkeit

| Regel | heute | Suite 2 |
|---|---|---|
| 1 Nur bekannte Suiten | genau Suite 1 | Suiten 1 und 2; jede andere Nummer wird abgelehnt |
| 2 Datei-Suite = Epochen-Suite | `Open` (`open.go:140`), `client/read.go:254,660`, `devicelost.go:1362` | bleibt. Eine Verpackung für eine S2-Epoche ist eine S2-Datei und geht an den hybriden Entpackschlüssel. Eine Verpackung für eine S1-Epoche geht an X25519, auch für einen hybriden Benutzer. |
| 3 Suite steigt nie | `CheckSuiteTransition` (`envelope.go:134`), `store/chain.go:118` | bleibt. Ausdrücklich auch über verworfene Epochen: `prev` ist der Kopf der Kette einschließlich verworfener Epochen (`chain.go:32-37,103`). |
| 4 Kein Rückfall | strukturell | bleibt |
| 5 neu [O] | – | Eine S2-Epoche nennt in den Arten 1 (Mitglied) und 3 (Vertretung) nur hybride Benutzer. Wiederherstellungsempfänger (Art 2) sind immer hybrid (2.9). |
| 6 neu [O] | – | Eine Epoche, deren Einträge der Arten 1 und 3 alle hybride Benutzer nennen, hat Suite 2 (A4: höchste Suite aller Empfänger). |
| 7 neu [V] | – | Signaturen über Objekte einer Epoche haben die Form der Suite der Epoche (2.5 (C)). |
| 8 neu [O] | – | Jede andere Signatur hat die Form des Schlüssels des Unterzeichners (2.5, Grundregel). |

**Prüfbarkeit (Prüfung 50-1, M2; Prüfung 50-2, M4 und L2).**
- Regeln 5 und 6 zusammen heißen: **Die Suite einer Epoche ist genau dann 2, wenn alle Benutzer unter ihren Mitgliedern hybrid sind.**
- Die Mitgliederliste steht signiert in `epoch.rec`.
- Ob ein Benutzer hybrid ist, steht in Feld 5 seines `user.rec`. Das Feld ändert sich nie und steht im Log.
- Jedes Mitglied kann beide Regeln deshalb allein aus Kette und Log prüfen, ohne Zeitbezug und ohne Stichtag.
- Der Client prüft beim Anlegen und bei jeder Prüfung der Kette. Eine Epoche, die Regel 5 oder 6 verletzt, wird wie jede andere ungültige Epoche behandelt: Warnung, die Datei wird nicht verarbeitet (PLAN 2.4, „Schutz gegen Zurückspielen“).
- Ein veralteter, fehlerhafter oder böswilliger Client kann so keine S1-Epochen mit nur hybriden Mitgliedern anlegen, ohne dass es auffällt.
- Ob auch der Server Regeln 5 und 6 beim Eintragen ins Log prüft, ist offen (PQ-Q20).

**Einfachster prüfbarer Weg für den Wiederherstellungsempfänger [O, aus O5].**
- Ohne Bestand und ohne gebaute `recovery`-Befehle (Q1, AUDIT 1.3) gibt es keinen nicht hybriden Wiederherstellungsempfänger, der zu erhalten wäre.
- Deshalb ist Feld 4 in `recovery-pub` Pflicht. Jeder gültige Wiederherstellungsempfänger ist hybrid.
- Regel 5 ist für ihn damit strukturell erfüllt, und Regel 6 hängt nicht von ihm ab. Andere Mitglieder brauchen dafür keine neuen Daten.
- Ein Format für die Bindung (Hash von `recovery-pub` im Mitgliedseintrag) ist für Regel 5 nicht nötig. Es bleibt eine Option gegen den Austausch der unsignierten Datei für nicht bestätigende Mitglieder (PQ-Q6).

**Folgen.**
- Nach der ersten S2-Epoche nimmt ein Postfach keinen nicht hybriden Benutzer mehr auf, wegen Regeln 3 und 5. `mailbox share` lehnt dann mit eigener Meldung ab (E13).
- Ein Postfach mit einem nicht hybriden Mitglied bleibt S1. Der Client warnt, entfernt aber niemanden (A4).
- Entfernt ein Mitglied das letzte nicht hybride, ist die Epoche `member-removed` nach Regel 6 die erste S2-Epoche. Sie verwirft den S1-Vorrat, und der neue Vorrat entsteht in Suite 2. Ein eigener Grund ist nicht nötig.
- Nach A3 gibt es kein Aufrüsten: Ein nicht hybrider Benutzer wird nur hybrid, indem er sich neu registriert (neue Benutzer-ID).

**Herabstufung durch Zurückhalten.** Ein Server kann einem Client `user.rec` nicht unbemerkt vorenthalten. Die Mitgliederliste nennt den Benutzer, und ohne seinen `user.rec` kann der Client weder verpacken noch prüfen. Fail closed.

### 2.9 Benutzer, Schlüsselspeicher, Wiederherstellung

- **Registrierung (`keygen`):** Ab Version 1.5 legt `keygen` nur hybride Benutzer an [A3/O1]:
  - ML-DSA-Root (Feld 5);
  - Generation 1 mit allen vier Schlüsseln;
  - hybride Signaturen über `user-gen` und `user.rec`.
  Ein neuer Befehl oder eine neue Option kommt nicht hinzu.
- **Neue Generation (`device lost`):** Es entsteht dieselbe Generation wie heute, mit den hybriden Feldern. Abläufe und Regeln 2.2 Punkt 1 bis 5 bleiben.
- **Schlüsselspeicher:**
  - Version 2 hält Ed25519-Identität, X25519-Entpackschlüssel, hybriden Entpackschlüssel und ML-DSA-Identität der aktuellen Generation.
  - `Open` prüft alle vier gegen `user.rec`, wie heute in `client/client.go:781`.
  - Version 1 bleibt lesbar, gilt aber nur für nicht hybride Benutzer.
- **Wiederherstellung aus dem Seed** (`client/restore.go:118-125`, `devicelost.go:441-448`): Für jede Generation werden alle vier Schlüssel abgeleitet und gegen `user.rec` geprüft. Shamir bleibt unverändert.
- **Wiederherstellungsempfänger:**
  - `RecoveryKeygen` leitet zusätzlich den hybriden Entpackschlüssel ab und schreibt Feld 4.
  - `recovery-pub` wird wie heute nie ersetzt (`recovery.go:117-137`, `ErrExists`). Ein neuer Seed ist ein neuer Empfänger mit neuer Kennung (`RecoveryGen`, `recovery.go:29`).
  - Ein Aufrüsten desselben Empfängers gibt es nach A3 nicht. Der Widerspruch zwischen Ersetzen und `WriteRecoveryPub` aus Fassung 1 entfällt damit (Prüfung 50-2, M3).
  - Die Identität des Wiederherstellungsempfängers (Feld 3) signiert im Code nichts. Ob sie einen ML-DSA-Teil braucht, hängt an Q1 (PQ-Q6).
  - Bestätigt wird weiter über den Fingerabdruck (K3 Punkt 3, `confirmedRecovery`).

### 2.10 Plattform, Zeremonie, Pins, Zeugen, Köpfe [O]

- **Zeremonie:** `init` leitet aus dem Plattform-Root zusätzlich die ML-DSA-Schlüssel von Identität, Admin und Ingest ab (2.2) und schreibt:
  - Schlüsseldateien mit beiden Seeds;
  - hybride Zertifikate;
  - einen Pin mit hybrider Identität.
  `ingest-rotate`, `admin-rotate`, `succeed` und `revoke` arbeiten entsprechend hybrid. Neue Befehle oder Optionen gibt es nicht.
- **Pin:** Identitätsliste (Feld 8), aktuelle Identität (Felder 2 und 9) und Zeugen (Feld 5) tragen ML-DSA-Schlüssel. Feld 7 (Widerrufe) bleibt unverändert. Ein Pin, dessen aktuelle Identität hybrid ist, verlangt hybride Identitäten in der Liste und, nach E11 (a), hybride Zeugen.
- **Zeugen:**
  - Die Schlüsseldatei bekommt ein neues Algorithmusbyte mit Ed25519-Seed und ML-DSA-Seed (65 Byte; `MaxKeyFile` 512 reicht).
  - Gegensignaturen sind hybride Signaturzeilen nach 2.4.
  - Ein Zeuge mit hybridem Pin-Eintrag zählt nur mit hybrider Gegensignatur.
- **Baumköpfe:** Der Ingest-Schlüssel signiert hybrid (2.4, „Baumköpfe“). Eine Zeile ist etwa 4,5 KB lang: Base64 von 4 + 3.373 Byte = 4.504 Zeichen plus Name. Kopftext höchstens 223 Byte (`MaxHeadText`), dazu die Log-Signatur und 16 Gegensignaturen mit Namen von 64 Byte: höchstens 77.928 Byte.
- **Prüfindex des Clients:**
  - Er speichert Schlüssel mit fester Länge 32 (`translog/state.go:263-295`) und das Urteil über jeden Eintrag nur einmal (`translog/doc.go:723-733`).
  - Neue Längen und eine erhöhte `stateVersion` (`state.go:102`) lösen einen Neuaufbau ab Eintrag 0 aus (`state.go:226-246`, Prüfung 50-2, N6).
  - Ohne Bestand betrifft das nur Test- und Entwicklungsinstallationen.
- **Verträglichkeit:** Zeugen aus dem Go-Ökosystem, die nur Ed25519 kennen, können für einen hybriden Pin nicht mehr gegensignieren (E11, PQ-Q12). Im PoC ist der Zeuge ein eigener Prozess (`gomail-witness`).
- **Nicht hybride Pins** aus Test- und Entwicklungsdaten bleiben lesbar. Ob ein Client nach Version 1.5 einen nicht hybriden Pin noch annehmen soll, ist offen (PQ-Q22).

### 2.11 Server (Ingest)

- `ingest` verschlüsselt Mail, Metadaten und Begriffslisten für die Schlüssel der Epoche (`delivery.go:413,710,772`). Die Suite übernimmt er aus `e.Suite` der signierten `epoch.rec`, nie aus eigener Wahl (Regel 2).
- `job.metaPub` und `batch.metaPub` (`queue.go:25,41`) werden zu Schlüsseln je Suite.
- Metadaten und Begriffslisten signiert er nach 2.5: in S2-Epochen hybrid, in S1-Epochen Ed25519.
- Die Selbstprüfung (`selfcheck.go:34-65`) prüft beide Formen. Den ML-DSA-Seed liest der Server aus Feld 4 der Ingest-Schlüsseldatei.
- Ein Server ohne Suite 2 lehnt eine S2-Epoche ab und damit jede Mail für dieses Postfach (fail closed). Welche SMTP-Antwort dann kommt, voraussichtlich 451, prüft P4 (HP11).
- Kosten: eine ML-KEM-768-Kapselung je Empfängereintrag und eine ML-DSA-65-Signatur je Metadatendatei und Begriffsliste. Gemessen ist das nicht (P9).

### 2.12 Suche und Index

Kein Algorithmus ändert sich. Suchmarken bleiben HMAC-SHA256 mit dem symmetrischen Indexschlüssel aus der Verpackung. `pending/`, Indexsegmente, `fulltext.gml` und `folders.gml` werden für `meta` der Epoche verschlüsselt und nach 2.5 signiert. Sie gehen damit mit der Epoche in Suite 2 über.

### 2.13 Transparenzlog

- Der Baum bleibt SHA-256. Köpfe und Gegensignaturen werden hybrid (2.10).
- Einträge werden größer (`user.rec`, `epoch.rec`). `translog.MaxContent` = `store.MaxUserFile` (`entry.go:64`) bleibt die Grenze (2.14).
- Der Server prüft Einträge mit `store.DecodeUser`/`DecodeEpoch` (`entry.go:246,252`) und nimmt damit hybride Benutzer und S2-Epochen an, sobald P3 zusammengeführt ist.
- Schlüsseltabellen (`impl.go:1210-1274`), Prüfschlüssel aus Ingest-Zertifikaten (`operator.go:119,294`) und Zeugenschlüssel (`verifier.go:1011,1031`) bekommen die ML-DSA-Teile.

### 2.14 Grenzen je Suite [A], Werte [V]

Grenzen und Vektoren der Suite 1 bleiben (A6). Für Suite 2 bzw. hybride Schlüssel gelten:

| Grenze | S1 (bleibt) | S2 / hybrid [V] | Bedarf (Rechnung) | Prüfstelle |
|---|---|---|---|---|
| `MaxTrailerSize` | 1.024 | 4.096 | 3.436 | `envelope/parse.go:121`; `MaxFileSize` (`envelope.go:74`) wächst um 3.072 |
| `MaxRecipientsSize`, `MaxRecipients` | 16 KiB, 4 | gleich | 5.002 | – |
| `MaxRecordFile` (`epoch.rec`, Zertifikate, Vermerke) | 64 KiB | gleich | `epoch.rec` höchstens 52.252, `platform-cert` 5.437, `checkpoint` 3.650 | – |
| `MaxWrapFile` | 16 KiB | gleich | etwa 5 KiB | – |
| `MaxUserFile` = `translog.MaxContent` | 512 KiB | gleich | – | – |
| Generationen in `user.rec` | 1.024 | **64** | 64 Generationen: 433.444 Byte; 77 ist die Höchstzahl in 512 KiB (520.388) | `store.DecodeUser`, vor `ReplaceUser` mit eigenem Fehler |
| `MaxHeadNote` (Köpfe, HTTP Server–Zeuge) | 16 KiB | **96 KiB** | 77.928 | `translog/head.go:52`, `witness/protocol.go`, `loghttp` |
| `MaxPinFile` | 64 KiB | **640 KiB** | 596.525 (256 Identitäten, 16 Zeugen, 512 Widerrufe; Prüfung 50-2, L7) | `translog/verifier.go:312`, `store/records.go:552` |
| `MaxIdentities`, `MaxWitnesses`, `MaxRevoked` | 256, 16, 512 | gleich | – | – |
| Zeugenschlüsseldatei `MaxKeyFile` | 512 | gleich | etwa 180 | – |

Welche Grenze gilt, folgt aus Daten, die vorher geprüft sind:
- beim Trailer aus dem Suite-Byte der Präambel;
- beim Kopf und beim Pin aus dem gepinnten Schlüssel;
- bei `user.rec` aus Feld 5.

Ein Kopf oder Pin, der für die Form zu groß ist, wird vor jeder Speicherreservierung abgelehnt.

Zu `user.rec`:
- „Je Suite anheben“ (A6) heißt hier eine eigene, niedrigere Höchstzahl von Generationen bei unveränderter Dateigrenze.
- Die Alternative ist eine größere Datei: `MaxUserFile` und `translog.MaxContent` auf knapp 1 MiB, dann höchstens 155 Generationen (1.042.052 Byte). Das liegt aber an der Phase-0-Grenze `rec.MaxRecordSize` und verdoppelt die Prüfkosten je Eintrag (`translog/doc.go:730-733`).
- 64 Geräteverluste je Benutzer sind kein realistischer Fall. Der Wert ist eine Abwägung, die dem Auftraggeber zusteht (E10).

### 2.15 Suite 1 bleibt lesbar, API additiv [A]

- Kein bestehendes Feld ändert Nummer, Typ-String oder Bedeutung. Neue Felder sind optional im Schema. Ihre Pflicht ergibt sich aus Regeln über schon geprüfte Daten (2.7). Wo Längen künftig von Suite oder Form abhängen, bleibt die S1-Kodierung byte-gleich, weil 3.6 jede Länge mitschreibt.
- Die Vektoren aus 1.5 bleiben byte-gleich. Neue Vektoren kommen in **neue** Dateien. Ein Anhängen an bestehende JSON-Dateien würde deren Bytes ändern.
- `rec` und `shamir` ändern sich nicht.
- **API additiv (Prüfung 50-2, M1) [V]:**
  - `keys`:
    - neue Label-Konstanten;
    - `UserRoot.HybridUnwrapKey(gen)`, `UserRoot.IdentityKeyMLDSA(gen)`, `UserRoot.RootKeyMLDSA()`, Gegenstücke in `PlatformRoot`;
    - `SignHybrid`/`VerifyHybrid` (2.4);
    - `GenerationCert` bekommt Felder für die hybriden Schlüssel, dazu `NewHybridGenerationCert` und `VerifyHybrid`. `NewGenerationCert`, `Verify` und `VerifyGenerationChain` bleiben für nicht hybride Benutzer unverändert. `Verify` lehnt ein hybrides Zertifikat ab.
    - Ebenso `PlatformCert`, `PlatformSuccession` und `Keystore`.
  - `envelope`:
    - `Suite2`;
    - `Recipient` und `RecipientKey` bekommen ein Feld für den hybriden Schlüssel neben dem bestehenden X25519-Feld; `Signer` bekommt ein Feld für den ML-DSA-Schlüssel;
    - `SealOptions` bekommt `Suite`, der Nullwert bedeutet Suite 1;
    - `OpenOptions` bekommt `ResolveHybridSigner`.
    - `NewWriter` prüft, dass die Schlüssel jedes Empfängers und des Unterzeichners zur Suite passen. Vergisst ein Aufrufer bei einer S2-Epoche die Suite, scheitert das Schreiben am fehlenden X25519-Schlüssel. Ein Leser lehnt nach Regel 2 ohnehin ab. `Seal(…, nil)` und alle bestehenden Aufrufer, Tests, Erzeuger und Fuzzer bleiben unverändert gültig.
- Vor jedem Commit von P1 bis P8 werden die Vektoren aus 1.5 und, ab ihrer Entstehung, die neuen S2-Vektoren auf Byte-Gleichheit geprüft (`00-vorgaben.md`).

### 2.16 Einführung ohne Bestand [A3, O1]

- Es gibt keinen Aufrüstbefehl, keinen Weg über `device lost` und keine zweite Runde. E5 und die Frage „zweimal aufrüsten“ entfallen.
- Weil es kein produktives System gibt, gibt es auch keinen Betrieb mit gemischten Programmständen. Erst P8 legt außerhalb von Tests S2-Epochen und hybride Benutzer an (Abschnitt 4). Bis dahin ist das Verhalten im Betrieb unverändert.
- Damit gilt die Reihenfolge „erst lesen, dann schreiben“ (Prüfung 50-2, L1) durch den Paketschnitt. Frage PQ-Q5 (woran ein Client erkennt, dass alle so weit sind) entfällt.
- Test- und Entwicklungsinstallationen mit Daten von vor Version 1.5 bleiben lesbar:
  - S1-Epochen, nicht hybride Benutzer und Pins;
  - neue Benutzer dort sind hybrid;
  - ein Postfach mit einem alten Benutzer bleibt S1 mit Warnung (A4).
  Eine neue Zeremonie ist für eine hybride Plattform nötig.

### 2.17 Restrisiken

- **Entwurfsstand des KEM.** Go beschreibt `MLKEM768X25519` als „from draft-ietf-hpke-pq“ (`pq.go:39-40`). Gespeicherte S2-Dateien hängen an genau dieser Konstruktion. Ändert eine spätere Go-Version sie, wären gespeicherte Dateien nicht mehr lesbar. Der feste S2-Vektor macht das bei jedem Wechsel der Werkzeugkette sichtbar (PQ-Q4).
- **Kein veröffentlichter Vektor** für (0x647a, HKDF-SHA256, AES-256-GCM) (PQ-Q3).
- **Eigene Konstruktion der hybriden Signatur** (2.4). Sie ist einfach und folgt dem Muster der IETF, ist aber nicht extern geprüft (PQ-Q21).
- **Ausnahme (C) in S1-Epochen** (2.5, E9).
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

Prüferzahl nach ORCHESTRATION Abschnitt 2: Pakete mit Schlüsseln, Signaturen, Formaten, Epochen, Log oder Prüfregeln im Client bekommen zwei Verifizierer (Spezifikation und Angreifer), alle anderen einen. Jedes Paket prüft vor dem Commit die Vektoren nach 2.15 auf Byte-Gleichheit. Erweiterungen von `internal/testenv` legt jedes Paket in eigene Dateien, damit parallele Pakete nicht kollidieren.

**Warum nicht streng „erst KEM überall, dann Signaturen überall“ [V].**
- Das Format der Suite 2 ist von Anfang an vollständig (O2). Jedes Objekt einer S2-Epoche ist hybrid signiert.
- Ein Paket, das nur das KEM in `store` oder `client` einbaut, müsste S2-Daten mit Signaturen alter Form erzeugen, also ein Zwischenformat.
- Deshalb kommen die Primitive beider Stufen in die Grundlagen P1 bis P3 (Phase 0 und alle Datensätze). Danach folgen die Stufen in der Reihenfolge des Auftraggebers:
  - **Stufe 1** (P4, P5): Verschlüsselung der Postfachdaten in Server und Client;
  - **Stufe 2** (P6 bis P8): Vertrauenskette mit Log, Zeugen, Zeremonie, Prüfregeln im Client und Aktivierung.

| Nr. | Paket | Inhalt | betroffene Dateien | neue Testvektoren | Prüfer | hängt ab von |
|---|---|---|---|---|---|---|
| P0 | Spezifikation 1.5 | Text aus Abschnitt 6 nach den Entscheidungen; Labels, Konstruktion und Kodierung der hybriden Signatur, Grenzen, Regeln 1 bis 8, Algorithmusbyte der Note; Vorschläge für DECISIONS (D04, neue Einträge) und SPEC-ISSUES (S12 schließen) | `docs/PLAN.md`, Vorschläge für `docs/DECISIONS.md`, `docs/SPEC-ISSUES.md` (durch den Orchestrator) | – | 2 | Bestätigung der Punkte [O] und Entscheidungen E9 bis E13 |
| P1 | `keys` (Phase 0, additiv), Grundlage beider Stufen | alle Ableitungen aus 2.2; `SignHybrid`/`VerifyHybrid` (2.4); `GenerationCert` Felder 7, 8 und hybride Signatur; `PlatformCert`, `PlatformSuccession` mit `pub_mldsa`; Schlüsselspeicher Version 2, Version 1 lesbar; `bytes.Clone` nach 2.3 mit Test „zweimal kodieren“; Fuzz-Korpus für hybride Zertifikate | `internal/keys/derive.go`, `cert.go`, `keystore.go`, neue Datei für die hybride Signatur, `testdata/gen/main.go`, Tests | neue Dateien: Ableitungen aller neuen Labels für feste Seeds und Generationen 1 bis 3; hybride Signaturen je Kurzname; hybride Zertifikate; Schlüsselspeicher v2; Regressionstest `NewPrivateKey` gegen `hpke-pq.json` (0x647a) | 2 | P0 |
| P2 | `envelope` (Phase 0, additiv), Grundlage | `Suite2`; additive API (2.15); Empfängerteil und Trailer je Suite; `MaxTrailerSize` je Suite; `Parse` nimmt 1 und 2; Negativtests aus 2.6; Fuzzing mit S2-Korpus | `internal/envelope/*.go`, `testdata/gen/main.go`; keine Aufrufer | `testdata/suite2/` (gleiche Fälle wie S1, hybride Signaturen deterministisch); HPKE-Regressionsvektor 0x647a (KDF 1, AEAD 3); eigener fester S2-Vektor (PQ-Q3, PQ-Q4) | 2 | P1 |
| P3 | `store`: alle Datensätze, Grundlage | alle Änderungen aus 2.7: `epoch.rec` Felder 6, 7, 13 je Suite; `content.pub`/`meta.pub`; `epoch-keys` je Suite mit `bytes.Clone`; `recovery-pub` Feld 4 Pflicht; `user.rec` Feld 5, Regeln für hybride Benutzer, 64 Generationen; `wrap-accept`, `checkpoint`, `address` nach 2.5; Pin, Identität, Zeuge, Plattformschlüsseldatei; `MaxPinFile` je Form; Kettentests (S1 → S2 → S1 abgelehnt, auch über verworfene Epochen) | `internal/store/epoch.go`, `records.go`, `recovery.go`, `user.go`, `store.go`, `accept.go`, `checkpoint.go`, `chain.go` (Tests); mechanisch Aufrufer | – (Testdaten im Code) | 2 | P1, P2 |
| P4 | Stufe 1, Server: `ingest`, `cmd/gomail-server` | Verschlüsselung je Epochen-Suite; `queue` mit Schlüsseln je Suite; Signatur von Metadaten und Begriffslisten nach 2.5; Selbstprüfung beider Formen; Ingest-Schlüsseldatei mit ML-DSA-Seed; SMTP-Antwort bei unbekannter Suite | `internal/ingest/*.go`, `cmd/gomail-server/main.go`, `checks.go` | Annahme S2 Ende zu Ende im Test | 2 | P3 |
| P5 | Stufe 1, Client: Postfachdaten | Schlüsselspeicher v2; `Restore`/`seedGenerations` mit allen vier Schlüsseln; `currentGeneration` und `newMember` mit hybridem Schlüssel; Verpacken je Epochen-Suite; Lesen von S2-Dateien; Signieren und Prüfen in S2-Epochen (Verpackungen, `folders.gml`, Flags, Index, `wrap-accept`) mit Auflösung hybrider Unterzeichner; `RecoveryKeygen` mit Feld 4; `bytes.Clone`. Noch keine S2-Epoche außerhalb von Tests. | `internal/client/keygen.go`, `restore.go`, `devicelost.go`, `members.go`, `mailbox.go`, `recovery.go`, `read.go`, `index.go`, `flags.go`, `accept.go`, `client.go`; `internal/testenv` (eigene Datei) | – (Szenarien) | 2 | P3 |
| P6 | Stufe 2: `translog`, `witness`, `loghttp`, `cmd/gomail-witness` | hybride Köpfe und Gegensignaturen (eigener `note.Signer`/`Verifier`, Algorithmusbyte); Zeugenschlüsseldatei hybrid; Pin mit ML-DSA-Schlüsseln; `MaxHeadNote` und `MaxPinFile` je Form; Schlüsseltabellen; Prüfindex mit neuen Längen und erhöhter `stateVersion`; Regel 8 für Köpfe | `internal/translog/*.go`, `internal/witness/*.go`, `internal/loghttp`, `cmd/gomail-witness` | hybride Köpfe als Testdaten | 2 | P3 |
| P7 | Stufe 2: Zeremonie | Ableitungen aus dem Plattform-Root; Schlüsseldateien mit zwei Seeds; hybride Zertifikate und Nachfolgen; hybride Pins und öffentliche Zeugendatei; `revoke`, `succeed`, `ingest-rotate`, `admin-rotate`; Entwicklungszeremonie | `internal/ceremony/*.go`, `cmd/gomail-ceremony/main.go` | – (Szenarien) | 2 | P6 |
| P8 | Stufe 2: Client-Vertrauenskette und Aktivierung | Regel 8 für alle übrigen Objekte (Root, Generationen, Zertifikate, Adressen, Vermerke, Köpfe); Regel 7 mit Ausnahme (C) bzw. nach E9; Regeln 5 und 6 beim Anlegen (`createEpoch`, `prepareMailbox`, `share`) und in der Kettenprüfung; `keygen` legt nur hybride Benutzer an; Warnung nach A4; Ablehnung nicht hybrider Mitglieder nach dem Wechsel mit eigener Meldung (E13); `accept.go` (`revokedKey`, `wrapSignerKey`, `seedProof`) | `internal/client/*.go`, `cmd/gomailctl` (Meldungen) | – (Szenarien aus 2.8 und 2.16; Mitglied ohne hybriden Schlüssel nach dem Wechsel; gefälschte S1-Epoche mit nur hybriden Mitgliedern) | 2 | P4, P5, P6, P7 |
| P9 | Betrieb, Messung, Abnahme | RUNBOOK (hybride Zeremonie, Zeuge); `inspect` zeigt Suite, Signaturform und Schlüssellängen (PQ-Q14); e2e und Zwei-Maschinen-Test mit S2; Messung Größe und Durchsatz S1 gegen S2 (ML-KEM, ML-DSA); HANDOFF | `docs/RUNBOOK.md`, `docs/MEASUREMENTS.md`, `docs/HANDOFF.md`, `internal/e2e`, `internal/bench`, `scripts/two-host-test.sh`, `internal/client/inspect.go` | – | 1 | P8 |

**Reihenfolge und Wellen:**
1. P0.
2. P1. P2 braucht die hybride Signatur aus P1, deshalb nacheinander.
3. P2.
4. P3.
5. P4, P5 und P6 parallel. Die Dateien sind getrennt, `testenv` nur in eigenen Dateien. Zusammenführen in der Reihenfolge P4, P5, P6.
6. P7.
7. P8.
8. P9.

Nach jeder Zusammenführung laufen `go vet ./...`, `go test -race ./...` und `GOARCH=386 go test ./...`. Höchstens drei Umsetzer arbeiten gleichzeitig (Grenze vier).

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

### 5.2 Vorgaben des Orchestrators [O], zur Prüfung durch den Auftraggeber

| Nr. | Vorgabe | im Entwurf |
|---|---|---|
| O1 | keine Migration; S1 für neue Daten nicht mehr, sobald alle Empfänger hybrid sind | 2.8, 2.16 |
| O2 | eine Suite 2 mit KEM und Signatur, keine Suite 3, Format vollständig, Umsetzung in Stufen | 2, 4 |
| O3 | eine Generation trägt beide hybriden Schlüssel, beide aus dem Seed, `NewPrivateKey` | 2.2, 2.7 |
| O4 | hybride Signatur mit Präfix `gomail/v1/hsig/`, festem Kontext, fester Kodierung, nicht trennbar; Regel gegen Herabstufung | 2.4, 2.5 |
| O5 | Regel 6 prüfbar; Regel 5 auch für Wiederherstellungsempfänger prüfbar; einfachster Weg | 2.8: Suite folgt aus der Mitgliederliste; `recovery-pub` Feld 4 Pflicht |
| O6 | hybride Vertrauensanker; Grenzen je Suite mit konkreten Werten | 2.10, 2.14 |
| O7 | Go 1.27.5 (Auftrag 53), `x/crypto` v0.58.0, fester S2-Vektor Pflicht | 0.1, 4 |

Ebenfalls aus den Vorgaben abgeleitet: die Vorgabe `bytes.Clone` für alle Pakete (2.3) und die additive API (2.15).

### 5.3 Offen für den Auftraggeber

**E9 Signaturen in Epochen der Suite 1** (2.5)
- **Wege:**
  - (C) Objekte einer Epoche tragen die Form ihrer Suite. In S1-Epochen signieren auch hybride Unterzeichner nur Ed25519. Das ist eine Ausnahme von O4.
  - (A) Hybride Unterzeichner signieren auch in S1-Epochen hybrid. Dafür müssten Trailer-Grenze und Signaturfelder der Suite 1 wachsen. Das widerspricht A6 und ändert das S1-Format.
  - (D) Ab Version 1.5 wird keine S1-Epoche mehr angelegt. Nicht hybride Benutzer können dann keinem Postfach mehr beitreten oder eines anlegen, und Postfächer mit ihnen bekommen keine neuen Epochen. Das ändert A4. Die Ausnahme (C) wäre dann leer.
- **Empfehlung:** (C). Der Gewinn einer Fälschung in einer S1-Epoche ist gegenüber dem Lesen mit dem CRQC null, und Regel 3 schließt den Rückweg. (D) ist einfacher im Code, nimmt aber A4 zurück. Ohne Bestand betrifft der Unterschied nur Test- und Entwicklungsdaten.

**E10 Grenze für `user.rec` hybrider Benutzer** (2.14)
- **Wege:**
  - (a) Dateigrenze 512 KiB bleibt, höchstens 64 Generationen;
  - (b) Datei- und Loggrenze auf knapp 1 MiB, höchstens 155 Generationen, an der Phase-0-Grenze `rec.MaxRecordSize`, doppelte Prüfkosten je Eintrag.
- **Empfehlung:** (a).

**E11 Zeugen**
- **Wege:**
  - (a) eigenes hybrides Format der Gegensignatur nach 2.4. Zeugen aus dem Go-Ökosystem sind damit ausgeschlossen.
  - (b) Zeugen bleiben Ed25519. Dann wird die Garantie aus 2.7 durch einen CRQC brechbar, und O6 ist für Zeugen nicht erfüllt.
  - (c) auf ein standardisiertes Format für Post-Quanten-Gegensignaturen warten. Ob und wann es eines gibt, ist hier nicht geprüft.
- **Empfehlung:** (a). Der PoC nutzt einen eigenen Zeugen (`gomail-witness`).

**E12 Neue Labels und das Seed-Format** (2.2)
- **Wege:**
  - (a) neue Labels unter `gomail/v1/…`, kein `v2`, weil das Verfahren (HKDF) gleich bleibt;
  - (b) die neuen Schlüssel unter `v2`-Labels.
- **Empfehlung:** (a). Die Lesart steht in 2.2 als Auslegung.

**E13 Nicht hybride Benutzer** (2.8)
Folge von A3, A4 und Regeln 3, 5. Zu bestätigen sind:
- Nach dem Wechsel eines Postfachs lehnt `mailbox share` nicht hybride Benutzer ab.
- Ein nicht hybrider Benutzer wird nur durch Neuregistrierung hybrid.
- Ohne Bestand betrifft das nur Test- und Entwicklungskonten.

### 5.4 Vorschläge für DECISIONS und SPEC-ISSUES (über P0)

- **D04 ergänzen:**
  - `Bytes()` eines `hpke.PrivateKey` des hybriden KEM ist das interne Slice. Es wird nie selbst überschrieben, nur eine Kopie (`bytes.Clone`).
  - Nicht überschreibbar sind das ML-KEM-Material in `hpke.PrivateKey` und das expandierte Material in `mldsa.PrivateKey`.
- **Neuer Eintrag „Hybride Signatur“:** Konstruktion, Kontext, Kodierung, deterministisch, Regeln 7 und 8 (2.4, 2.5).
- **Neuer Eintrag „Hybride Benutzer“:** Feld 5 unveränderlich, alle Generationen hybrid; Wiederherstellungsempfänger immer hybrid (2.7, 2.8).
- **SPEC-ISSUES S12** schließen, sobald 3.1 die Feldgrößen je Suite nennt.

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

> Ein Benutzer ist hybrid, wenn sein `user.rec` den öffentlichen ML-DSA-Root trägt. Ab Version 1.5 legt `gomailctl keygen` nur hybride Benutzer an. Der ML-DSA-Root entsteht bei der Registrierung und ändert sich nie. Jede Generation eines hybriden Benutzers trägt beide hybriden Schlüssel (ML-DSA-Identität und hybriden Entpackschlüssel) neben den Schlüsseln aus der Tabelle; Generationen anderer Benutzer tragen sie nie. Root und Identität eines hybriden Benutzers signieren nach 3.7 hybrid. Benutzer, die vor Version 1.5 registriert wurden, bleiben gültig, aber nicht hybrid; hybrid wird ein solcher Benutzer nur durch eine neue Registrierung.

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

> `platform-cert` und `platform-succ` tragen zusätzlich den öffentlichen ML-DSA-Schlüssel. Eine Identität mit ML-DSA-Schlüssel signiert hybrid und zertifiziert nur Schlüssel mit ML-DSA-Teil. Der Pin nennt zu jeder Identitätsgeneration und zu jedem Zeugen auch den ML-DSA-Schlüssel.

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

> Baumköpfe und Gegensignaturen eines Logs mit hybrider Plattform sind hybrid signiert (3.7, letzter Absatz). Ein Zeuge mit hybridem Schlüssel im Pin zählt nur mit hybrider Gegensignatur.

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
> 6. Eine Epoche, deren Mitglieder und Vertretungen alle hybride Benutzer sind, hat Suite 2. Der Client prüft 5 und 6 beim Anlegen und bei jeder Prüfung der Kette; eine Epoche, die eine davon verletzt, wird abgelehnt.
> 7. Signaturen über `epoch.rec`, `wrap-accept` und `.gml`-Dateien einer Epoche haben die Form ihrer Suite: Ed25519 bei Suite 1, hybrid bei Suite 2. <nach E9>
> 8. Jede andere Signatur hat die Form des Schlüssels: Hat ein Unterzeichner einen hybriden Schlüssel, gilt von ihm nur eine hybride Signatur.

**3.7 Signaturdomänen**, neuer Absatz nach der Regel:

> **Hybride Signatur.** Für Unterzeichner mit Ed25519- und ML-DSA-65-Schlüssel gilt:
>
> ```
> M'  = "gomail/v1/hsig/" || Kurzname || 0x00 || signierte Bytes
> sig = Ed25519(M') || ML-DSA-65(M', Kontext "gomail/v1/hsig")
> ```
>
> ML-DSA signiert deterministisch. Die Signatur ist genau 3.373 Byte lang; gültig ist sie nur, wenn beide Teile gelten. Welche Form gilt, regelt 3.5 Regeln 7 und 8. Baumköpfe und Gegensignaturen einer hybriden Plattform verwenden dieselbe Konstruktion mit dem reservierten Kurznamen `note` und dem Text der Note als signierten Bytes, mit eigenem Algorithmusbyte <Wert> im Schlüssel der Note.

**4 Ablage**, Kommentar:

> `content.pub`, `meta.pub` — Kopien der öffentlichen Epochenschlüssel, 32 Byte bei Suite 1, 1.216 Byte bei Suite 2

**8 Was wer sehen kann**, Fußnote zur Zeile „Zugriff auf die Platte“ und Sicherheitsversprechen (Prüfung 50-2, L4):

> Das gilt gegen Angreifer ohne Quantenrechner. Wer Daten aus Epochen der Suite 1 kopiert und später mit einem Quantenrechner bricht, liest sie. Epochen der Suite 2 sind auch dagegen geschützt.

Bedrohungsmodell, neue Zeile:

> | Angreifer kopiert heute verschlüsselte Daten und bricht sie später mit einem Quantenrechner | ja | vollständig für Epochen der Suite 2; keiner für Epochen der Suite 1 |
> | Angreifer mit Quantenrechner fälscht Signaturen | ja | hybride Signaturen für alle hybriden Schlüssel; in Epochen der Suite 1 nur Ed25519 <nach E9> |

**9.2 Befehle:** keine Änderung. `keygen`, `device lost`, `recovery keygen` und die Befehle von `gomail-ceremony` und `gomail-witness` erzeugen ab Version 1.5 hybride Schlüssel. Es gibt keinen Aufrüstbefehl.

**10.1 Pflichttests**, ergänzt:

> - HKDF-Ableitung zum hybriden Entpackschlüssel und zu den ML-DSA-Schlüsseln aus festen Seeds
> - `crypto/hpke` mit MLKEM768-X25519 gegen die Vektoren aus draft-ietf-hpke-pq (Regressionstest), dazu ein fester eigener Vektor der Suite 2
> - hybride Signaturen: feste Vektoren je Kurzname; abgelehnt werden ein fehlender oder falscher Teil, vertauschte Teile, falsche Länge, falscher Kontext und der Ed25519-Teil allein als Signatur alter Form
> - Negativtests: Datei der Suite 2 mit X25519-Empfänger oder Ed25519-Trailer, Kapselung falscher Länge, Epoche der Suite 2 mit einem nicht hybriden Mitglied, Epoche der Suite 1 mit nur hybriden Mitgliedern, Suite 1 nach Suite 2 auch über verworfene Epochen, Ed25519-Signatur eines hybriden Unterzeichners außerhalb einer Epoche der Suite 1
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
> | Auftrag 50 | hybride Plattform: Ableitungen, Zertifikate, Pins, Zeugen, Köpfe; Grenzen je Form | 2.3, 2.7 | `ceremony`, `translog`, `witness` |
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
| PQ-Q8 | Neues Mitglied mit Zugriff auf alte S1-Epochen | S1-Verpackung an X25519 (Regel 2); X25519-Entpackschlüssel bleibt deshalb Pflicht |
| PQ-Q9 | API von `crypto/mldsa`, Version von `x/crypto` | **erledigt** (0.1; O7) |
| PQ-Q10 | Aufbau der hybriden Signatur | Vorschlag 2.4 nach O4; P0 legt fest |
| PQ-Q11 | Neuaufbau des Prüfindex über `stateVersion` | Vorschlag P6; ohne Bestand nur Test- und Entwicklungsinstallationen |
| PQ-Q12 | Zeugenformat und Verträglichkeit mit Zeugen im Go-Ökosystem; Algorithmusbyte der Note | E11; Wert des Algorithmusbytes in P0 |
| PQ-Q13 | D04 auf hybride private Schlüssel ausdehnen | Vorschlag 5.4 |
| PQ-Q14 | Ausgabe von `gomailctl inspect` für S2 | P9 |
| PQ-Q15 | Beweiswert alter Ingest-Signaturen über die Aufbewahrungsfrist | **entfällt weitgehend**: ohne Bestand sind alle Ingest-Signaturen in S2-Epochen hybrid; offen nur für S1-Epochen nach E9 |
| PQ-Q16 | eigener Grund für den Wechsel in 2.4 | **entfällt**: der Wechsel kommt mit der Epoche, die das letzte nicht hybride Mitglied entfernt, oder mit Epoche 1 |
| PQ-Q17 | Bleibt ein nicht hybrider Benutzer, der sich neu registriert, als alter Benutzer im Postfach, bis er entfernt wird? | Folge von E13; Ablauf im RUNBOOK (P9) |
| PQ-Q18 | Builds gegen das FIPS-Modul v1.0.0 (`GOFIPS140=v1.0.0`) machen `crypto/mldsa` unbrauchbar. Soll `scripts/check-release.sh` das prüfen? | offen; Text in PLAN 1 (Abschnitt 6) |
| PQ-Q19 | Gibt es Pfade, die beim Wiederaufsetzen neu signieren und Byte-Gleichheit erwarten? | nur relevant, falls randomisiert signiert würde (2.4); bei deterministischer Signatur gegenstandslos |
| PQ-Q20 | Prüft auch der Server Regeln 5 und 6 beim Eintragen ins Log? Er hat die `user.rec`. | offen; Vorschlag: ja, fail closed, in P4 oder P6 |
| PQ-Q21 | Eigene hybride Konstruktion oder genaue Übernahme eines Entwurfs der IETF für Composite-Signaturen? | offen; Vorschlag: eigene, einfache Konstruktion nach 2.4 |
| PQ-Q22 | Nimmt ein Client nach Version 1.5 noch einen nicht hybriden Pin an? | offen; ohne Bestand nur Test- und Entwicklungsdaten |
| PQ-Q23 | Wo liegt der ML-DSA-Seed der Ingest-Schlüsseldatei beim Start des Servers? | wie heute getrennt übergeben (PLAN 4); Feld 4 der Datei |
| PQ-Q24 | Nummer 51 „Suite 2“ im Backlog | Hinweis der Prüfung 50-1: im Backlog ist Nr. 51 IMAP; betrifft den Auftrag 50, nicht den Entwurf |

---

## 8. Haltepunkte

Liste der Prüfung 50-2 (HP1 bis HP13), ergänzt um die Haltepunkte dieser Fassung (HP14 bis HP24). Haltepunkte sind neue Befehle, Optionen, Prüfregeln, Formate und Signaturdomänen. Bedeutung der Spalte „gedeckt“:
- **ja**: durch eine Entscheidung vom 08.12. gedeckt.
- **Grundsatz**: der Grundsatz ist entschieden, die Ausgestaltung [O] oder [V] ist zu bestätigen.
- **entfällt**: der Haltepunkt ist durch eine Entscheidung gegenstandslos.
- **offen**: keine Entscheidung.

| Nr. | Haltepunkt | gedeckt | durch, bzw. offen in |
|---|---|---|---|
| HP1 | neuer Befehl zum Aufrüsten | entfällt | A3 |
| HP2 | Regel 1 nimmt Suite 2 an (`Parse`, `Epoch.check`, `DecodeEpoch`, Server, Client) | ja | A1 |
| HP3 | neue Regel 5; `mailbox share` lehnt nach dem Wechsel nicht hybride Benutzer ab | Grundsatz | A4 und Regel 3; Folge zu bestätigen (E13) |
| HP4 | neue Regel 6, automatischer Wechsel | ja für den Wechsel (A4); Grundsatz für die Prüfregel | O5 |
| HP5 | Regel 3 ausdrücklich über verworfene Epochen | ja | Klarstellung, entspricht dem Code; mit P0 |
| HP6 | Längenregeln je Suite (`epoch.rec` Felder 6, 7, 13; `enc`; Trailer; `NewWriter`; `Open`) | ja | A2, A6 |
| HP7 | neue Felder: `user-gen` 7 und 8, `user.rec` 5, `recovery-pub` 4, Schlüsselspeicher Version 2 | Grundsatz | A2 (additiv), O3; `recovery-pub` 4 als Pflicht nach O5 zu bestätigen |
| HP8 | neue Prüfungen beim Öffnen des Schlüsselspeichers und bei `Restore`/`seedGenerations` | ja | A2, O3 |
| HP9 | Größenprüfung vor `ReplaceUser` mit eigenem Fehler; höchstens 64 hybride Generationen | Grundsatz | A6; Wert offen in E10 |
| HP10 | Prüfindex: `stateVersion` erhöhen, Neuaufbau | ja | A3 (ohne Bestand ohne Wirkung im Betrieb) |
| HP11 | Ausgaben: Warnung im Client (A4, ja); Ausgabe von `inspect` (offen, PQ-Q14); SMTP-Antwort bei unbekannter Suite (offen, P4) | teils | A4; PQ-Q14; P4 |
| HP12 | neue Option in der Phase-0-API (`SealOptions.Suite` u. a., additiv) | ja | A2 |
| HP13 | Stufe 2: hybrider Root mit Bestätigung (entfällt mit A3); neue Signaturformate (Grundsatz: A1; Ausgestaltung O4); neue Grenzen (Grundsatz: A6; Werte [V]) | teils | A1, A3, A6; O4; E10 |
| HP14 | Konstruktion der hybriden Signatur: Präfix `gomail/v1/hsig/`, Kontext, Kodierung, deterministisch | Grundsatz | A1; O4; Einzelheiten [V] in P0 |
| HP15 | Regel 8 (Herabstufung bei Signaturen) | Grundsatz | O4 |
| HP16 | Regel 7 und Ausnahme (C) für S1-Epochen | offen | E9 |
| HP17 | hybride Benutzer: Feld 5 unveränderlich, alle Generationen hybrid; nicht hybride Benutzer nur durch Neuregistrierung hybrid | Grundsatz | A3, O3; E13 |
| HP18 | `recovery-pub` ohne Feld 4 wird abgelehnt | Grundsatz | A3, O5 |
| HP19 | hybride Zeremonie: neue Labels, Schlüsseldateien mit zwei Seeds, hybride Zertifikate und Pins | Grundsatz | A1, O6; Labels E12 |
| HP20 | Zeugen und Köpfe: hybride Signaturzeilen, eigenes Algorithmusbyte, Schlüsseldatei des Zeugen, Verträglichkeit | offen | E11, PQ-Q12 |
| HP21 | Grenzen je Form: `MaxTrailerSize` 4 KiB, `MaxHeadNote` 96 KiB, `MaxPinFile` 640 KiB | Grundsatz | A6; Werte [V] |
| HP22 | Mindestversion Go 1.27 in PLAN 1 und 3.5 | ja | A1 (Umsetzung Auftrag 53, Text P0) |
| HP23 | kein Build gegen das FIPS-Modul v1.0.0 | offen | PQ-Q18 |
| HP24 | Prüfung der Regeln 5 und 6 durch den Server | offen | PQ-Q20 |
