# Post-Quanten-Umstellung: Bestandsaufnahme und Entwurf

Stand 08.12.2026, Auftrag 50 (`docs/tasks/50-pq-analyse.md`), Basis Commit 6649c89. Anlass ist die Anweisung des Auftraggebers vom 08.12.2026: „unbedingt auch auf quanten secure crypto umstellen“. Dieses Dokument ändert keinen Code und nicht die Spezifikation. Es ist die Grundlage, auf der die Umsetzung in Pakete geschnitten wird. Zeilenangaben `pfad:zeile` beziehen sich auf den Basiscommit. Größen in Byte sind aus den Kodierregeln von 3.6 von Hand berechnet (kein Code ausgeführt); jede Zahl ist in Abschnitt 2 oder 3 mit ihrer Rechnung belegt.

**Abkürzungen.** S1 = Suite 1, S2 = Suite 2 nach PLAN 3.5. CRQC = ein Quantenrechner, der X25519 und Ed25519 bricht. HNDL = „harvest now, decrypt later“: heute kopieren, später entschlüsseln. „Hybrid“ = MLKEM768-X25519 (X-Wing) nach `crypto/hpke`. „Phase 0“ = die Pakete `rec`, `keys`, `shamir`, `envelope`, die nur mit ausdrücklicher Erlaubnis geändert werden (`docs/tasks/00-vorgaben.md`). Offene Fragen heißen PQ-Q1 bis PQ-Q16 (Abschnitt 7), Entscheidungen des Auftraggebers E1 bis E8 (Abschnitt 5).

---

## 0. Kurzfassung

1. **Was ein CRQC heute schon bedroht (HNDL):** alles, was im Datenverzeichnis liegt. Jeder Empfängereintrag jeder `.gml`-Datei ist eine DHKEM(X25519)-Kapselung, und die öffentlichen Epochenschlüssel `content_pub` und `meta_pub` stehen offen in `epoch.rec` und im Transparenzlog. Wer eine Kopie des Datenverzeichnisses (Plattenabbild, Sicherung, NFS-Mitschnitt) hat, berechnet mit einem CRQC aus `content_pub` den privaten Epochenschlüssel und liest alle Mails, Metadaten, Begriffslisten, Indexsegmente und Ordnerlisten dieser Epoche, ohne eine einzige Verpackung anzufassen. Crypto-Shredding (2.6) wirkt gegen diesen Angreifer bei Suite-1-Epochen nicht.
2. **Was ein CRQC nur zur Zeit des Angriffs bedroht:** alle Signaturen (Ed25519 in Datensätzen, Trailern, Baumköpfen, Zeugen). Eine Fälschung braucht den CRQC im Moment des Angriffs. Sie kann aber Vertraulichkeit kosten: Ein gefälschtes Generationszertifikat lässt andere Mitglieder Epochen für den Angreifer verpacken.
3. **Stufe 1 (Suite 2) ist mit Go 1.26.10 ohne neue Abhängigkeit machbar.** `crypto/hpke` hat `MLKEM768X25519()` mit KEM-ID 0x647a (geprüft, Abschnitt 0.1). Der private Schlüssel ist ein 32-Byte-Seed, also genauso lang wie heute bei X25519. Die Kapselung wächst von 32 auf 1.120 Byte, der öffentliche Schlüssel von 32 auf 1.216 Byte.
4. **Kern der Stufe 1:** neue Epochen mit Suite 2 und ein zweiter, hybrider Entpackschlüssel je Benutzergeneration (neues optionales Feld 7 in `user-gen`). Weil der Entpackschlüssel aus dem Seed abgeleitet wird, muss **jeder Benutzer einmal seinen Seed eingeben** und damit eine neue Generation erzeugen. Ein Postfach kann erst auf Suite 2 wechseln, wenn alle Empfänger seiner Epoche einen hybriden Schlüssel haben.
5. **Suite 1 bleibt lesbar, alle Phase-0-Vektoren bleiben byte-gleich.** Der Grund: Die kanonische Kodierung (3.6) schreibt jede Länge ohnehin mit. Neue Felder sind optional, Grenzen hängen von der Suite ab, neue Vektoren kommen in neue Dateien.
6. **Alte Daten bleiben angreifbar.** Dateien sind unveränderlich, und eine Neuverschlüsselung alter Mails würde die Ingest-Signatur über den Hash der Mail-Datei brechen. Was vor dem Wechsel gespeichert wurde, bleibt X25519-geschützt und damit HNDL-ausgesetzt (E7).
7. **Stufe 2 (Signaturen)** ist erheblich teurer. ML-DSA-65 hat 3.309 Byte je Signatur und 1.952 Byte je Schlüssel. Die heutigen Grenzen für Trailer (1 KiB), Baumköpfe (16 KiB), Pins (64 KiB) und `user.rec` (512 KiB) reichen nicht. `crypto/mldsa` gibt es erst ab Go 1.27; Go 1.27 ist in dieser Umgebung nicht installiert und nicht geprüft. Empfehlung: jetzt nur Stufe 1, Stufe 2 mit Go 1.27. Die Vertrauensanker müssen hybrid werden, solange Ed25519 noch sicher ist.
8. **Schnitt:** sieben Umsetzungspakete P1 bis P7 nach einem Spezifikationspaket P0 (Abschnitt 4). P1 `keys` und P2 `envelope` ändern Phase 0 und brauchen die Erlaubnis des Auftraggebers.

### 0.1 Geprüfte Fakten zur Werkzeugkette

| Aussage (aus dem Auftrag oder der Spezifikation) | Befund | Beleg |
|---|---|---|
| Go 1.26.10 hat `crypto/hpke` mit `MLKEM768X25519()`, KEM-ID 0x647a | bestätigt | GOROOT `src/crypto/hpke/pq.go:20-43` (`id: 0x647a`), `kem.go:46-70` (`NewKEM`), `go doc crypto/hpke.MLKEM768X25519`; `VERSION`: go1.26.10 |
| Kapselung 1.120 Byte (PLAN 3.1) | bestätigt: 1.088 (ML-KEM-768) + 32 (X25519) | `pq.go:109-111` (`encSize`), `crypto/mlkem/mlkem.go:19-37` |
| öffentlicher Schlüssel | 1.184 + 32 = 1.216 Byte | `pq.go:164-180` |
| privater Schlüssel | 32 Byte, X-Wing-Seed; `NewPrivateKey` erweitert ihn mit SHAKE256 zu ML-KEM- und X25519-Seed, `Bytes()` gibt ihn zurück | `pq.go:254-281`, `318-323` |
| `DeriveKeyPair` für das hybride KEM | vorhanden, SHAKE256 `labeledDerive`, dann `NewPrivateKey` | `pq.go:305-312` |
| `crypto/mlkem` | vorhanden | GOROOT `src/crypto/mlkem/mlkem.go` |
| Testvektoren für 0x647a in der Standardbibliothek | vorhanden, aber nur mit (HKDF-SHA256, ChaCha20-Poly1305) und (SHAKE256, ChaCha20-Poly1305); **kein Vektor für (0x647a, HKDF-SHA256, AES-256-GCM)**, die Kombination der Suite 2 | GOROOT `src/crypto/hpke/testdata/hpke-pq.json` (13 Vektoren, zwei davon `kem_id` 25722 = 0x647a) |
| ML-DSA öffentlich erst ab Go 1.27 (`crypto/mldsa`) | in 1.26.10 bestätigt: `go list crypto/mldsa` meldet „not in std“; intern vorhanden unter `crypto/internal/fips140/mldsa` (`PublicKeySize65` = 1.952, `SignatureSize65` = 3.309, `NewPrivateKey65` aus 32-Byte-Seed). Go 1.27 selbst ist hier nicht installiert und nicht geprüft (PQ-Q9). | GOROOT `src/crypto/internal/fips140/mldsa/mldsa.go:46-52`, `154-160` |
| `golang.org/x/crypto` v0.60.0 hat kein eigenes ML-DSA-Paket | **Abweichung:** `go.mod` legt v0.58.0 fest, v0.60.0 liegt nicht im Modulcache. In v0.58.0 gibt es kein ML-DSA-Paket; ML-DSA kommt nur in `ssh/mldsa.go` vor, mit `//go:build go1.27` und `import "crypto/mldsa"`. Das ist zugleich ein Hinweis auf die API von Go 1.27 (`mldsa.MLDSA65()`, `mldsa.NewPublicKey(params, b)`, `mldsa.Verify(pub, msg, sig, nil)`), aber keine Prüfung. | `go.mod:6`; `x/crypto@v0.58.0/ssh/mldsa.go:5,11,35-45,87,112`; `ssh/mldsa_unsupported.go:5` |
| Format der Baumköpfe kann ML-DSA | nein: `x/mod/sumdb/note` (v0.42.0) kennt nur Ed25519 (Algorithmus 1). `Verifier` und `Signer` sind aber Schnittstellen, eigene Typen sind möglich. Höchstens 100 Signaturen je Note. | `x/mod@v0.42.0/sumdb/note/note.go:86-89,192-213,232,557` |
| TLS (für später, 5.1) | `crypto/tls` in Go 1.26 nutzt `X25519MLKEM768` standardmäßig | GOROOT `src/crypto/tls/defaults.go:21-31` |

---

## 1. Bestand

Gesucht wurde in allen Nicht-Testdateien unter `internal/` und `cmd/` nach `crypto/ecdh`, `crypto/hpke`, `crypto/ed25519`, `crypto/hkdf`, `keys.Sign`/`keys.Verify`, `note.NewEd25519*`, nach Schemafeldern mit fester Länge 32 oder 64 und nach den Konstanten für Größen. Tests und `testdata/gen` sind nur genannt, wo sie Vektoren erzeugen.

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
| `internal/store/epoch.go:136-137` | `Epoch.check`: nur `Suite1` | `epoch.rec` Feld 5 | – |
| `internal/store/records.go:48-54,57-63,66-75,77-97` | `EpochKeysSchema`: `content`, `meta`, `index` je 32; `DecodeEpochKeys` mit `ecdh.X25519().NewPrivateKey` (87, 90) | Klartext von `members/<id>.wrap`, `recovery.wrap` | HNDL (über die Verpackung) |
| `internal/store/records.go:118-121` | `EpochKeys.Matches`: öffentliche Schlüssel gleich `epoch.rec` | – | – |
| `internal/store/recovery.go:37-41,47-51,53-61,78` | `RecoveryPubSchema` Feld 2 `unwrap_pub` fest 32 | `gomail/v1/rec/recovery-pub` | HNDL über `recovery.wrap` |
| `internal/store/chain.go:118` | `CheckSuiteTransition` in der Kettenprüfung | Epochenkette | – |
| `internal/client/mailbox.go:250-254,268` | `createEpoch`: `ecdh.X25519().GenerateKey`, `Suite: envelope.Suite1` | neue `epoch.rec` | HNDL |
| `internal/client/mailbox.go:546-561` | `prepareMailbox`: dasselbe für Epoche 1 | – | HNDL |
| `internal/client/mailbox.go:68,368` | `sealMeta`, `sealWrap` | `meta.gml`, `members/<id>.wrap` | HNDL |
| `internal/client/mailbox.go:1574,1638,1997` | `openOwnWrap`, `readOwnWrap` (`RecipientKey` mit `ks.Unwrap`), `openUserMetaChecked` | – | – |
| `internal/client/members.go:114-131,155` | `currentGeneration` liefert `*ecdh.PublicKey`; `resolveMembers` (Wiederherstellungsempfänger) | – | – |
| `internal/client/keygen.go:128-135` | Generation 1: `UnwrapKey(1)`, `NewGenerationCert` | `user.rec` | – |
| `internal/client/devicelost.go:441-448,639-669,1228,1257-1265,1362,1566` | `seedGenerations`, `nextGeneration` (`NewGenerationCert` in 657), `sealOwn`, `cachedGeneration`, `checkTemplate` (Suite der Verpackung = Suite der Epoche), `reissueRecovery` | – | – |
| `internal/client/restore.go:118-125`, `internal/client/client.go:781` | Abgleich der abgeleiteten Schlüssel mit `user.rec` | – | – |
| `internal/client/recovery.go:31,56,64,162,318,348` | `RecoveryKeygen` (`UnwrapKey(RecoveryGen)`), `SetRecovery`, `RecoverRead` | `recovery-pub` | – |
| `internal/client/index.go:522,583`, `flags.go:186`, `read.go:254,660,724` | Segmente, Metadaten nach Flag-Änderung, Prüfung Suite der Datei = Suite der Epoche | `index/<n>/*.gml`, `meta.gml`, `pending/` | HNDL |
| `internal/ingest/delivery.go:413,710,772` | Server verschlüsselt Mail (`ContentPub`), Metadaten und Begriffslisten (`MetaPub`) | `mail.gml`, `meta.gml`, `pending/<n>/*.gml` | HNDL |
| `internal/ingest/queue.go:25,41` | `job.metaPub`, `batch.metaPub *ecdh.PublicKey` | – | – |
| `internal/testenv/testenv.go:468-472,616-648` | Testumgebung: Generationen, `ForgeEpoch` | – | – |

Die Plattform (`ceremony`, `cmd/gomail-ceremony`, `witness`, `translog`) hat keine Schlüsseleinigung. Sie ist von Stufe 1 nicht betroffen.

### 1.2 Signaturen: Ed25519

Alle Signaturen über Datensätze und `.gml`-Dateien laufen durch genau zwei Funktionen: `keys.Sign` (`internal/keys/cert.go:86-95`) und `keys.Verify` (`cert.go:99-108`). Die Nachricht ist `"gomail/v1/sig/" || Kurzname || 0x00 || Bytes` (`cert.go:74-83`), mit der Liste der Kurznamen in `cert.go:22-47`. Das ist der zentrale Ansatzpunkt für Stufe 2.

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

Außerhalb von 3.7:

| Stelle | Was | Format |
|---|---|---|
| `internal/translog/head.go:258-264,276-300` | Baumköpfe: `NewLogVerifier`, `NewLogSigner`, `ed25519.Sign` | `x/mod/sumdb/note`, Algorithmus 1 |
| `internal/translog/verifier.go:1011` | Prüfschlüssel der Zeugen aus dem Pin | `note.NewEd25519VerifierKey` |
| `internal/translog/operator.go:119,294` | Prüfschlüssel aus Ingest-Zertifikaten (Köpfe signiert der Ingest-Schlüssel) | dto. |
| `internal/witness/key.go:84-89` | Schlüsseldatei des Zeugen: Algorithmusbyte 1 und 32-Byte-Seed | eigene Datei, `MaxKeyFile` 512 (`witness/witness.go:233`) |
| `internal/witness/witnesses.go:45,91,133`, `store/records.go:575-578` | Zeugenliste `witnesses.rec`, `WitnessSchema` `pub` 32 | Datensatz ohne Signatur |
| `internal/store/records.go:582-585,617-626` | Pin: `PlatformIdentitySchema` `pub` 32, `PlatformPinSchema` Feld 2 `pub` 32 | Pin, unsigniert, außerhalb der Plattform verteilt |
| `internal/store/records.go:514-539` | private Plattformschlüsseldatei (32-Byte-Seed Ed25519) | `gomail/v1/rec/platform-key` |
| `internal/keys/derive.go:71-79,113-117,119-125,151-173` | Ableitung Root, Identität, Plattform-Identität, Admin, Ingest mit `ed25519.NewKeyFromSeed` | – |
| `internal/ingest/ingest.go:49,89-90,187`, `ingest/selfcheck.go:34-65` | Ingest-Schlüssel des Servers, Selbstprüfung der Signaturen | – |
| `internal/translog/state.go:263-289` | Längenprüfung gespeicherter Schlüssel im Prüfindex (32 Byte) | Prüfindex im Client |
| `cmd/gomail-ceremony/main.go:492`, `cmd/gomail-server/main.go:638` | Prüfschlüsselzeile der Zeugen, Log-Prüfschlüssel | – |
| `internal/ceremony/*` (`init.go:34-40`, `unlock.go:78-101`, `publish.go:445-1064`, `pin.go:81`) | Zeremonie: Zertifikate, Nachfolgen, Pins, Prüfung der Plattformdateien | – |

### 1.3 HKDF-Kontexte und andere feste Bezeichner

| Bezeichner | Stelle | Zweck | Stufe 1 |
|---|---|---|---|
| Salt `gomail/v1/user-seed`, `gomail/v1/platform-root` | `keys/derive.go:14-15,32-41` | HKDF-Extract aus dem Seed | bleibt |
| Labels `gomail/v1/user/{root,identity,unwrap}`, `gomail/v1/platform/{identity,admin,ingest}` | `keys/derive.go:17-22,47-64` | HKDF-Expand, 32 Byte | bleiben; **neues Label** für den hybriden Entpackschlüssel (2.3) |
| HPKE-`info` `gomail/v1/wrap` ‖ 0x00 ‖ Typ ‖ ID ‖ Generation | `envelope.go:81,467-473` | HPKE-Schlüsselplan | bleibt (2.2) |
| AAD `gomail/v1/aad/wrap`, `gomail/v1/aad/block` | `envelope.go:82-83,477-484` | SHA-256 über Präambel und Kopf | bleibt; die Präambel enthält die Suite |
| HKDF `info` `gomail/v1/content`, Salt `nonce_prefix` | `envelope.go:84`, `seal.go:229-244` | Inhaltsschlüssel | bleibt |
| `gomail/v1/aad/keystore` | `keys/keystore.go:32` | AAD des Schlüsselspeichers | bleibt |
| `gomail/v1/work` | `ingest/queue.go:135` | AAD der Auslagerung nach `work/` (flüchtiger AES-Schlüssel `queue.go:74-89`) | bleibt, symmetrisch |
| `gomail/v1/share` | `shamir/share.go:44` | Prüfsumme der Anteile | bleibt |
| `gomail/v1/translog-anchor`, `…-revoked` | `translog/state.go:125,133` | Fingerabdruck des Prüfindex | bleibt |
| Suchmarke `HMAC-SHA256(index, begriff)` | `client/index.go:159-160` | 6.1 | bleibt, symmetrisch |

### 1.4 Feste Längen und Grenzen

| Konstante | Wert | Stelle | Stufe 1 | Stufe 2 |
|---|---|---|---|---|
| `encSize` | 32 | `envelope.go:78` | je Suite: 32 oder 1.120 | – |
| `wrappedKeySize` | 48 | `envelope.go:79` | bleibt (AES-256-GCM) | – |
| `MaxRecipientsSize` | 16 KiB | `envelope.go:53` | reicht: 5.002 Byte bei 4 Einträgen S2 | – |
| `MaxRecipients` | 4 | `envelope.go:55` | bleibt (S12) | – |
| `MaxTrailerSize` | 1.024 | `envelope.go:54` | bleibt | zu klein (3.436 Byte) |
| `MaxHeaderSize` | 4 KiB | `envelope.go:52` | bleibt | bleibt |
| Trailer `sig` | 64 | `envelope.go:393` | bleibt | 3.373 |
| `sig`-Felder in Datensätzen | 64 | `cert.go:120,297,428`, `user.go:25`, `epoch.go:108`, `accept.go:26`, `checkpoint.go:39`, `records.go:978` | bleiben | 3.373 |
| öffentliche Ed25519-Schlüssel | 32 | `cert.go:116,294,426`, `user.go:23`, `recovery.go:40`, `records.go:577,584,619` | bleiben | 1.984 |
| `content_pub`, `meta_pub` | 32 (`bytes32`, `records.go:40-42`) | `epoch.go:101-102` | je Suite: 32 oder 1.216 | – |
| `unwrap_pub` (Generation) | 32 | `cert.go:117` | bleibt, dazu Feld 7 mit 1.216 | – |
| `unwrap_pub` (Wiederherstellung) | 32 | `recovery.go:39` | bleibt, dazu Feld 4 mit 1.216 | – |
| `unwrap_priv` (Schlüsselspeicher) | 32 | `keystore.go:94` | bleibt, dazu ein Feld mit 32 | ML-DSA-Seeds je 32 |
| `MaxGenerations` | 1.024 | `store/records.go:24` | Entscheidung E6 | Entscheidung |
| `MaxUserFile` (= `translog.MaxContent`) | 512 KiB | `store/store.go:22`, `translog/entry.go:64` | höchstens 368 hybride Generationen | höchstens 77 Generationen |
| `rec.MaxRecordSize` | 1 MiB | `rec/rec.go:37` | bleibt | Grenze für Logeinträge |
| `MaxRecordFile` | 64 KiB | `store/store.go:23` | reicht (`epoch.rec` S2 höchstens 48.943 Byte) | prüfen |
| `MaxWrapFile` | 16 KiB | `store/store.go:24` | reicht (etwa 1,7 KiB) | reicht (etwa 5 KiB) |
| `MaxKeystoreSize` | 64 KiB | `keystore.go:37` | reicht | reicht |
| `MaxHeadNote` | 16 KiB | `translog/head.go:52` | bleibt | zu klein |
| `MaxPinFile` | 64 KiB | `translog/verifier.go:312`, `store/records.go:552` | bleibt | zu klein bei vielen Identitäten |
| `MaxKeyFile` (Zeuge) | 512 | `witness/witness.go:233` | bleibt | reicht für einen Seed |

### 1.5 Testvektoren

| Datei | Inhalt | Stufe 1 |
|---|---|---|
| `internal/keys/testdata/derive_vectors.json` | HKDF-Ableitung Ed25519/X25519 aus festen Seeds (10.1) | byte-gleich; neue Vektoren in eine neue Datei |
| `internal/keys/testdata/cert_vectors.json` | `user-gen`, `platform-cert`, `platform-succ` | byte-gleich; ein `user-gen` mit Feld 7 in eine neue Datei |
| `internal/keys/testdata/keystore_vector.json` | Schlüsselspeicher Version 1 | byte-gleich; muss weiter öffnen |
| `internal/keys/testdata/bip39_vectors.json` | Wortliste | unberührt |
| `internal/envelope/testdata/*.gml`, `vectors.json` | Dateien der Version 1.4, Suite 1 | byte-gleich |
| `internal/envelope/testdata/phase0/`, `v12/` | Ablehnungsfälle | byte-gleich |
| `internal/envelope/testdata/hpke/rfc9180_x25519_hkdfsha256_aes256gcm_base.json`, Test `hpke_test.go:19` | Regressionstest der HPKE-Einbindung Suite 1 | byte-gleich; Suite 2 bekommt einen eigenen |
| `internal/rec/testdata/records.json` | kanonische Kodierung | unberührt (`rec` ändert sich nicht) |
| `internal/shamir/testdata/vectors.json` | Shamir | unberührt |

Die Erzeuger (`keys/testdata/gen/main.go`, `envelope/testdata/gen/main.go`) behalten bestehende Dateien, solange sie noch prüfen (`envelope/testdata/gen/main.go:16-21`). Die HPKE-Kapselung zieht ihren flüchtigen Schlüssel aus `crypto/rand` innerhalb von `crypto/hpke` und lässt sich nicht injizieren. Das gilt auch für das hybride KEM: `testingOnlyEncapsulate` und `testingOnlyGenerateKey` (`pq.go:190,200`, `kem.go:233`) sind nicht exportiert. Vektoren der Suite 2 vergleichen deshalb wie heute die deterministischen Teile und entschlüsseln den Rest.

### 1.6 Bewertung: was ein CRQC wann bricht

| Gut | Schutz heute | HNDL? | Begründung |
|---|---|---|---|
| Mails, Metadaten, Begriffslisten, Indexsegmente, Volltextindex, `folders.gml` | HPKE an `content_pub`/`meta_pub` der Epoche (X25519) | **ja** | `content_pub` und `meta_pub` stehen offen in `epoch.rec` und für immer im Log. Ein CRQC berechnet daraus den privaten Schlüssel, ohne dass der Angreifer eine Verpackung braucht. |
| Epochenschlüssel in `members/<id>.wrap`, `recovery.wrap` | HPKE an `unwrap_pub` (X25519) der Generation, offen in `user.rec` | **ja** | dto. Zusätzlich enthält die Verpackung den symmetrischen Indexschlüssel, der sonst nirgends steht. |
| Crypto-Shredding (2.6) | Löschen aller Verpackungen | **wirkt nicht** gegen CRQC bei Suite 1 | Der private Epochenschlüssel ist aus `content_pub` berechenbar. Bei Suite 2 wirkt es weiter, weil der ML-KEM-Teil nicht aus dem öffentlichen Schlüssel folgt. |
| NFS-Verkehr zwischen Client und Server (9.1) | wie Datenverzeichnis | ja | Ein Mitschnitt entspricht einem Abbild der Platte. |
| SMTP ohne TLS (5.1) | keiner | – | Klartext auf dem Weg, unabhängig von PQ. Für später gilt: `crypto/tls` hat X25519MLKEM768. |
| Schlüsselspeicher | Argon2id + AES-256-GCM | nein | symmetrisch; Grover halbiert die Sicherheit nur, AES-256 bleibt ausreichend. |
| Flüchtiger Schlüssel `work/` | AES-256, nur im Speicher | nein | symmetrisch, nie auf der Platte. |
| Seeds, Shamir-Anteile | informationstheoretisch, offline | nein | – |
| Suchmarken | HMAC-SHA256 mit symmetrischem Indexschlüssel | nein, solange der Indexschlüssel geschützt ist | Er steht nur in Verpackungen, siehe oben. |
| Merkle-Baum, Hashes | SHA-256 | nein | Kollisionen bleiben auch mit Quantenrechner sehr teuer. |
| Alle Ed25519-Signaturen | Ed25519 | **nein, Fälschung nur zur Zeit des Angriffs** | Ein CRQC berechnet aus jedem öffentlichen Schlüssel den privaten. Wirkung erst ab diesem Zeitpunkt, siehe unten. |

**Folgen einer Fälschung (Stufe 2):**

- **Benutzer-Root** (`root_pub` in `user.rec`). Der Angreifer signiert eine neue Generation mit eigenem Entpackschlüssel. Andere Mitglieder verpacken beim nächsten Sync die Epochen für ihn (2.2 Punkt 5). Das ist ein Verlust der Vertraulichkeit künftiger und, je nach Freigabe, vergangener Epochen, ausgelöst durch eine Fälschung. Das Transparenzlog macht das sichtbar, verhindert es aber nicht.
- **Plattformidentität und Admin.** Falsche Adresszuordnungen und Zertifikate. Die Identität ist im Client per Pin hinterlegt und lässt sich per Client-Update ersetzen.
- **Ingest.** Gefälschte Metadaten mit beliebiger Empfangszeit. Das betrifft auch den Beweiswert alter Signaturen über die Aufbewahrungsfrist von sechs bzw. zehn Jahren (2.6), weil Metadaten nicht ins Log kommen (PQ-Q15).
- **Log und Zeugen.** Gespaltene Sichten. Ohne Schutz der Zeugensignaturen fällt die Garantie aus 2.7.

---

## 2. Stufe 1: Suite 2 nach 3.5

Suite 2 nach PLAN 3.5: HPKE mit `MLKEM768X25519`, sonst wie Suite 1 (HKDF-SHA256, AES-256-GCM, Ed25519).

### 2.1 Primitive und Größen

| | Suite 1 | Suite 2 | Quelle |
|---|---|---|---|
| KEM | DHKEM(X25519, HKDF-SHA256), 0x0020 | MLKEM768-X25519, 0x647a | `kem.go:137`, `pq.go:20-37` |
| KDF, AEAD von HPKE | HKDF-SHA256 (0x0001), AES-256-GCM (0x0002) | dieselben | `kdf.go:65`, `aead.go:47` |
| öffentlicher Schlüssel | 32 | 1.216 | |
| `enc` | 32 | 1.120 | |
| privater Schlüssel (`Bytes()`) | 32 (Skalar nach RFC 9180 7.1.2) | 32 (Seed) | `kem.go:341`, `pq.go:318` |
| `wrapped_key` | 48 | 48 | |
| Empfängereintrag kodiert | 150 (+4 Listenrahmen) | 1.238 (+4) | 24 Typ + 6 + 21 + 9 + (5+enc) + 53 |
| Empfängerteil mit 4 Einträgen | 650 | 5.002 | 25 Typ + 5 + 4 Anzahl + 4·(4+Eintrag) |

Die Suite ist an den Inhalt gebunden, ohne dass sich `info` oder AAD ändern: Der HPKE-Schlüsselplan enthält die KEM-ID in `suite_id` (`hpke.go:43-44,255`), und beide AAD-Hashes enthalten die Präambel mit dem Suite-Byte (`envelope.go:477-484`). Eine S2-Datei mit auf 1 gesetztem Suite-Byte scheitert damit an Längenprüfung, Entpacken und jedem Block.

### 2.2 Dateiformat `.gml`

- **Präambel:** Suite-Byte 0x02. Formatversion bleibt 0x01, weil sich der Aufbau nicht ändert.
- **Empfängerteil:** gleicher Aufbau, gleiche Feldnummern, gleicher Typ-String `gomail/v1/rec/recipient`. Feste Längen je Suite: `enc` 32 oder 1.120, `wrapped_key` 48. Vorschlag für `envelope`: je Suite ein Schema mit festen Größen. Die Suite steht vor dem Empfängerteil in der Präambel, also wählt der Parser das Schema vor dem Dekodieren. Die S1-Kodierung bleibt byte-gleich, weil 3.6 jede Länge ohnehin mitschreibt.
- **Grenzen (S12):** `MaxRecipients` 4 und `MaxRecipientsSize` 16 KiB bleiben. Vier S2-Einträge belegen 5.002 Byte. S12 ist damit erledigt, sobald die Feldgrößen je Suite in 3.1 stehen (Vorschlag in Abschnitt 6).
- **Inhalt, Trailer, Signatur:** unverändert. Blöcke einer S2-Datei unterscheiden sich trotzdem von S1, weil die AAD die Präambel enthält.
- **Größenzuwachs:** je Empfängereintrag +1.088 Byte. Je Mail sind es etwa 2,2 KB mehr (Mail- und Metadatendatei je ein Eintrag), dazu +1.088 Byte je Begriffsliste (bis 100 Mails) und je Indexsegment. Beim Indexmaß aus MEASUREMENTS (1.000 Mails, 16 Segmente, 193.184 Byte) sind das +17.408 Byte (+9 %), zusammengefasst +1.088 Byte (unter 1 %).
- **API in `envelope` (Vorschlag):** `Suite2` als Konstante. `Recipient.PublicKey` und `RecipientKey.PrivateKey` werden zu `hpke.PublicKey` bzw. `hpke.PrivateKey`. Die Suite wird beim Schreiben ausdrücklich übergeben (etwa `SealOptions.Suite`, 0 wird abgelehnt), und `NewWriter` prüft, dass das KEM jedes Empfängers zur Suite passt (`PublicKey.KEM().ID()`). So wählt nie `envelope` die Suite, sondern immer der Aufrufer aus der signierten `epoch.rec` (Regel 2).

### 2.3 Schlüsselableitung aus dem Seed

Der hybride Entpackschlüssel muss aus dem Seed folgen. Sonst kann `Restore` ihn nicht wiederherstellen, und ein persönliches Postfach ohne Wiederherstellungsempfänger wäre nach Geräteverlust verloren (2.2 „Weil alle Generationen aus dem Seed ableitbar sind …“).

- **Ableitung:** `b = HKDF-Expand(prk, label_hybrid || 0x00 || uint32(gen), 32)` mit demselben `prk` wie heute (`derive.go:32-64`) und einem **neuen Label**. Das neue Label ist Pflicht: Dieselben 32 Byte dürfen nie zugleich X25519- und Hybridschlüssel sein. Vorschlag: `gomail/v1/user/unwrap-mlkem768x25519` (PQ-Q1). Der Seed bleibt gültig, ein `v2` ist nicht nötig, denn das Verfahren (HKDF) ändert sich nicht, nur ein Teilschlüssel kommt dazu (2.2 „Seed-Format“).
- **Umwandlung**, zwei Wege (PQ-Q2):
  - (a) `hpke.MLKEM768X25519().NewPrivateKey(b)`. `b` ist dann der X-Wing-Seed selbst, genau wie heute bei X25519 `ecdh.X25519().NewPrivateKey(b)`. Der Schlüsselspeicher hält diese 32 Byte.
  - (b) `hpke.MLKEM768X25519().DeriveKeyPair(b)`. Das ist eine zusätzliche SHAKE256-Ableitung mit der KEM-ID als Kontext (`pq.go:305-312`). `Bytes()` liefert dann nicht `b`, sondern den abgeleiteten Seed.
  - Beide sind deterministisch und mit `hpke-pq.json` prüfbar: `skRm` → `pkRm` für (a), `ikmR` → `pkRm` für (b). **Empfehlung (a):** Die HKDF-Ausgabe ist schon gleichverteilt, und (a) entspricht der Regel „Umwandlung in Schlüssel“ von Suite 1.
- **Wiederherstellungsempfänger:** dieselbe Ableitung mit `RecoveryGen` = 1 aus dem Seed des Empfängers (`client/recovery.go:56`).
- **Plattform:** keine Änderung (nur Signaturschlüssel).
- **Epochenschlüssel:** zufällig wie bisher. Vorschlag: 32 Byte aus `crypto/rand`, dann `NewPrivateKey`. Das erfüllt „Zufall nur aus `crypto/rand`“ wörtlich und lässt sich in Tests injizieren. `GenerateKey` zöge aus dem internen DRBG (`pq.go:248-252`).
- **Überschreiben:** `hpke.PrivateKey` hält eine Kopie des Seeds und den ML-KEM-Entkapselungsschlüssel. Beide lassen sich wie `ecdh.PrivateKey` nicht überschreiben. D04 und Nr. 50 der Liste nach M1 gelten entsprechend (PQ-Q13).

### 2.4 Datensätze mit öffentlichen Schlüsseln

| Datensatz | Änderung (Vorschlag) | S1 byte-gleich? | Größe |
|---|---|---|---|
| `user-gen` (`keys/cert.go:114-121`) | neues optionales Feld 7 `unwrap_hybrid_pub` (fest 1.216), mitsigniert (signiert wird ohne Feld 6, Feld 7 ist also enthalten). Feld 3 (X25519) bleibt Pflicht, weil Suite-1-Epochen weiter für die Generation verpackt werden (Regel 2, 2.11). Jede Generation, die ein Client ab Stufe 1 erzeugt, trägt Feld 7. | ja (Feld fehlt) | 197 → 1.418 Byte |
| `user.rec` (`store/user.go:21-26`) | keine Feldänderung; Grenze siehe E6 | ja | heute 1.024 Generationen = 201 KiB; mit Feld 7 höchstens 368 Generationen in 512 KiB |
| `epoch.rec` (`store/epoch.go:95-109`) | Felder 6, 7 mit variabler Länge im Schema (`MaxLen` 1.216), dazu in `Epoch.check` die genaue Länge je Feld 5: 32 bei Suite 1, 1.216 bei Suite 2. Die Suite steht im selben Datensatz, ein eigenes Schema je Suite ginge nur mit Vorab-Lesen von Feld 5. | ja | Maximalfall S2 (64 Mitglieder, 1.024 `discards`) 48.943 Byte < 64 KiB |
| `epoch-keys` (`store/records.go:48-54`) | Schema unverändert (beide Seeds 32 Byte); Bedeutung je Suite der Epoche; `DecodeEpochKeys` bekommt die Suite. `Matches` vergleicht die abgeleiteten öffentlichen Schlüssel mit `epoch.rec` und bindet damit die Deutung. | ja | 166 Byte |
| `recovery-pub` (`store/recovery.go:37-41`) | neues optionales Feld 4 `unwrap_hybrid_pub` (1.216). Der Fingerabdruck ändert sich, ein Mitglied bestätigt neu (K3 Punkt 3). | ja | 122 → 1.343 Byte |
| `keystore-content` (`keys/keystore.go:91-95`) | Feld 4 `unwrap_hybrid` (32). Vorschlag: `KeystoreVersion` 2 mit Feld 4 als Pflicht; Version 1 wird weiter gelesen (Vektor). Eine eigene Version gibt alten Clients eine klare Meldung statt „unbekanntes Feld“. | ja (v1) | +37 Byte |
| Plattformdatensätze, Pin, Zeugen | keine | ja | – |

Signaturdomänen ändern sich in Stufe 1 nicht. Es gibt keinen neuen signierten Typ.

### 2.5 Schlüsselspeicher

Der Schlüsselspeicher hält Identität, X25519-Entpackschlüssel und hybriden Entpackschlüssel der aktuellen Generation (2.4). Ein Schlüsselspeicher der Version 1 (Generation ohne Feld 7) bleibt gültig, bis der Benutzer eine neue Generation erzeugt. `Open` prüft beide Entpackschlüssel gegen `user.rec`, wie heute in `client/client.go:781`.

### 2.6 Wiederherstellung

- **Aus dem Seed** (`client/restore.go:118-125`, `devicelost.go:441-448`): Für jede Generation werden beide Entpackschlüssel abgeleitet und gegen `user.rec` geprüft, der hybride nur, wo Feld 7 existiert.
- **Shamir:** unverändert, es geht um den Seed.
- **Wiederherstellungsempfänger:** Sein Seed liegt offline. Für Suite 2 muss der Verwahrer ihn einmal eingeben, damit `recovery-pub` Feld 4 bekommt. Danach bestätigt ein Mitglied den neuen Fingerabdruck. Das ist ein Wechsel des Empfängers mit Grund `recovery-changed`. Hinweis: Die `recovery`-Befehle hängen an Q1 und sind nicht gebaut (AUDIT 1.3); die API in `client/recovery.go` existiert.

### 2.7 Zeremonie

Keine Änderung in Stufe 1. Die Plattform hat nur Signaturschlüssel (2.3 der Spezifikation; `internal/ceremony` importiert kein `crypto/ecdh`).

### 2.8 Server (Ingest)

- `ingest` verschlüsselt Mail, Metadaten und Begriffslisten für die Schlüssel der Epoche (`delivery.go:413,710,772`). Die Suite übernimmt er aus `e.Suite` der signierten `epoch.rec`, nie aus eigener Wahl (Regel 2). `job.metaPub` und `batch.metaPub` (`queue.go:25,41`) werden zu `hpke.PublicKey`.
- `store.DecodeEpoch` muss Suite 2 annehmen (`epoch.go:136`). Ein Server ohne Stufe 1 lehnt eine S2-Epoche ab und damit jede Mail für dieses Postfach (fail closed). Voraussichtlich antwortet er 451, der Absender stellt später erneut zu. Das ist in P4 zu prüfen.
- Ingest-Signaturen und Selbstprüfung (`selfcheck.go`) bleiben Ed25519.
- Kosten: eine ML-KEM-768-Kapselung je Empfängereintrag (Mail, Metadaten, Begriffsliste). Gemessen ist das nicht; P7 misst es mit der Messumgebung aus Auftrag 12.

### 2.9 Suche und Index

Kein Algorithmus ändert sich. Suchmarken bleiben HMAC-SHA256 mit dem symmetrischen Indexschlüssel aus der Verpackung. `pending/`, Indexsegmente, `fulltext.gml` und `folders.gml` werden für `meta` der Epoche verschlüsselt und gehen damit automatisch in Suite 2 über.

### 2.10 Transparenzlog

- Algorithmen bleiben (SHA-256-Baum, Ed25519-Köpfe).
- Einträge werden größer (`user.rec`, `epoch.rec`). `translog.MaxContent` = `store.MaxUserFile` (`entry.go:64`) bleibt die Grenze; dazu E6.
- Der Prüfindex speichert das Urteil über jeden Eintrag nur einmal (`translog/doc.go:723-733`). Ein Client ohne Stufe 1 würde einen `user.rec` mit Feld 7 als ungültig vermerken. Vorschlag: `stateVersion` (`translog/state.go:102`) erhöhen, damit jeder Client nach dem Update seinen Index aus Eintrag 0 neu aufbaut (PQ-Q11).
- Der Server prüft Einträge mit `store.DecodeUser`/`DecodeEpoch` (`entry.go:246,252`). Er muss deshalb vor dem ersten Client mit Stufe 1 aktualisiert sein (2.14).

### 2.11 Regeln 1 bis 4 aus 3.5

| Regel | heute | Stufe 1 |
|---|---|---|
| 1 Nur bekannte Suiten | genau Suite 1 | **ändert sich:** Suiten 1 und 2; jede andere Nummer wird abgelehnt |
| 2 Datei-Suite = Epochen-Suite | `Open` (`open.go:140`), `client/read.go:254,660`, `devicelost.go:1362` | bleibt. Folge: Eine Verpackung für eine S2-Epoche ist eine S2-Datei und braucht einen hybriden Entpackschlüssel. Eine Verpackung für eine S1-Epoche bleibt X25519, auch für eine neue Generation. Das kostet nichts, weil die S1-Epoche über `content_pub` ohnehin angreifbar ist (1.6). |
| 3 Suite steigt nie | `CheckSuiteTransition` (`envelope.go:134`), `store/chain.go:118` | bleibt. `prev` ist der Kopf der Kette einschließlich verworfener Epochen (`chain.go:103`). Nach einer S2-Epoche, auch einer später verworfenen, gibt es keine S1-Epoche mehr. Ein Mitglied ohne hybriden Schlüssel kann danach nicht mehr aufgenommen werden, bis es eine hybride Generation hat. |
| 4 Kein Rückfall | strukturell (Parser lehnt ab) | bleibt |
| neu 5 (Vorschlag) | – | Eine Epoche mit Suite 2 nennt nur Empfänger (Mitglieder mit ihrer Generation, Wiederherstellungsempfänger, später Vertretungen), deren genannte Generation bzw. `recovery-pub` einen hybriden Entpackschlüssel hat. Der Client prüft das beim Anlegen und beim Prüfen der Kette. |
| neu 6 (Vorschlag) | – | Wer eine Epoche anlegt, wählt die höchste Suite, die alle Empfänger dieser Epoche können (E4). |

**Herabstufung durch Zurückhalten.** Ein Server könnte einem Client den neuen `user.rec` eines Mitglieds vorenthalten. Dann legt der Client länger S1-Epochen an. Das ist eine Verzögerung, kein Bruch, und durch die Aktualitätsgrenze von 24 Stunden (2.3) begrenzt.

### 2.12 Suite 1 bleibt lesbar

- Kein bestehendes Feld ändert Nummer, Typ-String oder Bedeutung. Neue Felder sind optional. Wo Längen künftig von der Suite abhängen, bleibt die S1-Kodierung byte-gleich, weil 3.6 jede Länge mitschreibt.
- Die Vektoren aus 1.5 bleiben byte-gleich. Neue Vektoren kommen in **neue** Dateien (etwa `keys/testdata/derive_vectors_hybrid.json`, `envelope/testdata/suite2/`). Ein Anhängen an bestehende JSON-Dateien würde deren Bytes ändern.
- `rec` und `shamir` ändern sich nicht. `keys` und `envelope` ändern sich nur additiv. Das braucht trotzdem die Erlaubnis für Phase 0 (P1, P2).
- Vor jedem Commit von P1 bis P6 werden die Vektoren aus 1.5 auf Byte-Gleichheit geprüft (`00-vorgaben.md`).

### 2.13 Wechsel auf Suite 2 und Umgang mit Generationen

**Voraussetzung je Benutzer.** Eine Generation mit Feld 7. Bestehende Generationen haben keins und können keins bekommen: Das Zertifikat ist mit dem Root signiert, und der hybride Schlüssel folgt aus dem Seed. Jeder Benutzer muss also **einmal den Seed eingeben** und eine neue Generation g+1 erzeugen. Nach 2.2 Punkt 2 widerruft sie g. Wege in E5; Empfehlung: Der vorhandene Ablauf von `device lost` (`client/devicelost.go:57-147`) mit eigenem Befehlsnamen. Er ist gebaut, getestet und wiederaufsetzbar. Er
- stellt alle Dateien neu aus, die g signiert hat;
- legt in jedem Postfach eine sofortige Epoche `generation-revoked` an, die den Vorrat verwirft;
- legt den Vorrat neu an.

Andere Mitglieder verpacken beim nächsten Sync für g+1 neu (2.2 Punkt 5). Weitere eigene Geräte des Benutzers brauchen danach ebenfalls den Seed, wie nach `device lost`.

**Wechsel je Postfach ohne neuen Grund.** Nach Regel 6 bekommt jede neu angelegte Epoche die höchste Suite, die alle ihre Empfänger können. Rüstet das letzte Mitglied ohne hybriden Schlüssel auf, ist seine Epoche `generation-revoked` die erste S2-Epoche. Sie verwirft den S1-Vorrat, und der neue Vorrat entsteht in Suite 2. Fehlt nur noch der Wiederherstellungsempfänger, ist die Epoche `recovery-changed` (mit neuem `recovery-pub`) die erste S2-Epoche. Die Liste der Gründe in 2.4 bleibt unverändert.

**Ablauf für ein Postfach mit Mitgliedern A und B:**
1. Server und alle Clients haben Stufe 1 (2.14).
2. A rüstet auf: g_A+1 mit Feld 7. Im Postfach entsteht eine S1-Epoche `generation-revoked`, weil B noch keinen hybriden Schlüssel hat.
3. B rüstet auf: g_B+1. Die Epoche `generation-revoked` ist jetzt S2, der Vorrat wird in S2 neu angelegt.
4. Ab ihrem Beginn verschlüsselt der Server neue Mails nach Suite 2. Alte Epochen bleiben S1 und werden für die neuen Generationen weiter als S1 verpackt.

**Alte Generationen.** Generationen ohne Feld 7 bleiben gültig, bis sie widerrufen sind. Sie können nur S1-Epochen empfangen.

**Altbestand.** Bis zum Beginn der ersten S2-Epoche bleibt alles HNDL-ausgesetzt (1.6), auch danach alles, was vorher gespeichert wurde. Eine Neuverschlüsselung alter Mails ist im heutigen Modell nicht möglich:
- Dateien sind unveränderlich (3.1).
- Eine S1-Epoche hat keinen S2-Schlüssel.
- Die Ingest-Signatur deckt den SHA-256 der Mail-Datei (7). Eine neu verschlüsselte Mail verlöre sie.

Siehe E7.

### 2.14 Einführungsreihenfolge

Alte Programme lehnen Suite 2, Feld 7 in `user-gen`, Feld 4 in `recovery-pub` und Schlüsselspeicher der Version 2 ab (unbekannte Werte, 3.3 „Grenzen für den Parser“, Regel 4). Deshalb:
1. Server mit Stufe 1 (Lesen und Schreiben S2, Prüfung von Logeinträgen mit Feld 7).
2. Alle Clients mit Stufe 1. Sie lesen S2 und erzeugen neue Generationen mit Feld 7.
3. Erst dann die erste S2-Epoche.

Wie ein Client vor Schritt 3 weiß, dass Server und alle Mitglieder so weit sind, ist offen (PQ-Q5). Im PoC mit einem Betreiber genügt die Reihenfolge der Auslieferung. Bricht sie, ist die Folge Nichtverfügbarkeit (fail closed: der Server antwortet 451, ein alter Client zeigt das Postfach nicht), kein Verlust an Vertraulichkeit.

### 2.15 Restrisiken der Stufe 1

- **Entwurfsstand des KEM.** Go beschreibt `MLKEM768X25519` als „from draft-ietf-hpke-pq“ (`pq.go:39-40`). Gespeicherte S2-Dateien hängen an genau dieser Konstruktion (Kombinierer, ID 0x647a). Ändert eine spätere Go-Version sie mit dem fertigen Standard, wären gespeicherte Dateien nicht mehr lesbar. Ein eigener fester S2-Vektor, der bei jedem Wechsel der Werkzeugkette entschlüsselt wird, macht das sofort sichtbar (PQ-Q4).
- Kein Vektor für (0x647a, HKDF-SHA256, AES-256-GCM) in der Standardbibliothek (PQ-Q3).
- Signaturen bleiben Ed25519 (Abschnitt 3).

---

## 3. Stufe 2: Signaturen

### 3.1 Wege

| Weg | Beschreibung | Für | Gegen |
|---|---|---|---|
| (a) | hybrid Ed25519 + ML-DSA-65 mit `crypto/mldsa`, Go 1.27 | Standardbibliothek, keine neue Abhängigkeit, FIPS 204. Indiz für die API: `x/crypto@v0.58.0/ssh/mldsa.go`. | Mindestversion von Go 1.26 auf 1.27 (PLAN 1 „Grundsätze“). Go 1.27 ist hier nicht installiert und nicht geprüft (PQ-Q9). Die Verbindung zweier Signaturen ist eine eigene Konstruktion (PQ-Q10). |
| (b) | dasselbe mit einer Fremdbibliothek unter Go 1.26, etwa `github.com/cloudflare/circl` | sofort verfügbar | widerspricht PLAN 1 und `00-vorgaben.md` (nur `x/crypto`, `x/mod`, `x/text`); zusätzlicher Prüfaufwand; nicht vom Go-Team gepflegt; Version und API hier nicht geprüft |
| (c) | vorerst nur Stufe 1 | kein Umbau aller Signaturformate; die Bedrohung wirkt erst ab einem CRQC | Vertrauensanker müssen hybrid werden, **solange Ed25519 noch sicher ist** (3.4); bis dahin offenes Restrisiko |

**Empfehlung:** jetzt (c), Stufe 2 nach (a), sobald Go 1.27 eingeführt ist (E1, E8). Weg (b) nur, wenn der Auftraggeber Stufe 2 vor Go 1.27 verlangt und die Ausnahme von der Abhängigkeitsregel erteilt.

**Vorschlag zur Konstruktion bei (a):** `sig = Ed25519(m) || ML-DSA-65(m)` mit derselben Nachricht `m` wie heute (Domäne aus 3.7). Gültig nur, wenn beide Teile gelten. Die Länge ist je Datensatz fest, damit kein Teil abgetrennt werden kann. Ob ML-DSA den Kurznamen zusätzlich als `context` bekommt und ob man einer Composite-Vorlage der IETF folgt, ist offen (PQ-Q10). ML-DSA-Schlüssel werden aus 32-Byte-Seeds mit neuen Labels abgeleitet, wie in 2.3. Intern bietet Go 1.26 `NewPrivateKey65(seed)` und `SignDeterministic` (`fips140/mldsa/mldsa.go:154,352`); die öffentliche API von 1.27 ist ungeprüft.

### 3.2 Größen

| | Ed25519 | ML-DSA-65 | hybrid |
|---|---|---|---|
| öffentlicher Schlüssel | 32 | 1.952 | 1.984 |
| Signatur | 64 | 3.309 | 3.373 |
| Seed | 32 | 32 | 2 × 32 |

### 3.3 Folgen

| Bereich | Folge (Rechnung) |
|---|---|
| `.gml`-Trailer | 22 + 6 + 21 + 9 + (5 + 3.373) = 3.436 Byte > `MaxTrailerSize` 1.024. Jede Metadatendatei, Begriffsliste, Verpackung, `folders.gml` und jedes Segment wächst um 3.309 Byte. |
| `user-gen` | 23 + 9 + (5+1.984) + 37 + 13 + 9 + (5+3.373) + (5+1.216) = 6.679 Byte je Generation |
| `user.rec`, Log | Grundlast 5.416 Byte. In 512 KiB passen höchstens 77 Generationen, in `rec.MaxRecordSize` (1 MiB) etwa 156. `MaxGenerations` 1.024 ist so nicht haltbar. |
| `epoch.rec`, `address`, `checkpoint`, `wrap-accept` | je +3.309 Byte; `epoch.rec` bleibt unter 64 KiB (48.943 + 3.309) |
| Zertifikate `platform-cert`, `platform-succ` | +1.952 (Schlüssel) +3.309 (Signatur) |
| Pin | Identitätseintrag 32 + 9 + (5+1.984) + 4 = 2.034 Byte; 256 Identitäten = 520.704 Byte > `MaxPinFile` 64 KiB (heute rund 21 KiB, `translog/doc.go:1063`). In 64 KiB passen etwa 30. Zeugenschlüssel im Pin ebenso. |
| Baumköpfe | Eine Signaturzeile wird Base64 von 4 + 3.373 Byte, also etwa 4,5 KB. Log-Signatur und 16 Zeugen: etwa 77 KB > `MaxHeadNote` 16 KiB (`head.go:52`). `note` kennt nur Ed25519; ein eigener `note.Verifier` ist möglich. Ob das Zeugenformat (Witness Cosigning nach `x/mod/sumdb/note`) eine Variante mit ML-DSA kennt, ist offen (PQ-Q12). |
| HTTP Server–Zeuge | Köpfe und Gegensignaturen größer; Grenzen in `loghttp`/`witness/protocol.go` prüfen |
| Zeremonie | neue Ableitungen (Identität, Admin, Ingest hybrid), neue Pins mit hybriden Identitäten; Nachfolgesignatur hybrid |
| Rechenzeit | Der Server signiert jede Metadatendatei und jede Begriffsliste, der Client prüft jede. Kosten von ML-DSA-65 sind ungemessen. |
| Signaturdomänen | Die Nachricht nach 3.7 kann bleiben. Mit dem Format ändern sich alle signierten Datensätze, also neue Felder oder neue Typen je Datensatz. Das wird in Stufe 2 festgelegt. |

### 3.4 Was davon zeitkritisch ist

Fälschung wirkt erst ab einem CRQC. Die Umstellung der **Vertrauensanker** muss aber davor fertig sein:
- **Benutzer-Root.** Ein hybrider Root muss vom heutigen Ed25519-Root bestätigt werden (Eintrag in `user.rec` mit Root-Signatur), solange Ed25519 sicher ist. Danach beweist eine Ed25519-Signatur nichts mehr. Benutzer, die das versäumen, müssen sich neu registrieren.
- **Plattformidentität.** Kommt per Pin außerhalb der Plattform und kann jederzeit per Client-Update hybrid werden.
- **Zeugen.** Kommen ebenfalls per Pin.

Dafür reicht ein gemeinsamer Termin vor einem realistischen CRQC. Stufe 1 hängt nicht davon ab.

---

## 4. Schnitt in Pakete für Stufe 1

Prüferzahl nach ORCHESTRATION Abschnitt 2: Pakete mit Schlüsseln, Signaturen, Formaten, Epochen, Log oder Prüfregeln im Client bekommen zwei Verifizierer (Spezifikation und Angreifer), alle anderen einen. Jedes Paket hält die festen Vorgaben ein und prüft vor dem Commit die Vektoren aus 1.5 auf Byte-Gleichheit.

| Nr. | Paket | Inhalt | betroffene Dateien | neue Testvektoren | Prüfer | hängt ab von |
|---|---|---|---|---|---|---|
| P0 | Spezifikation 1.5 | Text aus Abschnitt 6 nach den Entscheidungen E1 bis E7; DECISIONS, SPEC-ISSUES (S12 schließen) | `docs/PLAN.md`, `docs/DECISIONS.md`, `docs/SPEC-ISSUES.md` (durch den Orchestrator) | – | 1 | Entscheidungen |
| P1 | `keys` (Phase 0) | Label und Ableitung des hybriden Entpackschlüssels (2.3); `GenerationCert` Feld 7 (Kodierung, Prüfung, Signatur); `Keystore` Version 2 mit Feld 4, Version 1 lesbar; Fuzz-Korpus für `user-gen` mit Feld 7 | `internal/keys/derive.go`, `cert.go`, `keystore.go`, `testdata/gen/main.go`, Tests | neue Dateien: Ableitung hybrid für feste Seeds und Generationen 1 bis 3 (Root-Vektoren unverändert); `user-gen` mit Feld 7; Schlüsselspeicher v2; Regressionstest `NewPrivateKey`/`DeriveKeyPair` gegen `hpke-pq.json` (0x647a) | 2 | P0, Erlaubnis Phase 0 |
| P2 | `envelope` (Phase 0) | `Suite2`; hpke-Schlüssel in `Recipient`/`RecipientKey`; Suite beim Schreiben ausdrücklich; Schema des Empfängerteils je Suite; `Parse` nimmt 1 und 2; Negativtests (S2 mit X25519-Empfänger, S1-Datei mit Suite-Byte 2, `enc` mit falscher Länge, Suite der Datei ≠ Epoche); Fuzzing mit S2-Korpus. Aufrufer nur mechanisch anpassen, S1-Verhalten unverändert. | `internal/envelope/*.go`, `testdata/gen/main.go`; mechanisch `client`, `ingest`, `store`, `testenv` | `testdata/suite2/*.gml` (gleiche Fälle wie S1); HPKE-Regressionsvektor 0x647a aus `hpke-pq.json` (KDF 1, AEAD 3: Entkapseln und `Open`); eigener fester S2-Vektor (PQ-Q4) | 2 | P0, Erlaubnis Phase 0 |
| P3 | `store` | `EpochSchema` Felder 6, 7 je Suite; `Epoch` mit Schlüsseln je Suite; `Epoch.check` Suite 2; `EpochKeys` je Suite, `Matches`; `RecoveryPub` Feld 4, Fingerabdruck; Grenzen nach E6; Kettenprüfung unverändert (Test S1 → S2 → S1 abgelehnt, auch über verworfene Epochen) | `internal/store/epoch.go`, `records.go`, `recovery.go`, `user.go`, `chain.go` (nur Tests); mechanisch Aufrufer | `epoch.rec` S2, `recovery-pub` mit Feld 4 als Testdaten | 2 | P1, P2 |
| P4 | Server: `ingest`, `translog`, `cmd/gomail-server` | Verschlüsselung je Epochen-Suite; `queue` mit hpke-Schlüsseln; Prüfung von Logeinträgen mit Feld 7 und S2-Epochen; `stateVersion` erhöhen; SMTP-Antwort bei unbekannter Suite prüfen | `internal/ingest/delivery.go`, `queue.go`; `internal/translog/state.go`, `entry.go` (Tests); `cmd/gomail-server` | Annahme S2 Ende zu Ende im Test | 2 | P3 |
| P5 | `client`: Suite 2 lesen und Schlüssel | Schlüsselspeicher v2; `keygen` und jede neue Generation mit Feld 7; `Restore`/`seedGenerations` leiten beide Entpackschlüssel ab; `currentGeneration` liefert beide; Verpacken je Epochen-Suite; Lesen von S2-Dateien; `RecoveryKeygen` mit Feld 4. Noch keine S2-Epoche anlegen. | `internal/client/keygen.go`, `restore.go`, `devicelost.go`, `members.go`, `mailbox.go`, `recovery.go`, `read.go`, `index.go`, `flags.go`; `internal/testenv` | – (Szenarien) | 2 | P3 |
| P6 | `client`: Wechsel | Regel 6 in `createEpoch`/`prepareMailbox`; Regel 5 beim Anlegen und in der Kettenprüfung; Aufrüsten nach E5; Warnung, solange Mitglieder nicht aufgerüstet haben; Befehl in `gomailctl` | `internal/client/mailbox.go`, `members.go`, `devicelost.go`; `cmd/gomailctl` | – (Szenarien: A, B aus 2.13; Mitglied ohne hybriden Schlüssel nach dem Wechsel; Wiederherstellungsempfänger) | 2 | P4, P5 |
| P7 | Betrieb, Messung, Abnahme | RUNBOOK (Aufrüsten, Reihenfolge 2.14); `inspect` zeigt Suite und Schlüssellängen; e2e und Zwei-Maschinen-Test mit gemischtem Postfach; Messung Größe und Durchsatz S1 gegen S2 | `docs/RUNBOOK.md`, `docs/MEASUREMENTS.md`, `internal/e2e`, `internal/bench`, `scripts/two-host-test.sh`, `internal/client/inspect.go` | – | 1 | P6 |

**Reihenfolge und Wellen:**
1. P0.
2. P1 und P2 parallel. Sie hängen nicht voneinander ab; beide ändern Aufrufer nur mechanisch. Zusammenführen in der Reihenfolge P1, P2.
3. P3.
4. P4 und P5 parallel. Zusammenführen in der Reihenfolge P4, P5.
5. P6.
6. P7.

Nach jeder Zusammenführung laufen `go vet ./...`, `go test -race ./...` und `GOARCH=386 go test ./...`. P1, P2 und P3 ändern Formate und müssen vor P4 und P5 zusammengeführt sein. Erst P6 legt S2-Epochen an. Bis dahin ist das Verhalten im Betrieb unverändert (2.14).

---

## 5. Entscheidungen für den Auftraggeber

### E1 Werkzeugkette
- **Wege:** (a) Stufe 1 auf Go 1.26.10, Stufe 2 später mit Go 1.27; (b) sofort Go 1.27 für beides; (c) Go 1.26 und eine Fremdbibliothek für ML-DSA.
- **Empfehlung:** (a). Stufe 1 braucht nur Go 1.26 (0.1). Go 1.27 ist hier nicht geprüft. (c) verletzt die Abhängigkeitsregel.

### E2 Hybrid oder rein
- **Wege:** Schlüsseleinigung (a) hybrid MLKEM768-X25519 (0x647a, wie in 3.5) oder (b) rein ML-KEM-768 (0x0041) bzw. ML-KEM-1024 (0x0042), beide in Go 1.26.10 vorhanden (`kem.go:56-59`). Signaturen später (a) Ed25519 + ML-DSA-65 oder (b) rein ML-DSA.
- **Empfehlung:** beides hybrid. Schutz bleibt, wenn eines der beiden Verfahren fällt. Für die Schlüsseleinigung kostet das nur 32 Byte mehr, und 3.5 sieht es schon vor.

### E3 Parametersätze
- **Wege:** ML-KEM-768 (Kategorie 3) oder ML-KEM-1024 (Kategorie 5; in Go hybrid nur mit P-384, `MLKEM1024P384`, kein X25519). Später ML-DSA-44, -65 oder -87.
- **Empfehlung:** ML-KEM-768 in X-Wing und ML-DSA-65. Eine Kategorie-5-Variante mit X25519 gibt es in Go 1.26.10 nicht; ML-KEM-1024 vergrößert die Kapselung um 44 % (1.568 statt 1.088 Byte) und den öffentlichen Schlüssel um 32 % (1.568 statt 1.184 Byte).

### E4 Zeitpunkt des Wechsels bestehender Postfächer
- **Wege:**
  - (a) automatisch: Die nächste neu angelegte Epoche nimmt die höchste Suite aller Empfänger (Regel 6, 2.13). Der Wechsel kommt sofort mit dem letzten Aufrüsten.
  - (b) erst mit der nächsten regulären Epoche, also bis zu drei Monate später wegen des Vorrats.
  - (c) nur auf ausdrücklichen Befehl je Postfach.
  - Zusatzfrage: Was gilt für Mitglieder, die nie aufrüsten? Das Postfach bleibt dann S1 oder sie werden nach einer Frist entfernt.
- **Empfehlung:** (a). Dazu eine deutliche Warnung im Client, solange ein Postfach wegen eines Mitglieds S1 bleibt. Kein automatisches Entfernen, das entscheidet der Auftraggeber.

### E5 Weg zum hybriden Entpackschlüssel je Benutzer
- **Wege:**
  - (a) neue Generation über den Ablauf von `device lost`, unter eigenem Befehlsnamen;
  - (b) neuer, vom Root signierter Datensatz, der einer bestehenden Generation einen hybriden Schlüssel hinzufügt. Das bringt einen neuen Kurznamen, einen neuen Logeintrag und neue Prüfregeln;
  - (c) warten, bis Benutzer ohnehin neue Generationen erzeugen.
- **Empfehlung:** (a). Gebaut, getestet, keine neue Signaturdomäne.
- **Kosten:**
  - Jeder Benutzer gibt einmal den Seed ein.
  - Jedes Aufrüsten erzeugt in jedem Postfach eine sofortige Epoche.
  - Weitere eigene Geräte brauchen danach den Seed.
- (c) schließt die HNDL-Lücke nie zuverlässig. Name und Text des Befehls sind eine Produktentscheidung.

### E6 Grenzen in 3.1 und für Datensätze
- **Wege für 3.1:** 4 Empfänger und 16 KiB beibehalten (reicht, 5.002 Byte) oder anheben.
- **Wege für `user.rec`:**
  - (a) `MaxGenerations` 1.024 und `MaxUserFile` 512 KiB beibehalten. Effektiv sind dann höchstens 368 Generationen mit Feld 7 möglich. Der Client prüft die Größe vor `ReplaceUser` und meldet einen eigenen Fehler.
  - (b) `MaxGenerations` auf 256 senken (356 KiB).
  - (c) `MaxUserFile` anheben. Das geht höchstens bis knapp unter `rec.MaxRecordSize` (1 MiB, Phase 0) und verdoppelt die Prüfkosten je Eintrag (`translog/doc.go:730-733`).
- **Empfehlung:** 3.1 unverändert, für `user.rec` (a). Bestehende Daten bleiben gültig. 368 Geräteverluste je Benutzer sind kein realistischer Fall.

### E7 Altbestand und Aussage zu Crypto-Shredding
- **Wege:** (a) hinnehmen und dokumentieren: Daten vor dem Wechsel bleiben gegen HNDL ungeschützt, und Crypto-Shredding wirkt bei S1-Epochen nicht gegen einen CRQC. (b) Ein eigenes Konzept zur Neuverschlüsselung alter Epochen. Es braucht neue Regeln für die Ingest-Signatur und den Hash der Mail-Datei (Abschnitt 7 der Spezifikation) und ist ein eigenes Vorhaben.
- **Empfehlung:** (a) mit einem Satz in 2.6 und 8. Wer heute schon kopiert hat, behält die Kopie ohnehin. (b) schützt nur gegen künftiges Kopieren und lohnt sich erst nach einer Bewertung der Aufbewahrungspflichten.

### E8 Stufe 2
- **Wege:** (a), (b), (c) aus 3.1.
- **Empfehlung:** jetzt (c). (a) mit Go 1.27 als eigenes Vorhaben, mit einem festen Termin für hybride Vertrauensanker (3.4). Die neuen Grenzen aus 3.3 werden dort entschieden.

---

## 6. Vorschlag für den Spezifikationstext (Version 1.5)

Nur Vorschlag. `docs/PLAN.md` ändert P0 nach den Entscheidungen. Werte in spitzen Klammern hängen an offenen Fragen.

**Kopf**

> Version 1.5, Stand: <Datum> (Änderungen in Abschnitt 17)

**2.1 Überblick** (Baum, Postfach-Epoche)

> ```
> Postfach-Epoche (zufällig erzeugt, für jedes Mitglied verpackt)
> ├── content                      Suite 1: X25519, Suite 2: MLKEM768-X25519, für Mails
> ├── meta                         Suite 1: X25519, Suite 2: MLKEM768-X25519, für Metadaten und Begriffslisten
> └── index                        symmetrisch, für Suchmarken
> ```

**2.2 Tabelle der Teilschlüssel**, neue Zeile:

> | Entpacken hybrid | `<gomail/v1/user/unwrap-mlkem768x25519>` | ja | MLKEM768-X25519 | Schlüsselspeicher des Geräts |

**2.2 Umwandlung in Schlüssel**, ergänzt:

> Für MLKEM768-X25519 werden die 32 Byte als privater Schlüssel an `hpke.MLKEM768X25519().NewPrivateKey` übergeben (X-Wing-Seed). <Alternative nach PQ-Q2: an `DeriveKeyPair`.>

**2.2 Generationen**, neuer Punkt 6:

> 6. Jede Generation, die ab Version 1.5 entsteht, trägt neben dem X25519-Entpackschlüssel einen hybriden Entpackschlüssel (Feld 7 des Generationszertifikats). Generationen ohne ihn bleiben gültig, können aber nur für Epochen der Suite 1 verpackt werden. Wer für Suite 2 aufrüstet, erzeugt mit dem Seed eine neue Generation nach Punkt 2; es gelten Punkte 3 bis 5.

**2.2 Registrierung**, JSON ergänzt:

> `"unwrap_hybrid_pub": "<mlkem768x25519, base64>"` in jeder Generation ab Version 1.5

**2.4 Postfach-Epochen**, Schlüsselliste:

> - `content`: Schlüsselpaar für Mails, X25519 bei Suite 1, MLKEM768-X25519 bei Suite 2
> - `meta`: dasselbe für Metadaten und Begriffslisten

**2.4 Verpackung für Mitglieder**, ergänzt:

> Die Verpackung ist eine Datei in der Suite ihrer Epoche. Bei Suite 1 ist sie für den X25519-Entpackschlüssel verpackt, bei Suite 2 für den hybriden. Für den Wiederherstellungsempfänger gilt dasselbe mit den Schlüsseln aus `recovery-pub`.

**2.6 Löschen**, neuer Absatz:

> Gegen einen Angreifer mit einem Quantenrechner, der X25519 bricht, wirkt Crypto-Shredding nur bei Epochen der Suite 2. Bei Suite 1 lässt sich der private Epochenschlüssel aus dem öffentlichen in `epoch.rec` berechnen.

**3.1 Präambel und Empfängerteil:**

> Präambel 6 Byte "GOML" || Formatversion (0x01) || Suite (0x01 oder 0x02)
>
> **Empfängerteil:** Liste von 1 bis 4 Einträgen mit `type`, `id`, `gen`, `enc` (HPKE-Kapselung) und `wrapped_key`. Die Längen hängen von der Suite in der Präambel ab: `enc` 32 Byte bei Suite 1, 1.120 Byte bei Suite 2; `wrapped_key` 48 Byte bei beiden. Vier Einträge belegen bei Suite 2 5.002 Byte, die Grenze von 16 KiB bleibt.

**3.2 Verpacken des Dateischlüssels**, erster Absatz:

> … HPKE nach RFC 9180 im Base-Modus mit der KEM der Suite: DHKEM(X25519, HKDF-SHA256) bei Suite 1, MLKEM768-X25519 (KEM-ID 0x647a, `hpke.MLKEM768X25519`) bei Suite 2; KDF HKDF-SHA256 und AEAD AES-256-GCM bei beiden. `info` und AAD sind für beide Suiten gleich; die Suite ist über die KEM-ID im Schlüsselplan und über die Präambel in der AAD gebunden.

**3.2 Ungültige öffentliche Schlüssel**, ergänzt:

> Bei Suite 2 werden öffentliche Schlüssel und Kapselungen falscher Länge, ein ungültiger ML-KEM-Schlüssel und ein X25519-Teil kleiner Ordnung abgelehnt. Jeder Fehler aus `crypto/hpke` führt zum Abbruch.

**3.5 Algorithmen-Suite**, Tabelle:

> | 2 | HPKE mit `MLKEM768X25519` (hybrid, KEM-ID 0x647a) | HKDF-SHA256 | AES-256-GCM | Ed25519 |

und die Regeln:

> 1. Es gibt die Suiten 1 und 2. Jede andere Nummer wird abgelehnt.
> 2. (unverändert)
> 3. (unverändert) Das gilt auch über verworfene Epochen hinweg.
> 4. (unverändert)
> 5. Eine Epoche mit Suite 2 nennt nur Empfänger, deren genannte Generation bzw. deren `recovery-pub` einen hybriden Entpackschlüssel hat. Der Client prüft das beim Anlegen und beim Prüfen der Kette.
> 6. Wer eine Epoche anlegt, gibt ihr die höchste Suite, die alle ihre Empfänger können. <nach E4>

**8 Bedrohungsmodell**, neue Zeile:

> | Angreifer kopiert heute verschlüsselte Daten und bricht sie später mit einem Quantenrechner | ja | Suite 2 für alle Epochen ab dem Wechsel; Daten aus Epochen der Suite 1 bleiben ungeschützt |

**10.1 Pflichttests**, ergänzt:

> - HKDF-Ableitung zum hybriden Entpackschlüssel aus festen Seeds
> - `crypto/hpke` mit MLKEM768-X25519 gegen die Vektoren aus draft-ietf-hpke-pq (Regressionstest), dazu ein fester eigener Vektor der Suite 2
> - Negativtests: Datei der Suite 2 mit X25519-Empfänger, Kapselung falscher Länge, Epoche der Suite 2 mit einem Empfänger ohne hybriden Schlüssel, Suite 1 nach Suite 2 auch über verworfene Epochen

**17 Änderungen in Version 1.5** (neue Tabelle):

> | Punkt | Änderung | Abschnitt | Auswirkung auf den Code |
> |---|---|---|---|
> | Auftrag 50, S12 | Suite 2 eingeführt, Feldgrößen des Empfängerteils je Suite | 3.1, 3.2, 3.5 | `envelope`: Suite 2, Schemata je Suite, neue Vektoren; bestehende byte-gleich |
> | Auftrag 50 | hybrider Entpackschlüssel je Generation, Feld 7 in `user-gen` | 2.2 | `keys`: Ableitung, Zertifikat, Schlüsselspeicher Version 2 |
> | Auftrag 50 | Epochenschlüssel je Suite, Regeln 5 und 6 | 2.4, 3.5 | `store`, `ingest`, `client` |
> | Auftrag 50 | `recovery-pub` mit hybridem Schlüssel | 2.4 | `store`, `client` |
> | Auftrag 50 | Grenzen von Crypto-Shredding gegen einen Quantenrechner | 2.6, 8 | keine |

---

## 7. Offene Fragen

| Nr. | Frage | Stand |
|---|---|---|
| PQ-Q1 | Genauer Text des neuen Labels für den hybriden Entpackschlüssel | Vorschlag `gomail/v1/user/unwrap-mlkem768x25519` (2.3) |
| PQ-Q2 | `NewPrivateKey` oder `DeriveKeyPair` für die Ableitung | Empfehlung `NewPrivateKey` (2.3); beides deterministisch und prüfbar |
| PQ-Q3 | Gibt es für (0x647a, HKDF-SHA256, AES-256-GCM) einen veröffentlichten Vektor? In `hpke-pq.json` von Go 1.26.10 nicht. Ob draft-ietf-hpke-pq einen hat, ist hier nicht geprüft. | Bis dahin Regressionstest mit (0x647a, 1, 3) plus eigener fester Vektor |
| PQ-Q4 | Kann sich `MLKEM768X25519` in einer späteren Go-Version ändern, wenn der Entwurf zum Standard wird? Gespeicherte Dateien hängen daran. | Fester Vektor erkennt das bei jedem Wechsel der Werkzeugkette; eine Zusage dazu liegt nicht vor |
| PQ-Q5 | Woran erkennt ein Client, dass Server und alle Mitglieder Stufe 1 haben, bevor er eine S2-Epoche anlegt (2.14)? Ein Pin-Feld wäre eine Formatänderung. | Im PoC: Auslieferungsreihenfolge |
| PQ-Q6 | Wiederherstellungsempfänger: Ablauf zum Aufrüsten, solange die `recovery`-Befehle an Q1 hängen | API vorhanden, Befehle nicht gebaut |
| PQ-Q7 | Vertretungen (Q6, `MemberDelegate`): gleiche Regel 5 | nicht gebaut |
| PQ-Q8 | Soll ein neues Mitglied mit Zugriff auf alte S1-Epochen diese weiter als S1 (X25519) verpackt bekommen? Nach Regel 2 ja; der Schutz ändert sich nicht, weil die Epoche über `content_pub` ohnehin angreifbar ist. | Vorschlag: ja, Regel 2 unverändert |
| PQ-Q9 | API und Verfügbarkeit von `crypto/mldsa` in Go 1.27; Version von `x/crypto` (Auftrag nennt v0.60.0, `go.mod` hat v0.58.0) | hier nicht prüfbar; Indiz in `x/crypto@v0.58.0/ssh/mldsa.go` |
| PQ-Q10 | Aufbau der hybriden Signatur (Verkettung, `context`, Composite-Vorlage der IETF) | Stufe 2 |
| PQ-Q11 | Prüfindex des Logs neu aufbauen über `stateVersion` | Vorschlag P4 |
| PQ-Q12 | Zeugenformat mit ML-DSA, Größe der Köpfe | Stufe 2 |
| PQ-Q13 | D04 auf hybride private Schlüssel ausdehnen | Vorschlag DECISIONS |
| PQ-Q14 | Ausgabe von `gomailctl inspect` für S2 (Schlüssellängen, Suite) | P7 |
| PQ-Q15 | Beweiswert alter Ingest-Signaturen über die Aufbewahrungsfrist, wenn Ed25519 später fällt | Frage an den Auftraggeber; Metadaten kommen nicht ins Log |
| PQ-Q16 | Liste der Gründe in 2.4: Reicht es, dass der Wechsel mit `generation-revoked` bzw. `recovery-changed` kommt (2.13), oder ist ein eigener Grund gewünscht (Formatänderung)? | Vorschlag: kein neuer Grund |
