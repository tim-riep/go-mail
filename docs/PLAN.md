# go-mail: Proof of Concept

Version 1.5, Stand: 08.12.2026 (Änderungen in den Abschnitten 13 bis 17)

go-mail ist der erste Baustein der Go-Business-Cloud. Der PoC nimmt Mails per SMTP an und legt sie als einzelne, immer verschlüsselte Dateien in einem Dateisystem ab. Der Server kann Mails empfangen, ablegen und für die Suche vorbereiten, hält aber zu keinem Zeitpunkt einen Schlüssel, mit dem er gespeicherte Daten lesen könnte.

---

## 1. Ziele und Abgrenzung

### Ziele des PoC

1. Mails per SMTP annehmen (ohne TLS) und verschlüsselt ablegen
2. Schlüsselhierarchie für Benutzer, Postfächer und Plattform umsetzen
3. Persönliche und geteilte Postfächer mit Zeitabschnitten (Epochen)
4. Suche über verschlüsselte Suchmarken, ohne Schlüssel auf dem Server
5. Messen, was die Verschlüsselung an Durchsatz kostet

### Nicht Teil des PoC

- TLS, STARTTLS und SMTP-Anmeldung (Submission)
- Versand an fremde Server
- IMAP, Webmail, HTTP-API
- SPF, DKIM, DMARC
- echte Spam- und Virenprüfung (nur als Schnittstelle mit Platzhalter)
- Sortierregeln
- Kalender, Kontakte, Dateien

### Grundsätze

- Jede Datei im Datenverzeichnis ist verschlüsselt. Ausnahmen sind ausschließlich öffentliche Schlüssel, Signaturen und die Zuordnung von Adressen zu Postfächern.
- Klartext einer Mail existiert nur im Arbeitsspeicher, nur während des Empfangs und auf dem Gerät des Benutzers.
- Kein Wurzelschlüssel wird im Betrieb verwendet. Verwendet werden immer nur abgeleitete oder zertifizierte Teilschlüssel.
- Keine externen Abhängigkeiten außer `golang.org/x/crypto`, `golang.org/x/mod` und `golang.org/x/text`. Alles andere wird mit der Go-Standardbibliothek umgesetzt. Mindestversion ist **Go 1.27**, weil erst diese ML-DSA (`crypto/mldsa`) mitbringt; HPKE mit dem hybriden KEM gibt es seit Go 1.26. Gebaut wird nicht gegen das FIPS-Modul v1.0.0 der Standardbibliothek, das kein ML-DSA enthält. Die drei Module werden vom Go-Team gepflegt und nur dort genutzt, wo die Standardbibliothek nichts Gleichwertiges bietet: Argon2id aus `x/crypto`, das Transparenzlog aus `x/mod/sumdb/tlog` und die Unicode-Normalisierung aus `x/text/unicode/norm`. Ihre Versionen sind in `go.mod` fest vorgegeben.

---

## 2. Schlüsselhierarchie

### 2.1 Überblick

```
Plattform-Root (offline, Shamir 3 von 5)
├── platform/identity/<gen>      Ed25519 + ML-DSA-65, signiert alle öffentlichen Plattformschlüssel
├── platform/admin/<gen>         Ed25519 + ML-DSA-65, signiert Adresszuordnungen und Einladungen
└── platform/ingest/<gen>        Ed25519 + ML-DSA-65, signiert Metadaten beim Empfang

Benutzer-Seed (nur auf Papier, nie dauerhaft auf einem Gerät)
├── user/root                    Ed25519 + ML-DSA-65, zertifiziert die Generationen, nur bei Bedarf aus dem Seed berechnet
├── user/identity/<gen>          Ed25519 + ML-DSA-65, signiert Flags, Mitgliedschaften, Epochen
└── user/unwrap/<gen>            X25519 und MLKEM768-X25519, entpackt Postfachschlüssel

Postfach-Epoche (zufällig erzeugt, für jedes Mitglied verpackt)
├── content                      Suite 1: X25519, Suite 2: MLKEM768-X25519, für Mails
├── meta                         Suite 1: X25519, Suite 2: MLKEM768-X25519, für Metadaten und Begriffslisten
└── index                        symmetrisch, für Suchmarken

Datei (zufällig erzeugt, pro Datei)
└── Dateischlüssel               AES-256, verpackt für einen Postfach-Epochenschlüssel
```

Der Baum zeigt die Zuordnung, nicht die Ableitung. Abgeleitet wird nur innerhalb von Plattform-Root und Benutzer-Seed. Epochenschlüssel und Dateischlüssel sind immer zufällig erzeugt und hängen mit den Ebenen darüber nur über Verpackungen zusammen.

Der Baum zeigt die Schlüssel einer Plattform mit hybridem Pin (2.3) ab Version 1.5. Auf einer Plattform mit nicht hybridem Pin, wie sie vor Version 1.5 entstanden sind, gibt es von den Schlüsseln des Baums nur die Ed25519- und X25519-Schlüssel und nur Epochen der Suite 1 (3.5 Regel 9). Der hybride Entpackschlüssel eines Wiederherstellungsempfängers steht dort trotzdem in dessen Datensatz und bleibt ungenutzt (2.4).

### 2.2 Benutzerschlüssel

**Erzeugung vor dem Anlegen.** Bevor ein Benutzer im System existiert, erzeugt er auf seinem Gerät einen Seed mit 256 Bit Zufall aus `crypto/rand`. Der Server sieht ihn nie.

**Seed-Format.** Der Seed wird nach BIP-39 mit der englischen Wortliste als 24 Wörter kodiert, inklusive der 8 Bit Prüfsumme. Die BIP-39-eigene Passphrase-Ableitung (PBKDF2 zum Wallet-Seed) wird **nicht** verwendet. Die 24 Wörter stehen nur für die 32 Byte Entropie. Eine spätere Änderung des Ableitungsverfahrens erhält einen neuen Versions-String (`v2`), der Seed bleibt gültig. Neue Labels bei unverändertem HKDF sind keine Änderung des Verfahrens; die Labels der Version 1.5 stehen deshalb unter `gomail/v1/`.

**Ableitung.** Einmalig `prk = HKDF-Extract(salt = "gomail/v1/user-seed", ikm = seed)`, danach pro Schlüssel `HKDF-Expand(prk, info, 32)`. Kodierung von `info`:

```
info = label (ASCII) || 0x00 || uint32 Big Endian (Generation)    für Schlüssel mit Generation
info = label (ASCII)                                              für Schlüssel ohne Generation
```

Das Nullbyte trennt Label und Generation eindeutig. Labels enthalten selbst nie ein Nullbyte.

| Teilschlüssel | Label | Generation | Algorithmus | liegt wo |
|---|---|---|---|---|
| Root | `gomail/v1/user/root` | nein | Ed25519 | nirgends dauerhaft, nur kurz im Speicher, wenn der Seed eingegeben wird |
| Identität | `gomail/v1/user/identity` | ja | Ed25519 | Schlüsselspeicher des Geräts |
| Entpacken | `gomail/v1/user/unwrap` | ja | X25519 | Schlüsselspeicher des Geräts |
| Root ML-DSA | `gomail/v1/user/root-mldsa65` | nein | ML-DSA-65 | nirgends dauerhaft, wie Root |
| Identität ML-DSA | `gomail/v1/user/identity-mldsa65` | ja | ML-DSA-65 | Schlüsselspeicher des Geräts |
| Entpacken hybrid | `gomail/v1/user/unwrap-mlkem768x25519` | ja | MLKEM768-X25519 | Schlüsselspeicher des Geräts |

**Umwandlung in Schlüssel.** Für Ed25519 werden die 32 Byte als Seed an `ed25519.NewKeyFromSeed` übergeben, für X25519 an `ecdh.X25519().NewPrivateKey`, das die Bits intern nach RFC 7748 anpasst. Für MLKEM768-X25519 werden die 32 Byte an `hpke.MLKEM768X25519().NewPrivateKey` übergeben (X-Wing-Seed), für ML-DSA-65 an `mldsa.NewPrivateKey(mldsa.MLDSA65(), …)` (Seed ξ nach FIPS 204); `DeriveKeyPair` wird nicht verwendet. Für jede Zeile der Tabelle werden Testvektoren aus festen Seeds festgeschrieben. Dieselben Regeln gelten mit dem Salt `gomail/v1/platform-root` für den Plattform-Root.

Jedes Label gehört zu genau einem Algorithmus. Dieselben 32 Byte werden deshalb nie für zwei Algorithmen verwendet. Labels und Umwandlung sind endgültig, sobald der erste daraus abgeleitete Schlüssel im Log steht.

**Was auf dem Gerät liegt.** Nur Identität und Entpackschlüssel der **aktuellen** Generation, nie der Seed und nie der Root. Geht ein Gerät verloren, hat der Finder höchstens diese Generation und kann keine neue erzeugen. Bei hybriden Benutzern liegen zusätzlich ML-DSA-Identität und hybrider Entpackschlüssel der aktuellen Generation dort (Schlüsselspeicher Version 2). Beim Öffnen prüft der Client alle Schlüssel des Schlüsselspeichers gegen `user.rec`, bei der Wiederherstellung aus dem Seed alle Schlüssel jeder Generation.

**Generationen.**

1. Die erste Generation ist 1. Jede neue Generation ist genau um 1 höher. Lücken oder Sprünge werden abgelehnt.
2. Eine neue Generation entsteht nur mit dem Seed: Der Client berechnet daraus kurzzeitig den Root, leitet Identität und Entpackschlüssel der neuen Generation ab und erstellt ein Generationszertifikat, signiert mit dem Root. Das Zertifikat erklärt im selben Schritt die vorherige Generation für widerrufen.
3. Das Zertifikat wird in `user.rec` übernommen und in das Transparenzlog eingetragen (siehe 2.7). Erst ab diesem Logeintrag gilt die neue Generation.
4. Signaturen einer widerrufenen Generation werden je nach Art des signierten Objekts unterschiedlich behandelt:
    - **Datensätze im Transparenzlog** (`epoch.rec`, Adresszuordnungen, Zertifikate): gültig, wenn sie nachweislich vor dem Widerruf im Log standen.
    - **Dateien außerhalb des Logs** (Verpackungen, `folders.gml`, geänderte Metadaten, Vermerke): nach dem Widerruf nie gültig, weil ihr Zeitpunkt nicht belegbar ist. `gomailctl device lost` stellt alle eigenen Dateien dieser Art mit der neuen Generation neu aus.
    - **Übernahme durch andere Mitglieder.** Eine Datei außerhalb des Logs, die ein anderes Mitglied signiert hat, darf ein Client mit seiner eigenen Identität neu signieren, wenn er sie geprüft hatte, solange die Generation des Unterzeichners noch gültig war. Belegt wird das durch seinen eigenen lokalen Zustand (`state.json`). Das gilt vor allem für die eigene Verpackung: Wer sie einmal erfolgreich geprüft hat, signiert sie sofort selbst gegen. Dadurch verliert ein Mitglied nie den Zugriff, nur weil das Mitglied, das es aufgenommen hat, später ein Gerät verliert oder das Postfach verlässt.
    - Dateien, die kein Client vor dem Widerruf geprüft hat, werden nicht übernommen. Genau diese könnten von einem gestohlenen Gerät stammen.
5. Beim nächsten Sync verpacken die Clients der anderen Mitglieder alle Epochen für die neue Generation neu und löschen die Verpackungen für die widerrufene.

Weil alle Generationen aus dem Seed ableitbar sind, gefährdet eine Rotation die Wiederherstellung nicht: Wer den Seed hat, kann jede Generation neu berechnen.

**Hybride Benutzer.** Ein Benutzer ist hybrid, wenn sein `user.rec` den öffentlichen ML-DSA-Root trägt. Auf einer Plattform mit hybridem Pin (2.3) sind alle Benutzer hybrid, auf einer anderen keiner; `gomailctl keygen` legt den Benutzer in der Form des Pins an. Der ML-DSA-Root entsteht bei der Registrierung und ändert sich nie; jeder spätere Eintrag des Benutzers im Log muss ihn unverändert tragen. Jede Generation eines hybriden Benutzers trägt beide hybriden Schlüssel (ML-DSA-Identität und hybriden Entpackschlüssel) neben den Schlüsseln aus der Tabelle, auch den X25519-Entpackschlüssel; Generationen anderer Benutzer tragen sie nie. Eine Generation, die von der Form ihres `user.rec` abweicht, macht den ganzen `user.rec` ungültig. Ein hybrider Benutzer hat höchstens 64 Generationen (3.8). Root und Identität eines hybriden Benutzers signieren nach 3.7 hybrid. Einen nicht hybriden Benutzer nimmt das Log einer Plattform mit hybridem Pin nicht auf (3.5 Regel 9); `gomailctl mailbox share` mit ihm scheitert dort wie mit jedem Benutzer, der nicht im Log steht. Benutzer, die vor Version 1.5 registriert wurden, bleiben auf ihrer Plattform gültig, aber nicht hybrid; hybrid wird ein solcher Benutzer nur durch eine Registrierung auf einer Plattform mit hybridem Pin. Einen Befehl zum Aufrüsten gibt es nicht.

**Lokale Ablage im Client.** Der Schlüsselspeicher liegt unter `~/.config/gomailctl/keystore`:

- verschlüsselt mit AES-256-GCM, Schlüssel per Argon2id aus der Passphrase (Standard 64 MiB, 3 Durchläufe, 4 Threads)
- zulässige Parameter beim Öffnen: Speicher 64 bis 256 MiB, 3 bis 10 Durchläufe, 1 bis 16 Threads. Werte außerhalb werden vor dem Aufruf von Argon2id abgelehnt, damit eine manipulierte Datei weder den Schutz absenken noch den Rechner lahmlegen kann.
- zufälliger Salt von 16 Byte pro Schlüsselspeicher
- Version und alle KDF-Parameter stehen im Kopf der Datei und sind über die AAD mitauthentifiziert
- Dateirechte 0600, Schreiben atomar über temporäre Datei, `fsync` und Umbenennen
- private Schlüssel werden nach Gebrauch im Speicher überschrieben, soweit Go das zulässt
- private Schlüssel aus `crypto/hpke` werden nie über das Ergebnis von `Bytes()` überschrieben, nur über eine Kopie; `Bytes()` des hybriden KEM liefert den internen Seed. Wer einen privaten Schlüssel kodiert, erhält beim zweiten Kodieren dieselben Bytes

Gegen ein kompromittiertes, entsperrtes Gerät schützt das nicht. Wer dort Code ausführen kann, liest alles, worauf der Benutzer Zugriff hat. Hardware-Schlüssel (FIDO2, YubiKey, TPM) und eigene Schlüssel pro Gerät sind nicht Teil des PoC und für später vorgesehen.

**Sicherung des Seeds.** `gomailctl keygen` gibt die 24 Wörter aus und fragt danach drei zufällig gewählte Wörter ab. Erst wenn das gelingt, ist die Registrierung möglich. Danach wird der Seed auf dem Gerät gelöscht.

**Eingabe von Wörtern.** Die Kommandozeile normalisiert jede Eingabe von Seed- oder Anteilswörtern nach NFKD, wandelt in Kleinbuchstaben und trennt an beliebigem Leerraum. Danach muss jedes Wort exakt in der Wortliste stehen. Abkürzungen auf die ersten vier Buchstaben werden nicht angenommen. Diese Nachsicht gilt nur in der Kommandozeile, `keys` und `shamir` nehmen ausschließlich die exakte Form an.

**Wiederherstellung.** `gomailctl keygen --shares 2-of-3` teilt den Seed zusätzlich per Shamir auf Vertrauenspersonen auf. Die Plattform bekommt keinen Anteil. Für Geschäftspostfächer wird diese Option empfohlen, siehe offene Entscheidung 1.

**Was der Benutzer selbst tun muss.** Den Seed sicher verwahren und die Passphrase kennen. Den Seed braucht er nur bei drei Gelegenheiten: Einrichtung eines neuen Geräts, Verlust eines Geräts (`gomailctl device lost`, erzeugt eine neue Generation) und Wiederherstellung. Epochenvorrat, Neuverpacken und Indexierung erledigt `gomailctl sync` automatisch.

**Registrierung.** Der Client legt `users/<user-id>/user.rec` an, hier zur Lesbarkeit als JSON dargestellt. Gespeichert und signiert wird die kanonische Kodierung nach 3.6.

```json
{
  "user_id": "u_7f3c...",
  "root_pub": "<ed25519, base64>",
  "generations": [
    {
      "gen": 1,
      "identity_pub": "<ed25519, base64>",
      "unwrap_pub": "<x25519, base64>",
      "created": "2026-10-25T21:46:00Z",
      "revokes": null,
      "sig": "<ed25519 des Root>"
    }
  ]
}
```

Bei einem hybriden Benutzer kommen `"root_mldsa_pub": "<ml-dsa-65, base64>"` und je Generation `"identity_mldsa_pub": "<ml-dsa-65, base64>"` und `"unwrap_hybrid_pub": "<mlkem768x25519, base64>"` hinzu; `sig` ist dann jeweils hybrid nach 3.7. Die Felder stehen in 3.8.

Eine Registrierung ist nur mit einem Einladungscode möglich, den der Admin vorher erzeugt. Der Admin kann damit keinen Benutzer anlegen, dessen Schlüssel er kennt.

### 2.3 Plattformschlüssel

**Root.** Der Plattform-Root ist ein 256-Bit-Seed, erzeugt offline in einer Zeremonie. Er wird per Shamir über GF(256) in fünf Anteile zerlegt, drei davon reichen zur Rekonstruktion. Jeder Anteil wird als Wortliste mit Prüfsumme ausgegeben, nach dem Vorbild von SLIP-39.

**Abgeleitete Teilschlüssel:**

| Teilschlüssel | Info-String | Algorithmus | liegt wo |
|---|---|---|---|
| Identität | `gomail/v1/platform/identity` + Generation | Ed25519 | nur in der Zeremonie, öffentlicher Teil im Client hinterlegt |
| Admin | `gomail/v1/platform/admin` + Generation | Ed25519 | beim Administrator, getrennt vom Server |
| Ingest | `gomail/v1/platform/ingest` + Generation | Ed25519 | privater Teil beim SMTP-Server |
| Identität ML-DSA | `gomail/v1/platform/identity-mldsa65` + Generation | ML-DSA-65 | wie Identität |
| Admin ML-DSA | `gomail/v1/platform/admin-mldsa65` + Generation | ML-DSA-65 | wie Admin |
| Ingest ML-DSA | `gomail/v1/platform/ingest-mldsa65` + Generation | ML-DSA-65 | wie Ingest |

Kodierung der Labels mit Generation und Umwandlung wie in 2.2. Die ML-DSA-Schlüssel gibt es nur auf einer Plattform mit hybridem Pin; dort hat jede Rolle beide Schlüssel ihrer Generation. Admin- und Ingest-Schlüssel werden mit dem Identitätsschlüssel zertifiziert (`platform/admin-<gen>.cert`, `platform/ingest-<gen>.cert`). Clients akzeptieren nur Signaturen, die auf ein solches Zertifikat zurückgehen.

**Formate.** Zertifikate und Nachfolgen sind Datensätze nach 3.6:

| Datensatztyp | Felder |
|---|---|
| `gomail/v1/rec/platform-cert` | Rolle (uint8: 1 admin, 2 ingest), Generation, öffentlicher Schlüssel, Generation der ausstellenden Identität, gültig ab, Signatur der Identität |
| `gomail/v1/rec/platform-succ` | neue Generation, neuer öffentlicher Identitätsschlüssel, gültig ab, Signatur der vorherigen Generation |
| `gomail/v1/rec/platform-revoked` | Rolle (uint8: Identität, Admin, Ingest), Generation, `revoked_at_size` (Logindex), `revoked_at_time` (Millisekunden seit 1970 UTC); Element von Feld 7 des Pins, ohne Signatur (Änderung nach D93) |

Signiert wird jeweils der Datensatz ohne das Signaturfeld, mit der Signaturdomäne nach 3.7. `platform-revoked` ist kein signierter Datensatz und hat keine Signaturdomäne. Admin und Ingest tragen darin dieselben Rollenwerte wie im Zertifikat (1 und 2), die Identität den Wert 0.

**Hybride Plattform** (Version 1.5). `platform-cert` und `platform-succ` tragen zusätzlich den öffentlichen ML-DSA-Schlüssel (3.8). Eine Identität mit ML-DSA-Schlüssel signiert hybrid und zertifiziert nur Schlüssel mit ML-DSA-Teil und nur eine Nachfolgerin mit ML-DSA-Teil; eine Identität ohne ML-DSA-Schlüssel zertifiziert nur Schlüssel und Nachfolgerinnen ohne. Ein Pin ist hybrid, wenn seine aktuelle Identität einen ML-DSA-Schlüssel trägt. Ein hybrider Pin nennt zu jeder Identitätsgeneration und zu jedem Zeugen auch den ML-DSA-Schlüssel; ein Pin, der das nur für einen Teil tut, ist ungültig. Die Form einer Plattform ändert sich damit nie; eine hybride Plattform entsteht durch eine neue Zeremonie mit neuem Datenverzeichnis und eigenem Log, empfohlen mit neuem Origin. Ein hybrider Pin über einem bestehenden Datenverzeichnis einer nicht hybriden Plattform wird nicht benutzt: Der Server startet nicht, weil `platform/identity-<gen>.pub` nicht zum Pin passt (4). Auf einer bestehenden Plattform erzeugt die Zeremonie Schlüssel, Zertifikate und Nachfolgen in der Form ihres Pins. Für das Log einer Plattform gilt 3.5 Regel 9.

**Adresszuordnungen.** Jede Zuordnung einer Adresse zu einem Postfach wird vom Admin-Schlüssel signiert und ins Transparenzlog eingetragen. `addresses.json` ist nur eine Arbeitskopie für den Server. Der Client prüft für jede Mail, dass die Empfängeradresse laut Log zum Zeitpunkt des Empfangs seinem Postfach zugeordnet war. Leitet ein Server eine Adresse still auf ein anderes Postfach um, fällt das spätestens beim Abgleich des Logs auf.

**Widerrufe und Aktualität.** Widerrufe von Generationen, egal ob Plattform oder Benutzer, werden über das Transparenzlog verteilt. Ein Client, der einen Widerruf noch nicht kennt, kann ihn durch lokale Signaturprüfung nicht erkennen. Deshalb gilt eine Aktualitätsgrenze: Ist der zuletzt geprüfte Baumkopf älter als 24 Stunden, verarbeitet der Client keine neuen Signaturen, bis er einen aktuellen Kopf mit Zeugenbestätigung (siehe 2.7) geprüft hat.

Änderung nach D93: Widerrufe von **Plattformgenerationen** stehen nicht im Log, sondern in Feld 7 des Pins und kommen per Client-Update (unten, „Widerruf von Plattformgenerationen“). Die Grenze, ab der sie wirken, ist aber eine Position im Log. Die Aktualitätsgrenze von 24 Stunden gilt unverändert.

**Wechsel der Identität.** Die Identität hat ebenfalls Generationen. Für einen regulären Wechsel signiert die alte Generation die neue (`platform/identity-<gen>.succ`). Ein Client, der Generation 1 kennt, akzeptiert so Generation 2 und merkt sie sich. Ist eine Identität kompromittiert, taugt diese Kette nicht, weil der Angreifer selbst eine Nachfolgerin signieren könnte. Dann wird aus dem Root eine neue Generation abgeleitet und über ein Update des Clients verteilt, also außerhalb der Plattform. Clients lehnen ab diesem Update jede Signatur der kompromittierten Generation ab.

Änderung nach D93: Das Update ist ein neuer Pin aus `gomail-ceremony succeed --compromised`. Er nennt die neue Generation in seiner Identitätsliste, ohne Nachfolge-Signatur der kompromittierten. In Feld 7 nennt er die kompromittierte Generation mit der Grenze aus einem zeugenbestätigten Kopf. „Jede Signatur“ heißt jede ab dieser Grenze; was die kompromittierte Generation vorher ins Log gebracht hat, bleibt gültig, wie bei Benutzern (2.2 Regel 4). Danach werden Admin und Ingest unter der neuen Identität neu ausgestellt; das ist Pflicht (unten, Regel 6).

**Widerruf von Plattformgenerationen** (Änderung nach D93). Er gilt für alle drei Rollen, Identität, Admin und Ingest, nach denselben Regeln:

1. **Träger.** Feld 7 des Pins `identity-<gen>.pin` ist eine Liste von `platform-revoked`: Rolle, Generation, `revoked_at_size`, `revoked_at_time`. Sie hat höchstens `MaxRevoked` Elemente (512), je Rolle und Generation höchstens eines. Feld 7 ist optional; ein Pin ohne Feld 7 bleibt gültig. Es gibt keinen neuen signierten Datensatz und keine neue Signaturdomäne: Der Pin ist nicht signiert und wird wie die Identität außerhalb der Plattform verteilt. Jeder Folge-Pin übernimmt Feld 7, auch der einer regulären Nachfolge.
2. **Grenze.** Der Betreiber liest Größe und Zeit eines Baumkopfs mit Zeugenbestätigung (2.7) ab, bevor die Zeremonie beginnt. `revoked_at_size` ist dessen Größe, `revoked_at_time` dessen Zeit plus 1 ms; der bestätigte Kopf selbst bleibt damit gültig (D93 Nachtrag). Die Grenze liegt vor der Zeremonie, und alle Clients mit demselben Pin urteilen gleich.
3. **Was ungültig wird.** Was eine widerrufene Generation ab Logindex `revoked_at_size` ausstellt oder betrifft, ist ungültig: Zertifikate und Nachfolgen, die eine widerrufene Identitätsgeneration ausstellt; Zertifikate einer widerrufenen Admin- oder Ingest-Generation; Adresszuordnungen einer widerrufenen Admin-Generation. Bei einer widerrufenen Ingest-Generation sind Metadaten mit einer Empfangszeit ab `revoked_at_time` ungültig, ebenso Köpfe des Logs, die sie mit einer Zeit ab `revoked_at_time` signiert. Der Widerruf einer Identitätsgeneration wirkt ebenso auf jede Admin- und Ingest-Generation, deren Zertifikat sie ausgestellt hat (Kaskade, D93 Nachtrag): Deren Zertifikate und was sie vor der Grenze geloggt haben, bleiben gültig, ihre Handlungen ab der Grenze nicht.
4. **Was gültig bleibt.** Einträge unterhalb von `revoked_at_size` und Metadaten mit einer Empfangszeit vor `revoked_at_time`. So bleibt die Historie prüfbar, alte Adresszuordnungen und Ingest-Signaturen alter Mails eingeschlossen. Restrisiko: Was ein Dieb vor der Grenze ins Log gebracht hat, bleibt gültig, ebenso Metadaten, die er auf eine Zeit vor `revoked_at_time` zurückdatiert. Das ist nicht vermeidbar, weil Metadaten nicht ins Log kommen.
5. **Ablösung.** Ingest-Generation g und Admin-Generation g gelten nur bis `valid_from` von `ingest-<g+1>.cert` bzw. `admin-<g+1>.cert`, sobald dieses Zertifikat im Log steht. Für Admin gibt es dafür `gomail-ceremony admin-rotate`, wie `ingest-rotate` für Ingest. Durch die Ablösung enden auch Zertifikate, die ein Dieb vor der Grenze geloggt hat, sobald eine höhere Generation gilt. Eine Generation eines Diebs, die so nicht endet, wird gezielt in Feld 7 widerrufen.
6. **Neuausstellung nach Kompromittierung der Identität.** Nach `succeed --compromised` handeln die Admin- und Ingest-Generationen, deren Zertifikat die kompromittierte Identität ausgestellt hat, ab der Grenze nicht mehr (Kaskade, Regel 3). Ohne Neuausstellung gibt es danach keine gültige Admin- und Ingest-Generation (keine Köpfe, keine Zuordnungen). Admin und Ingest werden deshalb unter der neuen Identität neu ausgestellt (`admin-rotate`, `ingest-rotate`; Ingest nach Regel 9 ab `revoked_at_time`); das ist Pflicht.
7. **Kompromittierter Root.** Ist der Root selbst oder sind so viele Anteile in fremden Händen, dass sie ihn rekonstruieren (bei 3-of-5 drei), ist eine Nachfolge wertlos. Dann gibt es eine neue Plattform: neuer `init` mit neuem Origin, neue Pins, die Benutzer registrieren sich neu.
8. **Server und Client.** Der Server startet nicht mit einer Ingest-Generation, die sein Pin widerruft, und ordnet keine Adresse mit einer widerrufenen Admin-Generation zu, jeweils auch über die Kaskade. Für spätere Versionen von Metadaten (Flags) prüft der Client, dass die Empfangszeit im Zeitraum einer nicht widerrufenen Ingest-Generation liegt. Köpfe einer widerrufenen Ingest-Generation ab `revoked_at_time` verschiebt `gomail-server log repair` aus dem Log (`log/heads-revoked/`). Der Client nennt bei einer abgelehnten Signatur einer widerrufenen Generation die feste Ursache „Generation widerrufen“.
9. **Lückenlose Ingest-Generationen.** Nach dem Widerruf einer Ingest-Generation, auch über die Kaskade, gilt die Nachfolgerin ab genau `revoked_at_time`; so signiert zu jeder Zeit eine gültige Generation Köpfe. Eine widerrufene Generation wird nie neu zertifiziert.

Für Admin und Ingest wird der Widerruf mit `gomail-ceremony revoke` erstellt: ein neuer Pin derselben Identitätsgeneration mit dem zusätzlichen Element in Feld 7.

**Zeremonie** (Werkzeug `gomail-ceremony`, Rechner ohne Netzwerk, Live-System):

1. Root erzeugen
2. Identitätsschlüssel und Ingest-Schlüssel ableiten, Zertifikat erstellen, öffentliche Teile exportieren
3. Root in fünf Anteile aufteilen und ausgeben
4. Probe-Rekonstruktion aus drei zufällig gewählten Anteilen
5. Rechner ausschalten

Für eine hybride Plattform leitet die Zeremonie in Schritt 2 zu jedem Schlüssel auch den ML-DSA-Schlüssel ab. Die privaten Schlüsseldateien tragen dann beide Seeds, Zertifikate und Pin sind hybrid. Die Funktionen der Zeremonie (`ceremony.Init`, `ceremony.InitDev`) leiten die Form der neuen Plattform aus den Schlüsseln der übergebenen Zeugen ab; gemischte Zeugen sind ein Fehler. Der Befehl `gomail-ceremony init` hat diese Wahl nicht: Er nimmt ab Version 1.5 nur hybride Zeugenzeilen an, auch bei `--dev` (9.2), wirksam mit der Aktivierung (17, „Umsetzung“).

Für einen neuen Ingest-Schlüssel oder eine Neuverteilung der Anteile kommen drei Anteilsinhaber in einer neuen Zeremonie zusammen.

Änderung nach D93: ebenso für einen neuen Admin-Schlüssel (`admin-rotate`), einen Widerruf (`revoke`) und eine Nachfolge der Identität (`succeed`, auch nach Kompromittierung).

### 2.4 Postfach-Epochen

Jedes Postfach besteht aus einer Folge von **Epochen**. Eine Epoche hat drei Schlüssel, die **zufällig** erzeugt werden und nicht abgeleitet sind:

- `content`: Schlüsselpaar für Mails, X25519 bei Suite 1, MLKEM768-X25519 bei Suite 2
- `meta`: dasselbe für Metadaten und Begriffslisten
- `index`: 32 Byte für die Suchmarken

Zufällig statt abgeleitet, damit gelöschte Epochen wirklich unlesbar werden. Bei Suite 2 entstehen `content` und `meta` aus je 32 Byte aus `crypto/rand`, die an `hpke.MLKEM768X25519().NewPrivateKey` übergeben werden.

**Epochenwechsel und Gründe.** Jede `epoch.rec` trägt genau einen Grund:

| Grund | Anlass | Wirkung |
|---|---|---|
| `regular` | monatlicher Vorrat | geplant, mit Vorlauf |
| `member-added` | Aufnahme eines Mitglieds oder Beginn einer Vertretung | geplant oder sofort |
| `member-removed` | Entzug eines Mitglieds | sofort |
| `delegation-ended` | Ende einer Vertretung | sofort |
| `recovery-changed` | Wiederherstellungsempfänger eingetragen, gewechselt oder entfernt | sofort |
| `generation-revoked` | ein Mitglied hat eine Generation widerrufen (`device lost`) | sofort |

Epochen werden fortlaufend nummeriert. `epoch.rec` hält Nummer, Beginn, Grund, die erlaubte Algorithmen-Suite, die öffentlichen Schlüssel, die Liste der Mitglieder mit ihrer Generation, die Liste `discards` und den SHA-256 der vorherigen `epoch.rec`. Das Mitglied, das die Epoche erzeugt, signiert sie mit seiner Identität.

**Verwerfen des Vorrats.** Eine Epoche mit sofortiger Wirkung verwirft alle Epochen des Vorrats, deren Beginn nach ihrem eigenen liegt. Sie führt deren Nummern in ihrem signierten Feld `discards`. Es gibt keinen eigenen Vermerk und keine eigene Datei dafür. Regeln:

1. `discards` enthält **genau** alle Epochen der Kette mit späterem Beginn als die neue Epoche, keine mehr und keine weniger. Der Client prüft die Vollständigkeit. Fehlt eine, wird die neue Epoche abgelehnt.
2. Bei Epochen mit geplanter Wirkung ist `discards` leer.
3. Verworfene Epochen verwenden Server und Client nie. Eine Mail für eine verworfene Epoche wird abgelehnt.
4. Die Kette bleibt über die Hashes durchgehend. Beim Vergleich der Beginnzeiten entlang der Kette (Beginn sinkt nie) werden verworfene Epochen übersprungen.
5. Danach legt der Client den Vorrat ohne das entfernte Mitglied neu an.

**Vorlauf und Uhren.** Für eine neuere Epoche zu früh zu verschlüsseln schadet nie, für eine ältere zu spät zu verschlüsseln ist ein Leck. Daraus folgen:

1. Epochen mit geplanter Wirkung beginnen frühestens fünf Minuten nach dem Anlegen. So hat der Server sie sicher gesehen, bevor sie gilt.
2. Epochen mit sofortiger Wirkung beginnen ohne Vorlauf. Der Server verwendet eine solche Epoche, sobald er sie unter der Postfachsperre sieht, auch wenn ihr Beginn nach seiner Uhr noch bis zu fünf Minuten in der Zukunft liegt.
3. Der Client nimmt Mails für eine Epoche mit sofortiger Wirkung an, deren Empfangszeit bis zu fünf Minuten vor ihrem Beginn liegt. Für die Vorgängerin lehnt er jede Mail ab, deren Empfangszeit nach diesem Beginn liegt.
4. Server und Clients müssen ihre Uhr per NTP abgleichen. Weicht die Uhr des Servers um mehr als fünf Minuten ab, können Mails abgelehnt werden. Das ist ein Verlust, kein Leck, und fällt beim Lesen auf.

**Schutz gegen Zurückspielen.** Die Epochen bilden so eine signierte Kette. Der Client merkt sich lokal die höchste Epoche, die er je gesehen hat, und prüft bei jedem Start die Kette ab dort. Erkannt werden damit:

- eine entfernte oder ersetzte Epoche
- eine zurückgesetzte `mailbox.rec`, die wieder auf eine alte Epoche zeigt
- Mails, die nach Beginn einer neuen Epoche noch für eine ältere verschlüsselt wurden

In allen drei Fällen zeigt der Client eine Warnung und verarbeitet die betroffenen Dateien nicht weiter.

**Vorrat.** Neue Epochen erzeugt immer der Client eines Mitglieds, weil nur Mitglieder die Schlüssel verpacken können. Bei jedem Login legt der Client deshalb Epochen für die nächsten drei Monate an. Fehlt beim Monatswechsel trotzdem eine Epoche, verwendet der Server die zuletzt vorhandene weiter und vermerkt das. Der nächste Client erzeugt dann eine Epoche mit sofortigem Beginn.

**Verpackung für Mitglieder.** `epochs/<n>/members/<user-id>.wrap` enthält alle drei privaten Epochenschlüssel, verpackt für den aktuellen Entpackschlüssel des Mitglieds, signiert mit der Identität des Mitglieds, das die Verpackung erstellt hat. Die Verpackung ist eine Datei in der Suite ihrer Epoche. Bei Suite 1 ist sie für den X25519-Entpackschlüssel verpackt, bei Suite 2 für den hybriden.

**Wiederherstellungsempfänger.** Ist für ein Postfach ein Wiederherstellungsschlüssel festgelegt, bekommt er pro Epoche eine eigene Verpackung `epochs/<n>/members/recovery.wrap` (Empfängertyp 4), genau wie ein Mitglied. Er steht in der Mitgliederliste der `epoch.rec` und wird damit vom Transparenzlog erfasst. In einzelne Mail- oder Metadatendateien wird er nie eingetragen. Wird er nachträglich festgelegt, verpackt ein Mitglied die bestehenden Epochen für ihn, ohne eine einzige Datei anzufassen. Sein öffentlicher Datensatz (`recovery-pub`) trägt beide Entpackschlüssel, X25519 und MLKEM768-X25519, abgeleitet wie die eines Benutzers mit Generation 1; ein Datensatz ohne den hybriden wird abgelehnt, auf jeder Plattform. Jeder Wiederherstellungsempfänger ist damit hybrid. Auf einer Plattform mit nicht hybridem Pin bleibt der hybride Schlüssel ungenutzt, weil Epochen der Suite 1 für den X25519-Schlüssel verpacken.

### 2.5 Geteilte Postfächer

Ein geteiltes Postfach unterscheidet sich technisch nicht von einem persönlichen. Es hat mehrere Verpackungen pro Epoche.

**Mitglied hinzufügen.** Ein bestehendes Mitglied entpackt die Epochenschlüssel und verpackt sie für das neue Mitglied. Welche Epochen, entscheidet es: alle, nur ab jetzt oder einen Zeitraum.

**Mitglied entfernen.** Seine Verpackungen werden gelöscht, und es beginnt sofort eine neue Epoche ohne dieses Mitglied. Was das Mitglied vorher schon lesen konnte, kann es behalten haben. Das lässt sich grundsätzlich nicht verhindern.

Die Oberfläche trennt deshalb zwei Aktionen, die nie zusammengefasst werden:

| Aktion | Wirkung | Wirkung nicht |
|---|---|---|
| **Zugriff entziehen** | keine Verpackungen mehr für neue Epochen, neue Epoche beginnt sofort | bereits gelesene oder gespeicherte Mails bleiben beim Mitglied |
| **Daten löschen** | Crypto-Shredding ganzer Epochen nach 2.6 | betrifft alle Mitglieder, nicht nur eines |

Bis die neue Epoche im Transparenzlog steht, ist der Entzug nicht wirksam. Der Client des entziehenden Mitglieds zeigt erst danach "entzogen" an. Clients der verbleibenden Mitglieder prüfen beim Sync, dass für Mails nach dem Entzug ausschließlich die neue Epoche verwendet wurde (siehe 2.4).

**Vertretung.** Die Vertretung bekommt nur die Verpackungen der Epochen ihres Zeitraums. Sie liest genau die Mails, die in diesem Zeitraum angekommen sind.

### 2.6 Löschen und Aufbewahrung

Werden alle Verpackungen einer Epoche gelöscht, sind sämtliche Mails dieser Epoche für jeden unlesbar, der die Epochenschlüssel nie besessen hat (Crypto-Shredding).

Das gilt ausdrücklich **nicht** für Kopien außerhalb der Plattform:

- Epochenschlüssel, die ein Client zwischengespeichert hat
- entschlüsselte Mails, Anhänge und Volltextindizes auf Geräten
- Exporte, weitergeleitete Mails, Ausdrucke
- Sicherungen des Datenverzeichnisses, die noch die Verpackungen enthalten
- Verpackungen für einen Wiederherstellungsempfänger

Für eine Löschung im Sinne von go-mail gilt deshalb:

1. Die Löschung wird als signierter Eintrag in der Epochenkette vermerkt (`epoch.rec` mit Grund `deleted`).
2. Jeder Client, der diesen Eintrag sieht, löscht seine zwischengespeicherten Schlüssel, Mails und Indexteile dieser Epoche und bestätigt das mit einem signierten Vermerk.
3. Sicherungen des Datenverzeichnisses werden so aufbewahrt, dass sie nach Ablauf derselben Frist ebenfalls gelöscht werden, sonst stellt eine Rücksicherung die Verpackungen wieder her.
4. Verpackungen für einen Wiederherstellungsempfänger werden mitgelöscht.

Was ein Mitglied bewusst exportiert oder auf einem nicht mehr verbundenen Gerät behalten hat, bleibt lesbar. Das lässt sich technisch nicht verhindern, nur organisatorisch regeln. Für Geschäftspostfächer gelten die Aufbewahrungsfristen nach HGB und AO von sechs bzw. zehn Jahren. Crypto-Shredding ist dort das Werkzeug für das sichere Löschen nach Ablauf der Frist, nicht davor.

**Quantenrechner.** Gegen einen Angreifer mit einem Quantenrechner, der X25519 bricht, wirkt Crypto-Shredding nur bei Epochen der Suite 2. Bei Suite 1 lässt sich der private Epochenschlüssel aus dem öffentlichen in `epoch.rec` berechnen. Daten in Epochen der Suite 1 bleiben gegen diesen Angreifer ungeschützt; sie werden nicht neu verschlüsselt.

### 2.7 Konsistenz der Zustände

Signierte Epochenkette und lokale Versionsstände schützen nur einen Client, der seinen bisherigen Zustand kennt. Ein Server könnte einem neuen Gerät oder zwei Mitgliedern unterschiedliche, jeweils gültig signierte Ketten zeigen, etwa einem Mitglied eine Kette, in der ein anderes nie entfernt wurde. Dagegen gibt es drei Maßnahmen.

**Transparenzlog.** Jede `user.rec`, jede `epoch.rec`, jede Adresszuordnung, jedes Zertifikat und jede Nachfolge der Plattformidentität wird in ein Append-only-Log eingetragen, aufgebaut als Merkle-Baum wie bei der Checksum-Datenbank von Go. Verwendet wird dafür direkt das Paket `golang.org/x/mod/sumdb/tlog`. Der Server signiert regelmäßig den Baumkopf. Clients prüfen bei jedem Sync:

- dass ihre Einträge im Log enthalten sind (Inklusionsbeweis)
- dass der neue Baumkopf eine Fortsetzung des zuletzt gesehenen ist (Konsistenzbeweis)

Damit kann der Server Einträge nicht still entfernen oder umschreiben. Er kann aber weiterhin zwei Clients zwei verschiedene Logs zeigen.

**Abgleich zwischen Clients.** Gegen dieses Aufspalten hilft nur, dass Clients ihre gesehenen Baumköpfe untereinander vergleichen:

- Jeder Client legt seinen zuletzt gesehenen Baumkopf signiert im Postfach ab. Andere Mitglieder prüfen beim Sync, dass dieser Kopf in ihrem eigenen Log enthalten ist. Der Server kann diese Vermerke aber verzögern, einzelnen Clients vorenthalten oder Clients voneinander isolieren. Die Vermerke allein garantieren deshalb keine Erkennung.

**Zeugen (verbindlich).** Den Ausschlag geben unabhängige Zeugen nach dem Verfahren des Go-Checksum-Ökosystems (Witness Cosigning im Format `golang.org/x/mod/sumdb/note`):

- Ein Zeuge ist ein eigener kleiner Dienst auf einer anderen Maschine, bei einem anderen Betreiber oder zu Hause. Er speichert den letzten Baumkopf, den er gesehen hat, prüft jeden neuen auf Konsistenz und signiert ihn nur dann mit.
- Ein Zeuge signiert für ein Log nie zwei Köpfe gleicher Größe mit verschiedenem Inhalt. Damit kann es pro Zeuge nur eine Sicht geben.
- Clients akzeptieren einen Baumkopf nur mit der Signatur von mindestens einem Zeugen, im Betrieb mit echten Mails von mindestens zwei aus drei. Die öffentlichen Schlüssel der Zeugen sind im Client hinterlegt wie die Plattformidentität.

**Hybride Zeugen und Köpfe** (Version 1.5). Das Verfahren (Witness Cosigning, Format der Note) bleibt. Für ein Log mit hybridem Pin gilt:

- Baumköpfe und Gegensignaturen sind hybrid signiert (3.7, „Hybride Signatur“). Ein Zeuge mit hybridem Schlüssel im Pin zählt nur mit hybrider Gegensignatur; eine Ed25519-Gegensignatur eines hybriden Zeugen zählt nie.
- Aus einem hybriden Ingest-Zertifikat oder einer hybriden Nachfolge der Identität entsteht nur ein hybrider Prüfschlüssel, auch für Köpfe des Logs, nie einer aus dem Ed25519-Teil allein. Ein Zertifikat oder eine Nachfolge in der falschen Form wird nicht übernommen (3.5 Regeln 8 und 9).
- Alle Zeugen eines Logs haben die Form des Pins, auch in `platform/witnesses.rec`; weicht die Form ab, startet der Server nicht. Ein Zeuge gegensigniert nur Logs in der Form seines eigenen Schlüssels: Alle Log-Schlüssel, die er kennt, haben diese Form, sonst startet er nicht.
- Unter einem hybriden Pin wiederholt sich keiner der beiden Teile eines Zeugenschlüssels zwischen zwei Zeugen. Eine Gegensignatur zählt für das Quorum nur, wenn weder der Ed25519- noch der ML-DSA-Schlüssel ihres Zeugen schon gezählt ist.
- Die Schlüssel der Zeugen und des Logs tragen in der Note das Algorithmusbyte 0xff, direkt gefolgt von der festen ASCII-Kennung `gomail/v1/note/ed25519-mldsa65` (30 Byte); das ist die Form, die C2SP „signed-note“ für Signaturtypen ohne eigenes Algorithmusbyte vorsieht. Beim Lesen wird die Kennung byte-genau verglichen; danach folgen genau 32 + 1.952 Byte (öffentlich) bzw. 32 + 32 Byte (privat). Zeugen, die nur Ed25519 kennen, können für eine hybride Plattform nicht gegensignieren.
- Die öffentliche Zeile eines hybriden Zeugen hat die Form `<name>+<hash>+<base64(0xff ‖ Kennung ‖ Ed25519 ‖ ML-DSA-65)>`. Der Schlüssel ist 2.015 Byte lang, die Zeile mit einem Namen von 1 bis 64 Zeichen 2.699 bis 2.762 Zeichen. `<hash>` sind wie bei `note` die ersten vier Byte von SHA-256 über Name, Zeilenumbruch (0x0A) und Schlüssel einschließlich Algorithmusbyte und Kennung; ein hybrider Schlüssel hat deshalb nie denselben Hash wie sein Ed25519-Teil allein. Jede Zeile wird nach dem Dekodieren neu kodiert und mit der Eingabe verglichen, der Hash wird nachgerechnet; eine nicht kanonische Base64-Schreibweise wird abgelehnt. Die Zeile des Log-Schlüssels (Name `gomail-log`) hat dieselbe Form.
- Die private Zeile `PRIVATE+KEY+<name>+<hash>+<base64>` eines hybriden Zeugen trägt 0xff, die Kennung, den Ed25519-Seed und den ML-DSA-Seed (95 Byte, höchstens 214 Zeichen). Ihr `<hash>` wird über den öffentlichen Schlüssel gebildet, nicht über die Seeds.
- Eine hybride Signaturzeile enthält die Kennung nicht: Sie trägt den Hash des Schlüssels (4 Byte) und die hybride Signatur (3.373 Byte).

**Fingerabdruck des Pins.** Ein Client, der das Log prüft, hält dafür einen Prüfindex und verwirft ihn, sobald sich der Fingerabdruck seines Pins ändert. Der Fingerabdruck ist SHA-256 über `"gomail/v1/translog-anchor" || 0x00` und je Identität der Liste Generation (uint32 Big Endian) und Ed25519-Schlüssel; trägt der Pin Widerrufe (Feld 7), folgen `0x00 || "gomail/v1/translog-revoked" || 0x00`, ihre Anzahl (uint32) und je Element Rolle (1 Byte), Generation (uint32), `revoked_at_size` und `revoked_at_time` (je 8 Byte), alle Zahlen Big Endian. Bei einem hybriden Pin folgen danach `0x00 || "gomail/v1/translog-anchor-mldsa" || 0x00` und die ML-DSA-Schlüssel der Identitäten in der Reihenfolge der Liste, jeder mit fester Länge 1.952 Byte. Ein nicht hybrider Pin behält damit seinen Fingerabdruck. Zwei Pins, die sich nur in den ML-DSA-Schlüsseln oder in der Form unterscheiden, haben verschiedene Fingerabdrücke. Unter einem nicht hybriden Pin ist jeder hybride Eintrag des Logs ungültig; eine Herabstufung über den Pin bringt also keine gültige Signatur alter Form hervor.

**Garantien.** Unter der Annahme, dass nicht alle geforderten Zeugen mit dem Server zusammenarbeiten, wird **garantiert erkannt**:

| Manipulation | Erkennung |
|---|---|
| Entfernen oder Ändern eines Logeintrags | Konsistenzbeweis schlägt fehl |
| verschiedene Sichten für verschiedene Clients | Zeuge verweigert den zweiten Kopf, Client erhält keinen gültigen Kopf |
| Zurückhalten eines Widerrufs über 24 Stunden | Aktualitätsgrenze in 2.3, Client stellt die Verarbeitung ein |
| stilles Umleiten einer Adresse | Adresszuordnung fehlt im Log oder widerspricht ihm |

**Nicht garantiert** ist die Erkennung, wenn der Server zusammen mit allen geforderten Zeugen manipuliert, oder wenn er einen Client vollständig vom Netz der Zeugen abschneidet. Im zweiten Fall bemerkt der Client das aber durch die Aktualitätsgrenze, er wird also nicht getäuscht, sondern blockiert.

**Neue Geräte und Wiederherstellung.** Ein Gerät ohne Vorgeschichte hat keinen vertrauenswürdigen Zustand. Es übernimmt ihn deshalb, wo möglich, von einem bestehenden Gerät:

| Fall | Herkunft des Vertrauenszustands |
|---|---|
| zweites Gerät | Kopplung mit dem ersten Gerät per QR-Code, überträgt den zuletzt gesehenen Baumkopf |
| Wiederherstellung aus Seed, anderes Gerät noch vorhanden | wie zweites Gerät |
| Wiederherstellung aus Seed, kein Gerät mehr vorhanden | Vertrauen beim ersten Kontakt, danach Abgleich mit den Vermerken anderer Mitglieder und mit Zeugen. Der Client zeigt deutlich an, dass er noch keinen bestätigten Zustand hat. |
| Erstregistrierung | Vertrauen beim ersten Kontakt, abgesichert durch die fest hinterlegte Plattformidentität |
| mehrere eigene Geräte parallel | jedes Gerät legt seinen Baumkopf ab, die Geräte prüfen sich gegenseitig |

Im PoC werden umgesetzt: Transparenzlog mit Inklusions- und Konsistenzbeweisen, Vermerke der Clients und **ein Zeuge** als eigener Prozess auf einer zweiten Maschine. Mehrere Zeugen und die Kopplung per QR-Code folgen vor dem Betrieb mit echten Mails.

---

## 3. Dateiformat `.gml`

### 3.1 Aufbau

Alle Teile sind binär und kanonisch kodiert (siehe 3.6). Es gibt kein JSON in `.gml`-Dateien, damit Sender und Empfänger garantiert dieselben Bytes authentifizieren.

```
Präambel         6 Byte    "GOML" || Formatversion (0x01) || Suite (0x01 oder 0x02)
Länge Kopf       4 Byte    uint32 Big Endian, höchstens 4 KiB
Kopf             n Byte    kanonisch kodiert
Länge Empfänger  4 Byte    uint32 Big Endian, höchstens 16 KiB
Empfängerteil    m Byte    kanonisch kodiert
Elemente         je Element: Typ (1 Byte) || Länge (uint32 Big Endian) || Wert
```

**Elemente nach dem Empfängerteil.** Jedes Element trägt ein Typbyte. Dadurch ist die Struktur der Datei ohne Schlüssel eindeutig lesbar:

| Typ | Element | Wert |
|---|---|---|
| `0x01` | Block | Chiffrat eines Blocks, nicht der letzte |
| `0x02` | letzter Block | Chiffrat des letzten Blocks |
| `0x03` | Trailer | Signatur, kanonisch kodiert |

Zulässige Reihenfolge: beliebig viele `0x01`, genau ein `0x02`, danach höchstens ein `0x03`, danach Dateiende. Jede andere Folge, jeder unbekannte Typ und jedes Byte nach dem Dateiende einer gültigen Folge führt zur Ablehnung. Das Typbyte muss zum Letzter-Block-Flag im Nonce passen (siehe 3.3). Ein als `0x02` markierter Block, der mit Flag 0x00 verschlüsselt wurde, und umgekehrt, scheitert bei der Entschlüsselung.

**Kopf** (Felder in genau dieser Reihenfolge):

| Nr. | Feld | Typ |
|---|---|---|
| 1 | `kind` | uint8: 1 mail, 2 meta, 3 pending, 4 wrap, 5 index |
| 2 | `mailbox_id` | 16 Byte |
| 3 | `epoch` | uint32 |
| 4 | `file_id` | 16 Byte, gleich der ID im Dateinamen |
| 5 | `nonce_prefix` | 7 Byte, zufällig |
| 6 | `chunk_size` | uint32, im PoC fest 65536 |
| 7 | `created` | int64, Millisekunden seit 1970 UTC. Bei Art `meta` immer die Empfangszeit der Mail, unverändert über alle Versionen |
| 8 | `version` | uint32. Bei Art `meta` Pflicht und mindestens 1, bei allen anderen Arten verboten |

`file_id` bindet den Inhalt an genau eine Datei. Vertauscht jemand zwei Mails desselben Postfachs, schlägt die Entschlüsselung fehl.

**Empfängerteil:** Liste von 1 bis 4 Einträgen mit `type` (uint8: 1 epoch-content, 2 epoch-meta, 3 user-unwrap, 4 recovery), `id` (16 Byte), `gen` (uint32), `enc` (HPKE-Kapselung) und `wrapped_key`. Die Längen hängen von der Suite in der Präambel ab: `enc` 32 Byte bei Suite 1, 1.120 Byte bei Suite 2; `wrapped_key` 48 Byte bei beiden. Vier Einträge belegen bei Suite 2 5.002 Byte, die Grenze von 16 KiB bleibt. Ein Empfängerteil der Suite 2 nennt nur hybride Schlüssel.

**Trailer.** Der Trailer ist bei Suite 1 höchstens 1 KiB, bei Suite 2 höchstens 4 KiB groß. Seine Signatur hat die Länge ihrer Suite (3.4); eine andere Länge wird abgelehnt. Die Formatversion bleibt 0x01, weil sich der Aufbau mit Suite 2 nicht ändert.

**Dateien sind unveränderlich.** Der Empfängerteil wird beim Erzeugen festgelegt und danach nie ergänzt. Ein Wiederherstellungsempfänger wird nicht in einzelne Dateien eingetragen, sondern auf Ebene der Epoche wie ein Mitglied behandelt (siehe 2.4). Der Empfängerteil ist geschützt durch:

- HPKE: Jeder Eintrag ist einzeln an den Kopf gebunden.
- Signatur: Bei signierten Dateien deckt sie den gesamten Empfängerteil ab.
- Mails sind selbst nicht signiert. Der Client öffnet eine Mail nur, wenn der SHA-256 der gesamten Mail-Datei mit dem Wert in ihren signierten Metadaten übereinstimmt (siehe 7). Damit ist auch ihr Empfängerteil abgedeckt.

### 3.2 Verpacken des Dateischlüssels

Für das Verpacken wird keine eigene Konstruktion verwendet, sondern **HPKE nach RFC 9180** im Base-Modus mit der KEM der Suite: DHKEM(X25519, HKDF-SHA256) bei Suite 1, MLKEM768-X25519 (KEM-ID 0x647a, `hpke.MLKEM768X25519`) bei Suite 2; KDF HKDF-SHA256 und AEAD AES-256-GCM bei beiden. HPKE ist genau für diesen Zweck spezifiziert und analysiert. `info` und AAD sind für beide Suiten gleich; die Suite ist über die KEM-ID im Schlüsselplan und über die Präambel in der AAD gebunden.

1. Zufälligen Dateischlüssel (32 Byte) aus `crypto/rand` erzeugen
2. `info = "gomail/v1/wrap" || 0x00 || type (1 Byte) || id (16 Byte) || gen (uint32 Big Endian)`, eine Verkettung fester Breiten von genau 36 Byte, kein Datensatz nach 3.6
3. `enc, sender = hpke.NewSender(empfänger_pub, HKDFSHA256, AES256GCM, info)`
4. `wrapped_key = sender.Seal(aad = SHA-256("gomail/v1/aad/wrap" || 0x00 || Präambel || Kopf), dateischlüssel)`. `Kopf` ist hier und in 3.3 die kanonische Kodierung des Kopfdatensatzes ohne das vorangestellte Längenfeld. Die Länge ist durch die Kodierung selbst eindeutig.
5. `enc` und `wrapped_key` kommen in den Empfängereintrag

Beim Entpacken müssen `type`, `id` und `gen` des Eintrags zum eigenen Schlüssel passen. Andernfalls wird der Eintrag übersprungen, ohne einen Entschlüsselungsversuch. Schlägt `hpke.NewRecipient` oder `Open` fehl, etwa wegen eines falschen Empfängers, eines anderen `info`, eines ungültigen öffentlichen Schlüssels oder einer manipulierten Verpackung, wird die Datei abgelehnt.

Jeder Aufruf von `hpke.NewSender` erzeugt einen neuen flüchtigen Schlüssel und damit einen neuen Kontext. Eine Wiederverwendung ist konstruktiv ausgeschlossen.

**Keine eigene Implementierung.** HPKE kommt ausschließlich aus `crypto/hpke` der Standardbibliothek (ab Go 1.26, `hpke.NewSender` und `hpke.NewRecipient`). Das Paket `envelope` setzt nur das Dateiformat darum herum um. Die Testvektoren aus RFC 9180 dienen als Regressionstest, nicht als Ersatz für eine Prüfung.

**Was HPKE nicht leistet.** HPKE schützt weder gegen Wiedereinspielen noch bietet es Vorwärtssicherheit, wenn der Empfängerschlüssel später kompromittiert wird. Im Dateiformat ist beides auch nicht die Aufgabe von HPKE: Gegen Wiedereinspielen schützen Signaturen, Epochenkette und Versionszähler (siehe 2.4 und 7). Vorwärtssicherheit gibt es nur grob über Epochen: Wird ein Epochenschlüssel später kompromittiert, sind genau die Mails dieser Epoche betroffen, nicht ältere oder neuere.

**Ungültige öffentliche Schlüssel.** `crypto/ecdh` liefert bei X25519 einen Fehler, wenn das gemeinsame Geheimnis null ist (Punkte kleiner Ordnung). Dieser Fehler führt immer zum Abbruch und darf nie übergangen werden. Bei Suite 2 werden öffentliche Schlüssel und Kapselungen falscher Länge, ein ungültiger ML-KEM-Schlüssel und ein X25519-Teil kleiner Ordnung abgelehnt. Jeder Fehler aus `crypto/hpke` führt zum Abbruch.

### 3.3 Inhalt

Der Inhalt folgt der STREAM-Konstruktion (Hoang, Reyhanitabar, Rogaway, Vizár 2015), wie sie auch age und Tink verwenden:

- Inhaltsschlüssel: `HKDF-SHA256(ikm = dateischlüssel, salt = nonce_prefix, info = "gomail/v1/content")`, 32 Byte
- Blöcke zu `chunk_size`, jeder mit AES-256-GCM verschlüsselt
- Nonce pro Block: `nonce_prefix (7) || Blockzähler uint32 Big Endian (4) || Letzter-Block-Flag (1)`
- AAD pro Block: `SHA-256("gomail/v1/aad/block" || 0x00 || Präambel || Kopf)`

Blockindex und Dateiende sind damit kryptografisch gebunden: Der Index steckt im Nonce, das Ende im Flag, und ein Block entschlüsselt nur an genau seiner Position mit genau seinem Flag. Authentifiziert wird so die gesamte Datei als Folge, nicht nur einzelne Blöcke.

Verbindliche Regeln:

1. Jeder Dateischlüssel verschlüsselt genau eine Datei. Ein Dateischlüssel wird nie wiederverwendet, auch nicht beim Neuschreiben derselben Mail. Jede Änderung erzeugt eine neue Datei mit neuem Dateischlüssel und neuem `nonce_prefix`.
2. Der Blockzähler beginnt bei 0, steigt um genau 1 und darf nicht überlaufen. Der Inhalt einer Datei ist auf 50 MiB (52.428.800 Byte) begrenzt, also höchstens 800 Blöcke.
3. Alle Blöcke außer dem letzten sind genau `chunk_size` groß. Der letzte Block trägt das Flag 0x01, alle anderen 0x00.
4. **Leerer Inhalt:** genau ein Block mit 0 Byte Klartext und Flag 0x01.
5. **Inhalt genau ein Vielfaches von `chunk_size`:** Der letzte volle Block trägt das Flag 0x01. Es folgt kein zusätzlicher leerer Block. Der Schreiber hält dafür beim Streaming immer einen Block zurück, bis er weiß, ob noch Daten folgen.
6. Ein leerer letzter Block ist nur bei leerem Inhalt zulässig.
7. Fehlt das Element `0x02`, ist die Datei abgeschnitten und ungültig. Folgt nach ihm etwas anderes als genau ein Trailer `0x03`, ist sie ebenfalls ungültig.
8. **Fail closed:** Schlägt die Authentifizierung eines beliebigen Blocks fehl, ist die gesamte Datei ungültig. Der Client entschlüsselt in einen temporären Puffer und gibt Inhalt erst frei, wenn der letzte Block erfolgreich geprüft ist. Bereits entschlüsselte Teile werden bei einem Fehler verworfen.

Damit lässt sich keine Datei unbemerkt in ein anderes Postfach oder an eine andere Stelle verschieben, und Blöcke können weder vertauscht, verdoppelt noch abgeschnitten werden.

**Grenzen für den Parser.** Alle Längenfelder werden vor jeder Speicherreservierung gegen die Höchstwerte geprüft. Unbekannte Formatversionen, Suiten, Feldnummern oder Typen, doppelte Felder und falsche Reihenfolge führen zum Abbruch.

### 3.4 Signatur

Metadaten, Verpackungen und Begriffslisten tragen einen Trailer (Element `0x03`) mit `signer_type` (uint8: 1 Plattform-Ingest, 2 Benutzer), `signer_id` (16 Byte), `signer_gen` (uint32) und `sig`.

```
sig = Ed25519( "gomail/v1/sig/" || Name der Dateiart || 0x00 || kanonische Struktur )
```

`sig` ist bei Suite 1 eine Ed25519-Signatur (64 Byte), bei Suite 2 eine hybride Signatur nach 3.7 (3.373 Byte) über dieselbe Struktur.

Das ist ein Fall der allgemeinen Regel in 3.7. Der Name der Dateiart ist ASCII (`mail`, `meta`, `pending`, `wrap`, `index`). Die kanonische Struktur enthält immer den SHA-256 über alle Bytes der Datei vor dem Trailer-Element, also Präambel, Kopf, Empfängerteil und alle Block-Elemente einschließlich Typbyte und Länge. Je nach Dateiart kommen weitere Felder hinzu (siehe 7). Signiert wird also stets das Chiffrat, sodass auch der Server Signaturen ohne Schlüssel prüfen kann. Das Präfix mit `kind` verhindert, dass eine Signatur für eine Dateiart als Signatur für eine andere ausgegeben werden kann.

### 3.5 Algorithmen-Suite

| Suite | Schlüsseleinigung | Ableitung | Verschlüsselung | Signatur |
|---|---|---|---|---|
| 1 | HPKE, DHKEM(X25519, HKDF-SHA256) | HKDF-SHA256 | AES-256-GCM | Ed25519 |
| 2 | HPKE mit `MLKEM768X25519` (hybrid, KEM-ID 0x647a) | HKDF-SHA256 | AES-256-GCM | Ed25519 + ML-DSA-65 (hybrid, 3.7) |

Alle Primitive stehen in der Standardbibliothek bereit (geprüft mit Go 1.27.5): `crypto/hpke` (inklusive des hybriden KEM für Suite 2), `crypto/ecdh`, `crypto/mlkem`, `crypto/mldsa`, `crypto/hkdf`, `crypto/aes`, `crypto/cipher`, `crypto/hmac`, `crypto/ed25519`. Ausnahmen sind Argon2id aus `golang.org/x/crypto` für den Schlüsselspeicher des Clients und die NFC-Prüfung aus `golang.org/x/text` für die kanonische Kodierung.

**Schutz gegen Herabstufung.** Eine Suite ist kein frei wählbarer Wert:

1. Es gibt die Suiten 1 und 2. Jede andere Nummer wird abgelehnt.
2. Jede Epoche legt in ihrer signierten `epoch.rec` fest, welche Suite für sie gilt. Eine Datei mit einer anderen Suite als der ihrer Epoche wird abgelehnt.
3. Eine Epoche darf nur eine gleiche oder neuere Suite haben als ihre Vorgängerin. Ein Wechsel zurück wird abgelehnt. Das gilt auch über verworfene Epochen hinweg: Vorgängerin ist die Epoche mit der nächstniedrigeren Nummer, auch wenn sie verworfen ist oder die neue Epoche sie verwirft.
4. Es gibt keinen Rückfall: Kann ein Client eine Suite nicht, verarbeitet er die Datei nicht, statt eine andere zu versuchen.
5. Eine Epoche mit Suite 2 nennt als Mitglieder und Vertretungen nur hybride Benutzer (2.2). Wiederherstellungsempfänger sind immer hybrid (2.4).
6. Eine Epoche, die als Mitglied oder Vertretung einen hybriden Benutzer nennt, hat Suite 2.
7. Signaturen über `epoch.rec`, `wrap-accept` und `.gml`-Dateien einer Epoche haben die Form ihrer Suite: Ed25519 bei Suite 1, hybrid bei Suite 2. Das folgt aus 5, 6, 8 und 9; eine Ausnahme gibt es nicht.
8. Jede Signatur hat die Form des Schlüssels: Hat ein Unterzeichner einen hybriden Schlüssel, gilt von ihm nur eine hybride Signatur. Welche Form erwartet wird, folgt aus dem schon geprüften Schlüssel, nie aus der Länge der Signatur; bei `epoch.rec` aus der Suite, nachdem 5, 6 und 9 sie an die Mitglieder und den Pin gebunden haben.
9. Ein Pin ist ganz hybrid oder gar nicht (2.3). Das Log einer Plattform mit hybridem Pin nimmt nur hybride Benutzer und nur Epochen mit Suite 2 auf, das Log einer Plattform mit nicht hybridem Pin nur nicht hybride Benutzer und nur Epochen mit Suite 1. Die Form einer Plattform ändert sich nie: Eine Identität zertifiziert nur Schlüssel und eine Nachfolgerin ihrer eigenen Form. Ab Version 1.5 entsteht damit auf einer hybriden Plattform keine Epoche mit Suite 1.

Regel 8 gilt für jede Signaturprüfung, nicht nur im Log: auch bei Trailern, `wrap-accept`, Vermerken (`checkpoint`), Baumköpfen und Gegensignaturen und bei Plattformschlüsseln aus dem Pin. Regeln 8 und 9 prüft außerdem jeder, der das Log prüft: der Server beim Eintragen, der Client in seinem Prüfindex und vor jeder Verwendung einer Epoche, der Server zusätzlich vor jeder Zustellung. Bei `epoch.rec` wird die Suite an die Form des Pins und an die Form des Unterzeichners gebunden, bevor die Signatur geprüft wird. Für jedes eingetragene Mitglied folgen Regeln 5 und 6 daraus, weil jeder zugelassene Benutzer die Form des Pins hat; das Log verlangt dafür nicht, dass jedes Mitglied eingetragen ist. Der Client prüft Regeln 5 und 6 zusätzlich beim Anlegen gegen die `user.rec` der Mitglieder. Eine Epoche oder ein Benutzer, der eine der Regeln verletzt, ist ungültig.

**Wechsel der Suite.** Neue Epochen bekommen die höchste Suite, die alle Empfänger können. Mit Regel 9 ist das je Plattform fest: Auf einer Plattform mit hybridem Pin hat jede Epoche Suite 2, auf einer mit nicht hybridem Pin jede Suite 1. Ein Wechsel der Suite innerhalb eines Postfachs kommt deshalb nicht vor. Auf einer Plattform mit nicht hybridem Pin warnt `gomailctl` bei jedem Befehl mit einer Zeile auf stderr, dass die Daten dieser Plattform nur Suite 1 haben und gegen einen Quantenrechner nicht geschützt sind (8). Niemand wird automatisch aus einem Postfach entfernt.

### 3.6 Kanonische Kodierung

Alles, was signiert oder als AAD verwendet wird, ist binär und eindeutig kodiert. Das gilt für den Kopf, den Empfängerteil, den Trailer und für alle Datensätze (`.rec`) wie `user.rec` oder `epoch.rec`.

1. Ein Datensatz ist eine Folge von Feldern: Feldnummer (uint8), Länge (uint32 Big Endian), Wert.
2. Felder stehen in aufsteigender Nummer, jede Nummer höchstens einmal. Pflichtfelder fehlen nie.
3. Ganzzahlen haben feste Breite und Big Endian. Zeichenketten sind gültiges UTF-8 in Unicode-Normalform NFC und dürfen kein Nullbyte enthalten. Geprüft wird mit `norm.NFC.IsNormalString` aus `golang.org/x/text`. Es gibt keine eigene Normalisierung.
4. Listen sind ein Feld, dessen Wert eine Anzahl (uint32 Big Endian) und danach die Elemente enthält. Jedes Element ist `Länge (uint32 Big Endian) || eingebetteter Datensatz`, und der eingebettete Datensatz beginnt wie jeder Datensatz mit seinem Typ-String und einem Nullbyte. Die Summe der Elementlängen muss die Feldlänge exakt ausfüllen.
5. Jeder Datensatz beginnt mit seinem Typ-String und einem Nullbyte, etwa `gomail/v1/rec/epoch` || 0x00. Dadurch ist eine Struktur nie mit einer anderen verwechselbar.
6. Der Decoder lehnt alles ab, was nicht exakt diesen Regeln entspricht. Kodieren und erneutes Dekodieren muss byte-identisch dieselbe Folge ergeben.

JSON-Darstellungen in diesem Dokument dienen nur der Lesbarkeit. `gomailctl inspect` gibt Datensätze als JSON aus, geprüft und signiert wird aber immer die Binärform.

### 3.7 Signaturdomänen

Für alle Ed25519-Signaturen alter Form, also von Unterzeichnern ohne hybriden Schlüssel, gilt eine einzige Regel:

```
sig = Ed25519( "gomail/v1/sig/" || Kurzname || 0x00 || signierte Bytes )
```

Der Kurzname ist ASCII ohne Schrägstrich. Bei Datensätzen ist er der Datensatztyp ohne das Präfix `gomail/v1/rec/`, bei `.gml`-Dateien der Name der Dateiart. Die signierten Bytes sind bei Datensätzen die kanonische Kodierung ohne Signaturfeld, bei Dateien die Struktur aus 3.4.

**Hybride Signatur.** Für Unterzeichner mit Ed25519- und ML-DSA-65-Schlüssel gilt:

```
M'  = "gomail/v1/hsig/" || Kurzname || 0x00 || signierte Bytes
sig = Ed25519(M') || ML-DSA-65(M', Kontext "gomail/v1/hsig")
```

- Kurzname und signierte Bytes sind dieselben wie bei der Regel oben. Die Signatur steht im bestehenden Signaturfeld des Datensatzes bzw. Trailers; der ML-DSA-Schlüssel steht in einem eigenen Feld neben dem Ed25519-Schlüssel (3.8).
- Die Signatur ist genau 3.373 Byte lang: 64 Byte Ed25519, danach 3.309 Byte ML-DSA-65, in dieser Reihenfolge. Gültig ist sie nur, wenn beide Teile über `M'` gelten, ML-DSA mit genau dem Kontext `gomail/v1/hsig` (14 Byte). Jeder Fehler aus `crypto/ed25519` oder `crypto/mldsa` macht sie ungültig. Es gibt keinen Fall, in dem ein Teil allein genügt.
- ML-DSA-65 ist hier das reine ML-DSA aus FIPS 204 (ML-DSA.Sign und ML-DSA.Verify mit `M'` als Nachricht und dem Kontext als ctx), nicht HashML-DSA und nicht die Variante mit vorab berechnetem μ (external μ, in Go `crypto.MLDSAMu`).
- Der Unterzeichner signiert ML-DSA deterministisch, also mit rnd = 32 Nullbytes (in Go `SignDeterministic`), damit erneutes Signieren dieselben Bytes ergibt und Vektoren byte-genau vergleichbar sind; der Prüfer prüft das nicht.
- `M'` unterscheidet sich von der Nachricht alter Form im elften Byte. Der Ed25519-Teil einer hybriden Signatur ist deshalb nie eine gültige Signatur alter Form, auch nicht unter demselben Schlüssel, und eine Signatur alter Form lässt sich nicht zu einer hybriden ergänzen. Das Präfix steht für genau die Kombination Ed25519 und ML-DSA-65.
- Welche Form gilt, regelt 3.5 Regeln 7 und 8.

Baumköpfe und Gegensignaturen einer hybriden Plattform verwenden dieselbe Konstruktion mit dem reservierten Kurznamen `note` und dem Text der Note als signierten Bytes, mit dem Algorithmusbyte 0xff und der festen Kennung `gomail/v1/note/ed25519-mldsa65` im Schlüssel der Note (Typen ohne eigenes Byte nach C2SP „signed-note“, 2.7); die Kennung geht in den Schlüssel-Hash ein.

| Kurzname | signiert | Schlüssel |
|---|---|---|
| `platform-cert` | Zertifikat für Admin- oder Ingest-Schlüssel | Plattformidentität |
| `platform-succ` | Nachfolge der Plattformidentität | vorherige Generation der Plattformidentität |
| `user-gen` | Generationszertifikat eines Benutzers | Benutzer-Root |
| `epoch` | `epoch.rec` | Identität des erzeugenden Mitglieds |
| `address` | Adresszuordnung | Admin-Schlüssel |
| `checkpoint` | Vermerk eines Clients zum Baumkopf | Identität des Benutzers |
| `user` | `user.rec`, bindet Benutzer-ID an den öffentlichen Root und die Liste der Generationen | Benutzer-Root |
| `invite` | Einladungscode mit Ablaufzeit | Admin-Schlüssel |
| `wrap-accept` | Gegensignatur eines Mitglieds über seine eigene Verpackung (siehe 2.2, Generationen) | Identität des Mitglieds |
| `mail`, `meta`, `pending`, `wrap`, `index` | `.gml`-Dateien nach 3.4 | Ingest-Schlüssel oder Identität des Benutzers |
| `note` | reserviert: Baumköpfe und Gegensignaturen in hybrider Form, nur mit dem Präfix `gomail/v1/hsig/` | Log-Schlüssel (Ingest), Zeugen |

Kurznamen sind eindeutig und kommen in genau einer Zeile vor. Ein neuer signierter Typ braucht einen neuen Kurznamen. Signaturen über den Baumkopf des Transparenzlogs und von Zeugen folgen dem Format von `golang.org/x/mod/sumdb/note`; in der Form Ed25519 fallen sie nicht unter diese Regel, in der hybriden Form verwenden sie den Kurznamen `note` nach dem Absatz „Hybride Signatur“. `note` gibt es nur in der hybriden Form.

### 3.8 Datensätze und Grenzen für Suite 2 und hybride Schlüssel

Kein bestehendes Feld ändert Nummer, Typ-String oder Bedeutung. Neue Felder sind im Schema optional; ob sie Pflicht oder verboten sind, folgt aus Regeln über schon geprüfte Daten. Wo eine Länge von Suite oder Form abhängt, steht im Schema die größte Länge als Höchstwert, und nach dem Dekodieren wird die genaue Länge geprüft, bevor der Wert verwendet wird. Die Kodierung der Suite 1 bleibt dadurch byte-gleich, weil 3.6 jede Länge mitschreibt. Es gibt keinen neuen Typ-String und keinen neuen Kurznamen außer dem reservierten `note`; neu ist nur das Präfix der hybriden Form (`gomail/v1/hsig/`, 3.7).

| Datensatz | Änderung in Version 1.5 |
|---|---|
| `user-gen` | neue Felder 7 `unwrap_hybrid_pub` (MLKEM768-X25519, 1.216 Byte) und 8 `identity_mldsa_pub` (1.952 Byte), mitsigniert. Feld 6 `sig` 64 oder 3.373 Byte. Bei einem hybriden Benutzer sind 7 und 8 Pflicht und die Signatur hybrid, bei anderen Benutzern sind 7 und 8 verboten. Feld 3 (X25519) bleibt Pflicht. |
| `user` (`user.rec`) | neues Feld 5 `root_mldsa_pub` (1.952 Byte), Feld 4 `sig` 64 oder 3.373 Byte. Feld 5 ändert sich nie (2.2). |
| `epoch` (`epoch.rec`) | Felder 6 `content_pub` und 7 `meta_pub` nach Feld 5 (Suite): 32 Byte bei Suite 1, 1.216 Byte bei Suite 2. Feld 13 `sig` in der Form der Suite (3.5 Regel 7). |
| `epoch-keys` (Inhalt einer Verpackung) | unverändert, die drei Schlüssel `content`, `meta` und `index` zu je 32 Byte. Bei Suite 2 sind `content` und `meta` die Seeds des hybriden KEM. Gedeutet werden sie nach der Suite der Epoche; die daraus berechneten öffentlichen Schlüssel müssen gleich denen in `epoch.rec` sein. |
| `recovery-pub` | neues Feld 4 `unwrap_hybrid_pub` (1.216 Byte), Pflicht. Feld 2 (X25519) bleibt Pflicht. |
| `wrap-accept` | Feld 6 `sig` in der Form der Suite der Epoche |
| `checkpoint`, `address` | Signaturfeld in der Form des Schlüssels des Unterzeichners |
| `keystore-content` | Schlüsselspeicher Version 2 mit den Feldern 4 `unwrap_hybrid` und 5 `identity_mldsa` (Seeds, je 32 Byte). Version 2 hat die Felder 4 und 5, Version 1 hat sie nie; eine Datei, die davon abweicht, wird abgelehnt. Version 2 gilt genau für hybride Benutzer, Version 1 genau für nicht hybride; das prüft der Client beim Öffnen gegen `user.rec` (2.2). Feld 3 bleibt Pflicht. Version 1 wird weiter gelesen. |
| `platform-cert` | neues Feld 7 `pub_mldsa` (1.952 Byte); Feld 6 `sig` in der Form der ausstellenden Identität |
| `platform-succ` | neues Feld 5 `pub_mldsa` (1.952 Byte); Feld 4 `sig` in der Form der vorigen Identität |
| `platform-key` (private Schlüsseldatei, nie im Datenverzeichnis) | neues Feld 4 `seed_mldsa` (32 Byte), Pflicht genau bei einer Plattform mit hybridem Pin, sonst verboten; eine Schlüsseldatei, die davon abweicht, wird abgelehnt |
| `platform-identity`, `witness` | neues Feld 3 `pub_mldsa` (1.952 Byte) |
| `platform-pin` | neues Feld 9 `pub_mldsa` der aktuellen Identität (zu Feld 2); Identitäten (Feld 8) und Zeugen (Feld 5) mit Feld 3. Feld 9 ist vorhanden genau dann, wenn alle Einträge von Feld 8 und Feld 5 Feld 3 tragen, und dann gleich Feld 3 des letzten Elements von Feld 8, so wie Feld 2 gleich dessen Ed25519-Schlüssel ist. Ganz hybrid oder gar nicht (3.5 Regel 9); ein Pin, der davon abweicht, wird abgelehnt. |
| `platform-revoked` | unverändert |

Feste Regeln beim Dekodieren:

- Ein hybrider Benutzer hat in jeder Generation die Felder 7 und 8, ein nicht hybrider in keiner.
- Ein Zertifikat oder eine Nachfolge, die eine hybride Identität ausstellt, trägt `pub_mldsa`; eine, die eine nicht hybride Identität ausstellt, trägt es nicht.
- Eine Generation, die von der Form ihres `user.rec` abweicht, macht den ganzen `user.rec` ungültig.
- Ein `recovery-pub` ohne Feld 4 wird abgelehnt. Das ist die einzige Stelle, an der Daten von vor Version 1.5 nicht mehr gelesen werden; einen Befehl, der solche Datensätze anlegt, gab es nicht (9.2).

**Feld 3 hybrider Generationen.** Der X25519-Entpackschlüssel einer hybriden Generation bleibt Pflicht, obwohl keine Epoche der Suite 1 einen hybriden Benutzer nennt. Er wird wie bisher abgeleitet und gegen `user.rec` geprüft, aber nie zum Verpacken verwendet: Eine Datei der Suite 2 nennt nur hybride Empfänger, und ein Leser lehnt eine Verpackung der Suite 1 in einer Epoche der Suite 2 ab (3.5 Regel 2). Dasselbe gilt für Feld 2 von `recovery-pub`.

**Grenzen je Suite und Form.** Grenzen der Suite 1 und nicht hybrider Schlüssel bleiben unverändert:

| Grenze | Suite 1, nicht hybrid | Suite 2, hybrid | Bedarf bei Suite 2 |
|---|---|---|---|
| Trailer einer `.gml`-Datei | 1 KiB | 4 KiB | 3.436 Byte |
| Empfängerteil | 16 KiB, höchstens 4 Einträge | gleich | 5.002 Byte |
| Datensatzdatei (`epoch.rec`, Zertifikate, Vermerke) | 64 KiB | gleich | `epoch.rec` höchstens 52.252 Byte (64 Mitglieder, 1.024 `discards`) |
| Verpackung | 16 KiB | gleich | etwa 5 KiB |
| `user.rec` | 512 KiB | gleich | – |
| Generationen in `user.rec` | 1.024 | 64 | 433.444 Byte bei 64 Generationen |
| Baumkopf | 16 KiB | 96 KiB | 77.928 Byte (Log und 16 Zeugen) |
| Pin | 64 KiB | 640 KiB beim Lesen jedes Pins; ein nicht hybrider Pin über 64 KiB wird nach dem Dekodieren abgelehnt | 596.525 Byte (256 Identitäten, 16 Zeugen, 512 Widerrufe) |
| Identitäten, Zeugen, Widerrufe im Pin | 256, 16, 512 | gleich | – |
| Zeugenschlüsselzeile (Wert von `--witness`) | 256 Zeichen | 4 KiB | 2.762 Zeichen, mit `<name>=` 2.827 |
| private Schlüsseldatei des Zeugen | 512 Byte | gleich | 214 Zeichen |
| Prüfindex des Clients | 256 MiB | gleich | etwa 5,5 KB je hybridem Benutzer mit einer Generation |

Welche Grenze gilt, folgt aus Daten, die vorher geprüft sind:

- beim Trailer aus dem Suite-Byte der Präambel;
- beim Baumkopf aus der Form des Pins bzw. des gepinnten Log-Schlüssels, beim Zeugen aus der Form seines eigenen Schlüssels; ein Kopf, der für die Form zu groß ist, wird vor jeder Speicherreservierung abgelehnt;
- bei `user.rec` aus Feld 5;
- beim Pin gibt es keine vorher geprüfte Form, weil sie im Pin selbst steht. Jeder Pin wird deshalb mit 640 KiB gelesen und nach dem Dekodieren gegen die Grenze seiner Form geprüft.

Die Form steht dabei immer als eigene Angabe fest, im Pin, im geprüften Schlüssel oder in der Konfiguration eines Dienstes. Bei einer Schlüsselzeile der Note ist das Algorithmusbyte mit der Kennung (2.7) diese Angabe; es wird beim Lesen geprüft. Die Form wird nie aus der Länge eines Schlüssels oder einer Signatur erschlossen und nie über eine Prüfung des Go-Typs, etwa welcher Typ hinter einem `note.Verifier` steht.

---

## 4. Ablage im Dateisystem

Das Datenverzeichnis enthält keinerlei private Schlüssel von Benutzern. Private Schlüssel der Plattform liegen dort ebenfalls nicht, der Ingest-Schlüssel wird dem Server beim Start getrennt übergeben. Bei einer hybriden Plattform enthält die Ingest-Schlüsseldatei auch den ML-DSA-Seed (3.8, `platform-key`).

```
data/
  platform/
    identity-1.pub               öffentlicher Identitätsschlüssel der Plattform
    identity-2.succ              Nachfolge, signiert von Generation 1
    admin-1.pub
    admin-1.cert                 Zertifikat, signiert mit der Identität
    ingest-1.pub
    ingest-1.cert                Zertifikat, signiert mit der Identität
    witnesses.rec                öffentliche Schlüssel der Zeugen
  users/
    <user-id>/user.rec          öffentliche Schlüssel, signiert
  invites/
    <code>.json                  Einladungscodes
  addresses.json                 Adresse oder Alias zu Postfach-ID
  log/
    entries/                     Einträge des Transparenzlogs
    tree/                        Hashes des Merkle-Baums
    heads/<n>.sig                signierte Baumköpfe
  mailboxes/
    <postfach-id>/
      mailbox.rec               aktuelle Epoche
      epochs/
        <n>/
          epoch.rec             Nummer, Beginn, Grund
          content.pub
          meta.pub
          members/<user-id>.wrap
          folders.gml            Name des Postfachs und Ordnerliste, für meta dieser Epoche, signiert
      mail/
        <ordner-id>/
          <mail-id>.gml          Mail, für content der Epoche
          <mail-id>.meta.gml     Metadaten, für meta der Epoche, signiert
      pending/
        <n>/<batch-id>.gml       Begriffslisten, für meta der Epoche, signiert
      checkpoints/
        <user-id>-<device-id>.rec   zuletzt gesehener Baumkopf, signiert vom Client
      index/
        <n>/<device-id>-<lfd>.gml  Indexsegmente: Suchmarken und Mail-IDs, unveränderlich, vom Client signiert
        <n>/fulltext.gml         Volltextindex des Clients, für meta der Epoche
  spool/                         laufende Annahmen, bereits für das Postfach verschlüsselt
  work/                          ausgelagerte Vorverarbeitung, flüchtiger Schlüssel
```

Alle IDs sind zufällig (128 Bit, base32). Ordnernamen stehen nur verschlüsselt in `folders.gml`.

**Öffentliche Schlüsseldateien.**

- `content.pub`, `meta.pub`: Kopien der öffentlichen Epochenschlüssel aus `epoch.rec`, 32 Byte bei Suite 1, 1.216 Byte bei Suite 2.
- `platform/{identity,admin,ingest}-<gen>.pub`: bei einer hybriden Plattform Ed25519-Schlüssel und ML-DSA-65-Schlüssel hintereinander (1.984 Byte), sonst 32 Byte. Verglichen wird mit beiden Schlüsseln des Zertifikats bzw. des Pins.

**Name und Ordnerliste pro Epoche.** Jede Epoche hat ihre eigene `folders.gml`, verschlüsselt für den `meta`-Schlüssel genau dieser Epoche. Wer eine Epoche anlegt, auch im Vorrat, schreibt die aktuelle Ordnerliste mit hinein. Ändert ein Mitglied die Ordner, schreibt sein Client die Liste neu für die aktuelle und alle bereits angelegten künftigen Epochen. Ein Client liest die Liste der neuesten Epoche, auf die er Zugriff hat. Eine Vertretung mit Zugriff auf einen vergangenen Zeitraum sieht damit die Ordner dieses Zeitraums, und das Löschen alter Epochen nimmt nie Name oder Ordner der neueren mit.

**Was im Dateisystem sichtbar bleibt:** Anzahl und Größe der Dateien, Zeitstempel, Mitgliedschaften, Zuordnung von Adressen zu Postfächern, Anzahl der Mail-IDs pro Suchmarke.

---

## 5. SMTP und Empfang

### 5.1 SMTP im PoC

- Port 2525, ohne TLS, ohne Anmeldung
- **ausschließlich an `127.0.0.1` oder ein isoliertes Testnetz gebunden.** Ein öffentlich erreichbarer Betrieb ist im PoC ausgeschlossen, weil Inhalte auf dem Transportweg ungeschützt sind und jeder Mails einspeisen könnte.
- Befehle: `EHLO`, `HELO`, `MAIL FROM`, `RCPT TO`, `DATA`, `RSET`, `NOOP`, `QUIT`
- maximale Größe 25 MiB (26.214.400 Byte, `SIZE` in `EHLO`), maximal 100 Empfänger
- unbekannte Empfänger: `550 5.1.1`
- Zeilenenden CRLF, Zeilen höchstens 1.000 Zeichen, Dot-Unstuffing beim Lesen
- Zeitlimits nach RFC 5321: 5 Minuten pro Befehl, 10 Minuten für `DATA`
- höchstens 20 gleichzeitige Verbindungen, höchstens 5 pro IP-Adresse
- Mindestrate bei `DATA` von 1 KB/s gemittelt über 60 Sekunden, darunter wird die Verbindung getrennt (gegen absichtlich langsame Verbindungen)
- höchstens 1.000 Mails pro Stunde und IP-Adresse, darüber `451 4.7.1`
- Sinkt der freie Platz im Datenverzeichnis unter 10 %, nimmt der Server keine Mails mehr an und antwortet mit `452 4.3.1`. Absender stellen dann später erneut zu, nichts geht verloren.
- Die Vorverarbeitung hat eine feste Obergrenze für RAM und `work/`. Ist sie erreicht, wird nicht weiter ausgelagert, sondern die Mail nur mit dem Marker `unprocessed` abgelegt (siehe 5.3).

Diese Grenzen machen den PoC robuster, schützen aber nicht gegen einen verteilten Angriff aus vielen Quellen. Das gehört zum Schutz gegen Missbrauch vor dem Betrieb mit echten Mails.

TLS, Ratenbegrenzung und Schutz gegen Missbrauch sind Voraussetzung für jeden Betrieb mit echten Mails und folgen nach dem PoC.

### 5.2 Ablauf

1. **RCPT TO:** Adresse gegen `addresses.json` prüfen und Postfach-ID merken. Zeigen mehrere Empfängeradressen auf dasselbe Postfach (etwa Adresse und Alias), wird dieses Postfach nur einmal vermerkt.
2. **DATA:** Der Server ergänzt einen `Received`-Header und verschlüsselt den Datenstrom beim Lesen direkt pro Empfängerpostfach für den `content`-Schlüssel der aktuellen Epoche nach `spool/<postfach-id>/<mail-id>.gml`. Klartext landet nie auf der Platte.
3. **Metadaten und Marker:** Noch vor dem Abschluss schreibt der Server pro Postfach `<mail-id>.meta.gml` (für `meta`, signiert mit dem Ingest-Schlüssel) und einen Marker `unprocessed` für `pending/`, beides ebenfalls nach `spool/`.
4. **Abschluss:** Nach dem Punkt werden Mail, Metadaten und Marker atomar in das jeweilige Postfach verschoben. Erst dann antwortet der Server mit `250`.
5. **Vorverarbeitung:** Header und Größe kommen in die Verarbeitungswarteschlange (siehe 5.3). Ist die Begriffsliste geschrieben, ersetzt sie den Marker.

**Mehrere Empfänger.** Jedes Empfängerpostfach bekommt eine eigene Kopie mit eigenem Dateischlüssel und eigener Mail-ID, abgelegt in seinem eigenen Verzeichnis `mailboxes/<postfach-id>/mail/`. Bei fünf Empfängerpostfächern liegen also fünf unabhängige Dateien in fünf Verzeichnissen. Untereinander sind die Kopien nicht verknüpft.

**Absturz während des Empfangs.** Alles in `spool/` ist bereits für das Postfach verschlüsselt, aber unvollständig. Da noch kein `250` gesendet wurde, gilt die Mail für den Absender als nicht zugestellt, und er versucht es nach SMTP-Regeln erneut. Beim Start löscht der Server deshalb den gesamten Inhalt von `spool/`. Mails, die bereits verschoben wurden, haben durch den Marker aus Schritt 3 immer einen Eintrag in `pending/` und werden dort von der Ausweichvariante erfasst.

**Klartext im Arbeitsspeicher.** Der Inhalt läuft nur blockweise (64 KiB) durch den Speicher. Vollständig gepuffert werden lediglich die Header, begrenzt auf 1 MB, weil die Vorverarbeitung sie braucht. Ein Angreifer mit Root-Zugriff während des Empfangs kann den Datenstrom trotzdem vollständig mitlesen.

### 5.3 Vorverarbeitung mit flüchtigem Schlüssel

Die Vorverarbeitung arbeitet auf dem Klartext, solange er ohnehin im Arbeitsspeicher liegt:

- Spam- und Virenprüfung (im PoC Platzhalter)
- Zerlegen in Suchbegriffe

Im PoC werden nur die Header gelesen (`net/mail`, höchstens 1 MB, höchstens 500 Header-Felder). MIME-Teile und Anhänge werden nicht ausgewertet. Sobald echte Inhaltsprüfung dazukommt, läuft sie in einem eigenen Prozess mit eigenem Betriebssystembenutzer, ohne Zugriff auf das Datenverzeichnis, weil Parser für fremde Inhalte das wahrscheinlichste Einfallstor sind.

**Flüchtiger Schlüssel.** Bei jedem Start erzeugt der Server einen zufälligen AES-256-Schlüssel, nur im Arbeitsspeicher, gesperrt gegen Auslagerung (`mlock`). Muss die Warteschlange bei Last auf die Platte ausweichen, wird sie mit diesem Schlüssel nach `work/` verschlüsselt.

Startet der Server neu, ist der Schlüssel weg und alles in `work/` unlesbar. Der Server löscht `work/` beim Start. Verloren geht dabei nur Vorverarbeitung, die Mails selbst liegen bereits dauerhaft im Postfach, und ihr Marker `unprocessed` in `pending/` bleibt stehen, bis ein Client die Mail selbst verarbeitet.

### 5.4 Begriffslisten

Pro Mail zerlegt der Server die Hüllmetadaten in normalisierte Begriffe (Kleinschreibung, Unicode NFC):

| Feld | Beispiel |
|---|---|
| `from` | `from:rechnung@lieferant.de` |
| `from_domain` | `fromdomain:lieferant.de` |
| `to` | `to:info@brownbear.de` |
| `day` | `day:2026-10-25` |
| `month` | `month:2026-10` |
| `attachment` | `has:attachment` |
| `thread` | `thread:<message-id der Wurzel>` |

Begriffslisten werden gesammelt (bis 100 Mails oder 60 Sekunden) und als ein `pending/<n>/<batch-id>.gml` für den `meta`-Schlüssel der Epoche geschrieben und mit dem Ingest-Schlüssel signiert.

---

## 6. Suche

### 6.1 Suchmarken

```
marke = HMAC-SHA256(index_schlüssel_der_epoche, begriff)
```

Der Server kennt keinen Indexschlüssel und kann deshalb weder Marken erzeugen noch Begriffe durchprobieren.

### 6.2 Indexierung durch den Client

Beim Login verarbeitet der Client für jedes seiner Postfächer `pending/`:

1. Begriffslisten entschlüsseln und Signatur prüfen
2. Für Einträge `unprocessed`: Metadaten der Mail laden und Begriffe selbst erzeugen
3. Marken berechnen und als neues, unveränderliches Segment `index/<n>/<device-id>-<laufnummer>.gml` atomar schreiben, verschlüsselt für den `meta`-Schlüssel und signiert mit der Dateiart `index`
4. Verarbeitete Dateien in `pending/` löschen

**Wenn sich kein Client anmeldet,** wächst `pending/` weiter, etwa um einige hundert Byte pro Mail. Das ist für Monate unkritisch. Der Server überwacht pro Postfach Alter und Größe von `pending/` und meldet Postfächer, in denen seit 30 Tagen kein Mitglied aktiv war. Löschen darf er dort nichts, weil er nicht weiß, was die Dateien enthalten.

Ein Segment ist eine Zuordnung `marke → [mail-id]`. Es ist für den `meta`-Schlüssel verschlüsselt, damit die Struktur nicht offen auf der Platte liegt. Mehrere Clients schreiben unabhängig voneinander eigene Segmente, nie dieselbe Datei. Beim Lesen werden die Treffer aller Segmente einer Epoche pro Marke zusammengeführt und doppelte Mail-IDs entfernt. Ab 16 Segmenten pro Epoche fasst der nächste Client sie unter der Postfachsperre zu einem zusammen und löscht die alten. Im PoC liest der Client die Segmente direkt, in einer späteren Ausbaustufe tritt eine Server-API an ihre Stelle, die nur Marken entgegennimmt.

### 6.3 Suchen

1. Client bestimmt die Epochen des gewünschten Zeitraums.
2. Pro Epoche berechnet er die Marke des Suchbegriffs.
3. Treffer pro Epoche werden zusammengeführt, die Mails geladen und entschlüsselt.
4. Noch nicht verarbeitete Einträge in `pending/` durchsucht der Client direkt mit.

Dieselbe Adresse ergibt in jeder Epoche eine andere Marke. Suchen lassen sich deshalb nicht über Epochen hinweg verknüpfen.

### 6.4 Volltext

Volltext über Betreff und Inhalt läuft ausschließlich im Client. Der Index wird als `index/<n>/fulltext.gml` für den `meta`-Schlüssel abgelegt, damit neue Geräte ihn übernehmen können.

---

## 7. Integrität

| Datei | signiert von | geprüft durch |
|---|---|---|
| `user.rec` | Identität des Benutzers | Server, andere Clients |
| `identity-<gen>.succ` | vorherige Generation der Plattformidentität | Client |
| `ingest-<gen>.cert` | Identität der Plattform | Client |
| `<mail-id>.meta.gml` beim Empfang | Ingest-Schlüssel | Client |
| `<mail-id>.meta.gml` nach Flag-Änderung | Identität des Benutzers | Client |
| `members/<user>.wrap` | Identität des verpackenden Mitglieds | Client |
| `pending/*.gml` | Ingest-Schlüssel | Client |

Ändert ein Benutzer Flags, verschlüsselt sein Client die Metadaten neu für den `meta`-Schlüssel der Epoche und signiert sie.

### Was die Ingest-Signatur aussagt

Signiert wird der Datensatz `meta-signed`. Alle seine Werte stammen aus dem Klartextkopf der Metadatendatei oder sind Hashes über Chiffrat: Postfach-ID, Epoche, `file_id`, `created` als Empfangszeit, `version`, Generation des Unterzeichners, SHA-256 der verschlüsselten Metadatendatei vor dem Trailer und SHA-256 der vollständigen Mail-Datei. Damit kann auch der Server jede Metadaten-Signatur ohne Schlüssel prüfen. Hashes von Klartext werden bewusst nicht aufgenommen, weil sie offen im Trailer stünden und der Server damit vermutete Inhalte bestätigen könnte. Nach dem Entschlüsseln prüft der Client zusätzlich, dass Version und Empfangszeit im Inhalt mit denen im Kopf übereinstimmen.

Dieselbe Struktur gilt für Benutzersignaturen nach einer Flag-Änderung. Die Empfangszeit bleibt dabei unverändert, der Zeitpunkt der Änderung steht bei Bedarf nur im verschlüsselten Inhalt. Eine gültige Signatur belegt damit:

- dass ein Inhaber des zertifizierten Ingest-Schlüssels genau diese Mail zu diesem Zeitpunkt für dieses Postfach angenommen hat
- dass Mail und Metadaten seitdem nicht verändert oder vertauscht wurden

Sie belegt **nicht**, dass der angegebene Absender echt ist, dass der Inhalt unverändert vom ursprünglichen Absender stammt oder dass ein kompromittierter Server keine falschen Metadaten erzeugt hat. Absenderprüfung ist Aufgabe von SPF, DKIM und DMARC und folgt nach dem PoC.

### Prüfung beim Öffnen einer Mail

Mail-Dateien tragen selbst keine Signatur. Bevor der Client eine Mail entschlüsselt, prüft er:

1. Die Metadaten der Mail sind gültig signiert (Tabelle unten).
2. Der SHA-256 der gesamten Mail-Datei stimmt mit dem Wert in den signierten Metadaten überein.
3. Postfach-ID, Epoche und `file_id` im Kopf der Mail stimmen mit den Metadaten überein.

Schlägt eine Prüfung fehl, wird die Mail nicht geöffnet. Damit sind auch Empfängerteil und Elementstruktur der Mail durch die Ingest-Signatur gedeckt.

### Gegen Wiedereinspielen

Metadaten tragen einen Versionszähler, der bei jeder Änderung steigt und mitsigniert wird. Der Client merkt sich pro Mail die höchste gesehene Version und lehnt ältere ab. So lassen sich etwa zurückgesetzte Flags nicht unbemerkt einspielen.

### Verhalten des Clients bei Fehlern

| Fall | Verhalten |
|---|---|
| Signatur fehlt | Datei wird nicht verarbeitet und nicht indexiert, Warnung |
| Signatur ungültig | ebenso |
| unbekannter Signaturschlüssel | ebenso |
| Ingest-Generation nicht durch gültiges Zertifikat gedeckt | ebenso |
| Signatur einer als kompromittiert markierten Generation | ebenso, zusätzlich deutliche Warnung |
| ältere Version als bereits gesehen | ältere Version wird verworfen |
| Hash der Mail-Datei weicht von den Metadaten ab | Mail wird nicht geöffnet, Warnung |

Es gibt keinen Modus, in dem unsignierte Dateien still akzeptiert werden.

---

## 8. Was wer sehen kann

| Angreifer | Mailinhalte | Metadaten | Suchbegriffe |
|---|---|---|---|
| Zugriff auf die Platte | nein | nein | nein |
| Root auf dem Server, gespeicherte Daten | nein | nein | nein |
| Root auf dem Server während des Empfangs | ja, für diese Mail | ja, für diese Mail | ja, für diese Mail |
| Root auf dem Server, Suchverhalten | nein | nein | Anzahl Treffer, Wiederholungen innerhalb einer Epoche |
| Mitglied eines Postfachs | ja, für seine Epochen | ja | ja |
| entferntes Mitglied | was es vorher entschlüsselt hat | ebenso | ebenso |

Der Moment des Empfangs ist die einzige Stelle, an der der Server Klartext sieht. Das lässt sich ohne Verschlüsselung durch den Absender grundsätzlich nicht vermeiden.

Die Zeile „Zugriff auf die Platte“ und das Sicherheitsversprechen unten gelten gegen Angreifer ohne Quantenrechner. Wer Daten aus Epochen der Suite 1 kopiert und später mit einem Quantenrechner bricht, liest sie. Epochen der Suite 2 sind auch dagegen geschützt.

### Sicherheitsversprechen

> Gespeicherte Mails, Metadaten und Suchbegriffe sind ohne die privaten Schlüssel eines Postfachmitglieds nicht lesbar. Der SMTP-Empfangsprozess ist eine Vertrauensgrenze: Er sieht jede eingehende Mail im Klartext. Wer ihn kontrolliert, kann neu eingehende Mails lesen und kopieren. Schutz davor gibt es nur, wenn bereits der Absender Ende-zu-Ende verschlüsselt.

### Bedrohungsmodell

| Angreifer | im Modell | Schutz |
|---|---|---|
| Diebstahl oder Abbild der Platte | ja | vollständig |
| Root auf dem Server, nur gespeicherte Daten | ja | vollständig für Inhalte, teilweise für Zugriffsmuster |
| Root auf dem Server während des Empfangs | ja, als bekannte Grenze | keiner für neue Mails |
| Server spielt alte Zustände zurück | ja | Erkennung über Epochenkette und Versionszähler |
| Angreifer im Netz zwischen Absender und Server | nein im PoC | erst mit TLS |
| kompromittiertes Gerät eines Mitglieds | nein | Schaden begrenzt auf dessen Postfächer und Epochen |
| Seitenkanäle, Analyse von Zeitpunkten und Größen | nein | bewusst nicht abgedeckt, siehe unten |
| Angreifer kopiert heute verschlüsselte Daten und bricht sie später mit einem Quantenrechner | ja | vollständig für Epochen der Suite 2; keiner für Epochen der Suite 1 |
| Angreifer mit Quantenrechner fälscht Signaturen | ja | vollständig auf einer Plattform mit hybridem Pin (alle Schlüssel hybrid, keine Epoche der Suite 1); keiner auf einer Plattform mit nicht hybridem Pin |

**Restrisiken der Suite 2.** `MLKEM768X25519` setzt einen Entwurf der IETF um (draft-ietf-hpke-pq); so beschreibt es die Standardbibliothek (`crypto/hpke`, Go 1.27.5). Dateien der Suite 2 hängen an genau dieser Konstruktion; ändert eine spätere Go-Version sie, sind gespeicherte Dateien nicht mehr lesbar. Der feste eigene Vektor der Suite 2 (10.1) macht das bei jedem Wechsel der Werkzeugkette sichtbar. Für die Kombination aus KEM-ID 0x647a, HKDF-SHA256 und AES-256-GCM gibt es keinen veröffentlichten Vektor. Die hybride Signatur (3.7) ist eine eigene, einfache Konstruktion nach dem Muster der Composite-Signaturen der IETF und nicht extern geprüft. Plattformen mit nicht hybridem Pin erzeugen weiter Daten der Suite 1 (3.5 Regel 9); für sie gilt der Schutz gegen einen Quantenrechner nicht (Tabelle oben). Die Kosten von ML-DSA beim Empfang und beim Lesen sind nicht gemessen. Ein Build gegen das FIPS-Modul v1.0.0 (1) macht `crypto/mldsa` unbrauchbar; der Fehler kommt fail closed, aber erst zur Laufzeit, nicht beim Bauen.

**Größen und Zeitpunkte.** Dateigrößen verraten die ungefähre Länge einer Mail, Zeitstempel den Eingang, Zugriffszeiten das Verhalten der Clients. Gegen gezielte Verkehrsanalyse schützt go-mail nicht. Als spätere Ausbaustufe ist das Auffüllen der Inhalte auf Größenstufen vorgesehen (Padmé, höchstens etwa 12 % Mehrbedarf). Zeitpunkte lassen sich bei einem Mailserver grundsätzlich kaum verbergen.

### Was die Suche preisgibt

Ohne Indexschlüssel kann der Server keine Marken erzeugen. Was er trotzdem erfährt, ist als Leakage-Profil festgeschrieben und wird im PoC gemessen:

| Stufe | Was sichtbar ist | Wann |
|---|---|---|
| L1 | Anzahl Marken pro Epoche, Länge jeder Trefferliste | dauerhaft, sobald der Index existiert |
| L2 | welche Mail-IDs zu derselben Marke gehören | dauerhaft |
| L3 | welche Marke gesucht wird, wie oft, zusammen mit welchen anderen | bei jeder Suche |
| L4 | Zeitpunkte von Suchen und Indexierung | bei jeder Aktion |

**Was der Server daraus ableiten kann.** Aus L1 und L2 lassen sich Häufigkeiten erkennen: Die längste Trefferliste vom Typ `month:` ist sehr wahrscheinlich der aktuelle Monat, eine Marke mit hunderten Treffern ist eher ein Newsletter als ein Geschäftspartner. Hat der Server Wissen von außen, etwa dass ein bestimmter Lieferant jeden Montag eine Rechnung schickt, kann er Marken über Muster in Anzahl und Zeitpunkt einzelnen Begriffen zuordnen. Die Annahme "der Server kann keine Begriffe erraten" gilt also nur ohne solches Zusatzwissen.

Dass Suchen über Epochen hinweg nicht verknüpfbar sind, gilt nur, solange die Indexschlüssel der Epochen unabhängig sind und der Server nicht über Zeitpunkte oder Trefferzahlen Zusammenhänge herstellt.

**Postfächer mit hochsensiblen Begriffen.** Pro Postfach lässt sich die Suche über den Server abschalten (`gomailctl mailbox set <postfach-id> --server-search off`). Dann entfallen L1 bis L3 vollständig, gesucht wird nur noch im Client über den Volltextindex. Für Postfächer etwa der Personalabteilung oder mit Gesundheitsdaten ist das die empfohlene Einstellung.

---

## 9. Bestandteile

### 9.1 Programme

| Programm | Aufgabe |
|---|---|
| `gomail-server` | SMTP-Annahme, Ablage, Vorverarbeitung, Verwaltung von Einladungen und Adressen |
| `gomailctl` | Client des Benutzers: Schlüssel, Postfächer, Lesen, Suchen |
| `gomail-ceremony` | Offline-Werkzeug für den Plattform-Root |

Im PoC arbeiten `gomailctl` und `gomail-server` auf demselben Datenverzeichnis. Der Client schreibt dorthin ausschließlich verschlüsselte Dateien und öffentliche Schlüssel. Seine privaten Schlüssel liegen getrennt im lokalen Schlüsselspeicher (siehe 2.2), auf den der Serverprozess keinen Zugriff hat.

Für die Entwicklung reicht dafür ein getrennter Betriebssystembenutzer. Als **Nachweis** der Trennung taugt das nicht, weil Root auf derselben Maschine auch den Client angreifen kann. Für die Abnahme des PoC laufen Client und Server deshalb auf getrennten Maschinen, und das Datenverzeichnis wird dem Client über das Netz bereitgestellt. Eine API zwischen Client und Server folgt später.

**Bedingungen für den Netzbetrieb:**

- **NFSv4** mit Sperrunterstützung. SSHFS ist ausgeschlossen, weil es keine Sperren über Maschinen hinweg kennt.
- Sperren ausschließlich über POSIX-Satzsperren (`fcntl`, unter Linux als OFD-Sperren), nie über `flock`. Nur diese werden von NFSv4 über Maschinen hinweg durchgesetzt.
- Server und Client laufen unter verschiedenen Betriebssystembenutzern, die beide der Gruppe `gomail` angehören. Im Datenverzeichnis gelten deshalb Dateirechte 0640 bzw. 0660 und Verzeichnisrechte 2770 (setgid, damit neue Dateien die Gruppe erben). Das ist zulässig, weil das Datenverzeichnis keine privaten Schlüssel enthält.
- Der Schlüsselspeicher des Clients bleibt auf der Client-Maschine mit 0600, der Ingest-Schlüssel auf der Server-Maschine mit 0600.
- Beim Start prüfen Server und Client, dass eine Testsperre von der jeweils anderen Seite wirksam ist, und verweigern andernfalls den Betrieb.

### 9.2 Befehle

```
gomail-server serve --data ./data --listen :2525
gomail-server invite create
gomail-server address add info@brownbear.de --mailbox <postfach-id>

gomailctl keygen [--shares 2-of-3]
gomailctl register --invite <code>
gomailctl mailbox create <name>
gomailctl mailbox share <postfach-id> <user-id> [--from <epoche>] [--to <epoche>]
gomailctl mailbox revoke <postfach-id> <user-id>
gomailctl mailbox rotate <postfach-id>
gomailctl sync                         Epochenvorrat, pending verarbeiten
gomailctl device lost                  neue Generation, Postfächer neu verpacken lassen
gomailctl list <postfach-id> [--folder <name>]
gomailctl read <postfach-id> <mail-id>
gomailctl search <postfach-id> from:rechnung@lieferant.de [--since 2026-01]
gomailctl mailbox set <postfach-id> --server-search on|off
gomailctl inspect <datei>               Datensatz oder Kopf als JSON anzeigen

gomail-witness serve --log <url> --key <schlüsseldatei>

gomail-ceremony init --shares 3-of-5
gomail-ceremony ingest-rotate
gomail-ceremony reshare
gomail-ceremony admin-rotate           neue Admin-Generation
gomail-ceremony succeed --compromised --revoke-at-size <n> --revoke-at-time <t>
gomail-ceremony revoke --role admin|ingest --generation <g> --revoke-at-size <n> --revoke-at-time <t>
```

Änderung nach D93: `admin-rotate`, `succeed --compromised` und `revoke` sind neu (2.3, „Widerruf von Plattformgenerationen“). `succeed --compromised` erzeugt die neue Identitätsgeneration mit Feld 7 für die kompromittierte. `revoke` erzeugt einen neuen Pin derselben Identitätsgeneration mit Feld 7 für eine Admin- oder Ingest-Generation. `<n>` und `<t>` sind Größe und Zeit des vorher abgelesenen Kopfes, so geschrieben, wie der Kopf sie zeigt (`<t>` in Millisekunden seit 1970 UTC); die Zeremonie setzt `revoked_at_time` = `<t>` + 1 ms. Die übrigen Optionen stehen im Usage-Text von `gomail-ceremony` und in RUNBOOK 7.3: `--pin` und `--out` bei allen dreien, bei `admin-rotate` wie bei `ingest-rotate` auch `--gen`, `--keys` und `--valid-from`.

Änderung in Version 1.5: Kein neuer Befehl, keine neue Option. Die Form neuer Schlüssel folgt aus dem Pin:

- `keygen` und `device lost` erzeugen Schlüssel in der Form des Pins.
- Auf einer bestehenden Plattform erzeugen `gomail-ceremony ingest-rotate`, `admin-rotate`, `succeed`, `revoke` und `publish` Schlüssel, Zertifikate und Nachfolgen in der Form ihres Pins; `publish` lehnt einen Export ab, dessen Form nicht die des Datenverzeichnisses ist. `succeed --witness` nimmt nur Zeugen in dieser Form und lehnt andere ab, bevor ein Anteil abgefragt oder etwas signiert wird.
- `gomail-ceremony init` legt ab Version 1.5 nur hybride Plattformen an und nimmt dafür nur hybride Zeugenzeilen; das gilt auch für die Entwicklungszeremonie (`init --dev`). Eine hybride Plattform hat immer ein neues Datenverzeichnis und ein eigenes Log (2.3). `gomail-witness keygen` erzeugt nur hybride Zeugenschlüssel. Eine Plattform von vor Version 1.5 bekommt deshalb keinen neuen Zeugenschlüssel mehr; ihre vorhandenen Zeugenschlüssel bleiben benutzbar.
- Die Werte von `gomail-ceremony … --witness` und `gomail-witness serve --log-key` bekommen ein zweites Format, die hybride Schlüsselzeile (2.7). Die Zeugen in `platform/witnesses.rec` haben alle die Form des Pins, die `--log-key` eines Zeugen alle die Form seines eigenen Schlüssels; sonst starten Server bzw. Zeuge nicht.
- Wiederherstellungsempfänger erzeugt nur die interne Funktion `RecoveryKeygen`, ein Befehl `recovery keygen` existiert nicht; sie erzeugt immer beide Entpackschlüssel.
- Es gibt keinen Aufrüstbefehl.

### 9.3 Pakete

| Paket | Inhalt |
|---|---|
| `rec` | kanonische Kodierung nach 3.6, strikter Decoder |
| `keys` | Seed, Wortliste, HKDF-Ableitung, Generationen, Schlüsselspeicher |
| `shamir` | Aufteilung über GF(256), Anteile mit Prüfsumme, umgesetzt in Anlehnung an das geprüfte Shamir-Paket aus OpenBao, inklusive dessen Tests |
| `envelope` | Dateiformat, Verpacken, blockweise Verschlüsselung, Signatur |
| `store` | Ablage, atomares Schreiben, Postfächer, Epochen, Mitglieder |
| `smtpd` | SMTP-Zustandsmaschine |
| `ingest` | Annahme, Vorverarbeitung, flüchtiger Schlüssel, Begriffslisten |
| `search` | Suchmarken, Postings, Zusammenführen über Epochen |
| `translog` | Transparenzlog auf Basis von `x/mod/sumdb/tlog`, Baumköpfe, Vermerke der Clients |
| `witness` | Zeugendienst, eigenes Programm `gomail-witness` |

---

## 10. Tests und Abnahme

### 10.1 Pflichttests

**Testvektoren**
- HKDF-Ableitung zu Ed25519 und X25519 aus festen Seeds
- HKDF-Ableitung zum hybriden Entpackschlüssel und zu den ML-DSA-Schlüsseln aus festen Seeds
- `crypto/hpke` mit der gewählten Suite gegen die Testvektoren aus RFC 9180 (Regressionstest der Einbindung)
- `crypto/hpke` mit MLKEM768-X25519 gegen die Vektoren aus draft-ietf-hpke-pq (Regressionstest), dazu ein fester eigener Vektor der Suite 2, der bei jedem Wechsel der Werkzeugkette entschlüsselt wird
- hybride Signaturen: feste Vektoren je Kurzname; abgelehnt werden ein fehlender oder falscher Teil, vertauschte Teile, falsche Länge, falscher Kontext und der Ed25519-Teil allein als Signatur alter Form
- Shamir: Aufteilen und Rekonstruieren für alle Kombinationen von 3 aus 5, eigene Vektoren für das Wortformat
- Vektoren der Suite 1 bleiben byte-gleich; Vektoren der Suite 2 und hybrider Schlüssel stehen in eigenen Dateien

**Kanonische Kodierung**
- Kodieren und Dekodieren ist für alle Datensätze byte-identisch
- abgelehnt werden: doppelte Felder, falsche Reihenfolge, unbekannte Feldnummern, falsche Längen, nicht normalisierte Zeichenketten, Nullbytes in Zeichenketten

**Negativtests für `.gml`**
- veränderter Kopf, veränderter Empfängereintrag, vertauschte Postfach-ID, Epoche oder `file_id`
- zwei Mails desselben Postfachs vertauscht
- abgeschnittene Datei, fehlender letzter Block, angehängte Daten nach dem letzten Block
- vertauschte, doppelte oder fehlende Blöcke, Flag am falschen Block
- leerer Inhalt, Inhalt genau ein und genau zwei Blöcke groß, leerer letzter Block bei nicht leerem Inhalt
- übergroße Längenfelder, übergroßer Kopf, zu viele Empfänger
- öffentlicher Schlüssel kleiner Ordnung, falscher Empfänger, abweichendes `info`, manipulierte Verpackung
- unbekannte Suite, Suite abweichend von der Epoche, ältere Suite als die Vorgänger-Epoche
- fehlende, ungültige oder fremde Signatur, Signatur einer anderen Dateiart
- Datei der Suite 2 mit X25519-Empfänger oder Ed25519-Trailer, Datei der Suite 1 mit hybridem Trailer, Kapselung falscher Länge

**Negativtests für Schlüssel und Zustände**
- zurückgespielte `epoch.rec`, entfernte Epoche, Mail für veraltete Epoche
- Server zeigt zwei Clients unterschiedliche Logs: Zeuge verweigert den zweiten Kopf, Clients ohne gültigen Kopf verarbeiten nichts
- Baumkopf ohne Zeugensignatur, Baumkopf älter als 24 Stunden
- Generationen: Sprung um mehr als 1, Generation ohne Root-Signatur, Signatur einer widerrufenen Generation nach dem Widerruf
- Adresse ohne oder mit widersprüchlicher Zuordnung im Log
- Baumkopf, der keine Fortsetzung des zuletzt gesehenen ist
- Löschung einer Epoche: Clients entfernen zwischengespeicherte Schlüssel, Mails und Indexteile
- zurückgespielte Metadaten mit älterer Version
- Signatur einer kompromittierten Ingest- oder Identitätsgeneration (Änderung nach D93: „kompromittiert“ heißt widerrufen über Pin-Feld 7, mit den Grenzen aus 2.3, „Widerruf von Plattformgenerationen“)
- Suite 2 und hybride Schlüssel: Epoche der Suite 2 mit einem nicht hybriden Mitglied, Epoche der Suite 1 mit einem hybriden Mitglied, Epoche der Suite 1 oder nicht hybrider Benutzer im Log einer Plattform mit hybridem Pin, hybrider Benutzer im Log einer Plattform mit nicht hybridem Pin, gemischter Pin, Suite 1 nach Suite 2 auch über verworfene Epochen, Ed25519-Signatur eines hybriden Unterzeichners, späterer `user.rec` ohne oder mit anderem ML-DSA-Root, `recovery-pub` ohne hybriden Entpackschlüssel
- hybride Zeugen: Zeugenschlüsselzeile mit nicht kanonischem Base64, falschem Hash oder falscher Kennung; Ed25519-Gegensignatur eines hybriden Zeugen; zwei Zeugen, die einen Schlüsselteil teilen; Log-Schlüssel eines Zeugen in zwei Formen
- private Schlüssel: zweimal kodieren ergibt dieselben Bytes

**Fuzzing** mit `go test -fuzz` für den `.gml`-Parser, den SMTP-Parser und das Einlesen von Shamir-Anteilen.

**Szenarien**
- Wiederherstellung eines Benutzer-Seeds aus Shamir-Anteilen
- Mitglied hinzufügen, entfernen, Vertretung für einen Zeitraum
- Gerätewechsel mit Übernahme des Volltextindex
- Absturz des Servers in jeder Phase des Empfangs

### 10.2 Freigabekriterien

Der PoC gilt als abgeschlossen, wenn alle Pflichttests grün sind und die Trennung von Client und Server auf getrennten Maschinen nachgewiesen ist. Vor einem Betrieb mit echten Mails kommen hinzu:

1. TLS, Ratenbegrenzung und Schutz gegen Missbrauch beim SMTP-Empfang
2. unabhängige Prüfung von `keys`, `shamir` und `envelope` sowie des SMTP-Empfangs
3. Prüfung von Betriebssystemrechten, Logging und Deployment, insbesondere dass kein Klartext in Logs oder Absturzberichte gelangt

---

## 11. Meilensteine

1. **Kryptografie:** `keys`, `shamir`, `envelope` mit Testvektoren, Negativtests und Fuzzing
2. **Ablage und Benutzer:** `store`, `keygen`, `register`, `mailbox create`
3. **Empfang:** `smtpd`, `ingest`, `list`, `read`
4. **Geteilte Postfächer:** Epochen, `share`, `revoke`, `rotate`, Vorrat
5. **Suche:** Begriffslisten, `pending`, Suchmarken, `search`
6. **Plattform:** `gomail-ceremony`, Zertifikate, Signaturprüfung im Client, Transparenzlog und Vermerke der Clients
7. **Messung:** Durchsatz beim Empfang mit und ohne Verschlüsselung, Kosten der Indexierung im Client, Größe der Postings

---

## 12. Offene Entscheidungen

1. **Wiederherstellung:** Der Mechanismus steht (2.4). Offen ist, ob ein Wiederherstellungsempfänger für Geschäftspostfächer verpflichtend ist und wer seinen Schlüssel verwahrt.
2. **IMAP später:** Entschlüsselt nur ein eigener Client, oder übergibt der Benutzer beim IMAP-Login einen Sitzungsschlüssel an den Server?
3. **Betreff als Suchbegriff:** Wörter aus dem Betreff als Suchmarken wären praktisch, die Trefferzahlen verraten dann aber mehr. Im PoC bleibt der Betreff nur im Volltextindex des Clients.
4. **Sortierregeln:** Regeln wie "Mails von X in Ordner Y" müsste der Server lesen können. Bewusste Ausnahme oder Sortierung nur im Client?
5. **Aufbewahrung:** Den gesetzlichen Rahmen nennt 2.6. Offen ist die Umsetzung: welche Postfächer als geschäftlich gelten, wer das Löschen einer Epoche auslösen darf und ob dafür mehrere Mitglieder zustimmen müssen.

---

## 13. Änderungen in Version 1.1

Grundlage sind die offenen Punkte aus Phase 0 (`docs/SPEC-ISSUES.md`) und die Entscheidungen in `docs/DECISIONS.md`.

| Punkt | Änderung | Abschnitt | Auswirkung auf den Code aus Phase 0 |
|---|---|---|---|
| S01, D29 | Elemente nach dem Empfängerteil mit Typbyte (`0x01` Block, `0x02` letzter Block, `0x03` Trailer). Die Regel zur Trailer-Erkennung über die Restlänge entfällt. | 3.1, 3.3, 3.4 | `envelope`: Format, Parser, Writer, Vektoren |
| S02, D09 | NFC-Prüfung über `golang.org/x/text/unicode/norm` statt eigener Tabellen | 1, 3.5, 3.6 | `rec`: eigene Normalisierung entfernen |
| S06 | Mail wird nur geöffnet, wenn ihr Hash mit den signierten Metadaten übereinstimmt | 3.1, 7 | keine, betrifft die Lesepfade ab Phase 1 |
| S09 | Dateien sind unveränderlich. Wiederherstellungsempfänger nur auf Ebene der Epoche als Verpackung `recovery.wrap`, Empfängertyp 4 | 2.4, 3.1 | `envelope`: Empfängertyp 4 ergänzen |
| S12 | höchstens 4 Empfänger pro Datei, damit 16 KiB auch für Suite 2 reichen | 3.1 | `envelope`: Grenze von 32 auf 4 senken |
| S07, D22 | Grenzen der Argon2id-Parameter festgeschrieben | 2.2 | `keys`: Untergrenzen ergänzen, falls nicht vorhanden |
| S08 | Formate der Plattformzertifikate und Nachfolgen als Datensätze | 2.3 | `keys`: an Spezifikation angleichen, falls abweichend |
| D36 | Signaturdomäne mit dem Namen der Dateiart, Hash über alle Bytes vor dem Trailer | 3.4 | keine, entspricht der Umsetzung |

## 14. Änderungen in Version 1.2

| Punkt | Änderung | Abschnitt | Auswirkung auf den Code |
|---|---|---|---|
| S14 | Eine einheitliche Regel für alle Signaturdomänen mit Kurznamen, z. B. `gomail/v1/sig/platform-cert` statt `gomail/v1/sig/gomail/v1/rec/platform-cert`. Zusätzlich sind jetzt auch die Domänen für Generationszertifikate, Epochen, Adresszuordnungen und Vermerke festgelegt, die bisher fehlten. | 2.3, 3.4, 3.7 | `keys`: Domänen auf Kurznamen umstellen, Vektoren neu erzeugen |
| D05, D06 | Listenelemente mit Längenpräfix und eigenem Typ-String festgeschrieben | 3.6 | keine, entspricht der Umsetzung |
| D33 | `info` als Verkettung fester Breiten, AAD über den Kopf ohne Längenfeld festgeschrieben | 3.2, 3.3 | keine, entspricht der Umsetzung |
| Größe | Obergrenze in MiB statt MB | 3.3 | keine, entspricht der Umsetzung |

## 15. Änderungen in Version 1.3

| Punkt | Änderung | Abschnitt | Auswirkung auf den Code |
|---|---|---|---|
| S11 | Nachsichtige Worteingabe nur in der Kommandozeile, Vorschlag aus Phase 1 übernommen | 2.2 | keine, entspricht der Umsetzung |
| S13 | Regeln für Signaturen widerrufener Generationen nach Art des Objekts, Vorschlag aus Phase 1 übernommen und um die Übernahme durch andere Mitglieder ergänzt | 2.2 | `client`: Gegensignatur der eigenen Verpackung (`wrap-accept`), Übernahme fremd signierter Dateien |
| S20 | Name und Ordnerliste pro Epoche statt an Epoche 1 | 4 | `store`, `client`: `folders.gml` je Epoche, Name aus `mailbox.rec` in `folders.gml` verschieben |
| MiB in 5.1 | Größengrenze für SMTP in MiB | 5.1 | keine, falls bereits so umgesetzt |
| Kurznamen | `user`, `invite`, `wrap-accept` ergänzt | 3.7 | `keys`: drei Kurznamen ergänzen |
| Netzbetrieb | NFSv4, `fcntl`-Sperren, Gruppe `gomail`, Prüfung beim Start | 9.1 | `store`: Sperren und Rechte anpassen |

## 16. Änderungen in Version 1.4

Grundlage sind die Vorlagen aus Schritt 0 von Phase 2 und `docs/PHASE2-KLAERUNGEN.md`.

| Punkt | Änderung | Abschnitt | Auswirkung auf den Code |
|---|---|---|---|
| K6, S22 | Kopf erhält Feld 8 `version`, Pflicht bei `meta`, sonst verboten. `created` bei `meta` ist immer die Empfangszeit. `meta-signed` besteht nur aus Kopffeldern und Hashes | 3.1, 7 | `envelope`: Kopf und Decoder, die fünf signierten `meta`-Vektoren neu. Die unsignierten Vektoren bleiben byte-identisch |
| K8, D50 | Vorlauf nur bei geplanten Epochen. Sofortige Epochen ohne Vorlauf, Server nutzt sie bis fünf Minuten vor Beginn, Client nimmt sie bis fünf Minuten vor Beginn an. NTP ist Pflicht | 2.4 | `ingest`, `client`: Epochenwahl und Prüfregel |
| K1, D49 | Verwerfen des Vorrats über das signierte Feld `discards` der sofortigen Epoche, mit Vollständigkeitsprüfung. Kettenregel überspringt verworfene Epochen. Gründe als feste Liste | 2.4 | `store`, `client`: `epoch.rec` erweitern, Kettenprüfung anpassen |
| K5 | Index als unveränderliche Segmente pro Gerät, Dateiart `index` ohne neue Domäne | 4, 6.2 | `search` |

## 17. Änderungen in Version 1.5

Grundlage sind `docs/PQ-ENTWURF.md` (Fassung 5) und die Entscheidungen des Auftraggebers vom 08.12.2026 (`docs/ORCHESTRATION.md`, Abschnitt 18): Umstellung auf hybride Post-Quanten-Kryptografie mit Go 1.27, additive Erweiterung der Formate, kein Bestand und keine Migration.

| Punkt | Änderung | Abschnitt | Auswirkung auf den Code |
|---|---|---|---|
| Auftrag 50, Werkzeugkette | Mindestversion Go 1.27, `crypto/mldsa`; kein Build gegen das FIPS-Modul v1.0.0 | 1, 3.5 | `go.mod` (Auftrag 53) |
| Auftrag 50, S12 | Suite 2 mit hybridem KEM und hybrider Signatur; Feldgrößen des Empfängerteils und Trailer je Suite | 3.1, 3.2, 3.4, 3.5 | `envelope`: Suite 2, Schemata je Suite, neue Vektoren; bestehende byte-gleich |
| Auftrag 50 | hybride Benutzer: ML-DSA-Root, je Generation ML-DSA-Identität und hybrider Entpackschlüssel; neue Labels unter `gomail/v1/`; Schlüsselspeicher Version 2 | 2.1, 2.2, 3.8 | `keys`, `store`, `client` |
| Auftrag 50 | hybride Signatur mit eigenem Präfix, festem Kontext und fester Kodierung, deterministisch beim Signieren; Regeln 7 und 8 | 3.5, 3.7 | `keys`, alle Unterzeichner und Prüfer |
| Auftrag 50 | Epochenschlüssel je Suite, Regeln 5 und 6 | 2.4, 3.5 | `store`, `ingest`, `client` |
| Auftrag 50 | Regel 3 ausdrücklich über verworfene Epochen | 3.5 | keine, entspricht dem Code |
| Auftrag 50 | Wiederherstellungsempfänger immer hybrid; `recovery-pub` ohne hybriden Entpackschlüssel wird abgelehnt | 2.4, 3.8 | `store`, `client` |
| Auftrag 50 | hybride Plattform: Ableitungen, Zertifikate, Pins, Zeugen, Köpfe; Form der Plattform fest, Regel 9; nicht hybride Benutzer auf einer hybriden Plattform abgelehnt; `keygen` folgt dem Pin | 2.2, 2.3, 2.7, 3.5 | `ceremony`, `translog`, `witness`, `store`, `client` |
| Auftrag 50 | Fingerabdruck des Pins mit den ML-DSA-Schlüsseln der Identitäten | 2.7 | `translog`: Prüfindex mit neuer Version, Neuaufbau |
| Auftrag 50 | Zeugen: hybrides Format der Schlüssel und Gegensignaturen, Algorithmusbyte 0xff mit Kennung, Zeugenschlüsselzeile, eine Form je Log | 2.7, 9.2 | `witness`, `gomail-witness`, `gomail-ceremony` (`--witness`, `--log-key`), `gomail-server` |
| Auftrag 50 | neue Felder der Datensätze und Grenzen je Suite und Form | 3.8 | `keys`, `store`, `translog`, `witness`, `loghttp`, `client`, `gomail-ceremony` |
| Auftrag 50 | `content.pub`/`meta.pub` und Plattformdateien `.pub` je Suite bzw. Form | 4 | `store`, `ceremony`, `gomail-server` |
| Auftrag 50 | reservierter Kurzname `note` | 3.7 | `keys`, `translog` |
| Auftrag 50 | Grenzen von Crypto-Shredding und Sicherheitsversprechen gegen einen Quantenrechner; Restrisiken der Suite 2; Warnung auf Plattformen mit nicht hybridem Pin | 2.6, 3.5, 8 | `gomailctl` (Warnung) |
| Auftrag 50 | Befehle: kein neuer Befehl und keine neue Option; Zeremonie und Zeugenschlüssel ab Version 1.5 nur hybrid | 9.2 | `gomail-ceremony`, `gomail-witness` |
| Auftrag 50 | Pflichttests | 10.1 | Tests |

**Umsetzung.** Die Pakete und ihre Reihenfolge stehen in `docs/PQ-ENTWURF.md`, Abschnitt 4. Für die Umsetzung gilt:

- Suite 1 bleibt lesbar, die Vektoren der Phase 0 bleiben byte-gleich, neue Vektoren kommen in neue Dateien. Die API von `keys` und `envelope` wächst nur additiv; der Nullwert einer neuen Option lässt Suite 1 unverändert.
- Bestehende Ed25519-Funktionen, die die Form sehen, lehnen die hybride Form bzw. Suite 2 ab, damit jeder vergessene Aufrufer fail closed ist: `GenerationCert.Verify`, `PlatformCert.Verify` und `PlatformSuccession.Verify` bei einem Datensatz mit ML-DSA-Schlüssel, `Epoch.VerifySignature` bei Suite 2, `User.Verify` bei einem `user.rec` mit ML-DSA-Root, `envelope.File.VerifySignature` bei einer Datei der Suite 2, `translog.IdentityKey` bei einer Identität mit ML-DSA-Schlüssel. `keys.Sign` und `keys.Verify` bleiben Ed25519 und nehmen den Kurznamen `note` nicht an; eine Ed25519-Signatur alter Form über `note` gibt es damit nicht (3.7).
- Bis Gegensignaturen hybrider Zeugen geprüft werden können (P6), lehnt jede Prüfstelle einen Pin oder ein `witnesses.rec` mit hybriden Zeugen ab. Dafür baut ein neuer Konstruktor Zeugenprüfer aus einem vollständigen Eintrag (Name, Ed25519- und ML-DSA-Schlüssel); er liefert bis dahin für einen Eintrag mit ML-DSA-Schlüssel einen Fehler und ersetzt den Aufbau aus Name und Ed25519-Schlüssel an allen Stellen, die Zeugen aus Pin oder `witnesses.rec` bauen, auch in `witness.Key.Verifier`. Ab P6 baut er für einen hybriden Eintrag nur einen hybriden Prüfer (2.7).
- Erst das Paket der Aktivierung (P8) erzeugt im Betrieb einen hybriden Pin (`gomail-ceremony init`, `init --dev`) und hybride Zeugenschlüssel; vorher entsteht im Betrieb keine hybride Form, und kein Befehl und keine Option kommt hinzu. Was ein Zwischenstand noch nicht prüfen kann, lehnt er ab, statt eine schwächere Form anzunehmen. Insbesondere lehnt `gomail-server` vom gemeinsamen Log-Zustand (P3b) bis zur hybriden Zustellung (P4) jeden hybriden Pin ab, und zwar in jedem Befehl, der einen Pin liest (`init`, `serve`, `address add`, `log repair`); `invite create` liest keinen Pin.
- `loghttp` erkennt die Form des Log-Schlüssels (`Config.LogKey`, ein `note.Verifier`) an einer eigenen Angabe der Konfiguration, nicht über eine Typprüfung (3.8, letzter Absatz).
