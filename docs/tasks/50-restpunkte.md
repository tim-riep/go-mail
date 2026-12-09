# Restpunkte aus den Prüfungen der Fassung 5 des PQ-Entwurfs (877f7a1)

Beide Prüfer haben Fassung 5 als abnahmefähig bewertet (kein Fund über niedrig). Die folgenden Punkte gehören in die Aufträge der genannten Pakete; jeder Auftrag nimmt seine Punkte auf und nennt im Bericht, wie sie umgesetzt sind. Notizen: `scratchpad/rev50e-1/notes.md`, `scratchpad/rev50e-2/notes.md` (Kopien unten zusammengefasst).

| Paket | Punkt | Quelle |
|---|---|---|
| P0 | `envelope.File.VerifySignature` (`open.go:31`) sieht die Suite: in die Liste der alten Funktionen, die hybride Eingaben ausdrücklich ablehnen (Vorgabe 5), Ablehnung von Suite 2 | Rev-50e-1 H2 |
| P0 | Sperre im Server genau fassen: „jeder Befehl, der einen Pin liest“ (`invite create` liest keinen) | Rev-50e-1 H3 |
| P0/P6 | Form aus `Config.LogKey` (`note.Verifier`) nicht über Typprüfung erkennen, sondern über ein eigenes Feld | Rev-50e-1 H6 |
| P2 | `VerifySignature` lehnt Suite 2 ausdrücklich ab | Rev-50e-1 H2 |
| P3 | `DecodeUser` (`user.go:152`), `Encode` (`:119`), `check` (`:43`, `VerifyGenerationChain`) verzweigen nach Feld 5 auf die hybride Prüfung, sonst lehnt `DecodeUser` jeden hybriden `user.rec` ab | Rev-50e-1 H1 |
| P3b | Szenarien „Unterschied nur im ML-DSA-Schlüssel“ (`sameWitnessSet`, `sameWitnesses`, `readWitnesses`) nur auf Funktionsebene testbar (Sperre und Konstruktor brechen den Befehl vorher ab) | Rev-50e-1 H5, Rev-50e-2 H3 |
| P3b | `ingest.New` kann ein hybrides Zertifikat schon ab P3b ablehnen (bis P4 vergleicht `ingest.go:213` nur den Ed25519-Teil) | Rev-50e-2 H4 |
| P3 | `store/user.go:43` hüllt den Fehler mit `%w: %v`; dadurch geht `keys.ErrForm` verloren (abgelehnt wird trotzdem). Mit `%w` beider Fehler bzw. `errors.Join` weiterreichen und testen | Rev-57-1 N3 |
| P3/P3b | Die alten `Verify`-Funktionen in `keys` sehen den Unterzeichner nicht (nur Ed25519-Schlüssel). Die Sperre gegen hybride Unterzeichner liegt in `User.Verify`, `Epoch.VerifySignature` (P3) und `IdentityKey` (P3b); in beiden Aufträgen ausdrücklich prüfen und testen | Rev-57-1 N4, Rev-57-2 Hinweis |
| P3 | `envelope.CheckSuiteTransition` lässt eine unbekannte Suite durch (z. B. 1 → 3); beim Einbau der Kettentests mit Suite 2 die Prüfung auf bekannte Suiten (1, 2) schließen oder begründen, warum der Aufrufer das schon abfängt | Impl-58 Hinweis |
| P3/P5 | Ein späterer Aufrufer, der aus Feld 3 (X25519) eines hybriden Benutzers einen `Recipient` ohne Suite baut, schreibt korrekt eine S1-Datei; `envelope` kann das nicht erkennen. Jeder Aufrufer übergibt die Suite immer aus der Epoche (`SealOptions.Suite`), nie den Nullwert; Test je Aufrufer | Rev-58-1 H1 |
| P5 | `client/recovery.go:210` (`Parse` als Vorfilter): eine S2-`recovery.wrap`, die `keep` nennt, wird seit P2 behalten statt gelöscht; beim Umbau der Wiederherstellung bewusst entscheiden und testen | Rev-58-1 H2 |
| P5 | Client-Aufrufer, die `Parse` nur als Vorfilter nutzen (`client/recovery.go:210`, `mailbox.go:1632`, `devicelost.go:1191`), sehen seit P2 auch S2-Dateien; jeden Weg in der Prüfliste von P5 bewerten | Rev-58-2 H4 |
| P3b/P7b/P5 | Die alten Ed25519-Prüfungen `WrapAccept.Verify`, `Checkpoint.Verify`, `AddressAssignment.Verify` nehmen eine Ed25519-Signatur vom Ed25519-Teil eines hybriden Unterzeichners an (Entwurf 2.15, durch Test belegt). Jede Prüfstelle wählt nach der Form des Unterzeichners `VerifyBy`; unter hybridem Pin darf keine alte Prüfung erreichbar sein. P3b: `admitAddress`; P7b/P5: Client (`accept.go`, `logcheck.go`) | Rev-59-1 H1 |
| P3b | Fehlerwerte mit `%v` statt `%w`: `store/chain.go:118` (`envelope.ErrSuite`), `translog/state.go:606` (`keys.ErrForm`); Klasse einer S2-Epoche bzw. Adresszuordnung mit 3.373-Byte-Signatur ist seit P3 „order“ statt „entry“ (fail closed, aber bewusst festlegen) | Rev-59-1 H2, H3 |
| P5/P7b | `client/devicelost.go:35` `extendsUser` vergleicht Feld 5 nicht (unerreichbar wie M11, aber nachziehen) | Rev-59-1 H6 |
| P7 | `RotateOptions` hat keinen Pin: bei `ingest-rotate` und `admin-rotate` greift fail closed erst beim Eintragen ins Log; das im Auftrag ausdrücklich sagen | Rev-50e-2 H5 |
| P7b | **`Open` signiert Checkpoints (`writeCheckpoints`, `client.go:801`) und setzt Postfächer fort (`resumeMailboxes`, `:802`)**: unter hybridem Pin bis P5 beide Aufrufe überspringen oder ablehnen, wenn Postfächer vorhanden sind; Szenario dazu | Rev-50e-1 N1 |
| P7b | `FlagNames` (`flags.go:45`) erlauben; `Mailboxes()` (`client.go:907`, ohne Fehlerwert) liefert unter hybridem Pin eine leere Liste | Rev-50e-2 N2, Rev-50e-1 H4 |
| P8 | Tabelle „Vollständige Suche“ in 4.2 um `internal/ceremony/initdev_dev_test.go:44,52,55` (`ReadKey`) und `cmd/gomail-ceremony/dev_dev_test.go:24-26` (`init --dev`) ergänzen (beide grün); `TestKeygenAndServe` reicht `:95-155` | Rev-50e-2 N1, H1, H2 |
| P3b | Testschliff store: `TestUserHybrid` prüft `User.Encode` auch ohne `-short`-Abhängigkeit (gekippte hybride Signatur → `ErrSignature`, Ed25519-Generation → `ErrForm`); Fall Suite 3 in `TestEpochVerifySignatureRejectsSuite2` prüft den Fehlerwert; `TestRecoveryPubField4` ohne stille Überspringer; doppelte Fälle in `TestEpochLengthsBySuite` entfernen | Rev-59-2 N1–N3, N5 |
| Doku | HANDOFF:300 Vektorbefehl: „nach dem Commit“ bzw. ohne `HEAD` vor dem Commit, Kriterium `--diff-filter=M` nur `gen/`-Quelltext; 526cb21 gilt seit Auftrag 34; 38626a9 fehlt nur im flachen Checkout | Rev-61-1 N1, H1 |
| Doku | HANDOFF:539/AUDIT:507 „signierte Datei“ bei `ErrSignaturePolicy`; HANDOFF:587/:681 Quelle von Q-R1 (ORCHESTRATION 18, 22:24 UTC); AUDIT:368 „höchstens bis `SlotWait`“; AUDIT:61 Nachtrag-Kopf nennt 4.1; HANDOFF:190 auch smtpd; HANDOFF:334/DECISIONS:798 „manche“; AUDIT 6.4 Zahl der Fuzz-Ziele | Rev-61-1 H2–H8 |
| P6 | `translog.MaxHeadNoteHybrid` (96 KiB, Entwurf 2.14) einführen; bis dahin gilt `MaxHeadNote` 16 KiB für alle Köpfe (strenger, Entscheidung zu 60) | Umsetzung 60, Abweichung 1 |
| P7b/P5 | Folge der Klassenänderung aus P3b: ein hybrider `user.rec` des Unterzeichners unter Ed25519-Pin ergibt im Client `ErrOrder` (`logcheck.go:250`), die Epoche gilt als nie loggbar und darf ersetzt werden; im Auftrag ausdrücklich bewerten und testen | Rev-60-2 H1 |
| P6 | hybriden Testkopf aus `TestHybridHeadVector` als Datei unter testdata ablegen (nicht nur SHA-256) | Rev-60-2 H4 |
| P4 | Szenario „`witnesses.rec` behält den ML-DSA-Schlüssel“ über `init` nachholen, sobald die Sperre hybrider Pins im Server fällt | Rev-60-2 §2 |
| Server | `identityKey` (`cmd/gomail-server/main.go`, Lookup von `identity-<g>.succ`) meldet Logfehler (Konsistenz, E/A) noch unter `adminCertInvalid`; wie Entscheidung 3 aus Auftrag 64 trennen | Umsetzung 64, TODO(ask) 1 |
