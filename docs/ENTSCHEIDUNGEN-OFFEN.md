# Offene Entscheidungen des Auftraggebers

Stand 02.12.2026 am Commit ba25ee1 (Arbeitsbranch nach den Aufträgen 45 und 46; ORCHESTRATION Abschnitt 16). Für den Auftraggeber.

**Worum es geht.** Haltepunkte liegen ohne Antwort: die offenen Entscheidungen aus 27g seit dem Bericht vom 11.11. (ORCHESTRATION Abschnitt 11, „Offene Haltepunkte und Entscheidungen des Auftraggebers“), 29B H1 seit dem Bericht vom 18.11. (Abschnitt 13, „Entscheidungen des Auftraggebers (neu)“), Nr. 128 und V2 seit dem Bericht vom 25.11. (Abschnitt 15, „Entscheidungen des Auftraggebers (neu)“). S89 und Nr. 4 sind seit M1 offen (SPEC-ISSUES „Stand Auftrag 21 (D93)“; Liste nach M1); ORCHESTRATION führt sie nicht unter den Haltepunkten. Abschnitt 16 beginnt mit „Keine Antwort auf die offenen Entscheidungen (Nr. 128, V2 aus 33D, 29B H1, 27g); sie bleiben Haltepunkte.“ Diese Vorlage fasst sie zusammen, damit Sie sie in einem Durchgang treffen können. Teil A führt jeden Haltepunkt mit Frage, Hintergrund, Wegen, Empfehlung und Folgeschritt. Teil B nennt die übrigen offenen Fragen (QUESTIONS, SPEC-ISSUES, `TODO(ask)`, HANDOFF Punkt 8) nur knapp, mit Verweis. Teil C nennt, was nur zur Kenntnis oder Prüfung vorliegt. Teil D ist ein Antwortbogen.

**Regeln.** Anhalten ist Pflicht, wenn eine offene Entscheidung ein Dateiformat, einen signierten Datensatz, eine Signaturdomäne oder eine Prüfregel im Client betrifft (PHASE2-KLAERUNGEN K7). Pakete aus Phase 0 (`rec`, `keys`, `shamir`, `envelope`) ändert ein Auftrag nur mit ausdrücklicher Erlaubnis (`docs/tasks/00-vorgaben.md`). Bleiben nach drei Runden Funde über niedrig offen, wird ein Paket angehalten und nicht zusammengeführt (ORCHESTRATION Abschnitt 10, 12:05 UTC, nach Abschnitt 1). Bis zur Antwort gilt der heutige Stand; nichts aus Teil A ist zusammengeführt (HANDOFF „Was die nächste Phase als Erstes wissen muss“, Punkt 9).

**Abkürzungen.** „Nr.“ ist die Nummer in der Liste nach M1 (`docs/tasks/backlog-nach-m1.md`), „Punkt 9“ der Punkt 9 in HANDOFF „Was die nächste Phase als Erstes wissen muss“, „ORCH“ `docs/ORCHESTRATION.md`, „20-notes“ `docs/tasks/20-notes.md`.

---

## Teil A: Haltepunkte

A1 bis A10 folgen ORCH Abschnitt 15, „Wie es weitergeht“: zuerst Nr. 128, V2 und 29B H1, dann die offenen Entscheidungen aus 27g (Nr. 7, 40, 88, 92, 98, 99, 100). S89 (A11) und Nr. 4 (A12) nennt Abschnitt 15 nicht; sie stehen in dieser Vorlage am Ende.

### A1 Nr. 128: `store.WriteAccept` ohne Postfachsperre

- **Frage:** Soll die Annahme eines Benutzers unter die Postfachsperre kommen, oder soll `store.WriteAccept` nach dem Umbenennen nur den Typ prüfen?
- **Hintergrund:**
  - Die Untersuchung in Paket 36A (ohne Code; Tabelle aller Aufrufer in `docs/tasks/36a-untersuchung-128.md`, Ergebnis in 20-notes „36A“) fand: Bei fast allen Aufrufern der atomaren Schreibfunktionen von `store` schreiben nie zwei rechtmäßige Schreiber dieselbe Datei zugleich (Sperre oder neuer Name). Dort brächte eine Prüfung des Namens nach dem Umbenennen bzw. Link wie in `fsroot.go` (D93 Nachtrag 34 A) nur zusätzliche Ablehnungen bei fremdem Eingriff (Nr. 128).
  - **Ausnahme:** `store.WriteAccept` (`members/<user>.accept`, aus `acceptWrap` über `keysFor`, nur unter der prozessinternen Sperre `c.mu`) läuft ohne Postfachsperre. Zwei Geräte desselben Benutzers können gleichzeitig annehmen; heute gewinnt der letzte, und beide Fassungen sind gültig. Eine Prüfung der Identität dort würde den rechtmäßigen Verlierer ablehnen. Das ist eine Verhaltensänderung (Nr. 128; Punkt 9; ORCH Abschnitt 14, 01:13 UTC, und Abschnitt 15).
  - `writeEpochKeys` läuft bei allen gefundenen Aufrufern unter der Postfachsperre, nimmt sie aber nicht selbst; ein künftiger Aufrufer ohne Sperre bekäme mit einer Prüfung dieselbe neue Ablehnung (Nr. 128).
  - Priorität niedrig: braucht fremdes Schreibrecht auf das Zielverzeichnis (Nr. 128).
- **Wege** (Nr. 128; Punkt 9; ORCH Abschnitt 15):
  - (a) Die Annahme unter die Postfachsperre legen; dann prüfen wie bei den übrigen Aufrufern.
  - (b) Bei `WriteAccept` nur den Typ prüfen (eine reguläre Datei, kein Verzeichnis), nicht die Identität.
- **Empfehlung:** (b), aus der Spezifikationsprüfung von 36A: Ed25519 signiert deterministisch; nehmen beide Geräte mit gleichem Inhalt an, ist „letzter gewinnt“ harmlos, eine Prüfung der Identität lehnte den Verlierer trotzdem ab (20-notes „36A“, Prüfer 1; ORCH Abschnitt 15; Punkt 9).
- **Danach:** Der Vorschlag zu Nr. 128 ist dieselbe Prüfung wie in `fsroot.go` für die Pfad-Varianten von `store`. Nr. 128 ohne `WriteAccept` ist Kandidat ohne Haltepunkt (ORCH Abschnitt 15, „Offen“); `WritePrivateFileAtomicIn` erst nach Paket 29B (Nr. 128, Abhängigkeit). Einen bestimmten Auftrag für `WriteAccept` nennen die Quellen nicht.

### A2 Nr. 27, V2: Argon2id im Testbuild merken

- **Frage:** Erlauben Sie eine Änderung an `internal/keys` (Phase 0), damit Testbuilds das Ergebnis von Argon2id zwischenspeichern?
- **Hintergrund:**
  - Messung 33D (nur Messung, kein Code): `internal/client` unter `-race` mit Tags 2740 s (CPU 2347 s); eine Ursache ist Argon2id (64 MiB) bei jedem `Open`, `Reopen`, `NewUser`, `DeviceLost` und `Restore` (Nr. 27; 20-notes „33D“).
  - V2 spart nach der Messung etwa 38 % CPU, ändert aber `internal/keys`, ein Paket aus Phase 0; deshalb Entscheidung des Auftraggebers (Nr. 27; Punkt 9; ORCH Abschnitt 14, 20:41 UTC, und Abschnitt 15).
  - Eine frühere Messung: `internal/client` brauchte mit `-race` und Tags unter fremder Last bis 3401 s, etwa 57 min (Lauf von 20e; HANDOFF „Laufzeiten“; Nr. 27 unter „Bisher“); `-timeout 60m` ist knapp (Nr. 27, Priorität mittel). Die Vorschläge V1 bis V8 sollen keinen Test abschwächen (Nr. 27). Nur V2 hängt an der Erlaubnis für Phase 0 (Nr. 27, Abhängigkeit).
- **Wege:**
  - (a) Erlauben: etwa −38 % CPU der Testläufe (Nr. 27). Für jeden Commit gilt die allgemeine Regel, Vektoren, die sich nicht ändern dürfen, auf Byte-Gleichheit zu prüfen (`docs/tasks/00-vorgaben.md`); eine eigene Aussage zu V2 machen die Quellen dazu nicht.
  - (b) Nicht erlauben: V2 entfällt; die übrigen Vorschläge V1 und V3 bis V8 brauchen keine Erlaubnis (Nr. 27, Abhängigkeit „Erlaubnis für Phase 0 (nur V2)“).
- **Empfehlung:** keine Empfehlung einer Prüfung oder des Orchestrators in den Quellen; V2 ist ein Vorschlag der Messung 33D.
- **Danach:** Die Quellen nennen keinen Auftrag.

### A3 Paket 29B, H1: Löschregel des Markers

- **Frage:** Darf ein späterer Eintrag derselben Mail im selben Index-Lauf die schon geprüfte Lesung übernehmen und seinen Marker löschen, wenn die Datei laut Stempel unverändert ist, auch wenn eine neue Öffnung an der Umgebung scheitern würde oder die Datei im selben Uhr-Tick in place mit gleicher Größe geändert wurde?
- **Hintergrund:**
  - Paket 29B (Client; Nr. 111, 112 und 114) ist nach der dritten Runde 29B3 abnahmefähig (9c6a373, zwei Prüfer, nur niedrig), aber nicht zusammengeführt; der Commit ist mit dem Container am 24.11. verloren (20-notes „29B3“; ORCH Abschnitt 14, 22:10 UTC, und Abschnitt 15; Nr. 117).
  - H1 von Prüfer 1 der Prüfung von 29B3: Ist die Mail-Datei laut Stempel (Gerät, Inode, Größe, Modus, mtime, ctime) unverändert, übernimmt ein späterer Eintrag die geprüfte Lesung, auch wenn eine neue Öffnung an der Umgebung scheitern würde (`EMFILE`, `EIO`, LSM, veralteter `Lstat` auf NFS) oder die Datei im selben Uhr-Tick in place mit gleicher Größe geändert wurde. Sein Marker wird dann gelöscht, wo 0854dab ihn liegen ließ. Die Begriffe stammen aus einer gegen denselben MailHash geprüften Lesung (ORCH Abschnitt 13; 20-notes „29B3“).
  - Wann ein Marker gelöscht wird, gilt als Prüfregel der Clients und damit als Haltepunkt (`docs/tasks/29-nach-m1-nacht3.md`, Kopf und „Nacharbeit 29B3“ Punkt 6).
- **Wege** (ORCH Abschnitt 13):
  - (a) So annehmen und in D91 und AUDIT als Grenze festhalten.
  - (b) Gespeicherte Lesungen nur für Index-Läufe ohne jeden Umgebungsfehler nutzen; aufwendiger, Prüfung neu.
  - (c) Den Zwischenspeicher für gelungene Lesungen ganz weglassen und nur Lesefehler speichern; Nr. 112 bliebe dann offen.
- **Empfehlung:** keine Empfehlung in den Quellen.
- **Danach:** 29B nach `docs/tasks/29-nach-m1-nacht3.md`, „Nacharbeit 29B3“, neu umsetzen, Volllauf, Zusammenführen, Doku-Nachzug (D91, AUDIT R27/R32, RUNBOOK 4.5/8.6, Nr. 111, 112, 114, 117) mit den niedrigen Resten aus 29B3 (ORCH Abschnitte 13 und 15; Punkt 9). Die Testpunkte von Nr. 114 hat Auftrag 41 (Paket 41C) schon ohne 29B umgesetzt (Punkt 9).

### A4 Nr. 7: Grenzen am Listener von `loghttp` (Haltepunkt 26A)

- **Frage:** Welchen Weg soll die Verbindungsgrenze und die Rate je Quelle am Listener von `loghttp` nehmen?
- **Hintergrund:**
  - Spezifikation 10.2 verlangt das vor dem Betrieb; Priorität hoch, nach 26A nicht mehr klein (Nr. 7; Top 10 Punkt 7). Erledigt sind Inhaltstyp von `/cosign` vor dem Körper, höchstens `MaxVerifying` Signaturprüfungen zugleich und weitere Teile; offen bleiben Verbindungsgrenze und Rate je Quelle (Nr. 7; AUDIT R8).
  - Paket 26A sollte beides bauen. Nach drei Runden blieben zwei Funde über niedrig offen (20-notes „26A3“; ORCH Abschnitt 10, 12:05 UTC):
    - F1, hoch: gepipelinte billige `POST /cosign` halten alle Verbindungen beschäftigt; mit den Grenzen sperren etwa 16 400 lokale Verbindungen die Zeugen aus, ohne sie geschätzt erst 75 000 bis 150 000 (nicht in voller Größe gemessen).
    - F2, mittel: schnelles Neuverbinden verdrängt die Verbindungen von Zeugen hinter einem Tunnel bei 300 ms Umlaufzeit (0 von 3).
  - Nichts davon ist zusammengeführt; heute hat `loghttp` keine Verbindungs- und Ratengrenze (Nr. 7).
- **Wege** (ORCH Abschnitt 10, 12:05 UTC; Nr. 7; HANDOFF Punkt 4):
  - (a) Die Vorschläge des Prüfers: die beschäftigte Verbindung mit den meisten Anfragen verdrängen, Verbindungen mit gültiger Gegenzeichnung eines Zeugen schützen, Mindestverweildauer von etwa 1 s.
  - (b) Ein Schalter für einen eigenen Listener der Zeugen.
  - (c) Nr. 7 so lassen wie vor 26A; R8 bleibt offen.
  - Hinweis aus HANDOFF Punkt 4: Hinter einem Proxy mit HTTP/2 zum Client muss eine solche Grenze Anfragen zählen, nicht Verbindungen.
- **Empfehlung:** keine Empfehlung in den Quellen.
- **Danach:** Die Quellen nennen keinen Auftrag; Aufwand M (Nr. 7).

### A5 Nr. 40: die zwei offenen Teile der `publish`-Robustheit

- **Frage:** Wie sollen zwei Restfälle behandelt werden: ein fremder Pin bei leerem `platform/` ohne Kopf, und die bloße Warnung des Servers bei abweichendem Pin bzw. `witnesses.rec`?
- **Hintergrund:**
  - Die übrigen Teile von Nr. 40 hat Paket 27A erledigt (D85 Nachtrag 27 A; Nr. 40).
  - Teil 1: Ist `platform/` leer und noch kein Kopf veröffentlicht, ersetzt `ReplaceWitnesses` `witnesses.rec`; es gibt nichts, woran ein fremder Pin scheitert. Wer so schreiben kann, kann die Datei ohnehin direkt schreiben (AUDIT R11; D85 „Restfall“).
  - Teil 2: Der Server warnt bei einer Abweichung zwischen Pin und `witnesses.rec` nur (`cmd/gomail-server/main.go`; Nr. 40; AUDIT R11).
  - Priorität niedrig: Betreiberfehler oder Absturzfolge, das Log nimmt nichts Falsches an (Nr. 40).
- **Wege:** in den Quellen nicht ausgeführt; bis zur Antwort gilt beides wie beschrieben.
- **Empfehlung:** keine Empfehlung in den Quellen.
- **Danach:** Die Quellen nennen keinen Auftrag; Aufwand M (Nr. 40).

### A6 Nr. 88: Namensauswertung in `TestBenchScriptNames` (nur Testcode)

- **Frage:** Welchen Weg soll die Auswertung der Benchmark-Namen in `internal/bench/script_test.go` nehmen?
- **Hintergrund:**
  - Heute (Stand beff425) wertet der Test per `go/ast` Variablen faul im eigenen Bereich aus: `mode := mode` lässt das Testbinary mit einem Stack-Überlauf scheitern, eine Neuzuweisung ergibt einen falschen Namen. Die echten Benchmark-Namen stimmen; Priorität niedrig, nur bei Formen, die es heute nicht gibt (Nr. 88).
  - Paket 27D wurde nach drei Runden angehalten: F1 hoch (eine Benchmark-Funktion als Wert oder Aufruf im Rumpf eines anderen `b.Run` ergibt einen falschen Namen), F2 mittel (ein Benchmark in einer Datei ohne `_test.go`), F3 mittel (ein externes Testpaket im selben Verzeichnis ändert Paketvariablen unbemerkt) (20-notes „27D3“; Nr. 88). 27D ist ohne Nr. 88 zusammengeführt (ORCH Abschnitt 10, 16:17 UTC).
- **Wege** (ORCH Abschnitt 10, 16:17 UTC; Punkt 9):
  - (a) Nr. 88 so lassen.
  - (b) Die Auswertung per `go/ast` durch einen Abgleich mit der echten Ausgabe von `go test -list` bzw. `-bench . -benchtime 1x` ersetzen.
  - (c) Die Positivliste der dritten Runde (0ca55c5) mit den Abhilfen des Prüfers in einer vierten Runde.
- **Empfehlung:** keine Empfehlung in den Quellen.
- **Danach:** Die Quellen nennen keinen Auftrag; Aufwand S (Nr. 88).

### A7 Nr. 92: Referenzkopf aus `state.json` mit fremder Origin

- **Frage:** Soll der Client die Origin eines Referenzkopfs aus `state.json` gegen die des Pins prüfen (neue Prüfregel des Clients)?
- **Hintergrund:**
  - Fund von `FuzzState` (Auftrag 26, 26E3): Der Client übernimmt einen solchen Kopf, wenn der veröffentlichte Kopf älter ist (`CheckHead` lehnt diesen mit `ErrHead` ab, der Client warnt nur); `headFromNote`, `openLog` und `translog.Open` prüfen die Origin nicht. Vermerke aus diesem Kopf tragen die fremde Origin, andere Clients weisen sie ab (Nr. 92; 20-notes „26E3“; AUDIT R49).
  - Priorität niedrig: `state.json` liegt in der Vertrauenszone (D57) (Nr. 92).
- **Wege:**
  - (a) Die Abhilfe bauen: in `openLog` die Origin gegen die des Pins prüfen, sonst `ErrLog` (in einer Kopie erprobt; Nr. 92).
  - (b) Nicht bauen: es bleibt bei Warnung und Übernahme wie oben.
- **Empfehlung:** keine Empfehlung in den Quellen; (a) ist der Vorschlag aus 26E3.
- **Danach:** Die Quellen nennen keinen Auftrag; Aufwand S, betroffen `internal/client/log.go` (Nr. 92).

### A8 Nr. 98: Terminalregel von `keygen` im Testbuild (`TODO(ask)`)

- **Frage:** Darf ein Testbuild (Tag `gomail_test`) die Terminalregel von `keygen` mit `GOMAILCTL_TEST_KEYGEN_PIPE=1` aufheben, weil die skriptgesteuerten Tests kein Terminal haben?
- **Hintergrund:** Die Regel „Seed nur am Terminal“ stammt aus D86 (2) und Fund 1 aus 13b; heute gilt sie streng in jedem Produktionsbuild. Die Frage steht als `TODO(ask)` in `cmd/gomailctl/keygen_pipe_tagged.go`; Priorität niedrig, betrifft nur Testbuilds (Nr. 98; 20-notes „27B“; AUDIT R35).
- **Wege** (Nr. 98):
  - (a) Ja: der Schalter bleibt wie heute.
  - (b) Nein: der Schalter entfiele.
  - In beiden Fällen setzt `scripts/check-release.sh` nur durch, dass kein Testbuild ausgeliefert wird.
- **Empfehlung:** keine Empfehlung in den Quellen.
- **Danach:** Die Quellen nennen keinen Auftrag; Aufwand S (Nr. 98).

### A9 Nr. 99: Größe vorab bei `unprocessed` (27C2 F2)

- **Frage:** Soll der Client die Größe einer Mail-Datei vor dem Lesen gegen `Meta.Size` (dazu den Umschlag) prüfen (neue Prüfregel des Clients)?
- **Hintergrund:**
  - `openMail` liest eine Mail-Datei ganz (bis `store.MaxMailFile`), bevor der Hash scheitert; 100 solche Einträge kosteten je Suche nach Adressen bzw. Index-Lauf etwa 12,5 s und 11 GiB Allokation, bis der nächste Index-Lauf die Marker löscht. Seit Paket 28D ist der Aufwand je Eintrag etwa halbiert (etwa 50 MiB statt etwa 113 MiB Allokation je Mail-Datei an der Grenze) (Nr. 99; D91 Nachtrag 27 C).
  - Der Prüfer stufte „niedrig bis mittel“ ein, der Orchestrator niedrig: Auslösen braucht Schreibzugriff auf das Datenverzeichnis, das Bedrohungsmodell nimmt Blockaden durch den Server hin, die Wirkung endet mit dem nächsten Index-Lauf, `Read` hat denselben Leseaufwand seit jeher (D91 Nachtrag 27 C; ORCH Abschnitt 11).
- **Wege:**
  - (a) Die Prüfung vorab bauen (Nr. 99).
  - (b) Nicht bauen; es bleibt beim Aufwand oben.
- **Empfehlung:** keine Empfehlung in den Quellen.
- **Danach:** Die Quellen nennen keinen Auftrag; Aufwand S, betroffen `openMail` in `internal/client/read.go` (Nr. 99).

### A10 Nr. 100: Kopf bei jeder `unprocessed`-Mail lesen

- **Frage:** Soll der Client bei jeder Mail mit Marker `unprocessed` die Begriffe `from:` und `to:` aus dem Kopf der Mail lesen statt nur bei vielleicht gekürzten Werten?
- **Hintergrund:**
  - Seit 27C liest der Client den Kopf nur, wenn ein Wert von From, To oder Cc in den Metadaten vielleicht gekürzt ist (länger als 4092 Byte oder mit U+FFFD) (D91 Nachtrag 27 C).
  - Auch ungekürzte Werte können abweichen, etwa To `=?utf-8?q?Doe=2C_John?= <j@x.example>, k@y.example`: Der Server liest zwei Adressen aus dem rohen Kopf, der Client aus den dekodierten Metadaten nur eine. Folge: fehlende Treffer, kein Leck; Priorität niedrig (Nr. 100).
- **Wege** (Nr. 100; D91 Nachtrag 27 C):
  - (a) Bei jeder `unprocessed`-Mail mit ausgewertetem Kopf `from:` und `to:` aus der Mail lesen; Kosten eine Entschlüsselung je Mail im Index-Lauf.
  - (b) So lassen; fehlende Treffer bleiben möglich.
- **Empfehlung:** keine Empfehlung in den Quellen. Abwägung laut Liste: Kosten gegen Vollständigkeit (Nr. 100, Abhängigkeit).
- **Danach:** Die Quellen nennen keinen Auftrag; Aufwand S, betroffen `metaCut` und `unprocessedTerms` in `internal/client/terms.go` (Nr. 100). Verwandt: Nr. 101 (`thread:` aus dem Kopf, eine Variante zur Antwort auf Q12).

### A11 S89: Abhilfe bei nicht loggbarer Epoche 1

- **Frage:** Soll der Betreiber das Verzeichnis eines Postfachs, dessen Epoche 1 nie geloggt werden kann, nach Prüfung des Logs entfernen, und soll 2.4 festhalten, dass ein Postfach ohne geloggte Epoche 1 nicht existiert?
- **Hintergrund:**
  - Epoche 1 hat keine Vorgängerin, deren Mitglieder eine Reparatur-Epoche übernehmen könnte; ein Postfach mit nicht loggbarer Epoche 1 bleibt dauerhaft unbrauchbar. Herbeiführen kann das nur, wer ins Datenverzeichnis schreiben kann; regulär angelegte Postfächer loggen Epoche 1, bevor eine Datei ins Datenverzeichnis kommt (D88 (3)). Eine Änderung endet mit `store: broken epoch chain: no epochs`, bevor `healHead` läuft (S89; AUDIT R24).
  - Seit Auftrag 44 (44B mit 44B2) nennt die Warnung für Epoche 1 statt einer Abhilfe, was der Betreiber prüft; das Verhalten ist unverändert (S89, Stand nach Auftrag 44; Nr. 39).
  - RUNBOOK 8.10 Schritt 4: „Nichts entfernen“; ob der Betreiber das Verzeichnis nach Prüfung des Logs entfernen soll, ist nicht entschieden. Bis dahin bleibt das Postfach unbrauchbar, und `sync` der betroffenen Benutzer scheitert weiter.
  - Niedriger Fund der Nachprüfung von 44B2: Fehlt die `user.rec` des Signierers oder ist sie ungültig (und steht seine Generation nicht im Log), ist das Postfach doch reparierbar, sobald sie wieder gültig vorliegt (Nr. 39; S89).
  - Priorität niedrig (Nr. 39).
- **Wege:**
  - (a) Vorschlag von S89: In 2.4 festhalten, dass ein Postfach ohne geloggte Epoche 1 nicht existiert. Clients übernehmen es nicht und melden es mit der Abhilfe des Betreibers (Verzeichnis nach Prüfung des Logs entfernen), statt eine Reparatur anzubieten.
  - (b) Wie heute nach RUNBOOK 8.10: prüfen und aufbewahren, nichts entfernen.
- **Empfehlung:** keine Empfehlung einer Prüfung oder des Orchestrators in den Quellen; (a) ist der Vorschlag in S89.
- **Danach:** Die Quellen nennen keinen Auftrag; bis zur Entscheidung gilt RUNBOOK 8.10 (S89; Nr. 39, Abhängigkeit „Entscheidung S89 (Abhilfe des Betreibers)“).

### A12 Nr. 4: Wachstum von `state.json` (Ausnahme von D84 (2))

Nicht in Punkt 9 geführt. Die Liste nennt als Abhängigkeit „Ausnahme von D84 (2) (Auftraggeber)“ (Nr. 4); HANDOFF Punkt 2 nennt die nötige Ausnahme ausdrücklich („Dafür braucht D84 (2) eine Ausnahme.“), ebenso M1-ABSCHLUSSBERICHT Abschnitt 9, „Nach M1, zuerst“ Nr. 2.

- **Frage:** Darf der Client entgegen D84 (2) seinen Zustand verkleinern, um das Wachstum von `state.json` zu begrenzen?
- **Hintergrund:**
  - Im ehrlichen Betrieb reicht `state.json` für etwa 70 000 Mails je Client-Verzeichnis bis 64 MiB; mit Schreibzugriff ohne Schlüssel je nach Geräten in 3 bis 55 Tagen; danach öffnet der Client nicht mehr. Priorität hoch (Nr. 4; AUDIT R27 (a), R43; HANDOFF „Bekannte Grenzen“ und Punkt 2).
  - D84 (2), wonach kein Pfad den Zustand verkleinert, ist eine Entscheidung des Orchestrators aus 06h (QUESTIONS Q22, „Einschätzung des Orchestrators“). Q22 ist mit Variante (A) entschieden; Variante (B) bleibt die Abhilfe nach M1 (QUESTIONS Q22; AUDIT 7.1).
- **Wege** (Nr. 4; HANDOFF Punkt 2):
  - (a) Vermerke nicht mehr vorhandener Segmente aufräumen (Q22 Variante B).
  - (b) Eine Grenze je Epoche.
- **Empfehlung:** keine Empfehlung in den Quellen.
- **Danach:** Die Quellen nennen keinen Auftrag; Aufwand M–L (Nr. 4).

---

## Teil B: Weitere offene Fragen (nur Verweis)

Diese Punkte hängen nicht an einem angehaltenen Paket. Offen sind sie seit M1, Nr. 121 seit der Prüfung von 30A (Nr. 121, „Bisher“) und der Punkt zu den Metadaten ab Version 2 seit Auftrag 21 (D93 Nachtrag 21e). Wege und Vorschläge stehen an der genannten Stelle. Was bis zur Antwort gebaut ist, nennt AUDIT 7.1 je Frage („Gebaut bis zur Antwort“): an Q1, Q2, Q6, Q7, Q18 und Q20 die strengste Lesart oder kein freigegebener Befehl (M1-ABSCHLUSSBERICHT Abschnitt 2, A), an Q4 der Vorschlag. Für die S-Punkte ohne Frage beschreibt der Eintrag in SPEC-ISSUES den heutigen Stand.

**Fragen aus `docs/QUESTIONS.md`** (Stand nach AUDIT 7.1; alle sind nach QUESTIONS Haltepunkt 1, je nach Frage Dateiformat, signierter Datensatz oder Prüfregel im Client; Q3 zusätzlich Haltepunkt 4 (Umfang), Q9 zusätzlich Haltepunkt 2 (Fund der Verifikation des Log-Entwurfs)):

| Frage | Gegenstand | SPEC-ISSUES | Liste Nr. |
|---|---|---|---|
| Q1 | Wiederherstellungsempfänger: Ableitung, Kennung, Wiederaufnahme | S43, S44 | 32 |
| Q2 | Einladungen signiert oder JSON | S17 | 17 |
| Q3 | `--server-search off` ohne Volltext (nicht M1) | – | 30 |
| Q4 | Schlüssel und Zeit des Baumkopfs | S28, S48 | 6 |
| Q6 | Vertretung als eigene Mitgliedsart | – | 48 |
| Q7 | Grund für `mailbox rotate` | – | 49 |
| Q9 | Zeitliche Bindung von Adresszuordnungen | S27 | 11, 24 |
| Q11 | Laufnummer eines Indexsegments | S90 | 45 |
| Q12 | Thread-Wurzel in den Metadaten | S23 | 46, 101 |
| Q13 | Regel `checkSignerGen` | S71 | 44 |
| Q15 | Neuausstellung für Leser vergangener Zeiträume | S72 | 33 |
| Q18 | Alleiniges Mitglied ohne geprüfte Ordnerliste | S73 | 16 |
| Q20 | Markierung „noch kein bestätigter Zustand“ | – | 15 |

**Offene Punkte in SPEC-ISSUES ohne eigene Frage** (SPEC-ISSUES „Stand Auftrag 21 (D93)“; je mit Vorschlag im Eintrag):

| Punkt | Gegenstand | Liste Nr. |
|---|---|---|
| S35 | Verwerfen bereits begonnener Epochen | 13 |
| S52 | Kopfzeit eines kleineren Vermerks (`TODO(ask)`) | 28 |
| S69 | Entwicklungszeremonie und Zeuge (`TODO(ask)`) | 28 |
| S75 | Erster Kontakt mit einem nie geöffneten Postfach | 12 |
| S83 | Kein Befehl hält die Client-Sperre | 42 |
| S87 | Adressen in Kommandozeilen | 35 |
| S88 | Vermerk eines kolludierenden Mitglieds sperrt einen Mit-Benutzer | 14 |

S89 steht in Teil A (A11).

**Ohne S-Punkt, offen mit `TODO(ask)`** (HANDOFF „Bekannte Grenzen“; M1-ABSCHLUSSBERICHT „Ohne S-Punkt, offen mit `TODO(ask)`“):

- Passphrase am Terminal mit Echo; `keygen` löscht den Seed vor der Abfrage der Kontrollwörter (D86, AUDIT R31; Nr. 18, Abhängigkeit „Klarstellung 2.2“).
- Gruppenname bei `gomail-server init` nur Warnung (D87 (4), AUDIT R34; Nr. 43, Abhängigkeit „Klarstellung 9.1“).
- Master alter BSD-Pseudoterminals unter DragonFly (`cmd/gomailctl/tty_master_dragonfly.go`, AUDIT R40; Nr. 26).

**Ohne S-Punkt und ohne Frage: Metadaten ab Version 2** (HANDOFF Punkt 8; D93 Nachtrag 21e; SPEC-ISSUES „Stand Auftrag 21 (D93)“; AUDIT R18 (e); M1-ABSCHLUSSBERICHT Abschnitt 9, „Nach M1, zuerst“ Nr. 5):

- Eine Metadaten-Version ab 2 hält nur die Generationsnummer fest, nicht Schlüssel oder Zertifikats-Hash des Signierers von Version 1. Sie kann eine Mail einer widerrufenen Generation „waschen“, wenn ihre Empfangszeit im Zeitraum einer gültigen Generation liegt; der Client prüft heute nur den Zeitraum (`checkReceivedCovered`). Schließen lässt es sich nur mit einer Formatänderung (3.6, Abschnitt 7: Version ab 2 nennt den Signierer von Version 1); damit gilt die Regel aus K7 (oben, „Regeln“).

**Weitere Abhängigkeiten der Liste beim Auftraggeber:**

- Nr. 28: klarstellende SPEC-ISSUES und die `TODO(ask)`-Lesarten in PLAN übernehmen; Abhängigkeit „Auftraggeber (neue PLAN-Version); S52, S69 offen“.
- Nr. 121: Abhängigkeit „Erlaubnis für Phase 0 (nur `shamir_test`)“. Die Zeile nennt den Punkt erledigt bis auf Hinweise; `shamir_test` blieb unverändert, das Restrisiko 2⁻³² je Fall im zufälligen Split von `TestShareFromWordsRejects` steht in der Zeile (ORCH Abschnitt 13, „Entscheidungen des Orchestrators“).

---

## Teil C: Zur Kenntnis und Prüfung (keine offene Entscheidung im Ablauf)

- **Q19 und Q8 sind entschieden** (03.11.2026, D93: Option A, Widerruf über Pin-Feld 7) und mit Auftrag 21 gebaut (HANDOFF „Offene Fragen“; AUDIT 7.1). Die Zeilen Nr. 1 und 2 und die Top 10 Punkte 1 und 2 der Liste beschreiben noch den Stand vor Auftrag 21.
- **Entscheidungen des Orchestrators zur Prüfung** (sie halten nichts an):
  - M1-ABSCHLUSSBERICHT Abschnitt 7a; zu bestätigen oder umzustoßen, vor allem die Lesart für Kriterium A (Nr. 9) (M1-ABSCHLUSSBERICHT Abschnitt 9, „Vor dem Abschluss von M1“ Nr. 3).
  - ORCH Abschnitte 11, 13 und 15, jeweils „Entscheidungen des Orchestrators … (zur Prüfung)“. Abschnitt 11 fasst die Entscheidungen aus Abschnitt 10 zusammen (27A, 27A2/27C2/28D2, 27C2 F2, Nr. 88, 28A, 28C2).
  - ORCH Abschnitt 10, nicht in Abschnitt 11 aufgeführt (betrifft A4): 09:27 UTC, Nacharbeit 26A2 ohne neuen Schalter, mit P1 (Loopback-Quellen von den Grenzen je Quelle ausgenommen) und P2 (bei voller Gesamtgrenze die älteste ruhende Verbindung schließen); 11:30 UTC, 26A3 angenommen (`MaxQuiet` = 4096, `MaxConns` 16384, bei 16384 beschäftigten Verbindungen bis etwa 800 MiB). Beide sollten als Nachtrag zu D80 zur Prüfung durch den Auftraggeber kommen; 26A ist nicht zusammengeführt (ORCH Abschnitt 10, 12:05 UTC), und D80 hat dazu keinen Nachtrag (DECISIONS D80: Nachträge 24 C, 24 D, 25 C, 26 F und 27 D). Außerdem 15:02 UTC: dritte Runde 27D3 mit Positivliste statt allgemeiner Nachbildung von Go.
  - ORCH Abschnitt 16 (ohne eigene Zusammenfassung): 19:45 UTC, 39A: SKIP nur mit Marke und nur Art `device`, abweichend in allen drei Funktionen, weil alle drei ohne `CAP_MKNOD` überspringen (angenommen, die Prüfer sollten es beurteilen); 20:20 UTC, `EACCES` als Nicht-root bleibt in Nr. 129, kein neuer Punkt, weil 40B es angeht; 20:27 UTC und 21:51 UTC, für 40B und 42B je zwei Prüfer statt einem (prozessweite Nebenwirkung über das Dumpable-Flag bzw. umgebautes `asUser`).
- **Verzeichnis im Wurzelverzeichnis:** Ein Mutantenlauf zu 43B2 schrieb `/TestCheckReleaseRelativeTMPDIR4280819366` (3 MB, Testbinary). Das Löschen wurde von einer Sicherheitsprüfung verweigert; der Orchestrator löscht es nicht, sondern meldet es Ihnen (ORCH Abschnitt 16, 23:41 UTC; 20-notes „43B2“).
- **Reste `/tmp/go-build*`:** Die Bitte um Erlaubnis, alte Reste zu löschen, ist in ORCH Abschnitt 11 („Zwischenfälle“) als offen vermerkt und danach nicht wieder genannt. Am 24.11. um 22:10 UTC wurde der Container ersetzt, „Platte leer bis auf den Checkout“ (ORCH Abschnitt 14); ob noch Reste liegen, sagen die Quellen nicht.

---

## Teil D: Antwortbogen

1. A1 Nr. 128: (a) Postfachsperre oder (b) nur den Typ prüfen?
2. A2 V2: Änderung an `internal/keys` erlauben (ja/nein)?
3. A3 29B H1: Weg (a), (b) oder (c)?
4. A4 Nr. 7: Weg (a), (b) oder (c)?
5. A5 Nr. 40: Die Quellen nennen keine Wege. Ihre Vorgabe je Teil (Teil 1 fremder Pin bei leerem `platform/`, Teil 2 bloße Warnung des Servers)?
6. A6 Nr. 88: Weg (a), (b) oder (c)?
7. A7 Nr. 92: Origin in `openLog` prüfen (ja/nein)?
8. A8 Nr. 98: Schalter im Testbuild erlauben (ja/nein)?
9. A9 Nr. 99: Größe vorab prüfen (ja/nein)?
10. A10 Nr. 100: Kopf bei jeder `unprocessed`-Mail lesen (ja/nein)?
11. A11 S89: Vorschlag von S89 annehmen (ja/nein)?
12. A12 Nr. 4: Ausnahme von D84 (2): nein, ja mit Weg (a) oder ja mit Weg (b)?

Zur Kenntnis bzw. Erlaubnis; hält nichts an (Teil C):

13. Reste `/tmp/go-build*`: Löschen erlauben (ja/nein)?
14. Verzeichnis `/TestCheckReleaseRelativeTMPDIR4280819366` im Wurzelverzeichnis: zur Kenntnis; Ihre Anweisung dazu, falls gewünscht.
15. M1-ABSCHLUSSBERICHT Abschnitt 7a, vor allem die Lesart für Kriterium A (Nr. 9), und die übrigen Entscheidungen des Orchestrators aus Teil C: bestätigen oder umstoßen?
