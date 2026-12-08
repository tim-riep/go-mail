# Befund Auftrag 51: `internal/smtpd`, `internal/loghttp`, Verdrahtung in `cmd/gomail-server`

Basis: 7658885 (Code gleich 62643eb). Gelesen im Haupt-Checkout, Tests und Mutanten nur im eigenen Worktree
`/tmp/claude-0/-home-user-go-mail/531d5185-783f-5990-a7a5-eb0759016cf4/scratchpad/impl51/wt` (detached, nichts committet).
Belegtests: `/tmp/claude-0/-home-user-go-mail/531d5185-783f-5990-a7a5-eb0759016cf4/scratchpad/impl51/befund51_test.go`
(liegt auch als `internal/smtpd/befund51_test.go` im Worktree). Skizze der Behebung von F1:
`/tmp/claude-0/-home-user-go-mail/531d5185-783f-5990-a7a5-eb0759016cf4/scratchpad/impl51/fix-partial-line.patch`.
Aufrufe: `GOTOOLCHAIN=go1.26.10 GOFLAGS= GOCACHE=…/impl51/gocache TMPDIR=…/impl51/tmp nice -n 19 go test -count=1 -run 'TestBefund51…' ./internal/smtpd/`.

Abgeglichen mit `docs/AUDIT.md` (R8, R38, Tabelle Zeile 363), `docs/tasks/backlog-nach-m1.md` (Nr. 7, 8, 23), `docs/HANDOFF.md` „Bekannte Grenzen“ und `docs/PLAN.md` 5.1/5.2.

## Übersicht

| Nr. | Schwere | bekannt? | Kurz |
|---|---|---|---|
| F1 | **hoch** | neu | DATA: angefangene Zeile geht am Ende jedes Ratenfensters verloren; Mail wird still verfälscht mit `250` angenommen, ein Rest `.` beendet DATA mitten in der Zeile, der Rest des Körpers läuft als Befehle |
| F2 | mittel | neu | Antworten ohne Schreibfrist: ein Client, der nicht liest, hält eine Sitzung (Verbindungsplatz) unbegrenzt; die Zeitlimits aus 5.1 greifen nicht |
| F3 | mittel | neu | `Server.Serve` endet bei jedem Accept-Fehler außer Timeout (etwa `EMFILE`); `gomail-server` beendet sich dann ganz, ohne `srv.Close()` vor `in.Close()` |
| F4 | niedrig | neu | Panik in der DATA-Phase: `run` fängt sie, aber die Zustellung von `Begin` wird nie abgebrochen (Spool-Verzeichnis, offene Dateien) |
| F5 | niedrig | neu | `Server.handle`: `wg.Add(1)` der 421-Hilfsroutine nach `mu.Unlock` – Wettlauf mit `Close`/`wg.Wait` |
| H1 | niedrig | bekannt der Klasse nach (Nr. 8, R38) | keine Grenze für Sitzungsdauer, Befehle, Fehlversuche und `RCPT`-Proben; Ratentabelle je voller IPv6-Adresse |
| – | – | – | `internal/loghttp`: kein neuer Fund über R8 / Nr. 7 hinaus |

---

## F1 (hoch, neu): Angefangene Zeile geht am Ende eines Ratenfensters verloren

**Stelle:** `internal/smtpd/session.go:96-101` (`readLine` verwirft bei einem Lesefehler die schon gelesenen Bytes der Zeile) zusammen mit `internal/smtpd/session.go:393-405` (DATA setzt die Lesefrist auf das Fensterende und macht nach einem Timeout mit genug Bytes einfach weiter).

**Ablauf:** In DATA ist die Lesefrist `windowStart + RateWindow` (60 s). Läuft sie ab, während `bufio.Reader.ReadSlice` auf den Rest einer Zeile wartet, gibt `ReadSlice` die gepufferten Bytes zusammen mit dem Timeout zurück und hat sie verbraucht. `readLine` gibt `nil` zurück, die Bytes sind weg. Hat der Client im Fenster genug gesendet (`windowBytes >= required`), beginnt ein neues Fenster (`continue`), und der Rest der Zeile wird als neue Zeile gelesen.

Das passiert nicht nur bei einer Pause. Ein erfolgreicher Lesevorgang endet immer vor der Frist, der Fensterwechsel über Zeile 418 kommt deshalb praktisch nie vor. Jede DATA-Phase über 60 s läuft also in den Timeout. Go meldet einen abgelaufenen Deadline auch dann sofort, wenn Daten anliegen. `fill` wird genau dann aufgerufen, wenn der Puffer mitten in einer Zeile endet. Bei Massendaten ist das der Normalfall.

Folgen:
1. Stille Verfälschung: Jede Mail, deren DATA länger als ein Fenster dauert (25 MiB brauchen dafür weniger als etwa 3,5 Mbit/s), verliert mit hoher Wahrscheinlichkeit ein Zeilenstück und wird trotzdem mit `250` angenommen und verschlüsselt abgelegt (5.2 Schritt 4: `250` erst nach vollständiger Ablage).
2. Grenze zwischen Daten und Befehlen: Ist der Rest der Zeile `.` (etwa `Regards.` geteilt nach `Regards`), endet DATA mitten in der Zeile. Die verkürzte Mail wird committet, und die folgenden Körperzeilen laufen als SMTP-Befehle (`RSET`, `MAIL FROM`, `RCPT TO`, `DATA` …). Genau das soll der Schutz gegen SMTP-Smuggling (Kommentar Zeile 437f.) verhindern. Den Zeitpunkt des Schnitts kann ein Dritter, dessen Mail ein Relay weiterleitet, kaum steuern; der einliefernde Client selbst kann es.

**Belegt (Worktree, rot auf 7658885):**
- `TestBefund51PartialLineAtWindowEnd`: `RateWindow` 200 ms, 800 Byte, dann `abc`, 300 ms Pause, `def\r\n.\r\n` → `250`, die Mail endet auf `…\r\ndef\r\n` statt `abcdef\r\n`.
- `TestBefund51PartialLineDot`: `Regards`, Pause, `.\r\nRSET\r\n.\r\n` → erste Antwort `250 2.0.0 OK: queued`, zweite `250 2.0.0 OK` (das `RSET` aus dem Körper lief als Befehl), 1 Mail committet.
- `TestBefund51SteadyStream`: gleichmäßiger Strom ohne jede Pause (37-Byte-Stücke alle 2 ms, etwa 18 KB/s, weit über der Mindestrate) über etwa 5 Fenster. In 3 von 3 Läufen fehlten 0,02–0,2 % der Bytes, angenommen mit `250`.

**Abgrenzung:** R38 / Nr. 23 („Mindestrate in festen 60-Sekunden-Fenstern“) beschreibt die Messung der Rate, nicht den Datenverlust. `FuzzData` findet ihn nicht, weil `memConn` keine Timeouts liefert.

**Vorschlag:** Die angefangene Zeile über einen Lesefehler hinweg in der Sitzung halten: Puffer, Gesamtlänge und `tooLong` als Felder. Die Längengrenze zählt über die ganze Zeile; `n` bleibt die Zahl der Bytes dieses Aufrufs, für die Rate. Skizze in `fix-partial-line.patch`. Damit sind die drei Belegtests und alle bestehenden `smtpd`-Tests und Fuzz-Seeds grün (`go test -run 'TestBefund51Partial|TestBefund51Steady|TestSendMail|…|FuzzCommands|FuzzData'`, 8,5 s). Alternative: Fensterwechsel nicht über die Lesefrist, sondern über eine Prüfung nach jeder Zeile plus eine Frist nur für „keine Bytes“.

**Test:** deterministisch mit einer `conn`, die skriptgesteuert `abc`, dann einen `net.Error` mit `Timeout() == true`, dann `def\r\n.\r\n` liefert, und mit einer `Now`-Uhr, die hinter das Fenster springt. Erwartet: Mail endet auf `abcdef\r\n`. Dazu die Punktvariante: Es darf kein `250` vor dem eigentlichen `.` kommen, und `RSET` aus dem Körper darf nicht als Befehl laufen. Außerdem eine Fuzz-Variante von `FuzzData`, deren `memConn` an zufälligen Stellen einen Timeout einstreut; der übergebene Körper muss gleich der Eingabe sein.

## F2 (mittel, neu): Antworten ohne Schreibfrist

**Stelle:** `internal/smtpd/session.go:66-71` (`reply`), `:205-209` (EHLO), auch die `421`-Antworten bei Timeout (`:153`, `:410`, `:413`, `:422`, `:429`). Die Sitzung setzt nur Lesefristen. Nur der Ablehnungspfad in `server.go:155` setzt eine Schreibfrist.

**Ablauf:** Der Client sendet viele Befehle hintereinander (etwa `NOOP`) und liest keine Antwort. Ist der Sendepuffer des Servers voll, blockiert `bufio.Writer.Flush` in `net.Conn.Write` ohne Frist. Die Befehlsfrist von 5 Minuten (Lesefrist) greift nicht mehr. Die Sitzung hält ihren Platz von `MaxConns` (20) und `MaxConnsPerIP` (5) unbegrenzt, bis der Client schließt oder `Server.Close` läuft. Ebenso blockiert die `421 Timeout`-Antwort, die die Sitzung beenden soll. Vier Quellen halten so alle 20 Plätze ohne weiteren Verkehr. Ohne diesen Fehler müssten sie alle 5 Minuten neu verbinden. Die Zeitlimits aus 5.1 („5 Minuten pro Befehl, 10 Minuten für DATA“) gelten dann nicht.

**Belegt:** `TestBefund51NoWriteDeadline` (`CommandTimeout` 200 ms, Client mit kleinem Empfangspuffer schreibt 3 s lang `NOOP`, liest nie). Nach 4 s ist die Sitzung noch da (`s.total == 1`). Der Stack zeigt sie in `bufio.(*Writer).Flush` ← `session.reply` ← `session.command`, Zustand `IO wait` (`waitWrite`).

**Abgrenzung:** Die Platzbelegung durch langsame Clients gehört zur Klasse „Grenzen statt Missbrauchsschutz“ (R38, Nr. 8). Dass die Frist aus 5.1 überhaupt nicht greift, steht dort nicht.

**Vorschlag:** `conn` um `SetWriteDeadline` erweitern. Vor jedem Flush eine Schreibfrist setzen, etwa `now + CommandTimeout`, oder kürzer wie im Ablehnungspfad (5 s). Für die abschließende `421` eine kurze Frist. **Test:** der obige Test; die Sitzung muss nach Befehlsfrist plus Schreibfrist enden, und `Server.Close` darf nicht nötig sein.

## F3 (mittel, neu): `Serve` endet bei `EMFILE`; der Server beendet sich ganz

**Stelle:** `internal/smtpd/server.go:107-120`. Nur `Timeout()`-Fehler führen zu einem neuen Versuch; jeder andere Accept-Fehler beendet `Serve`. Dazu `cmd/gomail-server/main.go:595-596`: `case err := <-done: return fail(stderr, err)` ohne `srv.Close()`.

**Ablauf:** `accept4` liefert `EMFILE`/`ENFILE` (Deskriptoren erschöpft), `ENOBUFS` oder `ENOMEM`. Go wiederholt intern nur `EINTR`, `EAGAIN` und `ECONNABORTED`. `Serve` gibt den Fehler zurück, `serve` endet mit Exit 1, SMTP und Log-HTTP sind weg. `net/http` (`loghttp`) wartet bei denselben Fehlern und versucht es erneut. Auslöser von außen: `loghttp` hat keine Verbindungsgrenze (R8), viele offene Verbindungen dort erschöpfen die Deskriptoren des Prozesses. Dazu kommt eine offene Datei je Empfängerpostfach und Zustellung. Im `done`-Zweig läuft außerdem kein `srv.Close()`. Laufende SMTP-Sitzungen arbeiten weiter, während die verzögerten Aufrufe `in.Close()` ausführen (Warteschlange zu, Serversperre `locks/server` frei), bis der Prozess endet.

**Belegt:** `TestBefund51AcceptEMFILE`: ein Listener, dessen erstes `Accept` `EMFILE` liefert → `Serve` gibt sofort `accept tcp: accept4: too many open files` zurück. In `RUNBOOK.md` steht keine Neustartregel (`Restart=`).

**Vorschlag:** Wie `net/http`: bei vorübergehenden Fehlern (`errors.Is` auf `syscall.EMFILE`, `ENFILE`, `ENOBUFS`, `ENOMEM`, `ECONNABORTED`) mit wachsender Pause von 5 ms bis 1 s wiederholen und einmal je Pause ohne Adressen loggen. In `main.go` im `done`-Zweig `srv.Close()` aufrufen, bevor die verzögerten Aufrufe laufen. **Test:** der obige Test, erweitert: Nach dem `EMFILE` nimmt `Serve` eine echte Verbindung an (`220`).

## F4 (niedrig, neu): Panik in DATA bricht die Zustellung nicht ab

**Stelle:** `internal/smtpd/session.go:126-132` (`recover` in `run`) mit `:354` (`Begin`) bis `:481`. `d` ist lokal in `data()`; kein `defer` ruft `d.Abort()`.

**Ablauf:** Eine Panik im Backend (`Delivery.Write`, `Commit`) oder in `data()` nach `Begin` wird von `run` gefangen. Die Verbindung wird geschlossen, aber `Abort` läuft nie. Bei `ingest` bleiben das Spool-Verzeichnis der Transaktion und je Postfach eine offene Datei bis zum Neustart liegen; erst dann leert `Recover` den Spool. Auslöser ist nur ein Fehler im eigenen Code; „Defence in depth“ (Kommentar Zeile 127) gilt hier also nur halb.

**Belegt:** `TestBefund51PanicLeaksDelivery`: `Delivery.Write` gerät beim zweiten Aufruf in Panik → `aborted == 0`, erwartet `1`.

**Vorschlag:** In `data()` nach erfolgreichem `Begin`: `defer func() { if r := recover(); r != nil { d.Abort(); panic(r) } }()`, oder die offene Zustellung in der Sitzung merken und im `recover` von `run` abbrechen. **Test:** der obige.

## F5 (niedrig, neu, nur gelesen): `wg.Add` nach `Unlock` im Ablehnungspfad

**Stelle:** `internal/smtpd/server.go:137-160`. `s.closed` wird unter `s.mu` geprüft, `s.wg.Add(1)` folgt erst nach `s.mu.Unlock()`. Im normalen Pfad (`:161-164`) geschieht das richtig unter der Sperre.

**Ablauf:** Eine Verbindung, die kurz vor `Close` angenommen wurde, läuft wegen `s.closed` in den Ablehnungspfad. Läuft `Close` gerade in `wg.Wait()`, kann `Add` gleichzeitig mit `Wait` kommen. Folge: `Close` kehrt zurück, während die Hilfsroutine noch bis zu 5 s schreibt. In einem sehr engen Fenster ist auch die Panik `sync: WaitGroup misuse` möglich. Außerdem bekommt der Client nach `Close` die falsche Begründung „Too many connections“. Nicht mit einem Test belegt; der Wettlauf ist eng.

**Vorschlag:** `refuse`-Platz und `wg.Add(1)` unter `s.mu` nehmen, und bei `s.closed` nur schließen, ohne zu antworten. **Test:** `Close` parallel zu einer Flut von Verbindungen über dem Limit unter `-race`, mehrfach; danach dürfen keine Routinen des Pakets mehr laufen (Zählung über `runtime.Stack`).

## H1 (niedrig, bekannt der Klasse nach: Nr. 8, R38, PLAN 5.1 letzter Absatz)

Kein neuer Fehler. Die Punkte stehen dort nicht einzeln, deshalb hier zur Vollständigkeit:
- Keine Höchstdauer einer Sitzung und keine Grenze für Befehle oder Fehler je Sitzung: Ein `NOOP` alle knapp 5 Minuten hält einen Platz für immer (`session.go:137-168`).
- Unbegrenzte `RCPT`-Proben je Sitzung (`550` gegen `250`) erlauben, die Adressen aufzuzählen. Jede bekannte Adresse kostet eine Logprüfung (`ingest.checkAddress`). Die Stundengrenze zählt nur angenommene Mails (`session.go:302-321`).
- Der Ratenbegrenzer zählt je voller IP-Adresse (`server.go:10-64`). Bei IPv6 ist jede Adresse eines /64 eine eigene Quelle. Ist die Tabelle voll (`RateMemory` 65 536, gefüllt durch je eine angenommene Mail), lehnt `allow` jede neue Quelle eine Stunde lang ab, fail closed und so gewollt. Bei voller Tabelle durchläuft jedes `MAIL` einer neuen Quelle alle Einträge unter der globalen Sperre.

## `internal/loghttp`: kein neuer Fund

Geprüft und ohne Fund:
- Reihenfolge Inhaltstyp, Länge, Körper, Platz (`serveCosign`)
- `MaxBytesReader`
- `Connection: close` an allen Antworten ohne gelesenen Körper
- FIFO-Verhalten von `acquire`: Der Puffer bleibt beim Freigeben voll, ein neuer Aufruf überholt keinen Wartenden.
- `ctx`-Abbruch
- Parsen von `from`/`to` (Vorzeichen, führende Nullen, Länge, Bereich)
- `merge`: Kopie, erst nach `note.Sign` übernommen, eine Zeile je Schlüssel, `note.Open` verwirft doppelte Zeilen
- Trennung von Log- und Zeugenzeilen über den Namen; `New` lehnt einen Zeugen mit dem Lognamen ab
- Publikationsweg über `Head`/`brings`
- Fehlertexte ohne Anfragedaten; Logzeilen nur mit Pfad, Status, Größen und Hashpräfix
- Zeitgrenzen von `NewHTTPServer`; Wiederholung bei `EMFILE` macht `net/http` selbst

Offen und bekannt bleiben R8 bzw. Nr. 7: keine Verbindungsgrenze, keine Rate je Quelle, Haltepunkt 26A. Ebenso die dort beschriebenen Kosten je gültigem öffentlichem Körper und `ConsistencyProof` ohne Platz.

Hinweis (niedrig) zur Verdrahtung, `cmd/gomail-server/main.go:577-582`: `hs.Close()` wartet nicht auf laufende Handler. Ein `POST /cosign`, das noch bis zu `SlotWait` auf einen Platz wartet oder in `PublishHead` steckt, kann weiterlaufen, während danach `in.Close()` die Serversperre freigibt. Der Prozess endet kurz darauf, und die Schreibvorgänge von `PublishHead` sind atomar; kein Schaden belegt. `hs.Shutdown(ctx)` mit kurzer Frist vor `hs.Close()` würde die Handler abwarten.

## Vorschläge für die Dokumente (nicht geändert)

- `backlog-nach-m1.md`: F1 als eigener Punkt hoch, vor jedem Betrieb mit Mails über 60 s Übertragungsdauer. F2 und F3 zu Nr. 8/23 als mittel, F4 und F5 als niedrig.
- AUDIT R38 bzw. Tabelle Zeile 363: Es fehlt ein Test für Zeilen, die über einen Fensterwechsel laufen, und für Clients, die nicht lesen.
