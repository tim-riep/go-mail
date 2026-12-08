# Auftrag 52: Funde aus Auftrag 51 in `internal/smtpd` beheben

Befund: `docs/tasks/51-befund.md` (Kopie von `scratchpad/impl51/befund.md`); Belegtests `scratchpad/impl51/befund51_test.go`; Entwurf für F1 `scratchpad/impl51/fix-partial-line.patch` (nur Anregung, selbst prüfen).

Es gelten die festen Vorgaben aus `docs/tasks/00-vorgaben.md` wörtlich.

- **Basis:** der Commit, der diese Datei anlegt, eigener Worktree. Ein Commit mit `Task: docs/tasks/52-smtpd-fixes.md`, ohne Co-Authored-By und Claude-Session. Patch nach `scratchpad/patches/52-<hash>.patch`; Notizen `scratchpad/impl52/notes.md`.
- **Läufe:** `internal/smtpd` ganz (mit und ohne `-race`, mit Tags `gomail_dev,gomail_test`, `GOARCH=386`), dazu `cmd/gomail-server` und `internal/e2e` gezielt mit `-run` für die SMTP-Pfade; `GOTOOLCHAIN=go1.26.10`, `GOCACHE`/`TMPDIR` und Arbeitsverzeichnis im eigenen Scratchpad-Ordner, `GOFLAGS=` leer, `nice -n 19`. Fuzz-Ziele des Pakets je mindestens 2 Minuten. Mutanten nur in Kopien.
- **Grenze (Haltepunkt):** keine neuen Befehle, Optionen oder Antwortcodes außer den bestehenden; keine Änderung an Formaten oder Grenzen aus 5.1. Was darüber hinaus nötig scheint, nur melden.

## Umfang

1. **F1 (hoch):** Ein Lesefehler (Fenster-Ende der Mindestrate) mitten in einer Zeile darf keine Bytes verlieren: die bereits gelesenen Teile einer Zeile bleiben über den Fehler hinweg in der Sitzung und werden beim nächsten Lesen fortgesetzt; die Zeilenlänge zählt über den Fehler hinweg (`MaxLineLen` darf so nicht umgangen werden), ebenso `errBareLF`. Ein `.` am Anfang des Rests einer geteilten Zeile beendet DATA nicht. Tests: die drei Belegtests aus Auftrag 51 (als reguläre Tests übernehmen, deterministisch, ohne echte 60 s: Zeit und Fenster über die bestehende Konfiguration verkürzen), dazu ein Test, dass die Längengrenze über eine Teilung hinweg gilt.
2. **F2 (mittel):** Schreibfrist für jede Antwort (auch EHLO und 421), aus den bestehenden Zeitgrenzen abgeleitet (Begründung in den Notizen); ein Client, der nicht liest, belegt den Platz höchstens so lange. Test wie `TestBefund51NoWriteDeadline`, ohne Hänger.
3. **F3 (mittel):** `Server.Serve` endet nur nach `Close`; andere Fehler von `Accept` (etwa `EMFILE`) führen zu einer Wartezeit mit begrenztem Rückzug (wie `net/http`, 5 ms bis 1 s) und einer Protokollzeile, nicht zum Ende des Servers. In `cmd/gomail-server` beim Beenden erst `srv.Close()` (Sitzungen beenden), dann die Sperre freigeben; die Reihenfolge prüfen und belegen. Test wie `TestBefund51AcceptEMFILE`.
4. **F4 (niedrig):** Ein `panic` während DATA bricht die mit `Begin` geöffnete Zustellung ab (`Abort`). Test wie `TestBefund51PanicLeaksDelivery`.
5. **F5 (niedrig):** `wg.Add(1)` im Ablehnungspfad vor dem Freigeben der Sperre bzw. so, dass `Close`/`wg.Wait` keinen Wettlauf hat; Test mit `-race`, wenn machbar.
6. **loghttp-Hinweis:** in `cmd/gomail-server` `hs.Shutdown` mit kurzer Frist statt `hs.Close`, nur wenn ohne neue Option machbar; sonst in den Notizen begründen.

Nicht im Umfang: H1 (bekannt, Nr. 8/R38).
