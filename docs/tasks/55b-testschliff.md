# Auftrag 55b: Testschliff nach Prüfung 55

Anlass: Prüfungen 55-1 und 55-2 zu 795ec1b (übernommen als ae4f36a), beide abnahmefähig. Notizen: `scratchpad/rev55-1/notes.md`, `scratchpad/rev55-2/notes.md`. Dieser Auftrag erledigt den niedrigen Fund und die Hinweise, die Tests robuster machen. Produktivcode ändert sich nur, wenn ein Punkt das ausdrücklich verlangt; keiner tut es.

## Umfang

1. **55-1 N1 (niedrig): `internal/store/jsonerr54_test.go` baut nur mit JSONv2.**
   - Mit `GOEXPERIMENT=nojsonv2` scheitert das Testpaket am Feld `Err` von `json.UnmarshalTypeError`.
   - Den `Err`-Fall in eine eigene Testdatei mit `//go:build goexperiment.jsonv2` legen.
   - Beim Fall `{"a":"\u12` keinen bestimmten Offset verlangen, nur: kein „ends early“ und kein Inhalt im Text.
   - Danach baut und besteht das Testpaket in beiden Bauarten. Prüfen mit `GOEXPERIMENT=nojsonv2` und ohne, jeweils mit Tags `gomail_dev,gomail_test`.
2. **55-1 H1, 55-2 H3: `TestClientNotReading` mit größerem Abstand.**
   - Heute schlucken die Puffer rund 28–42 KB, der Test erzeugt etwa 70 KB.
   - Bevorzugt: den Empfangspuffer des Clients vor dem Verbindungsaufbau klein setzen (`net.Dialer.Control` mit `SO_RCVBUF`, nur in Tests, nur wo verfügbar). Sonst die Menge der Antworten deutlich erhöhen, z. B. 10.000–15.000 `NOOP` oder Befehle mit größerer Antwort.
   - Ziel: Die Mutante „keine Schreibfrist“ (M2) wird mit mindestens Faktor 4 Abstand rot. Beleg in den Notizen: gemessene Puffergröße und Antwortmenge.
   - Laufzeit des Tests höchstens wenige Sekunden.
3. **55-1 H2, 55-2 H4: `TestServeLogListenerGone` wartet ohne Frist auf den Haken.** Das Warten auf `<-llns` bekommt ein `select` mit `time.After` (großzügige Frist wie bei den Nachbartests) und `t.Fatal`.
4. **55-1 H3: Mutante O9c überlebt.** Im Zweig `served` ist die Reihenfolge „Sitzungen enden vor der Freigabe der Sperre“ ungetestet (`in.Close()` vor `srv.Close()`). Ein Test analog zu dem für den Zweig `ctx` (52b-1 N1, `slowAbort`), der O9c rot macht. Bleibt die Mutante gleichwertig, die Begründung mit Beleg in die Notizen.

## Grenzen

- Nur Testdateien in `internal/store`, `internal/smtpd` und `cmd/gomail-server`. Bestehende Testhaken nutzen; einen neuen Haken im Produktivcode nur nach Halt mit Begründung.
- Keine neuen Befehle, Optionen, Antwortcodes, Grenzen oder Logzeilen. Q-R1 nicht anfassen.
- Kein Modellname in Code, Kommentaren, Notizen oder Commit.

## Ablauf und Umgebung

- **Basis:** aktueller Kopf des Arbeitszweigs (enthält ae4f36a). Eigener Worktree `scratchpad/wt55b`, Zweig `work55b`.
- **Commit:** ein Commit mit `Task: docs/tasks/55b-testschliff.md`, ohne Co-Authored-By und Claude-Session.
- **Ablage:** Patch `scratchpad/patches/55b-<hash>.patch`, Notizen `scratchpad/impl55b/notes.md`.
- **go-Befehle:**
  ```
  GOTOOLCHAIN=go1.27.5 GOPROXY=off GOFLAGS= GOCACHE=scratchpad/impl55b/gocache TMPDIR=scratchpad/impl55b/tmp nice -n 19 go …
  ```
  `GOMAIL_TEST_MIN_FREE` nicht setzen.
- **Läufe:**
  - `gofmt -l .`, `go vet` mit und ohne Tags;
  - die drei Pakete mit Tags, mit `-race`, mit `GOARCH=386`, dazu `store` mit `GOEXPERIMENT=nojsonv2`;
  - die geänderten Zeittests je 20-mal mit `GOMAXPROCS=1 -race`;
  - Mutanten M2, O9c und der alte N1-Bau in Kopien.

## Prüfung

Ein Prüfer (Tests).
