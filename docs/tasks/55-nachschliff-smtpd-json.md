# Auftrag 55: Nachschliff aus den Prüfungen von 52b und 54

Ausgangspunkt: 52b (0b5dea1) und 54 (b3163b2) sind zusammengeführt. Prüfungen: `scratchpad/rev52b-1/notes.md` (N1, H1–H3), `scratchpad/rev52b-2/notes.md` (2b-1 bis 2b-5), `scratchpad/rev54-1/notes.md` (N1, N2, H1–H3), `scratchpad/rev54-2/notes.md` (Hinweise). Alle abnahmefähig; dieser Auftrag schließt die niedrigen Funde. Es gelten die festen Vorgaben aus `docs/tasks/00-vorgaben.md` wörtlich (Werkzeugkette Go 1.27.5). Kein neues Verhalten nach außen: keine neuen Befehle, Optionen, Antwortcodes, Grenzen oder Protokollzeilen; Q-R1 (Annahme nach `panic` in `Commit` einstellen) ist **nicht** Teil dieses Auftrags. Keine Doku außer Kommentaren; Vorschläge in die Notizen.

- **Basis:** aktueller Kopf des Arbeitszweigs, eigener Worktree, ein Commit mit `Task: docs/tasks/55-nachschliff-smtpd-json.md`, ohne Co-Authored-By und Claude-Session. Patch `scratchpad/patches/55-<hash>.patch`, Notizen `scratchpad/impl55/notes.md`.

## Umfang

1. **Rev-54-1 N1:** `store.JSONError` darf für keinen Fehlerwert in `panic` geraten, auch nicht für typisiertes nil `*json.UnmarshalTypeError` (unter go1.27.5 ruft `errors.As` das neue `Unwrap` auf). Direkte Typunterscheidung mit nil-Prüfung je Fall oder gleichwertig; Kommentar berichtigen; Testfälle für typisiertes nil beider Typen, eingepackt und uneingepackt.
2. **Rev-54-1 N2:** „JSON ends early“ nur, wenn die Eingabe wirklich vorzeitig endet (nicht, wenn das fehlerhafte Zeichen das letzte Byte ist); Testfall `{…}}` mit überzähliger Klammer am Ende. Die Unterscheidung darf den Fehlertext von `encoding/json` intern vergleichen, aber nie ausgeben.
3. **Rev-52b-1 N1:** Test für die Reihenfolge „Sitzungen enden, bevor die Serversperre frei wird“ (9.1), z. B. über `slowAbort.Abort`, das vor dem Schließen prüft, dass die Serversperre noch gehalten wird; mit Mutante belegen (`in.Close()` vor `srv.Close()` im Zweig `ctx`).
4. **Rev-52b-2 2b-1:** `TestClientNotReading` so, dass er ohne Schreibfrist auch bei spät laufender Schreibroutine rot bleibt (z. B. ersten Block synchron schreiben, bevor der Gruß gelesen wird); Gegenprobe wie im Prüfbericht (Mutante M2 plus künstliche Verzögerung).
5. **Rev-52b-2 2b-2, 2b-4:** `TestPartLenCapped` um Teilungen ergänzen, die die Mutante O5 fangen; Test für `srv.Close()` im Zweig `served` (Mutante O9), sofern deterministisch machbar, sonst begründen.
6. **Rev-52b-2 2b-3:** Kommentar von `TestRefusalHelperBeforeClose` genau fassen.

go-Befehle: `GOTOOLCHAIN=go1.27.5 GOPROXY=off GOFLAGS= GOCACHE=scratchpad/impl55/gocache TMPDIR=scratchpad/impl55/tmp nice -n 19 go …` (`GOMAIL_TEST_MIN_FREE` nicht global setzen, `TestTestConfig` verlangt es ungesetzt). Läufe: `internal/store`, `internal/smtpd`, `cmd/gomail-server` mit und ohne Tags `gomail_dev,gomail_test`, `-race`, `GOARCH=386`; neue Zeittests 20-mal, auch mit `GOMAXPROCS=1 -race`; `go vet` mit und ohne Tags.
