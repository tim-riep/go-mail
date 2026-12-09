# Auftrag 57b: Testlücken in `keys` nach Prüfung 57

Anlass: Prüfungen 57-1 und 57-2 zu a74200b (übernommen als 85921d7), beide abnahmefähig. Notizen: `scratchpad/rev57-1/notes.md`, `scratchpad/rev57-2/notes.md`. Der Code ist richtig, es fehlen nur Tests, die Mutanten töten. Produktivcode ändert sich nicht.

## Umfang

1. **57-1 N1 / 57-2 N1 (niedrig): Kette der hybriden Generationen.** `VerifyGenerationChainBy` prüft Lücken, Doppel und Reihenfolge (`cert_hybrid.go:104-106`), aber kein Test fängt das Fehlen dieser Prüfung (Mutante R7 bzw. M23). Negativtests mit `[g1,g1]`, `[g1,g3]`, `[g2,g1]` und leerer Kette (falls zulässig, so wie bei `VerifyGenerationChain`), jeweils mit dem erwarteten Fehler.
2. **57-1 N2 / 57-2 N2 (niedrig): `HybridKeystore.Zero` darf den Seed aus `UnwrapHybrid.Bytes()` nicht überschreiben** (PLAN 2.2, D04-Nachtrag). Test: Nach `Zero` (bzw. nach dem Kodieren mit anschließendem Wischen) liefert ein anderer Verweis auf denselben `hpke.PrivateKey` noch denselben Seed, oder der Schlüssel öffnet noch, je nach API. Mutante R6/M33 („wischt `UnwrapHybrid.Bytes()` direkt“) muss rot werden.
3. **57-1 N5 (Hinweis):** In der Kopie von `hpke-pq.json` den Satz „taken unchanged“ berichtigen: Es sind 7 von 17 Feldern je Fall übernommen, Werte unverändert. Ist der Text Teil einer Vektordatei, die schon auf dem Zweig liegt, nur den Kommentar im Test oder in der Quellenangabe ändern, nie eine Vektordatei.
4. **57-2 Hinweis:** Fehlertext „under an hybrid signer“ → „under a hybrid signer“, falls kein Test oder Vektor den Text erwartet.

## Grenzen

- Nur `internal/keys/**`, Testdateien und Fehlertext aus Punkt 4. Keine Vektordatei ändert sich (`git diff --stat --diff-filter=M 526cb21 HEAD -- internal/*/testdata` zeigt nur `internal/keys/testdata/gen/main.go`).
- Kein Modellname.

## Ablauf und Umgebung

- Basis: aktueller Kopf des Arbeitszweigs. Worktree `scratchpad/wt57b`, Zweig `work57b`. Ein Commit mit `Task: docs/tasks/57b-keys-testluecken.md`, ohne Co-Authored-By und Claude-Session. Patch `scratchpad/patches/57b-<hash>.patch`, Notizen `scratchpad/impl57b/notes.md`.
- go: `GOTOOLCHAIN=go1.27.5 GOPROXY=off GOFLAGS= GOCACHE=scratchpad/impl57b/gocache TMPDIR=scratchpad/impl57b/tmp nice -n 19 go …`; `GOMAIL_TEST_MIN_FREE` nicht setzen.
- Läufe: `gofmt -l .`, `go vet` mit und ohne Tags; `keys` mit Tags, `-race`, `GOARCH=386`; Mutanten R7/M23 und R6/M33 in einer Kopie (rot).

## Prüfung

Ein Prüfer (Tests).
