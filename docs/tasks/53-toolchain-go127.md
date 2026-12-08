# Auftrag 53: Werkzeugkette Go 1.27.5 (Voraussetzung für ML-DSA)

Entscheidung des Auftraggebers (08.12.2026, ORCHESTRATION Abschnitt 18): Post-Quanten-Signaturen mit `crypto/mldsa`; dafür Wechsel von Go 1.26.10 auf Go 1.27.x. Dieser Auftrag stellt nur die Werkzeugkette um; keine Kryptografie.

Es gelten die festen Vorgaben aus `docs/tasks/00-vorgaben.md` wörtlich, mit dieser Ausnahme: `GOTOOLCHAIN=go1.27.5` statt `go1.26.10` für alle eigenen Läufe; die Werkzeugkette liegt schon im Modul-Cache (nicht erneut laden, nichts unter `/root/go/pkg/mod` ändern). Du darfst `docs/tasks/00-vorgaben.md` (nur die Zeilen zu Go-Version und `GOTOOLCHAIN`), `docs/RUNBOOK.md` und `docs/HANDOFF.md` (nur die Stellen zur Werkzeugkette) ändern.

- **Basis:** der Commit, der diese Datei anlegt, eigener Worktree. Ein Commit mit `Task: docs/tasks/53-toolchain-go127.md`, ohne Co-Authored-By und Claude-Session. Patch nach `scratchpad/patches/53-<hash>.patch`; Notizen `scratchpad/impl53/notes.md`.
- **Läufe:** `go vet ./...` mit und ohne Tags `gomail_dev,gomail_test`, `gofmt -l`, und `go test` für alle Pakete außer `internal/client` ganz; `internal/client` nur gezielt mit `-run` (der Orchestrator macht den Volllauf). `GOCACHE`/`TMPDIR` und Arbeitsverzeichnis im eigenen Scratchpad-Ordner, `GOFLAGS=` leer, `nice -n 19`.

## Umfang

1. `go.mod`: `go`-Direktive und `toolchain`-Zeile für Go 1.27.5 (Wahl begründen: `go 1.27.0` mit `toolchain go1.27.5` oder anders). Prüfen und in den Notizen festhalten, welche GODEBUG-Voreinstellungen sich durch die höhere `go`-Direktive ändern (Release Notes von Go 1.27 bzw. `$(go env GOROOT)/doc/godebug.md` und `internal/godebugs/table.go`) und ob eine davon das Verhalten des Projekts berührt (TLS ist nicht im Umfang des PoC, aber `crypto/*`, `net`, `os`, `time`, `x509` prüfen). Wo eine Änderung das Verhalten verschärft oder lockert, melden; nichts per `//go:debug` zurückstellen ohne Begründung.
2. Abhängigkeiten bleiben in den festen Versionen (`golang.org/x/crypto` v0.58.0 usw.); nur ändern, wenn Go 1.27.5 es erzwingt (dann begründen). `go mod tidy` darf `go.sum` nicht unerwartet ändern.
3. `scripts/bench.sh` (Voreinstellung `GOTOOLCHAIN`), `scripts/check-release.sh` (falls die Version geprüft wird), Kommentare mit „Go 1.26“, die eine Versionsaussage über das Verhalten machen (`internal/ingest/mlock_other.go:10` u. a.): für Go 1.27.5 prüfen und anpassen, sonst unverändert lassen.
4. `docs/tasks/00-vorgaben.md`, `docs/RUNBOOK.md` (Abschnitt Voraussetzungen), `docs/HANDOFF.md` (Umgebung): Go 1.27.5. `docs/PLAN.md` nicht ändern (das macht P0 der PQ-Umstellung).
5. Neue Meldungen von `go vet` unter 1.27.5 beheben, wenn sie echte Funde sind, sonst begründen.
