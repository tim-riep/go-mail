# Auftrag 69b: Testschliff nach 69

Anlass: Restpunkt „Testschliff translog“ in `docs/tasks/50-restpunkte.md` (Rev-69-1 N1, H3, H4; Rev-69-2 N1, H1).

**Zeitgrenze:** Commit und Bericht bis spätestens 08:32 UTC.

## Umfang

1. **`TestPinAfterOpen`** (`internal/translog/hybrid62_test.go`): Ändere `Pub` und `*PubMLDSA` auch an `ids[0]`, nicht nur am letzten Element. Belege, dass die Mutanten „`Pub` nur für i>0 geklont“ und „`PubMLDSA` nur beim letzten Element geklont“ jetzt sterben. Mutanten nur in einer Kopie.
2. **`cloneIdentities`** (`internal/translog/impl.go`): `c[i] = id`, danach `Pub` und `PubMLDSA` ersetzen statt eines Literals. So geht ein künftiges Feld nicht verloren. Das Verhalten bleibt gleich.
3. **`internal/translog/doc.go:96-100`:** Stelle den Satz um, sodass „that appended after tree.rec was read“ bei „appenders“ steht. Der Inhalt bleibt gleich.

Nicht in diesem Auftrag: der ML-DSA-Schlüssel über `NewPublicKey`, `verifier.go:359`, `repairTree`.

## Grenzen und Ablauf

- Keine Prüfregel ändern, kein Modellname. Die Phase-0-Vektoren bleiben byte-gleich.
- Worktree `scratchpad/wt69b`, Zweig `work69b`, Basis ist der aktuelle Kopf.
- Ein Commit mit `Task: docs/tasks/69b-testschliff-69.md`, ohne Co-Authored-By und Claude-Session.
- Patch nach `scratchpad/patches/69b-<hash>.patch`, Notizen nach `scratchpad/impl69b/notes.md`.
- Läufe:
  - `gofmt -l`;
  - `go vet` mit und ohne Tags;
  - `translog/...` mit den Tags `gomail_dev,gomail_test`, auch mit `-race`.

## Prüfung

Zwei Prüfer, weil Code in `translog` geändert wird. Frist bis 08:50 UTC. Was bis dahin nicht abgenommen ist, bleibt als Patch liegen.
