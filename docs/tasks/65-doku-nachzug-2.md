# Auftrag 65: Doku-Nachzug 2 (P3, P3b, 64, Restpunkte „Doku“)

Anlass: P3 (`store`, Commit 7c6c525), P3b (`translog`, 49bb527) und die Behebung 64 (1671db7) sind auf dem Zweig; AUDIT und HANDOFF kennen sie noch nicht. Dazu liegen Restpunkte „Doku“ aus den Prüfungen 61-1 und 64 offen.

Dieser Auftrag ändert nur Dokumentation, keinen Code und keine Tests. Ausgenommen sind `docs/ORCHESTRATION.md`, `docs/tasks/**` und `docs/PQ-ENTWURF.md`.

## Umfang

Je Punkt zuerst die Quelle lesen, dann nachtragen. Was nicht mehr zutrifft oder schon erledigt ist, nennst du mit Beleg in den Notizen.

1. **Restpunkte „Doku“ in `docs/tasks/50-restpunkte.md`** (Zeilen mit Quelle Rev-61-1 N1, H1–H8 und Rev-64-1 N2, H3, H5, Rev-64-2): alle umsetzen. Quellen: `scratchpad/rev61-1/notes.md`, `scratchpad/rev64-1/notes.md`, `scratchpad/rev64-2/notes.md`. Beim Vektorbefehl in HANDOFF: Prüfung nach dem Commit mit `--diff-filter=M 526cb21 HEAD`, Kriterium „geändert höchstens Quelltext unter `gen/`“.
2. **P3 in AUDIT und HANDOFF** (Abschnitt 6.6 fortschreiben zu „Stand P3b“ oder eigener Unterabschnitt): Datensätze in hybrider Form (`user.rec` Feld 5, Generationen, Epochen Suite 2, Plattformzertifikate/Nachfolgen mit ML-DSA, `recovery-pub` Feld 4, `DecodePlatformKey`), Größen, Grenze 64 Generationen, `CheckSuiteTransition`. Quellen: Code, `scratchpad/impl59/notes.md`, `rev59-*/notes.md`.
3. **P3b in AUDIT und HANDOFF:** Regel 9 im Log-Zustand, Pin Felder 3/9 („ganz oder gar nicht“), `anchorHash` nach D98 (nicht hybride Pins byte-gleich), `stateVersion` 2, hybrider Note-Schlüssel des Logs, `MaxPinFile`/`MaxPinFileEd25519`, Klassenregel („order“ für Form- und Signaturfehler, „entry“ wie in `translog/doc.go`), Sperren bis P4/P6/P7 (`errHybridPin`, `ErrHybridWitness`, `ingest.New`, `InitDev`), `IdentitySignerKey`. Tabelle mit Tests je Eigenschaft wie in 6.6. Grenzen des Stands (Restpunkte P4, P5, P6, P7, P7b) nennen. Quellen: Code, `scratchpad/impl60/notes.md`, `rev60-*/notes.md`.
4. **64 in AUDIT und HANDOFF:** der falsche Rollback-Befund unter gleichzeitigem Anhängen (Befund 63), die Behebung (Nachprüfung unter `log/lock` nur im Befundfall), Sperrreihenfolge, Folgen für die Verfügbarkeit, Meldung in `address add`. Quellen: `docs/tasks/63-*.md`, `64-*.md`, `scratchpad/impl63/notes.md`, `impl64/notes.md`.
5. **Hinweis überall:** Im Betrieb wird bis P8 nichts hybrid erzeugt.

## Grenzen

- Nur `docs/*.md` außer den oben ausgenommenen Dateien; kein Code.
- Keine neue Festlegung; was du nicht aus Code oder Notizen belegen kannst, kommt nicht hinein.
- Kein Modellname. Stil wie die bestehenden Dokumente.

## Ablauf

- Worktree `scratchpad/wt65`, Zweig `work65`, Basis aktueller Kopf.
- Ein Commit mit `Task: docs/tasks/65-doku-nachzug-2.md`, ohne Co-Authored-By und Claude-Session.
- Patch nach `scratchpad/patches/65-<hash>.patch`, Notizen nach `scratchpad/impl65/notes.md`, je Punkt mit Quelle und Stelle.

## Prüfung

Ein Prüfer (Doku): Jede Aussage wird gegen Code und Notizen geprüft.
