# Auftrag 67: Doku-Nachzug 3 (P6, 66, Restpunkte „Doku“)

Anlass: P6 (`translog`, `witness`, `loghttp`, `client`, `ceremony`, Commit fe91f67) und der Testschliff 66 (86cb59c) sind auf dem Zweig. AUDIT und HANDOFF kennen sie noch nicht. Dazu sind Restpunkte „Doku“ offen.

Dieser Auftrag ändert nur Dokumentation, keinen Code und keine Tests. Ausgenommen sind `docs/ORCHESTRATION.md`, `docs/tasks/**` und `docs/PQ-ENTWURF.md`.

**Zeitgrenze:** Commit und Bericht bis spätestens 08:25 UTC. Was bis dahin nicht fertig ist, lässt du weg und nennst es im Bericht.

## Umfang

Je Punkt zuerst die Quelle lesen, dann nachtragen. Was nicht mehr zutrifft oder schon erledigt ist, nennst du mit Beleg in den Notizen.

1. **P6 in AUDIT und HANDOFF** (Abschnitt „Stand P3b“ fortschreiben zu „Stand P6“ oder eigener Unterabschnitt):
   - hybride Gegensignatur (Algorithmusbyte 0xff, Kennung `gomail/v1/note/ed25519-mldsa65`, Domäne `gomail/v1/hsig/note`); eine Ed25519-Gegensignatur eines hybriden Zeugen zählt nie;
   - Zeugenmenge: Form des Pins für jeden Zeugen, kein geteilter Teil, Quorum je Teil;
   - Grenzen `MaxHeadNote` 16 KiB und `MaxHeadNoteHybrid` 96 KiB; die Grenze folgt überall aus der vorher bekannten Form (Pin, eigener Schlüssel des Zeugen, `loghttp` `Config.Hybrid`, `cfg.Pin` im Client);
   - größter gültiger hybrider Kopf 77.918 Byte, Schranke im Entwurf 77.928 (Restpunkt P8/Doku);
   - Zeugenschlüsselzeilen (öffentlich 2.015 Byte, privat 95 Byte, kanonisches Base64, Hash);
   - Sperren bis P7/P7b: `client.checkReader` (`errHybridPin`), `ceremony.OpenLog`/`Publish`; welche Wege P7b laut Entwurf, Vorgabe 4, freigibt;
   - Tabelle mit Tests je Eigenschaft wie im Abschnitt zu P3b.

   Quellen: Code, `scratchpad/impl62/notes.md`, `scratchpad/rev62-1/notes.md`, `scratchpad/rev62-2/notes.md`.
2. **66 in AUDIT und HANDOFF:** `identityKey` meldet Logfehler als solche, nicht als `adminCertInvalid`. Quellen: `docs/tasks/66-*.md`, `scratchpad/impl66/notes.md`, `scratchpad/rev66-1/notes.md`.
3. **Restpunkte „Doku“ in `docs/tasks/50-restpunkte.md`:**
   - Setze die Zeile mit der Quelle Rev-65-1 um (Quelle: `scratchpad/rev65-1/notes.md`).
   - Prüfe für die Zeilen mit den Quellen Rev-61-1 und Rev-64, ob 65 sie schon erledigt hat. Halte das je Zeile mit Beleg (Datei:Zeile) in den Notizen fest. Was noch fehlt, trägst du nach.
4. **Hinweis überall:** Im Betrieb wird bis P8 nichts hybrid erzeugt.

## Grenzen

- Nur `docs/*.md` außer den oben ausgenommenen Dateien; kein Code.
- Keine neue Festlegung. Was du nicht aus Code oder Notizen belegen kannst, kommt nicht hinein.
- Kein Modellname. Stil wie die bestehenden Dokumente.

## Ablauf

- Worktree `scratchpad/wt67`, Zweig `work67`, Basis ist der aktuelle Kopf.
- Ein Commit mit `Task: docs/tasks/67-doku-nachzug-3.md`, ohne Co-Authored-By und Claude-Session.
- Patch nach `scratchpad/patches/67-<hash>.patch`. Notizen nach `scratchpad/impl67/notes.md`, je Punkt mit Quelle und Stelle.

## Prüfung

Ein Prüfer (Doku). Er prüft jede Aussage gegen Code und Notizen.
