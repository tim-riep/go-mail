# Auftrag 38g: Doku-Nachzug zu Auftrag 38 (Paket 38A mit 38A2) und Hinweise aus 37g2

Es gelten die festen Vorgaben aus `docs/tasks/00-vorgaben.md` wörtlich. Ausnahme wie bei 36g/37g: Nachträge an bestehende D-Einträge und in HANDOFF sind erlaubt.

- **Basis:** aktueller Arbeitsbranch, eigener Worktree, nur Dokumentation, keine `go`-Befehle. Ein Commit mit `Task: docs/tasks/38g-docs.md`, ohne Co-Authored-By und Claude-Session. Notizen `scratchpad/impl38g/notes.md`; Patch mit `git format-patch -1` nach `scratchpad/patches/38g-<hash>.patch`.
- **Code:** 38A mit 38A2 zusammengeführt als 2671814 (Endstand 11de09a auf df4bd58, Patches `docs/tasks/patches/38a-4dbb3a4.patch` und `38a2-11de09a.patch`); lies ihn mit `git show 2671814:internal/e2e/release28b_test.go`.
- **Quellen:** `docs/tasks/38-nach-m1-nacht4d.md`; 20-notes „Auftrag 38, Paket 38A“, „38A2“, „37g2“; ORCHESTRATION Abschnitt 14 (04:38 bis 04:48 UTC) und 15; Notizen `scratchpad/impl38a/`, `impl38a2/`, `rev38a/`, `rev38a2/`.

## Umfang

1. **Nr. 129:** H1 erledigt mit Auftrag 38 (38A, 38A2): Fehler von `os.Stat` außer `fs.ErrNotExist` (`ELOOP`, `EACCES`, `ENAMETOOLONG`, `ENOTDIR`) beim Folgen eines Links `_*`, `.*` oder `testdata` ist ein Fehler des Durchlaufs; Test `TestReleaseSwitchesLinkStat` (Ketten für alle drei Namensarten, hängender Link ohne Fehler, `EACCES` als root mit Grund übersprungen). Offen: `EACCES` nur als root gelaufen (nie wirklich geprüft), `ENAMETOOLONG` ohne eigenen Fall, H2 (deterministischer Test für FIXB). Der mittlere Fund der ersten Prüfung und seine Behebung in 38A2 kurz. „Bisher:“ wie üblich.
2. **AUDIT R35 und RUNBOOK 0.2** (wo `TestReleaseSwitches` beschrieben ist): der neue Fehlerfall wörtlich wie im Code.
3. **Hinweise aus 37g2** (20-notes „37g2“): die Köpfe nennen „am Zeilenanfang“ ohne „(nach dem Einzug)“; der schwere Satz „liefen auf derselben Quelle im Code neu und grün nur …“.
4. **Köpfe:** je ein Nachtrag 38g in HANDOFF, AUDIT und Liste (37g2 zusammengeführt als 3412723, ein Prüfer, nur Hinweise; Auftrag 38 nur Testcode). HANDOFF außerdem: Stand beim Anhalten 25.11. kurz (die offenen Entscheidungen Nr. 128, V2 aus 33D, 29B H1 und 27g bleiben).
