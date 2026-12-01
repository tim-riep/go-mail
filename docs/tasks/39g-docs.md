# Auftrag 39g: Doku-Nachzug zu Auftrag 39 und Funde der Prüfung von 38g

Es gelten die festen Vorgaben aus `docs/tasks/00-vorgaben.md` wörtlich. Ausnahme wie bei 36g bis 38g: Nachträge an bestehende D-Einträge (D93 Nachtrag 36 A) und in HANDOFF sind erlaubt.

- **Basis:** aktueller Arbeitsbranch, eigener Worktree, nur Dokumentation, keine `go`-Befehle. Ein Commit mit `Task: docs/tasks/39g-docs.md`, ohne Co-Authored-By und Claude-Session. Notizen `scratchpad/impl39g/notes.md`; Patch nach `scratchpad/patches/39g-<hash>.patch`.
- **Code:** 39B als 09e282e, 39A als 28ff8c2, 39C als 0007f50 zusammengeführt (Endstände abcf5cf, 53a50f6, de66e58 auf 635ebf1; Patches unter `docs/tasks/patches/`).
- **Quellen:** `docs/tasks/39-nach-m1-nacht5.md`; 20-notes ab „Auftrag 39 und Doku (Nacht 01./02.12.): Prüfungen“ (38g, 39A, 39B, 39C); ORCHESTRATION Abschnitt 16; Notizen `scratchpad/impl39a|b|c/`, `rev39a-1|2/`, `rev39b/`, `rev39c-1|2/`, `rev38g/`.

## Umfang

1. **Funde der Prüfung von 38g:** L1 (`ENOTDIR` hatte keinen eigenen Fall; mit 39B jetzt erledigt, also in „Offen“ nicht mehr nennen, aber den Stand richtig), L2 („dort“ in den Köpfen), H1 (Name des Teillaufs `fr-n38a2`), H2 (die Regel gilt auf der Ebene des Moduldurchlaufs; unter übersprungenen Verzeichnissen entscheidet `skippedTagged` wie bisher; AUDIT R35 und RUNBOOK 0.2), H3 (Abhilfe bei `EACCES`), H6 (Zählzeile: Nr. 130 mit Auftrag 37 und 39 zum Teil erledigt).
2. **Nr. 130:** erledigt mit Auftrag 39, Paket 39A, bis auf die niedrigen Reste (Prüfer 1 L1/L2, Hinweise beider Prüfer), die Auftrag 40, Paket 40A angeht (Status „in Auftrag 40“). Zeitgewinn unter race nennen.
3. **Nr. 129:** H2 erledigt mit 39B (im Verhalten für R1; R3 als Regelprüfung über die Aufrufzahl, L1 der Prüfung); `ENAMETOOLONG` und `ENOTDIR` mit eigenem Fall; offen: `EACCES` als Nicht-root (in Auftrag 40, Paket 40B), H1 der Prüfung (Testkommentar).
4. **Nr. 127:** mit 39C erledigt: H1, H2, H4 der Spezifikationsprüfung von 36A2 und H1 der Robustheitsprüfung (`TestDropTempNoSpace`: `-O ^inline_data,^bigalloc` und Probe). Offen: N1 der Prüfung von 39C (in Auftrag 40, Paket 40A) und die übrigen offenen Punkte der Zeile.
5. **D93 Nachtrag 36 A:** die Klammerbemerkungen „aside never existed“ und „nennt davon nur chattr +a und das rmdir per Namen“ sind nach 39C überholt; als Nachtrag berichtigen.
6. **AUDIT 6.2** (Tests von 39A, 39B, 39C), **AUDIT R17 (b)/R35** soweit betroffen, **RUNBOOK 0.2**.
7. **Köpfe:** Nachtrag 39g in HANDOFF, AUDIT, Liste (38g zusammengeführt als 6126114, ein Prüfer; Auftrag 39 nur Testcode und Kommentare). Zählzeile fortschreiben.
