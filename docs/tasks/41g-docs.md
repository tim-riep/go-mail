# Auftrag 41g: Doku-Nachzug zu den Aufträgen 40 und 41 und Funde der Prüfung von 39g

Es gelten die festen Vorgaben aus `docs/tasks/00-vorgaben.md` wörtlich. Ausnahme wie bei 36g bis 39g: Nachträge an bestehende D-Einträge (D48, D93) und in HANDOFF sind erlaubt.

- **Basis:** aktueller Arbeitsbranch, eigener Worktree, nur Dokumentation, keine `go`-Befehle. Ein Commit mit `Task: docs/tasks/41g-docs.md`, ohne Co-Authored-By und Claude-Session. Notizen `scratchpad/impl41g/notes.md`; Patch nach `scratchpad/patches/41g-<hash>.patch`.
- **Code (zusammengeführt):** 40A 8d3446f, 40B 2b674a6, 41A eedccc7, 41B db1bc82 (mit 41B2), 41C 7dcd941; Endstände und Patches unter `docs/tasks/patches/` (40a-9208729, 40b-48c3a03, 41a-746f742, 41b-5a2b864, 41b2-963d9b6, 41c-e17957e). Code mit `git show <commit>:<pfad>` lesen.
- **Quellen:** `docs/tasks/40-nach-m1-nacht5b.md`, `41-nach-m1-nacht5c.md`; 20-notes ab „Auftrag 40, Paket 40A“ bis „41B2“ und „Auftrag 41, Paket 41C“, dazu „39g“; ORCHESTRATION Abschnitt 16; Prüfnotizen `scratchpad/rev40a-1|2/`, `rev40b-1|2/`, `rev41a-1|2/`, `rev41b-1|2/`, `rev41b2-1|2/`, `rev41c-1|2/`, `rev39g/`.

## Umfang

1. **Funde der Prüfung von 39g** (20-notes „39g“): N1 (Nr. 127 `bigalloc` „zwei bis vier, je nach Clustergröße“), N2 (welche Hinweise 40A wirklich angeht), N3 (Satz in Nr. 129), N4 (HANDOFF „auch beim Start der Fortsetzung“), dazu die Hinweise der Prüfung.
2. **Nr. 130:** 40A (L1 `deviceSkips`, L2 ^V, Meldung mit Wartezeit, `atexit_sleep_ms`-Satz) erledigt; Reste aus den Prüfungen von 40A.
3. **Nr. 127:** N1 aus 39C mit 40A erledigt (zweite Größenprüfung); neuer niedriger Rest aus 40A Prüfer 2 (erste Skip-Meldung nennt bei Freiwerden während des Füllens die falsche Ursache).
4. **Nr. 129:** `EACCES` als Nicht-root erledigt mit 40B (`asUser`, `TestReleaseSwitchesLinkStatEACCES`); Sicherheitsbegründung kurz (gesperrter Thread, roher setresuid nur für diesen Thread, Dumpable-Flag, zwei Prüfer); Reste aus 40B (gehen in 42B; Status „in Auftrag 42“).
5. **Nr. 123:** mit 41A erledigt (A3, `keepNofile`, gehärtete statische Prüfung, Kommentare `chattr +a` und Plan 9); offen H3 (Verhalten) und die Hinweise der Prüfungen von 41A.
6. **Nr. 116:** mit 41B/41B2 erledigt bis auf die Meldung ohne Pfad; neue Zahlen (bis etwa 3,7 × bei Grenzen knapp über 32 KiB, für die Aufrufer höchstens etwa 3,4 ×; Überschuss über 2 × Grenze wächst über 32 KiB um bis zu eine Seite je Puffer: 33,8 KiB bei `MaxJournalFile`, 63,9 KiB bei 4 MiB); Prüfung auf leeres Lesen im `init()` mit eigener Frist; Pin von `math.MaxInt`. Reste: N1 von 41B2 Prüfer 2 (Variable von außen), `//go:linkname`-Umweg.
7. **D48 Nachtrag 29 A:** die Zahl 16,6 KiB als Höchstwert berichtigen (Nachtrag 41 B), „nicht mit `-shuffle`“ ist mit 41B behoben.
8. **Nr. 114:** mit 41C erledigt (Wächter, `t.Cleanup`, SKIP nur bei EPERM/EINVAL/ENOSYS, pid, Test gegen P8); offen: ohne `CAP_SYS_ADMIN` immer übersprungen, im Lauf ohne `-v` unsichtbar; Hinweise der Prüfungen.
9. **AUDIT 6.2** und betroffene R-Abschnitte (R17 (b), R27 (b), R35), **RUNBOOK** nur wo Tests beschrieben sind.
10. **Köpfe:** Nachtrag 41g in HANDOFF, AUDIT, Liste (39g zusammengeführt als a7b432f, ein Prüfer; Aufträge 40 und 41 nur Tests und Kommentare; Volllauf `fr-n38` 67/67 auf dem Stand vor Auftrag 39). Zählzeile fortschreiben.
