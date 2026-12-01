# Auftrag 42g: Doku-Nachzug zu Auftrag 42 und Paket 43C, Funde der Prüfung von 41g

Es gelten die festen Vorgaben aus `docs/tasks/00-vorgaben.md` wörtlich. Ausnahme wie bei 36g bis 41g: Nachträge an bestehende D-Einträge und in HANDOFF sind erlaubt.

- **Basis:** aktueller Arbeitsbranch, eigener Worktree, nur Dokumentation, keine `go`-Befehle. Ein Commit mit `Task: docs/tasks/42g-docs.md`, ohne Co-Authored-By und Claude-Session. Notizen `scratchpad/impl42g/notes.md`; Patch nach `scratchpad/patches/42g-<hash>.patch`.
- **Code (zusammengeführt):** 42A c4d6cf7 (teilweise), 42B ed2000e (mit 42B2), 43C a2baa19; Patches unter `docs/tasks/patches/` (42a-2102b6a, 42b-1247159, 42b2-309fb0b, 43c-fc37244). Code mit `git show <commit>:<pfad>` lesen.
- **Quellen:** `docs/tasks/42-nach-m1-nacht5d.md`, `43-nach-m1-nacht5e.md` (Paket 43C); 20-notes „41g“, „Auftrag 42, Paket 42A“, „Auftrag 42, Paket 42B“, „42B2“, „Auftrag 43, Paket 43C“; ORCHESTRATION Abschnitt 16; Prüfnotizen `scratchpad/rev42a-1|2/`, `rev42b-1|2/`, `rev42b2/`, `rev43c-1|2/`, `rev41g/`.
- **Nicht dazu:** 43A und 43B (noch in Prüfung bzw. Nacharbeit); in Nr. 121 und 129 als „in Auftrag 43“ vermerken.

## Umfang

1. **Funde der Prüfung von 41g** (L1–L3 und Hinweise, 20-notes „41g“).
2. **Nr. 121:** 42A: `TestShareFromWordsFixed` (feste Teilung, genau `ErrChecksum`, Nullbits von Wort 30), `TestSwapWords` für alle i < j (unter race verkleinert; im Volllauf prüft nur der Schritt 386 die volle Matrix), mit 43C `TestRaceEnabled` und Kommentare; offen bzw. „in Auftrag 43“: Kommentar 262 Seeds, Abstände, Laufzeit `TestSeedTypo` (43A), Hinweise 30B (2)–(4) und 32A (43B); niedrige Reste der Prüfungen.
3. **Nr. 125:** mit 42B erledigt (Text mit beiden Tags, `.git/…/x.go` als Parse-Problem, `vendor` als Test festgehalten).
4. **Nr. 129:** Reste aus 40B mit 42B/42B2 erledigt (`asUser` scheitert bei verweilendem Thread, Fristen, Thread-Scan über `/proc`, `releaseStatErr`, Dumpable vor `asUser` muss 1 sein); offen: der niedrige Rest aus 42B2 (in Auftrag 43, Paket 43B).
5. **Nr. 116 und 130:** mit 43C: Startprüfung im `init()` nur mit dem Flag in `os.Args` (41B2 N1 erledigt); Nr. 127: erste Skip-Meldung von `fillExt4` nennt die wahre Ursache, `TestFillExt4BlockFreed` (40A Prüfer 2 erledigt). Niedrige Reste aus 43C (zwei Kommentare).
6. **AUDIT 6.2**, R35 und die betroffenen Abschnitte; **RUNBOOK** nur wo Tests beschrieben sind.
7. **Köpfe:** Nachtrag 42g in HANDOFF, AUDIT, Liste (41g zusammengeführt als af80eaa, ein Prüfer; Auftrag 42 und Paket 43C nur Tests; Volllauf `fr-n42` läuft). Zählzeile fortschreiben.
