# Nacharbeit 50c: PQ-Entwurf Fassung 3 (gezielt)

Ausgangspunkt: `docs/PQ-ENTWURF.md` aus b2d5242 (Patch `docs/tasks/patches/50b-b2d5242.patch`). Prüfungen der Fassung 2: `scratchpad/rev50b-1/notes.md` (Kryptografie/Protokoll: nicht abnahmefähig, M1, M2 mittel; N1–N3; H1–H5; „nach gezielter Nacharbeit an M1, M2, N1 abnahmefähig“) und `scratchpad/rev50b-2/notes.md` (Spezifikation/Code: abnahmefähig, M1, M2 mittel; L1–L6; H1–H9; fehlende Haltepunkte). Entscheidungen des Auftraggebers: ORCHESTRATION Abschnitt 18 (E9 bis E11 entschieden nach ee146bb, also nach dem Commit der Fassung 2).

Es gelten die festen Vorgaben aus `docs/tasks/00-vorgaben.md` wörtlich; Ergebnis ist nur `docs/PQ-ENTWURF.md`. Keine Vollüberarbeitung: nur die unten genannten Stellen und was daraus folgt.

- **Basis:** b2d5242 (Worktree `wt50`, Zweig `work50`), neuer Commit darauf mit `Task: docs/tasks/50c-pq-entwurf-fassung3.md`, ohne Co-Authored-By und Claude-Session. Patch nach `scratchpad/patches/50c-<hash>.patch`; Notizen `scratchpad/impl50c/notes.md` (je Fund: wie umgesetzt oder warum nicht).

## Entscheidungen des Orchestrators (im Entwurf als solche kennzeichnen, zur Prüfung durch den Auftraggeber)

1. **E9 ist (D)** („keine neuen Epochen der Suite 1“), durchgesetzt über die Plattform, nicht über einen Stichtag (Rev-1 M1, Rev-2 M1): Ein Log mit hybridem Pin nimmt nur hybride Benutzer (`admitUser`) und nur Epochen der Suite 2 (`admitEpoch`) an. Auf einer Plattform mit nicht hybridem Pin bleibt alles wie bisher (nur Suite 1). Damit ist die Ausnahme (C) leer, N2 entfällt, für den Ingest-Schlüssel braucht es keine neue SMTP-Antwort, und Regel 6 wird prüfbar neu gefasst („eine Epoche, die einen hybriden Benutzer nennt, hat Suite 2“ zusätzlich zu den Regeln am Pin). 2.5, 2.7, 2.8, 2.11, 2.16, P4, P8, E9–E13, Abschnitt 6 (2.2, 3.5, 8, 10.1) und HP9/16/20 entsprechend nachziehen. Ob Feld 3 (X25519) bei hybriden Generationen Pflicht bleibt: mit Begründung festlegen.
2. **Schnitt (Rev-1 M2, Rev-2 M2):** Ein Paket direkt nach P3 (Name frei, z. B. P3b „gemeinsamer Log-Zustand“) übernimmt `translog/state.go` (`userState` mit ML-DSA-Schlüsseln und Kennzeichen „hybrid“; Regeln 5–8 in `admitEpoch`, `admitCert`, `admitSucc`, `admitAddress`, `admitUser`; `anchorHash` mit den ML-DSA-Schlüsseln unter eigenem Trenner, Rev-1 N1), die Pin-Typen und `translog.Identity`/`IdentityKey`, sowie die Log-Seite von `cmd/gomail-server/main.go` (Signatur der Köpfe). P4, P5 und der Rest von P6 hängen davon ab. 2.13 berichtigen. Für alle Pakete festlegen: die Form der Signatur folgt aus dem schon geprüften Schlüssel, nie aus ihrer Länge (bei `epoch.rec` aus Feld 5 zusammen mit Regel 6, Rev-1 H2).
3. **Jeder Schritt lässt das Modul grün:** gekoppelte Konstanten und Pflichtfelder in dasselbe Paket legen (Rev-2 L2: `MaxFileSize`/`store.MaxMailFile`/`fs29a_test.go`, `store.MaxPinFile` = `translog.MaxPinFile`; Rev-1 N3: `recovery-pub` Feld 4 wird im selben Paket Pflicht, in dem `RecoveryKeygen` es schreibt). A2/2.16 zum `recovery-pub` ohne Feld 4 mit A3 begründen.

## Außerdem einarbeiten

- Rev-2 L1 (ein Schema mit `MaxLen` und Längenprüfung je Suite nach dem Dekodieren, `TestAllSchemasListed`), L3 und Rev-1 H5 (Pin immer mit 640 KiB lesen, S1-Grenze nach dem Dekodieren), L4 (Format und Grenze der Zeugenschlüsselzeile, `--witness`/`--log-key`, `maxVerifierKey`; als Haltepunkt), L5 (a)–(d), L6 als Prüfliste in P5/P8.
- Rev-1 H1 (Feld 5 ausdrücklich in die Bindung nach S16), H3 (Determinismus ist Pflicht beim Signieren, keine Prüfregel), H4 (`NewPrivateKey` kopiert den Seed).
- Rev-2 H1–H9.
- Haltepunkte: fehlende ergänzen (Format der Zeugenschlüsselzeile, PQ-Q22, die Regeln am hybriden Pin aus Punkt 1); Stand von HP9, HP16, HP20 nach den Entscheidungen E9–E11 setzen.
- Abschnitt 5: E9–E11 als entschieden (08.12.) eintragen, E12/E13 und die Punkte 1–3 oben als Entscheidungen des Orchestrators.
