# Auftrag 61: Doku-Nachzug (Hinweise 48g–58, P1/P2 in AUDIT und HANDOFF)

Anlass: Seit dem letzten Doku-Nachzug haben Prüfungen niedrige Funde und Hinweise zur Dokumentation hinterlassen. P1 (`keys` hybrid) und P2 (`envelope` Suite 2) sind auf dem Zweig, AUDIT und HANDOFF kennen sie noch nicht.

Dieser Auftrag ändert nur Dokumentation, keinen Code und keine Tests. Ausgenommen sind `docs/ORCHESTRATION.md`, `docs/tasks/**` und `docs/PQ-ENTWURF.md`; die pflegt der Orchestrator.

## Umfang

Je Punkt zuerst die Quelle lesen, dann in der genannten Datei nachtragen. Was nicht mehr zutrifft oder schon erledigt ist, nennst du mit Beleg in den Notizen.

1. **D95 und HANDOFF, Unicode 17 (Prüfung 53b, N1 niedrig; `scratchpad/rev53b/notes.md`):** Die Folgen sind zu eng beschrieben. Auch neue Kombinationszeichen mit ccc ≠ 0 wechseln (z. B. U+0897, U+1ACF–1AEB; 2.431 von 20.281 geprüften Folgen wechseln von NFC zu nicht NFC). Ergänze einen Halbsatz mit diesen Zahlen. Richtung und Entscheidung bleiben.
2. **AUDIT R19 (Prüfung 54-2, Hinweise; `scratchpad/rev54-2/notes.md`)** und weitere AUDIT-Zeilen, die nach 52/52b/54/55/55b nicht mehr stimmen, z. B. „SMTP-Grenzen“ oder die Zeile zu R38. Die Notizen der Prüfungen nennen die Zeilen: `scratchpad/rev52-*/notes.md`, `rev52b-*/notes.md`, `rev54-*/notes.md`, `rev55-*/notes.md`, `rev55b/notes.md`.
3. **HANDOFF, `JSONError` (55-2 H5):** Ergänze die Regel „`store.JSONError` erwartet den Fehler von `json.Unmarshal` uneingepackt; Aufrufer reichen ihn direkt weiter“. Übernimm die Doku-Vorschläge aus `scratchpad/impl55/notes.md` und `scratchpad/impl55b/notes.md` (AUDIT, HANDOFF), soweit sie stimmen, darunter die beiden Testhaken `serveHook` und `logListenHook` (nil in Produktion) und den Bau der Tests unter `GOEXPERIMENT=nojsonv2`.
4. **Hinweise H1 und H2 der Prüfungen 48g und 49g** (`docs/tasks/20-notes.md`, Abschnitte „Auftrag 48g“ und „Auftrag 49g“).
5. **Backlog:** Die Einträge in `docs/tasks/backlog-nach-m1.md`, die 52–55b erledigt haben, nennst du nur in den Notizen mit Beleg. Die Datei selbst ändert der Orchestrator.
6. **Versionsangaben:** Wo HANDOFF, AUDIT, RUNBOOK oder README den aktuellen Stand der Spezifikation als 1.4 nennen, verweist du auf 1.5 und `docs/PLAN.md` Abschnitt 17. Historische Angaben, etwa „M1 arbeitet gegen 1.4“, bleiben.
7. **P1/P2 in AUDIT und HANDOFF**, nur sachlich, mit Belegen aus dem Code und aus `scratchpad/impl57/notes.md`, `impl57b/notes.md`, `impl58/notes.md` und den Prüfnotizen `rev57-*`, `rev58-*`:
   - neue API (`keys`: hybride Ableitungen, `SignHybrid`/`VerifyHybrid`, `SignerKey`/`VerifyAs`, `VerifyBy`, Schlüsselspeicher v2; `envelope`: `Suite2`, `SealOptions.Suite`, `ResolveHybridSigner`, `VerifyHybridSignature`);
   - neue Vektordateien und ihre Erzeugung über die Generatoren;
   - die Regel „Form aus dem geprüften Schlüssel, nie aus der Länge“;
   - die Sperre der alten Funktionen (`ErrForm`, `ErrSuite`);
   - der Hinweis, dass im Betrieb noch nichts hybrid erzeugt wird (Aktivierung erst P8).

   In AUDIT kommt eine Tabelle „Post-Quanten (Stand P2)“ mit Tests je Eigenschaft, im Stil der bestehenden Tabellen.
8. **SPEC-ISSUES und DECISIONS:** Nur falls ein Punkt oben eine Entscheidung braucht. Dann schreibst du einen Vorschlag in die Notizen und änderst nichts selbst.

## Grenzen

- Nur `docs/*.md` außer den oben ausgenommenen Dateien; kein Code.
- Keine neue Festlegung. Was du nicht aus Code oder Notizen belegen kannst, kommt nicht hinein.
- Kein Modellname. Stil wie die bestehenden Dokumente: deutsch, sachlich, kurze Sätze.

## Ablauf

- Worktree `scratchpad/wt61`, Zweig `work61`, Basis aktueller Kopf.
- Ein Commit mit `Task: docs/tasks/61-doku-nachzug.md`, ohne Co-Authored-By und Claude-Session.
- Patch nach `scratchpad/patches/61-<hash>.patch`, Notizen nach `scratchpad/impl61/notes.md`, je Punkt mit Quelle und Stelle.

## Prüfung

Ein Prüfer (Doku): Jede Aussage wird gegen Code und Notizen geprüft.
