# Auftrag 56 (PQ-Paket P0): Spezifikation Version 1.5

Grundlage: `docs/PQ-ENTWURF.md` (Fassung 5, zusammengeführt), vor allem Abschnitt 6 (Vorschlag für den Spezifikationstext 1.5), 2.1–2.17, 4 (Paket P0 und „Vorgaben für alle Pakete“), 5 und 8; `docs/tasks/50-restpunkte.md` (Zeilen P0). Entscheidungen: ORCHESTRATION Abschnitt 18 (Auftraggeber E1–E11 am 08.12.; Orchestrator O1–O13, E12, E13). Es gelten die festen Vorgaben aus `docs/tasks/00-vorgaben.md` wörtlich.

**Freigabe:** Der Auftraggeber hat am 08.12. die Umstellung auf Post-Quanten-Kryptografie verlangt und die additive Erweiterung der Formate freigegeben („Ja, additiv“). Die Punkte aus Entwurf 5.3 sind zur Bestätigung durch den Auftraggeber offen; P0 schreibt jeweils den Vorschlag des Entwurfs in die Spezifikation und markiert ihn im Bericht (nicht im Spezifikationstext) als „bestätigungsbedürftig“. Weicht der Auftraggeber später ab, wird P0 nachgezogen.

## Umfang

1. `docs/PLAN.md` auf Version 1.5: den Text aus Entwurf Abschnitt 6 einarbeiten, an den Stellen, die Abschnitt 6 nennt, im Stil und in der Gliederung von PLAN.md. Suite-1-Regeln, Grenzen und Vektoren bleiben unverändert; Suite 2 kommt hinzu. Festzulegen sind dabei (alles aus dem Entwurf übernehmen, nicht neu erfinden): Labels und Ableitungen (2.2), Konstruktion, Präfix, Kontext und Kodierung der hybriden Signatur, deterministisch als Pflicht beim Signieren (2.4), Regeln 1 bis 9 (2.5, 2.8), Felder der Datensätze (2.7), Grenzen je Suite mit Werten (2.14), Algorithmusbyte der Note (0xff mit fester Kennung `gomail/v1/note/ed25519-mldsa65`) und Format der Zeugenschlüsselzeile (2.10), `anchorHash` mit ML-DSA-Schlüsseln, Plattformdateien `.pub`, Suite 1 lesbar und API additiv (2.15), Einführung ohne Bestand (2.16), Restrisiken (2.17). Die P0-Zeilen aus `50-restpunkte.md` einarbeiten.
2. Jede Änderung an PLAN.md ist mit einem Verweis auf den Abschnitt des Entwurfs in den Notizen belegt (Tabelle: PLAN-Stelle → Entwurf-Stelle → Entscheidung A/O/V).
3. Vorschläge für `docs/DECISIONS.md` (D04-Nachtrag, neue Einträge nach Entwurf 5.4) und `docs/SPEC-ISSUES.md` (Nachtrag S12) als fertiger Text in den Notizen; der Orchestrator trägt sie ein. `docs/PQ-ENTWURF.md` bleibt unverändert.
4. Prüfen, dass PLAN.md in sich stimmig bleibt (Querverweise, Nummern, Tabellen, Versionsangabe am Anfang); keine Änderung an Code, Tests oder anderen Dokumenten.

- **Basis:** aktueller Kopf des Arbeitszweigs, eigener Worktree, ein Commit mit `Task: docs/tasks/56-p0-spezifikation-15.md`, ohne Co-Authored-By und Claude-Session. Patch `scratchpad/patches/56-<hash>.patch`, Notizen `scratchpad/impl56/notes.md` (Tabelle aus Punkt 2, Vorschläge aus Punkt 3, Liste der bestätigungsbedürftigen Festlegungen, offene Fragen).
- Prüfung: zwei Prüfer (Kryptografie/Protokoll; Spezifikation/Konsistenz).
