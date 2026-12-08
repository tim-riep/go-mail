# Auftrag 50: Post-Quanten-Umstellung, Bestandsaufnahme und Entwurf

Anweisung des Auftraggebers (08.12.2026): „unbedingt auch auf quanten secure crypto umstellen“. Dieser Auftrag ändert keinen Code. Er liefert die Grundlage, auf der die Umsetzung in Pakete geschnitten wird.

Es gelten die festen Vorgaben aus `docs/tasks/00-vorgaben.md` wörtlich, mit dieser Ausnahme: Ergebnis ist ein neues Dokument `docs/PQ-ENTWURF.md` (Deutsch), sonst nichts.

- **Basis:** der Commit, der diese Datei anlegt, eigener Worktree, keine Änderung an Code oder Testdaten. `go`-Befehle nur lesend (`go doc`, `go list`) mit `GOTOOLCHAIN=go1.26.10`, `GOCACHE` und `TMPDIR` im eigenen Scratchpad-Ordner, `GOFLAGS=` leer, `nice -n 19`. Ein Commit mit `Task: docs/tasks/50-pq-analyse.md`, ohne Co-Authored-By und Claude-Session. Patch nach `scratchpad/patches/50-<hash>.patch`; Notizen `scratchpad/impl50/notes.md`.
- **Quellen:** Spezifikation `docs/PLAN.md` (v. a. 2.x Schlüsselhierarchie, 3.1–3.6, 3.5 Suite-Tabelle mit „Suite 2 (später)“, Abschnitt 7 Signaturdomänen), `docs/SPEC-ISSUES.md` (S12 und alles zu Suite 2), `docs/DECISIONS.md`, `docs/AUDIT.md`, `docs/tasks/backlog-nach-m1.md` (Nr. 51 „Suite 2“); Code `internal/keys`, `internal/envelope`, `internal/rec`, `internal/shamir`, `internal/store`, `internal/translog`, `internal/client`, `internal/ceremony`, `cmd/`. Standardbibliothek von Go 1.26.10 (`$(GOTOOLCHAIN=go1.26.10 go env GOROOT)/src/crypto/hpke`, `crypto/mlkem`).
- **Bekannte Fakten (prüfen, nicht blind übernehmen):** Go 1.26.10 hat `crypto/hpke` mit `MLKEM768X25519()` (KEM-ID 0x647a) und `crypto/mlkem`; ML-DSA gibt es öffentlich erst ab Go 1.27 als `crypto/mldsa` (in 1.26 nur intern unter `crypto/internal/fips140/mldsa`); `golang.org/x/crypto` v0.60.0 hat kein eigenes ML-DSA-Paket.

## Umfang des Entwurfs

1. **Bestand:** jede Stelle, an der X25519/DHKEM, Ed25519, HKDF-Kontexte oder feste Schlüssel-/Kapsel-/Signaturlängen vorkommen: Paket, Datei, Funktion, Datensatz/Dateiformat, Signaturdomäne, Testvektor. Welche davon sind „harvest now, decrypt later“ ausgesetzt (Vertraulichkeit), welche nur Fälschung zur Zeit des Angriffs (Signaturen)?
2. **Stufe 1, Suite 2 nach 3.5:** HPKE mit `MLKEM768X25519`, sonst wie Suite 1. Was ändert sich in Formaten (Empfängerteil, Größen, S12), Schlüsselableitung aus dem Seed (deterministisch, `DeriveKeyPair`), Datensätzen mit öffentlichen Schlüsseln, Schlüsselspeicher, Wiederherstellung, Zeremonie, Server (Ingest verschlüsselt an Postfächer), Suche/Index, Log. Regeln 1–4 aus 3.5 (Herabstufung): was ändert sich, was bleibt. Wie Suite 1 lesbar bleibt (Phase-0-Vektoren byte-gleich). Wie neue Epochen auf Suite 2 wechseln; was mit bestehenden Schlüsseln (Generationen) geschieht.
3. **Stufe 2, Signaturen:** Wege mit Bewertung: (a) hybrid Ed25519 + ML-DSA-65 mit `crypto/mldsa` (verlangt Go 1.27); (b) dasselbe mit einer Fremdbibliothek unter Go 1.26 (z. B. `github.com/cloudflare/circl`); (c) vorerst nur Stufe 1. Größen (Signatur 3309 Byte, öffentlicher Schlüssel 1952 Byte für ML-DSA-65), Folgen für Log, Zeugen, Zertifikate, Pins, Datensatzgrenzen.
4. **Schnitt in Pakete** für Stufe 1 (je Paket: Inhalt, betroffene Dateien, Testvektoren neu, Prüferzahl nach ORCHESTRATION Abschnitt 2), Reihenfolge, Abhängigkeiten.
5. **Entscheidungen für den Auftraggeber**, je mit Wegen und Empfehlung: Toolchain, hybrid oder rein, Parametersätze, Zeitpunkt des Wechsels bestehender Postfächer, neue Grenzen in 3.1.
6. **Spezifikationstext:** Vorschlag für die Änderungen an `docs/PLAN.md` (3.5 und betroffene Abschnitte) als Zitat im Entwurf; `PLAN.md` selbst nicht ändern.

Keine Anforderungen erfinden; Unklares als offene Frage im Entwurf.
