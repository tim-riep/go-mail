# Nacharbeit 50b: PQ-Entwurf nach den Prüfungen und den Entscheidungen vom 08.12.

Ausgangspunkt: `docs/PQ-ENTWURF.md` aus 4999fea (Patch `docs/tasks/patches/50-4999fea.patch`). Prüfungen: `scratchpad/rev50-1/notes.md` (Kryptografie/Protokoll: M1–M4, N1–N3, Hinweise; Urteil: nach Nacharbeit abnahmefähig) und `scratchpad/rev50-2/notes.md` (Spezifikation/Code: M1–M6, L1–L7, Hinweise, Liste der Haltepunkte). Entscheidungen des Auftraggebers: ORCHESTRATION Abschnitt 18.

Es gelten die festen Vorgaben aus `docs/tasks/00-vorgaben.md` wörtlich; Ergebnis ist nur `docs/PQ-ENTWURF.md`.

- **Basis:** 4999fea (Worktree `wt50`, Zweig `work50`), neuer Commit darauf mit `Task: docs/tasks/50b-pq-entwurf-nacharbeit.md`, ohne Co-Authored-By und Claude-Session. Patch nach `scratchpad/patches/50b-<hash>.patch`; Notizen `scratchpad/impl50b/notes.md` (je Fund: wie umgesetzt oder warum nicht).

## Vorgaben des Orchestrators für die Fassung 2 (aus den Entscheidungen abgeleitet; im Entwurf als „Entscheidung des Orchestrators, zur Prüfung durch den Auftraggeber“ kennzeichnen)

1. **Kein Bestand, keine Migration** („das alte System ist gar nicht produktiv“): kein Aufrüstbefehl, kein Weg über `device lost`, keine zwei Aufrüstungen. E5 entfällt; Einführungsreihenfolge (2.14) und Wechsel (2.13) entsprechend vereinfachen. Suite 1 bleibt lesbar (Freigabe „additiv“), wird aber für neue Daten nicht mehr erzeugt, sobald alle Empfänger hybride Schlüssel haben.
2. **Eine neue Suite für beides:** Suite 2 = HPKE `MLKEM768X25519`, HKDF-SHA256, AES-256-GCM und **hybride Signatur Ed25519 + ML-DSA-65** (`crypto/mldsa`, Go 1.27.5). Keine Suite 3. Die Spalte „Signatur“ in 3.5 ändert sich entsprechend. Die Umsetzung bleibt in Stufen (erst KEM, dann Signaturen), aber das Format der Suite 2 ist von Anfang an das vollständige.
3. **Eine Generation trägt beide hybriden Schlüssel** (KEM-Entpackschlüssel und ML-DSA-Signaturschlüssel), beide deterministisch aus dem Seed mit eigenen Labels; Labels und Ableitungen beider Stufen legt P0 fest. `NewPrivateKey` mit Seed (beide Prüfer einverstanden).
4. **Hybride Signatur:** eigenes Präfix (Vorschlag `gomail/v1/hsig/`) für die signierte Nachricht, beide Teile über dieselbe Nachricht, ML-DSA mit festem Kontext-String, Kodierung fest; nicht trennbar (der Ed25519-Teil darf nicht als alte Ed25519-Signatur gelten). Regel gegen Herabstufung: hat ein Unterzeichner einen hybriden Schlüssel, gilt von ihm nur eine hybride Signatur. Deterministisch oder randomisiert: mit Begründung empfehlen.
5. **Prüfbare Wahl der Suite (Rev-1 M2):** Regel 6 prüfbar machen (eine Epoche, deren genannte Generationen alle hybride Schlüssel haben, muss Suite 2 haben); Wiederherstellungsempfänger mit neuer Kennung bzw. Bindung so, dass andere Mitglieder Regel 5 prüfen können (Rev-1 M2, Rev-2 M3/M4). Ohne Bestand ist der einfachste prüfbare Weg zu wählen.
6. **Vertrauensanker:** hybrider Root bzw. hybride Plattformschlüssel aus der Zeremonie; Grenzen je Suite anheben (Entscheidung „je Suite anheben“) mit konkreten Werten (Trailer, Baumköpfe, Pins inkl. Widerrufsliste nach Rev-2 L7, Generationen in `user.rec`, `epoch.rec`).
7. **Werkzeugkette:** Go 1.27.5 (Auftrag 53 läuft); `x/crypto` bleibt v0.58.0. Rev-1 hat 0x647a unter 1.26.10 und 1.27.5 als gleich geprüft; fester S2-Vektor bleibt Pflicht.

## Außerdem einarbeiten

- Rev-1 M1 / Rev-2 M2: `hybridPrivateKey.Bytes()` gibt den internen Seed ohne Kopie zurück; 2.3 berichtigen, für alle Pakete `bytes.Clone` vor dem Überschreiben vorschreiben, Test mit zwei `Encode`.
- Rev-2 M1: API von `keys`/`envelope` additiv (neue Typen/Funktionen neben den bestehenden; `SealOptions.Suite` mit Voreinstellung, die Suite 1 unverändert lässt, oder neue Funktion).
- Rev-2 M5, M6 und L1–L7; Rev-1 N1–N3 und Hinweise, soweit nach den Vorgaben oben noch zutreffend.
- Abschnitt 4 (Paketschnitt) neu für beide Stufen; P0 mit zwei Prüfern; Werkzeugkette als erledigt durch Auftrag 53 voraussetzen.
- Abschnitt 5: Entscheidungen des Auftraggebers als getroffen eintragen (mit Datum), offene neu ordnen; Abschnitt 6 (Spezifikationstext 1.5) für die vollständige Suite 2; Abschnitt 7 offene Fragen aktualisieren.
- Liste der Haltepunkte von Rev-2 übernehmen und je Punkt sagen, ob er durch die Entscheidungen vom 08.12. gedeckt ist oder offen bleibt.
