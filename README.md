# 🔐 Passwortgenerator

Ein rein clientseitiger Passwortgenerator als statische Webseite. Läuft komplett im Browser, es werden keine Daten an einen Server gesendet oder gespeichert.

**Live-Version:** https://timoexe.github.io/passwortgenerator/

## Funktionen

- Frei wählbare Länge und Anzahl der generierten Passwörter
- Zeichenpools einzeln aktivierbar: Klein-/Großbuchstaben, Zahlen, normale und andere Sonderzeichen
- "Abschreibsicher"-Modus (entfernt leicht verwechselbare Zeichen wie `l`, `I`, `0`, `O`)
- Regeln erzwingbar: mind. 1 Klein-/Großbuchstabe, 1 Zahl, 1 Sonderzeichen, Start/Ende mit Buchstabe
- Blacklist für verbotene Zeichen (z. B. Anführungszeichen, Backslash)
- Anzeige von Entropie (in Bit) und einer groben Stärkebewertung pro Passwort
- Warnung bei bekannten Schwachpasswörtern oder auffälligen Zeichenwiederholungen
- Ein-Klick-Kopieren pro generiertem Passwort

## Aufbau

| Datei | Zweck |
|---|---|
| `index.html` | Struktur/Markup |
| `style.css` | Styling |
| `script.js` | Logik der Passwortgenerierung |

## Sicherheit

Alle Zeichen werden mit `crypto.getRandomValues()` gezogen (kryptographisch sicherer Zufallsgenerator des Browsers), nicht mit `Math.random()`. Die Zeichenauswahl ist zusätzlich frei von Modulo-Bias (Rejection Sampling), und das finale Mischen der Zeichen läuft über ein Fisher-Yates-Shuffle mit demselben CSPRNG statt über eine unsichere Sortierfunktion.

Da die Seite rein clientseitig läuft und öffentlich über GitHub Pages gehostet wird: Der Quellcode ist für jeden einsehbar. Das ist unproblematisch, da der Generator keine Geheimnisse, Zugangsdaten oder generierte Passwörter irgendwo speichert oder überträgt.

## Nutzung

Einfach `index.html` im Browser öffnen, oder die gehostete Version über GitHub Pages verwenden.
