# AI-Schild

**Sprache / Language:** [🇳🇱 Nederlands](README.md) · [🇬🇧 English](README.en.md) · [🇪🇸 Español](README.es.md) · [🇩🇪 Deutsch](README.de.md)

![AI-Schild Hero Banner](docs/assets/ai-schild-banner.jpg)

Open-Source defensiver **KI-Firewall- & Täuschungs-Proxy (*Deception*)** zum Schutz von Unternehmen (KMU & Enterprise) sowie Privatpersonen (u. a. Krypto-/Bitcoin-Besitzer) vor autonomen KI-Angreifern, Datenlecks, *Push-Bombing*, Desktop-KI-Agenten und physischen Angriffen.

> **Ziel:** Angreifern und schädlichen KI-Modellen die Arbeit so schwer wie möglich machen — Gefährliches blockieren, autonome Scanner still in die Irre führen statt sie mit `403` zu warnen (*Chicane-Stil*), Tastatureingaben und Biometrie lokal beim Menschen schützen und interne KI-Agenten strikt kontrollieren.

---

## Trailer

![AI-Schild v1.0.0 Trailer (DE)](docs/assets/ai-schild-trailer-de.gif)

## Screenshots

| Live-Dashboard (Deutsch) | Computer-Use Agent Guard (Skydive / Freefall) | Mobile App (Privat / Krypto & Geschäftlich) |
| :---: | :---: | :---: |
| ![Dashboard DE](docs/assets/screenshot-dashboard-de.png) | ![Agent Guard](docs/assets/screenshot-agent-guard.png) | <img src="docs/assets/screenshot-mobile-de.png" width="220" alt="Mobile PWA DE" /> |

### Mehrsprachige Oberfläche (🇳🇱 NL · 🇬🇧 EN · 🇪🇸 ES · 🇩🇪 DE)

![AI-Schild mehrsprachige Oberfläche auf Niederländisch, Englisch, Spanisch und Deutsch](docs/assets/screenshot-multilingual.png)

---

## Hauptfunktionen

1. **Stille Täuschung & Fallen (Chicane-Stil):** Modi `observe` / `shadow` / `lock`, Köder-Endpunkte (`/.env`, `/.git/config`) mit **HMAC-gekennzeichneten Canary-Keys**, **Cross-Session-Replay-Erkennung**, **Shadow Writes (`201 Created`)**, **Tarpit (`/tarpit/...`)** und **Canary-Fallen (`/canary/...`)**.
2. **Anti-Push & sofortige Türsperre:** *Sliding-Window*-Erkennung, **Number Matching**, Brute-Force-Sperre und **`HTTP 403`** inkl. Cloud-Sitzungssperren.
3. **Mensch-Krypto & lokale Biometrie:** echte clientseitige **AES-256-GCM**-Verschlüsselung (Web Crypto API) und **Passkeys / WebAuthn** (`0 Bytes` Biometrie verlassen das Gerät).
4. **Internes KI-Gateway & Selbstlernen:** DLP-Maskierung (BSN, IBAN, API-Keys, E-Mail & **Bitcoin-Seed-Phrases**), Blockade von **Prompt-Injection**, **unsichtbarem Unicode**, **`netcat` (`nc`) / `/dev/tcp` Reverse Shells** und **Kill Switch**.
5. **Computer-Use Agent Guard (Skydive / Freefall):** verbirgt sensible Fenster (`1Password`, `Bitwarden`, `Ledger`, `MetaMask`, Banking, `SSH`/`Terminal`), erzwingt menschliche Freigaben und stoppt Endlosschleifen.
6. **IIS / .NET-Framework Dezember-2026 virtueller Patch:** Regeln für **`iis2bleed` (`CVE-2026-145705`)**, **`CVE-2026-105519`** und **`NemesIIS` (`CVE-2026-142748`)**. *Offizielle Windows/.NET-Updates bleiben weiterhin Pflicht!*
7. **Zero-Trust-USB, physische Türen & Hybrid-Cloud:** laufende Verkehrsprüfung auch bei freigegebenen USB-Sticks, BadUSB-Erkennung, geklonte Ausweise (*Impossible Travel*) sowie Connectoren für **Microsoft 365, Google Workspace, AWS, Nextcloud** (überwacht, *nie* blockiert) und **On-Premises**.
8. **Mehrsprachige Oberfläche (`NL` / `EN` / `ES` / `DE`) & Mobile App:** integrierter Sprachumschalter ohne externe Abhängigkeiten, **PWA** unter `/mobile` sowie native **Android (Kotlin)**- und **iOS (Swift)**-Basis.

---

## Version 1.0.0 — Mac, Windows, Linux & Web

| Plattform | Download in GitHub Releases | Schnellstart-Skript |
| :--- | :--- | :--- |
| **macOS** | `AI-Schild-macOS.dmg` / `AI-Schild-macOS.zip` | `scripts/start_mac.command` |
| **Windows (x64)** | `AI-Schild-Windows-x64.zip` | `scripts/start_windows.bat` |
| **Linux (x86_64)** | `AI-Schild-Linux-x86_64.tar.gz` | `scripts/start_linux.sh` |
| **Web / Docker / Mobile PWA** | `AI-Schild-Web-Docker.zip` | `docker build -t ai-schild .` |

## Schnellstart & Tests

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export SHIELD_ADMIN_TOKEN="ein-starkes-geheimes-token"
uvicorn app.main:app --host 127.0.0.1 --port 8080
```

Alle **21 automatisierten Sicherheits- & Angriffstests** ausführen:

```bash
python3 -m pytest -v
```

## Lizenz
Apache-2.0 — siehe [LICENSE](LICENSE). Beiträge, Issues und neue Erkennungsregeln sind herzlich willkommen!
