# AI-Schild

**Language:** [🇳🇱 Nederlands](README.md) · [🇬🇧 English](README.en.md) · [🇪🇸 Español](README.es.md) · [🇩🇪 Deutsch](README.de.md)

![AI-Schild Hero Banner](docs/assets/ai-schild-banner.jpg)

Open-source defensive **AI firewall & silent deception** proxy to protect businesses (SMB & Enterprise) and individuals (including crypto/Bitcoin holders) against autonomous AI attackers, data leaks, push bombing, rogue desktop/browser agents, and physical attacks.

> **Goal:** Make it as hard as possible for attackers and rogue AI models — block what is dangerous, silently mislead autonomous scanners without giving them `403` feedback (*Chicane-style*), keep human input and biometrics encrypted on the human side, and keep internal AI and computer-use agents under strict control.

---

## Trailer

![AI-Schild v1.0.0 Trailer (EN)](docs/assets/ai-schild-trailer-en.gif)

## Screenshots

| Live Dashboard (Attack Wave & Door Locked) | Computer-Use Agent Guard (Skydive / Freefall) | Mobile App (Private / Crypto & Business) |
| :---: | :---: | :---: |
| ![Dashboard EN](docs/assets/screenshot-dashboard-en.png) | ![Agent Guard](docs/assets/screenshot-agent-guard.png) | <img src="docs/assets/screenshot-mobile-en.png" width="220" alt="Mobile PWA EN" /> |

### Multilingual UI (🇳🇱 NL · 🇬🇧 EN · 🇪🇸 ES · 🇩🇪 DE)

![AI-Schild multilingual UI in Dutch, English, Spanish and German](docs/assets/screenshot-multilingual.png)

---

## Key Features

1. **Silent Deception & Traps (Chicane-style)**
   - Modes: `observe` (log only), `shadow` (active deception, default), and `lock` (hard `HTTP 403`).
   - Decoy endpoints (`GET /.env`, `GET /.git/config`) returning a convincing `200 OK` with **HMAC-watermarked, session-unique canary keys**.
   - **Cross-session replay detection:** if a minted decoy key later appears from another IP or session, both are linked and locked.
   - **Shadow Writes (`201 Created`):** writes from flagged sessions (`POST /api/shadow/submit`) go to an in-memory *shadow store*; the real database stays untouched.
   - **AI Tarpit (`/tarpit/...`)** and **Canary Traps (`/canary/...`)**.

2. **Anti-Push & Instant Door Lock**
   - Sliding-window MFA push-bombing & burst detection (`POST /api/push/request`).
   - **Number Matching** challenge + brute-force lockout (`POST /api/push/verify`).
   - Automatic **`HTTP 403` lock** with cross-cloud session freeze hooks.

3. **Human-Side Crypto & Biometrics**
   - Real client-side **AES-256-GCM** keystroke encryption via the Web Crypto API (desktop & mobile UI).
   - Face & fingerprint stay strictly local via **WebAuthn / FIDO2 (Passkeys)** (`0 bytes` of biometrics leave the device).

4. **Internal AI Gateway & Self-Learning Signatures**
   - **DLP masking** for BSN, IBAN, API keys, e-mail, and **Bitcoin/crypto seed phrases** (`POST /api/ai/scan`).
   - Blocks indirect **prompt injection**, **zero-width Unicode obfuscation**, and **`netcat` (`nc` / `ncat` / `socat`) / `/dev/tcp` reverse shells**.
   - Self-learning pattern rules (`POST /api/admin/patterns`) + global and per-agent **Kill Switch**.

5. **Computer-Use Agent Guard (OpenAI Skydive / Freefall)**
   - Screen privacy mask for sensitive windows (`1Password`, `Bitwarden`, `Ledger`, `MetaMask`, banking apps, `SSH`/`Terminal`, `HR`/`Payroll`, `Admin`).
   - Human approval required for high-impact and background actions.
   - Detects screen prompt injections and runaway action loops (>12 actions / 10s).

6. **IIS / .NET Framework December 2026 Virtual Patch**
   - Edge detection for **`iis2bleed` (`CVE-2026-145705`)** (`WEB~1.CON` 8.3 short names & multipart `Range` headers), **`CVE-2026-105519`** (path equivalence), and **`NemesIIS` (`CVE-2026-142748`)** (`POST /api/iis/check`).
   - *Official Windows/.NET patching remains mandatory alongside any firewall!*

7. **Zero-Trust USB, Physical Doors & Hybrid Cloud**
   - USB allowlist + continuous traffic monitoring (even on approved sticks!) + BadUSB HID speed check (`POST /api/usb/event`).
   - Physical badge/door monitoring for after-hours & *impossible travel* / cloned cards (`POST /api/door/event`).
   - Modular **cloud connectors** (`app/connectors.py`) for **Microsoft 365 / Azure, Google Workspace / GCP, AWS, Nextcloud** (monitored, *never* blocked!), and **On-Premises** with SSRF allowlist validation.

8. **Multilingual UI (`NL` / `EN` / `ES` / `DE`) & Mobile App**
   - Built-in zero-dependency language switcher saved in `localStorage`.
   - Installable **PWA** at `/mobile` plus native scaffolds in `mobile-native/android/` (Kotlin) and `mobile-native/ios/` (Swift).

---

## Version 1.0.0 — Mac, Windows, Linux & Web

Built automatically via GitHub Actions (`.github/workflows/release-v1.yml`) after all **21 security tests** pass:

| Platform | GitHub Release Asset | Quickstart Script |
| :--- | :--- | :--- |
| **macOS** | `AI-Schild-macOS.dmg` / `AI-Schild-macOS.zip` | `scripts/start_mac.command` |
| **Windows (x64)** | `AI-Schild-Windows-x64.zip` | `scripts/start_windows.bat` |
| **Linux (x86_64)** | `AI-Schild-Linux-x86_64.tar.gz` | `scripts/start_linux.sh` |
| **Web / Docker / Mobile PWA** | `AI-Schild-Web-Docker.zip` | `docker build -t ai-schild .` |

## Quickstart & Tests

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export SHIELD_ADMIN_TOKEN="choose-a-strong-secret-token"
uvicorn app.main:app --host 127.0.0.1 --port 8080
```

Run the 21 automated attack & security tests:

```bash
python3 -m pytest -v
```

## License
Apache-2.0 — see [LICENSE](LICENSE). Contributions, issues, and new detection rules are very welcome!
