# AI-Schild

**Taal / Language:** [🇳🇱 Nederlands](README.md) · [🇬🇧 English](README.en.md) · [🇪🇸 Español](README.es.md) · [🇩🇪 Deutsch](README.de.md)

![AI-Schild Hero Banner](docs/assets/ai-schild-banner.jpg)

Open-source defensieve **AI firewall & stille misleiding (*deception*)** om bedrijven (MKB & Enterprise) én particulieren (o.a. crypto/Bitcoin-bezitters) te beschermen tegen autonome AI-aanvallers, datalekken, push-bombing, kwaadaardige browser-/desktop-agents en fysieke aanvallen.

> **Doel:** Maak het aanvallers en malafide AI-modellen zo moeilijk mogelijk — blokkeer wat gevaarlijk is, misleid autonome scanners zonder ze feedback te geven (*Chicane-stijl*), houd menselijke invoer en biometrie versleuteld aan de menskant, en houd interne AI en computer-use agents strak in het gareel.

---

## Trailer

![AI-Schild v1.0.0 Trailer](docs/assets/ai-schild-trailer.gif)

## Screenshots

| Live Dashboard (Aanvalsgolf & Deur op Slot) | Computer-Use Agent Guard (Skydive / Freefall) | Mobiele App (Privé / Crypto & Zakelijk) |
| :---: | :---: | :---: |
| ![Dashboard](docs/assets/screenshot-dashboard.png) | ![Agent Guard](docs/assets/screenshot-agent-guard.png) | <img src="docs/assets/screenshot-mobile.png" width="220" alt="Mobiele PWA" /> |

### Meertalige UI (🇳🇱 NL · 🇬🇧 EN · 🇪🇸 ES · 🇩🇪 DE)

![AI-Schild meertalige UI in Nederlands, English, Español en Deutsch](docs/assets/screenshot-multilingual.png)

---

## Belangrijkste functies

1. **Stille misleiding & valkuilen (Chicane-stijl)**
   - Modes: `observe` (alleen loggen), `shadow` (actieve misleiding, standaard) en `lock` (harde `HTTP 403`).
   - Decoy-endpoints (`GET /.env`, `GET /.git/config`) die een geloofwaardige `200 OK` teruggeven met **HMAC-gewatermerkte, sessie-unieke canary keys**.
   - **Cross-session replay detectie:** duikt zo'n nepsleutel later op vanaf een ander IP-adres of sessie, dan worden beide gekoppeld en geblokkeerd.
   - **Shadow Writes (`201 Created`):** schrijfacties van gemarkeerde sessies (`POST /api/shadow/submit`) belanden alleen in een in-memory *shadow store*; de echte applicatie en database blijven onaangeroerd.
   - **AI-Tarpit (`/tarpit/...`)** en klassieke **Canary-valkuilen (`/canary/...`)**.

2. **Anti-Push & Direct Deur op Slot**
   - Sliding-window detectie tegen MFA push-bombing & burst-aanvallen (`POST /api/push/request`).
   - **Number Matching** challenge + lockout bij brute-force (`POST /api/push/verify`).
   - Automatische **`HTTP 403` deurblokkade** met cross-cloud sessiebevriezing hooks.

3. **Menskant Crypto & Biometrie**
   - Echte client-side **AES-256-GCM** toetsaanslag-encryptie via de Web Crypto API (in dashboard & mobiele app).
   - Gezicht en vingerafdruk blijven altijd lokaal via **WebAuthn / FIDO2 (Passkeys)** (`0 bytes` biometrie verlaat het toestel).

4. **Interne AI-Gateway & Zelflerende Signatuur-Bibliotheek**
   - **DLP-maskering** voor BSN, IBAN, API-keys, e-mail en **Bitcoin/crypto seed phrases** (`POST /api/ai/scan`).
   - Detectie van indirecte **prompt injection**, **zero-width Unicode obfuscation**, en **`netcat` (`nc` / `ncat` / `socat`) / `/dev/tcp` reverse shells**.
   - Zelflerende patronen (`POST /api/admin/patterns`) + **Kill Switch** (globaal en per agent).

5. **Computer-Use Agent Guard (o.a. OpenAI Skydive / Freefall)**
   - Scherm-privacy masker voor gevoelige vensters (`1Password`, `Bitwarden`, `Ledger`, `MetaMask`, bank-apps, `SSH`/`Terminal`, `HR`/`Salaris`, `Admin`).
   - Menselijke goedkeuring vereist voor risicovolle en achtergrond-acties.
   - Detectie van scherm prompt-injecties en op hol geslagen actie-loops (>12 acties / 10s).

6. **IIS / .NET Framework December 2026 Virtuele Patch**
   - Edge-detectie voor **`iis2bleed` (`CVE-2026-145705`)** (`WEB~1.CON` 8.3 short-names & multipart `Range`-headers), **`CVE-2026-105519`** (path equivalence) en **`NemesIIS` (`CVE-2026-142748`)** (`POST /api/iis/check`).
   - *Patchen van Windows/.NET blijft altijd verplicht naast een firewall!*

7. **Zero-Trust USB, Fysiek Deursysteem & Hybride Cloud**
   - USB allowlist + continue verkeerscontrole (ook op goedgekeurde sticks!) + BadUSB snelheidsdetectie (`POST /api/usb/event`).
   - Fysiek deursysteem controle op werktijd en *onmogelijk reizen* / gekloonde passen (`POST /api/door/event`).
   - Modulaire **cloud-connector adapters** (`app/connectors.py`) voor **Microsoft 365 / Azure, Google Workspace / GCP, AWS, Nextcloud** (bewaakt, *nooit* geblokkeerd!) en **On-Premises** met SSRF-allowlist validatie.

8. **Meertalige UI (`NL` / `EN` / `ES` / `DE`) & Mobiele App**
   - Ingebouwde taalkiezer zonder externe afhankelijkheden (opgeslagen in `localStorage` en ook direct via `?lang=nl|en|es|de`).
   - Installeerbare **PWA** op `/mobile` met **Privé / Crypto ↔ Zakelijk** profielschakelaar.
   - Native broncode-scaffolds in `mobile-native/android/` (Kotlin / Jetpack Compose + `VpnService` + `UsbGuardReceiver` + `BiometricPrompt`) en `mobile-native/ios/` (Swift / SwiftUI + `NEDNSProxyProvider` + `LocalAuthentication`).

---

## Versie 1.0.0 — Mac, Windows, Linux & Web

Elke release (`v1.0.0`) wordt automatisch gebouwd via GitHub Actions (`.github/workflows/release-v1.yml`) na het slagen van alle **21 security-tests**:

| Platform | Bestand in GitHub Releases | Snelstart-script |
| :--- | :--- | :--- |
| **macOS** | `AI-Schild-macOS.dmg` / `AI-Schild-macOS.zip` | `scripts/start_mac.command` |
| **Windows (x64)** | `AI-Schild-Windows-x64.zip` | `scripts/start_windows.bat` |
| **Linux (x86_64)** | `AI-Schild-Linux-x86_64.tar.gz` | `scripts/start_linux.sh` |
| **Web / Docker / Mobiele PWA** | `AI-Schild-Web-Docker.zip` | `docker build -t ai-schild .` |

## Snel starten (lokaal)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

export SHIELD_ADMIN_TOKEN="kies-een-sterk-geheim-token"
uvicorn app.main:app --host 127.0.0.1 --port 8080
```

- Desktop dashboard: `http://127.0.0.1:8080/`
- Mobiele app (PWA): `http://127.0.0.1:8080/mobile`
- API-docs: `http://127.0.0.1:8080/api/docs`

## Aanvals- en beveiligingstests draaien

```bash
python3 -m pytest -v
```

Alle **21 geautomatiseerde tests** (`tests/test_security_attacks.py`) draaien in ~2 seconden en dekken o.a. push-bombing, Number Match brute-force, tarpit, canary, DLP, Unicode-obfuscation, `netcat` reverse shells, IIS/.NET december-2026 CVEs, Skydive/Freefall agent-kaping, USB/deur Zero-Trust, cloud-SSRF, path traversal, payload-DoS, en Chicane-stijl `/.env` HMAC replay + Shadow Writes.

## Docker

```bash
docker build -t ai-schild .
docker run -p 8080:8080 -e SHIELD_ADMIN_TOKEN="kies-een-sterk-geheim-token" ai-schild
```

## Eerlijke grenzen & productie-checklist
Geen enkele app is zonder meer 100% "unhackable". Vóór echte productie-inzet zijn aanbevolen:
- **HTTPS/TLS** vóór de proxy (bijv. Nginx, Caddy, Traefik of Cloudflare).
- **Redis** / gedeelde database voor multi-instance state en immutable audit logging.
- Echte **OAuth/API-credentials** (nooit in code opslaan) voor M365, Google, AWS en Nextcloud.
- Een **endpoint/OS-agent** voor echte hardware USB-blokkering en scherm-afscherming.
- **Tijdige patches** (zoals de december-2026 Windows/.NET Framework updates) en een onafhankelijke **pentest**.

## Licentie
Apache-2.0 — zie [LICENSE](LICENSE). Bijdragen, bugreports en nieuwe detectieregels zijn van harte welkom via Issues en Pull Requests!
