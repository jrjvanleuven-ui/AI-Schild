# AI-Schild

**Idioma / Language:** [🇳🇱 Nederlands](README.md) · [🇬🇧 English](README.en.md) · [🇪🇸 Español](README.es.md) · [🇩🇪 Deutsch](README.de.md)

![AI-Schild Hero Banner](docs/assets/ai-schild-banner.jpg)

Proxy defensivo de código abierto (**firewall IA y engaño silencioso**) para proteger a empresas (pymes y grandes organizaciones) y particulares (incluidos titulares de criptomonedas/Bitcoin) contra atacantes IA autónomos, fugas de datos, ataques *push bombing*, agentes de escritorio maliciosos y ataques físicos.

> **Objetivo:** ponérselo lo más difícil posible a los atacantes y modelos de IA maliciosos: bloquear lo peligroso, desviar escáneres autónomos sin darles pistas `403` (*estilo Chicane*), cifrar las pulsaciones y mantener la biometría local en el lado humano, y controlar los agentes de IA internos.

---

## Tráiler

![AI-Schild v1.0.0 Trailer (ES)](docs/assets/ai-schild-trailer-es.gif)

## Capturas de pantalla

| Panel en vivo (Ataque y Puerta Bloqueada) | Guardia de Agentes (Skydive / Freefall) | App Móvil (Privado / Cripto y Empresa) |
| :---: | :---: | :---: |
| ![Dashboard ES](docs/assets/screenshot-dashboard-es.png) | ![Agent Guard](docs/assets/screenshot-agent-guard.png) | <img src="docs/assets/screenshot-mobile-es.png" width="220" alt="PWA Móvil ES" /> |

### Interfaz multilingüe (🇳🇱 NL · 🇬🇧 EN · 🇪🇸 ES · 🇩🇪 DE)

![AI-Schild interfaz multilingüe en neerlandés, inglés, español y alemán](docs/assets/screenshot-multilingual.png)

---

## Funciones principales

1. **Engaño silencioso y trampas (estilo Chicane):** modos `observe` / `shadow` / `lock`, endpoints señuelo (`/.env`, `/.git/config`) con **claves canary con marca de agua HMAC**, detección de **reutilización entre sesiones**, **Shadow Writes (`201 Created`)**, **Tarpit (`/tarpit/...`)** y trampas **Canary (`/canary/...`)**.
2. **Anti-Push y bloqueo inmediato:** detección *sliding-window*, **Number Matching**, bloqueo por fuerza bruta y **`HTTP 403`** con congelación entre nubes.
3. **Cripto humana y biometría local:** cifrado real **AES-256-GCM** en el navegador (Web Crypto API) y **Passkeys / WebAuthn** (`0 bytes` de biometría enviados).
4. **Gateway IA interno y autoaprendizaje:** enmascarado DLP (BSN, IBAN, claves API, correo y **seed phrases de Bitcoin**), bloqueo de **inyección de prompts**, **Unicode invisible**, **`netcat` (`nc`) / `/dev/tcp` reverse shells** y **Kill Switch**.
5. **Computer-Use Agent Guard (Skydive / Freefall):** oculta ventanas sensibles (`1Password`, `Bitwarden`, `Ledger`, `MetaMask`, bancos, `SSH`/`Terminal`), exige aprobación humana y frena bucles descontrolados.
6. **Parche virtual IIS / .NET (diciembre 2026):** reglas para **`iis2bleed` (`CVE-2026-145705`)**, **`CVE-2026-105519`** y **`NemesIIS` (`CVE-2026-142748`)**. *¡Instalar los parches oficiales de Windows/.NET sigue siendo obligatorio!*
7. **USB Zero-Trust, puertas físicas y nube híbrida:** control continuo incluso en USB aprobados, BadUSB, tarjetas clonadas (*viaje imposible*) y conectores para **Microsoft 365, Google Workspace, AWS, Nextcloud** (monitorizado, *nunca* bloqueado) y **On-Premises**.
8. **Interfaz multilingüe (`NL` / `EN` / `ES` / `DE`) y App Móvil:** selector de idioma sin dependencias externas, **PWA** en `/mobile` y base nativa para **Android (Kotlin)** e **iOS (Swift)**.

---

## Versión 1.0.0 — Mac, Windows, Linux y Web

| Plataforma | Archivo en GitHub Releases | Script rápido |
| :--- | :--- | :--- |
| **macOS** | `AI-Schild-macOS.dmg` / `AI-Schild-macOS.zip` | `scripts/start_mac.command` |
| **Windows (x64)** | `AI-Schild-Windows-x64.zip` | `scripts/start_windows.bat` |
| **Linux (x86_64)** | `AI-Schild-Linux-x86_64.tar.gz` | `scripts/start_linux.sh` |
| **Web / Docker / PWA Móvil** | `AI-Schild-Web-Docker.zip` | `docker build -t ai-schild .` |

## Inicio rápido y pruebas

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export SHIELD_ADMIN_TOKEN="elige-un-token-secreto-seguro"
uvicorn app.main:app --host 127.0.0.1 --port 8080
```

Ejecutar las **21 pruebas de ataque y seguridad**:

```bash
python3 -m pytest -v
```

## Licencia
Apache-2.0 — consulta [LICENSE](LICENSE). ¡Las contribuciones, reportes y nuevas reglas de detección son bienvenidos!
