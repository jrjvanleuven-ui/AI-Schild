# AI-Schild Mobiel — Native Android (Kotlin) & iOS (Swift)

Deze map bevat de **native broncode-basis** voor zakelijke en privé smartphones, rechtstreeks gekoppeld aan de **AI-Schild Connector App** backend (`https://...`).

## Structuur
- `android/` (Kotlin + Jetpack Compose)
  - `AndroidManifest.xml` — `allowBackup="false"`, `usesCleartextTraffic="false"`, biometrie, VPN-service en USB-detectie
  - `MainActivity.kt` — Privé/Crypto ↔ Zakelijk UI + lokale `BiometricPrompt` (Hardware Keystore / StrongBox)
  - `ShieldApiClient.kt` — HTTPS-only client voor `/api/ai/scan`, `/api/push/request`, `/api/usb/event` en noodknop
  - `ShieldVpnService.kt` — basis `VpnService` voor lokale DNS-/phishingfiltering
  - `UsbGuardReceiver.kt` — detectie van onbekende USB-sticks / BadUSB-HID / goedgekeurde hardware-wallets
- `ios/` (Swift + SwiftUI)
  - `ContentView.swift` — Privé/Crypto ↔ Zakelijk UI + lokale FaceID/TouchID (`LocalAuthentication` in Secure Enclave)
  - `ShieldApiClient.swift` — HTTPS-only async/await API client
  - `ShieldDNSProxyProvider.swift` — basis `NEDNSProxyProvider` voor systeem-brede DNS-filtering

## Bouwen & Uitrollen
- **Android:** open de bestanden in **Android Studio** (nieuw Empty Compose Activity project, voeg `androidx.biometric:biometric` toe), configureer je `https://` AI-Schild server-URL en teken met je eigen Play Store keystore.
- **iOS:** open op macOS in **Xcode** (nieuw SwiftUI iOS App project). Voor `NEDNSProxyProvider` is een Apple Developer **Network Extension entitlement** nodig (en voor zakelijk force-on: een MDM/supervised profiel).
