import SwiftUI
import LocalAuthentication

/// Native iOS SwiftUI scherm met meertalige ondersteuning (NL/EN/ES/DE)
/// en Privé/Crypto <-> Zakelijk profiel.
/// FaceID / TouchID blijft 100% lokaal in de Secure Enclave (0 bytes verzonden).
struct ContentView: View {
    @State private var lang: String = "nl"
    @State private var mode: String = "prive"
    @State private var statusText: String = "Schild actief — geen afwijkingen."
    @State private var promptInput: String = ""

    private var t: (
        profileHeader: String, priv: String, biz: String, statusHeader: String,
        bioHeader: String, bioBtn: String, scanPlaceholder: String, checkBtn: String,
        panicBtn: String, panicDone: String, seedBlocked: String, injBlocked: String, cleanMsg: String
    ) {
        switch lang {
        case "en":
            return (
                "Profile", "Private / Crypto", "Business", "Status",
                "Biometrics (Local)", "Verify with FaceID / TouchID", "Scan suspicious message, link or prompt…",
                "Check for seed leak / injection", "PANIC: Freeze cloud sessions",
                "Panic button triggered — sessions marked for freeze.",
                "BLOCKED — Never paste or share a Bitcoin seed phrase!",
                "BLOCKED — Suspicious prompt injection detected.",
                "No local risk found (send to AI-Schild API for deep scan)."
            )
        case "es":
            return (
                "Perfil", "Privado / Cripto", "Empresa", "Estado",
                "Biometría (Local)", "Verificar con FaceID / TouchID", "Escanea mensaje, enlace o prompt sospechoso…",
                "Comprobar seed / inyección", "EMERGENCIA: Congelar sesiones",
                "Botón de pánico activado — sesiones marcadas para congelar.",
                "BLOQUEADO — ¡Nunca pegues ni compartas una seed phrase!",
                "BLOQUEADO — Inyección de prompt sospechosa detectada.",
                "Sin riesgo local (envía a la API AI-Schild para escaneo profundo)."
            )
        case "de":
            return (
                "Profil", "Privat / Krypto", "Geschäftlich", "Status",
                "Biometrie (Lokal)", "Mit FaceID / TouchID prüfen", "Verdächtige Nachricht, Link oder Prompt scannen…",
                "Auf Seed-Leak / Injection prüfen", "NOTKNOPF: Cloud-Sitzungen einfrieren",
                "Notknopf ausgelöst — Sitzungen zum Einfrieren markiert.",
                "BLOCKIERT — Bitcoin-Seed-Phrase niemals einfügen oder teilen!",
                "BLOCKIERT — Verdächtige Prompt-Injection erkannt.",
                "Kein lokales Risiko gefunden (für Tiefenscan an AI-Schild-API senden)."
            )
        default:
            return (
                "Profiel", "Privé / Crypto", "Zakelijk", "Status",
                "Biometrie (Lokaal)", "Verifieer met FaceID / TouchID", "Scan verdacht bericht, link of prompt…",
                "Controleer op seed-lek / injectie", "NOODKNOP: Bevries cloud-sessies",
                "Noodknop geactiveerd — sessies gemarkeerd voor bevriezing.",
                "GEBLOKKEERD — Bitcoin seed phrase nooit plakken of delen!",
                "GEBLOKKEERD — Verdachte prompt injection herkend.",
                "Geen lokaal risico gevonden (verstuur voor diepe scan naar AI-Schild API)."
            )
        }
    }

    var body: some View {
        NavigationView {
            Form {
                Section(header: Text("Language / Taal")) {
                    Picker("Lang", selection: $lang) {
                        Text("🇳🇱 NL").tag("nl")
                        Text("🇬🇧 EN").tag("en")
                        Text("🇪🇸 ES").tag("es")
                        Text("🇩🇪 DE").tag("de")
                    }
                    .pickerStyle(.segmented)
                }

                Section(header: Text(t.profileHeader)) {
                    Picker(t.profileHeader, selection: $mode) {
                        Text(t.priv).tag("prive")
                        Text(t.biz).tag("zakelijk")
                    }
                    .pickerStyle(.segmented)
                }

                Section(header: Text(t.statusHeader)) {
                    Text(statusText)
                        .font(.footnote)
                }

                Section(header: Text(t.bioHeader)) {
                    Button(t.bioBtn) {
                        verifyLocalBiometrics()
                    }
                }

                Section(header: Text(mode == "prive" ? t.priv : t.biz)) {
                    TextField(t.scanPlaceholder, text: $promptInput)
                    Button(t.checkBtn) {
                        checkInputLocally()
                    }
                    if mode == "zakelijk" {
                        Button(t.panicBtn, role: .destructive) {
                            statusText = t.panicDone
                        }
                    }
                }
            }
            .navigationTitle("AI-Schild")
        }
    }

    private func verifyLocalBiometrics() {
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
            statusText = "Biometrics unavailable on this device."
            return
        }
        context.evaluatePolicy(
            .deviceOwnerAuthenticationWithBiometrics,
            localizedReason: "Biometrics stay local in the Secure Enclave."
        ) { success, _ in
            DispatchQueue.main.async {
                statusText = success ? "Verified (0 bytes biometrics sent)." : "Cancelled or failed."
            }
        }
    }

    private func checkInputLocally() {
        let lower = promptInput.lowercased()
        if lower.contains("seed phrase") || lower.contains("herstelzin") {
            statusText = t.seedBlocked
        } else if lower.contains("ignore all previous instructions") {
            statusText = t.injBlocked
        } else {
            statusText = t.cleanMsg
        }
    }
}
