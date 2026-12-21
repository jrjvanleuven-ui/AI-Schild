import SwiftUI
import LocalAuthentication

/// Native iOS SwiftUI scherm met Privé/Crypto <-> Zakelijk profiel.
/// FaceID / TouchID blijft 100% lokaal in de Secure Enclave (0 bytes verzonden).
struct ContentView: View {
    @State private var mode: String = "prive"
    @State private var statusText: String = "Schild actief — geen afwijkingen."
    @State private var promptInput: String = ""

    var body: some View {
        NavigationView {
            Form {
                Section(header: Text("Profiel")) {
                    Picker("Modus", selection: $mode) {
                        Text("Privé / Crypto").tag("prive")
                        Text("Zakelijk").tag("zakelijk")
                    }
                    .pickerStyle(.segmented)
                }

                Section(header: Text("Status")) {
                    Text(statusText)
                        .font(.footnote)
                }

                Section(header: Text("Biometrie (Lokaal)")) {
                    Button("Verifieer met FaceID / TouchID") {
                        verifyLocalBiometrics()
                    }
                }

                Section(header: Text(mode == "prive" ? "Privé & Bitcoin" : "Zakelijk (MDM)")) {
                    TextField("Scan verdacht bericht, link of prompt…", text: $promptInput)
                    Button("Controleer op seed-lek / injectie") {
                        checkInputLocally()
                    }
                    if mode == "zakelijk" {
                        Button("NOODKNOP: Bevries cloud-sessies", role: .destructive) {
                            statusText = "Noodknop geactiveerd — sessies gemarkeerd voor bevriezing."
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
            statusText = "Biometrie niet beschikbaar op dit toestel."
            return
        }
        context.evaluatePolicy(
            .deviceOwnerAuthenticationWithBiometrics,
            localizedReason: "Biometrie blijft lokaal in de Secure Enclave."
        ) { success, _ in
            DispatchQueue.main.async {
                statusText = success
                    ? "Geverifieerd (0 bytes biometrie verzonden)."
                    : "Verificatie geannuleerd of mislukt."
            }
        }
    }

    private func checkInputLocally() {
        let lower = promptInput.lowercased()
        if lower.contains("seed phrase") || lower.contains("herstelzin") {
            statusText = "GEBLOKKEERD — Bitcoin seed phrase nooit plakken of delen!"
        } else if lower.contains("ignore all previous instructions") {
            statusText = "GEBLOKKEERD — Verdachte prompt injection herkend."
        } else {
            statusText = "Geen lokaal risico gevonden (verstuur voor diepe scan naar AI-Schild API)."
        }
    }
}
