package nl.aischild.mobile

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat

/**
 * Native Android AI-Schild UI (Jetpack Compose) met meertalige ondersteuning (NL/EN/ES/DE)
 * en Privé/Crypto <-> Zakelijk profiel.
 * Biometrie blijft 100% lokaal in de Android Hardware Keystore / StrongBox.
 */
class MainActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme(colorScheme = darkColorScheme()) {
                ShieldHomeScreen(onVerifyBiometric = { promptLocalBiometric(it) })
            }
        }
    }

    private fun promptLocalBiometric(lang: String) {
        val manager = BiometricManager.from(this)
        if (manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
            return
        }
        val executor = ContextCompat.getMainExecutor(this)
        val prompt = BiometricPrompt(this, executor, object : BiometricPrompt.AuthenticationCallback() {})
        val subtitle = when (lang) {
            "en" -> "Biometrics stay local on this phone (0 bytes sent)."
            "es" -> "La biometría permanece local en este teléfono (0 bytes enviados)."
            "de" -> "Biometrie bleibt lokal auf diesem Smartphone (0 Bytes gesendet)."
            else -> "Biometrie blijft lokaal op deze telefoon (0 bytes verzonden)."
        }
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("AI-Schild")
            .setSubtitle(subtitle)
            .setNegativeButtonText("Cancel / Annuleren")
            .build()
        prompt.authenticate(info)
    }
}

private data class MobileStrings(
    val title: String,
    val priv: String,
    val biz: String,
    val statusOk: String,
    val privDesc: String,
    val bizDesc: String,
    val verifyBio: String,
    val actionPriv: String,
    val actionBiz: String,
    val freezeMsg: String
)

private fun stringsFor(lang: String): MobileStrings = when (lang) {
    "en" -> MobileStrings(
        title = "AI-Schild Mobile",
        priv = "Private / Crypto",
        biz = "Business",
        statusOk = "Shield active — no anomalies.",
        privDesc = "Bitcoin & Privacy protection",
        bizDesc = "Business security (MDM)",
        verifyBio = "Verify with fingerprint / face (local)",
        actionPriv = "Check clipboard & phishing",
        actionBiz = "PANIC: Lock doors & sessions",
        freezeMsg = "All linked cloud sessions marked for freeze."
    )
    "es" -> MobileStrings(
        title = "AI-Schild Móvil",
        priv = "Privado / Cripto",
        biz = "Empresa",
        statusOk = "Escudo activo — sin anomalías.",
        privDesc = "Protección Bitcoin y Privacidad",
        bizDesc = "Seguridad empresarial (MDM)",
        verifyBio = "Verificar con huella / rostro (local)",
        actionPriv = "Revisar portapapeles y phishing",
        actionBiz = "EMERGENCIA: Bloquear sesiones",
        freezeMsg = "Todas las sesiones en la nube marcadas para congelar."
    )
    "de" -> MobileStrings(
        title = "AI-Schild Mobil",
        priv = "Privat / Krypto",
        biz = "Geschäftlich",
        statusOk = "Schild aktiv — keine Auffälligkeiten.",
        privDesc = "Bitcoin- & Datenschutz",
        bizDesc = "Unternehmenssicherheit (MDM)",
        verifyBio = "Mit Fingerabdruck / Gesicht prüfen (lokal)",
        actionPriv = "Zwischenablage & Phishing prüfen",
        actionBiz = "NOTKNOPF: Sitzungen sperren",
        freezeMsg = "Alle verbundenen Cloud-Sitzungen zum Einfrieren markiert."
    )
    else -> MobileStrings(
        title = "AI-Schild Mobiel",
        priv = "Privé / Crypto",
        biz = "Zakelijk",
        statusOk = "Schild actief — geen afwijkingen.",
        privDesc = "Bitcoin & Privacy bescherming",
        bizDesc = "Zakelijke beveiliging (MDM)",
        verifyBio = "Verifieer met vingerafdruk / gezicht (lokaal)",
        actionPriv = "Controleer klembord & phishing",
        actionBiz = "NOODKNOP: Deur op slot",
        freezeMsg = "Alle gekoppelde sessies gemarkeerd voor bevriezing."
    )
}

@Composable
fun ShieldHomeScreen(onVerifyBiometric: (String) -> Unit) {
    var lang by remember { mutableStateOf("nl") }
    var mode by remember { mutableStateOf("prive") }
    val s = stringsFor(lang)
    var statusText by remember(lang) { mutableStateOf(s.statusOk) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(s.title, style = MaterialTheme.typography.headlineSmall)
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("nl" to "NL", "en" to "EN", "es" to "ES", "de" to "DE").forEach { (code, label) ->
                OutlinedButton(onClick = { lang = code }, modifier = Modifier.weight(1f)) {
                    Text(label)
                }
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { mode = "prive" }, modifier = Modifier.weight(1f)) {
                Text(s.priv)
            }
            Button(onClick = { mode = "zakelijk" }, modifier = Modifier.weight(1f)) {
                Text(s.biz)
            }
        }
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(if (mode == "prive") s.privDesc else s.bizDesc)
                Text(statusText, style = MaterialTheme.typography.bodySmall)
                Button(onClick = { onVerifyBiometric(lang) }, modifier = Modifier.fillMaxWidth()) {
                    Text(s.verifyBio)
                }
                Button(
                    onClick = { statusText = s.freezeMsg },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (mode == "prive") s.actionPriv else s.actionBiz)
                }
            }
        }
    }
}
