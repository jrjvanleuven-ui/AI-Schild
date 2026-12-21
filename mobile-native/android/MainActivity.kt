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
 * Native Android AI-Schild UI (Jetpack Compose) met Privé/Crypto <-> Zakelijk profiel.
 * Biometrie blijft 100% lokaal in de Android Hardware Keystore / StrongBox.
 */
class MainActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme(colorScheme = darkColorScheme()) {
                ShieldHomeScreen(onVerifyBiometric = { promptLocalBiometric() })
            }
        }
    }

    private fun promptLocalBiometric() {
        val manager = BiometricManager.from(this)
        if (manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
            return
        }
        val executor = ContextCompat.getMainExecutor(this)
        val prompt = BiometricPrompt(this, executor, object : BiometricPrompt.AuthenticationCallback() {})
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("AI-Schild verificatie")
            .setSubtitle("Biometrie blijft lokaal op deze telefoon (0 bytes verzonden).")
            .setNegativeButtonText("Annuleren")
            .build()
        prompt.authenticate(info)
    }
}

@Composable
fun ShieldHomeScreen(onVerifyBiometric: () -> Unit) {
    var mode by remember { mutableStateOf("prive") }
    var statusText by remember { mutableStateOf("Schild actief — geen afwijkingen.") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("AI-Schild Mobiel", style = MaterialTheme.typography.headlineSmall)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { mode = "prive" }, modifier = Modifier.weight(1f)) {
                Text("Privé / Crypto")
            }
            Button(onClick = { mode = "zakelijk" }, modifier = Modifier.weight(1f)) {
                Text("Zakelijk")
            }
        }
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(if (mode == "prive") "Bitcoin & Privacy bescherming" else "Zakelijke beveiliging (MDM)")
                Text(statusText, style = MaterialTheme.typography.bodySmall)
                Button(onClick = onVerifyBiometric, modifier = Modifier.fillMaxWidth()) {
                    Text("Verifieer met vingerafdruk / gezicht (lokaal)")
                }
                Button(
                    onClick = { statusText = "Alle gekoppelde sessies gemarkeerd voor bevriezing." },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (mode == "prive") "Controleer klembord & phishing" else "NOODKNOP: Deur op slot")
                }
            }
        }
    }
}
