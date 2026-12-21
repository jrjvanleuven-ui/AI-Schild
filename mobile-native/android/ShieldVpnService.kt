package nl.aischild.mobile

import android.net.VpnService
import android.os.ParcelFileDescriptor

/**
 * Lokale Android VpnService basis voor systeem-brede DNS-/domeinfiltering.
 *
 * Werking in productie:
 * - Intercepteert DNS-queries lokaal op het toestel.
 * - Blokkeert phishing-, AI-scraper- en dataroof-domeinen vóórdat verkeer de telefoon verlaat.
 * - Geen verkeer wordt naar onbekende derden gestuurd.
 */
class ShieldVpnService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null

    private val blockedDomains = setOf(
        "evil-collector.example",
        "wallet-support-verify.example",
        "phish-crypto-login.example"
    )

    override fun onStartCommand(intent: android.content.Intent?, flags: Int, startId: Int): Int {
        if (vpnInterface == null) {
            val builder = Builder()
                .setSession("AI-Schild Lokaal")
                .addAddress("10.88.0.2", 32)
                .addDnsServer("10.88.0.1")
            vpnInterface = builder.establish()
        }
        return START_STICKY
    }

    fun isDomainBlocked(domain: String): Boolean {
        val normalized = domain.lowercase().trimEnd('.')
        return blockedDomains.any { normalized == it || normalized.endsWith(".$it") }
    }

    override fun onDestroy() {
        vpnInterface?.close()
        vpnInterface = null
        super.onDestroy()
    }
}
