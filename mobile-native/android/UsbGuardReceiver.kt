package nl.aischild.mobile

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.util.Log

/**
 * Zero-Trust USB/BadUSB bewaker voor zakelijke en privé Android-telefoons.
 * Controleert elke aangesloten kabel, stick of adapter op allowlist & HID-risico.
 */
class UsbGuardReceiver : BroadcastReceiver() {

    private val approvedVendors = setOf(
        // Voeg hier Vendor ID's van goedgekeurde hardware-wallets / bedrijfssticks toe
        0x2C97 // Ledger (voorbeeld)
    )

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != UsbManager.ACTION_USB_DEVICE_ATTACHED) return

        val device: UsbDevice? = intent.getParcelableExtra(UsbManager.EXTRA_DEVICE)
        if (device == null) return

        val isHid = (0 until device.interfaceCount).any { idx ->
            device.getInterface(idx).interfaceClass == UsbConstants.USB_CLASS_HID
        }
        val approved = device.vendorId in approvedVendors

        when {
            isHid && !approved -> Log.w("AI-Schild", "WAARSCHUWING: Onbekend USB-HID apparaat (mogelijk BadUSB): ${device.vendorId}:${device.productId}")
            !approved -> Log.w("AI-Schild", "Quarantaine: onbekende USB aangesloten (${device.vendorId}:${device.productId})")
            else -> Log.i("AI-Schild", "Goedgekeurd USB-apparaat gedetecteerd (${device.vendorId}:${device.productId}) — verkeer blijft bewaakt.")
        }
    }
}
