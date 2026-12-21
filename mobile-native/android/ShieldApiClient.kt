package nl.aischild.mobile

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * HTTPS-only API client connecting the native Android app to the AI-Schild backend.
 */
class ShieldApiClient(private val baseUrl: String) {

    init {
        require(baseUrl.startsWith("https://")) {
            "AI-Schild vereist HTTPS voor productieverbindingen."
        }
    }

    suspend fun scanPrompt(prompt: String, profile: String): JSONObject = withContext(Dispatchers.IO) {
        postJson("/api/ai/scan", JSONObject().apply {
            put("prompt", prompt)
            put("source", "android-$profile")
        })
    }

    suspend fun triggerPushCheck(deviceId: String): JSONObject = withContext(Dispatchers.IO) {
        postJson("/api/push/request", JSONObject().apply {
            put("source", "android-$deviceId")
        })
    }

    suspend fun reportUsbEvent(
        deviceId: String,
        isHidKeyboard: Boolean,
        keystrokesPerSec: Double = 0.0,
        transferMbPerMin: Double = 0.0
    ): JSONObject = withContext(Dispatchers.IO) {
        postJson("/api/usb/event", JSONObject().apply {
            put("device_id", deviceId)
            put("is_hid_keyboard", isHidKeyboard)
            put("keystrokes_per_sec", keystrokesPerSec)
            put("transfer_mb_per_min", transferMbPerMin)
        })
    }

    suspend fun panicFreeze(source: String): JSONObject = withContext(Dispatchers.IO) {
        val url = URL("$baseUrl/canary/sk_canary_9f2a77c1x81?source=android-$source")
        val conn = (url.openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 5000
            readTimeout = 5000
        }
        val stream = if (conn.responseCode in 200..299) conn.inputStream else conn.errorStream
        val text = stream?.bufferedReader()?.use { it.readText() } ?: "{}"
        conn.disconnect()
        JSONObject(text)
    }

    private fun postJson(path: String, payload: JSONObject): JSONObject {
        val url = URL("$baseUrl$path")
        val conn = (url.openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            doOutput = true
            connectTimeout = 5000
            readTimeout = 5000
            setRequestProperty("Content-Type", "application/json")
        }
        conn.outputStream.use { it.write(payload.toString().toByteArray(Charsets.UTF_8)) }
        val stream = if (conn.responseCode in 200..299) conn.inputStream else conn.errorStream
        val text = stream?.bufferedReader()?.use { it.readText() } ?: "{}"
        conn.disconnect()
        return JSONObject(text)
    }
}
