package com.tinymagiq.security

import android.app.Activity
import android.app.KeyguardManager
import android.os.Build
import android.os.Bundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.widget.*
import org.json.JSONArray
import org.json.JSONObject
import java.net.URL
import java.security.KeyStore
import java.time.Instant
import java.util.concurrent.Executors
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.net.ssl.HttpsURLConnection

/** Foreground-only companion. No device-owner or accessibility privileges. */
class MainActivity : Activity() {
    private val worker = Executors.newSingleThreadExecutor()
    private lateinit var server: EditText
    private lateinit var code: EditText
    private lateinit var status: TextView
    private lateinit var pair: Button
    private lateinit var check: Button
    private lateinit var unpair: Button
    private var pairing: JSONObject? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val layout = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(32, 48, 32, 32) }
        fun label(text: String) { layout.addView(TextView(this).apply { this.text = text; textSize = 18f; setPadding(0,16,0,16) }) }
        label("TinyMagiq Security Check")
        label("Reports screen-lock state, Android version, and the reported patch date. A patch date does not prove the phone is fully updated.")
        server = EditText(this).apply { hint = "https://security.your-company.example"; inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_URI }
        code = EditText(this).apply { hint = "6-character pairing code (A7K2P9)"; inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS; filters = arrayOf(android.text.InputFilter.LengthFilter(6)) }
        layout.addView(server); layout.addView(code)
        pair = Button(this).apply { text = "Pair this phone"; setOnClickListener { val origin = server.text.toString().trim(); val value = code.text.toString().trim(); task { pairDevice(origin, value) } } }
        check = Button(this).apply { text = "Check and submit"; setOnClickListener { task { runChecks() } } }
        unpair = Button(this).apply { text = "Unpair"; setOnClickListener { task { val p = pairing ?: return@task; request(p.getString("server"), "/helpers/unpair", JSONObject(), p.getString("credential")); getSharedPreferences("pairing", MODE_PRIVATE).edit().clear().commit(); pairing = null; "Unpaired. Server access was revoked." } } }
        status = TextView(this).apply { text = "Pair with a registered Android device. Checks run only while you use this app."; textSize = 16f; setPadding(0,24,0,24) }
        layout.addView(pair); layout.addView(check); layout.addView(unpair); layout.addView(status)
        setContentView(ScrollView(this).apply { addView(layout) })
        task { pairing = readPairing(); if (pairing != null) "Paired. Tap Check and submit while this app is open." else "Not paired. Create a code on the website." }
    }

    private fun task(work: () -> String) {
        pair.isEnabled = false; check.isEnabled = false; unpair.isEnabled = false
        worker.execute {
            val message = try { work() } catch (_: Exception) { "Could not complete the request. Check the HTTPS address, connection, and pairing code. If access was revoked, clear app storage and pair again. No successful check is claimed." }
            runOnUiThread { if (!isFinishing && !isDestroyed) { status.text = message; pair.isEnabled = pairing == null; check.isEnabled = pairing != null; unpair.isEnabled = pairing != null; server.isEnabled = pairing == null; code.isEnabled = pairing == null } }
        }
    }

    private fun request(origin: String, path: String, body: JSONObject? = null, credential: String? = null): JSONObject {
        val url = URL(origin)
        require(url.protocol == "https" && url.userInfo == null && url.query == null && url.ref == null && (url.path.isEmpty() || url.path == "/"))
        val connection = URL(origin.trimEnd('/') + "/api" + path).openConnection() as HttpsURLConnection
        connection.instanceFollowRedirects = false
        connection.connectTimeout = 15000; connection.readTimeout = 30000
        credential?.let { connection.setRequestProperty("Authorization", "Bearer $it") }
        try {
            if (body != null) { connection.requestMethod = "POST"; connection.doOutput = true; connection.setRequestProperty("Content-Type", "application/json"); connection.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) } }
            require(connection.responseCode in 200..299)
            val bytes = connection.inputStream.use { input ->
                val output = java.io.ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                while (output.size() <= 1024 * 1024) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    output.write(buffer, 0, count)
                }
                output.toByteArray()
            }
            require(bytes.size <= 1024 * 1024)
            return JSONObject(String(bytes, Charsets.UTF_8))
        } finally { connection.disconnect() }
    }

    private fun pairDevice(origin: String, code: String): String {
        require(Regex("^[A-Za-z0-9]{6}$").matches(code)) { "Enter the current six-character pairing code." }
        val response = request(origin, "/helpers/pair", JSONObject().put("code", code).put("platform", "android"))
        val config = JSONObject().put("server", origin.trimEnd('/')).put("credential", response.getString("credential"))
        try { savePairing(config) } catch (error: Exception) { request(origin, "/helpers/unpair", JSONObject(), config.getString("credential")); throw error }
        pairing = config
        return "Paired. Checks run when you tap Check and submit."
    }

    private fun runChecks(): String {
        val p = pairing ?: error("Pair first")
        val origin = p.getString("server"); val credential = p.getString("credential")
        request(origin, "/helpers/jobs", JSONObject(), credential)
        val response = request(origin, "/helpers/jobs/next", credential = credential)
        if (response.isNull("job")) return "No pending job. An interrupted job may need to time out before retrying."
        val job = response.getJSONObject("job")
        val ids = job.getJSONArray("check_ids")
        val expected = setOf("screen_lock", "os_version", "security_patch")
        val received = (0 until ids.length()).map { ids.getString(it) }
        require(received.size == expected.size && received.toSet() == expected)
        val started = Instant.now().toString()
        val results = JSONArray()
        val secure = getSystemService(KeyguardManager::class.java).isDeviceSecure
        for (id in received) {
            request(origin, "/helpers/jobs/${job.getString("id")}/progress", JSONObject().put("check_id", id), credential)
            val value = when (id) {
                "screen_lock" -> JSONObject().put("confirmed", secure)
                "os_version" -> JSONObject().put("version", Build.VERSION.RELEASE)
                else -> JSONObject().put("patch_date", Build.VERSION.SECURITY_PATCH)
            }
            results.put(JSONObject().put("check_id", id).put("observed", value).put("error_code", if (id == "security_patch" && Build.VERSION.SECURITY_PATCH.isBlank()) "unavailable" else ""))
        }
        request(origin, "/helpers/jobs/${job.getString("id")}/results", JSONObject().put("collected_at", started).put("helper_version", "android-0.1.0").put("results", results), credential)
        return "Submitted. Secure screen lock: $secure. Android ${Build.VERSION.RELEASE}. Reported patch: ${Build.VERSION.SECURITY_PATCH}. View the company evaluation on the website."
    }

    private fun key(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey("tinymagiq-pairing", null) as? SecretKey)?.let { return it }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder("tinymagiq-pairing", KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT).setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build())
        }.generateKey()
    }
    private fun savePairing(value: JSONObject) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key()) }
        val encrypted = cipher.doFinal(value.toString().toByteArray(Charsets.UTF_8))
        check(getSharedPreferences("pairing", MODE_PRIVATE).edit().putString("iv", Base64.encodeToString(cipher.iv, Base64.NO_WRAP)).putString("data", Base64.encodeToString(encrypted, Base64.NO_WRAP)).commit())
    }
    private fun readPairing(): JSONObject? {
        val prefs = getSharedPreferences("pairing", MODE_PRIVATE)
        val data = prefs.getString("data", null) ?: return null
        val iv = prefs.getString("iv", null) ?: return null
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, Base64.decode(iv, Base64.NO_WRAP))) }
        return JSONObject(String(cipher.doFinal(Base64.decode(data, Base64.NO_WRAP)), Charsets.UTF_8))
    }
    override fun onDestroy() { worker.shutdown(); super.onDestroy() }
}
