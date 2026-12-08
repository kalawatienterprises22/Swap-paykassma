package com.superpay.merchant

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.text.InputType
import android.widget.*
import android.view.View
import android.widget.AdapterView
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.util.UUID

class MainActivity : Activity() {
    private val baseUrl = "https://swappaykassma-git-preview-staff-company-verification-siteseva.vercel.app"
    private val prefs by lazy { getSharedPreferences("paykassma_session", MODE_PRIVATE) }
    private lateinit var userId: EditText
    private lateinit var password: EditText
    private lateinit var mfaCode: EditText
    private lateinit var loginButton: Button
    private var mfaChallenge: String = ""
    private lateinit var deviceName: EditText
    private lateinit var status: TextView
    private lateinit var dashboardButton: Button
    private lateinit var accountSpinner: Spinner
    private var accountItems: List<JSONObject> = emptyList()
    private var suppressAccountSelection = false
    private val heartbeatHandler = Handler(Looper.getMainLooper())
    private val heartbeatTask = object : Runnable {
        override fun run() {
            sendHeartbeat()
            heartbeatHandler.postDelayed(this, 60_000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(24, 28, 24, 24)
        }
        root.addView(TextView(this).apply {
            text = "Paykassma Merchant"
            textSize = 25f
        })
        root.addView(TextView(this).apply {
            text = "One APK for all your phones. Each phone is registered separately, while payments are posted only to the Merchant account signed in on that phone. Push notifications from Google Pay, PhonePe, BharatPe and Paytm Business are monitored together. SMS access is not required."
            textSize = 14f
            setPadding(0, 10, 0, 14)
        })
        root.addView(TextView(this).apply { text = "This phone's name"; textSize = 13f })
        deviceName = EditText(this).apply {
            hint = "Example: Shop 1 / Counter 2"
            isSingleLine = true
            setText(prefs.getString("device_name", defaultDeviceName()))
        }
        root.addView(deviceName)
        root.addView(Button(this).apply {
            text = "Save Phone Name"
            setOnClickListener {
                val label = deviceName.text.toString().trim().ifBlank { defaultDeviceName() }.take(80)
                prefs.edit().putString("device_name", label).apply()
                status.text = "This phone is saved as: $label"
                sendHeartbeat()
            }
        })
        root.addView(TextView(this).apply {
            text = "Payment Account assigned to this phone"
            textSize = 13f
            setPadding(0, 14, 0, 4)
        })
        accountSpinner = Spinner(this)
        root.addView(accountSpinner)
        root.addView(Button(this).apply {
            text = "Refresh Approved Payment Accounts"
            setOnClickListener { loadAccounts() }
        })
        root.addView(Button(this).apply {
            text = "Unlink Payment Account from This Phone"
            setOnClickListener { unlinkPaymentAccount() }
        })
        accountSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onNothingSelected(parent: AdapterView<*>?) {}
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                if (suppressAccountSelection || position <= 0 || position - 1 !in accountItems.indices) return
                val selected = accountItems[position - 1]
                val accountId = selected.optString("id")
                if (accountId.isBlank()) return
                if (accountId != prefs.getString("account_id", null)) {
                    linkPaymentAccount(selected)
                }
            }
        }
        root.addView(TextView(this).apply {
            text = "Merchant account login"
            textSize = 13f
            setPadding(0, 12, 0, 0)
        })
        userId = EditText(this).apply { hint = "Merchant User ID"; isSingleLine = true }
        password = EditText(this).apply { hint = "Password"; inputType = 129; isSingleLine = true }
        root.addView(userId)
        root.addView(password)
        mfaCode = EditText(this).apply {
            hint = "6-digit authenticator or recovery code"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS
            isSingleLine = true
            visibility = View.GONE
        }
        root.addView(mfaCode)
        loginButton = Button(this).apply {
            text = "Merchant Login"
            setOnClickListener { if (mfaChallenge.isNotBlank()) verifyMerchantMfa() else login() }
        }
        root.addView(loginButton)
        dashboardButton = Button(this).apply {
            text = "Open Merchant Dashboard"
            setOnClickListener { openDashboard() }
            isEnabled = !prefs.getString("token", null).isNullOrBlank()
        }
        root.addView(dashboardButton)
        root.addView(Button(this).apply {
            text = "Enable Push Notification Access"
            setOnClickListener { startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)) }
        })
        root.addView(Button(this).apply {
            text = "Logout This Phone"
            setOnClickListener {
                prefs.edit().remove("token").remove("user_id").apply()
                dashboardButton.isEnabled = false
                status.text = "This phone is logged out. Its device identity is retained. Sign in with the correct Merchant account."
            }
        })
        status = TextView(this).apply { textSize = 14f; setPadding(0, 18, 0, 0) }
        root.addView(status)
        setContentView(ScrollView(this).apply { addView(root) })
        if (prefs.getString("token", null) != null) {
            userId.setText(prefs.getString("user_id", ""))
            loadAccounts()
            status.text = "Signed in as Merchant ${prefs.getString("user_id", "")}. Dashboard is ready. Enable Android Notification Access to read payment push notifications."
        } else {
            status.text = "Sign in with the Merchant account whose balance should be debited on this phone."
        }
    }

    private fun defaultDeviceName(): String = "${Build.MANUFACTURER} ${Build.MODEL}".trim().take(80)

    private fun login() {
        val id = userId.text.toString().trim()
        val pass = password.text.toString()
        val phoneLabel = deviceName.text.toString().trim().ifBlank { defaultDeviceName() }.take(80)
        if (id.isBlank() || pass.isBlank()) { status.text = "Enter your Merchant User ID and password."; return }
        status.text = "Signing in…"
        Thread {
            try {
                val response = request("/api/login", JSONObject().put("user_id", id).put("password", pass).put("login_type", "standard"))
                if (response.optBoolean("mfa_required")) {
                    mfaChallenge = response.optString("challenge_token")
                    if (mfaChallenge.isBlank()) throw Exception("Security challenge is missing. Please try again.")
                    runOnUiThread {
                        mfaCode.visibility = View.VISIBLE
                        loginButton.text = "Verify 2-Step Code"
                        status.text = "Password verified. Enter your 6-digit authenticator code or one unused recovery code."
                        mfaCode.requestFocus()
                    }
                    return@Thread
                }
                val user = response.optJSONObject("user")
                if (!response.optBoolean("ok") || user == null) throw Exception(response.optString("message", "Login failed"))
                if (user.optString("role") != "MERCHANT") throw Exception("This app accepts Merchant accounts only.")
                finishMerchantLogin(response, user, id, phoneLabel)
            } catch (e: Exception) { runOnUiThread { status.text = e.message ?: "Login failed." } }
        }.start()
    }

    private fun verifyMerchantMfa() {
        val code = mfaCode.text.toString().trim()
        if (code.isBlank()) { status.text = "Enter your authenticator or recovery code."; return }
        status.text = "Verifying two-step code…"
        Thread {
            try {
                val response = request("/api/login", JSONObject()
                    .put("login_type", "merchant_2fa_verify")
                    .put("challenge_token", mfaChallenge)
                    .put("code", code))
                val user = response.optJSONObject("user")
                if (!response.optBoolean("ok") || user == null) throw Exception(response.optString("message", "Verification failed"))
                if (user.optString("role") != "MERCHANT") throw Exception("This app accepts Merchant accounts only.")
                val id = user.optString("user_id", userId.text.toString().trim())
                val phoneLabel = deviceName.text.toString().trim().ifBlank { defaultDeviceName() }.take(80)
                finishMerchantLogin(response, user, id, phoneLabel)
            } catch (e: Exception) { runOnUiThread {
                status.text = e.message ?: "Verification failed."
                if ((e.message ?: "").contains("expired", true) || (e.message ?: "").contains("sign in again", true)) {
                    mfaChallenge = ""
                    mfaCode.text.clear()
                    mfaCode.visibility = View.GONE
                    loginButton.text = "Merchant Login"
                }
            } }
        }.start()
    }

    private fun finishMerchantLogin(response: JSONObject, user: JSONObject, id: String, phoneLabel: String) {
        val previousUser = prefs.getString("user_id", null)
        val editor = prefs.edit()
        if (previousUser != null && !previousUser.equals(user.optString("user_id", id), true)) editor.remove("account_id")
        editor
            .putString("token", response.getString("token"))
            .putString("user_id", user.optString("user_id", id))
            .putString("device_id", prefs.getString("device_id", null) ?: UUID.randomUUID().toString())
            .putString("device_name", phoneLabel)
            .apply()
        mfaChallenge = ""
        runOnUiThread {
            password.text.clear()
            mfaCode.text.clear()
            mfaCode.visibility = View.GONE
            loginButton.text = "Merchant Login"
            dashboardButton.isEnabled = true
            status.text = "Login successful. This phone is registered separately as ${prefs.getString("device_name", "")}. Payments here will debit Merchant account ${user.optString("user_id", id)}."
            sendHeartbeat()
            loadAccounts()
        }
    }

    private fun openDashboard() {
        val token = prefs.getString("token", null)
        if (token.isNullOrBlank()) { status.text = "Please sign in to your Merchant account first."; return }
        status.text = "Creating secure dashboard link…"
        Thread {
            try {
                val response = request("/api/login", JSONObject().put("login_type", "app_dashboard_ticket"), token)
                if (!response.optBoolean("ok")) throw Exception(response.optString("message", "Unable to open dashboard"))
                val link = response.getString("url")
                runOnUiThread {
                    startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(link)))
                    status.text = "Opening your signed-in Merchant Dashboard in the browser."
                }
            } catch (e: Exception) { runOnUiThread { status.text = e.message ?: "Unable to open Merchant Dashboard." } }
        }.start()
    }

    override fun onResume() {
        super.onResume()
        heartbeatHandler.removeCallbacks(heartbeatTask)
        heartbeatHandler.post(heartbeatTask)
    }
    override fun onPause() {
        heartbeatHandler.removeCallbacks(heartbeatTask)
        super.onPause()
    }

    private fun sendHeartbeat() {
        val token = prefs.getString("token", null) ?: return
        val deviceId = prefs.getString("device_id", null) ?: UUID.randomUUID().toString().also { prefs.edit().putString("device_id", it).apply() }
        val label = prefs.getString("device_name", defaultDeviceName()) ?: defaultDeviceName()
        Thread {
            try {
                request("/api/device-events", JSONObject()
                    .put("action", "heartbeat").put("device_id", deviceId).put("device_name", label)
                    .put("account_id", prefs.getString("account_id", null))
                    .put("device_model", "${Build.MANUFACTURER} ${Build.MODEL}".take(120))
                    .put("app_version", "0.3.0"), token)
            } catch (_: Exception) { }
        }.start()
    }

    private fun linkPaymentAccount(selected: JSONObject) {
        val token = prefs.getString("token", null) ?: run {
            status.text = "Please sign in before assigning a payment account."
            return
        }
        val accountId = selected.optString("id")
        val deviceId = prefs.getString("device_id", null) ?: UUID.randomUUID().toString().also {
            prefs.edit().putString("device_id", it).apply()
        }
        val label = prefs.getString("device_name", defaultDeviceName()) ?: defaultDeviceName()
        status.text = "Checking account availability and linking this phone…"
        Thread {
            try {
                val response = request("/api/device-events", JSONObject()
                    .put("action", "heartbeat")
                    .put("device_id", deviceId)
                    .put("device_name", label)
                    .put("account_id", accountId)
                    .put("device_model", "${Build.MANUFACTURER} ${Build.MODEL}".take(120))
                    .put("app_version", "0.3.0"), token)
                if (!response.optBoolean("ok")) throw Exception(response.optString("message", "Unable to assign this payment account"))
                prefs.edit().putString("account_id", accountId).apply()
                runOnUiThread {
                    status.text = "This phone is now linked to ${selected.optString("account_name")}."
                    loadAccounts()
                }
            } catch (e: Exception) {
                runOnUiThread {
                    val savedId = prefs.getString("account_id", null)
                    val savedIndex = accountItems.indexOfFirst { it.optString("id") == savedId }
                    suppressAccountSelection = true
                    accountSpinner.setSelection(if (savedIndex >= 0) savedIndex + 1 else 0)
                    suppressAccountSelection = false
                    status.text = e.message ?: "Unable to assign this payment account. Refresh and try again."
                    loadAccounts()
                }
            }
        }.start()
    }

    private fun unlinkPaymentAccount() {
        val token = prefs.getString("token", null) ?: return
        val deviceId = prefs.getString("device_id", null) ?: return
        val label = prefs.getString("device_name", defaultDeviceName()) ?: defaultDeviceName()
        status.text = "Unlinking payment account from this phone…"
        Thread {
            try {
                val response = request("/api/device-events", JSONObject()
                    .put("action", "heartbeat").put("device_id", deviceId).put("device_name", label)
                    .put("account_id", JSONObject.NULL)
                    .put("device_model", "${Build.MANUFACTURER} ${Build.MODEL}".take(120))
                    .put("app_version", "0.3.0"), token)
                if (!response.optBoolean("ok")) throw Exception(response.optString("message", "Could not unlink account"))
                prefs.edit().remove("account_id").apply()
                runOnUiThread {
                    status.text = "Payment account unlinked. It is now available for another phone."
                    loadAccounts()
                }
            } catch (e: Exception) {
                runOnUiThread { status.text = e.message ?: "Could not unlink payment account." }
            }
        }.start()
    }

    private fun loadAccounts() {
        val token = prefs.getString("token", null) ?: return
        val deviceId = prefs.getString("device_id", null) ?: UUID.randomUUID().toString().also { prefs.edit().putString("device_id", it).apply() }
        Thread {
            try {
                val response = requestGet("/api/device-events?my_accounts=1&device_id=" + Uri.encode(deviceId), token)
                if (!response.optBoolean("ok")) throw Exception(response.optString("message", "Unable to load payment accounts"))
                val array = response.optJSONArray("accounts") ?: JSONArray()
                val available = mutableListOf<JSONObject>()
                for (i in 0 until array.length()) {
                    val item = array.getJSONObject(i)
                    if (item.optBoolean("available")) available.add(item)
                }
                runOnUiThread {
                    accountItems = available
                    val labels = available.map { it.optString("account_name") + " · " + it.optString("provider_label") }
                    suppressAccountSelection = true
                    accountSpinner.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, listOf("Select payment account for this phone") + labels)
                    val savedId = prefs.getString("account_id", null)
                    val savedIndex = available.indexOfFirst { it.optString("id") == savedId }
                    if (savedIndex >= 0) accountSpinner.setSelection(savedIndex + 1) else accountSpinner.setSelection(0)
                    suppressAccountSelection = false
                    if (available.isEmpty()) {
                        status.text = "No free approved payment account is available. Add/approve accounts in Merchant Dashboard, or unassign an account from another phone."
                    } else if (savedIndex >= 0) {
                        status.text = "This phone is linked to " + available[savedIndex].optString("account_name") + "."
                    } else {
                        status.text = "Choose the approved payment account that belongs to this phone. One payment account can be assigned to one phone at a time."
                    }
                }
            } catch (e: Exception) {
                runOnUiThread { status.text = e.message ?: "Unable to load approved payment accounts." }
            }
        }.start()
    }

    private fun requestGet(path: String, token: String): JSONObject {
        val connection = (URL(baseUrl + path).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 15000
            readTimeout = 15000
            setRequestProperty("Authorization", "Bearer $token")
        }
        try {
            val stream = if (connection.responseCode in 200..299) connection.inputStream else connection.errorStream
            return JSONObject(stream.bufferedReader().use { it.readText() })
        } finally { connection.disconnect() }
    }

    private fun request(path: String, body: JSONObject, token: String? = null): JSONObject {
        val connection = (URL(baseUrl + path).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"; connectTimeout = 15000; readTimeout = 15000; doOutput = true
            setRequestProperty("Content-Type", "application/json")
            if (!token.isNullOrBlank()) setRequestProperty("Authorization", "Bearer $token")
        }
        try {
            connection.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
            val stream = if (connection.responseCode in 200..299) connection.inputStream else connection.errorStream
            return JSONObject(stream.bufferedReader().use { it.readText() })
        } finally { connection.disconnect() }
    }
}
