package com.superpay.merchant

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.widget.*
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.util.UUID

class MainActivity : Activity() {
    private val baseUrl = "https://swappaykassma-git-preview-staff-company-verification-siteseva.vercel.app"
    private val prefs by lazy { getSharedPreferences("paykassma_session", MODE_PRIVATE) }
    private lateinit var userId: EditText
    private lateinit var password: EditText
    private lateinit var status: TextView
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
            textSize = 24f
        })
        root.addView(TextView(this).apply {
            text = "Sign in with your Paykassma Merchant account. After Notification Access is enabled, Paykassma reads payment push notifications from all supported apps together: Google Pay, PhonePe, BharatPe and Paytm Business. SMS access is not required."
            textSize = 14f
        })
        userId = EditText(this).apply {
            hint = "Merchant User ID"
            isSingleLine = true
        }
        password = EditText(this).apply {
            hint = "Password"
            inputType = 129
            isSingleLine = true
        }
        root.addView(userId)
        root.addView(password)
        root.addView(Button(this).apply {
            text = "Merchant Login"
            setOnClickListener { login() }
        })
        root.addView(Button(this).apply {
            text = "Enable Push Notification Access"
            setOnClickListener {
                startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
            }
        })
        root.addView(Button(this).apply {
            text = "Open Paykassma Dashboard"
            setOnClickListener {
                startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("$baseUrl/login.html")))
            }
        })
        status = TextView(this).apply {
            textSize = 14f
            setPadding(0, 18, 0, 0)
        }
        root.addView(status)
        setContentView(ScrollView(this).apply { addView(root) })
        if (prefs.getString("token", null) != null) {
            userId.setText(prefs.getString("user_id", ""))
            status.text = "Merchant session saved. Enable Push Notification Access if it is not already enabled."
        } else {
            status.text = "Sign in to connect this phone to your Merchant account."
        }
    }

    private fun login() {
        val id = userId.text.toString().trim()
        val pass = password.text.toString()
        if (id.isBlank() || pass.isBlank()) {
            status.text = "Enter your Merchant User ID and password."
            return
        }
        status.text = "Signing in…"
        Thread {
            try {
                val response = request("/api/login", JSONObject()
                    .put("user_id", id)
                    .put("password", pass)
                    .put("login_type", "standard"))
                val user = response.optJSONObject("user")
                if (!response.optBoolean("ok") || user == null) {
                    throw Exception(response.optString("message", "Login failed"))
                }
                if (user.optString("role") != "MERCHANT") {
                    throw Exception("This app accepts Merchant accounts only.")
                }
                prefs.edit()
                    .putString("token", response.getString("token"))
                    .putString("user_id", user.optString("user_id", id))
                    .apply()
                runOnUiThread {
                    password.text.clear()
                    status.text = "Merchant login successful. Push notifications from all four supported apps can now be monitored after Android Notification Access is enabled."
                }
            } catch (e: Exception) {
                runOnUiThread { status.text = e.message ?: "Login failed." }
            }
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
        val deviceId = prefs.getString("device_id", null) ?: UUID.randomUUID().toString().also {
            prefs.edit().putString("device_id", it).apply()
        }
        Thread {
            try {
                request("/api/device-events", JSONObject()
                    .put("action", "heartbeat")
                    .put("device_id", deviceId)
                    .put("device_model", "${Build.MANUFACTURER} ${Build.MODEL}".take(120))
                    .put("app_version", "1.1.0"), token)
            } catch (_: Exception) {
                // Dashboard marks the device offline when heartbeats stop.
            }
        }.start()
    }

    private fun request(path: String, body: JSONObject, token: String? = null): JSONObject {
        val connection = (URL(baseUrl + path).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 15000
            readTimeout = 15000
            doOutput = true
            setRequestProperty("Content-Type", "application/json")
            if (!token.isNullOrBlank()) setRequestProperty("Authorization", "Bearer $token")
        }
        try {
            connection.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
            val stream = if (connection.responseCode in 200..299) connection.inputStream else connection.errorStream
            val text = stream.bufferedReader().use { it.readText() }
            return JSONObject(text)
        } finally {
            connection.disconnect()
        }
    }
}
