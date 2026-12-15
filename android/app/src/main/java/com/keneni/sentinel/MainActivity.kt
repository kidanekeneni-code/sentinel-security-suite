package com.keneni.sentinel

import android.Manifest
import android.app.Activity
import android.app.ActivityManager
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Color
import android.hardware.usb.UsbManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.net.wifi.WifiManager
import android.os.BatteryManager
import android.os.Build
import android.os.Bundle
import android.os.StatFs
import android.provider.OpenableColumns
import android.provider.Settings
import android.view.View
import android.webkit.JavascriptInterface
import android.webkit.WebView
import android.webkit.WebViewClient
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest

/**
 * Sentinel Android shell: the shared UI (assets, copied from ../../app)
 * in a WebView, plus the SentinelNative bridge returning real device
 * data as JSON. Values Android does not expose are JSON null and the UI
 * shows "Not available". Sentinel never invents measurements.
 */
class MainActivity : Activity() {

    private lateinit var webView: WebView
    private var pendingPermissionCallback = false

    companion object {
        private const val REQ_SCAN = 4101
        private const val REQ_PERMISSIONS = 4102
        private val RISKY = mapOf(
            "android.permission.READ_SMS" to "Reads your SMS messages",
            "android.permission.SEND_SMS" to "Sends SMS messages",
            "android.permission.READ_CONTACTS" to "Reads your contacts",
            "android.permission.ACCESS_FINE_LOCATION" to "Precise location",
            "android.permission.ACCESS_BACKGROUND_LOCATION" to "Location in background",
            "android.permission.RECORD_AUDIO" to "Uses the microphone",
            "android.permission.CAMERA" to "Uses the camera",
            "android.permission.READ_CALL_LOG" to "Reads call history",
            "android.permission.SYSTEM_ALERT_WINDOW" to "Draws over other apps",
            "android.permission.REQUEST_INSTALL_PACKAGES" to "Installs other apps",
            "android.permission.BIND_ACCESSIBILITY_SERVICE" to "Accessibility control",
            "android.permission.QUERY_ALL_PACKAGES" to "Sees all installed apps"
        )
        private const val EICAR_SHA256 =
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = Color.parseColor("#F1F1EF")
        window.navigationBarColor = Color.parseColor("#F1F1EF")
        @Suppress("DEPRECATION")
        window.decorView.systemUiVisibility = View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR

        webView = WebView(this)
        webView.settings.javaScriptEnabled = true
        webView.settings.domStorageEnabled = true
        webView.settings.allowFileAccess = true
        webView.settings.allowContentAccess = true
        webView.webViewClient = WebViewClient()
        webView.addJavascriptInterface(Bridge(), "SentinelNative")
        setContentView(webView)
        webView.loadUrl("file:///android_asset/index.html")
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        if (webView.canGoBack()) webView.goBack() else super.onBackPressed()
    }

    private fun callback(json: JSONObject) {
        runOnUiThread {
            webView.evaluateJavascript(
                "window.__sentinelCallback(" + JSONObject.quote(json.toString()) + ")", null
            )
        }
    }

    private fun hasPermission(permission: String): Boolean =
        checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED

    // ---------------- bridge ----------------
    inner class Bridge {

        @JavascriptInterface
        fun getOverview(): String = overview().toString()

        @JavascriptInterface
        fun getApps(): String = apps().toString()

        @JavascriptInterface
        fun scanFilePicker() {
            runOnUiThread {
                val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                    addCategory(Intent.CATEGORY_OPENABLE)
                    type = "*/*"
                }
                @Suppress("DEPRECATION")
                startActivityForResult(intent, REQ_SCAN)
            }
        }

        @JavascriptInterface
        fun requestPermissions(which: String) {
            val wanted = mutableListOf<String>()
            if (Build.VERSION.SDK_INT >= 31) {
                wanted += Manifest.permission.BLUETOOTH_CONNECT
                wanted += Manifest.permission.BLUETOOTH_SCAN
            }
            if (which == "all" && Build.VERSION.SDK_INT >= 33) {
                wanted += "android.permission.NEARBY_WIFI_DEVICES"
            }
            val missing = wanted.filter { !hasPermission(it) }
            if (missing.isEmpty()) {
                callback(JSONObject().put("denied", false))
                return
            }
            pendingPermissionCallback = true
            runOnUiThread { requestPermissions(missing.toTypedArray(), REQ_PERMISSIONS) }
        }

        @JavascriptInterface
        fun openSettings(guideId: String): String {
            val action = when (guideId) {
                "bluetooth-fail", "pairing-rejected" -> Settings.ACTION_BLUETOOTH_SETTINGS
                "wifi-weak", "wifi-unsafe" -> Settings.ACTION_WIFI_SETTINGS
                "hotspot-problem" -> Settings.ACTION_WIRELESS_SETTINGS
                "storage-full" -> Settings.ACTION_INTERNAL_STORAGE_SETTINGS
                "battery-hot" -> Settings.ACTION_BATTERY_SAVER_SETTINGS
                else -> Settings.ACTION_APPLICATION_DETAILS_SETTINGS
            }
            try {
                val intent = Intent(action)
                if (action == Settings.ACTION_APPLICATION_DETAILS_SETTINGS) {
                    intent.data = Uri.parse("package:$packageName")
                }
                startActivity(intent)
            } catch (e: Exception) {
                try { startActivity(Intent(Settings.ACTION_SETTINGS)) } catch (_: Exception) {}
            }
            return JSONObject().put("opened", true).toString()
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != REQ_SCAN) return
        val uri = data?.data
        if (resultCode != RESULT_OK || uri == null) {
            callback(JSONObject().put("cancelled", true))
            return
        }
        Thread {
            try {
                callback(scanUri(uri))
            } catch (e: Exception) {
                callback(JSONObject().put("error", e.message ?: "Scan failed"))
            }
        }.start()
    }

    override fun onRequestPermissionsResult(
        requestCode: Int, permissions: Array<out String>, grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_PERMISSIONS && pendingPermissionCallback) {
            pendingPermissionCallback = false
            val denied = grantResults.any { it != PackageManager.PERMISSION_GRANTED }
            callback(JSONObject().put("denied", denied))
        }
    }

    // ---------------- real device data ----------------
    private fun overview(): JSONObject {
        val root = JSONObject()
        root.put("platform", "android")
        root.put("device", JSONObject()
            .put("name", Build.MODEL ?: "Android phone")
            .put("os", "Android " + Build.VERSION.RELEASE)
            .put("model", (Build.MANUFACTURER ?: "") + " " + (Build.MODEL ?: "")))
        root.put("health", health())
        root.put("usb", usbDevices())
        root.put("bluetooth", bluetooth())
        root.put("wifi", wifi())
        return root
    }

    private fun health(): JSONObject {
        val health = JSONObject()
        // Battery
        val batteryIntent = registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        if (batteryIntent != null) {
            val level = batteryIntent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
            val scale = batteryIntent.getIntExtra(BatteryManager.EXTRA_SCALE, -1)
            val status = batteryIntent.getIntExtra(BatteryManager.EXTRA_STATUS, -1)
            val temp = batteryIntent.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, Int.MIN_VALUE)
            val battery = JSONObject()
            if (level >= 0 && scale > 0) battery.put("percent", level * 100 / scale)
            else battery.put("percent", JSONObject.NULL)
            battery.put("charging",
                status == BatteryManager.BATTERY_STATUS_CHARGING ||
                status == BatteryManager.BATTERY_STATUS_FULL)
            if (temp != Int.MIN_VALUE) battery.put("temperatureC", temp / 10.0)
            else battery.put("temperatureC", JSONObject.NULL)
            health.put("battery", battery)
        } else health.put("battery", JSONObject.NULL)
        // Storage
        try {
            val stat = StatFs(filesDir.absolutePath)
            health.put("storage", JSONObject()
                .put("total", stat.totalBytes).put("free", stat.availableBytes))
        } catch (e: Exception) { health.put("storage", JSONObject.NULL) }
        // Memory
        try {
            val am = getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
            val info = ActivityManager.MemoryInfo()
            am.getMemoryInfo(info)
            health.put("memory", JSONObject()
                .put("total", info.totalMem).put("available", info.availMem))
        } catch (e: Exception) { health.put("memory", JSONObject.NULL) }
        health.put("temperatureC", JSONObject.NULL)
        return health
    }

    private fun usbClassName(cls: Int): String = when (cls) {
        1 -> "Audio"; 2 -> "Communications"; 3 -> "Input (HID)"; 6 -> "Camera / imaging"
        7 -> "Printer"; 8 -> "Storage"; 9 -> "Hub"; 14 -> "Video"; 224 -> "Wireless"
        255 -> "Vendor specific"; else -> "USB device"
    }

    private fun usbDevices(): JSONArray {
        val result = JSONArray()
        val manager = getSystemService(Context.USB_SERVICE) as? UsbManager ?: return result
        val prefs = getSharedPreferences("sentinel", Context.MODE_PRIVATE)
        val present = mutableSetOf<String>()
        for ((_, device) in manager.deviceList) {
            val key = device.vendorId.toString() + ":" + device.productId + ":" + device.deviceName
            present.add(key)
            val wasPresent = prefs.getBoolean("usb.present.$key", false)
            val known = prefs.contains("usb.reconnects.$key")
            var reconnects = prefs.getInt("usb.reconnects.$key", 0)
            if (known && !wasPresent) reconnects += 1
            prefs.edit().putInt("usb.reconnects.$key", reconnects)
                .putBoolean("usb.present.$key", true).apply()
            result.put(JSONObject()
                .put("id", key)
                .put("name", device.productName ?: "USB device")
                .put("maker", device.manufacturerName ?: JSONObject.NULL)
                .put("vendorId", String.format("%04x", device.vendorId))
                .put("productId", String.format("%04x", device.productId))
                .put("type", usbClassName(device.deviceClass))
                .put("speedClass", JSONObject.NULL)
                .put("health", JSONObject.NULL)
                .put("charging", JSONObject.NULL)
                .put("storage", JSONObject.NULL)
                .put("reconnects", reconnects))
        }
        // Mark absent devices so a reappearance counts as a reconnect.
        val editor = prefs.edit()
        for ((k, _) in prefs.all) {
            if (k.startsWith("usb.present.")) {
                val key = k.removePrefix("usb.present.")
                if (key !in present) editor.putBoolean(k, false)
            }
        }
        editor.apply()
        return result
    }

    private fun bluetooth(): JSONObject {
        val result = JSONObject()
        val manager = getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        val adapter = manager?.adapter
        if (adapter == null) {
            return result.put("available", false).put("enabled", false)
                .put("devices", JSONArray()).put("reason", "No Bluetooth adapter on this phone")
        }
        result.put("available", true).put("enabled", adapter.isEnabled)
        val devices = JSONArray()
        val canRead = Build.VERSION.SDK_INT < 31 ||
            hasPermission(Manifest.permission.BLUETOOTH_CONNECT)
        if (canRead) {
            try {
                for (device in adapter.bondedDevices ?: emptySet()) {
                    devices.put(JSONObject()
                        .put("name", device.name ?: "Bluetooth device")
                        .put("address", device.address)
                        .put("paired", true)
                        .put("connected", JSONObject.NULL)
                        .put("signalDbm", JSONObject.NULL))
                }
            } catch (e: SecurityException) { /* permission raced; list stays empty */ }
        } else {
            result.put("reason", "Bluetooth permission not given yet — tap Allow Bluetooth check")
        }
        result.put("devices", devices)
        return result
    }

    private fun wifi(): JSONObject {
        val result = JSONObject()
            .put("connected", false).put("ssid", JSONObject.NULL)
            .put("signalDbm", JSONObject.NULL).put("security", JSONObject.NULL)
            .put("linkSpeedMbps", JSONObject.NULL).put("hotspot", JSONObject.NULL)
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val caps = cm.getNetworkCapabilities(cm.activeNetwork)
            val onWifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
            result.put("connected", onWifi)
            if (onWifi) {
                val wm = applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
                @Suppress("DEPRECATION")
                val info = wm.connectionInfo
                if (info != null) {
                    val ssid = info.ssid?.trim('"')
                    if (!ssid.isNullOrEmpty() && ssid != "<unknown ssid>") result.put("ssid", ssid)
                    if (info.rssi != 0 && info.rssi != -127) result.put("signalDbm", info.rssi)
                    if (info.linkSpeed > 0) result.put("linkSpeedMbps", info.linkSpeed)
                }
                // Security type from scan results, when Android allows it.
                try {
                    val ssid = result.optString("ssid")
                    val match = wm.scanResults?.firstOrNull { it.SSID == ssid }
                    if (match != null) {
                        val caps2 = match.capabilities ?: ""
                        result.put("security", when {
                            caps2.contains("WPA3") || caps2.contains("SAE") -> "WPA3"
                            caps2.contains("WPA2") -> "WPA2"
                            caps2.contains("WPA") -> "WPA"
                            caps2.contains("WEP") -> "WEP"
                            else -> "Open"
                        })
                    }
                } catch (e: SecurityException) { /* stays Not available */ }
            }
            // Hotspot state is not exposed to ordinary apps on modern Android.
            try {
                val wm = applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
                val method = wm.javaClass.getDeclaredMethod("isWifiApEnabled")
                method.isAccessible = true
                result.put("hotspot", method.invoke(wm) as Boolean)
            } catch (e: Exception) { /* stays Not available */ }
        } catch (e: Exception) { /* honest defaults above */ }
        return result
    }

    private fun apps(): JSONObject {
        val list = JSONArray()
        try {
            val pm = packageManager
            @Suppress("DEPRECATION")
            val installed = pm.getInstalledApplications(PackageManager.GET_META_DATA)
            val sorted = installed.sortedBy {
                if (it.flags and ApplicationInfo.FLAG_SYSTEM != 0) 1 else 0
            }
            for (app in sorted) {
                val perms = try {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(app.packageName, PackageManager.GET_PERMISSIONS)
                        .requestedPermissions?.toList() ?: emptyList()
                } catch (e: Exception) { emptyList() }
                list.put(JSONObject()
                    .put("name", pm.getApplicationLabel(app).toString())
                    .put("package", app.packageName)
                    .put("system", app.flags and ApplicationInfo.FLAG_SYSTEM != 0)
                    .put("permissions", JSONArray(perms)))
            }
            return JSONObject().put("available", true).put("apps", list)
        } catch (e: Exception) {
            return JSONObject().put("available", false).put("apps", list)
                .put("reason", "Android did not allow the app list: " + (e.message ?: "unknown"))
        }
    }

    // ---------------- scan ----------------
    private fun scanUri(uri: Uri): JSONObject {
        var name = "file"
        var size = -1L
        contentResolver.query(uri, null, null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (nameIdx >= 0) name = cursor.getString(nameIdx) ?: name
                if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) size = cursor.getLong(sizeIdx)
            }
        }
        val digest = MessageDigest.getInstance("SHA-256")
        var head = ByteArray(0)
        var counted = 0L
        var tempApk: File? = null
        val isApk = name.lowercase().endsWith(".apk")
        val tempOut = if (isApk) {
            tempApk = File(cacheDir, "scan-" + System.currentTimeMillis() + ".apk")
            tempApk.outputStream()
        } else null
        contentResolver.openInputStream(uri)?.use { input ->
            val buffer = ByteArray(1024 * 1024)
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                if (head.isEmpty()) head = buffer.copyOf(minOf(read, 8))
                digest.update(buffer, 0, read)
                tempOut?.write(buffer, 0, read)
                counted += read
            }
        } ?: throw IllegalStateException("File cannot be read")
        tempOut?.close()
        if (size < 0) size = counted
        val sha = digest.digest().joinToString("") { "%02x".format(it) }
        val type = when {
            isApk -> "Android APK"
            head.startsWith(byteArrayOf(0x7f, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte())) -> "Linux executable"
            head.startsWith("MZ".toByteArray()) -> "Windows executable"
            head.startsWith("PK\u0003\u0004".toByteArray(Charsets.ISO_8859_1)) -> "ZIP archive"
            head.startsWith("%PDF".toByteArray()) -> "PDF document"
            else -> "File"
        }
        val exts = name.split(".").drop(1).map { "." + it.lowercase() }
        val ext = exts.lastOrNull() ?: ""
        val execExts = setOf(".exe", ".dll", ".bat", ".cmd", ".sh", ".msi", ".scr", ".com", ".ps1", ".vbs", ".jar")
        val docExts = setOf(".pdf", ".doc", ".docx", ".jpg", ".jpeg", ".png", ".gif", ".txt", ".mp3", ".mp4")
        val traits = JSONArray()
        if (exts.size >= 2 && exts[exts.size - 2] in docExts && ext in execExts)
            traits.put("Double extension disguise (" + exts[exts.size - 2] + ext + ")")
        if (ext in docExts && (type.contains("executable") || type == "Script"))
            traits.put("Executable content with a document/image extension")
        if (ext in execExts)
            traits.put("Executable file type ($ext) — only run it if you trust the source")

        var apkJson: Any = JSONObject.NULL
        if (isApk && tempApk != null) {
            apkJson = apkInfo(tempApk)
            val riskyCount = (apkJson as? JSONObject)?.optJSONArray("risky")?.length() ?: 0
            if (riskyCount > 0) traits.put("APK asks for $riskyCount risky permission(s)")
            tempApk.delete()
        }
        return JSONObject()
            .put("name", name).put("size", size).put("type", type)
            .put("sha256", sha)
            .put("knownHash", sha == EICAR_SHA256)
            .put("traits", traits)
            .put("apk", apkJson)
    }

    private fun ByteArray.startsWith(prefix: ByteArray): Boolean {
        if (size < prefix.size) return false
        for (i in prefix.indices) if (this[i] != prefix[i]) return false
        return true
    }

    private fun apkInfo(file: File): JSONObject {
        val info = JSONObject()
            .put("package", JSONObject.NULL).put("version", JSONObject.NULL)
            .put("signer", JSONObject.NULL)
            .put("permissions", JSONArray()).put("risky", JSONArray())
        try {
            val flags = PackageManager.GET_PERMISSIONS or
                if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else 0
            @Suppress("DEPRECATION")
            val pkg = packageManager.getPackageArchiveInfo(file.absolutePath, flags)
                ?: return info
            info.put("package", pkg.packageName ?: JSONObject.NULL)
            info.put("version", pkg.versionName ?: JSONObject.NULL)
            val perms = pkg.requestedPermissions?.toList() ?: emptyList()
            info.put("permissions", JSONArray(perms))
            val risky = JSONArray()
            for (p in perms) RISKY[p]?.let {
                risky.put(JSONObject().put("permission", p).put("label", it))
            }
            info.put("risky", risky)
            if (Build.VERSION.SDK_INT >= 28) {
                val cert = pkg.signingInfo?.apkContentsSigners?.firstOrNull()
                if (cert != null) {
                    val sha = MessageDigest.getInstance("SHA-256").digest(cert.toByteArray())
                        .joinToString("") { "%02x".format(it) }
                    info.put("signer", "SHA-256 " + sha.take(32) + "…")
                }
            }
        } catch (e: Exception) { /* fields stay Not available */ }
        return info
    }
}
