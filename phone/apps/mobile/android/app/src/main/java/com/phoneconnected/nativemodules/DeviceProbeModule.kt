package com.phoneconnected.nativemodules

import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.os.Build
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_WEAK
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import android.app.ActivityManager
import android.os.Environment
import android.os.StatFs
import android.os.SystemClock
import com.facebook.react.bridge.Arguments

/**
 * OS patch level, root indicators, developer options, encryption, lock screen,
 * and biometric checks — see docs/technical-design.md section 3.1 (Native Modules).
 */
class DeviceProbeModule(reactContext: ReactApplicationContext) :
    ReactContextBaseJavaModule(reactContext) {

    override fun getName(): String = "DeviceProbe"

    @ReactMethod
    fun collect(promise: Promise) {
        try {
            val findings = listOf(
                securityPatchFinding(),
                rootIndicatorFinding(),
                developerOptionsFinding(),
                encryptionFinding(),
                screenLockFinding(),
                biometricFinding(),
            )
            promise.resolve(findingsArray(findings))
        } catch (e: Exception) {
            promise.reject("DEVICE_PROBE_FAILED", e)
        }
    }

    /** Facts for the Device page: model, system, storage, memory, time since restart. */
    @ReactMethod
    fun info(promise: Promise) {
        try {
            val stat = StatFs(Environment.getDataDirectory().path)
            val memory = ActivityManager.MemoryInfo().also {
                (reactApplicationContext.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager).getMemoryInfo(it)
            }
            promise.resolve(
                Arguments.createMap().apply {
                    putString("manufacturer", Build.MANUFACTURER.replaceFirstChar { it.uppercase() })
                    putString("model", Build.MODEL)
                    putString("osName", "Android")
                    putString("osVersion", "${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})")
                    Build.VERSION.SECURITY_PATCH?.let { putString("securityPatch", it) }
                    putDouble("storageTotal", stat.totalBytes.toDouble())
                    putDouble("storageFree", stat.availableBytes.toDouble())
                    putDouble("memoryTotal", memory.totalMem.toDouble())
                    putDouble("memoryFree", memory.availMem.toDouble())
                    putDouble("uptimeMs", SystemClock.elapsedRealtime().toDouble())
                },
            )
        } catch (e: Exception) {
            promise.reject("DEVICE_INFO_FAILED", e)
        }
    }

    private fun securityPatchFinding(): com.facebook.react.bridge.WritableMap {
        val patchLevel = Build.VERSION.SECURITY_PATCH ?: "unknown"
        val isRecent = isPatchLevelRecent(patchLevel)
        return finding(
            id = "device.security_patch",
            category = Category.DEVICE,
            severity = if (isRecent) Severity.INFO else Severity.MEDIUM,
            passed = isRecent,
            title = "Security patch level",
            detail = "Device security patch: $patchLevel",
            recommendation = if (isRecent) "" else "Install the latest system update.",
        )
    }

    private fun isPatchLevelRecent(patchLevel: String): Boolean {
        // Patch strings are "YYYY-MM-DD"; flag anything older than ~120 days as stale.
        return try {
            val parts = patchLevel.split("-").map { it.toInt() }
            val patchMillis = java.util.GregorianCalendar(parts[0], parts[1] - 1, parts[2]).timeInMillis
            val ageDays = (System.currentTimeMillis() - patchMillis) / (1000 * 60 * 60 * 24)
            ageDays in 0..120
        } catch (e: Exception) {
            false
        }
    }

    private fun rootIndicatorFinding(): com.facebook.react.bridge.WritableMap {
        // Same check as AdminProbe, so the score and the admin timeline agree.
        val indicators = rootIndicators()
        val rooted = indicators.isNotEmpty()

        return finding(
            id = "device.root_indicators",
            category = Category.DEVICE,
            severity = if (rooted) Severity.CRITICAL else Severity.INFO,
            passed = !rooted,
            title = "Root indicators",
            detail = if (rooted) "Found indicators of root access: ${indicators.joinToString()}" else "No root indicators detected",
            recommendation = if (rooted) "A rooted device significantly weakens the OS security model. Un-root or use a dedicated device for sensitive work." else "",
        )
    }

    private fun developerOptionsFinding(): com.facebook.react.bridge.WritableMap {
        val context = reactApplicationContext
        val devEnabled = android.provider.Settings.Global.getInt(
            context.contentResolver,
            android.provider.Settings.Global.DEVELOPMENT_SETTINGS_ENABLED,
            0,
        ) == 1
        val adbEnabled = android.provider.Settings.Global.getInt(
            context.contentResolver,
            android.provider.Settings.Global.ADB_ENABLED,
            0,
        ) == 1
        val flagged = devEnabled || adbEnabled

        return finding(
            id = "device.developer_options",
            category = Category.DEVICE,
            severity = if (flagged) Severity.LOW else Severity.INFO,
            passed = !flagged,
            title = "Developer options / USB debugging",
            detail = "Developer options: $devEnabled, USB debugging: $adbEnabled",
            recommendation = if (flagged) "Disable developer options and USB debugging when not actively developing." else "",
        )
    }

    private fun encryptionFinding(): com.facebook.react.bridge.WritableMap {
        val dpm = reactApplicationContext.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        val status = dpm.storageEncryptionStatus
        val encrypted = status == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE ||
            status == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER

        return finding(
            id = "device.encryption",
            category = Category.DEVICE,
            severity = if (encrypted) Severity.INFO else Severity.HIGH,
            passed = encrypted,
            title = "Storage encryption",
            detail = if (encrypted) "Device storage is encrypted" else "Device storage encryption is not active",
            recommendation = if (encrypted) "" else "Enable device encryption in Settings > Security.",
        )
    }

    private fun screenLockFinding(): com.facebook.react.bridge.WritableMap {
        val keyguard = reactApplicationContext.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        val secure = keyguard.isDeviceSecure

        return finding(
            id = "device.screen_lock",
            category = Category.DEVICE,
            severity = if (secure) Severity.INFO else Severity.HIGH,
            passed = secure,
            title = "Screen lock",
            detail = if (secure) "A secure screen lock (PIN/pattern/password/biometric) is set" else "No secure screen lock is set",
            recommendation = if (secure) "" else "Set a PIN, pattern, or password screen lock.",
        )
    }

    private fun biometricFinding(): com.facebook.react.bridge.WritableMap {
        val manager = BiometricManager.from(reactApplicationContext)
        val canAuthenticate = manager.canAuthenticate(BIOMETRIC_STRONG or BIOMETRIC_WEAK)
        val available = canAuthenticate == BiometricManager.BIOMETRIC_SUCCESS

        return finding(
            id = "device.biometric",
            category = Category.DEVICE,
            severity = Severity.INFO,
            passed = available,
            title = "Biometric authentication",
            detail = if (available) "Biometric authentication is available and enrolled" else "Biometric authentication is not available or not enrolled",
            recommendation = if (available) "" else "Consider enrolling a fingerprint or face unlock for stronger authentication.",
        )
    }
}
