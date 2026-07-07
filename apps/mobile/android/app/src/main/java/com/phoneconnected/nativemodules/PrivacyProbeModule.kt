package com.phoneconnected.nativemodules

import android.content.pm.PackageManager
import android.content.pm.PackageManager.PackageInfoFlags
import android.os.Build
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import com.facebook.react.bridge.WritableMap

private val SENSITIVE_PERMISSIONS = mapOf(
    "android.permission.CAMERA" to "Camera",
    "android.permission.RECORD_AUDIO" to "Microphone",
    "android.permission.ACCESS_FINE_LOCATION" to "Precise location",
    "android.permission.ACCESS_BACKGROUND_LOCATION" to "Background location",
    "android.permission.READ_CONTACTS" to "Contacts",
    "android.permission.READ_CALENDAR" to "Calendar",
)

/**
 * Aggregates how many installed apps hold each security-sensitive permission —
 * see docs/technical-design.md section "Privacy Check".
 */
class PrivacyProbeModule(reactContext: ReactApplicationContext) :
    ReactContextBaseJavaModule(reactContext) {

    override fun getName(): String = "PrivacyProbe"

    @ReactMethod
    fun collect(promise: Promise) {
        try {
            val packageManager = reactApplicationContext.packageManager
            val flags = PackageManager.GET_PERMISSIONS
            val installedPackages = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getInstalledPackages(PackageInfoFlags.of(flags.toLong()))
            } else {
                @Suppress("DEPRECATION")
                packageManager.getInstalledPackages(flags)
            }

            val grantCounts = SENSITIVE_PERMISSIONS.keys.associateWith { permission ->
                installedPackages.count { pkg ->
                    val granted = pkg.requestedPermissions?.indices?.any { i ->
                        pkg.requestedPermissions?.get(i) == permission &&
                            (pkg.requestedPermissionsFlags?.get(i)?.and(
                                android.content.pm.PackageInfo.REQUESTED_PERMISSION_GRANTED,
                            ) ?: 0) != 0
                    } ?: false
                    granted
                }
            }

            val findings = SENSITIVE_PERMISSIONS.map { (permission, label) ->
                val count = grantCounts[permission] ?: 0
                // Informational only: holding a sensitive permission isn't inherently a
                // finding, it's context the user reviews (product doc "Privacy Check").
                finding(
                    id = "privacy.${permission.substringAfterLast('.').lowercase()}",
                    category = Category.PRIVACY,
                    severity = Severity.INFO,
                    passed = true,
                    title = "$label access",
                    detail = "$count app(s) have been granted $label access",
                    recommendation = "",
                )
            }
            promise.resolve(findingsArray(findings))
        } catch (e: Exception) {
            promise.reject("PRIVACY_PROBE_FAILED", e)
        }
    }
}
