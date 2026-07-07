package com.phoneconnected.nativemodules

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import com.facebook.react.bridge.WritableMap
import java.util.concurrent.TimeUnit

private val KNOWN_STORE_INSTALLERS = setOf(
    "com.android.vending",
    "com.google.android.packageinstaller",
    "com.android.packageinstaller",
)
private val RECENT_INSTALL_WINDOW_DAYS = 7L

/**
 * Installed-app risk signals: device admin, accessibility service usage,
 * notification listener access, and sideloaded/recently-installed apps — see
 * docs/technical-design.md section "Application Risk Assessment".
 */
class AppProbeModule(reactContext: ReactApplicationContext) :
    ReactContextBaseJavaModule(reactContext) {

    override fun getName(): String = "AppProbe"

    @ReactMethod
    fun collect(promise: Promise) {
        try {
            val packageManager = reactApplicationContext.packageManager
            val installedPackages = packageManager.getInstalledPackages(0)

            val findings = listOf(
                deviceAdminFinding(),
                accessibilityServiceFinding(),
                notificationListenerFinding(),
                sideloadedAppsFinding(packageManager, installedPackages),
                recentlyInstalledFinding(installedPackages),
            )
            promise.resolve(findingsArray(findings))
        } catch (e: Exception) {
            promise.reject("APP_PROBE_FAILED", e)
        }
    }

    private fun deviceAdminFinding(): WritableMap {
        val dpm = reactApplicationContext
            .getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        val activeAdmins = dpm.activeAdmins ?: emptyList()

        return finding(
            id = "apps.device_admin",
            category = Category.APPS,
            severity = if (activeAdmins.isEmpty()) Severity.INFO else Severity.MEDIUM,
            passed = activeAdmins.isEmpty(),
            title = "Device administrator apps",
            detail = "${activeAdmins.size} app(s) hold device administrator privileges: " +
                activeAdmins.joinToString { it.packageName },
            recommendation = if (activeAdmins.isEmpty()) "" else "Review device administrator apps and revoke access from any you don't recognize.",
        )
    }

    private fun accessibilityServiceFinding(): WritableMap {
        val enabled = Settings.Secure.getString(
            reactApplicationContext.contentResolver,
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
        )
        val services = enabled?.split(":")?.filter { it.isNotBlank() } ?: emptyList()

        return finding(
            id = "apps.accessibility_services",
            category = Category.APPS,
            severity = if (services.isEmpty()) Severity.INFO else Severity.MEDIUM,
            passed = services.isEmpty(),
            title = "Accessibility service usage",
            detail = if (services.isEmpty()) "No apps are using accessibility services" else "${services.size} accessibility service(s) enabled: ${services.joinToString()}",
            recommendation = if (services.isEmpty()) "" else "Accessibility services can read screen content and simulate input. Review and disable any you don't recognize.",
        )
    }

    private fun notificationListenerFinding(): WritableMap {
        val enabled = Settings.Secure.getString(
            reactApplicationContext.contentResolver,
            "enabled_notification_listeners",
        )
        val listeners = enabled?.split(":")?.filter { it.isNotBlank() } ?: emptyList()

        return finding(
            id = "apps.notification_listeners",
            category = Category.APPS,
            severity = if (listeners.isEmpty()) Severity.INFO else Severity.LOW,
            passed = listeners.isEmpty(),
            title = "Notification listener access",
            detail = if (listeners.isEmpty()) "No apps have notification listener access" else "${listeners.size} app(s) have notification listener access",
            recommendation = if (listeners.isEmpty()) "" else "Review apps with notification access and revoke it from any you don't recognize.",
        )
    }

    private fun sideloadedAppsFinding(
        packageManager: PackageManager,
        installedPackages: List<android.content.pm.PackageInfo>,
    ): WritableMap {
        val sideloaded = installedPackages.filter { pkg ->
            val installer = try {
                installerPackageName(packageManager, pkg.packageName)
            } catch (e: IllegalArgumentException) {
                null
            }
            installer == null || installer !in KNOWN_STORE_INSTALLERS
        }.filterNot { isSystemPackage(it) }

        return finding(
            id = "apps.sideloaded",
            category = Category.APPS,
            severity = if (sideloaded.isEmpty()) Severity.INFO else Severity.LOW,
            passed = sideloaded.isEmpty(),
            title = "Sideloaded / unknown-source apps",
            detail = "${sideloaded.size} non-system app(s) installed from an unrecognized source",
            recommendation = if (sideloaded.isEmpty()) "" else "Review apps installed outside the Play Store and uninstall any you don't recognize.",
        )
    }

    private fun installerPackageName(packageManager: PackageManager, packageName: String): String? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            packageManager.getInstallSourceInfo(packageName).installingPackageName
        } else {
            @Suppress("DEPRECATION")
            packageManager.getInstallerPackageName(packageName)
        }

    private fun recentlyInstalledFinding(installedPackages: List<android.content.pm.PackageInfo>): WritableMap {
        val cutoff = System.currentTimeMillis() - TimeUnit.DAYS.toMillis(RECENT_INSTALL_WINDOW_DAYS)
        val recent = installedPackages
            .filterNot { isSystemPackage(it) }
            .filter { it.firstInstallTime >= cutoff }

        return finding(
            id = "apps.recently_installed",
            category = Category.APPS,
            severity = Severity.INFO,
            passed = true,
            title = "Recently installed apps",
            detail = "${recent.size} app(s) installed in the last $RECENT_INSTALL_WINDOW_DAYS days",
            recommendation = "",
        )
    }

    private fun isSystemPackage(pkg: android.content.pm.PackageInfo): Boolean =
        (pkg.applicationInfo?.flags ?: 0) and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0
}
