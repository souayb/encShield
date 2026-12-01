package com.phoneconnected.nativemodules

import android.app.admin.DevicePolicyManager
import android.content.ActivityNotFoundException
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.database.ContentObserver
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import androidx.core.content.ContextCompat
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import com.facebook.react.bridge.WritableMap
import java.io.File

/** Not public in the SDK, but the key Settings has used for wireless debugging since Android 11. */
private const val ADB_WIFI_ENABLED = "adb_wifi_enabled"
private const val ENABLED_NOTIFICATION_LISTENERS = "enabled_notification_listeners"

/**
 * Root indicators, shared by DeviceProbe (the score) and AdminProbe (the timeline) so both agree.
 * Returns what was found; empty when nothing was.
 */
fun rootIndicators(): List<String> {
    val found = mutableListOf<String>()
    listOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/app/Superuser.apk", "/system/xbin/busybox")
        .filter { File(it).exists() }
        .forEach { found += it }
    if (listOf("/sbin/.magisk", "/cache/magisk.log", "/data/adb/magisk").any { File(it).exists() }) found += "Magisk"
    if (Build.TAGS?.contains("test-keys") == true) found += "test-keys build"
    return found
}

/**
 * Who holds administrator-level access to this phone (device admins, device/profile owners,
 * accessibility services, notification listeners) and which privileged modes are on (root,
 * developer options, USB and wireless debugging). The shape matches
 * apps/mobile/src/native/AdminProbe.ts.
 *
 * Android keeps no history of these grants that an app may read, so the JS side compares
 * snapshots to date changes. While the app runs, [startWatching] observes the settings behind
 * accessibility, notification access and debugging, plus package installs and updates, and emits
 * `AdminProbeChanged` the moment one changes, which makes those times exact.
 */
class AdminProbeModule(reactContext: ReactApplicationContext) :
    ReactContextBaseJavaModule(reactContext) {

    override fun getName(): String = "AdminProbe"

    private val handler = Handler(Looper.getMainLooper())
    private var observer: ContentObserver? = null
    private var packageReceiver: BroadcastReceiver? = null

    @ReactMethod
    fun snapshot(promise: Promise) {
        try {
            val holders = Arguments.createArray()
            collectHolders().forEach { holders.pushMap(it) }
            val flags = Arguments.createArray()
            collectFlags().forEach { flags.pushMap(it) }
            promise.resolve(
                Arguments.createMap().apply {
                    putString("platform", "android")
                    putDouble("takenAt", System.currentTimeMillis().toDouble())
                    putArray("holders", holders)
                    putArray("flags", flags)
                },
            )
        } catch (e: Exception) {
            promise.reject("ADMIN_PROBE_FAILED", e)
        }
    }

    private fun collectHolders(): List<WritableMap> {
        val ctx = reactApplicationContext
        val dpm = ctx.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        val list = mutableListOf<WritableMap>()

        for (admin in dpm.activeAdmins.orEmpty()) {
            val pkg = admin.packageName
            val kind = when {
                safe { dpm.isDeviceOwnerApp(pkg) } == true -> "device_owner"
                safe { dpm.isProfileOwnerApp(pkg) } == true -> "profile_owner"
                else -> "device_admin"
            }
            list += holder(kind, admin.flattenToShortString(), pkg)
        }
        for (component in enabledComponents(Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)) {
            list += holder("accessibility", component.flattenToShortString(), component.packageName)
        }
        for (component in enabledComponents(ENABLED_NOTIFICATION_LISTENERS)) {
            list += holder("notification_listener", component.flattenToShortString(), component.packageName)
        }
        return list
    }

    private fun enabledComponents(secureKey: String): List<ComponentName> =
        Settings.Secure.getString(reactApplicationContext.contentResolver, secureKey)
            ?.split(':')
            ?.mapNotNull { if (it.isBlank()) null else ComponentName.unflattenFromString(it) }
            ?: emptyList()

    private fun holder(kind: String, id: String, pkg: String): WritableMap {
        val pm = reactApplicationContext.packageManager
        val app: ApplicationInfo? = safe { pm.getApplicationInfo(pkg, 0) }
        val info = safe { pm.getPackageInfo(pkg, 0) }
        val system = app != null && (app.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0
        return Arguments.createMap().apply {
            putString("kind", kind)
            putString("id", id)
            putString("package", pkg)
            putString("label", app?.let { pm.getApplicationLabel(it).toString() } ?: pkg)
            putBoolean("system", system)
            info?.let {
                putDouble("installedAt", it.firstInstallTime.toDouble())
                putDouble("updatedAt", it.lastUpdateTime.toDouble())
            }
        }
    }

    private fun collectFlags(): List<WritableMap> {
        val resolver = reactApplicationContext.contentResolver
        val root = rootIndicators()
        val dev = Settings.Global.getInt(resolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1
        val usb = Settings.Global.getInt(resolver, Settings.Global.ADB_ENABLED, 0) == 1
        val wifi = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && Settings.Global.getInt(resolver, ADB_WIFI_ENABLED, 0) == 1
        return listOf(
            flag(
                "root", "Root access", root.isNotEmpty(),
                if (root.isEmpty()) "No signs of root." else "Signs of root: ${root.joinToString()}. Apps can then act with full control of the system.",
            ),
            flag(
                "usb_debugging", "USB debugging", usb,
                if (usb) "A computer connected by cable can install apps and read data once you trust it." else "Computers can't control this phone over USB.",
            ),
            flag(
                "wireless_debugging", "Wireless debugging", wifi,
                if (wifi) "Devices on the same Wi-Fi can pair and control this phone." else "Wireless debugging is off.",
            ),
            flag(
                "developer_options", "Developer options", dev,
                if (dev) "Advanced settings meant for app developers are unlocked." else "Developer settings are hidden.",
            ),
        )
    }

    private fun flag(key: String, label: String, on: Boolean, detail: String): WritableMap =
        Arguments.createMap().apply {
            putString("key", key)
            putString("label", label)
            putBoolean("on", on)
            putBoolean("riskyWhenOn", true)
            putString("detail", detail)
        }

    @ReactMethod
    fun startWatching() {
        if (observer != null) return
        val ctx = reactApplicationContext
        val uris = mapOf(
            Settings.Secure.getUriFor(Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES) to "accessibility",
            Settings.Secure.getUriFor(ENABLED_NOTIFICATION_LISTENERS) to "notification_listener",
            Settings.Global.getUriFor(Settings.Global.ADB_ENABLED) to "usb_debugging",
            Settings.Global.getUriFor(ADB_WIFI_ENABLED) to "wireless_debugging",
            Settings.Global.getUriFor(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED) to "developer_options",
        )
        val obs = object : ContentObserver(handler) {
            override fun onChange(selfChange: Boolean, uri: Uri?) {
                emit(uris[uri] ?: "settings")
            }
        }
        uris.keys.forEach { ctx.contentResolver.registerContentObserver(it, false, obs) }
        observer = obs

        // Installs and updates: a new device admin usually arrives with one.
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) = emit("package")
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addDataScheme("package")
        }
        ContextCompat.registerReceiver(ctx, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
        packageReceiver = receiver
    }

    @ReactMethod
    fun stopWatching() {
        val ctx = reactApplicationContext
        observer?.let { ctx.contentResolver.unregisterContentObserver(it) }
        observer = null
        packageReceiver?.let { safe { ctx.unregisterReceiver(it) } }
        packageReceiver = null
    }

    private fun emit(what: String) {
        if (!reactApplicationContext.hasActiveReactInstance()) return
        reactApplicationContext.emitDeviceEvent("AdminProbeChanged", Arguments.createMap().apply { putString("what", what) })
    }

    // NativeEventEmitter calls these on the module; the events come from startWatching.
    @ReactMethod
    fun addListener(eventName: String) = Unit

    @ReactMethod
    fun removeListeners(count: Double) = Unit

    /** Opens the system page where this kind of access is managed. */
    @ReactMethod
    fun openSettings(target: String, pkg: String?, promise: Promise) {
        val candidates = when (target) {
            // The device-admin list has no public action on every version: try it, then Security.
            "device_admin" -> listOf(Intent("android.settings.DEVICE_ADMIN_SETTINGS"), Intent(Settings.ACTION_SECURITY_SETTINGS))
            "accessibility" -> listOf(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
            "notification_listener" -> listOf(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
            // Developer settings close at once while Developer options are hidden (USB debugging
            // can still be on, e.g. on emulators); open Settings then.
            "developer" -> if (Settings.Global.getInt(reactApplicationContext.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1) {
                listOf(Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS))
            } else {
                emptyList()
            }
            "app" -> listOfNotNull(pkg?.let { Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", it, null)) })
            else -> emptyList()
        } + Intent(Settings.ACTION_SETTINGS)
        for (intent in candidates) {
            try {
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                reactApplicationContext.startActivity(intent)
                promise.resolve(true)
                return
            } catch (_: ActivityNotFoundException) {
                // Next candidate.
            } catch (_: SecurityException) {
                // Next candidate.
            }
        }
        promise.resolve(false)
    }

    override fun invalidate() {
        stopWatching()
        super.invalidate()
    }

    private inline fun <T> safe(block: () -> T): T? =
        try {
            block()
        } catch (_: Exception) {
            null
        }
}
