package com.phoneconnected.nativemodules

import android.app.AppOpsManager
import android.app.usage.StorageStatsManager
import android.app.usage.UsageStatsManager
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.Process
import android.os.StatFs
import android.os.storage.StorageManager
import android.provider.Settings
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Storage, cleanup and app management for the Storage and Apps pages.
 *
 * What Android allows a regular app (and so what this module does):
 * - Read the data volume's size and free space, and this app's own cache, which it may delete.
 * - List installed apps (QUERY_ALL_PACKAGES). With Usage Access, which the user grants in Settings,
 *   also each app's size (app, data, cache) and when it was last used.
 * - Ask the system to uninstall an app (REQUEST_DELETE_PACKAGES): the system shows its own
 *   confirmation, so nothing is removed without the user tapping OK there.
 * - Open an app's settings page (where the user can clear its cache) and the system's
 *   "Free up space" tool. Clearing another app's cache directly has been system-only since Android 6.
 */
class PhoneToolsModule(reactContext: ReactApplicationContext) :
    ReactContextBaseJavaModule(reactContext) {

    // Sizing every installed app takes a moment: keep it off the JS and UI threads.
    private val worker = Executors.newSingleThreadExecutor()

    override fun getName(): String = "PhoneTools"

    private val ctx: Context get() = reactApplicationContext

    @ReactMethod
    fun storage(promise: Promise) {
        worker.execute {
            try {
                val stat = StatFs(Environment.getDataDirectory().path)
                val map = Arguments.createMap()
                map.putDouble("total", stat.totalBytes.toDouble())
                map.putDouble("free", stat.availableBytes.toDouble())
                map.putDouble("ownCache", ownCacheDirs().sumOf { sizeOf(it) }.toDouble())
                map.putBoolean("usageAccess", hasUsageAccess())
                map.putBoolean("canListApps", true)
                map.putBoolean("canUninstall", true)
                map.putBoolean("canOpenFreeUpSpace", true)
                promise.resolve(map)
            } catch (e: Exception) {
                promise.reject("STORAGE_FAILED", e)
            }
        }
    }

    /** Installed apps; system apps only when asked (they can't be uninstalled). */
    @ReactMethod
    fun apps(includeSystem: Boolean, promise: Promise) {
        worker.execute {
            try {
                val pm = ctx.packageManager
                val access = hasUsageAccess()
                val lastUsed = if (access) lastUsedByPackage() else emptyMap()
                val statsManager = if (access && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    ctx.getSystemService(Context.STORAGE_STATS_SERVICE) as StorageStatsManager
                } else {
                    null
                }
                val out = Arguments.createArray()
                for (info in installedPackages(pm)) {
                    val app = info.applicationInfo ?: continue
                    val system = app.flags and ApplicationInfo.FLAG_SYSTEM != 0
                    val updatedSystem = app.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP != 0
                    if (system && !includeSystem) continue
                    val m = Arguments.createMap()
                    m.putString("package", info.packageName)
                    m.putString("label", safe { pm.getApplicationLabel(app).toString() } ?: info.packageName)
                    m.putString("version", info.versionName ?: "")
                    m.putDouble("installedAt", info.firstInstallTime.toDouble())
                    m.putDouble("updatedAt", info.lastUpdateTime.toDouble())
                    m.putBoolean("system", system)
                    m.putBoolean("updatedSystem", updatedSystem)
                    m.putBoolean("enabled", app.enabled)
                    m.putBoolean("self", info.packageName == ctx.packageName)
                    m.putBoolean("canUninstall", !system && info.packageName != ctx.packageName)
                    installerOf(pm, info.packageName)?.let { m.putString("installer", it) }
                    // Usage stats only record an app once it leaves the foreground: this one is in use now.
                    val used = if (info.packageName == ctx.packageName) System.currentTimeMillis() else lastUsed[info.packageName]
                    used?.takeIf { it > 0 }?.let { m.putDouble("lastUsedAt", it.toDouble()) }
                    if (statsManager != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                        safe { statsManager.queryStatsForPackage(StorageManager.UUID_DEFAULT, info.packageName, Process.myUserHandle()) }?.let {
                            m.putDouble("appBytes", it.appBytes.toDouble())
                            m.putDouble("dataBytes", it.dataBytes.toDouble())
                            m.putDouble("cacheBytes", it.cacheBytes.toDouble())
                        }
                    } else {
                        // Without Usage Access, the APK size is still readable.
                        safe { File(app.sourceDir).length() }?.let { m.putDouble("appBytes", it.toDouble()) }
                    }
                    out.pushMap(m)
                }
                promise.resolve(out)
            } catch (e: Exception) {
                promise.reject("APPS_FAILED", e)
            }
        }
    }

    @ReactMethod
    fun isInstalled(pkg: String, promise: Promise) {
        promise.resolve(safe { packageInfo(ctx.packageManager, pkg) } != null)
    }

    /** Opens the system's uninstall confirmation. Resolves true once it is shown, not when the app is gone. */
    @ReactMethod
    fun uninstall(pkg: String, promise: Promise) {
        if (pkg == ctx.packageName) {
            promise.reject("UNINSTALL_SELF", "Phone Connected can't uninstall itself from here")
            return
        }
        if (safe { packageInfo(ctx.packageManager, pkg) } == null) {
            promise.reject("NOT_INSTALLED", "$pkg is not installed")
            return
        }
        @Suppress("DEPRECATION")
        val intent = Intent(Intent.ACTION_DELETE, Uri.fromParts("package", pkg, null))
        promise.resolve(launch(intent))
    }

    /** Deletes this app's own cache. Resolves the bytes freed. */
    @ReactMethod
    fun clearOwnCache(promise: Promise) {
        worker.execute {
            try {
                var freed = 0L
                for (dir in ownCacheDirs()) {
                    dir.listFiles()?.forEach { child ->
                        val size = sizeOf(child)
                        if (child.deleteRecursively()) freed += size
                    }
                }
                promise.resolve(freed.toDouble())
            } catch (e: Exception) {
                promise.reject("CLEAR_FAILED", e)
            }
        }
    }

    /** target: "usage_access" | "free_up_space" | "app" (with pkg) | "storage". */
    @ReactMethod
    fun openSettings(target: String, pkg: String?, promise: Promise) {
        val candidates = when (target) {
            "usage_access" -> listOfNotNull(
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS, Uri.parse("package:${ctx.packageName}")) else null,
                Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS),
            )
            "free_up_space" -> listOfNotNull(
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N_MR1) Intent(StorageManager.ACTION_MANAGE_STORAGE) else null,
                Intent(Settings.ACTION_INTERNAL_STORAGE_SETTINGS),
            )
            "storage" -> listOf(Intent(Settings.ACTION_INTERNAL_STORAGE_SETTINGS))
            "app" -> listOfNotNull(pkg?.let { Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", it, null)) })
            else -> emptyList()
        } + Intent(Settings.ACTION_SETTINGS)
        for (intent in candidates) {
            if (launch(intent)) {
                promise.resolve(true)
                return
            }
        }
        promise.resolve(false)
    }

    private fun launch(intent: Intent): Boolean =
        try {
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            ctx.startActivity(intent)
            true
        } catch (_: ActivityNotFoundException) {
            false
        } catch (_: SecurityException) {
            false
        }

    private fun hasUsageAccess(): Boolean {
        val ops = ctx.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            @Suppress("DEPRECATION")
            ops.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), ctx.packageName)
        } else {
            @Suppress("DEPRECATION")
            ops.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), ctx.packageName)
        }
        return mode == AppOpsManager.MODE_ALLOWED
    }

    /** Last foreground use per package, as far back as the system keeps it. */
    private fun lastUsedByPackage(): Map<String, Long> {
        val usm = ctx.getSystemService(Context.USAGE_STATS_SERVICE) as UsageStatsManager
        val now = System.currentTimeMillis()
        val stats = usm.queryAndAggregateUsageStats(now - TimeUnit.DAYS.toMillis(365), now)
        return stats.mapValues { it.value.lastTimeUsed }
    }

    private fun installedPackages(pm: PackageManager): List<PackageInfo> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            pm.getInstalledPackages(0)
        }

    private fun packageInfo(pm: PackageManager, pkg: String): PackageInfo =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(pkg, 0)
        }

    private fun installerOf(pm: PackageManager, pkg: String): String? = safe {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            pm.getInstallSourceInfo(pkg).installingPackageName
        } else {
            @Suppress("DEPRECATION")
            pm.getInstallerPackageName(pkg)
        }
    }

    private fun ownCacheDirs(): List<File> = listOfNotNull(ctx.cacheDir, ctx.externalCacheDir)

    private fun sizeOf(f: File): Long =
        if (f.isDirectory) (f.listFiles()?.sumOf { sizeOf(it) } ?: 0L) else f.length()

    override fun invalidate() {
        worker.shutdown()
        super.invalidate()
    }

    private inline fun <T> safe(block: () -> T): T? =
        try {
            block()
        } catch (_: Exception) {
            null
        }
}
