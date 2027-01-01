package com.phoneconnected.nativemodules

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import android.os.Build
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import com.facebook.react.bridge.WritableMap

/**
 * Wi-Fi security posture, VPN status, and private DNS (DoT) detection — see
 * docs/technical-design.md section "Network Security Verification".
 */
class NetworkProbeModule(reactContext: ReactApplicationContext) :
    ReactContextBaseJavaModule(reactContext) {

    override fun getName(): String = "NetworkProbe"

    @ReactMethod
    fun collect(promise: Promise) {
        try {
            val connectivityManager =
                reactApplicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val activeNetwork = connectivityManager.activeNetwork
            val capabilities = activeNetwork?.let { connectivityManager.getNetworkCapabilities(it) }
            val linkProperties = activeNetwork?.let { connectivityManager.getLinkProperties(it) }

            val findings = listOf(
                wifiSecurityFinding(capabilities),
                vpnFinding(capabilities),
                privateDnsFinding(linkProperties),
            )
            promise.resolve(findingsArray(findings))
        } catch (e: Exception) {
            promise.reject("NETWORK_PROBE_FAILED", e)
        }
    }

    /** The current connection in detail, for the Network page (no scoring). */
    @ReactMethod
    fun details(promise: Promise) {
        try {
            val cm = reactApplicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val network = cm.activeNetwork
            val caps = network?.let { cm.getNetworkCapabilities(it) }
            val link = network?.let { cm.getLinkProperties(it) }
            val m = Arguments.createMap()
            m.putBoolean("connected", caps != null)
            m.putString(
                "type",
                when {
                    caps == null -> "none"
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "vpn"
                    else -> "other"
                },
            )
            m.putBoolean("vpn", caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true)
            m.putBoolean("internet", caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true)
            m.putBoolean("captivePortal", caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) == true)
            m.putBoolean("metered", caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == false)
            caps?.let {
                m.putInt("downKbps", it.linkDownstreamBandwidthKbps)
                m.putInt("upKbps", it.linkUpstreamBandwidthKbps)
            }
            link?.interfaceName?.let { m.putString("interface", it) }
            val addresses = Arguments.createArray()
            // Link-local addresses (fe80::) only reach the same link: not useful to show.
            link?.linkAddresses?.filterNot { it.address.isLinkLocalAddress }?.forEach { a ->
                a.address.hostAddress?.let { addresses.pushString(it.substringBefore('%')) }
            }
            m.putArray("addresses", addresses)
            val dns = Arguments.createArray()
            link?.dnsServers?.forEach { d -> d.hostAddress?.let { dns.pushString(it.substringBefore('%')) } }
            m.putArray("dnsServers", dns)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                m.putBoolean("privateDns", link?.isPrivateDnsActive == true)
                link?.privateDnsServerName?.let { m.putString("privateDnsServer", it) }
            }
            if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true) {
                val wifi = reactApplicationContext.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
                @Suppress("DEPRECATION")
                wifi.connectionInfo?.let { info ->
                    m.putInt("wifiSignalDbm", info.rssi)
                    m.putInt("wifiLinkMbps", info.linkSpeed)
                    m.putInt("wifiFrequencyMhz", info.frequency)
                }
            }
            promise.resolve(m)
        } catch (e: Exception) {
            promise.reject("NETWORK_DETAILS_FAILED", e)
        }
    }

    private fun wifiSecurityFinding(capabilities: NetworkCapabilities?): WritableMap {
        val onWifi = capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        if (!onWifi) {
            return finding(
                id = "network.wifi_security",
                category = Category.NETWORK,
                severity = Severity.INFO,
                passed = true,
                title = "Wi-Fi security",
                detail = "Not currently connected to Wi-Fi",
                recommendation = "",
            )
        }

        // Android restricts querying the current network's cipher/auth type without
        // location permission (needed to resolve the SSID/BSSID -> scan result on API 29+).
        // WifiManager.isEnhancedOpenSupported / getConnectionInfo give partial signal only.
        val wifiManager =
            reactApplicationContext.applicationContext
                .getSystemService(Context.WIFI_SERVICE) as WifiManager
        val isOpenCapable = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            !wifiManager.isEnhancedOpenSupported
        } else {
            false
        }

        return finding(
            id = "network.wifi_security",
            category = Category.NETWORK,
            severity = Severity.INFO,
            passed = true,
            title = "Wi-Fi security",
            detail = "Connected to Wi-Fi. Enhanced Open (OWE) support: ${!isOpenCapable}. " +
                "Full cipher/auth detail requires ACCESS_FINE_LOCATION on this OS version.",
            recommendation = "",
        )
    }

    private fun vpnFinding(capabilities: NetworkCapabilities?): WritableMap {
        val vpnActive = capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        return finding(
            id = "network.vpn_active",
            category = Category.NETWORK,
            severity = Severity.INFO,
            passed = vpnActive,
            title = "VPN connection",
            detail = if (vpnActive) "An active VPN connection was detected" else "No active VPN connection detected",
            recommendation = if (vpnActive) "" else "Consider using a VPN on untrusted networks.",
        )
    }

    private fun privateDnsFinding(linkProperties: LinkProperties?): WritableMap {
        val dotActive = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            linkProperties?.isPrivateDnsActive == true
        } else {
            false
        }
        val resolverName = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            linkProperties?.privateDnsServerName
        } else {
            null
        }

        return finding(
            id = "network.private_dns",
            category = Category.NETWORK,
            severity = if (dotActive) Severity.INFO else Severity.LOW,
            passed = dotActive,
            title = "Private DNS (DNS-over-TLS)",
            detail = if (dotActive) "Private DNS is active (${resolverName ?: "resolver unknown"})" else "Private DNS (DNS-over-TLS) is not active",
            recommendation = if (dotActive) "" else "Enable Private DNS in Settings > Network > Private DNS for encrypted DNS resolution.",
        )
    }
}
