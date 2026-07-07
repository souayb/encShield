package com.phoneconnected.nativemodules

import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.WritableArray
import com.facebook.react.bridge.WritableMap

/**
 * Mirrors the `CheckFinding` shape consumed by the Rust security-engine's
 * scoring input (see packages/security-engine/src/checks.rs) and the TS-side
 * type in apps/mobile/src/native/SecurityEngine.ts. Category/severity strings
 * are lowercase to match the TS union types exactly.
 */
object Category {
    const val DEVICE = "device"
    const val NETWORK = "network"
    const val APPS = "apps"
    const val PRIVACY = "privacy"
}

object Severity {
    const val INFO = "info"
    const val LOW = "low"
    const val MEDIUM = "medium"
    const val HIGH = "high"
    const val CRITICAL = "critical"
}

fun finding(
    id: String,
    category: String,
    severity: String,
    passed: Boolean,
    title: String,
    detail: String,
    recommendation: String,
): WritableMap =
    Arguments.createMap().apply {
        putString("id", id)
        putString("category", category)
        putString("severity", severity)
        putBoolean("passed", passed)
        putString("title", title)
        putString("detail", detail)
        putString("recommendation", recommendation)
    }

fun findingsArray(findings: List<WritableMap>): WritableArray =
    Arguments.createArray().apply { findings.forEach { pushMap(it) } }
