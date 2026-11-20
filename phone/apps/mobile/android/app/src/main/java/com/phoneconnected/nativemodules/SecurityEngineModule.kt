package com.phoneconnected.nativemodules

import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import com.facebook.react.bridge.ReadableArray
import com.facebook.react.bridge.ReadableMap
import com.facebook.react.bridge.WritableMap

/**
 * Bridges the JS-side `evaluateScan`/`defaultRuleset` calls (see
 * apps/mobile/src/native/SecurityEngine.ts) to the Rust security-engine crate's
 * UniFFI-generated Kotlin bindings.
 *
 * NOT YET WIRED: this file assumes a generated `uniffi.security_engine` package
 * (`evaluateScan`, `defaultRuleset`, and the `CheckFinding`/`Ruleset`/`ScanResult`
 * data classes it produces) that does not exist in this repo yet — producing it
 * requires cross-compiling packages/security-engine to Android targets via
 * cargo-ndk and running `cargo run --bin uniffi-bindgen generate --library
 * <compiled .so> --language kotlin`. That cross-compile step needs the Android
 * NDK's host toolchain, which (like aapt2) Google only ships for linux-x86_64 —
 * it could not be attempted in this (aarch64 Linux) sandbox. The marshalling
 * logic below (JS bridge types <-> plain Kotlin values) is real; only the
 * `uniffi.security_engine.*` calls are placeholders for the generated API.
 */
class SecurityEngineModule(reactContext: ReactApplicationContext) :
    ReactContextBaseJavaModule(reactContext) {

    override fun getName(): String = "SecurityEngine"

    @ReactMethod
    fun evaluateScan(findings: ReadableArray, ruleset: ReadableMap, promise: Promise) {
        try {
            // getMap is nullable since React Native 0.80; a null entry isn't a finding, so skip it.
            val engineFindings = (0 until findings.size()).mapNotNull { i ->
                findings.getMap(i)?.let { readableMapToEngineFinding(it) }
            }
            val engineRuleset = readableMapToEngineRuleset(ruleset)

            // val result = uniffi.security_engine.evaluateScan(engineFindings, engineRuleset)
            // promise.resolve(engineScanResultToWritableMap(result))
            promise.reject(
                "NOT_IMPLEMENTED",
                "UniFFI bindings for security-engine are not generated in this build; " +
                    "cross-compile the crate for Android (cargo-ndk) and run uniffi-bindgen first.",
            )
        } catch (e: Exception) {
            promise.reject("SECURITY_ENGINE_FAILED", e)
        }
    }

    @ReactMethod
    fun defaultRuleset(promise: Promise) {
        try {
            // val ruleset = uniffi.security_engine.defaultRuleset()
            // promise.resolve(engineRulesetToWritableMap(ruleset))
            promise.reject(
                "NOT_IMPLEMENTED",
                "UniFFI bindings for security-engine are not generated in this build; " +
                    "cross-compile the crate for Android (cargo-ndk) and run uniffi-bindgen first.",
            )
        } catch (e: Exception) {
            promise.reject("SECURITY_ENGINE_FAILED", e)
        }
    }

    // --- JS bridge (ReadableMap/ReadableArray) <-> plain Kotlin value conversion ---
    // These shapes match CheckFinding/Ruleset in packages/security-engine/src/checks.rs
    // and scoring.rs; only the final call into the generated `uniffi.security_engine`
    // types (data classes with the same fields) is left as a placeholder above.

    private data class EngineFinding(
        val id: String,
        val category: String,
        val severity: String,
        val passed: Boolean,
        val title: String,
        val detail: String,
        val recommendation: String,
    )

    private data class EngineScoreBand(val band: String, val minScore: Int)

    private data class EngineRuleset(
        val version: String,
        val categoryWeights: Map<String, Double>,
        val scoreBands: List<EngineScoreBand>,
    )

    private fun readableMapToEngineFinding(map: ReadableMap): EngineFinding =
        EngineFinding(
            id = map.getString("id") ?: "",
            category = map.getString("category") ?: "",
            severity = map.getString("severity") ?: "",
            passed = map.getBoolean("passed"),
            title = map.getString("title") ?: "",
            detail = map.getString("detail") ?: "",
            recommendation = map.getString("recommendation") ?: "",
        )

    private fun readableMapToEngineRuleset(map: ReadableMap): EngineRuleset {
        val weightsMap = map.getMap("categoryWeights")
        val weights = mutableMapOf<String, Double>()
        weightsMap?.let { m ->
            val iterator = m.keySetIterator()
            while (iterator.hasNextKey()) {
                val key = iterator.nextKey()
                weights[key] = m.getDouble(key)
            }
        }

        val bandsArray = map.getArray("scoreBands")
        val bands = (0 until (bandsArray?.size() ?: 0)).mapNotNull { i ->
            val bandMap = bandsArray?.getMap(i) ?: return@mapNotNull null
            EngineScoreBand(
                band = bandMap.getString("band") ?: "",
                minScore = bandMap.getInt("minScore"),
            )
        }

        return EngineRuleset(
            version = map.getString("version") ?: "",
            categoryWeights = weights,
            scoreBands = bands,
        )
    }
}
