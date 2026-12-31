package com.phoneconnected.nativemodules

import com.facebook.react.ReactPackage
import com.facebook.react.bridge.NativeModule
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.uimanager.ViewManager

class PhoneConnectedPackage : ReactPackage {

    override fun createNativeModules(reactContext: ReactApplicationContext): List<NativeModule> =
        listOf(
            DeviceProbeModule(reactContext),
            NetworkProbeModule(reactContext),
            AppProbeModule(reactContext),
            PrivacyProbeModule(reactContext),
            AdminProbeModule(reactContext),
            PhoneToolsModule(reactContext),
            SecurityEngineModule(reactContext),
        )

    override fun createViewManagers(reactContext: ReactApplicationContext): List<ViewManager<*, *>> =
        emptyList()
}
