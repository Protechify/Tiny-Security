package com.tinymagiq.devicesecurity

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition

class DeviceSecurityModule : Module() {
  override fun definition() = ModuleDefinition {
    Name("DeviceSecurity")
    AsyncFunction("getStatus") {
      val context = appContext.reactContext ?: throw IllegalStateException("Android context unavailable")
      val keyguard = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
      mapOf(
        "osVersion" to Build.VERSION.RELEASE,
        "screenLockConfigured" to keyguard.isDeviceSecure,
        "securityPatch" to Build.VERSION.SECURITY_PATCH
      )
    }
  }
}
