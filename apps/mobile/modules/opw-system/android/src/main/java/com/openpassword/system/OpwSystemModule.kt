package com.openpassword.system

import android.Manifest
import android.content.Context
import android.os.Build
import expo.modules.interfaces.permissions.PermissionsStatus
import expo.modules.kotlin.Promise
import expo.modules.kotlin.exception.CodedException
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import expo.modules.kotlin.records.Field
import expo.modules.kotlin.records.Record
import org.json.JSONObject

class AlertEntry : Record {
  @Field val id: String = ""
  @Field val at: Double = 0.0
  @Field val title: String = ""
  @Field val body: String = ""
  @Field val link: String = ""
}

/**
 * System integrations beside autofill: one-shot location, expiry notifications and the watch app. App shortcuts and
 * notifications open the app with plain openpassword:// links, which React Native delivers itself.
 */
class OpwSystemModule : Module() {
  private val ctx: Context get() = appContext.reactContext ?: throw IllegalStateException("No context")

  override fun definition() = ModuleDefinition {
    Name("OpwSystem")
    Events("onLink", "onWatch")

    AsyncFunction("takeLink") { null as String? }

    AsyncFunction("locationPermission") { promise: Promise -> status(promise, OpwLocation.PERMISSIONS) }
    AsyncFunction("requestLocation") { promise: Promise -> ask(promise, OpwLocation.PERMISSIONS) }
    AsyncFunction("position") { promise: Promise ->
      if (!OpwLocation.granted(ctx)) return@AsyncFunction promise.reject(CodedException("ERR_LOCATION", "No location access", null))
      OpwLocation.once(ctx) { l ->
        if (l == null) promise.reject(CodedException("ERR_LOCATION", "No position", null))
        else promise.resolve(mapOf("lat" to l.latitude, "lng" to l.longitude))
      }
    }

    AsyncFunction("notificationPermission") { promise: Promise ->
      if (Build.VERSION.SDK_INT >= 33 && !OpwAlerts.allowed(ctx)) status(promise, arrayOf(Manifest.permission.POST_NOTIFICATIONS))
      else promise.resolve(if (OpwAlerts.allowed(ctx)) "granted" else "denied")
    }
    AsyncFunction("requestNotifications") { promise: Promise ->
      if (Build.VERSION.SDK_INT >= 33 && !OpwAlerts.allowed(ctx)) ask(promise, arrayOf(Manifest.permission.POST_NOTIFICATIONS))
      else promise.resolve(if (OpwAlerts.allowed(ctx)) "granted" else "denied")
    }
    AsyncFunction("setAlerts") { accountId: String, entries: List<AlertEntry> ->
      OpwAlerts.set(ctx, accountId, entries.map { JSONObject().put("id", it.id).put("at", it.at.toLong()).put("title", it.title).put("body", it.body).put("link", it.link) })
    }

    AsyncFunction("watchStatus") { OpwWatchLink.status(ctx) }
    AsyncFunction("watchSend") { json: String -> OpwWatchLink.send(ctx, json) }
    AsyncFunction("watchWipe") { OpwWatchLink.wipe(ctx) }

    // no OnDestroy: when JavaScript reloads, the new module is created before the old one goes, and would lose this
    OnCreate { OpwWatchLink.start(ctx) { sendEvent("onWatch", mapOf<String, Any>()) } }
  }

  private fun result(r: Map<String, expo.modules.interfaces.permissions.PermissionsResponse>): String = when {
    r.values.any { it.status == PermissionsStatus.GRANTED } -> "granted"
    r.values.any { it.canAskAgain } -> "undetermined"
    else -> "denied"
  }

  private fun status(promise: Promise, names: Array<String>) {
    val p = appContext.permissions ?: return promise.resolve("denied")
    p.getPermissions({ promise.resolve(result(it)) }, *names)
  }

  private fun ask(promise: Promise, names: Array<String>) {
    val p = appContext.permissions ?: return promise.resolve("denied")
    p.askForPermissions({ promise.resolve(if (result(it) == "granted") "granted" else "denied") }, *names)
  }
}
