package com.openpassword.autofill

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PersistableBundle
import android.provider.Settings
import android.view.autofill.AutofillManager
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition

/** App side of Android autofill: writes the encrypted index and hands save requests / new passkeys to JS. */
class OpwAutofillModule : Module() {
  private val ctx: Context get() = appContext.reactContext ?: throw IllegalStateException("No context")

  override fun definition() = ModuleDefinition {
    Name("OpwAutofill")
    Events("onInbound")

    OnCreate { OpwEvents.listener = { sendEvent("onInbound", mapOf<String, Any>()) } }
    OnDestroy { OpwEvents.listener = null }

    AsyncFunction("getStatus") {
      val am = ctx.getSystemService(AutofillManager::class.java)
      mapOf(
        "platform" to "android",
        "supported" to (am?.isAutofillSupported == true),
        "enabled" to (am?.hasEnabledAutofillServices() == true),
        "secureLockScreen" to OpwStore.hasSecureLock(ctx),
        "passkeyProvider" to (Build.VERSION.SDK_INT >= 34),
        "osVersion" to "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})",
      )
    }

    AsyncFunction("setLanguage") { tag: String? ->
      OpwL10n.set(ctx, tag)
    }

    AsyncFunction("writeIndex") { accountId: String, meta: String, secrets: String ->
      OpwStore.write(ctx, accountId, meta, secrets)
    }

    AsyncFunction("clearIndex") { accountId: String? ->
      OpwStore.clear(ctx, accountId)
    }

    AsyncFunction("openSettings") {
      val activity = appContext.currentActivity
      val intent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).setData(Uri.parse("package:${ctx.packageName}"))
      if (activity != null) activity.startActivity(intent) else ctx.startActivity(intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
      true
    }

    AsyncFunction("takeInbound") {
      OpwStore.peekInbound(ctx).toString()
    }

    AsyncFunction("ackInbound") { ids: List<String> ->
      OpwStore.ackInbound(ctx, ids)
    }

    AsyncFunction("copy") { text: String, sensitive: Boolean, expireSeconds: Int ->
      val cm = ctx.getSystemService(ClipboardManager::class.java)
      val clip = ClipData.newPlainText("OpenPassword", text)
      if (sensitive) clip.description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
      cm.setPrimaryClip(clip)
      @Suppress("UNUSED_VARIABLE") val unused = expireSeconds
    }
  }
}
