package com.openpassword.autofill

import android.app.LocaleManager
import android.content.Context
import android.content.res.Configuration
import android.os.Build
import android.os.LocaleList

/**
 * The language chosen in the app's settings, for the native screens (strings in res/values-*). On Android 13+ it's also
 * the app's per-app language, so the system's own dialogs follow. Without a choice the device's language applies.
 */
object OpwL10n {
  private const val PREFS = "opw_l10n"
  private const val KEY = "language"

  fun set(ctx: Context, tag: String?) {
    ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString(KEY, tag).apply()
    if (Build.VERSION.SDK_INT >= 33) {
      ctx.getSystemService(LocaleManager::class.java).applicationLocales = if (tag == null) LocaleList.getEmptyLocaleList() else LocaleList.forLanguageTags(tag)
    }
  }

  fun context(ctx: Context): Context {
    val tag = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY, null) ?: return ctx
    val config = Configuration(ctx.resources.configuration)
    config.setLocales(LocaleList.forLanguageTags(tag))
    return ctx.createConfigurationContext(config)
  }
}

fun Context.tr(id: Int, vararg args: Any): String {
  val res = OpwL10n.context(this).resources
  return if (args.isEmpty()) res.getString(id) else res.getString(id, *args)
}
