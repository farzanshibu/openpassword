package com.openpassword.system

import android.content.Context

/** Builds without the Wear OS app (OPENPASSWORD_WEAR, modules/opw-system/plugin): the watch settings aren't shown. */
object OpwWatchLink {
  fun start(ctx: Context, changed: () -> Unit) {}
  fun status(ctx: Context): Map<String, Boolean> = mapOf("supported" to false, "paired" to false, "installed" to false, "ready" to false)
  fun send(ctx: Context, json: String) {}
  fun wipe(ctx: Context) {}
}
