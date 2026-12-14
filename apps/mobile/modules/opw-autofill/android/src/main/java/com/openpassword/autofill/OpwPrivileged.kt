package com.openpassword.autofill

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

/**
 * Browsers trusted to say which website a form or a WebAuthn call belongs to: package name AND the SHA-256 of the
 * release certificate that signed the installed app, from assets/privileged_browsers.json (Google's privileged-app
 * list for Credential Manager providers, release builds only — regenerate and extend it with
 * scripts/gen-privileged-browsers.mjs and scripts/privileged-browsers.extra.json).
 *
 *  - Autofill: a web domain in the view structure is believed only from a browser on this list; any other app
 *    could show a WebView and claim to be bank.example (OpwMatch).
 *  - Passkeys: the allowlist is passed to CallingAppInfo.getOrigin; an app that isn't on it gets an
 *    "android:apk-key-hash:…" origin and must be vouched for by the relying party's assetlinks.json.
 *
 * A package that's on the list but signed with a different certificate (a sideloaded look-alike) is not trusted.
 */
object OpwPrivileged {
  @Volatile private var loaded: Pair<String, Map<String, Set<String>>>? = null

  private fun load(ctx: Context): Pair<String, Map<String, Set<String>>> {
    loaded?.let { return it }
    synchronized(this) {
      loaded?.let { return it }
      val src = try { ctx.assets.open("privileged_browsers.json").bufferedReader().use { it.readText() } } catch (e: Exception) { """{"apps":[]}""" }
      val apps = JSONObject(src).optJSONArray("apps") ?: JSONArray()
      val map = mutableMapOf<String, Set<String>>()
      for (i in 0 until apps.length()) {
        val info = apps.optJSONObject(i)?.optJSONObject("info") ?: continue
        val sigs = info.optJSONArray("signatures") ?: continue
        val fps = (0 until sigs.length()).mapNotNull { j ->
          sigs.optJSONObject(j)?.takeIf { it.optString("build") == "release" }?.optString("cert_fingerprint_sha256")?.uppercase()
        }.toSet()
        if (fps.isNotEmpty()) map[info.optString("package_name")] = (map[info.optString("package_name")] ?: emptySet()) + fps
      }
      // only the "apps" array, exactly in the format CallingAppInfo.getOrigin expects
      val result = JSONObject().put("apps", apps).toString() to map
      loaded = result
      return result
    }
  }

  /** the allowlist JSON for CallingAppInfo.getOrigin */
  fun allowlist(ctx: Context): String = load(ctx).first

  /** is `pkg` a listed browser AND signed with one of its listed release certificates? */
  fun isBrowser(ctx: Context, pkg: String): Boolean {
    val fps = load(ctx).second[pkg] ?: return false
    return OpwDal.appCertificates(ctx, pkg).any { it in fps }
  }
}
