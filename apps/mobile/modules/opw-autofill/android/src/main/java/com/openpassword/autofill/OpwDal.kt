package com.openpassword.autofill

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap

/**
 * Digital Asset Links: is an Android app really the app of a website? The site's
 * https://<host>/.well-known/assetlinks.json must list the app's package name AND the SHA-256 of the certificate
 * that signed the installed app, with relation delegate_permission/common.get_login_creds (or handle_all_urls).
 * Plain http is only used for localhost (local testing); redirects are not followed.
 *
 * Android blocks the network for apps in the background (the "background" firewall chain), and the autofill
 * service usually runs that way, so a fetch from the service can fail even though the site is fine. Such a
 * failure is UNAVAILABLE and is never cached: the fill then goes through OpwAuthActivity, which is in the
 * foreground and verifies again (see OpwMatch.Hit.pending). Answers that did arrive are kept, encrypted with
 * the meta key, in <filesDir>/opw-autofill/dal-cache for 24 hours (a site without the file for 1 hour), so the
 * next fill request can decide without the network.
 */
object OpwDal {
  private const val TTL_OK = 24 * 60 * 60_000L
  private const val TTL_MISS = 60 * 60_000L
  private const val CACHE = "dal-cache"
  /** links: null = the site has no usable assetlinks.json (404, not JSON…) */
  private data class Entry(val links: List<Pair<String, Set<String>>>?, val at: Long)
  private val cache = ConcurrentHashMap<String, Entry>()
  @Volatile private var loaded = false

  /** "AB:CD:…" SHA-256 of each certificate that signed `pkg` */
  fun appCertificates(ctx: Context, pkg: String): Set<String> = try {
    val pm = ctx.packageManager
    val sigs = if (Build.VERSION.SDK_INT >= 28) {
      val info = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo
      if (info == null) emptyArray() else if (info.hasMultipleSigners()) info.apkContentsSigners else info.signingCertificateHistory
    } else {
      @Suppress("DEPRECATION") pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES).signatures ?: emptyArray()
    }
    sigs.map { fingerprint(it.toByteArray()) }.toSet()
  } catch (e: Exception) {
    emptySet()
  }

  fun fingerprint(cert: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(cert).joinToString(":") { "%02X".format(it) }

  private fun load(ctx: Context) {
    if (loaded) return
    synchronized(this) {
      if (loaded) return
      try {
        val o = OpwStore.readSealed(ctx, CACHE)?.let { JSONObject(it) }
        o?.keys()?.forEach { origin ->
          val e = o.getJSONObject(origin)
          val links = e.optJSONArray("links")?.let { a ->
            (0 until a.length()).map { i -> a.getJSONObject(i).let { l -> l.optString("p") to l.getJSONArray("f").let { f -> (0 until f.length()).map { f.getString(it) }.toSet() } } }
          }
          cache[origin] = Entry(links, e.optLong("at"))
        }
      } catch (_: Exception) {}
      loaded = true
    }
  }

  private fun persist(ctx: Context) {
    val now = System.currentTimeMillis()
    val o = JSONObject()
    for ((origin, e) in cache) {
      if (now - e.at > TTL_OK) continue
      o.put(origin, JSONObject().put("at", e.at).put("links", e.links?.let { ls ->
        JSONArray(ls.map { (p, f) -> JSONObject().put("p", p).put("f", JSONArray(f.toList())) })
      } ?: JSONObject.NULL))
    }
    try { OpwStore.writeSealed(ctx, CACHE, o.toString()) } catch (_: Exception) {}
  }

  private class Unreachable : Exception()

  private fun fetch(origin: String): List<Pair<String, Set<String>>>? {
    val u = URL("$origin/.well-known/assetlinks.json")
    if (u.protocol != "https" && u.host != "localhost" && u.host != "127.0.0.1") return null
    val c = try {
      (u.openConnection() as HttpURLConnection).apply {
        connectTimeout = 2500
        readTimeout = 2500
        instanceFollowRedirects = false // the spec forbids redirects for assetlinks.json
      }.also { it.responseCode }
    } catch (e: IOException) {
      throw Unreachable() // offline, DNS, background network restrictions, timeouts
    }
    if (c.responseCode != 200) return null
    return try {
      val arr = JSONArray(c.inputStream.bufferedReader().readText().take(256_000))
      (0 until arr.length()).mapNotNull { i ->
        val st = arr.optJSONObject(i) ?: return@mapNotNull null
        val rel = st.optJSONArray("relation") ?: return@mapNotNull null
        val ok = (0 until rel.length()).any { rel.optString(it) in setOf("delegate_permission/common.get_login_creds", "delegate_permission/common.handle_all_urls") }
        val target = st.optJSONObject("target") ?: return@mapNotNull null
        if (!ok || target.optString("namespace") != "android_app") return@mapNotNull null
        val fps = target.optJSONArray("sha256_cert_fingerprints") ?: return@mapNotNull null
        target.optString("package_name") to (0 until fps.length()).map { fps.optString(it).uppercase() }.toSet()
      }
    } catch (e: IOException) {
      throw Unreachable()
    } catch (e: Exception) {
      null
    }
  }

  enum class Verdict { VERIFIED, NOT_LISTED, MISMATCH, UNAVAILABLE }

  /** Does `origin` vouch for `pkg` signed with one of `certs`? Call off the main thread. */
  fun verify(ctx: Context, origin: String, pkg: String, certs: Set<String>): Verdict {
    load(ctx)
    val now = System.currentTimeMillis()
    val cached = cache[origin]?.takeIf { now - it.at < (if (it.links == null) TTL_MISS else TTL_OK) }
    val links: List<Pair<String, Set<String>>> = (if (cached != null) cached.links else try {
      fetch(origin).also {
        cache[origin] = Entry(it, now)
        persist(ctx)
      }
    } catch (e: Unreachable) {
      return Verdict.UNAVAILABLE
    }) ?: return Verdict.NOT_LISTED
    val forPkg = links.filter { it.first == pkg }
    if (forPkg.isEmpty()) return Verdict.NOT_LISTED
    return if (forPkg.any { (_, fps) -> fps.any { it in certs } }) Verdict.VERIFIED else Verdict.MISMATCH
  }
}
