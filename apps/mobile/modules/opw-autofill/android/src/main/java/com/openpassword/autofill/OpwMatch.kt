package com.openpassword.autofill

import android.content.Context
import android.net.Uri
import org.json.JSONObject

/**
 * Which index entries belong to the app or web page being filled.
 *
 * Websites (same rules as the browser extension, apps/extension/src/shared/match.ts, with the full Public Suffix
 * List): a site's own host and its subdomains ("www." ignored) — never across a public suffix, so a login saved for
 * github.io never fills alice.github.io; "exact" sites only on the same host; never an https login on a plain-http
 * page (except localhost). A web domain reported by an app is trusted only when that app is a privileged browser —
 * package name and signing certificate, OpwPrivileged: any other app could show a WebView and claim to be
 * bank.example.
 *
 * Native apps:
 *  - an item linked to the app ("androidapp://<package>", optionally pinned "#sha256=<cert>") matches by package
 *    name; a pinned certificate must match the installed app's, and if one of the item's websites publishes Digital
 *    Asset Links for that package with a different certificate, it is refused;
 *  - a website login fills into an app only when the website's assetlinks.json lists the app's package name AND its
 *    signing certificate (OpwDal). Candidate websites are those whose registrable domain matches the package name
 *    (com.github.android → github.com), so filling never fetches assetlinks for unrelated sites.
 */
object OpwMatch {
  private fun stripWww(h: String) = h.lowercase().removePrefix("www.")
  private fun isLocal(h: String) = h == "localhost" || h.endsWith(".localhost") || h == "127.0.0.1"

  /** 2 = same host, 1 = subdomain, 0 = no. `scheme` is "https" when unknown. */
  fun webQuality(entry: JSONObject, host: String, scheme: String = "https"): Int {
    val urls = entry.optJSONArray("urls") ?: return 0
    var best = 0
    val page = host.lowercase()
    for (i in 0 until urls.length()) {
      val u = urls.getJSONObject(i)
      val site = Uri.parse(u.optString("url"))
      val siteHost = site.host?.lowercase() ?: continue
      if (site.scheme == "https" && scheme == "http" && !isLocal(page)) continue
      if (u.optString("match") == "exact") {
        if (siteHost == page) best = maxOf(best, 2)
        continue
      }
      val s = stripWww(siteHost)
      val p = stripWww(page)
      if (p == s) best = 2
      else if (p.endsWith(".$s") && OpwPsl.loaded && !OpwPsl.isPublicSuffix(s)) best = maxOf(best, 1)
    }
    return best
  }

  /** pinned certificates of an app link, from the index's "appCerts" ({package: ["AB:CD…"]}) */
  private fun pins(entry: JSONObject, pkg: String): Set<String> =
    entry.optJSONObject("appCerts")?.optJSONArray(pkg)?.let { a -> (0 until a.length()).map { a.optString(it).uppercase() }.toSet() } ?: emptySet()

  private fun linked(entry: JSONObject, pkg: String): Boolean {
    val apps = entry.optJSONArray("apps") ?: return false
    return (0 until apps.length()).any { apps.optString(it) == pkg }
  }

  private fun origins(entry: JSONObject): List<Pair<String, String>> {
    val urls = entry.optJSONArray("urls") ?: return emptyList()
    return (0 until urls.length()).mapNotNull { i ->
      val u = Uri.parse(urls.getJSONObject(i).optString("url"))
      val host = u.host ?: return@mapNotNull null
      val origin = "${u.scheme}://$host" + if (u.port > 0) ":${u.port}" else ""
      host.lowercase() to origin
    }
  }

  /** registrable domains a package name points at: com.github.android → github.com (and android.github.com) */
  fun packageDomains(pkg: String): Set<String> {
    val labels = pkg.lowercase().split(".")
    return (2..minOf(3, labels.size)).mapNotNull { k -> OpwPsl.registrableDomain(labels.take(k).reversed().joinToString(".")) }.toSet()
  }

  /**
   * `pending`: a website login whose assetlinks.json couldn't be fetched (the autofill service has no network in
   * the background). It is never filled as is: OpwAuthActivity, in the foreground, verifies it first.
   */
  data class Hit(val account: OpwStore.AccountMeta, val entry: JSONObject, val quality: Int, val pending: Boolean = false)

  /**
   * Logins for a page (browser + web domain) or an app (package name + signing certificate), best first.
   * May fetch assetlinks.json: call off the main thread.
   */
  fun logins(ctx: Context, accounts: List<OpwStore.AccountMeta>, pkg: String, webDomain: String?, webScheme: String?, types: Set<String> = setOf("login")): List<Hit> {
    val out = mutableListOf<Hit>()
    val trustedWeb = webDomain != null && OpwPrivileged.isBrowser(ctx, pkg)
    val certs by lazy { OpwDal.appCertificates(ctx, pkg) }
    val pkgDomains by lazy { packageDomains(pkg) }
    for (a in accounts) for (e in a.entries) {
      if (e.optString("type") !in types) continue
      if (trustedWeb) {
        val q = webQuality(e, webDomain!!, webScheme ?: "https")
        if (q > 0) out += Hit(a, e, q)
        continue
      }
      if (linked(e, pkg)) {
        val pinned = pins(e, pkg)
        if (pinned.isNotEmpty() && pinned.none { it in certs }) continue // a different app with the same package name
        if (origins(e).any { (_, o) -> OpwDal.verify(ctx, o, pkg, certs) == OpwDal.Verdict.MISMATCH }) continue
        out += Hit(a, e, 2)
        continue
      }
      // a website's login into an app: only with Digital Asset Links proof (package + certificate)
      val candidates = origins(e).filter { (host, _) -> OpwPsl.registrableDomain(host)?.let { it in pkgDomains } == true }
      val verdicts = candidates.map { (_, o) -> OpwDal.verify(ctx, o, pkg, certs) }
      if (OpwDal.Verdict.VERIFIED in verdicts) out += Hit(a, e, 1)
      else if (OpwDal.Verdict.UNAVAILABLE in verdicts) out += Hit(a, e, 1, pending = true)
    }
    return out.sortedWith(compareByDescending<Hit> { it.quality }.thenBy { it.entry.optString("title").lowercase() })
  }

  /** WebAuthn: passkeys for an RP id. */
  fun passkeys(accounts: List<OpwStore.AccountMeta>, rpId: String): List<Pair<Hit, JSONObject>> {
    val out = mutableListOf<Pair<Hit, JSONObject>>()
    for (a in accounts) for (e in a.entries) {
      val pks = e.optJSONArray("passkeys") ?: continue
      for (i in 0 until pks.length()) {
        val p = pks.getJSONObject(i)
        // never offer one this version can't sign with
        if (p.optString("rpId") == rpId && OpwWebAuthn.canUse(p.optString("alg"))) out += Hit(a, e, 2) to p
      }
    }
    return out
  }

  /** A native (non-browser) app may use passkeys of `rpId` only when the RP's assetlinks.json vouches for it. */
  fun rpVerdict(ctx: Context, pkg: String, rpId: String): OpwDal.Verdict {
    if (rpId.isEmpty() || OpwPsl.isPublicSuffix(rpId)) return OpwDal.Verdict.NOT_LISTED
    val origin = if (rpId == "localhost") "http://localhost" else "https://$rpId"
    return OpwDal.verify(ctx, origin, pkg, OpwDal.appCertificates(ctx, pkg))
  }

  fun appMayUseRp(ctx: Context, pkg: String, rpId: String): Boolean = rpVerdict(ctx, pkg, rpId) == OpwDal.Verdict.VERIFIED
}
