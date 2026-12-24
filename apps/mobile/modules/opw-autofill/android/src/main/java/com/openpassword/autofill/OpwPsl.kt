package com.openpassword.autofill

import android.content.Context

/**
 * Public Suffix List matcher (full list incl. private domains like github.io; wildcard and exception rules), same
 * algorithm as src/lib/psl.ts and OpwShared.swift. Rules: assets/public_suffix_list.txt (scripts/gen-psl.mjs).
 */
object OpwPsl {
  @Volatile private var rules: Set<String>? = null

  fun init(ctx: Context) {
    if (rules != null) return
    synchronized(this) {
      if (rules == null) rules = ctx.assets.open("public_suffix_list.txt").bufferedReader().useLines { lines ->
        lines.filter { it.isNotBlank() && !it.startsWith("//") }.toHashSet()
      }
    }
  }

  /** false until the list is loaded: then only same-host matches are allowed (fail closed) */
  val loaded: Boolean get() = rules?.isNotEmpty() == true

  /** for JVM unit tests */
  fun initWith(r: Set<String>) {
    rules = r
  }

  private fun isIp(h: String) = Regex("""^\d{1,3}(\.\d{1,3}){3}$""").matches(h) || h.contains(':')
  private fun clean(h: String) = h.trim().lowercase().removeSuffix(".")

  private fun suffixLabels(labels: List<String>): Int {
    val r = rules ?: return 1
    val n = labels.size
    for (i in 0 until n) if (r.contains("!" + labels.subList(i, n).joinToString("."))) return n - i - 1
    var best = 1
    for (i in 0 until n) {
      val rest = labels.subList(i, n).joinToString(".")
      val wild = if (i + 1 < n) "*." + labels.subList(i + 1, n).joinToString(".") else null
      if (r.contains(rest) || (wild != null && r.contains(wild))) best = maxOf(best, n - i)
    }
    return best
  }

  fun isPublicSuffix(host: String): Boolean {
    val h = clean(host)
    if (h.isEmpty() || isIp(h) || h == "localhost" || h.endsWith(".localhost")) return false
    val labels = h.split(".")
    return suffixLabels(labels) >= labels.size
  }

  /** a public suffix, or a host shared by unrelated customers such as auth0.com ("+" lines in the list) */
  fun isSharedHost(host: String): Boolean {
    val h = clean(host)
    val r = rules ?: return isPublicSuffix(h)
    return isPublicSuffix(h) || r.contains("+$h") || r.contains("+*." + h.substringAfter('.'))
  }

  /** Is `host` under `parent` with nothing shared by unrelated sites in between? No, until the list is loaded. */
  fun isOwnSubdomain(host: String, parent: String): Boolean {
    if (!loaded || parent.isEmpty() || !host.endsWith(".$parent")) return false
    var d = host
    while (d != parent) {
      d = d.substringAfter('.')
      if (isSharedHost(d)) return false
    }
    return true
  }

  /** eTLD+1 by the public list alone (it's for package names), the host for IPs/localhost, null for a bare public suffix */
  fun registrableDomain(host: String): String? {
    val h = clean(host)
    if (h.isEmpty()) return null
    if (isIp(h) || h == "localhost") return h
    if (h.endsWith(".localhost")) return "localhost"
    val labels = h.split(".")
    val n = suffixLabels(labels)
    if (labels.size <= n) return null
    return labels.subList(labels.size - n - 1, labels.size).joinToString(".")
  }
}
