package com.openpassword.autofill

import android.net.Uri
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** RFC 6238 TOTP, same parsing rules as packages/core/src/totp.ts (otpauth:// URI or bare base32 secret). */
object OpwTotp {
  /** Steam Guard: five characters of Steam's own alphabet instead of digits */
  private const val STEAM = "23456789BCDFGHJKMNPQRTVWXY"
  private const val B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

  private fun base32(s: String): ByteArray? {
    var bits = 0
    var value = 0
    val out = ArrayList<Byte>()
    for (ch in s.uppercase()) {
      if (ch == ' ' || ch == '=' || ch == '-') continue
      val idx = B32.indexOf(ch)
      if (idx < 0) return null
      value = (value shl 5) or idx
      bits += 5
      if (bits >= 8) {
        out.add(((value ushr (bits - 8)) and 0xff).toByte())
        bits -= 8
      }
    }
    return out.toByteArray()
  }

  fun code(input: String, now: Long = System.currentTimeMillis()): String? {
    var secret = input.trim()
    var digits = 6
    var period = 30
    var alg = "HmacSHA1"
    var steam = false
    if (secret.lowercase().startsWith("steam://")) {
      secret = secret.substring("steam://".length).removeSuffix("/")
      steam = true
    } else if (secret.lowercase().startsWith("otpauth://")) {
      val u = Uri.parse(secret)
      secret = u.getQueryParameter("secret") ?: return null
      digits = u.getQueryParameter("digits")?.toIntOrNull() ?: 6
      period = u.getQueryParameter("period")?.toIntOrNull() ?: 30
      // Steam's own setup links say nothing but the issuer; other apps add encoder=steam
      val label = (u.path ?: "").removePrefix("/")
      val issuer = u.getQueryParameter("issuer")?.ifEmpty { null } ?: if (':' in label) label.substringBefore(':') else ""
      steam = u.getQueryParameter("encoder").equals("steam", ignoreCase = true) || issuer.equals("steam", ignoreCase = true)
      alg = when (u.getQueryParameter("algorithm")?.uppercase()?.replace("-", "")) {
        "SHA256" -> "HmacSHA256"
        "SHA512" -> "HmacSHA512"
        else -> "HmacSHA1"
      }
    }
    val key = base32(secret) ?: return null
    if (key.size < 5 || period <= 0) return null
    var counter = (now / 1000) / period
    val msg = ByteArray(8)
    for (i in 7 downTo 0) {
      msg[i] = (counter and 0xff).toByte()
      counter = counter shr 8
    }
    val mac = Mac.getInstance(alg).apply { init(SecretKeySpec(key, alg)) }.doFinal(msg)
    val off = mac[mac.size - 1].toInt() and 0x0f
    val bin = ((mac[off].toInt() and 0x7f) shl 24) or ((mac[off + 1].toInt() and 0xff) shl 16) or
      ((mac[off + 2].toInt() and 0xff) shl 8) or (mac[off + 3].toInt() and 0xff)
    if (steam) {
      var left = bin
      return buildString {
        repeat(5) {
          append(STEAM[left % STEAM.length])
          left /= STEAM.length
        }
      }
    }
    var mod = 1L
    repeat(digits) { mod *= 10 }
    return (bin.toLong() % mod).toString().padStart(digits, '0')
  }
}
