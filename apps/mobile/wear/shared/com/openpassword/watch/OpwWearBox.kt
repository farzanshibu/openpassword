package com.openpassword.watch

import java.security.KeyFactory
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.spec.MGF1ParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

/**
 * The encryption of what the phone sends to the Wear OS app, compiled into both. RSA-OAEP with the watch's Keystore key
 * wraps a fresh AES-256-GCM key, like the autofill secrets (OpwStore.kt): length(2) ‖ wrapped key ‖ iv(12) ‖ ciphertext.
 */
object OpwWearBox {
  const val PATH_KEY = "/opw/key"
  const val PATH_ITEMS = "/opw/items"
  /** declared by the watch app, so that the phone can tell it's installed */
  const val CAPABILITY = "openpassword_watch"

  // Android Keystore's OAEP uses SHA-1 for MGF1, whatever the main digest is
  private val oaep = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)
  private const val RSA = "RSA/ECB/OAEPPadding"
  private const val AES = "AES/GCM/NoPadding"

  fun seal(plain: ByteArray, publicKey: ByteArray): ByteArray {
    val random = SecureRandom()
    val key = ByteArray(32).also { random.nextBytes(it) }
    val iv = ByteArray(12).also { random.nextBytes(it) }
    val wrapped = Cipher.getInstance(RSA).run {
      init(Cipher.ENCRYPT_MODE, KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(publicKey)), oaep)
      doFinal(key)
    }
    val ct = Cipher.getInstance(AES).run {
      init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
      doFinal(plain)
    }
    return byteArrayOf((wrapped.size shr 8).toByte(), wrapped.size.toByte()) + wrapped + iv + ct
  }

  fun open(box: ByteArray, key: PrivateKey): ByteArray {
    require(box.size > 2) { "damaged" }
    val n = ((box[0].toInt() and 0xff) shl 8) or (box[1].toInt() and 0xff)
    require(box.size > 2 + n + 12 + 16) { "damaged" }
    val aes = Cipher.getInstance(RSA).run {
      init(Cipher.DECRYPT_MODE, key, oaep)
      doFinal(box, 2, n)
    }
    return Cipher.getInstance(AES).run {
      init(Cipher.DECRYPT_MODE, SecretKeySpec(aes, "AES"), GCMParameterSpec(128, box, 2 + n, 12))
      doFinal(box, 2 + n + 12, box.size - 2 - n - 12)
    }
  }
}
