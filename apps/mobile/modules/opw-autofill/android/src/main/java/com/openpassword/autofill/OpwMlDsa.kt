package com.openpassword.autofill

import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.signers.MLDSASigner
import java.security.SecureRandom

/**
 * ML-DSA (FIPS 204) for post-quantum passkeys, with Bouncy Castle's lightweight API: Android has no ML-DSA provider
 * that works on every version OpenPassword supports. Keys are the 32-byte seed, as packages/core/src/mldsa.ts stores
 * them ({kty: "AKP", alg, pub, priv}).
 */
object OpwMlDsa {
  /** COSE algorithm id, last byte of the OID 2.16.840.1.101.3.4.3.x */
  private class Set(val cose: Int, val oid: Int, val params: MLDSAParameters)

  private val SETS by lazy {
    mapOf(
      "ML-DSA-44" to Set(-48, 0x11, MLDSAParameters.ml_dsa_44),
      "ML-DSA-65" to Set(-49, 0x12, MLDSAParameters.ml_dsa_65),
      "ML-DSA-87" to Set(-50, 0x13, MLDSAParameters.ml_dsa_87),
    )
  }

  private fun set(alg: String) = SETS[alg] ?: throw IllegalArgumentException("Unknown passkey algorithm $alg")
  private fun key(alg: String, seed: ByteArray): MLDSAPrivateKeyParameters {
    require(seed.size == 32) { "ML-DSA seeds are 32 bytes" }
    return MLDSAPrivateKeyParameters(set(alg).params, seed)
  }

  fun byCose(cose: Int): String? = SETS.entries.firstOrNull { it.value.cose == cose }?.key
  fun cose(alg: String): Int = set(alg).cose
  fun supports(alg: String): Boolean = alg in SETS

  fun newSeed(): ByteArray = ByteArray(32).also { SecureRandom().nextBytes(it) }
  fun publicKey(alg: String, seed: ByteArray): ByteArray = key(alg, seed).publicKey

  /** pure ML-DSA with an empty context, hedged, as WebAuthn wants */
  fun sign(alg: String, seed: ByteArray, message: ByteArray): ByteArray = MLDSASigner().run {
    init(true, key(alg, seed))
    update(message, 0, message.size)
    generateSignature()
  }

  private fun der(tag: Int, body: ByteArray): ByteArray {
    val n = body.size
    val len = when {
      n < 0x80 -> byteArrayOf(n.toByte())
      n < 0x100 -> byteArrayOf(0x81.toByte(), n.toByte())
      else -> byteArrayOf(0x82.toByte(), (n shr 8).toByte(), n.toByte())
    }
    return byteArrayOf(tag.toByte()) + len + body
  }

  /** SubjectPublicKeyInfo, for the site's getPublicKey() */
  fun spki(alg: String, pub: ByteArray): ByteArray {
    val oid = byteArrayOf(0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, set(alg).oid.toByte())
    return der(0x30, der(0x30, der(0x06, oid)) + der(0x03, byteArrayOf(0) + pub))
  }
}
