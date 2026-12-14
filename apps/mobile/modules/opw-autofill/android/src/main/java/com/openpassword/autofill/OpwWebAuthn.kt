package com.openpassword.autofill

import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPrivateKeySpec

/**
 * WebAuthn ES256 authenticator, byte-for-byte the same layout as packages/core/src/passkey.ts, so passkeys
 * created here work in the web app / browser extension and the other way round:
 * "none" attestation, AAGUID d62b2362-3db1-4b38-808e-359440af1f5e, flags UP|UV|BE|BS (+AT on create), signCount 0.
 */
object OpwWebAuthn {
  private val AAGUID = hex("d62b23623db14b38808e359440af1f5e")
  private const val UP = 0x01
  private const val UV = 0x04
  private const val BE = 0x08
  private const val BS = 0x10
  private const val AT = 0x40

  private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
  fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)

  // ── CBOR (canonical, only what WebAuthn needs) ──
  private fun head(major: Int, n: Int): ByteArray {
    val m = major shl 5
    return when {
      n < 24 -> byteArrayOf((m or n).toByte())
      n < 0x100 -> byteArrayOf((m or 24).toByte(), n.toByte())
      n < 0x10000 -> byteArrayOf((m or 25).toByte(), (n shr 8).toByte(), n.toByte())
      else -> byteArrayOf((m or 26).toByte(), (n shr 24).toByte(), (n shr 16).toByte(), (n shr 8).toByte(), n.toByte())
    }
  }
  private fun int(v: Int) = if (v >= 0) head(0, v) else head(1, -1 - v)
  private fun bytes(b: ByteArray) = head(2, b.size) + b
  private fun text(s: String) = s.toByteArray().let { head(3, it.size) + it }

  private fun cose(x: ByteArray, y: ByteArray): ByteArray {
    val o = ByteArrayOutputStream()
    for (part in listOf(head(5, 5), int(1), int(2), int(3), int(-7), int(-1), int(1), int(-2), bytes(x), int(-3), bytes(y))) o.write(part)
    return o.toByteArray()
  }

  private fun authData(rpId: String, flags: Int, signCount: Int, attested: ByteArray? = null): ByteArray {
    val o = ByteArrayOutputStream()
    o.write(sha256(rpId.toByteArray()))
    o.write(flags)
    o.write(byteArrayOf((signCount ushr 24).toByte(), (signCount ushr 16).toByte(), (signCount ushr 8).toByte(), signCount.toByte()))
    if (attested != null) o.write(attested)
    return o.toByteArray()
  }

  private fun fixed32(b: BigInteger): ByteArray {
    val raw = b.toByteArray()
    return when {
      raw.size == 32 -> raw
      raw.size > 32 -> raw.copyOfRange(raw.size - 32, raw.size)
      else -> ByteArray(32 - raw.size) + raw
    }
  }

  private val p256: ECParameterSpec by lazy {
    AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }.getParameterSpec(ECParameterSpec::class.java)
  }

  fun clientDataJSON(type: String, challenge: String, origin: String, androidPackage: String?): ByteArray {
    val o = JSONObject().put("type", type).put("challenge", challenge).put("origin", origin).put("crossOrigin", false)
    if (androidPackage != null && origin.startsWith("android:")) o.put("androidPackageName", androidPackage)
    return o.toString().replace("\\/", "/").toByteArray()
  }

  class Created(val responseJson: String, val passkey: JSONObject, val secret: JSONObject, val credentialId: String)

  /**
   * authenticatorMakeCredential. `request` is PublicKeyCredentialCreationOptionsJSON; when the caller (a browser)
   * supplies clientDataHash we sign over it, otherwise we build clientDataJSON for `origin`.
   */
  fun create(request: JSONObject, origin: String, clientDataHash: ByteArray?, androidPackage: String?): Created {
    val rp = request.getJSONObject("rp")
    val rpId = rp.optString("id").ifEmpty { android.net.Uri.parse(origin).host ?: "" }
    val user = request.getJSONObject("user")
    val algs = request.optJSONArray("pubKeyCredParams")
    if (algs != null && algs.length() > 0 && (0 until algs.length()).none { algs.getJSONObject(it).optInt("alg") == -7 }) {
      throw IllegalArgumentException("This site doesn't accept ES256 passkeys.")
    }
    val g = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
    val pair = g.generateKeyPair()
    val pub = pair.public as ECPublicKey
    val priv = pair.private as ECPrivateKey
    val x = fixed32(pub.w.affineX)
    val y = fixed32(pub.w.affineY)
    val d = fixed32(priv.s)
    val credId = ByteArray(16).also { SecureRandom().nextBytes(it) }
    val coseKey = cose(x, y)
    val attested = ByteArrayOutputStream().apply {
      write(AAGUID); write(credId.size shr 8); write(credId.size and 0xff); write(credId); write(coseKey)
    }.toByteArray()
    val ad = authData(rpId, UP or UV or BE or BS or AT, 0, attested)
    val att = ByteArrayOutputStream().apply {
      for (part in listOf(head(5, 3), text("fmt"), text("none"), text("attStmt"), head(5, 0), text("authData"), bytes(ad))) write(part)
    }.toByteArray()
    val cdj = clientDataJSON("webauthn.create", request.getString("challenge"), origin, androidPackage)
    val credB64 = OpwStore.b64url(credId)
    val response = JSONObject()
      .put("id", credB64).put("rawId", credB64).put("type", "public-key").put("authenticatorAttachment", "platform")
      .put("response", JSONObject()
        .put("clientDataJSON", OpwStore.b64url(cdj))
        .put("attestationObject", OpwStore.b64url(att))
        .put("authenticatorData", OpwStore.b64url(ad))
        .put("transports", JSONArray(listOf("internal", "hybrid")))
        .put("publicKey", OpwStore.b64url(pub.encoded))
        .put("publicKeyAlgorithm", -7))
      .put("clientExtensionResults", JSONObject().put("credProps", JSONObject().put("rk", true)))
    val userHandle = user.getString("id") // already base64url in the JSON form
    val now = System.currentTimeMillis()
    // packages/core PasskeyData
    val passkey = JSONObject()
      .put("credentialId", credB64).put("rpId", rpId).put("rpName", rp.optString("name").ifEmpty { rpId })
      .put("userHandle", userHandle).put("userName", user.optString("name")).put("userDisplayName", user.optString("displayName"))
      .put("privateKeyJwk", JSONObject().put("kty", "EC").put("crv", "P-256").put("x", OpwStore.b64url(x)).put("y", OpwStore.b64url(y)).put("d", OpwStore.b64url(d)))
      .put("publicKeyCose", OpwStore.b64url(coseKey)).put("signCount", 0).put("createdAt", now)
    val secret = JSONObject().put("credentialId", credB64).put("rpId", rpId).put("userHandle", userHandle).put("userName", user.optString("name"))
      .put("d", OpwStore.b64url(d)).put("x", OpwStore.b64url(x)).put("y", OpwStore.b64url(y)).put("signCount", 0)
    @Suppress("UNUSED_VARIABLE") val unused = clientDataHash
    return Created(response.toString(), passkey, secret, credB64)
  }

  /** authenticatorGetAssertion with a stored passkey secret {credentialId, rpId, userHandle, d, signCount}. */
  fun assert(secret: JSONObject, request: JSONObject, origin: String, clientDataHash: ByteArray?, androidPackage: String?): String {
    val rpId = secret.getString("rpId")
    val ad = authData(rpId, UP or UV or BE or BS, secret.optInt("signCount", 0))
    val cdj = clientDataJSON("webauthn.get", request.getString("challenge"), origin, androidPackage)
    val hash = clientDataHash ?: sha256(cdj)
    val key = KeyFactory.getInstance("EC").generatePrivate(ECPrivateKeySpec(BigInteger(1, OpwStore.unb64url(secret.getString("d"))), p256))
    val sig = Signature.getInstance("SHA256withECDSA").run {
      initSign(key)
      update(ad)
      update(hash)
      sign() // DER, as WebAuthn wants
    }
    val id = secret.getString("credentialId")
    return JSONObject()
      .put("id", id).put("rawId", id).put("type", "public-key").put("authenticatorAttachment", "platform")
      .put("response", JSONObject()
        .put("clientDataJSON", OpwStore.b64url(cdj))
        .put("authenticatorData", OpwStore.b64url(ad))
        .put("signature", OpwStore.b64url(sig))
        .put("userHandle", secret.getString("userHandle")))
      .put("clientExtensionResults", JSONObject())
      .toString()
  }
}
