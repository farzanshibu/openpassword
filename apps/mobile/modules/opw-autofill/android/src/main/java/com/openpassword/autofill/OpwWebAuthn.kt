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
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * WebAuthn authenticator (ES256 and ML-DSA), byte-for-byte the same layout as packages/core/src/passkey.ts, so passkeys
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
  private const val ES256 = -7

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

  /** kty AKP: {1: 7, 3: alg, -1: pub} */
  private fun coseMlDsa(alg: String, pub: ByteArray): ByteArray {
    val o = ByteArrayOutputStream()
    for (part in listOf(head(5, 3), int(1), int(7), int(3), int(OpwMlDsa.cose(alg)), int(-1), bytes(pub))) o.write(part)
    return o.toByteArray()
  }

  /** The site's first algorithm OpenPassword can make a passkey with (no list means ES256); null for none. */
  fun pickAlgorithm(params: JSONArray?): Int? {
    if (params == null || params.length() == 0) return ES256
    return (0 until params.length()).map { params.getJSONObject(it) }
      .firstOrNull { it.optString("type", "public-key") == "public-key" && (it.optInt("alg") == ES256 || OpwMlDsa.byCose(it.optInt("alg")) != null) }
      ?.optInt("alg")
  }

  /** Whether this version can sign with a stored passkey: `alg` is absent for ES256 ones (INDEX_FORMAT.md). */
  fun canUse(alg: String): Boolean = alg.isEmpty() || OpwMlDsa.supports(alg)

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

  // ── PRF extension (WebAuthn L3 §10.1.4), the same as passkeyPrf in packages/core/src/passkey.ts ──

  /**
   * {first, second?} for the site's inputs (base64url): HMAC-SHA-256(secret, SHA-256("WebAuthn PRF" ‖ 0x00 ‖ input)).
   * `hmac` is the passkey's {uv, noUv}; null (a passkey made without PRF) gives null.
   */
  fun prf(hmac: JSONObject?, inputs: JSONObject, userVerified: Boolean = true): JSONObject? {
    val secret = hmac?.optString(if (userVerified) "uv" else "noUv")?.ifEmpty { null } ?: return null
    fun one(input: String) = Mac.getInstance("HmacSHA256").run {
      init(SecretKeySpec(OpwStore.unb64url(secret), "HmacSHA256"))
      OpwStore.b64url(doFinal(sha256("WebAuthn PRF".toByteArray() + 0 + OpwStore.unb64url(input))))
    }
    val out = JSONObject().put("first", one(inputs.getString("first")))
    if (inputs.has("second") && !inputs.isNull("second")) out.put("second", one(inputs.getString("second")))
    return out
  }

  private fun prfRequest(request: JSONObject): JSONObject? = request.optJSONObject("extensions")?.optJSONObject("prf")

  private fun newSecret() = OpwStore.b64url(ByteArray(32).also { SecureRandom().nextBytes(it) })

  class Created(val responseJson: String, val passkey: JSONObject, val secret: JSONObject, val credentialId: String)

  /**
   * authenticatorMakeCredential. `request` is PublicKeyCredentialCreationOptionsJSON; when the caller (a browser)
   * supplies clientDataHash we sign over it, otherwise we build clientDataJSON for `origin`.
   */
  fun create(request: JSONObject, origin: String, clientDataHash: ByteArray?, androidPackage: String?): Created {
    val rp = request.getJSONObject("rp")
    val rpId = rp.optString("id").ifEmpty { android.net.Uri.parse(origin).host ?: "" }
    val user = request.getJSONObject("user")
    val alg = pickAlgorithm(request.optJSONArray("pubKeyCredParams")) ?: throw IllegalArgumentException("This site accepts no passkey type OpenPassword can create.")
    val pq = OpwMlDsa.byCose(alg)
    val coseKey: ByteArray
    val spki: ByteArray
    val jwk: JSONObject // as the vault stores it
    val keyParts: JSONObject // as the index has it
    if (pq != null) {
      val seed = OpwMlDsa.newSeed()
      val pub = OpwMlDsa.publicKey(pq, seed)
      coseKey = coseMlDsa(pq, pub)
      spki = OpwMlDsa.spki(pq, pub)
      jwk = JSONObject().put("kty", "AKP").put("alg", pq).put("pub", OpwStore.b64url(pub)).put("priv", OpwStore.b64url(seed))
      keyParts = JSONObject().put("alg", pq).put("seed", OpwStore.b64url(seed))
    } else {
      val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
      val pub = pair.public as ECPublicKey
      val x = fixed32(pub.w.affineX)
      val y = fixed32(pub.w.affineY)
      val d = OpwStore.b64url(fixed32((pair.private as ECPrivateKey).s))
      coseKey = cose(x, y)
      spki = pub.encoded
      jwk = JSONObject().put("kty", "EC").put("crv", "P-256").put("x", OpwStore.b64url(x)).put("y", OpwStore.b64url(y)).put("d", d)
      keyParts = JSONObject().put("d", d).put("x", OpwStore.b64url(x)).put("y", OpwStore.b64url(y))
    }
    // the site asks for PRF: the passkey gets its secrets, and results already when it gives inputs
    val prf = prfRequest(request)
    val hmac = prf?.let { JSONObject().put("uv", newSecret()).put("noUv", newSecret()) }
    val extensions = JSONObject().put("credProps", JSONObject().put("rk", true))
    if (prf != null) {
      val results = prf.optJSONObject("eval")?.let { prf(hmac, it) }
      extensions.put("prf", JSONObject().put("enabled", true).apply { if (results != null) put("results", results) })
    }
    val credId = ByteArray(16).also { SecureRandom().nextBytes(it) }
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
        .put("publicKey", OpwStore.b64url(spki))
        .put("publicKeyAlgorithm", alg))
      .put("clientExtensionResults", extensions)
    val userHandle = user.getString("id") // already base64url in the JSON form
    val now = System.currentTimeMillis()
    // packages/core PasskeyData
    val passkey = JSONObject()
      .put("credentialId", credB64).put("rpId", rpId).put("rpName", rp.optString("name").ifEmpty { rpId })
      .put("userHandle", userHandle).put("userName", user.optString("name")).put("userDisplayName", user.optString("displayName"))
      .put("privateKeyJwk", jwk)
      .put("publicKeyCose", OpwStore.b64url(coseKey)).put("signCount", 0).put("createdAt", now)
    val secret = keyParts.put("credentialId", credB64).put("rpId", rpId).put("userHandle", userHandle).put("userName", user.optString("name")).put("signCount", 0)
    if (hmac != null) {
      passkey.put("hmac", hmac)
      secret.put("hmac", hmac)
    }
    @Suppress("UNUSED_VARIABLE") val unused = clientDataHash
    return Created(response.toString(), passkey, secret, credB64)
  }

  /** authenticatorGetAssertion with a stored passkey secret {credentialId, rpId, userHandle, d | alg + seed, signCount, hmac?}. */
  fun assert(secret: JSONObject, request: JSONObject, origin: String, clientDataHash: ByteArray?, androidPackage: String?): String {
    val rpId = secret.getString("rpId")
    val ad = authData(rpId, UP or UV or BE or BS, secret.optInt("signCount", 0))
    val cdj = clientDataJSON("webauthn.get", request.getString("challenge"), origin, androidPackage)
    val hash = clientDataHash ?: sha256(cdj)
    val alg = secret.optString("alg")
    val sig = if (alg.isNotEmpty()) OpwMlDsa.sign(alg, OpwStore.unb64url(secret.getString("seed")), ad + hash)
    else Signature.getInstance("SHA256withECDSA").run {
      initSign(KeyFactory.getInstance("EC").generatePrivate(ECPrivateKeySpec(BigInteger(1, OpwStore.unb64url(secret.getString("d"))), p256)))
      update(ad)
      update(hash)
      sign() // DER, as WebAuthn wants
    }
    val id = secret.getString("credentialId")
    // PRF, when the site asked: this passkey's own inputs, else the ones for any passkey
    val extensions = JSONObject()
    prfRequest(request)?.let { asked ->
      val inputs = asked.optJSONObject("evalByCredential")?.optJSONObject(id) ?: asked.optJSONObject("eval")
      val results = inputs?.let { prf(secret.optJSONObject("hmac"), it) }
      extensions.put("prf", JSONObject().apply { if (results != null) put("results", results) })
    }
    return JSONObject()
      .put("id", id).put("rawId", id).put("type", "public-key").put("authenticatorAttachment", "platform")
      .put("response", JSONObject()
        .put("clientDataJSON", OpwStore.b64url(cdj))
        .put("authenticatorData", OpwStore.b64url(ad))
        .put("signature", OpwStore.b64url(sig))
        .put("userHandle", secret.getString("userHandle")))
      .put("clientExtensionResults", extensions)
      .toString()
  }
}
