package com.openpassword.autofill

import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.signers.MLDSASigner
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Post-quantum passkeys against vectors made by @openpassword/core (apps/mobile/tests/gen-mldsa-vectors.ts). */
class OpwWebAuthnTest {
  private val vectors = JSONArray(File(System.getProperty("opw.vectors") ?: "../../../tests/mldsa-vectors.json").readText()).let { a -> (0 until a.length()).map { a.getJSONObject(it) } }

  private fun verify(alg: String, pub: ByteArray, message: ByteArray, sig: ByteArray): Boolean {
    val p = mapOf("ML-DSA-44" to MLDSAParameters.ml_dsa_44, "ML-DSA-65" to MLDSAParameters.ml_dsa_65, "ML-DSA-87" to MLDSAParameters.ml_dsa_87)[alg]
    return MLDSASigner().run {
      init(false, MLDSAPublicKeyParameters(p, pub))
      update(message, 0, message.size)
      verifySignature(sig)
    }
  }

  private fun request(vararg algs: Int) = JSONObject()
    .put("rp", JSONObject().put("id", "example.com").put("name", "Example"))
    .put("user", JSONObject().put("id", "AQI").put("name", "bob").put("displayName", "Bob"))
    .put("challenge", "YQ")
    .put("pubKeyCredParams", JSONArray(algs.map { JSONObject().put("type", "public-key").put("alg", it) }))

  @Test fun sameKeysAndSignaturesAsCore() {
    assertEquals(3, vectors.size)
    for (v in vectors) {
      val alg = v.getString("alg")
      val pub = OpwStore.unb64url(v.getString("pub"))
      val signed = OpwStore.unb64url(v.getString("authenticatorData")) + OpwStore.unb64url(v.getString("clientDataHash"))
      assertEquals(v.getInt("cose"), OpwMlDsa.cose(alg))
      assertEquals(v.getString("pub"), OpwStore.b64url(OpwMlDsa.publicKey(alg, OpwStore.unb64url(v.getString("seed")))))
      assertEquals(v.getString("spki"), OpwStore.b64url(OpwMlDsa.spki(alg, pub)))
      assertTrue("$alg: core's signature", verify(alg, pub, signed, OpwStore.unb64url(v.getString("signature"))))
      val secret = JSONObject().put("credentialId", v.getString("credentialId")).put("rpId", "example.com").put("userHandle", v.getString("userHandle"))
        .put("alg", alg).put("seed", v.getString("seed")).put("signCount", 0)
      val r = JSONObject(OpwWebAuthn.assert(secret, JSONObject().put("challenge", "YXNzZXJ0"), "https://example.com", OpwStore.unb64url(v.getString("clientDataHash")), null)).getJSONObject("response")
      assertEquals(v.getString("authenticatorData"), r.getString("authenticatorData"))
      assertTrue("$alg: own signature", verify(alg, pub, signed, OpwStore.unb64url(r.getString("signature"))))
    }
  }

  @Test fun createsWithTheSitesFirstChoice() {
    for ((algs, expected) in listOf(intArrayOf(-49, -7) to "ML-DSA-65", intArrayOf(-257, -50) to "ML-DSA-87", intArrayOf(-48) to "ML-DSA-44")) {
      val c = OpwWebAuthn.create(request(*algs), "https://example.com", null, null)
      val jwk = c.passkey.getJSONObject("privateKeyJwk")
      assertEquals("AKP", jwk.getString("kty"))
      assertEquals(expected, jwk.getString("alg"))
      assertEquals(jwk.getString("priv"), c.secret.getString("seed"))
      assertFalse(c.secret.has("d"))
      val pub = OpwStore.unb64url(jwk.getString("pub"))
      assertEquals(jwk.getString("pub"), OpwStore.b64url(OpwMlDsa.publicKey(expected, OpwStore.unb64url(jwk.getString("priv")))))
      assertEquals(OpwMlDsa.cose(expected), JSONObject(c.responseJson).getJSONObject("response").getInt("publicKeyAlgorithm"))
      val r = JSONObject(OpwWebAuthn.assert(c.secret, JSONObject().put("challenge", "YQ"), "https://example.com", ByteArray(32), null)).getJSONObject("response")
      assertTrue(verify(expected, pub, OpwStore.unb64url(r.getString("authenticatorData")) + ByteArray(32), OpwStore.unb64url(r.getString("signature"))))
      // the COSE key core would write
      val v = vectors.first { it.getString("alg") == expected }
      assertEquals(v.getString("publicKeyCose").length, c.passkey.getString("publicKeyCose").length)
      assertEquals(v.getString("publicKeyCose").take(12), c.passkey.getString("publicKeyCose").take(12))
    }
  }

  @Test fun es256StaysTheDefault() {
    for (r in listOf(request(), request(-7, -49), request(-257, -7))) {
      val c = OpwWebAuthn.create(r, "https://example.com", null, null)
      assertEquals("EC", c.passkey.getJSONObject("privateKeyJwk").getString("kty"))
      assertFalse(c.secret.has("alg"))
      OpwWebAuthn.assert(c.secret, JSONObject().put("challenge", "YQ"), "https://example.com", null, null)
    }
    assertNull(OpwWebAuthn.pickAlgorithm(request(-257).getJSONArray("pubKeyCredParams")))
    assertTrue(OpwWebAuthn.canUse("") && OpwWebAuthn.canUse("ML-DSA-65") && !OpwWebAuthn.canUse("SLH-DSA"))
  }

  /** the known answers core and the iOS provider are checked with too */
  @Test fun prfKnownAnswers() {
    val file = File(System.getProperty("opw.prfVectors") ?: "../../../tests/prf-vectors.json")
    val all = JSONArray(file.readText()).let { a -> (0 until a.length()).map { a.getJSONObject(it) } }
    assertTrue(all.size >= 4)
    for (v in all) {
      val hmac = JSONObject().put("uv", v.getString("uv")).put("noUv", v.getString("noUv"))
      for ((uv, want) in listOf(true to v.getJSONObject("withUv"), false to v.getJSONObject("withoutUv"))) {
        assertTrue(want.similar(OpwWebAuthn.prf(hmac, v, uv)))
      }
    }
    assertNull(OpwWebAuthn.prf(null, JSONObject().put("first", "AQ")))
  }

  @Test fun prfOnlyWhenTheSiteAsks() {
    fun results(json: String) = JSONObject(json).getJSONObject("clientExtensionResults")
    fun get(secret: JSONObject, prf: JSONObject?) = results(OpwWebAuthn.assert(secret, JSONObject().put("challenge", "YQ").apply { if (prf != null) put("extensions", JSONObject().put("prf", prf)) }, "https://example.com", null, null))
    val a = JSONObject().put("first", "AQ")
    val b = JSONObject().put("first", "Ag").put("second", "Aw")

    val plain = OpwWebAuthn.create(request(-7), "https://example.com", null, null)
    assertFalse(plain.passkey.has("hmac") || plain.secret.has("hmac") || results(plain.responseJson).has("prf"))
    // a passkey made without PRF has nothing to answer with
    assertFalse(get(plain.secret, JSONObject().put("eval", a)).getJSONObject("prf").has("results"))

    val asked = OpwWebAuthn.create(request(-7).put("extensions", JSONObject().put("prf", JSONObject())), "https://example.com", null, null)
    assertTrue(results(asked.responseJson).getJSONObject("prf").getBoolean("enabled"))
    assertFalse(results(asked.responseJson).getJSONObject("prf").has("results"))
    val hmac = asked.passkey.getJSONObject("hmac")
    assertTrue(hmac.similar(asked.secret.getJSONObject("hmac")))
    assertEquals(32, OpwStore.unb64url(hmac.getString("uv")).size)

    val evaluated = OpwWebAuthn.create(request(-7).put("extensions", JSONObject().put("prf", JSONObject().put("eval", b))), "https://example.com", null, null)
    val atCreation = results(evaluated.responseJson).getJSONObject("prf").getJSONObject("results")
    assertTrue(atCreation.similar(get(evaluated.secret, JSONObject().put("eval", b)).getJSONObject("prf").getJSONObject("results")))
    // its own entry wins over eval; another passkey's entry doesn't count
    val id = evaluated.credentialId
    assertTrue(atCreation.similar(get(evaluated.secret, JSONObject().put("eval", a).put("evalByCredential", JSONObject().put(id, b))).getJSONObject("prf").getJSONObject("results")))
    assertFalse(get(evaluated.secret, JSONObject().put("evalByCredential", JSONObject().put("AQID", b))).getJSONObject("prf").has("results"))
    assertFalse(get(evaluated.secret, null).has("prf"))
  }
}
