package com.openpassword.autofill

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.spec.MGF1ParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

/**
 * The encrypted autofill index on Android (see INDEX_FORMAT.md).
 *
 * Android Keystore keys (never leave the secure hardware / Keystore daemon):
 *  - opw_autofill_meta     AES-256-GCM, no user authentication, unlocked-device-required. Encrypts the "meta" part
 *                           (titles, usernames, URLs, package names, passkey ids) so the autofill service can show
 *                           suggestions without prompting, and the inbound queue (save requests, new passkeys).
 *  - opw_autofill_secrets  RSA-2048 OAEP. Public key ops run in software (so the app can write the index after a
 *                           sync without a prompt); the private key needs BIOMETRIC_STRONG or the device credential
 *                           within the last 15 seconds. Wraps a fresh AES-256 data key that encrypts the "secrets" part
 *                           (passwords, TOTP secrets, card numbers, CVVs, addresses, passkey private keys).
 *
 * Files in <filesDir>/opw-autofill/:
 *   index-<account>.meta     iv(12) ‖ AES-GCM(meta key, meta JSON)
 *   index-<account>.secrets  JSON {"v":1,"wrapped":b64(RSA-OAEP(dataKey)),"iv":b64,"ct":b64}
 *   pending/<uuid>.json      a passkey created here, not yet saved to the vault: meta-key part + secrets-key part
 *   inbound/<uuid>.bin       iv ‖ AES-GCM(meta key, event JSON) for the app (save requests, new passkeys)
 */
object OpwStore {
  private const val META = "opw_autofill_meta"
  private const val SECRETS = "opw_autofill_secrets"
  const val AUTH_SECONDS = 15
  private val random = SecureRandom()

  class NeedsAuth : Exception("Authentication required")
  class Invalidated : Exception("The autofill key was invalidated (screen lock or biometrics changed). Open OpenPassword to set up autofill again.")

  private fun ks(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

  fun dir(ctx: Context): File = File(ctx.filesDir, "opw-autofill").apply { mkdirs() }
  private fun sub(ctx: Context, name: String) = File(dir(ctx), name).apply { mkdirs() }

  private fun safe(s: String) = s.replace(Regex("[^A-Za-z0-9_-]"), "_")

  // ───────────── keys ─────────────

  private fun metaKey(create: Boolean): SecretKey? {
    (ks().getKey(META, null) as? SecretKey)?.let { return it }
    if (!create) return null
    val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
    val spec = KeyGenParameterSpec.Builder(META, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
      .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
      .setKeySize(256)
      .setUnlockedDeviceRequired(true)
      .build()
    g.init(spec)
    return g.generateKey()
  }

  private fun secretsPublic(create: Boolean): PublicKey? {
    val store = ks()
    val cert = store.getCertificate(SECRETS)
    if (cert != null) return KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(cert.publicKey.encoded))
    if (!create) return null
    val g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore")
    val b = KeyGenParameterSpec.Builder(SECRETS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
      .setKeySize(2048)
      .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA1)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
      .setUserAuthenticationRequired(true)
      .setInvalidatedByBiometricEnrollment(false)
    if (android.os.Build.VERSION.SDK_INT >= 30) {
      b.setUserAuthenticationParameters(AUTH_SECONDS, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
    } else {
      @Suppress("DEPRECATION")
      b.setUserAuthenticationValidityDurationSeconds(AUTH_SECONDS)
    }
    g.initialize(b.build())
    val pair = g.generateKeyPair()
    return KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(pair.public.encoded))
  }

  private fun secretsPrivate(): PrivateKey = ks().getKey(SECRETS, null) as? PrivateKey ?: throw Invalidated()

  private val oaep = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)

  private fun aesSeal(key: SecretKey, plain: ByteArray): ByteArray {
    val c = Cipher.getInstance("AES/GCM/NoPadding")
    c.init(Cipher.ENCRYPT_MODE, key)
    return c.iv + c.doFinal(plain)
  }

  private fun aesOpen(key: SecretKey, data: ByteArray): ByteArray {
    val c = Cipher.getInstance("AES/GCM/NoPadding")
    c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, data.copyOfRange(0, 12)))
    return c.doFinal(data.copyOfRange(12, data.size))
  }

  /** {"v":1,"wrapped","iv","ct"}: fresh data key, wrapped to the secrets public key (no prompt needed to write). */
  private fun sealSecrets(plain: ByteArray): JSONObject {
    val pub = secretsPublic(true)!!
    val dk = ByteArray(32).also { random.nextBytes(it) }
    val rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
    rsa.init(Cipher.ENCRYPT_MODE, pub, oaep)
    val wrapped = rsa.doFinal(dk)
    val iv = ByteArray(12).also { random.nextBytes(it) }
    val c = Cipher.getInstance("AES/GCM/NoPadding")
    c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(dk, "AES"), GCMParameterSpec(128, iv))
    val ct = c.doFinal(plain)
    dk.fill(0)
    return JSONObject().put("v", 1).put("wrapped", b64(wrapped)).put("iv", b64(iv)).put("ct", b64(ct))
  }

  /** Needs a user authentication in the last AUTH_SECONDS (BiometricPrompt / device credential). */
  private fun openSecrets(o: JSONObject): ByteArray {
    val rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
    try {
      rsa.init(Cipher.DECRYPT_MODE, secretsPrivate(), oaep)
    } catch (e: UserNotAuthenticatedException) {
      throw NeedsAuth()
    } catch (e: KeyPermanentlyInvalidatedException) {
      throw Invalidated()
    }
    val dk = rsa.doFinal(unb64(o.getString("wrapped")))
    val c = Cipher.getInstance("AES/GCM/NoPadding")
    c.init(Cipher.DECRYPT_MODE, SecretKeySpec(dk, "AES"), GCMParameterSpec(128, unb64(o.getString("iv"))))
    val out = c.doFinal(unb64(o.getString("ct")))
    dk.fill(0)
    return out
  }

  fun hasSecureLock(ctx: Context): Boolean =
    (ctx.getSystemService(Context.KEYGUARD_SERVICE) as android.app.KeyguardManager).isDeviceSecure

  // ───────────── index ─────────────

  fun write(ctx: Context, accountId: String, meta: String, secrets: String) {
    if (!hasSecureLock(ctx)) throw IllegalStateException(ctx.tr(R.string.opw_set_screen_lock))
    val mk = metaKey(true)!!
    val d = dir(ctx)
    File(d, "index-${safe(accountId)}.meta").writeBytes(aesSeal(mk, meta.toByteArray()))
    File(d, "index-${safe(accountId)}.secrets").writeText(sealSecrets(secrets.toByteArray()).toString())
    prunePending(ctx, mk, meta)
  }

  /** Pending passkeys are dropped once the vault (and so this index) has them. */
  private fun prunePending(ctx: Context, mk: SecretKey, meta: String) {
    val saved = HashSet<String>()
    JSONObject(meta).optJSONArray("entries")?.let { es ->
      for (i in 0 until es.length()) es.getJSONObject(i).optJSONArray("passkeys")?.let { pks ->
        for (j in 0 until pks.length()) saved += pks.getJSONObject(j).optString("credentialId")
      }
    }
    for (f in sub(ctx, "pending").listFiles() ?: emptyArray()) {
      try {
        val ref = JSONObject(String(aesOpen(mk, unb64(JSONObject(f.readText()).getString("ref")))))
        if (ref.optString("credentialId") in saved) f.delete()
      } catch (_: Exception) {}
    }
  }

  fun clear(ctx: Context, accountId: String?) {
    val d = dir(ctx)
    d.listFiles()?.forEach { f ->
      if (f.name.startsWith("index-") && (accountId == null || f.name.startsWith("index-${safe(accountId)}."))) f.delete()
    }
    if (accountId == null) {
      File(d, "pending").deleteRecursively()
      File(d, "dal-cache").delete()
      try {
        ks().deleteEntry(SECRETS)
      } catch (_: Exception) {}
    }
  }

  /** A small file encrypted with the meta key (unlocked device, no prompt), e.g. the Digital Asset Links cache. */
  fun writeSealed(ctx: Context, name: String, plain: String) {
    val mk = metaKey(true) ?: return
    val f = File(dir(ctx), safe(name))
    val tmp = File(dir(ctx), safe(name) + ".tmp")
    tmp.writeBytes(aesSeal(mk, plain.toByteArray()))
    tmp.renameTo(f)
  }

  fun readSealed(ctx: Context, name: String): String? {
    val mk = metaKey(false) ?: return null
    val f = File(dir(ctx), safe(name))
    if (!f.exists()) return null
    return try { String(aesOpen(mk, f.readBytes())) } catch (e: Exception) { null }
  }

  data class AccountMeta(val json: JSONObject) {
    val accountId: String get() = json.optString("accountId")
    val accountName: String get() = json.optString("accountName")
    val email: String get() = json.optString("email")
    val entries: List<JSONObject> get() = json.optJSONArray("entries")?.let { a -> (0 until a.length()).map { a.getJSONObject(it) } } ?: emptyList()
  }

  /** Every account's meta part (no prompt). */
  fun readMeta(ctx: Context): List<AccountMeta> {
    val mk = metaKey(false) ?: return emptyList()
    return dir(ctx).listFiles()?.filter { it.name.startsWith("index-") && it.name.endsWith(".meta") }?.sortedBy { it.name }?.mapNotNull { f ->
      try {
        AccountMeta(JSONObject(String(aesOpen(mk, f.readBytes()))))
      } catch (e: Exception) {
        null
      }
    } ?: emptyList()
  }

  /** One account's secrets (needs a recent authentication). */
  fun readSecrets(ctx: Context, accountId: String): JSONObject? {
    val f = File(dir(ctx), "index-${safe(accountId)}.secrets")
    if (!f.exists()) return null
    return JSONObject(String(openSecrets(JSONObject(f.readText())))).optJSONObject("entries")
  }

  /** Can the secrets key be used right now without a prompt? (false: show BiometricPrompt first) */
  fun secretsUsable(): Boolean = try {
    val rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
    rsa.init(Cipher.DECRYPT_MODE, secretsPrivate(), oaep)
    true
  } catch (e: Exception) {
    false
  }

  // ───────────── pending passkeys (created here, not in the vault yet) ─────────────

  fun addPending(ctx: Context, ref: JSONObject, secret: JSONObject) {
    val mk = metaKey(true)!!
    val o = JSONObject().put("ref", b64(aesSeal(mk, ref.toString().toByteArray()))).put("secret", sealSecrets(secret.toString().toByteArray()))
    File(sub(ctx, "pending"), "${UUID.randomUUID()}.json").writeText(o.toString())
  }

  fun pendingRefs(ctx: Context): List<JSONObject> {
    val mk = metaKey(false) ?: return emptyList()
    return sub(ctx, "pending").listFiles()?.mapNotNull { f ->
      try {
        JSONObject(String(aesOpen(mk, unb64(JSONObject(f.readText()).getString("ref")))))
      } catch (e: Exception) {
        null
      }
    } ?: emptyList()
  }

  fun pendingSecret(ctx: Context, credentialId: String): JSONObject? {
    val mk = metaKey(false) ?: return null
    for (f in sub(ctx, "pending").listFiles() ?: emptyArray()) {
      val o = JSONObject(f.readText())
      val ref = JSONObject(String(aesOpen(mk, unb64(o.getString("ref")))))
      if (ref.optString("credentialId") == credentialId) return JSONObject(String(openSecrets(o.getJSONObject("secret"))))
    }
    return null
  }

  fun clearPending(ctx: Context) {
    File(dir(ctx), "pending").deleteRecursively()
  }

  // ───────────── inbound queue (for the app) ─────────────

  fun queueInbound(ctx: Context, event: JSONObject) {
    val mk = metaKey(true)!!
    File(sub(ctx, "inbound"), "${System.currentTimeMillis()}-${UUID.randomUUID()}.bin").writeBytes(aesSeal(mk, event.toString().toByteArray()))
  }

  /** Everything queued, oldest first, each with "_id"; files stay until ackInbound (so nothing is lost if the app dies). */
  fun peekInbound(ctx: Context): JSONArray {
    val out = JSONArray()
    val mk = metaKey(false) ?: return out
    for (f in sub(ctx, "inbound").listFiles()?.sortedBy { it.name } ?: emptyList()) {
      try {
        out.put(JSONObject(String(aesOpen(mk, f.readBytes()))).put("_id", f.name))
      } catch (_: Exception) {
        f.delete() // unreadable (key reset): drop it
      }
    }
    return out
  }

  fun ackInbound(ctx: Context, ids: List<String>) {
    for (id in ids) if (!id.contains("/")) File(sub(ctx, "inbound"), id).delete()
  }

  // ───────────── helpers ─────────────

  fun b64(b: ByteArray): String = Base64.encodeToString(b, Base64.NO_WRAP)
  fun unb64(s: String): ByteArray = Base64.decode(s, Base64.DEFAULT)
  // java.util's, not android.util's, so that the passkey code runs in unit tests
  fun b64url(b: ByteArray): String = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(b)
  fun unb64url(s: String): ByteArray = java.util.Base64.getUrlDecoder().decode(s.trimEnd('='))
}
