package com.openpassword.autofill

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.credentials.CreatePasswordResponse
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.CreatePasswordRequest
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPasswordOption
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PasswordCredential
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.PendingIntentHandler
import org.json.JSONObject
import java.security.MessageDigest
import com.openpassword.autofill.OpwForm.Role

/**
 * Unlocks the autofill index's secrets (fingerprint / face / screen lock) and completes:
 *  - autofill datasets (logins, one-time codes, cards, addresses), incl. "Search OpenPassword…" picks
 *  - Credential Manager requests: passkey sign-in, passkey creation, password sign-in, password saving
 */
class OpwAuthActivity : AppCompatActivity() {
  private val mode get() = intent.getStringExtra("mode") ?: "autofill"

  override fun attachBaseContext(base: Context) = super.attachBaseContext(OpwL10n.context(base))

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    OpwPsl.init(this)
    intent.getStringExtra("reminder")?.let { text ->
      // a "Sign in with …" reminder: nothing to unlock or fill
      Toast.makeText(this, text, Toast.LENGTH_LONG).show()
      setResult(Activity.RESULT_CANCELED)
      finish()
      return
    }
    val start = { if (mode == "passkey-create" || mode == "password-create") confirmCreate() else unlockThen { proceed() } }
    // a native app's passkey request whose Digital Asset Links the (background) provider service couldn't fetch:
    // check now, in the foreground, before anything is signed or created
    val vPkg = intent.getStringExtra("verifyPkg")
    val vRp = intent.getStringExtra("verifyRp")
    if (vPkg != null && vRp != null) {
      Thread {
        val ok = OpwMatch.appMayUseRp(this, vPkg, vRp)
        runOnUiThread { if (ok) start() else cancel(tr(R.string.opw_app_not_verified, vRp)) }
      }.start()
      return
    }
    start()
  }

  // ───────────── authentication ─────────────

  private fun unlockThen(next: () -> Unit) {
    if (OpwStore.secretsUsable()) return next()
    val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this), object : BiometricPrompt.AuthenticationCallback() {
      override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) = next()
      override fun onAuthenticationError(errorCode: Int, errString: CharSequence) = cancel(errString.toString())
    })
    val info = BiometricPrompt.PromptInfo.Builder()
      .setTitle(tr(R.string.opw_unlock_title))
      .setSubtitle(subtitle())
      .setAllowedAuthenticators(BIOMETRIC_STRONG or DEVICE_CREDENTIAL)
      .build()
    prompt.authenticate(info)
  }

  private fun subtitle(): String = when (mode) {
    "passkey-get" -> tr(R.string.opw_sign_in_passkey)
    "passkey-create" -> tr(R.string.opw_save_passkey_title)
    "password-create" -> tr(R.string.opw_save_password_title)
    else -> tr(R.string.opw_fill_from)
  }

  private fun cancel(msg: String? = null) {
    if (msg != null && (mode != "autofill" || intent.hasExtra("verifyApp"))) Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
    when (mode) {
      "passkey-get", "password-get" -> {
        val r = Intent()
        PendingIntentHandler.setGetCredentialException(r, GetCredentialUnknownException(msg ?: tr(R.string.opw_cancelled)))
        setResult(Activity.RESULT_OK, r)
      }
      "passkey-create", "password-create" -> {
        val r = Intent()
        PendingIntentHandler.setCreateCredentialException(r, CreateCredentialUnknownException(msg ?: tr(R.string.opw_cancelled)))
        setResult(Activity.RESULT_OK, r)
      }
      else -> setResult(Activity.RESULT_CANCELED)
    }
    finish()
  }

  private fun proceed() {
    try {
      when (mode) {
        "autofill" -> autofill()
        "passkey-get" -> passkeyGet()
        "password-get" -> passwordGet()
        else -> cancel()
      }
    } catch (e: OpwStore.NeedsAuth) {
      unlockThen { proceed() }
    } catch (e: OpwStore.Invalidated) {
      cancel(tr(R.string.opw_key_invalidated))
    } catch (e: Exception) {
      android.util.Log.w("OpenPassword", "auth activity failed", e)
      cancel(e.message)
    }
  }

  // ───────────── autofill ─────────────

  private fun autofill() {
    val kind = intent.getStringExtra("kind") ?: "login"
    if (intent.getBooleanExtra("pick", false)) return pick(kind)
    val account = intent.getStringExtra("account") ?: return cancel()
    val item = intent.getStringExtra("item") ?: return cancel()
    fillWith(account, item, kind)
  }

  private fun pick(kind: String) {
    val app = intent.getStringExtra("verifyApp") ?: return pick(kind, null)
    // website logins for a native app: fill only those whose assetlinks.json lists the app (package + certificate)
    Thread {
      val verified = try {
        OpwMatch.logins(this, OpwStore.readMeta(this), app, null, null).filter { !it.pending }.map { "${it.account.accountId}|${it.entry.optString("id")}" }.toSet()
      } catch (e: Exception) {
        emptySet()
      }
      runOnUiThread {
        val only = intent.getStringArrayListExtra("only")?.toSet()?.intersect(verified) ?: emptySet()
        if (only.isEmpty()) cancel(tr(R.string.opw_not_filled_unverified))
        else pick(kind, only)
      }
    }.start()
  }

  private fun pick(kind: String, verifiedOnly: Set<String>?) {
    val accounts = OpwStore.readMeta(this)
    val type = if (kind == "otp") "login" else kind
    val only = verifiedOnly ?: intent.getStringArrayListExtra("only")?.toSet()
    val rows = accounts.flatMap { a -> a.entries.filter { it.optString("type") == type && (kind != "otp" || it.optBoolean("hasOtp")) }.map { a to it } }
      .filter { (a, e) -> only == null || "${a.accountId}|${e.optString("id")}" in only }
      .sortedBy { it.second.optString("title").lowercase() }
    if (rows.isEmpty()) return cancel()
    // previews off: the matches were found without showing them; one match fills right away after unlocking
    if (only != null && rows.size == 1) return fillWith(rows[0].first.accountId, rows[0].second.optString("id"), kind)
    val labels = rows.map { (a, e) ->
      val sub = e.optString("subtitle")
      (e.optString("title") + if (sub.isNotEmpty()) " — $sub" else "") + if (accounts.size > 1) " (${a.accountName})" else ""
    }.toTypedArray()
    AlertDialog.Builder(this)
      .setTitle(intent.getStringExtra("web") ?: tr(R.string.opw_choose_item))
      .setItems(labels) { _, i -> fillWith(rows[i].first.accountId, rows[i].second.optString("id"), kind) }
      .setOnCancelListener { cancel() }
      .show()
  }

  /** Item usage ("fill": ids and the kind of field only) queued for the app, which reports it when it's next unlocked. */
  private fun reportFill(account: String, item: String, vaultId: String?, field: String) {
    if (vaultId.isNullOrEmpty()) return
    try {
      OpwStore.queueInbound(this, JSONObject().put("type", "usage").put("accountId", account).put("itemId", item).put("vaultId", vaultId)
        .put("action", "fill").put("field", field).put("at", System.currentTimeMillis()))
    } catch (_: Exception) {}
  }

  private fun fillWith(account: String, item: String, kind: String) {
    val secrets = OpwStore.readSecrets(this, account) ?: return cancel(tr(R.string.opw_item_unavailable))
    val s = secrets.optJSONObject(item) ?: return cancel(tr(R.string.opw_item_unavailable))
    val meta = OpwStore.readMeta(this).firstOrNull { it.accountId == account }?.entries?.firstOrNull { it.optString("id") == item }
    val roles = intent.getStringArrayListExtra("roles") ?: arrayListOf()
    @Suppress("DEPRECATION")
    val ids: ArrayList<AutofillId> = (if (Build.VERSION.SDK_INT >= 33) intent.getParcelableArrayListExtra("ids", AutofillId::class.java) else intent.getParcelableArrayListExtra("ids")) ?: arrayListOf()
    val username = meta?.optString("username") ?: ""
    val card = s.optJSONObject("card")
    val ident = s.optJSONObject("identity")
    val values = mutableListOf<Pair<AutofillId, String>>()
    for ((i, id) in ids.withIndex()) {
      val v: String? = when (Role.valueOf(roles[i])) {
        Role.USERNAME, Role.EMAIL -> if (kind == "identity") ident?.optString("email") else username
        Role.PASSWORD, Role.NEW_PASSWORD -> s.optString("password").ifEmpty { null }
        Role.OTP -> s.optString("otp").ifEmpty { null }?.let { OpwTotp.code(it) }
        Role.CARD_NUMBER -> card?.optString("number")
        Role.CARD_CVV -> card?.optString("cvv")
        Role.CARD_NAME -> card?.optString("holder")
        Role.CARD_EXP_MONTH -> card?.optString("expMonth")
        Role.CARD_EXP_YEAR -> card?.optString("expYear")
        Role.CARD_EXP -> card?.let { c -> if (c.optString("expMonth").isEmpty()) null else "${c.optString("expMonth")}/${c.optString("expYear").takeLast(2)}" }
        Role.NAME -> ident?.optString("fullName")
        Role.GIVEN_NAME -> ident?.optString("firstName")
        Role.FAMILY_NAME -> ident?.optString("lastName")
        Role.PHONE -> ident?.optString("phone")
        Role.STREET -> ident?.optString("street")
        Role.CITY -> ident?.optString("city")
        Role.STATE -> ident?.optString("state")
        Role.ZIP -> ident?.optString("zip")
        Role.COUNTRY -> ident?.optString("country")
        Role.COMPANY -> ident?.optString("company")
      }
      if (!v.isNullOrEmpty()) values += id to v
    }
    if (values.isEmpty()) return cancel()
    reportFill(account, item, meta?.optString("vaultId"), when (kind) {
      "otp" -> "otp"
      "card" -> "card"
      "identity" -> "other"
      else -> if (roles.any { it == Role.PASSWORD.name || it == Role.NEW_PASSWORD.name }) "password" else "username"
    })
    val dataset = OpwDatasets.filled(this, values, meta?.optString("title") ?: "OpenPassword")
    setResult(Activity.RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset))
    finish()
  }

  // ───────────── Credential Manager ─────────────

  private fun originOf(info: CallingAppInfo): String {
    val privileged = try { info.getOrigin(OpwPrivileged.allowlist(this)) } catch (e: Exception) { null }
    if (privileged != null) return privileged.removeSuffix("/")
    // a native app: the RP checks this against its Digital Asset Links
    @Suppress("DEPRECATION")
    val cert = info.signingInfo.apkContentsSigners.first().toByteArray()
    return "android:apk-key-hash:" + OpwStore.b64url(MessageDigest.getInstance("SHA-256").digest(cert))
  }

  private fun passkeyGet() {
    val req = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent) ?: return cancel()
    val option = req.credentialOptions.filterIsInstance<GetPublicKeyCredentialOption>().firstOrNull() ?: return cancel()
    val request = JSONObject(option.requestJson)
    val credentialId = intent.getStringExtra("credentialId") ?: return cancel()
    val account = intent.getStringExtra("account")
    val secret = account?.let { OpwStore.readSecrets(this, it) }?.let { all ->
      all.keys().asSequence().mapNotNull { all.optJSONObject(it)?.optJSONArray("passkeys") }.flatMap { a -> (0 until a.length()).map { a.getJSONObject(it) } }
        .firstOrNull { it.optString("credentialId") == credentialId }
    } ?: OpwStore.pendingSecret(this, credentialId) ?: return cancel(tr(R.string.opw_passkey_gone))
    val origin = originOf(req.callingAppInfo)
    val json = OpwWebAuthn.assert(secret, request, origin, option.clientDataHash, req.callingAppInfo.packageName)
    val r = Intent()
    PendingIntentHandler.setGetCredentialResponse(r, GetCredentialResponse(PublicKeyCredential(json)))
    setResult(Activity.RESULT_OK, r)
    finish()
  }

  private fun passwordGet() {
    PendingIntentHandler.retrieveProviderGetCredentialRequest(intent) ?: return cancel()
    val account = intent.getStringExtra("account") ?: return cancel()
    val item = intent.getStringExtra("item") ?: return cancel()
    val s = OpwStore.readSecrets(this, account)?.optJSONObject(item) ?: return cancel()
    val username = OpwStore.readMeta(this).firstOrNull { it.accountId == account }?.entries?.firstOrNull { it.optString("id") == item }?.optString("username") ?: ""
    val r = Intent()
    PendingIntentHandler.setGetCredentialResponse(r, GetCredentialResponse(PasswordCredential(username, s.optString("password"))))
    setResult(Activity.RESULT_OK, r)
    finish()
  }

  private fun confirmCreate() {
    val req = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent) ?: return cancel()
    val account = intent.getStringExtra("account") ?: ""
    val accountName = intent.getStringExtra("accountName") ?: "OpenPassword"
    val call = req.callingRequest
    val message = when (call) {
      is CreatePublicKeyCredentialRequest -> {
        val j = JSONObject(call.requestJson)
        tr(R.string.opw_save_passkey_question, j.optJSONObject("rp")?.optString("id") ?: "", j.optJSONObject("user")?.optString("name") ?: "", accountName)
      }
      is CreatePasswordRequest -> tr(R.string.opw_save_password_question, call.id, accountName)
      else -> return cancel()
    }
    AlertDialog.Builder(this)
      .setTitle("OpenPassword")
      .setMessage(message + "\n\n" + tr(R.string.opw_added_next_open))
      .setPositiveButton(tr(R.string.opw_save)) { _, _ -> unlockThen { finishCreate(account, req) } }
      .setNegativeButton(tr(R.string.opw_cancel)) { _, _ -> cancel() }
      .setOnCancelListener { cancel() }
      .show()
  }

  private fun finishCreate(account: String, req: androidx.credentials.provider.ProviderCreateCredentialRequest) {
    try {
      when (val call = req.callingRequest) {
        is CreatePublicKeyCredentialRequest -> {
          val request = JSONObject(call.requestJson)
          val origin = originOf(req.callingAppInfo)
          // refuse when the site lists one of our credentials as already registered
          val exclude = request.optJSONArray("excludeCredentials")
          if (exclude != null && exclude.length() > 0) {
            val rpId = request.optJSONObject("rp")?.optString("id") ?: ""
            val mine = OpwMatch.passkeys(OpwStore.readMeta(this), rpId).map { it.second.optString("credentialId") }.toSet() +
              OpwStore.pendingRefs(this).filter { it.optString("rpId") == rpId }.map { it.optString("credentialId") }
            if ((0 until exclude.length()).any { exclude.getJSONObject(it).optString("id") in mine }) return cancel(tr(R.string.opw_passkey_exists))
          }
          val created = OpwWebAuthn.create(request, origin, call.clientDataHash, req.callingAppInfo.packageName)
          OpwStore.queueInbound(this, JSONObject().put("type", "passkey").put("accountId", account).put("origin", if (origin.startsWith("http")) origin else "https://${created.passkey.optString("rpId")}").put("passkey", created.passkey))
          OpwStore.addPending(this, JSONObject().put("accountId", account).put("credentialId", created.credentialId).put("rpId", created.passkey.optString("rpId"))
            .put("userName", created.passkey.optString("userName")).put("title", created.passkey.optString("rpName")), created.secret)
          OpwEvents.inbound()
          val r = Intent()
          PendingIntentHandler.setCreateCredentialResponse(r, CreatePublicKeyCredentialResponse(created.responseJson))
          setResult(Activity.RESULT_OK, r)
          finish()
        }
        is CreatePasswordRequest -> {
          val pkg = req.callingAppInfo.packageName
          OpwStore.queueInbound(this, JSONObject().put("type", "save").put("kind", "login").put("source", "android-credential-manager")
            .put("username", call.id).put("password", call.password).put("packageName", pkg))
          OpwEvents.inbound()
          val r = Intent()
          PendingIntentHandler.setCreateCredentialResponse(r, CreatePasswordResponse())
          setResult(Activity.RESULT_OK, r)
          finish()
        }
        else -> cancel()
      }
    } catch (e: Exception) {
      android.util.Log.w("OpenPassword", "create failed", e)
      cancel(e.message)
    }
  }
}
