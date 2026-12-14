package com.openpassword.autofill

import android.app.PendingIntent
import android.content.Intent
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePasswordCredentialRequest
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPasswordOption
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.PasswordCredentialEntry
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import org.json.JSONObject

/**
 * Credential Manager provider (Android 14+): passkeys and passwords from OpenPassword in the system sheet, and
 * "Save in OpenPassword" when an app or browser creates a passkey / saves a password. The begin* calls only read the
 * "meta" part of the index; the actual signing / creation happens in OpwAuthActivity after user verification.
 */
class OpwCredentialProviderService : CredentialProviderService() {
  private var code = 0
  private val worker = java.util.concurrent.Executors.newSingleThreadExecutor()

  override fun onCreate() {
    super.onCreate()
    OpwPsl.init(this)
  }

  /** a native (non-browser) caller: may it act for this relying party? (assetlinks.json, package + certificate) */
  private fun privileged(info: androidx.credentials.provider.CallingAppInfo?): Boolean =
    info != null && try { info.getOrigin(OpwPrivileged.allowlist(this)) != null } catch (e: Exception) { false }

  private fun pending(extras: Intent.() -> Unit): PendingIntent {
    val i = Intent(this, OpwAuthActivity::class.java).apply(extras)
    return PendingIntent.getActivity(this, 2000 + (code++), i, PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
  }

  override fun onBeginGetCredentialRequest(request: BeginGetCredentialRequest, cancellationSignal: CancellationSignal, callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>) {
    worker.execute {
      try {
        callback.onResult(beginGet(request))
      } catch (e: Exception) {
        callback.onResult(BeginGetCredentialResponse())
      }
    }
  }

  private fun beginGet(request: BeginGetCredentialRequest): BeginGetCredentialResponse {
    val caller = request.callingAppInfo
    val fromBrowser = privileged(caller)
    val accounts = try { OpwStore.readMeta(this) } catch (e: Exception) { emptyList() }
    val entries = mutableListOf<CredentialEntry>()
    for (option in request.beginGetCredentialOptions) {
      when (option) {
        is BeginGetPublicKeyCredentialOption -> {
          val req = JSONObject(option.requestJson)
          val rpId = req.optString("rpId")
          // a native app gets an RP's passkeys only when the RP's Digital Asset Links vouch for it; if they can't be
          // fetched here (no network in the background), OpwAuthActivity checks again before signing
          val verdict = if (!fromBrowser && caller != null) OpwMatch.rpVerdict(this, caller.packageName, rpId) else OpwDal.Verdict.VERIFIED
          if (verdict != OpwDal.Verdict.VERIFIED && verdict != OpwDal.Verdict.UNAVAILABLE) continue
          val recheck = if (verdict == OpwDal.Verdict.UNAVAILABLE) caller?.packageName else null
          val allow = req.optJSONArray("allowCredentials")?.let { a -> (0 until a.length()).map { a.getJSONObject(it).optString("id") }.toSet() } ?: emptySet()
          val found = OpwMatch.passkeys(accounts, rpId).map { (hit, pk) -> Triple(hit.account.accountId, pk, hit.entry.optString("title")) } +
            OpwStore.pendingRefs(this).filter { it.optString("rpId") == rpId }.map { Triple(it.optString("accountId"), it, it.optString("title")) }
          for ((account, pk, title) in found.distinctBy { it.second.optString("credentialId") }) {
            val id = pk.optString("credentialId")
            if (allow.isNotEmpty() && id !in allow) continue
            val pi = pending {
              putExtra("mode", "passkey-get"); putExtra("account", account); putExtra("credentialId", id)
              recheck?.let { putExtra("verifyPkg", it); putExtra("verifyRp", rpId) }
            }
            entries += PublicKeyCredentialEntry.Builder(this, pk.optString("userName").ifEmpty { title }, pi, option)
              .setDisplayName(title)
              .build()
          }
        }
        is BeginGetPasswordOption -> {
          val pkg = request.callingAppInfo?.packageName ?: continue
          for (hit in OpwMatch.logins(this, accounts, pkg, null, null).filter { !it.pending && it.entry.optBoolean("hasPassword") }) {
            val pi = pending { putExtra("mode", "password-get"); putExtra("account", hit.account.accountId); putExtra("item", hit.entry.optString("id")) }
            entries += PasswordCredentialEntry.Builder(this, hit.entry.optString("username"), pi, option).setDisplayName(hit.entry.optString("title")).build()
          }
        }
      }
    }
    return BeginGetCredentialResponse(credentialEntries = entries)
  }

  override fun onBeginCreateCredentialRequest(request: BeginCreateCredentialRequest, cancellationSignal: CancellationSignal, callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>) {
    worker.execute { beginCreate(request, callback) }
  }

  private fun beginCreate(request: BeginCreateCredentialRequest, callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>) {
    var recheck: Pair<String, String>? = null
    if (request is BeginCreatePublicKeyCredentialRequest && !privileged(request.callingAppInfo)) {
      val rpId = try { JSONObject(request.requestJson).optJSONObject("rp")?.optString("id") ?: "" } catch (e: Exception) { "" }
      val pkg = request.callingAppInfo?.packageName ?: ""
      val verdict = OpwMatch.rpVerdict(this, pkg, rpId)
      if (verdict != OpwDal.Verdict.VERIFIED && verdict != OpwDal.Verdict.UNAVAILABLE) {
        return callback.onError(CreateCredentialUnknownException(tr(R.string.opw_app_not_verified, rpId)))
      }
      if (verdict == OpwDal.Verdict.UNAVAILABLE) recheck = pkg to rpId
    }
    val accounts = try { OpwStore.readMeta(this) } catch (e: Exception) { emptyList() }
    if (accounts.isEmpty()) return callback.onError(CreateCredentialUnknownException(tr(R.string.opw_turn_on_first)))
    val mode = when (request) {
      is BeginCreatePublicKeyCredentialRequest -> "passkey-create"
      is BeginCreatePasswordCredentialRequest -> "password-create"
      else -> return callback.onError(CreateCredentialUnknownException(tr(R.string.opw_unsupported_type)))
    }
    val entries = accounts.map { a ->
      CreateEntry.Builder("${a.accountName} (${a.email})", pending {
        putExtra("mode", mode); putExtra("account", a.accountId); putExtra("accountName", a.accountName)
        recheck?.let { (p, rp) -> putExtra("verifyPkg", p); putExtra("verifyRp", rp) }
      })
        .setDescription(tr(R.string.opw_saved_and_synced))
        .build()
    }
    callback.onResult(BeginCreateCredentialResponse(createEntries = entries))
  }

  override fun onClearCredentialStateRequest(request: ProviderClearCredentialStateRequest, cancellationSignal: CancellationSignal, callback: OutcomeReceiver<Void?, ClearCredentialException>) {
    callback.onResult(null)
  }
}
