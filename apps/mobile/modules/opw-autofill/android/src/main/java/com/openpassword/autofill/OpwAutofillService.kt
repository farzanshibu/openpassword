package com.openpassword.autofill

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.Uri
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.Field
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.InlinePresentation
import android.service.autofill.Presentations
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import android.widget.inline.InlinePresentationSpec
import androidx.autofill.inline.UiVersions
import androidx.autofill.inline.v1.InlineSuggestionUi
import org.json.JSONObject
import com.openpassword.autofill.OpwForm.Role

/**
 * OpenPassword's Android autofill service. Runs without the JavaScript runtime: suggestions come from the "meta" part of
 * the encrypted index (Keystore key, no prompt); every dataset is locked behind OpwAuthActivity, which asks for
 * the fingerprint / screen lock before the "secrets" part (passwords, codes, card numbers…) is decrypted.
 */
class OpwAutofillService : AutofillService() {
  private val worker = java.util.concurrent.Executors.newSingleThreadExecutor()

  override fun onCreate() {
    super.onCreate()
    OpwPsl.init(this)
  }

  // Matching an app may fetch the website's assetlinks.json, so the work runs off the main thread.
  override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
    val future = worker.submit {
      val response = try {
        buildResponse(request)
      } catch (e: Exception) {
        android.util.Log.w("OpenPassword", "fill request failed", e)
        null
      }
      if (!cancellationSignal.isCanceled) try {
        callback.onSuccess(response)
      } catch (_: Exception) {}
    }
    cancellationSignal.setOnCancelListener { future.cancel(true) }
  }

  private fun buildResponse(request: FillRequest): FillResponse? {
    val structure = request.fillContexts.last().structure
    val form = OpwForm.parse(structure)
    // never in OpenPassword itself or in system screens (Settings asks for the device PIN, not a website password)
    if (form.packageName == packageName || form.packageName in SYSTEM || form.allIds.isEmpty()) return null
    val accounts = try { OpwStore.readMeta(this) } catch (e: Exception) { emptyList() }
    // research P1-18: item names/usernames are only shown before unlocking when the person turned previews on
    val previews = accounts.isNotEmpty() && accounts.all { it.json.optBoolean("previews", false) }
    val specs = if (Build.VERSION.SDK_INT >= 30) request.inlineSuggestionsRequest?.inlinePresentationSpecs ?: emptyList() else emptyList()
    val maxInline = if (Build.VERSION.SDK_INT >= 30) request.inlineSuggestionsRequest?.maxSuggestionCount ?: 0 else 0
    val b = FillResponse.Builder()
    var n = 0
    fun add(title: String, subtitle: String, roles: List<Role>, extras: Intent.() -> Unit) {
      val ids = roles.flatMap { r -> form.ids(r).map { r to it } }
      if (ids.isEmpty()) return
      val auth = OpwDatasets.authIntent(this, n, ids, extras)
      val inline = if (n < maxInline && specs.isNotEmpty()) OpwDatasets.inline(this, specs[minOf(n, specs.size - 1)], title, subtitle, auth) else null
      b.addDataset(OpwDatasets.locked(this, ids.map { it.second }, title, subtitle, inline, auth))
      n++
    }
    // a web domain is only believed from a privileged browser (package + certificate); otherwise name the app
    val trustedWeb = form.webDomain?.takeIf { OpwPrivileged.isBrowser(this, form.packageName) }
    val where = trustedWeb ?: appLabel(form.packageName)
    fun addGeneric(kind: String, hits: List<Pair<String, String>>, roles: List<Role>, label: String) {
      if (hits.isEmpty()) return
      add("OpenPassword", tr(R.string.opw_count_for, label, hits.size, where), roles) {
        putExtra("kind", kind); putExtra("pick", true); putExtra("pkg", form.packageName); trustedWeb?.let { putExtra("web", it) }
        putStringArrayListExtra("only", ArrayList(hits.map { "${it.first}|${it.second}" }))
      }
    }
    val loginRoles = listOf(Role.USERNAME, Role.EMAIL, Role.PASSWORD)
    if (form.isLogin) {
      val found = OpwMatch.logins(this, accounts, form.packageName, form.webDomain, form.webScheme).take(6)
      val hits = found.filter { !it.pending }
      // website logins for this app whose assetlinks.json the service couldn't fetch: verified in the foreground
      val unverified = found.filter { it.pending && (it.entry.optBoolean("hasPassword") || it.entry.optString("username").isNotEmpty()) }
      val otpHits = hits.filter { it.entry.optBoolean("hasOtp") }
      val pwHits = hits.filter { it.entry.optBoolean("hasPassword") || it.entry.optString("username").isNotEmpty() }
      if (!previews) {
        if (form.has(Role.OTP)) addGeneric("otp", otpHits.map { it.account.accountId to it.entry.optString("id") }, listOf(Role.OTP), tr(R.string.opw_one_time_code))
        if (form.has(Role.PASSWORD, Role.USERNAME, Role.EMAIL)) addGeneric("login", pwHits.map { it.account.accountId to it.entry.optString("id") }, loginRoles, tr(R.string.opw_login))
      } else {
        if (form.has(Role.OTP)) {
          for (h in otpHits) add(tr(R.string.opw_code_for, h.entry.optString("title")), h.entry.optString("username"), listOf(Role.OTP)) {
            putExtra("kind", "otp"); putExtra("account", h.account.accountId); putExtra("item", h.entry.optString("id"))
          }
        }
        if (form.has(Role.PASSWORD, Role.USERNAME, Role.EMAIL)) {
          for (h in pwHits) add(h.entry.optString("title"), h.entry.optString("username"), loginRoles) {
            putExtra("kind", "login"); putExtra("account", h.account.accountId); putExtra("item", h.entry.optString("id"))
          }
        }
      }
      if (unverified.isNotEmpty() && form.has(Role.PASSWORD, Role.USERNAME, Role.EMAIL)) {
        add("OpenPassword", tr(R.string.opw_check_for, unverified.size, where), loginRoles) {
          putExtra("kind", "login"); putExtra("pick", true); putExtra("pkg", form.packageName); putExtra("verifyApp", form.packageName)
          putStringArrayListExtra("only", ArrayList(unverified.map { "${it.account.accountId}|${it.entry.optString("id")}" }))
        }
      }
      // "Sign in with Google": a reminder entry (fills nothing) for sites saved with a sign-in method
      if (form.has(Role.PASSWORD, Role.USERNAME, Role.EMAIL)) for (h in hits) {
        val methods = h.entry.optJSONArray("signIn") ?: continue
        for (i in 0 until methods.length()) {
          val m = methods.getJSONObject(i)
          val text = tr(R.string.opw_sign_in_with, m.optString("name"))
          add(text, if (previews) m.optString("account").ifEmpty { h.entry.optString("title") } else where, loginRoles) {
            val who = m.optString("account")
            putExtra("reminder", if (who.isEmpty()) tr(R.string.opw_reminder, h.entry.optString("title"), text) else tr(R.string.opw_reminder_account, h.entry.optString("title"), text, who))
          }
        }
      }
    }
    if (form.isCard) {
      val cards = accounts.flatMap { a -> a.entries.filter { it.optString("type") == "card" }.map { a to it } }
      if (!previews) addGeneric("card", cards.map { it.first.accountId to it.second.optString("id") }, CARD_ROLES, tr(R.string.opw_card))
      else for ((a, e) in cards) add(e.optString("title"), e.optString("subtitle"), CARD_ROLES) {
        putExtra("kind", "card"); putExtra("account", a.accountId); putExtra("item", e.optString("id"))
      }
    }
    if (form.isAddress && !form.isCard) {
      val ids = accounts.flatMap { a -> a.entries.filter { it.optString("type") == "identity" }.map { a to it } }
      if (!previews) addGeneric("identity", ids.map { it.first.accountId to it.second.optString("id") }, ADDRESS_ROLES, tr(R.string.opw_address))
      else for ((a, e) in ids) add(e.optString("title"), e.optString("subtitle"), ADDRESS_ROLES) {
        putExtra("kind", "identity"); putExtra("account", a.accountId); putExtra("item", e.optString("id"))
      }
    }
    // always: open the full list (search), so anything can be filled even without a saved website
    if (accounts.isNotEmpty()) {
      val kind = if (form.isCard) "card" else if (form.isAddress && !form.isLogin) "identity" else "login"
      val roles = when (kind) { "card" -> CARD_ROLES; "identity" -> ADDRESS_ROLES; else -> loginRoles + Role.OTP }
      add(tr(R.string.opw_search), where, roles) {
        putExtra("kind", kind); putExtra("pick", true); putExtra("pkg", form.packageName); trustedWeb?.let { putExtra("web", it) }
      }
    }
    val save = saveInfo(form)
    save?.let { b.setSaveInfo(it) }
    if (n == 0 && save == null) return null
    return b.build()
  }

  private fun saveInfo(form: OpwForm): SaveInfo? {
    val pw = form.ids(Role.PASSWORD) + form.ids(Role.NEW_PASSWORD)
    if (pw.isNotEmpty()) {
      val user = form.ids(Role.USERNAME) + form.ids(Role.EMAIL)
      return SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_PASSWORD or (if (user.isNotEmpty()) SaveInfo.SAVE_DATA_TYPE_USERNAME else 0), pw.toTypedArray())
        .apply { if (user.isNotEmpty()) setOptionalIds(user.toTypedArray()) }
        .setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE)
        .build()
    }
    if (form.isCard) {
      val optional = CARD_ROLES.filter { it != Role.CARD_NUMBER }.flatMap { form.ids(it) }
      return SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_CREDIT_CARD, form.ids(Role.CARD_NUMBER).toTypedArray())
        .apply { if (optional.isNotEmpty()) setOptionalIds(optional.toTypedArray()) }
        .setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE)
        .build()
    }
    if (form.isAddress) {
      val all = ADDRESS_ROLES.flatMap { form.ids(it) }
      if (all.isEmpty()) return null
      return SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_ADDRESS or SaveInfo.SAVE_DATA_TYPE_EMAIL_ADDRESS)
        .setOptionalIds(all.toTypedArray())
        .setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE)
        .build()
    }
    return null
  }

  override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
    try {
      val form = OpwForm.parse(request.fillContexts.last().structure)
      if (form.packageName in SYSTEM) return callback.onFailure(null)
      // values typed earlier in the flow (e.g. username on a previous screen) come from earlier contexts
      for (ctx in request.fillContexts.dropLast(1)) {
        val earlier = OpwForm.parse(ctx.structure)
        for ((role, ids) in earlier.fields) if (form.value(role).isEmpty()) {
          form.fields.getOrPut(role) { mutableListOf() }.addAll(ids)
          ids.forEach { id -> earlier.values[id]?.let { form.values[id] = it } }
        }
      }
      val trustedWeb = form.webDomain != null && OpwPrivileged.isBrowser(this, form.packageName)
      val ev = JSONObject().put("type", "save").put("source", "android-autofill").put("packageName", form.packageName)
      if (!trustedWeb) OpwDal.appCertificates(this, form.packageName).firstOrNull()?.let { ev.put("packageCert", it) }
      if (trustedWeb) ev.put("webDomain", form.webDomain).put("webScheme", form.webScheme ?: "https")
      when {
        form.value(Role.PASSWORD).isNotEmpty() || form.value(Role.NEW_PASSWORD).isNotEmpty() -> {
          ev.put("kind", "login").put("username", form.value(Role.USERNAME).ifEmpty { form.value(Role.EMAIL) })
            .put("password", form.value(Role.NEW_PASSWORD).ifEmpty { form.value(Role.PASSWORD) })
        }
        form.value(Role.CARD_NUMBER).isNotEmpty() -> {
          var month = form.value(Role.CARD_EXP_MONTH)
          var year = form.value(Role.CARD_EXP_YEAR)
          Regex("""(\d{1,2})\s*/\s*(\d{2,4})""").find(form.value(Role.CARD_EXP))?.let { m -> month = m.groupValues[1]; year = m.groupValues[2] }
          ev.put("kind", "card").put("card", JSONObject().put("number", form.value(Role.CARD_NUMBER)).put("cvv", form.value(Role.CARD_CVV))
            .put("holder", form.value(Role.CARD_NAME)).put("expMonth", month).put("expYear", year))
        }
        else -> {
          val full = form.value(Role.NAME).split(" ", limit = 2)
          ev.put("kind", "identity").put("identity", JSONObject()
            .put("firstName", form.value(Role.GIVEN_NAME).ifEmpty { full.getOrElse(0) { "" } })
            .put("lastName", form.value(Role.FAMILY_NAME).ifEmpty { full.getOrElse(1) { "" } })
            .put("email", form.value(Role.EMAIL)).put("phone", form.value(Role.PHONE)).put("street", form.value(Role.STREET))
            .put("city", form.value(Role.CITY)).put("state", form.value(Role.STATE)).put("zip", form.value(Role.ZIP))
            .put("country", form.value(Role.COUNTRY)).put("company", form.value(Role.COMPANY)))
        }
      }
      OpwStore.queueInbound(this, ev)
      OpwEvents.inbound()
      val open = Intent(Intent.ACTION_VIEW, Uri.parse("openpassword://save")).setPackage(packageName)
        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
      val pi = PendingIntent.getActivity(this, 7001, open, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
      callback.onSuccess(pi.intentSender)
    } catch (e: Exception) {
      android.util.Log.w("OpenPassword", "save request failed", e)
      callback.onFailure(tr(R.string.opw_save_failed, e.message ?: ""))
    }
  }

  private fun appLabel(pkg: String): String = try {
    packageManager.getApplicationLabel(packageManager.getApplicationInfo(pkg, 0)).toString()
  } catch (e: Exception) {
    pkg
  }

  companion object {
    val SYSTEM = setOf("com.android.settings", "com.android.systemui", "com.google.android.settings.intelligence", "com.android.permissioncontroller")
    val CARD_ROLES = listOf(Role.CARD_NUMBER, Role.CARD_CVV, Role.CARD_EXP, Role.CARD_EXP_MONTH, Role.CARD_EXP_YEAR, Role.CARD_NAME)
    val ADDRESS_ROLES = listOf(Role.NAME, Role.GIVEN_NAME, Role.FAMILY_NAME, Role.EMAIL, Role.PHONE, Role.STREET, Role.CITY, Role.STATE, Role.ZIP, Role.COUNTRY, Role.COMPANY)
  }
}

/** Dataset helpers shared by the service and OpwAuthActivity. */
object OpwDatasets {
  fun presentation(ctx: Context, title: String, subtitle: String): RemoteViews =
    RemoteViews(ctx.packageName, R.layout.opw_autofill_item).apply {
      setTextViewText(R.id.opw_title, title)
      setTextViewText(R.id.opw_subtitle, subtitle)
    }

  fun authIntent(ctx: Context, requestCode: Int, ids: List<Pair<Role, AutofillId>>, extras: Intent.() -> Unit): PendingIntent {
    val i = Intent(ctx, OpwAuthActivity::class.java)
      .putExtra("mode", "autofill")
      .putStringArrayListExtra("roles", ArrayList(ids.map { it.first.name }))
      .putParcelableArrayListExtra("ids", ArrayList(ids.map { it.second }))
      .apply(extras)
    return PendingIntent.getActivity(ctx, 1000 + requestCode, i, PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_CANCEL_CURRENT)
  }

  fun inline(ctx: Context, spec: InlinePresentationSpec, title: String, subtitle: String, attribution: PendingIntent): InlinePresentation? {
    if (Build.VERSION.SDK_INT < 30) return null
    if (!UiVersions.getVersions(spec.style).contains(UiVersions.INLINE_UI_VERSION_1)) return null
    val slice = InlineSuggestionUi.newContentBuilder(attribution)
      .setTitle(title)
      .apply { if (subtitle.isNotEmpty()) setSubtitle(subtitle) }
      .setStartIcon(Icon.createWithResource(ctx, R.drawable.opw_key))
      .build().slice
    return InlinePresentation(slice, spec, false)
  }

  /** A suggestion whose values are only known after OpwAuthActivity unlocked the secrets. */
  @Suppress("DEPRECATION")
  fun locked(ctx: Context, ids: List<AutofillId>, title: String, subtitle: String, inline: InlinePresentation?, auth: PendingIntent): Dataset {
    val rv = presentation(ctx, title, subtitle)
    if (Build.VERSION.SDK_INT >= 33) {
      val p = Presentations.Builder().setMenuPresentation(rv).apply { if (inline != null) setInlinePresentation(inline) }.build()
      val b = Dataset.Builder(p)
      for (id in ids.distinct()) b.setField(id, null)
      return b.setAuthentication(auth.intentSender).build()
    }
    val b = Dataset.Builder(rv)
    if (inline != null && Build.VERSION.SDK_INT >= 30) b.setInlinePresentation(inline)
    for (id in ids.distinct()) b.setValue(id, null)
    return b.setAuthentication(auth.intentSender).build()
  }

  /** The unlocked dataset returned as EXTRA_AUTHENTICATION_RESULT. */
  @Suppress("DEPRECATION")
  fun filled(ctx: Context, values: List<Pair<AutofillId, String>>, title: String): Dataset {
    val rv = presentation(ctx, title, "")
    if (Build.VERSION.SDK_INT >= 33) {
      val b = Dataset.Builder(Presentations.Builder().setMenuPresentation(rv).build())
      for ((id, v) in values) b.setField(id, Field.Builder().setValue(AutofillValue.forText(v)).build())
      return b.build()
    }
    val b = Dataset.Builder(rv)
    for ((id, v) in values) b.setValue(id, AutofillValue.forText(v))
    return b.build()
  }
}
