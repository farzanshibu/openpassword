package com.openpassword.autofill

import android.app.assist.AssistStructure
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId

/** Fields found in an app's / page's view structure, by role. */
class OpwForm {
  enum class Role {
    USERNAME, PASSWORD, NEW_PASSWORD, OTP, EMAIL,
    CARD_NUMBER, CARD_CVV, CARD_EXP, CARD_EXP_MONTH, CARD_EXP_YEAR, CARD_NAME,
    NAME, GIVEN_NAME, FAMILY_NAME, PHONE, STREET, CITY, STATE, ZIP, COUNTRY, COMPANY,
  }

  val fields = LinkedHashMap<Role, MutableList<AutofillId>>()
  val values = HashMap<AutofillId, String>()
  var packageName: String = ""
  var webDomain: String? = null
  var webScheme: String? = null
  var focused: AutofillId? = null

  fun ids(r: Role): List<AutofillId> = fields[r] ?: emptyList()
  fun has(vararg r: Role) = r.any { ids(it).isNotEmpty() }
  fun value(r: Role): String = ids(r).firstNotNullOfOrNull { values[it]?.takeIf { v -> v.isNotBlank() } } ?: ""

  val isLogin get() = has(Role.PASSWORD, Role.NEW_PASSWORD, Role.OTP) || (has(Role.USERNAME) && !isAddress)
  val isCard get() = has(Role.CARD_NUMBER)
  val isAddress get() = has(Role.STREET, Role.ZIP, Role.CITY) || (has(Role.NAME, Role.GIVEN_NAME, Role.PHONE) && !has(Role.PASSWORD))
  val allIds: List<AutofillId> get() = fields.values.flatten().distinct()

  companion object {
    fun parse(structure: AssistStructure): OpwForm {
      val f = OpwForm()
      f.packageName = structure.activityComponent?.packageName ?: ""
      for (i in 0 until structure.windowNodeCount) walk(structure.getWindowNodeAt(i).rootViewNode, f)
      // a lone email field on a login form is the username
      if (f.has(Role.PASSWORD) && !f.has(Role.USERNAME) && f.has(Role.EMAIL)) f.fields[Role.USERNAME] = f.fields.remove(Role.EMAIL)!!
      return f
    }

    private fun walk(n: AssistStructure.ViewNode, f: OpwForm) {
      n.webDomain?.takeIf { it.isNotBlank() }?.let {
        f.webDomain = it
        if (android.os.Build.VERSION.SDK_INT >= 28) f.webScheme = n.webScheme
      }
      if (n.isFocused && n.autofillId != null) f.focused = n.autofillId
      val id = n.autofillId
      if (id != null && n.autofillType == View.AUTOFILL_TYPE_TEXT && n.visibility == View.VISIBLE) {
        classify(n)?.let { role ->
          f.fields.getOrPut(role) { mutableListOf() }.add(id)
          n.autofillValue?.takeIf { it.isText }?.textValue?.toString()?.let { f.values[id] = it }
        }
      }
      for (i in 0 until n.childCount) walk(n.getChildAt(i), f)
    }

    private val HINTS: List<Pair<Role, Set<String>>> = listOf(
      Role.NEW_PASSWORD to setOf("newpassword", "new-password"),
      Role.PASSWORD to setOf("password", "current-password"),
      Role.OTP to setOf("smsotpcode", "one-time-code", "otp", "2faappotpcode", "smsotpcode1"),
      Role.USERNAME to setOf("username", "newusername"),
      Role.EMAIL to setOf("emailaddress", "email"),
      Role.CARD_NUMBER to setOf("creditcardnumber", "cc-number"),
      Role.CARD_CVV to setOf("creditcardsecuritycode", "cc-csc"),
      Role.CARD_EXP to setOf("creditcardexpirationdate", "cc-exp"),
      Role.CARD_EXP_MONTH to setOf("creditcardexpirationmonth", "cc-exp-month"),
      Role.CARD_EXP_YEAR to setOf("creditcardexpirationyear", "cc-exp-year"),
      Role.CARD_NAME to setOf("cc-name", "creditcardholdername"),
      Role.GIVEN_NAME to setOf("persongivenname", "given-name"),
      Role.FAMILY_NAME to setOf("personfamilyname", "family-name"),
      Role.NAME to setOf("personname", "name"),
      Role.PHONE to setOf("phone", "phonenumber", "tel", "phonenational"),
      Role.STREET to setOf("postaladdress", "streetaddress", "address-line1", "street-address", "extendedaddress"),
      Role.CITY to setOf("addresslocality", "address-level2"),
      Role.STATE to setOf("addressregion", "address-level1"),
      Role.ZIP to setOf("postalcode", "postal-code"),
      Role.COUNTRY to setOf("addresscountry", "country", "country-name"),
      Role.COMPANY to setOf("organization", "organization-title"),
    )

    private fun roleFromToken(t: String): Role? {
      val k = t.lowercase().trim()
      return HINTS.firstOrNull { (_, set) -> k in set }?.first
    }

    private fun classify(n: AssistStructure.ViewNode): Role? {
      n.autofillHints?.forEach { h -> roleFromToken(h)?.let { return it } }
      val html = n.htmlInfo
      val attrs = HashMap<String, String>()
      if (html != null) {
        if (html.tag.lowercase() != "input" && html.tag.lowercase() != "textarea") return null
        html.attributes?.forEach { attrs[it.first.lowercase()] = it.second ?: "" }
        attrs["autocomplete"]?.split(" ")?.forEach { t -> roleFromToken(t)?.let { return it } }
        when (attrs["type"]?.lowercase()) {
          "password" -> return if (looks(attrs.values.joinToString(" "), "new", "confirm", "register")) Role.NEW_PASSWORD else Role.PASSWORD
          "email" -> return Role.EMAIL
          "tel" -> return Role.PHONE
          "hidden", "submit", "button", "checkbox", "radio", "search" -> return null
        }
      }
      val type = n.inputType
      val cls = type and InputType.TYPE_MASK_CLASS
      val variation = type and InputType.TYPE_MASK_VARIATION
      if (cls == InputType.TYPE_CLASS_TEXT && (variation == InputType.TYPE_TEXT_VARIATION_PASSWORD || variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD || variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD)) return Role.PASSWORD
      if (cls == InputType.TYPE_CLASS_NUMBER && variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD) return Role.PASSWORD
      if (cls == InputType.TYPE_CLASS_TEXT && (variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS || variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS)) return Role.EMAIL
      if (cls == InputType.TYPE_CLASS_PHONE) return Role.PHONE
      val text = listOfNotNull(n.idEntry, n.hint?.toString(), attrs["name"], attrs["id"], attrs["placeholder"], attrs["aria-label"], attrs["label"]).joinToString(" ").lowercase()
      if (text.isBlank()) return null
      return when {
        looks(text, "otp", "one-time", "verification code", "2fa", "totp", "auth code") -> Role.OTP
        looks(text, "cvv", "cvc", "csc", "security code") -> Role.CARD_CVV
        looks(text, "card number", "cardnumber", "card_number", "ccnumber", "cc-number", "cc_number") -> Role.CARD_NUMBER
        looks(text, "exp month", "expmonth", "exp_month", "cc-exp-month") -> Role.CARD_EXP_MONTH
        looks(text, "exp year", "expyear", "exp_year", "cc-exp-year") -> Role.CARD_EXP_YEAR
        looks(text, "expir", "exp date", "mm/yy") -> Role.CARD_EXP
        looks(text, "cardholder", "name on card", "card name", "cc-name") -> Role.CARD_NAME
        looks(text, "password", "passwd", "pass") -> Role.PASSWORD
        looks(text, "email", "e-mail") -> Role.EMAIL
        looks(text, "user", "login", "account") -> Role.USERNAME
        looks(text, "first name", "firstname", "given") -> Role.GIVEN_NAME
        looks(text, "last name", "lastname", "surname", "family") -> Role.FAMILY_NAME
        looks(text, "full name", "fullname", "your name") -> Role.NAME
        looks(text, "phone", "mobile", "tel") -> Role.PHONE
        looks(text, "zip", "postal", "postcode") -> Role.ZIP
        looks(text, "city", "town") -> Role.CITY
        looks(text, "state", "province", "region") -> Role.STATE
        looks(text, "country") -> Role.COUNTRY
        looks(text, "street", "address") -> Role.STREET
        looks(text, "company", "organization") -> Role.COMPANY
        else -> null
      }
    }

    private fun looks(text: String, vararg words: String) = words.any { text.contains(it) }
  }
}
