package com.openpassword.autofill

/** In-process signal from the autofill service / passkey provider to the JS module (same app process). */
object OpwEvents {
  @Volatile var listener: (() -> Unit)? = null
  fun inbound() {
    try {
      listener?.invoke()
    } catch (_: Exception) {}
  }
}
