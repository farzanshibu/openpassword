package com.openpassword.watch

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.location.Location
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import com.openpassword.autofill.OpwTotp
import com.openpassword.system.OpwLocation

private const val ACCENT = 0xFF6AA1FF.toInt()
private const val SECONDARY = 0xFFA3A3A3.toInt()

/** A scrolling column with room for round screens; not in screenshots or the recents list, emptied when it's covered. */
abstract class ColumnActivity : Activity() {
  protected lateinit var column: LinearLayout

  override fun onCreate(state: Bundle?) {
    super.onCreate(state)
    window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    val side = resources.displayMetrics.widthPixels / 10
    column = LinearLayout(this).apply {
      orientation = LinearLayout.VERTICAL
      setPadding(side, side * 2, side, side * 3)
    }
    setContentView(ScrollView(this).apply {
      isVerticalScrollBarEnabled = true
      addView(column)
      requestFocus() // the crown scrolls it
      isFocusableInTouchMode = true
    })
  }

  override fun onResume() {
    super.onResume()
    fill()
  }

  override fun onPause() {
    super.onPause()
    column.removeAllViews()
  }

  protected abstract fun fill()

  protected fun dp(n: Int) = (n * resources.displayMetrics.density).toInt()

  protected fun line(text: CharSequence, size: Float = 14f, color: Int = Color.WHITE, center: Boolean = false, click: (() -> Unit)? = null): TextView = TextView(this).apply {
    this.text = text
    textSize = size
    setTextColor(color)
    if (center) gravity = Gravity.CENTER
    if (click != null) {
      minHeight = dp(44)
      gravity = Gravity.CENTER_VERTICAL
      setOnClickListener { click() }
    }
    column.addView(this, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(2) })
  }

  protected fun item(i: WatchItem, detail: String) {
    line(SpannableStringBuilder(i.title).apply {
      if (detail.isNotEmpty()) {
        append("\n$detail")
        setSpan(ForegroundColorSpan(SECONDARY), i.title.length, length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
      }
    }, 16f) { startActivity(Intent(this, ItemActivity::class.java).putExtra("id", i.id)) }
  }
}

class ItemsActivity : ColumnActivity() {
  companion object {
    /** set while the list is on screen */
    var changed: (() -> Unit)? = null
  }

  private var here: Location? = null
  private var looked = false

  override fun onResume() {
    super.onResume()
    changed = { runOnUiThread { fill() } }
  }

  override fun onPause() {
    changed = null
    here = null
    looked = false
    super.onPause()
  }

  override fun fill() {
    column.removeAllViews()
    if (!WatchStore.hasLock(this)) {
      WatchStore.items(this) // deletes what's left from before the lock was turned off
      line(getString(R.string.set_lock_title), 16f, center = true)
      line(getString(R.string.set_lock_text), 13f, SECONDARY, center = true)
      return
    }
    val items = WatchStore.items(this)
    if (items == null) {
      WatchStore.hello(this)
      line(getString(R.string.empty_title), 16f, center = true)
      line(getString(R.string.empty_text), 13f, SECONDARY, center = true)
      return
    }
    if (items.any { it.places.isNotEmpty() }) {
      val near = here?.let { nearby(items, it) } ?: emptyList()
      line(getString(R.string.nearby), 12f, SECONDARY)
      for ((i, p) in near) item(i, p.name)
      if (near.isEmpty()) line(getString(if (looked) R.string.nearby_none else R.string.nearby_find), 14f, ACCENT) { look() }
      line(getString(R.string.all_items), 12f, SECONDARY)
    }
    for (i in items) item(i, i.subtitle)
  }

  /** within 500 m, nearest first (packages/core/src/locations.ts nearbyItems) */
  private fun nearby(items: List<WatchItem>, at: Location): List<Pair<WatchItem, WatchPlace>> = items.mapNotNull { i ->
    i.places.map { p ->
      val d = FloatArray(1)
      Location.distanceBetween(at.latitude, at.longitude, p.lat, p.lng, d)
      Triple(i, p, d[0])
    }.minByOrNull { it.third }
  }.filter { it.third <= 500 }.sortedBy { it.third }.map { it.first to it.second }

  private fun look() {
    if (!OpwLocation.granted(this)) return requestPermissions(OpwLocation.PERMISSIONS, 1)
    OpwLocation.once(this) { l ->
      if (changed == null) return@once // left meanwhile
      here = l
      looked = true
      fill()
    }
  }

  override fun onRequestPermissionsResult(code: Int, permissions: Array<out String>, results: IntArray) {
    super.onRequestPermissionsResult(code, permissions, results)
    if (OpwLocation.granted(this)) look()
  }
}

class ItemActivity : ColumnActivity() {
  private val timer = Handler(Looper.getMainLooper())
  private var codes: List<Pair<TextView, String>> = emptyList()
  private val tick = object : Runnable {
    override fun run() {
      for ((view, uri) in codes) {
        val c = OpwTotp.code(uri)
        val period = Regex("[?&]period=(\\d+)").find(uri)?.groupValues?.get(1)?.toLongOrNull()?.takeIf { it > 0 } ?: 30
        view.text = if (c == null) getString(R.string.bad_code) else "${c.chunked(if (c.length == 8) 4 else 3).joinToString(" ")}   ${period - System.currentTimeMillis() / 1000 % period}"
      }
      if (codes.isNotEmpty()) timer.postDelayed(this, 1000)
    }
  }

  override fun fill() {
    column.removeAllViews()
    val item = WatchStore.items(this)?.firstOrNull { it.id == intent.getStringExtra("id") } ?: return finish()
    line(item.title, 17f, center = true)
    val otps = mutableListOf<Pair<TextView, String>>()
    for (f in item.fields) {
      line(f.label, 12f, SECONDARY)
      when (f.type) {
        "otp" -> otps += line("", 22f).apply { typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD) } to f.value
        "concealed" -> {
          var shown = false
          lateinit var large: TextView
          lateinit var value: TextView
          value = line("••••••••", 16f) {
            shown = !shown
            value.text = if (shown) f.value else "••••••••"
            large.visibility = if (shown) View.VISIBLE else View.GONE
          }
          value.typeface = Typeface.MONOSPACE
          value.contentDescription = getString(R.string.reveal)
          large = line(getString(R.string.large_type), 13f, ACCENT) { large(f.value) }
          large.visibility = View.GONE
        }
        else -> line(f.value, 16f) { large(f.value) }
      }
    }
    codes = otps
    timer.removeCallbacks(tick)
    tick.run()
  }

  private fun large(text: String) {
    LargeTypeActivity.text = text
    startActivity(Intent(this, LargeTypeActivity::class.java))
  }

  override fun onPause() {
    codes = emptyList()
    timer.removeCallbacks(tick)
    super.onPause()
  }
}

class LargeTypeActivity : ColumnActivity() {
  companion object {
    /** never in an intent: those are kept by the system */
    var text = ""
  }

  override fun fill() {
    column.removeAllViews()
    if (text.isEmpty()) return finish()
    val s = SpannableStringBuilder()
    for (ch in text) {
      s.append(if (ch == ' ') '␣' else ch)
      val color = if (ch.isDigit()) ACCENT else if (ch.isLetter() || ch == ' ') Color.WHITE else 0xFFFF6B61.toInt()
      s.setSpan(ForegroundColorSpan(color), s.length - 1, s.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
    }
    line(s, 32f, center = true).typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
  }

  override fun onPause() {
    text = ""
    super.onPause()
    finish()
  }
}
