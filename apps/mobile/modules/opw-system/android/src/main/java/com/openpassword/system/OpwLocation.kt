package com.openpassword.system

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper

/** One position on request, from the system's LocationManager (no Google Play services). Nothing is stored. */
object OpwLocation {
  val PERMISSIONS = arrayOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION)
  private const val TIMEOUT_MS = 20_000L

  fun granted(ctx: Context) = PERMISSIONS.any { ctx.checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }

  /** null: no position (location turned off, or none found in time) */
  @SuppressLint("MissingPermission") // the caller checked granted()
  fun once(ctx: Context, done: (Location?) -> Unit) {
    val lm = ctx.getSystemService(LocationManager::class.java)
    val fine = ctx.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
    val wanted = listOfNotNull(if (Build.VERSION.SDK_INT >= 31) LocationManager.FUSED_PROVIDER else null, LocationManager.NETWORK_PROVIDER, if (fine) LocationManager.GPS_PROVIDER else null)
    val on = wanted.filter { it in lm.allProviders && lm.isProviderEnabled(it) }
    on.mapNotNull { lm.getLastKnownLocation(it) }.filter { System.currentTimeMillis() - it.time < 60_000 }.minByOrNull { it.accuracy }?.let { return done(it) }
    val provider = on.firstOrNull() ?: return done(null)
    val main = Handler(Looper.getMainLooper())
    var finished = false
    fun finish(l: Location?) {
      if (!finished) {
        finished = true
        done(l)
      }
    }
    if (Build.VERSION.SDK_INT >= 30) {
      val cancel = CancellationSignal()
      lm.getCurrentLocation(provider, cancel, ctx.mainExecutor) { finish(it) }
      main.postDelayed({ if (!finished) { cancel.cancel(); finish(null) } }, TIMEOUT_MS)
      return
    }
    val listener = object : LocationListener {
      override fun onLocationChanged(l: Location) = finish(l)
      @Deprecated("Called by Android 9") override fun onStatusChanged(p: String?, s: Int, e: Bundle?) {}
      override fun onProviderEnabled(p: String) {}
      override fun onProviderDisabled(p: String) {}
    }
    @Suppress("DEPRECATION") lm.requestSingleUpdate(provider, listener, Looper.getMainLooper())
    main.postDelayed({ lm.removeUpdates(listener); finish(null) }, TIMEOUT_MS)
  }
}
