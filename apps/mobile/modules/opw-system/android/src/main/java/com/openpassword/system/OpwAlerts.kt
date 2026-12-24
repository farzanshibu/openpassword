package com.openpassword.system

import android.Manifest
import android.app.AlarmManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import org.json.JSONArray
import org.json.JSONObject

/**
 * Local notifications for items that are about to expire. JavaScript decides what they say (src/lib/expiry.ts): an
 * item's title only when the person allowed it. Inexact alarms (no exact-alarm permission); the list is kept in the
 * app's own preferences because alarms are lost when the device restarts.
 */
object OpwAlerts {
  const val CHANNEL = "expiry"
  private const val ID = "id"

  private fun prefs(ctx: Context) = ctx.getSharedPreferences("opw-alerts", Context.MODE_PRIVATE)

  private fun list(ctx: Context): List<JSONObject> {
    val a = JSONArray(prefs(ctx).getString("list", "[]"))
    return (0 until a.length()).map { a.getJSONObject(it) }
  }

  private fun pending(ctx: Context, id: String): PendingIntent {
    // the id is in the data: extras don't tell two pending intents apart
    val i = Intent(ctx, OpwAlertReceiver::class.java).setData(Uri.fromParts("opw-alert", id, null)).putExtra(ID, id)
    return PendingIntent.getBroadcast(ctx, 0, i, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
  }

  fun allowed(ctx: Context): Boolean =
    (Build.VERSION.SDK_INT < 33 || ctx.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED) &&
      ctx.getSystemService(NotificationManager::class.java).areNotificationsEnabled()

  /** Replaces what was scheduled for one account: ids start with "<account>|". */
  fun set(ctx: Context, accountId: String, entries: List<JSONObject>) {
    val am = ctx.getSystemService(AlarmManager::class.java)
    val prefix = "$accountId|"
    val (mine, others) = list(ctx).partition { it.getString(ID).startsWith(prefix) }
    for (old in mine) am.cancel(pending(ctx, old.getString(ID)))
    if (entries.isEmpty()) {
      val nm = ctx.getSystemService(NotificationManager::class.java)
      for (n in nm.activeNotifications) if (n.tag?.startsWith(prefix) == true) nm.cancel(n.tag, n.id)
    }
    save(ctx, others + entries.map { it.put(ID, prefix + it.getString(ID)) })
    schedule(ctx)
  }

  private fun save(ctx: Context, all: List<JSONObject>) = prefs(ctx).edit().putString("list", JSONArray(all).toString()).apply()

  fun schedule(ctx: Context) {
    val am = ctx.getSystemService(AlarmManager::class.java)
    for (e in list(ctx)) am.set(AlarmManager.RTC_WAKEUP, e.getLong("at"), pending(ctx, e.getString(ID)))
  }

  fun show(ctx: Context, id: String) {
    val all = list(ctx)
    val e = all.firstOrNull { it.getString(ID) == id } ?: return
    save(ctx, all.filter { it !== e })
    if (!allowed(ctx)) return
    val nm = ctx.getSystemService(NotificationManager::class.java)
    nm.createNotificationChannel(NotificationChannel(CHANNEL, ctx.getString(R.string.opw_expiry_channel), NotificationManager.IMPORTANCE_DEFAULT))
    val open = Intent(Intent.ACTION_VIEW, Uri.parse(e.getString("link"))).setPackage(ctx.packageName).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    val n = Notification.Builder(ctx, CHANNEL)
      .setSmallIcon(R.drawable.opw_notification)
      .setContentTitle(e.getString("title"))
      .setContentText(e.getString("body"))
      .setStyle(Notification.BigTextStyle().bigText(e.getString("body")))
      .setAutoCancel(true)
      .setVisibility(Notification.VISIBILITY_PRIVATE) // the lock screen may hide what it says
      .setContentIntent(PendingIntent.getActivity(ctx, id.hashCode(), open, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT))
      .build()
    nm.notify(id, 1, n)
  }
}

class OpwAlertReceiver : BroadcastReceiver() {
  override fun onReceive(ctx: Context, intent: Intent) {
    if (intent.action == Intent.ACTION_BOOT_COMPLETED || intent.action == Intent.ACTION_MY_PACKAGE_REPLACED) return OpwAlerts.schedule(ctx)
    intent.getStringExtra("id")?.let { OpwAlerts.show(ctx, it) }
  }
}
