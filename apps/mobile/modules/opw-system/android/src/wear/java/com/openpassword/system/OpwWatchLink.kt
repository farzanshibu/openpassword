package com.openpassword.system

import android.content.Context
import android.net.Uri
import com.google.android.gms.tasks.Task
import com.google.android.gms.tasks.Tasks
import com.google.android.gms.wearable.CapabilityClient
import com.google.android.gms.wearable.DataClient
import com.google.android.gms.wearable.DataMapItem
import com.google.android.gms.wearable.PutDataMapRequest
import com.google.android.gms.wearable.Wearable
import com.openpassword.watch.OpwWearBox
import java.util.concurrent.TimeUnit

/**
 * The phone's side of the Wear OS app (apps/mobile/wear), through Google's Wearable Data Layer: only apps with this
 * package name and signature see these data items. The watch puts its public key at /opw/key; items go to /opw/items
 * encrypted to it. A data item is the latest state, delivered when the watch is in reach.
 */
object OpwWatchLink {
  /** the Data Layer refuses data items over 100 KB */
  private const val LIMIT = 95_000
  private var listener: DataClient.OnDataChangedListener? = null
  private var client: DataClient? = null

  private fun <T> wait(task: Task<T>): T = Tasks.await(task, 10, TimeUnit.SECONDS)

  fun start(ctx: Context, changed: () -> Unit) {
    listener?.let { client?.removeListener(it) }
    val l = DataClient.OnDataChangedListener { events ->
      if (events.any { it.dataItem.uri.path == OpwWearBox.PATH_KEY }) changed()
    }
    client = Wearable.getDataClient(ctx).also { it.addListener(l) }
    listener = l
  }

  private fun key(ctx: Context): ByteArray? {
    val items = wait(Wearable.getDataClient(ctx).getDataItems(Uri.Builder().scheme("wear").path(OpwWearBox.PATH_KEY).build()))
    try {
      return items.map { DataMapItem.fromDataItem(it).dataMap }.maxByOrNull { it.getLong("at") }?.getByteArray("key")
    } finally {
      items.release()
    }
  }

  fun status(ctx: Context): Map<String, Boolean> = try {
    val paired = wait(Wearable.getNodeClient(ctx).connectedNodes).isNotEmpty()
    val installed = wait(Wearable.getCapabilityClient(ctx).getCapability(OpwWearBox.CAPABILITY, CapabilityClient.FILTER_ALL)).nodes.isNotEmpty()
    mapOf("supported" to true, "paired" to (paired || installed), "installed" to installed, "ready" to (key(ctx) != null))
  } catch (e: Exception) { // no Google Play services, or no Wear OS app on this phone
    mapOf("supported" to false, "paired" to false, "installed" to false, "ready" to false)
  }

  private fun put(ctx: Context, fill: com.google.android.gms.wearable.DataMap.() -> Unit) {
    val r = PutDataMapRequest.create(OpwWearBox.PATH_ITEMS)
    r.dataMap.fill()
    r.dataMap.putLong("at", System.currentTimeMillis()) // the same content twice still is a change
    wait(Wearable.getDataClient(ctx).putDataItem(r.asPutDataRequest().setUrgent()))
  }

  fun send(ctx: Context, json: String) {
    val box = OpwWearBox.seal(json.toByteArray(), key(ctx) ?: throw IllegalStateException("noKey"))
    if (box.size > LIMIT) throw IllegalStateException("tooLarge")
    put(ctx) { putByteArray("data", box) }
  }

  fun wipe(ctx: Context) {
    if (status(ctx)["installed"] == true) put(ctx) { putBoolean("wipe", true) }
  }
}
