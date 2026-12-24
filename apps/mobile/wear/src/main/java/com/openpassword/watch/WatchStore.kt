package com.openpassword.watch

import android.app.KeyguardManager
import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.google.android.gms.wearable.DataMapItem
import com.google.android.gms.wearable.PutDataMapRequest
import com.google.android.gms.wearable.Wearable
import com.google.android.gms.wearable.WearableListenerService
import com.google.android.gms.wearable.DataEvent
import com.google.android.gms.wearable.DataEventBuffer
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.spec.RSAKeyGenParameterSpec

class WatchField(val id: String, val label: String, val value: String, val type: String)
class WatchPlace(val name: String, val lat: Double, val lng: Double)
class WatchItem(val id: String, val title: String, val subtitle: String, val fields: List<WatchField>, val places: List<WatchPlace>)

/**
 * What the watch keeps: the last box the phone sent, exactly as it arrived (OpwWearBox), and its key in the Android
 * Keystore, usable only while the watch is unlocked. Without a screen lock nothing is kept. Decrypted items are only in
 * memory while a screen shows them.
 */
object WatchStore {
  private const val ALIAS = "opw_watch"

  private fun file(ctx: Context) = File(ctx.noBackupFilesDir, "items.box")
  private fun keystore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

  fun hasLock(ctx: Context) = ctx.getSystemService(KeyguardManager::class.java).isDeviceSecure
  fun isEmpty(ctx: Context) = !file(ctx).exists()

  private fun publicKey(): ByteArray {
    keystore().getCertificate(ALIAS)?.let { return it.publicKey.encoded }
    val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_DECRYPT)
      .setAlgorithmParameterSpec(RSAKeyGenParameterSpec(2048, BigInteger.valueOf(65537)))
      .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA1)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
      .setUnlockedDeviceRequired(true)
      .build()
    return KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore").run {
      initialize(spec)
      generateKeyPair().public.encoded
    }
  }

  /** null: nothing here, or it can't be opened (then it's deleted, to start again) */
  fun items(ctx: Context): List<WatchItem>? {
    if (isEmpty(ctx)) return null
    if (!hasLock(ctx)) {
      wipe(ctx)
      return null
    }
    return try {
      val key = keystore().getKey(ALIAS, null) as PrivateKey
      parse(JSONObject(String(OpwWearBox.open(file(ctx).readBytes(), key))))
    } catch (e: Exception) {
      if (!ctx.getSystemService(KeyguardManager::class.java).isDeviceLocked) wipe(ctx)
      null
    }
  }

  private fun <T> JSONArray.list(f: (JSONObject) -> T) = (0 until length()).map { f(getJSONObject(it)) }

  private fun parse(o: JSONObject) = o.getJSONArray("items").list { i ->
    WatchItem(
      i.getString("id"), i.getString("title"), i.getString("subtitle"),
      i.getJSONArray("fields").list { WatchField(it.getString("id"), it.getString("label"), it.getString("value"), it.getString("type")) },
      i.getJSONArray("places").list { WatchPlace(it.getString("name"), it.getDouble("lat"), it.getDouble("lng")) },
    )
  }

  fun save(ctx: Context, box: ByteArray) {
    if (!hasLock(ctx)) return
    val tmp = File(ctx.noBackupFilesDir, "items.tmp")
    tmp.writeBytes(box)
    tmp.renameTo(file(ctx))
  }

  /** items and key: a box still on its way for the old key can't be opened any more */
  fun wipe(ctx: Context) {
    file(ctx).delete()
    keystore().deleteEntry(ALIAS)
  }

  /** Gives the phone this watch's public key and asks for the items. */
  fun hello(ctx: Context) {
    if (!hasLock(ctx)) return
    val r = PutDataMapRequest.create(OpwWearBox.PATH_KEY)
    r.dataMap.putByteArray("key", publicKey())
    r.dataMap.putLong("at", System.currentTimeMillis())
    Wearable.getDataClient(ctx).putDataItem(r.asPutDataRequest().setUrgent())
  }
}

class ItemsListener : WearableListenerService() {
  override fun onDataChanged(events: DataEventBuffer) {
    for (e in events) {
      if (e.type != DataEvent.TYPE_CHANGED || e.dataItem.uri.path != OpwWearBox.PATH_ITEMS) continue
      val map = DataMapItem.fromDataItem(e.dataItem).dataMap
      val box = map.getByteArray("data")
      if (map.getBoolean("wipe")) WatchStore.wipe(this) else if (box != null) WatchStore.save(this, box)
      ItemsActivity.changed?.invoke()
    }
  }
}
