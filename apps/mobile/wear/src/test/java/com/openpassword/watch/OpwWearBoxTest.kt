package com.openpassword.watch

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.KeyPairGenerator

class OpwWearBoxTest {
  private fun pair() = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()

  @Test fun onlyTheWatchsKeyOpensIt() {
    val watch = pair()
    val plain = """{"v":1,"items":[]}""".toByteArray()
    val box = OpwWearBox.seal(plain, watch.public.encoded)
    assertArrayEquals(plain, OpwWearBox.open(box, watch.private))
    assertFalse(String(box, Charsets.ISO_8859_1).contains("items"))
    assertFalse("a fresh key each time", box.contentEquals(OpwWearBox.seal(plain, watch.public.encoded)))
    assertThrows(Exception::class.java) { OpwWearBox.open(box, pair().private) }
    val changed = box.copyOf().also { it[it.size - 1] = (it[it.size - 1] + 1).toByte() }
    assertThrows(Exception::class.java) { OpwWearBox.open(changed, watch.private) }
    assertThrows(Exception::class.java) { OpwWearBox.open(ByteArray(40), watch.private) }
  }
}
