package com.openpassword.autofill

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.File

class OpwPslTest {
  companion object {
    @BeforeClass @JvmStatic fun load() {
      val f = File("src/main/assets/public_suffix_list.txt")
      OpwPsl.initWith(f.readLines().filter { it.isNotBlank() && !it.startsWith("//") }.toHashSet())
    }
  }

  @Test fun icannAndPrivate() {
    assertEquals("example.co.uk", OpwPsl.registrableDomain("login.example.co.uk"))
    assertEquals("alice.github.io", OpwPsl.registrableDomain("alice.github.io"))
    assertTrue(OpwPsl.isPublicSuffix("github.io"))
    assertNull(OpwPsl.registrableDomain("github.io"))
    assertFalse(OpwPsl.isPublicSuffix("example.com"))
  }

  @Test fun wildcardsAndExceptions() {
    assertTrue(OpwPsl.isPublicSuffix("foo.ck"))
    assertEquals("www.ck", OpwPsl.registrableDomain("www.ck"))
    assertTrue(OpwPsl.isPublicSuffix("s3.dualstack.us-east-1.amazonaws.com"))
    assertEquals("localhost", OpwPsl.registrableDomain("daltest.localhost"))
  }

  @Test fun sharedHosts() {
    assertFalse(OpwPsl.isOwnSubdomain("b.auth0.com", "auth0.com"))
    assertFalse(OpwPsl.isOwnSubdomain("b.westus.cloudapp.azure.com", "azure.com"))
    assertFalse(OpwPsl.isOwnSubdomain("alice.github.io", "github.io"))
    assertTrue(OpwPsl.isOwnSubdomain("portal.azure.com", "azure.com"))
    assertTrue(OpwPsl.isOwnSubdomain("login.a.auth0.com", "a.auth0.com"))
    assertFalse("passkeys follow the public list", OpwPsl.isPublicSuffix("auth0.com"))
  }

  @Test fun packageDomains() {
    assertEquals(setOf("github.com"), OpwMatch.packageDomains("com.github.android"))
    assertTrue(OpwMatch.packageDomains("localhost.daltest").contains("localhost"))
  }
}
