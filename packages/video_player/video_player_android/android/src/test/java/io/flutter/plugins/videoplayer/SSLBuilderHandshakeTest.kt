// Copyright 2013 The Flutter Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package io.flutter.plugins.videoplayer

// End-to-end TLS tests through the REAL built pinned client: SSLBuilderTest
// exercises the X509TrustManager directly; these tests complete (and reject)
// actual handshakes through OkHttpClient, closing the gap between "the trust
// manager says yes/no" and "the built client does".
//
// Server certificates are generated locally at test time via keytool into a
// private temp dir (public material, no real hosts); nothing touches the
// network except loopback sockets created by the tests themselves.

import java.io.File
import java.net.SocketException
import java.nio.file.Files
import java.security.KeyStore
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLServerSocket
import okhttp3.OkHttpClient
import okhttp3.Request
import org.junit.AfterClass
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.BeforeClass
import org.junit.Test

class SSLBuilderHandshakeTest {

  private companion object {
    private const val KEYTOOL_PASS = "handshake-test-pass"
    private const val ALIAS = "***"
    private lateinit var tempDir: File

    // Locally generated self-signed certs (public material, no real hosts).
    private lateinit var alpha: HandshakeKeystore // CN=localhost — server identity
    private lateinit var gamma: HandshakeKeystore // CN=gamma.example — a different cert

    @BeforeClass
    @JvmStatic
    fun setUpClass() {
      tempDir = Files.createTempDirectory("ssl_builder_handshake_test").toFile()
      alpha = loadKeystore(generateKeystore("alpha", "CN=localhost"))
      gamma = loadKeystore(generateKeystore("gamma", "CN=gamma.example"))
    }

    @AfterClass
    @JvmStatic
    fun tearDownClass() {
      tempDir.deleteRecursively()
    }

    private fun generateKeystore(name: String, dname: String): File {
      val file = File(tempDir, "$name.p12")
      val keytool = File(System.getProperty("java.home"), "bin/keytool").absolutePath
      val process =
          ProcessBuilder(
                  keytool,
                  "-genkeypair",
                  "-alias",
                  ALIAS,
                  "-keyalg",
                  "RSA",
                  "-keysize",
                  "2048",
                  "-validity",
                  "30",
                  "-dname",
                  dname,
                  "-storetype",
                  "PKCS12",
                  "-keystore",
                  file.absolutePath,
                  "-storepass",
                  KEYTOOL_PASS)
              .redirectErrorStream(true)
              .start()
      val output = process.inputStream.bufferedReader().readText()
      assertEquals("keytool failed for $name: $output", 0, process.waitFor())
      return file
    }

    private fun loadKeystore(file: File): HandshakeKeystore = HandshakeKeystore(file, KEYTOOL_PASS)
  }

  private class HandshakeKeystore(val file: File, password: String) {
    private val passwordChars = password.toCharArray()
    val derBytes: ByteArray

    init {
      val ks = KeyStore.getInstance("PKCS12")
      file.inputStream().use { ks.load(it, passwordChars) }
      derBytes = ks.getCertificate(ALIAS)!!.encoded
    }

    fun keyStore(): KeyStore {
      val ks = KeyStore.getInstance("PKCS12")
      file.inputStream().use { ks.load(it, passwordChars) }
      return ks
    }
  }

  /** Minimal loopback TLS server presenting [ks]'s certificate; answers 200. */
  private class TlsTestServer(val ks: KeyStore, password: String) {
    private val passwordChars = password.toCharArray()

    @Volatile
    var port: Int = 0
      private set

    private var serverSocket: SSLServerSocket? = null

    fun start() {
      val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
      kmf.init(ks, passwordChars)
      val ctx = SSLContext.getInstance("TLS")
      ctx.init(kmf.keyManagers, null, null)
      val socket = ctx.serverSocketFactory.createServerSocket(0) as SSLServerSocket
      serverSocket = socket
      port = socket.localPort
      Thread {
        try {
          while (!socket.isClosed) {
            val client = socket.accept()
            client.use { c ->
              val reader = c.inputStream.bufferedReader()
              var line = reader.readLine()
              while (line != null && line.isNotEmpty()) {
                line = reader.readLine()
              }
              c.outputStream
                  .write(
                      "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                          .toByteArray())
              c.outputStream.flush()
            }
          }
        } catch (_: SocketException) {
          // stop() closed the listening socket while accept() was blocking.
        } catch (_: SSLException) {
          // Client-side handshake failure (e.g. rejected pin) — expected here.
        }
      }
          .start()
    }

    fun stop() {
      serverSocket?.close()
    }
  }

  private fun get(client: OkHttpClient, url: String): Int =
      client.newCall(Request.Builder().url(url).build()).execute().use { it.code }

  @Test
  fun pinnedClientCompletesRealHandshakeWithPinnedCertAndDefaultClientCannot() {
    val server = TlsTestServer(alpha.keyStore(), KEYTOOL_PASS)
    server.start()
    try {
      val url = "https://127.0.0.1:${server.port}/v.mp4"
      val pinned = scopedHttpClient(listOf(alpha.derBytes))!!
      assertEquals(200, get(pinned, url))
      // The same server against an unpinned (system-trust) client must fail:
      // proves the pinned client uses its own store and the default path was
      // not quietly altered to trust the test certificate.
      assertThrows("system trust must reject the self-signed test cert", SSLException::class.java) {
        get(OkHttpClient(), url)
      }
    } finally {
      server.stop()
    }
  }

  @Test
  fun pinnedClientRejectsServerPresentingADifferentCert() {
    val server = TlsTestServer(alpha.keyStore(), KEYTOOL_PASS)
    server.start()
    try {
      // Pin gamma while the server presents alpha: handshake must fail closed.
      assertThrows(SSLException::class.java) {
        get(scopedHttpClient(listOf(gamma.derBytes))!!, "https://127.0.0.1:${server.port}/v.mp4")
      }
    } finally {
      server.stop()
    }
  }
}
