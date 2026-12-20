// Copyright 2013 The Flutter Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
package io.flutter.plugins.videoplayer

import java.io.ByteArrayInputStream
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.Response

/**
 * Builds an SSL context that trusts ONLY the certificates added through
 * [addCertificate].
 *
 * The KeyStore starts empty (`load(null, null)`) and no system root CAs are
 * ever included: the pinned certificate set is the only trust anchor.
 *
 * Parsing and context-build failures propagate instead of being logged and
 * skipped: pinning fails closed rather than silently downgrading to system
 * trust when the provided certificate bytes cannot be used.
 *
 * Not thread-safe; built and used within a single call ([scopedHttpClient])
 * and never shared across threads.
 */
internal class SSLBuilder {
  private var keyStore: KeyStore? = null

  /**
   * Adds a certificate (PEM or DER encoded X.509) to the pinned trust store.
   */
  fun addCertificate(bytes: ByteArray) {
    val certificate =
        try {
          CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(bytes))
        } catch (e: Exception) {
          throw IllegalArgumentException(
              "Failed to parse a trusted certificate (expected PEM or DER encoded X.509); " +
                  "refusing to continue with an incomplete pinned trust store",
              e)
        }
    var temp = keyStore
    if (temp == null) {
      temp = KeyStore.getInstance(KeyStore.getDefaultType())
      temp.load(null, null)
    }
    temp.setCertificateEntry("server" + temp.size(), certificate)
    keyStore = temp
  }

  /**
   * Returns the pinned [SSLSocketFactory] and its matching [X509TrustManager],
   * or null if no certificates were added. Context-build failures throw
   * (fail-closed) instead of returning null.
   */
  fun socketFactoryAndTrustManagerIfReq(): Pair<SSLSocketFactory, X509TrustManager>? {
    val store = keyStore ?: return null
    val trustManagerFactory =
        TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
    trustManagerFactory.init(store)
    val trustManager =
        trustManagerFactory.trustManagers?.firstOrNull { it is X509TrustManager }
            as? X509TrustManager
            ?: throw IllegalStateException(
                "No X509TrustManager available for the pinned trust store")
    val sslContext = SSLContext.getInstance("TLS")
    sslContext.init(null, trustManagerFactory.trustManagers, null)
    return Pair(sslContext.socketFactory, trustManager)
  }

}

/**
 * Returns an [OkHttpClient] that trusts ONLY the given certificates, or null
 * if [certificates] is null/empty. When certificates ARE provided, a pinned
 * context that cannot be built throws instead of downgrading: pinning fails
 * closed.
 *
 * Security argument: the pinned certificate set is the only trust anchor —
 * the trust manager is built from a KeyStore containing nothing but these
 * certificates, with no system roots. A man-in-the-middle cannot present
 * these certificates without holding the corresponding private keys, so
 * hostname verification is deliberately skipped for connections made through
 * this client. This is equivalent to the package's original
 * SSL-customization behavior, where security likewise came entirely from the
 * pinned trust store.
 *
 * Timeouts match media3's DefaultHttpDataSource defaults (8s connect/read),
 * and redirects — including cross-protocol ones — are followed by default,
 * matching the default path's `setAllowCrossProtocolRedirects(true)`.
 */
internal fun scopedHttpClient(certificates: List<ByteArray>?): OkHttpClient? {
  if (certificates.isNullOrEmpty()) {
    return null
  }
  val sslBuilder = SSLBuilder()
  for (certificate in certificates) {
    sslBuilder.addCertificate(certificate)
  }
  val socketFactoryAndTrustManager =
      sslBuilder.socketFactoryAndTrustManagerIfReq()
          ?: throw IllegalStateException(
              "Trusted certificates were provided but no pinned SSL context could be built; " +
                  "refusing to fall back to system trust")
  return OkHttpClient.Builder()
      .sslSocketFactory(
          socketFactoryAndTrustManager.first, socketFactoryAndTrustManager.second)
      // Deliberately skipped: the pinned cert set is the only trust anchor.
      // See the security argument above.
      .hostnameVerifier { _, _ -> true }
      .connectTimeout(8, TimeUnit.SECONDS)
      .readTimeout(8, TimeUnit.SECONDS)
      .build()
}

/**
 * Builds the pinned [OkHttpClient] for [options], or null when no trusted
 * certificates are provided (the default data-source path stays unchanged).
 *
 * When certificates ARE provided, the returned client stamps
 * [CreationOptions.userAgent] and every [CreationOptions.httpHeaders] entry
 * (snapshotted at build time, mirroring the default path's defensive copy)
 * onto each request, matching the settings the default path receives via
 * media3's data-source factory (settings parity). OkHttpClient.Builder has
 * no default-header setters, so the stamping happens in an application
 * interceptor.
 *
 * Fails closed: unparseable certificates throw (see [scopedHttpClient]).
 */
internal fun pinnedHttpClientWithSettings(options: CreationOptions): OkHttpClient? {
  val pinnedClient = scopedHttpClient(options.certificates) ?: return null
  // Snapshot the header map: the default path (VideoAsset.fromRemoteUrl)
  // copies it too, so both paths always agree on "the settings" even if the
  // caller mutates the map after this call.
  val headers = options.httpHeaders.toMap()
  return pinnedClient.newBuilder()
      .addInterceptor(
          object : Interceptor {
            override fun intercept(chain: Interceptor.Chain): Response {
              val request = chain.request().newBuilder()
              // Ordering matters for settings parity: media3 1.9.2
              // DefaultHttpDataSource.makeConnection applies
              // defaultRequestProperties FIRST and the explicit userAgent
              // LAST, so on the default path options.userAgent wins a
              // conflict with an httpHeaders["User-Agent"] entry. Mirror
              // that here: headers first, userAgent last (header() replaces).
              for ((key, value) in headers) {
                request.header(key, value)
              }
              options.userAgent?.let { request.header("User-Agent", it) }
              return chain.proceed(request.build())
            }
          })
      .build()
}
