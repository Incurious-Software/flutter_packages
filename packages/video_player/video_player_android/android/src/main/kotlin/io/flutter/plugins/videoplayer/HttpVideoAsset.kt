// Copyright 2013 The Flutter Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
package io.flutter.plugins.videoplayer

import android.content.Context
import androidx.annotation.OptIn
import androidx.annotation.VisibleForTesting
import androidx.media3.common.MediaItem
import androidx.media3.common.MimeTypes
import androidx.media3.common.util.UnstableApi
import androidx.media3.datasource.DataSource
import androidx.media3.datasource.DefaultDataSource
import androidx.media3.datasource.DefaultHttpDataSource
import androidx.media3.datasource.okhttp.OkHttpDataSource
import androidx.media3.exoplayer.source.DefaultMediaSourceFactory
import androidx.media3.exoplayer.source.MediaSource
import okhttp3.OkHttpClient

internal class HttpVideoAsset(
    assetUrl: String?,
    private val streamingFormat: StreamingFormat,
    private val httpHeaders: Map<String, String>,
    private val userAgent: String?,
    private val httpClient: OkHttpClient? = null,
) : VideoAsset(assetUrl) {
  override val mediaItem: MediaItem
    get() {
      val builder = MediaItem.Builder().setUri(assetUrl)
      val mimeType: String? =
          when (streamingFormat) {
            StreamingFormat.SMOOTH -> MimeTypes.APPLICATION_SS
            StreamingFormat.DYNAMIC_ADAPTIVE -> MimeTypes.APPLICATION_MPD
            StreamingFormat.HTTP_LIVE -> MimeTypes.APPLICATION_M3U8
            else -> null
          }
      if (mimeType != null) {
        builder.setMimeType(mimeType)
      }
      return builder.build()
    }

  override fun getMediaSourceFactory(context: Context): MediaSource.Factory {
    return getMediaSourceFactory(context, createInitialDataSourceFactory())
  }

  /**
   * Returns the initial HTTP data source factory for this asset: the pinned
   * OkHttp data source when [httpClient] is set, otherwise the platform
   * default. Exposed for testing.
   */
  @VisibleForTesting
  fun createInitialDataSourceFactory(): DataSource.Factory {
    return if (httpClient != null) OkHttpDataSource.Factory(httpClient)
    else DefaultHttpDataSource.Factory()
  }

  /**
   * Returns a configured media source factory, starting at the provided factory.
   *
   * This method is provided for ease of testing without making real HTTP calls.
   *
   * @param context application context.
   * @param initialFactory initial factory, to be configured.
   * @return configured factory, or `null` if not needed for this asset type.
   */
  @VisibleForTesting
  fun getMediaSourceFactory(
      context: Context,
      initialFactory: DataSource.Factory
  ): MediaSource.Factory {
    if (initialFactory is DefaultHttpDataSource.Factory) {
      unstableUpdateDataSourceFactory(initialFactory, httpHeaders, userAgent)
    }
    // On the OkHttp path, headers, user agent and timeouts are carried by the
    // pinned OkHttpClient itself (see scopedHttpClient in SSLBuilder.kt), and
    // cross-protocol redirects are followed by default.
    val dataSourceFactory: DataSource.Factory = DefaultDataSource.Factory(context, initialFactory)
    return DefaultMediaSourceFactory(context).setDataSourceFactory(dataSourceFactory)
  }

  private companion object {
    // TODO: Migrate to stable API, see https://github.com/flutter/flutter/issues/147039.
    @OptIn(UnstableApi::class)
    fun unstableUpdateDataSourceFactory(
        factory: DefaultHttpDataSource.Factory,
        httpHeaders: Map<String, String>,
        userAgent: String?
    ) {
      factory.setUserAgent(userAgent).setAllowCrossProtocolRedirects(true)
      if (httpHeaders.isNotEmpty()) {
        factory.setDefaultRequestProperties(httpHeaders)
      }
    }
  }
}
