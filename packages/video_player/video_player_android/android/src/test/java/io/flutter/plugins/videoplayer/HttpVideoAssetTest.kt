// Copyright 2013 The Flutter Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package io.flutter.plugins.videoplayer

import androidx.media3.datasource.DefaultHttpDataSource
import androidx.media3.datasource.okhttp.OkHttpDataSource
import java.util.Base64
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Unit tests for [HttpVideoAsset]'s data-source factory selection: the pinned
 * OkHttp data source when trusted certificates flow through, and the
 * platform default path when they do not (mutation check addition #3b).
 *
 * Fixture: TEST-ONLY X.509 certificate (base64 PEM, 10-year validity), public
 * material, no private key embedded.
 */
class HttpVideoAssetTest {
  private companion object {
    const val PEM_Y_B64 = "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUM2RENDQWRDZ0F3SUJBZ0lVYVo4SkY2R2VTekhnSGNHNGJSRXVuTExacG5n" +
    "d0RRWUpLb1pJaHZjTkFRRUwKQlFBd0ZERVNNQkFHQTFVRUF3d0piRzlqWVd4b2IzTjBNQjRYRFRJMk1USXlNREV4TVRJeE9Wb1hE" +
    "VE0yTVRJeApOekV4TVRJeE9Wb3dGREVTTUJBR0ExVUVBd3dKYkc5allXeG9iM04wTUlJQklqQU5CZ2txaGtpRzl3MEJBUUVGCkFB" +
    "T0NBUThBTUlJQkNnS0NBUUVBMnlwSzZDb1g2bGpCYXZKajRuak1FQmFUSDM1Yk9tcjRuaFJQK0JxejZKS3cKNHRrdU5NeXlPY3E3" +
    "VmlCRW5OdXBXUVJxZ0FUQ2I1WHJVMGlFNDBUZHB4SkMzaHVHMkpmakwzdDI1dC8wUzJCWQplM0x3aG00dkxEdFROZzVuVnFmRXNU" +
    "M0RmVEY4YmlOV3JSdnhpYlhTNXJHWDl4TEhIc3NGZGdtd3Q2SndKanJKCmdCUllYeTJLbWcrZFBObXVaRHpTNjlYTXRkRnRDYnRr" +
    "WDV3cTdzakVOS2RMTlBZZmo2bytUYmxvZVhRZ3VGMXkKQjRvaWlDbGFHSXhjQVRObWRyK1hmYXNTTW5GeThGY0UzZUdDNDE1Y1Rk" +
    "OTk4aXEwVCs5ZDJyZlpPNlNUQU9yUApjSVowQmRRRWV1Zml1VGVBaTYydVVidjZDZlhUQ0pHcG9HejFjcFY1SFFJREFRQUJvekl3" +
    "TURBZEJnTlZIUTRFCkZnUVVlMzRWYXVTMWFEb3dTUDlaWWVtNGhZQ0xPa1V3RHdZRFZSMFRBUUgvQkFVd0F3RUIvekFOQmdrcWhr" +
    "aUcKOXcwQkFRc0ZBQU9DQVFFQXF1YkZpR05vUVljOEJudm9YZHFhWGJyNmFaUkhpVHpZdmQwTitqUERld2RiV0lILworcXJYRk92" +
    "M0pWOG5JZUwrczFvWGd3aTNwekVRWUdTQ3BaQWIwalQxM1RDbFFFK0lOS05UQno4YjZJSk5UVWt2ClF2eUV2TTlVc2pQajJrb1dZ" +
    "bUYwSnFmNVZuWTlVV2IrNm8wb2hLQlNDUjlpeHdtaXdGdDRKT3BSMk15WHZIOGQKcE12WmlGcDJKazZDVFA5ZUQvcU14dVdrU2h1" +
    "NHJ4OVZDTnpTekJJODBEbDhsN2Y5RW1NeWpqS0d2V0xRUWpzKwowSFVoekVPcDJjOFR5enFQMWZEY1dPb01jendTVHZpWlZFdUZ5" +
    "UVBhMUlXU0dneDBYcmlBbmpCcklURUNlaFBhCk1SRFZZTm41UGFreU53dWl6eElsWkR2Z3JDVWY5TjF1bTFDZlB3PT0KLS0tLS1F" +
    "TkQgQ0VSVElGSUNBVEUtLS0tLQo="
  }

  private fun assetWith(client: okhttp3.OkHttpClient?): HttpVideoAsset =
      VideoAsset.fromRemoteUrl(
          "https://example.com/v.mp4",
          VideoAsset.StreamingFormat.UNKNOWN,
          emptyMap(),
          null,
          client) as HttpVideoAsset

  @Test
  fun noHttpClientUsesDefaultHttpDataSourceFactory() {
    val factory = assetWith(null).createInitialDataSourceFactory()
    assertTrue(
        "default path must stay DefaultHttpDataSource.Factory",
        factory is DefaultHttpDataSource.Factory)
  }

  @Test
  fun pinnedHttpClientUsesOkHttpDataSourceFactory() {
    val client =
        scopedHttpClient(listOf(Base64.getDecoder().decode(PEM_Y_B64)))!!
    val factory = assetWith(client).createInitialDataSourceFactory()
    assertTrue(
        "pinned path must use OkHttpDataSource.Factory", factory is OkHttpDataSource.Factory)
  }

  @Test
  fun settingsBuiltClientFlowsIntoAssetFactory() {
    // End of the Kotlin-side chain: CreationOptions with certificates ->
    // pinnedHttpClientWithSettings -> HttpVideoAsset -> OkHttp data source.
    val options =
        CreationOptions(
            uri = "https://example.com/v.mp4",
            formatHint = null,
            httpHeaders = mapOf("Authorization" to "Bearer unit-test-value"),
            userAgent = "SuiteUA/1.0",
            backBufferDurationMs = null,
            certificates = listOf(Base64.getDecoder().decode(PEM_Y_B64)))
    val client = pinnedHttpClientWithSettings(options)!!
    val factory = assetWith(client).createInitialDataSourceFactory()
    assertTrue(factory is OkHttpDataSource.Factory)
  }
}