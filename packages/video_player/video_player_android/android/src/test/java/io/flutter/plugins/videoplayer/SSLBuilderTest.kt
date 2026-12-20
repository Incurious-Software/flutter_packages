// Copyright 2013 The Flutter Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

package io.flutter.plugins.videoplayer

import java.io.ByteArrayInputStream
import java.net.ServerSocket
import java.net.SocketException
import java.security.KeyStore
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import okhttp3.Request
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Unit tests for [SSLBuilder], [scopedHttpClient], and
 * [pinnedHttpClientWithSettings]: pinned trust-store construction, PEM/DER
 * acceptance, fail-closed behavior on unparseable certificates, settings
 * parity (headers + user agent on the pinned path), and per-call isolation.
 *
 * Fixtures are embedded TEST-ONLY X.509 certificates (base64): X has PEM and
 * DER encodings of the SAME certificate (CN=other), Y is CN=localhost, Z is
 * CN=third. All certificates carry a 10-year validity window (regenerated
 * after the T2-4 review found the original 48 h fixtures expiring).
 * Certificates are public material; no private keys are embedded and these
 * fixtures never leave the test source set. PEM_PUBKEY is a public key (NOT
 * an X.509 certificate) used to prove PEM-shaped non-certificate material
 * fails closed.
 */
class SSLBuilderTest {
  private companion object {
    const val PEM_X_B64 = "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUM0RENDQWNpZ0F3SUJBZ0lVU1BHdTZsOWVDRTdFbEZwNjlTakt0YVlxU084" +
    "d0RRWUpLb1pJaHZjTkFRRUwKQlFBd0VERU9NQXdHQTFVRUF3d0ZiM1JvWlhJd0hoY05Nall4TWpJd01URXhNakU1V2hjTk16WXhN" +
    "akUzTVRFeApNakU1V2pBUU1RNHdEQVlEVlFRRERBVnZkR2hsY2pDQ0FTSXdEUVlKS29aSWh2Y05BUUVCQlFBRGdnRVBBRENDCkFR" +
    "b0NnZ0VCQUsxWnBzeXdvM0VpVlN2OEJ1dTZ0YzNCK0szWVhSMnRuTm1TN3VhU2grVGJ1bzRKVjFtQktGdnIKNldvVFMxK3hKajFP" +
    "RWlXenZMOGxVN2VMdkQ5czBUNG50M3VOTmtqcVZPWlV4eE9QTVZTOG1yMmJXSTBlUjlOSgpDWC9wQ0F0VyszMXRBbFRoTWc1QVhk" +
    "bVNNamtBQys3V3NBV2VUTVBpRk1WelUzMVdCRUxucGRsQ2xLbjFhRU1sCmYwbWVEQ2FEb3M3R2t5WFJpVU1oTzI2U3RIVkZwTzBt" +
    "dnhDVXBheUtzb2U0QTlYb0lod1NCT1liMXN3L0VwYnYKN3JpbGN4bEFHaSs3ZXZtQWwwaG1IdVZZL053RG5VN2NVK3lFYTRmT0xQ" +
    "NEFTVFR0eld6N1piR0Z0VSszaUFrbwppVkpHUUNDTnVCaGlzTmd4WDFFTWdkbWoyTjdQR2pzQ0F3RUFBYU15TURBd0hRWURWUjBP" +
    "QkJZRUZDRkluWldVCkpnYXBIQndROXpRdkdwU2ljUG05TUE4R0ExVWRFd0VCL3dRRk1BTUJBZjh3RFFZSktvWklodmNOQVFFTEJR" +
    "QUQKZ2dFQkFCOEt6TThnNGpQTEx2THM4MWF2ZUZkOVMrekoxZDhnajh4eU9HSHRVS2VxL1RNUTc4VG5EbDFXTlMwVwpYRjhueWZM" +
    "U0xVTnkzYkpSOUxhK1dMUDk5WjR1aEZaZVRScTRTTmF2Q1F0SlhkSkdtbDAyUUxpeEcvMU1zUmRXCjlqK00yQXJJdHY4ZTVqNlps" +
    "K3VXazR3MVpaWmZMbW56VisyRHJaZENuaWFrR1R0WWFZWkR4U2pBaTI3Qm5pZ1EKaU9tNWkwT3RGblpla240NnVZeDBUSUhFOS9u" +
    "NDVLalpYcC9HMXR5elRxNmNINW1VZCtXSkxHbnVOTUt0cjM3agp6dHJxaWx3K0ZRY0lHRGM0NGxYSXgybTJsemMyRGVZaFFlRS81" +
    "NXBLZU9ReDl1UWlUdnZGYi9yRnJHOUdyRkJtCmZSaFdGdm9VQUZmejJUVzFiYStYckZ3SGhjaz0KLS0tLS1FTkQgQ0VSVElGSUNB" +
    "VEUtLS0tLQo="
    const val DER_X_B64 = "MIIC4DCCAcigAwIBAgIUSPGu6l9eCE7ElFp69SjKtaYqSO8wDQYJKoZIhvcNAQELBQAwEDEOMAwGA1UEAwwFb3RoZXIwHhcNMjYx" +
    "MjIwMTExMjE5WhcNMzYxMjE3MTExMjE5WjAQMQ4wDAYDVQQDDAVvdGhlcjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB" +
    "AK1Zpsywo3EiVSv8Buu6tc3B+K3YXR2tnNmS7uaSh+Tbuo4JV1mBKFvr6WoTS1+xJj1OEiWzvL8lU7eLvD9s0T4nt3uNNkjqVOZU" +
    "xxOPMVS8mr2bWI0eR9NJCX/pCAtW+31tAlThMg5AXdmSMjkAC+7WsAWeTMPiFMVzU31WBELnpdlClKn1aEMlf0meDCaDos7GkyXR" +
    "iUMhO26StHVFpO0mvxCUpayKsoe4A9XoIhwSBOYb1sw/Epbv7rilcxlAGi+7evmAl0hmHuVY/NwDnU7cU+yEa4fOLP4ASTTtzWz7" +
    "ZbGFtU+3iAkoiVJGQCCNuBhisNgxX1EMgdmj2N7PGjsCAwEAAaMyMDAwHQYDVR0OBBYEFCFInZWUJgapHBwQ9zQvGpSicPm9MA8G" +
    "A1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAB8KzM8g4jPLLvLs81aveFd9S+zJ1d8gj8xyOGHtUKeq/TMQ78TnDl1W" +
    "NS0WXF8nyfLSLUNy3bJR9La+WLP99Z4uhFZeTRq4SNavCQtJXdJGml02QLixG/1MsRdW9j+M2ArItv8e5j6Zl+uWk4w1ZZZfLmnz" +
    "V+2DrZdCniakGTtYaYZDxSjAi27BnigQiOm5i0OtFnZekn46uYx0TIHE9/n45KjZXp/G1tyzTq6cH5mUd+WJLGnuNMKtr37jztrq" +
    "ilw+FQcIGDc44lXIx2m2lzc2DeYhQeE/55pKeOQx9uQiTvvFb/rFrG9GrFBmfRhWFvoUAFfz2TW1ba+XrFwHhck="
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
    const val PEM_Z_B64 = "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUM0RENDQWNpZ0F3SUJBZ0lVZm82aFRQMDBra0xQZEtOQUhNcnhMOVBMeEFB" +
    "d0RRWUpLb1pJaHZjTkFRRUwKQlFBd0VERU9NQXdHQTFVRUF3d0ZkR2hwY21Rd0hoY05Nall4TWpJd01URXhNakU1V2hjTk16WXhN" +
    "akUzTVRFeApNakU1V2pBUU1RNHdEQVlEVlFRRERBVjBhR2x5WkRDQ0FTSXdEUVlKS29aSWh2Y05BUUVCQlFBRGdnRVBBRENDCkFR" +
    "b0NnZ0VCQUpmc3dRQXhlODVLK1VUMitMSkJ3U2FqVmFMckhjS0xvL0FyMWFtUnpZa0QxWUNkQW91d1FEOWEKRWpLMWhlTk1XTEh6" +
    "QlZ6Ym50YlZEMHhWSzJwMTdvNnFORXQrais0QWZEckdHV0ZLNkRsb29PRkU4bDd5VmFQego4UXA2N21TNWpEdi92V3hjTllqdCtx" +
    "Q1BDVGUwYllRWmNUQXMvS1NGNGhOZnhuT3FjZ0Facjl1MDNQTkRFdWlNCmszTVhnMGVreFJsZ1NXZXBKNHNZQzhzNCs3N1FFMkZt" +
    "SHYwdEk5b3E3ZnRxSndCSXgyTHdNNFZNZDkvaXNLcmoKd2o2SWRiVHY4U25lQUNiSWwxZHRROW5PM1hYd1VhK3krbWhaSmlENWp5" +
    "czgxSDk1eEZ3d3FRZ21UY2d5b29sSQoySUZOd0crM25pcERBSjM3ME8xOXV1NUwrWVVXR1NVQ0F3RUFBYU15TURBd0hRWURWUjBP" +
    "QkJZRUZGTzhxSnFjCm1TaUxkNHBjZGRRS045OFlIVnNUTUE4R0ExVWRFd0VCL3dRRk1BTUJBZjh3RFFZSktvWklodmNOQVFFTEJR" +
    "QUQKZ2dFQkFDNVEwME9Da003ZTJpa0FNaXJSb3k3U0gvNlpsamFTUzRNVkVkY0U2NEhOSTh0cUJtaTFRS1lkRlRFUgorb0doMDdZ" +
    "S3JZb3VrMkpDTi9rRkRJUERLNy9PYmpvRHZXWFNWWVRMWnNYOE1vclpIcWszM0w4cWxwMVVFMDEwCks0TzdmWWFUU1NDR3RPakR0" +
    "akZ3MWN4SU01cFArOThTMUxBY0JaaWdzUGphT1NCRWFFRjFOMnlMM24wblQzSkQKTFNrN2tDc1IreUhnZGRqRUpvTWd2aDd6dGFo" +
    "SGcrNUtFR2Q4OUp4SUFFbDFFVlZDZ1J2Kzk1L2l2aW9FRnRIUwo5M1ZwQk84dldVbUg2TXNpK2ZVUjlNVkNUcCt4dEpONVozQXFY" +
    "TDZKUVVWK2Ura1pyeXNUc1lxSDNlUjdHZUFLCjFxczdndG1tRStEUWd6SWJSenA0SlF4cHhPbz0KLS0tLS1FTkQgQ0VSVElGSUNB" +
    "VEUtLS0tLQo="
    const val PEM_PUBKEY_B64 = "LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0KTUlJQklqQU5CZ2txaGtpRzl3MEJBUUVGQUFPQ0FROEFNSUlCQ2dLQ0FRRUFyUndV" +
    "RTNGT3RQcUFLdFkvUDFoQgp3aUthVjNpcW5kU2VURWtvV0MxVG1SK3V0YlVFQlNzdkFUb04vS3J0bTF1TUYrcVMvQXNRS0d4VXVR" +
    "SWprcWJUCmE2QmxaLzl2ZmRXekZNOGxDOGRPV1QyLzM4MmcwYUdTWjBGWGw5ZWtsblFDMnk5aGdRbmlUS1lqSWxRd0xXcGIKSU9r" +
    "cDlna2Q4V1ZFY0lSbVdDK28wa0M5YkI4aVZoOGMzOGdxK0tKMXB6czV1RmlNdWVJSzA0NGF3SUQycCs2RApIK0UzaHZBTXdCcG1S" +
    "RUU0Ty9MRkRUT1NBbjh3VWc0NEVCZDV1OEhFcXM0N0hlZUczaGlzQW9kVWM1R3dhODBqCnU5L3F5VEx6blJ3RWRldXJ5ZzZySUN1" +
    "bENtWTVabm1JdHV1NGNqZ2RwQzZmWVVNZ2IweTFmQm9WQWYrSXpZWXIKMndJREFRQUIKLS0tLS1FTkQgUFVCTElDIEtFWS0tLS0t" +
    "Cg=="
    val GARBAGE = "this-is-not-a-certificate"
  }

  private fun bytes(b64: String): ByteArray = Base64.getDecoder().decode(b64)

  private fun x509(b: ByteArray): X509Certificate =
      CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(b))
          as X509Certificate

  private fun pinnedTrustManager(b: ByteArray): X509TrustManager =
      SSLBuilder()
          .apply { addCertificate(b) }
          .socketFactoryAndTrustManagerIfReq()!!
          .second

  // --- PEM / DER / multiple certificates (settings parity addition #2) ---

  @Test
  fun pemAndDerEncodingsOfTheSameCertificateAreBothAccepted() {
    val pemX = bytes(PEM_X_B64)
    val derX = bytes(DER_X_B64)
    // Same certificate in two encodings: parsed forms must be identical.
    assertArrayEquals(x509(pemX).encoded, x509(derX).encoded)
    pinnedTrustManager(pemX).checkServerTrusted(arrayOf(x509(pemX)), "RSA")
    pinnedTrustManager(derX).checkServerTrusted(arrayOf(x509(derX)), "RSA")
  }

  @Test
  fun multipleCertificatesAccumulateAndAllAreTrusted() {
    val builder = SSLBuilder()
    builder.addCertificate(bytes(PEM_X_B64))
    builder.addCertificate(bytes(PEM_Y_B64))
    builder.addCertificate(bytes(PEM_Z_B64))
    val trustManager = builder.socketFactoryAndTrustManagerIfReq()!!.second
    for (b64 in listOf(PEM_X_B64, PEM_Y_B64, PEM_Z_B64)) {
      trustManager.checkServerTrusted(arrayOf(x509(bytes(b64))), "RSA")
    }
  }

  @Test
  fun unpinnedCertificateIsRejected() {
    val trustManager = pinnedTrustManager(bytes(PEM_X_B64))
    assertThrows(CertificateException::class.java) {
      trustManager.checkServerTrusted(arrayOf(x509(bytes(PEM_Y_B64))), "RSA")
    }
  }

  @Test
  fun derWithTrailingGarbageIsAcceptedAndPinsTheFirstCertificate() {
    // Review finding (T2-4, B): CertificateFactory parses the first
    // certificate and ignores trailing bytes. Benign — the pinned material
    // is the real certificate — but pinned here so the behavior is
    // documented and any future parser change is deliberate.
    val derWithGarbage = bytes(DER_X_B64) + "trailing-garbage".toByteArray()
    val pair =
        SSLBuilder().apply { addCertificate(derWithGarbage) }.socketFactoryAndTrustManagerIfReq()
    assertTrue("trailing garbage must not fail the build", pair !== null)
    // The store trusts exactly X (the first, real certificate) and nothing else.
    pair!!.second.checkServerTrusted(arrayOf(x509(bytes(PEM_X_B64))), "RSA")
    assertThrows(CertificateException::class.java) {
      pair.second.checkServerTrusted(arrayOf(x509(bytes(PEM_Y_B64))), "RSA")
    }
  }

  // --- Fail-closed behavior (T2-3 fix; mutation-proofing) ---

  @Test
  fun malformedCertificateFailsClosedOnAdd() {
    val builder = SSLBuilder()
    val e =
        assertThrows(IllegalArgumentException::class.java) {
          builder.addCertificate(GARBAGE.toByteArray())
        }
    assertTrue("message must explain the failure", e.message!!.contains("certificate"))
    assertNull(
        "no trust store may be built from garbage", builder.socketFactoryAndTrustManagerIfReq())
  }

  @Test
  fun allMalformedCertificatesFailClosedInScopedHttpClient() {
    assertThrows(IllegalArgumentException::class.java) {
      scopedHttpClient(listOf(GARBAGE.toByteArray()))
    }
  }

  @Test
  fun mixedMalformedAndValidFailClosedAllOrNothing() {
    val valid = bytes(PEM_X_B64)
    val garbage = GARBAGE.toByteArray()
    // Garbage first: throws immediately.
    assertThrows(IllegalArgumentException::class.java) {
      scopedHttpClient(listOf(garbage, valid))
    }
    // Garbage after a valid cert: still throws — no partial pin set.
    assertThrows(IllegalArgumentException::class.java) {
      scopedHttpClient(listOf(valid, garbage))
    }
  }

  @Test
  fun emptyByteArrayFailsClosed() {
    // Review finding (T2-4, B): a "skip empty bytes" mutation must not
    // survive the suite — empty input is unparseable and has to throw like
    // any other malformed certificate, with no partial pin set.
    val builder = SSLBuilder()
    assertThrows(IllegalArgumentException::class.java) { builder.addCertificate(ByteArray(0)) }
    assertThrows(IllegalArgumentException::class.java) {
      scopedHttpClient(listOf(ByteArray(0)))
    }
    // Mixed with a valid cert: still all-or-nothing.
    assertThrows(IllegalArgumentException::class.java) {
      scopedHttpClient(listOf(bytes(PEM_X_B64), ByteArray(0)))
    }
  }

  @Test
  fun pemShapedNonX509MaterialFailsClosed() {
    // Review finding (T2-4, B): a PEM envelope that is NOT an X.509
    // certificate (here: an RSA public key) must fail closed — not be
    // silently skipped or mis-parsed.
    val pubKeyPem = bytes(PEM_PUBKEY_B64)
    assertThrows(IllegalArgumentException::class.java) {
      SSLBuilder().addCertificate(pubKeyPem)
    }
    assertThrows(IllegalArgumentException::class.java) {
      scopedHttpClient(listOf(pubKeyPem))
    }
  }

  // --- No certificates: default path unchanged (mutation check addition #3b) ---

  @Test
  fun nullAndEmptyCertificatesYieldNoPinnedClient() {
    assertNull(scopedHttpClient(null))
    assertNull(scopedHttpClient(emptyList()))
    assertNull(SSLBuilder().socketFactoryAndTrustManagerIfReq())
  }

  @Test
  fun settingsParityNullCertificatesReturnNull() {
    val nullOptions =
        CreationOptions(
            uri = "https://example.com/v.mp4",
            formatHint = null,
            httpHeaders = emptyMap(),
            userAgent = null,
            backBufferDurationMs = null,
            certificates = null)
    assertNull(pinnedHttpClientWithSettings(nullOptions))
    // Review nit (T2-4, A): an empty list must behave the same at the
    // extracted-function level, not just one level down in scopedHttpClient.
    val emptyOptions =
        CreationOptions(
            uri = "https://example.com/v.mp4",
            formatHint = null,
            httpHeaders = emptyMap(),
            userAgent = null,
            backBufferDurationMs = null,
            certificates = emptyList())
    assertNull(pinnedHttpClientWithSettings(emptyOptions))
  }

  // --- Socket factory / trust manager consistency ---

  @Test
  fun socketFactoryAndTrustManagerAreConsistent() {
    val pair =
        SSLBuilder().apply { addCertificate(bytes(PEM_Y_B64)) }.socketFactoryAndTrustManagerIfReq()
    assertTrue("socket factory must be present", pair!!.first !== null)
    // One store feeds both: the pair's trust manager accepts exactly the
    // pinned certificate and nothing else.
    pair.second.checkServerTrusted(arrayOf(x509(bytes(PEM_Y_B64))), "RSA")
    assertThrows(CertificateException::class.java) {
      pair.second.checkServerTrusted(arrayOf(x509(bytes(PEM_Z_B64))), "RSA")
    }
  }

  @Test
  fun timeoutsMatchMedia3Defaults() {
    val client = scopedHttpClient(listOf(bytes(PEM_Y_B64)))!!
    assertEquals(8000, client.connectTimeoutMillis)
    assertEquals(8000, client.readTimeoutMillis)
  }

  @Test
  fun hostnameVerificationIsSkippedByDesign() {
    // Documented trade-off (SSLBuilder.kt security argument): the pinned
    // certificate set is the only trust anchor, so hostname verification is
    // skipped. This test pins that documented behavior.
    val client = scopedHttpClient(listOf(bytes(PEM_Y_B64)))!!
    assertTrue(client.hostnameVerifier.verify("any.invalid.example", null))
  }

  // --- Mutation check (addition #3a): swapping the trust store changes the
  // outcome — a certificate absent from the system default store but present
  // in the pinned store is accepted by one and rejected by the other. ---

  @Test
  fun mutationCheckSystemDefaultStoreChangesOutcome() {
    val y = x509(bytes(PEM_Y_B64))
    // Pinned store containing Y accepts Y.
    pinnedTrustManager(bytes(PEM_Y_B64)).checkServerTrusted(arrayOf(y), "RSA")
    // The JVM/system default trust store does NOT contain Y (a test-made
    // certificate) and therefore rejects it: the outcome flips when the
    // store is swapped back.
    val defaultFactory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
    defaultFactory.init(null as KeyStore?)
    val defaultTrustManager =
        defaultFactory.trustManagers!!.filterIsInstance<X509TrustManager>().first()
    assertThrows(CertificateException::class.java) {
      defaultTrustManager.checkServerTrusted(arrayOf(y), "RSA")
    }
  }

  // --- Per-call isolation: no shared state between builders/clients. ---

  @Test
  fun separateCallsAreIsolated() {
    val c1 = scopedHttpClient(listOf(bytes(PEM_Y_B64)))
    val c2 = scopedHttpClient(listOf(bytes(PEM_Y_B64)))
    assertNotSame("each call must build a fresh client", c1, c2)
    assertNotSame(
        "socket factories must not be shared", c1!!.sslSocketFactory, c2!!.sslSocketFactory)
    val b1 = SSLBuilder()
    val b2 = SSLBuilder()
    b1.addCertificate(bytes(PEM_Y_B64))
    assertNull("b2 must not see b1's certificates", b2.socketFactoryAndTrustManagerIfReq())
  }

  // --- Settings parity (addition #1): the pinned client stamps the same
  // user agent and headers the default path receives. Exercises the REAL
  // plugin wiring via pinnedHttpClientWithSettings against a plain-HTTP
  // capturing server (header stamping is TLS-independent; trust behavior is
  // covered by the trust-manager tests above). ---

  @Test
  fun settingsParityInterceptorStampsHeadersAndUserAgent() {
    val server = CapturingServer()
    server.start()
    try {
      val options =
          CreationOptions(
              uri = "https://example.com/v.mp4",
              formatHint = null,
              httpHeaders = mapOf("Authorization" to "Bearer unit-test-value", "X-Custom" to "v"),
              userAgent = "SuiteUA/1.0",
              backBufferDurationMs = null,
              certificates = listOf(bytes(PEM_Y_B64)))
      val client = pinnedHttpClientWithSettings(options)!!
      client
          .newCall(Request.Builder().url("http://127.0.0.1:${server.port}/v.mp4").build())
          .execute()
          .use { }
      assertEquals("Bearer unit-test-value", server.capturedHeaders["authorization"])
      assertEquals("v", server.capturedHeaders["x-custom"])
      assertEquals("SuiteUA/1.0", server.capturedHeaders["user-agent"])
    } finally {
      server.stop()
    }
  }

  @Test
  fun settingsParityUserAgentWinsOverConflictingHeader() {
    // Review finding (T2-4, B P8 — proven parity bug): media3 1.9.2
    // DefaultHttpDataSource.makeConnection applies defaultRequestProperties
    // FIRST and the explicit userAgent LAST, so on the default path
    // options.userAgent wins a conflict with an httpHeaders["User-Agent"]
    // entry. The pinned client must mirror that ordering (headers first,
    // userAgent last — OkHttp's header() replaces).
    val server = CapturingServer()
    server.start()
    try {
      val options =
          CreationOptions(
              uri = "https://example.com/v.mp4",
              formatHint = null,
              httpHeaders =
                  mapOf(
                      "User-Agent" to "HeaderUA/1.0",
                      "Authorization" to "Bearer unit-test-value"),
              userAgent = "PinnedUA/1.0",
              backBufferDurationMs = null,
              certificates = listOf(bytes(PEM_Y_B64)))
      val client = pinnedHttpClientWithSettings(options)!!
      client
          .newCall(Request.Builder().url("http://127.0.0.1:${server.port}/v.mp4").build())
          .execute()
          .use { }
      assertEquals(
          "userAgent must win the conflict, mirroring the default path",
          "PinnedUA/1.0",
          server.capturedHeaders["user-agent"])
      assertEquals("Bearer unit-test-value", server.capturedHeaders["authorization"])
    } finally {
      server.stop()
    }
  }

  /** Minimal plain-HTTP server that records the first request's headers. */
  private class CapturingServer {
    @Volatile var port: Int = 0
      private set

    @Volatile var capturedHeaders: Map<String, String> = emptyMap()
      private set
    private var server: ServerSocket? = null

    fun start() {
      val socket = ServerSocket(0)
      server = socket
      port = socket.localPort
      Thread {
        try {
          socket.accept().use { client ->
            val reader = client.getInputStream().bufferedReader()
            val headers = mutableMapOf<String, String>()
            var line = reader.readLine()
            while (line != null && line.isNotEmpty()) {
              val idx = line.indexOf(':')
              if (idx > 0) {
                headers[line.substring(0, idx).lowercase().trim()] = line.substring(idx + 1).trim()
              }
              line = reader.readLine()
            }
            capturedHeaders = headers
            client
                .getOutputStream()
                .write("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray())
            client.getOutputStream().flush()
          }
        } catch (_: SocketException) {
          // stop() closed the socket while accept() was blocking (e.g. the
          // test failed before connecting) — harmless shutdown race.
        }
      }.start()
    }

    fun stop() {
      server?.close()
    }
  }
}