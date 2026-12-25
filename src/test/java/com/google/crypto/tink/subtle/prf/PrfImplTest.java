// Copyright 2020 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
////////////////////////////////////////////////////////////////////////////////
package com.google.crypto.tink.subtle.prf;

import static com.google.common.truth.Truth.assertThat;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertThrows;

import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.prf.HkdfPrfKey;
import com.google.crypto.tink.prf.HkdfPrfParameters;
import com.google.crypto.tink.subtle.Enums.HashType;
import com.google.crypto.tink.subtle.Hkdf;
import com.google.crypto.tink.subtle.Random;
import com.google.crypto.tink.util.Bytes;
import com.google.crypto.tink.util.SecretBytes;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.Test;
import org.junit.function.ThrowingRunnable;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

/**
 * Tests for HkdfPrf. Note that these tests rely on the tests for HkdfStreamingPrfTest to vet the
 * cryptographic gaurantees of Tink's PRF implementation. This class only tests the differences with
 * Prf.
 */
@RunWith(JUnit4.class)
public class PrfImplTest {
  private static final AtomicInteger STREAM_CLOSE_COUNT = new AtomicInteger(0);

  @Test
  public void testComputePrf_returnsExpectedSize() throws Exception {
    PrfImpl prf =
        PrfImpl.wrap(
            new HkdfStreamingPrf(
                HashType.SHA1, "key0123456".getBytes(UTF_8), "salt".getBytes(UTF_8)));

    byte[] out = prf.compute("input".getBytes(UTF_8), 12);

    assertThat(out).hasLength(12);
  }

  @Test
  public void computePrf_returnsExpectedValue() throws Exception {
    byte[] secret = Random.randBytes(32);
    byte[] salt = Random.randBytes(5);
    byte[] info = "cloudSharingId".getBytes(UTF_8);
    int outputSize = 32;
    byte[] expected =
        Hkdf.computeHkdf(
            /* macAlgorithm= */ "HMACSHA256",
            /* ikm= */ secret,
            /* salt= */ salt,
            /* info= */ info,
            /* size= */ outputSize);

    HkdfPrfKey key =
        HkdfPrfKey.builder()
            .setParameters(
                HkdfPrfParameters.builder()
                    .setHashType(HkdfPrfParameters.HashType.SHA256)
                    .setKeySizeBytes(secret.length)
                    .setSalt(Bytes.copyFrom(salt))
                    .build())
            .setKeyBytes(SecretBytes.copyFrom(secret, InsecureSecretKeyAccess.get()))
            .build();
    PrfImpl prf = PrfImpl.wrap(HkdfStreamingPrf.create(key));

    byte[] output = prf.compute(info, outputSize);

    assertThat(output).isEqualTo(expected);
  }


  @Test
  public void computePrfWithoutSalt_returnsExpectedValue() throws Exception {
    byte[] secret = Random.randBytes(32);
    byte[] info = "cloudSharingId".getBytes(UTF_8);
    int outputSize = 32;
    byte[] expected =
        Hkdf.computeHkdf(
            /* macAlgorithm= */ "HMACSHA256",
            /* ikm= */ secret,
            /* salt= */ null,
            /* info= */ info,
            /* size= */ outputSize);

    HkdfPrfKey key =
        HkdfPrfKey.builder()
            .setParameters(
                HkdfPrfParameters.builder()
                    .setHashType(HkdfPrfParameters.HashType.SHA256)
                    .setSalt(Bytes.copyFrom(new byte[0]))
                    .setKeySizeBytes(secret.length)
                    .build())
            .setKeyBytes(SecretBytes.copyFrom(secret, InsecureSecretKeyAccess.get()))
            .build();
    PrfImpl prf = PrfImpl.wrap(HkdfStreamingPrf.create(key));

    byte[] output = prf.compute(info, outputSize);

    assertThat(output).isEqualTo(expected);
  }

  @Test
  public void testComputePrf_consistentPrefix() throws Exception {
    PrfImpl prf =
        PrfImpl.wrap(
            new HkdfStreamingPrf(
                HashType.SHA1, "key0123456".getBytes(UTF_8), "salt".getBytes(UTF_8)));

    byte[] out = prf.compute("input".getBytes(UTF_8), 12);
    byte[] outLonger = prf.compute("input".getBytes(UTF_8), 16);
    byte[] outTruncated = Arrays.copyOf(outLonger, 12);

    assertThat(out).hasLength(12);
    assertArrayEquals(out, outTruncated);
  }

  @Test
  public void testComputePrf_identialToUnderlyingStreamingPrf() throws Exception {
    StreamingPrf streamer =
        new HkdfStreamingPrf(HashType.SHA1, "key0123456".getBytes(UTF_8), "salt".getBytes(UTF_8));
    PrfImpl prf = PrfImpl.wrap(streamer);

    byte[] prfImplOut = prf.compute("input".getBytes(UTF_8), 12);
    byte[] prfStreamerOut = new byte[12];
    streamer.computePrf("input".getBytes(UTF_8)).read(prfStreamerOut);

    assertThat(prfImplOut).isEqualTo(prfStreamerOut);
  }

  @Test
  public void testComputePrf_incompleteStream() throws Exception {
    PrfImpl prf =
        PrfImpl.wrap(
            new StreamingPrf() {
              @Override
              public InputStream computePrf(byte[] input) {
                return new ByteArrayInputStream(new byte[] {1, 2, 3, 4, 5});
              }
            });

    assertThrows(
        GeneralSecurityException.class,
        new ThrowingRunnable() {
          @Override
          public void run() throws Throwable {
            prf.compute("input".getBytes(UTF_8), 6);
          }
        });
  }

  @Test
  public void testComputePrf_enforcesParameterConstraints() throws Exception {
    PrfImpl prf =
        PrfImpl.wrap(
            new HkdfStreamingPrf(
                HashType.SHA1, "key0123456".getBytes(UTF_8), "salt".getBytes(UTF_8)));

    assertThrows(
        GeneralSecurityException.class,
        new ThrowingRunnable() {
          @Override
          public void run() throws Throwable {
            prf.compute(null, 6);
          }
        });
    assertThrows(
        GeneralSecurityException.class,
        new ThrowingRunnable() {
          @Override
          public void run() throws Throwable {
            prf.compute("input".getBytes(UTF_8), -1);
          }
        });
    assertThrows(
        GeneralSecurityException.class,
        new ThrowingRunnable() {
          @Override
          public void run() throws Throwable {
            prf.compute("input".getBytes(UTF_8), 0);
          }
        });
  }

  @Test
  public void testComputePrf_hugeOutputLengthDoesNotPreallocateOrOom() throws Exception {
    PrfImpl hkdfPrf =
        PrfImpl.wrap(
            new HkdfStreamingPrf(
                HashType.SHA256, "key01234567890123456".getBytes(UTF_8), "salt".getBytes(UTF_8)));

    assertThrows(
        GeneralSecurityException.class,
        () -> hkdfPrf.compute("input".getBytes(UTF_8), Integer.MAX_VALUE));
    assertThrows(
        GeneralSecurityException.class,
        () -> hkdfPrf.compute("input".getBytes(UTF_8), 1 << 30));

    PrfImpl shortPrf =
        PrfImpl.wrap(
            new StreamingPrf() {
              @Override
              public InputStream computePrf(byte[] input) {
                return new ByteArrayInputStream(new byte[] {1, 2, 3, 4, 5});
              }
            });

    assertThrows(
        GeneralSecurityException.class,
        () -> shortPrf.compute("input".getBytes(UTF_8), Integer.MAX_VALUE));
  }

  @Test
  public void testComputePrf_maxHkdfOutputLengthMatchesHkdf() throws Exception {
    byte[] ikm = Random.randBytes(32);
    byte[] salt = Random.randBytes(16);
    byte[] info = "max-length-test".getBytes(UTF_8);
    int maxSha512Length = 255 * 64;
    PrfImpl prf = PrfImpl.wrap(new HkdfStreamingPrf(HashType.SHA512, ikm, salt));

    byte[] out = prf.compute(info, maxSha512Length);
    assertThat(out).isEqualTo(Hkdf.computeHkdf("HmacSha512", ikm, salt, info, maxSha512Length));
    assertThrows(GeneralSecurityException.class, () -> prf.compute(info, maxSha512Length + 1));
  }

  @Test
  public void testComputePrf_nullOrInvalidStreamThrowsGeneralSecurityException() throws Exception {
    PrfImpl nullStreamPrf =
        PrfImpl.wrap(
            new StreamingPrf() {
              @Override
              public InputStream computePrf(byte[] input) {
                return null;
              }
            });
    assertThrows(
        GeneralSecurityException.class, () -> nullStreamPrf.compute("input".getBytes(UTF_8), 16));

    PrfImpl overReportingStreamPrf =
        PrfImpl.wrap(
            new StreamingPrf() {
              @Override
              public InputStream computePrf(byte[] input) {
                return new InputStream() {
                  @Override
                  public int read() {
                    return 0;
                  }

                  @Override
                  public int read(byte[] b, int off, int len) {
                    return len + 1;
                  }
                };
              }
            });
    assertThrows(
        GeneralSecurityException.class,
        () -> overReportingStreamPrf.compute("input".getBytes(UTF_8), 16));
    assertThrows(
        GeneralSecurityException.class,
        () -> overReportingStreamPrf.compute("input".getBytes(UTF_8), 8192));
  }

  @Test
  public void testComputePrf_boundaryAroundPreallocationLimitMatchesHkdf() throws Exception {
    byte[] ikm = Random.randBytes(32);
    byte[] salt = Random.randBytes(16);
    byte[] info = "boundary-test".getBytes(UTF_8);
    PrfImpl prf = PrfImpl.wrap(new HkdfStreamingPrf(HashType.SHA256, ikm, salt));

    for (int length : new int[] {4095, 4096, 4097, 8160}) {
      assertThat(prf.compute(info, length))
          .isEqualTo(Hkdf.computeHkdf("HmacSha256", ikm, salt, info, length));
    }
    assertThrows(GeneralSecurityException.class, () -> prf.compute(info, 8161));
  }

  @Test
  public void testComputePrf_closesStreamOnSuccessAndFailure() throws Exception {
    STREAM_CLOSE_COUNT.set(0);
    PrfImpl prf =
        PrfImpl.wrap(
            new StreamingPrf() {
              @Override
              public InputStream computePrf(byte[] input) {
                return new ByteArrayInputStream(new byte[] {1, 2, 3, 4, 5}) {
                  @Override
                  public void close() {
                    STREAM_CLOSE_COUNT.incrementAndGet();
                  }
                };
              }
            });

    assertThat(prf.compute("input".getBytes(UTF_8), 5)).isEqualTo(new byte[] {1, 2, 3, 4, 5});
    assertThat(STREAM_CLOSE_COUNT.get()).isEqualTo(1);

    assertThrows(GeneralSecurityException.class, () -> prf.compute("input".getBytes(UTF_8), 6));
    assertThat(STREAM_CLOSE_COUNT.get()).isEqualTo(2);
  }
}
