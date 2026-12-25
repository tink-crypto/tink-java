// Copyright 2017 Google Inc.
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

package com.google.crypto.tink.subtle;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.fail;
import static org.junit.Assume.assumeTrue;

import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.StreamingAead;
import com.google.crypto.tink.streamingaead.AesGcmHkdfStreamingKey;
import com.google.crypto.tink.streamingaead.AesGcmHkdfStreamingParameters;
import com.google.crypto.tink.streamingaead.AesGcmHkdfStreamingParameters.HashType;
import com.google.crypto.tink.testing.StreamingTestUtil;
import com.google.crypto.tink.testing.StreamingTestUtil.SeekableByteBufferChannel;
import com.google.crypto.tink.testing.TestUtil;
import com.google.crypto.tink.util.SecretBytes;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.channels.WritableByteChannel;
import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;
import java.util.Arrays;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.experimental.theories.DataPoints;
import org.junit.experimental.theories.FromDataPoints;
import org.junit.experimental.theories.Theories;
import org.junit.experimental.theories.Theory;
import org.junit.rules.TemporaryFolder;
import org.junit.runner.RunWith;

/**
 * Test for {@code AesGcmHkdfStreaming}-implementation of {@code StreamingAead}-primitive.
 */
@RunWith(Theories.class)
public class AesGcmHkdfStreamingTest {
  @Rule public TemporaryFolder tmpFolder = new TemporaryFolder();

  @DataPoints("vanillaImplementationTestVectors")
  public static AesGcmHkdfStreamingTestVector[] vanillaImplementationTestVectors;

  @DataPoints("randomAccessTestVectors")
  public static AesGcmHkdfStreamingTestVector[] randomAccessTestVectors;

  @DataPoints("singleBytesTestVectors")
  public static AesGcmHkdfStreamingTestVector[] singleBytesTestVectors;

  @DataPoints("skipWithStreamTestVectors")
  public static AesGcmHkdfStreamingTestVector[] skipWithStreamTestVectors;

  private static AesGcmHkdfStreaming defaultAesHkdfStreamingInstance;

  /**
   * Encrypts and decrypts some plaintext in a stream and checks that the expected plaintext is
   * returned.
   */
  @Theory
  public void testEncryptDecrypt(
      @FromDataPoints("vanillaImplementationTestVectors") AesGcmHkdfStreamingTestVector t)
      throws Exception {
    StreamingTestUtil.testEncryptDecrypt(
        t.directConstructorAgs,
        t.directConstructorAgs.getFirstSegmentOffset(),
        t.plaintextSize,
        t.chunkSize);
  }

  @Theory
  public void testEncryptDecryptDifferentInstances(
      @FromDataPoints("vanillaImplementationTestVectors") AesGcmHkdfStreamingTestVector t)
      throws Exception {
    assumeTrue(t.keyObjectAgs != null);
    StreamingTestUtil.testEncryptDecryptDifferentInstances(
        t.directConstructorAgs,
        t.keyObjectAgs,
        t.keyObjectAgs.getFirstSegmentOffset(),
        t.plaintextSize,
        t.chunkSize);
  }

  /** Encrypt and then decrypt partially, and check that the result is the same. */
  @Theory
  public void testEncryptDecryptRandomAccess(
      @FromDataPoints("randomAccessTestVectors") AesGcmHkdfStreamingTestVector t) throws Exception {
    StreamingTestUtil.testEncryptDecryptRandomAccess(
        t.directConstructorAgs, t.directConstructorAgs.getFirstSegmentOffset(), t.plaintextSize);
  }

  @Theory
  public void testEncryptSingleBytes(
      @FromDataPoints("singleBytesTestVectors") AesGcmHkdfStreamingTestVector t) throws Exception {
    StreamingTestUtil.testEncryptSingleBytes(t.directConstructorAgs, t.plaintextSize);
  }

  @Theory
  public void testSkipWithStream(
      @FromDataPoints("skipWithStreamTestVectors") AesGcmHkdfStreamingTestVector t)
      throws Exception {
    StreamingTestUtil.testSkipWithStream(
        t.directConstructorAgs,
        t.directConstructorAgs.getFirstSegmentOffset(),
        t.plaintextSize,
        t.chunkSize);
  }

  /**
   * Encrypts and decrypts a with non-ASCII characters using CharsetEncoders and CharsetDecoders.
   */
  @Test
  public void testEncryptDecryptString() throws Exception {
    StreamingTestUtil.testEncryptDecryptString(defaultAesHkdfStreamingInstance);
  }

  /** Test encryption with a simulated ciphertext channel, which has only a limited capacity. */
  @Test
  public void testEncryptLimitedCiphertextChannel() throws Exception {
    // Test vector with a suitably large plaintext size.
    AesGcmHkdfStreamingTestVector t = singleBytesTestVectors[3];
    byte[] aad = Hex.decode("aabbccddeeff");
    byte[] plaintext = StreamingTestUtil.generatePlaintext(t.plaintextSize);
    ByteBuffer ciphertext =
        ByteBuffer.allocate((int) t.directConstructorAgs.expectedCiphertextSize(t.plaintextSize));
    WritableByteChannel ctChannel = new SeekableByteBufferChannel(ciphertext, 100);
    WritableByteChannel encChannel =
        ((StreamingAead) t.directConstructorAgs).newEncryptingChannel(ctChannel, aad);
    ByteBuffer plaintextBuffer = ByteBuffer.wrap(plaintext);
    int loops = 0;
    while (plaintextBuffer.remaining() > 0) {
      encChannel.write(plaintextBuffer);
      loops += 1;
      if (loops > 100000) {
        fail("Too many loops");
      }
    }
    encChannel.close();
    assertFalse(encChannel.isOpen());
    StreamingTestUtil.isValidCiphertext(t.directConstructorAgs, plaintext, aad, ciphertext.array());
  }

  // Modifies the ciphertext. Checks that decryption either results in correct plaintext
  // or an exception.
  // The following modifications are tested:
  // (1) truncate ciphertext
  // (2) append stuff
  // (3) flip bits
  // (4) remove segments
  // (5) duplicate segments
  // (6) modify aad
  @Test
  public void testModifiedCiphertext() throws Exception {
    // Test vector with a short ikm.
    AesGcmHkdfStreamingTestVector t = vanillaImplementationTestVectors[0];
    StreamingTestUtil.testModifiedCiphertext(
        t.directConstructorAgs,
        t.directConstructorAgs.getCiphertextSegmentSize(),
        t.directConstructorAgs.getFirstSegmentOffset());
  }

  @Test
  public void testModifiedCiphertextWithSeekableByteChannel() throws Exception {
    // Test vector with a short ikm.
    AesGcmHkdfStreamingTestVector t = vanillaImplementationTestVectors[0];
    StreamingTestUtil.testModifiedCiphertextWithSeekableByteChannel(
        t.directConstructorAgs,
        t.directConstructorAgs.getCiphertextSegmentSize(),
        t.directConstructorAgs.getFirstSegmentOffset());
  }

  /** Encrypt and decrypt a long ciphertext. */
  @Test
  public void testEncryptDecryptLong() throws Exception {
    if (TestUtil.isAndroid()) {
      System.out.println("testEncryptDecryptLong doesn't work on Android, skipping");
      return;
    }
    long plaintextSize = (1L << 32) + 1234567;
    StreamingTestUtil.testEncryptDecryptLong(defaultAesHkdfStreamingInstance, plaintextSize);
  }

  /** Encrypt some plaintext to a file, then decrypt from the file */
  @Test
  public void testFileEncryption() throws Exception {
    int plaintextSize = 1 << 20;
    StreamingTestUtil.testFileEncryption(
        defaultAesHkdfStreamingInstance, tmpFolder.newFile(), plaintextSize);
  }

  @Test
  public void testSeekableDecryptingChannel_emptyPlaintext_returnsEof() throws Exception {
    byte[] aad = Hex.decode("aabbccddeeff");
    byte[] ciphertext =
        StreamingTestUtil.encryptWithChannel(
            defaultAesHkdfStreamingInstance, new byte[0], aad, /* firstSegmentOffset= */ 0);
    try (SeekableByteChannel channel =
        defaultAesHkdfStreamingInstance.newSeekableDecryptingChannel(
            new SeekableByteBufferChannel(ciphertext), aad)) {
      assertEquals(0, channel.size());
      assertEquals(-1, channel.read(ByteBuffer.allocate(1)));
      assertEquals(-1, channel.read(ByteBuffer.allocate(1)));
    }
  }

  @Test
  public void testSeekableDecryptingChannel_craftedEmptyPlaintextCiphertext_throwsIOException()
      throws Exception {
    byte[] aad = Hex.decode("aabbccddeeff");
    // 24-byte header (first byte = headerLength = 24) + 16-byte forged tag = 40 bytes.
    byte[] craftedCiphertext = new byte[40];
    craftedCiphertext[0] = (byte) defaultAesHkdfStreamingInstance.getHeaderLength();
    try (SeekableByteChannel channel =
        defaultAesHkdfStreamingInstance.newSeekableDecryptingChannel(
            new SeekableByteBufferChannel(craftedCiphertext), aad)) {
      assertEquals(0, channel.size());
      assertThrows(IOException.class, () -> channel.read(ByteBuffer.allocate(1)));
    }
  }

  @Test
  public void testSeekableDecryptingChannel_truncatedCiphertexts_throwsIOException()
      throws Exception {
    AesGcmHkdfStreaming ags =
        new AesGcmHkdfStreaming(
            Hex.decode("000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff"),
            "HmacSha256",
            /* keySizeInBytes= */ 32,
            /* ciphertextSegmentSize= */ 64,
            /* firstSegmentOffset= */ 0);
    byte[] aad = Hex.decode("aabbccddeeff");
    byte[] plaintext = StreamingTestUtil.generatePlaintext(70);
    byte[] ciphertext =
        StreamingTestUtil.encryptWithChannel(ags, plaintext, aad, /* firstSegmentOffset= */ 0);

    // Every strict truncation of the 158-byte ciphertext (including segment+tag boundaries 56, 80,
    // and 144) must fail with IOException when drained rather than hanging on 0 or returning -1.
    for (int truncatedLen = 0; truncatedLen < ciphertext.length; truncatedLen++) {
      final int len = truncatedLen;
      byte[] truncated = Arrays.copyOf(ciphertext, len);
      assertThrows(
          "Expected IOException for truncated length " + len,
          IOException.class,
          () -> {
            try (SeekableByteChannel channel =
                ags.newSeekableDecryptingChannel(new SeekableByteBufferChannel(truncated), aad)) {
              ByteBuffer buf = ByteBuffer.allocate(64);
              int reads = 0;
              while (channel.read(buf) != -1) {
                buf.clear();
                if (++reads > 100) {
                  fail("Infinite read loop at truncated length " + len);
                }
              }
            }
          });
    }
  }

  @Test
  public void testConstructor_ciphertextSegmentSizeTooSmall_throws() throws Exception {
    byte[] ikm16 = Hex.decode("000102030405060708090a0b0c0d0e0f");
    byte[] ikm32 = Hex.decode("000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff");

    // AES-128: headerLength = 24, tagSize = 16 -> minimum ciphertextSegmentSize is 41 + offset.
    for (int segmentSize : new int[] {0, 16, 24, 25, 39, 40}) {
      assertThrows(
          "Expected failure for AES-128 segmentSize=" + segmentSize,
          InvalidAlgorithmParameterException.class,
          () ->
              new AesGcmHkdfStreaming(
                  ikm16,
                  "HmacSha256",
                  /* keySizeInBytes= */ 16,
                  /* ciphertextSegmentSize= */ segmentSize,
                  /* firstSegmentOffset= */ 0));
    }
    assertThrows(
        InvalidAlgorithmParameterException.class,
        () ->
            new AesGcmHkdfStreaming(
                ikm16,
                "HmacSha256",
                /* keySizeInBytes= */ 16,
                /* ciphertextSegmentSize= */ 48,
                /* firstSegmentOffset= */ 8));

    // Exact minimum valid AES-128 segment sizes round-trip cleanly.
    StreamingTestUtil.testEncryptDecrypt(
        new AesGcmHkdfStreaming(ikm16, "HmacSha256", 16, 41, 0), 0, 50, 17);
    StreamingTestUtil.testEncryptDecrypt(
        new AesGcmHkdfStreaming(ikm16, "HmacSha256", 16, 49, 8), 8, 50, 17);

    // AES-256: headerLength = 40, tagSize = 16 -> minimum ciphertextSegmentSize is 57 + offset.
    for (int segmentSize : new int[] {0, 24, 25, 40, 41, 55, 56}) {
      assertThrows(
          "Expected failure for AES-256 segmentSize=" + segmentSize,
          InvalidAlgorithmParameterException.class,
          () ->
              new AesGcmHkdfStreaming(
                  ikm32,
                  "HmacSha256",
                  /* keySizeInBytes= */ 32,
                  /* ciphertextSegmentSize= */ segmentSize,
                  /* firstSegmentOffset= */ 0));
    }
    assertThrows(
        InvalidAlgorithmParameterException.class,
        () ->
            new AesGcmHkdfStreaming(
                ikm32,
                "HmacSha256",
                /* keySizeInBytes= */ 32,
                /* ciphertextSegmentSize= */ 66,
                /* firstSegmentOffset= */ 10));

    // Exact minimum valid AES-256 segment sizes round-trip cleanly.
    StreamingTestUtil.testEncryptDecrypt(
        new AesGcmHkdfStreaming(ikm32, "HmacSha256", 32, 57, 0), 0, 50, 17);
    StreamingTestUtil.testEncryptDecrypt(
        new AesGcmHkdfStreaming(ikm32, "HmacSha256", 32, 67, 10), 10, 50, 17);
  }

  @Test
  public void testConstructor_negativeFirstSegmentOffset_throws() throws Exception {
    byte[] ikm = Hex.decode("000102030405060708090a0b0c0d0e0f");
    for (int offset : new int[] {-1, -100, Integer.MIN_VALUE}) {
      assertThrows(
          InvalidAlgorithmParameterException.class,
          () ->
              new AesGcmHkdfStreaming(
                  ikm,
                  "HmacSha256",
                  /* keySizeInBytes= */ 16,
                  /* ciphertextSegmentSize= */ 4096,
                  /* firstSegmentOffset= */ offset));
    }
    assertThrows(
        InvalidAlgorithmParameterException.class,
        () ->
            new AesGcmHkdfStreaming(
                ikm,
                "HmacSha256",
                /* keySizeInBytes= */ 16,
                /* ciphertextSegmentSize= */ -10,
                /* firstSegmentOffset= */ -100));
  }

  @Test
  public void testConstructor_firstSegmentOffsetOverflow_throws() throws Exception {
    byte[] ikm16 = Hex.decode("000102030405060708090a0b0c0d0e0f");
    byte[] ikm32 = Hex.decode("000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff");

    // firstSegmentOffset + headerLength + TAG_SIZE_IN_BYTES overflows int.
    for (int segmentSize : new int[] {-1, 0, 64, Integer.MAX_VALUE}) {
      assertThrows(
          InvalidAlgorithmParameterException.class,
          () ->
              new AesGcmHkdfStreaming(
                  ikm16,
                  "HmacSha256",
                  /* keySizeInBytes= */ 16,
                  /* ciphertextSegmentSize= */ segmentSize,
                  /* firstSegmentOffset= */ Integer.MAX_VALUE));
    }
    assertThrows(
        InvalidAlgorithmParameterException.class,
        () ->
            new AesGcmHkdfStreaming(
                ikm16,
                "HmacSha256",
                /* keySizeInBytes= */ 16,
                /* ciphertextSegmentSize= */ Integer.MAX_VALUE,
                /* firstSegmentOffset= */ Integer.MAX_VALUE - 40));
    assertThrows(
        InvalidAlgorithmParameterException.class,
        () ->
            new AesGcmHkdfStreaming(
                ikm32,
                "HmacSha256",
                /* keySizeInBytes= */ 32,
                /* ciphertextSegmentSize= */ Integer.MAX_VALUE,
                /* firstSegmentOffset= */ Integer.MAX_VALUE - 56));

    // Exact maximum valid firstSegmentOffset for AES-128 with Integer.MAX_VALUE segment size.
    AesGcmHkdfStreaming maxValid =
        new AesGcmHkdfStreaming(
            ikm16,
            "HmacSha256",
            /* keySizeInBytes= */ 16,
            /* ciphertextSegmentSize= */ Integer.MAX_VALUE,
            /* firstSegmentOffset= */ Integer.MAX_VALUE - 41);
    assertEquals(Integer.MAX_VALUE - 17, maxValid.getCiphertextOffset());
    assertEquals(Integer.MAX_VALUE - 16, maxValid.getPlaintextSegmentSize());
  }

  @BeforeClass
  public static void setUp() throws Exception {
    vanillaImplementationTestVectors =
        new AesGcmHkdfStreamingTestVector[] {
          // Short initial key material.
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 8,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f",
              /* plaintextSize= */ 20,
              /* chunkSize= */ 64),
          // Ciphertext smaller than one segment.
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 0,
              HashType.SHA1,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 20,
              /* chunkSize= */ 64),
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 512,
              /* firstSegmentOffset= */ 0,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 400,
              /* chunkSize= */ 64),
          // Ciphertext smaller than one segment, with a non-zero offset.
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 8,
              HashType.SHA512,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 20,
              /* chunkSize= */ 64),
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 512,
              /* firstSegmentOffset= */ 8,
              HashType.SHA1,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 400,
              /* chunkSize= */ 64),
          // Empty plaintext.
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 0,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 0,
              /* chunkSize= */ 128),
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 8,
              HashType.SHA512,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 0,
              /* chunkSize= */ 128),
          // Ciphertext contains more than one segment.
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 0,
              HashType.SHA1,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 1024,
              /* chunkSize= */ 128),
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 512,
              /* firstSegmentOffset= */ 0,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 3086,
              /* chunkSize= */ 128),
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 32,
              /* ciphertextSegmentSize= */ 1024,
              /* firstSegmentOffset= */ 0,
              HashType.SHA512,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 12345,
              /* chunkSize= */ 128),
          // During decryption large plaintext chunks are requested.
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 0,
              HashType.SHA1,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 1024,
              /* chunkSize= */ 4096),
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 512,
              /* firstSegmentOffset= */ 0,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 3086,
              /* chunkSize= */ 4096),
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 32,
              /* ciphertextSegmentSize= */ 1024,
              /* firstSegmentOffset= */ 0,
              HashType.SHA512,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 12345,
              /* chunkSize= */ 5000),
          // Same as above but the offset is non-zero.
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 8,
              HashType.SHA1,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 1024,
              /* chunkSize= */ 64),
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 512,
              /* firstSegmentOffset= */ 20,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 3086,
              /* chunkSize= */ 256),
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 32,
              /* ciphertextSegmentSize= */ 1024,
              /* firstSegmentOffset= */ 10,
              HashType.SHA512,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 12345,
              /* chunkSize= */ 5000),
          // The ciphertext ends at a segment boundary.
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 0,
              HashType.SHA1,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 216,
              /* chunkSize= */ 64),
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 16,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 200,
              /* chunkSize= */ 256),
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 16,
              HashType.SHA512,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 440,
              /* chunkSize= */ 1024),
          // During decryption single bytes are requested.
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 0,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 1024,
              /* chunkSize= */ 1),
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 512,
              /* firstSegmentOffset= */ 0,
              HashType.SHA512,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 5086,
              /* chunkSize= */ 1)
        };
    // In the following test vectors the chunk sizes are zeroed since they are not needed for the
    // test.
    randomAccessTestVectors =
        new AesGcmHkdfStreamingTestVector[] {
          // The ciphertext is smaller than 1 segment.
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 0,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 100,
              /* chunkSize= */ 0),
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 512,
              /* firstSegmentOffset= */ 0,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 400,
              /* chunkSize= */ 0),
          // Same as above with an offset.
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 8,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 20,
              /* chunkSize= */ 0),
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 8,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 100,
              /* chunkSize= */ 0),
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 512,
              /* firstSegmentOffset= */ 8,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 400,
              /* chunkSize= */ 0),
          // Empty plaintext.
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 0,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 0,
              /* chunkSize= */ 0),
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 8,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 0,
              /* chunkSize= */ 0),
          // Ciphertext contains more than one segment.
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 0,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 2048,
              /* chunkSize= */ 0),
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 0,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 4096,
              /* chunkSize= */ 0),
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 32,
              /* ciphertextSegmentSize= */ 1024,
              /* firstSegmentOffset= */ 0,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 12345,
              /* chunkSize= */ 0),
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 4096,
              /* firstSegmentOffset= */ 0,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 123456,
              /* chunkSize= */ 0),
          // Same as above but with an offset.
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 8,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 2048,
              /* chunkSize= */ 0),
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 10,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 4096,
              /* chunkSize= */ 0),
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 32,
              /* ciphertextSegmentSize= */ 1024,
              /* firstSegmentOffset= */ 20,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 12345,
              /* chunkSize= */ 0),
          // The ciphertext ends at a segment boundary.
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 0,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 216,
              /* chunkSize= */ 0),
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 16,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 200,
              /* chunkSize= */ 0),
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 16,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 440,
              /* chunkSize= */ 0),
        };
    singleBytesTestVectors =
        new AesGcmHkdfStreamingTestVector[] {
          // Encrypting with the stream writing single bytes. Chunk size isn't used for this test.
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 512,
              /* firstSegmentOffset= */ 0,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 1024,
              /* chunkSize= */ 0),
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 32,
              /* ciphertextSegmentSize= */ 512,
              /* firstSegmentOffset= */ 0,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 1024,
              /* chunkSize= */ 0),
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 512,
              /* firstSegmentOffset= */ 0,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 12345,
              /* chunkSize= */ 0),
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 512,
              /* firstSegmentOffset= */ 0,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f00112233445566778899aabbccddeeff",
              /* plaintextSize= */ 111111,
              /* chunkSize= */ 0),
        };
    skipWithStreamTestVectors =
        new AesGcmHkdfStreamingTestVector[] {
          // Smallest chunk size.
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 8,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f",
              /* plaintextSize= */ 4096,
              /* chunkSize= */ 1),
          // Chunk size < segmentSize.
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 8,
              HashType.SHA1,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f",
              /* plaintextSize= */ 4096,
              /* chunkSize= */ 37),
          // Chunk size > segmentSize.
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 8,
              HashType.SHA512,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f",
              /* plaintextSize= */ 4096,
              /* chunkSize= */ 384),
          // Chunk size > 3*segmentSize.
          new AesGcmHkdfStreamingTestVector(
              /* keySizeInBytes= */ 16,
              /* ciphertextSegmentSize= */ 256,
              /* firstSegmentOffset= */ 8,
              HashType.SHA256,
              /* ikm= */ "000102030405060708090a0b0c0d0e0f",
              /* plaintextSize= */ 4096,
              /* chunkSize= */ 800),
        };
    defaultAesHkdfStreamingInstance =
        new AesGcmHkdfStreaming(
            Hex.decode("000102030405060708090a0b0c0d0e0f"), "HmacSha256", 16, 4096, 0);
  }

  private static final class AesGcmHkdfStreamingTestVector {
    final AesGcmHkdfStreaming directConstructorAgs;
    final AesGcmHkdfStreaming keyObjectAgs;
    final int plaintextSize;
    final int chunkSize;

    private AesGcmHkdfStreamingTestVector(
        int keySizeInBytes,
        int ciphertextSegmentSize,
        int firstSegmentOffset,
        HashType hashType,
        String ikm,
        int plaintextSize,
        int chunkSize)
        throws GeneralSecurityException {
      String hkdfAlgString = "";
      if (hashType.equals(HashType.SHA1)) {
        hkdfAlgString = "HmacSha1";
      } else if (hashType.equals(HashType.SHA256)) {
        hkdfAlgString = "HmacSha256";
      } else if (hashType.equals(HashType.SHA512)) {
        hkdfAlgString = "HmacSha512";
      }
      this.directConstructorAgs =
          new AesGcmHkdfStreaming(
              Hex.decode(ikm),
              hkdfAlgString,
              keySizeInBytes,
              ciphertextSegmentSize,
              firstSegmentOffset);
      if (firstSegmentOffset != 0) {
        this.keyObjectAgs = null;
      } else {
        AesGcmHkdfStreamingKey aesGcmHkdfStreamingKey =
            AesGcmHkdfStreamingKey.create(
                AesGcmHkdfStreamingParameters.builder()
                    .setDerivedAesGcmKeySizeBytes(keySizeInBytes)
                    .setKeySizeBytes(Hex.decode(ikm).length)
                    .setCiphertextSegmentSizeBytes(ciphertextSegmentSize)
                    .setHkdfHashType(hashType)
                    .build(),
                SecretBytes.copyFrom(Hex.decode(ikm), InsecureSecretKeyAccess.get()));
        this.keyObjectAgs =
            (AesGcmHkdfStreaming) AesGcmHkdfStreaming.create(aesGcmHkdfStreamingKey);
      }
      this.plaintextSize = plaintextSize;
      this.chunkSize = chunkSize;
    }
  }
}
