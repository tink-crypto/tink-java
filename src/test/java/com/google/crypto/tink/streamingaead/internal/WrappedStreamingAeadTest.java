// Copyright 2017 Google LLC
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

package com.google.crypto.tink.streamingaead.internal;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.Key;
import com.google.crypto.tink.KeyStatus;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.KeysetHandleInterface;
import com.google.crypto.tink.StreamingAead;
import com.google.crypto.tink.TinkProtoKeysetFormat;
import com.google.crypto.tink.proto.HashType;
import com.google.crypto.tink.proto.KeyData;
import com.google.crypto.tink.proto.KeyData.KeyMaterialType;
import com.google.crypto.tink.proto.KeyStatusType;
import com.google.crypto.tink.proto.Keyset;
import com.google.crypto.tink.proto.OutputPrefixType;
import com.google.crypto.tink.streamingaead.AesCtrHmacStreamingKey;
import com.google.crypto.tink.streamingaead.AesCtrHmacStreamingParameters;
import com.google.crypto.tink.streamingaead.AesGcmHkdfStreamingKey;
import com.google.crypto.tink.streamingaead.AesGcmHkdfStreamingParameters;
import com.google.crypto.tink.streamingaead.StreamingAeadConfig2026;
import com.google.crypto.tink.subtle.AesCtrHmacStreaming;
import com.google.crypto.tink.subtle.AesGcmHkdfStreaming;
import com.google.crypto.tink.subtle.Hex;
import com.google.crypto.tink.testing.StreamingTestUtil;
import com.google.crypto.tink.util.SecretBytes;
import com.google.protobuf.ByteString;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.nio.channels.SeekableByteChannel;
import java.security.GeneralSecurityException;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

/** Tests for StreamingAeadWrapper. */
@RunWith(JUnit4.class)
// Fully specifying proto key/parameters types to distinguish from the programmatic ones.
@SuppressWarnings("UnnecessarilyFullyQualified")
public class WrappedStreamingAeadTest {
  private static final String AES_GCM_HKDF_TYPE_URL =
      "type.googleapis.com/google.crypto.tink.AesGcmHkdfStreamingKey";

  @Test
  public void encryptDecrypt_works() throws Exception {
    AesCtrHmacStreamingParameters parameters =
        AesCtrHmacStreamingParameters.builder()
            .setKeySizeBytes(32)
            .setDerivedKeySizeBytes(32)
            .setHkdfHashType(AesCtrHmacStreamingParameters.HashType.SHA256)
            .setHmacHashType(AesCtrHmacStreamingParameters.HashType.SHA256)
            .setHmacTagSizeBytes(16)
            .setCiphertextSegmentSizeBytes(64)
            .build();
    AesCtrHmacStreamingKey key =
        AesCtrHmacStreamingKey.create(
            parameters,
            SecretBytes.copyFrom(
                Hex.decode("abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"),
                InsecureSecretKeyAccess.get()));
    KeysetHandle keysetHandle =
        KeysetHandle.newBuilder()
            .addEntry(KeysetHandle.importKey(key).withFixedId(42).makePrimary())
            .build();

    StreamingAead streamingAead =
        WrappedStreamingAead.wrap(keysetHandle, WrappedStreamingAeadTest::primitiveFactory);

    StreamingTestUtil.testEncryptDecrypt(streamingAead, 0, 20, 5);
  }

  @Test
  public void encryptDecrypt_usesPrimary() throws Exception {
    AesGcmHkdfStreamingParameters aesGcmHkdfStreamingParameters =
        AesGcmHkdfStreamingParameters.builder()
            .setKeySizeBytes(32)
            .setDerivedAesGcmKeySizeBytes(32)
            .setHkdfHashType(AesGcmHkdfStreamingParameters.HashType.SHA256)
            .setCiphertextSegmentSizeBytes(64)
            .build();
    AesGcmHkdfStreamingKey aesGcmHkdfStreamingKey =
        AesGcmHkdfStreamingKey.create(
            aesGcmHkdfStreamingParameters,
            SecretBytes.copyFrom(
                Hex.decode("abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"),
                InsecureSecretKeyAccess.get()));
    AesCtrHmacStreamingParameters aesCtrHmacStreamingParameters =
        AesCtrHmacStreamingParameters.builder()
            .setKeySizeBytes(32)
            .setDerivedKeySizeBytes(32)
            .setHkdfHashType(AesCtrHmacStreamingParameters.HashType.SHA256)
            .setHmacHashType(AesCtrHmacStreamingParameters.HashType.SHA256)
            .setHmacTagSizeBytes(16)
            .setCiphertextSegmentSizeBytes(64)
            .build();
    AesCtrHmacStreamingKey aesCtrHmacStreamingKey =
        AesCtrHmacStreamingKey.create(
            aesCtrHmacStreamingParameters,
            SecretBytes.copyFrom(
                Hex.decode("abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"),
                InsecureSecretKeyAccess.get()));
    KeysetHandle fullKeysetHandle =
        KeysetHandle.newBuilder()
            .addEntry(KeysetHandle.importKey(aesCtrHmacStreamingKey).withFixedId(43))
            .addEntry(KeysetHandle.importKey(aesGcmHkdfStreamingKey).withFixedId(42).makePrimary())
            .build();
    KeysetHandle onlyPrimaryKeysetHandle =
        KeysetHandle.newBuilder()
            .addEntry(KeysetHandle.importKey(aesGcmHkdfStreamingKey).withFixedId(42).makePrimary())
            .build();

    StreamingAead fullStreamingAead =
        WrappedStreamingAead.wrap(fullKeysetHandle, WrappedStreamingAeadTest::primitiveFactory);
    StreamingAead onlyPrimaryStreamingAead =
        WrappedStreamingAead.wrap(
            onlyPrimaryKeysetHandle, WrappedStreamingAeadTest::primitiveFactory);

    StreamingTestUtil.testEncryptDecryptDifferentInstances(
        fullStreamingAead, onlyPrimaryStreamingAead, 0, 20, 5);
    StreamingTestUtil.testEncryptDecryptDifferentInstances(
        onlyPrimaryStreamingAead, fullStreamingAead, 0, 20, 5);
  }

  @Test
  public void encryptDecrypt_shiftedPrimaryWorks() throws Exception {
    AesGcmHkdfStreamingParameters aesGcmHkdfStreamingParameters =
        AesGcmHkdfStreamingParameters.builder()
            .setKeySizeBytes(32)
            .setDerivedAesGcmKeySizeBytes(32)
            .setHkdfHashType(AesGcmHkdfStreamingParameters.HashType.SHA256)
            .setCiphertextSegmentSizeBytes(64)
            .build();
    AesGcmHkdfStreamingKey aesGcmHkdfStreamingKey =
        AesGcmHkdfStreamingKey.create(
            aesGcmHkdfStreamingParameters,
            SecretBytes.copyFrom(
                Hex.decode("abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"),
                InsecureSecretKeyAccess.get()));
    AesCtrHmacStreamingParameters aesCtrHmacStreamingParameters =
        AesCtrHmacStreamingParameters.builder()
            .setKeySizeBytes(32)
            .setDerivedKeySizeBytes(32)
            .setHkdfHashType(AesCtrHmacStreamingParameters.HashType.SHA256)
            .setHmacHashType(AesCtrHmacStreamingParameters.HashType.SHA256)
            .setHmacTagSizeBytes(16)
            .setCiphertextSegmentSizeBytes(64)
            .build();
    AesCtrHmacStreamingKey aesCtrHmacStreamingKey =
        AesCtrHmacStreamingKey.create(
            aesCtrHmacStreamingParameters,
            SecretBytes.copyFrom(
                Hex.decode("abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"),
                InsecureSecretKeyAccess.get()));
    KeysetHandle keysetHandle =
        KeysetHandle.newBuilder()
            .addEntry(KeysetHandle.importKey(aesCtrHmacStreamingKey).withFixedId(43))
            .addEntry(KeysetHandle.importKey(aesGcmHkdfStreamingKey).withFixedId(42).makePrimary())
            .build();
    KeysetHandle shiftedPrimaryKeysetHandle =
        KeysetHandle.newBuilder()
            .addEntry(KeysetHandle.importKey(aesCtrHmacStreamingKey).withFixedId(43).makePrimary())
            .addEntry(KeysetHandle.importKey(aesGcmHkdfStreamingKey).withFixedId(42))
            .build();

    StreamingAead streamingAead =
        WrappedStreamingAead.wrap(keysetHandle, WrappedStreamingAeadTest::primitiveFactory);
    StreamingAead shiftedPrimaryStreamingAead =
        WrappedStreamingAead.wrap(
            shiftedPrimaryKeysetHandle, WrappedStreamingAeadTest::primitiveFactory);

    StreamingTestUtil.testEncryptDecryptDifferentInstances(
        streamingAead, shiftedPrimaryStreamingAead, 0, 20, 5);
    StreamingTestUtil.testEncryptDecryptDifferentInstances(
        shiftedPrimaryStreamingAead, streamingAead, 0, 20, 5);
  }

  @Test
  public void wrongKey_throws() throws Exception {
    AesGcmHkdfStreamingParameters aesGcmHkdfStreamingParameters =
        AesGcmHkdfStreamingParameters.builder()
            .setKeySizeBytes(32)
            .setDerivedAesGcmKeySizeBytes(32)
            .setHkdfHashType(AesGcmHkdfStreamingParameters.HashType.SHA256)
            .setCiphertextSegmentSizeBytes(64)
            .build();
    AesGcmHkdfStreamingKey aesGcmHkdfStreamingKey =
        AesGcmHkdfStreamingKey.create(
            aesGcmHkdfStreamingParameters,
            SecretBytes.copyFrom(
                Hex.decode("abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"),
                InsecureSecretKeyAccess.get()));
    AesCtrHmacStreamingParameters aesCtrHmacStreamingParameters =
        AesCtrHmacStreamingParameters.builder()
            .setKeySizeBytes(32)
            .setDerivedKeySizeBytes(32)
            .setHkdfHashType(AesCtrHmacStreamingParameters.HashType.SHA256)
            .setHmacHashType(AesCtrHmacStreamingParameters.HashType.SHA256)
            .setHmacTagSizeBytes(16)
            .setCiphertextSegmentSizeBytes(64)
            .build();
    AesCtrHmacStreamingKey aesCtrHmacStreamingKey =
        AesCtrHmacStreamingKey.create(
            aesCtrHmacStreamingParameters,
            SecretBytes.copyFrom(
                Hex.decode("abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"),
                InsecureSecretKeyAccess.get()));
    KeysetHandle aesCtrHmacKeysetHandle =
        KeysetHandle.newBuilder()
            .addEntry(KeysetHandle.importKey(aesCtrHmacStreamingKey).withFixedId(43).makePrimary())
            .build();
    KeysetHandle aesGcmHkdfKeysetHandle =
        KeysetHandle.newBuilder()
            .addEntry(KeysetHandle.importKey(aesGcmHkdfStreamingKey).withFixedId(42).makePrimary())
            .build();

    StreamingAead aesCtrHmac =
        WrappedStreamingAead.wrap(
            aesCtrHmacKeysetHandle, WrappedStreamingAeadTest::primitiveFactory);
    StreamingAead aesGcmHkdf =
        WrappedStreamingAead.wrap(
            aesGcmHkdfKeysetHandle, WrappedStreamingAeadTest::primitiveFactory);

    assertThrows(
        IOException.class,
        () ->
            StreamingTestUtil.testEncryptDecryptDifferentInstances(
                aesCtrHmac, aesGcmHkdf, 0, 20, 5));
    assertThrows(
        IOException.class,
        () ->
            StreamingTestUtil.testEncryptDecryptDifferentInstances(
                aesGcmHkdf, aesCtrHmac, 0, 20, 5));
  }

  @Test
  public void testEncryptDecryptWithTinkKey() throws Exception {
    com.google.crypto.tink.proto.AesGcmHkdfStreamingKey protoKey1 =
        com.google.crypto.tink.proto.AesGcmHkdfStreamingKey.newBuilder()
            .setVersion(0)
            .setKeyValue(ByteString.copyFromUtf8("0123456789012345"))
            .setParams(
                com.google.crypto.tink.proto.AesGcmHkdfStreamingParams.newBuilder()
                    .setHkdfHashType(HashType.SHA1)
                    .setDerivedKeySize(16)
                    .setCiphertextSegmentSize(512 * 1024))
            .build();
    Keyset.Key keysetKey1 =
        Keyset.Key.newBuilder()
            .setKeyData(
                KeyData.newBuilder()
                    .setTypeUrl(AES_GCM_HKDF_TYPE_URL)
                    .setValue(protoKey1.toByteString())
                    .setKeyMaterialType(KeyMaterialType.SYMMETRIC))
            .setKeyId(1)
            .setOutputPrefixType(OutputPrefixType.TINK)
            .setStatus(KeyStatusType.ENABLED)
            .build();
    com.google.crypto.tink.proto.AesGcmHkdfStreamingKey protoKey2 =
        com.google.crypto.tink.proto.AesGcmHkdfStreamingKey.newBuilder()
            .setVersion(0)
            .setKeyValue(ByteString.copyFromUtf8("0123456789abcdef"))
            .setParams(
                com.google.crypto.tink.proto.AesGcmHkdfStreamingParams.newBuilder()
                    .setHkdfHashType(HashType.SHA1)
                    .setDerivedKeySize(16)
                    .setCiphertextSegmentSize(512 * 1024))
            .build();
    Keyset.Key keysetKey2 =
        Keyset.Key.newBuilder()
            .setKeyData(
                KeyData.newBuilder()
                    .setTypeUrl(AES_GCM_HKDF_TYPE_URL)
                    .setValue(protoKey2.toByteString())
                    .setKeyMaterialType(KeyMaterialType.SYMMETRIC))
            .setKeyId(2)
            .setOutputPrefixType(OutputPrefixType.RAW)
            .setStatus(KeyStatusType.ENABLED)
            .build();

    Keyset keyset =
        Keyset.newBuilder().addKey(keysetKey1).addKey(keysetKey2).setPrimaryKeyId(1).build();
    KeysetHandle keysetHandle =
        TinkProtoKeysetFormat.parseKeyset(
            keyset.toByteArray(), InsecureSecretKeyAccess.get(), StreamingAeadConfig2026.get());
    StreamingAead streamingAead =
        WrappedStreamingAead.wrap(keysetHandle, WrappedStreamingAeadTest::primitiveFactory);

    StreamingTestUtil.testEncryptionAndDecryption(streamingAead, streamingAead);
  }

  @Test
  public void decryptIgnoresDisabledKeys() throws Exception {
    AesGcmHkdfStreamingParameters aesGcmHkdfStreamingParameters =
        AesGcmHkdfStreamingParameters.builder()
            .setKeySizeBytes(32)
            .setDerivedAesGcmKeySizeBytes(32)
            .setHkdfHashType(AesGcmHkdfStreamingParameters.HashType.SHA256)
            .setCiphertextSegmentSizeBytes(64)
            .build();
    AesGcmHkdfStreamingKey aesGcmHkdfStreamingKey =
        AesGcmHkdfStreamingKey.create(
            aesGcmHkdfStreamingParameters,
            SecretBytes.copyFrom(
                Hex.decode("abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"),
                InsecureSecretKeyAccess.get()));
    AesCtrHmacStreamingParameters aesCtrHmacStreamingParameters =
        AesCtrHmacStreamingParameters.builder()
            .setKeySizeBytes(32)
            .setDerivedKeySizeBytes(32)
            .setHkdfHashType(AesCtrHmacStreamingParameters.HashType.SHA256)
            .setHmacHashType(AesCtrHmacStreamingParameters.HashType.SHA256)
            .setHmacTagSizeBytes(16)
            .setCiphertextSegmentSizeBytes(64)
            .build();
    AesCtrHmacStreamingKey aesCtrHmacStreamingKey =
        AesCtrHmacStreamingKey.create(
            aesCtrHmacStreamingParameters,
            SecretBytes.copyFrom(
                Hex.decode("abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"),
                InsecureSecretKeyAccess.get()));
    StreamingAead streamingAeadWithKeyDisabled =
        WrappedStreamingAead.wrap(
            KeysetHandle.newBuilder()
                .addEntry(
                    KeysetHandle.importKey(aesCtrHmacStreamingKey)
                        .withFixedId(43)
                        .setStatus(KeyStatus.DISABLED))
                .addEntry(
                    KeysetHandle.importKey(aesGcmHkdfStreamingKey).withFixedId(42).makePrimary())
                .build(),
            WrappedStreamingAeadTest::primitiveFactory);
    StreamingAead streamingAeadWithKeyPrimary =
        WrappedStreamingAead.wrap(
            KeysetHandle.newBuilder()
                .addEntry(
                    KeysetHandle.importKey(aesCtrHmacStreamingKey).withFixedId(43).makePrimary())
                .build(),
            WrappedStreamingAeadTest::primitiveFactory);

    assertThrows(
        IOException.class,
        () ->
            StreamingTestUtil.testEncryptDecryptDifferentInstances(
                streamingAeadWithKeyPrimary, streamingAeadWithKeyDisabled, 0, 20, 5));
  }

  @Test
  public void seekableDecrypt_emptyPlaintextWithNonPrimaryKey_returnsMinusOne() throws Exception {
    AesGcmHkdfStreamingParameters params =
        AesGcmHkdfStreamingParameters.builder()
            .setKeySizeBytes(16)
            .setDerivedAesGcmKeySizeBytes(16)
            .setHkdfHashType(AesGcmHkdfStreamingParameters.HashType.SHA256)
            .setCiphertextSegmentSizeBytes(64)
            .build();
    AesGcmHkdfStreamingKey primaryKey =
        AesGcmHkdfStreamingKey.create(
            params,
            SecretBytes.copyFrom(
                Hex.decode("000102030405060708090a0b0c0d0e0f"), InsecureSecretKeyAccess.get()));
    AesGcmHkdfStreamingKey secondaryKey =
        AesGcmHkdfStreamingKey.create(
            params,
            SecretBytes.copyFrom(
                Hex.decode("f0e0d0c0b0a090807060504030201000"), InsecureSecretKeyAccess.get()));
    KeysetHandle secondaryOnlyHandle =
        KeysetHandle.newBuilder()
            .addEntry(KeysetHandle.importKey(secondaryKey).withFixedId(2).makePrimary())
            .build();
    KeysetHandle multiKeyHandle =
        KeysetHandle.newBuilder()
            .addEntry(KeysetHandle.importKey(primaryKey).withFixedId(1).makePrimary())
            .addEntry(KeysetHandle.importKey(secondaryKey).withFixedId(2))
            .build();

    StreamingAead secondaryAead =
        WrappedStreamingAead.wrap(secondaryOnlyHandle, WrappedStreamingAeadTest::primitiveFactory);
    StreamingAead multiKeyAead =
        WrappedStreamingAead.wrap(multiKeyHandle, WrappedStreamingAeadTest::primitiveFactory);

    byte[] aad = Hex.decode("aabbccddeeff");
    byte[] emptyCiphertext =
        StreamingTestUtil.encryptWithChannel(
            secondaryAead, new byte[0], aad, /* firstSegmentOffset= */ 0);

    try (SeekableByteChannel channel =
        multiKeyAead.newSeekableDecryptingChannel(
            new StreamingTestUtil.SeekableByteBufferChannel(emptyCiphertext), aad)) {
      assertEquals(-1, channel.read(ByteBuffer.allocate(1)));
      assertEquals(0, channel.size());
    }
  }

  @Test
  public void seekableDecrypt_craftedEmptyPlaintextCiphertext_throwsIOException() throws Exception {
    AesGcmHkdfStreamingParameters params =
        AesGcmHkdfStreamingParameters.builder()
            .setKeySizeBytes(16)
            .setDerivedAesGcmKeySizeBytes(16)
            .setHkdfHashType(AesGcmHkdfStreamingParameters.HashType.SHA256)
            .setCiphertextSegmentSizeBytes(4096)
            .build();
    AesGcmHkdfStreamingKey key1 =
        AesGcmHkdfStreamingKey.create(
            params,
            SecretBytes.copyFrom(
                Hex.decode("000102030405060708090a0b0c0d0e0f"), InsecureSecretKeyAccess.get()));
    AesGcmHkdfStreamingKey key2 =
        AesGcmHkdfStreamingKey.create(
            params,
            SecretBytes.copyFrom(
                Hex.decode("f0e0d0c0b0a090807060504030201000"), InsecureSecretKeyAccess.get()));
    KeysetHandle keysetHandle =
        KeysetHandle.newBuilder()
            .addEntry(KeysetHandle.importKey(key1).withFixedId(1).makePrimary())
            .addEntry(KeysetHandle.importKey(key2).withFixedId(2))
            .build();
    StreamingAead streamingAead =
        WrappedStreamingAead.wrap(keysetHandle, WrappedStreamingAeadTest::primitiveFactory);

    // 40-byte crafted payload: [headerLength = 24] + 23 bytes arbitrary header + 16 bytes tag.
    byte[] craftedCiphertext = new byte[40];
    craftedCiphertext[0] = 24;
    try (SeekableByteChannel channel =
        streamingAead.newSeekableDecryptingChannel(
            new StreamingTestUtil.SeekableByteBufferChannel(craftedCiphertext), new byte[0])) {
      assertThrows(IOException.class, () -> channel.read(ByteBuffer.allocate(16)));
    }
  }

  @Test
  public void seekableDecrypt_keyRotationShorterThanPrimaryMinimum_fallsBackToSecondaryKey()
      throws Exception {
    // Primary key requires 40B header + 32B tag = 72B minimum ciphertext.
    AesCtrHmacStreamingParameters primaryParams =
        AesCtrHmacStreamingParameters.builder()
            .setKeySizeBytes(32)
            .setDerivedKeySizeBytes(32)
            .setHkdfHashType(AesCtrHmacStreamingParameters.HashType.SHA256)
            .setHmacHashType(AesCtrHmacStreamingParameters.HashType.SHA256)
            .setHmacTagSizeBytes(32)
            .setCiphertextSegmentSizeBytes(4096)
            .build();
    AesCtrHmacStreamingKey primaryKey =
        AesCtrHmacStreamingKey.create(
            primaryParams,
            SecretBytes.copyFrom(
                Hex.decode("abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"),
                InsecureSecretKeyAccess.get()));
    // Secondary key requires 24B header + 16B tag = 40B minimum ciphertext.
    AesGcmHkdfStreamingParameters secondaryParams =
        AesGcmHkdfStreamingParameters.builder()
            .setKeySizeBytes(16)
            .setDerivedAesGcmKeySizeBytes(16)
            .setHkdfHashType(AesGcmHkdfStreamingParameters.HashType.SHA256)
            .setCiphertextSegmentSizeBytes(4096)
            .build();
    AesGcmHkdfStreamingKey secondaryKey =
        AesGcmHkdfStreamingKey.create(
            secondaryParams,
            SecretBytes.copyFrom(
                Hex.decode("000102030405060708090a0b0c0d0e0f"), InsecureSecretKeyAccess.get()));

    StreamingAead secondaryAead =
        WrappedStreamingAead.wrap(
            KeysetHandle.newBuilder()
                .addEntry(KeysetHandle.importKey(secondaryKey).withFixedId(2).makePrimary())
                .build(),
            WrappedStreamingAeadTest::primitiveFactory);
    StreamingAead multiKeyAead =
        WrappedStreamingAead.wrap(
            KeysetHandle.newBuilder()
                .addEntry(KeysetHandle.importKey(primaryKey).withFixedId(1).makePrimary())
                .addEntry(KeysetHandle.importKey(secondaryKey).withFixedId(2))
                .build(),
            WrappedStreamingAeadTest::primitiveFactory);

    byte[] plaintext = "hello".getBytes(UTF_8);
    byte[] aad = "aad".getBytes(UTF_8);
    // 24 + 5 + 16 = 45 bytes (< 72 bytes required by primary key).
    byte[] ciphertext =
        StreamingTestUtil.encryptWithChannel(
            secondaryAead, plaintext, aad, /* firstSegmentOffset= */ 0);

    try (SeekableByteChannel channel =
        multiKeyAead.newSeekableDecryptingChannel(
            new StreamingTestUtil.SeekableByteBufferChannel(ciphertext), aad)) {
      ByteBuffer out = ByteBuffer.allocate(plaintext.length);
      assertEquals(plaintext.length, channel.read(out));
      assertArrayEquals(plaintext, out.array());
    }
  }

  @Test
  public void seekableDecrypt_keyRotationInvalidRemainderForPrimary_fallsBackToSecondaryKey()
      throws Exception {
    // Primary key has 64B segments (overhead 16B); secondary key has 4096B segments.
    AesGcmHkdfStreamingParameters primaryParams =
        AesGcmHkdfStreamingParameters.builder()
            .setKeySizeBytes(16)
            .setDerivedAesGcmKeySizeBytes(16)
            .setHkdfHashType(AesGcmHkdfStreamingParameters.HashType.SHA256)
            .setCiphertextSegmentSizeBytes(64)
            .build();
    AesGcmHkdfStreamingKey primaryKey =
        AesGcmHkdfStreamingKey.create(
            primaryParams,
            SecretBytes.copyFrom(
                Hex.decode("000102030405060708090a0b0c0d0e0f"), InsecureSecretKeyAccess.get()));
    AesGcmHkdfStreamingParameters secondaryParams =
        AesGcmHkdfStreamingParameters.builder()
            .setKeySizeBytes(16)
            .setDerivedAesGcmKeySizeBytes(16)
            .setHkdfHashType(AesGcmHkdfStreamingParameters.HashType.SHA256)
            .setCiphertextSegmentSizeBytes(4096)
            .build();
    AesGcmHkdfStreamingKey secondaryKey =
        AesGcmHkdfStreamingKey.create(
            secondaryParams,
            SecretBytes.copyFrom(
                Hex.decode("f0e0d0c0b0a090807060504030201000"), InsecureSecretKeyAccess.get()));

    StreamingAead secondaryAead =
        WrappedStreamingAead.wrap(
            KeysetHandle.newBuilder()
                .addEntry(KeysetHandle.importKey(secondaryKey).withFixedId(2).makePrimary())
                .build(),
            WrappedStreamingAeadTest::primitiveFactory);
    StreamingAead multiKeyAead =
        WrappedStreamingAead.wrap(
            KeysetHandle.newBuilder()
                .addEntry(KeysetHandle.importKey(primaryKey).withFixedId(1).makePrimary())
                .addEntry(KeysetHandle.importKey(secondaryKey).withFixedId(2))
                .build(),
            WrappedStreamingAeadTest::primitiveFactory);

    // 24B header + 30B plaintext + 16B tag = 70B. 70 % 64 = 6 < 16B overhead for primary key.
    byte[] plaintext = StreamingTestUtil.generatePlaintext(30);
    byte[] aad = "aad".getBytes(UTF_8);
    byte[] ciphertext =
        StreamingTestUtil.encryptWithChannel(
            secondaryAead, plaintext, aad, /* firstSegmentOffset= */ 0);

    try (SeekableByteChannel channel =
        multiKeyAead.newSeekableDecryptingChannel(
            new StreamingTestUtil.SeekableByteBufferChannel(ciphertext), aad)) {
      ByteBuffer out = ByteBuffer.allocate(plaintext.length);
      assertEquals(plaintext.length, channel.read(out));
      assertArrayEquals(plaintext, out.array());
    }
  }

  @Test
  public void seekableDecrypt_initialPositionIsZeroAndNegativePositionRejected() throws Exception {
    AesGcmHkdfStreamingParameters params =
        AesGcmHkdfStreamingParameters.builder()
            .setKeySizeBytes(16)
            .setDerivedAesGcmKeySizeBytes(16)
            .setHkdfHashType(AesGcmHkdfStreamingParameters.HashType.SHA256)
            .setCiphertextSegmentSizeBytes(256)
            .build();
    AesGcmHkdfStreamingKey key =
        AesGcmHkdfStreamingKey.create(
            params,
            SecretBytes.copyFrom(
                Hex.decode("000102030405060708090a0b0c0d0e0f"), InsecureSecretKeyAccess.get()));
    StreamingAead streamingAead =
        WrappedStreamingAead.wrap(
            KeysetHandle.newBuilder()
                .addEntry(KeysetHandle.importKey(key).withFixedId(1).makePrimary())
                .build(),
            WrappedStreamingAeadTest::primitiveFactory);

    byte[] plaintext = StreamingTestUtil.generatePlaintext(100);
    byte[] aad = "aad".getBytes(UTF_8);
    byte[] ciphertext =
        StreamingTestUtil.encryptWithChannel(
            streamingAead, plaintext, aad, /* firstSegmentOffset= */ 0);

    try (SeekableByteChannel channel =
        streamingAead.newSeekableDecryptingChannel(
            new StreamingTestUtil.SeekableByteBufferChannel(ciphertext), aad)) {
      // Initial position must be 0 (not -1), and negative positions must be rejected both before
      // and after matching the key.
      assertEquals(0L, channel.position());
      assertThrows(IllegalArgumentException.class, () -> channel.position(-1));

      ByteBuffer firstTen = ByteBuffer.allocate(10);
      assertEquals(10, channel.read(firstTen));
      assertEquals(10L, channel.position());
      assertThrows(IllegalArgumentException.class, () -> channel.position(-1));
      assertEquals(10L, channel.position());
    }
  }

  @Test
  public void seekableDecrypt_closePreventsReadingCachedPlaintext() throws Exception {
    AesGcmHkdfStreamingParameters params =
        AesGcmHkdfStreamingParameters.builder()
            .setKeySizeBytes(16)
            .setDerivedAesGcmKeySizeBytes(16)
            .setHkdfHashType(AesGcmHkdfStreamingParameters.HashType.SHA256)
            .setCiphertextSegmentSizeBytes(256)
            .build();
    AesGcmHkdfStreamingKey key =
        AesGcmHkdfStreamingKey.create(
            params,
            SecretBytes.copyFrom(
                Hex.decode("000102030405060708090a0b0c0d0e0f"), InsecureSecretKeyAccess.get()));
    StreamingAead streamingAead =
        WrappedStreamingAead.wrap(
            KeysetHandle.newBuilder()
                .addEntry(KeysetHandle.importKey(key).withFixedId(1).makePrimary())
                .build(),
            WrappedStreamingAeadTest::primitiveFactory);

    byte[] plaintext = StreamingTestUtil.generatePlaintext(100);
    byte[] aad = "aad".getBytes(UTF_8);
    byte[] ciphertext =
        StreamingTestUtil.encryptWithChannel(
            streamingAead, plaintext, aad, /* firstSegmentOffset= */ 0);

    SeekableByteChannel channel =
        streamingAead.newSeekableDecryptingChannel(
            new StreamingTestUtil.SeekableByteBufferChannel(ciphertext), aad);
    ByteBuffer firstTen = ByteBuffer.allocate(10);
    assertEquals(10, channel.read(firstTen));

    // Closing the channel must prevent subsequent reads from returning cached plaintext bytes.
    channel.close();
    assertThrows(ClosedChannelException.class, () -> channel.read(ByteBuffer.allocate(10)));
  }

  private static StreamingAead primitiveFactory(KeysetHandleInterface.Entry entry)
      throws GeneralSecurityException {
    Key key = entry.getKey();
    if (key instanceof AesCtrHmacStreamingKey) {
      return AesCtrHmacStreaming.create((AesCtrHmacStreamingKey) key);
    }
    if (key instanceof AesGcmHkdfStreamingKey) {
      return AesGcmHkdfStreaming.create((AesGcmHkdfStreamingKey) key);
    }
    throw new GeneralSecurityException("Could not create primitive for key " + key.getClass());
  }
}
