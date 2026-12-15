// Copyright 2026 Google LLC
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

package com.google.crypto.tink.hybrid.internal;

import static com.google.common.truth.Truth.assertThat;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.Assert.assertThrows;

import com.google.crypto.tink.AccessesPartialKey;
import com.google.crypto.tink.HybridDecrypt;
import com.google.crypto.tink.HybridEncrypt;
import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.config.internal.TinkFipsUtil;
import com.google.crypto.tink.hybrid.HpkeParameters;
import com.google.crypto.tink.hybrid.HpkePrivateKey;
import com.google.crypto.tink.hybrid.HpkePublicKey;
import com.google.crypto.tink.hybrid.internal.testing.HpkeTestUtil;
import com.google.crypto.tink.hybrid.internal.testing.HybridTestVector;
import com.google.crypto.tink.internal.ConscryptUtil;
import com.google.crypto.tink.internal.Util;
import com.google.crypto.tink.util.Bytes;
import com.google.crypto.tink.util.SecretBytes;
import java.security.GeneralSecurityException;
import java.security.Provider;
import java.security.Security;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.conscrypt.Conscrypt;
import org.junit.Assume;
import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.experimental.theories.DataPoints;
import org.junit.experimental.theories.FromDataPoints;
import org.junit.experimental.theories.Theories;
import org.junit.experimental.theories.Theory;
import org.junit.runner.RunWith;

/** Tests for {@link MlKemHpkeConscryptEncrypt} and {@link MlKemHpkeConscryptDecrypt}. */
@RunWith(Theories.class)
@AccessesPartialKey
public final class MlKemHpkeConscryptTest {

  @DataPoints("testVectors")
  public static final List<HybridTestVector> testVectors = mlKemTestVectors();

  @DataPoints("emptyContextInfoTestVectors")
  public static final List<HybridTestVector> emptyContextInfoTestVectors =
      mlKemEmptyContextInfoTestVectors();

  @DataPoints("variants")
  public static final HpkeParameters.Variant[] variants =
      new HpkeParameters.Variant[] {
        HpkeParameters.Variant.NO_PREFIX,
        HpkeParameters.Variant.TINK,
        HpkeParameters.Variant.CRUNCHY,
      };

  @DataPoints("aeadIds")
  public static final HpkeParameters.AeadId[] aeadIds =
      new HpkeParameters.AeadId[] {
        HpkeParameters.AeadId.AES_128_GCM,
        HpkeParameters.AeadId.AES_256_GCM,
        HpkeParameters.AeadId.CHACHA20_POLY1305,
      };

  @BeforeClass
  public static void setUp() throws Exception {
    try {
      Conscrypt.checkAvailability();
      Security.addProvider(Conscrypt.newProvider());
    } catch (Throwable cause) {
      // If Conscrypt is not available, we verify that the primitive creation fails.
    }
  }

  @Theory
  public void create_failsInFips(@FromDataPoints("testVectors") HybridTestVector v)
      throws Exception {
    if (!TinkFipsUtil.useOnlyFips()) {
      return;
    }
    if (Util.isAndroid()) {
      return;
    }
    HpkePrivateKey privateKey = (HpkePrivateKey) v.getPrivateKey();

    assertThat(MlKemHpkeConscryptEncrypt.isSupported(privateKey.getParameters().getKemId()))
        .isFalse();
    assertThrows(
        GeneralSecurityException.class,
        () -> MlKemHpkeConscryptEncrypt.create(privateKey.getPublicKey()));
    assertThrows(
        GeneralSecurityException.class, () -> MlKemHpkeConscryptDecrypt.create(privateKey));
  }

  @Theory
  public void create_failsWhenNotSupported(@FromDataPoints("testVectors") HybridTestVector v)
      throws Exception {
    HpkePrivateKey privateKey = (HpkePrivateKey) v.getPrivateKey();
    if (MlKemHpkeConscryptEncrypt.isSupported(privateKey.getParameters().getKemId())) {
      return;
    }

    assertThrows(
        GeneralSecurityException.class,
        () -> MlKemHpkeConscryptEncrypt.create(privateKey.getPublicKey()));
    assertThrows(
        GeneralSecurityException.class, () -> MlKemHpkeConscryptDecrypt.create(privateKey));
  }

  @Test
  public void isSupported_matchesProviderCapability() {
    Assume.assumeFalse(TinkFipsUtil.useOnlyFips() || Util.isAndroid());
    Provider provider = ConscryptUtil.providerOrNull();
    boolean expected768 =
        provider != null
            && provider.getService("KeyFactory", "ML-KEM-768") != null
            && provider.getService("ConscryptHpke", "MLKEM_768/HKDF_SHA256/AES_128_GCM") != null;
    boolean expected1024 =
        provider != null
            && provider.getService("KeyFactory", "ML-KEM-1024") != null
            && provider.getService("ConscryptHpke", "MLKEM_1024/HKDF_SHA256/AES_128_GCM") != null;

    assertThat(MlKemHpkeConscryptEncrypt.isSupported(HpkeParameters.KemId.ML_KEM_768))
        .isEqualTo(expected768);
    assertThat(MlKemHpkeConscryptEncrypt.isSupported(HpkeParameters.KemId.ML_KEM_1024))
        .isEqualTo(expected1024);
  }

  @Test
  public void isSupported_withoutConscryptProvider_returnsFalse() {
    Assume.assumeFalse(Util.isAndroid());
    Provider provider = ConscryptUtil.providerOrNull();
    Assume.assumeNotNull(provider);
    Security.removeProvider(provider.getName());
    try {
      assertThat(MlKemHpkeConscryptEncrypt.isSupported(HpkeParameters.KemId.ML_KEM_768)).isFalse();
      assertThat(MlKemHpkeConscryptEncrypt.isSupported(HpkeParameters.KemId.ML_KEM_1024)).isFalse();
    } finally {
      Security.addProvider(provider);
    }
  }

  @Test
  public void isSupported_otherKems_returnsFalse() throws Exception {
    assertThat(MlKemHpkeConscryptEncrypt.isSupported(HpkeParameters.KemId.X_WING)).isFalse();
    assertThat(MlKemHpkeConscryptEncrypt.isSupported(HpkeParameters.KemId.DHKEM_X25519_HKDF_SHA256))
        .isFalse();
  }

  @Test
  public void create_otherKems_throws() throws Exception {
    HpkeParameters xWingParams =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.NO_PREFIX)
            .setKemId(HpkeParameters.KemId.X_WING)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_128_GCM)
            .build();
    HpkePublicKey xWingPublicKey =
        HpkePublicKey.create(
            xWingParams, Bytes.copyFrom(new byte[1216]), /* idRequirement= */ null);
    HpkePrivateKey xWingPrivateKey =
        HpkePrivateKey.create(
            xWingPublicKey, SecretBytes.copyFrom(new byte[32], InsecureSecretKeyAccess.get()));

    assertThrows(
        GeneralSecurityException.class,
        () -> MlKemHpkeConscryptEncrypt.create(xWingPrivateKey.getPublicKey()));
    assertThrows(
        GeneralSecurityException.class, () -> MlKemHpkeConscryptDecrypt.create(xWingPrivateKey));
  }

  @Theory
  public void decrypt_testVector_works(@FromDataPoints("testVectors") HybridTestVector v)
      throws Exception {
    HpkePrivateKey privateKey = (HpkePrivateKey) v.getPrivateKey();
    if (!MlKemHpkeConscryptEncrypt.isSupported(privateKey.getParameters().getKemId())) {
      return;
    }

    HybridDecrypt decrypter = MlKemHpkeConscryptDecrypt.create(privateKey);

    assertThat(decrypter.decrypt(v.getCiphertext(), v.getContextInfo()))
        .isEqualTo(v.getPlaintext());
  }

  @Theory
  public void decrypt_emptyContextInfoTestVector_withNullContextInfo_works(
      @FromDataPoints("emptyContextInfoTestVectors") HybridTestVector v) throws Exception {
    HpkePrivateKey privateKey = (HpkePrivateKey) v.getPrivateKey();
    if (!MlKemHpkeConscryptEncrypt.isSupported(privateKey.getParameters().getKemId())) {
      return;
    }

    HybridDecrypt decrypter = MlKemHpkeConscryptDecrypt.create(privateKey);

    assertThat(decrypter.decrypt(v.getCiphertext(), null)).isEqualTo(v.getPlaintext());
  }

  @Theory
  public void encryptDecrypt_allVariantsAndAeads_works(
      @FromDataPoints("testVectors") HybridTestVector v,
      @FromDataPoints("variants") HpkeParameters.Variant variant,
      @FromDataPoints("aeadIds") HpkeParameters.AeadId aeadId)
      throws Exception {
    HpkePrivateKey vectorKey = (HpkePrivateKey) v.getPrivateKey();
    HpkeParameters.KemId kemId = vectorKey.getParameters().getKemId();
    if (!MlKemHpkeConscryptEncrypt.isSupported(kemId)) {
      return;
    }
    HpkeParameters parameters =
        HpkeParameters.builder()
            .setVariant(variant)
            .setKemId(kemId)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(aeadId)
            .build();
    HpkePublicKey publicKey =
        HpkePublicKey.create(
            parameters,
            vectorKey.getPublicKey().getPublicKeyBytes(),
            variant == HpkeParameters.Variant.NO_PREFIX ? null : 0x12345678);
    HpkePrivateKey privateKey = HpkePrivateKey.create(publicKey, vectorKey.getPrivateKeyBytes());

    HybridEncrypt encrypter = MlKemHpkeConscryptEncrypt.create(privateKey.getPublicKey());
    HybridDecrypt decrypter = MlKemHpkeConscryptDecrypt.create(privateKey);
    byte[] plaintext = "plaintext".getBytes(UTF_8);
    byte[] contextInfo = "contextInfo".getBytes(UTF_8);
    byte[] ciphertext = encrypter.encrypt(plaintext, contextInfo);

    assertThat(decrypter.decrypt(ciphertext, contextInfo)).isEqualTo(plaintext);
    Bytes outputPrefix = privateKey.getOutputPrefix();
    assertThat(Bytes.copyFrom(ciphertext, 0, outputPrefix.size())).isEqualTo(outputPrefix);
    // Output prefix, encapsulated key, encrypted plaintext, and 16-byte tag.
    assertThat(ciphertext)
        .hasLength(
            outputPrefix.size() + expectedEncapsulatedKeyLength(kemId) + plaintext.length + 16);
  }

  @Theory
  public void encryptDecrypt_withNullOrEmptyContextInfo_works(
      @FromDataPoints("testVectors") HybridTestVector v) throws Exception {
    HpkePrivateKey privateKey = (HpkePrivateKey) v.getPrivateKey();
    if (!MlKemHpkeConscryptEncrypt.isSupported(privateKey.getParameters().getKemId())) {
      return;
    }
    HybridEncrypt encrypter = MlKemHpkeConscryptEncrypt.create(privateKey.getPublicKey());
    HybridDecrypt decrypter = MlKemHpkeConscryptDecrypt.create(privateKey);
    byte[] plaintext = "plaintext".getBytes(UTF_8);

    assertThat(decrypter.decrypt(encrypter.encrypt(plaintext, null), null)).isEqualTo(plaintext);
    assertThat(decrypter.decrypt(encrypter.encrypt(plaintext, new byte[0]), new byte[0]))
        .isEqualTo(plaintext);
  }

  @Theory
  public void encrypt_isRandomized(@FromDataPoints("testVectors") HybridTestVector v)
      throws Exception {
    HpkePrivateKey privateKey = (HpkePrivateKey) v.getPrivateKey();
    if (!MlKemHpkeConscryptEncrypt.isSupported(privateKey.getParameters().getKemId())) {
      return;
    }
    HybridEncrypt encrypter = MlKemHpkeConscryptEncrypt.create(privateKey.getPublicKey());
    byte[] plaintext = "plaintext".getBytes(UTF_8);
    byte[] contextInfo = "contextInfo".getBytes(UTF_8);

    assertThat(encrypter.encrypt(plaintext, contextInfo))
        .isNotEqualTo(encrypter.encrypt(plaintext, contextInfo));
  }

  @Theory
  public void decrypt_modifiedCiphertext_fails(@FromDataPoints("testVectors") HybridTestVector v)
      throws Exception {
    HpkePrivateKey privateKey = (HpkePrivateKey) v.getPrivateKey();
    HpkeParameters.KemId kemId = privateKey.getParameters().getKemId();
    if (!MlKemHpkeConscryptEncrypt.isSupported(kemId)) {
      return;
    }
    HybridDecrypt decrypter = MlKemHpkeConscryptDecrypt.create(privateKey);
    byte[] ciphertext = v.getCiphertext();
    int encapsulatedKeyLength = expectedEncapsulatedKeyLength(kemId);

    // Modify the first byte of the encapsulated key, the last byte of the encapsulated key, and the
    // last byte of the tag.
    for (int position : new int[] {0, encapsulatedKeyLength - 1, ciphertext.length - 1}) {
      byte[] modified = Arrays.copyOf(ciphertext, ciphertext.length);
      modified[position] ^= 1;
      assertThrows(
          "Expected decryption to fail when modifying byte at position " + position,
          GeneralSecurityException.class,
          () -> decrypter.decrypt(modified, v.getContextInfo()));
    }
  }

  @Theory
  public void decrypt_truncatedCiphertext_fails(@FromDataPoints("testVectors") HybridTestVector v)
      throws Exception {
    HpkePrivateKey privateKey = (HpkePrivateKey) v.getPrivateKey();
    HpkeParameters.KemId kemId = privateKey.getParameters().getKemId();
    if (!MlKemHpkeConscryptEncrypt.isSupported(kemId)) {
      return;
    }
    HybridDecrypt decrypter = MlKemHpkeConscryptDecrypt.create(privateKey);
    byte[] ciphertext = v.getCiphertext();
    int encapsulatedKeyLength = expectedEncapsulatedKeyLength(kemId);

    for (int length :
        new int[] {0, encapsulatedKeyLength - 1, encapsulatedKeyLength, ciphertext.length - 1}) {
      byte[] truncated = Arrays.copyOf(ciphertext, length);
      assertThrows(
          "Expected decryption to fail for ciphertext truncated to length " + length,
          GeneralSecurityException.class,
          () -> decrypter.decrypt(truncated, v.getContextInfo()));
    }
  }

  @Theory
  public void decrypt_wrongContextInfo_fails(@FromDataPoints("testVectors") HybridTestVector v)
      throws Exception {
    HpkePrivateKey privateKey = (HpkePrivateKey) v.getPrivateKey();
    if (!MlKemHpkeConscryptEncrypt.isSupported(privateKey.getParameters().getKemId())) {
      return;
    }
    HybridDecrypt decrypter = MlKemHpkeConscryptDecrypt.create(privateKey);

    assertThrows(
        GeneralSecurityException.class,
        () -> decrypter.decrypt(v.getCiphertext(), "wrong context info".getBytes(UTF_8)));
  }

  @Theory
  public void decrypt_wrongOutputPrefix_fails(@FromDataPoints("testVectors") HybridTestVector v)
      throws Exception {
    HpkePrivateKey vectorKey = (HpkePrivateKey) v.getPrivateKey();
    if (!MlKemHpkeConscryptEncrypt.isSupported(vectorKey.getParameters().getKemId())) {
      return;
    }
    HpkeParameters parameters =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.TINK)
            .setKemId(vectorKey.getParameters().getKemId())
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(vectorKey.getParameters().getAeadId())
            .build();
    HpkePublicKey publicKey =
        HpkePublicKey.create(
            parameters,
            vectorKey.getPublicKey().getPublicKeyBytes(),
            /* idRequirement= */ 0x12345678);
    HpkePrivateKey privateKey = HpkePrivateKey.create(publicKey, vectorKey.getPrivateKeyBytes());
    HybridEncrypt encrypter = MlKemHpkeConscryptEncrypt.create(privateKey.getPublicKey());
    HybridDecrypt decrypter = MlKemHpkeConscryptDecrypt.create(privateKey);
    byte[] ciphertext = encrypter.encrypt("plaintext".getBytes(UTF_8), new byte[0]);
    ciphertext[1] ^= 1;

    assertThrows(GeneralSecurityException.class, () -> decrypter.decrypt(ciphertext, new byte[0]));
  }

  @Theory
  public void create_mismatchedKeyPair_fails(@FromDataPoints("testVectors") HybridTestVector v)
      throws Exception {
    HpkePrivateKey vectorKey = (HpkePrivateKey) v.getPrivateKey();
    if (!MlKemHpkeConscryptEncrypt.isSupported(vectorKey.getParameters().getKemId())) {
      return;
    }
    // Changing the last byte of the public key changes its seed rho, so the result is still a
    // valid ML-KEM public key, but it does not belong to the private key.
    byte[] otherPublicKeyBytes = vectorKey.getPublicKey().getPublicKeyBytes().toByteArray();
    otherPublicKeyBytes[otherPublicKeyBytes.length - 1] ^= 1;
    HpkePublicKey otherPublicKey =
        HpkePublicKey.create(
            vectorKey.getParameters(),
            Bytes.copyFrom(otherPublicKeyBytes),
            /* idRequirement= */ null);
    HpkePrivateKey mismatchedPrivateKey =
        HpkePrivateKey.create(otherPublicKey, vectorKey.getPrivateKeyBytes());

    assertThrows(
        GeneralSecurityException.class,
        () -> MlKemHpkeConscryptDecrypt.create(mismatchedPrivateKey));
  }

  private static int expectedEncapsulatedKeyLength(HpkeParameters.KemId kemId) {
    if (kemId == HpkeParameters.KemId.ML_KEM_768) {
      return 1088;
    }
    if (kemId == HpkeParameters.KemId.ML_KEM_1024) {
      return 1568;
    }
    throw new IllegalArgumentException("Unexpected KEM ID: " + kemId);
  }

  private static List<HybridTestVector> mlKemTestVectors() {
    List<HybridTestVector> result = new ArrayList<>();
    for (HybridTestVector v : HpkeTestUtil.createHpkeTestVectors()) {
      HpkeParameters.KemId kemId = ((HpkePrivateKey) v.getPrivateKey()).getParameters().getKemId();
      if (kemId == HpkeParameters.KemId.ML_KEM_768 || kemId == HpkeParameters.KemId.ML_KEM_1024) {
        result.add(v);
      }
    }
    return result;
  }

  private static List<HybridTestVector> mlKemEmptyContextInfoTestVectors() {
    List<HybridTestVector> result = new ArrayList<>();
    for (HybridTestVector v : mlKemTestVectors()) {
      if (v.getContextInfo().length == 0) {
        result.add(v);
      }
    }
    return result;
  }
}
