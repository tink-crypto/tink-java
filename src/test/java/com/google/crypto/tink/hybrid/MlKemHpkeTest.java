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

package com.google.crypto.tink.hybrid;

import static com.google.common.truth.Truth.assertThat;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.Assert.assertThrows;

import com.google.crypto.tink.AccessesPartialKey;
import com.google.crypto.tink.HybridDecrypt;
import com.google.crypto.tink.HybridEncrypt;
import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.hybrid.internal.testing.HpkeTestUtil;
import com.google.crypto.tink.hybrid.internal.testing.HybridTestVector;
import com.google.crypto.tink.hybrid.subtle.HpkeDecrypt;
import com.google.crypto.tink.hybrid.subtle.HpkeEncrypt;
import com.google.crypto.tink.subtle.Hex;
import java.security.GeneralSecurityException;
import java.security.Security;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import org.conscrypt.Conscrypt;
import org.junit.BeforeClass;
import org.junit.experimental.theories.DataPoints;
import org.junit.experimental.theories.FromDataPoints;
import org.junit.experimental.theories.Theories;
import org.junit.experimental.theories.Theory;
import org.junit.runner.RunWith;

/** Tests for HPKE with ML-KEM-768 and ML-KEM-1024 using the keyset and subtle APIs. */
@RunWith(Theories.class)
@AccessesPartialKey
public final class MlKemHpkeTest {

  @DataPoints("testVectors")
  public static final List<HybridTestVector> testVectors = mlKemTestVectors();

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

  @DataPoints("kemIds")
  public static final HpkeParameters.KemId[] kemIds =
      new HpkeParameters.KemId[] {
        HpkeParameters.KemId.ML_KEM_768, HpkeParameters.KemId.ML_KEM_1024,
      };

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
  public void decryptTestVector_withKeyset_works(@FromDataPoints("testVectors") HybridTestVector v)
      throws Exception {
    HpkePrivateKey privateKey = (HpkePrivateKey) v.getPrivateKey();
    if (!HpkeTestUtil.isMlKemHpkeSupported(privateKey.getParameters().getKemId())) {
      return;
    }
    KeysetHandle handle =
        KeysetHandle.newBuilder()
            .addEntry(KeysetHandle.importKey(privateKey).withRandomId().makePrimary())
            .build();

    HybridDecrypt decrypter = handle.getPrimitive(HybridConfig2026.get(), HybridDecrypt.class);

    assertThat(decrypter.decrypt(v.getCiphertext(), v.getContextInfo()))
        .isEqualTo(v.getPlaintext());
  }

  @Theory
  public void encryptDecrypt_withKeyset_works(@FromDataPoints("testVectors") HybridTestVector v)
      throws Exception {
    HpkePrivateKey privateKey = (HpkePrivateKey) v.getPrivateKey();
    if (!HpkeTestUtil.isMlKemHpkeSupported(privateKey.getParameters().getKemId())) {
      return;
    }
    KeysetHandle handle =
        KeysetHandle.newBuilder()
            .addEntry(KeysetHandle.importKey(privateKey).withRandomId().makePrimary())
            .build();
    HybridEncrypt encrypter =
        handle.getPublicKeysetHandle().getPrimitive(HybridConfig2026.get(), HybridEncrypt.class);
    HybridDecrypt decrypter = handle.getPrimitive(HybridConfig2026.get(), HybridDecrypt.class);
    byte[] plaintext = "plaintext".getBytes(UTF_8);
    byte[] contextInfo = "contextInfo".getBytes(UTF_8);

    assertThat(decrypter.decrypt(encrypter.encrypt(plaintext, contextInfo), contextInfo))
        .isEqualTo(plaintext);
  }

  @Theory
  public void decryptTestVector_withSubtleApi_works(
      @FromDataPoints("testVectors") HybridTestVector v) throws Exception {
    HpkePrivateKey privateKey = (HpkePrivateKey) v.getPrivateKey();
    if (!HpkeTestUtil.isMlKemHpkeSupported(privateKey.getParameters().getKemId())) {
      return;
    }

    HybridDecrypt decrypter = HpkeDecrypt.create(privateKey);

    assertThat(decrypter.decrypt(v.getCiphertext(), v.getContextInfo()))
        .isEqualTo(v.getPlaintext());
  }

  @Theory
  public void encryptDecrypt_withSubtleApi_works(@FromDataPoints("testVectors") HybridTestVector v)
      throws Exception {
    HpkePrivateKey privateKey = (HpkePrivateKey) v.getPrivateKey();
    if (!HpkeTestUtil.isMlKemHpkeSupported(privateKey.getParameters().getKemId())) {
      return;
    }
    HybridEncrypt encrypter = HpkeEncrypt.create(privateKey.getPublicKey());
    HybridDecrypt decrypter = HpkeDecrypt.create(privateKey);
    byte[] plaintext = "plaintext".getBytes(UTF_8);
    byte[] contextInfo = "contextInfo".getBytes(UTF_8);

    assertThat(decrypter.decrypt(encrypter.encrypt(plaintext, contextInfo), contextInfo))
        .isEqualTo(plaintext);
  }

  @Theory
  public void generateNew_encryptDecrypt_works(
      @FromDataPoints("kemIds") HpkeParameters.KemId kemId,
      @FromDataPoints("variants") HpkeParameters.Variant variant,
      @FromDataPoints("aeadIds") HpkeParameters.AeadId aeadId)
      throws Exception {
    if (!HpkeTestUtil.isMlKemHpkeSupported(kemId)) {
      return;
    }
    HpkeParameters parameters =
        HpkeParameters.builder()
            .setVariant(variant)
            .setKemId(kemId)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(aeadId)
            .build();

    KeysetHandle handle = KeysetHandle.generateNew(parameters, HybridConfig2026.get());
    HybridEncrypt encrypter =
        handle.getPublicKeysetHandle().getPrimitive(HybridConfig2026.get(), HybridEncrypt.class);
    HybridDecrypt decrypter = handle.getPrimitive(HybridConfig2026.get(), HybridDecrypt.class);
    byte[] plaintext = "plaintext".getBytes(UTF_8);
    byte[] contextInfo = "contextInfo".getBytes(UTF_8);
    byte[] ciphertext = encrypter.encrypt(plaintext, contextInfo);

    assertThat(decrypter.decrypt(ciphertext, contextInfo)).isEqualTo(plaintext);
    HpkePrivateKey key = (HpkePrivateKey) handle.getPrimary().getKey();
    assertThat(key.getParameters()).isEqualTo(parameters);
    assertThat(key.getPublicKey().getPublicKeyBytes().size())
        .isEqualTo(kemId == HpkeParameters.KemId.ML_KEM_768 ? 1184 : 1568);
    assertThat(key.getPrivateKeyBytes().size()).isEqualTo(64);
  }

  @Theory
  public void generateNew_alwaysDifferent(@FromDataPoints("kemIds") HpkeParameters.KemId kemId)
      throws Exception {
    if (!HpkeTestUtil.isMlKemHpkeSupported(kemId)) {
      return;
    }
    HpkeParameters parameters =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.TINK)
            .setKemId(kemId)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_256_GCM)
            .build();

    int numKeys = 5;
    Set<String> keys = new TreeSet<>();
    for (int i = 0; i < numKeys; i++) {
      KeysetHandle handle = KeysetHandle.generateNew(parameters, HybridConfig2026.get());
      HpkePrivateKey key = (HpkePrivateKey) handle.getPrimary().getKey();
      keys.add(Hex.encode(key.getPrivateKeyBytes().toByteArray(InsecureSecretKeyAccess.get())));
    }
    assertThat(keys).hasSize(numKeys);
  }

  @Theory
  public void decrypt_withKeyOfOtherKeyset_fails(
      @FromDataPoints("kemIds") HpkeParameters.KemId kemId) throws Exception {
    if (!HpkeTestUtil.isMlKemHpkeSupported(kemId)) {
      return;
    }
    HpkeParameters parameters =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.NO_PREFIX)
            .setKemId(kemId)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_128_GCM)
            .build();
    KeysetHandle handle = KeysetHandle.generateNew(parameters, HybridConfig2026.get());
    KeysetHandle otherHandle = KeysetHandle.generateNew(parameters, HybridConfig2026.get());
    HybridEncrypt encrypter =
        handle.getPublicKeysetHandle().getPrimitive(HybridConfig2026.get(), HybridEncrypt.class);
    HybridDecrypt otherDecrypter =
        otherHandle.getPrimitive(HybridConfig2026.get(), HybridDecrypt.class);
    byte[] contextInfo = "contextInfo".getBytes(UTF_8);
    byte[] ciphertext = encrypter.encrypt("plaintext".getBytes(UTF_8), contextInfo);

    assertThrows(
        GeneralSecurityException.class, () -> otherDecrypter.decrypt(ciphertext, contextInfo));
  }

  @Theory
  public void getPrimitive_failsWhenNotSupported(@FromDataPoints("testVectors") HybridTestVector v)
      throws Exception {
    HpkePrivateKey privateKey = (HpkePrivateKey) v.getPrivateKey();
    if (HpkeTestUtil.isMlKemHpkeSupported(privateKey.getParameters().getKemId())) {
      return;
    }
    KeysetHandle handle =
        KeysetHandle.newBuilder()
            .addEntry(KeysetHandle.importKey(privateKey).withRandomId().makePrimary())
            .build();

    assertThrows(
        GeneralSecurityException.class,
        () -> handle.getPrimitive(HybridConfig2026.get(), HybridDecrypt.class));
    KeysetHandle publicHandle = handle.getPublicKeysetHandle();
    assertThrows(
        GeneralSecurityException.class,
        () -> publicHandle.getPrimitive(HybridConfig2026.get(), HybridEncrypt.class));
  }
}
