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
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.hybrid.internal.testing.HpkeTestUtil;
import com.google.crypto.tink.hybrid.internal.testing.HybridTestVector;
import com.google.crypto.tink.hybrid.subtle.HpkeDecrypt;
import com.google.crypto.tink.hybrid.subtle.HpkeEncrypt;
import java.security.GeneralSecurityException;
import java.security.Security;
import java.util.ArrayList;
import java.util.List;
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
