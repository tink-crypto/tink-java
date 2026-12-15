// Copyright 2021 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
///////////////////////////////////////////////////////////////////////////////

package com.google.crypto.tink.hybrid.internal;

import static com.google.common.truth.Truth.assertThat;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertThrows;

import com.google.crypto.tink.HybridDecrypt;
import com.google.crypto.tink.HybridEncrypt;
import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.Parameters;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.TinkProtoKeysetFormat;
import com.google.crypto.tink.config.internal.TinkFipsUtil.AlgorithmFipsCompatibility;
import com.google.crypto.tink.hybrid.HpkeParameters;
import com.google.crypto.tink.hybrid.HpkePrivateKey;
import com.google.crypto.tink.hybrid.HybridConfig;
import com.google.crypto.tink.hybrid.PredefinedHybridParameters;
import com.google.crypto.tink.hybrid.internal.testing.HpkeTestUtil;
import com.google.crypto.tink.hybrid.internal.testing.HybridTestVector;
import com.google.crypto.tink.internal.ConscryptUtil;
import com.google.crypto.tink.internal.KeyManagerRegistry;
import com.google.crypto.tink.internal.MutableParametersRegistry;
import com.google.crypto.tink.internal.Util;
import com.google.crypto.tink.subtle.Hex;
import com.google.crypto.tink.testing.TestUtil;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.Provider;
import java.util.Arrays;
import java.util.Set;
import java.util.TreeSet;
import javax.annotation.Nullable;
import org.junit.Assume;
import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.experimental.theories.DataPoints;
import org.junit.experimental.theories.FromDataPoints;
import org.junit.experimental.theories.Theories;
import org.junit.experimental.theories.Theory;
import org.junit.runner.RunWith;

/** Unit tests for {@link HpkePrivateKeyManager}. */
@RunWith(Theories.class)
public final class HpkePrivateKeyManagerTest {
  @BeforeClass
  public static void setUpClass() throws Exception {
    HybridConfig.register();
  }

  @DataPoints("templateNames")
  public static final String[] keyTemplates =
      new String[] {
        "DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_128_GCM",
        "DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_256_GCM_RAW",
        "DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_CHACHA20_POLY1305",
        "DHKEM_P256_HKDF_SHA256_HKDF_SHA256_AES_128_GCM_RAW",
        "DHKEM_P256_HKDF_SHA256_HKDF_SHA256_AES_256_GCM",
        "DHKEM_P384_HKDF_SHA384_HKDF_SHA384_AES_256_GCM_RAW",
        "DHKEM_P521_HKDF_SHA512_HKDF_SHA512_AES_128_GCM",
      };

  @Theory
  public void testTemplates(@FromDataPoints("templateNames") String templateName) throws Exception {
    if (TestUtil.isTsan()) {
      // key generation is too slow in Tsan.
      return;
    }
    KeysetHandle h =
        KeysetHandle.generateNew(
            MutableParametersRegistry.globalInstance().get(templateName),
            RegistryConfiguration.get());
    assertThat(h.size()).isEqualTo(1);
    assertThat(h.getAt(0).getKey().getParameters())
        .isEqualTo(MutableParametersRegistry.globalInstance().get(templateName));
  }

  @Test
  public void registerPair() throws Exception {
    if (TestUtil.isTsan()) {
      // key generation is too slow in Tsan.
      return;
    }

    KeysetHandle privateHandle =
        KeysetHandle.generateNew(
            PredefinedHybridParameters.HPKE_X25519_HKDF_SHA256_AES_128_GCM,
            RegistryConfiguration.get());
    KeysetHandle publicHandle = privateHandle.getPublicKeysetHandle();
    assertNotNull(privateHandle.getPrimitive(RegistryConfiguration.get(), HybridDecrypt.class));
    assertNotNull(publicHandle.getPrimitive(RegistryConfiguration.get(), HybridEncrypt.class));
  }

  @DataPoints("testVectors")
  public static final HybridTestVector[] hybridTestVectors = HpkeTestUtil.createHpkeTestVectors();

  @Theory
  public void decryptCiphertext_works(@FromDataPoints("testVectors") HybridTestVector v)
      throws Exception {
    if (isUnsupportedPostQuantumHpke(v)) {
      return;
    }
    KeysetHandle.Builder.Entry entry = KeysetHandle.importKey(v.getPrivateKey()).makePrimary();
    @Nullable Integer id = v.getPrivateKey().getIdRequirementOrNull();
    if (id == null) {
      entry.withRandomId();
    } else {
      entry.withFixedId(id);
    }
    KeysetHandle handle = KeysetHandle.newBuilder().addEntry(entry).build();
    HybridDecrypt hybridDecrypt =
        handle.getPrimitive(RegistryConfiguration.get(), HybridDecrypt.class);
    byte[] plaintext = hybridDecrypt.decrypt(v.getCiphertext(), v.getContextInfo());
    assertThat(Hex.encode(plaintext)).isEqualTo(Hex.encode(v.getPlaintext()));
  }

  @Theory
  public void decryptWrongContextInfo_throws(@FromDataPoints("testVectors") HybridTestVector v)
      throws Exception {
    if (isUnsupportedPostQuantumHpke(v)) {
      return;
    }
    KeysetHandle.Builder.Entry entry = KeysetHandle.importKey(v.getPrivateKey()).makePrimary();
    @Nullable Integer id = v.getPrivateKey().getIdRequirementOrNull();
    if (id == null) {
      entry.withRandomId();
    } else {
      entry.withFixedId(id);
    }
    KeysetHandle handle = KeysetHandle.newBuilder().addEntry(entry).build();
    HybridDecrypt hybridDecrypt =
        handle.getPrimitive(RegistryConfiguration.get(), HybridDecrypt.class);
    byte[] contextInfo = v.getContextInfo();
    if (contextInfo.length > 0) {
      contextInfo[0] ^= 1;
    } else {
      contextInfo = new byte[] {1};
    }
    // local variables referenced from a lambda expression must be final or effectively final
    final byte[] contextInfoCopy = Arrays.copyOf(contextInfo, contextInfo.length);
    assertThrows(
        GeneralSecurityException.class,
        () -> hybridDecrypt.decrypt(v.getCiphertext(), contextInfoCopy));
  }

  @Theory
  public void encryptThenDecryptMessage_works(@FromDataPoints("testVectors") HybridTestVector v)
      throws Exception {
    if (isUnsupportedPostQuantumHpke(v)) {
      return;
    }
    KeysetHandle.Builder.Entry entry = KeysetHandle.importKey(v.getPrivateKey()).makePrimary();
    @Nullable Integer id = v.getPrivateKey().getIdRequirementOrNull();
    if (id == null) {
      entry.withRandomId();
    } else {
      entry.withFixedId(id);
    }
    KeysetHandle handle = KeysetHandle.newBuilder().addEntry(entry).build();
    HybridDecrypt hybridDecrypt =
        handle.getPrimitive(RegistryConfiguration.get(), HybridDecrypt.class);
    HybridEncrypt hybridEncrypt =
        handle
            .getPublicKeysetHandle()
            .getPrimitive(RegistryConfiguration.get(), HybridEncrypt.class);
    byte[] ciphertext = hybridEncrypt.encrypt(v.getPlaintext(), v.getContextInfo());
    byte[] plaintext = hybridDecrypt.decrypt(ciphertext, v.getContextInfo());
    assertThat(Hex.encode(plaintext)).isEqualTo(Hex.encode(v.getPlaintext()));
  }

  @Test
  public void createKey_x25519_alwaysDifferent() throws Exception {
    Parameters params = PredefinedHybridParameters.HPKE_X25519_HKDF_SHA256_AES_128_GCM;

    int numKeys = 10;
    Set<String> keys = new TreeSet<>();
    for (int i = 0; i < numKeys; i++) {
      KeysetHandle handle = KeysetHandle.generateNew(params, RegistryConfiguration.get());
      assertThat(handle.size()).isEqualTo(1);
      HpkePrivateKey key = (HpkePrivateKey) handle.getPrimary().getKey();
      keys.add(Hex.encode(key.getPrivateKeyBytes().toByteArray(InsecureSecretKeyAccess.get())));
    }
    assertThat(keys).hasSize(numKeys);
  }

  @Test
  public void createKey_nistCurve_alwaysDifferent() throws Exception {
    Parameters params =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.NO_PREFIX)
            .setKemId(HpkeParameters.KemId.DHKEM_P256_HKDF_SHA256)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_128_GCM)
            .build();

    int numKeys = 10;
    Set<String> keys = new TreeSet<>();
    for (int i = 0; i < numKeys; i++) {
      KeysetHandle handle = KeysetHandle.generateNew(params, RegistryConfiguration.get());
      assertThat(handle.size()).isEqualTo(1);
      HpkePrivateKey key = (HpkePrivateKey) handle.getPrimary().getKey();
      keys.add(Hex.encode(key.getPrivateKeyBytes().toByteArray(InsecureSecretKeyAccess.get())));
    }
    assertThat(keys).hasSize(numKeys);
  }

  @Test
  public void createKey_xwing_alwaysDifferent() throws Exception {
    Assume.assumeTrue(isXwingHpkeSupported());
    Parameters params =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.TINK)
            .setKemId(HpkeParameters.KemId.X_WING)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_128_GCM)
            .build();

    int numKeys = 10;
    Set<String> keys = new TreeSet<>();
    for (int i = 0; i < numKeys; i++) {
      KeysetHandle handle = KeysetHandle.generateNew(params, RegistryConfiguration.get());
      assertThat(handle.size()).isEqualTo(1);
      HpkePrivateKey key = (HpkePrivateKey) handle.getPrimary().getKey();
      keys.add(Hex.encode(key.getPrivateKeyBytes().toByteArray(InsecureSecretKeyAccess.get())));
    }
    assertThat(keys).hasSize(numKeys);
  }

  @Test
  public void test_serializeAndParse_works() throws Exception {
    HybridTestVector testVector = hybridTestVectors[0];
    HpkePrivateKey key = (HpkePrivateKey) testVector.getPrivateKey();
    KeysetHandle.Builder.Entry entry = KeysetHandle.importKey(key).withFixedId(1216).makePrimary();
    KeysetHandle handle = KeysetHandle.newBuilder().addEntry(entry).build();

    byte[] serializedHandle =
        TinkProtoKeysetFormat.serializeKeyset(
            handle, InsecureSecretKeyAccess.get(), RegistryConfiguration.get());
    KeysetHandle parsedHandle =
        TinkProtoKeysetFormat.parseKeyset(
            serializedHandle, InsecureSecretKeyAccess.get(), RegistryConfiguration.get());
    assertThat(parsedHandle.equalsKeyset(handle)).isTrue();
  }

  @Test
  public void test_serializeAndParse_publicKey_works() throws Exception {
    HybridTestVector testVector = hybridTestVectors[0];
    HpkePrivateKey key = (HpkePrivateKey) testVector.getPrivateKey();
    KeysetHandle.Builder.Entry entry = KeysetHandle.importKey(key).withFixedId(1216).makePrimary();
    KeysetHandle handle = KeysetHandle.newBuilder().addEntry(entry).build().getPublicKeysetHandle();

    byte[] serializedHandle =
        TinkProtoKeysetFormat.serializeKeysetWithoutSecret(handle, RegistryConfiguration.get());
    KeysetHandle parsedHandle =
        TinkProtoKeysetFormat.parseKeysetWithoutSecret(
            serializedHandle, RegistryConfiguration.get());
    assertThat(parsedHandle.equalsKeyset(handle)).isTrue();
  }

  @Test
  public void testKeyManagerRegistered() throws Exception {
    assertThat(
            KeyManagerRegistry.globalInstance()
                .getKeyManager(
                    "type.googleapis.com/google.crypto.tink.HpkePrivateKey", HybridDecrypt.class))
        .isNotNull();
    assertThat(
            KeyManagerRegistry.globalInstance()
                .getKeyManager(
                    "type.googleapis.com/google.crypto.tink.HpkePublicKey", HybridEncrypt.class))
        .isNotNull();
  }

  private static boolean isUnsupportedPostQuantumHpke(HybridTestVector v) {
    if (!(v.getPrivateKey() instanceof HpkePrivateKey)) {
      return false;
    }
    HpkeParameters.KemId kemId = ((HpkePrivateKey) v.getPrivateKey()).getParameters().getKemId();
    if (kemId == HpkeParameters.KemId.X_WING) {
      return !isXwingHpkeSupported();
    }
    if (kemId == HpkeParameters.KemId.ML_KEM_768 || kemId == HpkeParameters.KemId.ML_KEM_1024) {
      return !HpkeTestUtil.isMlKemHpkeSupported(kemId);
    }
    return false;
  }

  // TODO(b/498579995): remove once X-WING HPKE is available in the OSS.
  private static boolean isXwingHpkeSupported() {
    if (!AlgorithmFipsCompatibility.ALGORITHM_NOT_FIPS.isCompatible()) {
      return false;
    }

    if (Util.isAndroid()) {
      Integer apiLevel = Util.getAndroidApiLevel();
      if (apiLevel == null || apiLevel < 37) {
        try {
          int extVersion =
              (Integer)
                  Class.forName("android.os.ext.SdkExtensions")
                      .getMethod("getExtensionVersion", int.class)
                      .invoke(null, /* Build.VERSION_CODES.S= */ 31);
          if (extVersion < 22) {
            return false;
          }
        } catch (ReflectiveOperationException e) {
          return false;
        }
      }
    }

    Provider provider = ConscryptUtil.providerOrNull();
    if (provider == null) {
      return false;
    }

    try {
      KeyFactory unusedKeyFactory = KeyFactory.getInstance("XWING", provider);
      return true;
    } catch (GeneralSecurityException e) {
      return false;
    }
  }
}
