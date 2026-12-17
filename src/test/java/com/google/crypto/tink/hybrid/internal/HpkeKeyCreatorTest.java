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
import static org.junit.Assert.assertThrows;

import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.config.internal.TinkFipsUtil.AlgorithmFipsCompatibility;
import com.google.crypto.tink.hybrid.HpkeParameters;
import com.google.crypto.tink.hybrid.HpkePrivateKey;
import com.google.crypto.tink.internal.ConscryptUtil;
import com.google.crypto.tink.internal.Util;
import com.google.crypto.tink.subtle.Hex;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.Security;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import org.conscrypt.Conscrypt;
import org.junit.Assume;
import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

/** Unit tests for {@link HpkeKeyCreator}. */
@RunWith(JUnit4.class)
public final class HpkeKeyCreatorTest {

  @BeforeClass
  public static void setUp() throws Exception {
    if (!Util.isAndroid()) {
      try {
        Conscrypt.checkAvailability();
        Security.addProvider(Conscrypt.newProvider());
      } catch (Throwable cause) {
        // If Conscrypt is not available, tests that require it are skipped and failure-path tests
        // verify that key generation fails.
      }
    }
  }

  @Test
  public void createKey_x25519_works() throws Exception {
    HpkeParameters parameters =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.TINK)
            .setKemId(HpkeParameters.KemId.DHKEM_X25519_HKDF_SHA256)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_128_GCM)
            .build();
    HpkePrivateKey key = HpkeKeyCreator.createKey(parameters, /* idRequirement= */ 123);

    assertThat(key.getParameters()).isEqualTo(parameters);
    assertThat(key.getIdRequirementOrNull()).isEqualTo(123);
    assertThat(key.getOutputPrefix()).isNotNull();
    assertThat(key.getPublicKey().getPublicKeyBytes()).isNotNull();
    assertThat(key.getPrivateKeyBytes()).isNotNull();
  }

  @Test
  public void createKey_x25519_raw_works() throws Exception {
    HpkeParameters parameters =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.NO_PREFIX)
            .setKemId(HpkeParameters.KemId.DHKEM_X25519_HKDF_SHA256)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_128_GCM)
            .build();
    HpkePrivateKey key = HpkeKeyCreator.createKey(parameters, /* idRequirement= */ null);

    assertThat(key.getParameters()).isEqualTo(parameters);
    assertThat(key.getIdRequirementOrNull()).isNull();
    assertThat(key.getPublicKey().getPublicKeyBytes()).isNotNull();
    assertThat(key.getPrivateKeyBytes()).isNotNull();
  }

  @Test
  public void createKey_p256_works() throws Exception {
    HpkeParameters parameters =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.TINK)
            .setKemId(HpkeParameters.KemId.DHKEM_P256_HKDF_SHA256)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_128_GCM)
            .build();
    HpkePrivateKey key = HpkeKeyCreator.createKey(parameters, /* idRequirement= */ 456);

    assertThat(key.getParameters()).isEqualTo(parameters);
    assertThat(key.getIdRequirementOrNull()).isEqualTo(456);
    assertThat(key.getPublicKey().getPublicKeyBytes()).isNotNull();
    assertThat(key.getPrivateKeyBytes()).isNotNull();
  }

  @Test
  public void createKey_p384_works() throws Exception {
    HpkeParameters parameters =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.TINK)
            .setKemId(HpkeParameters.KemId.DHKEM_P384_HKDF_SHA384)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA384)
            .setAeadId(HpkeParameters.AeadId.AES_128_GCM)
            .build();
    HpkePrivateKey key = HpkeKeyCreator.createKey(parameters, /* idRequirement= */ 789);

    assertThat(key.getParameters()).isEqualTo(parameters);
    assertThat(key.getIdRequirementOrNull()).isEqualTo(789);
    assertThat(key.getPublicKey().getPublicKeyBytes()).isNotNull();
    assertThat(key.getPrivateKeyBytes()).isNotNull();
  }

  @Test
  public void createKey_p521_works() throws Exception {
    HpkeParameters parameters =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.TINK)
            .setKemId(HpkeParameters.KemId.DHKEM_P521_HKDF_SHA512)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA512)
            .setAeadId(HpkeParameters.AeadId.AES_128_GCM)
            .build();
    HpkePrivateKey key = HpkeKeyCreator.createKey(parameters, /* idRequirement= */ 101112);

    assertThat(key.getParameters()).isEqualTo(parameters);
    assertThat(key.getIdRequirementOrNull()).isEqualTo(101112);
    assertThat(key.getPublicKey().getPublicKeyBytes()).isNotNull();
    assertThat(key.getPrivateKeyBytes()).isNotNull();
  }

  @Test
  public void createKey_xwing_works() throws Exception {
    Assume.assumeTrue(isXwingHpkeSupported());
    HpkeParameters parameters =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.TINK)
            .setKemId(HpkeParameters.KemId.X_WING)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_128_GCM)
            .build();
    HpkePrivateKey key = HpkeKeyCreator.createKey(parameters, /* idRequirement= */ 131415);

    assertThat(key.getParameters()).isEqualTo(parameters);
    assertThat(key.getIdRequirementOrNull()).isEqualTo(131415);
    assertThat(key.getPublicKey().getPublicKeyBytes()).isNotNull();
    assertThat(key.getPrivateKeyBytes()).isNotNull();
  }

  @Test
  public void createKey_x25519_calledTwice_createsDifferentKeys() throws Exception {
    int numKeys = 2;
    HpkeParameters parameters =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.TINK)
            .setKemId(HpkeParameters.KemId.DHKEM_X25519_HKDF_SHA256)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_128_GCM)
            .build();
    Set<String> keys = new TreeSet<>();
    for (int i = 0; i < numKeys; ++i) {
      HpkePrivateKey key = HpkeKeyCreator.createKey(parameters, /* idRequirement= */ 123);
      keys.add(Hex.encode(key.getPrivateKeyBytes().toByteArray(InsecureSecretKeyAccess.get())));
    }
    assertThat(keys).hasSize(numKeys);
  }

  @Test
  public void createKey_p256_calledTwice_createsDifferentKeys() throws Exception {
    int numKeys = 2;
    HpkeParameters parameters =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.TINK)
            .setKemId(HpkeParameters.KemId.DHKEM_P256_HKDF_SHA256)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_128_GCM)
            .build();
    Set<String> keys = new TreeSet<>();
    for (int i = 0; i < numKeys; ++i) {
      HpkePrivateKey key = HpkeKeyCreator.createKey(parameters, /* idRequirement= */ 123);
      keys.add(Hex.encode(key.getPrivateKeyBytes().toByteArray(InsecureSecretKeyAccess.get())));
    }
    assertThat(keys).hasSize(numKeys);
  }

  @Test
  public void createKey_xwing_calledTwice_createsDifferentKeys() throws Exception {
    Assume.assumeTrue(isXwingHpkeSupported());
    int numKeys = 2;
    HpkeParameters parameters =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.TINK)
            .setKemId(HpkeParameters.KemId.X_WING)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_128_GCM)
            .build();
    Set<String> keys = new TreeSet<>();
    for (int i = 0; i < numKeys; ++i) {
      HpkePrivateKey key = HpkeKeyCreator.createKey(parameters, /* idRequirement= */ 123);
      keys.add(Hex.encode(key.getPrivateKeyBytes().toByteArray(InsecureSecretKeyAccess.get())));
    }
    assertThat(keys).hasSize(numKeys);
  }

  @Test
  public void createKey_mlKem768_works() throws Exception {
    Assume.assumeTrue(isMlKemKeyGenerationSupported(HpkeParameters.KemId.ML_KEM_768));
    HpkeParameters parameters =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.TINK)
            .setKemId(HpkeParameters.KemId.ML_KEM_768)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_128_GCM)
            .build();
    HpkePrivateKey key = HpkeKeyCreator.createKey(parameters, /* idRequirement= */ 161718);

    assertThat(key.getParameters()).isEqualTo(parameters);
    assertThat(key.getIdRequirementOrNull()).isEqualTo(161718);
    assertThat(key.getPublicKey().getPublicKeyBytes().size()).isEqualTo(1184);
    assertThat(key.getPrivateKeyBytes().size()).isEqualTo(64);
  }

  @Test
  public void createKey_mlKem1024_works() throws Exception {
    Assume.assumeTrue(isMlKemKeyGenerationSupported(HpkeParameters.KemId.ML_KEM_1024));
    HpkeParameters parameters =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.NO_PREFIX)
            .setKemId(HpkeParameters.KemId.ML_KEM_1024)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_256_GCM)
            .build();
    HpkePrivateKey key = HpkeKeyCreator.createKey(parameters, /* idRequirement= */ null);

    assertThat(key.getParameters()).isEqualTo(parameters);
    assertThat(key.getIdRequirementOrNull()).isNull();
    assertThat(key.getPublicKey().getPublicKeyBytes().size()).isEqualTo(1568);
    assertThat(key.getPrivateKeyBytes().size()).isEqualTo(64);
  }

  @Test
  public void createKey_mlKem768_calledTwice_createsDifferentKeys() throws Exception {
    Assume.assumeTrue(isMlKemKeyGenerationSupported(HpkeParameters.KemId.ML_KEM_768));
    int numKeys = 2;
    HpkeParameters parameters =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.TINK)
            .setKemId(HpkeParameters.KemId.ML_KEM_768)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_128_GCM)
            .build();
    Set<String> keys = new TreeSet<>();
    for (int i = 0; i < numKeys; ++i) {
      HpkePrivateKey key = HpkeKeyCreator.createKey(parameters, /* idRequirement= */ 123);
      keys.add(Hex.encode(key.getPrivateKeyBytes().toByteArray(InsecureSecretKeyAccess.get())));
    }
    assertThat(keys).hasSize(numKeys);
  }

  @Test
  public void createKey_mlKem1024_calledTwice_createsDifferentKeys() throws Exception {
    Assume.assumeTrue(isMlKemKeyGenerationSupported(HpkeParameters.KemId.ML_KEM_1024));
    int numKeys = 2;
    HpkeParameters parameters =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.TINK)
            .setKemId(HpkeParameters.KemId.ML_KEM_1024)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_256_GCM)
            .build();
    Set<String> keys = new TreeSet<>();
    for (int i = 0; i < numKeys; ++i) {
      HpkePrivateKey key = HpkeKeyCreator.createKey(parameters, /* idRequirement= */ 123);
      keys.add(Hex.encode(key.getPrivateKeyBytes().toByteArray(InsecureSecretKeyAccess.get())));
    }
    assertThat(keys).hasSize(numKeys);
  }

  @Test
  public void createKey_mlKem_whenNotSupported_throws() throws Exception {
    Assume.assumeFalse(isMlKemKeyGenerationSupported(HpkeParameters.KemId.ML_KEM_768));
    Assume.assumeFalse(isMlKemKeyGenerationSupported(HpkeParameters.KemId.ML_KEM_1024));
    HpkeParameters mlKem768Params =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.TINK)
            .setKemId(HpkeParameters.KemId.ML_KEM_768)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_128_GCM)
            .build();
    HpkeParameters mlKem1024Params =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.NO_PREFIX)
            .setKemId(HpkeParameters.KemId.ML_KEM_1024)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_256_GCM)
            .build();

    assertThrows(
        GeneralSecurityException.class,
        () -> HpkeKeyCreator.createKey(mlKem768Params, /* idRequirement= */ 123));
    assertThrows(
        GeneralSecurityException.class,
        () -> HpkeKeyCreator.createKey(mlKem1024Params, /* idRequirement= */ null));
  }

  @Test
  public void createKey_mlKem_withoutConscryptProvider_throws() throws Exception {
    Assume.assumeFalse(Util.isAndroid());
    Assume.assumeTrue(AlgorithmFipsCompatibility.ALGORITHM_NOT_FIPS.isCompatible());
    HpkeParameters mlKem768Params =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.TINK)
            .setKemId(HpkeParameters.KemId.ML_KEM_768)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_128_GCM)
            .build();
    HpkeParameters mlKem1024Params =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.NO_PREFIX)
            .setKemId(HpkeParameters.KemId.ML_KEM_1024)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_256_GCM)
            .build();
    List<Provider> removedProviders = new ArrayList<>();
    for (Provider p = ConscryptUtil.providerOrNull();
        p != null;
        p = ConscryptUtil.providerOrNull()) {
      Security.removeProvider(p.getName());
      removedProviders.add(p);
    }
    try {
      GeneralSecurityException e768 =
          assertThrows(
              GeneralSecurityException.class,
              () -> HpkeKeyCreator.createKey(mlKem768Params, /* idRequirement= */ 123));
      assertThat(e768).hasMessageThat().contains("Conscrypt is not available");
      GeneralSecurityException e1024 =
          assertThrows(
              GeneralSecurityException.class,
              () -> HpkeKeyCreator.createKey(mlKem1024Params, /* idRequirement= */ null));
      assertThat(e1024).hasMessageThat().contains("Conscrypt is not available");
    } finally {
      for (Provider p : removedProviders) {
        Security.addProvider(p);
      }
    }
  }

  private static final class EmptyConscryptProvider extends Provider {
    // Provider(String, double, String) is required for Java 8 and pre-API-31 Android.
    @SuppressWarnings({"deprecation", "UnnecessaryJavacSuppressWarnings"})
    EmptyConscryptProvider() {
      super("Conscrypt", 1.0, "Empty test provider without ML-KEM");
    }
  }

  @Test
  public void createKey_mlKem_providerWithoutMlKemSupport_throws() throws Exception {
    Assume.assumeFalse(Util.isAndroid());
    Assume.assumeTrue(AlgorithmFipsCompatibility.ALGORITHM_NOT_FIPS.isCompatible());
    HpkeParameters mlKem768Params =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.TINK)
            .setKemId(HpkeParameters.KemId.ML_KEM_768)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_128_GCM)
            .build();
    HpkeParameters mlKem1024Params =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.NO_PREFIX)
            .setKemId(HpkeParameters.KemId.ML_KEM_1024)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_256_GCM)
            .build();
    List<Provider> removedProviders = new ArrayList<>();
    for (Provider p = ConscryptUtil.providerOrNull();
        p != null;
        p = ConscryptUtil.providerOrNull()) {
      Security.removeProvider(p.getName());
      removedProviders.add(p);
    }
    Provider emptyProvider = new EmptyConscryptProvider();
    Security.addProvider(emptyProvider);
    try {
      GeneralSecurityException e768 =
          assertThrows(
              GeneralSecurityException.class,
              () -> HpkeKeyCreator.createKey(mlKem768Params, /* idRequirement= */ 123));
      assertThat(e768).hasMessageThat().contains("ML-KEM");
      assertThat(e768).hasCauseThat().isInstanceOf(NoSuchAlgorithmException.class);
      GeneralSecurityException e1024 =
          assertThrows(
              GeneralSecurityException.class,
              () -> HpkeKeyCreator.createKey(mlKem1024Params, /* idRequirement= */ null));
      assertThat(e1024).hasMessageThat().contains("ML-KEM");
      assertThat(e1024).hasCauseThat().isInstanceOf(NoSuchAlgorithmException.class);
    } finally {
      Security.removeProvider(emptyProvider.getName());
      for (Provider p : removedProviders) {
        Security.addProvider(p);
      }
    }
  }

  private static boolean isMlKemKeyGenerationSupported(HpkeParameters.KemId kemId) {
    if (!AlgorithmFipsCompatibility.ALGORITHM_NOT_FIPS.isCompatible()) {
      return false;
    }
    Provider provider = ConscryptUtil.providerOrNull();
    if (provider == null) {
      return false;
    }
    String algorithm;
    if (kemId == HpkeParameters.KemId.ML_KEM_768) {
      algorithm = "ML-KEM-768";
    } else if (kemId == HpkeParameters.KemId.ML_KEM_1024) {
      algorithm = "ML-KEM-1024";
    } else {
      return false;
    }
    return provider.getService("KeyPairGenerator", algorithm) != null
        && provider.getService("KeyFactory", algorithm) != null;
  }

  // TODO(b/498579995): remove once X-WING HPKE is available in the OSS.
  private static boolean isXwingHpkeSupported() {
    if (!AlgorithmFipsCompatibility.ALGORITHM_NOT_FIPS.isCompatible()) {
      return false;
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
