// Copyright 2024 Google LLC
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

import com.google.crypto.tink.hybrid.HpkeParameters;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyFactorySpi;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyPairGeneratorSpi;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.spec.EncodedKeySpec;
import java.security.spec.KeySpec;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

@RunWith(JUnit4.class)
public final class HpkeUtilTest {

  @Test
  public void intToByteArray_works() {
    assertThat(HpkeUtil.intToByteArray(0, 0)).isEqualTo(new byte[] {});
    assertThat(HpkeUtil.intToByteArray(1, 42)).isEqualTo(new byte[] {(byte) 42});
    assertThat(HpkeUtil.intToByteArray(2, 0x0102)).isEqualTo(new byte[] {(byte) 01, (byte) 0x02});

    assertThat(HpkeUtil.intToByteArray(1, 0xaa)).isEqualTo(new byte[] {(byte) 0xaa});
    assertThat(HpkeUtil.intToByteArray(1, 256 - 1)).isEqualTo(new byte[] {(byte) 0xff});
    assertThat(HpkeUtil.intToByteArray(2, 0xaabb)).isEqualTo(new byte[] {(byte) 0xaa, (byte) 0xbb});
    assertThat(HpkeUtil.intToByteArray(2, 256 * 256 - 1))
        .isEqualTo(new byte[] {(byte) 0xff, (byte) 0xff});
    assertThat(HpkeUtil.intToByteArray(3, 0xaabbcc))
        .isEqualTo(new byte[] {(byte) 0xaa, (byte) 0xbb, (byte) 0xcc});
    assertThat(HpkeUtil.intToByteArray(3, 256 * 256 * 256 - 1))
        .isEqualTo(new byte[] {(byte) 0xff, (byte) 0xff, (byte) 0xff});
    assertThat(HpkeUtil.intToByteArray(4, 0x0abbccdd))
        .isEqualTo(new byte[] {(byte) 0x0a, (byte) 0xbb, (byte) 0xcc, (byte) 0xdd});
    assertThat(HpkeUtil.intToByteArray(4, Integer.MAX_VALUE))
        .isEqualTo(new byte[] {(byte) 0x7f, (byte) 0xff, (byte) 0xff, (byte) 0xff});
  }

  @Test
  public void intToByteArray_failsWithInvalidCapacity() {
    assertThrows(IllegalArgumentException.class, () -> HpkeUtil.intToByteArray(5, 0));
    assertThrows(IllegalArgumentException.class, () -> HpkeUtil.intToByteArray(-1, 0));
  }

  @Test
  public void intToByteArray_valueTooLong_fails() {
    assertThrows(IllegalArgumentException.class, () -> HpkeUtil.intToByteArray(0, 1));
    assertThrows(IllegalArgumentException.class, () -> HpkeUtil.intToByteArray(0, -1));
    assertThrows(IllegalArgumentException.class, () -> HpkeUtil.intToByteArray(1, 256));
    assertThrows(IllegalArgumentException.class, () -> HpkeUtil.intToByteArray(1, -1));
    assertThrows(IllegalArgumentException.class, () -> HpkeUtil.intToByteArray(2, 256 * 256));
    assertThrows(IllegalArgumentException.class, () -> HpkeUtil.intToByteArray(2, -1));
    assertThrows(IllegalArgumentException.class, () -> HpkeUtil.intToByteArray(3, 256 * 256 * 256));
    assertThrows(IllegalArgumentException.class, () -> HpkeUtil.intToByteArray(3, -1));
    assertThrows(IllegalArgumentException.class, () -> HpkeUtil.intToByteArray(4, -1));
    assertThrows(
        IllegalArgumentException.class, () -> HpkeUtil.intToByteArray(4, Integer.MIN_VALUE));
  }

  @Test
  public void mlKemLengths_matchDraftIetfHpkePq() throws Exception {
    // Npk
    assertThat(HpkeUtil.getEncodedPublicKeyLength(HpkeParameters.KemId.ML_KEM_768))
        .isEqualTo(1184);
    assertThat(HpkeUtil.getEncodedPublicKeyLength(HpkeParameters.KemId.ML_KEM_1024))
        .isEqualTo(1568);
    // Nenc
    assertThat(HpkeUtil.encodingSizeInBytes(HpkeParameters.KemId.ML_KEM_768)).isEqualTo(1088);
    assertThat(HpkeUtil.encodingSizeInBytes(HpkeParameters.KemId.ML_KEM_1024)).isEqualTo(1568);
    // Nsk
    assertThat(HpkeUtil.getEncodedPrivateKeyLength(HpkeParameters.KemId.ML_KEM_768))
        .isEqualTo(64);
    assertThat(HpkeUtil.getEncodedPrivateKeyLength(HpkeParameters.KemId.ML_KEM_1024))
        .isEqualTo(64);
  }

  @Test
  public void getMlKemHpkeSuiteName_works() throws Exception {
    assertThat(
            HpkeUtil.getMlKemHpkeSuiteName(
                HpkeParameters.KemId.ML_KEM_768,
                HpkeParameters.KdfId.HKDF_SHA256,
                HpkeParameters.AeadId.AES_128_GCM))
        .isEqualTo("MLKEM_768/HKDF_SHA256/AES_128_GCM");
    assertThat(
            HpkeUtil.getMlKemHpkeSuiteName(
                HpkeParameters.KemId.ML_KEM_768,
                HpkeParameters.KdfId.HKDF_SHA256,
                HpkeParameters.AeadId.AES_256_GCM))
        .isEqualTo("MLKEM_768/HKDF_SHA256/AES_256_GCM");
    assertThat(
            HpkeUtil.getMlKemHpkeSuiteName(
                HpkeParameters.KemId.ML_KEM_1024,
                HpkeParameters.KdfId.HKDF_SHA256,
                HpkeParameters.AeadId.CHACHA20_POLY1305))
        .isEqualTo("MLKEM_1024/HKDF_SHA256/CHACHA20POLY1305");
  }

  @Test
  public void getMlKemHpkeSuiteName_notMlKemOrNotHkdfSha256_throws() throws Exception {
    assertThrows(
        GeneralSecurityException.class,
        () ->
            HpkeUtil.getMlKemHpkeSuiteName(
                HpkeParameters.KemId.X_WING,
                HpkeParameters.KdfId.HKDF_SHA256,
                HpkeParameters.AeadId.AES_128_GCM));
    assertThrows(
        GeneralSecurityException.class,
        () ->
            HpkeUtil.getMlKemHpkeSuiteName(
                HpkeParameters.KemId.ML_KEM_768,
                HpkeParameters.KdfId.HKDF_SHA384,
                HpkeParameters.AeadId.AES_128_GCM));
  }

  private static final class StubKeyFactorySpi extends KeyFactorySpi {
    @Override
    protected PublicKey engineGeneratePublic(KeySpec keySpec) {
      throw new UnsupportedOperationException();
    }

    @Override
    protected PrivateKey engineGeneratePrivate(KeySpec keySpec) {
      throw new UnsupportedOperationException();
    }

    @Override
    protected <T extends KeySpec> T engineGetKeySpec(Key key, Class<T> keySpec) {
      throw new UnsupportedOperationException();
    }

    @Override
    protected Key engineTranslateKey(Key key) {
      throw new UnsupportedOperationException();
    }
  }

  private static final class StubKeyPairGeneratorSpi extends KeyPairGeneratorSpi {
    @Override
    public void initialize(int keysize, SecureRandom random) {}

    @Override
    public KeyPair generateKeyPair() {
      throw new UnsupportedOperationException();
    }
  }

  private static final class TestMlKemProvider extends Provider {
    // Provider(String, double, String) is required for Java 8 and pre-API-31 Android.
    @SuppressWarnings({"deprecation", "UnnecessaryJavacSuppressWarnings"})
    TestMlKemProvider() {
      super("TestMlKem", 1.0, "Test provider");
      registerKeyFactory("ML-KEM-768");
      registerKeyFactory("ML-KEM-1024");
      registerKeyPairGenerator("ML-KEM-768");
      registerKeyPairGenerator("ML-KEM-1024");
    }

    private void registerKeyFactory(String algorithm) {
      putService(
          new Provider.Service(
              this,
              "KeyFactory",
              algorithm,
              StubKeyFactorySpi.class.getName(),
              /* aliases= */ null,
              /* attributes= */ null) {
            @Override
            public Object newInstance(Object constructorParameter) {
              return new StubKeyFactorySpi();
            }
          });
    }

    private void registerKeyPairGenerator(String algorithm) {
      putService(
          new Provider.Service(
              this,
              "KeyPairGenerator",
              algorithm,
              StubKeyPairGeneratorSpi.class.getName(),
              /* aliases= */ null,
              /* attributes= */ null) {
            @Override
            public Object newInstance(Object constructorParameter) {
              return new StubKeyPairGeneratorSpi();
            }
          });
    }
  }

  @Test
  public void getMlKemKeyFactory_works() throws Exception {
    Provider provider = new TestMlKemProvider();

    KeyFactory mlKem768 = HpkeUtil.getMlKemKeyFactory(HpkeParameters.KemId.ML_KEM_768, provider);
    KeyFactory mlKem1024 = HpkeUtil.getMlKemKeyFactory(HpkeParameters.KemId.ML_KEM_1024, provider);

    assertThat(mlKem768.getAlgorithm()).isEqualTo("ML-KEM-768");
    assertThat(mlKem768.getProvider()).isSameInstanceAs(provider);
    assertThat(mlKem1024.getAlgorithm()).isEqualTo("ML-KEM-1024");
    assertThat(mlKem1024.getProvider()).isSameInstanceAs(provider);
  }

  @Test
  public void getMlKemKeyFactory_notMlKem_throws() throws Exception {
    assertThrows(
        GeneralSecurityException.class,
        () -> HpkeUtil.getMlKemKeyFactory(HpkeParameters.KemId.X_WING, Security.getProviders()[0]));
  }

  @Test
  public void getMlKemKeyPairGenerator_works() throws Exception {
    Provider provider = new TestMlKemProvider();

    KeyPairGenerator mlKem768 =
        HpkeUtil.getMlKemKeyPairGenerator(HpkeParameters.KemId.ML_KEM_768, provider);
    KeyPairGenerator mlKem1024 =
        HpkeUtil.getMlKemKeyPairGenerator(HpkeParameters.KemId.ML_KEM_1024, provider);

    assertThat(mlKem768.getAlgorithm()).isEqualTo("ML-KEM-768");
    assertThat(mlKem768.getProvider()).isSameInstanceAs(provider);
    assertThat(mlKem1024.getAlgorithm()).isEqualTo("ML-KEM-1024");
    assertThat(mlKem1024.getProvider()).isSameInstanceAs(provider);
  }

  @Test
  public void getMlKemKeyPairGenerator_notMlKem_throws() throws Exception {
    assertThrows(
        GeneralSecurityException.class,
        () ->
            HpkeUtil.getMlKemKeyPairGenerator(
                HpkeParameters.KemId.X_WING, new TestMlKemProvider()));
  }

  @Test
  public void rawKeySpec_hasRawFormatAndEncoding() throws Exception {
    byte[] encodedKey = new byte[] {1, 2, 3};

    EncodedKeySpec keySpec = HpkeUtil.rawKeySpec(encodedKey);

    assertThat(keySpec.getFormat()).isEqualTo("raw");
    assertThat(keySpec.getEncoded()).isEqualTo(encodedKey);
  }
}
