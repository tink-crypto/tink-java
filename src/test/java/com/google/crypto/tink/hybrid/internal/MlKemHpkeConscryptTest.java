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
import static com.google.crypto.tink.internal.TinkBugException.exceptionIsBug;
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
import com.google.crypto.tink.subtle.Hex;
import com.google.crypto.tink.util.Bytes;
import com.google.crypto.tink.util.SecretBytes;
import java.security.GeneralSecurityException;
import java.security.Provider;
import java.security.Security;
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
  public static final List<HybridTestVector> testVectors =
      exceptionIsBug(() ->
          Arrays.asList(
              createTestVector15(),
              createTestVector16(),
              createTestVector17(),
              createTestVector18(),
              createTestVector19(),
              createTestVector20()));

  @DataPoints("emptyContextInfoTestVectors")
  public static final List<HybridTestVector> emptyContextInfoTestVectors =
      exceptionIsBug(() -> Arrays.asList(createTestVector19(), createTestVector20()));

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

  // ML_KEM_768 + AES_128_GCM, from Tink C++ (hpke_test_vectors.cc).
  private static HybridTestVector createTestVector15() throws GeneralSecurityException {
    HpkeParameters params =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.NO_PREFIX)
            .setKemId(HpkeParameters.KemId.ML_KEM_768)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_128_GCM)
            .build();
    HpkePublicKey publicKey =
        HpkePublicKey.create(
            params, HpkeTestUtil.getMlKem768PublicKeyAsBytes(), /* idRequirement= */ null);
    HpkePrivateKey privateKey =
        HpkePrivateKey.create(publicKey, HpkeTestUtil.getMlKemPrivateKeyAsBytes());
    return new HybridTestVector(
        privateKey,
        Hex.decode(
            "86526d8f8d975a50785055b1f6120e6e76e1088730919310d486016a1c62b9a797c5"
                + "f8842c16260f959c1620d43632975a6c3f309b6891398c8c5a4d31481180de"),
        Hex.decode(
            "b254a656608933b934b3f81e8f810214c8135eda92a0614c2b926c4a3075b9f939e6"
                + "a3c61309f53e"),
        Hex.decode(
            "bd48b97bc2c9ef55bcdf65e5c705aad0c190fb3e4271ca78b567a8d3d7070c6e73e4"
                + "637cd3341ece8858335b3fec417a3671720717d15546eafeb2d3b72e04f87064e281"
                + "9e90c046085e0704c6589f97d911bf18baf54ca0d07a4ccd954ee62226d760750d9a"
                + "908142d19109e7dca776be514bb851eb33ce34a533244a5d12300df204b82484f086"
                + "96588361a0e93f7295d617e7a8d453d78d940a251a440d74b4130801765d05edf5aa"
                + "70dc8e7d5718bc9d9914e241c928cdc799d4485572ebfa8c8c25a5d055b2317a9aa5"
                + "3f760a995e370c11f8117b213d5b129579ea5d959433bf01feb3bf93f42e047daa1e"
                + "4f108ae82c66887e65fa8f43995251d55d0ba82df473efaaac43d0a777339f2fa40d"
                + "eb812c7a6ceb1a15817e9408a0a80164fda5d80194cf6ffbbc9fcd21cceac5c091c7"
                + "18486afd22f046c4d62d9e93c3bccee6f3c7629d5f30e4c7509cc1ba70dcc1d12d46"
                + "09aa1525c5a2ad75135a4fdc044ba72e77282a7ff89e976a0d7ee81def2df82eb96e"
                + "7057ff9ee94a598376d16b65b918e845be331fea83f391b7eb504e6f1c98a17867de"
                + "c5829eac0e63672f09b9ccf3b9b489e191bd5cfceb1da0bb4d18ae6e9a15d794f81f"
                + "36c3148dd288c6a3ebd705a2f601acce37551dda6cc1f8a4a7ea11a2c86254ceca99"
                + "486d6634251cbda030b9642f68a6f46dcbef3c94c65f772ecb8341703c30068a3c9f"
                + "cd263a6149d5a6dbeff9b569f7f68d23733f498fbee12d402f980532f3d1ec83b982"
                + "8ceafb54518447bc2393c973fff668ff54fa7958205e3be4eca40fd2523327568b52"
                + "45355c828a9f6294ed3ef179b5eb16bc1e43f61ab069d10c89f59cf447d5a61c8498"
                + "ff84f48a7cd76832c8d694e5b090c176caf81be027215cdfaadf5e05e2c80155ffc6"
                + "eebb1589f33abaee00ba8bc7f4794561e9a54616bd505896517940ce8adb2d9e2d0d"
                + "778175a19c987f5791b41af272e89e43c73436fbfb2ead8e8624acf81d81694f21a1"
                + "3cd1e13ea818f46f66ddce1e93e20f4c3b2fa820ebd224937053c4ed1404802634a0"
                + "b1cd3763970ba6f66e13c6e1d833c9e80e4c041cd1c4947cc9cf0b70fc78b55b2244"
                + "527bbedc6e618bf96261bec109320ee1a94e84dedd003d37deca5bc6ac6cd3bb8fa6"
                + "a92fd62b331179f1557632f91cfb5cd327e643aa867dab7801e5e91317191b3ddcec"
                + "231aa6c1c07c371b5b5a02340cba092605e38642aa190275d8324757d1330a0bfef1"
                + "5841e39c9430cb89ce596e0b715b26aa7c6c4b642f914a9da8ae77f045a112dfd3a0"
                + "aa9616a817a09c5449b8831ad12bd17af81af7a5808e572b28c75591bcf69ab8077f"
                + "8e067df75f4365fa9b70de24ed1422ea3229d85d0bfb503bc2bffd89c74055b76758"
                + "cea078a05bd12c793a1f9c78f5e90f44d89d5bd14a211ae149c91da17b6ac46774cc"
                + "3c73a807edbfdb3e33002daa2dc2758824435dfc6a0ddfe0bd1db083bf5f5d8e7b18"
                + "abd1de1a8706f5c0c8a762d0a3d3f1ce02813345937034b973f94b6114651a58aacf"
                + "be50e7d9e0aac571eac64b27b296bae1254505ec797a79b772fa60bc8f81bfe367af"
                + "4ee02107c090f6a60bf8e9f547fd7937ad607ece7d7791817f55411c551f2de6f1a5"
                + "b6662868d290dc884377a8a225"));
  }

  // ML_KEM_1024 + AES_256_GCM, from Tink C++ (hpke_test_vectors.cc).
  private static HybridTestVector createTestVector16() throws GeneralSecurityException {
    HpkeParameters params =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.NO_PREFIX)
            .setKemId(HpkeParameters.KemId.ML_KEM_1024)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_256_GCM)
            .build();
    HpkePublicKey publicKey =
        HpkePublicKey.create(
            params, HpkeTestUtil.getMlKem1024PublicKeyAsBytes(), /* idRequirement= */ null);
    HpkePrivateKey privateKey =
        HpkePrivateKey.create(publicKey, HpkeTestUtil.getMlKemPrivateKeyAsBytes());
    return new HybridTestVector(
        privateKey,
        Hex.decode(
            "c8a4153f9b7e2d06c5478f1a3e6d9c0b25748f3e9a6c1b4d8e7f5a2b0d9e8c1f7a4b"
                + "6d3e9f2a7c5b8e1d4f0a3c7b8e2d5f1a4c9b8d2e6f3a7c1b5d9e"),
        Hex.decode("b9e8c67f3a2d1e0c4b59f7d6a5c3b2e18d9f0a786e5c4d3b2a1f0987e6d5c4b3"),
        Hex.decode(
            "35ab4e29f97d2828aeb7f746f1eaf17fd41a20542cfc6df50009f6558dfb5ca5325e"
                + "1aeed36a8d51bf4eed0244b655b8a5b1434325424669d01f6133b4ac96b1e9e46dd3"
                + "4fede463f92255bd55c76269858fbbebfc05d69b2873a16f53da8f16d82070ff41a8"
                + "094b457e0d6695f3b01aa10764fe164a5b88ab822b7d996056ebb29a979cecb9a069"
                + "65181337f60d7690fefb6fc5e37617c6beee692ac9777bfa0cb792c6ccc2fff66dc9"
                + "86e2df0e94ec88ec3d06a4fdbee5d56a53800b6c286e683b1cb603184754414ee5e4"
                + "59a86d3800b435c6d593c045487cd18c33b1131011d4e390c8417a6b2480a077ddff"
                + "5b25c48efe4b79d0b0c97ee8546946b52e59a95ea55058a6f265b39c62402831bd9c"
                + "ff4736b7602e799d9501e1e134ae33f63d820a144dad11ed2ef598ae648b425fb956"
                + "00a7a4a7007bd639a110b3583d65c5e224f699681971eeeccdbf49f2ef22e72c4b14"
                + "a23034ea16c4e0ca61fc1a0a1d25081110a5dcebd5d421d90b64ba00ac0015bc1b3e"
                + "c8d59402b351a7099fc6e6f1f1484bb614d3ad7c02af2dbac41615d0c14de681f65a"
                + "229228782f9f692a2d9fd4ed04bceaa429dcc0bc4610c275487d74fa8dd08d1ac0f2"
                + "242bb0387ac980088f6187834717cfc856d32a99d7e68ff318d5c562202ef766274a"
                + "76c1e6ed5c42ae7fa9140907102a11ca4a1ecf35e133b41788e7362a8a3eb6bff945"
                + "23ff1315b076d5e1a81a593cac13235ebd8d95942026bdda9e0d7cd8ba186344a7d8"
                + "c407fe05522ff0026d47fd759dc09f843cf424ffcce3a18423f0c0b17a816dbaeb95"
                + "0cfcfdc9bc150b51bdf019022c95cd03940f3b6611e76487962f64e18c1026cdaa74"
                + "d24f390942ec77fc9cfb45260153a68fa22ed7d283306539b66aa0dc03abeeb79ac9"
                + "9d9bc84a7c822b57c41b7eeadd0037380724b1780f24b265e09988fa40e6f59d6dfb"
                + "3903e4c55b6f0e0c204fe6b7cfc0d172f58614cf1f76ada5b4e1fa27606c182970fd"
                + "032a8d81917fe5a11efad9dd41cfc805b3211c2c2eb59f65fe0c7af68a393a12c78d"
                + "e044a9c2678afff346f7fc6c69427bbe1f9068fef9478c788912ac87340297aa1d68"
                + "5e06a7c86ac141127cc1f6dc7c20da5b7f61289b4e881390e4ec28d5ef64da41c270"
                + "1cc74a24e9212f17388102224cefe260ece85faceb3d1f5e67a2af99fbd10eb951d0"
                + "38cf455901f8996dc1bc091f41d8543d4440684872742ea50ebb21cf4ac21d5148e1"
                + "588f9173943010ab0d00cd2a04c72c68a897768cf6ef195c3f7650462a7b3bc5b9ed"
                + "eba690dcc3ba8e818cb5e5c2b8a7c57905f07c711e587e33bedba755cff2f2c41177"
                + "a0ea984d377aea7b0148c8def3c515924351b30eadf795610d386e10e37001594fa6"
                + "6be43a1d39a83a4737b31d04fb4310fd62fa56fbaa4a2c6dbb7029be979887bb2635"
                + "f2863bb92aa6f145b44170fe476c8969c7de535deaf7f302673144c90c24dbc6df6b"
                + "b81b72e24a091aa120f75cbb659caaae465b66ea64db727cead53d65f167a3cab1e9"
                + "7e4c7f3e9332500ae9d1745a725289f1327c8cfd6d9380d45eb7bf03e37825fa8e43"
                + "8b462e8db54351528f9550b763a003a46335f79f3ada75f916b028a364a16c527d2e"
                + "a9a21fd587e8a34339d66156d6a0055a15a51d1206a824d2ae94e95382e888150ada"
                + "59d606ac4b17f855563c737f50ec449a7d7c1a7cf2801a81578a5d0c6afbecf25cde"
                + "3b333bc1d25af54c67a5b212933388140810a1dad0895add3452c0ad0e4cd83b055c"
                + "5ded7c8f463a28154948acc99e6695dc523a8255c1ffb29b86d3330ad153776bb340"
                + "dad43c5ea59a69009d3dff057e019cddcd0ac055ba22ba04cb241f3b082c05695a5b"
                + "07602194d714e84bad39e37017eacd7ca7026c307c67a4f63d08a0b0f5155a6b9a79"
                + "564a10cd23cecf28659a04a7732aebfb9edaa486bcdf6fbd1a115477f221027a21f9"
                + "e3a1db0ce995fd1b92759cfa3778d202a43cbc767a2cd4bf7cf7461e74de3e2aeaeb"
                + "1a30884563c3f44928085427f6205b43d2a93cb7927bd0eca44783d1c65cad1d968e"
                + "434daf6b851ab2b8d9f1516afb9ea65dac8715a1e83eee0be7c31a82d33d581a910b"
                + "aae404c06e954cf3281d19c3665756cf262f6d028832a6bf16cfc860f7a7538a19e1"
                + "558e2fdaa56bd26ecba4c7342f28250f498cbc1075b181c762dd3afbdaa42f3267f7"
                + "36faecdc81f49b1a4d2eaff96b635a505f1ae8b5210ca44fba8f1c0f2de96a38b35e"
                + "64305d58c0be8f3cff0aa51f769139b6308b9ec4da6844709cda17d47cfa7deef634"
                + "b8fa3215f2c38b1d3057cd3c"));
  }

  // ML_KEM_768 + AES_128_GCM, from Wycheproof hpke_mlkem768_decrypt_test.json (tcId=3, empty AAD),
  // copied from BoringSSL's vendored copy because the pinned Wycheproof revision
  // (d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9) does not include HPKE ML-KEM vectors yet.
  private static HybridTestVector createTestVector17() throws GeneralSecurityException {
    HpkeParameters params =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.NO_PREFIX)
            .setKemId(HpkeParameters.KemId.ML_KEM_768)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_128_GCM)
            .build();
    HpkePublicKey publicKey =
        HpkePublicKey.create(
            params,
            Bytes.copyFrom(
                Hex.decode(
                    "857705e192a605cab7241c5caa847a426cbc392016fde098c9c657fb494646589da9"
                        + "54796c5526928bacc3d6ae3c31c1e48053a49b9d3203095ab74d4a0664a5d08b00cb"
                        + "a85c22983c4399295ca5580501d434a9ab1a17c5f61e8ebc6983bb7668b3c05f4c12"
                        + "67092bbd7a5ca0d130d20b03d7803ca10a372fcc4207e82bbfb777a8d8060b875cd8"
                        + "3a7842439306fc8a46dcb593a9207e3382d42c2805c722095bc537143e6141103b65"
                        + "78a163bb5862cab025bac9c29c6a3aabc50320c2e054b393a37e396d32288c127703"
                        + "6311397fb32f38464bc6d0112d33bc3ecb70cd2954d7f040e39232290c81034bcac1"
                        + "a5b94eca5c0ca9b2a21ab2be26c10484bf74d3bda2a51795a05684228712f04df0b3"
                        + "63becab5a0750d09f7a8313294ff922422fb704e3cbb0b554567ecca534c1f414a41"
                        + "5cea396bca46bf2735c8dbad927c8b9f40424e42caf5e6036b386282a515eb03b555"
                        + "28b7f2db6fe99826e4493bbf2c546f65015c47a7b1b83fd051972f223309b50517aa"
                        + "7e8b689d78b8025843690ecb10a69b2722baac86018e4f5c0f6c2bb648c24bba1c5a"
                        + "f7f9bff4f71f12f163bfe371122153bf561f1316408c4938b32a4b3c0243425a33c9"
                        + "871b3eb08d5be213881489b800b24ada94c7f45c3a8316d42264fb871c604b42c5b0"
                        + "a5abc95bab27ada7746c90401988481123e357d31a3c5aac297a4948c83b74e10a95"
                        + "7257a246e869bd1329f83693a7b010ec1b4c24f70c33b81c0c21163294bf85184737"
                        + "7c1438464288d20dc8eac790b23a081307babace64145622e347e7772c0db920d879"
                        + "a89851571e95649bd78a762220acc343690059dc67b81389a18528177d152f4a63cf"
                        + "e3b92eec229f00f1b679d7be500bb774f81596c9b7a2859eefe63a66002247c14c27"
                        + "b83ab7848afb84c8c8c84e3567567b98231e0a316af380dc521f5705a0a2f5a7c0c7"
                        + "a2456c69e446ba67f1920a2b534ca085275092047b8b35559b23112737d712ddea3b"
                        + "8ed8985a86ade6ac9706186e2ca610ea2a654429842a7758047398353cb9dca6cb0e"
                        + "a63710aaa52249cf19991b01559dcfa8c2d471c5277b627895c85e0cd0b51c13e958"
                        + "153b71975176b2c6f94fdc2995941920469baae58a4ecc73c67b1c41a8757a812177"
                        + "98245aa05147645c25558a1315ca0b358486e843a831e0b0db3bc4ceb53e6c6bb0bf"
                        + "b1bce4081d9d94097902c4d039bc6e969f08c65c2d58432de46f4aecbc7ea0c32399"
                        + "4c37c964d550818c5b06ea615451091df1e79f0b87792c35c8c25a2b83d6a5e3da36"
                        + "68211e996aba1f8721b2f50795cb5f39b0327bc9c9a543289e01bbef4c6d46939fe6"
                        + "f1baae992757c525f371b3359b4821a69b54229e83f387e7e51229225a1705ae0e91"
                        + "6211fccf1bc81ee36b526f19812faa10648031fba92d8d88784b6589c505b3f2974e"
                        + "e1063c862944d86ba649d442beb36d52a1581edb7337104a059a2ee563929aa76530"
                        + "851bd620b5c2a795c5c0c438c29985c7b30fc350efabb4a754829b93052a131a3d4b"
                        + "49ea7327eaa930e121a19802ab10b7009b7789362306a6a360e03450a5f249b2a49a"
                        + "3d8234efa86622d8475bd8118b4986c8d035c299348041968019a4d6a27183d72216"
                        + "5f6867ed19276fd74508b7ae32d29dd3b6db556a6ae18e228e48f18c")),
            /* idRequirement= */ null);
    HpkePrivateKey privateKey =
        HpkePrivateKey.create(
            publicKey,
            SecretBytes.copyFrom(
                Hex.decode(
                    "b8594e3b413f45aca6e8ec922fe0a08be1be04f54e68b87b8c50c5779fc4898e59f4"
                        + "5695fb5781bb7b30e657768d41f1332fedc2344fe85f268cb50799dc2d8f"),
                InsecureSecretKeyAccess.get()));
    return new HybridTestVector(
        privateKey,
        Hex.decode("4265617574792069732074727574682c20747275746820626561757479"),
        Hex.decode("777963686570726f6f662068706b6520696e666f"),
        Hex.decode(
            "e257f4ea65e8f969047ece2441592c275393d7507e7f1719ff997f0a52019a72433f"
                + "98b6477d1e58800fec03099b275ccc1acd163bd950fd813756830d8d094bbfa710b7"
                + "a587fc05fe4af957df0e07d3c91c1ca375f4fdfdf0ca7dd5f238073312519a162c78"
                + "09fd37d83496aba4ed44107be5db982968a4c80b86506b5b75ebc43d4f02cf9e7f4d"
                + "ab698cbc9a0716844427c74280da6192b252dfb4117d15bbf42501f3ea6fc87c7185"
                + "e9f43a6dc20139a7474ea413bc9752bfd12fd02de703abf3efe3cbf68563fd4f6aa3"
                + "3bde0fd6dd491b0d8214df9f5b515c8cb5abfe2194c77b73f719cf8cdc5ff4ed1c3e"
                + "b70fd316aff8d87c438d36db6a089a1298fced7855e607992e6f3c45f7739c7787a5"
                + "edd28edeadfeb3e96a7fe69b43532123d7f047908a1dc0c11365aaf17c297074f3dd"
                + "70c476e7ca0e78c73bf001b75fb712822d978a18e05140a8d63faeeb48a38d768d3e"
                + "1f27da830d182616158e369bc0af27b41e406717f7eed24866239febb3f0bf6e607d"
                + "89fda16b4355787357813470ddb9754cc14a9027955a9f58eaef6093f31c4318f68e"
                + "596d4dce5dca0b620034c955702551578036215d89bade81b0462c6d11374d481d04"
                + "bd5e84679fbbe5aefb5cfc6b43f647f33184f97089124ff4a1385ba638fe1502b30b"
                + "98cbc4909ab7bb14230677000768dfc00ec59689aeac071d278e486ca7811d78577c"
                + "80d71063c48465ea7240dc6b1190adcd455c0ee8b013c66b2ff7efaa009978a89b0b"
                + "10aef54dd2b19f1ac44e42819ff616dd4de332cbc4ed1f19d343fb2cc44755e5ded9"
                + "fbc06ae9fea460f03c11738af6ec90ecca9f5571a0953ad9452e606c2bc8112118b3"
                + "f245d9248e0ce2680146b11597de8a02bc11b972b9bf2806298f2e492a8629e0d296"
                + "01d8fae40e9f17f5e3cc25b586485a1e320fb763fe91ed1ea006c2400a1421ea35bd"
                + "d7c6d02171007beefc97c1951fe09b3c877ae352902d311de62c8a6503867dd3d0f8"
                + "5c4554318fc09c689cb4572dcae05c9d8eb81116b71dd7e822e1b894b34aad95b32b"
                + "ea8ae36279b5904528b603e7fe67e83fa9641e3ef4e75f7be8f1b4d5588fb06a2433"
                + "4b81e16926a5df07d94db841c2c8908ecb7c30f9f135849be72d6eedf384739bb798"
                + "b1b630aa47e530721db66fe03721f33a44698d8a6683de6953dbe8085c849bc55b3a"
                + "c3186c52466129601dfe86558531125365f3229317b4bf7a7c62b6deef29f23841a9"
                + "ac9a1fb74c4ab718d430d46153cc167293cd2ce0b6a492fc08a1b2e9b8a7dc63307a"
                + "6cd71c2fe0c21fc9ef9b3f7a6c665d895226efce8103b24d9c803da130c8abea334d"
                + "9a8dd9f32b6a6294d76c991d64e168cb8c35fbb755529f09c2b98b4fb7460c9fc3f7"
                + "50de9a37c1f7ec4931f798706c85844d37a435007cbea36efb0c21bc3215bbede571"
                + "36865c600f59a907589d4d6173b46b0cb5f487c837736f2fcf533194b2b49b13fe88"
                + "90d5705329c4cadde2984b22141eabefec6040ad35eadbd754805404e0bb42941b39"
                + "cf9e615257b9d9d09c74e4013ed31c4ed4edd42a3eec2d5d68fd7a77b7b02e9fce2b"
                + "aa6d933922301f1aaa2652"));
  }

  // ML_KEM_768 + CHACHA20_POLY1305, from Wycheproof hpke_mlkem768_decrypt_test.json (tcId=47, empty
  // AAD).
  private static HybridTestVector createTestVector18() throws GeneralSecurityException {
    HpkeParameters params =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.NO_PREFIX)
            .setKemId(HpkeParameters.KemId.ML_KEM_768)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.CHACHA20_POLY1305)
            .build();
    HpkePublicKey publicKey =
        HpkePublicKey.create(
            params,
            Bytes.copyFrom(
                Hex.decode(
                    "46d3a11ca914553848fa4156cfbac4174a48fcc65fc1321b46ca8dd757b2b81105f1"
                        + "b19801e65ce8c8953cf35ddaa5c487e16c49b556574c260c945bac161646b03ad9c9"
                        + "15b92570a62511db73a3d8587773772fec1c719a2c9dbde9a7518a90452c92545970"
                        + "b64264ae7253e04cb7601133ae4a6221a47b947b848e5152c9c662e9a30f31290cc5"
                        + "3a767c2876fb429a998423621755fd63a3654c79ff29a827f850bf740c09c78341f4"
                        + "c24af3cd3319bf1e01a709331eb8d11d4748290dc40c9ab7b020886e571a1dc1d4aa"
                        + "cd0cc7a59902c503ac02993936e958bfd32d7633c06d6a0f98762ea3529e6aba4a52"
                        + "4a78a42a6cda3489562a70bb0c7205ccad65147479db382b51836fb7424b7006e7e3"
                        + "9fc5784a18f497366c79905368867446b035bce22c5df834599b0c41ce2470877833"
                        + "c26baffeba628294b9f3d528f9c8147ca13f3298578aa9939d1c1e1f6142b3885dba"
                        + "58c696344aebf44e1ff07cd8c911daa834e8807345491bb4a333ab67493e5b146457"
                        + "6e562b9b2723ca1543197145761a6590861b419dacc65174414d460d2cfbabf7935c"
                        + "e5857147e0c8e91987a33c6cbc459dba083671b3bcee886027c730f4768f7102ac99"
                        + "e20b6aa7c1b75654353284bad8041b23719ae0b0778bbb933c6371d723f5d3b84c02"
                        + "62d1402a82e29991d717c711b22cbc774dc93117909015359c41071baafccbb83654"
                        + "d44b6a783910839a291087be1b97a22aa4167a15b255d8afbd369b1aa9493199bd84"
                        + "e1cc53007259d3a3bfb6c2cd41acd5d17f31e63616490588078b87f4ce1550b80052"
                        + "79396c77ddba79938cbd757867ebf239b68c2348e921cf37997ef37706ac61d10b9d"
                        + "7a66293d774d06f606b1137319163bed9b57789a7ab79426f0644410846f378206c3"
                        + "a47e0b4c95f3f99aa21a188b5951a8e0726858adcc6559532177a3f0c01625bb4b6c"
                        + "b9b8b7037e2a7bc170768b005abda77207406f9331a044793ecea29a3a7abde1672e"
                        + "9d22b51882a0e0d49c97db8a6faa4faa8a836667829006a1c8152b0a030b679b7f91"
                        + "cc7a0d078281c743fcbac015e5543cdb817944ca5b5b44329b5b34508e25d0544f7c"
                        + "b4952906ef0b0cb2f70354c1876dca336bc71261ba68be57ccb16ba66c1b606661c3"
                        + "56c6c0b454c40f90876464278933212579c1718041112c7b8135c3cffc4dc82c96ee"
                        + "eb82c10c255efc05f68524578173b14964cd991bf7d5702ecb65c8c5246a1c3aa3f2"
                        + "37294338e774389290747d7aa6f3e8109a3b2674f7302240036ef3968fa473ee9905"
                        + "10b8453ab58dc4a5792cebb678c860ef7c9134049f58e575f02504fc655972087279"
                        + "3aa782051d9563a0bddc2fe0f6ac3d1ab46b8a23923664ff063306207728c1594465"
                        + "aeefa27e83f99c730b2cdf70b6d99b5f3bb9238f9782f0b19a5739af6cf250ed4b07"
                        + "2b66acc9d27531637be8d08e99da3fd2719a2d09c6ed97267fcaa08bb4c686823fec"
                        + "6b3f8b0c7330ecbc84274d834670661b65fc102149705a20487d70399bc42662af68"
                        + "37e4c4afadb6854cd351758967660484fe17a3d5a36cff632b5c35109c184b5a84bf"
                        + "c3d87722bc257525b796082cb660691d2b49f3fbbec79c377ca004a20662814cdb4f"
                        + "b44cb93144776e271a6af90da31608cd96587f8885a03ff27d36789d")),
            /* idRequirement= */ null);
    HpkePrivateKey privateKey =
        HpkePrivateKey.create(
            publicKey,
            SecretBytes.copyFrom(
                Hex.decode(
                    "db1797f11a40a861f3cf9784805ae06479195c107af5461bd1386b91937c3edb9c82"
                        + "c19f1aa693188c1a698fe9ab2f59aaea01732c569d5976890a73e02eb263"),
                InsecureSecretKeyAccess.get()));
    return new HybridTestVector(
        privateKey,
        Hex.decode("4265617574792069732074727574682c20747275746820626561757479"),
        Hex.decode("777963686570726f6f662068706b6520696e666f"),
        Hex.decode(
            "5fa2498a88a0e714b6f60fdb992de6ec320b8ec5cc39193864a9dba742374ded872f"
                + "82556a1f097e386d206db0d1dd9e9f8ced0d684652bd3927d6b30fbde7aee8386735"
                + "77ba66c9f380373ae888e17efa886c73b6a1dc5c80c985f5174d1d0a07743941cfc1"
                + "77dddc64b14698beee606bc1d69b836acec6e4aca045c37154de7dc037b6245d09e6"
                + "19b22f9658ce00404fcd4b8a6cbeef33b1674643e8253df6e44bbd75401802fc1558"
                + "7b76f498805151e0c8760fc3bf23845d1a915b011da6ef287829401107945ee44b5b"
                + "5172e8bf0563f7d095d09f180085ad03e5528ce37900cc6ce93d5beb9561cfc052d6"
                + "0459f465e57cd2895a3dad70b54865ff4d6dc1384d5a331aac51fcbfeb1a654ae8d5"
                + "1bd9f47f743bd6e36c4f67c9cc45a0de7ab1acdb09693758127942b2eb1413dfa1de"
                + "8e32be2fb6d23cd75e5da0a35dd301ae900898477ac9c82134b209f2aa0c50698feb"
                + "911c2cb88d35bd89d1f56afd273a7b5b232421acdc23af2c6b8f7a51d2bba9769a17"
                + "1ad30f15bb4a7763e1a2bcd3a7638db50c05db5081ab4a2c35be0e3e647ad63240f0"
                + "7b0b344e28c6a7c88530246978dec753c03e08f4d253529a7e83b2a20c0997b5763e"
                + "a38ce4c9cc146ac27f4f76f70f5addfc18ed11e4fd1fcfe74a447a68e09cf703acc8"
                + "75cc3b075483d9ebb45719213d7df1eaf4b32c40b5e96e8a534bfb73eac9f8098917"
                + "1f922c0b860318a054524c4398fa0f2cf554074b938200e870c26a52a599f35188c1"
                + "32352c95fd3988c2f03475ee5dfc2219784f5e12aefa244fecb1dc09694ec579170d"
                + "4e42707417626892d599fdd81f27008ee8512e882c96f628b270d9bf9637be449cc1"
                + "af3107b704c1bff9846e53490aee3958c800eaaaaae57fda8e58ceb7f86cb67e2687"
                + "3a3c93f8199d4cc6d1d73ae247a0540e852b9fce85ae7eec30b595a4c2f091115a5f"
                + "234f3ca291dc017b7d8468c5c4a43eed86eaff08c0b9cbabf95f6bbfb5bcd8cf50d2"
                + "3eee85b1c71c62e34a841b2839476b345af09dfd24c0141bccaed4219891e0af5613"
                + "3943808918ae0adc67459cdedaecf177f5fddb50b5381970823f299d2fa8cdbb91f0"
                + "761e44ed81d4a81100abb6784f779f414f43372e79c7bd3385033fcda12280654fad"
                + "f3a96a9e6c1688ef1f133876b4ef0468a3f54078b7404b28a87fb89b4d2b4102f540"
                + "dc2ecb018d87a3e330865c55bae6891b5fbe2d92a07bac78b7a84dc5e2b30afcc647"
                + "5c6026c77ef4ed3ca8c8159571ceae899d395bee064fdc2036a70b8455152a484939"
                + "14e5fd41f22fabf7c017411d755b5321903ac473ce7824d50ed2cd022eece301847d"
                + "2009f21b06114c8d122e597e2674df004ba25305fdc5032d5b90f11eb9ff4dc073c7"
                + "a56381f0c9318547e2fa5d8084ce3e6be5b5ed9094e36f57add0a50ba4e8a1d7be5a"
                + "66fa3d1d393e44a4fe4afa0a38e7dc731e56659b3e484d7a399210aadc50b39e34f4"
                + "8d36b33a468c373948cee014052d6d921600821a6de98ffe22768fae76cf946d4b39"
                + "7c1eb1adb856383884f0bab5590e5aac4338a69a9607fb82c166afaf2869c15f6731"
                + "8faa103eb8fa79d0c8e303"));
  }

  // ML_KEM_768 + AES_128_GCM with empty contextInfo and empty AAD, generated via Tink C++
  // (backed by BoringSSL).
  private static HybridTestVector createTestVector19() throws GeneralSecurityException {
    HpkeParameters params =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.NO_PREFIX)
            .setKemId(HpkeParameters.KemId.ML_KEM_768)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_128_GCM)
            .build();
    HpkePublicKey publicKey =
        HpkePublicKey.create(
            params, HpkeTestUtil.getMlKem768PublicKeyAsBytes(), /* idRequirement= */ null);
    HpkePrivateKey privateKey =
        HpkePrivateKey.create(publicKey, HpkeTestUtil.getMlKemPrivateKeyAsBytes());
    return new HybridTestVector(
        privateKey,
        Hex.decode(
            "6d6c2d6b656d2d37363820656d70747920636f6e74657874496e666f20706c61696e" + "74657874"),
        new byte[0],
        Hex.decode(
            "23b2d4819956ea53e30da0ebf135b2a2db3b627f8182d7cddf95fc2a31b3a668dffc"
                + "d3b44d6cbb71a16ed36c5e3d019e2cb3043adc41dfb691561815ffcbbefd176b2126"
                + "95088567fd5c9db7869887209f7e70b367067de5694f1baf14c978f45d47198845dc"
                + "c667e6cd2863425c4175becdcab5be9bffb54c7ac63e20c9a68d5dff7acc70218077"
                + "d46414d5a45fc46c6afff9490b24439a1095c427498086eefd7c54d0090df57cab31"
                + "9f94476963c3ad2db0fbae203becc42f70a7a4002f0b1d71d51286b8cc98e4da143f"
                + "1e2cef9ada38b0598774120c9a85e7781a10d788713565f402b3492f5d8e7605bec8"
                + "fccc2ab8b755673b2f26ffdc300e8763d9280237a789ea8400f524d198603c5d5db6"
                + "a9e4964e3ca9748f8bd9ff8443a36448d23fc671775125d80c872531fc21eba2dd65"
                + "8b58086c3c584049df9e37d69bb320e2a9fa1edab64ddb3bd211a7bc8b1f87b015af"
                + "e52114af694ddd508b08eebcc5c9b53c4a67d672781dc56f0d7c71571adf93a8b230"
                + "0f8fcd7aa29703c63b76f3e7b191ddf5410ceac99b079f7cf4b95de7d358b9849e97"
                + "b3ca1149ce3660958f479c209ed29cd8d68bcc9508598628b71c7ee142fda885f439"
                + "6c3da4e19f8d030dedcd839c11916775d831c4e2e06d71f3249d865c26a0b8ab1cdb"
                + "c1714900408a3ed5e4fac3449927a6cb8c0e39d6fffc37935d35be4ab31bf0479a10"
                + "9f46bbbb91a1a101a0ec80dab67fdd17e46e409b841388b931390d0d3e1fb8b98258"
                + "fb717f6c2392b97e8c616f506766cd70a3fa7457ff28c0bb1341e391a6ab9470765e"
                + "8823e5d04964cd9992d7daa36188b76de29ca07fefbe7f8dba0ee71a333677fd016e"
                + "00deb30d9e30f4b68d948c4b9040b122e264366bd07fb97cd6ef79dd68117e3c401b"
                + "326c55137c6f6a52eb15e1b7180d2e06348ad37a3329964efe0525d2a889b562a153"
                + "2c6af5af5ab76965ddf40e8d4542e2270b8af3975fbaef9a992c5fde61132b7026fb"
                + "3e37614a8fc0a5e279f52ed76ec938ab6ed4b5572ddc5108174825b89e50fb669f48"
                + "db1a3caae0e9a54001220f76547f851857672591b71421b51c7369d54950c9b8e0d7"
                + "83e0d86ac8810f3967dfeffce47902bab6da5470818217e0edd020c8efd29e004369"
                + "e1f855f5e5c55dfeff08856b1c7b854fb5b9fb71036a8e9e86d6794e2d63942314a8"
                + "29737fcc81d215f711516b761c7900b16ed0c0027dc3a6222f7ac6e34ec1c26eb126"
                + "346ae388a65467df9f659067af06c0f7bdd083089da08495490a97f97f08ea2b3271"
                + "343a2d4c1cd6e02bd2362ec11c5098c5ac27a47e6a5a79f28538e7b11a4d270277da"
                + "df53199ecd88599db064fe55c950dc8db3fc92eacc5515071010de25eabe1bf2c484"
                + "25c071fb3425c38b64abb30bd078469414d489bfb95956c3dfb03a50668584bbaa69"
                + "f3c5b7c41e34f4678e68180f5299a69da81038881c5076a8a2a0b2b9f155ec2105b2"
                + "da062cd4cce41e16dc7ebcfede24099b02615eb91582430e0719d4969d70caf80212"
                + "57ef7ca846a783753b3ef08ec2cd2726becf47dabd0bb78d98502220f620b07c0d9a"
                + "a67637bd7e3662c318e00ab269c4dd8dbd51e445"));
  }

  // ML_KEM_1024 + AES_256_GCM with empty contextInfo and empty AAD, generated via Tink C++
  // (backed by BoringSSL).
  private static HybridTestVector createTestVector20() throws GeneralSecurityException {
    HpkeParameters params =
        HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.NO_PREFIX)
            .setKemId(HpkeParameters.KemId.ML_KEM_1024)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_256_GCM)
            .build();
    HpkePublicKey publicKey =
        HpkePublicKey.create(
            params, HpkeTestUtil.getMlKem1024PublicKeyAsBytes(), /* idRequirement= */ null);
    HpkePrivateKey privateKey =
        HpkePrivateKey.create(publicKey, HpkeTestUtil.getMlKemPrivateKeyAsBytes());
    return new HybridTestVector(
        privateKey,
        Hex.decode(
            "6d6c2d6b656d2d3130323420656d70747920636f6e74657874496e666f20706c6169" + "6e74657874"),
        new byte[0],
        Hex.decode(
            "9cb0fb3f92cff62a34349a5bf0ec24576b50b47ce245d4b60d7ae2dcc5e5bd3ea176"
                + "51006c78c6fd26c618915b5bf13e05b380ca845f5464a817f5b5c111c85a24846a83"
                + "ddb19d132e8ec5bd4163c40b799985fb75a7d2208546e7ef22322e3f79b26b2bfc88"
                + "938ce33e4118d71f6baba33c54971da2c0e76beb75955e9c2e27b369a89c5d883b0b"
                + "4d1d522501bd8c0b5f3792d9c9d8227f83edb082cdc25de1ab0ace08a3203e81ee0a"
                + "43faf83430ea93bb0675d34eeda92206b33ed296cc581a39c7fb5333db1d276dc4d8"
                + "f17609c88d91ac628939120fd40d37e0e3a4fd15ebb964ee6b4f778bb75c737a78d2"
                + "d62bc6f3c5cd19d707a4a00739833dda1493cd3bb4e80c30b69938c6209f5fc53b30"
                + "3e2ca65cde971d1a7718766c6cad031e4d557fe8672c17ca326892e987214b74c8fd"
                + "c40ae86991ff005a5dbe840f278c32cfa4df09aed65b37d08299957e5fc7e62f30bd"
                + "f8e8a91941a59f4e796df4ddffb61a8059ab732a39e9b25e285146c7f4ba8b5d1f64"
                + "ecd81d7745f6b58e9c719701479328400c092bdb6cc26a4d752807e3caab0d111a64"
                + "f4d829731f11917dfe6d1176a0aefa92ff926273d30f12053b317b143b83531c317e"
                + "077971e4b37ca7b82867589ba602ac401a2b97f11acc1d1447add7e27eb20756a669"
                + "8b6a68d58cbd5d36c5fbcebb8a623fa05beff60678f65277fca90a0777829f825c22"
                + "99cd7344f2c64181a69ca2f180310b291e37f6be60f319fb4a2417ab6a17a3ca0c41"
                + "43670b4cb2022a008f015441c94bf2f3150c5fc5f6d62537facbb93f2b73c910a9ad"
                + "22ced8c0a6bd06ae403ec568e7160ff794f85b34aea382b6beb2c58a45aae845d89f"
                + "cde8ae4617cd023301316460f714b738a9442b26a69a448bdedcef253ec5014f64de"
                + "bc0d80ce941e943b09c04ba33ffdf1cecb2140f472d87d69c47f4111542fda15a9e5"
                + "1bbb48d6d58d7f00095060462b831f18ae940c6a41ace70e366854f60bbaeed2717e"
                + "fbe980ea5bd0f6489c08e14de21e98573b05c9ba9cc6c9a526e047794f603357a8e0"
                + "96634c796ac81894ff4c7ee9279db1538dd1992718c17cf8cf81edd84c0678534ae6"
                + "343a0b659056f4905615888cbf37e411dd032d3312a644a7dc25787ff34172f23779"
                + "781fe963f68edbae10cf330021b129041d5dbf68257b349e61bb7407dc456fee5a4c"
                + "a80923410303fafb9d42ed0a3615cf6919ebe11c58683e6bc5f566cba2ed134f626b"
                + "d4474b3c8e3026af1f80326eb9593d66962b329c8ebd1e66d2357f595c3863052361"
                + "257a88e76cd16939d40e0e6d24ebbd80d47db4e6c3a232713aa9ff5b09fdc5b5eca4"
                + "3f0417ea302a0d42f61caefa45484084f727ba0ef561fa24506b325781dffd67b348"
                + "9c79c08dbdbd656a1b34216e634793c7959d28c49f3b4e8c97b30695c04a2f106806"
                + "efede476ecca777ee070371ba53d67042410b101892b64e5015a249ad150fa2c2406"
                + "99669eba3585647283bad6c7242586699bb06bccffed6eb09b51f68a6b694800cebd"
                + "8cd80bbce4b23c09dbfb29dba786c44dec0965caffa8f80838479f5a8d4bc4b281b9"
                + "7dc4760fef9d886963f1a29ab914f2c3d777eaa45efac1ab9c6cd93f2190a5904f5a"
                + "b0b260822b5882c4b436e0d2801abab5febb9c07fde8406ac96b57afda62a5889b7c"
                + "bd35603c709c4edc8f975a292682e164f49cae8dcc7672e8a78efcc3e7f6335365c4"
                + "cc81ba2de99121c861cff78281fbaa46ac1c88c42da6a17bcab75e7e72e664df880b"
                + "3331f345c9b71703f73cb7a1b5c9dbb5126bfe35d1d1f1b5b1bd1e9458c7f09ee637"
                + "c29ba21da8ed094054149cd16d8a27637d151cd2b669b669de16089bf1e64864c1db"
                + "54edc049fd0ea10bfb640530be13b675790d567fc202ba9b8df9095680ef00360d66"
                + "83531e7a58f97a98aaf60a5b1a989e817edb0584dc295aac87f8a00c2b9da4ef6c85"
                + "02cbef8b422bb65afe27f762e94bd6b52efb4f92dd698f1c650a18d768687797ece0"
                + "2c8952e8032efaa320677b46f6744f87afdebf1d2063b57f0daac0ed3890e37f73bf"
                + "c10a3496b2ee971874b5c35d7663079845c1f68e7fb5f2c6bbe677a5b75f80fa0f76"
                + "d090c9eeca505bf4cc5534d7c9f9626dcf8c009f1f8add248c9a1921c13ffb038b6c"
                + "fa6afadeb72f19cd97f8997279ae6c69b4a38109836ef2c674eec1aced4e8b7606d6"
                + "da1bb0a1591659a42ce55cc376868b9c7102f6b057d3cf37fa2281c4ab9611e30606"
                + "0926f3f869e30a3ef1f50d5fa7955b3f03f5e5051c2ce15132"));
  }
}
