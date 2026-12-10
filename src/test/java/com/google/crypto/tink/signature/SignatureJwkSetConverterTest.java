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

package com.google.crypto.tink.signature;

import static com.google.common.truth.Truth.assertThat;
import static java.util.Arrays.stream;
import static org.junit.Assert.assertThrows;

import com.google.crypto.tink.AccessesPartialKey;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.PublicKeyVerify;
import com.google.crypto.tink.internal.JsonParser;
import com.google.crypto.tink.internal.Util;
import com.google.crypto.tink.signature.MlDsaParameters.MlDsaInstance;
import com.google.crypto.tink.signature.internal.MlDsaVerifyConscrypt;
import com.google.crypto.tink.signature.internal.testing.EcdsaTestUtil;
import com.google.crypto.tink.signature.internal.testing.Ed25519TestUtil;
import com.google.crypto.tink.signature.internal.testing.MlDsaTestUtil;
import com.google.crypto.tink.signature.internal.testing.RsaSsaPkcs1TestUtil;
import com.google.crypto.tink.signature.internal.testing.RsaSsaPssTestUtil;
import com.google.crypto.tink.signature.internal.testing.SignatureTestVector;
import com.google.crypto.tink.subtle.Base64;
import com.google.crypto.tink.util.Bytes;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.Security;
import java.security.spec.ECPoint;
import java.util.Arrays;
import java.util.stream.Stream;
import org.conscrypt.Conscrypt;
import org.junit.Assume;
import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.experimental.theories.DataPoints;
import org.junit.experimental.theories.FromDataPoints;
import org.junit.experimental.theories.Theories;
import org.junit.experimental.theories.Theory;
import org.junit.runner.RunWith;

@RunWith(Theories.class)
public final class SignatureJwkSetConverterTest {

  @BeforeClass
  public static void setUp() throws Exception {
    if (!Util.isAndroid() && conscryptIsAvailable()) {
      Security.addProvider(Conscrypt.newProvider());
    }
  }

  private static boolean conscryptIsAvailable() {
    try {
      return Conscrypt.isAvailable();
    } catch (Throwable e) {
      return false;
    }
  }

  @Test
  public void convertEcdsaJwkSet() throws Exception {
    KeysetHandle publicHandle = createEs256Keyset();

    String jwkSet = SignatureJwkSetConverter.fromPublicKeysetHandle(publicHandle);
    KeysetHandle importedHandle = SignatureJwkSetConverter.toPublicKeysetHandle(jwkSet);

    assertThat(importedHandle.size()).isEqualTo(1);
    assertThat(importedHandle.getAt(0).getKey().equalsKey(publicHandle.getAt(0).getKey())).isTrue();

    // Verify the exported JWK doesn't have kid
    JsonObject jsonKeyset = JsonParser.parse(jwkSet).getAsJsonObject();
    JsonArray jsonKeys = jsonKeyset.get("keys").getAsJsonArray();
    JsonObject jsonKey = jsonKeys.get(0).getAsJsonObject();
    assertThat(jsonKey.has("kid")).isFalse();
    assertThat(jsonKey.get("alg").getAsString()).isEqualTo("ES256");
    assertThat(jsonKey.get("kty").getAsString()).isEqualTo("EC");
    assertThat(jsonKey.get("crv").getAsString()).isEqualTo("P-256");
  }

  @Test
  public void convertEd25519JwkSet() throws Exception {
    KeysetHandle publicHandle = createEd25519Keyset();

    String jwkSet = SignatureJwkSetConverter.fromPublicKeysetHandle(publicHandle);
    KeysetHandle importedHandle = SignatureJwkSetConverter.toPublicKeysetHandle(jwkSet);

    assertThat(importedHandle.size()).isEqualTo(1);
    assertThat(importedHandle.getAt(0).getKey().equalsKey(publicHandle.getAt(0).getKey())).isTrue();

    JsonObject jsonKeyset = JsonParser.parse(jwkSet).getAsJsonObject();
    JsonArray jsonKeys = jsonKeyset.get("keys").getAsJsonArray();
    JsonObject jsonKey = jsonKeys.get(0).getAsJsonObject();
    assertThat(jsonKey.has("kid")).isFalse();
    assertThat(jsonKey.get("alg").getAsString()).isEqualTo("EdDSA");
    assertThat(jsonKey.get("kty").getAsString()).isEqualTo("OKP");
    assertThat(jsonKey.get("crv").getAsString()).isEqualTo("Ed25519");
  }

  @Test
  public void convertRsaSsaPkcs1JwkSet() throws Exception {
    KeysetHandle publicHandle = createRs256Keyset();

    String jwkSet = SignatureJwkSetConverter.fromPublicKeysetHandle(publicHandle);
    KeysetHandle importedHandle = SignatureJwkSetConverter.toPublicKeysetHandle(jwkSet);

    assertThat(importedHandle.size()).isEqualTo(1);
    assertThat(importedHandle.getAt(0).getKey().equalsKey(publicHandle.getAt(0).getKey())).isTrue();

    JsonObject jsonKeyset = JsonParser.parse(jwkSet).getAsJsonObject();
    JsonArray jsonKeys = jsonKeyset.get("keys").getAsJsonArray();
    JsonObject jsonKey = jsonKeys.get(0).getAsJsonObject();
    assertThat(jsonKey.has("kid")).isFalse();
    assertThat(jsonKey.get("alg").getAsString()).isEqualTo("RS256");
    assertThat(jsonKey.get("kty").getAsString()).isEqualTo("RSA");
  }

  @Test
  public void convertRsaSsaPssJwkSet() throws Exception {
    KeysetHandle publicHandle = createPs256Keyset();

    String jwkSet = SignatureJwkSetConverter.fromPublicKeysetHandle(publicHandle);
    KeysetHandle importedHandle = SignatureJwkSetConverter.toPublicKeysetHandle(jwkSet);

    assertThat(importedHandle.size()).isEqualTo(1);
    assertThat(importedHandle.getAt(0).getKey().equalsKey(publicHandle.getAt(0).getKey())).isTrue();

    JsonObject jsonKeyset = JsonParser.parse(jwkSet).getAsJsonObject();
    JsonArray jsonKeys = jsonKeyset.get("keys").getAsJsonArray();
    JsonObject jsonKey = jsonKeys.get(0).getAsJsonObject();
    assertThat(jsonKey.has("kid")).isFalse();
    assertThat(jsonKey.get("alg").getAsString()).isEqualTo("PS256");
    assertThat(jsonKey.get("kty").getAsString()).isEqualTo("RSA");
  }

  @Test
  public void convertMlDsaJwkSet() throws Exception {
    KeysetHandle publicHandle = createMlDsaKeyset(MlDsaInstance.ML_DSA_44, mlDsa44PublicKey);

    String jwkSet = SignatureJwkSetConverter.fromPublicKeysetHandle(publicHandle);
    KeysetHandle importedHandle = SignatureJwkSetConverter.toPublicKeysetHandle(jwkSet);

    assertThat(importedHandle.size()).isEqualTo(1);
    assertThat(importedHandle.getAt(0).getKey().equalsKey(publicHandle.getAt(0).getKey())).isTrue();

    JsonObject jsonKeyset = JsonParser.parse(jwkSet).getAsJsonObject();
    JsonArray jsonKeys = jsonKeyset.get("keys").getAsJsonArray();
    JsonObject jsonKey = jsonKeys.get(0).getAsJsonObject();
    assertThat(jsonKey.has("kid")).isFalse();
    assertThat(jsonKey.get("alg").getAsString()).isEqualTo("ML-DSA-44");
    assertThat(jsonKey.get("kty").getAsString()).isEqualTo("AKP");
    assertThat(jsonKey.get("pub").getAsString()).isEqualTo(ML_DSA_44_PUB);
  }

  @Test
  public void testExportTinkVariantThrows() throws Exception {
    KeysetHandle privateHandle =
        KeysetHandle.generateNew(
            PredefinedSignatureParameters.ECDSA_P256, SignatureConfig2026.get());
    KeysetHandle publicHandle = privateHandle.getPublicKeysetHandle();

    assertThrows(
        GeneralSecurityException.class, () -> SignatureJwkSetConverter.fromPublicKeysetHandle(publicHandle));
  }

  @Test
  public void withoutKeysField_toPublicKeysetHandleFailsWithGeneralSecurityException()
      throws Exception {
    // Well-formed JSON, but missing the top-level "keys" array entirely. Before the fix, this
    // threw an uncaught NullPointerException instead of the documented GeneralSecurityException,
    // since jsonKeyset.get("keys") returns null for a Gson JsonObject that has no such member.
    String jwksString = "{}";
    assertThrows(
        GeneralSecurityException.class,
        () -> SignatureJwkSetConverter.toPublicKeysetHandle(jwksString));
  }

  @Test
  public void keysFieldIsNotAnArray_toPublicKeysetHandleFailsWithGeneralSecurityException()
      throws Exception {
    // Before the fix, this threw an uncaught IllegalStateException (from
    // JsonElement.getAsJsonArray()) instead of the documented GeneralSecurityException, because
    // the "keys" value is read and converted outside of the method's only try/catch block.
    String jwksString = "{\"keys\":\"not an array\"}";
    assertThrows(
        GeneralSecurityException.class,
        () -> SignatureJwkSetConverter.toPublicKeysetHandle(jwksString));
  }

  @Test
  public void keysArrayContainsNonObjectElement_toPublicKeysetHandleFailsWithGeneralSecurityException()
      throws Exception {
    // Before the fix, this threw an uncaught IllegalStateException (from
    // JsonElement.getAsJsonObject()) instead of the documented GeneralSecurityException.
    String jwksString = "{\"keys\":[\"not an object\"]}";
    assertThrows(
        GeneralSecurityException.class,
        () -> SignatureJwkSetConverter.toPublicKeysetHandle(jwksString));
  }

  @Test
  public void testExportEcdsaDerEncodingThrows() throws Exception {
    // PredefinedSignatureParameters.ECDSA_P256 is TINK variant, but even if we make it RAW,
    // it has DER encoding which should be rejected.
    EcdsaParameters derParams =
        EcdsaParameters.builder()
            .setHashType(EcdsaParameters.HashType.SHA256)
            .setCurveType(EcdsaParameters.CurveType.NIST_P256)
            .setSignatureEncoding(EcdsaParameters.SignatureEncoding.DER)
            .setVariant(EcdsaParameters.Variant.NO_PREFIX)
            .build();
    KeysetHandle privateHandle = KeysetHandle.generateNew(derParams, SignatureConfig2026.get());
    KeysetHandle publicHandle = privateHandle.getPublicKeysetHandle();

    assertThrows(
        GeneralSecurityException.class, () -> SignatureJwkSetConverter.fromPublicKeysetHandle(publicHandle));
  }

  @Test
  public void testImportWithKidIgnoresKidAndImportsAsRaw() throws Exception {
    // Create a valid JWK but add a custom kid to it.
    KeysetHandle privateHandle =
        KeysetHandle.generateNew(
            PredefinedSignatureParameters.ECDSA_P256_IEEE_P1363_WITHOUT_PREFIX,
            SignatureConfig2026.get());
    KeysetHandle publicHandle = privateHandle.getPublicKeysetHandle();
    String jwkSet = SignatureJwkSetConverter.fromPublicKeysetHandle(publicHandle);

    JsonObject jsonKeyset = JsonParser.parse(jwkSet).getAsJsonObject();
    JsonArray jsonKeys = jsonKeyset.get("keys").getAsJsonArray();
    JsonObject jsonKey = jsonKeys.get(0).getAsJsonObject();
    jsonKey.addProperty("kid", "some-custom-kid-string");

    String jwkSetWithKid = jsonKeyset.toString();

    KeysetHandle importedHandle = SignatureJwkSetConverter.toPublicKeysetHandle(jwkSetWithKid);

    assertThat(importedHandle.size()).isEqualTo(1);
    // It should be equal to the original public key (which is RAW / NO_PREFIX)
    assertThat(importedHandle.getAt(0).getKey().equalsKey(publicHandle.getAt(0).getKey())).isTrue();

    // Verify it was imported as NO_PREFIX
    EcdsaPublicKey importedKey = (EcdsaPublicKey) importedHandle.getAt(0).getKey();
    assertThat(importedKey.getParameters().getVariant())
        .isEqualTo(EcdsaParameters.Variant.NO_PREFIX);
  }

  @Test
  public void testImportInvalidJwkThrows() throws Exception {
    String invalidJwkSet =
        "{\"keys\": [{\"kty\": \"EC\", \"alg\": \"ES256\"}]}"; // Missing x, y, crv
    assertThrows(
        GeneralSecurityException.class, () -> SignatureJwkSetConverter.toPublicKeysetHandle(invalidJwkSet));
  }

  @Test
  public void testImportMismatchedHashCurveThrows() throws Exception {
    // alg is ES256 (implies SHA256), but crv is P-384
    String mismatchedJwkSet =
        "{\"keys\": [{\"kty\": \"EC\", \"alg\": \"ES256\", \"crv\": \"P-384\", \"x\": \"fake\","
            + " \"y\": \"fake\"}]}";
    assertThrows(
        GeneralSecurityException.class,
        () -> SignatureJwkSetConverter.toPublicKeysetHandle(mismatchedJwkSet));
  }

  private static boolean isSupportedKeyType(SignatureTestVector testVector) {
    SignaturePublicKey publicKey = testVector.getPrivateKey().getPublicKey();
    return (publicKey instanceof EcdsaPublicKey)
        || (publicKey instanceof Ed25519PublicKey)
        || (publicKey instanceof RsaSsaPkcs1PublicKey)
        || (publicKey instanceof RsaSsaPssPublicKey)
        || (publicKey instanceof MlDsaPublicKey);
  }

  private static KeysetHandle keysetHandleFromPrivateKey(SignaturePrivateKey privateKey)
      throws GeneralSecurityException {
    KeysetHandle.Builder.Entry entry = KeysetHandle.importKey(privateKey).makePrimary();
    Integer id = privateKey.getIdRequirementOrNull();
    if (id == null) {
      entry.withRandomId();
    } else {
      entry.withFixedId(id);
    }
    return KeysetHandle.newBuilder().addEntry(entry).build();
  }

  private static boolean isCompatible(SignatureTestVector testVector) {
    if (!isSupportedKeyType(testVector)) {
      return false;
    }
    SignaturePublicKey publicKey = testVector.getPrivateKey().getPublicKey();

    if (publicKey instanceof EcdsaPublicKey) {
      EcdsaPublicKey key = (EcdsaPublicKey) publicKey;
      if (key.getParameters().getVariant() != EcdsaParameters.Variant.NO_PREFIX
          || key.getParameters().getSignatureEncoding()
              != EcdsaParameters.SignatureEncoding.IEEE_P1363) {
        return false;
      }
      // Enforce standard curve/hash combinations for JWS compatibility
      EcdsaParameters.CurveType curve = key.getParameters().getCurveType();
      EcdsaParameters.HashType hash = key.getParameters().getHashType();
      if (curve.equals(EcdsaParameters.CurveType.NIST_P256)) {
        return hash.equals(EcdsaParameters.HashType.SHA256);
      }
      if (curve.equals(EcdsaParameters.CurveType.NIST_P384)) {
        return hash.equals(EcdsaParameters.HashType.SHA384);
      }
      if (curve.equals(EcdsaParameters.CurveType.NIST_P521)) {
        return hash.equals(EcdsaParameters.HashType.SHA512);
      }
      return false;
    }
    if (publicKey instanceof Ed25519PublicKey) {
      Ed25519PublicKey key = (Ed25519PublicKey) publicKey;
      return key.getParameters().getVariant() == Ed25519Parameters.Variant.NO_PREFIX;
    }
    if (publicKey instanceof RsaSsaPkcs1PublicKey) {
      RsaSsaPkcs1PublicKey key = (RsaSsaPkcs1PublicKey) publicKey;
      return key.getParameters().getVariant() == RsaSsaPkcs1Parameters.Variant.NO_PREFIX;
    }
    if (publicKey instanceof RsaSsaPssPublicKey) {
      RsaSsaPssPublicKey key = (RsaSsaPssPublicKey) publicKey;
      if (key.getParameters().getVariant() != RsaSsaPssParameters.Variant.NO_PREFIX) {
        return false;
      }
      // Check standard salt length
      int expectedSaltLength;
      RsaSsaPssParameters.HashType hash = key.getParameters().getSigHashType();
      if (hash.equals(RsaSsaPssParameters.HashType.SHA256)) {
        expectedSaltLength = 32;
      } else if (hash.equals(RsaSsaPssParameters.HashType.SHA384)) {
        expectedSaltLength = 48;
      } else if (hash.equals(RsaSsaPssParameters.HashType.SHA512)) {
        expectedSaltLength = 64;
      } else {
        return false;
      }
      return key.getParameters().getSaltLengthBytes() == expectedSaltLength;
    }
    if (publicKey instanceof MlDsaPublicKey) {
      MlDsaPublicKey key = (MlDsaPublicKey) publicKey;
      return key.getParameters().getVariant() == MlDsaParameters.Variant.NO_PREFIX;
    }
    return false;
  }

  @Theory
  public void convertThenVerifyWithCompatibleTestVector(
      @FromDataPoints("signatureTests") SignatureTestVector testVector) throws Exception {
    Assume.assumeTrue(isCompatible(testVector));

    SignaturePrivateKey privateKey = testVector.getPrivateKey();
    KeysetHandle privateHandle = keysetHandleFromPrivateKey(privateKey);
    KeysetHandle publicHandle = privateHandle.getPublicKeysetHandle();

    String jwkSet = SignatureJwkSetConverter.fromPublicKeysetHandle(publicHandle);
    KeysetHandle importedHandle = SignatureJwkSetConverter.toPublicKeysetHandle(jwkSet);

    assertThat(importedHandle.size()).isEqualTo(1);
    assertThat(importedHandle.getAt(0).getKey().equalsKey(publicHandle.getAt(0).getKey()))
        .isTrue();

    // Also verify the signature in the test vector using the imported key
    if (!(importedHandle.getAt(0).getKey() instanceof MlDsaPublicKey)
        || MlDsaVerifyConscrypt.isSupported()) {
      PublicKeyVerify verifier =
          importedHandle.getPrimitive(SignatureConfig2026.get(), PublicKeyVerify.class);
      verifier.verify(testVector.getSignature(), testVector.getMessage());
    }
  }

  @Theory
  public void convertWithIncompatibleTestVectorThrows(
      @FromDataPoints("signatureTests") SignatureTestVector testVector) throws Exception {
    Assume.assumeFalse(isCompatible(testVector));

    SignaturePrivateKey privateKey = testVector.getPrivateKey();
    KeysetHandle privateHandle = keysetHandleFromPrivateKey(privateKey);
    KeysetHandle publicHandle = privateHandle.getPublicKeysetHandle();

    assertThrows(
        GeneralSecurityException.class,
        () -> SignatureJwkSetConverter.fromPublicKeysetHandle(publicHandle));
  }

  // Includes both compatible (NO_PREFIX) and incompatible (e.g. TINK, NO_PREFIX_WITH_PREHASH_ID)
  // variants so convertWithIncompatibleTestVectorThrows verifies that incompatible ones throw.
  @DataPoints("signatureTests")
  public static final SignatureTestVector[] signatureTestVectors =
      Stream.of(
              stream(EcdsaTestUtil.createEcdsaTestVectors()),
              stream(RsaSsaPssTestUtil.createRsaPssTestVectors()),
              stream(RsaSsaPkcs1TestUtil.createRsaSsaPkcs1TestVectors()),
              stream(Ed25519TestUtil.createEd25519TestVectors()),
              Stream.of(
                      MlDsaParameters.create(
                          MlDsaInstance.ML_DSA_44, MlDsaParameters.Variant.NO_PREFIX),
                      MlDsaParameters.create(MlDsaInstance.ML_DSA_44, MlDsaParameters.Variant.TINK),
                      MlDsaParameters.create(
                          MlDsaInstance.ML_DSA_44,
                          MlDsaParameters.Variant.NO_PREFIX_WITH_PREHASH_ID),
                      MlDsaParameters.create(
                          MlDsaInstance.ML_DSA_65, MlDsaParameters.Variant.NO_PREFIX),
                      MlDsaParameters.create(MlDsaInstance.ML_DSA_65, MlDsaParameters.Variant.TINK),
                      MlDsaParameters.create(
                          MlDsaInstance.ML_DSA_65,
                          MlDsaParameters.Variant.NO_PREFIX_WITH_PREHASH_ID),
                      MlDsaParameters.create(
                          MlDsaInstance.ML_DSA_87, MlDsaParameters.Variant.NO_PREFIX),
                      MlDsaParameters.create(MlDsaInstance.ML_DSA_87, MlDsaParameters.Variant.TINK),
                      MlDsaParameters.create(
                          MlDsaInstance.ML_DSA_87,
                          MlDsaParameters.Variant.NO_PREFIX_WITH_PREHASH_ID))
                  .map(MlDsaTestUtil::getMlDsaValidSignatureTestVector))
          .flatMap(s -> s)
          .toArray(SignatureTestVector[]::new);

  private static final String ES256_JWK_SET =
      "{\"keys\":[{"
          + "\"kty\":\"EC\","
          + "\"crv\":\"P-256\","
          + "\"x\":\"EM8jrqGMse-PGZQnafIcgEOZ061DiA-y9aBhiBnSDKA\","
          + "\"y\":\"UxCtK0wAqQG_e5vpr7SSgJNKt5h4z3FGZtAuBLng1uE\","
          + "\"use\":\"sig\",\"alg\":\"ES256\",\"key_ops\":[\"verify\"]}]}";

  private static final String ED25519_JWK_SET =
      "{\"keys\":[{"
          + "\"kty\":\"OKP\","
          + "\"crv\":\"Ed25519\","
          + "\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\","
          + "\"use\":\"sig\",\"alg\":\"EdDSA\",\"key_ops\":[\"verify\"]}]}";

  private static final String ES384_JWK_SET =
      "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-384\","
          + "\"x\":\"0o71ooaChpq-J5Q7iPypL7j7xGa_geG1NDLl0EF4MjTBgKRZtok3qLb-ywkrBt5k\","
          + "\"y\":\"QcgwbHjBr5jzJ4lBYyJKm6Sk8zuM_0aprKRlBDYZj80uD-f34Em2e2C8WEbmBYtO\","
          + "\"use\":\"sig\",\"alg\":\"ES384\",\"key_ops\":[\"verify\"]}]}";

  private static final String ES512_JWK_SET =
      "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-521\","
          + "\"x\":\"ARXefB5F6PpnX9o9OoKRzW1CVrl5Ujrz6p_BHWQH_BcK5gIHmi1quGiZS3rgVqH_xON_RYkcxnIWvzpFSK2JFCbV\","
          + "\"y\":\"ATht_NOX8RcbaEr1MaH-0BFTaepvpTzSfQ04C2P8VCoURB3GeVKk4VQh8O_KLSYfX-58bqEnaZ0G7W9qjHa2ols2\","
          + "\"use\":\"sig\",\"alg\":\"ES512\",\"key_ops\":[\"verify\"]}]}";

  private static final String RS256_JWK_SET =
      "{\"keys\":[{\"kty\":\"RSA\","
          + "\"n\":\"kspk37lGBqXmPPq2CL5KdDeRx7xFiTadpL3jc4nXaqftCtpM6qExfrc2JLaIsnwpwfGMClfe_alIs2"
          + "GrT9fpM8oDeCccvC39DzZhsSFnAELggi3hnWNKRLfSV0UJzBI-5hZ6ifUsv8W8mSHKlsVMmvOfC2P5-l72qTwN"
          + "6Le3hy6CxFp5s9pw011B7J3PU65sty6GI9sehB2B_n7nfiWw9YN5--pfwyoitzoMoVKOOpj7fFq88f8ArpC7kR"
          + "1SBTe20Bt1AmpZDT2Dmfmlb_Q1UFjj_F3C77NCNQ344ZcAEI42HY-uighy5GdKQRHMoTT1OzyDG90ABjggQqDG"
          + "W-zXzw\","
          + "\"e\":\"AQAB\",\"use\":\"sig\",\"alg\":\"RS256\",\"key_ops\":[\"verify\"]}]}";

  private static final String RS384_JWK_SET =
      "{\"keys\":[{\"kty\":\"RSA\","
          + "\"n\":\"nlBY5WD7gVQjNKvrS2whLKzt0Eql72B6haZ17eKifNn4S49eGdBy9RLj_mvHXAbacrngt9fzi0iv_W"
          + "Q57jUmtO1b_wLt5LYk9APsBYjywDCIe-u9UouikP7c3SBqjjQijZ50jgYbMY6cL7s2Gx5lI1vlGX3ZExLVYbNo"
          + "I9VBFAWjSDefd6GugESxXQFnnO3p2GHOKryZLeDH_KzVacTq2_pVXKVH_9_EQzcLB0oYUljZ4vYQ4HCAcwnUZb"
          + "irsRwA0350Dz0Mlj-3-9sSAF8FPA-F_wlIBkPqjJ26b80V5FU4mBTzvYoXGTjkD7-bxH9p28huJSU96P4WdG5P"
          + "YVwI1VEYwGipkUIpMWjJ7dXAtmltHzM9vkUt2bsBe9vyJjmRXyoC6mHSJbSyOm9Dd8BENobcUL9h-aBoxruY-m"
          + "U49kAHzzeAntn8C-vIrxN-X6N2EU9N8t9BF-mwYiBEsY54wx99RbRrY9yICfPBmQJGwXSxNCXBRrbJyxkIVuqv"
          + "ACP5\","
          + "\"e\":\"AQAB\",\"use\":\"sig\",\"alg\":\"RS384\",\"key_ops\":[\"verify\"]}]}";

  private static final String RS512_JWK_SET =
      "{\"keys\":[{\"kty\":\"RSA\","
          + "\"n\":\"kKxZ9IRzF56gh47RXLJzQ6lffcnBmQSwvxUDJ0wHpKZzfAawOn1uidbgEoQ3XWOgtNvi7QeKLE4GjQ"
          + "a5bY0xdRnu8nKjFcsvH-eu1sV8oVoZ984J5mT1mhwU6nt26p4xKyeapMhzYYNvKudQjQJ8SbpVOFpEiJ7j0ECM"
          + "Ud4Q8mCUqWsrXYE8-1CcHjprsIxdot-haCARc72RBj9cLuBIhJNzlFXNmsYh8yoSiEYr_auRvg_kIlNlnlOK_r"
          + "JM_jMXbB6FuWdePrtqZ-ce2TVyARqjZJ0G0vZcPuvOhgS4LM7_Aeal84ZhIcHladSo_g8pK1eUhnRqRXJpsltw"
          + "ux-1XVJeg2a0FQ0BN3Ft25uu5jhfvGWXeTkQOR7LbpbxKTI-vumSy9dmY4UrgAG37N8Xj5_NeqBT51L3qE6tk2"
          + "ZLoO7yjRjhADK5lnbb4iYWWvWd3kqyv0JVlxfDzjAaYtiduEUIdCe45MGk8DpCn9Lnjlunhm4QyQufK8k8UPiB"
          + "bWNEODI8pjTSEjs0wyMqhegBKAvtVEhr029bg3Lv7YjN9FDvx4usuWGc16bXkTqNgCK4KzPG7PwV120r6IVGfl"
          + "fpSkd5rrkzDY01fsP0mW57QCHA67bxqLUECr2dAfNzz6ddS9pqXQyXZWCyWKcvTFsGrr1oECwDOmW-nUIHGklr"
          + "9Q0\","
          + "\"e\":\"AQAB\",\"use\":\"sig\",\"alg\":\"RS512\",\"key_ops\":[\"verify\"]}]}";

  private static final String PS256_JWK_SET =
      "{\"keys\":[{\"kty\":\"RSA\","
          + "\"n\":\"j7Eud2n5G11qsdtjpgGWjW4cAKalSE1atm7d-Cp8biRX9wbmLJRMUvoO2j7Sp9Szx1TMmksY2Ugf_7"
          + "-Nv9fY7vBbmxOiBQVTvikWn0FgPwhFTXTz-9fhGjM6E6sdSOUzjM6nsPulKqOQ8Aed-TLIlgvwuSTF4B5d6QkZ"
          + "WBymq7My6vV-epzWnoLpVDzCHh-c35r81Pyrj6tiTPQzPLN2ixeanclMjx8deNwlak3vwBdMDgwQ63rVCo2eWD"
          + "S_BYK4rG22luSTDVfQVHU1NXlwXEnb_eONFSF6ZbD6JXFMT3uHT4okTOrX4Kd34stbPIUtZFUy3XiSeCGtghBX"
          + "LMf_ge113Q9WDJ-RN1Xa4vgHJCO0-VO-cAugVkiu9UgsPP8o_r7tA2aP_Ps8EHYa1IaZg75vnrMZPvsTH7WG2S"
          + "jSgW9GLLsbNJLFFqLFMwPuZPe8BbgvimPdStXasX_PN6DLKoK2PaT0I-iLK9mRi1Z4OjFbl9KAZXXElhAQTzrE"
          + "I2ad\","
          + "\"e\":\"AQAB\",\"use\":\"sig\",\"alg\":\"PS256\",\"key_ops\":[\"verify\"]}]}";

  private static final String PS384_JWK_SET =
      "{\"keys\":[{\"kty\":\"RSA\","
          + "\"n\":\"v6a0OergWYmY1k6l6vx6Of5-RxCeeQ9jMTXQyvO0GCgMDExxtqVS8S25ehZ5LNDIiGjhE3v2--D7QE"
          + "jnzOC5UqI1ZwPxUBSrOaf5oDbJ9vBc2c7wDyJhRV8UobQSpzunD4kXypVhytjwRdiP61vG0C_eL0x-LijtM_XV"
          + "ee1Y-5mWrypVrB6EHKtdkMx2WIYNpsFOForFrr6JzLbWfDRWoqbCXKYivnw-CSE38ddW1XsrAT76E2Vf-womuwy"
          + "BbkjLaiWvNxNFBTap2IaBLKAni6x7pqYCeu1n9eMUi41oz9QM8xfOvpH-wubc2PjwyTsb1FDTLnhV36tQLTVGd"
          + "QdCDMF2Z8Agrnio3n1SFjSbYgFyVtpCwFKM2Z0zfO7k9jVbYYkzglzkJfp_lQrsuWqe4CVJjFE1H4BxcU7L0j8"
          + "755kGJI08h1b7LPgqJcPgtHjcqbxHFU2yOf7mNGlW7YTnoQBO0StzQUk7kEw3X0-niEwX_L8jqW4YMbxrGdAfk"
          + "TnP\",\"e\":\"AQAB\",\"use\":\"sig\",\"alg\":\"PS384\",\"key_ops\":[\"verify\"]}]}";

  private static final String PS512_JWK_SET =
      "{\"keys\":[{\"kty\":\"RSA\","
          + "\"n\":\"nOUQvBwNRgeI3zlzIhVo4NzFVCsQn9hd2EIclz6cWBRMFr4EX5lXLK0StSIB7EQP4ciHa-vr59sOgM"
          + "FMC2kiXRUXNtl99QhGwH0YjbWeDC50PKEAjH1hhhPgSw2dFcUVs4jbScDrwNn1sQ8rkgSNczvQNpV1MtBhS_CC"
          + "1PxVF88JaejG2zr-unoFlw7xnqxBWMzNrMHZHwqga2vL3inSbvA_RGQjnE2DzQSwZkXthGSwYBjOYbGawMN4on"
          + "kAx_myHMyTg_TLAqG9GUyB0DVelvVoGZG_QJBY2Fp2FlpOQRKeBr6pC7Lk8zZL4GJk264KoOpG8v1t7PveN-ST"
          + "IdTE2D548K-GDOvsvrO4ZhofS_iqN9xLucuU1HkqKUqyLvMxsWum8Zhp7zinFdBnDOgeheOHUgN_iwjupk6u1S"
          + "vt-RWNJsfb2l0jrvzf0cRMbPeLZRmpDwBxBvXWo61u6uaBEVb-ooZ6K5-hx3Rld7wXktjYIZzHqUr39P5yTw28"
          + "b8Y2dPFWR4vwr2_0zBxcDmTRRtQ7vPOtZPD0_LVIXkgbBiLILpycnucWt9Lq9Hc62KFiTQOAuuOxz7ObBegXjn"
          + "FupiZZ9PyzO5WgT9lRpH7U7tzGLAjV-AUpjH6HA1o6bRLKOHFBPS-I9IqAYb_RpF6M_6hCmC2Rz64yYzR3y4vH"
          + "KGM\","
          + "\"e\":\"AQAB\",\"use\":\"sig\",\"alg\":\"PS512\",\"key_ops\":[\"verify\"]}]}";

  private static final String JWK_SET_WITH_TWO_KEYS =
      "{\"keys\":[{"
          + "\"kty\":\"EC\","
          + "\"crv\":\"P-256\","
          + "\"x\":\"EM8jrqGMse-PGZQnafIcgEOZ061DiA-y9aBhiBnSDKA\","
          + "\"y\":\"UxCtK0wAqQG_e5vpr7SSgJNKt5h4z3FGZtAuBLng1uE\","
          + "\"use\":\"sig\",\"alg\":\"ES256\",\"key_ops\":[\"verify\"]},"
          + "{\"kty\":\"RSA\","
          + "\"n\":\"kspk37lGBqXmPPq2CL5KdDeRx7xFiTadpL3jc4nXaqftCtpM6qExfrc2JLaIsnwpwfGMClfe_alIs2"
          + "GrT9fpM8oDeCccvC39DzZhsSFnAELggi3hnWNKRLfSV0UJzBI-5hZ6ifUsv8W8mSHKlsVMmvOfC2P5-l72qTwN"
          + "6Le3hy6CxFp5s9pw011B7J3PU65sty6GI9sehB2B_n7nfiWw9YN5--pfwyoitzoMoVKOOpj7fFq88f8ArpC7kR"
          + "1SBTe20Bt1AmpZDT2Dmfmlb_Q1UFjj_F3C77NCNQ344ZcAEI42HY-uighy5GdKQRHMoTT1OzyDG90ABjggQqDG"
          + "W-zXzw\","
          + "\"e\":\"AQAB\",\"use\":\"sig\",\"alg\":\"RS256\",\"key_ops\":[\"verify\"]}]}";

  private static final byte[] mlDsa44PublicKey = createMlDsaPublicKeyBytes(1312);
  private static final byte[] mlDsa65PublicKey = createMlDsaPublicKeyBytes(1952);
  private static final byte[] mlDsa87PublicKey = createMlDsaPublicKeyBytes(2592);

  // Golden base64url encodings for mlDsa{44,65,87}PublicKey.
  private static final String ML_DSA_44_PUB =
      "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-"
          + "P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9"
          + "fn-AgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6ChoqOkpaanqKmqq6ytrq-wsbKztLW2t7i5uru8"
          + "vb6_wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t_g4eLj5OXm5-jp6uvs7e7v8PHy8_T19vf4-fr7"
          + "_P3-_wABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6"
          + "Ozw9Pj9AQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVpbXF1eX2BhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5"
          + "ent8fX5_gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp-goaKjpKWmp6ipqqusra6vsLGys7S1tre4"
          + "ubq7vL2-v8DBwsPExcbHyMnKy8zNzs_Q0dLT1NXW19jZ2tvc3d7f4OHi4-Tl5ufo6err7O3u7_Dx8vP09fb3"
          + "-Pn6-_z9_v8AAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2"
          + "Nzg5Ojs8PT4_QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9gYWJjZGVmZ2hpamtsbW5vcHFyc3R1"
          + "dnd4eXp7fH1-f4CBgoOEhYaHiImKi4yNjo-QkZKTlJWWl5iZmpucnZ6foKGio6SlpqeoqaqrrK2ur7CxsrO0"
          + "tba3uLm6u7y9vr_AwcLDxMXGx8jJysvMzc7P0NHS09TV1tfY2drb3N3e3-Dh4uPk5ebn6Onq6-zt7u_w8fLz"
          + "9PX29_j5-vv8_f7_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEy"
          + "MzQ1Njc4OTo7PD0-P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3Bx"
          + "cnN0dXZ3eHl6e3x9fn-AgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6ChoqOkpaanqKmqq6ytrq-w"
          + "sbKztLW2t7i5uru8vb6_wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t_g4eLj5OXm5-jp6uvs7e7v"
          + "8PHy8_T19vf4-fr7_P3-_wABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0u"
          + "LzAxMjM0NTY3ODk6Ozw9Pj9AQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVpbXF1eX2BhYmNkZWZnaGlqa2xt"
          + "bm9wcXJzdHV2d3h5ent8fX5_gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp-goaKjpKWmp6ipqqus"
          + "ra6vsLGys7S1tre4ubq7vL2-v8DBwsPExcbHyMnKy8zNzs_Q0dLT1NXW19jZ2tvc3d7f4OHi4-Tl5ufo6err"
          + "7O3u7_Dx8vP09fb3-Pn6-_z9_v8AAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHw";

  private static final String ML_DSA_65_PUB =
      "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-"
          + "P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9"
          + "fn-AgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6ChoqOkpaanqKmqq6ytrq-wsbKztLW2t7i5uru8"
          + "vb6_wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t_g4eLj5OXm5-jp6uvs7e7v8PHy8_T19vf4-fr7"
          + "_P3-_wABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6"
          + "Ozw9Pj9AQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVpbXF1eX2BhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5"
          + "ent8fX5_gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp-goaKjpKWmp6ipqqusra6vsLGys7S1tre4"
          + "ubq7vL2-v8DBwsPExcbHyMnKy8zNzs_Q0dLT1NXW19jZ2tvc3d7f4OHi4-Tl5ufo6err7O3u7_Dx8vP09fb3"
          + "-Pn6-_z9_v8AAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2"
          + "Nzg5Ojs8PT4_QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9gYWJjZGVmZ2hpamtsbW5vcHFyc3R1"
          + "dnd4eXp7fH1-f4CBgoOEhYaHiImKi4yNjo-QkZKTlJWWl5iZmpucnZ6foKGio6SlpqeoqaqrrK2ur7CxsrO0"
          + "tba3uLm6u7y9vr_AwcLDxMXGx8jJysvMzc7P0NHS09TV1tfY2drb3N3e3-Dh4uPk5ebn6Onq6-zt7u_w8fLz"
          + "9PX29_j5-vv8_f7_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEy"
          + "MzQ1Njc4OTo7PD0-P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3Bx"
          + "cnN0dXZ3eHl6e3x9fn-AgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6ChoqOkpaanqKmqq6ytrq-w"
          + "sbKztLW2t7i5uru8vb6_wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t_g4eLj5OXm5-jp6uvs7e7v"
          + "8PHy8_T19vf4-fr7_P3-_wABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0u"
          + "LzAxMjM0NTY3ODk6Ozw9Pj9AQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVpbXF1eX2BhYmNkZWZnaGlqa2xt"
          + "bm9wcXJzdHV2d3h5ent8fX5_gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp-goaKjpKWmp6ipqqus"
          + "ra6vsLGys7S1tre4ubq7vL2-v8DBwsPExcbHyMnKy8zNzs_Q0dLT1NXW19jZ2tvc3d7f4OHi4-Tl5ufo6err"
          + "7O3u7_Dx8vP09fb3-Pn6-_z9_v8AAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkq"
          + "KywtLi8wMTIzNDU2Nzg5Ojs8PT4_QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9gYWJjZGVmZ2hp"
          + "amtsbW5vcHFyc3R1dnd4eXp7fH1-f4CBgoOEhYaHiImKi4yNjo-QkZKTlJWWl5iZmpucnZ6foKGio6Slpqeo"
          + "qaqrrK2ur7CxsrO0tba3uLm6u7y9vr_AwcLDxMXGx8jJysvMzc7P0NHS09TV1tfY2drb3N3e3-Dh4uPk5ebn"
          + "6Onq6-zt7u_w8fLz9PX29_j5-vv8_f7_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUm"
          + "JygpKissLS4vMDEyMzQ1Njc4OTo7PD0-P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2Rl"
          + "ZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn-AgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6ChoqOk"
          + "paanqKmqq6ytrq-wsbKztLW2t7i5uru8vb6_wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t_g4eLj"
          + "5OXm5-jp6uvs7e7v8PHy8_T19vf4-fr7_P3-_wABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEi"
          + "IyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj9AQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVpbXF1eX2Bh"
          + "YmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ent8fX5_gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8";

  private static final String ML_DSA_87_PUB =
      "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-"
          + "P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9"
          + "fn-AgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6ChoqOkpaanqKmqq6ytrq-wsbKztLW2t7i5uru8"
          + "vb6_wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t_g4eLj5OXm5-jp6uvs7e7v8PHy8_T19vf4-fr7"
          + "_P3-_wABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6"
          + "Ozw9Pj9AQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVpbXF1eX2BhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5"
          + "ent8fX5_gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp-goaKjpKWmp6ipqqusra6vsLGys7S1tre4"
          + "ubq7vL2-v8DBwsPExcbHyMnKy8zNzs_Q0dLT1NXW19jZ2tvc3d7f4OHi4-Tl5ufo6err7O3u7_Dx8vP09fb3"
          + "-Pn6-_z9_v8AAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2"
          + "Nzg5Ojs8PT4_QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9gYWJjZGVmZ2hpamtsbW5vcHFyc3R1"
          + "dnd4eXp7fH1-f4CBgoOEhYaHiImKi4yNjo-QkZKTlJWWl5iZmpucnZ6foKGio6SlpqeoqaqrrK2ur7CxsrO0"
          + "tba3uLm6u7y9vr_AwcLDxMXGx8jJysvMzc7P0NHS09TV1tfY2drb3N3e3-Dh4uPk5ebn6Onq6-zt7u_w8fLz"
          + "9PX29_j5-vv8_f7_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEy"
          + "MzQ1Njc4OTo7PD0-P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3Bx"
          + "cnN0dXZ3eHl6e3x9fn-AgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6ChoqOkpaanqKmqq6ytrq-w"
          + "sbKztLW2t7i5uru8vb6_wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t_g4eLj5OXm5-jp6uvs7e7v"
          + "8PHy8_T19vf4-fr7_P3-_wABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0u"
          + "LzAxMjM0NTY3ODk6Ozw9Pj9AQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVpbXF1eX2BhYmNkZWZnaGlqa2xt"
          + "bm9wcXJzdHV2d3h5ent8fX5_gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp-goaKjpKWmp6ipqqus"
          + "ra6vsLGys7S1tre4ubq7vL2-v8DBwsPExcbHyMnKy8zNzs_Q0dLT1NXW19jZ2tvc3d7f4OHi4-Tl5ufo6err"
          + "7O3u7_Dx8vP09fb3-Pn6-_z9_v8AAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkq"
          + "KywtLi8wMTIzNDU2Nzg5Ojs8PT4_QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9gYWJjZGVmZ2hp"
          + "amtsbW5vcHFyc3R1dnd4eXp7fH1-f4CBgoOEhYaHiImKi4yNjo-QkZKTlJWWl5iZmpucnZ6foKGio6Slpqeo"
          + "qaqrrK2ur7CxsrO0tba3uLm6u7y9vr_AwcLDxMXGx8jJysvMzc7P0NHS09TV1tfY2drb3N3e3-Dh4uPk5ebn"
          + "6Onq6-zt7u_w8fLz9PX29_j5-vv8_f7_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUm"
          + "JygpKissLS4vMDEyMzQ1Njc4OTo7PD0-P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2Rl"
          + "ZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn-AgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6ChoqOk"
          + "paanqKmqq6ytrq-wsbKztLW2t7i5uru8vb6_wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t_g4eLj"
          + "5OXm5-jp6uvs7e7v8PHy8_T19vf4-fr7_P3-_wABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEi"
          + "IyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj9AQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVpbXF1eX2Bh"
          + "YmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ent8fX5_gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp-g"
          + "oaKjpKWmp6ipqqusra6vsLGys7S1tre4ubq7vL2-v8DBwsPExcbHyMnKy8zNzs_Q0dLT1NXW19jZ2tvc3d7f"
          + "4OHi4-Tl5ufo6err7O3u7_Dx8vP09fb3-Pn6-_z9_v8AAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0e"
          + "HyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4_QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xd"
          + "Xl9gYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1-f4CBgoOEhYaHiImKi4yNjo-QkZKTlJWWl5iZmpuc"
          + "nZ6foKGio6SlpqeoqaqrrK2ur7CxsrO0tba3uLm6u7y9vr_AwcLDxMXGx8jJysvMzc7P0NHS09TV1tfY2drb"
          + "3N3e3-Dh4uPk5ebn6Onq6-zt7u_w8fLz9PX29_j5-vv8_f7_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBka"
          + "GxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZ"
          + "WltcXV5fYGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn-AgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeY"
          + "mZqbnJ2en6ChoqOkpaanqKmqq6ytrq-wsbKztLW2t7i5uru8vb6_wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX"
          + "2Nna29zd3t_g4eLj5OXm5-jp6uvs7e7v8PHy8_T19vf4-fr7_P3-_wABAgMEBQYHCAkKCwwNDg8QERITFBUW"
          + "FxgZGhscHR4f";

  private static final String ML_DSA_44_JWK_SET = createMlDsaJwkSet("ML-DSA-44", ML_DSA_44_PUB);
  private static final String ML_DSA_65_JWK_SET = createMlDsaJwkSet("ML-DSA-65", ML_DSA_65_PUB);
  private static final String ML_DSA_87_JWK_SET = createMlDsaJwkSet("ML-DSA-87", ML_DSA_87_PUB);

  private static void assertEqualJwkSets(String jwkSet1, String jwkSet2) throws Exception {
    JsonObject parsedjwkSet1 = JsonParser.parse(jwkSet1).getAsJsonObject();
    JsonObject parsedjwkSet2 = JsonParser.parse(jwkSet2).getAsJsonObject();
    JsonArray keys1 = parsedjwkSet1.remove("keys").getAsJsonArray();
    JsonArray keys2 = parsedjwkSet2.remove("keys").getAsJsonArray();
    assertThat(keys1).containsExactlyElementsIn(keys2);
    assertThat(parsedjwkSet1).isEqualTo(parsedjwkSet2);
  }

  private static class KeysetAndJwkSet {
    final KeysetHandle keysetHandle;
    final String jwkSet;

    KeysetAndJwkSet(KeysetHandle keysetHandle, String jwkSet) {
      this.keysetHandle = keysetHandle;
      this.jwkSet = jwkSet;
    }
  }

  @DataPoints("signatureTestCases")
  public static KeysetAndJwkSet[] signatureTestCases() throws Exception {
    return new KeysetAndJwkSet[] {
      new KeysetAndJwkSet(createEs256Keyset(), ES256_JWK_SET),
      new KeysetAndJwkSet(createEs384Keyset(), ES384_JWK_SET),
      new KeysetAndJwkSet(createEs512Keyset(), ES512_JWK_SET),
      new KeysetAndJwkSet(createEd25519Keyset(), ED25519_JWK_SET),
      new KeysetAndJwkSet(createRs256Keyset(), RS256_JWK_SET),
      new KeysetAndJwkSet(createRs384Keyset(), RS384_JWK_SET),
      new KeysetAndJwkSet(createRs512Keyset(), RS512_JWK_SET),
      new KeysetAndJwkSet(createPs256Keyset(), PS256_JWK_SET),
      new KeysetAndJwkSet(createPs384Keyset(), PS384_JWK_SET),
      new KeysetAndJwkSet(createPs512Keyset(), PS512_JWK_SET),
      new KeysetAndJwkSet(
          createMlDsaKeyset(MlDsaInstance.ML_DSA_44, mlDsa44PublicKey), ML_DSA_44_JWK_SET),
      new KeysetAndJwkSet(
          createMlDsaKeyset(MlDsaInstance.ML_DSA_65, mlDsa65PublicKey), ML_DSA_65_JWK_SET),
      new KeysetAndJwkSet(
          createMlDsaKeyset(MlDsaInstance.ML_DSA_87, mlDsa87PublicKey), ML_DSA_87_JWK_SET),
      new KeysetAndJwkSet(createKeysetWithTwoKeys(), JWK_SET_WITH_TWO_KEYS),
    };
  }

  @Theory
  @AccessesPartialKey
  public void convertKeyset_success(
      @FromDataPoints("signatureTestCases") KeysetAndJwkSet testCase) throws Exception {
    String jwkSet = SignatureJwkSetConverter.fromPublicKeysetHandle(testCase.keysetHandle);
    assertEqualJwkSets(jwkSet, testCase.jwkSet);
  }

  @Theory
  public void toPublicKeysetHandle_fromPublicKeysetHandle_success(
      @FromDataPoints("signatureTestCases") KeysetAndJwkSet testCase) throws Exception {
    assertEqualJwkSets(
        SignatureJwkSetConverter.fromPublicKeysetHandle(
            SignatureJwkSetConverter.toPublicKeysetHandle(testCase.jwkSet)),
        testCase.jwkSet);
  }

  @Theory
  public void toPublicKeysetHandle_isImportedAsExpected(
      @FromDataPoints("signatureTestCases") KeysetAndJwkSet testCase) throws Exception {
    KeysetHandle converted = SignatureJwkSetConverter.toPublicKeysetHandle(testCase.jwkSet);
    assertThat(converted.size()).isEqualTo(testCase.keysetHandle.size());
    for (int i = 0; i < converted.size(); i++) {
      assertThat(converted.getAt(i).getKey().equalsKey(testCase.keysetHandle.getAt(i).getKey()))
          .isTrue();
    }
  }

  private static KeysetHandle createEs256Keyset() throws Exception {
    EcdsaPublicKey key =
        EcdsaPublicKey.builder()
            .setParameters(
                EcdsaParameters.builder()
                    .setHashType(EcdsaParameters.HashType.SHA256)
                    .setCurveType(EcdsaParameters.CurveType.NIST_P256)
                    .setSignatureEncoding(EcdsaParameters.SignatureEncoding.IEEE_P1363)
                    .setVariant(EcdsaParameters.Variant.NO_PREFIX)
                    .build())
            .setPublicPoint(
                new ECPoint(
                    new BigInteger(
                        1, Base64.urlSafeDecode("EM8jrqGMse-PGZQnafIcgEOZ061DiA-y9aBhiBnSDKA")),
                    new BigInteger(
                        1, Base64.urlSafeDecode("UxCtK0wAqQG_e5vpr7SSgJNKt5h4z3FGZtAuBLng1uE"))))
            .build();
    return KeysetHandle.newBuilder()
        .addEntry(KeysetHandle.importKey(key).withFixedId(282600252).makePrimary())
        .build();
  }

  private static KeysetHandle createEs384Keyset() throws Exception {
    EcdsaPublicKey key =
        EcdsaPublicKey.builder()
            .setParameters(
                EcdsaParameters.builder()
                    .setHashType(EcdsaParameters.HashType.SHA384)
                    .setCurveType(EcdsaParameters.CurveType.NIST_P384)
                    .setSignatureEncoding(EcdsaParameters.SignatureEncoding.IEEE_P1363)
                    .setVariant(EcdsaParameters.Variant.NO_PREFIX)
                    .build())
            .setPublicPoint(
                new ECPoint(
                    new BigInteger(
                        1,
                        Base64.urlSafeDecode(
                            "0o71ooaChpq-J5Q7iPypL7j7xGa_geG1NDLl0EF4MjTBgKRZtok3qLb-ywkrBt5k")),
                    new BigInteger(
                        1,
                        Base64.urlSafeDecode(
                            "QcgwbHjBr5jzJ4lBYyJKm6Sk8zuM_0aprKRlBDYZj80uD-f34Em2e2C8WEbmBYtO"))))
            .build();
    return KeysetHandle.newBuilder()
        .addEntry(KeysetHandle.importKey(key).withFixedId(456087424).makePrimary())
        .build();
  }

  private static KeysetHandle createEs512Keyset() throws Exception {
    EcdsaPublicKey key =
        EcdsaPublicKey.builder()
            .setParameters(
                EcdsaParameters.builder()
                    .setHashType(EcdsaParameters.HashType.SHA512)
                    .setCurveType(EcdsaParameters.CurveType.NIST_P521)
                    .setSignatureEncoding(EcdsaParameters.SignatureEncoding.IEEE_P1363)
                    .setVariant(EcdsaParameters.Variant.NO_PREFIX)
                    .build())
            .setPublicPoint(
                new ECPoint(
                    new BigInteger(
                        1,
                        Base64.urlSafeDecode(
                            "ARXefB5F6PpnX9o9OoKRzW1CVrl5Ujrz6p_BHWQH_BcK5gIHmi1quGiZS3rgVqH_xON_RYkcxnIWvzpFSK2JFCbV")),
                    new BigInteger(
                        1,
                        Base64.urlSafeDecode(
                            "ATht_NOX8RcbaEr1MaH-0BFTaepvpTzSfQ04C2P8VCoURB3GeVKk4VQh8O_KLSYfX-58bqEnaZ0G7W9qjHa2ols2"))))
            .build();
    return KeysetHandle.newBuilder()
        .addEntry(KeysetHandle.importKey(key).withFixedId(1570200439).makePrimary())
        .build();
  }

  private static KeysetHandle createRs256Keyset() throws Exception {
    BigInteger modulus =
        new BigInteger(
            1,
            Base64.urlSafeDecode(
                "kspk37lGBqXmPPq2CL5KdDeRx7xFiTadpL3jc4nXaqftCtpM6qExfrc2JLaIsnwpwfGMClfe_alIs2GrT9fpM8oDeCccvC39DzZhsSFnAELggi3hnWNKRLfSV0UJzBI-5hZ6ifUsv8W8mSHKlsVMmvOfC2P5-l72qTwN6Le3hy6CxFp5s9pw011B7J3PU65sty6GI9sehB2B_n7nfiWw9YN5--pfwyoitzoMoVKOOpj7fFq88f8ArpC7kR1SBTe20Bt1AmpZDT2Dmfmlb_Q1UFjj_F3C77NCNQ344ZcAEI42HY-uighy5GdKQRHMoTT1OzyDG90ABjggQqDGW-zXzw"));
    RsaSsaPkcs1PublicKey key =
        RsaSsaPkcs1PublicKey.builder()
            .setParameters(
                RsaSsaPkcs1Parameters.builder()
                    .setModulusSizeBits(modulus.bitLength())
                    .setPublicExponent(new BigInteger(1, Base64.urlSafeDecode("AQAB")))
                    .setHashType(RsaSsaPkcs1Parameters.HashType.SHA256)
                    .setVariant(RsaSsaPkcs1Parameters.Variant.NO_PREFIX)
                    .build())
            .setModulus(modulus)
            .build();
    return KeysetHandle.newBuilder()
        .addEntry(KeysetHandle.importKey(key).withFixedId(482168993).makePrimary())
        .build();
  }

  private static KeysetHandle createRs384Keyset() throws Exception {
    BigInteger modulus =
        new BigInteger(
            1,
            Base64.urlSafeDecode(
                "nlBY5WD7gVQjNKvrS2whLKzt0Eql72B6haZ17eKifNn4S49eGdBy9RLj_mvHXAbacrngt9fzi0iv_WQ57jUmtO1b_wLt5LYk9APsBYjywDCIe-u9UouikP7c3SBqjjQijZ50jgYbMY6cL7s2Gx5lI1vlGX3ZExLVYbNoI9VBFAWjSDefd6GugESxXQFnnO3p2GHOKryZLeDH_KzVacTq2_pVXKVH_9_EQzcLB0oYUljZ4vYQ4HCAcwnUZbirsRwA0350Dz0Mlj-3-9sSAF8FPA-F_wlIBkPqjJ26b80V5FU4mBTzvYoXGTjkD7-bxH9p28huJSU96P4WdG5PYVwI1VEYwGipkUIpMWjJ7dXAtmltHzM9vkUt2bsBe9vyJjmRXyoC6mHSJbSyOm9Dd8BENobcUL9h-aBoxruY-mU49kAHzzeAntn8C-vIrxN-X6N2EU9N8t9BF-mwYiBEsY54wx99RbRrY9yICfPBmQJGwXSxNCXBRrbJyxkIVuqvACP5"));
    RsaSsaPkcs1PublicKey key =
        RsaSsaPkcs1PublicKey.builder()
            .setParameters(
                RsaSsaPkcs1Parameters.builder()
                    .setModulusSizeBits(modulus.bitLength())
                    .setPublicExponent(new BigInteger(1, Base64.urlSafeDecode("AQAB")))
                    .setHashType(RsaSsaPkcs1Parameters.HashType.SHA384)
                    .setVariant(RsaSsaPkcs1Parameters.Variant.NO_PREFIX)
                    .build())
            .setModulus(modulus)
            .build();
    return KeysetHandle.newBuilder()
        .addEntry(KeysetHandle.importKey(key).withFixedId(333504275).makePrimary())
        .build();
  }

  private static KeysetHandle createRs512Keyset() throws Exception {
    BigInteger modulus =
        new BigInteger(
            1,
            Base64.urlSafeDecode(
                "kKxZ9IRzF56gh47RXLJzQ6lffcnBmQSwvxUDJ0wHpKZzfAawOn1uidbgEoQ3XWOgtNvi7QeKLE4GjQa5bY0xdRnu8nKjFcsvH-eu1sV8oVoZ984J5mT1mhwU6nt26p4xKyeapMhzYYNvKudQjQJ8SbpVOFpEiJ7j0ECMUd4Q8mCUqWsrXYE8-1CcHjprsIxdot-haCARc72RBj9cLuBIhJNzlFXNmsYh8yoSiEYr_auRvg_kIlNlnlOK_rJM_jMXbB6FuWdePrtqZ-ce2TVyARqjZJ0G0vZcPuvOhgS4LM7_Aeal84ZhIcHladSo_g8pK1eUhnRqRXJpsltwux-1XVJeg2a0FQ0BN3Ft25uu5jhfvGWXeTkQOR7LbpbxKTI-vumSy9dmY4UrgAG37N8Xj5_NeqBT51L3qE6tk2ZLoO7yjRjhADK5lnbb4iYWWvWd3kqyv0JVlxfDzjAaYtiduEUIdCe45MGk8DpCn9Lnjlunhm4QyQufK8k8UPiBbWNEODI8pjTSEjs0wyMqhegBKAvtVEhr029bg3Lv7YjN9FDvx4usuWGc16bXkTqNgCK4KzPG7PwV120r6IVGflfpSkd5rrkzDY01fsP0mW57QCHA67bxqLUECr2dAfNzz6ddS9pqXQyXZWCyWKcvTFsGrr1oECwDOmW-nUIHGklr9Q0"));
    RsaSsaPkcs1PublicKey key =
        RsaSsaPkcs1PublicKey.builder()
            .setParameters(
                RsaSsaPkcs1Parameters.builder()
                    .setModulusSizeBits(modulus.bitLength())
                    .setPublicExponent(new BigInteger(1, Base64.urlSafeDecode("AQAB")))
                    .setHashType(RsaSsaPkcs1Parameters.HashType.SHA512)
                    .setVariant(RsaSsaPkcs1Parameters.Variant.NO_PREFIX)
                    .build())
            .setModulus(modulus)
            .build();
    return KeysetHandle.newBuilder()
        .addEntry(KeysetHandle.importKey(key).withFixedId(705596479).makePrimary())
        .build();
  }

  private static KeysetHandle createPs256Keyset() throws Exception {
    BigInteger modulus =
        new BigInteger(
            1,
            Base64.urlSafeDecode(
                "j7Eud2n5G11qsdtjpgGWjW4cAKalSE1atm7d-Cp8biRX9wbmLJRMUvoO2j7Sp9Szx1TMmksY2Ugf_7-Nv9fY7vBbmxOiBQVTvikWn0FgPwhFTXTz-9fhGjM6E6sdSOUzjM6nsPulKqOQ8Aed-TLIlgvwuSTF4B5d6QkZWBymq7My6vV-epzWnoLpVDzCHh-c35r81Pyrj6tiTPQzPLN2ixeanclMjx8deNwlak3vwBdMDgwQ63rVCo2eWDS_BYK4rG22luSTDVfQVHU1NXlwXEnb_eONFSF6ZbD6JXFMT3uHT4okTOrX4Kd34stbPIUtZFUy3XiSeCGtghBXLMf_ge113Q9WDJ-RN1Xa4vgHJCO0-VO-cAugVkiu9UgsPP8o_r7tA2aP_Ps8EHYa1IaZg75vnrMZPvsTH7WG2SjSgW9GLLsbNJLFFqLFMwPuZPe8BbgvimPdStXasX_PN6DLKoK2PaT0I-iLK9mRi1Z4OjFbl9KAZXXElhAQTzrEI2ad"));
    RsaSsaPssPublicKey key =
        RsaSsaPssPublicKey.builder()
            .setParameters(
                RsaSsaPssParameters.builder()
                    .setModulusSizeBits(modulus.bitLength())
                    .setPublicExponent(new BigInteger(1, Base64.urlSafeDecode("AQAB")))
                    .setSigHashType(RsaSsaPssParameters.HashType.SHA256)
                    .setMgf1HashType(RsaSsaPssParameters.HashType.SHA256)
                    .setSaltLengthBytes(32)
                    .setVariant(RsaSsaPssParameters.Variant.NO_PREFIX)
                    .build())
            .setModulus(modulus)
            .build();
    return KeysetHandle.newBuilder()
        .addEntry(KeysetHandle.importKey(key).withFixedId(1508587714).makePrimary())
        .build();
  }

  private static KeysetHandle createPs384Keyset() throws Exception {
    BigInteger modulus =
        new BigInteger(
            1,
            Base64.urlSafeDecode(
                "v6a0OergWYmY1k6l6vx6Of5-RxCeeQ9jMTXQyvO0GCgMDExxtqVS8S25ehZ5LNDIiGjhE3v2--D7QEjnzOC5UqI1ZwPxUBSrOaf5oDbJ9vBc2c7wDyJhRV8UobQSpzunD4kXypVhytjwRdiP61vG0C_eL0x-LijtM_XVee1Y-5mWrypVrB6EHKtdkMx2WIYNpsFOForFrr6JzLbWfDRWoqbCXKYivnw-CSE38ddW1XsrAT76E2Vf-womuwyBbkjLaiWvNxNFBTap2IaBLKAni6x7pqYCeu1n9eMUi41oz9QM8xfOvpH-wubc2PjwyTsb1FDTLnhV36tQLTVGdQdCDMF2Z8Agrnio3n1SFjSbYgFyVtpCwFKM2Z0zfO7k9jVbYYkzglzkJfp_lQrsuWqe4CVJjFE1H4BxcU7L0j8755kGJI08h1b7LPgqJcPgtHjcqbxHFU2yOf7mNGlW7YTnoQBO0StzQUk7kEw3X0-niEwX_L8jqW4YMbxrGdAfkTnP"));
    RsaSsaPssPublicKey key =
        RsaSsaPssPublicKey.builder()
            .setParameters(
                RsaSsaPssParameters.builder()
                    .setModulusSizeBits(modulus.bitLength())
                    .setPublicExponent(new BigInteger(1, Base64.urlSafeDecode("AQAB")))
                    .setSigHashType(RsaSsaPssParameters.HashType.SHA384)
                    .setMgf1HashType(RsaSsaPssParameters.HashType.SHA384)
                    .setSaltLengthBytes(48)
                    .setVariant(RsaSsaPssParameters.Variant.NO_PREFIX)
                    .build())
            .setModulus(modulus)
            .build();
    return KeysetHandle.newBuilder()
        .addEntry(KeysetHandle.importKey(key).withFixedId(1042230435).makePrimary())
        .build();
  }

  private static KeysetHandle createPs512Keyset() throws Exception {
    BigInteger modulus =
        new BigInteger(
            1,
            Base64.urlSafeDecode(
                "nOUQvBwNRgeI3zlzIhVo4NzFVCsQn9hd2EIclz6cWBRMFr4EX5lXLK0StSIB7EQP4ciHa-vr59sOgMFMC2kiXRUXNtl99QhGwH0YjbWeDC50PKEAjH1hhhPgSw2dFcUVs4jbScDrwNn1sQ8rkgSNczvQNpV1MtBhS_CC1PxVF88JaejG2zr-unoFlw7xnqxBWMzNrMHZHwqga2vL3inSbvA_RGQjnE2DzQSwZkXthGSwYBjOYbGawMN4onkAx_myHMyTg_TLAqG9GUyB0DVelvVoGZG_QJBY2Fp2FlpOQRKeBr6pC7Lk8zZL4GJk264KoOpG8v1t7PveN-STIdTE2D548K-GDOvsvrO4ZhofS_iqN9xLucuU1HkqKUqyLvMxsWum8Zhp7zinFdBnDOgeheOHUgN_iwjupk6u1Svt-RWNJsfb2l0jrvzf0cRMbPeLZRmpDwBxBvXWo61u6uaBEVb-ooZ6K5-hx3Rld7wXktjYIZzHqUr39P5yTw28b8Y2dPFWR4vwr2_0zBxcDmTRRtQ7vPOtZPD0_LVIXkgbBiLILpycnucWt9Lq9Hc62KFiTQOAuuOxz7ObBegXjnFupiZZ9PyzO5WgT9lRpH7U7tzGLAjV-AUpjH6HA1o6bRLKOHFBPS-I9IqAYb_RpF6M_6hCmC2Rz64yYzR3y4vHKGM"));
    RsaSsaPssPublicKey key =
        RsaSsaPssPublicKey.builder()
            .setParameters(
                RsaSsaPssParameters.builder()
                    .setModulusSizeBits(modulus.bitLength())
                    .setPublicExponent(new BigInteger(1, Base64.urlSafeDecode("AQAB")))
                    .setSigHashType(RsaSsaPssParameters.HashType.SHA512)
                    .setMgf1HashType(RsaSsaPssParameters.HashType.SHA512)
                    .setSaltLengthBytes(64)
                    .setVariant(RsaSsaPssParameters.Variant.NO_PREFIX)
                    .build())
            .setModulus(modulus)
            .build();
    return KeysetHandle.newBuilder()
        .addEntry(KeysetHandle.importKey(key).withFixedId(257081135).makePrimary())
        .build();
  }

  private static KeysetHandle createKeysetWithTwoKeys() throws Exception {
    EcdsaPublicKey es256Key =
        EcdsaPublicKey.builder()
            .setParameters(
                EcdsaParameters.builder()
                    .setHashType(EcdsaParameters.HashType.SHA256)
                    .setCurveType(EcdsaParameters.CurveType.NIST_P256)
                    .setSignatureEncoding(EcdsaParameters.SignatureEncoding.IEEE_P1363)
                    .setVariant(EcdsaParameters.Variant.NO_PREFIX)
                    .build())
            .setPublicPoint(
                new ECPoint(
                    new BigInteger(
                        1, Base64.urlSafeDecode("EM8jrqGMse-PGZQnafIcgEOZ061DiA-y9aBhiBnSDKA")),
                    new BigInteger(
                        1, Base64.urlSafeDecode("UxCtK0wAqQG_e5vpr7SSgJNKt5h4z3FGZtAuBLng1uE"))))
            .build();
    BigInteger rs256Modulus =
        new BigInteger(
            1,
            Base64.urlSafeDecode(
                "kspk37lGBqXmPPq2CL5KdDeRx7xFiTadpL3jc4nXaqftCtpM6qExfrc2JLaIsnwpwfGMClfe_alIs2GrT9fpM8oDeCccvC39DzZhsSFnAELggi3hnWNKRLfSV0UJzBI-5hZ6ifUsv8W8mSHKlsVMmvOfC2P5-l72qTwN6Le3hy6CxFp5s9pw011B7J3PU65sty6GI9sehB2B_n7nfiWw9YN5--pfwyoitzoMoVKOOpj7fFq88f8ArpC7kR1SBTe20Bt1AmpZDT2Dmfmlb_Q1UFjj_F3C77NCNQ344ZcAEI42HY-uighy5GdKQRHMoTT1OzyDG90ABjggQqDGW-zXzw"));
    RsaSsaPkcs1PublicKey rs256Key =
        RsaSsaPkcs1PublicKey.builder()
            .setParameters(
                RsaSsaPkcs1Parameters.builder()
                    .setModulusSizeBits(rs256Modulus.bitLength())
                    .setPublicExponent(new BigInteger(1, Base64.urlSafeDecode("AQAB")))
                    .setHashType(RsaSsaPkcs1Parameters.HashType.SHA256)
                    .setVariant(RsaSsaPkcs1Parameters.Variant.NO_PREFIX)
                    .build())
            .setModulus(rs256Modulus)
            .build();
    return KeysetHandle.newBuilder()
        .addEntry(KeysetHandle.importKey(es256Key).withFixedId(282600252).makePrimary())
        .addEntry(KeysetHandle.importKey(rs256Key).withFixedId(482168993))
        .build();
  }

  @AccessesPartialKey
  private static KeysetHandle createEd25519Keyset() throws Exception {
    Ed25519PublicKey key =
        Ed25519PublicKey.create(
            Bytes.copyFrom(
                Base64.urlSafeDecode("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")));
    return KeysetHandle.newBuilder()
        .addEntry(KeysetHandle.importKey(key).withFixedId(123).makePrimary())
        .build();
  }

  private static byte[] createMlDsaPublicKeyBytes(int size) {
    byte[] publicKey = new byte[size];
    for (int i = 0; i < size; i++) {
      publicKey[i] = (byte) i;
    }
    return publicKey;
  }

  private static String createMlDsaJwkSet(String alg, String pub) {
    return "{\"keys\":[{\"kty\":\"AKP\",\"pub\":\""
        + pub
        + "\",\"use\":\"sig\",\"alg\":\""
        + alg
        + "\",\"key_ops\":[\"verify\"]}]}";
  }

  @AccessesPartialKey
  private static KeysetHandle createMlDsaKeyset(MlDsaInstance instance, byte[] publicKey)
      throws Exception {
    MlDsaPublicKey key =
        MlDsaPublicKey.builder()
            .setParameters(MlDsaParameters.create(instance, MlDsaParameters.Variant.NO_PREFIX))
            .setSerializedPublicKey(Bytes.copyFrom(publicKey))
            .build();
    return KeysetHandle.newBuilder()
        .addEntry(KeysetHandle.importKey(key).withFixedId(123).makePrimary())
        .build();
  }

  private static String makeEs256Jwk(String x, String y) {
    return "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\"alg\":\"ES256\",\"use\":\"sig\","
        + "\"key_ops\":[\"verify\"],\"x\":\""
        + x
        + "\",\"y\":\""
        + y
        + "\"}]}";
  }

  // Canonical P-256 coordinates whose x-coordinate has a leading 0x00 byte (32 bytes when decoded).
  private static final String CANONICAL_X = "AGlFjtbwLgtzRDh7dV9sYmW4IWl3ZKA-WghvrQPiCNo";
  private static final String CANONICAL_Y = "QnylBczID8nLBoZZP4geZbG5Vhap3GQ-xRIcuFJCbnU";

  @Test
  public void toPublicKeysetHandle_canonicalCoordinates_success() throws Exception {
    KeysetHandle handle =
        SignatureJwkSetConverter.toPublicKeysetHandle(makeEs256Jwk(CANONICAL_X, CANONICAL_Y));
    assertThat(handle.size()).isEqualTo(1);
    String exported = SignatureJwkSetConverter.fromPublicKeysetHandle(handle);
    JsonObject jsonKey =
        JsonParser.parse(exported)
            .getAsJsonObject()
            .get("keys")
            .getAsJsonArray()
            .get(0)
            .getAsJsonObject();
    assertThat(jsonKey.get("x").getAsString()).isEqualTo(CANONICAL_X);
    assertThat(jsonKey.get("y").getAsString()).isEqualTo(CANONICAL_Y);
  }

  @Test
  public void toPublicKeysetHandle_strippedLeadingXZeroCoordinate_rejected() throws Exception {
    // RFC 7518 §6.2.1.2 mandates that coordinate octet sequences MUST be the full size of an
    // x-coordinate for the curve (32 octets for P-256). Must reject a 31-byte x-coordinate.
    byte[] rawX = Base64.urlSafeDecode(CANONICAL_X);
    assertThat(rawX).hasLength(32);
    assertThat(rawX[0]).isEqualTo((byte) 0);

    byte[] x31 = Arrays.copyOfRange(rawX, 1, rawX.length);
    String x31B64 = Base64.urlSafeEncode(x31);

    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class,
            () -> SignatureJwkSetConverter.toPublicKeysetHandle(makeEs256Jwk(x31B64, CANONICAL_Y)));
    assertThat(e).hasMessageThat().contains("invalid length of x");
  }

  @Test
  public void toPublicKeysetHandle_extraLeadingXZeroCoordinate_rejected() throws Exception {
    // Extra leading 0x00 byte yields 33 bytes for P-256.
    // RFC 7518 §6.2.1.2 requires exactly 32 octets. Must reject a 33-byte x-coordinate.
    byte[] rawX = Base64.urlSafeDecode(CANONICAL_X);
    assertThat(rawX).hasLength(32);

    byte[] x33 = new byte[33];
    System.arraycopy(rawX, 0, x33, 1, rawX.length);
    String x33B64 = Base64.urlSafeEncode(x33);

    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class,
            () -> SignatureJwkSetConverter.toPublicKeysetHandle(makeEs256Jwk(x33B64, CANONICAL_Y)));
    assertThat(e).hasMessageThat().contains("invalid length of x");
  }

  @Test
  public void toPublicKeysetHandle_strippedLeadingYZeroCoordinate_rejected() throws Exception {
    // RFC 7518 §6.2.1.3 mandates that y-coordinate octet sequences MUST be the full size of a
    // y-coordinate for the curve (32 octets for P-256). Must reject a 31-byte y-coordinate.
    byte[] rawY = Base64.urlSafeDecode(CANONICAL_Y);
    assertThat(rawY).hasLength(32);

    byte[] y31 = Arrays.copyOfRange(rawY, 1, rawY.length);
    String y31B64 = Base64.urlSafeEncode(y31);

    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class,
            () -> SignatureJwkSetConverter.toPublicKeysetHandle(makeEs256Jwk(CANONICAL_X, y31B64)));
    assertThat(e).hasMessageThat().contains("invalid length of y");
  }

  @Test
  public void toPublicKeysetHandle_extraLeadingYZeroCoordinate_rejected() throws Exception {
    // Extra leading 0x00 byte yields 33 bytes for P-256.
    // RFC 7518 §6.2.1.3 requires exactly 32 octets. Must reject a 33-byte y-coordinate.
    byte[] rawY = Base64.urlSafeDecode(CANONICAL_Y);
    assertThat(rawY).hasLength(32);

    byte[] y33 = new byte[33];
    System.arraycopy(rawY, 0, y33, 1, rawY.length);
    String y33B64 = Base64.urlSafeEncode(y33);

    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class,
            () -> SignatureJwkSetConverter.toPublicKeysetHandle(makeEs256Jwk(CANONICAL_X, y33B64)));
    assertThat(e).hasMessageThat().contains("invalid length of y");
  }

  @Test
  public void toPublicKeysetHandle_missingOrInvalidKeysArray_throwsGeneralSecurityException()
      throws Exception {
    GeneralSecurityException e1 =
        assertThrows(
            GeneralSecurityException.class,
            () -> SignatureJwkSetConverter.toPublicKeysetHandle("{}"));
    assertThat(e1).hasMessageThat().contains("JWK set must contain a 'keys' array");

    GeneralSecurityException e2 =
        assertThrows(
            GeneralSecurityException.class,
            () -> SignatureJwkSetConverter.toPublicKeysetHandle("{\"a\":1}"));
    assertThat(e2).hasMessageThat().contains("JWK set must contain a 'keys' array");

    GeneralSecurityException e3 =
        assertThrows(
            GeneralSecurityException.class,
            () -> SignatureJwkSetConverter.toPublicKeysetHandle("{\"keys\":\"x\"}"));
    assertThat(e3).hasMessageThat().contains("JWK set must contain a 'keys' array");

    GeneralSecurityException e4 =
        assertThrows(
            GeneralSecurityException.class,
            () -> SignatureJwkSetConverter.toPublicKeysetHandle("{\"keys\":{}}"));
    assertThat(e4).hasMessageThat().contains("JWK set must contain a 'keys' array");
  }

  @Test
  public void toPublicKeysetHandle_keyEntryNotJsonObject_throwsGeneralSecurityException()
      throws Exception {
    GeneralSecurityException e1 =
        assertThrows(
            GeneralSecurityException.class,
            () -> SignatureJwkSetConverter.toPublicKeysetHandle("{\"keys\":[\"x\"]}"));
    assertThat(e1).hasMessageThat().contains("JWK set entry is not a JSON object");

    GeneralSecurityException e2 =
        assertThrows(
            GeneralSecurityException.class,
            () -> SignatureJwkSetConverter.toPublicKeysetHandle("{\"keys\":[[]]}"));
    assertThat(e2).hasMessageThat().contains("JWK set entry is not a JSON object");
  }

  @Test
  public void toPublicKeysetHandle_ecdsaPrivateKey_throwsGeneralSecurityException()
      throws Exception {
    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class,
            () ->
                SignatureJwkSetConverter.toPublicKeysetHandle(
                    "{\"keys\":[{\"alg\":\"ES256\",\"kty\":\"EC\",\"crv\":\"P-256\",\"d\":\"AAAA\"}]}"));
    assertThat(e).hasMessageThat().contains("importing ECDSA private keys is not implemented");
  }

  @Test
  public void toPublicKeysetHandle_rsaPrivateKey_throwsGeneralSecurityException()
      throws Exception {
    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class,
            () ->
                SignatureJwkSetConverter.toPublicKeysetHandle(
                    "{\"keys\":[{\"alg\":\"RS256\",\"kty\":\"RSA\",\"n\":\"AAAA\",\"e\":\"AQAB\",\"d\":\"AAAA\"}]}"));
    assertThat(e).hasMessageThat().contains("importing RSA private keys is not implemented");
  }

  @Test
  public void toPublicKeysetHandle_eddsaPrivateKey_throwsGeneralSecurityException()
      throws Exception {
    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class,
            () ->
                SignatureJwkSetConverter.toPublicKeysetHandle(
                    "{\"keys\":[{\"alg\":\"EdDSA\",\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"d\":\"AAAA\"}]}"));
    assertThat(e).hasMessageThat().contains("importing EdDSA private keys is not implemented");
  }

  @Test
  public void toPublicKeysetHandle_badBase64InKey_throwsGeneralSecurityException()
      throws Exception {
    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class,
            () ->
                SignatureJwkSetConverter.toPublicKeysetHandle(
                    "{\"keys\":[{\"alg\":\"EdDSA\",\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"A\"}]}"));
    assertThat(e).hasMessageThat().contains("invalid JWK key entry");
  }

  @Test
  public void toPublicKeysetHandle_mlDsaWithKid_ignoresKidAndImportsAsRaw() throws Exception {
    KeysetHandle publicHandle = createMlDsaKeyset(MlDsaInstance.ML_DSA_44, mlDsa44PublicKey);
    String jwkSet = SignatureJwkSetConverter.fromPublicKeysetHandle(publicHandle);
    JsonObject jsonKeyset = JsonParser.parse(jwkSet).getAsJsonObject();
    jsonKeyset.get("keys").getAsJsonArray().get(0).getAsJsonObject().addProperty("kid", "custom");

    KeysetHandle importedHandle =
        SignatureJwkSetConverter.toPublicKeysetHandle(jsonKeyset.toString());

    assertThat(importedHandle.size()).isEqualTo(1);
    assertThat(importedHandle.getAt(0).getKey().equalsKey(publicHandle.getAt(0).getKey())).isTrue();
    MlDsaPublicKey importedKey = (MlDsaPublicKey) importedHandle.getAt(0).getKey();
    assertThat(importedKey.getParameters().getVariant())
        .isEqualTo(MlDsaParameters.Variant.NO_PREFIX);
  }

  @Test
  public void toPublicKeysetHandle_mlDsaWithoutUseAndKeyOps_success() throws Exception {
    String jwksString =
        "{\"keys\":[{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\"" + ML_DSA_44_PUB + "\"}]}";

    KeysetHandle importedHandle = SignatureJwkSetConverter.toPublicKeysetHandle(jwksString);
    KeysetHandle expectedHandle = createMlDsaKeyset(MlDsaInstance.ML_DSA_44, mlDsa44PublicKey);
    assertThat(importedHandle.getAt(0).getKey().equalsKey(expectedHandle.getAt(0).getKey()))
        .isTrue();
  }

  @Test
  public void toPublicKeysetHandle_mlDsaWithoutAlg_throwsGeneralSecurityException()
      throws Exception {
    String jwksString = "{\"keys\":[{\"kty\":\"AKP\",\"pub\":\"" + ML_DSA_44_PUB + "\"}]}";

    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class,
            () -> SignatureJwkSetConverter.toPublicKeysetHandle(jwksString));
    assertThat(e).hasMessageThat().contains("alg not found");
  }

  @Test
  public void toPublicKeysetHandle_mlDsaWithUnknownAlg_throwsGeneralSecurityException()
      throws Exception {
    String jwksString =
        "{\"keys\":[{\"kty\":\"AKP\",\"alg\":\"ML-DSA-99\",\"pub\":\"" + ML_DSA_44_PUB + "\"}]}";

    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class,
            () -> SignatureJwkSetConverter.toPublicKeysetHandle(jwksString));
    assertThat(e).hasMessageThat().contains("Unknown ML-DSA Algorithm: ML-DSA-99");
  }

  @Test
  public void toPublicKeysetHandle_mlDsaWithoutPub_throwsGeneralSecurityException()
      throws Exception {
    String jwksString = "{\"keys\":[{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\"}]}";

    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class,
            () -> SignatureJwkSetConverter.toPublicKeysetHandle(jwksString));
    assertThat(e).hasMessageThat().contains("pub not found");
  }

  @Test
  public void toPublicKeysetHandle_mlDsaWithWrongPublicKeySize_throwsGeneralSecurityException()
      throws Exception {
    String jwksString =
        "{\"keys\":[{\"kty\":\"AKP\",\"alg\":\"ML-DSA-65\",\"pub\":\"" + ML_DSA_44_PUB + "\"}]}";

    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class,
            () -> SignatureJwkSetConverter.toPublicKeysetHandle(jwksString));
    assertThat(e).hasMessageThat().contains("Incorrect public key size for ML-DSA-65");
  }

  @Test
  public void toPublicKeysetHandle_mlDsaWithInvalidUse_throwsGeneralSecurityException()
      throws Exception {
    String jwksString =
        "{\"keys\":[{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\""
            + ML_DSA_44_PUB
            + "\",\"use\":\"enc\"}]}";

    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class,
            () -> SignatureJwkSetConverter.toPublicKeysetHandle(jwksString));
    assertThat(e).hasMessageThat().contains("unexpected use value: enc");
  }

  @Test
  public void toPublicKeysetHandle_mlDsaWithInvalidKeyOps_throwsGeneralSecurityException()
      throws Exception {
    String jwksString =
        "{\"keys\":[{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\""
            + ML_DSA_44_PUB
            + "\",\"key_ops\":[\"sign\"]}]}";

    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class,
            () -> SignatureJwkSetConverter.toPublicKeysetHandle(jwksString));
    assertThat(e).hasMessageThat().contains("unexpected keyOps value: sign");
  }

  @Test
  public void toPublicKeysetHandle_mlDsaPrivateKey_throwsGeneralSecurityException()
      throws Exception {
    String jwksString =
        "{\"keys\":[{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\""
            + ML_DSA_44_PUB
            + "\",\"priv\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}]}";

    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class,
            () -> SignatureJwkSetConverter.toPublicKeysetHandle(jwksString));
    assertThat(e).hasMessageThat().contains("importing ML-DSA private keys is not implemented");
  }

  private static final class InvalidMlDsaPubCase {
    final String name;
    final String alg;
    final String pub;
    final String expectedError;

    InvalidMlDsaPubCase(String name, String alg, String pub, String expectedError) {
      this.name = name;
      this.alg = alg;
      this.pub = pub;
      this.expectedError = expectedError;
    }

    @Override
    public String toString() {
      return name;
    }
  }

  @DataPoints("invalidMlDsaPubCases")
  public static InvalidMlDsaPubCase[] invalidMlDsaPubCases() {
    return new InvalidMlDsaPubCase[] {
      new InvalidMlDsaPubCase("truncated_base64", "ML-DSA-44", "A", "invalid base64url encoding"),
      new InvalidMlDsaPubCase(
          "padding_ml_dsa_44", "ML-DSA-44", ML_DSA_44_PUB + "==", "invalid base64url encoding"),
      new InvalidMlDsaPubCase(
          "padding_ml_dsa_65", "ML-DSA-65", ML_DSA_65_PUB + "=", "invalid base64url encoding"),
      new InvalidMlDsaPubCase(
          "standard_base64_plus",
          "ML-DSA-44",
          ML_DSA_44_PUB.replace('-', '+'),
          "invalid base64url encoding"),
      new InvalidMlDsaPubCase(
          "standard_base64_slash",
          "ML-DSA-44",
          ML_DSA_44_PUB.replace('_', '/'),
          "invalid base64url encoding"),
      new InvalidMlDsaPubCase(
          "leading_space", "ML-DSA-44", " " + ML_DSA_44_PUB, "invalid base64url encoding"),
      new InvalidMlDsaPubCase(
          "trailing_newline", "ML-DSA-44", ML_DSA_44_PUB + "\n", "invalid base64url encoding"),
      // ML_DSA_44_PUB ends in 'w' (48 = 0b110000); 'x' (49 = 0b110001) sets a non-zero bit.
      new InvalidMlDsaPubCase(
          "non_zero_trailing_bits_ml_dsa_44",
          "ML-DSA-44",
          ML_DSA_44_PUB.substring(0, ML_DSA_44_PUB.length() - 1) + "x",
          "invalid base64url encoding: not canonical"),
      // ML_DSA_65_PUB ends in '8' (60 = 0b111100); '9' (61 = 0b111101) sets a non-zero bit.
      new InvalidMlDsaPubCase(
          "non_zero_trailing_bits_ml_dsa_65",
          "ML-DSA-65",
          ML_DSA_65_PUB.substring(0, ML_DSA_65_PUB.length() - 1) + "9",
          "invalid base64url encoding: not canonical"),
    };
  }

  @Theory
  public void toPublicKeysetHandle_mlDsaWithInvalidPub_throwsGeneralSecurityException(
      @FromDataPoints("invalidMlDsaPubCases") InvalidMlDsaPubCase testCase) {
    String jwksString = createMlDsaJwkSet(testCase.alg, testCase.pub);

    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class,
            () -> SignatureJwkSetConverter.toPublicKeysetHandle(jwksString));
    assertThat(e).hasMessageThat().isEqualTo(testCase.expectedError);
  }
}
