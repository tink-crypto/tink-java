// Copyright 2021 Google LLC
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

package com.google.crypto.tink.jwt;

import static com.google.common.truth.Truth.assertThat;
import static com.google.crypto.tink.internal.TinkBugException.exceptionIsBug;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeTrue;

import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.config.internal.TinkFipsUtil;
import com.google.crypto.tink.signature.internal.MlDsaVerifyConscrypt;
import com.google.crypto.tink.subtle.Base64;
import com.google.crypto.tink.subtle.Hex;
import com.google.crypto.tink.testing.TestUtil;
import com.google.crypto.tink.tinkkey.KeyAccess;
import com.google.crypto.tink.util.Bytes;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.Security;
import java.security.spec.ECPoint;
import java.util.Arrays;
import org.conscrypt.Conscrypt;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Test;
import org.junit.experimental.theories.DataPoints;
import org.junit.experimental.theories.FromDataPoints;
import org.junit.experimental.theories.Theories;
import org.junit.experimental.theories.Theory;
import org.junit.runner.RunWith;

/** Unit tests for JwkSetConverter */
@RunWith(Theories.class)
public final class JwkSetConverterTest {

  @Before
  public void setup() throws Exception {
    try {
      Conscrypt.checkAvailability();
      Security.addProvider(Conscrypt.newProvider());
    } catch (Throwable cause) {
      // If Conscrypt is not available, tests requiring Conscrypt will be skipped because
      // ML-DSA tests are guarded by MlDsaVerifyConscrypt.isSupported().
    }
    JwtSignatureConfig.register();
  }

  private static final String ES256_JWK_SET =
      "{\"keys\":[{"
          + "\"kty\":\"EC\","
          + "\"crv\":\"P-256\","
          + "\"x\":\"EM8jrqGMse-PGZQnafIcgEOZ061DiA-y9aBhiBnSDKA\","
          + "\"y\":\"UxCtK0wAqQG_e5vpr7SSgJNKt5h4z3FGZtAuBLng1uE\","
          + "\"use\":\"sig\",\"alg\":\"ES256\",\"key_ops\":[\"verify\"]}]}";

  private static final String ES256_JWK_SET_KID =
      "{\"keys\":[{"
          + "\"kty\":\"EC\","
          + "\"crv\":\"P-256\","
          + "\"x\":\"EM8jrqGMse-PGZQnafIcgEOZ061DiA-y9aBhiBnSDKA\","
          + "\"y\":\"UxCtK0wAqQG_e5vpr7SSgJNKt5h4z3FGZtAuBLng1uE\","
          + "\"use\":\"sig\",\"alg\":\"ES256\",\"key_ops\":[\"verify\"],"
          + "\"kid\":\"ENgjPA\"}]}";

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

  private static final String RS256_JWK_SET_KID =
      "{\"keys\":[{\"kty\":\"RSA\","
          + "\"n\":\"kspk37lGBqXmPPq2CL5KdDeRx7xFiTadpL3jc4nXaqftCtpM6qExfrc2JLaIsnwpwfGMClfe_alIs2"
          + "GrT9fpM8oDeCccvC39DzZhsSFnAELggi3hnWNKRLfSV0UJzBI-5hZ6ifUsv8W8mSHKlsVMmvOfC2P5-l72qTwN"
          + "6Le3hy6CxFp5s9pw011B7J3PU65sty6GI9sehB2B_n7nfiWw9YN5--pfwyoitzoMoVKOOpj7fFq88f8ArpC7kR"
          + "1SBTe20Bt1AmpZDT2Dmfmlb_Q1UFjj_F3C77NCNQ344ZcAEI42HY-uighy5GdKQRHMoTT1OzyDG90ABjggQqDG"
          + "W-zXzw\","
          + "\"e\":\"AQAB\",\"use\":\"sig\",\"alg\":\"RS256\",\"key_ops\":[\"verify\"],"
          + "\"kid\":\"HL1QoQ\"}]}";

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

  private static final String PS256_JWK_SET_KID =
      "{\"keys\":[{\"kty\":\"RSA\","
          + "\"n\":\"j7Eud2n5G11qsdtjpgGWjW4cAKalSE1atm7d-Cp8biRX9wbmLJRMUvoO2j7Sp9Szx1TMmksY2Ugf_7"
          + "-Nv9fY7vBbmxOiBQVTvikWn0FgPwhFTXTz-9fhGjM6E6sdSOUzjM6nsPulKqOQ8Aed-TLIlgvwuSTF4B5d6QkZ"
          + "WBymq7My6vV-epzWnoLpVDzCHh-c35r81Pyrj6tiTPQzPLN2ixeanclMjx8deNwlak3vwBdMDgwQ63rVCo2eWD"
          + "S_BYK4rG22luSTDVfQVHU1NXlwXEnb_eONFSF6ZbD6JXFMT3uHT4okTOrX4Kd34stbPIUtZFUy3XiSeCGtghBX"
          + "LMf_ge113Q9WDJ-RN1Xa4vgHJCO0-VO-cAugVkiu9UgsPP8o_r7tA2aP_Ps8EHYa1IaZg75vnrMZPvsTH7WG2S"
          + "jSgW9GLLsbNJLFFqLFMwPuZPe8BbgvimPdStXasX_PN6DLKoK2PaT0I-iLK9mRi1Z4OjFbl9KAZXXElhAQTzrE"
          + "I2ad\","
          + "\"e\":\"AQAB\",\"use\":\"sig\",\"alg\":\"PS256\",\"key_ops\":[\"verify\"],"
          + "\"kid\":\"Wes4wg\"}]}";

  private static final String PS384_JWK_SET =
      "{\"keys\":[{\"kty\":\"RSA\","
          + "\"n\":\"v6a0OergWYmY1k6l6vx6Of5-RxCeeQ9jMTXQyvO0GCgMDExxtqVS8S25ehZ5LNDIiGjhE3v2--D7QE"
          + "jnzOC5UqI1ZwPxUBSrOaf5oDbJ9vBc2c7wDyJhRV8UobQSpzunD4kXypVhytjwRdiP61vG0C_eL0x-LijtM_XV"
          + "ee1Y-5mWrypVrB6EHKtdkMx2WIYNpsFOForFrr6JzLbWfDRWoqbCXKYivnw-CSE38ddW1XsrAT76E2Vf-womuw"
          + "yBbkjLaiWvNxNFBTap2IaBLKAni6x7pqYCeu1n9eMUi41oz9QM8xfOvpH-wubc2PjwyTsb1FDTLnhV36tQLTVG"
          + "dQdCDMF2Z8Agrnio3n1SFjSbYgFyVtpCwFKM2Z0zfO7k9jVbYYkzglzkJfp_lQrsuWqe4CVJjFE1H4BxcU7L0j"
          + "8755kGJI08h1b7LPgqJcPgtHjcqbxHFU2yOf7mNGlW7YTnoQBO0StzQUk7kEw3X0-niEwX_L8jqW4YMbxrGdAf"
          + "kTnP\","
          + "\"e\":\"AQAB\",\"use\":\"sig\",\"alg\":\"PS384\",\"key_ops\":[\"verify\"]}]}";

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

  private static void assertEqualJwkSets(String jwkSet1, String jwkSet2) throws Exception {
    // Consider these strings equal, if their equal after parsing them.
    // The keys may have any order.
    JsonObject parsedjwkSet1 = JsonParser.parseString(jwkSet1).getAsJsonObject();
    JsonObject parsedjwkSet2 = JsonParser.parseString(jwkSet2).getAsJsonObject();
    JsonArray keys1 = parsedjwkSet1.remove("keys").getAsJsonArray();
    JsonArray keys2 = parsedjwkSet2.remove("keys").getAsJsonArray();
    assertThat(keys1).containsExactlyElementsIn(keys2);
    assertThat(parsedjwkSet1).isEqualTo(parsedjwkSet2);
  }

  @Test
  public void assertEqualJwkSets_equal() throws Exception {
    // Whitespace, order of object properties, and order of keys is ignored.
    assertEqualJwkSets(
        "{\"keys\":[{\"kty\": \"EC\"},     {\"e\":\"f\",\"kty\": \"RSA\"}]}",
        "{\"keys\":[{\"kty\":\"RSA\",\"e\":\"f\"}, {\"kty\":\"EC\"}]}");
  }

  @Test
  public void assertEqualJwkSets_notEequal() throws Exception {
    // Order of arrays (except "keys" array) is not ignored.
    assertThrows(
        AssertionError.class,
        () ->
            assertEqualJwkSets(
                "{\"keys\":[{\"kty\":\"EC\",\"key_ops\":[\"b\",\"c\"]}]}",
                "{\"keys\":[{\"kty\":\"EC\",\"key_ops\":[\"c\",\"b\"]}]}"));
  }

  private static KeysetHandle createEs256Keyset() throws Exception {
    JwtEcdsaPublicKey key =
        JwtEcdsaPublicKey.builder()
            .setParameters(
                JwtEcdsaParameters.builder()
                    .setKidStrategy(JwtEcdsaParameters.KidStrategy.IGNORED)
                    .setAlgorithm(JwtEcdsaParameters.Algorithm.ES256)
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
    JwtEcdsaPublicKey key =
        JwtEcdsaPublicKey.builder()
            .setParameters(
                JwtEcdsaParameters.builder()
                    .setKidStrategy(JwtEcdsaParameters.KidStrategy.IGNORED)
                    .setAlgorithm(JwtEcdsaParameters.Algorithm.ES384)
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
    JwtEcdsaPublicKey key =
        JwtEcdsaPublicKey.builder()
            .setParameters(
                JwtEcdsaParameters.builder()
                    .setKidStrategy(JwtEcdsaParameters.KidStrategy.IGNORED)
                    .setAlgorithm(JwtEcdsaParameters.Algorithm.ES512)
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

  private static KeysetHandle createEs256KeysetTink() throws Exception {
    JwtEcdsaPublicKey key =
        JwtEcdsaPublicKey.builder()
            .setParameters(
                JwtEcdsaParameters.builder()
                    .setKidStrategy(JwtEcdsaParameters.KidStrategy.BASE64_ENCODED_KEY_ID)
                    .setAlgorithm(JwtEcdsaParameters.Algorithm.ES256)
                    .build())
            .setPublicPoint(
                new ECPoint(
                    new BigInteger(
                        1, Base64.urlSafeDecode("EM8jrqGMse-PGZQnafIcgEOZ061DiA-y9aBhiBnSDKA")),
                    new BigInteger(
                        1, Base64.urlSafeDecode("UxCtK0wAqQG_e5vpr7SSgJNKt5h4z3FGZtAuBLng1uE"))))
            .setIdRequirement(282600252)
            .build();
    return KeysetHandle.newBuilder()
        .addEntry(KeysetHandle.importKey(key).withFixedId(282600252).makePrimary())
        .build();
  }

  private static KeysetHandle createRs256Keyset() throws Exception {
    BigInteger modulus =
        new BigInteger(
            1,
            Base64.urlSafeDecode(
                "kspk37lGBqXmPPq2CL5KdDeRx7xFiTadpL3jc4nXaqftCtpM6qExfrc2JLaIsnwpwfGMClfe_alIs2GrT9fpM8oDeCccvC39DzZhsSFnAELggi3hnWNKRLfSV0UJzBI-5hZ6ifUsv8W8mSHKlsVMmvOfC2P5-l72qTwN6Le3hy6CxFp5s9pw011B7J3PU65sty6GI9sehB2B_n7nfiWw9YN5--pfwyoitzoMoVKOOpj7fFq88f8ArpC7kR1SBTe20Bt1AmpZDT2Dmfmlb_Q1UFjj_F3C77NCNQ344ZcAEI42HY-uighy5GdKQRHMoTT1OzyDG90ABjggQqDGW-zXzw"));
    JwtRsaSsaPkcs1PublicKey key =
        JwtRsaSsaPkcs1PublicKey.builder()
            .setParameters(
                JwtRsaSsaPkcs1Parameters.builder()
                    .setModulusSizeBits(modulus.bitLength())
                    .setPublicExponent(new BigInteger(1, Base64.urlSafeDecode("AQAB")))
                    .setAlgorithm(JwtRsaSsaPkcs1Parameters.Algorithm.RS256)
                    .setKidStrategy(JwtRsaSsaPkcs1Parameters.KidStrategy.IGNORED)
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
    JwtRsaSsaPkcs1PublicKey key =
        JwtRsaSsaPkcs1PublicKey.builder()
            .setParameters(
                JwtRsaSsaPkcs1Parameters.builder()
                    .setModulusSizeBits(modulus.bitLength())
                    .setPublicExponent(new BigInteger(1, Base64.urlSafeDecode("AQAB")))
                    .setAlgorithm(JwtRsaSsaPkcs1Parameters.Algorithm.RS384)
                    .setKidStrategy(JwtRsaSsaPkcs1Parameters.KidStrategy.IGNORED)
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
    JwtRsaSsaPkcs1PublicKey key =
        JwtRsaSsaPkcs1PublicKey.builder()
            .setParameters(
                JwtRsaSsaPkcs1Parameters.builder()
                    .setModulusSizeBits(modulus.bitLength())
                    .setPublicExponent(new BigInteger(1, Base64.urlSafeDecode("AQAB")))
                    .setAlgorithm(JwtRsaSsaPkcs1Parameters.Algorithm.RS512)
                    .setKidStrategy(JwtRsaSsaPkcs1Parameters.KidStrategy.IGNORED)
                    .build())
            .setModulus(modulus)
            .build();
    return KeysetHandle.newBuilder()
        .addEntry(KeysetHandle.importKey(key).withFixedId(705596479).makePrimary())
        .build();
  }

  private static KeysetHandle createRs256KeysetTink() throws Exception {
    BigInteger modulus =
        new BigInteger(
            1,
            Base64.urlSafeDecode(
                "kspk37lGBqXmPPq2CL5KdDeRx7xFiTadpL3jc4nXaqftCtpM6qExfrc2JLaIsnwpwfGMClfe_alIs2GrT9fpM8oDeCccvC39DzZhsSFnAELggi3hnWNKRLfSV0UJzBI-5hZ6ifUsv8W8mSHKlsVMmvOfC2P5-l72qTwN6Le3hy6CxFp5s9pw011B7J3PU65sty6GI9sehB2B_n7nfiWw9YN5--pfwyoitzoMoVKOOpj7fFq88f8ArpC7kR1SBTe20Bt1AmpZDT2Dmfmlb_Q1UFjj_F3C77NCNQ344ZcAEI42HY-uighy5GdKQRHMoTT1OzyDG90ABjggQqDGW-zXzw"));
    JwtRsaSsaPkcs1PublicKey key =
        JwtRsaSsaPkcs1PublicKey.builder()
            .setParameters(
                JwtRsaSsaPkcs1Parameters.builder()
                    .setModulusSizeBits(modulus.bitLength())
                    .setPublicExponent(new BigInteger(1, Base64.urlSafeDecode("AQAB")))
                    .setAlgorithm(JwtRsaSsaPkcs1Parameters.Algorithm.RS256)
                    .setKidStrategy(JwtRsaSsaPkcs1Parameters.KidStrategy.BASE64_ENCODED_KEY_ID)
                    .build())
            .setModulus(modulus)
            .setIdRequirement(482168993)
            .build();
    return KeysetHandle.newBuilder()
        .addEntry(KeysetHandle.importKey(key).withFixedId(482168993).makePrimary())
        .build();
  }

  private static KeysetHandle createPs256Keyset() throws Exception {
    BigInteger modulus =
        new BigInteger(
            1,
            Base64.urlSafeDecode(
                "j7Eud2n5G11qsdtjpgGWjW4cAKalSE1atm7d-Cp8biRX9wbmLJRMUvoO2j7Sp9Szx1TMmksY2Ugf_7-Nv9fY7vBbmxOiBQVTvikWn0FgPwhFTXTz-9fhGjM6E6sdSOUzjM6nsPulKqOQ8Aed-TLIlgvwuSTF4B5d6QkZWBymq7My6vV-epzWnoLpVDzCHh-c35r81Pyrj6tiTPQzPLN2ixeanclMjx8deNwlak3vwBdMDgwQ63rVCo2eWDS_BYK4rG22luSTDVfQVHU1NXlwXEnb_eONFSF6ZbD6JXFMT3uHT4okTOrX4Kd34stbPIUtZFUy3XiSeCGtghBXLMf_ge113Q9WDJ-RN1Xa4vgHJCO0-VO-cAugVkiu9UgsPP8o_r7tA2aP_Ps8EHYa1IaZg75vnrMZPvsTH7WG2SjSgW9GLLsbNJLFFqLFMwPuZPe8BbgvimPdStXasX_PN6DLKoK2PaT0I-iLK9mRi1Z4OjFbl9KAZXXElhAQTzrEI2ad"));
    JwtRsaSsaPssPublicKey key =
        JwtRsaSsaPssPublicKey.builder()
            .setParameters(
                JwtRsaSsaPssParameters.builder()
                    .setModulusSizeBits(modulus.bitLength())
                    .setPublicExponent(new BigInteger(1, Base64.urlSafeDecode("AQAB")))
                    .setAlgorithm(JwtRsaSsaPssParameters.Algorithm.PS256)
                    .setKidStrategy(JwtRsaSsaPssParameters.KidStrategy.IGNORED)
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
    JwtRsaSsaPssPublicKey key =
        JwtRsaSsaPssPublicKey.builder()
            .setParameters(
                JwtRsaSsaPssParameters.builder()
                    .setModulusSizeBits(modulus.bitLength())
                    .setPublicExponent(new BigInteger(1, Base64.urlSafeDecode("AQAB")))
                    .setAlgorithm(JwtRsaSsaPssParameters.Algorithm.PS384)
                    .setKidStrategy(JwtRsaSsaPssParameters.KidStrategy.IGNORED)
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
    JwtRsaSsaPssPublicKey key =
        JwtRsaSsaPssPublicKey.builder()
            .setParameters(
                JwtRsaSsaPssParameters.builder()
                    .setModulusSizeBits(modulus.bitLength())
                    .setPublicExponent(new BigInteger(1, Base64.urlSafeDecode("AQAB")))
                    .setAlgorithm(JwtRsaSsaPssParameters.Algorithm.PS512)
                    .setKidStrategy(JwtRsaSsaPssParameters.KidStrategy.IGNORED)
                    .build())
            .setModulus(modulus)
            .build();
    return KeysetHandle.newBuilder()
        .addEntry(KeysetHandle.importKey(key).withFixedId(257081135).makePrimary())
        .build();
  }

  private static KeysetHandle createPs256KeysetTink() throws Exception {
    BigInteger modulus =
        new BigInteger(
            1,
            Base64.urlSafeDecode(
                "j7Eud2n5G11qsdtjpgGWjW4cAKalSE1atm7d-Cp8biRX9wbmLJRMUvoO2j7Sp9Szx1TMmksY2Ugf_7-Nv9fY7vBbmxOiBQVTvikWn0FgPwhFTXTz-9fhGjM6E6sdSOUzjM6nsPulKqOQ8Aed-TLIlgvwuSTF4B5d6QkZWBymq7My6vV-epzWnoLpVDzCHh-c35r81Pyrj6tiTPQzPLN2ixeanclMjx8deNwlak3vwBdMDgwQ63rVCo2eWDS_BYK4rG22luSTDVfQVHU1NXlwXEnb_eONFSF6ZbD6JXFMT3uHT4okTOrX4Kd34stbPIUtZFUy3XiSeCGtghBXLMf_ge113Q9WDJ-RN1Xa4vgHJCO0-VO-cAugVkiu9UgsPP8o_r7tA2aP_Ps8EHYa1IaZg75vnrMZPvsTH7WG2SjSgW9GLLsbNJLFFqLFMwPuZPe8BbgvimPdStXasX_PN6DLKoK2PaT0I-iLK9mRi1Z4OjFbl9KAZXXElhAQTzrEI2ad"));
    JwtRsaSsaPssPublicKey key =
        JwtRsaSsaPssPublicKey.builder()
            .setParameters(
                JwtRsaSsaPssParameters.builder()
                    .setModulusSizeBits(modulus.bitLength())
                    .setPublicExponent(new BigInteger(1, Base64.urlSafeDecode("AQAB")))
                    .setAlgorithm(JwtRsaSsaPssParameters.Algorithm.PS256)
                    .setKidStrategy(JwtRsaSsaPssParameters.KidStrategy.BASE64_ENCODED_KEY_ID)
                    .build())
            .setModulus(modulus)
            .setIdRequirement(1508587714)
            .build();
    return KeysetHandle.newBuilder()
        .addEntry(KeysetHandle.importKey(key).withFixedId(1508587714).makePrimary())
        .build();
  }

  private static KeysetHandle createKeysetWithTwoKeys() throws Exception {
    JwtEcdsaPublicKey es256Key =
        JwtEcdsaPublicKey.builder()
            .setParameters(
                JwtEcdsaParameters.builder()
                    .setKidStrategy(JwtEcdsaParameters.KidStrategy.IGNORED)
                    .setAlgorithm(JwtEcdsaParameters.Algorithm.ES256)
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
    JwtRsaSsaPkcs1PublicKey rs256Key =
        JwtRsaSsaPkcs1PublicKey.builder()
            .setParameters(
                JwtRsaSsaPkcs1Parameters.builder()
                    .setModulusSizeBits(rs256Modulus.bitLength())
                    .setPublicExponent(new BigInteger(1, Base64.urlSafeDecode("AQAB")))
                    .setAlgorithm(JwtRsaSsaPkcs1Parameters.Algorithm.RS256)
                    .setKidStrategy(JwtRsaSsaPkcs1Parameters.KidStrategy.IGNORED)
                    .build())
            .setModulus(rs256Modulus)
            .build();
    return KeysetHandle.newBuilder()
        .addEntry(KeysetHandle.importKey(es256Key).withFixedId(282600252).makePrimary())
        .addEntry(KeysetHandle.importKey(rs256Key).withFixedId(482168993))
        .build();
  }

  private static KeysetHandle createEs256KeysetCustomKid() throws Exception {
    JwtEcdsaPublicKey key =
        JwtEcdsaPublicKey.builder()
            .setParameters(
                JwtEcdsaParameters.builder()
                    .setKidStrategy(JwtEcdsaParameters.KidStrategy.CUSTOM)
                    .setAlgorithm(JwtEcdsaParameters.Algorithm.ES256)
                    .build())
            .setPublicPoint(
                new ECPoint(
                    new BigInteger(
                        1, Base64.urlSafeDecode("EM8jrqGMse-PGZQnafIcgEOZ061DiA-y9aBhiBnSDKA")),
                    new BigInteger(
                        1, Base64.urlSafeDecode("UxCtK0wAqQG_e5vpr7SSgJNKt5h4z3FGZtAuBLng1uE"))))
            .setCustomKid("ENgjPA")
            .build();
    return KeysetHandle.newBuilder()
        .addEntry(KeysetHandle.importKey(key).withFixedId(123).makePrimary())
        .build();
  }

  private static KeysetHandle createRs256KeysetCustomKid() throws Exception {
    BigInteger modulus =
        new BigInteger(
            1,
            Base64.urlSafeDecode(
                "kspk37lGBqXmPPq2CL5KdDeRx7xFiTadpL3jc4nXaqftCtpM6qExfrc2JLaIsnwpwfGMClfe_alIs2GrT9fpM8oDeCccvC39DzZhsSFnAELggi3hnWNKRLfSV0UJzBI-5hZ6ifUsv8W8mSHKlsVMmvOfC2P5-l72qTwN6Le3hy6CxFp5s9pw011B7J3PU65sty6GI9sehB2B_n7nfiWw9YN5--pfwyoitzoMoVKOOpj7fFq88f8ArpC7kR1SBTe20Bt1AmpZDT2Dmfmlb_Q1UFjj_F3C77NCNQ344ZcAEI42HY-uighy5GdKQRHMoTT1OzyDG90ABjggQqDGW-zXzw"));
    JwtRsaSsaPkcs1PublicKey key =
        JwtRsaSsaPkcs1PublicKey.builder()
            .setParameters(
                JwtRsaSsaPkcs1Parameters.builder()
                    .setModulusSizeBits(modulus.bitLength())
                    .setPublicExponent(new BigInteger(1, Base64.urlSafeDecode("AQAB")))
                    .setAlgorithm(JwtRsaSsaPkcs1Parameters.Algorithm.RS256)
                    .setKidStrategy(JwtRsaSsaPkcs1Parameters.KidStrategy.CUSTOM)
                    .build())
            .setModulus(modulus)
            .setCustomKid("HL1QoQ")
            .build();
    return KeysetHandle.newBuilder()
        .addEntry(KeysetHandle.importKey(key).withFixedId(123).makePrimary())
        .build();
  }

  private static KeysetHandle createPs256KeysetCustomKid() throws Exception {
    BigInteger modulus =
        new BigInteger(
            1,
            Base64.urlSafeDecode(
                "j7Eud2n5G11qsdtjpgGWjW4cAKalSE1atm7d-Cp8biRX9wbmLJRMUvoO2j7Sp9Szx1TMmksY2Ugf_7-Nv9fY7vBbmxOiBQVTvikWn0FgPwhFTXTz-9fhGjM6E6sdSOUzjM6nsPulKqOQ8Aed-TLIlgvwuSTF4B5d6QkZWBymq7My6vV-epzWnoLpVDzCHh-c35r81Pyrj6tiTPQzPLN2ixeanclMjx8deNwlak3vwBdMDgwQ63rVCo2eWDS_BYK4rG22luSTDVfQVHU1NXlwXEnb_eONFSF6ZbD6JXFMT3uHT4okTOrX4Kd34stbPIUtZFUy3XiSeCGtghBXLMf_ge113Q9WDJ-RN1Xa4vgHJCO0-VO-cAugVkiu9UgsPP8o_r7tA2aP_Ps8EHYa1IaZg75vnrMZPvsTH7WG2SjSgW9GLLsbNJLFFqLFMwPuZPe8BbgvimPdStXasX_PN6DLKoK2PaT0I-iLK9mRi1Z4OjFbl9KAZXXElhAQTzrEI2ad"));
    JwtRsaSsaPssPublicKey key =
        JwtRsaSsaPssPublicKey.builder()
            .setParameters(
                JwtRsaSsaPssParameters.builder()
                    .setModulusSizeBits(modulus.bitLength())
                    .setPublicExponent(new BigInteger(1, Base64.urlSafeDecode("AQAB")))
                    .setAlgorithm(JwtRsaSsaPssParameters.Algorithm.PS256)
                    .setKidStrategy(JwtRsaSsaPssParameters.KidStrategy.CUSTOM)
                    .build())
            .setModulus(modulus)
            .setCustomKid("Wes4wg")
            .build();
    return KeysetHandle.newBuilder()
        .addEntry(KeysetHandle.importKey(key).withFixedId(123).makePrimary())
        .build();
  }

  // Arbitrary public keys with the ML-DSA-44, ML-DSA-65 and ML-DSA-87 sizes from FIPS 204. Key
  // conversion only checks the size of an ML-DSA public key, not its value.
  private static final byte[] mlDsa44PublicKey = createMlDsaPublicKeyBytes(1312);
  private static final byte[] mlDsa65PublicKey = createMlDsaPublicKeyBytes(1952);
  private static final byte[] mlDsa87PublicKey = createMlDsaPublicKeyBytes(2592);

  private static final String ML_DSA_44_JWK_SET =
      createMlDsaJwkSet("ML-DSA-44", Base64.urlSafeEncode(mlDsa44PublicKey));
  private static final String ML_DSA_65_JWK_SET =
      createMlDsaJwkSet("ML-DSA-65", Base64.urlSafeEncode(mlDsa65PublicKey));
  private static final String ML_DSA_87_JWK_SET =
      createMlDsaJwkSet("ML-DSA-87", Base64.urlSafeEncode(mlDsa87PublicKey));

  private static final String ML_DSA_44_JWK_SET_KID =
      "{\"keys\":[{\"kty\":\"AKP\",\"pub\":\""
          + Base64.urlSafeEncode(mlDsa44PublicKey)
          + "\",\"use\":\"sig\",\"alg\":\"ML-DSA-44\",\"key_ops\":[\"verify\"],"
          + "\"kid\":\"ENgjPA\"}]}";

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

  private static KeysetHandle createMlDsaKeyset(
      JwtMlDsaParameters.Algorithm algorithm, byte[] publicKey) throws Exception {
    JwtMlDsaPublicKey key =
        JwtMlDsaPublicKey.builder()
            .setParameters(
                JwtMlDsaParameters.create(JwtMlDsaParameters.KidStrategy.IGNORED, algorithm))
            .setPublicKeyBytes(Bytes.copyFrom(publicKey))
            .build();
    return KeysetHandle.newBuilder()
        .addEntry(KeysetHandle.importKey(key).withFixedId(123).makePrimary())
        .build();
  }

  private static KeysetHandle createMlDsa44KeysetTink() throws Exception {
    JwtMlDsaPublicKey key =
        JwtMlDsaPublicKey.builder()
            .setParameters(
                JwtMlDsaParameters.create(
                    JwtMlDsaParameters.KidStrategy.BASE64_ENCODED_KEY_ID,
                    JwtMlDsaParameters.Algorithm.ML_DSA_44))
            .setPublicKeyBytes(Bytes.copyFrom(mlDsa44PublicKey))
            .setIdRequirement(282600252)
            .build();
    return KeysetHandle.newBuilder()
        .addEntry(KeysetHandle.importKey(key).withFixedId(282600252).makePrimary())
        .build();
  }

  private static KeysetHandle createMlDsa44KeysetCustomKid() throws Exception {
    JwtMlDsaPublicKey key =
        JwtMlDsaPublicKey.builder()
            .setParameters(
                JwtMlDsaParameters.create(
                    JwtMlDsaParameters.KidStrategy.CUSTOM, JwtMlDsaParameters.Algorithm.ML_DSA_44))
            .setPublicKeyBytes(Bytes.copyFrom(mlDsa44PublicKey))
            .setCustomKid("ENgjPA")
            .build();
    return KeysetHandle.newBuilder()
        .addEntry(KeysetHandle.importKey(key).withFixedId(123).makePrimary())
        .build();
  }

  private static byte[] getCoordinate(JsonObject jwkSet, String coordinate) throws Exception {
    return Base64.urlSafeDecode(
        jwkSet.get("keys").getAsJsonArray().get(0).getAsJsonObject().get(coordinate).getAsString());
  }

  @Test
  public void convertEcdsaKeysets_p256_encodesFixedSizeCordinates() throws Exception {
    JwtEcdsaPublicKey p256Key =
        JwtEcdsaPublicKey.builder()
            .setParameters(
                JwtEcdsaParameters.builder()
                    .setKidStrategy(JwtEcdsaParameters.KidStrategy.BASE64_ENCODED_KEY_ID)
                    .setAlgorithm(JwtEcdsaParameters.Algorithm.ES256)
                    .build())
            .setPublicPoint(
                new ECPoint(
                    new BigInteger(
                        1,
                        Hex.decode(
                            "0069458ed6f02e0b7344387b755f6c6265b821697764a03e5a086fad03e208da")),
                    new BigInteger(
                        1,
                        Hex.decode(
                            "427ca505ccc80fc9cb0686593f881e65b1b95616a9dc643ec5121cb852426e75"))))
            .setIdRequirement(2124611562)
            .build();
    KeysetHandle p256Handle =
        KeysetHandle.newBuilder()
            .addEntry(KeysetHandle.importKey(p256Key).withFixedId(2124611562).makePrimary())
            .build();
    JsonObject jwkSet =
        JsonParser.parseString(JwkSetConverter.fromPublicKeysetHandle(p256Handle))
            .getAsJsonObject();
    assertThat(getCoordinate(jwkSet, "x"))
        .isEqualTo(
            Hex.decode("0069458ed6f02e0b7344387b755f6c6265b821697764a03e5a086fad03e208da"));
    assertThat(getCoordinate(jwkSet, "y"))
        .isEqualTo(
            Hex.decode("427ca505ccc80fc9cb0686593f881e65b1b95616a9dc643ec5121cb852426e75"));
  }

  @Test
  public void convertEcdsaKeysets_p384_encodesFixedSizeCordinates() throws Exception {
    JwtEcdsaPublicKey p384Key =
        JwtEcdsaPublicKey.builder()
            .setParameters(
                JwtEcdsaParameters.builder()
                    .setKidStrategy(JwtEcdsaParameters.KidStrategy.BASE64_ENCODED_KEY_ID)
                    .setAlgorithm(JwtEcdsaParameters.Algorithm.ES384)
                    .build())
            .setPublicPoint(
                new ECPoint(
                    new BigInteger(
                        1,
                        Hex.decode(
                            "00f6e6d7e7ba5fb81ab7e3092b77bae411a56732887fa235ab4468f3300a7b2af253182f665f16c3f3657153765c9844")),
                    new BigInteger(
                        1,
                        Hex.decode(
                            "376fbde19bc7837d210450001a25bacb6453851a749d4d69e0d75eabfa13afb33622a2ff96aec4f22209cbffd69174df"))))
            .setIdRequirement((int) 4159170178L)
            .build();
    KeysetHandle p384Handle =
        KeysetHandle.newBuilder()
            .addEntry(KeysetHandle.importKey(p384Key).withFixedId((int) 4159170178L).makePrimary())
            .build();
    JsonObject jwkSet =
        JsonParser.parseString(JwkSetConverter.fromPublicKeysetHandle(p384Handle))
            .getAsJsonObject();
    assertThat(getCoordinate(jwkSet, "x"))
        .isEqualTo(
            Hex.decode(
                "00f6e6d7e7ba5fb81ab7e3092b77bae411a56732887fa235ab4468f3300a7b2af253182f665f16c3f3657153765c9844"));
    assertThat(getCoordinate(jwkSet, "y"))
        .isEqualTo(
            Hex.decode(
                "376fbde19bc7837d210450001a25bacb6453851a749d4d69e0d75eabfa13afb33622a2ff96aec4f22209cbffd69174df"));
  }

  @Test
  public void convertEcdsaKeysets_p521_encodesFixedSizeCordinates() throws Exception {
    JwtEcdsaPublicKey p521Key =
        JwtEcdsaPublicKey.builder()
            .setParameters(
                JwtEcdsaParameters.builder()
                    .setKidStrategy(JwtEcdsaParameters.KidStrategy.BASE64_ENCODED_KEY_ID)
                    .setAlgorithm(JwtEcdsaParameters.Algorithm.ES512)
                    .build())
            .setPublicPoint(
                new ECPoint(
                    new BigInteger(
                        1,
                        Hex.decode(
                            "00481d12cb167feb5d153def4a8cbf380a2d579d3569ff9743a2525c38e738f0b3667161f1f630ac9f18bbc5d8177dc878705d0082b289c2ae5bcf382648d8475a89")),
                    new BigInteger(
                        1,
                        Hex.decode(
                            "00f6396a1ae123a693416da5e4416473dbb3b53c48c157564695f8766d8e67e5d7540689053d86a521a16f68724d8ad3183ac1d71605eebb6135457506d38459ad0a"))))
            .setIdRequirement(1286030637)
            .build();
    KeysetHandle p521Handle =
        KeysetHandle.newBuilder()
            .addEntry(KeysetHandle.importKey(p521Key).withFixedId(1286030637).makePrimary())
            .build();
    JsonObject jwkSet =
        JsonParser.parseString(JwkSetConverter.fromPublicKeysetHandle(p521Handle))
            .getAsJsonObject();
    assertThat(getCoordinate(jwkSet, "x"))
        .isEqualTo(
            Hex.decode(
                "00481d12cb167feb5d153def4a8cbf380a2d579d3569ff9743a2525c38e738f0b3667161f1f630ac9f18bbc5d8177dc878705d0082b289c2ae5bcf382648d8475a89"));
    assertThat(getCoordinate(jwkSet, "y"))
        .isEqualTo(
            Hex.decode(
                "00f6396a1ae123a693416da5e4416473dbb3b53c48c157564695f8766d8e67e5d7540689053d86a521a16f68724d8ad3183ac1d71605eebb6135457506d38459ad0a"));
  }

  private static class KeysetAndJwkSet {
    final KeysetHandle keysetHandle;
    final String jwkSet;
    final boolean testToPublicKeysetHandle;

    KeysetAndJwkSet(KeysetHandle keysetHandle, String jwkSet) {
      this(keysetHandle, jwkSet, true);
    }

    KeysetAndJwkSet(KeysetHandle keysetHandle, String jwkSet, boolean testToPublicKeysetHandle) {
      this.keysetHandle = keysetHandle;
      this.jwkSet = jwkSet;
      this.testToPublicKeysetHandle = testToPublicKeysetHandle;
    }
  }

  @DataPoints("testCases")
  public static KeysetAndJwkSet[] testCases() throws Exception {
    return new KeysetAndJwkSet[] {
      new KeysetAndJwkSet(createEs256Keyset(), ES256_JWK_SET),
      new KeysetAndJwkSet(createEs384Keyset(), ES384_JWK_SET),
      new KeysetAndJwkSet(createEs512Keyset(), ES512_JWK_SET),
      new KeysetAndJwkSet(createEs256KeysetTink(), ES256_JWK_SET_KID, false),
      new KeysetAndJwkSet(createRs256Keyset(), RS256_JWK_SET),
      new KeysetAndJwkSet(createRs384Keyset(), RS384_JWK_SET),
      new KeysetAndJwkSet(createRs512Keyset(), RS512_JWK_SET),
      new KeysetAndJwkSet(createRs256KeysetTink(), RS256_JWK_SET_KID, false),
      new KeysetAndJwkSet(createPs256Keyset(), PS256_JWK_SET),
      new KeysetAndJwkSet(createPs384Keyset(), PS384_JWK_SET),
      new KeysetAndJwkSet(createPs512Keyset(), PS512_JWK_SET),
      new KeysetAndJwkSet(createPs256KeysetTink(), PS256_JWK_SET_KID, false),
      new KeysetAndJwkSet(createKeysetWithTwoKeys(), JWK_SET_WITH_TWO_KEYS),
      new KeysetAndJwkSet(createEs256KeysetCustomKid(), ES256_JWK_SET_KID),
      new KeysetAndJwkSet(createRs256KeysetCustomKid(), RS256_JWK_SET_KID),
      new KeysetAndJwkSet(createPs256KeysetCustomKid(), PS256_JWK_SET_KID),
      new KeysetAndJwkSet(
          createMlDsaKeyset(JwtMlDsaParameters.Algorithm.ML_DSA_44, mlDsa44PublicKey),
          ML_DSA_44_JWK_SET),
      new KeysetAndJwkSet(
          createMlDsaKeyset(JwtMlDsaParameters.Algorithm.ML_DSA_65, mlDsa65PublicKey),
          ML_DSA_65_JWK_SET),
      new KeysetAndJwkSet(
          createMlDsaKeyset(JwtMlDsaParameters.Algorithm.ML_DSA_87, mlDsa87PublicKey),
          ML_DSA_87_JWK_SET),
      new KeysetAndJwkSet(createMlDsa44KeysetTink(), ML_DSA_44_JWK_SET_KID, false),
      new KeysetAndJwkSet(createMlDsa44KeysetCustomKid(), ML_DSA_44_JWK_SET_KID),
    };
  }

  @Theory
  public void fromPublicKeysetHandle_success(
      @FromDataPoints("testCases") KeysetAndJwkSet testCase) throws Exception {
    assertEqualJwkSets(
        JwkSetConverter.fromPublicKeysetHandle(testCase.keysetHandle), testCase.jwkSet);
  }

  // This test ensures that converting a KeysetHandle to a JWK set and back results in an
  // equivalent JWK set. This also preserves the KID, because JWKs with KID will be imported
  // with custom KIDs, and then exported with the same custom KIDs.
  @Theory
  public void toPublicKeysetHandle_fromPublicKeysetHandle_success(
      @FromDataPoints("testCases") KeysetAndJwkSet testCase) throws Exception {
    assertEqualJwkSets(
        JwkSetConverter.fromPublicKeysetHandle(
            JwkSetConverter.toPublicKeysetHandle(testCase.jwkSet)),
        testCase.jwkSet);
  }

  @Theory
  public void toPublicKeysetHandle_isImportedAsExpected(
      @FromDataPoints("testCases") KeysetAndJwkSet testCase) throws Exception {
    assumeTrue(testCase.testToPublicKeysetHandle);
    KeysetHandle converted = JwkSetConverter.toPublicKeysetHandle(testCase.jwkSet);
    assertThat(converted.size()).isEqualTo(testCase.keysetHandle.size());
    for (int i = 0; i < converted.size(); i++) {
      assertTrue(converted.getAt(i).getKey().equalsKey(testCase.keysetHandle.getAt(i).getKey()));
    }
  }

  @Test
  public void jwkWithEmptyKid_kidIsPreserved() throws Exception {
    String esWithEmptyKid = ES256_JWK_SET_KID.replace("\"ENgjPA\"", "\"\"");
    assertEqualJwkSets(
        JwkSetConverter.fromPublicKeysetHandle(
            JwkSetConverter.toPublicKeysetHandle(esWithEmptyKid)),
        esWithEmptyKid);
    String rsWithEmptyKid = RS256_JWK_SET_KID.replace("\"HL1QoQ\"", "\"\"");
    assertEqualJwkSets(
        JwkSetConverter.fromPublicKeysetHandle(
            JwkSetConverter.toPublicKeysetHandle(rsWithEmptyKid)),
        rsWithEmptyKid);
    String psWithEmptyKid = PS256_JWK_SET_KID.replace("\"Wes4wg\"", "\"\"");
    assertEqualJwkSets(
        JwkSetConverter.fromPublicKeysetHandle(
            JwkSetConverter.toPublicKeysetHandle(psWithEmptyKid)),
        psWithEmptyKid);
  }

  @DataPoints("parameters")
  public static final JwtSignatureParameters[] parameters =
      exceptionIsBug(() ->
          new JwtSignatureParameters[] {
            JwtEcdsaParameters.builder()
                .setAlgorithm(JwtEcdsaParameters.Algorithm.ES256)
                .setKidStrategy(JwtEcdsaParameters.KidStrategy.BASE64_ENCODED_KEY_ID)
                .build(),
            JwtEcdsaParameters.builder()
                .setAlgorithm(JwtEcdsaParameters.Algorithm.ES384)
                .setKidStrategy(JwtEcdsaParameters.KidStrategy.BASE64_ENCODED_KEY_ID)
                .build(),
            JwtEcdsaParameters.builder()
                .setAlgorithm(JwtEcdsaParameters.Algorithm.ES512)
                .setKidStrategy(JwtEcdsaParameters.KidStrategy.BASE64_ENCODED_KEY_ID)
                .build(),
            JwtEcdsaParameters.builder()
                .setAlgorithm(JwtEcdsaParameters.Algorithm.ES256)
                .setKidStrategy(JwtEcdsaParameters.KidStrategy.IGNORED)
                .build(),
            JwtRsaSsaPkcs1Parameters.builder()
                .setModulusSizeBits(2048)
                .setPublicExponent(JwtRsaSsaPkcs1Parameters.F4)
                .setAlgorithm(JwtRsaSsaPkcs1Parameters.Algorithm.RS256)
                .setKidStrategy(JwtRsaSsaPkcs1Parameters.KidStrategy.BASE64_ENCODED_KEY_ID)
                .build(),
            JwtRsaSsaPkcs1Parameters.builder()
                .setModulusSizeBits(3072)
                .setPublicExponent(JwtRsaSsaPkcs1Parameters.F4)
                .setAlgorithm(JwtRsaSsaPkcs1Parameters.Algorithm.RS256)
                .setKidStrategy(JwtRsaSsaPkcs1Parameters.KidStrategy.BASE64_ENCODED_KEY_ID)
                .build(),
            JwtRsaSsaPkcs1Parameters.builder()
                .setModulusSizeBits(3072)
                .setPublicExponent(JwtRsaSsaPkcs1Parameters.F4)
                .setAlgorithm(JwtRsaSsaPkcs1Parameters.Algorithm.RS384)
                .setKidStrategy(JwtRsaSsaPkcs1Parameters.KidStrategy.BASE64_ENCODED_KEY_ID)
                .build(),
            JwtRsaSsaPkcs1Parameters.builder()
                .setModulusSizeBits(4096)
                .setPublicExponent(JwtRsaSsaPkcs1Parameters.F4)
                .setAlgorithm(JwtRsaSsaPkcs1Parameters.Algorithm.RS512)
                .setKidStrategy(JwtRsaSsaPkcs1Parameters.KidStrategy.BASE64_ENCODED_KEY_ID)
                .build(),
            JwtRsaSsaPkcs1Parameters.builder()
                .setModulusSizeBits(2048)
                .setPublicExponent(JwtRsaSsaPkcs1Parameters.F4)
                .setAlgorithm(JwtRsaSsaPkcs1Parameters.Algorithm.RS256)
                .setKidStrategy(JwtRsaSsaPkcs1Parameters.KidStrategy.IGNORED)
                .build(),
            JwtRsaSsaPssParameters.builder()
                .setModulusSizeBits(2048)
                .setPublicExponent(JwtRsaSsaPssParameters.F4)
                .setAlgorithm(JwtRsaSsaPssParameters.Algorithm.PS256)
                .setKidStrategy(JwtRsaSsaPssParameters.KidStrategy.BASE64_ENCODED_KEY_ID)
                .build(),
            JwtRsaSsaPssParameters.builder()
                .setModulusSizeBits(3072)
                .setPublicExponent(JwtRsaSsaPssParameters.F4)
                .setAlgorithm(JwtRsaSsaPssParameters.Algorithm.PS256)
                .setKidStrategy(JwtRsaSsaPssParameters.KidStrategy.BASE64_ENCODED_KEY_ID)
                .build(),
            JwtRsaSsaPssParameters.builder()
                .setModulusSizeBits(3072)
                .setPublicExponent(JwtRsaSsaPssParameters.F4)
                .setAlgorithm(JwtRsaSsaPssParameters.Algorithm.PS384)
                .setKidStrategy(JwtRsaSsaPssParameters.KidStrategy.BASE64_ENCODED_KEY_ID)
                .build(),
            JwtRsaSsaPssParameters.builder()
                .setModulusSizeBits(4096)
                .setPublicExponent(JwtRsaSsaPssParameters.F4)
                .setAlgorithm(JwtRsaSsaPssParameters.Algorithm.PS512)
                .setKidStrategy(JwtRsaSsaPssParameters.KidStrategy.BASE64_ENCODED_KEY_ID)
                .build(),
            JwtRsaSsaPssParameters.builder()
                .setModulusSizeBits(2048)
                .setPublicExponent(JwtRsaSsaPssParameters.F4)
                .setAlgorithm(JwtRsaSsaPssParameters.Algorithm.PS256)
                .setKidStrategy(JwtRsaSsaPssParameters.KidStrategy.IGNORED)
                .build(),
            JwtMlDsaParameters.create(
                JwtMlDsaParameters.KidStrategy.BASE64_ENCODED_KEY_ID,
                JwtMlDsaParameters.Algorithm.ML_DSA_44),
            JwtMlDsaParameters.create(
                JwtMlDsaParameters.KidStrategy.BASE64_ENCODED_KEY_ID,
                JwtMlDsaParameters.Algorithm.ML_DSA_65),
            JwtMlDsaParameters.create(
                JwtMlDsaParameters.KidStrategy.IGNORED,
                JwtMlDsaParameters.Algorithm.ML_DSA_87),
          });

  @Theory
  public void convertTinkToJwksTokenVerification_success(
      @FromDataPoints("parameters") JwtSignatureParameters parameters) throws Exception {
    if (TestUtil.isTsan()) {
      // KeysetHandle.generateNew is too slow in Tsan.
      return;
    }
    if (parameters instanceof JwtMlDsaParameters) {
      Assume.assumeFalse(TinkFipsUtil.useOnlyFips());
      Assume.assumeTrue(MlDsaVerifyConscrypt.isSupported());
    }
    KeysetHandle keysetHandle = KeysetHandle.generateNew(parameters, JwtConfig2026.get());

    String jwksString =
        JwkSetConverter.fromPublicKeysetHandle(keysetHandle.getPublicKeysetHandle());

    KeysetHandle publicKeysetHandle = JwkSetConverter.toPublicKeysetHandle(jwksString);

    JwtPublicKeySign signer =
        keysetHandle.getPrimitive(JwtConfig2026.get(), JwtPublicKeySign.class);
    JwtPublicKeyVerify verifier =
        publicKeysetHandle.getPrimitive(JwtConfig2026.get(), JwtPublicKeyVerify.class);

    RawJwt rawToken = RawJwt.newBuilder().setJwtId("jwtId").withoutExpiration().build();
    String signedCompact = signer.signAndEncode(rawToken);
    JwtValidator validator = JwtValidator.newBuilder().allowMissingExpiration().build();
    VerifiedJwt verifiedToken = verifier.verifyAndDecode(signedCompact, validator);
    assertThat(verifiedToken.getJwtId()).isEqualTo("jwtId");
  }

  @Test
  public void privateKey_fromPublicKeysetHandleFails() throws Exception {
    KeysetHandle privateKeyset =
        KeysetHandle.generateNew(
            JwtEcdsaParameters.builder()
                .setAlgorithm(JwtEcdsaParameters.Algorithm.ES256)
                .setKidStrategy(JwtEcdsaParameters.KidStrategy.IGNORED)
                .build(),
            JwtConfig2026.get());
    assertThrows(
        GeneralSecurityException.class,
        () -> JwkSetConverter.fromPublicKeysetHandle(privateKeyset));
  }

  @Test
  public void ecdsaWithoutUseAndKeyOps_toPublicKeysetHandleSuccess() throws Exception {
    String jwksString =
        "{"
            + "\"keys\":[{"
            + "\"kty\":\"EC\","
            + "\"crv\":\"P-256\","
            + "\"x\":\"KUPydf4k4cS5EGS82npjEUxKIiBfUGP3wlN49A2GxTY\","
            + "\"y\":\"b22m_Y4sT-jUJSxBVqjrW_DxWyBLopxYHTuFVfx70ZI\","
            + "\"alg\":\"ES256\""
            + "}]}";
    // ignore returned value, we only test that it worked.
    Object unused = JwkSetConverter.toPublicKeysetHandle(jwksString);
  }

  @Test
  public void ecdsaPrivateKey_fails() throws Exception {
    // Example from https://datatracker.ietf.org/doc/html/rfc7517#appendix-A.2
    String jwksString =
        "{"
            + "\"keys\":[{"
            + "\"kty\":\"EC\","
            + "\"crv\":\"P-256\","
            + "\"x\":\"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4\","
            + "\"y\":\"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM\","
            + "\"d\":\"870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE\","
            + "\"alg\":\"ES256\""
            + "}]}";
    assertThrows(
        GeneralSecurityException.class,
        () -> JwkSetConverter.toPublicKeysetHandle(jwksString));
  }

  @Test
  public void ecdsaWithUnknownField_toPublicKeysetHandleSuccess() throws Exception {
    String jwksString =
        "{"
            + "\"keys\":[{"
            + "\"kty\":\"EC\","
            + "\"crv\":\"P-256\","
            + "\"x\":\"KUPydf4k4cS5EGS82npjEUxKIiBfUGP3wlN49A2GxTY\","
            + "\"y\":\"b22m_Y4sT-jUJSxBVqjrW_DxWyBLopxYHTuFVfx70ZI\","
            + "\"alg\":\"ES256\","
            + "\"unknown\":1234,"
            + "\"use\":\"sig\","
            + "\"key_ops\":[\"verify\"]"
            + "}]}";
    // ignore returned value, we only test that it worked.
    Object unused = JwkSetConverter.toPublicKeysetHandle(jwksString);
  }

  @Test
  public void withoutKeysField_toPublicKeysetHandleFailsWithGeneralSecurityException()
      throws Exception {
    // Well-formed JSON, but missing the top-level "keys" array entirely. Before the fix, this
    // threw an uncaught NullPointerException instead of the documented GeneralSecurityException,
    // since jsonKeyset.get("keys") returns null for a Gson JsonObject that has no such member.
    String jwksString = "{}";
    assertThrows(
        GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));
  }

  @Test
  public void keysFieldIsNotAnArray_toPublicKeysetHandleFailsWithGeneralSecurityException()
      throws Exception {
    // Before the fix, this threw an uncaught IllegalStateException (from
    // JsonElement.getAsJsonArray()) instead of the documented GeneralSecurityException, because
    // the "keys" value is read and converted outside of the method's only try/catch block.
    String jwksString = "{\"keys\":\"not an array\"}";
    assertThrows(
        GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));
  }

  @Test
  public void keysArrayContainsNonObjectElement_toPublicKeysetHandleFailsWithGeneralSecurityException()
      throws Exception {
    // Before the fix, this threw an uncaught IllegalStateException (from
    // JsonElement.getAsJsonObject()) instead of the documented GeneralSecurityException.
    String jwksString = "{\"keys\":[\"not an object\"]}";
    assertThrows(
        GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));
  }

  @Test
  public void ecdsaWithoutAlg_toPublicKeysetHandleFails() throws Exception {
    String jwksString =
        "{"
            + "\"keys\":[{"
            + "\"kty\":\"EC\","
            + "\"crv\":\"P-256\","
            + "\"x\":\"KUPydf4k4cS5EGS82npjEUxKIiBfUGP3wlN49A2GxTY\","
            + "\"y\":\"b22m_Y4sT-jUJSxBVqjrW_DxWyBLopxYHTuFVfx70ZI\","
            + "\"use\":\"sig\","
            + "\"key_ops\":[\"verify\"]"
            + "}]}";
    assertThrows(
        GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));
  }

  @Test
  public void ecdsaWithoutKty_toPublicKeysetHandleFails() throws Exception {
    String jwksString =
        "{"
            + "\"keys\":[{"
            + "\"crv\":\"P-256\","
            + "\"x\":\"KUPydf4k4cS5EGS82npjEUxKIiBfUGP3wlN49A2GxTY\","
            + "\"y\":\"b22m_Y4sT-jUJSxBVqjrW_DxWyBLopxYHTuFVfx70ZI\","
            + "\"use\":\"sig\","
            + "\"alg\":\"ES256\","
            + "\"key_ops\":[\"verify\"]"
            + "}]}";
    assertThrows(
        GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));
  }

  @Test
  public void ecdsaWithoutCrv_toPublicKeysetHandleFails() throws Exception {
    String jwksString =
        "{"
            + "\"keys\":[{"
            + "\"kty\":\"EC\","
            + "\"x\":\"KUPydf4k4cS5EGS82npjEUxKIiBfUGP3wlN49A2GxTY\","
            + "\"y\":\"b22m_Y4sT-jUJSxBVqjrW_DxWyBLopxYHTuFVfx70ZI\","
            + "\"use\":\"sig\","
            + "\"alg\":\"ES256\","
            + "\"key_ops\":[\"verify\"]"
            + "}]}";
    assertThrows(
        GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));
  }

  @Test
  public void ecdsa_pointNotOnCurve_getPrimitiveFails() throws Exception {
    String jwksString =
        "{"
            + "\"keys\":[{"
            + "\"kty\":\"EC\","
            + "\"crv\":\"P-256\","
            + "\"x\":\"KUPydf4k4cS5EGS82npjEUxKIiBfUGP3wlN49A2GxTY\","
            + "\"y\":\"AAAwOQ\","
            + "\"use\":\"sig\","
            + "\"alg\":\"ES256\","
            + "\"key_ops\":[\"verify\"]"
            + "}]}";
    assertThrows(
        GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));
  }

  @Test
  public void ecdsaWithInvalidKty_toPublicKeysetHandleFails() throws Exception {
    String jwksString =
        "{"
            + "\"keys\":[{"
            + "\"kty\":\"RSA\","
            + "\"crv\":\"P-256\","
            + "\"x\":\"KUPydf4k4cS5EGS82npjEUxKIiBfUGP3wlN49A2GxTY\","
            + "\"y\":\"b22m_Y4sT-jUJSxBVqjrW_DxWyBLopxYHTuFVfx70ZI\","
            + "\"use\":\"sig\","
            + "\"alg\":\"ES256\","
            + "\"key_ops\":[\"verify\"]"
            + "}]}";
    assertThrows(
        GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));
  }

  @Test
  public void ecdsaWithInvalidCrv_toPublicKeysetHandleFails() throws Exception {
    String jwksString =
        "{"
            + "\"keys\":[{"
            + "\"kty\":\"EC\","
            + "\"crv\":\"P-384\","
            + "\"x\":\"KUPydf4k4cS5EGS82npjEUxKIiBfUGP3wlN49A2GxTY\","
            + "\"y\":\"b22m_Y4sT-jUJSxBVqjrW_DxWyBLopxYHTuFVfx70ZI\","
            + "\"use\":\"sig\","
            + "\"alg\":\"ES256\","
            + "\"key_ops\":[\"verify\"]"
            + "}]}";
    assertThrows(
        GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));
  }

  @Test
  public void ecdsaWithInvalidUse_toPublicKeysetHandleFails() throws Exception {
    String jwksString =
        "{"
            + "\"keys\":[{"
            + "\"kty\":\"EC\","
            + "\"crv\":\"P-256\","
            + "\"x\":\"KUPydf4k4cS5EGS82npjEUxKIiBfUGP3wlN49A2GxTY\","
            + "\"y\":\"b22m_Y4sT-jUJSxBVqjrW_DxWyBLopxYHTuFVfx70ZI\","
            + "\"use\":\"invalid\","
            + "\"alg\":\"ES256\","
            + "\"key_ops\":[\"verify\"]"
            + "}]}";
    assertThrows(
        GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));
  }

  @Test
  public void ecdsaWithInvalidKeyOps_toPublicKeysetHandleFails() throws Exception {
    String jwksString =
        "{"
            + "\"keys\":[{"
            + "\"kty\":\"EC\","
            + "\"crv\":\"P-256\","
            + "\"x\":\"KUPydf4k4cS5EGS82npjEUxKIiBfUGP3wlN49A2GxTY\","
            + "\"y\":\"b22m_Y4sT-jUJSxBVqjrW_DxWyBLopxYHTuFVfx70ZI\","
            + "\"use\":\"sig\","
            + "\"alg\":\"ES256\","
            + "\"key_ops\":[\"invalid\"]"
            + "}]}";
    assertThrows(
        GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));
  }

  @Test
  public void ecdsaWithStringKeyOps_toPublicKeysetHandleFails() throws Exception {
    String jwksString =
        "{"
            + "\"keys\":[{"
            + "\"kty\":\"EC\","
            + "\"crv\":\"P-256\","
            + "\"x\":\"KUPydf4k4cS5EGS82npjEUxKIiBfUGP3wlN49A2GxTY\","
            + "\"y\":\"b22m_Y4sT-jUJSxBVqjrW_DxWyBLopxYHTuFVfx70ZI\","
            + "\"use\":\"sig\","
            + "\"alg\":\"ES256\","
            + "\"key_ops\":\"verify\""
            + "}]}";
    assertThrows(
        GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));
  }

  @Test
  public void rsaWithoutUseAndKeyOps_toPublicKeysetHandleSuccess() throws Exception {
    String jwksString =
        "{\"keys\":[{\"kty\":\"RSA\","
            + "\"n\":\"AM90NXQrAtt6KPSevzv9nbLJ2g_WPDH4zTwOo1slR8qC2chi6mH4TONOyAracdhQaoPwtMKge2ks"
            + "dJi1GaYwl975uvZEd9J1G078tlGrKPpy5I_OHseYDoeP8EgXawNII5ayFo-Ch_ZTxyzOuWmeb3DJft177D7T"
            + "Foz-zrMoTDGV4gwhBPeVfSk5DYvY06hF740KZq89nXBX_51KE5C-M9hBJMK9VA7BiGM8qjeu7l7ppXdzfvf6"
            + "azfkIogKMV7Xk0aw6nCW6h49BYuIu3TVjiToLEu5kX0z501whcCI8SA1tlicl7CzOCvVF70vg03RAB5vZQWY"
            + "2oFr3AwKBYDHvsc\","
            + "\"e\":\"AQAB\",\"alg\":\"RS256\"}]}";
    // ignore returned value, we only test that it worked.
    Object unused = JwkSetConverter.toPublicKeysetHandle(jwksString);

    String psJwksString = jwksString.replace("RS256", "PS256");
    // ignore returned value, we only test that it worked.
    unused = JwkSetConverter.toPublicKeysetHandle(psJwksString);
  }

  @Test
  public void rsaWithUnknownField_toPublicKeysetHandleSuccess() throws Exception {
    String jwksString =
        "{\"keys\":[{\"kty\":\"RSA\","
            + "\"n\":\"AM90NXQrAtt6KPSevzv9nbLJ2g_WPDH4zTwOo1slR8qC2chi6mH4TONOyAracdhQaoPwtMKge2ks"
            + "dJi1GaYwl975uvZEd9J1G078tlGrKPpy5I_OHseYDoeP8EgXawNII5ayFo-Ch_ZTxyzOuWmeb3DJft177D7T"
            + "Foz-zrMoTDGV4gwhBPeVfSk5DYvY06hF740KZq89nXBX_51KE5C-M9hBJMK9VA7BiGM8qjeu7l7ppXdzfvf6"
            + "azfkIogKMV7Xk0aw6nCW6h49BYuIu3TVjiToLEu5kX0z501whcCI8SA1tlicl7CzOCvVF70vg03RAB5vZQWY"
            + "2oFr3AwKBYDHvsc\","
            + "\"unknown\":1234,"
            + "\"e\":\"AQAB\",\"use\":\"sig\",\"alg\":\"RS256\",\"key_ops\":[\"verify\"]}]}";
    // ignore returned value, we only test that it worked.
    Object unused = JwkSetConverter.toPublicKeysetHandle(jwksString);

    String psJwksString = jwksString.replace("RS256", "PS256");
    // ignore returned value, we only test that it worked.
    unused = JwkSetConverter.toPublicKeysetHandle(psJwksString);
  }

  @Test
  public void rsaPrivateKey_fails() throws Exception {
    // Example from https://datatracker.ietf.org/doc/html/rfc7517#appendix-A.2
    String jwksString =
        "{\"keys\":["
            + "{\"kty\":\"RSA\","
            + "\"n\":\"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4"
            + "cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMst"
            + "n64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2Q"
            + "vzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbIS"
            + "D08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw"
            + "0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw\","
            + "\"e\":\"AQAB\","
            + "\"d\":\"X4cTteJY_gn4FYPsXB8rdXix5vwsg1FLN5E3EaG6RJoVH-HLLKD9"
            + "M7dx5oo7GURknchnrRweUkC7hT5fJLM0WbFAKNLWY2vv7B6NqXSzUvxT0_YSfqij"
            + "wp3RTzlBaCxWp4doFk5N2o8Gy_nHNKroADIkJ46pRUohsXywbReAdYaMwFs9tv8d"
            + "_cPVY3i07a3t8MN6TNwm0dSawm9v47UiCl3Sk5ZiG7xojPLu4sbg1U2jx4IBTNBz"
            + "nbJSzFHK66jT8bgkuqsk0GjskDJk19Z4qwjwbsnn4j2WBii3RL-Us2lGVkY8fkFz"
            + "me1z0HbIkfz0Y6mqnOYtqc0X4jfcKoAC8Q\","
            + "\"p\":\"83i-7IvMGXoMXCskv73TKr8637FiO7Z27zv8oj6pbWUQyLPQBQxtPV"
            + "nwD20R-60eTDmD2ujnMt5PoqMrm8RfmNhVWDtjjMmCMjOpSXicFHj7XOuVIYQyqV"
            + "WlWEh6dN36GVZYk93N8Bc9vY41xy8B9RzzOGVQzXvNEvn7O0nVbfs\","
            + "\"q\":\"3dfOR9cuYq-0S-mkFLzgItgMEfFzB2q3hWehMuG0oCuqnb3vobLyum"
            + "qjVZQO1dIrdwgTnCdpYzBcOfW5r370AFXjiWft_NGEiovonizhKpo9VVS78TzFgx"
            + "kIdrecRezsZ-1kYd_s1qDbxtkDEgfAITAG9LUnADun4vIcb6yelxk\","
            + "\"dp\":\"G4sPXkc6Ya9y8oJW9_ILj4xuppu0lzi_H7VTkS8xj5SdX3coE0oim"
            + "YwxIi2emTAue0UOa5dpgFGyBJ4c8tQ2VF402XRugKDTP8akYhFo5tAA77Qe_Nmtu"
            + "YZc3C3m3I24G2GvR5sSDxUyAN2zq8Lfn9EUms6rY3Ob8YeiKkTiBj0\","
            + "\"dq\":\"s9lAH9fggBsoFR8Oac2R_E2gw282rT2kGOAhvIllETE1efrA6huUU"
            + "vMfBcMpn8lqeW6vzznYY5SSQF7pMdC_agI3nG8Ibp1BUb0JUiraRNqUfLhcQb_d9"
            + "GF4Dh7e74WbRsobRonujTYN1xCaP6TO61jvWrX-L18txXw494Q_cgk\","
            + "\"qi\":\"GyM_p6JrXySiz1toFgKbWV-JdI3jQ4ypu9rbMWx3rQJBfmt0FoYzg"
            + "UIZEVFEcOqwemRN81zoDAaa-Bk0KWNGDjJHZDdDmFhW3AN7lI-puxk_mHZGJ11rx"
            + "yR8O55XLSe3SPmRfKwZI6yU24ZxvQKFYItdldUKGzO6Ia6zTKhAVRU\","
            + "\"alg\":\"RS256\","
            + "\"kid\":\"2011-04-29\"}]}";
    assertThrows(
        GeneralSecurityException.class,
        () -> JwkSetConverter.toPublicKeysetHandle(jwksString));

    String psJwksString = jwksString.replace("RS256", "PS256");
    assertThrows(
        GeneralSecurityException.class,
        () -> JwkSetConverter.toPublicKeysetHandle(psJwksString));
  }

  @Test
  public void rsaWithoutAlg_toPublicKeysetHandleFails() throws Exception {
    String jwksString =
        "{\"keys\":[{\"kty\":\"RSA\","
            + "\"n\":\"AM90NXQrAtt6KPSevzv9nbLJ2g_WPDH4zTwOo1slR8qC2chi6mH4TONOyAracdhQaoPwtMKge2ks"
            + "dJi1GaYwl975uvZEd9J1G078tlGrKPpy5I_OHseYDoeP8EgXawNII5ayFo-Ch_ZTxyzOuWmeb3DJft177D7T"
            + "Foz-zrMoTDGV4gwhBPeVfSk5DYvY06hF740KZq89nXBX_51KE5C-M9hBJMK9VA7BiGM8qjeu7l7ppXdzfvf6"
            + "azfkIogKMV7Xk0aw6nCW6h49BYuIu3TVjiToLEu5kX0z501whcCI8SA1tlicl7CzOCvVF70vg03RAB5vZQWY"
            + "2oFr3AwKBYDHvsc\","
            + "\"e\":\"AQAB\",\"use\":\"sig\",\"key_ops\":[\"verify\"]}]}";
    assertThrows(
        GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));
  }

  @Test
  public void rsaWithoutKty_toPublicKeysetHandleFails() throws Exception {
    String jwksString =
        "{\"keys\":[{"
            + "\"n\":\"AM90NXQrAtt6KPSevzv9nbLJ2g_WPDH4zTwOo1slR8qC2chi6mH4TONOyAracdhQaoPwtMKge2ks"
            + "dJi1GaYwl975uvZEd9J1G078tlGrKPpy5I_OHseYDoeP8EgXawNII5ayFo-Ch_ZTxyzOuWmeb3DJft177D7T"
            + "Foz-zrMoTDGV4gwhBPeVfSk5DYvY06hF740KZq89nXBX_51KE5C-M9hBJMK9VA7BiGM8qjeu7l7ppXdzfvf6"
            + "azfkIogKMV7Xk0aw6nCW6h49BYuIu3TVjiToLEu5kX0z501whcCI8SA1tlicl7CzOCvVF70vg03RAB5vZQWY"
            + "2oFr3AwKBYDHvsc\","
            + "\"e\":\"AQAB\",\"use\":\"sig\",\"alg\":\"RS256\",\"key_ops\":[\"verify\"]}]}";
    assertThrows(
        GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));

    String psJwksString = jwksString.replace("RS256", "PS256");
    assertThrows(
        GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(psJwksString));
  }

  @Test
  public void rsaWithSmallN_getPrimitiveFails() throws Exception {
    String jwksString =
        "{\"keys\":[{\"kty\":\"RSA\","
            + "\"n\":\"AAAwOQ\","
            + "\"e\":\"AQAB\",\"use\":\"sig\",\"alg\":\"RS256\",\"key_ops\":[\"verify\"]}]}";
    assertThrows(
        GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));

    String psJwksString = jwksString.replace("RS256", "PS256");
    assertThrows(
        GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(psJwksString));
  }

  @Test
  public void rsaWithInvalidKty_toPublicKeysetHandleFails() throws Exception {
    String jwksString =
        "{\"keys\":[{\"kty\":\"EC\","
            + "\"n\":\"AM90NXQrAtt6KPSevzv9nbLJ2g_WPDH4zTwOo1slR8qC2chi6mH4TONOyAracdhQaoPwtMKge2ks"
            + "dJi1GaYwl975uvZEd9J1G078tlGrKPpy5I_OHseYDoeP8EgXawNII5ayFo-Ch_ZTxyzOuWmeb3DJft177D7T"
            + "Foz-zrMoTDGV4gwhBPeVfSk5DYvY06hF740KZq89nXBX_51KE5C-M9hBJMK9VA7BiGM8qjeu7l7ppXdzfvf6"
            + "azfkIogKMV7Xk0aw6nCW6h49BYuIu3TVjiToLEu5kX0z501whcCI8SA1tlicl7CzOCvVF70vg03RAB5vZQWY"
            + "2oFr3AwKBYDHvsc\","
            + "\"e\":\"AQAB\",\"use\":\"sig\",\"alg\":\"RS256\",\"key_ops\":[\"verify\"]}]}";
    assertThrows(
        GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));

    String psJwksString = jwksString.replace("RS256", "PS256");
    assertThrows(
        GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(psJwksString));
  }

  @Test
  public void rsaWithInvalidUse_toPublicKeysetHandleFails() throws Exception {
    String jwksString =
        "{\"keys\":[{\"kty\":\"RSA\","
            + "\"n\":\"AM90NXQrAtt6KPSevzv9nbLJ2g_WPDH4zTwOo1slR8qC2chi6mH4TONOyAracdhQaoPwtMKge2ks"
            + "dJi1GaYwl975uvZEd9J1G078tlGrKPpy5I_OHseYDoeP8EgXawNII5ayFo-Ch_ZTxyzOuWmeb3DJft177D7T"
            + "Foz-zrMoTDGV4gwhBPeVfSk5DYvY06hF740KZq89nXBX_51KE5C-M9hBJMK9VA7BiGM8qjeu7l7ppXdzfvf6"
            + "azfkIogKMV7Xk0aw6nCW6h49BYuIu3TVjiToLEu5kX0z501whcCI8SA1tlicl7CzOCvVF70vg03RAB5vZQWY"
            + "2oFr3AwKBYDHvsc\","
            + "\"e\":\"AQAB\",\"use\":\"invalid\",\"alg\":\"RS256\",\"key_ops\":[\"verify\"]}]}";
    assertThrows(
        GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));

    String psJwksString = jwksString.replace("RS256", "PS256");
    assertThrows(
        GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(psJwksString));
  }

  @Test
  public void rsaWithInvalidKeyOps_toPublicKeysetHandleFails() throws Exception {
    String jwksString =
        "{\"keys\":[{\"kty\":\"RSA\","
            + "\"n\":\"AM90NXQrAtt6KPSevzv9nbLJ2g_WPDH4zTwOo1slR8qC2chi6mH4TONOyAracdhQaoPwtMKge2ks"
            + "dJi1GaYwl975uvZEd9J1G078tlGrKPpy5I_OHseYDoeP8EgXawNII5ayFo-Ch_ZTxyzOuWmeb3DJft177D7T"
            + "Foz-zrMoTDGV4gwhBPeVfSk5DYvY06hF740KZq89nXBX_51KE5C-M9hBJMK9VA7BiGM8qjeu7l7ppXdzfvf6"
            + "azfkIogKMV7Xk0aw6nCW6h49BYuIu3TVjiToLEu5kX0z501whcCI8SA1tlicl7CzOCvVF70vg03RAB5vZQWY"
            + "2oFr3AwKBYDHvsc\","
            + "\"e\":\"AQAB\",\"use\":\"sig\",\"alg\":\"RS256\",\"key_ops\":[\"invalid\"]}]}";
    assertThrows(
        GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));

    String psJwksString = jwksString.replace("RS256", "PS256");
    assertThrows(
        GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(psJwksString));
  }

  @Test
  public void rsaWithStringKeyOps_toPublicKeysetHandleFails() throws Exception {
    String jwksString =
        "{\"keys\":[{\"kty\":\"RSA\","
            + "\"n\":\"AM90NXQrAtt6KPSevzv9nbLJ2g_WPDH4zTwOo1slR8qC2chi6mH4TONOyAracdhQaoPwtMKge2ks"
            + "dJi1GaYwl975uvZEd9J1G078tlGrKPpy5I_OHseYDoeP8EgXawNII5ayFo-Ch_ZTxyzOuWmeb3DJft177D7T"
            + "Foz-zrMoTDGV4gwhBPeVfSk5DYvY06hF740KZq89nXBX_51KE5C-M9hBJMK9VA7BiGM8qjeu7l7ppXdzfvf6"
            + "azfkIogKMV7Xk0aw6nCW6h49BYuIu3TVjiToLEu5kX0z501whcCI8SA1tlicl7CzOCvVF70vg03RAB5vZQWY"
            + "2oFr3AwKBYDHvsc\","
            + "\"e\":\"AQAB\",\"use\":\"sig\",\"alg\":\"RS256\",\"key_ops\":\"verify\"}]}";
    assertThrows(
        GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));

    String psJwksString = jwksString.replace("RS256", "PS256");
    assertThrows(
        GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(psJwksString));
  }

  @Test
  public void jwksetWithDuplicateMapKey_fails() throws Exception {
    String jwkSetWithDuplicateMapKey =
        "{\"keys\":[{"
            + "\"kty\":\"EC\","
            + "\"kty\":\"EC\","
            + "\"crv\":\"P-256\","
            + "\"x\":\"EM8jrqGMse-PGZQnafIcgEOZ061DiA-y9aBhiBnSDKA\","
            + "\"y\":\"UxCtK0wAqQG_e5vpr7SSgJNKt5h4z3FGZtAuBLng1uE\","
            + "\"use\":\"sig\",\"alg\":\"ES256\",\"key_ops\":[\"verify\"]}]}";
    assertThrows(
        GeneralSecurityException.class,
        () -> JwkSetConverter.toPublicKeysetHandle(jwkSetWithDuplicateMapKey));
  }

  @Test
  public void jwksetAsJsonArray_fails() throws Exception {
    String jwksetAsJsonArray =
        "[{"
            + "\"kty\":\"EC\","
            + "\"crv\":\"P-256\","
            + "\"x\":\"EM8jrqGMse-PGZQnafIcgEOZ061DiA-y9aBhiBnSDKA\","
            + "\"y\":\"UxCtK0wAqQG_e5vpr7SSgJNKt5h4z3FGZtAuBLng1uE\","
            + "\"use\":\"sig\",\"alg\":\"ES256\",\"key_ops\":[\"verify\"]}]";
    assertThrows(
        GeneralSecurityException.class,
        () -> JwkSetConverter.toPublicKeysetHandle(jwksetAsJsonArray));
  }

  @Test
  public void toPublicKeysetHandle_missingOrInvalidKeysArray_throwsGeneralSecurityException()
      throws Exception {
    GeneralSecurityException e1 =
        assertThrows(
            GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle("{}"));
    assertThat(e1).hasMessageThat().contains("JWK set must contain a 'keys' array");

    GeneralSecurityException e2 =
        assertThrows(
            GeneralSecurityException.class,
            () -> JwkSetConverter.toPublicKeysetHandle("{\"a\":1}"));
    assertThat(e2).hasMessageThat().contains("JWK set must contain a 'keys' array");

    GeneralSecurityException e3 =
        assertThrows(
            GeneralSecurityException.class,
            () -> JwkSetConverter.toPublicKeysetHandle("{\"keys\":\"x\"}"));
    assertThat(e3).hasMessageThat().contains("JWK set must contain a 'keys' array");

    GeneralSecurityException e4 =
        assertThrows(
            GeneralSecurityException.class,
            () -> JwkSetConverter.toPublicKeysetHandle("{\"keys\":{}}"));
    assertThat(e4).hasMessageThat().contains("JWK set must contain a 'keys' array");
  }

  @Test
  public void toPublicKeysetHandle_keyEntryNotJsonObject_throwsGeneralSecurityException()
      throws Exception {
    GeneralSecurityException e1 =
        assertThrows(
            GeneralSecurityException.class,
            () -> JwkSetConverter.toPublicKeysetHandle("{\"keys\":[\"x\"]}"));
    assertThat(e1).hasMessageThat().contains("JWK set entry is not a JSON object");

    GeneralSecurityException e2 =
        assertThrows(
            GeneralSecurityException.class,
            () -> JwkSetConverter.toPublicKeysetHandle("{\"keys\":[[]]}"));
    assertThat(e2).hasMessageThat().contains("JWK set entry is not a JSON object");
  }

  @Test
  public void toPublicKeysetHandle_invalidAlgString_throwsGeneralSecurityException()
      throws Exception {
    GeneralSecurityException e1 =
        assertThrows(
            GeneralSecurityException.class,
            () -> JwkSetConverter.toPublicKeysetHandle("{\"keys\":[{\"alg\":\"\"}]}"));
    assertThat(e1).hasMessageThat().contains("unexpected alg value: ");

    GeneralSecurityException e2 =
        assertThrows(
            GeneralSecurityException.class,
            () -> JwkSetConverter.toPublicKeysetHandle("{\"keys\":[{\"alg\":\"E\"}]}"));
    assertThat(e2).hasMessageThat().contains("unexpected alg value: E");
  }

  @Test
  @SuppressWarnings("InlineMeInliner")
  public void deprecatedFromKeysetHandle_sameAs_fromPublicKeysetHandle()
      throws Exception {
    KeysetHandle handle = createEs256Keyset();
    assertEqualJwkSets(
        JwkSetConverter.fromKeysetHandle(handle, KeyAccess.publicAccess()),
        JwkSetConverter.fromPublicKeysetHandle(handle));
  }

  @Test
  @SuppressWarnings("InlineMeInliner")
  public void deprecatedToKeysetHandle_sameAs_toPublicKeysetHandle()
      throws Exception {
    KeysetHandle handle = JwkSetConverter.toPublicKeysetHandle(ES256_JWK_SET);
    KeysetHandle deprecatedHandle =
        JwkSetConverter.toKeysetHandle(ES256_JWK_SET, KeyAccess.publicAccess());
    assertEqualJwkSets(
      JwkSetConverter.fromPublicKeysetHandle(handle),
      JwkSetConverter.fromPublicKeysetHandle(deprecatedHandle));
  }

  @Test
  public void toPublicKeysetHandle_ecdsaPrivateKey_throwsGeneralSecurityException()
      throws Exception {
    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class,
            () ->
                JwkSetConverter.toPublicKeysetHandle(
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
                JwkSetConverter.toPublicKeysetHandle(
                    "{\"keys\":[{\"alg\":\"RS256\",\"kty\":\"RSA\",\"n\":\"AAAA\",\"e\":\"AQAB\",\"d\":\"AAAA\"}]}"));
    assertThat(e).hasMessageThat().contains("importing RSA private keys is not implemented");
  }

  @Test
  public void toPublicKeysetHandle_badBase64InKey_throwsGeneralSecurityException()
      throws Exception {
    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class,
            () ->
                JwkSetConverter.toPublicKeysetHandle(
                    "{\"keys\":[{\"alg\":\"ES256\",\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"A\",\"y\":\"AA\"}]}"));
    assertThat(e).hasMessageThat().contains("invalid JWK key entry");
  }

  @Test
  public void toPublicKeysetHandle_mlDsaWithoutUseAndKeyOps_success() throws Exception {
    Assume.assumeFalse(TinkFipsUtil.useOnlyFips());
    Assume.assumeTrue(MlDsaVerifyConscrypt.isSupported());
    String jwksString =
        "{\"keys\":[{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\""
            + Base64.urlSafeEncode(mlDsa44PublicKey)
            + "\"}]}";

    assertThat(JwkSetConverter.toPublicKeysetHandle(jwksString)).isNotNull();
  }

  @Test
  public void toPublicKeysetHandle_mlDsaWithoutAlg_throwsGeneralSecurityException()
      throws Exception {
    Assume.assumeFalse(TinkFipsUtil.useOnlyFips());
    Assume.assumeTrue(MlDsaVerifyConscrypt.isSupported());
    String jwksString =
        "{\"keys\":[{\"kty\":\"AKP\",\"pub\":\"" + Base64.urlSafeEncode(mlDsa44PublicKey) + "\"}]}";

    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));
    assertThat(e).hasMessageThat().contains("alg not found");
  }

  @Test
  public void toPublicKeysetHandle_mlDsaWithUnknownAlg_throwsGeneralSecurityException()
      throws Exception {
    Assume.assumeFalse(TinkFipsUtil.useOnlyFips());
    Assume.assumeTrue(MlDsaVerifyConscrypt.isSupported());
    String jwksString =
        "{\"keys\":[{\"kty\":\"AKP\",\"alg\":\"ML-DSA-99\",\"pub\":\""
            + Base64.urlSafeEncode(mlDsa44PublicKey)
            + "\"}]}";

    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));
    assertThat(e).hasMessageThat().contains("Unknown ML-DSA Algorithm: ML-DSA-99");
  }

  @Test
  public void toPublicKeysetHandle_mlDsaWithoutKty_throwsGeneralSecurityException()
      throws Exception {
    Assume.assumeFalse(TinkFipsUtil.useOnlyFips());
    Assume.assumeTrue(MlDsaVerifyConscrypt.isSupported());
    String jwksString =
        "{\"keys\":[{\"alg\":\"ML-DSA-44\",\"pub\":\""
            + Base64.urlSafeEncode(mlDsa44PublicKey)
            + "\"}]}";

    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));
    assertThat(e).hasMessageThat().contains("kty not found");
  }

  @Test
  public void toPublicKeysetHandle_mlDsaWithInvalidKty_throwsGeneralSecurityException()
      throws Exception {
    Assume.assumeFalse(TinkFipsUtil.useOnlyFips());
    Assume.assumeTrue(MlDsaVerifyConscrypt.isSupported());
    String jwksString =
        "{\"keys\":[{\"kty\":\"EC\",\"alg\":\"ML-DSA-44\",\"pub\":\""
            + Base64.urlSafeEncode(mlDsa44PublicKey)
            + "\"}]}";

    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));
    assertThat(e).hasMessageThat().contains("unexpected kty value: EC");
  }

  @Test
  public void toPublicKeysetHandle_mlDsaWithoutPub_throwsGeneralSecurityException()
      throws Exception {
    Assume.assumeFalse(TinkFipsUtil.useOnlyFips());
    Assume.assumeTrue(MlDsaVerifyConscrypt.isSupported());
    String jwksString = "{\"keys\":[{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\"}]}";

    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));
    assertThat(e).hasMessageThat().contains("pub not found");
  }

  @Test
  public void toPublicKeysetHandle_mlDsaWithPublicKeyOfOtherAlg_throwsGeneralSecurityException()
      throws Exception {
    Assume.assumeFalse(TinkFipsUtil.useOnlyFips());
    Assume.assumeTrue(MlDsaVerifyConscrypt.isSupported());
    String jwksString =
        "{\"keys\":[{\"kty\":\"AKP\",\"alg\":\"ML-DSA-65\",\"pub\":\""
            + Base64.urlSafeEncode(mlDsa44PublicKey)
            + "\"}]}";

    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));
    assertThat(e).hasMessageThat().contains("Incorrect public key size for ML-DSA-65");
  }

  @Test
  public void toPublicKeysetHandle_mlDsaWithInvalidUse_throwsGeneralSecurityException()
      throws Exception {
    Assume.assumeFalse(TinkFipsUtil.useOnlyFips());
    Assume.assumeTrue(MlDsaVerifyConscrypt.isSupported());
    String jwksString =
        "{\"keys\":[{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\""
            + Base64.urlSafeEncode(mlDsa44PublicKey)
            + "\",\"use\":\"enc\"}]}";

    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));
    assertThat(e).hasMessageThat().contains("unexpected use value: enc");
  }

  @Test
  public void toPublicKeysetHandle_mlDsaWithInvalidKeyOps_throwsGeneralSecurityException()
      throws Exception {
    Assume.assumeFalse(TinkFipsUtil.useOnlyFips());
    Assume.assumeTrue(MlDsaVerifyConscrypt.isSupported());
    String jwksString =
        "{\"keys\":[{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\""
            + Base64.urlSafeEncode(mlDsa44PublicKey)
            + "\",\"key_ops\":[\"sign\"]}]}";

    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));
    assertThat(e).hasMessageThat().contains("unexpected keyOps value: sign");
  }

  @Test
  public void toPublicKeysetHandle_mlDsaPrivateKey_throwsGeneralSecurityException()
      throws Exception {
    Assume.assumeFalse(TinkFipsUtil.useOnlyFips());
    Assume.assumeTrue(MlDsaVerifyConscrypt.isSupported());
    String jwksString =
        "{\"keys\":[{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\""
            + Base64.urlSafeEncode(mlDsa44PublicKey)
            + "\",\"priv\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}]}";

    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));
    assertThat(e).hasMessageThat().contains("importing ML-DSA private keys is not implemented");
  }

  @Test
  public void toPublicKeysetHandle_badBase64InMlDsaKey_throwsGeneralSecurityException()
      throws Exception {
    Assume.assumeFalse(TinkFipsUtil.useOnlyFips());
    Assume.assumeTrue(MlDsaVerifyConscrypt.isSupported());
    String jwksString = "{\"keys\":[{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\"A\"}]}";

    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class, () -> JwkSetConverter.toPublicKeysetHandle(jwksString));
    assertThat(e).hasMessageThat().contains("invalid JWK key entry");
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
        JwkSetConverter.toPublicKeysetHandle(makeEs256Jwk(CANONICAL_X, CANONICAL_Y));
    assertThat(handle.size()).isEqualTo(1);
    String exported = JwkSetConverter.fromPublicKeysetHandle(handle);
    JsonObject jsonKey =
        JsonParser.parseString(exported)
            .getAsJsonObject()
            .get("keys")
            .getAsJsonArray()
            .get(0)
            .getAsJsonObject();
    assertThat(jsonKey.get("x").getAsString()).isEqualTo(CANONICAL_X);
    assertThat(jsonKey.get("y").getAsString()).isEqualTo(CANONICAL_Y);
  }

  @Test
  public void toPublicKeysetHandle_strippedLeadingZeroXCoordinate_rejected() throws Exception {
    // RFC 7518 §6.2.1.2 mandates that x-coordinate octet sequences MUST be the full size of a
    // coordinate for the curve (32 octets for P-256). Must reject a 31-byte coordinate.
    byte[] rawX = Base64.urlSafeDecode(CANONICAL_X);
    assertThat(rawX).hasLength(32);
    assertThat(rawX[0]).isEqualTo((byte) 0);

    byte[] x31 = Arrays.copyOfRange(rawX, 1, rawX.length);
    String x31B64 = Base64.urlSafeEncode(x31);

    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class,
            () -> JwkSetConverter.toPublicKeysetHandle(makeEs256Jwk(x31B64, CANONICAL_Y)));
    assertThat(e).hasMessageThat().contains("invalid length of x");
  }

  @Test
  public void toPublicKeysetHandle_extraLeadingZeroXCoordinate_rejected() throws Exception {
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
            () -> JwkSetConverter.toPublicKeysetHandle(makeEs256Jwk(x33B64, CANONICAL_Y)));
    assertThat(e).hasMessageThat().contains("invalid length of x");
  }

  @Test
  public void toPublicKeysetHandle_strippedLeadingZeroYCoordinate_rejected() throws Exception {
    // RFC 7518 §6.2.1.3 mandates that y-coordinate octet sequences MUST be the full size of a
    // coordinate for the curve (32 octets for P-256). Must reject a 31-byte coordinate.
    byte[] rawY = Base64.urlSafeDecode(CANONICAL_Y);
    assertThat(rawY).hasLength(32);

    byte[] y31 = Arrays.copyOfRange(rawY, 1, rawY.length);
    String y31B64 = Base64.urlSafeEncode(y31);

    GeneralSecurityException e =
        assertThrows(
            GeneralSecurityException.class,
            () -> JwkSetConverter.toPublicKeysetHandle(makeEs256Jwk(CANONICAL_X, y31B64)));
    assertThat(e).hasMessageThat().contains("invalid length of y");
  }

  @Test
  public void toPublicKeysetHandle_extraLeadingZeroYCoordinate_rejected() throws Exception {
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
            () -> JwkSetConverter.toPublicKeysetHandle(makeEs256Jwk(CANONICAL_Y, y33B64)));
    assertThat(e).hasMessageThat().contains("invalid length of y");
  }
}
