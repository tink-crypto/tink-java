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

import static com.google.crypto.tink.internal.Util.isPrefix;
import static java.nio.charset.StandardCharsets.UTF_8;

import android.crypto.hpke.Hpke;
import android.crypto.hpke.Message;
import com.google.crypto.tink.AccessesPartialKey;
import com.google.crypto.tink.HybridDecrypt;
import com.google.crypto.tink.HybridEncrypt;
import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.hybrid.HpkeParameters;
import com.google.crypto.tink.hybrid.HpkePrivateKey;
import com.google.crypto.tink.internal.ConscryptUtil;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Provider;
import java.util.Arrays;

/**
 * ML-KEM HPKE decryption implementation using the Android HPKE API.
 *
 * <p>Supports {@link HpkeParameters.KemId#ML_KEM_768} and {@link HpkeParameters.KemId#ML_KEM_1024}
 * as defined in https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/.
 */
public final class MlKemHpkeConscryptDecrypt implements HybridDecrypt {
  private static final byte[] emptyAssociatedData = new byte[0];
  private static final byte[] testWorkloadBytes = "Workload".getBytes(UTF_8);
  private static final byte[] testContextInfoBytes = "ContextInfo".getBytes(UTF_8);

  /** Returns a new instance of {@link HybridDecrypt} for ML-KEM HPKE that uses Conscrypt. */
  @AccessesPartialKey
  public static HybridDecrypt create(HpkePrivateKey privateKey) throws GeneralSecurityException {
    if (!MlKemHpkeConscryptEncrypt.isSupported(privateKey.getParameters().getKemId())) {
      throw new GeneralSecurityException(
          "Can't use "
              + privateKey.getParameters().getKemId()
              + ", as we might be in FIPS mode, Conscrypt is not available, or the platform does"
              + " not support it.");
    }

    MlKemHpkeConscryptDecrypt result = AndroidMlKemHpkeDecryptImpl.create(privateKey);

    // Verify that the public key and the private key match by creating and verifying a dummy
    // encryption. It's suboptimal to do it this way, but at this time we prefer to not have our
    // own key derivation implementation, and some check is better than nothing.
    HybridEncrypt encrypt = MlKemHpkeConscryptEncrypt.create(privateKey.getPublicKey());
    byte[] ciphertext = encrypt.encrypt(testWorkloadBytes, testContextInfoBytes);
    byte[] plaintext;
    try {
      plaintext = result.decrypt(ciphertext, testContextInfoBytes);
    } catch (GeneralSecurityException e) {
      throw new GeneralSecurityException(
          "Public key and private key do not match, cannot create HybridDecrypt instance", e);
    }
    if (!Arrays.equals(plaintext, testWorkloadBytes)) {
      throw new GeneralSecurityException(
          "Public key and private key do not match, cannot create HybridDecrypt instance");
    }

    return result;
  }

  private final PrivateKey recipientPrivateKey;
  private final String hpkeSuiteName;
  private final Provider conscryptProvider;
  private final int encapsulatedKeyLength;
  private final byte[] outputPrefix;

  private MlKemHpkeConscryptDecrypt(
      PrivateKey recipientPrivateKey,
      String hpkeSuiteName,
      Provider conscryptProvider,
      int encapsulatedKeyLength,
      byte[] outputPrefix) {
    this.recipientPrivateKey = recipientPrivateKey;
    this.hpkeSuiteName = hpkeSuiteName;
    this.conscryptProvider = conscryptProvider;
    this.encapsulatedKeyLength = encapsulatedKeyLength;
    this.outputPrefix = outputPrefix;
  }

  @Override
  public byte[] decrypt(final byte[] ciphertext, final byte[] contextInfo)
      throws GeneralSecurityException {
    return AndroidMlKemHpkeDecryptImpl.decrypt(this, ciphertext, contextInfo);
  }

  // Nested class to isolate Android HPKE API dependencies. It's a way to prevent class
  // verification failures on older devices by leveraging lazy class verification.
  // Note that it does not allow us to compile this code against API level below 37.
  // Instead, what it ensures is that our code (compiled against the API level 37+) will be able
  // to run on a device with a lower API level and handle the absence of the required APIs
  // gracefully.
  @SuppressWarnings("NewApi")
  private static class AndroidMlKemHpkeDecryptImpl {
    @AccessesPartialKey
    static MlKemHpkeConscryptDecrypt create(HpkePrivateKey privateKey)
        throws GeneralSecurityException {
      Provider conscryptProvider = ConscryptUtil.providerOrNull();
      if (conscryptProvider == null) {
        throw new GeneralSecurityException("Can't use ML-KEM as Conscrypt is not available");
      }

      HpkeParameters parameters = privateKey.getParameters();
      String hpkeSuiteName =
          HpkeUtil.getMlKemHpkeSuiteName(
              parameters.getKemId(), parameters.getKdfId(), parameters.getAeadId());
      KeyFactory keyFactory = HpkeUtil.getMlKemKeyFactory(parameters.getKemId(), conscryptProvider);
      PrivateKey recipientPrivateKey =
          keyFactory.generatePrivate(
              HpkeUtil.rawKeySpec(
                  privateKey.getPrivateKeyBytes().toByteArray(InsecureSecretKeyAccess.get())));

      return new MlKemHpkeConscryptDecrypt(
          recipientPrivateKey,
          hpkeSuiteName,
          conscryptProvider,
          HpkeUtil.encodingSizeInBytes(parameters.getKemId()),
          privateKey.getOutputPrefix().toByteArray());
    }

    static byte[] decrypt(MlKemHpkeConscryptDecrypt instance, byte[] ciphertext, byte[] contextInfo)
        throws GeneralSecurityException {
      int prefixAndHeaderLength = instance.outputPrefix.length + instance.encapsulatedKeyLength;
      if (ciphertext.length < prefixAndHeaderLength) {
        throw new GeneralSecurityException("Ciphertext is too short");
      }
      if (!isPrefix(instance.outputPrefix, ciphertext)) {
        throw new GeneralSecurityException("Invalid ciphertext (output prefix mismatch)");
      }
      byte[] encapsulatedKey =
          Arrays.copyOfRange(ciphertext, instance.outputPrefix.length, prefixAndHeaderLength);
      byte[] rawCiphertext =
          Arrays.copyOfRange(ciphertext, prefixAndHeaderLength, ciphertext.length);
      Hpke hpke = Hpke.getInstance(instance.hpkeSuiteName, instance.conscryptProvider);
      Message message = new Message(encapsulatedKey, rawCiphertext);
      return hpke.open(instance.recipientPrivateKey, contextInfo, message, emptyAssociatedData);
    }
  }
}
