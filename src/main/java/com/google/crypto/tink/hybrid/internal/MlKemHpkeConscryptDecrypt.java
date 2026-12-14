// Copyright 2026 Google LLC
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

import static com.google.crypto.tink.internal.Util.UTF_8;
import static com.google.crypto.tink.internal.Util.isPrefix;

import com.google.crypto.tink.AccessesPartialKey;
import com.google.crypto.tink.HybridDecrypt;
import com.google.crypto.tink.HybridEncrypt;
import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.hybrid.HpkeParameters;
import com.google.crypto.tink.hybrid.HpkePrivateKey;
import com.google.crypto.tink.internal.ConscryptUtil;
import com.google.crypto.tink.util.Bytes;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Provider;
import java.util.Arrays;
import org.conscrypt.HpkeContextRecipient;

/**
 * ML-KEM HPKE decryption implementation using Conscrypt.
 *
 * <p>Supports {@link HpkeParameters.KemId#ML_KEM_768} and {@link HpkeParameters.KemId#ML_KEM_1024}
 * as defined in https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/.
 */
public final class MlKemHpkeConscryptDecrypt implements HybridDecrypt {
  private static final byte[] testWorkloadBytes = "test workload".getBytes(UTF_8);
  private static final byte[] testContextInfoBytes = "test context info".getBytes(UTF_8);
  private static final byte[] emptyAssociatedData = new byte[0];

  /** Returns a new instance of {@link HybridDecrypt} for ML-KEM HPKE that uses Conscrypt. */
  @AccessesPartialKey
  public static HybridDecrypt create(HpkePrivateKey privateKey) throws GeneralSecurityException {
    HpkeParameters parameters = privateKey.getParameters();
    if (!MlKemHpkeConscryptEncrypt.isSupported(parameters.getKemId())) {
      throw new GeneralSecurityException(
          "Can't use "
              + parameters.getKemId()
              + ", as we might be in FIPS mode, Conscrypt is not available, or Conscrypt does not"
              + " support it.");
    }

    Provider conscryptProvider = ConscryptUtil.providerOrNull();
    if (conscryptProvider == null) {
      throw new GeneralSecurityException("Can't use ML-KEM as Conscrypt is not available");
    }

    String hpkeSuiteName =
        HpkeUtil.getMlKemHpkeSuiteName(
            parameters.getKemId(), parameters.getKdfId(), parameters.getAeadId());
    KeyFactory keyFactory = HpkeUtil.getMlKemKeyFactory(parameters.getKemId(), conscryptProvider);
    PrivateKey recipientPrivateKey =
        keyFactory.generatePrivate(
            HpkeUtil.rawKeySpec(
                privateKey.getPrivateKeyBytes().toByteArray(InsecureSecretKeyAccess.get())));
    HybridDecrypt result =
        new MlKemHpkeConscryptDecrypt(
            recipientPrivateKey,
            hpkeSuiteName,
            conscryptProvider,
            HpkeUtil.encodingSizeInBytes(parameters.getKemId()),
            privateKey.getOutputPrefix());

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
      Bytes outputPrefix) {
    this.recipientPrivateKey = recipientPrivateKey;
    this.hpkeSuiteName = hpkeSuiteName;
    this.conscryptProvider = conscryptProvider;
    this.encapsulatedKeyLength = encapsulatedKeyLength;
    this.outputPrefix = outputPrefix.toByteArray();
  }

  @Override
  public byte[] decrypt(final byte[] ciphertext, final byte[] contextInfo)
      throws GeneralSecurityException {
    int prefixAndHeaderLength = outputPrefix.length + encapsulatedKeyLength;
    if (ciphertext.length < prefixAndHeaderLength) {
      throw new GeneralSecurityException("Ciphertext is too short");
    }
    if (!isPrefix(outputPrefix, ciphertext)) {
      throw new GeneralSecurityException("Invalid ciphertext (output prefix mismatch)");
    }
    byte[] encapsulatedKey =
        Arrays.copyOfRange(ciphertext, outputPrefix.length, prefixAndHeaderLength);
    byte[] rawCiphertext = Arrays.copyOfRange(ciphertext, prefixAndHeaderLength, ciphertext.length);

    HpkeContextRecipient context =
        HpkeContextRecipient.getInstance(hpkeSuiteName, conscryptProvider);
    context.init(encapsulatedKey, recipientPrivateKey, contextInfo);
    return context.open(rawCiphertext, emptyAssociatedData);
  }
}
