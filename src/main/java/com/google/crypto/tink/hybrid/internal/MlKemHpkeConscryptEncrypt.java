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

import static com.google.crypto.tink.subtle.Bytes.concat;

import com.google.crypto.tink.AccessesPartialKey;
import com.google.crypto.tink.HybridEncrypt;
import com.google.crypto.tink.config.internal.TinkFipsUtil.AlgorithmFipsCompatibility;
import com.google.crypto.tink.hybrid.HpkeParameters;
import com.google.crypto.tink.hybrid.HpkePublicKey;
import com.google.crypto.tink.internal.ConscryptUtil;
import com.google.crypto.tink.util.Bytes;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.Provider;
import java.security.PublicKey;
import org.conscrypt.HpkeContextSender;

/**
 * ML-KEM HPKE encryption implementation using Conscrypt.
 *
 * <p>Supports {@link HpkeParameters.KemId#ML_KEM_768} and {@link HpkeParameters.KemId#ML_KEM_1024}
 * as defined in https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/.
 */
public final class MlKemHpkeConscryptEncrypt implements HybridEncrypt {
  private static final AlgorithmFipsCompatibility FIPS =
      AlgorithmFipsCompatibility.ALGORITHM_NOT_FIPS;

  private static final byte[] emptyAssociatedData = new byte[0];

  /** Returns a new instance of {@link HybridEncrypt} for ML-KEM HPKE that uses Conscrypt. */
  @AccessesPartialKey
  public static HybridEncrypt create(HpkePublicKey key) throws GeneralSecurityException {
    HpkeParameters parameters = key.getParameters();
    if (!isSupported(parameters.getKemId())) {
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
    PublicKey recipientPublicKey =
        keyFactory.generatePublic(HpkeUtil.rawKeySpec(key.getPublicKeyBytes().toByteArray()));
    return new MlKemHpkeConscryptEncrypt(
        recipientPublicKey,
        hpkeSuiteName,
        conscryptProvider,
        HpkeUtil.encodingSizeInBytes(parameters.getKemId()),
        key.getOutputPrefix());
  }

  /**
   * Returns true if we're not in FIPS mode, and Conscrypt is available and supports HPKE with the
   * ML-KEM KEM {@code kemId}.
   */
  public static boolean isSupported(HpkeParameters.KemId kemId) {
    if (!FIPS.isCompatible()) {
      return false;
    }

    Provider provider = ConscryptUtil.providerOrNull();
    if (provider == null) {
      return false;
    }

    try {
      KeyFactory unusedKeyFactory = HpkeUtil.getMlKemKeyFactory(kemId, provider);
      // Support for ML-KEM keys does not imply support for HPKE with ML-KEM, so check both.
      HpkeContextSender unusedContext =
          HpkeContextSender.getInstance(
              HpkeUtil.getMlKemHpkeSuiteName(
                  kemId, HpkeParameters.KdfId.HKDF_SHA256, HpkeParameters.AeadId.AES_128_GCM),
              provider);
      return true;
    } catch (GeneralSecurityException e) {
      return false;
    }
  }

  private final PublicKey recipientPublicKey;

  private final String hpkeSuiteName;

  private final Provider conscryptProvider;

  private final int encapsulatedKeyLength;

  private final byte[] outputPrefix;

  private MlKemHpkeConscryptEncrypt(
      PublicKey recipientPublicKey,
      String hpkeSuiteName,
      Provider conscryptProvider,
      int encapsulatedKeyLength,
      Bytes outputPrefix) {
    this.recipientPublicKey = recipientPublicKey;
    this.hpkeSuiteName = hpkeSuiteName;
    this.conscryptProvider = conscryptProvider;
    this.encapsulatedKeyLength = encapsulatedKeyLength;
    this.outputPrefix = outputPrefix.toByteArray();
  }

  @Override
  public byte[] encrypt(final byte[] plaintext, final byte[] contextInfo)
      throws GeneralSecurityException {
    HpkeContextSender context = HpkeContextSender.getInstance(hpkeSuiteName, conscryptProvider);
    context.init(recipientPublicKey, contextInfo);

    byte[] encapsulatedKey = context.getEncapsulated();
    if (encapsulatedKey.length != encapsulatedKeyLength) {
      throw new IllegalStateException("Encapsulated key has wrong length");
    }
    byte[] ciphertext = context.seal(plaintext, emptyAssociatedData);
    return concat(outputPrefix, encapsulatedKey, ciphertext);
  }
}
