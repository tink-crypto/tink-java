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

import static com.google.crypto.tink.subtle.Bytes.concat;

import android.crypto.hpke.Hpke;
import android.crypto.hpke.Message;
import android.os.Build;
import android.os.ext.SdkExtensions;
import com.google.crypto.tink.AccessesPartialKey;
import com.google.crypto.tink.HybridEncrypt;
import com.google.crypto.tink.config.internal.TinkFipsUtil.AlgorithmFipsCompatibility;
import com.google.crypto.tink.hybrid.HpkeParameters;
import com.google.crypto.tink.hybrid.HpkePublicKey;
import com.google.crypto.tink.internal.ConscryptUtil;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.Provider;
import java.security.PublicKey;

/**
 * ML-KEM HPKE encryption implementation using the Android HPKE API.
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
    if (!isSupported(key.getParameters().getKemId())) {
      throw new GeneralSecurityException(
          "Can't use "
              + key.getParameters().getKemId()
              + ", as we might be in FIPS mode, Conscrypt is not available, or the platform does"
              + " not support it.");
    }

    return AndroidMlKemHpkeEncryptImpl.create(key);
  }

  /**
   * Returns true if we're not in FIPS mode, and the platform supports HPKE with the ML-KEM KEM
   * {@code kemId}.
   */
  public static boolean isSupported(HpkeParameters.KemId kemId) {
    if (!FIPS.isCompatible()) {
      return false;
    }
    boolean isHpkeSupported = false;
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.CINNAMON_BUN) {
      // Android 37+ supports HPKE.
      isHpkeSupported = true;
    } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
      if (SdkExtensionChecker.isHpkeSupportedViaExtension()) {
        isHpkeSupported = true;
      }
    }

    if (!isHpkeSupported) {
      return false;
    }

    Provider provider = ConscryptUtil.providerOrNull();
    if (provider == null) {
      return false;
    }

    try {
      KeyFactory unusedKeyFactory = HpkeUtil.getMlKemKeyFactory(kemId, provider);
      // Support for ML-KEM keys does not imply support for HPKE with ML-KEM, so check both.
      return AndroidMlKemHpkeEncryptImpl.isHpkeSuiteSupported(
          HpkeUtil.getMlKemHpkeSuiteName(
              kemId, HpkeParameters.KdfId.HKDF_SHA256, HpkeParameters.AeadId.AES_128_GCM),
          provider);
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
      byte[] outputPrefix) {
    this.recipientPublicKey = recipientPublicKey;
    this.hpkeSuiteName = hpkeSuiteName;
    this.conscryptProvider = conscryptProvider;
    this.encapsulatedKeyLength = encapsulatedKeyLength;
    this.outputPrefix = outputPrefix;
  }

  @Override
  public byte[] encrypt(final byte[] plaintext, final byte[] contextInfo)
      throws GeneralSecurityException {
    return AndroidMlKemHpkeEncryptImpl.encrypt(this, plaintext, contextInfo);
  }

  @SuppressWarnings("NewApi")
  private static class SdkExtensionChecker {
    static boolean isHpkeSupportedViaExtension() {
      // The ART module was introduced in S and the android.crypto.hpke.Hpke class was introduced in
      // SDK extension 22 (found in prebuilts/sdk/extensions/22/public/api/art.txt).
      return SdkExtensions.getExtensionVersion(Build.VERSION_CODES.S) >= 22;
    }
  }

  // Nested class to isolate Android HPKE API dependencies. It's a way to prevent class
  // verification failures on older devices by leveraging lazy class verification.
  // Note that it does not allow us to compile this code against API level below 37.
  // Instead, what it ensures is that our code (compiled against the API level 37+) will be able
  // to run on a device with a lower API level and handle the absence of the required APIs
  // gracefully.
  @SuppressWarnings("NewApi")
  private static class AndroidMlKemHpkeEncryptImpl {
    static boolean isHpkeSuiteSupported(String hpkeSuiteName, Provider provider) {
      try {
        Hpke unusedHpke = Hpke.getInstance(hpkeSuiteName, provider);
        return true;
      } catch (GeneralSecurityException e) {
        return false;
      }
    }

    @AccessesPartialKey
    static HybridEncrypt create(HpkePublicKey key) throws GeneralSecurityException {
      Provider provider = ConscryptUtil.providerOrNull();
      if (provider == null) {
        throw new GeneralSecurityException("Can't use ML-KEM as Conscrypt is not available");
      }

      HpkeParameters parameters = key.getParameters();
      String hpkeSuiteName =
          HpkeUtil.getMlKemHpkeSuiteName(
              parameters.getKemId(), parameters.getKdfId(), parameters.getAeadId());
      KeyFactory keyFactory = HpkeUtil.getMlKemKeyFactory(parameters.getKemId(), provider);
      PublicKey recipientPublicKey =
          keyFactory.generatePublic(HpkeUtil.rawKeySpec(key.getPublicKeyBytes().toByteArray()));

      return new MlKemHpkeConscryptEncrypt(
          recipientPublicKey,
          hpkeSuiteName,
          provider,
          HpkeUtil.encodingSizeInBytes(parameters.getKemId()),
          key.getOutputPrefix().toByteArray());
    }

    static byte[] encrypt(MlKemHpkeConscryptEncrypt instance, byte[] plaintext, byte[] contextInfo)
        throws GeneralSecurityException {
      Hpke hpke = Hpke.getInstance(instance.hpkeSuiteName, instance.conscryptProvider);
      Message message =
          hpke.seal(instance.recipientPublicKey, contextInfo, plaintext, emptyAssociatedData);
      byte[] encapsulatedKey = message.getEncapsulated();
      if (encapsulatedKey.length != instance.encapsulatedKeyLength) {
        throw new IllegalStateException("Encapsulated key has wrong length");
      }
      byte[] ciphertext = message.getCiphertext();
      return concat(instance.outputPrefix, encapsulatedKey, ciphertext);
    }
  }
}
