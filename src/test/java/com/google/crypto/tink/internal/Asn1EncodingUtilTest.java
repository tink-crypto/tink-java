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

package com.google.crypto.tink.internal;

import static com.google.common.truth.Truth.assertThat;
import static org.junit.Assert.assertThrows;

import com.google.crypto.tink.subtle.Hex;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

/**
 * Unit tests for {@link Asn1EncodingUtil}.
 *
 * <p>Verifies ASN.1 DER encoding operations against hardcoded expected byte arrays and hex strings.
 */
@RunWith(JUnit4.class)
public final class Asn1EncodingUtilTest {

  @Test
  public void createInteger_encodesCorrectly() {
    assertThat(Hex.encode(Asn1EncodingUtil.createInteger(BigInteger.ZERO))).isEqualTo("020100");
    assertThat(Hex.encode(Asn1EncodingUtil.createInteger(BigInteger.ONE))).isEqualTo("020101");
    assertThat(Hex.encode(Asn1EncodingUtil.createInteger(BigInteger.valueOf(127)))).isEqualTo("02017f");
    // Positive 128 requires leading 0x00 to avoid being interpreted as negative
    assertThat(Hex.encode(Asn1EncodingUtil.createInteger(BigInteger.valueOf(128)))).isEqualTo("02020080");
    assertThat(Hex.encode(Asn1EncodingUtil.createInteger(BigInteger.valueOf(256)))).isEqualTo("02020100");
  }

  @Test
  public void createOctetString_encodesCorrectly() {
    assertThat(Hex.encode(Asn1EncodingUtil.createOctetString(new byte[0]))).isEqualTo("0400");
    byte[] input = new byte[] {0x01, 0x02, 0x03};
    assertThat(Hex.encode(Asn1EncodingUtil.createOctetString(input))).isEqualTo("0403010203");

    // Test length > 127 bytes (long form length encoding)
    byte[] longInput = new byte[130];
    byte[] encodedLong = Asn1EncodingUtil.createOctetString(longInput);
    // 0x04 (TAG_OCTET_STRING), 0x81 (long length: 1 byte follows), 0x82 (130)
    assertThat(encodedLong[0]).isEqualTo((byte) 0x04);
    assertThat(encodedLong[1]).isEqualTo((byte) 0x81);
    assertThat(encodedLong[2]).isEqualTo((byte) 0x82);
    assertThat(encodedLong).hasLength(1 + 2 + 130);
  }

  @Test
  public void createSequence_encodesCorrectly() {
    // Empty sequence
    assertThat(Hex.encode(Asn1EncodingUtil.createSequence(Collections.emptyList()))).isEqualTo("3000");

    // Sequence with elements
    byte[] intElem = Asn1EncodingUtil.createInteger(BigInteger.ONE);
    byte[] octetElem = Asn1EncodingUtil.createOctetString(new byte[] {0x01, 0x02});
    assertThat(Hex.encode(Asn1EncodingUtil.createSequence(Arrays.asList(intElem, octetElem))))
        .isEqualTo("300702010104020102");

    // Sequence with length > 127 bytes
    byte[] longElem = new byte[130];
    byte[] encodedSeq = Asn1EncodingUtil.createSequence(Collections.singletonList(longElem));
    assertThat(encodedSeq[0]).isEqualTo((byte) 0x30);
    assertThat(encodedSeq[1]).isEqualTo((byte) 0x81);
    assertThat(encodedSeq[2]).isEqualTo((byte) 0x82);
    assertThat(encodedSeq).hasLength(1 + 2 + 130);
  }

  @Test
  public void createBitString_encodesCorrectly() {
    // The first content byte is the number of unused bits, which is always 0.
    assertThat(Hex.encode(Asn1EncodingUtil.createBitString(new byte[0]))).isEqualTo("030100");
    byte[] input = new byte[] {0x01, 0x02, 0x03};
    assertThat(Hex.encode(Asn1EncodingUtil.createBitString(input))).isEqualTo("030400010203");

    // Test content length > 127 bytes (long form length encoding)
    byte[] longInput = new byte[127];
    Arrays.fill(longInput, (byte) 0xff);
    byte[] encodedLong = Asn1EncodingUtil.createBitString(longInput);
    // 0x03 (TAG_BIT_STRING), 0x81 (long length: 1 byte follows), 0x80 (128), 0x00 (unused bits)
    assertThat(Arrays.copyOf(encodedLong, 4))
        .isEqualTo(new byte[] {0x03, (byte) 0x81, (byte) 0x80, 0x00});
    assertThat(Arrays.copyOfRange(encodedLong, 4, encodedLong.length)).isEqualTo(longInput);
  }

  @Test
  public void createSequence_totalLengthOverflowsToNegative_throwsIllegalArgumentException() {
    // 32769 * 65536 = 2,147,549,184 > Integer.MAX_VALUE (wraps to -2,147,418,112).
    List<byte[]> elements = Collections.nCopies(32769, new byte[65536]);

    assertThrows(IllegalArgumentException.class, () -> Asn1EncodingUtil.createSequence(elements));
  }

  @Test
  public void createSequence_totalLengthWrapsToZero_throwsIllegalArgumentException() {
    // 65536 * 65536 = 2^32 (wraps to 0 in 32-bit signed int).
    List<byte[]> elements = Collections.nCopies(65536, new byte[65536]);

    assertThrows(IllegalArgumentException.class, () -> Asn1EncodingUtil.createSequence(elements));
  }

  @Test
  public void createSequence_headerPlusTotalLengthOverflows_throwsIllegalArgumentException() {
    // 32767 * 65536 + 65535 = Integer.MAX_VALUE; adding tag + length bytes overflows int.
    List<byte[]> elements = new ArrayList<>(Collections.nCopies(32767, new byte[65536]));
    elements.add(new byte[65535]);

    assertThrows(IllegalArgumentException.class, () -> Asn1EncodingUtil.createSequence(elements));
  }
}
