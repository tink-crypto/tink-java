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

import com.google.errorprone.annotations.CanIgnoreReturnValue;
import com.google.errorprone.annotations.MustBeClosed;
import java.math.BigInteger;
import java.util.Arrays;

/**
 * A stateful ASN.1 DER parser that keeps track of the current reading offset.
 * It follows the ASN.1 specification in ITU-T X.680
 * (https://www.itu.int/rec/T-REC-X.680-202102-I/en) and the DER encoding rules in ITU-T X.690
 * (https://www.itu.int/rec/T-REC-X.690-202102-I/en).
 */
public final class Asn1StatefulParser implements AutoCloseable {
  /**
   * Exception thrown when ASN.1 DER parsing fails.
   *
   * We don't want to leak the stack trace in case an exception is thrown, as it might leak
   * information about key material which is being parsed. Hence, we want code using
   * Asn1StatefulParser to throw a new exception, and hence we make this exception internal to the
   * parser.
   */
  public static class Asn1ParserException extends Exception {
    public Asn1ParserException(String message) {
      super(message);
    }

    public Asn1ParserException(String message, Throwable cause) {
      super(message, cause);
    }
  }

  private final byte[] data;
  private int offset;
  private final int limit;
  private boolean closed;

  @MustBeClosed
  public Asn1StatefulParser(byte[] data) {
    this.data = data;
    this.offset = 0;
    this.limit = data.length;
    this.closed = false;
  }

  private Asn1StatefulParser(byte[] data, int offset, int limit) {
    this.data = data;
    this.offset = offset;
    this.limit = limit;
  }

  private void checkNotClosed() {
    if (closed) {
      throw new IllegalStateException("Parser is closed");
    }
  }

  /**
   * Returns true if there are remaining bytes to parse.
   *
   * @throws IllegalStateException if this parser is closed.
   */
  public boolean hasRemaining() {
    checkNotClosed();
    return offset < limit;
  }

  /**
   * Peeks at the next tag byte without advancing the offset.
   *
   * @throws Asn1ParserException if there are no more bytes to read.
   * @throws IllegalStateException if this parser is closed.
   */
  public byte peekTag() throws Asn1ParserException {
    checkNotClosed();
    if (offset >= limit) {
      throw new Asn1ParserException("Failed to parse ASN.1 DER encoded key");
    }
    return data[offset];
  }

  /**
   * Closes this parser and asserts that all bytes have been consumed.
   *
   * @throws Asn1ParserException if there are unconsumed trailing bytes.
   */
  @Override
  public void close() throws Asn1ParserException {
    if (closed) {
      return;
    }
    closed = true;
    if (offset < limit) {
      throw new Asn1ParserException("Failed to parse ASN.1 DER encoded key");
    }
  }

  /**
   * Consumes a DER SEQUENCE and returns a new {@link Asn1StatefulParser} scoped to the sequence
   * content.
   *
   * @throws Asn1ParserException if the tag is not SEQUENCE or DER encoding is invalid.
   * @throws IllegalStateException if this parser is closed.
   */
  public Asn1StatefulParser consumeSequence() throws Asn1ParserException {
    checkNotClosed();
    int length = consumeTagAndLength(Asn1TagConstants.TAG_SEQUENCE);
    int sequenceContentStart = offset;
    offset += length;
    return new Asn1StatefulParser(data, sequenceContentStart, sequenceContentStart + length);
  }

  /**
   * Consumes an explicitly tagged DER field with the given {@code expectedOneByteTag} and returns a
   * new {@link Asn1StatefulParser} scoped to the field content.
   *
   * @throws Asn1ParserException if the tag does not match or DER encoding is invalid.
   * @throws IllegalStateException if this parser is closed.
   */
  public Asn1StatefulParser consumeTaggedBytes(byte expectedOneByteTag) throws Asn1ParserException {
    checkNotClosed();
    int length = consumeTagAndLength(expectedOneByteTag);
    int contentStart = offset;
    offset += length;
    return new Asn1StatefulParser(data, contentStart, contentStart + length);
  }

  /**
   * Consumes an ASN.1 DER INTEGER and returns it as a {@link BigInteger}.
   *
   * @throws Asn1ParserException if the tag is not INTEGER or DER encoding is invalid.
   * @throws IllegalStateException if this parser is closed.
   */
  @CanIgnoreReturnValue
  public BigInteger consumeInteger() throws Asn1ParserException {
    checkNotClosed();
    int length = consumeTagAndLength(Asn1TagConstants.TAG_INTEGER);
    if (length == 0) {
      throw new Asn1ParserException("Failed to parse ASN.1 DER encoded key");
    }
    // Check minimal DER encoding for INTEGER:
    // If length > 1, the first 9 bits must not be all 0s or all 1s (no redundant leading byte).
    if (length > 1) {
      byte firstByte = data[offset];
      byte secondByte = data[offset + 1];
      if (firstByte == 0 && (secondByte & 0x80) == 0) {
        throw new Asn1ParserException("Failed to parse ASN.1 DER encoded key");
      }
      if (firstByte == (byte) 0xFF && (secondByte & 0x80) != 0) {
        throw new Asn1ParserException("Failed to parse ASN.1 DER encoded key");
      }
    }
    byte[] intBytes = Arrays.copyOfRange(data, offset, offset + length);
    offset += length;
    return new BigInteger(intBytes);
  }

  /**
   * Consumes an ASN.1 DER OCTET STRING and returns the raw bytes.
   *
   * @throws Asn1ParserException if the tag is not OCTET STRING or DER encoding is invalid.
   * @throws IllegalStateException if this parser is closed.
   */
  public byte[] consumeOctetString() throws Asn1ParserException {
    checkNotClosed();
    int length = consumeTagAndLength(Asn1TagConstants.TAG_OCTET_STRING);
    byte[] result = Arrays.copyOfRange(data, offset, offset + length);
    offset += length;
    return result;
  }

  /**
   * Consumes an ASN.1 DER BIT STRING and returns the raw bytes (excluding the unused bits
   * indicator).
   *
   * @throws Asn1ParserException if the tag is not BIT STRING or DER encoding is invalid.
   * @throws IllegalStateException if this parser is closed.
   */
  public byte[] consumeBitString() throws Asn1ParserException {
    checkNotClosed();
    int length = consumeTagAndLength(Asn1TagConstants.TAG_BIT_STRING);
    if (length == 0) {
      throw new Asn1ParserException("Invalid ASN.1 DER: BIT STRING length is 0");
    }
    byte unusedBits = data[offset];
    if (unusedBits != 0) {
      throw new Asn1ParserException(
          "Non-zero number of unused bits in ASN.1 DER BIT STRING is not supported."
              + " Number of unused bits provided was: "
              + unusedBits);
    }
    byte[] result = Arrays.copyOfRange(data, offset + 1, offset + length);
    offset += length;
    return result;
  }

  /**
   * Consumes an ASN.1 DER OBJECT IDENTIFIER and returns the raw OID content bytes.
   *
   * @throws Asn1ParserException if the tag is not OBJECT IDENTIFIER or DER encoding is invalid.
   * @throws IllegalStateException if this parser is closed.
   */
  public byte[] consumeOid() throws Asn1ParserException {
    checkNotClosed();
    int length = consumeTagAndLength(Asn1TagConstants.TAG_OBJECT_IDENTIFIER);
    if (length == 0) {
      throw new Asn1ParserException("Failed to parse ASN.1 DER encoded key");
    }
    // Validate DER subidentifier encoding per ITU-T X.690 Section 8.19.2:
    // each base-128 subidentifier must be minimally encoded (cannot start with 0x80) and must
    // terminate with an octet whose MSB is 0.
    boolean startOfSubidentifier = true;
    for (int i = 0; i < length; i++) {
      int b = data[offset + i] & 0xFF;
      if (startOfSubidentifier && b == 0x80) {
        throw new Asn1ParserException("Failed to parse ASN.1 DER encoded key");
      }
      startOfSubidentifier = (b & 0x80) == 0;
    }
    if (!startOfSubidentifier) {
      throw new Asn1ParserException("Failed to parse ASN.1 DER encoded key");
    }
    byte[] result = Arrays.copyOfRange(data, offset, offset + length);
    offset += length;
    return result;
  }

  private int consumeTagAndLength(byte expectedTag) throws Asn1ParserException {
    byte tag = (byte) consumeByte();
    if (tag != expectedTag) {
      throw new Asn1ParserException("Failed to parse ASN.1 DER encoded key");
    }
    return consumeLength();
  }

  private int consumeLength() throws Asn1ParserException {
    int initialByte = consumeByte();
    if ((initialByte & 0x80) == 0) {
      // Short form length (0..127)
      if (initialByte > limit - offset) {
        throw new Asn1ParserException("Failed to parse ASN.1 DER encoded key");
      }
      return initialByte;
    }

    // Long form length
    int numLengthBytes = initialByte & 0x7F;
    if (numLengthBytes == 0) {
      throw new Asn1ParserException("Failed to parse ASN.1 DER encoded key");
    }
    // While technically the valid length can be up to 127 bytes long, we only support up to 4
    // bytes since this encodes a length that is longer than any reasonable ASN.1 payload we expect
    // to parse at the moment.
    if (numLengthBytes > 4) {
      throw new Asn1ParserException("Failed to parse ASN.1 DER encoded key");
    }
    if (numLengthBytes > limit - offset) {
      throw new Asn1ParserException("Failed to parse ASN.1 DER encoded key");
    }

    int length = 0;
    for (int i = 0; i < numLengthBytes; i++) {
      int nextByte = consumeByte();
      if (i == 0 && nextByte == 0) {
        throw new Asn1ParserException("Failed to parse ASN.1 DER encoded key");
      }
      length = (length << 8) | nextByte;
    }

    if (length < 128 || length > limit - offset) {
      throw new Asn1ParserException("Failed to parse ASN.1 DER encoded key");
    }

    return length;
  }

  private int consumeByte() throws Asn1ParserException {
    if (offset >= limit) {
      throw new Asn1ParserException("Failed to parse ASN.1 DER encoded key");
    }
    return data[offset++] & 0xFF;
  }
}
