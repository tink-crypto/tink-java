// Copyright 2020 Google LLC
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
package com.google.crypto.tink.subtle.prf;

import com.google.crypto.tink.prf.Prf;
import com.google.errorprone.annotations.Immutable;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;

/** Class that implements the Prf primitive by wrapping a StreamingPrf. */
@Immutable
public class PrfImpl implements Prf {
  private static final int MAX_PREALLOCATED_OUTPUT_LENGTH = 4096;

  private final StreamingPrf prfStreamer;

  private PrfImpl(StreamingPrf prfStreamer) {
    this.prfStreamer = prfStreamer;
  }

  /** Creates a Prf primitive from a StreamingPrf primitive. */
  public static PrfImpl wrap(StreamingPrf prfStreamer) {
    return new PrfImpl(prfStreamer);
  }

  /** Reads the specified number of bytes from the stream or throws an exception. */
  private static byte[] readBytesFromStream(InputStream stream, int outputLength)
      throws GeneralSecurityException, IOException {
    if (stream == null) {
      throw new GeneralSecurityException("Provided StreamingPrf returned null InputStream.");
    }
    if (outputLength <= MAX_PREALLOCATED_OUTPUT_LENGTH) {
      byte[] output = new byte[outputLength];
      int offset = 0;
      while (offset < outputLength) {
        int remaining = outputLength - offset;
        int bytesRead = stream.read(output, offset, remaining);
        if (bytesRead <= 0) {
          throw new GeneralSecurityException(
              "Provided StreamingPrf terminated before providing requested number of bytes.");
        }
        if (bytesRead > remaining) {
          throw new GeneralSecurityException(
              "Provided StreamingPrf returned invalid number of bytes read.");
        }
        offset += bytesRead;
      }
      return output;
    }

    // Read incrementally for large requested lengths so bounded streams (such as HKDF, capped at
    // 255 * HashLen bytes per RFC 5869) fail with GeneralSecurityException rather than triggering
    // OutOfMemoryError by pre-allocating an unbounded output array.
    ByteArrayOutputStream output = new ByteArrayOutputStream(MAX_PREALLOCATED_OUTPUT_LENGTH);
    byte[] chunk = new byte[MAX_PREALLOCATED_OUTPUT_LENGTH];
    int totalRead = 0;
    while (totalRead < outputLength) {
      int toRead = Math.min(chunk.length, outputLength - totalRead);
      int bytesRead = stream.read(chunk, 0, toRead);
      if (bytesRead <= 0) {
        throw new GeneralSecurityException(
            "Provided StreamingPrf terminated before providing requested number of bytes.");
      }
      if (bytesRead > toRead) {
        throw new GeneralSecurityException(
            "Provided StreamingPrf returned invalid number of bytes read.");
      }
      output.write(chunk, 0, bytesRead);
      totalRead += bytesRead;
    }
    return output.toByteArray();
  }

  @Override
  public byte[] compute(byte[] input, int outputLength) throws GeneralSecurityException {
    if (input == null) {
      throw new GeneralSecurityException("Invalid input provided.");
    }
    if (outputLength <= 0) {
      throw new GeneralSecurityException("Invalid outputLength specified.");
    }
    try (InputStream prfStream = prfStreamer.computePrf(input)) {
      return readBytesFromStream(prfStream, outputLength);
    } catch (IOException exception) {
      throw new GeneralSecurityException(exception);
    }
  }
}
