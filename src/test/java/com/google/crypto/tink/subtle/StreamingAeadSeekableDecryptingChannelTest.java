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

package com.google.crypto.tink.subtle;

import static com.google.common.truth.Truth.assertThat;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.Assert.assertThrows;

import com.google.crypto.tink.config.TinkFips;
import com.google.crypto.tink.testing.StreamingTestUtil;
import com.google.crypto.tink.testing.StreamingTestUtil.SeekableByteBufferChannel;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.nio.channels.NonWritableChannelException;
import java.nio.channels.SeekableByteChannel;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import org.junit.Assume;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

/** Unit tests for {@link StreamingAeadSeekableDecryptingChannel}. */
@RunWith(JUnit4.class)
public final class StreamingAeadSeekableDecryptingChannelTest {

  private static final byte[] IKM =
      Hex.decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
  private static final byte[] AAD = "associatedData".getBytes(UTF_8);

  private static AesGcmHkdfStreaming createStreamingAead(int segmentSize)
      throws GeneralSecurityException {
    return new AesGcmHkdfStreaming(
        IKM,
        "HmacSha256",
        /* keySizeInBytes= */ 16,
        /* ciphertextSegmentSize= */ segmentSize,
        /* firstSegmentOffset= */ 0);
  }

  /** A mock SeekableByteChannel that reports an arbitrary {@link #size()} without allocating. */
  private static final class SyntheticSizeSeekableChannel implements SeekableByteChannel {
    private final long syntheticSize;
    private long position = 0;
    private boolean open = true;

    SyntheticSizeSeekableChannel(long syntheticSize) {
      this.syntheticSize = syntheticSize;
    }

    @Override
    public int read(ByteBuffer dst) throws IOException {
      if (!open) {
        throw new ClosedChannelException();
      }
      return -1;
    }

    @Override
    public int write(ByteBuffer src) {
      throw new NonWritableChannelException();
    }

    @Override
    public long position() throws IOException {
      if (!open) {
        throw new ClosedChannelException();
      }
      return position;
    }

    @Override
    public SeekableByteChannel position(long newPosition) throws IOException {
      if (!open) {
        throw new ClosedChannelException();
      }
      if (newPosition < 0) {
        throw new IllegalArgumentException("negative position");
      }
      position = newPosition;
      return this;
    }

    @Override
    public long size() throws IOException {
      if (!open) {
        throw new ClosedChannelException();
      }
      return syntheticSize;
    }

    @Override
    public SeekableByteChannel truncate(long size) {
      throw new NonWritableChannelException();
    }

    @Override
    public boolean isOpen() {
      return open;
    }

    @Override
    public void close() {
      open = false;
    }
  }

  @Test
  public void constructor_segmentCountExceedsIntMax_throwsIOException() throws Exception {
    Assume.assumeFalse(TinkFips.useOnlyFips());
    int segmentSize = 64;
    AesGcmHkdfStreaming ags = createStreamingAead(segmentSize);

    // 2^31 full segments: (int) (size / 64) truncates to Integer.MIN_VALUE.
    long sizeAtIntMinBoundary = (1L << 31) * segmentSize;
    assertThrows(
        IOException.class,
        () ->
            new StreamingAeadSeekableDecryptingChannel(
                ags, new SyntheticSizeSeekableChannel(sizeAtIntMinBoundary), AAD));

    // (Integer.MAX_VALUE) full segments + valid overhead remainder: fullSegments + 1 overflows int.
    long sizeOverflowOnRemainder = ((long) Integer.MAX_VALUE) * segmentSize + 16;
    assertThrows(
        IOException.class,
        () ->
            new StreamingAeadSeekableDecryptingChannel(
                ags, new SyntheticSizeSeekableChannel(sizeOverflowOnRemainder), AAD));

    // (2^32 + 1) full segments: (int) (size / 64) wraps to 1.
    long sizeWrappingToOne = ((1L << 32) + 1L) * segmentSize;
    assertThrows(
        IOException.class,
        () ->
            new StreamingAeadSeekableDecryptingChannel(
                ags, new SyntheticSizeSeekableChannel(sizeWrappingToOne), AAD));
  }

  @Test
  public void constructor_negativeCiphertextSize_throwsIOException() throws Exception {
    Assume.assumeFalse(TinkFips.useOnlyFips());
    AesGcmHkdfStreaming ags = createStreamingAead(64);
    assertThrows(
        IOException.class,
        () ->
            new StreamingAeadSeekableDecryptingChannel(
                ags, new SyntheticSizeSeekableChannel(-1L), AAD));
    assertThrows(
        IOException.class,
        () ->
            new StreamingAeadSeekableDecryptingChannel(
                ags, new SyntheticSizeSeekableChannel(Long.MIN_VALUE), AAD));
  }

  @Test
  public void verifiedSize_beforeFirstRead_verifiesHeaderAndLastSegment() throws Exception {
    Assume.assumeFalse(TinkFips.useOnlyFips());
    AesGcmHkdfStreaming ags = createStreamingAead(64);
    byte[] plaintext = StreamingTestUtil.generatePlaintext(200);
    byte[] ciphertext =
        StreamingTestUtil.encryptWithChannel(ags, plaintext, AAD, /* firstSegmentOffset= */ 0);

    try (StreamingAeadSeekableDecryptingChannel channel =
        new StreamingAeadSeekableDecryptingChannel(
            ags, new SeekableByteBufferChannel(ciphertext), AAD)) {
      assertThat(channel.verifiedSize()).isEqualTo(plaintext.length);

      // Subsequent reads from position 0 must return the full plaintext.
      ByteBuffer out = ByteBuffer.allocate(plaintext.length);
      assertThat(channel.read(out)).isEqualTo(plaintext.length);
      assertThat(out.array()).isEqualTo(plaintext);
      assertThat(channel.read(ByteBuffer.allocate(1))).isEqualTo(-1);
    }

    // Empty plaintext must also verify cleanly before the first read.
    byte[] emptyCiphertext =
        StreamingTestUtil.encryptWithChannel(ags, new byte[0], AAD, /* firstSegmentOffset= */ 0);
    try (StreamingAeadSeekableDecryptingChannel channel =
        new StreamingAeadSeekableDecryptingChannel(
            ags, new SeekableByteBufferChannel(emptyCiphertext), AAD)) {
      assertThat(channel.verifiedSize()).isEqualTo(0);
      assertThat(channel.read(ByteBuffer.allocate(1))).isEqualTo(-1);
    }
  }

  @Test
  public void verifiedSize_tamperedCiphertextAndClosedChannel_throwsExpectedIOException()
      throws Exception {
    Assume.assumeFalse(TinkFips.useOnlyFips());
    AesGcmHkdfStreaming ags = createStreamingAead(64);
    byte[] plaintext = StreamingTestUtil.generatePlaintext(100);
    byte[] ciphertext =
        StreamingTestUtil.encryptWithChannel(ags, plaintext, AAD, /* firstSegmentOffset= */ 0);

    byte[] tampered = Arrays.copyOf(ciphertext, ciphertext.length);
    tampered[tampered.length - 1] ^= 1;
    try (StreamingAeadSeekableDecryptingChannel channel =
        new StreamingAeadSeekableDecryptingChannel(
            ags, new SeekableByteBufferChannel(tampered), AAD)) {
      assertThrows(IOException.class, channel::verifiedSize);
    }

    StreamingAeadSeekableDecryptingChannel closedChannel =
        new StreamingAeadSeekableDecryptingChannel(
            ags, new SeekableByteBufferChannel(ciphertext), AAD);
    closedChannel.close();
    assertThrows(ClosedChannelException.class, closedChannel::verifiedSize);
  }

  @Test
  public void position_negative_throwsIllegalArgumentException() throws Exception {
    Assume.assumeFalse(TinkFips.useOnlyFips());
    AesGcmHkdfStreaming ags = createStreamingAead(64);
    byte[] plaintext = StreamingTestUtil.generatePlaintext(100);
    byte[] ciphertext =
        StreamingTestUtil.encryptWithChannel(ags, plaintext, AAD, /* firstSegmentOffset= */ 0);

    try (StreamingAeadSeekableDecryptingChannel channel =
        new StreamingAeadSeekableDecryptingChannel(
            ags, new SeekableByteBufferChannel(ciphertext), AAD)) {
      channel.position(10);
      assertThrows(IllegalArgumentException.class, () -> channel.position(-1));
      assertThrows(IllegalArgumentException.class, () -> channel.position(Long.MIN_VALUE));
      assertThat(channel.position()).isEqualTo(10);

      assertThrows(
          IllegalArgumentException.class, () -> channel.read(ByteBuffer.allocate(16), -1L));
      assertThat(channel.position()).isEqualTo(10);
    }
  }

  @Test
  public void read_afterTransientSegmentReadIOException_recoversCleanly() throws Exception {
    Assume.assumeFalse(TinkFips.useOnlyFips());
    AesGcmHkdfStreaming ags = createStreamingAead(64);
    byte[] plaintext = StreamingTestUtil.generatePlaintext(200);
    byte[] ciphertext =
        StreamingTestUtil.encryptWithChannel(ags, plaintext, AAD, /* firstSegmentOffset= */ 0);

    // Underlying channel delivers segment 1 in chunks, throws a transient IOException after the
    // first partial chunk and perturbs position, then serves data normally on retry.
    SeekableByteChannel flakyChannel =
        new SeekableByteBufferChannel(ciphertext, /* maxChunkSize= */ 10) {
          private boolean failedOnce = false;
          private int readsAtOrAfterSeg1 = 0;

          @Override
          public synchronized int read(ByteBuffer dst) throws IOException {
            if (!failedOnce && position() >= 64) {
              readsAtOrAfterSeg1++;
              if (readsAtOrAfterSeg1 == 2) {
                failedOnce = true;
                position(0);
                throw new IOException("transient read error");
              }
            }
            return super.read(dst);
          }
        };

    try (StreamingAeadSeekableDecryptingChannel channel =
        new StreamingAeadSeekableDecryptingChannel(ags, flakyChannel, AAD)) {
      // Read the entire plaintext; position 40 crosses into segment 1 (first segment has 24B
      // header + 24B plaintext + 16B tag = 64B).
      ByteBuffer out = ByteBuffer.allocate(plaintext.length);
      boolean sawTransientError = false;
      while (out.hasRemaining()) {
        try {
          int n = channel.read(out);
          if (n == -1) {
            break;
          }
        } catch (IOException ex) {
          if (sawTransientError) {
            throw ex;
          }
          sawTransientError = true;
        }
      }
      assertThat(sawTransientError).isTrue();
      assertThat(out.position()).isEqualTo(plaintext.length);
      assertThat(out.array()).isEqualTo(plaintext);
    }
  }

  @Test
  public void read_afterInvalidHeaderInitFailure_resetsHeaderBufferForRetry() throws Exception {
    Assume.assumeFalse(TinkFips.useOnlyFips());
    AesGcmHkdfStreaming ags = createStreamingAead(64);
    byte[] plaintext = StreamingTestUtil.generatePlaintext(50);
    byte[] ciphertext =
        StreamingTestUtil.encryptWithChannel(ags, plaintext, AAD, /* firstSegmentOffset= */ 0);
    byte[] badHeaderCiphertext = Arrays.copyOf(ciphertext, ciphertext.length);
    badHeaderCiphertext[0] = 0; // Invalid header length byte causes decrypter.init() to fail.

    SeekableByteChannel recoveringChannel =
        new SeekableByteChannel() {
          private final SeekableByteBufferChannel bad =
              new SeekableByteBufferChannel(badHeaderCiphertext);
          private final SeekableByteBufferChannel good = new SeekableByteBufferChannel(ciphertext);
          private boolean servedBadHeader = false;

          private SeekableByteBufferChannel active() {
            return servedBadHeader ? good : bad;
          }

          @Override
          public int read(ByteBuffer dst) throws IOException {
            int n = active().read(dst);
            if (!servedBadHeader) {
              servedBadHeader = true;
            }
            return n;
          }

          @Override
          public int write(ByteBuffer src) {
            throw new NonWritableChannelException();
          }

          @Override
          public long position() throws IOException {
            return active().position();
          }

          @Override
          public SeekableByteChannel position(long newPosition) throws IOException {
            active().position(newPosition);
            return this;
          }

          @Override
          public long size() throws IOException {
            return active().size();
          }

          @Override
          public SeekableByteChannel truncate(long size) {
            throw new NonWritableChannelException();
          }

          @Override
          public boolean isOpen() {
            return active().isOpen();
          }

          @Override
          public void close() throws IOException {
            bad.close();
            good.close();
          }
        };

    try (StreamingAeadSeekableDecryptingChannel channel =
        new StreamingAeadSeekableDecryptingChannel(ags, recoveringChannel, AAD)) {
      assertThrows(IOException.class, () -> channel.read(ByteBuffer.allocate(16)));

      ByteBuffer out = ByteBuffer.allocate(plaintext.length);
      assertThat(channel.read(out)).isEqualTo(plaintext.length);
      assertThat(out.array()).isEqualTo(plaintext);
    }
  }
}
