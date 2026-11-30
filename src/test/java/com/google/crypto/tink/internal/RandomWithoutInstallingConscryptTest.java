// Copyright 2023 Google LLC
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

import com.google.crypto.tink.testing.TestUtil;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;
import org.conscrypt.Conscrypt;
import org.junit.Assume;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

@RunWith(JUnit4.class)
public final class RandomWithoutInstallingConscryptTest {

  @Test
  public void randBytes_usesConscrypt() throws Exception {
    Assume.assumeTrue(Conscrypt.isAvailable());

    assertThat(Random.randBytes(10)).hasLength(10);

    Random.validateUsesConscrypt();

    if (!TestUtil.isAndroid()) {
      // Make a call to Conscrypt to make sure it is present. But don't install it.
      Conscrypt.checkAvailability();
    }
  }

  @Test
  public void randBytes_acrossThreads_usesConscryptAndProducesDistinctValues() throws Exception {
    Assume.assumeTrue(Conscrypt.isAvailable());

    int numThreads = 16;
    CountDownLatch ready = new CountDownLatch(numThreads);
    CountDownLatch start = new CountDownLatch(1);
    final byte[][] outputs = new byte[numThreads][];
    final AtomicReference<Throwable> failure = new AtomicReference<>();
    List<Thread> threads = new ArrayList<>();
    for (int i = 0; i < numThreads; i++) {
      final int index = i;
      Thread thread =
          new Thread(() -> {
            ready.countDown();
            try {
              start.await();
              outputs[index] = Random.randBytes(32);
              Random.validateUsesConscrypt();
            } catch (InterruptedException e) {
              Thread.currentThread().interrupt();
              failure.compareAndSet(null, e);
            } catch (Throwable t) {
              failure.compareAndSet(null, t);
            }
          });
      threads.add(thread);
      thread.start();
    }
    ready.await();
    start.countDown();
    for (Thread thread : threads) {
      thread.join();
    }
    assertThat(failure.get()).isNull();

    // ByteBuffer.wrap gives content-based equals/hashCode for deduplicating byte[] outputs.
    Set<ByteBuffer> uniqueOutputs = new HashSet<>();
    for (byte[] output : outputs) {
      assertThat(output).hasLength(32);
      uniqueOutputs.add(ByteBuffer.wrap(output));
    }
    assertThat(uniqueOutputs).hasSize(numThreads);
  }
}
