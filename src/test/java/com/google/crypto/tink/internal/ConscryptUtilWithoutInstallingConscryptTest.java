// Copyright 2024 Google LLC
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
import java.security.Provider;
import java.security.Security;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;
import org.conscrypt.Conscrypt;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

@RunWith(JUnit4.class)
public final class ConscryptUtilWithoutInstallingConscryptTest {

  private static boolean conscryptIsAvailable() {
    try {
      return Conscrypt.isAvailable();
    } catch (Throwable e) {
      return false;
    }
  }

  @Test
  public void providerOrNull_returnsProviderOnlyOnAndroid() throws Exception {
    if (TestUtil.isAndroid()) {
      // Android uses Conscrypt by default.
      Provider provider = ConscryptUtil.providerOrNull();
      assertThat(provider).isNotNull();
      assertThat(ConscryptUtil.isConscryptProvider(provider)).isTrue();
    } else {
      // Conscrypt is not installed.
      Provider provider = ConscryptUtil.providerOrNull();
      assertThat(provider).isNull();
    }
  }

  @Test
  public void providerWithReflectionOrNull_returnsProviderIfNotOnAndroidAndConscryptIsAvailable()
      throws Exception {
    if (TestUtil.isAndroid()) {
      // providerWithReflectionOrNull does not work on Android
      Provider provider = ConscryptUtil.providerWithReflectionOrNull();
      assertThat(provider).isNull();
    } else if (!conscryptIsAvailable()) {
      Provider provider = ConscryptUtil.providerWithReflectionOrNull();
      assertThat(provider).isNull();
    } else {
      Provider provider = ConscryptUtil.providerWithReflectionOrNull();
      assertThat(provider).isNotNull();
      assertThat(ConscryptUtil.isConscryptProvider(provider)).isTrue();

      // Make a call to Conscrypt to make sure it is present in the binary.
      // But we don't install it.
      Conscrypt.checkAvailability();
    }
  }

  @Test
  public void providerWithReflectionOrNull_returnsSameInstanceAcrossThreads() throws Exception {
    int numThreads = 16;
    CountDownLatch ready = new CountDownLatch(numThreads);
    CountDownLatch start = new CountDownLatch(1);
    final Provider[] providers = new Provider[numThreads];
    final AtomicReference<Throwable> failure = new AtomicReference<>();
    List<Thread> threads = new ArrayList<>();
    for (int i = 0; i < numThreads; i++) {
      final int index = i;
      Thread thread =
          new Thread(() -> {
            ready.countDown();
            try {
              start.await();
              providers[index] = ConscryptUtil.providerWithReflectionOrNull();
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

    if (TestUtil.isAndroid() || !conscryptIsAvailable()) {
      for (Provider provider : providers) {
        assertThat(provider).isNull();
      }
      return;
    }

    Provider expected = providers[0];
    assertThat(expected).isNotNull();
    assertThat(ConscryptUtil.isConscryptProvider(expected)).isTrue();
    for (int i = 1; i < numThreads; i++) {
      assertThat(providers[i]).isSameInstanceAs(expected);
    }
    assertThat(ConscryptUtil.providerWithReflectionOrNull()).isSameInstanceAs(expected);
    assertThat(Security.getProvider(expected.getName())).isNull();
  }
}
