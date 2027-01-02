package com.example.mengling;

/** 根据读写进度调整批量大小，分方向管理发送节奏。 */
final class RelayAts {
  static final int MAX_BATCH_BYTES = 65536, MAX_BATCH_PACKETS = 16;
  private final boolean enabled;
  private int packets = 4, budget = 32768, good, reductions, paddingCooldown;
  private long paddingPausedAt;
  private int pressure;
  private long batches, items, bytes, paddingBytes;

  RelayAts() {
    this(true);
  }

  RelayAts(boolean enabled) {
    this.enabled = enabled;
  }

  int readCap() {
    return enabled ? Math.min(RelayFrame.TCP_MAX, budget) : RelayFrame.TCP_MAX;
  }

  boolean coalesce() {
    return enabled;
  }

  int batchLimit() {
    return enabled ? packets : 1;
  }

  // At most two full frames per flush, and only after sustained fast writes.
  // Never hold the first frame, a short request or data subject to pacing.
  boolean canPairTcp(int n, boolean pending, boolean paced) {
    return enabled && !pending && !paced && n == RelayFrame.TCP_MAX && batches > 0
        && budget == MAX_BATCH_BYTES && pressure <= 64 && !paddingBusy();
  }

  int udpWriteLimit(UdpPending queue, long age) {
    if (!enabled || batches == 0 || packets >= MAX_BATCH_PACKETS || pressure > 64
        || age >= 50000000L || paddingBusy() || budget < 32768) return batchLimit();
    return queue.bulkReady(packets) ? Math.min(MAX_BATCH_PACKETS, packets * 2) : packets;
  }

  int batchBytes() {
    return enabled ? budget : RelayFrame.UDP_MAX + 4 + RelayFrame.DATA_MAX;
  }

  int mergeCap(int first) {
    return enabled ? Math.max(first, Math.min(readCap(), budget)) : first;
  }

  // AIMD on actual completed write/flush latency. Read buffer stays fixed; only the per-read cap
  // adapts.
  boolean paddingBusy() {
    return paddingCooldown > 0 && System.nanoTime() - paddingPausedAt < 100000000L;
  }

  void observeWrite(long nanos) {
    observeWrite(nanos, 0, 0);
  }

  void observeQueue(long age) {
    if (age >= 50000000L) {
      paddingCooldown = 4;
      paddingPausedAt = System.nanoTime();
    }
  }

  private void observeWrite(long nanos, int wireBytes, long queueAge) {
    // Normalize write cost by size and keep a short EWMA; avoid penalizing a large
    // write merely because it took longer than a tiny one. Queue age suppresses padding.
    long high = Math.max(10000000L, wireBytes * 1000L), low = Math.max(2000000L, wireBytes * 200L);
    int sample = nanos >= high ? 256 : nanos <= low ? 0 : 128;
    pressure = (pressure * 3 + sample) / 4;
    boolean slow = sample == 256;
    if (slow || pressure >= 128 || queueAge >= 50000000L) {
      paddingCooldown = 4;
      paddingPausedAt = System.nanoTime();
    } else if (sample == 0 && paddingCooldown > 0) paddingCooldown--;
    if (!enabled) return;
    if (slow || (sample != 0 && pressure >= 128)) {
      packets = Math.max(1, packets / 2);
      budget = Math.max(16388, budget / 2);
      good = 0;
      reductions++;
    } else if (sample == 0 && pressure <= 64) {
      if (++good >= (queueAge >= 50000000L ? 2 : 4)) {
        packets = Math.min(MAX_BATCH_PACKETS, packets + 1);
        budget = Math.min(MAX_BATCH_BYTES, budget + 8192);
        good = 0;
      }
    } else good = 0;
  }

  void completed(int count, int wireBytes, long nanos, int padding) {
    completed(count, wireBytes, nanos, padding, 0);
  }

  void completed(int count, int wireBytes, long nanos, int padding, long queueAge) {
    batches++;
    items += count;
    bytes += wireBytes;
    paddingBytes += padding;
    HealthCounters.batch(nanos, queueAge);
    observeWrite(nanos, wireBytes, queueAge);
  }

  // Shared TCP/UDP payload pacer. Zero bypasses locking entirely. Positive values
  // are a soft pacing ceiling, not a throughput promise or congestion algorithm.
  static final class Pacer {
    private final long rate, burst;
    private final java.util.concurrent.locks.ReentrantLock lock =
        new java.util.concurrent.locks.ReentrantLock(true);
    private final java.util.concurrent.locks.Condition changed = lock.newCondition();
    private final java.util.ArrayDeque<Object> waiters = new java.util.ArrayDeque<Object>();
    private double tokens;
    private long last = System.nanoTime();

    Pacer(int mbps) {
      if (mbps < 0 || mbps > 10000) throw new IllegalArgumentException("target_mbps_range");
      rate = mbps * 125000L;
      burst = Math.min(524288L, Math.max(32768L, rate / 50));
      tokens = burst;
    }

    boolean paced() { return rate != 0; }

    private void refill() {
      long now = System.nanoTime();
      tokens = Math.min(burst, tokens + Math.max(0, now - last) * (rate / 1000000000.0));
      last = now;
    }

    private static long remaining(long timeout, long start) {
      return timeout == Long.MAX_VALUE ? Long.MAX_VALUE : timeout - (System.nanoTime() - start);
    }

    boolean acquire(
        int bytes,
        long timeout,
        java.util.concurrent.atomic.AtomicBoolean closed,
        java.util.concurrent.atomic.AtomicBoolean stopped)
        throws InterruptedException {
      if (bytes < 0 || bytes > 32768) throw new IllegalArgumentException("pacer_bytes");
      if (closed.get() || stopped.get()) return false;
      if (rate == 0 || bytes == 0) return true;
      long start = System.nanoTime();
      HealthCounters healthPacing = HealthCounters.begin(HealthCounters.PACING);
      try {
        while (!closed.get() && !stopped.get()) {
          long left = remaining(timeout, start);
          if (left <= 0) return false;
          if (!lock.tryLock(Math.min(left, 50000000L), java.util.concurrent.TimeUnit.NANOSECONDS))
            continue;
          Object ticket = null;
          try {
            refill();
            if (closed.get() || stopped.get() || remaining(timeout, start) <= 0) return false;
            if (waiters.isEmpty() && tokens >= bytes) {
              tokens -= bytes;
              return true;
            }
            ticket = new Object();
            waiters.addLast(ticket);
            while (!closed.get() && !stopped.get()) {
              left = remaining(timeout, start);
              if (left <= 0) return false;
              long sleep = Math.min(left, 50000000L);
              if (waiters.peekFirst() == ticket) {
                refill();
                if (tokens >= bytes) {
                  tokens -= bytes;
                  return true;
                }
                long need = Math.max(1L, (long) Math.ceil((bytes - tokens) * 1000000000.0 / rate));
                if (need > left) return false;
                sleep = Math.min(sleep, need);
              }
              // Condition releases the mutex during pacing; cancellation and
              // unrelated nonblocking checks do not wait behind a sleeping thread.
              changed.awaitNanos(sleep);
            }
            return false;
          } finally {
            if (ticket != null) {
              boolean head = waiters.peekFirst() == ticket;
              waiters.remove(ticket);
              if (head) changed.signalAll();
            }
            lock.unlock();
          }
        }
        return false;
      } finally {
        if (healthPacing != null)
          healthPacing.end(HealthCounters.PACING, System.nanoTime() - start);
      }
    }

    boolean tryNow(int bytes) {
      if (bytes < 0 || bytes > 32768) throw new IllegalArgumentException("pacer_bytes");
      if (rate == 0 || bytes == 0) return true;
      try {
        if (!lock.tryLock(0, java.util.concurrent.TimeUnit.NANOSECONDS)) return false;
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        return false;
      }
      try {
        refill();
        if (!waiters.isEmpty() || tokens < bytes) return false;
        tokens -= bytes;
        return true;
      } finally {
        lock.unlock();
      }
    }
  }

  void logSummary(boolean udp) {
    Diagnostics.atsSummary(udp, batches, items, bytes, reductions, paddingBytes);
  }

  // Shared across queued UDP flows, including a conservative per-array overhead.
  static final class Budget {
    private final long limit;
    private final java.util.concurrent.atomic.AtomicLong
        used = new java.util.concurrent.atomic.AtomicLong(),
        peak = new java.util.concurrent.atomic.AtomicLong();

    Budget(long limit) {
      if (limit <= 0) throw new IllegalArgumentException("budget");
      this.limit = limit;
    }

    boolean acquire(long n) {
      if (n < 0) return false;
      long before, next;
      do {
        before = used.get();
        if (n > limit - before) return false;
        next = before + n;
      } while (!used.compareAndSet(before, next));
      long old;
      do {
        old = peak.get();
        if (next <= old) break;
      } while (!peak.compareAndSet(old, next));
      return true;
    }

    void release(long n) {
      long before;
      do {
        before = used.get();
        if (n < 0 || n > before) throw new IllegalStateException("budget_release");
      } while (!used.compareAndSet(before, before - n));
    }

    long used() {
      return used.get();
    }

    long peak() {
      return peak.get();
    }
  }
}
