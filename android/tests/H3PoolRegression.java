package com.example.mengling;

import java.net.Socket;
import java.util.concurrent.TimeUnit;

/** Deterministic admission and lifetime tests, without Android or JNI. */
public final class H3PoolRegression {
  private static final long SECOND = TimeUnit.SECONDS.toNanos(1);

  private static final class Peer implements H3Pool.Lane {
    boolean bound, closed, drain, stalled;
    int flows;

    public boolean alive() { return !closed; }
    public boolean ready() { return bound && !closed; }
    public boolean draining() { return drain && !closed; }
    public boolean waiting() { return stalled; }
    public int load() { return flows; }
    public void close() { closed = true; }
  }

  private static void check(boolean ok) {
    if (!ok) throw new AssertionError();
  }

  private static void tickets() {
    Socket control = new Socket(), other = new Socket();
    H3Pool<Peer> pool = new H3Pool<>(false);
    check(pool.slots().size() == 1 && pool.select(control, 0) == null);
    pool.offer("one", control, 0, true);
    check(pool.select(other, 0) == null && pool.take(other, 0) == null);
    check(pool.select(control, 0) == pool.slots().get(0));
    check("one".equals(pool.take(control, 0)) && pool.take(control, 0) == null);
    pool.offer("one", control, SECOND, true);
    check(pool.take(control, SECOND) == null);
    pool.offer("two", control, SECOND, true);
    check(pool.select(control, 13 * SECOND) == null && pool.take(control, 13 * SECOND) == null);
    Peer only = new Peer();
    pool.slots().get(0).started(only);
    only.bound = true;
    only.flows = 8;
    pool.offer("three", control, 14 * SECOND, true);
    check(pool.select(control, 14 * SECOND) == pool.slots().get(0));
    pool.closeAll();
    check(only.closed && !pool.ready());
  }

  private static void failures() {
    Socket control = new Socket();
    H3Pool<Peer> pool = new H3Pool<>(true);
    Peer a = new Peer(), b = new Peer();
    long now = Long.MAX_VALUE - SECOND;
    pool.offer("one", control, now, true);
    check(pool.select(control, now) == pool.slots().get(0));
    check(pool.take(control, now) != null);
    pool.slots().get(0).started(a);
    pool.offer("two", control, now, true);
    check(pool.select(control, now) == pool.slots().get(0));
    a.bound = true;
    check(pool.select(control, now) == pool.slots().get(0));
    a.flows = 4;
    pool.offer("two", control, now, false);
    check(pool.select(control, now) == pool.slots().get(0));
    pool.offer("two", control, now, true);
    check(pool.select(control, now) == pool.slots().get(1));
    check(pool.take(control, now) != null);
    pool.slots().get(1).started(b);
    check(pool.select(control, now) == pool.slots().get(0));
    b.close();
    check(pool.fail(b, now) && !pool.fail(b, now));
    check(pool.alternate(b) == a && pool.ready() && pool.slots().get(0).faults == 0);
    check(!a.closed && a.flows == 4 && pool.slots().get(1).faults == 1);
    pool.offer("three", control, now + 10 * SECOND, true);
    check(pool.select(control, now + 15 * SECOND - 1) == pool.slots().get(0));
    now += 15 * SECOND;
    check(pool.select(control, now) == pool.slots().get(1));
    check(pool.take(control, now) != null);
    Peer replacement = new Peer();
    pool.slots().get(1).started(replacement);
    replacement.bound = true;
    check(!pool.fail(b, now) && pool.owner(b) == null && pool.owner(replacement) == pool.slots().get(1));
    pool.confirmed(b);
    check(pool.slots().get(1).failures == 1);
    pool.confirmed(replacement);
    check(pool.slots().get(1).failures == 0);
    check(pool.select(control, now) == pool.slots().get(1));
    replacement.flows = 4;
    check(pool.select(control, now) != pool.select(control, now));
    a.drain = true;
    check(pool.fail(a, now));
    check(!a.closed && pool.owner(a) == pool.slots().get(0) && pool.select(control, now) == pool.slots().get(1));
    pool.closeAll();
    check(a.closed && replacement.closed && !pool.ready());
  }

  private static void concurrentStartup() {
    Socket control = new Socket();
    H3Pool<Peer> pool = new H3Pool<>(true);
    Peer a = new Peer(), b = new Peer();
    a.bound = true;
    pool.slots().get(0).started(a);
    pool.slots().get(1).started(b);
    a.close();
    check(pool.fail(a, 0));
    check(!pool.ready() && pool.hasCandidate() && pool.select(control, 1) == pool.slots().get(1));
    b.bound = true;
    check(pool.ready() && pool.owner(b) == pool.slots().get(1));
    pool.offer("unused", control, 2, true);
    pool.reset();
    check(b.closed && !pool.hasCandidate() && !pool.fail(b, 3));
    check(pool.take(control, 3) == null && pool.owner(b) == null);
  }

  private static void distribution() {
    Socket control = new Socket();
    H3Pool<Peer> pool = new H3Pool<>(true);
    Peer a = new Peer(), b = new Peer();
    pool.slots().get(0).started(a);
    pool.slots().get(1).started(b);
    a.bound = b.bound = true;
    for (int i = 0; i < 1000; i++) {
      pool.select(control, i).lane.flows++;
      check(Math.abs(a.flows - b.flows) <= 1);
    }
    check(a.flows == 500 && b.flows == 500);
    a.close();
    check(pool.fail(a, 1000));
    for (int i = 0; i < 100; i++) check(pool.select(control, i + 1001).lane == b);
    check(!b.closed && b.flows == 500);
    b.close();
    check(pool.fail(b, 1200) && !pool.ready() && pool.select(control, 1200) == null);
  }

  private static void adaptiveGrowth() {
    Socket control = new Socket();
    H3Pool<Peer> pool = new H3Pool<>(true, true);
    pool.capacity(2);
    Peer a = new Peer();
    pool.slots().get(0).started(a);
    a.bound = true;
    a.flows = 10;
    long start = Long.MAX_VALUE - 4 * SECOND;
    for (int i = 0; i < 20; i += 2) {
      a.stalled = i % 4 == 0;
      pool.offer("two", control, start + i * SECOND, true);
      check(pool.select(control, start + i * SECOND) == pool.slots().get(0));
    }
    a.stalled = true;
    for (int i = 20; i <= 28; i += 2) {
      pool.offer("two", control, start + i * SECOND, false);
      check(pool.select(control, start + i * SECOND) == pool.slots().get(0));
    }
    for (int i = 30; i <= 36; i += 2) {
      pool.offer("two", control, start + i * SECOND, true);
      check(pool.select(control, start + i * SECOND) == (i < 36 ? pool.slots().get(0) : pool.slots().get(1)));
    }
    check(pool.slots().get(1).starts == 0);
    a.stalled = false;
    check(pool.select(control, start + 36 * SECOND) == pool.slots().get(0));
    a.stalled = true;
    check(pool.select(control, start + 42 * SECOND) == pool.slots().get(0));
    for (int i = 42; i <= 48; i += 2) pool.offer("two", control, start + i * SECOND, true);
    long now = start + 48 * SECOND;
    check(pool.select(control, now) == pool.slots().get(1));
    check("two".equals(pool.take(control, now)));
    Peer b = new Peer();
    pool.slots().get(1).started(b);
    b.close();
    check(pool.fail(b, now) && pool.alternate(b) == a);
    for (int i = 0; i <= 36; i += 2) {
      pool.offer("three", control, now + i * SECOND, true);
      check(pool.select(control, now + i * SECOND) == (i < 36 ? pool.slots().get(0) : pool.slots().get(1)));
    }
    check(!a.closed && pool.slots().get(0).faults == 0);
  }

  private static void controlChange() {
    Socket old = new Socket(), current = new Socket();
    H3Pool<Peer> pool = new H3Pool<>(true, true);
    pool.capacity(2);
    Peer a = new Peer();
    pool.slots().get(0).started(a);
    a.bound = a.stalled = true;
    a.flows = 0;
    for (int i = 0; i <= 8; i += 2) pool.offer("one", old, i * SECOND, true);
    check(pool.select(old, 8 * SECOND) == pool.slots().get(0));
    a.flows = 2;
    for (int i = 10; i <= 16; i += 2) pool.offer("two", old, i * SECOND, true);
    check(pool.select(old, 16 * SECOND) == pool.slots().get(1));
    pool.offer("three", current, 18 * SECOND, true);
    check(pool.select(current, 18 * SECOND) == pool.slots().get(0));
    check(pool.take(old, 18 * SECOND) == null);
    for (int i = 20; i <= 24; i += 2) pool.offer("three", current, i * SECOND, true);
    check(pool.select(current, 24 * SECOND) == pool.slots().get(1));
    pool.offer(null, null, 0, false);
    pool.offer("four", current, 26 * SECOND, true);
    check(pool.select(current, 26 * SECOND) == pool.slots().get(0) && !a.closed);
  }

  private static void adaptiveDrain() {
    Socket control = new Socket();
    H3Pool<Peer> pool = new H3Pool<>(true, true);
    pool.capacity(2);
    Peer a = new Peer(), b = new Peer();
    pool.slots().get(0).started(a);
    a.bound = a.stalled = true;
    a.flows = 2;
    for (int i = -8; i <= -2; i += 2) pool.offer("grow", control, i * SECOND, true);
    H3Pool.Slot<Peer> extra = pool.select(control, -2 * SECOND);
    check(extra != null && extra.lane == null && pool.take(control, -2 * SECOND) != null);
    extra.started(b);
    a.stalled = false;
    b.bound = true;
    a.flows = b.flows = 1;
    for (int i = 0; i <= 30; i += 2) pool.offer("three", control, i * SECOND, true);
    check(!b.closed && pool.owner(b) == pool.slots().get(1));
    for (int i = 0; i < 10; i++) check(pool.select(control, 30 * SECOND) == pool.slots().get(0));
    // Demand comes back before the last flow finishes.
    a.flows = 3;
    pool.offer("three", control, 32 * SECOND, true);
    check(pool.select(control, 32 * SECOND) == pool.slots().get(1) && !b.closed);
    for (int i = 34; i <= 44; i += 2) pool.offer("three", control, i * SECOND, false);
    check(!b.closed && pool.select(control, 44 * SECOND) == pool.slots().get(0));
    a.close();
    check(pool.fail(a, 44 * SECOND) && pool.select(control, 44 * SECOND) == pool.slots().get(1));
    pool.offer("three", control, 46 * SECOND, false);
    check(!b.closed && pool.ready());
    pool.reset();
    check(!pool.hasCandidate());
  }

  private static void adaptiveCycles() {
    Socket control = new Socket();
    H3Pool<Peer> pool = new H3Pool<>(true, true);
    pool.capacity(2);
    Peer a = new Peer();
    pool.slots().get(0).started(a);
    a.bound = true;
    for (int cycle = 0; cycle < 100; cycle++) {
      long base = cycle * 90L * SECOND;
      a.flows = 2;
      a.stalled = true;
      String token = "expand-" + cycle;
      for (int i = 0; i <= 6; i += 2) pool.offer(token, control, base + i * SECOND, true);
      check(pool.select(control, base + 6 * SECOND) == pool.slots().get(1));
      check(token.equals(pool.take(control, base + 6 * SECOND)));
      Peer b = new Peer();
      pool.slots().get(1).started(b);
      b.bound = true;
      b.flows = 1;
      a.flows = 1;
      a.stalled = false;
      for (int i = 8; i <= 40; i += 2) pool.offer("next", control, base + i * SECOND, true);
      check(!b.closed && pool.owner(b) == pool.slots().get(1));
      b.flows = 0;
      pool.offer("next", control, base + 42 * SECOND, true);
      check(b.closed && pool.slots().size() == 1 && !a.closed);
      check(!pool.fail(b, base + 43 * SECOND));
      a.flows = 2;
      a.stalled = true;
      for (int i = 44; i <= 70; i += 2) {
        pool.offer("next", control, base + i * SECOND, true);
        check(pool.select(control, base + i * SECOND) == pool.slots().get(0));
      }
    }
    check(pool.slots().get(0).starts == 1 && pool.scalingLabel().contains("扩容尝试 100"));
    check(pool.scalingLabel().contains("缩容 100"));
    pool.closeAll();
  }

  private static Peer loaded() {
    Peer lane = new Peer();
    lane.bound = lane.stalled = true;
    lane.flows = 2;
    return lane;
  }

  private static void resourceDriven(int limit) {
    Socket control = new Socket();
    H3Pool<Peer> pool = new H3Pool<>(true, true);
    pool.capacity(limit);
    pool.slots().get(0).started(loaded());
    long now = 0;
    for (int i = 0; i < 12 * limit; i++) {
      now += 2 * SECOND;
      pool.recordPayload(1000 * pool.live());
      pool.offer("ticket-" + i, control, now, true);
      H3Pool.Slot<Peer> selected = pool.select(control, now);
      check(selected != null);
      if (selected.lane == null) {
        check(pool.live() < limit && pool.take(control, now) != null);
        selected.started(loaded());
      }
      check(pool.live() <= limit);
    }
    check(pool.live() == limit);
    if (limit > 2) {
      Peer failed = pool.slots().get(limit / 2).lane;
      failed.close();
      check(pool.fail(failed, now) && !pool.fail(failed, now));
      check(pool.live() == limit - 1 && pool.ready() && pool.alternate(failed) != null);
      check(pool.owner(failed) == null);
    }
    pool.capacity(1);
    for (H3Pool.Slot<Peer> slot : pool.slots()) {
      if (slot.lane == null) continue;
      slot.lane.flows = 0;
      slot.lane.stalled = false;
    }
    for (int i = 0; i < 8 * limit; i++) {
      now += 2 * SECOND;
      pool.offer("shrink", control, now, true);
      check(pool.live() >= 1);
    }
    check(pool.live() == 1 && pool.ready());
    pool.closeAll();
    check(pool.live() == 0);
  }

  private static void flatThroughput() {
    Socket control = new Socket();
    H3Pool<Peer> pool = new H3Pool<>(true, true);
    pool.capacity(16);
    pool.slots().get(0).started(loaded());
    for (int i = 0; i < 100; i++) {
      long now = i * 2 * SECOND;
      pool.recordPayload(100000);
      pool.offer("constant-" + i, control, now, true);
      H3Pool.Slot<Peer> next = pool.select(control, now);
      if (next.lane == null) {
        check(pool.take(control, now) != null);
        next.started(loaded());
      }
    }
    check(pool.live() == 2 && pool.scalingLabel().contains("暂停扩容"));
    pool.closeAll();
  }

  public static void main(String[] args) {
    tickets();
    failures();
    concurrentStartup();
    distribution();
    adaptiveGrowth();
    controlChange();
    adaptiveDrain();
    adaptiveCycles();
    for (int limit : new int[] {1, 2, 3, 7, 17}) resourceDriven(limit);
    flatThroughput();
    System.out.println("H3PoolRegression OK");
  }
}
