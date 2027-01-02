package com.example.mengling;

import java.net.Socket;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.LongAdder;

/** One VPN session. LocalSocks serializes allocation, failure and ticket updates.
 * Readers may inspect the volatile lane references during network teardown. */
final class H3Pool<T extends H3Pool.Lane> {
  interface Lane {
    boolean alive();
    boolean ready();
    boolean draining();
    boolean waiting();
    int load();
    void close();
  }

  static final class Slot<T extends Lane> {
    final int number;
    volatile T lane;
    volatile long retryAt;
    int failures;
    volatile int starts, faults;

    Slot(int number) {
      this.number = number;
    }

    boolean usable() {
      T current = lane;
      return current != null && current.ready() && !current.draining();
    }

    boolean cooling(long now) {
      return retryAt != 0 && now - retryAt < 0;
    }

    void started(T next) {
      retryAt = 0;
      starts++;
      lane = next;
    }

    void fail(long now) {
      retryAt = now + TimeUnit.SECONDS.toNanos(retrySeconds(failures));
      failures = Math.min(5, failures + 1);
      faults++;
    }
  }

  private volatile List<Slot<T>> slots;
  private final Scaling scaling;
  private String binding, lastUsed;
  private Socket carrier;
  private long validUntil;
  private int cursor;
  private boolean growth;
  private volatile int capacity = 1;

  H3Pool(boolean dual) {
    this(dual, false);
  }

  H3Pool(boolean dual, boolean adaptive) {
    scaling = adaptive ? new Scaling() : null;
    slots = dual && !adaptive ? Arrays.asList(new Slot<T>(1), new Slot<T>(2))
        : Collections.singletonList(new Slot<T>(1));
  }

  List<Slot<T>> slots() {
    return slots;
  }

  int live() {
    int count = 0;
    for (Slot<T> slot : slots) {
      T lane = slot.lane;
      if (lane != null && lane.alive()) count++;
    }
    return count;
  }

  boolean adaptive() {
    return scaling != null;
  }

  void capacity(int limit) {
    capacity = Math.max(1, limit);
  }

  // Only status probes update the decision window. New flows consume it under the session lock.
  private final class Scaling {
    private static final long SECOND = 1_000_000_000L;
    private static final int GROW = 1, QUIET = -1, CONSTRAINED = -2;
    private Socket control;
    private T retiring;
    private long last, since, cooldownUntil, startBytes, baselineBytes, baselineTime;
    private long reviewStart, reviewBytes;
    private int trend, previousCount, before;
    private boolean sampled, cooling, reviewing, hold;
    private volatile String label = "按需连接";
    private volatile int expansions, reductions;
    private final LongAdder payload =
        new LongAdder();

    void clearWindow() {
      trend = previousCount = before = 0;
      sampled = reviewing = hold = false;
      retiring = null;
      control = null;
      label = "按需连接";
    }

    boolean fresh(long now) {
      return sampled && now - last >= 0 && now - last <= 5 * SECOND;
    }

    boolean sustained(int direction, long now, int seconds) {
      if (direction != trend) {
        trend = direction;
        since = now;
        startBytes = payload.sum();
      }
      return direction != 0 && now - since >= seconds * SECOND;
    }

    boolean expand(long now) {
      return trend == GROW && fresh(now) && now - since >= 6 * SECOND
          && !hold && !reviewing && !cooling && live() < capacity;
    }

    void cool(long now) {
      cooling = true;
      cooldownUntil = now + 30 * SECOND;
      trend = 0;
    }

    void attempted(long now) {
      before = live();
      baselineBytes = payload.sum() - startBytes;
      baselineTime = now - since;
      expansions++;
      trend = 0;
      label = "扩容连接中";
    }

    void sample(Socket socket, long now) {
      if (!fresh(now) || control != socket) clearWindow();
      control = socket;
      last = now;
      sampled = true;
      if (cooling && now - cooldownUntil >= 0) cooling = false;
      int count = 0, waiting = 0, least = Integer.MAX_VALUE;
      long work = 0;
      Slot<T> light = null;
      boolean connecting = false;
      for (Slot<T> slot : slots) {
        if (!slot.usable()) {
          connecting |= starting(slot);
          continue;
        }
        int load = slot.lane.load();
        if (load <= least) {
          least = load;
          light = slot;
        }
        work += load;
        if (load > 0 && slot.lane.waiting()) waiting++;
        count++;
      }
      if (connecting) {
        trend = 0;
        label = "连接中";
        return;
      }
      if (count != previousCount) {
        trend = 0;
        retiring = null;
        reviewing = hold = false;
        previousCount = count;
      }
      if (before > 0) {
        if (count > before) {
          reviewing = true;
          reviewStart = now;
          reviewBytes = payload.sum();
        } else cool(now);
        before = 0;
      }
      if (count == 0) {
        label = "待命";
        return;
      }
      boolean saturated = waiting == count;
      if (reviewing && now - reviewStart >= 6 * SECOND) {
        long bytes = payload.sum() - reviewBytes;
        // Compare payload rates over elapsed time, never impose a target bitrate.
        hold = saturated && (double) bytes * baselineTime <= (double) baselineBytes * (now - reviewStart);
        reviewing = false;
      }
      if (!saturated) hold = false;
      boolean pressure = !growth || live() > capacity;
      boolean quiet = waiting == 0 && work <= count;
      if (retiring != null && (!pressure && !quiet || owner(retiring) == null || !retiring.ready()))
        retiring = null;
      if (count > 1 && (pressure || quiet)) {
        if (retiring == null) {
          if (!sustained(pressure ? CONSTRAINED : QUIET, now, pressure ? 10 : 30)) {
            label = "观察缩容";
            return;
          }
          retiring = light.lane;
        }
        Slot<T> slot = owner(retiring);
        label = "排空 QUIC " + slot.number;
        if (retiring.load() != 0 || alternate(retiring) == null) return;
        retiring.close();
        slot.lane = null;
        reductions++;
        clearWindow();
        cool(now);
        label = "冷却中";
        return;
      }
      retiring = null;
      boolean room = !pressure && live() < capacity;
      boolean eligible = sustained(saturated && room && !hold && !cooling && !reviewing ? GROW : 0, now, 6);
      label = !room ? "资源受限" : reviewing ? "对照扩容收益" : hold ? "未见收益，暂停扩容"
          : cooling ? "冷却中" : eligible ? "等待新流扩容" : saturated ? "观察等待" : "按需连接";
    }
  }

  void recordPayload(int bytes) {
    if (scaling != null) scaling.payload.add(bytes);
  }

  String scalingLabel() {
    return scaling == null ? "" : "\n动态实验 · " + scaling.label + " · 存活 " + live()
        + " · 本机预算 " + capacity + " · 扩容尝试 " + scaling.expansions + " · 缩容 " + scaling.reductions;
  }

  static long retrySeconds(int level) {
    return Math.min(300L, 15L << Math.min(5, Math.max(0, level)));
  }

  Slot<T> owner(T lane) {
    if (lane != null) for (Slot<T> slot : slots) if (slot.lane == lane) return slot;
    return null;
  }

  boolean ready() {
    return alternate(null) != null;
  }

  void offer(String token, Socket control, long now, boolean allowGrowth) {
    growth = allowGrowth;
    binding = token != null && control != null && !token.equals(lastUsed) ? token : null;
    carrier = binding == null ? null : control;
    validUntil = now + TimeUnit.SECONDS.toNanos(12);
    if (scaling != null) {
      if (token == null || control == null) scaling.clearWindow();
      else scaling.sample(control, now);
      int n = slots.size();
      while (n > 1 && slots.get(n - 1).lane == null && !slots.get(n - 1).cooling(now)) n--;
      if (n < slots.size()) slots = new ArrayList<>(slots.subList(0, n));
    }
  }

  String take(Socket control, long now) {
    if (binding == null || control != carrier || now - validUntil >= 0) return null;
    if (scaling != null && ready()) scaling.attempted(now);
    lastUsed = binding;
    binding = null;
    carrier = null;
    return lastUsed;
  }

  private boolean starting(Slot<T> slot) {
    T lane = slot.lane;
    return lane != null && lane.alive() && !lane.ready() && !lane.draining();
  }

  boolean hasCandidate() {
    for (Slot<T> slot : slots) if (slot.usable() || starting(slot)) return true;
    return false;
  }

  Slot<T> select(Socket control, long now) {
    Slot<T> best = null, free = null, pending = null, draining = null;
    int least = Integer.MAX_VALUE;
    boolean bestWaiting = false;
    boolean saturated = true;
    List<Slot<T>> snapshot = slots;
    int size = snapshot.size();
    if (cursor >= size) cursor = 0;
    for (int i = 0; i < size; i++) {
      Slot<T> slot = snapshot.get((cursor + i) % size);
      if (!slot.usable()) {
        if (starting(slot)) pending = slot;
        else if (slot.lane == null && !slot.cooling(now) && free == null) free = slot;
        continue;
      }
      if (scaling != null && scaling.control == control && scaling.fresh(now)
          && scaling.retiring == slot.lane) {
        draining = slot;
        continue;
      }
      int load = slot.lane.load();
      boolean waiting = scaling != null && slot.lane.waiting();
      if (load == 0 || !waiting) saturated = false;
      if (best == null || (bestWaiting && !waiting) || (bestWaiting == waiting && load < least)) {
        best = slot;
        bestWaiting = waiting;
        least = load;
      }
    }
    if (best == null) best = draining;
    if (pending != null) return best == null ? pending : best;
    if (best != null) cursor = best.number % size;
    if (binding == null || control != carrier || now - validUntil >= 0) return best;
    if (best != null && (!growth || best.lane.load() == 0)) return best;
    if (scaling != null) {
      if (best != null && (!saturated || !scaling.expand(now))) return best;
      if (live() >= capacity) return best;
      if (free == null && best != null && size < capacity) {
        List<Slot<T>> next = new ArrayList<>(snapshot);
        free = new Slot<>(size + 1);
        next.add(free);
        slots = next;
      }
    }
    return free == null ? best : free;
  }

  T alternate(T failed) {
    for (Slot<T> slot : slots)
      if (slot.lane != failed && slot.usable()) return slot.lane;
    return null;
  }

  boolean fail(T lane, long now) {
    Slot<T> slot = owner(lane);
    if (slot == null) return false;
    slot.fail(now);
    if (!lane.alive()) slot.lane = null;
    return true;
  }

  void confirmed(T lane) {
    Slot<T> slot = owner(lane);
    if (slot != null && slot.usable()) slot.failures = 0;
  }

  void reset() {
    closeAll();
    for (Slot<T> slot : slots) slot.lane = null;
    offer(null, null, 0, false);
  }

  void closeAll() {
    for (Slot<T> slot : slots) {
      T lane = slot.lane;
      if (lane != null) lane.close();
    }
  }
}
