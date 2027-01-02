package com.example.mengling;

import java.io.Closeable;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.ExecutorCompletionService;
import java.util.concurrent.Future;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import javax.net.SocketFactory;
import okhttp3.Dns;

/** 按业务类型管理 H2 连接。每条流在释放前固定使用同一条连接。 */
final class RelayCarriers implements Closeable {
  final AuthClient control;
  private final Group dns = new Group("dns", 1, 2, 2), data = new Group("tcp", 1, 8, 4), udp;
  private final Group[] groups;
  private final String origin, id;
  private final DeviceIdentity identity;
  private final SocketFactory sockets;
  private final Dns pinned;
  private final boolean requireHybrid;
  private final byte[] ech;
  private final ScheduledThreadPoolExecutor repairs = new ScheduledThreadPoolExecutor(4);
  private volatile boolean closed, denied;
  private boolean started;
  private long pressureUntil, unknownUntil;
  private boolean reviewPending, localBusy;

  private static final long IDLE = TimeUnit.SECONDS.toNanos(60);
  private static final long RETRY = TimeUnit.MILLISECONDS.toNanos(250);
  private static final long OBSERVE = TimeUnit.MILLISECONDS.toNanos(200);
  private static final long FRESH = TimeUnit.SECONDS.toNanos(2);
  private static final int PAYLOAD_BATCH = 32 * 1024;
  private static final long BULK_BYTES_PER_SECOND = 256 * 1024;
  // 一条活跃流计 8 分，持续大流额外计两条流。分数越低越优先。
  private static final int FLOW_COST = 8;
  private static final int MAX_SIGNAL_COST = FLOW_COST * 3 / 2;
  private static final int LOSS_PERCENT_PER_FLOW = 5;

  private static final class Slot {
    AuthClient client;
    int active, failures;
    boolean working, retiring;
    long retryAt, drainAt, idleAt = System.nanoTime();

    final AtomicLong payload = new AtomicLong();
    long trafficAt = idleAt, sampledAt, rtt;
    int busyWindows, penalty;
    Socket observed;
    long[] previous;

    void updateTraffic(long now) {
      long elapsed = now - trafficAt;
      trafficAt = now;
      if (active == 0) return;
      long bytes = payload.getAndSet(0);
      if (elapsed < TimeUnit.MILLISECONDS.toNanos(100) || elapsed > FRESH) {
        busyWindows = 0;
      } else if (bytes >= elapsed * BULK_BYTES_PER_SECOND / TimeUnit.SECONDS.toNanos(1)) {
        busyWindows = Math.min(3, busyWindows + 1);
      } else {
        busyWindows = Math.max(0, busyWindows - 1);
      }
    }

    boolean busy(long now) {
      return active > 0 && busyWindows >= 2 && now - trafficAt < FRESH;
    }

    void observe(Socket raw, long[] sample, long now) {
      long[] old = previous;
      boolean same = observed == raw && now - sampledAt < FRESH;
      previous = sample;
      observed = sample == null ? null : raw;
      sampledAt = now;
      rtt = 0;
      penalty = 0;
      if (!same || sample == null || old == null || sample[0] <= 0) return;
      long sent = sample[1] - old[1], retries = sample[2] - old[2], in = sample[3] - old[3];
      if (sent < 0 || retries < 0 || in < 0 || sent + in == 0) return;
      rtt = sample[0];
      // 单次重传或小样本不参与评分。
      if (sent >= 32 && retries >= 2 && retries <= sent)
        penalty =
            (int)
                Math.min(
                    MAX_SIGNAL_COST, retries * 100L * FLOW_COST / (sent * LOSS_PERCENT_PER_FLOW));
      if (sent > 0 && sample[4] > 0 && sample[5] >= sample[4]) penalty += FLOW_COST / 2;
    }

    long recentRtt(long now) {
      return rtt > 0 && now - sampledAt < FRESH ? rtt : 0;
    }

    long score(long now, long fastest) {
      long cost = (long) FLOW_COST * active;
      if (busy(now)) cost += 2 * FLOW_COST;
      long current = recentRtt(now);
      if (current != 0) {
        cost += penalty;
        if (fastest > 0 && current > fastest + TimeUnit.MILLISECONDS.toMicros(5))
          cost += Math.min(MAX_SIGNAL_COST, (current - fastest) * FLOW_COST / fastest);
      }
      return cost;
    }
  }

  private static final class Group {
    final String name;
    int min;
    final int threshold;
    final Slot[] slots;
    int waiting, cursor;
    long nextGrow, demandSince, limitedUntil;

    Group(String n, int lo, int hi, int t) {
      name = n;
      min = lo;
      threshold = t;
      slots = new Slot[hi];
    }
  }

  RelayCarriers(SocketFactory s, Dns p, String o, String i, DeviceIdentity key) throws Exception {
    this(s, p, o, i, key, false);
  }

  RelayCarriers(SocketFactory s, Dns p, String o, String i, DeviceIdentity key, boolean enabled)
      throws Exception {
    this(s, p, o, i, key, enabled, false);
  }

  RelayCarriers(
      SocketFactory sockets,
      Dns pinned,
      String o,
      String i,
      DeviceIdentity key,
      boolean enabled,
      boolean requireHybrid)
      throws Exception {
    this(sockets, pinned, o, i, key, enabled, requireHybrid, null);
  }

  RelayCarriers(SocketFactory sockets, Dns pinned, String o, String i, DeviceIdentity key,
      boolean enabled, boolean requireHybrid, byte[] ech) throws Exception {
    this.ech = ech;
    this.sockets = sockets;
    this.pinned = pinned;
    this.requireHybrid = requireHybrid;
    origin = o;
    id = i;
    identity = key;
    udp = new Group("udp", enabled ? 2 : 0, 4, 4);
    groups = new Group[] {dns, data, udp};
    control = new AuthClient(sockets, pinned, requireHybrid, ech);
    repairs.setRemoveOnCancelPolicy(true);
  }

  void start() throws Exception {
    control.authenticate(origin, id, identity);
    startAfterControl();
  }

  interface StartupCheck {
    void check() throws IOException;
  }

  // Only submit when a slot is free. shutdownNow can remove queued work without
  // completing its Future, so poll the lifecycle even when neither task returns.
  static void startLanes(Executor executor, ArrayList<Runnable> jobs, StartupCheck check)
      throws Exception {
    ExecutorCompletionService<Void> completed = new ExecutorCompletionService<>(executor);
    ArrayList<Future<Void>> pending = new ArrayList<>(2);
    int next = 0;
    try {
      while (next < jobs.size() || !pending.isEmpty()) {
        check.check();
        while (pending.size() < 2 && next < jobs.size()) {
          check.check();
          pending.add(completed.submit(jobs.get(next++), null));
        }
        Future<Void> done = completed.poll(50, TimeUnit.MILLISECONDS);
        if (done != null) {
          pending.remove(done);
          done.get();
        }
      }
      check.check();
    } finally {
      for (Future<Void> job : pending) job.cancel(true);
    }
  }

  void startAfterControl() throws Exception {
    startAfterControl(() -> {});
  }

  void startAfterControl(StartupCheck network) throws Exception {
    ArrayList<Runnable> jobs = new ArrayList<>();
    synchronized (this) {
      if (closed || started || !control.carrierReady())
        throw new IOException("control_carrier_unavailable");
      started = true;
      for (Group g : groups)
        for (int i = 0; i < g.min; i++) {
          Slot slot = new Slot();
          slot.working = true;
          g.slots[i] = slot;
          jobs.add(() -> authenticate(g, slot));
        }
    }
    final long began = System.nanoTime();
    final boolean[] usableLogged = {false};
    try {
      startLanes(repairs, jobs, () -> {
        network.check();
        if (denied) throw new AuthClient.AuthDenied();
        if (closed || !control.carrierReady()) throw new IOException("control_carrier_unavailable");
        if (!usableLogged[0] && usable()) {
          usableLogged[0] = true;
          Diagnostics.event("relay", "startup_usable", "ok",
              TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - began));
        }
      });
    } catch (Exception failure) {
      close();
      throw failure;
    }
    synchronized (this) {
      if (closed) throw new IOException("closed");
      Diagnostics.event("relay", "startup_minimum",
          ready(dns) >= dns.min && ready(data) >= data.min && ready(udp) >= udp.min
              ? "ok" : "partial", TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - began));
      repairs.scheduleWithFixedDelay(
          new Runnable() {
            public void run() {
              maintain();
            }
          },
          250,
          500,
          TimeUnit.MILLISECONDS);
    }
  }

  private void authenticate(Group g, Slot slot) {
    boolean initial = false;
    AuthClient a = null;
    long began = System.nanoTime();
    try {
      synchronized (this) {
        if (closed || denied) return;
        a = slot.client;
        initial = a == null;
      }
      if (a == null) {
        a = new AuthClient(sockets, pinned, requireHybrid, ech);
        boolean discard;
        synchronized (this) {
          discard = closed || denied;
          if (!discard) slot.client = a;
        }
        if (discard) {
          a.close();
          return;
        }
      }
      a.authenticate(origin, id, identity);
      synchronized (this) {
        slot.failures = 0;
        slot.retryAt = 0;
      }
      Diagnostics.event(
          "h2",
          "lane_reauth",
          "ok_" + g.name,
          TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - began));
    } catch (AuthClient.AuthDenied e) {
      synchronized (this) {
        denied = true;
      }
      Diagnostics.failure("h2", "lane_reauth", e, -1);
    } catch (Exception e) {
      synchronized (this) {
        slot.failures = Math.min(4, slot.failures + 1);
        slot.retryAt =
            System.nanoTime()
                + TimeUnit.MILLISECONDS.toNanos(
                    (250L << slot.failures)
                        + java.util.concurrent.ThreadLocalRandom.current().nextInt(250));
        // 扩容失败后沿用该连接的重试间隔。
        g.nextGrow = slot.retryAt;
      }
      if (!closed) Diagnostics.failure("h2", "lane_reauth", e, -1);
    } finally {
      synchronized (this) {
        slot.working = false;
        // Renewing credentials does not constitute user traffic.
        if (initial && slot.active == 0 && slot.failures == 0) slot.idleAt = System.nanoTime();
        notifyAll();
      }
    }
  }

  private void schedule(final Group g, final Slot slot) {
    if (closed || denied || slot.working || slot.retiring) return;
    if (g == udp) {
      for (Slot other : g.slots) if (other != null && other.working) return;
    }
    slot.working = true;
    try {
      repairs.execute(
          new Runnable() {
            public void run() {
              authenticate(g, slot);
            }
          });
    } catch (java.util.concurrent.RejectedExecutionException e) {
      slot.working = false;
    }
  }

  private int ready(Group g) {
    return readyExcept(g, null);
  }

  private int readyExcept(Group g, Slot excluded) {
    int n = 0;
    if (g != null)
      for (Slot s : g.slots)
        if (s != null
            && s != excluded
            && !s.retiring
            && s.client != null
            && s.client.carrierReady()) n++;
    return n;
  }

  boolean denied() {
    return denied;
  }

  synchronized boolean usable() {
    return sessionReady() && dnsReady();
  }

  synchronized boolean sessionReady() {
    return !closed && !denied && control.carrierReady() && ready(data) > 0;
  }

  synchronized boolean dnsReady() {
    return !closed && !denied && ready(dns) > 0;
  }

  private boolean draining(Group group) {
    for (Slot s : group.slots)
      if (s != null && s.active > 0 && s.client != null && s.client.carrierDraining())
        return true;
    return false;
  }

  synchronized boolean drainingData() {
    return !closed && !denied && control.carrierReady() && ready(data) == 0 && draining(data);
  }

  synchronized boolean hasDrainingBusiness() {
    return !closed && !denied && (draining(data) || draining(udp));
  }

  // H3 恢复后，已有的 UDP 通道按空闲时间回收。
  synchronized void requireUdp(boolean needed) {
    if (closed || denied) return;
    udp.min = needed ? 2 : 0;
    if (started && needed && ready(udp) == 0) restoreMinimum(udp);
  }

  synchronized boolean udpReady() {
    return !closed && !denied && ready(udp) > 0;
  }

  void maintainControl() throws Exception {
    if (denied) throw new AuthClient.AuthDenied();
    if (control.renewalDue()) control.authenticate(origin, id, identity);
  }

  void admission(okhttp3.Response response, String expected) {
    if (response.code() != 429 && response.code() != 503) return;
    java.util.List<String> values = response.headers("x-ml-pressure");
    String scope = values.size() == 1 && expected.equals(values.get(0)) ? expected : "";
    synchronized (this) {
      long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
      for (Group g : groups) {
        if (g.name.equals(scope)) {
          g.limitedUntil = until;
          g.demandSince = 0;
          return;
        }
      }
      data.demandSince = 0;
      unknownUntil = until;
    }
  }

  private long growthWait(Group group, long now) {
    long global = pressureUntil == 0 ? 0 : pressureUntil - now;
    if (unknownUntil != 0) global = Math.max(global, unknownUntil - now);
    return group.limitedUntil == 0 ? global : Math.max(global, group.limitedUntil - now);
  }

  synchronized void serverPressure(boolean busy) {
    if (busy) data.demandSince = 0;
    boolean recovering = !busy && pressureUntil != 0;
    pressureUntil = busy ? System.nanoTime() + TimeUnit.SECONDS.toNanos(10) : 0;
    if (recovering) {
      long now = System.nanoTime();
      for (Group g : groups) if (g.waiting > 0) grow(g, now);
      notifyAll();
    }
  }

  synchronized void localPressure(boolean busy) {
    localBusy = busy;
    if (busy) data.demandSince = 0;
  }

  // 同一时间只保留一个扩容复查任务。
  private void reviewDataAfter(long delay) {
    if (reviewPending || closed || denied) return;
    reviewPending = true;
    try {
      repairs.schedule(
          new Runnable() {
            public void run() {
              synchronized (RelayCarriers.this) {
                reviewPending = false;
                grow(data, System.nanoTime());
              }
            }
          },
          delay,
          TimeUnit.NANOSECONDS);
    } catch (java.util.concurrent.RejectedExecutionException stopped) {
      reviewPending = false;
    }
  }

  private void grow(Group g, long now) {
    if (closed
        || denied
        || !started
        || growthWait(g, now) > 0
        || (g.nextGrow != 0 && now - g.nextGrow < 0)) return;
    int allocated = 0, active = 0, available = 0;
    boolean opening = false, bulk = false;
    for (Slot s : g.slots)
      if (s != null) {
        allocated++;
        if (s.retiring || s.client != null && s.client.carrierDraining()) continue;
        active += s.active;
        if (s.working) opening = true;
        else if (s.client != null && s.client.carrierReady()) {
          available++;
          bulk |= g == data && s.busy(now);
        }
      }
    if (allocated >= g.slots.length || opening) return;
    int demand = active + g.waiting;
    int threshold = available * g.threshold;
    // 已建流不能迁移。只有新请求到来才为繁忙通道扩容。
    boolean splitBulk = available == 1 && bulk && g.waiting > 0;
    boolean needed = available == 0 ? g.waiting > 0 : demand > threshold || splitBulk;
    if (!needed) {
      g.demandSince = 0;
      return;
    }
    if (available > 0 && localBusy) return;
    if (g == data && available > 0 && !splitBulk && demand < 2 * threshold) {
      if (g.demandSince == 0) g.demandSince = now;
      long remaining = OBSERVE - (now - g.demandSince);
      if (remaining > 0) {
        reviewDataAfter(remaining);
        return;
      }
    }
    g.demandSince = 0;
    for (int i = 0; i < g.slots.length; i++)
      if (g.slots[i] == null) {
        Slot s = new Slot();
        g.slots[i] = s;
        g.nextGrow = now + RETRY;
        schedule(g, s);
        Diagnostics.event("h2", "lane_expand", g.name + "_" + (allocated + 1), -1);
        return;
      }
  }

  // 正在关闭的连接仍占用槽位。
  private void restoreMinimum(Group g) {
    if (closed || denied) return;
    int live = 0, free = -1;
    for (int i = 0; i < g.slots.length; i++) {
      Slot s = g.slots[i];
      if (s == null) {
        if (free < 0) free = i;
        continue;
      }
      if (s.retiring) continue;
      if (s.working) return;
      if (s.client == null || !s.client.carrierDraining()) live++;
    }
    if (live < g.min && free >= 0) {
      Slot s = new Slot();
      g.slots[free] = s;
      schedule(g, s);
    }
  }

  // TCP_INFO 在锁外读取，换连接后重新建立计数基线。
  private void sampleData() {
    for (int i = 0; i < data.slots.length; i++) {
      Slot slot;
      AuthClient client;
      synchronized (this) {
        if (closed || denied) return;
        slot = data.slots[i];
        if (slot == null
            || slot.retiring
            || slot.working
            || slot.active == 0
            || slot.client == null
            || !slot.client.carrierReady()) continue;
        client = slot.client;
      }
      Socket raw = client.qualitySocket();
      long[] counters = raw == null ? null : H3Lane.tcpQuality(raw);
      if (raw != client.qualitySocket()) counters = null;
      synchronized (this) {
        if (closed || denied) return;
        if (data.slots[i] == slot && slot.client == client && !slot.retiring && slot.active > 0)
          slot.observe(raw, counters, System.nanoTime());
      }
    }
  }

  // 检查连接续期和空闲状态，退出池锁后关闭待回收连接。
  private static boolean spare(Group group, Slot slot) {
    for (int i = 0; i < group.min; i++) if (group.slots[i] == slot) return false;
    return true;
  }

  static boolean surplus(int active, int waiting, int readyOthers, int minimum,
                          int totalActive, int threshold) {
    return active == 0 && waiting == 0 && readyOthers >= minimum
        && totalActive <= readyOthers * threshold;
  }

  private void maintain() {
    ArrayList<Slot> retire = new ArrayList<Slot>();
    boolean compare = false;
    synchronized (this) {
      if (closed || denied) return;
      long now = System.nanoTime();
      for (Group g : groups) {
        int active = 0;
        int activeLanes = 0;
        for (Slot s : g.slots)
          if (s != null) {
            active += s.active;
            if (g == data) {
              s.updateTraffic(now);
              if (s.active > 0 && !s.retiring && s.client != null && s.client.carrierReady())
                activeLanes++;
            }
          }
        if (g == data) compare = activeLanes > 1 && !localBusy;
        for (int i = g.slots.length - 1; i >= g.min; i--) {
          Slot s = g.slots[i];
          if (s == null
              || s.retiring
              || s.working
              || s.active != 0
              || g.waiting != 0
              || now - s.idleAt < IDLE) continue;
          int remaining = readyExcept(g, s);
          if (!surplus(s.active, g.waiting, remaining, g.min, active, g.threshold)) continue;
          s.retiring = true;
          retire.add(s);
          Diagnostics.event("h2", "lane_retire", g.name + "_" + remaining, -1);
          break;
        }
        for (Slot s : g.slots) {
          if (s == null || s.retiring || s.working) continue;
          if (s.client != null && s.client.carrierDraining()) {
            if (s.drainAt == 0) {
              s.drainAt = now;
              Diagnostics.event("h2", "lane_drain", g.name, -1);
            }
            if (s.active == 0) {
              s.retiring = true;
              retire.add(s);
              Diagnostics.event("h2", "lane_drained", g.name, -1);
            }
            continue;
          }
          s.drainAt = 0;
          // 停用的 UDP 备用通道不再续期。
          if (s.active == 0
              && g.waiting == 0
              && ((g == udp && g.min == 0) || (localBusy && readyExcept(g, s) >= g.min))) continue;
          if (s.retryAt != 0 && now - s.retryAt < 0) continue;
          if (s.client != null && !s.client.renewalDue()) continue;
          // Don't refresh an idle spare just before retiring it. A waiter or
          // insufficient remaining capacity overrides this decision.
          if (spare(g, s) && surplus(s.active, g.waiting, readyExcept(g, s),
              g.min, active, g.threshold)) continue;
          schedule(g, s);
        }
        restoreMinimum(g);
        grow(g, now);
      }
    }
    if (compare) {
      try {
        sampleData();
      } catch (RuntimeException | LinkageError unavailable) {
        Diagnostics.failure("h2", "lane_sample", unavailable, -1);
      }
    }
    // 关闭连接可能阻塞，放在池锁之外。
    for (Slot s : retire) retire(s);
  }

  private void retire(Slot s) {
    try {
      if (s.client != null) s.client.close();
    } catch (RuntimeException e) {
      Diagnostics.failure("h2", "lane_stop", e, -1);
    } finally {
      synchronized (this) {
        for (Group g : groups)
          for (int i = 0; i < g.slots.length; i++)
            if (g.slots[i] == s) {
              g.slots[i] = null;
              restoreMinimum(g);
              if (g.waiting > 0) grow(g, System.nanoTime());
            }
        notifyAll();
      }
    }
  }

  private void retireDrained(final Slot s) {
    s.retiring = true;
    try {
      repairs.execute(new Runnable() {
        public void run() {
          retire(s);
        }
      });
    } catch (java.util.concurrent.RejectedExecutionException stopped) {
      s.retiring = false;
    }
  }

  Lease acquireData(AuthClient avoid, long deadline) throws IOException {
    return acquire(data, avoid, false, deadline);
  }

  Lease acquireDns() throws IOException {
    return acquire(dns, null, false, 0);
  }

  Lease acquireUdp(boolean switching) throws IOException {
    return acquire(udp, null, switching, 0);
  }

  private synchronized Lease acquire(Group g, AuthClient avoid, boolean switching, long limit)
      throws IOException {
    long startedAt = System.nanoTime();
    long budget = TimeUnit.MILLISECONDS.toNanos(switching && ready(g) == 0 ? 2000 : 1200);
    if (g == data) budget = Math.min(budget, limit - startedAt);
    long deadline = startedAt + budget;
    g.waiting++;
    boolean acquired = false;
    try {
      for (; ; ) {
        if (closed || denied) throw new IOException("relay_carrier_unavailable");
        long scanAt = System.nanoTime();
        if (g == data && limit - scanAt <= 0) throw new SocketTimeoutException("tcp_open_timeout");
        grow(g, scanAt);
        long fastest = 0, bestCost = Long.MAX_VALUE;
        if (g == data) {
          for (Slot candidate : g.slots) {
            if (candidate == null
                || candidate.rtt == 0
                || candidate.retiring
                || candidate.client == null
                || !candidate.client.carrierReady()) continue;
            long rtt = candidate.recentRtt(scanAt);
            if (rtt != 0 && (fastest == 0 || rtt < fastest)) fastest = rtt;
          }
        }
        Slot best = null;
        int bestIndex = 0;
        for (int j = 0; j < g.slots.length; j++) {
          int i = (g.cursor + j) % g.slots.length;
          Slot s = g.slots[i];
          if (s == null || s.retiring || s.client == null || !s.client.carrierReady()) continue;
          long cost = g == data ? s.score(scanAt, fastest) : s.active;
          if (best == null
              || (best.client == avoid && s.client != avoid)
              || (s.client != avoid && cost < bestCost)) {
            bestCost = cost;
            best = s;
            bestIndex = i;
          }
        }
        if (best != null) {
          if (best.active == 0) best.trafficAt = scanAt;
          best.active++;
          g.cursor = (bestIndex + 1) % g.slots.length;
          acquired = true;
          return new Lease(this, best, best.client);
        }
        long left = deadline - System.nanoTime();
        if (left <= 0) {
          if (g == data && deadline == limit) throw new SocketTimeoutException("tcp_open_timeout");
          if (draining(g)) throw new IOException("relay_carrier_draining");
          throw new IOException("relay_carrier_changed");
        }
        long now = System.nanoTime();
        if (g.nextGrow != 0 && g.nextGrow - now > 0) left = Math.min(left, g.nextGrow - now);
        long wait = growthWait(g, now);
        if (wait > 0) left = Math.min(left, wait);
        try {
          TimeUnit.NANOSECONDS.timedWait(this, left);
        } catch (InterruptedException e) {
          Thread.currentThread().interrupt();
          throw new InterruptedIOException("relay_cancelled");
        }
      }
    } finally {
      g.waiting--;
      if (HealthCounters.current != null)
        HealthCounters.lease(System.nanoTime() - startedAt, acquired);
    }
  }

  synchronized void qualitySockets(java.util.List<java.net.Socket> sockets) {
    for (Group group : groups)
      for (Slot slot : group.slots)
        if (slot != null && slot.client != null && !slot.retiring) {
          java.net.Socket raw = slot.client.qualitySocket();
          if (raw != null && !sockets.contains(raw)) sockets.add(raw);
        }
  }

  synchronized String poolLabel() {
    int ready = 0, total = 0;
    for (Group group : groups)
      for (Slot slot : group.slots)
        if (slot != null) {
          total++;
          if (slot.client != null && slot.client.carrierReady() && !slot.retiring) ready++;
        }
    return "池内就绪 " + ready + " / " + total;
  }

  synchronized String healthSummary() {
    StringBuilder b = new StringBuilder();
    for (Group g : groups) {
      int allocated = 0, working = 0, draining = 0, active = 0;
      for (Slot s : g.slots)
        if (s != null) {
          allocated++;
          if (s.working) working++;
          if (s.drainAt != 0) draining++;
          active += s.active;
        }
      b.append(' ')
          .append(g.name)
          .append("_allocated=")
          .append(allocated)
          .append(' ')
          .append(g.name)
          .append("_working=")
          .append(working)
          .append(' ')
          .append(g.name)
          .append("_draining=")
          .append(draining)
          .append(' ')
          .append(g.name)
          .append("_leases=")
          .append(active)
          .append(' ')
          .append(g.name)
          .append("_waiting=")
          .append(g.waiting);
    }
    return b.toString();
  }

  // 低于扩容门槛时结束本轮观察，避免累计两次独立的突发。
  private void resetDemandIfQuiet() {
    if (data.demandSince == 0) return;
    int demand = data.waiting;
    int capacity = 0;
    for (Slot slot : data.slots) {
      if (slot == null || slot.retiring || slot.client == null || slot.client.carrierDraining())
        continue;
      demand += slot.active;
      if (slot.client.carrierReady()) capacity += data.threshold;
    }
    if (demand <= capacity) data.demandSince = 0;
  }

  // 归还流占用的连接，最后一条流退出后开始计算空闲时间。
  private synchronized void release(Slot s, int tail) {
    // Only a still-active carrier has a subsequent traffic sample.
    if (s.active > 1 && tail > 0) s.payload.addAndGet(tail);
    if (s.active > 0 && --s.active == 0) {
      s.idleAt = s.trafficAt = System.nanoTime();
      s.busyWindows = 0;
      if (s.payload.get() != 0) s.payload.set(0);
      if (s.previous != null) s.observe(null, null, s.idleAt);
    }
    // 最后一条流归还后异步回收，旧连接关闭前仍占用原槽位。
    if (started && !closed && !denied && s.active == 0 && !s.working && !s.retiring
        && s.client != null && !s.client.carrierReady()) {
      if (s.client.carrierDraining()) {
        retireDrained(s);
      } else if (s.retryAt == 0) {
        for (Slot resolver : dns.slots)
          if (resolver == s) {
            schedule(dns, s);
            break;
          }
      }
    }
    resetDemandIfQuiet();
    notifyAll();
  }

  static final class Lease implements Closeable {
    final AuthClient client;
    private final RelayCarriers owner;
    private final Slot slot;
    private boolean released;

    Lease(RelayCarriers o, Slot s, AuthClient c) {
      owner = o;
      slot = s;
      client = c;
    }

    // 上下行分别累计，批量更新通道计数。
    private int up, down;

    synchronized void payload(boolean upload, int n) {
      if (released || n <= 0) return;
      int bytes = (upload ? up : down) + n;
      if (bytes >= PAYLOAD_BATCH) {
        slot.payload.addAndGet(bytes);
        bytes = 0;
      }
      if (upload) up = bytes;
      else down = bytes;
    }

    public void close() {
      int tail;
      synchronized (this) {
        if (released) return;
        released = true;
        tail = up + down;
        up = down = 0;
      }
      owner.release(slot, tail);
    }
  }

  public void close() {
    ArrayList<AuthClient> clients = new ArrayList<AuthClient>();
    synchronized (this) {
      if (closed) return;
      closed = true;
      clients.add(control);
      for (Group g : groups)
        for (Slot s : g.slots) if (s != null && s.client != null) clients.add(s.client);
      notifyAll();
    }
    repairs.shutdownNow();
    for (AuthClient a : clients)
      try {
        a.close();
      } catch (RuntimeException e) {
        Diagnostics.failure("h2", "lane_stop", e, -1);
      }
  }
}
