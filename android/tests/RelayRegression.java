package com.example.mengling;

import java.io.IOException;
import java.lang.reflect.Field;
import java.net.Socket;
import java.util.Arrays;
import java.util.HashMap;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

public final class RelayRegression {
  private static void check(boolean pass) {
    if (!pass) throw new AssertionError();
  }

  private static final class Flow implements H3Lane.Stream {
    final CapsuleReader reader = new CapsuleReader();
    int resets, packets, writable;

    public void onState(int state) {
      if (state < 0) resets++;
    }

    public void onPacket(byte[] data) {
      check(Arrays.equals(data, new byte[] {9, 8}));
      packets++;
    }

    public boolean onCapsule(byte[] data) {
      return reader.feed(data, this);
    }

    public boolean cancelled() {
      return false;
    }

    public void onWritable() { writable++; }
  }

  private static void streams() {
    HashMap<Long, H3Lane.Stream> flows = new HashMap<>();
    for (long i = 4; i <= 128; i += 4) flows.put(i, new Flow());
    long limit = Long.MAX_VALUE;
    H3Lane.dispatch(flows, limit, 128, -1, null);
    flows.remove(128L);
    for (long i = 4; i <= 124; i += 4) {
      H3Lane.dispatch(flows, limit, i, 2, new byte[] {9, 8});
      Flow f = (Flow) flows.get(i);
      check(f.resets == 0 && f.packets == 1);
    }
    // Unknown capsule followed by a split DATAGRAM with a two-byte context ID.
    for (byte b : new byte[] {7, 2, 1, 2, 0, 4, 64, 0, 9, 8})
      H3Lane.dispatch(flows, limit, 4, 4, new byte[] {b});
    check(((Flow) flows.get(4L)).packets == 2);
    H3Lane.dispatch(flows, limit, 8, 4, new byte[] {0, 0});
    check(((Flow) flows.get(8L)).resets == 1);
    flows.remove(8L);
    limit = H3Lane.dispatch(flows, limit, 88, 3, null);
    limit = H3Lane.dispatch(flows, limit, 44, 3, null);
    check(limit == 44);
    for (long id : flows.keySet()) check(((Flow) flows.get(id)).resets == (id >= 44 ? 1 : 0));
    H3Lane.dispatch(flows, limit, 44, 2, new byte[] {9, 8});
    check(((Flow) flows.get(44L)).packets == 1);
    check(H3Lane.dispatch(flows, limit, 0, 3, null) == 0);
    for (H3Lane.Stream f : flows.values()) check(((Flow) f).resets == 1);
  }

  private static void opens(boolean slow) throws Exception {
    for (long seconds : new long[] {5, 15, 20, 30}) {
      TcpOpen open = new TcpOpen(System.nanoTime() + TimeUnit.SECONDS.toNanos(seconds));
      FutureTask<Boolean> upload = new FutureTask<>(new java.util.concurrent.Callable<Boolean>() {
        public Boolean call() throws InterruptedException {
          return open.awaitUpload();
        }
      });
      Thread worker = new Thread(upload);
      worker.start();
      try {
        if (seconds == 30 && slow) Thread.sleep(23000);
        check(open.claim() && !open.expire() && !upload.isDone());
        open.startUpload();
        check(upload.get(1, TimeUnit.SECONDS));
      } finally {
        open.abortUpload();
        worker.join(1000);
        check(!worker.isAlive());
      }
    }
    TcpOpen late = new TcpOpen(System.nanoTime() - 1);
    check(!late.claim() && late.expire() && !late.awaitUpload());
    TcpOpen cancelled = new TcpOpen(System.nanoTime() + TimeUnit.SECONDS.toNanos(5));
    cancelled.abortUpload();
    check(!cancelled.claim() && !cancelled.awaitUpload());
  }

  private static Field field(Object obj, String name) throws Exception {
    Field f = obj.getClass().getDeclaredField(name);
    f.setAccessible(true);
    return f;
  }

  private static void ready(AuthClient client, Socket socket) throws Exception {
    field(client, "elapsed").set(client, (java.util.function.LongSupplier) () -> 1L);
    field(client, "lastCarrierAuth").setLong(client, 1L);
    field(client, "relayCarrier").set(client, socket);
    field(client, "relayRepair").setBoolean(client, false);
  }

  private static Object[] slots(RelayCarriers pool, String name) throws Exception {
    Object group = field(pool, name).get(pool);
    return (Object[]) field(group, "slots").get(group);
  }

  private static void fill(Object[] slots, AuthClient client) throws Exception {
    java.lang.reflect.Constructor<?> ctor = slots.getClass().getComponentType().getDeclaredConstructor();
    ctor.setAccessible(true);
    for (int i = 0; i < slots.length; i++) {
      Object slot = slots[i] = ctor.newInstance();
      field(slot, "client").set(slot, client);
      field(slot, "active").setInt(slot, 1);
    }
  }

  private static void pressure(RelayCarriers pool) throws Exception {
    okhttp3.Response.Builder builder = new okhttp3.Response.Builder()
        .request(new okhttp3.Request.Builder().url("https://localhost/").build())
        .protocol(okhttp3.Protocol.HTTP_2).code(429).message("busy");
    check("dns_retry_http".equals(LocalSocks.dnsHttpFailure(409)));
    check("dns_overloaded".equals(LocalSocks.dnsHttpFailure(429)));
    check("dns_overloaded".equals(LocalSocks.dnsHttpFailure(503)));
    check("dns_http".equals(LocalSocks.dnsHttpFailure(403)));
    Object dns = field(pool, "dns").get(pool);
    Object data = field(pool, "data").get(pool);
    pool.admission(builder.header("x-ml-pressure", "dns").build(), "dns");
    check(field(dns, "limitedUntil").getLong(dns) != 0);
    check(field(data, "limitedUntil").getLong(data) == 0);
    check(field(pool, "unknownUntil").getLong(pool) == 0);
    pool.admission(builder.code(503).header("x-ml-pressure", "tcp").build(), "udp");
    check(field(pool, "unknownUntil").getLong(pool) != 0);
    field(pool, "unknownUntil").setLong(pool, 0);
    pool.serverPressure(true);
    check(field(pool, "pressureUntil").getLong(pool) != 0);
    pool.admission(builder.addHeader("x-ml-pressure", "dns").build(), "dns");
    pool.serverPressure(false);
    check(field(pool, "unknownUntil").getLong(pool) != 0);
    check(field(pool, "pressureUntil").getLong(pool) == 0);
  }

  private static void pool() throws Exception {
    try (RelayCarriers pool = new RelayCarriers(null, null, "https://localhost", "test", null);
         Socket control = new Socket(); Socket data = new Socket(); Socket dns = new Socket()) {
      pressure(pool);
      ready(pool.control, control);
      AuthClient tcp = new AuthClient();
      ready(tcp, data);
      check(tcp.ownsCarrier(data) && !tcp.ownsCarrier(control) && !tcp.ownsCarrier(null));
      Object[] lanes = slots(pool, "data");
      fill(lanes, tcp);
      check(pool.sessionReady() && !pool.dnsReady() && !pool.usable());
      AuthClient resolver = new AuthClient();
      ready(resolver, dns);
      fill(slots(pool, "dns"), resolver);
      check(pool.usable());
      dns.close();
      check(pool.sessionReady() && !pool.usable());
      java.lang.reflect.Method failed = AuthClient.class.getDeclaredMethod(
          "relayTransportFailed", Socket.class, IOException.class);
      failed.setAccessible(true);
      failed.invoke(tcp, data, new IOException("stream failure"));
      check(tcp.carrierReady());
      IOException shutdown = new okhttp3.internal.http2.ConnectionShutdownException();
      failed.invoke(tcp, dns, shutdown);
      check(tcp.carrierReady());
      failed.invoke(tcp, data, shutdown);
      check(tcp.carrierDraining() && !tcp.ownsCarrier(data));
      check(pool.drainingData() && !pool.sessionReady());
      try {
        pool.acquireData(null, System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(40));
        throw new AssertionError();
      } catch (java.net.SocketTimeoutException timeout) {
        check("tcp_open_timeout".equals(timeout.getMessage()));
      }
      try {
        pool.acquireData(null, System.nanoTime() + TimeUnit.SECONDS.toNanos(5));
        throw new AssertionError();
      } catch (IOException error) {
        check("relay_carrier_draining".equals(error.getMessage()));
      }
      check(!data.isClosed() && lanes.length == 8);
      AuthClient replacement = new AuthClient();
      ready(replacement, new Socket());
      field(lanes[0], "client").set(lanes[0], replacement);
      check(!pool.drainingData() && pool.sessionReady());
      try (RelayCarriers.Lease lease =
          pool.acquireData(null, System.nanoTime() + TimeUnit.SECONDS.toNanos(5))) {
        check(lease.client == replacement);
      }
      try {
        pool.acquireData(null, System.nanoTime() - 1);
        throw new AssertionError();
      } catch (java.net.SocketTimeoutException timeout) {
        check("tcp_open_timeout".equals(timeout.getMessage()));
      }
      check(field(lanes[0], "active").getInt(lanes[0]) == 1);
      check(!data.isClosed() && pool.sessionReady());
      data.close();
      failed.invoke(tcp, data, new IOException("closed"));
      check(field(tcp, "relayRepair").getBoolean(tcp) && pool.sessionReady());
      control.close();
      check(!pool.sessionReady() && !pool.drainingData());
    }
  }

  private static void panel() {
    for (long limit : new long[] {2500, 4500}) {
      check(FlowStats.rateReady(2000, 1000, limit, 5, 9, 5, 9));
      check(!FlowStats.rateReady(2000, 1000, limit, 4, 9, 5, 9));
      check(!FlowStats.rateReady(2000, 1000, limit, 5, 8, 5, 9));
      check(!FlowStats.rateReady(2000, 2000, limit, 6, 9, 5, 9));
      check(!FlowStats.rateReady(1000 + limit, 1000, limit, 6, 9, 5, 9));
      check(!FlowStats.rateReady(2000, 0, limit, 6, 9, 5, 9));
    }
    for (long limit : new long[] {1500, 3000, 4500, 8000}) {
      check(!FlowStats.fresh(100, 0, limit));
      check(!FlowStats.fresh(99, 100, limit));
      check(FlowStats.fresh(99 + limit, 100, limit));
      check(!FlowStats.fresh(100 + limit, 100, limit));
    }
    FlowStats stats = new FlowStats();
    RouteRates rates = new RouteRates();
    stats.connectedAt = 500;
    rates.sample(stats, 1000);
    check(rates.label(stats).equals("速率采样中"));
    stats.relayUp.set(750);
    stats.directDown.set(150);
    stats.blocked.set(3);
    rates.sample(stats, 2500);
    check(rates.label(stats).contains("500 B/s") && rates.label(stats).contains("100 B/s"));
    check(rates.label(stats).endsWith("拦截 3 次"));
    stats.directDown.set(0);
    rates.sample(stats, 3500);
    check(rates.label(stats).equals("速率采样中"));
    rates.sample(stats, 4500);
    check(rates.label(stats).contains("0 B/s"));
    stats.connectedAt = 4600;
    rates.sample(stats, 5500);
    check(rates.label(stats).equals("速率采样中"));
    stats.overlayCapture(true);
    stats.record("TCP", "overlay.invalid", 443, "test", "拦截");
    check(stats.overlayHistory().contains("overlay.invalid"));
    check(!stats.history().contains("overlay.invalid"));
    stats.capture(true);
    check(!stats.history().contains("overlay.invalid"));
    stats.record("TCP", "detail.invalid", 443, "test", "中转");
    check(stats.history().contains("detail.invalid"));
    check(!stats.overlayHistory().contains("detail.invalid"));
    stats.capture(false);
    stats.capture(true);
    check(!stats.history().contains("detail.invalid"));
    stats.overlayCapture(false);
    check(!stats.overlayHistory().contains("overlay.invalid"));
    stats.endCapture();
    stats.capture(true);
    stats.record("TCP", "ended.invalid", 443, "test", "中转");
    check(!stats.history().contains("ended.invalid"));
  }

  private static void idleAndRenewal() throws Exception {
    long minute = TimeUnit.MINUTES.toNanos(1);
    check(AuthClient.RENEW_NS == 20 * minute);
    java.util.concurrent.atomic.AtomicLong now = new java.util.concurrent.atomic.AtomicLong(1L);
    AuthClient timed = new AuthClient(null, null, false, null, now::get);
    try (Socket socket = new Socket()) {
      field(timed, "relayCarrier").set(timed, socket);
      field(timed, "relayRepair").setBoolean(timed, false);
      check(!timed.carrierReady());
      field(timed, "lastCarrierAuth").setLong(timed, 1L);
      now.set(1 + 5 * minute);
      check(timed.carrierReady() && !timed.renewalDue());
      now.set(1 + 20 * minute);
      check(timed.carrierReady() && timed.renewalDue());
      now.set(1 + 30 * minute);
      check(!timed.carrierReady() && timed.renewalDue());
    } finally { timed.close(); }
    check(AuthClient.permitCurrent(20 * minute));
    check(AuthClient.permitCurrent(30 * minute - 1));
    check(!AuthClient.permitCurrent(30 * minute));
    check(!AuthClient.permitCurrent(-1));
    check(RelayCarriers.surplus(0, 0, 1, 1, 4, 4));
    check(!RelayCarriers.surplus(0, 0, 1, 1, 5, 4));
    check(!RelayCarriers.surplus(0, 0, 0, 1, 0, 4));
    check(!RelayCarriers.surplus(1, 0, 1, 1, 0, 4));
    check(!RelayCarriers.surplus(0, 1, 1, 1, 0, 4));
    try (RelayCarriers pool = new RelayCarriers(null, null, "https://localhost", "test", null);
         Socket base = new Socket(); Socket spare = new Socket()) {
      AuthClient first = new AuthClient(), extra = new AuthClient();
      ready(first, base);
      ready(extra, spare);
      fill(slots(pool, "dns"), first);
      Object[] lanes = slots(pool, "data");
      fill(lanes, first);
      Arrays.fill(lanes, 2, lanes.length, null);
      field(lanes[1], "client").set(lanes[1], extra);
      field(lanes[1], "active").setInt(lanes[1], 0);
      java.lang.reflect.Method tick = RelayCarriers.class.getDeclaredMethod("maintain");
      tick.setAccessible(true);
      field(lanes[1], "idleAt").setLong(lanes[1], System.nanoTime() - 50L * minute / 60);
      tick.invoke(pool);
      check(lanes[1] != null && extra.carrierReady());
      field(lanes[1], "idleAt").setLong(lanes[1], System.nanoTime() - minute);
      tick.invoke(pool);
      check(lanes[1] == null && !extra.carrierReady() && first.carrierReady());
    }
  }

  private static void startupLanes() throws Exception {
    java.util.concurrent.ExecutorService workers = java.util.concurrent.Executors.newFixedThreadPool(4);
    java.util.concurrent.atomic.AtomicInteger running = new java.util.concurrent.atomic.AtomicInteger();
    java.util.concurrent.atomic.AtomicInteger peak = new java.util.concurrent.atomic.AtomicInteger();
    java.util.concurrent.atomic.AtomicInteger finished = new java.util.concurrent.atomic.AtomicInteger();
    java.util.ArrayList<Runnable> jobs = new java.util.ArrayList<>();
    java.util.concurrent.CountDownLatch two = new java.util.concurrent.CountDownLatch(2);
    try {
      for (int i = 0; i < 4; ++i) jobs.add(() -> {
        peak.accumulateAndGet(running.incrementAndGet(), Math::max);
        try {
          two.countDown();
          check(two.await(2, TimeUnit.SECONDS));
          Thread.sleep(25);
          finished.incrementAndGet();
        } catch (InterruptedException e) {
          throw new AssertionError(e);
        } finally { running.decrementAndGet(); }
      });
      long start = System.nanoTime();
      RelayCarriers.startLanes(workers, jobs, () -> {});
      long parallel = System.nanoTime() - start;
      check(peak.get() == 2 && finished.get() == 4);
      start = System.nanoTime();
      for (Runnable job : jobs) job.run();
      System.out.println("synthetic 4x25ms: serial_ms=" + (System.nanoTime()-start)/1000000
          + " parallel_ms=" + parallel/1000000 + " peak=" + peak.get());
      for (boolean denial : new boolean[]{false,true}) {
        jobs.clear();
        java.util.concurrent.CountDownLatch begun = new java.util.concurrent.CountDownLatch(2);
        java.util.concurrent.CountDownLatch cancelled = new java.util.concurrent.CountDownLatch(2);
        for (int i = 0; i < 4; ++i) jobs.add(() -> {
          begun.countDown();
          try { Thread.sleep(3000); throw new AssertionError(); }
          catch (InterruptedException expected) { cancelled.countDown(); }
        });
        try {
          RelayCarriers.startLanes(workers, jobs, () -> {
            if (begun.getCount() == 0) {
              if (denial) throw new AuthClient.AuthDenied();
              throw new IOException("network_changed");
            }
          });
          throw new AssertionError();
        } catch (IOException e) {
          check((e instanceof AuthClient.AuthDenied) == denial);
        }
        check(cancelled.await(2, TimeUnit.SECONDS));
      }
    } finally { workers.shutdownNow(); }
  }

  private static void flushPolicy() throws Exception {
    int size = RelayFrame.TCP_MAX;
    byte[] key = new byte[32], bytes = new byte[size], decoded = new byte[size];
    RelayAts ats = new RelayAts(true);
    okio.Buffer wire = new okio.Buffer();
    RelayFrame.Writer out = new RelayFrame.Writer(key, false, size);
    RelayFrame.Reader in = new RelayFrame.Reader(key, false, size);
    boolean pending = false;
    int flushes = 0;
    for (int i = 0; i < 128; ++i) {
      Arrays.fill(bytes, (byte)i);
      out.write(wire, bytes, size, true);
      pending = ats.canPairTcp(size, pending, false) && i != 127;
      if (!pending) { wire.flush(); flushes++; }
      ats.completed(1, size + 4, 1000L, 0);
    }
    check(!pending && flushes < 128 && flushes >= 64);
    check(!ats.canPairTcp(512, false, false) && !ats.canPairTcp(size, false, true));
    check(!ats.canPairTcp(size, true, false) && !new RelayAts(false).canPairTcp(size,false,false));
    for (int i = 0; i < 128; ++i) {
      Arrays.fill(bytes, (byte)i);
      check(in.read(wire.inputStream(), decoded) == size && Arrays.equals(bytes, decoded));
    }
    check(wire.size() == 0);
    System.out.println("TCP 128 queued frames: flush calls 128 -> " + flushes);
    UdpPending q = new UdpPending(32, 65536);
    RelayAts datagrams = new RelayAts(true);
    datagrams.completed(1, 1024, 1000, 0);
    check(datagrams.udpWriteLimit(q, 0) == datagrams.batchLimit());
    for (int i = 0; i < 20; ++i) {
      byte[] packet = new byte[1024];
      packet[0] = (byte)i;
      check(q.offerCopy(packet,0,1024));
    }
    check(datagrams.udpWriteLimit(q,0) == 8);
    check(datagrams.udpWriteLimit(q,50000000L) == 4);
    check(new RelayAts(false).udpWriteLimit(q,0) == 1);
    RelayAts.Pacer pace = new RelayAts.Pacer(1);
    // Hold the token clock still so a GC pause cannot refill this test bucket.
    field(pace, "tokens").setDouble(pace, 0.0);
    field(pace, "last").setLong(pace, System.nanoTime() + TimeUnit.MINUTES.toNanos(1));
    check(q.pollWithin(1024, pace) == null);
    RelayAts.Pacer unlimited = new RelayAts.Pacer(0);
    check(q.pollWithin(1023, unlimited) == null);
    for (int i = 0; i < 20; ++i) check(q.pollWithin(1024, unlimited)[0] == (byte)i);
    check(q.isEmpty());
    q.close();
    int baseline = udpFlushes(false);
    int paired = udpFlushes(true);
    check(paired < baseline);
    System.out.println("UDP 128 queued packets: flush calls " + baseline + " -> " + paired);
    ats.observeWrite(100000000L);
    check(!ats.canPairTcp(size, false, false));
  }

  private static int udpFlushes(boolean adaptive) throws Exception {
    RelayAts ats = new RelayAts(true);
    UdpPending q = new UdpPending(128, 256 * 1024);
    RelayAts.Pacer unlimited = new RelayAts.Pacer(0);
    byte[] key = new byte[32], payload = new byte[1200];
    RelayFrame.Writer writer = new RelayFrame.Writer(key, false, RelayFrame.UDP_MAX);
    RelayFrame.Reader reader = new RelayFrame.Reader(key, false, RelayFrame.UDP_MAX);
    okio.Buffer wire = new okio.Buffer();
    for (int i = 0; i < 128; i++) {
      Arrays.fill(payload, (byte)i);
      check(q.offerCopy(payload, 0, payload.length));
    }
    int flushes = 0;
    while (!q.isEmpty()) {
      byte[] packet = q.poll();
      int limit = adaptive ? ats.udpWriteLimit(q, 0) : ats.batchLimit();
      int count = 0, bytes = 0;
      do {
        bytes += packet.length + writer.write(wire, packet, packet.length, true);
        if (++count >= limit) break;
        packet = q.pollWithin(ats.batchBytes() - bytes - 4, unlimited);
      } while (packet != null);
      check(bytes <= ats.batchBytes() && count <= RelayAts.MAX_BATCH_PACKETS);
      wire.flush();
      flushes++;
      ats.completed(count, bytes, 1000L, 0, 0);
    }
    byte[] expected = new byte[1200];
    for (int i = 0; i < 128; i++) {
      Arrays.fill(expected, (byte)i);
      check(reader.read(wire.inputStream(), payload) == payload.length);
      check(Arrays.equals(expected, payload));
    }
    check(wire.size() == 0);
    q.close();
    return flushes;
  }

  private static void dnsRepair() throws Exception {
    try (RelayCarriers pool = new RelayCarriers(null, null, "https://localhost", "test", null);
         Socket control = new Socket(); Socket data = new Socket(); Socket dns = new Socket()) {
      ready(pool.control, control);
      AuthClient tcp = new AuthClient(), resolver = new AuthClient();
      ready(tcp, data);
      ready(resolver, dns);
      fill(slots(pool, "data"), tcp);
      Object[] lanes = slots(pool, "dns");
      fill(lanes, resolver);
      lanes[1] = null;
      Object slot = lanes[0];
      field(slot, "active").setInt(slot, 0);
      java.util.concurrent.ScheduledThreadPoolExecutor repairs =
          (java.util.concurrent.ScheduledThreadPoolExecutor) field(pool, "repairs").get(pool);
      java.util.concurrent.CountDownLatch gate = new java.util.concurrent.CountDownLatch(1);
      try {
        java.util.concurrent.CountDownLatch occupied =
            new java.util.concurrent.CountDownLatch(repairs.getCorePoolSize());
        // Keep repair tasks queued so no authentication request leaves this test.
        for (int i = 0; i < repairs.getCorePoolSize(); i++)
          repairs.execute(new Runnable() {
            public void run() {
              occupied.countDown();
              try { gate.await(); }
              catch (InterruptedException stop) { Thread.currentThread().interrupt(); }
            }
          });
        check(occupied.await(5, TimeUnit.SECONDS));
        RelayCarriers.Lease lease = pool.acquireDns();
        field(pool, "started").setBoolean(pool, true);
        dns.close();
        lease.close();
        lease.close();
        check(field(slot, "working").getBoolean(slot) && repairs.getQueue().size() == 1);
        check(pool.sessionReady() && !pool.dnsReady() && !data.isClosed());

        Object[] dataSlots = slots(pool, "data");
        field(dataSlots[0], "active").setInt(dataSlots[0], 0);
        for (int i = 1; i < dataSlots.length; i++)
          field(dataSlots[i], "active").setInt(dataSlots[i], 2);
        RelayCarriers.Lease first = pool.acquireData(null, System.nanoTime() + 1000000000L);
        RelayCarriers.Lease last = pool.acquireData(null, System.nanoTime() + 1000000000L);
        field(tcp, "relayDraining").setBoolean(tcp, true);
        first.close();
        check(!field(dataSlots[0], "retiring").getBoolean(dataSlots[0]));
        last.close();
        last.close();
        check(field(dataSlots[0], "retiring").getBoolean(dataSlots[0]));
        check(repairs.getQueue().size() == 2 && !data.isClosed());
      } finally {
        repairs.shutdownNow();
        gate.countDown();
      }
    }
  }

  private static void udpMapping() {
    RelayAts.Budget budget = new RelayAts.Budget(4096);
    UdpPending old = new UdpPending(4, 1024, budget);
    UdpPending other = new UdpPending(4, 1024, budget);
    check(old.offerCopy(new byte[] {1}, 0, 1));
    check(other.offerCopy(new byte[] {2}, 0, 1));
    old.close();
    old.close();
    check(!old.offerCopy(new byte[] {3}, 0, 1) && old.poll() == null);
    UdpPending next = new UdpPending(4, 1024, budget);
    check(next.offerCopy(new byte[] {4}, 0, 1));
    check(Arrays.equals(other.poll(), new byte[] {2}));
    check(Arrays.equals(next.poll(), new byte[] {4}) && next.poll() == null);
    next.close();
    other.close();
    check(budget.used() == 0);
  }

  private static void h3Accounting() {
    FlowStats.H3Stages stages = new FlowStats.H3Stages();
    // 初始有两包在途。本段新增 3 包，提交 4 包，关闭丢弃 1 包。
    long[] first = {2, 100, 2, 100, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 100, 0, 0, 0, 0};
    long[] second = {5, 400, 5, 400, 4, 320, 0, 0, 0, 0, 1, 80, 0, 0, 0, 0, 0, 0, 0, 0, 800, 4};
    check(!stages.summary(first, false, "H3").contains("本段"));
    String text = stages.summary(second, true, "H3");
    check(text.contains("本段本地丢弃  1 包 · 80 B") && text.contains("200 μs"));
    check(!stages.summary(first, true, "H3").contains("本段"));
    check(!stages.summary(second, false, "H3").contains("本段"));
    long[] torn = second.clone();
    torn[5]++;
    check(stages.summary(torn, true, "H3").contains("等待一致样本"));
    check(!stages.summary(second, true, "H3").contains("本段"));
    check(stages.summary(new long[2], true, "H3").contains("不完整"));
    FlowStats stats = new FlowStats();
    RelayAts.Budget budget = new RelayAts.Budget(4096);
    UdpPending up = new UdpPending(2, 256, budget, 1, stats, false);
    UdpPending down = UdpPending.h3Inbound(256, budget, 1, stats);
    check(up.offerCopy(new byte[11], 0, 11) && down.offerOwned(new byte[23]));
    long start = System.nanoTime();
    while (System.nanoTime() == start) Thread.yield();
    check(up.poll() == null && down.poll() == null);
    check(stats.udpExpired.get() == 2 && stats.expiredUpBytes.get() == 11
        && stats.expiredDownBytes.get() == 23);
    up.close();
    down.close();
    check(budget.used() == 0 && stats.udpExpired.get() == 2);
  }

  private static void laneHealth() {
    long second = TimeUnit.SECONDS.toNanos(1);
    long start = Long.MAX_VALUE - second;
    H3Lane.Health lane = new H3Lane.Health(start);
    H3Lane.Health other = new H3Lane.Health(start);
    check(!lane.expired(start + 7 * second - 1));
    lane.beginGrant();
    lane.beginGrant();
    lane.endGrant();
    check(!lane.expired(start + 7 * second));
    lane.endGrant();
    check(lane.expired(start + 7 * second));
    check(!lane.timeout());
    lane.confirmed(start + 8 * second);
    check(!lane.timeout());
    lane.activity(start + 12 * second);
    check(!lane.expired(start + 71 * second));
    check(lane.expired(start + 72 * second));
    check(lane.timeout());
    check(!other.timeout() && other.expired(start + 8 * second));
    check(H3Pool.retrySeconds(0) == 15 && H3Pool.retrySeconds(1) == 30);
    check(H3Pool.retrySeconds(4) == 240 && H3Pool.retrySeconds(5) == 300
        && H3Pool.retrySeconds(100) == 300);
  }

  private static void nodePolicy() throws Exception {
    String id = "00000000-0000-7000-8000-000000000001";
    String raw = "ml://example.test:443?auth_id=" + id;
    String origin = "https://example.test:443";
    NodeFields node = new NodeFields(raw);
    check(!node.echRequired() && node.matchesSession(origin, id, null, false));
    for (String value : new String[] {"", "OFF", "false"})
      check(!new NodeFields(raw + "&ech=" + value).echRequired());
    for (String value : new String[] {"true", "required", "%31", "unknown"})
      check(new NodeFields(raw + "&ech=" + value).echRequired());
    check(!node.matchesSession(origin, id, null, true));
    check(!node.matchesSession(origin, id, NodeFields.bootstrapAddress("192.0.2.1"), false));
    check(!node.matchesSession(origin, id.replace('1', '2'), null, false));
    check(!node.matchesSession(origin + "0", id, null, false));
    try {
      new NodeFields(raw + "&ech=off&ech=required");
      throw new AssertionError();
    } catch (IllegalArgumentException expected) {
      check(expected.getMessage() != null);
    }
  }

  private static void shortFlows() throws Exception {
    try (RelayCarriers pool = new RelayCarriers(null, null, "https://localhost", "test", null);
         Socket socket = new Socket()) {
      AuthClient client = new AuthClient();
      ready(client, socket);
      Object[] lanes = slots(pool, "data");
      fill(lanes, client);
      for (int i = 0; i < 128; i++) {
        RelayCarriers.Lease lease = pool.acquireData(null, System.nanoTime() + TimeUnit.SECONDS.toNanos(1));
        lease.payload(true, 1024);
        lease.payload(false, 3072);
        lease.close();
        lease.close();
        lease.payload(true, 65536);
      }
      long total = 0;
      for (Object lane : lanes) {
        check(field(lane, "active").getInt(lane) == 1);
        total += ((java.util.concurrent.atomic.AtomicLong) field(lane, "payload").get(lane)).getAndSet(0);
      }
      check(total == 524288);
      final RelayCarriers.Lease lease = pool.acquireData(null, System.nanoTime() + TimeUnit.SECONDS.toNanos(1));
      Object lane = field(lease, "slot").get(lease);
      java.util.concurrent.atomic.AtomicLong bytes =
          (java.util.concurrent.atomic.AtomicLong) field(lane, "payload").get(lane);
      Thread upload = new Thread(new Runnable() {
        public void run() {
          for (int i = 0; i < 1001; i++) lease.payload(true, 1024);
        }
      });
      upload.start();
      for (int i = 0; i < 1001; i++) lease.payload(false, 512);
      upload.join();
      check(bytes.get() == 46L * 32768);
      lease.close();
      check(bytes.get() == 1001L * 1536);
      for (Object slot : lanes) field(slot, "active").setInt(slot, 0);
      try (RelayCarriers.Lease last = pool.acquireData(null, System.nanoTime() + TimeUnit.SECONDS.toNanos(1))) {
        lane = field(last, "slot").get(last);
        last.payload(false, 40000);
        last.payload(true, 1024);
      }
      check(((java.util.concurrent.atomic.AtomicLong) field(lane, "payload").get(lane)).get() == 0);
    }
  }

  private static void mixedExpiry() throws Exception {
    RelayAts.Budget budget = new RelayAts.Budget(256);
    FlowStats stats = new FlowStats();
    UdpPending first = new UdpPending(8, 256, budget, TimeUnit.SECONDS.toNanos(10), stats, false);
    UdpPending second = new UdpPending(8, 256, budget);
    byte[] data = new byte[64];
    data[0] = 1;
    check(first.offer(data));
    data[0] = 2;
    check(first.offerCopy(data, 0, data.length, 1));
    Thread.sleep(2);
    check(!first.isEmpty() && budget.used() == 128);
    check(second.offer(data));
    check(first.poll()[0] == 1 && first.poll() == null && second.poll()[0] == 2);
    check(first.expiredCount() == 1 && stats.expiredUpBytes.get() == 64);
    UdpPending mixed = new UdpPending(8, 1024, new RelayAts.Budget(2048));
    for (int i = 0; i < 8; i++) {
      data[0] = (byte) i;
      check(mixed.offerCopy(data, 0, data.length, i % 2 == 0 ? TimeUnit.SECONDS.toNanos(10) : 1));
    }
    Thread.sleep(2);
    for (int i = 0; i < 8; i += 2) check(mixed.poll()[0] == i);
    check(mixed.isEmpty() && mixed.expiredCount() == 4);
    mixed.close();
    first.close();
    second.close();
    check(budget.used() == 0);
  }

  private static void writableTurns() {
    for (int count : new int[] {1, 8, 32}) {
      H3Lane.Writers writers = new H3Lane.Writers();
      Flow[] peers = new Flow[count];
      for (int i = 0; i < count; i++) {
        peers[i] = new Flow();
        check(writers.claim(peers[i], 0) == 0);
      }
      for (int turn = 0; turn < 100 * count; turn++) {
        writers.signal(1);
        writers.signal(1);
        Flow current = peers[turn % count];
        check(current.writable == turn / count + 1);
        check(writers.claim(current, 1) == 1);
        check(writers.claim(current, 0) == 0);
      }
      for (Flow peer : peers) check(peer.writable == 100);
      writers.clear();
      check(writers.isEmpty() && writers.claim(peers[0], 128) == 128);
    }
    H3Lane.Writers writers = new H3Lane.Writers();
    Flow a = new Flow(), b = new Flow(), c = new Flow(), d = new Flow();
    writers.claim(a, 0);
    writers.claim(b, 0);
    writers.claim(c, 0);
    writers.signal(2);
    check(a.writable == 1 && b.writable == 1 && c.writable == 0);
    check(writers.claim(d, 2) == 0);
    check(writers.remove(a) && !writers.remove(a));
    writers.signal(2);
    check(c.writable == 1 && d.writable == 0);
    check(writers.claim(b, 2) == 1);
    writers.signal(1);
    check(d.writable == 0);
    check(writers.remove(c));
    writers.signal(1);
    check(d.writable == 1 && writers.claim(d, 1) == 1 && writers.isEmpty());
    check(writers.claim(a, 0) == 0 && writers.claim(a, 0) == 0);
    writers.claim(b, 0);
    writers.claim(c, 0);
    check(writers.remove(b));
    writers.signal(8);
    check(a.writable == 2 && b.writable == 1 && c.writable == 2);
    check(writers.claim(a, 8) == 4);
    // The first writer used only one of four available slots.
    writers.signal(7);
    check(c.writable == 2 && writers.claim(c, 7) == 7 && writers.isEmpty());
  }

  private static void logChanges() throws Exception {
    java.lang.reflect.Method write = Diagnostics.class.getDeclaredMethod(
        "writeBytes", java.io.File.class, String.class, boolean.class);
    write.setAccessible(true);
    java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("ml-logs");
    String[] names = {"critical.log", "events.log", "health.log"};
    try {
      for (int mode = 0; mode < names.length; mode++) {
        long[] before = {Diagnostics.revision(0), Diagnostics.revision(1), Diagnostics.revision(2)};
        write.invoke(null, dir.resolve(names[mode]).toFile(), "test", true);
        for (int i = 0; i < names.length; i++)
          check(Diagnostics.revision(i) == before[i] + (i == mode ? 1 : 0));
      }
    } finally {
      for (String name : names) java.nio.file.Files.deleteIfExists(dir.resolve(name));
      java.nio.file.Files.delete(dir);
    }
  }

  public static void main(String[] args) throws Exception {
    logChanges();
    HealthCounters health = new HealthCounters();
    HealthCounters.install(health);
    HealthCounters.tcpFinished(null);
    HealthCounters.tcpFinished(new IOException());
    HealthCounters.tcpFinished(new java.net.SocketTimeoutException());
    check(health.uiTiming().contains("2 / 3") && health.uiTiming().contains("超时 1"));
    HealthCounters.uninstall(health);
    shortFlows();
    mixedExpiry();
    writableTurns();
    laneHealth();
    nodePolicy();
    panel();
    idleAndRenewal();
    startupLanes();
    flushPolicy();
    dnsRepair();
    udpMapping();
    h3Accounting();
    streams();
    pool();
    opens(Arrays.asList(args).contains("--slow"));
    System.out.println("RelayRegression OK");
  }
}
