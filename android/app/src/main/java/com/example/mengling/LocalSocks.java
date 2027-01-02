package com.example.mengling;

import java.io.*;
import java.net.*;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import okhttp3.*;
import okio.BufferedSink;

/** 接收本机 SOCKS5 请求，按路由选择受 VPN 保护的直连或节点中转。 */
final class LocalSocks implements Closeable {
  interface DirectSockets {
    H3Lane.Transport quic(InetSocketAddress endpoint) throws IOException;

    Socket tcp() throws IOException;

    DatagramSocket udp() throws IOException;

    byte[] dns(byte[] query) throws IOException;
  }

  private final DirectSockets directSockets;
  private final H3Pool<H3Lane> h3;
  private volatile boolean h3Available;
  private volatile long h3RetryAfter;
  private volatile String udpProblem;
  private final java.util.concurrent.atomic.AtomicInteger h3Streams =
      new java.util.concurrent.atomic.AtomicInteger();
  private final java.util.concurrent.atomic.AtomicInteger h2Streams =
      new java.util.concurrent.atomic.AtomicInteger();
  private final AtomicBoolean trial = new AtomicBoolean();

  // Budget the first QUIC exchange separately from the TCP connect timeout.
  static int startupMillis(long responseMs, int connectSeconds, int udpSeconds) {
    long estimate = responseMs < 0 ? 2000L : Math.max(1500L, Math.min(3500L, 5L * responseMs + 500L));
    return (int) Math.min(estimate, Math.min(connectSeconds * 1000L,
        Math.max(1000L, udpSeconds * 1000L - 3000L)));
  }

  private long openingAge() {
    int startup = startupMillis(controlMs, settings.connect, settings.udpNew);
    return TimeUnit.MILLISECONDS.toNanos(Math.min(settings.udpNew * 1000L, startup + 4500L));
  }

  private String activeTransport() {
    int a = h3Streams.get(), b = h2Streams.get();
    if (a == 0 && b == 0 && !h3.ready() && !h3.adaptive()) return "";
    StringBuilder text = new StringBuilder("\n本机 UDP 流 H3 ").append(a).append(" / H2 ").append(b);
    text.append(h3.scalingLabel());
    for (H3Pool.Slot<H3Lane> slot : h3.slots())
      if (slot.lane != null || slot.starts != 0 || slot.faults != 0) text.append(slotLabel(slot));
    return text.toString();
  }

  private static String slotLabel(H3Pool.Slot<H3Lane> slot) {
    H3Lane lane = slot.lane;
    String state = lane != null && lane.alive()
        ? lane.draining() ? "排空" : lane.ready() ? "已绑定" : "连接中"
        : slot.cooling(System.nanoTime()) ? "退避" : "待命";
    return "\nQUIC " + slot.number + "  " + state + " · 流及申请 "
        + (lane == null ? 0 : lane.load()) + " · 启动 " + slot.starts + " · 故障 " + slot.faults;
  }

  private volatile String fallback, handshakeProblem;
  private String reportedMode;
  volatile long controlMs = -1, controlAt;

  private void reportMode(String mode) {
    if (!mode.equals(reportedMode)) {
      reportedMode = mode;
      Diagnostics.event("udp", "transport", mode, -1);
    }
  }

  // Called under the session lock. Only the owning slot may charge a failure.
  private void laneFailed(H3Pool.Slot<H3Lane> slot, String reason, String mode) {
    long now = System.nanoTime();
    H3Lane failed = slot.lane;
    if (failed == null) slot.fail(now);
    else if (!h3.fail(failed, now)) return;
    Diagnostics.event("h3", "slot_" + slot.number, mode, -1);
    if (h3.hasCandidate() || handshakeProblem != null) return;
    h3RetryAfter = slot.retryAt;
    h3Available = false;
    if (fallback == null) stats.fallbackCount.incrementAndGet();
    fallback = reason;
    if (carriers != null) carriers.requireUdp(true);
    reportMode(mode);
  }

  private void inspectH3() {
    for (H3Pool.Slot<H3Lane> slot : h3.slots()) inspectSlot(slot);
  }

  private void inspectSlot(H3Pool.Slot<H3Lane> slot) {
    H3Lane lane = slot.lane;
    if (lane == null) return;
    if (lane.retireIdle(System.nanoTime())) {
      Diagnostics.event("h3", "retire", "idle", -1);
      slot.lane = null;
    } else if (!lane.alive()) {
      if (lane.unexpectedExit()) laneFailed(slot, "QUIC 连接中断", "h2_quic_closed");
      else if (lane.startupError() >= 0) startupFailed(lane);
      else slot.lane = null;
    }
  }

  private void startupFailed(H3Lane lane) {
    H3Pool.Slot<H3Lane> slot = h3.owner(lane);
    if (slot == null || staleNetwork || closed.get()) return;
    int cause = lane.startupError();
    if (cause < 0) return;
    if (cause == 0) {
      // Unknown handshake/identity failures must never authorize a downgrade.
      h3.fail(lane, System.nanoTime());
      h3RetryAfter = slot.retryAt;
      h3Available = false;
      fallback = null;
      handshakeProblem = "H3 握手或校验失败 · 未自动回退";
      reportMode("h3_handshake_failed");
    } else if (cause == 1) laneFailed(slot, "QUIC 无响应", "h2_no_quic_reply");
    else if (cause == 2) laneFailed(slot, "H3 初始化失败", "h2_native_init");
    else laneFailed(slot, "H3 数据报协商超时", "h2_settings_timeout");
  }

  boolean onFallback() {
    return udpProblem == null && fallback != null && handshakeProblem == null && !h3Ready()
        && carriers != null && carriers.udpReady();
  }

  String protocolBadge() {
    boolean tcp = auth != null && auth.carrierReady();
    if (h3Ready() && h3Streams.get() > 0) return tcp ? "H2 + H3" : "H3";
    return tcp ? "H2" : "恢复中";
  }

  // Session-local activity. Exclude direct traffic, handshakes and keepalives.
  private volatile long h2PayloadAt = -1, h3PayloadAt = -1;

  private void markPayload(boolean quic, int bytes) {
    if (bytes <= 0) return;
    long now = android.os.SystemClock.elapsedRealtime();
    if (quic) {
      h3.recordPayload(bytes);
      if (now > h3PayloadAt) h3PayloadAt = now;
    } else if (now > h2PayloadAt) {
      h2PayloadAt = now;
    }
  }

  String recentTransport() {
    long two = h2PayloadAt, three = h3PayloadAt;
    long now = android.os.SystemClock.elapsedRealtime();
    boolean a = two >= 0 && now - two < 1000;
    boolean b = three >= 0 && now - three < 1000;
    return a ? (b ? "H2 + H3" : "H2") : (b ? "H3" : "");
  }

  String homeWarning() {
    if (udpProblem != null || handshakeProblem != null) return modeLabel();
    if (onFallback()) return "H3 已回退";
    return "";
  }

  String transportLabel() {
    return modeLabel() + activeTransport();
  }

  private String modeLabel() {
    String blocked = udpProblem;
    if (blocked != null) return blocked;
    if (!settings.udpRelay) return "UDP 中转已关闭";
    if (settings.h2Udp) return "UDP · 已手动指定 H2";
    String problem = handshakeProblem, reason = fallback;
    if (problem != null) return problem;
    if (drainingOnly()) return "H3 正在排空 · 新 UDP 会话使用 H2";
    if (h3Ready()) return h3Streams.get() > 0
        ? "H3 正在中转 UDP · 认证与 TCP 使用 H2" : "H3 通道就绪 · 暂无 H3 会话";
    if (reason != null) {
      String state = carriers != null && carriers.udpReady()
          ? "已自动回退至 H2" : "正自动切换至 H2";
      long left = h3RetryAfter - System.nanoTime();
      String recovery = trial.get() ? " · H3 重试中"
          : left > 0 ? " · " + (TimeUnit.NANOSECONDS.toSeconds(left) + 1) + " 秒后可重试"
          : h3Available ? " · 等待新流重试" : "";
      return reason + "，" + state + recovery;
    }
    return h3.live() > 0 ? "H3 正在连接" : "H3 待命 · 按需连接";
  }

  private boolean drainingOnly() {
    return !h3.hasCandidate() && h3.live() > 0;
  }

  boolean useH2Udp() {
    return settings.h2Udp || (handshakeProblem == null && (!h3Available || drainingOnly()));
  }

  boolean udpReady() {
    return udpProblem == null && handshakeProblem == null && (useH2Udp() ? carriers != null && carriers.udpReady() : h3Ready());
  }

  private volatile boolean staleNetwork;

  boolean networkCurrent() {
    return !closed.get() && !staleNetwork;
  }

  void networkInvalidated() {
    staleNetwork = true;
    h3.closeAll();
    invalidateDirect();
  }

  private boolean h3Hybrid;
  private byte[] h3Ech;

  void setH3Ech(byte[] config) { h3Ech = config; }

  void requireH3Hybrid(boolean required) {
    h3Hybrid = required;
  }

  boolean h3Ready() {
    return h3.ready();
  }

  private static byte[] verifiedLeaf(javax.net.ssl.SSLSocket socket) throws Exception {
    java.security.cert.X509Certificate leaf =
        (java.security.cert.X509Certificate) socket.getSession().getPeerCertificates()[0];
    leaf.checkValidity();
    return leaf.getEncoded();
  }

  private void verifySlot(H3Pool.Slot<H3Lane> slot, byte[] leaf) {
    if (slot == null || slot.lane == null) return;
    if (!slot.lane.boundTo(leaf)) {
      slot.lane.close();
      slot.lane = null;
    }
  }

  private void refreshH3(boolean available, String binding, Socket carrier, boolean grow) throws Exception {
    if (!available) {
      h3.reset();
      h3Available = false;
      return;
    }
    if (h3.live() > 0) {
      byte[] leaf = verifiedLeaf(auth.h3Carrier());
      for (H3Pool.Slot<H3Lane> slot : h3.slots()) verifySlot(slot, leaf);
    }
    h3.offer(binding, carrier, System.nanoTime(), grow && !budget.constrained);
    h3Available = h3RetryAfter == 0;
  }

  private synchronized H3Lane sharedH3() throws Exception {
    if (closed.get() || staleNetwork || !h3Available || directSockets == null)
      throw new IOException("h3_transport_unavailable");
    inspectH3();
    if (!h3Available) throw new IOException("h3_retry_delay");
    javax.net.ssl.SSLSocket socket = auth.h3Carrier();
    byte[] leaf = verifiedLeaf(socket);
    for (H3Pool.Slot<H3Lane> slot : h3.slots()) verifySlot(slot, leaf);
    long now = System.nanoTime();
    H3Pool.Slot<H3Lane> slot = h3.select(socket, now);
    if (slot == null) {
      // During recovery keep the permitted H2 path until a new grant can be requested.
      if (fallback != null && handshakeProblem == null) h3Available = false;
      throw new IOException("h3_binding_refresh");
    }
    if (slot.lane != null) return slot.lane;
    if (budget.constrained && h3.ready()) {
      H3Lane existing = h3.alternate(null);
      if (existing != null) return existing;
    }
    java.net.URI uri = new java.net.URI(origin);
    String name = uri.getHost();
    if (name == null || uri.getUserInfo() != null) throw new IOException("h3_origin");
    if (name.startsWith("[")) name = name.substring(1, name.length() - 1);
    String binding = h3.take(socket, now);
    if (binding == null) throw new IOException("h3_binding_refresh");
    H3Lane.Transport t;
    try {
      t = directSockets.quic(new InetSocketAddress(socket.getInetAddress(), socket.getPort()));
    } catch (IOException | SecurityException | UnsupportedOperationException e) {
      if (e instanceof javax.net.ssl.SSLException) throw e;
      laneFailed(slot, "H3 套接字初始化失败", "h2_socket_init");
      H3Lane alternate = h3.alternate(null);
      if (alternate != null) return alternate;
      throw new IOException("h3_socket_init", e);
    }
    try {
      slot.started(
          new H3Lane(
              t,
              name,
              uri.getRawAuthority(),
              leaf,
              h3Hybrid, h3Ech,
              startupMillis(controlMs, settings.connect, settings.udpNew),
              Math.min(settings.connect * 1000, (int) TimeUnit.NANOSECONDS.toMillis(openingAge()) - 3000),
              udpWriterPool,
              binding));
    } catch (Exception error) {
      try { t.close(); } catch (IOException ignored) {}
      if (error instanceof javax.net.ssl.SSLException) throw error;
      laneFailed(slot, "H3 初始化失败", "h2_native_init");
      H3Lane alternate = h3.alternate(null);
      if (alternate != null) return alternate;
      throw error;
    }
    if (staleNetwork || closed.get()) {
      slot.lane.close();
      throw new IOException("network_changed");
    }
    return slot.lane;
  }

  private volatile String remoteSpec = "";
  private volatile boolean compareDns = true, serverDnsConfigured = true, serverSystemAllowed;
  private volatile String serverDefaultResolver = "1.1.1.1";

  void configureRemoteDns(String spec, boolean compare) throws Exception {
    if (acceptThread != null || closed.get()) throw new IllegalStateException("dns_config_running");
    remoteSpec = DnsProfile.remoteSpec(spec);
    compareDns = compare;
  }

  private String dnsPlan() {
    return "dns-v3|" + (compareDns ? "compare" : "first") + "|" + remoteSpec;
  }

  private String pinResolver(String name, String ip) {
    return dnsBindings.resolver(name, ip, serverDefaultResolver);
  }

  private static final MediaType BINARY = MediaType.parse("application/octet-stream"),
      DNS_MESSAGE = MediaType.parse("application/dns-message");
  private final VpnSettings settings;
  private final int tcpCapacity, assocCapacity, flowCapacity;
  private final ResourceSlots resourceSlots;
  private final VpnSettings.Budget budget;

  private boolean trimming;

  void sampleBudget(int tracked) {
    budget.sample(resourceSlots.total(), tracked, udpQueueBudget.used());
    if (h3.adaptive()) {
      int active = h3.live();
      int writers = Math.max(0, udpWriterPool.getMaximumPoolSize() - udpWriterPool.getActiveCount());
      int sockets = Math.max(0, budget.transport - tracked);
      int spare = Math.min(Math.min(writers, sockets), budget.quicSpare);
      h3.capacity(Math.min(flowCapacity, active + spare));
    }
    boolean pressure = budget.work < budget.maximum * 3 / 4 || budget.constrained;
    if (pressure != trimming) {
      trimming = pressure;
      for (ThreadPoolExecutor executor : new ThreadPoolExecutor[] {
          pool, tcpPool, uplinkPool, udpPool, udpRelayPool, udpWriterPool, udpControlPool, dnsPool, dnsTcpPool})
        executor.setKeepAliveTime(pressure ? 3 : 15, TimeUnit.SECONDS);
    }
    if (carriers != null) carriers.localPressure(pressure);
  }
  private final RelayAts.Pacer paceUp, paceDown;
  private final Routing.Compiled policy;
  private final AuthClient auth;
  private final RelayCarriers carriers;
  private final String origin;
  private final InetAddress loop = InetAddress.getByAddress(new byte[] {127, 0, 0, 1});
  private final ServerSocket listener;
  private final byte[] username = secret(), password = secret(), testUser = secret();
  private final AtomicBoolean closed = new AtomicBoolean();
  private final Set<Socket> sockets = Collections.synchronizedSet(new HashSet<Socket>());
  private final Set<DatagramSocket> datagrams =
      Collections.synchronizedSet(new HashSet<DatagramSocket>());
  private final Set<Call> calls = Collections.synchronizedSet(new HashSet<Call>());
  private final ThreadPoolExecutor pool,
      tcpPool,
      udpPool,
      uplinkPool,
      udpRelayPool,
      udpWriterPool,
      udpControlPool,
      dnsPool,
      dnsTcpPool;
  private final FlowStats stats;
  private static final int UDP_MAX = 16384;
  private final DnsBindings dnsBindings = new DnsBindings();
  private final LinkedHashMap<String, Long> directApprovals =
      new LinkedHashMap<String, Long>(16, .75f, true);
  private final ConcurrentHashMap<java.nio.ByteBuffer, FutureTask<byte[]>> dnsFlights =
      new ConcurrentHashMap<java.nio.ByteBuffer, FutureTask<byte[]>>();
  private final ResourceSlots.Slot tcpSlots, udpSlots, udpFlowSlots, dnsQuerySlots, dnsTcpSlots;

  /**
   * One active-work budget. No default per-class business quota. Small reservations ensure that a
   * burst of associations cannot starve TCP, DNS or UDP flow creation. A slot represents up to two
   * blocking data/control workers, not bytes or bandwidth.
   */
  static final class ResourceSlots {
    static final int TCP = 0, ASSOC = 1, FLOW = 2, DNS_QUERY = 3, DNS_TCP = 4;
    private final VpnSettings.Budget budget;
    private final int[] used = new int[5], caps = new int[5], reserved = new int[5];
    private int total;

    ResourceSlots(VpnSettings.Budget budget, int tcp, int assoc, int flow) {
      this.budget = budget;
      int limit = budget.maximum;
      caps[TCP] = tcp;
      caps[ASSOC] = assoc;
      caps[FLOW] = flow;
      caps[DNS_QUERY] = limit;
      caps[DNS_TCP] = limit;
      // Reservations are minimum available room, not maxima; any DNS class
      // can borrow otherwise unused capacity without a fixed query quota.
      reserved[TCP] = Math.min(8, tcp);
      reserved[ASSOC] = Math.min(4, assoc);
      reserved[FLOW] = Math.min(8, flow);
      reserved[DNS_QUERY] = Math.max(2, limit / 16);
      reserved[DNS_TCP] = 1;
    }

    synchronized int available(int kind) {
      int limit = budget.work;
      int free = limit - total;
      for (int i = 0; i < used.length; i++)
        if (i != kind) {
          int reserve = Math.min(reserved[i], Math.max(1, limit / 8));
          free -= Math.max(0, reserve - used[i]);
        }
      return Math.max(0, Math.min(caps[kind] - used[kind], free));
    }

    synchronized boolean acquire(int kind) {
      if (available(kind) == 0) return false;
      used[kind]++;
      total++;
      return true;
    }

    synchronized void release(int kind) {
      if (used[kind] <= 0) throw new IllegalStateException("resource_slot_underflow");
      used[kind]--;
      total--;
    }

    synchronized int active(int kind) {
      return used[kind];
    }

    synchronized int total() {
      return total;
    }

    synchronized int capacity(int kind) {
      return used[kind] + available(kind);
    }

    int limit() {
      return budget.work;
    }

    Slot slot(int kind) {
      return new Slot(kind);
    }

    final class Slot {
      private final int kind;

      Slot(int kind) {
        this.kind = kind;
      }

      boolean tryAcquire() {
        return acquire(kind);
      }

      void release() {
        ResourceSlots.this.release(kind);
      }

      int availablePermits() {
        return available(kind);
      }
    }
  }

  private final RelayAts.Budget udpQueueBudget;
  private final java.util.concurrent.atomic.AtomicLong lastCapacityLog =
      new java.util.concurrent.atomic.AtomicLong();
  private volatile long udpAssocPressureUntil;

  private boolean assocPressure() {
    long until = udpAssocPressureUntil;
    return until != 0 && System.nanoTime() - until < 0;
  }

  private void assocRejected() {
    udpAssocPressureUntil = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
    capacity(
        settings.udpAssoc > 0 && resourceSlots.active(ResourceSlots.ASSOC) >= settings.udpAssoc
            ? "udp_assoc_quota"
            : "udp_assoc_resource");
  }

  private final ScheduledThreadPoolExecutor handshakeTimer = new ScheduledThreadPoolExecutor(1);
  private volatile Thread acceptThread;
  private volatile boolean failed,
      tcpFqdnUnavailable = true,
      udpFqdnUnavailable,
      serverV6,
      physicalV6,
      systemDnsFallback = false;
  private volatile boolean auditDirect;
  private volatile Routing.Compiled directPolicy;
  private volatile long directPermitUntil;
  private volatile long directGeneration;
  private final Set<Socket> liveDirectTcp =
      Collections.newSetFromMap(new ConcurrentHashMap<Socket, Boolean>());
  private final Set<DatagramSocket> liveDirectUdp =
      Collections.newSetFromMap(new ConcurrentHashMap<DatagramSocket, Boolean>());

  private void invalidateDirect() {
    directPermitUntil = 0;
    synchronized (directApprovals) {
      directGeneration++;
      directApprovals.clear();
    }
    for (Socket socket : liveDirectTcp) quiet(socket);
    for (DatagramSocket socket : liveDirectUdp) socket.close();
  }

  // 复用会话检查周期，清掉不再访问的域名和直连许可。
  void pruneCaches() {
    dnsBindings.pruneExpired();
    synchronized (directApprovals) {
      long now = FlowStats.authorizationNow();
      Iterator<Long> it = directApprovals.values().iterator();
      while (it.hasNext()) if (now - it.next() >= 0) it.remove();
    }
  }

  void expireDirect() {
    if (directPermitUntil != 0 && !directAuthorized()) invalidateDirect();
  }

  void configureDirectAudit(boolean enabled) {
    if (acceptThread != null) throw new IllegalStateException("direct_config_running");
    auditDirect = enabled;
  }

  boolean directAuthorized() {
    long end = stats.authorizationDeadline,
        permit = directPermitUntil,
        now = FlowStats.authorizationNow();
    return !closed.get()
        && !staleNetwork
        && directPolicy != null
        && permit != 0
        && now - permit < 0
        && (end == Long.MAX_VALUE || (end != Long.MIN_VALUE && now - end < 0))
        && (carriers == null || carriers.usable());
  }

  private void directGuard(long generation) throws IOException {
    if (!directAuthorized() || generation != directGeneration)
      throw new IOException("direct_guard");
  }

  private volatile long dnsFallbackAt;

  void networkFeatures(boolean v6, boolean fallback) {
    physicalV6 = v6;
    systemDnsFallback = fallback;
  }

  boolean ipv6Ready() {
    return settings.ipv6 && (serverV6 || physicalV6);
  }

  boolean dnsDegraded() {
    return dnsFallbackAt != 0 && System.nanoTime() - dnsFallbackAt < TimeUnit.SECONDS.toNanos(60);
  }

  private boolean familyAllowed(String action, boolean v6) {
    return !v6 || (settings.ipv6 && ("direct".equals(action) ? physicalV6 : serverV6));
  }

  LocalSocks(AuthClient a, String o, String r, VpnSettings cfg) throws Exception {
    this(a, o, r, cfg, new FlowStats());
  }

  LocalSocks(AuthClient a, String o, String r, VpnSettings cfg, FlowStats counters)
      throws Exception {
    this(a, o, r, cfg, counters, null);
  }

  LocalSocks(
      AuthClient a, String o, String r, VpnSettings cfg, FlowStats counters, RelayCarriers lanes)
      throws Exception {
    this(a, o, r, cfg, counters, lanes, new VpnSettings.Budget(null), null);
  }

  LocalSocks(
      AuthClient a,
      String o,
      String r,
      VpnSettings cfg,
      FlowStats counters,
      RelayCarriers lanes,
      VpnSettings.Budget budget,
      DirectSockets direct)
      throws Exception {
    this.budget = budget;
    directSockets = direct;
    auth = a;
    carriers = lanes;
    origin = o;
    settings = cfg;
    policy = Routing.compile(r);
    stats = counters;
    paceUp = new RelayAts.Pacer(cfg.targetUp);
    paceDown = new RelayAts.Pacer(cfg.targetDown);
    Diagnostics.event("relay", "ats", cfg.ats ? "enabled" : "disabled", -1);
    Diagnostics.event("relay", "ppl", cfg.ppl ? "requested_on" : "requested_off", -1);
    Diagnostics.event(
        "relay", "bandwidth", "up_" + cfg.targetUp + "_down_" + cfg.targetDown + "_mbps", -1);
    int ceiling = budget.maximum;
    tcpCapacity = VpnSettings.effectiveLimit(cfg.max, ceiling);
    assocCapacity = VpnSettings.effectiveLimit(cfg.udpAssoc, ceiling);
    flowCapacity = VpnSettings.effectiveLimit(cfg.udpFlow, ceiling);
    h3 = new H3Pool<>(cfg.dualH3 && cfg.udpRelay && !cfg.h2Udp && flowCapacity >= 2,
        cfg.adaptiveH3);
    resourceSlots = new ResourceSlots(budget, tcpCapacity, assocCapacity, flowCapacity);
    tcpSlots = resourceSlots.slot(ResourceSlots.TCP);
    udpSlots = resourceSlots.slot(ResourceSlots.ASSOC);
    udpFlowSlots = resourceSlots.slot(ResourceSlots.FLOW);
    dnsQuerySlots = resourceSlots.slot(ResourceSlots.DNS_QUERY);
    dnsTcpSlots = resourceSlots.slot(ResourceSlots.DNS_TCP);
    Diagnostics.event(
        "socks",
        "resource_envelope",
        "shared_"
            + ceiling
            + "_tcp_"
            + tcpCapacity
            + "_assoc_"
            + assocCapacity
            + "_flow_"
            + flowCapacity,
        -1);
    // Queue memory is deliberately independent of user session limits.
    udpQueueBudget = new RelayAts.Budget(12L * 1024 * 1024 + 64L * 48 * 128);
    pool =
        new ThreadPoolExecutor(32, 32, 15, TimeUnit.SECONDS, new ArrayBlockingQueue<Runnable>(64));
    pool.allowCoreThreadTimeOut(true);
    tcpPool =
        new ThreadPoolExecutor(
            0, tcpCapacity + 2, 20, TimeUnit.SECONDS, new SynchronousQueue<Runnable>());
    udpPool =
        new ThreadPoolExecutor(
            0, assocCapacity + 2, 15, TimeUnit.SECONDS, new SynchronousQueue<Runnable>());
    // One bounded blocking writer per active duplex flow; reuse workers instead of creating
    // an unbounded number of short-lived Threads on reconnect and failure.
    uplinkPool =
        new ThreadPoolExecutor(
            0, tcpCapacity, 15, TimeUnit.SECONDS, new SynchronousQueue<Runnable>());
    udpRelayPool =
        new ThreadPoolExecutor(
            0, flowCapacity, 15, TimeUnit.SECONDS, new SynchronousQueue<Runnable>());
    udpWriterPool =
        new ThreadPoolExecutor(
            0, flowCapacity, 15, TimeUnit.SECONDS, new SynchronousQueue<Runnable>());
    udpControlPool =
        new ThreadPoolExecutor(
            0, assocCapacity, 15, TimeUnit.SECONDS, new SynchronousQueue<Runnable>());
    dnsPool =
        new ThreadPoolExecutor(0, ceiling, 15, TimeUnit.SECONDS, new SynchronousQueue<Runnable>());
    dnsTcpPool =
        new ThreadPoolExecutor(0, ceiling, 15, TimeUnit.SECONDS, new SynchronousQueue<Runnable>());
    handshakeTimer.setRemoveOnCancelPolicy(true);
    listener = new ServerSocket();
    try {
      listener.bind(
          new InetSocketAddress(loop, 0),
          Math.max(64, Math.min(budget.maximum, tcpCapacity + assocCapacity)));
    } catch (IOException e) {
      listener.close();
      throw e;
    }
  }

  private static byte[] secret() {
    byte[] bytes = new byte[24], hex = new byte[48];
    new SecureRandom().nextBytes(bytes);
    String chars = "0123456789abcdef";
    for (int i = 0; i < bytes.length; i++) {
      hex[2 * i] = (byte) chars.charAt((bytes[i] & 255) / 16);
      hex[2 * i + 1] = (byte) chars.charAt(bytes[i] & 15);
    }
    Arrays.fill(bytes, (byte) 0);
    return hex;
  }

  String config() {
    return "tunnel:\n  mtu: "
        + settings.mtu
        + "\n  ipv4: '198.18.0.1'\n"
        + (settings.ipv6 ? "  ipv6: 'fd00:6d6c::1'\n" : "")
        + "  icmp: off\nsocks5:\n  address: '127.0.0.1'\n  port: "
        + listener.getLocalPort()
        + "\n  udp: 'udp'\n  username: '"
        + ascii(username)
        + "'\n  password: '"
        + ascii(password)
        + "'\n  pipeline: "
        + settings.pipeline
        + "\n  tcp-fastopen: "
        + settings.tfo
        + "\nmisc:\n  max-session-count: "
        + Math.min(budget.maximum, tcpCapacity + assocCapacity)
        + "\n  connect-timeout: "
        + (settings.connect * 1000)
        + "\n  tcp-read-write-timeout: "
        + (settings.tcp * 1000)
        + "\n  udp-new-timeout: "
        + (settings.udpNew * 1000)
        + "\n  udp-read-write-timeout: "
        + (settings.udp * 1000)
        + "\n  tcp-buffer-size: "
        + settings.tcpBuffer
        + (settings.udpBuffer == 0 ? "" : "\n  udp-recv-buffer-size: " + settings.udpBuffer)
        + "\n  udp-copy-buffer-nums: "
        + settings.udpCopies
        + "\n  task-stack-size: "
        + settings.stack
        + "\n  log-level: error\n";
  }

  private static String ascii(byte[] b) {
    return new String(b, java.nio.charset.Charset.forName("US-ASCII"));
  }

  boolean healthy() {
    return !failed && !closed.get();
  }

  void start() {
    acceptThread =
        new Thread(
            new Runnable() {
              public void run() {
                try {
                  while (!closed.get()) {
                    final Socket socket = listener.accept();
                    final long arrived = System.nanoTime();
                    synchronized (sockets) {
                      if (closed.get()) {
                        quiet(socket);
                        break;
                      }
                      sockets.add(socket);
                    }
                    try {
                      pool.execute(
                          new Runnable() {
                            public void run() {
                              handle(socket, arrived);
                            }
                          });
                    } catch (RejectedExecutionException e) {
                      sockets.remove(socket);
                      quiet(socket);
                      capacity("handshake_capacity");
                    }
                  }
                } catch (IOException e) {
                  if (!closed.get()) {
                    failed = true;
                    Diagnostics.failure("socks", "accept", e, -1);
                  }
                }
              }
            },
            "ML-Socks-Accept");
    acceptThread.start();
  }

  private void capacity(String stage) {
    stats.rejected.incrementAndGet();
    stats.capacity(stage);
    long n = System.nanoTime(), p = lastCapacityLog.get();
    if ((p == 0 || n - p > TimeUnit.SECONDS.toNanos(5)) && lastCapacityLog.compareAndSet(p, n))
      Diagnostics.event("socks", stage, "rejected", -1);
  }

  private static void quiet(Closeable x) {
    try {
      x.close();
    } catch (IOException ignored) {
    } catch (RuntimeException e) {
      Diagnostics.failure("socks", "close_resource", e, -1);
    }
  }

  private static void cancelCall(Call call) {
    if (call != null)
      try {
        call.cancel();
      } catch (RuntimeException e) {
        Diagnostics.failure("socks", "cancel_call", e, -1);
      }
  }

  // 仅连接本机已认证 SOCKS，目标域名交给本节点处理，不使用系统代理或重定向。
  private OkHttpClient probeClient(
      final String host, final int port, final Socket[] opened, final int timeoutMs) {
    javax.net.SocketFactory factory =
        new javax.net.SocketFactory() {
          public Socket createSocket() throws IOException {
            if (closed.get() || opened[0] != null) throw new IOException("egress_probe_closed");
            Socket socket =
                new Socket(Proxy.NO_PROXY) {
                  @Override
                  public void connect(SocketAddress target, int timeout) throws IOException {
                    if (!(target instanceof InetSocketAddress)
                        || !loop.equals(((InetSocketAddress) target).getAddress())
                        || ((InetSocketAddress) target).getPort() != port)
                      throw new IOException("egress_probe_target");
                    super.connect(
                        new InetSocketAddress(loop, listener.getLocalPort()), Math.max(1, timeout));
                    synchronized (sockets) {
                      if (closed.get()) throw new IOException("closed");
                      sockets.add(this);
                    }
                    setSoTimeout(timeoutMs);
                    DataInputStream in = new DataInputStream(getInputStream());
                    DataOutputStream out = new DataOutputStream(getOutputStream());
                    out.write(new byte[] {5, 1, 2});
                    out.flush();
                    if (in.readUnsignedByte() != 5 || in.readUnsignedByte() != 2)
                      throw new IOException("egress_method");
                    out.writeByte(1);
                    out.writeByte(testUser.length);
                    out.write(testUser);
                    out.writeByte(password.length);
                    out.write(password);
                    out.flush();
                    if (in.readUnsignedByte() != 1 || in.readUnsignedByte() != 0)
                      throw new IOException("egress_auth");
                    byte[] name = host.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
                    out.write(new byte[] {5, 1, 0, 3, (byte) name.length});
                    out.write(name);
                    out.writeShort(port);
                    out.flush();
                    byte[] result = bytes(in, 10);
                    if (result[0] != 5 || result[1] != 0 || result[3] != 1 || closed.get())
                      throw new IOException("egress_connect");
                  }

                  @Override
                  public void connect(SocketAddress target) throws IOException {
                    connect(target, timeoutMs);
                  }

                  @Override
                  public void close() throws IOException {
                    try {
                      super.close();
                    } finally {
                      sockets.remove(this);
                    }
                  }
                };
            opened[0] = socket;
            return socket;
          }

          public Socket createSocket(String h, int port) throws IOException {
            throw new IOException("egress_numeric_only");
          }

          public Socket createSocket(String h, int port, InetAddress a, int n) throws IOException {
            throw new IOException("egress_numeric_only");
          }

          public Socket createSocket(InetAddress a, int port) throws IOException {
            throw new IOException("egress_factory");
          }

          public Socket createSocket(InetAddress a, int port, InetAddress b, int n)
              throws IOException {
            throw new IOException("egress_factory");
          }
        };
    return new OkHttpClient.Builder()
        .proxy(Proxy.NO_PROXY)
        .socketFactory(factory)
        .dns(
            new Dns() {
              public List<InetAddress> lookup(String name) throws UnknownHostException {
                if (!host.equals(name)) throw new UnknownHostException();
                return Collections.singletonList(loop);
              }
            })
        .connectTimeout(timeoutMs, TimeUnit.MILLISECONDS)
        .readTimeout(timeoutMs, TimeUnit.MILLISECONDS)
        .writeTimeout(timeoutMs, TimeUnit.MILLISECONDS)
        .callTimeout(8, TimeUnit.SECONDS)
        .followRedirects(false)
        .followSslRedirects(false)
        .retryOnConnectionFailure(false)
        .connectionPool(new ConnectionPool(0, 1, TimeUnit.SECONDS))
        .build();
  }

  // 每次采样新建 SOCKS 流和目标 TLS 连接，退出时关闭本次测试的套接字。
  String testUrl(HttpUrl url, java.util.concurrent.atomic.AtomicReference<Call> pending,
      long start, long deadline, boolean warm) throws Exception {
    String host = url.host();
    if (!policy.permitsRelayTest(host, url.port())) throw new IOException("route_denied");
    long setup = android.os.SystemClock.elapsedRealtime() - start;
    Request request = new Request.Builder().url(url).get().build();
    long totalNanos = 0;
    for (int i = 0; i < 3; i++) {
      long remaining = deadline - android.os.SystemClock.elapsedRealtime();
      if (remaining <= 0) throw new SocketTimeoutException();
      if (Thread.currentThread().isInterrupted() || closed.get()) throw new InterruptedIOException();
      Socket[] opened = new Socket[1];
      OkHttpClient client = probeClient(host, url.port(), opened, (int) remaining);
      Call call = track(client.newCall(request));
      pending.set(call);
      try {
        long left = deadline - android.os.SystemClock.elapsedRealtime();
        if (left <= 0 || Thread.currentThread().isInterrupted()) throw new SocketTimeoutException();
        call.timeout().timeout(left, TimeUnit.MILLISECONDS);
        long before = System.nanoTime();
        try (Response response = call.execute()) {
          long elapsed = System.nanoTime() - before;
          if (android.os.SystemClock.elapsedRealtime() >= deadline) throw new SocketTimeoutException();
          if (response.code() != 204)
            return "第 " + (i + 1) + " 次 HTTP " + response.code() + " · 无平均值";
          totalNanos += elapsed;
        }
      } finally {
        pending.compareAndSet(call, null);
        calls.remove(call);
        client.connectionPool().evictAll();
        if (opened[0] != null) quiet(opened[0]);
      }
    }
    return String.format(Locale.ROOT, "%.1f ms · 新建三次平均", totalNanos / 3000000.0)
        + (warm ? "" : "\n节点准备 " + setup + " ms");
  }

  String probeEgress(int mode) {
    if (mode == 3) return "已关闭";
    for (final String host :
        mode == 1
            ? new String[] {"api.ipify.org"}
            : mode == 2
                ? new String[] {"checkip.amazonaws.com"}
                : new String[] {"api.ipify.org", "checkip.amazonaws.com"}) {
      if (closed.get()) return "查询已取消";
      final Socket[] opened = new Socket[1];
      Response response = null;
      Call call = null;
      OkHttpClient probe = null;
      try {
        if (!"server".equals(policy.domainDecision(host, 443, "TCP")[0])
            || !"server".equals(policy.domainDecision(host, 53)[0])) continue;
        probe = probeClient(host, 443, opened, 4000);
        call =
            track(
                probe.newCall(
                    new Request.Builder()
                        .url("https://" + host + "/")
                        .header("Accept", "text/plain")
                        .build()));
        response = call.execute();
        if (response.code() != 200 || response.body() == null) continue;
        String ip =
            new String(
                    limited(response.body().byteStream(), 128),
                    java.nio.charset.StandardCharsets.US_ASCII)
                .trim();
        if (Routing.literal(ip)
            && VpnPolicy.publicAddress(InetAddress.getByName(ip).getAddress())
            && !closed.get()) return ip;
      } catch (Exception e) {
        if (!closed.get()) Diagnostics.failure("vpn", "egress_probe", e, -1);
      } finally {
        if (response != null) quiet(response);
        if (call != null) {
          calls.remove(call);
          cancelCall(call);
        }
        if (opened[0] != null) quiet(opened[0]);
      }
    }
    return "查询不可用 / 未走中转";
  }

  private static byte[] bytes(DataInputStream in, int n) throws IOException {
    byte[] b = new byte[n];
    in.readFully(b);
    return b;
  }

  private static void reply(DataOutputStream out, int code, int port) throws IOException {
    out.write(new byte[] {5, (byte) code, 0, 1, 127, 0, 0, 1, (byte) (port >>> 8), (byte) port});
    out.flush();
  }

  private boolean handshake(DataInputStream in, DataOutputStream out) throws IOException {
    if (in.readUnsignedByte() != 5) throw new IOException("socks_version");
    int n = in.readUnsignedByte();
    boolean method = false;
    for (int i = 0; i < n; i++) method |= in.readUnsignedByte() == 2;
    out.write(new byte[] {5, (byte) (method ? 2 : 255)});
    out.flush();
    if (!method) throw new IOException("socks_method");
    if (in.readUnsignedByte() != 1) throw new IOException("socks_auth_version");
    byte[] u = bytes(in, in.readUnsignedByte()), p = bytes(in, in.readUnsignedByte());
    boolean test = MessageDigest.isEqual(testUser, u);
    boolean valid =
        (MessageDigest.isEqual(username, u) | test) & MessageDigest.isEqual(password, p);
    Arrays.fill(u, (byte) 0);
    Arrays.fill(p, (byte) 0);
    out.write(new byte[] {1, (byte) (valid ? 0 : 1)});
    out.flush();
    if (!valid || closed.get()) throw new IOException("socks_auth");
    return test;
  }

  private static String ip(byte[] a, int offset) {
    return (a[offset] & 255)
        + "."
        + (a[offset + 1] & 255)
        + "."
        + (a[offset + 2] & 255)
        + "."
        + (a[offset + 3] & 255);
  }

  private static String literal(byte[] address) throws IOException {
    return InetAddress.getByAddress(address).getHostAddress();
  }

  private static String endpoint(String host, int port) {
    return (host.indexOf(':') >= 0 ? "[" + host + "]" : host) + ":" + port;
  }

  private void dispose(Socket s) {
    sockets.remove(s);
    quiet(s);
    auth.clearRelayTrace();
  }

  // 校验本机 SOCKS5 握手，再按命令分派 TCP 或 UDP 任务。
  private void handle(final Socket s, long arrived) {
    String stage = "handshake";
    ScheduledFuture<?> deadline = null;
    boolean handed = false;
    try {
      long remaining = TimeUnit.SECONDS.toNanos(8) - (System.nanoTime() - arrived);
      if (remaining <= 0) {
        capacity("handshake_expired");
        return;
      }
      deadline =
          handshakeTimer.schedule(
              new Runnable() {
                public void run() {
                  quiet(s);
                }
              },
              remaining,
              TimeUnit.NANOSECONDS);
      s.setSoTimeout(5000);
      s.setTcpNoDelay(true);
      final DataInputStream in = new DataInputStream(s.getInputStream());
      final DataOutputStream out = new DataOutputStream(s.getOutputStream());
      final boolean test = handshake(in, out);
      stage = "request";
      if (in.readUnsignedByte() != 5) throw new IOException("socks_request_version");
      int command = in.readUnsignedByte();
      if (in.readUnsignedByte() != 0) throw new IOException("socks_reserved");
      int atyp = in.readUnsignedByte();
      if (atyp != 1 && atyp != 4 && !(atyp == 3 && command == 1)) {
        reply(out, 8, 0);
        return;
      }
      final boolean named = atyp == 3;
      final byte[] raw = bytes(in, named ? in.readUnsignedByte() : atyp == 1 ? 4 : 16);
      final String dest = named ? ascii(raw).toLowerCase(Locale.ROOT) : literal(raw);
      final int port = in.readUnsignedShort();
      if (test && (!named || command != 1 || !policy.permitsRelayTest(dest, port))) {
        reply(out, 2, 0);
        return;
      }
      if (named && (!Routing.valid(dest) || Routing.literal(dest) || port == 53)) {
        reply(out, 2, 0);
        return;
      }
      if (atyp == 4
          && (!settings.ipv6 || !(InetAddress.getByAddress(raw) instanceof Inet6Address))) {
        reply(out, 8, 0);
        return;
      }
      deadline.cancel(false);
      if (command == 1 && port == 53) {
        if (!settings.dns.equals(dest) || "block".equals(policy.action(dest, 53))) {
          stats.record("TCP", dest, 53, "DNS 安全边界", "拦截");
          stats.blocked.incrementAndGet();
          reply(out, 2, 0);
          return;
        }
        if (!dnsTcpSlots.tryAcquire()) {
          capacity("dns_tcp_resource");
          reply(out, 1, 0);
          return;
        }
        try {
          dnsTcpPool.execute(
              new Runnable() {
                public void run() {
                  stats.udpActive.incrementAndGet();
                  try {
                    dnsTcp(s, in, out);
                  } catch (Exception e) {
                    if (!closed.get()
                        && !(e instanceof EOFException)
                        && !(e instanceof SocketTimeoutException))
                      Diagnostics.failure("socks", "dns_tcp", e, -1);
                  } finally {
                    stats.udpActive.decrementAndGet();
                    dnsTcpSlots.release();
                    dispose(s);
                  }
                }
              });
          handed = true;
        } catch (RejectedExecutionException e) {
          dnsTcpSlots.release();
          capacity("dns_tcp_resource");
          reply(out, 1, 0);
        }
      } else if (command == 1) {
        if (port == 0 || port == 53 || (!named && !VpnPolicy.publicAddress(raw))) {
          stats.record("TCP", dest, port, "安全边界", "拦截");
          stats.blocked.incrementAndGet();
          reply(out, 2, 0);
          return;
        }
        String matched = test ? "server" : stats.decision(policy, dest, port, "TCP");
        if (!named) matched = dnsBindings.restrict(dest, port, matched, policy, "TCP");
        final String action = matched;
        if ("block".equals(action)
            || (!named && !familyAllowed(action, raw.length == 16))
            || "direct".equals(action) && directSockets == null) {
          stats.record("TCP", dest, port, "路由或出站限制", "拦截");
          stats.blocked.incrementAndGet();
          reply(out, 2, 0);
          return;
        }
        final ResourceSlots.Slot admission = tcpSlots;
        if (!admission.tryAcquire()) {
          stats.record("TCP", dest, port, "容量限制", "拒绝");
          capacity(
              settings.max > 0 && resourceSlots.active(ResourceSlots.TCP) >= settings.max
                  ? "tcp_quota"
                  : "tcp_resource");
          reply(out, 1, 0);
          return;
        }
        try {
          tcpPool.execute(
              new Runnable() {
                public void run() {
                  stats.active.incrementAndGet();
                  try {
                    // 仅取本机 SOCKS 已送达的数据。先等待 CONNECT 响应的客户端不能提前报连接成功。
                    InputStream input = in;
                    String hint = null;
                    if (settings.sniffing && !named && !test) {
                      int ready = Math.min(8192, in.available());
                      if (ready > 0) {
                        byte[] first = new byte[ready];
                        int n = in.read(first);
                        if (n < 0) return;
                        hint = new Routing.NameHint().read(first, n);
                        input = new PrefixInput(first, n, in);
                      }
                    }
                    Destination picked = selectDestination(dest, port, "TCP", action, test, hint);
                    if ("direct".equals(picked.action))
                      directTcp(s, input, out, picked.ip, port, picked.name);
                    else {
                      if (picked.name != null && tcpFqdnUnavailable) {
                        reply(out, 2, 0);
                        return;
                      }
                      tcp(s, input, out, picked.ip, port, picked.name);
                    }
                  } catch (RouteDenied denied) {
                    stats.blocked.incrementAndGet();
                    try {
                      reply(out, 2, 0);
                    } catch (IOException ignored) {
                    }
                  } catch (Exception e) {
                    if (!closed.get()) {
                      if ("direct".equals(action))
                        stats.record("TCP", dest, port, "本地连接异常", "直连失败");
                      Diagnostics.failure("socks", "tcp", e, -1);
                    }
                  } finally {
                    stats.active.decrementAndGet();
                    admission.release();
                    dispose(s);
                  }
                }
              });
          handed = true;
        } catch (RejectedExecutionException e) {
          admission.release();
          capacity("tcp_capacity");
          reply(out, 1, 0);
        }
      } else if (command == 3) {
        if (!InetAddress.getByAddress(raw).isAnyLocalAddress()
            && !InetAddress.getByAddress(raw).isLoopbackAddress()) {
          reply(out, 2, 0);
          return;
        }
        if (!udpSlots.tryAcquire()) {
          assocRejected();
          reply(out, 1, 0);
          return;
        }
        try {
          udpPool.execute(
              new Runnable() {
                public void run() {
                  stats.udpActive.incrementAndGet();
                  try {
                    udp(s, in, out, port);
                  } catch (Exception e) {
                    if (!closed.get()) Diagnostics.failure("socks", "udp_dns", e, -1);
                  } finally {
                    stats.udpActive.decrementAndGet();
                    udpSlots.release();
                    dispose(s);
                  }
                }
              });
          handed = true;
        } catch (RejectedExecutionException e) {
          udpSlots.release();
          capacity("udp_assoc_capacity");
          reply(out, 1, 0);
        }
      } else reply(out, 7, 0);
    } catch (Exception e) {
      if (!closed.get()) Diagnostics.failure("socks", stage, e, -1);
    } finally {
      if (deadline != null) deadline.cancel(false);
      if (!handed) dispose(s);
    }
  }

  private Call track(Call c) throws IOException {
    synchronized (calls) {
      if (closed.get()) {
        c.cancel();
        throw new IOException("closed");
      }
      calls.add(c);
    }
    return c;
  }

  static final class RelayDenied extends IOException {
    RelayDenied(String reason) {
      super(reason);
    }
  }

  // A malformed H3 capability must not authorize H2 fallback or tear down TCP/DNS.
  static String udpIssue(boolean enabled, boolean forced, boolean relay,
      String capability, String binding) {
    if (!enabled) return null;
    if (!relay) return "服务端未开放 UDP 中转";
    if (forced || "off".equals(capability)) return null;
    if (!"connect-udp-v2".equals(capability)) return "H3 能力未知 · 暂停 UDP 中转";
    if (!binding.matches("[0-9a-f]{64}")) return "H3 绑定异常 · 暂停 UDP 中转";
    return null;
  }

  private synchronized void suspendUdp(String issue) {
    udpProblem = issue;
    h3Available = false;
    h3.reset();
    if (carriers != null) carriers.requireUdp(false);
    reportMode("udp_capability_rejected");
  }

  void status() throws Exception {
    Call c =
        track(
            auth.relayCall(
                origin,
                "status",
                settings.udpRelay && !settings.h2Udp ? "dns-list-v2-h3" : "dns-list-v2",
                RequestBody.create(new byte[0], BINARY)));
    Response r = null;
    boolean statusOk = false;
    long statusStart = FlowStats.authorizationNow();
    try {
      r = c.execute();
      if (carriers != null) carriers.admission(r, "status");
      if (r.code() != 200 || r.protocol() != Protocol.HTTP_2 || r.body() == null) {
        Diagnostics.event("relay", "status", "http_" + r.code(), -1);
        if (r.code() == 403 || r.code() == 404 || r.code() == 401)
          throw new RelayDenied("relay_status_http_" + r.code());
        throw new IOException("relay_status");
      }
      byte[] response = limited(r.body().byteStream(), 65536);
      org.json.JSONObject info = new org.json.JSONObject(ascii(response));
      if (!"dot-strict-v1".equals(info.optString("dns_transport"))) {
        Diagnostics.event("dns", "strict", "upgrade_required", -1);
        throw new RelayDenied("dns_transport_mismatch");
      }
      boolean pressure = !info.optBoolean("pool_growth_allowed", true)
          || "true".equals(info.optString("relay_overload"))
          || "true".equals(info.optString("relay_growth_blocked"));
      if (carriers != null) carriers.serverPressure(pressure);
      if (closed.get() || staleNetwork) throw new IOException("status_stale");
      stats.authorization(info.optString("auth_remaining_seconds"), statusStart);
      if (stats.authorizationDeadline == Long.MIN_VALUE)
        throw new IOException("authorization_expiry_missing");

      if (!RelayFrame.VERSION.equals(info.optString("tcp_transform"))) {
        Diagnostics.event("relay", "transform", "upgrade_required", -1);
        throw new RelayDenied("tcp_frame_mismatch");
      }
      if (!"v1".equals(info.optString("direct_check")))
        throw new RelayDenied("direct_check_upgrade_required");
      if (carriers != null && !"v1".equals(info.optString("carrier_reauth"))) {
        Diagnostics.event("relay", "version", "upgrade_required", -1);
        throw new RelayDenied("carrier_version_mismatch");
      }
      boolean v6 = settings.ipv6 && "v1".equals(info.optString("ipv6_tcp"));
      if (v6 != serverV6) {
        serverV6 = v6;
        Diagnostics.event("relay", "ipv6", v6 ? "available" : "ignored", -1);
      }
      tcpFqdnUnavailable = !"v1".equals(info.optString("tcp_fqdn"));
      String capability = info.optString("h3_udp");
      boolean available = "connect-udp-v2".equals(capability);
      String binding = info.optString("h3_binding");
      String issue = udpIssue(settings.udpRelay, settings.h2Udp,
          RelayFrame.VERSION.equals(info.optString("udp_relay")), capability, binding);
      udpFqdnUnavailable = !"v1".equals(info.optString("udp_fqdn"));
      if (!"v3".equals(info.optString("dns_plan")))
        throw new RelayDenied("dns_plan_upgrade_required");
      String defaultDns = info.getString("dns");
      if (!"0.0.0.0".equals(defaultDns) && !VpnPolicy.publicIPv4(VpnPacket.ipv4(defaultDns)))
        throw new RelayDenied("dns_resolver_invalid");
      serverSystemAllowed = "system-v1".equals(info.optString("dns_fallback"));
      serverDefaultResolver = defaultDns;
      serverDnsConfigured = !"0.0.0.0".equals(defaultDns);
      String rules = info.optString("direct_policy_rules");
      Routing.Compiled snapshot = null;
      // Old servers do not provide the snapshot. Fail closed for local direct,
      // never send targets as a silent compatibility fallback.
      if (!rules.isEmpty() && rules.endsWith("server all")) {
        try {
          Routing.Compiled previous = directPolicy;
          snapshot =
              previous != null && previous.text.equals(rules) ? previous : Routing.compile(rules);
        } catch (Exception invalid) {
          Diagnostics.event("route", "direct_policy", "invalid", -1);
        }
      }
      if (closed.get() || staleNetwork) throw new IOException("status_stale");
      if (issue != null) {
        suspendUdp(issue);
      } else if (settings.udpRelay) {
        boolean nativeMissing = !settings.h2Udp && available && !H3Lane.supported();
        available = available && !settings.h2Udp && !nativeMissing;
        synchronized (LocalSocks.this) {
          if (available) inspectH3();
          if (!settings.h2Udp && !available && handshakeProblem != null) {
            reportMode("h3_handshake_failed");
          } else if (settings.h2Udp || !available) {
            h3RetryAfter = 0;
            handshakeProblem = null;
            if (!settings.h2Udp && fallback == null) stats.fallbackCount.incrementAndGet();
            fallback = settings.h2Udp ? null : nativeMissing
                ? "本机无法加载 H3 库" : "服务端未提供 H3";
            reportMode(settings.h2Udp ? "h2_forced" : nativeMissing
                ? "h2_abi_fallback" : "h2_server_fallback");
          } else if (h3RetryAfter == 0 || System.nanoTime() - h3RetryAfter >= 0) {
            h3RetryAfter = 0;
            if (!h3Ready() && handshakeProblem == null)
              reportMode(fallback == null ? "h3_available" : "h3_retry_pending");
          }
          try {
            refreshH3(available, binding, c.request().tag(Socket.class), !pressure);
            udpProblem = null;
            if (carriers != null) carriers.requireUdp(useH2Udp() || fallback != null);
          } catch (Exception invalidBinding) {
            suspendUdp("H3 身份绑定无法确认 · 暂停 UDP 中转");
          }
        }
      }
      if (directPolicy != snapshot
          || (directPermitUntil != 0 && FlowStats.authorizationNow() - directPermitUntil >= 0))
        invalidateDirect();
      directPolicy = snapshot;
      directPermitUntil = snapshot == null ? 0 : statusStart + TimeUnit.SECONDS.toNanos(6);
      controlMs = TimeUnit.NANOSECONDS.toMillis(FlowStats.authorizationNow() - statusStart);
      controlAt = android.os.SystemClock.elapsedRealtime();
      stats.quotas(info.optJSONArray("quotas"));
      stats.statusAt = TimeUnit.NANOSECONDS.toMillis(statusStart);
      statusOk = true;
      if (snapshot == null) Diagnostics.event("route", "direct_policy", "unavailable", -1);
    } finally {
      if (!statusOk) {
        if (settings.adaptiveH3) {
          synchronized (LocalSocks.this) {
            h3.offer(null, null, 0, false);
          }
        }
        stats.statusAt = controlAt = 0;
        invalidateDirect();
      }
      try {
        if (r != null) r.close();
      } finally {
        calls.remove(c);
        auth.clearRelayTrace();
      }
    }
  }

  // 读取前缀后转交原输入流，避免 SequenceInputStream 在 EOF 时关闭双向 Socket。
  static final class PrefixInput extends InputStream {
    private byte[] head;
    private int position;
    private final int length;
    private final InputStream rest;

    PrefixInput(byte[] bytes, int n, InputStream rest) {
      this.head = bytes;
      length = n;
      this.rest = rest;
    }

    public int read() throws IOException {
      if (position == length) return rest.read();
      int v = head[position++] & 255;
      if (position == length) head = null;
      return v;
    }

    public int read(byte[] out, int off, int len) throws IOException {
      if (position == length) return rest.read(out, off, len);
      int n = Math.min(len, length - position);
      System.arraycopy(head, position, out, off, n);
      position += n;
      if (position == length) head = null;
      return n;
    }

    public int available() throws IOException {
      return position == length ? rest.available() : length - position;
    }
  }

  static final class RouteDenied extends IOException {
    RouteDenied() {
      super("route_denied");
    }
  }

  static final class Destination {
    final String ip, name, action;

    Destination(String ip, String name, String action) {
      this.ip = ip;
      this.name = name;
      this.action = action;
    }
  }

  // TCP、UDP 共用一次选址。嗅探只提供提示，不能单靠 Host/SNI 获得直连权限。
  private String literalRoute(String ip, int port, String protocol, String original, String known)
      throws Exception {
    String route = dnsBindings.restrict(ip, port, original, policy, protocol);
    if ("block".equals(route) || known == null || settings.domainStrategy == 0) return route;
    String first = policy.domainDecision(known, port, protocol)[0];
    String candidate =
        policy.choose(
                known,
                Collections.singletonList(ip),
                port,
                protocol,
                settings.domainStrategy,
                first)
            .action;
    if ("block".equals(candidate)) return "block";
    // 已有中转或共享地址限制优先，域名不能单独授权直连。
    if ("server".equals(candidate)) route = "server";
    return dnsBindings.restrict(ip, port, route, policy, protocol);
  }

  private Destination selectDestination(
      String target, int port, String protocol, String original, boolean test, String hint)
      throws Exception {
    boolean literal = Routing.literal(target);
    String known = literal ? dnsBindings.unique(target) : target;
    if (literal) original = dnsBindings.restrict(target, port, original, policy, protocol);
    if ("block".equals(original)
        || known != null && "block".equals(policy.decision(known, port, protocol)[0]))
      throw new RouteDenied();
    if (hint != null) {
      String byName = policy.explicitDomainAction(hint, port, protocol);
      Routing.Compiled deny = directPolicy;
      if ("block".equals(byName)
          || deny != null && "block".equals(deny.decision(hint, port, protocol)[0]))
        throw new RouteDenied();
      if ("direct".equals(original) && "server".equals(byName)) {
        if ("UDP".equals(protocol) || "direct".equals(policy.domainDecision(hint, 53)[0]))
          throw new RouteDenied();
        original = "server";
      }
    }
    boolean replace =
        literal
            && !settings.routeOnly
            && "TCP".equals(protocol)
            && hint != null
            && hint.equals(known);
    if (replace) {
      Routing.Compiled deny = directPolicy;
      if (deny == null
          || "block".equals(deny.decision(target, port, protocol)[0])
          || "block".equals(deny.decision(known, port, protocol)[0])) throw new RouteDenied();
    }
    Destination result;
    if (literal && !replace) {
      String route = literalRoute(target, port, protocol, original, known);
      if (hint != null && "server".equals(policy.explicitDomainAction(hint, port, protocol)))
        route = "server";
      result = new Destination(target, known, route);
    } else {
      result = resolveDestination(known, port, protocol, original, test);
      if ("direct".equals(result.action)
          && (replace && "server".equals(original)
              || "server".equals(policy.explicitDomainAction(known, port, protocol))))
        throw new RouteDenied();
    }
    if ("block".equals(result.action)
        || test && !"server".equals(result.action)
        || "direct".equals(result.action) && directSockets == null
        || !familyAllowed(result.action, result.ip.indexOf(':') >= 0)
        || !VpnPolicy.publicAddress(InetAddress.getByName(result.ip).getAddress()))
      throw new RouteDenied();
    if (!test
        && result.name != null
        && "server".equals(result.action)
        && "direct".equals(policy.domainDecision(result.name, 53)[0])) throw new RouteDenied();
    if (!test)
      stats.route = protocol + " · 最终路由 · " + ("direct".equals(result.action) ? "直连" : "中转");
    return result;
  }

  private Destination resolveDestination(
      String host, int port, String protocol, String original, boolean test) throws Exception {
    for (int type : new int[] {1, 28}) {
      if (type == 28 && !settings.ipv6) break;
      if (closed.get() || staleNetwork) throw new IOException("dns_closed");
      byte[] q = EncryptedDns.query(host, type), answer = dns(q, false, false, test);
      if ((answer[2] & 2) != 0) answer = dns(q, true, false, test);
      List<String> ips = new ArrayList<String>();
      for (InetAddress address : DnsReply.udpAddresses(q, answer, policy, port)) {
        String ip = address.getHostAddress();
        String ipRule = policy.decision(ip, port, protocol)[0];
        if ("block".equals(ipRule)) throw new RouteDenied();
        if (!test
            && settings.domainStrategy == 0
            && "direct".equals(original)
            && !"direct".equals(ipRule)) continue;
        ips.add(ip);
      }
      if (ips.isEmpty()) continue;
      Routing.Compiled.Choice pick =
          policy.choose(host, ips, port, protocol, test ? 0 : settings.domainStrategy, original);
      if ("block".equals(pick.action)) throw new RouteDenied();
      if (!familyAllowed(pick.action, type == 28)) continue;
      return new Destination(pick.ip, host, pick.action);
    }
    throw new RouteDenied();
  }

  private boolean directApproved(String key, long generation) throws IOException {
    synchronized (directApprovals) {
      if (generation != directGeneration) throw new IOException("direct_policy_changed");
      Long expiry = directApprovals.get(key);
      return expiry != null && FlowStats.authorizationNow() - expiry < 0;
    }
  }

  private void verifyDirect(String ip, int port, String domain, long generation) throws Exception {
    directGuard(generation);
    Routing.Compiled deny = directPolicy;
    if (deny == null
        || !Routing.literal(ip)
        || !VpnPolicy.publicAddress(InetAddress.getByName(ip).getAddress())
        || port <= 0
        || port == 53
        || "block".equals(deny.action(ip, port))
        || "block".equals(policy.action(ip, port))
        || domain != null
            && ("block".equals(deny.action(domain, port))
                || "block".equals(policy.action(domain, port))))
      throw new IOException("direct_policy_denied");
    if (!auditDirect) return;
    final String key = endpoint(ip, port) + "|" + (domain == null ? "" : domain);
    if (directApproved(key, generation)) return;
    if (!dnsQuerySlots.tryAcquire()) throw new IOException("direct_check_resource");
    Call call = null;
    Response response = null;
    RelayCarriers.Lease lease = null;
    AuthClient lane = auth;
    try {
      directGuard(generation);
      if (directApproved(key, generation)) return;
      if (carriers != null) {
        lease = carriers.acquireDns();
        lane = lease.client;
      }
      RelayFrame.Open open =
          domain == null
              ? new RelayFrame.Open(endpoint(ip, port))
              : RelayFrame.Open.domain(domain, port, ip, serverDefaultResolver);
      call =
          track(
              lane.relayCall(
                  origin,
                  "check",
                  endpoint(ip, port),
                  RequestBody.create(new byte[0], BINARY),
                  open.metadata,
                  false));
      response = call.execute();
      if (response.code() != 204 || response.protocol() != Protocol.HTTP_2)
        throw new IOException("direct_check_denied");
      directGuard(generation);
      synchronized (directApprovals) {
        if (generation != directGeneration) throw new IOException("direct_policy_changed");
        if (directApprovals.size() >= 256)
          directApprovals.remove(directApprovals.keySet().iterator().next());
        directApprovals.put(key, FlowStats.authorizationNow() + TimeUnit.SECONDS.toNanos(15));
      }
    } finally {
      try {
        if (response != null) response.close();
      } finally {
        if (call != null) calls.remove(call);
        lane.clearRelayTrace();
        if (lease != null) lease.close();
        dnsQuerySlots.release();
      }
    }
  }

  private void directTcp(
      final Socket local,
      final InputStream input,
      DataOutputStream output,
      final String host,
      final int port,
      String domain)
      throws Exception {
    final long generation = directGeneration;
    try {
      verifyDirect(host, port, domain, generation);
    } catch (Exception e) {
      reply(output, 2, 0);
      throw e;
    }
    final Socket remote = directSockets.tcp();
    Future<?> upload = null;
    try {
      synchronized (sockets) {
        if (closed.get()) throw new IOException("closed");
        sockets.add(remote);
      }
      liveDirectTcp.add(remote);
      directGuard(generation);
      remote.connect(
          new InetSocketAddress(InetAddress.getByName(host), port), settings.connect * 1000);
      remote.setTcpNoDelay(true);
      remote.setSoTimeout(settings.tcp * 1000);
      local.setSoTimeout(settings.tcp * 1000);
      directGuard(generation);
      reply(output, 0, 0);
      stats.direct.incrementAndGet();
      stats.record("TCP", host, port, "本地出站成功", "直连");
      upload =
          uplinkPool.submit(
              new Runnable() {
                public void run() {
                  try {
                    copyDirect(input, remote.getOutputStream(), true, host, port, generation);
                    remote.shutdownOutput();
                  } catch (IOException e) {
                    quiet(remote);
                  }
                }
              });
      copyDirect(remote.getInputStream(), output, false, host, port, generation);
      try {
        local.shutdownOutput();
      } catch (IOException ignored) {
      }
      try {
        upload.get(Math.min(30, settings.tcp), TimeUnit.SECONDS);
      } catch (Exception ignored) {
      }
    } finally {
      quiet(remote);
      liveDirectTcp.remove(remote);
      sockets.remove(remote);
      if (upload != null) upload.cancel(true);
    }
  }

  private void copyDirect(
      InputStream input, OutputStream output, boolean up, String host, int port, long generation)
      throws IOException {
    Routing.TcpPrefix prefix = new Routing.TcpPrefix();
    Routing.NameHint hint = settings.sniffing ? new Routing.NameHint() : null;
    byte[] buffer = new byte[32768];
    int n;
    while (!closed.get() && (n = input.read(buffer)) >= 0) {
      if (n == 0) continue;
      directGuard(generation);
      if (up
          && (prefix.blocked(buffer, n)
              || hint != null && hint.denied(buffer, n, policy, directPolicy, port, true))) {
        stats.blocked.incrementAndGet();
        throw new IOException("rtc_blocked");
      }
      output.write(buffer, 0, n);
      stats.targetPayload("直连", host, port, up, n);
      if (up) {
        stats.up.addAndGet(n);
        stats.directUp.addAndGet(n);
      } else {
        stats.down.addAndGet(n);
        stats.directDown.addAndGet(n);
      }
    }
  }

  private void tcp(
      final Socket socket,
      final InputStream input,
      DataOutputStream output,
      String host,
      int port,
      String boundName)
      throws Exception {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(settings.connect);
    AuthClient previous = null;
    for (int attempt = 0; attempt < 2; attempt++) {
      RelayCarriers.Lease lease = null;
      try {
        if (carriers != null) lease = carriers.acquireData(previous, deadline);
        previous = lease == null ? auth : lease.client;
        tcpOnLane(socket, input, output, host, port, boundName, previous, lease, deadline);
        return;
      } catch (IOException e) {
        if ("relay_carrier_draining".equals(e.getMessage())
            || (carriers != null && lease == null && e instanceof SocketTimeoutException)) {
          if (!closed.get() && !socket.isClosed()) reply(output, 5, 0);
          throw e;
        }
        if (!(e instanceof RetryOpen) && !"relay_carrier_changed".equals(e.getMessage())) throw e;
        if (closed.get() || socket.isClosed() || attempt == 1 || deadline - System.nanoTime() <= 0) {
          if (!closed.get() && !socket.isClosed()) reply(output, 5, 0);
          throw e;
        }
        Diagnostics.event("relay", "tcp_retry", "before_open", -1);
      } finally {
        if (lease != null) lease.close();
      }
      long pause = TimeUnit.MILLISECONDS.toNanos(ThreadLocalRandom.current().nextInt(100, 200));
      if (deadline - System.nanoTime() <= pause) {
        reply(output, 5, 0);
        throw new SocketTimeoutException("tcp_open_timeout");
      }
      TimeUnit.NANOSECONDS.sleep(pause);
    }
  }

  private static boolean udpFeedbackMode(Response response) throws IOException {
    List<String> values = response.headers("x-ml-udp-feedback");
    if (values.size() > 1) throw new IOException("udp_feedback_duplicate");
    return values.size() == 1 && "v1".equals(values.get(0));
  }

  private static String grantHeader(Response response, String name) throws IOException {
    List<String> values = response.headers(name);
    if (values.size() != 1) throw new IOException("h3_grant_header_count");
    return values.get(0);
  }

  private static boolean paddingMode(Response response, boolean requested) throws IOException {
    if (response.headers("x-ml-transform").size() != 1 || response.headers("x-ml-ppl").size() != 1)
      throw new IOException("relay_negotiation_header_count");
    String mode = response.header("x-ml-ppl");
    if ("off".equals(mode)) return false;
    if ("on".equals(mode) && requested) return true;
    throw new IOException("ppl_mode_mismatch");
  }

  private static final class RetryOpen extends IOException {
    RetryOpen(Throwable cause) {
      super("tcp_retry_before_open", cause);
    }
  }

  private void tcpOnLane(
      final Socket socket,
      final InputStream input,
      DataOutputStream output,
      final String host,
      final int port,
      String boundName,
      final AuthClient lane,
      final RelayCarriers.Lease lease,
      long deadline)
      throws Exception {
    final RelayFrame.Open frameOpen =
        boundName == null
            ? new RelayFrame.Open(endpoint(host, port))
            : RelayFrame.Open.domain(boundName, port, host, pinResolver(boundName, host));
    final byte[] key = frameOpen.key;
    final java.util.concurrent.atomic.AtomicLong lastUpload =
        new java.util.concurrent.atomic.AtomicLong(System.nanoTime());
    final TcpOpen open = new TcpOpen(deadline);
    final AtomicBoolean ending = new AtomicBoolean(), paddingEnabled = new AtomicBoolean();
    final java.util.concurrent.atomic.AtomicReference<Call> ref =
        new java.util.concurrent.atomic.AtomicReference<Call>();
    final java.util.concurrent.atomic.AtomicReference<FutureTask<Void>> worker =
        new java.util.concurrent.atomic.AtomicReference<FutureTask<Void>>();
    final CountDownLatch uploadDone = new CountDownLatch(1);
    RequestBody body =
        new RequestBody() {
          public MediaType contentType() {
            return BINARY;
          }

          public boolean isDuplex() {
            return true;
          }

          public boolean isOneShot() {
            return true;
          }

          public void writeTo(final BufferedSink sink) throws IOException {
            FutureTask<Void> task =
                new FutureTask<Void>(
                    new Runnable() {
                      public void run() {
                        try {
                          if (!open.awaitUpload() || ending.get()) return;
                          RelayFrame.Writer frames =
                              new RelayFrame.Writer(key, false, RelayFrame.TCP_MAX);
                          RelayAts ats = new RelayAts(settings.ats);
                          byte[] b = new byte[RelayFrame.TCP_MAX];
                          boolean pendingFlush = false;
                          int n;
                          Routing.TcpPrefix prefix = new Routing.TcpPrefix();
                          Routing.NameHint hint = settings.sniffing ? new Routing.NameHint() : null;
                          try {
                            while ((n = input.read(b, 0, ats.readCap())) >= 0) {
                              if (n != 0) {
                                // Batch only bytes already available in the local socket. No timed
                                // padding
                                // or deliberate waiting; preserve interactive request latency.
                                int cap = ats.mergeCap(n), reads = 1;
                                while (n < cap && reads < ats.batchLimit()) {
                                  int ready = input.available();
                                  if (ready <= 0) break;
                                  int more = input.read(b, n, Math.min(ready, cap - n));
                                  if (more <= 0) break;
                                  n += more;
                                  reads++;
                                }
                                if (prefix.blocked(b, n)
                                    || hint != null
                                        && hint.denied(b, n, policy, null, port, false)) {
                                  stats.blocked.incrementAndGet();
                                  throw new IOException("rtc_blocked");
                                }
                                if (!paceUp.acquire(n, Long.MAX_VALUE, closed, ending)) break;
                                long started = System.nanoTime();
                                int overhead;
                                HealthCounters healthWrite =
                                    HealthCounters.begin(HealthCounters.H2_WRITE);
                                try {
                                  overhead =
                                      frames.write(
                                          sink, b, n, !paddingEnabled.get() || ats.paddingBusy());
                                  pendingFlush = ats.canPairTcp(n, pendingFlush, paceUp.paced())
                                      && input.available() >= RelayFrame.TCP_MAX;
                                  if (!pendingFlush) sink.flush();
                                } finally {
                                  if (healthWrite != null)
                                    healthWrite.end(
                                        HealthCounters.H2_WRITE, System.nanoTime() - started);
                                }
                                ats.completed(
                                    reads, n + overhead, System.nanoTime() - started, overhead - 4);
                                stats.frameUp.addAndGet(overhead);
                                stats.up.addAndGet(n);
                                stats.relayUp.addAndGet(n);
                                if (lease != null) lease.payload(true, n);
                                markPayload(false, n);
                                stats.targetPayload("中转", host, port, true, n);
                                lastUpload.set(System.nanoTime());
                              }
                            }
                            if (pendingFlush && !ending.get() && !closed.get()) sink.flush();
                          } finally {
                            ats.logSummary(false);
                          }
                        } catch (Exception e) {
                          Call c = ref.get();
                          if (!ending.get()) {
                            if (c != null) c.cancel();
                            if (!closed.get()) Diagnostics.failure("relay", "tcp_upload", e, -1);
                          }
                        } finally {
                          try {
                            sink.close();
                          } catch (IOException ignored) {
                          } finally {
                            uploadDone.countDown();
                          }
                        }
                      }
                    },
                    null);
            if (!worker.compareAndSet(null, task)) throw new IOException("duplicate_body");
            try {
              uplinkPool.execute(task);
            } catch (RejectedExecutionException e) {
              uploadDone.countDown();
              throw new IOException("upload_capacity", e);
            }
          }
        };
    Call c =
        track(
            lane.relayCall(
                origin, "tcp", endpoint(host, port), body, frameOpen.metadata, settings.ppl));
    ref.set(c);
    Response r = null;
    ScheduledFuture<?> openTimeout = null;
    long begin = System.nanoTime();
    String serverFlow = "unknown";
    boolean replyAttempted = false, retrying = false;
    try {
      long remaining = deadline - System.nanoTime();
      if (remaining <= 0) throw new SocketTimeoutException("tcp_open_timeout");
      openTimeout =
          handshakeTimer.schedule(
              new Runnable() {
                public void run() {
                  if (open.expire()) c.cancel();
                }
              },
              remaining,
              TimeUnit.NANOSECONDS);
      r = c.execute();
      if (deadline - System.nanoTime() <= 0) throw new SocketTimeoutException("tcp_open_timeout");
      if (closed.get() || staleNetwork || c.isCanceled()) throw new InterruptedIOException("relay_cancelled");
      // 429/503 mean server capacity/overload, not a broken carrier. Do not amplify admission
      // pressure by replaying the open.
      if (carriers != null) carriers.admission(r, "tcp");
      if (r.code() == 409) throw new RetryOpen(new IOException("tcp_http_409"));
      if (r.code() != 200 || r.protocol() != Protocol.HTTP_2 || r.body() == null) {
        replyAttempted = true;
        reply(output, 5, 0);
        Diagnostics.event(
            "relay", "tcp_open", "http_" + r.code(), (System.nanoTime() - begin) / 1000000L);
        stats.record(
            "TCP", host, port, r.code() == 422 ? "DNS 目标绑定不一致" : "服务端 HTTP " + r.code(), "中转失败");
        return;
      }
      if (!RelayFrame.VERSION.equals(r.header("x-ml-transform"))) {
        replyAttempted = true;
        reply(output, 5, 0);
        throw new IOException("relay_frame_mismatch");
      }
      paddingEnabled.set(paddingMode(r, settings.ppl));
      Diagnostics.event("relay", "ppl_tcp", paddingEnabled.get() ? "on" : "off", -1);
      String trace = r.header("x-ml-flow");
      if (trace != null && trace.matches("[0-9]{1,20}")) serverFlow = trace;
      socket.setSoTimeout(0);
      if (!open.claim()) throw new SocketTimeoutException("tcp_open_timeout");
      openTimeout.cancel(false);
      if (closed.get() || staleNetwork || c.isCanceled()) throw new InterruptedIOException("relay_cancelled");
      replyAttempted = true;
      reply(output, 0, 0);
      open.startUpload();
      Diagnostics.event(
          "relay", "tcp_open", "ok_flow_" + serverFlow, (System.nanoTime() - begin) / 1000000L);
      stats.record("TCP", host, port, "服务端已接受", "中转成功");
      stats.forward.incrementAndGet();
      DataInputStream down = new DataInputStream(r.body().byteStream());
      byte[] b = new byte[RelayFrame.TCP_MAX];
      int n;
      RelayFrame.Reader frames =
          new RelayFrame.Reader(key, true, RelayFrame.TCP_MAX, paddingEnabled.get());
      boolean first = true;
      long downStart = System.nanoTime(), lastSlow = 0;
      while ((n = frames.read(down, b)) >= 0) {
        if (first && n > 0) {
          first = false;
          long ms = (System.nanoTime() - downStart) / 1000000L;
          if (ms >= 1500)
            Diagnostics.event("relay", "tcp_first_down_slow", "flow_" + serverFlow, ms);
        }
        if (!paceDown.acquire(n, Long.MAX_VALUE, closed, ending))
          throw new IOException("relay_pacing_cancelled");
        long writeStart = System.nanoTime();
        HealthCounters healthWrite = HealthCounters.begin(HealthCounters.LOCAL_WRITE);
        try {
          output.write(b, 0, n);
        } finally {
          if (healthWrite != null)
            healthWrite.end(HealthCounters.LOCAL_WRITE, System.nanoTime() - writeStart);
        }
        long end = System.nanoTime();
        if (end - writeStart >= TimeUnit.MILLISECONDS.toNanos(250)
            && (lastSlow == 0 || end - lastSlow >= TimeUnit.SECONDS.toNanos(5))) {
          lastSlow = end;
          Diagnostics.event(
              "relay", "tcp_local_write_slow", "flow_" + serverFlow, (end - writeStart) / 1000000L);
        }
        stats.down.addAndGet(n);
        stats.relayDown.addAndGet(n);
        if (lease != null) lease.payload(false, n);
        markPayload(false, n);
        stats.targetPayload("中转", host, port, false, n);
        stats.frameDown.addAndGet(frames.overhead);
      }
      socket.shutdownOutput();
      long halfClosed = System.nanoTime();
      while (worker.get() != null && uploadDone.getCount() != 0 && !closed.get()) {
        // Preserve a progressing half-close, but don't retain dead uploads for minutes.
        if (System.nanoTime() - Math.max(halfClosed, lastUpload.get())
            >= TimeUnit.SECONDS.toNanos(Math.min(30, settings.tcp))) break;
        uploadDone.await(250, TimeUnit.MILLISECONDS);
      }
    } catch (Exception e) {
      if (!closed.get())
        Diagnostics.failure(
            "relay", "tcp_flow_" + serverFlow, e, (System.nanoTime() - begin) / 1000000L);
      if (!replyAttempted && !closed.get() && !staleNetwork && !socket.isClosed()
          && e instanceof IOException && (!(e instanceof InterruptedIOException)
              || e instanceof SocketTimeoutException)) {
        retrying = true;
        throw new RetryOpen(e);
      }
      if (replyAttempted && e instanceof IOException)
        throw new IOException("tcp_established_failure", e);
      throw e;
    } finally {
      ending.set(true);
      open.abortUpload();
      if (openTimeout != null) openTimeout.cancel(false);
      try {
        if (r != null) r.close();
      } finally {
        cancelCall(c);
        calls.remove(c);
        lane.clearRelayTrace();
        if (!retrying) quiet(socket);
        FutureTask<Void> t = worker.get();
        if (t != null) {
          t.cancel(true);
          uploadDone.await(1000, TimeUnit.MILLISECONDS);
        }
      }
    }
  }

  private static byte[] limited(InputStream in, int limit) throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    byte[] b = new byte[512];
    int n;
    while ((n = in.read(b)) != -1) {
      if (out.size() + n > limit) throw new IOException("body_limit");
      out.write(b, 0, n);
    }
    return out.toByteArray();
  }

  static String dnsName(byte[] q) throws IOException {
    if (q.length < 17
        || q.length > 4096
        || (q[2] & 254) != 0
        || (q[3] & 207) != 0
        || q[4] != 0
        || q[5] != 1
        || q[6] != 0
        || q[7] != 0
        || q[8] != 0
        || q[9] != 0) throw new IOException("dns_header");
    int pos = 12;
    StringBuilder name = new StringBuilder();
    while (pos < q.length) {
      int n = q[pos++] & 255;
      if (n == 0) break;
      if (n > 63 || pos + n > q.length) throw new IOException("dns_label");
      if (name.length() > 0) name.append('.');
      String label = ascii(Arrays.copyOfRange(q, pos, pos + n));
      if (!label.matches("[a-zA-Z0-9_-]{1,63}")) throw new IOException("dns_label");
      name.append(label);
      pos += n;
    }
    if (pos + 4 > q.length
        || q[pos - 1] != 0
        || q[pos + 2] != 0
        || q[pos + 3] != 1
        || !Routing.validDnsName(name.toString())) throw new IOException("dns_name");
    int type = (q[pos] & 255) * 256 + (q[pos + 1] & 255);
    if (!dnsType(type)) throw new IOException("dns_type");
    return name.toString().toLowerCase(Locale.ROOT);
  }

  static boolean dnsType(int type) {
    switch (type) {
      case 1:
      case 2:
      case 5:
      case 6:
      case 12:
      case 15:
      case 16:
      case 28:
      case 33:
      case 35:
      case 43:
      case 44:
      case 46:
      case 47:
      case 48:
      case 50:
      case 51:
      case 52:
      case 64:
      case 65:
      case 257:
        return true;
      default:
        return false;
    }
  }

  private byte[] dns(byte[] q) throws Exception {
    return dns(q, false);
  }

  private byte[] dns(final byte[] q, final boolean tcp) throws Exception {
    return dns(q, tcp, false);
  }

  private byte[] dns(final byte[] q, final boolean tcp, final boolean admitted) throws Exception {
    return dns(q, tcp, admitted, false);
  }

  private byte[] dns(final byte[] q, final boolean tcp, final boolean admitted, final boolean test)
      throws Exception {
    dnsName(q);
    if (closed.get() || staleNetwork) throw new IOException("dns_closed");
    byte[] keyBytes = Arrays.copyOf(q, q.length);
    // 隔离测试和业务 DNS 合并键，避免本地答案参与节点测试。
    keyBytes[0] = (byte) (test ? 1 : 0);
    keyBytes[1] = (byte) (tcp ? 1 : 0);
    java.nio.ByteBuffer key = java.nio.ByteBuffer.wrap(keyBytes).asReadOnlyBuffer();
    FutureTask<byte[]> own =
        new FutureTask<byte[]>(
            new Callable<byte[]>() {
              public byte[] call() throws Exception {
                if (!admitted && !dnsQuerySlots.tryAcquire()) {
                  capacity("dns_query_resource");
                  throw new IOException("dns_query_resource");
                }
                try {
                  if (closed.get() || staleNetwork) throw new IOException("dns_closed");
                  try {
                    return dnsOnce(q, tcp, test);
                  } catch (IOException first) {
                    String reason = first.getMessage();
                    if (closed.get()
                        || !("relay_carrier_changed".equals(reason)
                            || "dns_retry_http".equals(reason)
                            || first instanceof EOFException
                            || first instanceof SocketTimeoutException
                            || first instanceof okhttp3.internal.http2.ConnectionShutdownException)) throw first;
                    // 409 等待载体重新认证。过载响应直接交给调用方，避免重复施压。
                    if ("dns_retry_http".equals(reason))
                      Thread.sleep(150 + java.util.concurrent.ThreadLocalRandom.current().nextInt(100));
                    if (closed.get() || staleNetwork) throw new IOException("dns_closed");
                    Diagnostics.event("dns", "retry", "once", -1);
                    return dnsOnce(q, tcp, test);
                  }
                } finally {
                  if (!admitted) dnsQuerySlots.release();
                }
              }
            });
    FutureTask<byte[]> task = dnsFlights.putIfAbsent(key, own);
    boolean leader = task == null;
    if (leader) task = own;
    try {
      long joined = System.nanoTime();
      if (leader) own.run();
      byte[] result = task.get(15, TimeUnit.SECONDS).clone();
      long waited = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - joined);
      if (!leader && waited >= 800) Diagnostics.event("dns", "slow_join", "shared_query", waited);
      if (closed.get() || staleNetwork) throw new IOException("dns_closed");
      result[0] = q[0];
      result[1] = q[1];
      if (!test) dnsBindings.remember(q, result);
      return result;
    } catch (ExecutionException e) {
      Throwable cause = e.getCause();
      if (cause instanceof Exception) throw (Exception) cause;
      throw new IOException("dns_task", cause);
    } finally {
      if (leader) dnsFlights.remove(key, own);
    }
  }

  private byte[] dnsOnce(byte[] q, boolean tcp, boolean test) throws Exception {
    String name = dnsName(q);
    String action =
        test ? policy.decision(name, 53, "DNS")[0] : stats.decision(policy, name, 53, "DNS");
    if (test && !"server".equals(action)) throw new IOException("route_denied");
    if ("block".equals(action)
        || !"direct".equals(action) && "block".equals(policy.action(settings.dns, 53))) {
      stats.record("DNS", name, 53, "DNS 路由限制", "拦截");
      stats.blocked.incrementAndGet();
      Diagnostics.event("route", "dns", "blocked", -1);
      return DnsReply.refused(q);
    }
    if (DnsReply.questionType(q) == 28 && !familyAllowed(action, true)) return DnsReply.error(q, 0);
    if ("direct".equals(action)) {
      final long generation = directGeneration;
      directGuard(generation);
      Routing.Compiled deny = directPolicy;
      if (deny == null || "block".equals(deny.action(name, 53))) return DnsReply.refused(q);
      if (directSockets == null) throw new IOException("local_dns_guard");
      DnsReply.validateLocalQuestion(q);
      byte[] local = directSockets.dns(q);
      DnsReply.validate(q, local, policy, 4096);
      DnsReply.validate(q, local, deny, 4096);
      DnsReply.validatePublicAddresses(local);
      directGuard(generation);
      int limit = tcp ? 4096 : 1232;
      if (local.length > limit) return DnsReply.truncated(q);
      stats.dnsReply(name, local);
      stats.record("DNS", name, 53, "本地加密 DNS · 不发送至 VPS", "DNS");
      return local;
    }
    RelayCarriers.Lease lease = null;
    AuthClient lane = auth;
    long queryStart = System.nanoTime(), acquiredAt = 0, responseAt = 0;
    Call c = null;
    Response r = null;
    try {
      if (carriers != null) {
        lease = carriers.acquireDns();
        lane = lease.client;
      }
      acquiredAt = System.nanoTime();
      boolean allowSystem = systemDnsFallback && serverSystemAllowed;
      if (remoteSpec.isEmpty() && !serverDnsConfigured && !allowSystem)
        throw new IOException("dns_no_encrypted_resolver");
      c =
          track(
              lane.relayCall(
                  origin,
                  tcp ? "dns-tcp" : "dns",
                  dnsPlan(),
                  RequestBody.create(q, DNS_MESSAGE),
                  allowSystem));
      r = c.execute();
      responseAt = System.nanoTime();
      if (carriers != null) carriers.admission(r, "dns");
      if (r.code() != 200 || r.protocol() != Protocol.HTTP_2 || r.body() == null) {
        Diagnostics.event("dns", "relay_response", "http_" + r.code(), -1);
        throw new IOException(dnsHttpFailure(r.code()));
      }
      if (!"application/dns-message".equalsIgnoreCase(r.header("Content-Type")))
        throw new IOException("dns_media_type");
      int limit = tcp ? 4096 : 1232;
      byte[] b = limited(r.body().byteStream(), limit);
      DnsReply.validate(q, b, policy, limit);
      DnsReply.validatePublicAddresses(b);
      String mode = r.header("x-ml-dns-mode");
      String resolver = r.header("x-ml-dns-resolver");
      if ("system".equals(mode)) {
        if (!allowSystem) throw new IOException("dns_unexpected_fallback");
        if (!"0.0.0.0".equals(resolver)) throw new IOException("dns_resolver_invalid");
        dnsFallbackAt = System.nanoTime();
        Diagnostics.event("dns", "privacy", "system_fallback", -1);
      } else if ("error".equals(mode)) {
        if ((b[3] & 15) == 0) throw new IOException("dns_invalid_error");
      } else {
        if (!"encrypted".equals(mode)
            || resolver == null
            || !VpnPolicy.publicIPv4(VpnPacket.ipv4(resolver)))
          throw new IOException("dns_resolver_invalid");
      }
      if (!"error".equals(mode)) dnsBindings.rememberResolver(q, b, resolver);
      stats.dnsReply(name, b);
      stats.record(
          "DNS",
          name,
          53,
          ("error".equals(mode) ? "VPS DNS 请求失败"
              : "system".equals(mode) ? "VPS 系统 DNS" : "VPS 加密 DNS")
              + " · RCODE " + (b[3] & 15),
          "DNS");
      return b;
    } finally {
      try {
        if (r != null) r.close();
      } finally {
        if (c != null) {
          calls.remove(c);
          lane.clearRelayTrace();
        }
        if (lease != null) lease.close();
        long ms = (System.nanoTime() - queryStart) / 1000000L;
        if (ms >= 800) {
          long end = System.nanoTime();
          Diagnostics.event("dns", "query_slow", responseAt == 0 ? "no_response" : "response", ms);
          Diagnostics.event("dns", "pool_wait", "elapsed",
              ((acquiredAt == 0 ? end : acquiredAt) - queryStart) / 1000000L);
          if (acquiredAt != 0) Diagnostics.event("dns", "request_headers", "elapsed",
              ((responseAt == 0 ? end : responseAt) - acquiredAt) / 1000000L);
        }
      }
    }
  }

  private void dnsTcp(Socket socket, DataInputStream in, DataOutputStream out) throws Exception {
    socket.setSoTimeout(Math.min(10, settings.udp) * 1000);
    reply(out, 0, 0);
    while (!closed.get()) {
      int length = in.readUnsignedShort();
      if (length < 12 || length > 4096) throw new IOException("dns_length");
      byte[] query = bytes(in, length);
      long begin = System.nanoTime();
      byte[] result;
      try {
        result = dns(query, true);
      } catch (Exception e) {
        if (!closed.get()) Diagnostics.failure("relay", "dns_tcp", e, -1);
        result = DnsReply.error(query, dnsErrorCode(e));
      }
      int code = result[3] & 15;
      if (code != 0)
        Diagnostics.event("dns", "query", "rcode_" + code, (System.nanoTime() - begin) / 1000000L);
      if (code == 0) stats.dnsOk.incrementAndGet();
      else stats.dnsFail.incrementAndGet();
      stats.dnsResult("TCP RCODE " + code, (System.nanoTime() - begin) / 1000000L);
      out.writeShort(result.length);
      out.write(result);
      out.flush();
    }
  }

  static String dnsHttpFailure(int code) {
    if (code == 409) return "dns_retry_http";
    return code == 429 || code == 503 ? "dns_overloaded" : "dns_http";
  }

  private static int dnsErrorCode(Exception e) {
    String m = e.getMessage();
    if ("dns_type".equals(m)) return 4;
    if ("dns_header".equals(m) || "dns_label".equals(m) || "dns_name".equals(m)) return 1;
    return 2;
  }

  private void sendDns(DatagramSocket socket, byte[] header, int port, byte[] result) {
    if (closed.get() || staleNetwork || socket.isClosed()) return;
    byte[] response = Arrays.copyOf(header, header.length + result.length);
    System.arraycopy(result, 0, response, header.length, result.length);
    try {
      socket.send(new DatagramPacket(response, response.length, loop, port));
    } catch (IOException ignored) {
    }
  }

  // 按目标复用 UDP 流，定期移除已停止和空闲的流。
  private void udp(
      final Socket control, final DataInputStream in, DataOutputStream out, int expectedPort)
      throws Exception {
    final DatagramSocket udp = new DatagramSocket(new InetSocketAddress(loop, 0));
    synchronized (datagrams) {
      if (closed.get()) {
        udp.close();
        return;
      }
      datagrams.add(udp);
    }
    LinkedHashMap<String, UdpFlow> flows = new LinkedHashMap<String, UdpFlow>();
    final java.util.concurrent.atomic.AtomicInteger pendingDns =
        new java.util.concurrent.atomic.AtomicInteger();
    try {
      settings.applyUdpBuffer(udp);
      udp.setSoTimeout(100);
      control.setSoTimeout(0);
      // A separate bounded control watcher avoids a 5 ms blocking read on every datagram.
      try {
        udpControlPool.execute(
            new Runnable() {
              public void run() {
                try {
                  in.read();
                } catch (IOException ignored) {
                } finally {
                  udp.close();
                }
              }
            });
      } catch (RejectedExecutionException e) {
        capacity("udp_control_capacity");
        reply(out, 1, 0);
        return;
      }
      reply(out, 0, udp.getLocalPort());
      byte[] buf = new byte[UDP_MAX + 263];
      int peer = expectedPort;
      long last = System.nanoTime();
      long nextSweep = last;
      DatagramPacket p = new DatagramPacket(buf, buf.length);
      while (!closed.get() && !udp.isClosed()) {
        long now = System.nanoTime();
        if (now - nextSweep >= 0) {
          Iterator<Map.Entry<String, UdpFlow>> it = flows.entrySet().iterator();
          while (it.hasNext()) {
            UdpFlow f = it.next().getValue();
            if (f.expired()) {
              f.close();
              it.remove();
            }
          }
          nextSweep = now + TimeUnit.MILLISECONDS.toNanos(250);
        }
        // Only empty associations are eligible for accelerated cleanup; an active flow is never
        // evicted here.
        if (now - last >= TimeUnit.SECONDS.toNanos(assocPressure() ? 3 : 10)
            && flows.isEmpty()
            && pendingDns.get() == 0) break;
        p.setLength(buf.length);
        try {
          udp.receive(p);
        } catch (SocketTimeoutException e) {
          continue;
        } catch (SocketException e) {
          if (udp.isClosed()) break;
          throw e;
        }
        int n = p.getLength();
        if (!loop.equals(p.getAddress()) || n < 7 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0) {
          stats.udpMalformed.incrementAndGet();
          continue;
        }
        if (peer != 0 && peer != p.getPort()) {
          stats.udpMalformed.incrementAndGet();
          continue;
        }
        boolean domain = buf[3] == 3;
        int al = buf[3] == 1 ? 4 : buf[3] == 4 && settings.ipv6 ? 16 : domain ? (buf[4] & 255) : 0;
        int offset = domain ? 5 : 4, h = offset + al + 2;
        if (al == 0 || domain && al > 253 || n < h) {
          stats.udpMalformed.incrementAndGet();
          continue;
        }
        if (n - h > UDP_MAX) {
          stats.udpOversized.incrementAndGet();
          continue;
        }
        byte[] addr = Arrays.copyOfRange(buf, offset, offset + al);
        String host;
        if (domain) {
          host = ascii(addr).toLowerCase(Locale.ROOT);
          if (!Routing.valid(host) || Routing.literal(host)) {
            stats.udpMalformed.incrementAndGet();
            continue;
          }
        } else {
          if (al == 16 && !(InetAddress.getByAddress(addr) instanceof Inet6Address)) {
            stats.udpMalformed.incrementAndGet();
            continue;
          }
          host = literal(addr);
        }
        int port = ((buf[h - 2] & 255) << 8) | (buf[h - 1] & 255);
        if (port == 53 && settings.dns.equals(host)) {
          if (n - h < 12 || n - h > 1232) {
            stats.udpMalformed.incrementAndGet();
            continue;
          }
          peer = p.getPort();
          last = System.nanoTime();
          final byte[] query = Arrays.copyOfRange(buf, h, n), header = Arrays.copyOf(buf, h);
          final int replyPort = peer;
          if (!dnsQuerySlots.tryAcquire()) {
            capacity("dns_query_resource");
            sendDns(udp, header, replyPort, DnsReply.error(query, 2));
            continue;
          }
          pendingDns.incrementAndGet();
          try {
            dnsPool.execute(
                new Runnable() {
                  public void run() {
                    long begin = System.nanoTime();
                    try {
                      byte[] result;
                      try {
                        result = dns(query, false, true);
                      } catch (Exception e) {
                        if (!closed.get()) Diagnostics.failure("relay", "dns_query", e, -1);
                        result = DnsReply.error(query, dnsErrorCode(e));
                      }
                      sendDns(udp, header, replyPort, result);
                      int code = result[3] & 15;
                      if (code != 0)
                        Diagnostics.event(
                            "dns",
                            "query",
                            "rcode_" + code,
                            (System.nanoTime() - begin) / 1000000L);
                      if (code == 0) stats.dnsOk.incrementAndGet();
                      else stats.dnsFail.incrementAndGet();
                      stats.dnsResult("RCODE " + code, (System.nanoTime() - begin) / 1000000L);
                    } finally {
                      pendingDns.decrementAndGet();
                      dnsQuerySlots.release();
                    }
                  }
                });
          } catch (RejectedExecutionException e) {
            pendingDns.decrementAndGet();
            dnsQuerySlots.release();
            capacity("dns_worker_resource");
            sendDns(udp, header, replyPort, DnsReply.error(query, 2));
          }
          continue;
        }
        if (Routing.rtcPacket(buf, h, n - h)) {
          stats.blocked.incrementAndGet();
          stats.udpDropped.incrementAndGet();
          stats.record("UDP", host, port, "WebRTC 防护", "拦截");
          continue;
        }
        if (port == 0 || port == 53 || !domain && !VpnPolicy.publicAddress(addr)) {
          stats.record("UDP", host, port, "安全边界", "拦截");
          stats.blocked.incrementAndGet();
          continue;
        }
        String target = domain ? "fqdn:" + ascii(addr) + ":" + port : endpoint(host, port);
        UdpFlow f = flows.get(target);
        if (f != null && f.expired()) {
          f.close();
          flows.remove(target);
          f = null;
        }
        long generation = dnsBindings.generation;
        if (f != null && !domain && f.routeGeneration != generation) {
          String next =
              literalRoute(
                  host,
                  port,
                  "UDP",
                  policy.decision(host, port, "UDP")[0],
                  dnsBindings.unique(host));
          if (!next.equals(f.direct ? "direct" : "server")) {
            f.close();
            flows.remove(target);
            stats.udpDropped.incrementAndGet();
            continue;
          }
          f.routeGeneration = generation;
        }
        if (f == null) {
          String action = stats.decision(policy, host, port, "UDP");
          if (!domain) action = dnsBindings.restrict(host, port, action, policy, "UDP");
          if (domain
              && settings.domainStrategy == 0
              && udpFqdnUnavailable
              && "server".equals(action)) {
            stats.record("UDP", host, port, "服务端不支持域名 UDP", "拦截");
            stats.blocked.incrementAndGet();
            continue;
          }
          if ("block".equals(action)
              || !familyAllowed(action, !domain && al == 16)
              || "direct".equals(action) && directSockets == null) {
            stats.record("UDP", host, port, "路由或出站限制", "拦截");
            stats.blocked.incrementAndGet();
            continue;
          }
          if ("server".equals(action)
              && !settings.udpRelay
              && !(domain && settings.domainStrategy != 0)) {
            stats.record("UDP", host, port, "通用 UDP 中转未开启", "拦截");
            stats.blocked.incrementAndGet();
            continue;
          }
          if (settings.udpPer > 0 && flows.size() >= settings.udpPer) {
            capacity("udp_per_assoc_quota");
            stats.udpDropped.incrementAndGet();
            continue;
          }
          if (!udpFlowSlots.tryAcquire()) {
            capacity(
                settings.udpFlow > 0 && resourceSlots.active(ResourceSlots.FLOW) >= settings.udpFlow
                    ? "udp_flow_quota"
                    : "udp_flow_resource");
            stats.udpDropped.incrementAndGet();
            continue;
          }
          peer = p.getPort();
          f = new UdpFlow(udp, peer, host, port, Arrays.copyOf(buf, h), "direct".equals(action));
          f.routeGeneration = generation;
          // 先入队后投递任务，首包不会因工作线程先启动而漏检。
          if (!f.offer(buf, h, n - h)) {
            f.close();
            udpFlowSlots.release();
            stats.udpDropped.incrementAndGet();
            continue;
          }
          flows.put(target, f);
          try {
            udpRelayPool.execute(f);
            last = System.nanoTime();
            continue;
          } catch (RejectedExecutionException e) {
            flows.remove(target);
            f.close();
            udpFlowSlots.release();
            capacity("udp_capacity");
            continue;
          }
        }
        if (f.offer(buf, h, n - h)) {
          last = System.nanoTime();
        } else {
          stats.udpDropped.incrementAndGet();
        }
      }
    } finally {
      for (UdpFlow f : flows.values()) f.close();
      datagrams.remove(udp);
      udp.close();
    }
  }

  private final class UdpFlow implements Runnable, Closeable, H3Lane.Stream {
    private long routeGeneration;
    private final Semaphore h3Signal = new Semaphore(0);
    private volatile int h3State;
    private volatile H3Lane openingLane;
    private H3Lane reservedLane;

    // Pin the selected lane until the target grant has become a stream or failed.
    private void reserveLane(H3Lane lane) {
      releaseReservation();
      lane.beginGrant();
      reservedLane = lane;
    }

    private void releaseReservation() {
      if (reservedLane == null) return;
      reservedLane.endGrant();
      reservedLane = null;
    }
    private Socket grantCarrier;
    private volatile UdpPending inbound;
    private volatile boolean waitingForSpace;

    public void onWritable() {
      waitingForSpace = false;
      signalH3();
    }

    private void signalH3() {
      if (h3Signal.availablePermits() == 0) h3Signal.release();
    }

    private CapsuleReader capsules;

    public boolean cancelled() {
      return stopped.get() || closed.get() || staleNetwork
          || (grantCarrier != null && (!auth.ownsCarrier(grantCarrier) || !stats.authorizedNow()));
    }

    public boolean onCapsule(byte[] data) {
      if (h3State != 1) return false;
      if (capsules == null) capsules = new CapsuleReader();
      return capsules.feed(data, this);
    }

    public void onState(int state) {
      if (h3State < 0) return;
      h3State = state;
      signalH3();
    }

    public void onPacket(byte[] bytes) {
      UdpPending q = inbound;
      if (h3State != 1 || q == null) stats.udpDropped.incrementAndGet();
      else if (!q.offerOwned(bytes)) {
        stats.queueRejected.incrementAndGet();
        stats.udpDropped.incrementAndGet();
      }
      else signalH3();
    }

    // 先通过 H2 领取票据，再由 H3Lane 建立 UDP 流。
    private void runH3(RelayFrame.Open frame, H3Lane lane, String nonce) throws Exception {
      if (cancelled()) return;
      Call request =
          track(
              auth.relayCall(
                  origin,
                  "h3",
                  nonce,
                  RequestBody.create(new byte[0], BINARY),
                  frame.metadata,
                  false));
      call = request;
      if (stopped.get()) request.cancel();
      request.timeout().timeout(settings.connect, TimeUnit.SECONDS);
      long id = -1;
      UdpPending q =
          UdpPending.h3Inbound(256 * 1024, udpQueueBudget, TimeUnit.MILLISECONDS.toNanos(500), stats);
      inbound = q;
      long started = System.nanoTime();
      long deadline = started + TimeUnit.SECONDS.toNanos(settings.connect);
      try {
        try (Response response = request.execute()) {
          if (carriers != null) carriers.admission(response, "udp");
          if (response.code() != 200 || response.protocol() != Protocol.HTTP_2)
            throw new IOException("h3_grant_http_" + response.code());
          // 一次性票据只用于签发它的控制连接。已建立流由服务端继续核验。
          grantCarrier = request.request().tag(Socket.class);
          if (grantCarrier == null) throw new IOException("h3_control_unavailable");
          openingLane = lane;
          try {
            if (cancelled() || h3.owner(lane) == null) throw new IOException("h3_open_cancelled");
            id = lane.open(
                grantHeader(response, "x-ml-ticket"), grantHeader(response, "x-ml-path"), this,
                started + TimeUnit.SECONDS.toNanos(Math.min(8, settings.connect)));
          } finally {
            openingLane = null;
          }
        } finally {
          releaseReservation();
          calls.remove(request);
          call = null;
        }
        while (!stopped.get() && !closed.get() && h3State == 0) {
          long left = deadline - System.nanoTime();
          if (left <= 0) throw new IOException("h3_connect_timeout");
          h3Signal.tryAcquire(left, TimeUnit.NANOSECONDS);
        }
        if (stopped.get() || closed.get()) return;
        if (deadline - System.nanoTime() <= 0) throw new IOException("h3_connect_timeout");
        if (h3State != 1) throw new IOException("h3_connect_denied");
        if (cancelled() || h3.owner(lane) == null) throw new IOException("h3_open_cancelled");
        synchronized (LocalSocks.this) {
          h3.confirmed(lane);
        }
        grantCarrier = null;
        accepted.set(true);
        opened.countDown();
        stats.forward.incrementAndGet();
        h3Streams.incrementAndGet();
        countedH3 = true;
        Diagnostics.event("h3", "udp_open", "connected", -1);
        stats.record("UDP", host, port, "H3 CONNECT-UDP", "中转成功");
        byte[][] batch = new byte[16][];
        byte[] reply = Arrays.copyOf(header, header.length + 1350);
        DatagramPacket packet = new DatagramPacket(reply, reply.length, loop, peer);
        UdpPending.Entry first = null;
        while (!stopped.get() && !closed.get() && h3State == 1 && !idle()) {
          int n = 0;
          if (first != null && pending.remaining(first) <= 0) {
            lane.cancelWrite(id);
            waitingForSpace = false;
            pending.droppedExpired(first.data.length);
            first = null;
          }
          if (first == null && !waitingForSpace) {
            first = pending.pollEntry(0, TimeUnit.NANOSECONDS);
            if (first != null
                && !paceUp.acquire(first.data.length, pending.remaining(first), closed, stopped)) {
              pending.droppedExpired(first.data.length);
              first = null;
            }
          }
          int mask = 0;
          if (first != null && !waitingForSpace) {
            synchronized (lane) {
              if (pending.remaining(first) <= 0) {
                lane.cancelWrite(id);
                pending.droppedExpired(first.data.length);
                first = null;
              } else {
                int limit = Math.min(batch.length, lane.writableSlots(id));
                waitingForSpace = limit == 0;
                if (!waitingForSpace) {
                  batch[n++] = first.data;
                  first = null;
                  while (n < limit) {
                    byte[] data = pending.pollWithin(UDP_MAX, paceUp);
                    if (data == null) break;
                    batch[n++] = data;
                  }
                  mask = lane.send(id, batch, n);
                }
              }
            }
          }
          if ((mask & 0xffff) != 0) last.set(System.nanoTime());
          for (int i = 0; i < n; i++) {
            int size = batch[i].length;
            batch[i] = null;
            if ((mask & (1 << i)) == 0) {
              if ((mask & (1 << (i + 16))) != 0) stats.udpOversized.incrementAndGet();
              stats.udpDropped.incrementAndGet();
              continue;
            }
            stats.up.addAndGet(size);
            stats.relayUp.addAndGet(size);
            markPayload(true, size);
            stats.targetPayload("中转", host, port, true, size);
          }
          int received = 0;
          while (received < 16) {
            UdpPending.Entry data = q.pollEntry(0, TimeUnit.NANOSECONDS);
            if (data == null) break;
            received++;
            int size = data.data.length;
            if (!paceDown.acquire(size, q.remaining(data), closed, stopped)
                || q.remaining(data) <= 0) {
              q.droppedExpired(size);
              continue;
            }
            System.arraycopy(data.data, 0, reply, header.length, size);
            packet.setLength(header.length + size);
            if (!sendReply(packet)) return;
            stats.down.addAndGet(size);
            stats.relayDown.addAndGet(size);
            markPayload(true, size);
            stats.targetPayload("中转", host, port, false, size);
          }
          if (n == 0 && received == 0) {
            if (first == null) {
              if (waitingForSpace || pending.isEmpty()) h3Signal.tryAcquire(1, TimeUnit.SECONDS);
            } else if (waitingForSpace) {
              long left = pending.remaining(first);
              if (left > 0) h3Signal.tryAcquire(left, TimeUnit.NANOSECONDS);
            }
          }
        }
      } catch (IOException failure) {
        if (id >= 0 && h3State == 0 && "h3_connect_timeout".equals(failure.getMessage())
            && !cancelled()) {
          synchronized (LocalSocks.this) {
            H3Pool.Slot<H3Lane> slot = h3.owner(lane);
            if (slot != null && networkCurrent() && lane.openTimedOut())
              laneFailed(slot, "H3 连续开流超时", "h2_h3_open_timeout");
          }
        }
        throw failure;
      } finally {
        try {
          grantCarrier = null;
          if (id >= 0) lane.remove(id);
        } finally {
          inbound = null;
          q.close();
        }
      }
    }

    final DatagramSocket socket;
    final int peer, port;
    final String host;
    final byte[] header;
    final UdpPending pending =
        new UdpPending(128, 256 * 1024, udpQueueBudget, TimeUnit.MILLISECONDS.toNanos(500), stats, false);
    // 拥塞反馈只暂停可选填充，不再对上传数据报重复限速。
    private volatile long paddingPausedUntil;
    final java.util.concurrent.atomic.AtomicLong
        queueDrops = new java.util.concurrent.atomic.AtomicLong(),
        openingDrops = new java.util.concurrent.atomic.AtomicLong();
    final AtomicBoolean stopped = new AtomicBoolean(),
        done = new AtomicBoolean(),
        accepted = new AtomicBoolean(),
        paddingEnabled = new AtomicBoolean();
    final CountDownLatch opened = new CountDownLatch(1), writerDone = new CountDownLatch(1);
    final java.util.concurrent.atomic.AtomicLong last =
        new java.util.concurrent.atomic.AtomicLong(System.nanoTime());
    final java.util.concurrent.atomic.AtomicReference<FutureTask<Void>> writer =
        new java.util.concurrent.atomic.AtomicReference<FutureTask<Void>>();
    volatile Call call;
    volatile DatagramSocket directSocket;
    volatile boolean direct, viaH3;
    private boolean trialOwner, countedH3, countedH2;

    UdpFlow(DatagramSocket socket, int peer, String host, int port, byte[] header, boolean direct) {
      this.socket = socket;
      this.peer = peer;
      this.host = host;
      this.port = port;
      this.header = header;
      this.direct = direct;
      viaH3 = !direct && !useH2Udp();
    }

    boolean offer(byte[] packet, int offset, int length) {
      if (staleNetwork || closed.get() || stopped.get() || done.get() || h3State < 0) return false;
      if (!pending.offerCopy(
          packet,
          offset,
          length,
          (!direct && !accepted.get())
              ? (viaH3 || fallback != null ? openingAge() : TimeUnit.SECONDS.toNanos(2))
              : TimeUnit.MILLISECONDS.toNanos(500))) {
        queueDrops.incrementAndGet();
        stats.queueRejected.incrementAndGet();
        if (!direct && !accepted.get()) openingDrops.incrementAndGet();
        return false;
      }
      // 排队不代表发送成功，只有实际发送或交付回复才延长映射寿命。
      // While blocked, the writer already holds its next datagram. A new enqueue
      // cannot free a native slot. Inbound traffic and cancellation still wake it.
      if (viaH3 && !waitingForSpace) signalH3();
      return true;
    }

    boolean expired() {
      DatagramSocket upstream = directSocket;
      return done.get() || stopped.get() || h3State < 0
          || (upstream != null && upstream.isClosed()) || idle();
    }

    boolean idle() {
      return System.nanoTime() - last.get() >= TimeUnit.SECONDS.toNanos(Math.min(settings.udp, 60));
    }

    private final Object replyGate = new Object();

    private boolean sendReply(DatagramPacket packet) throws IOException {
      synchronized (replyGate) {
        if (stopped.get() || closed.get() || staleNetwork || h3State < 0 || socket.isClosed())
          return false;
        socket.send(packet);
        last.set(System.nanoTime());
        return true;
      }
    }

    public void close() {
      synchronized (replyGate) {
        if (!stopped.compareAndSet(false, true)) return;
      }
      pending.close();
      H3Lane lane = openingLane;
      if (lane != null) lane.cancelOpen();
      signalH3();
      opened.countDown();
      Call c = call;
      cancelCall(c);
      DatagramSocket d = directSocket;
      if (d != null) d.close();
    }

    private void runDirect(Destination picked) throws Exception {
      String ip = picked.ip;
      final long generation = directGeneration;
      verifyDirect(ip, port, picked.name, generation);
      if (stopped.get() || closed.get()) return;
      DatagramSocket d = directSockets.udp();
      directSocket = d;
      try {
        if (stopped.get() || closed.get()) return;
        liveDirectUdp.add(d);
        directGuard(generation);
        settings.applyUdpBuffer(d);
        d.connect(InetAddress.getByName(ip), port);
        d.setSoTimeout(20);
        stats.direct.incrementAndGet();
        stats.record("UDP", host, port, "本地出站成功", "直连");
        byte[] buf = new byte[UDP_MAX + 1];
        DatagramPacket packet = new DatagramPacket(buf, buf.length);
        byte[] reply = new byte[header.length + UDP_MAX];
        System.arraycopy(header, 0, reply, 0, header.length);
        DatagramPacket replyPacket = new DatagramPacket(reply, reply.length, loop, peer);
        while (!stopped.get() && !closed.get() && !idle()) {
          directGuard(generation);
          for (int i = 0; i < 32; i++) {
            byte[] p = pending.poll();
            if (p == null) break;
            directGuard(generation);
            d.send(new DatagramPacket(p, p.length));
            stats.up.addAndGet(p.length);
            stats.directUp.addAndGet(p.length);
            stats.targetPayload("直连", host, port, true, p.length);
            last.set(System.nanoTime());
          }
          d.setSoTimeout(pending.isEmpty() ? 20 : 1);
          packet.setLength(buf.length);
          try {
            d.receive(packet);
          } catch (SocketTimeoutException e) {
            continue;
          }
          int n = packet.getLength();
          if (n > UDP_MAX) {
            stats.udpOversized.incrementAndGet();
            continue;
          }
          System.arraycopy(buf, 0, reply, header.length, n);
          replyPacket.setLength(header.length + n);
          directGuard(generation);
          if (!sendReply(replyPacket)) break;
          stats.down.addAndGet(n);
          stats.directDown.addAndGet(n);
          stats.targetPayload("直连", host, port, false, n);
        }
      } finally {
        d.close();
        liveDirectUdp.remove(d);
        directSocket = null;
      }
    }

    public void run() {
      Response response = null;
      ScheduledFuture<?> deadline = null;
      String serverFlow = "unknown";
      AuthClient selectedLane = null;
      RelayCarriers.Lease lease = null;
      long begin = System.nanoTime(), upFeedback = 0, downFeedback = 0;
      stats.udpFlows.incrementAndGet();
      try {
        if (stopped.get() || closed.get()) return;
        String hint = null;
        if (settings.quicHint
            && port == 443
            && Routing.literal(host)
            && dnsBindings.unique(host) == null) {
          byte[][] first = pending.initialPackets();
          if (first != null) hint = H3Lane.initialName(first);
        }
        Destination picked =
            selectDestination(host, port, "UDP", direct ? "direct" : "server", false, hint);
        direct = "direct".equals(picked.action);
        viaH3 = !direct && !useH2Udp();
        if (direct) {
          runDirect(picked);
          return;
        }
        if (!settings.udpRelay || udpProblem != null || picked.name != null && udpFqdnUnavailable)
          throw new RouteDenied();
        final String bound = picked.name, resolved = picked.ip;
        final RelayFrame.Open frameOpen =
            bound != null
                ? RelayFrame.Open.domain(bound, port, resolved, pinResolver(bound, resolved))
                : new RelayFrame.Open(endpoint(resolved, port));
        if (stopped.get() || closed.get()) return;
        // Only one new flow probes recovery. Existing and concurrent H2 flows stay put.
        if (viaH3 && fallback != null && handshakeProblem == null && !h3Ready()) {
          trialOwner = trial.compareAndSet(false, true);
          if (!trialOwner) viaH3 = false;
        }
        if (viaH3) {
          H3Lane lane = null;
          String nonce = null;
          try {
            synchronized (LocalSocks.this) {
              lane = sharedH3();
              reserveLane(lane);
            }
            openingLane = lane;
            try {
              nonce = lane.awaitBinding(this);
            } finally {
              openingLane = null;
            }
          } catch (IOException failure) {
            H3Lane alternate = null;
            synchronized (LocalSocks.this) {
              if (!networkCurrent() || stopped.get() || udpProblem != null
                  || failure instanceof javax.net.ssl.SSLException) throw failure;
              if (lane != null) {
                if (lane.alive() || lane.startupError() < 0) throw failure;
                startupFailed(lane);
                if (lane.startupError() == 0 || handshakeProblem != null) throw failure;
                if (h3Available) alternate = h3.alternate(lane);
              }
              releaseReservation();
              if (alternate != null) reserveLane(alternate);
              else if (fallback == null || h3Available) throw failure;
            }
            // No target grant or stream exists yet. Only retry on an already bound peer.
            if (alternate == null) viaH3 = false;
            else {
              lane = alternate;
              nonce = lane.awaitBinding(this);
            }
          } finally {
            if (trialOwner) {
              trial.set(false);
              trialOwner = false;
            }
          }
          if (viaH3) {
            synchronized (LocalSocks.this) {
              if (!networkCurrent() || h3.owner(lane) == null || !lane.ready() || lane.draining() || !h3Available)
                throw new IOException("h3_changed");
              handshakeProblem = fallback = null;
              h3RetryAfter = 0;
              if (carriers != null) carriers.requireUdp(false);
              reportMode("h3_connected");
            }
            serverFlow = "h3";
            runH3(frameOpen, lane, nonce);
            return;
          }
        }
        final byte[] key = frameOpen.key;
        RequestBody body =
            new RequestBody() {
              public MediaType contentType() {
                return BINARY;
              }

              public boolean isDuplex() {
                return true;
              }

              public boolean isOneShot() {
                return true;
              }

              public void writeTo(final BufferedSink sink) throws IOException {
                FutureTask<Void> task =
                    new FutureTask<Void>(
                        new Runnable() {
                          public void run() {
                            try {
                              opened.await();
                              if (!accepted.get() || stopped.get()) return;
                              RelayFrame.Writer frames =
                                  new RelayFrame.Writer(key, false, RelayFrame.UDP_MAX);
                              RelayAts ats = new RelayAts(settings.ats);
                              try {
                                while (!stopped.get() && !closed.get()) {
                                  UdpPending.Entry first =
                                      pending.pollEntry(250, TimeUnit.MILLISECONDS);
                                  if (first == null) {
                                    if (idle()) break;
                                    continue;
                                  }
                                  if (!paceUp.acquire(
                                      first.data.length,
                                      pending.remaining(first),
                                      closed,
                                      stopped)) {
                                    pending.droppedExpired(first.data.length);
                                    continue;
                                  }
                                  if (pending.remaining(first) <= 0) {
                                    pending.droppedExpired(first.data.length);
                                    continue;
                                  }
                                  byte[] p = first.data;
                                  long age = System.nanoTime() - first.queued;
                                  ats.observeQueue(age);
                                  long started = System.nanoTime();
                                  int count = 0, bytes = 0, overhead = 0, limit = ats.udpWriteLimit(pending, age);
                                  HealthCounters healthWrite =
                                      HealthCounters.begin(HealthCounters.H2_WRITE);
                                  try {
                                    // Drain only already queued datagrams. Each retains its own
                                    // frame;
                                    // never wait for a batch and never replay a failed write.
                                    do {
                                      int room = ats.batchBytes() - bytes - overhead - 4 - p.length;
                                      // Preserve the original batch limit; a queued datagram takes
                                      // priority.
                                      overhead +=
                                          frames.write(
                                              sink,
                                              p,
                                              p.length,
                                              !paddingEnabled.get()
                                                  || ats.paddingBusy()
                                                  || paddingPausedUntil - System.nanoTime() > 0,
                                              room);
                                      bytes += p.length;
                                      count++;
                                      if (count >= limit || stopped.get() || closed.get()) break;
                                      p =
                                          pending.pollWithin(
                                              ats.batchBytes() - bytes - overhead - 4, paceUp);
                                    } while (p != null);
                                    sink.flush();
                                  } finally {
                                    if (healthWrite != null)
                                      healthWrite.end(
                                          HealthCounters.H2_WRITE, System.nanoTime() - started);
                                  }
                                  ats.completed(
                                      count,
                                      bytes + overhead,
                                      System.nanoTime() - started,
                                      overhead - 4 * count,
                                      age);
                                  stats.frameUp.addAndGet(overhead);
                                  stats.up.addAndGet(bytes);
                                  stats.relayUp.addAndGet(bytes);
                                  markPayload(false, bytes);
                                  stats.targetPayload("中转", host, port, true, bytes);
                                  last.set(System.nanoTime());
                                }
                              } finally {
                                ats.logSummary(true);
                              }
                            } catch (Exception e) {
                              if (!stopped.get() && !closed.get())
                                Diagnostics.failure("relay", "udp_upload", e, -1);
                              close();
                            } finally {
                              try {
                                sink.close();
                              } catch (IOException ignored) {
                              }
                              writerDone.countDown();
                            }
                          }
                        },
                        null);
                if (!writer.compareAndSet(null, task)) throw new IOException("udp_duplicate_body");
                try {
                  udpWriterPool.execute(task);
                } catch (RejectedExecutionException e) {
                  writerDone.countDown();
                  throw new IOException("udp_upload_capacity", e);
                }
              }
            };
        // During failover the first H2 carrier may still be authenticating.
        if (udpProblem != null) throw new RouteDenied();
        long leaseStart = System.nanoTime();
        if (carriers != null) lease = carriers.acquireUdp(fallback != null);
        long leaseMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - leaseStart);
        if (leaseMs >= 200) Diagnostics.event("udp", "pool_wait", "slow", leaseMs);
        if (udpProblem != null) throw new RouteDenied();
        AuthClient lane = lease == null ? auth : lease.client;
        selectedLane = lane;
        final Call c =
            track(
                lane.relayCall(
                    origin, "udp", endpoint(host, port), body, frameOpen.metadata, settings.ppl));
        call = c;
        if (stopped.get()) c.cancel();
        deadline =
            handshakeTimer.schedule(
                new Runnable() {
                  public void run() {
                    c.cancel();
                  }
                },
                settings.connect,
                TimeUnit.SECONDS);
        response = c.execute();
        deadline.cancel(false);
        if (carriers != null) carriers.admission(response, "udp");
        if (response.code() != 200
            || response.protocol() != Protocol.HTTP_2
            || response.body() == null
            || !RelayFrame.VERSION.equals(response.header("x-ml-transform"))) {
          Diagnostics.event(
              "relay",
              "udp_open",
              "http_" + response.code(),
              (System.nanoTime() - begin) / 1000000L);
          stats.record(
              "UDP",
              host,
              port,
              response.code() == 422 ? "DNS 目标绑定不一致" : "服务端 HTTP " + response.code(),
              "中转失败");
          return;
        }
        boolean feedbackNegotiated = udpFeedbackMode(response);
        paddingEnabled.set(paddingMode(response, settings.ppl));
        Diagnostics.event("relay", "ppl_udp", paddingEnabled.get() ? "on" : "off", -1);
        String trace = response.header("x-ml-flow");
        if (trace != null && trace.matches("[0-9]{1,20}")) serverFlow = trace;
        Diagnostics.event(
            "relay", "udp_open", "ok_flow_" + serverFlow, (System.nanoTime() - begin) / 1000000L);
        h2Streams.incrementAndGet();
        countedH2 = true;
        stats.record("UDP", host, port, "服务端已接受", "中转成功");
        stats.forward.incrementAndGet();
        accepted.set(true);
        opened.countDown();
        DataInputStream down = new DataInputStream(response.body().byteStream());
        RelayFrame.Reader frames =
            new RelayFrame.Reader(key, true, RelayFrame.UDP_MAX, paddingEnabled.get());
        frames.feedbackEnabled = feedbackNegotiated;
        byte[] reply = new byte[header.length + UDP_MAX];
        System.arraycopy(header, 0, reply, 0, header.length);
        DatagramPacket replyPacket = new DatagramPacket(reply, reply.length, loop, peer);
        while (!stopped.get() && !closed.get()) {
          int n = frames.read(down, reply, header.length);
          if (n == RelayFrame.Reader.CONGESTION) {
            upFeedback++;
            paddingPausedUntil = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            stats.frameDown.addAndGet(frames.overhead);
            continue;
          }
          if (n == RelayFrame.Reader.DOWN_CONGESTION) {
            downFeedback++;
            stats.frameDown.addAndGet(frames.overhead);
            continue;
          }
          if (n < 0 || stopped.get() || closed.get()) break;
          replyPacket.setLength(header.length + n);
          stats.frameDown.addAndGet(frames.overhead);
          if (!paceDown.acquire(n, TimeUnit.MILLISECONDS.toNanos(500), closed, stopped)) {
            stats.udpExpired.incrementAndGet();
            stats.expiredDownBytes.addAndGet(n);
            continue;
          }
          if (stopped.get() || closed.get() || !sendReply(replyPacket)) break;
          stats.down.addAndGet(n);
          stats.relayDown.addAndGet(n);
          markPayload(false, n);
          stats.targetPayload("中转", host, port, false, n);
        }
      } catch (RouteDenied denied) {
        stats.blocked.incrementAndGet();
        stats.udpDropped.incrementAndGet();
      } catch (Exception e) {
        if (!stopped.get() && !closed.get())
          Diagnostics.failure("relay", "udp_flow_" + serverFlow, e, -1);
      } finally {
        releaseReservation();
        if (countedH3) h3Streams.decrementAndGet();
        if (countedH2) h2Streams.decrementAndGet();
        close();
        if (deadline != null) deadline.cancel(false);
        if (response != null)
          try {
            response.close();
          } catch (Exception ignored) {
          }
        Call c = call;
        if (c != null) calls.remove(c);
        FutureTask<Void> w = writer.get();
        if (w != null) {
          try {
            writerDone.await(1000, TimeUnit.MILLISECONDS);
          } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
          }
          w.cancel(true);
        }
        long stale = pending.expiredCount();
        long dropped = queueDrops.get(), opening = openingDrops.get();
        Diagnostics.udpSummary(
            serverFlow,
            dropped,
            opening,
            stale,
            pending.peakBytes(),
            pending.maxWaitMs(),
            udpQueueBudget.peak());
        if (upFeedback != 0 || downFeedback != 0)
          Diagnostics.event(
              "relay", "udp_feedback", "up_" + upFeedback + "_down_" + downFeedback, -1);
        if (selectedLane != null) selectedLane.clearRelayTrace();
        if (lease != null) lease.close();
        done.set(true);
        stats.udpFlows.decrementAndGet();
        udpFlowSlots.release();
      }
    }
  }

  private static void poolHealth(StringBuilder b, String name, ThreadPoolExecutor p) {
    b.append(' ')
        .append(name)
        .append("_active=")
        .append(p.getActiveCount())
        .append(' ')
        .append(name)
        .append("_queued=")
        .append(p.getQueue().size())
        .append(' ')
        .append(name)
        .append("_terminated=")
        .append(p.isTerminated() ? 1 : 0);
  }

  private long lastCpu, lastWall;
  private volatile Object monitorToken, deniedToken;
  private volatile long monitorNext;
  private long remoteCpu = -1, remoteWall, remoteUp, remoteDown;
  private final AtomicBoolean sampling = new AtomicBoolean();

  private static String counter(org.json.JSONObject obj, String name) {
    long value = obj.optLong(name, -1);
    return value < 0 ? "—" : Long.toString(value);
  }

  private static String flag(org.json.JSONObject obj, String name) throws Exception {
    return obj.getBoolean(name) ? "开" : "关";
  }

  // 使用现有工作队列。授权失败或旧版本停止轮询，临时错误退避。
  void updateRemote(final Object token, final long now) {
    final long attempt = stats.connectedAt;
    if (attempt <= 0 || !stats.authorizedNow()) return;
    if (token == null || token == deniedToken || closed.get() || staleNetwork) return;
    if (token == monitorToken && now < monitorNext) return;
    if (!sampling.compareAndSet(false, true)) return;
    if (token != monitorToken) remoteCpu = remoteWall = -1;
    monitorToken = token;
    monitorNext = now + 1000;
    try {
      pool.execute(
          new Runnable() {
            public void run() {
              Call call = null;
              try {
                if (token != FlowPanel.remoteViewer() || closed.get() || staleNetwork
                    || attempt != stats.connectedAt || !stats.authorizedNow()) return;
                if (!FlowStats.fresh(android.os.SystemClock.elapsedRealtime(), now, 1500))
                  throw new IOException("monitor_queue_timeout");
                call =
                    track(
                        auth.relayCall(
                            origin,
                            "status",
                            "monitor-v1",
                            RequestBody.create(new byte[0], BINARY)));
                call.timeout().timeout(3, TimeUnit.SECONDS);
                try (Response response = call.execute()) {
                  if (response.code() == 409) {
                    remoteCpu = remoteWall = -1;
                    stats.publishRemote(token, attempt, "控制通道重新认证中 · 等待重试");
                    return;
                  }
                  if (response.code() == 403 || response.code() == 401) {
                    deniedToken = token;
                    stats.publishRemote(token, attempt, "服务端未开放或本设备未获监控权限");
                    return;
                  }
                  if (response.code() != 200
                      || response.protocol() != Protocol.HTTP_2
                      || response.body() == null) throw new IOException();
                  org.json.JSONObject obj =
                      new org.json.JSONObject(ascii(limited(response.body().byteStream(), 8192)));
                  if (!FlowStats.fresh(android.os.SystemClock.elapsedRealtime(), now, 4500))
                    throw new IOException("monitor_sample_expired");
                  if (!obj.has("cpu_ms")) {
                    deniedToken = token;
                    stats.publishRemote(token, attempt, "服务端暂不支持监控");
                    return;
                  }
                  long cpu = obj.optLong("cpu_ms", -1),
                      wall = obj.optLong("uptime_ms", -1);
                  if (wall < 0) remoteCpu = remoteWall = -1;
                  String usage =
                      cpu < 0
                          ? "不可用"
                          : remoteCpu >= 0 && cpu >= remoteCpu && wall > remoteWall && wall - remoteWall < 4500
                              ? (long) (100.0 * (cpu - remoteCpu) / (wall - remoteWall)) + "%"
                              : "采样中";
                  long up = obj.getLong("up"), down = obj.getLong("down");
                  if (up < 0 || down < 0 || obj.getLong("tcp_active") < 0
                      || obj.getLong("udp_active") < 0) throw new IOException("monitor_counters");
                  long elapsed = wall - remoteWall;
                  boolean valid = FlowStats.rateReady(wall, remoteWall, 4500, up, down, remoteUp, remoteDown)
                      && (cpu < 0 || remoteCpu < 0 || cpu >= remoteCpu);
                  long upRate = valid ? (long) ((up - remoteUp) * 1000.0 / elapsed) : -1;
                  long downRate = valid ? (long) ((down - remoteDown) * 1000.0 / elapsed) : -1;
                  long rss = obj.optLong("rss_kib", -1), uptime = obj.optLong("uptime_seconds", -1);
                  String memory = rss < 0 || rss > Long.MAX_VALUE / 1024 ? "未知"
                      : FlowStats.format(rss * 1024);
                  double load = obj.optDouble("load1", -1);
                  String activity = "文件描述符  " + counter(obj, "fd")
                      + "\n运行时间  " + (uptime >= 0
                          ? android.text.format.DateUtils.formatElapsedTime(uptime) : "未知")
                      + "\n在线设备  " + counter(obj, "online_devices")
                      + "    ·    1 分钟负载  " + (load >= 0 && !Double.isInfinite(load)
                          ? String.format(Locale.ROOT, "%.2f", load) : "—");
                  long probes = obj.optLong("cache_probes", -1), hits = obj.optLong("cache_hits", -1);
                  activity += "\nDNS 缓存命中（本进程）  "
                      + LinkQuality.percent(hits, probes);
                  String totals = "累计上传  " + FlowStats.format(up)
                      + "    ·    下载  " + FlowStats.format(down);
                  String features = "H3 监听  " + flag(obj, "h3") + "    ·    UDP 中转  " + flag(obj, "udp")
                      + "\nDNS  " + flag(obj, "dns") + "    ·    自适应调度  " + flag(obj, "ats")
                      + "\n资源状态  " + (obj.getBoolean("pressure") ? "压力保护"
                          : obj.getBoolean("growth_blocked") ? "暂停扩容" : "正常");
                  String ech = obj.optString("route_ech");
                  features += "\n路由 DoH ECH · 最近握手  "
                      + ("accepted".equals(ech) ? "已接受" : "failed".equals(ech) ? "失败"
                          : "off".equals(ech) ? "未启用" : "pending".equals(ech) ? "尚未握手" : "—");
                  remoteUp = up;
                  remoteDown = down;
                  remoteCpu = cpu;
                  remoteWall = wall;
                  if (!closed.get() && !staleNetwork && stats.authorizedNow())
                    stats.publishRemote(attempt, new FlowStats.ServerSample(token, now, null, upRate, downRate,
                        usage, memory, Long.toString(obj.getLong("tcp_active")),
                        Long.toString(obj.getLong("udp_active")), activity, totals, features, serverNetwork(obj, valid)));
                }
              } catch (Exception e) {
                monitorNext = android.os.SystemClock.elapsedRealtime() + 4000;
                remoteCpu = remoteWall = -1;
                stats.publishRemote(token, attempt, "采样中断 · 4 秒后重试");
              } finally {
                if (call != null) calls.remove(call);
                auth.clearRelayTrace();
                sampling.set(false);
              }
            }
          });
    } catch (RejectedExecutionException busy) {
      remoteCpu = remoteWall = -1;
      stats.publishRemote(token, attempt, "本机任务繁忙 · 等待重试");
      sampling.set(false);
    }
  }

  private final long[] lastTcp = {-1, -1, -1};

  private String listenerStats(org.json.JSONObject obj, boolean continuous) {
    org.json.JSONObject listener = obj.optJSONObject("listener");
    String queue = listener == null ? "监听队列  暂无数据"
        : "监听端口 " + counter(listener, "port") + " · 等待接收 "
            + counter(listener, "waiting") + " / " + counter(listener, "capacity");
    org.json.JSONArray counts = obj.optJSONArray("netns_tcp");
    long[] delta = new long[3];
    boolean available = counts != null && counts.length() == 3;
    for (int i = 0; i < lastTcp.length; i++) {
      long value = counts == null ? -1 : counts.optLong(i, -1);
      if (value < 0) available = false;
      if (lastTcp[i] < 0 || value < lastTcp[i]) continuous = false;
      delta[i] = value - lastTcp[i];
      lastTcp[i] = value;
    }
    return queue + "\n网络命名空间增量 · "
        + (!available ? "暂无数据" : !continuous ? "采样中"
            : "溢出 " + delta[0] + " · 丢弃 " + delta[1] + " · SYN Cookie " + delta[2]);
  }

  private final FlowStats.H3Stages uplinkStages = new FlowStats.H3Stages();
  private final FlowStats.H3Stages downlinkStages = new FlowStats.H3Stages();

  private String serverNetwork(org.json.JSONObject obj, boolean continuous) {
    long sent = obj.optLong("tcp_sample_sent", -1), retried = obj.optLong("tcp_sample_retried", -1);
    String tcp = sent < 0 || retried < 0 ? "TCP 重传统计不可用" : "TCP 重传占比  " + LinkQuality.percent(retried, sent)
        + "\n进程累计 · 活跃业务通道采样  " + retried + " / " + sent;
    String queue = "\nH3 共享回复队列满 · 累计丢弃  " + counter(obj, "h3_queue_full");
    long queued = obj.optLong("h3_queued_bytes", -1);
    long submitted = obj.optLong("h3_submitted_bytes", -1);
    String upStages = uplinkStages.render(obj.optJSONObject("h3_up_v1"), continuous, "H3 上行至目标 UDP");
    String downStages = downlinkStages.render(obj.optJSONObject("h3_down_v1"), continuous, "H3 下行至 QUIC");
    if (!upStages.isEmpty() || !downStages.isEmpty()) {
      queue += upStages + downStages + "\n提交不代表送达 · 本地丢弃与网络判丢分列";
    } else if (obj.has("h3_submitted"))
      queue += "\nH3 下行入队  " + counter(obj, "h3_queued") + " 包 · "
          + (queued < 0 ? "—" : FlowStats.format(queued))
          + "\n提交给 QUIC  " + counter(obj, "h3_submitted") + " 包 · "
          + (submitted < 0 ? "—" : FlowStats.format(submitted)) + "（未确认送达）";
    org.json.JSONObject handshake = obj.optJSONObject("handshake_v1");
    if (handshake != null) {
      queue += "\n节点握手 · 进程累计（非当前设备）";
      for (String protocol : new String[]{"h2", "h3"}) {
        org.json.JSONObject h = handshake.optJSONObject(protocol);
        if (h == null) continue;
        queue += "\n" + protocol.toUpperCase(java.util.Locale.ROOT)
            + " 完整 " + counter(h, "full") + " · 恢复 " + counter(h, "resumed")
            + " · ECH 接受 " + counter(h, "ech") + "\n完整握手中混合组 4588 "
            + counter(h, "hybrid_full") + " · 握手后策略拒绝 " + counter(h, "policy_rejected");
      }
    }
    queue += "\n" + listenerStats(obj, continuous);
    org.json.JSONObject paths = obj.optJSONObject("paths");
    long age = obj.optLong("path_age_ms", -1);
    if (paths == null || age < 0 || age >= 3000) return tcp + queue
        + (obj.optBoolean("h3") ? "\nQUIC · 等待路径采样" : "\nQUIC · 未监听");
    return tcp + queue
        + "\n\n已绑定设备的 QUIC 路径 · 存续连接累计"
        + "\n已就绪连接  " + counter(paths, "ready") + "    承载流  " + counter(paths, "streams")
        + "\n曾出现本地异常的存续连接  " + counter(paths, "affected")
        + "\n网络判丢率  " + LinkQuality.percent(paths.optLong("lost", -1), paths.optLong("sent", -1))
        + "    PTO  " + counter(paths, "pto")
        + "\n数据报判丢 / 发送  " + counter(paths, "datagram_lost")
        + " / " + counter(paths, "datagrams")
        + "\n通道队列满  " + counter(paths, "queue_full")
        + "    发送错误  " + counter(paths, "socket_errors")
        + "\n服务端生成回复时样本年龄  " + counter(obj, "path_age_ms") + " ms";
  }

  void healthUi() {
    long cpu = android.os.Process.getElapsedCpuTime(),
        wall = android.os.SystemClock.elapsedRealtime();
    int lastUsage = lastWall > 0 && wall > lastWall && wall - lastWall < 3500 && cpu >= lastCpu
        ? (int) (100 * (cpu - lastCpu) / (wall - lastWall)) : -1;
    String usage = lastUsage < 0 ? "采样中" : lastUsage + "%";
    lastCpu = cpu;
    lastWall = wall;
    String rss = budget.rssLabel;
    try {
      stats.quality.sample(wall, auth, carriers, h3);
    } catch (RuntimeException | LinkageError unavailable) {
      stats.quality.snapshot = null;
    }
    stats.sampleTiming();
    stats.cpuPercent = lastUsage;
    Runtime vm = Runtime.getRuntime();
    stats.heapPercent = (int) (100L * (vm.totalMemory() - vm.freeMemory()) / vm.maxMemory());
    stats.localSamples++;
    stats.resources = "进程 CPU（单核基准） " + usage + "\n应用常驻内存 " + rss;
    stats.process = "H2  " + (auth.carrierReady() ? "已连接" : "恢复中")
        + "    ·    自适应调度  " + (settings.ats ? "开" : "关")
        + (carriers == null ? "" : "\n" + carriers.poolLabel()) + "\n" + budget.snapshot;
    stats.healthAssociations = resourceSlots.active(ResourceSlots.ASSOC);
    stats.healthAssocLimit = resourceSlots.capacity(ResourceSlots.ASSOC);
    stats.healthResourceUsed = resourceSlots.total();
    stats.healthResourceLimit = resourceSlots.limit();
    stats.healthAssocQuota = settings.udpAssoc;
    stats.healthQueueBytes = udpQueueBudget.used();
    stats.healthQueuePeak = udpQueueBudget.peak();
  }

  String healthSummary() {
    StringBuilder b = new StringBuilder();
    b.append(" tcp_free=")
        .append(tcpSlots.availablePermits())
        .append(" dns_query_free=")
        .append(dnsQuerySlots.availablePermits())
        .append(" dns_tcp_free=")
        .append(dnsTcpSlots.availablePermits())
        .append(" shared_resource_used=")
        .append(resourceSlots.total())
        .append(" shared_resource_limit=")
        .append(resourceSlots.limit());
    b.append(" sockets=")
        .append(sockets.size())
        .append(" datagrams=")
        .append(datagrams.size())
        .append(" calls=")
        .append(calls.size())
        .append(" dns_flights=")
        .append(dnsFlights.size())
        .append(" udp_queue_bytes=")
        .append(udpQueueBudget.used())
        .append(" udp_queue_peak=")
        .append(udpQueueBudget.peak());
    poolHealth(b, "handshake", pool);
    poolHealth(b, "tcp", tcpPool);
    poolHealth(b, "uplink", uplinkPool);
    poolHealth(b, "udp", udpPool);
    poolHealth(b, "udp_relay", udpRelayPool);
    poolHealth(b, "udp_writer", udpWriterPool);
    poolHealth(b, "udp_control", udpControlPool);
    poolHealth(b, "dns", dnsPool);
    poolHealth(b, "dns_tcp", dnsTcpPool);
    poolHealth(b, "timer", handshakeTimer);
    return b.toString();
  }

  void awaitStopped() {
    try {
      pool.awaitTermination(1, TimeUnit.SECONDS);
      tcpPool.awaitTermination(2, TimeUnit.SECONDS);
      udpPool.awaitTermination(1, TimeUnit.SECONDS);
      uplinkPool.awaitTermination(2, TimeUnit.SECONDS);
      udpRelayPool.awaitTermination(2, TimeUnit.SECONDS);
      udpWriterPool.awaitTermination(2, TimeUnit.SECONDS);
      udpControlPool.awaitTermination(1, TimeUnit.SECONDS);
      dnsPool.awaitTermination(1, TimeUnit.SECONDS);
      dnsTcpPool.awaitTermination(1, TimeUnit.SECONDS);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    }
  }

  public void close() {
    if (!closed.compareAndSet(false, true)) return;
    synchronized (this) {
      h3.closeAll();
    }
    invalidateDirect();
    dnsBindings.close();
    quiet(listener);
    for (FutureTask<byte[]> task : dnsFlights.values()) task.cancel(true);
    dnsFlights.clear();
    Call[] pendingCalls;
    DatagramSocket[] pendingDatagrams;
    Socket[] pendingSockets;
    synchronized (calls) {
      pendingCalls = calls.toArray(new Call[0]);
      calls.clear();
    }
    synchronized (datagrams) {
      pendingDatagrams = datagrams.toArray(new DatagramSocket[0]);
      datagrams.clear();
    }
    synchronized (sockets) {
      pendingSockets = sockets.toArray(new Socket[0]);
      sockets.clear();
    }
    for (Call c : pendingCalls)
      try {
        c.cancel();
      } catch (RuntimeException e) {
        Diagnostics.failure("socks", "cancel_call", e, -1);
      }
    for (DatagramSocket d : pendingDatagrams)
      try {
        d.close();
      } catch (RuntimeException e) {
        Diagnostics.failure("socks", "close_udp", e, -1);
      }
    for (Socket s : pendingSockets)
      try {
        quiet(s);
      } catch (RuntimeException e) {
        Diagnostics.failure("socks", "close_tcp", e, -1);
      }
    handshakeTimer.shutdownNow();
    pool.shutdownNow();
    tcpPool.shutdownNow();
    udpPool.shutdownNow();
    uplinkPool.shutdownNow();
    udpRelayPool.shutdownNow();
    udpWriterPool.shutdownNow();
    udpControlPool.shutdownNow();
    dnsPool.shutdownNow();
    dnsTcpPool.shutdownNow();
    Arrays.fill(testUser, (byte) 0);
    Arrays.fill(username, (byte) 0);
    Arrays.fill(password, (byte) 0);
  }
}

/** 按数据报边界排队，出队、过期和关闭时归还共享预算。 */
final class UdpPending {
  private static final int ENTRY_CHARGE = 64;

  static final class Entry {
    final byte[] data;
    final long queued = System.nanoTime(), age;

    Entry(byte[] data, long age) {
      this.data = data;
      this.age = age;
    }
  }

  private final ArrayDeque<Entry> queue = new ArrayDeque<Entry>();
  private final int maxPackets, maxBytes;
  private final long maxAge;
  private int bytes, peak;
  private long maxWait, expired;
  private final FlowStats stats;
  private final boolean inbound;
  private boolean closed;
  private final RelayAts.Budget global;

  UdpPending(int packets, int limit) {
    this(packets, limit, new RelayAts.Budget((long) limit + ENTRY_CHARGE * (long) packets));
  }

  UdpPending(int packets, int limit, RelayAts.Budget shared) {
    this(packets, limit, shared, TimeUnit.SECONDS.toNanos(2));
  }

  UdpPending(int packets, int limit, RelayAts.Budget shared, long age) {
    this(packets, limit, shared, age, null, false);
  }

  UdpPending(int packets, int limit, RelayAts.Budget shared, long age, FlowStats stats, boolean inbound) {
    this.stats = stats;
    this.inbound = inbound;
    if (packets <= 0 || limit <= 0 || shared == null || age <= 0)
      throw new IllegalArgumentException("udp_queue_limit");
    maxPackets = packets;
    maxBytes = limit;
    global = shared;
    maxAge = age;
  }

  // After admission, short-lived packets may expire before an older opening packet.
  // Track only deadlines that break FIFO expiry order; normal queues need no scan.
  private boolean unordered;
  private long nextEarly;

  private void trackDeadline(Entry previous, Entry entry) {
    if (previous == null) return;
    long deadline = entry.queued + entry.age;
    if (deadline - (previous.queued + previous.age) < 0
        && (!unordered || deadline - nextEarly < 0)) {
      nextEarly = deadline;
      unordered = true;
    }
  }

  private void expire() {
    long now = System.nanoTime();
    while (!queue.isEmpty() && now - queue.peekFirst().queued >= queue.peekFirst().age)
      discard(queue.removeFirst());
    if (queue.isEmpty()) unordered = false;
    if (!unordered || now - nextEarly < 0) return;
    unordered = false;
    Entry previous = null;
    java.util.Iterator<Entry> it = queue.iterator();
    while (it.hasNext()) {
      Entry e = it.next();
      if (now - e.queued >= e.age) {
        it.remove();
        discard(e);
      } else {
        trackDeadline(previous, e);
        previous = e;
      }
    }
  }

  private void discard(Entry e) {
    bytes -= e.data.length;
    global.release((long) e.data.length + ENTRY_CHARGE);
    droppedExpired(e.data.length);
  }

  synchronized long expiredCount() {
    return expired;
  }

  static UdpPending h3Inbound(int limit, RelayAts.Budget shared, long age, FlowStats stats) {
    return new UdpPending(limit / ENTRY_CHARGE, limit, shared, age, stats, true);
  }

  synchronized boolean offerOwned(byte[] p) {
    expire();
    if (closed
        || queue.size() >= maxPackets
        || p.length > maxBytes - bytes - (queue.size() + 1) * ENTRY_CHARGE
        || !global.acquire((long) p.length + ENTRY_CHARGE)) return false;
    boolean added = false;
    try {
      Entry entry = new Entry(p, maxAge);
      trackDeadline(queue.peekLast(), entry);
      queue.addLast(entry);
      added = true;
      bytes += p.length;
      peak = Math.max(peak, bytes);
      return true;
    } finally {
      if (!added) global.release((long) p.length + ENTRY_CHARGE);
    }
  }

  synchronized boolean offer(byte[] p) {
    return offerCopy(p, 0, p.length);
  }

  synchronized boolean offerCopy(byte[] p, int offset, int length) {
    return offerCopy(p, offset, length, maxAge);
  }

  synchronized boolean offerCopy(byte[] p, int offset, int length, long age) {
    if (age <= 0) throw new IllegalArgumentException("udp_queue_age");
    if (offset < 0 || length < 0 || offset > p.length - length)
      throw new IllegalArgumentException("udp_queue_range");
    expire();
    if (closed) return false;
    if (queue.size() >= maxPackets || length > maxBytes - bytes) return false;
    long charge = (long) length + ENTRY_CHARGE;
    if (!global.acquire(charge)) return false;
    boolean added = false;
    try {
      Entry entry = new Entry(Arrays.copyOfRange(p, offset, offset + length), age);
      trackDeadline(queue.peekLast(), entry);
      queue.addLast(entry);
      added = true;
      bytes += length;
      peak = Math.max(peak, bytes);
      notifyAll();
      return true;
    } finally {
      if (!added) global.release(charge);
    }
  }

  // 只借用尚未消费的队列内容，JNI 复制到独立工作区，不改动转发字节。
  synchronized byte[][] initialPackets() {
    expire();
    Entry first = queue.peekFirst();
    if (first == null
        || first.data.length < 1200
        || first.data.length > 2048
        || (first.data[0] & 0xf0) != 0xc0) return null;
    byte[][] packets = new byte[Math.min(4, queue.size())][];
    int n = 0;
    for (Entry e : queue) {
      if (n == packets.length) break;
      packets[n++] = e.data;
    }
    return packets;
  }

  synchronized byte[] poll() {
    return pollWithin(Integer.MAX_VALUE);
  }

  synchronized byte[] pollWithin(int limit) {
    Entry e = take(limit);
    return e == null ? null : e.data;
  }

  synchronized boolean bulkReady(int limit) {
    // Only a hint. pollWithin still verifies deadlines, pacing and byte limits.
    return queue.size() >= limit && bytes >= 16384;
  }

  synchronized byte[] pollWithin(int limit, RelayAts.Pacer pacer) {
    expire();
    Entry e = queue.peekFirst();
    if (e == null || e.data.length > limit || !pacer.tryNow(e.data.length)) return null;
    // Charge and remove exactly the same datagram even if its deadline passes here.
    Entry v = removeHead();
    if (System.nanoTime() - v.queued >= v.age) {
      droppedExpired(v.data.length);
      return null;
    }
    return v.data;
  }

  private Entry take(int limit) {
    expire();
    Entry e = queue.peekFirst();
    if (e == null || e.data.length > limit) return null;
    return removeHead();
  }

  private Entry removeHead() {
    Entry e = queue.removeFirst();
    bytes -= e.data.length;
    global.release((long) e.data.length + ENTRY_CHARGE);
    maxWait = Math.max(maxWait, System.nanoTime() - e.queued);
    return e;
  }

  long remaining(Entry e) {
    return e.age - (System.nanoTime() - e.queued);
  }

  synchronized void droppedExpired(int size) {
    expired++;
    if (stats != null) {
      stats.udpExpired.incrementAndGet();
      (inbound ? stats.expiredDownBytes : stats.expiredUpBytes).addAndGet(size);
    }
  }

  synchronized byte[] poll(long time, TimeUnit unit) throws InterruptedException {
    Entry e = pollEntry(time, unit);
    return e == null ? null : e.data;
  }

  synchronized Entry pollEntry(long time, TimeUnit unit) throws InterruptedException {
    long left = unit.toNanos(time), start = System.nanoTime();
    expire();
    while (queue.isEmpty() && !closed && left > 0) {
      TimeUnit.NANOSECONDS.timedWait(this, left);
      expire();
      left = unit.toNanos(time) - (System.nanoTime() - start);
    }
    return take(Integer.MAX_VALUE);
  }

  synchronized int peakBytes() {
    return peak;
  }

  synchronized long maxWaitMs() {
    return TimeUnit.NANOSECONDS.toMillis(maxWait);
  }

  synchronized boolean isEmpty() {
    expire();
    return queue.isEmpty();
  }

  synchronized void close() {
    if (closed) return;
    closed = true;
    global.release((long) bytes + ENTRY_CHARGE * (long) queue.size());
    queue.clear();
    bytes = 0;
    notifyAll();
  }
}

/** 短期记录 DNS 解析来源，同一地址对应多个域名时不推断唯一域名。 */
final class DnsBindings {
  private static final int MAX = 1024, NAMES = 8;
  volatile long generation;
  private final LinkedHashMap<String, LinkedHashMap<String, Long>> cache =
      new LinkedHashMap<String, LinkedHashMap<String, Long>>(16, .75f, true);

  private static final class Pin {
    final String resolver;
    final long expiry;

    Pin(String r, long e) {
      resolver = r;
      expiry = e;
    }
  }

  private final LinkedHashMap<String, Pin> pins = new LinkedHashMap<String, Pin>(16, .75f, true);

  private boolean closed;

  synchronized void close() {
    closed = true;
    pins.clear();
    cache.clear();
  }

  synchronized void pruneExpired() {
    long now = System.nanoTime();
    Iterator<Pin> sources = pins.values().iterator();
    while (sources.hasNext()) if (now - sources.next().expiry >= 0) sources.remove();
    Iterator<LinkedHashMap<String, Long>> groups = cache.values().iterator();
    while (groups.hasNext()) {
      Map<String, Long> names = groups.next();
      prune(names);
      if (names.isEmpty()) groups.remove();
    }
  }

  synchronized void rememberResolver(byte[] q, byte[] a, String resolver) {
    if (closed) return;
    try {
      if (resolver == null || !DnsReply.addressQuestion(q) || (a[3] & 15) != 0 || (a[2] & 2) != 0)
        return;
      String name = LocalSocks.dnsName(q);
      long ttl = Math.max(1, Math.min(60, DnsReply.minimumAnswerTtl(a)));
      long expiry = System.nanoTime() + TimeUnit.SECONDS.toNanos(ttl);
      for (InetAddress ip : DnsReply.addresses(q, a)) {
        String key = name + "|" + ip.getHostAddress();
        if (pins.size() >= MAX && !pins.containsKey(key))
          pins.remove(pins.keySet().iterator().next());
        pins.put(key, new Pin(resolver, expiry));
      }
    } catch (Exception ignored) {
      /* invalid data cannot create an upstream binding */
    }
  }

  synchronized String resolver(String name, String ip, String fallback) {
    String key = name + "|" + ip;
    Pin p = pins.get(key);
    if (p == null) return fallback;
    if (System.nanoTime() - p.expiry >= 0) {
      pins.remove(key);
      return fallback;
    }
    return p.resolver;
  }

  synchronized void remember(byte[] q, byte[] a) {
    if (closed) return;
    try {
      if (!DnsReply.addressQuestion(q) || (a[3] & 15) != 0 || (a[2] & 2) != 0) return;
      String name = LocalSocks.dnsName(q);
      if (!Routing.valid(name) || Routing.literal(name)) return;
      long ttl = Math.max(1, Math.min(60, DnsReply.minimumAnswerTtl(a)));
      long expiry = System.nanoTime() + TimeUnit.SECONDS.toNanos(ttl);
      for (InetAddress ip : DnsReply.addresses(q, a)) {
        String key = ip.getHostAddress();
        LinkedHashMap<String, Long> names = cache.get(key);
        if (names == null) {
          if (cache.size() >= MAX) cache.remove(cache.keySet().iterator().next());
          names = new LinkedHashMap<String, Long>();
          cache.put(key, names);
        }
        prune(names);
        if (names.size() >= NAMES && !names.containsKey(name)) {
          names.put("", expiry);
          generation++;
          continue;
        }
        if (names.put(name, expiry) == null) generation++;
      }
    } catch (Exception ignored) {
      /* invalid answers cannot create a binding */
    }
  }

  private void prune(Map<String, Long> names) {
    long now = System.nanoTime();
    Iterator<Long> it = names.values().iterator();
    while (it.hasNext()) if (now - it.next() >= 0) it.remove();
  }

  synchronized String unique(String ip) {
    Map<String, Long> n = cache.get(ip);
    if (n == null) return null;
    prune(n);
    if (n.size() != 1 || n.containsKey("")) return null;
    return n.keySet().iterator().next();
  }

  synchronized String restrict(
      String ip, int port, String action, Routing.Compiled policy, String protocol)
      throws Exception {
    Map<String, Long> n = cache.get(ip);
    if (n == null) return action;
    prune(n);
    boolean localName = false;
    for (String name : n.keySet()) {
      if (name.isEmpty()) {
        if (!"block".equals(action)) action = "server";
        continue;
      }
      String rule = policy.explicitDomainAction(name, port, protocol);
      if ("block".equals(rule)) return "block";
      if ("direct".equals(policy.domainDecision(name, 53)[0])) localName = true;
      if ("server".equals(rule) && "direct".equals(action)) action = "server";
    }
    // Do not disclose an observed local-only name to VPS just because its IP
    // resolves outside the direct rule or shares an address with a relay name.
    return localName && "server".equals(action) ? "block" : action;
  }
}
