package com.example.mengling;

import android.content.Context;
import android.content.SharedPreferences;
import java.io.IOException;
import java.io.InputStream;

/** 读取本次 VPN 会话的配置，修改在重新连接后生效。 */
final class VpnSettings {
  static final String DNS = "vpn_dns_v21",
      MTU = "vpn_mtu_v21",
      MAX = "vpn_max_v21",
      TCP = "vpn_tcp_v21",
      UDP = "vpn_udp_v21";
  static final String DEFAULT_DNS = "1.1.1.1";
  static final String H2_UDP = "udp_h2_explicit_v1";
  static final String DUAL_H3 = "udp_h3_dual_v1";
  static final String ADAPTIVE_H3 = "udp_h3_adaptive_v1";
  boolean adaptiveH3, dualH3, h2Udp, sniffing, routeOnly, quicHint;
  int domainStrategy;
  static final String IPV6 = "vpn_ipv6_206",
      UDP_RELAY = "vpn_udp_relay_206",
      TFO = "hev_tfo_206",
      PIPELINE = "hev_pipeline_206",
      TCP_BUF = "hev_tcp_buf_206",
      UDP_BUF = "hev_udp_buf_206",
      UDP_COPY = "hev_udp_copy_206",
      STACK = "hev_stack_206",
      CONNECT = "hev_connect_206",
      UDP_NEW = "hev_udp_new_206";
  final String dns;
  final int mtu, max, tcp, udp;
  static final String ATS = "relay_ats_2082", PPL = "relay_ppl_20905";
  static final int DEFAULT_TCP_BUFFER = 65536,
      DEFAULT_UDP_BUFFER = 0,
      DEFAULT_UDP_COPIES = 16,
      DEFAULT_STACK = 131072;
  final boolean ipv6, udpRelay, tfo, pipeline, ats, ppl;
  final int tcpBuffer, udpBuffer, udpCopies, stack, connect, udpNew;
  static final String TARGET_UP = "relay_target_up_mbps", TARGET_DOWN = "relay_target_down_mbps";
  final int targetUp, targetDown;
  static final String UDP_ASSOC = "udp_assoc_limit",
      UDP_FLOW = "udp_flow_limit",
      UDP_PER = "udp_per_assoc_limit";
  static final int DEFAULT_ASSOC = 0, DEFAULT_FLOW = 0, DEFAULT_PER = 0;
  final int udpAssoc, udpFlow, udpPer;

  VpnSettings(String d, int m, int n, int t, int u) {
    this(
        d,
        m,
        n,
        t,
        u,
        false,
        false,
        false,
        false,
        DEFAULT_TCP_BUFFER,
        DEFAULT_UDP_BUFFER,
        DEFAULT_UDP_COPIES,
        DEFAULT_STACK,
        15,
        10);
  }

  VpnSettings(
      String d,
      int m,
      int n,
      int t,
      int u,
      boolean v6,
      boolean ur,
      boolean fast,
      boolean pipe,
      int tb,
      int ub,
      int uc,
      int st,
      int ct,
      int un) {
    this(d, m, n, t, u, v6, ur, fast, pipe, tb, ub, uc, st, ct, un, false);
  }

  VpnSettings(
      String d,
      int m,
      int n,
      int t,
      int u,
      boolean v6,
      boolean ur,
      boolean fast,
      boolean pipe,
      int tb,
      int ub,
      int uc,
      int st,
      int ct,
      int un,
      boolean atsEnabled) {
    this(d, m, n, t, u, v6, ur, fast, pipe, tb, ub, uc, st, ct, un, atsEnabled, true);
  }

  VpnSettings(
      String d,
      int m,
      int n,
      int t,
      int u,
      boolean v6,
      boolean ur,
      boolean fast,
      boolean pipe,
      int tb,
      int ub,
      int uc,
      int st,
      int ct,
      int un,
      boolean atsEnabled,
      boolean pplEnabled) {
    this(d, m, n, t, u, v6, ur, fast, pipe, tb, ub, uc, st, ct, un, atsEnabled, pplEnabled, 0, 0);
  }

  VpnSettings(
      String d,
      int m,
      int n,
      int t,
      int u,
      boolean v6,
      boolean ur,
      boolean fast,
      boolean pipe,
      int tb,
      int ub,
      int uc,
      int st,
      int ct,
      int un,
      boolean atsEnabled,
      boolean pplEnabled,
      int up,
      int down) {
    this(
        d,
        m,
        n,
        t,
        u,
        v6,
        ur,
        fast,
        pipe,
        tb,
        ub,
        uc,
        st,
        ct,
        un,
        atsEnabled,
        pplEnabled,
        up,
        down,
        DEFAULT_ASSOC,
        DEFAULT_FLOW,
        DEFAULT_PER);
  }

  VpnSettings(
      String d,
      int m,
      int n,
      int t,
      int u,
      boolean v6,
      boolean ur,
      boolean fast,
      boolean pipe,
      int tb,
      int ub,
      int uc,
      int st,
      int ct,
      int un,
      boolean atsEnabled,
      boolean pplEnabled,
      int up,
      int down,
      int assoc,
      int flow,
      int per) {
    if (assoc < 0
        || assoc > 4096
        || flow < 0
        || flow > 4096
        || per < 0
        || per > 4096
        || (flow > 0 && per > flow)) throw new IllegalArgumentException("udp_capacity_range");
    udpAssoc = assoc;
    udpFlow = flow;
    udpPer = per;
    if (up < 0 || up > 10000 || down < 0 || down > 10000)
      throw new IllegalArgumentException("target_mbps_range");
    targetUp = up;
    targetDown = down;
    if (!VpnPolicy.publicIPv4(VpnPacket.ipv4(d))) throw new IllegalArgumentException("dns_ipv4");
    if (m < 1280
        || m > 1500
        || n < 0
        || (n > 0 && n < 4)
        || n > 4096
        || t < 30
        || t > 180
        || u < 15
        || u > 120) throw new IllegalArgumentException("vpn_range");
    if (tb < 4096
        || tb > 65536
        || (ub != 0 && ub < 65536)
        || uc < 2
        || uc > 16
        || st < 86016
        || st > 262144
        || ct < 5
        || ct > 30
        || un < 5
        || un > 30) throw new IllegalArgumentException("hev_range");
    dns = d;
    mtu = m;
    max = n;
    tcp = t;
    udp = u;
    ipv6 = v6;
    udpRelay = ur;
    tfo = fast;
    pipeline = pipe;
    tcpBuffer = tb;
    udpBuffer = ub;
    udpCopies = uc;
    stack = st;
    connect = ct;
    udpNew = un;
    ats = atsEnabled;
    ppl = pplEnabled;
  }

  // Migrate the old factory default once; preserve other explicit values.
  // 0 disables the optional quota. Legacy factory values are indistinguishable from
  // explicit identical values, so migrate those values only; retain other choices.
  static int sessionLimit(SharedPreferences p) {
    int n = p.getInt(MAX, 0);
    return !p.getBoolean("vpn_capacity_20926", false) && (n == 12 || n == 128) ? 0 : n;
  }

  static int assocLimit(SharedPreferences p) {
    int n = p.getInt(UDP_ASSOC, 0);
    return !p.getBoolean("vpn_capacity_20926", false) && n == 128 ? 0 : n;
  }

  static int flowLimit(SharedPreferences p) {
    int n = p.getInt(UDP_FLOW, 0);
    return !p.getBoolean("vpn_capacity_20926", false) && n == 96 ? 0 : n;
  }

  // Separate implementation resource envelope, not a protocol requirement.
  // Blocking workers currently consume native thread stacks as well as Java memory.
  void applyUdpBuffer(java.net.DatagramSocket socket) {
    if (udpBuffer == 0) return;
    try {
      socket.setReceiveBufferSize(udpBuffer);
      socket.setSendBufferSize(udpBuffer);
      Diagnostics.event(
          "udp",
          "socket_buffer",
          "requested_"
              + udpBuffer
              + "_receive_"
              + socket.getReceiveBufferSize()
              + "_send_"
              + socket.getSendBufferSize(),
          -1);
    } catch (java.net.SocketException unavailable) {
      Diagnostics.failure("udp", "buffer", unavailable, -1);
    }
  }

  // Session envelope for both the blocking workers and protected physical sockets.
  // Sample on the existing control loop. Admission only reads the last published limits.
  static final class Budget {
    final int maximum, files;
    final long heap;
    private final android.app.ActivityManager manager;
    private final android.app.ActivityManager.MemoryInfo memory =
        new android.app.ActivityManager.MemoryInfo();
    volatile int work, ordinary, transport, quicSpare;
    volatile boolean constrained;
    volatile String snapshot = "", rssLabel = "待采样";
    private long next;
    private int lastThreads;

    Budget(Context context) {
      manager = context == null ? null :
          (android.app.ActivityManager) context.getSystemService(Context.ACTIVITY_SERVICE);
      heap = Runtime.getRuntime().maxMemory();
      files = fileLimit();
      maximum = envelope(heap, files);
      work = ordinary = maximum;
      transport = maximum + 16;
      sample(0, 0, 0);
    }

    static int envelope(long bytes, int fds) {
      // Never infer free native stacks from the Java heap alone. Unknown FD limits
      // use the more conservative memory estimate until the next session.
      long byMemory = bytes / (fds > 0 ? 384L * 1024 : 1024L * 1024);
      long byFiles = fds > 0 ? (fds - Math.max(32, fds / 16)) / 2L : byMemory;
      return (int) Math.max(16, Math.min(Math.min(byFiles, byMemory), Integer.MAX_VALUE / 4));
    }

    private static int fileLimit() {
      try (java.io.BufferedReader in = new java.io.BufferedReader(
          new java.io.FileReader("/proc/self/limits"))) {
        String line;
        while ((line = in.readLine()) != null) {
          if (line.startsWith("Max open files")) {
            String soft = line.substring("Max open files".length()).trim().split("\\s+")[0];
            return (int) Math.min(Integer.MAX_VALUE, Long.parseLong(soft));
          }
        }
      } catch (IOException | RuntimeException unavailable) {
        // Some Android builds restrict procfs.
      }
      return -1;
    }

    static int target(int maximum, int active, int spare, long heapFree, long heap,
        int threads, boolean low, boolean queueBusy) {
      int result = Math.min(maximum, active + Math.max(0, spare / 2));
      long room = Math.max(0, heapFree - heap / 8);
      result = (int) Math.min(result, active + room / (384 * 1024L));
      // Account for pre-existing process threads and idle workers awaiting retirement.
      if (threads > 0) result = Math.min(result, active + Math.max(0, maximum - threads / 2));
      if (low || heapFree < heap / 8 || queueBusy)
        result = Math.min(result, Math.max(16, active + Math.max(2, active / 16)));
      return Math.max(0, result);
    }

    void sample(int active, int tracked, long queued) {
      long now = android.os.SystemClock.elapsedRealtime();
      if (next > now) return;
      Runtime runtime = Runtime.getRuntime();
      long free = heap - (runtime.totalMemory() - runtime.freeMemory());
      int fds = -1, threads = 0;
      long rss = 0;
      boolean low = false;
      try {
        String[] list = new java.io.File("/proc/self/fd").list();
        if (list != null) fds = list.length;
        try (java.io.BufferedReader in = new java.io.BufferedReader(
            new java.io.FileReader("/proc/self/status"))) {
          String line;
          while ((line = in.readLine()) != null) {
            if (line.startsWith("VmRSS:")) rss = Long.parseLong(line.trim().split("\\s+")[1]) * 1024;
            if (line.startsWith("Threads:")) threads = Integer.parseInt(line.substring(8).trim());
          }
        }
      } catch (IOException | RuntimeException unavailable) {}
      long nativeBytes = android.os.Debug.getNativeHeapAllocatedSize();
      if (manager != null) {
        try {
          manager.getMemoryInfo(memory);
          low = memory.lowMemory || memory.availMem <= memory.threshold
              || (memory.availMem < memory.threshold * 2 && Math.max(nativeBytes, rss) > heap);
        } catch (RuntimeException unavailable) {}
      }
      int spare = files > 0 && fds >= 0 ? Math.max(0, files - fds - Math.max(16, files / 32))
          : Math.max(0, maximum * 2 - tracked);
      int desired = target(maximum, active, spare, free, heap, threads, low, queued > heap / 24);
      // A pressure event never evicts admitted work. Reopen gradually on recovery.
      work = Math.max(active, Math.min(desired, work + Math.max(8, maximum / 8)));
      int headroom = Math.min(spare, Math.max(0, work - active) * 2 + 8);
      ordinary = Math.min(work, tracked + Math.max(0, headroom - 8));
      transport = Math.min(maximum + 16, tracked + Math.min(spare, headroom + 8));
      rssLabel = rss > 0 ? FlowStats.format(rss) : "不可用";
      snapshot = "线程 " + (threads == 0 ? "未知" : threads)
          + " · 文件描述符 " + (fds < 0 ? "未知" : String.valueOf(fds))
          + (files > 0 ? " / " + files : "") + "\n受保护套接字 " + tracked
          + " · 原生堆 " + FlowStats.format(nativeBytes);
      constrained = low || desired < maximum * 3 / 4;
      // Each additional UDP driver owns a protected socket and a duplicated descriptor.
      quicSpare = constrained ? 0 : Math.min(spare / 2, Math.max(0, desired - active));
      boolean busy = constrained || work < desired
          || threads > lastThreads + 16 || active > maximum / 2;
      next = now + (busy ? 1000 : 3000);
      lastThreads = threads;
    }

    boolean permits(int tracked, boolean priority) {
      return tracked < (priority ? transport : ordinary);
    }
  }

  static int effectiveLimit(int quota, int ceiling) {
    return quota == 0 ? ceiling : Math.min(quota, ceiling);
  }

  static VpnSettings read(SharedPreferences p) {
    VpnSettings cfg =
        new VpnSettings(
            p.getString(DNS, DEFAULT_DNS),
            p.getInt(MTU, 1500),
            sessionLimit(p),
            p.getInt(TCP, 180),
            p.getInt(UDP, 60),
            p.getBoolean(IPV6, false),
            p.getBoolean(UDP_RELAY, false),
            p.getBoolean(TFO, false),
            p.getBoolean(PIPELINE, false),
            p.getInt(TCP_BUF, DEFAULT_TCP_BUFFER),
            p.getInt(UDP_BUF, DEFAULT_UDP_BUFFER),
            p.getInt(UDP_COPY, DEFAULT_UDP_COPIES),
            p.getInt(STACK, DEFAULT_STACK),
            p.getInt(CONNECT, 15),
            p.getInt(UDP_NEW, 10),
            p.getBoolean(ATS, false),
            p.getBoolean(PPL, true),
            p.getInt(TARGET_UP, 0),
            p.getInt(TARGET_DOWN, 0),
            assocLimit(p),
            flowLimit(p),
            p.getInt(UDP_PER, DEFAULT_PER));
    cfg.sniffing = p.getBoolean("sniffing", true);
    cfg.domainStrategy = Math.max(0, Math.min(2, p.getInt("domainStrategy", 0)));
    cfg.routeOnly = p.getBoolean("routeOnly", true);
    cfg.quicHint = cfg.sniffing && p.getBoolean("quicHint", false);
    cfg.h2Udp = p.getBoolean(H2_UDP, false);
    cfg.dualH3 = cfg.udpRelay && !cfg.h2Udp && p.getBoolean(DUAL_H3, false);
    cfg.adaptiveH3 = cfg.dualH3 && p.getBoolean(ADAPTIVE_H3, false);
    return cfg;
  }

  static void initGeo(Context context) {
    final android.content.res.AssetManager a = context.getApplicationContext().getAssets();
    GeoData.init(
        new GeoData.Source() {
          public InputStream open(String name) throws IOException {
            return a.open(name, android.content.res.AssetManager.ACCESS_STREAMING);
          }
        });
  }
}
