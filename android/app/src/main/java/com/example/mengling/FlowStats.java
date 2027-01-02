package com.example.mengling;

import java.util.ArrayDeque;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.concurrent.atomic.AtomicLong;

/** 累计本次会话流量，按需在内存中保留近期分流记录。 */
final class FlowStats {
  private static final String[] UNITS = {"B", "KB", "MB", "GB", "TB", "PB"};
  private static volatile FlowStats latest = new FlowStats();

  static FlowStats latest() {
    return latest;
  }

  static void publish(FlowStats s) {
    latest = s;
  }

  final AtomicLong up = new AtomicLong(),
      down = new AtomicLong(),
      active = new AtomicLong(),
      udpActive = new AtomicLong(),
      forward = new AtomicLong(),
      blocked = new AtomicLong(),
      rejected = new AtomicLong(),
      dnsOk = new AtomicLong(),
      dnsFail = new AtomicLong(),
      dnsMs = new AtomicLong();
  final AtomicLong handshakeRejected = new AtomicLong(),
      tcpRejected = new AtomicLong(),
      dnsRejected = new AtomicLong(),
      udpRejected = new AtomicLong(),
      udpFlows = new AtomicLong(),
      udpDropped = new AtomicLong(),
      udpMalformed = new AtomicLong(),
      udpOversized = new AtomicLong(),
      udpExpired = new AtomicLong();
  final AtomicLong frameUp = new AtomicLong(), frameDown = new AtomicLong();
  final AtomicLong direct = new AtomicLong(),
      directUp = new AtomicLong(),
      directDown = new AtomicLong();
  volatile String egress = "待检测";
  volatile long connectedAt, statusAt, healthDetailAt;
  volatile Quota quota;

  static final class Quota {
    final String label;
    final int percent;

    Quota(String label, int percent) {
      this.label = label;
      this.percent = percent;
    }
  }

  static boolean fresh(long now, long at, long limit) {
    return at > 0 && now >= at && now - at < limit;
  }

  static boolean rateReady(long now, long last, long limit, long up, long down,
      long previousUp, long previousDown) {
    return now > last && fresh(now, last, limit) && previousUp >= 0 && previousDown >= 0
        && up >= previousUp && down >= previousDown;
  }

  boolean authorizedNow() {
    long end = authorizationDeadline;
    return end == Long.MAX_VALUE || (end != Long.MIN_VALUE && authorizationNow() - end < 0);
  }

  final AtomicLong queueRejected = new AtomicLong(), fallbackCount = new AtomicLong();
  final LinkQuality quality = new LinkQuality();
  private HealthCounters panelCounters;

  void sampleTiming() {
    if (panelCounters == null) panelCounters = new HealthCounters();
    healthTiming = HealthCounters.forPanel(panelCounters).uiTiming();
  }

  void stopSampling() {
    if (panelCounters != null) HealthCounters.uninstall(panelCounters);
    panelCounters = null;
    healthUiAt = 0;
    quality.clear();
  }
  volatile int cpuPercent = -1, heapPercent = -1;
  volatile String resources = "正在采样";

  void quotas(org.json.JSONArray rows) {
    if (rows == null) {
      quota = null;
      return;
    }
    try {
      StringBuilder b = new StringBuilder();
      int most = -1;
      for (int i = 0; i < rows.length(); i++) {
        org.json.JSONObject row = rows.getJSONObject(i);
        long cap = row.getLong("cap"),
            used = row.getLong("used"),
            left = row.getLong("left"),
            reset = row.getLong("reset");
        String scope = row.getString("scope");
        if (!("total".equals(scope) || "device".equals(scope))
            || cap <= 0 || used < 0 || left != Math.max(0L, cap - used)
            || reset < 0 || reset > Long.MAX_VALUE / 1000) {
          quota = null;
          return;
        }
        most = Math.max(most, (int) Math.min(100, 100.0 * used / cap));
        if (i > 0) b.append("\n");
        b.append("total".equals(scope) ? "服务器总配额" : "本设备配额")
            .append(left == 0 ? " · 可分配配额已耗尽" : "")
            .append("\n已预留 ")
            .append(format(used))
            .append(" / ")
            .append(format(cap))
            .append(" · 剩余 ")
            .append(format(left));
        if (reset == 0) b.append("\n授权期内不自动重置");
        else {
          java.text.SimpleDateFormat date =
              new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm", java.util.Locale.ROOT);
          date.setTimeZone(java.util.TimeZone.getTimeZone("UTC"));
          b.append("\n重置 ").append(date.format(new java.util.Date(reset * 1000))).append(" UTC");
        }
      }
      quota = new Quota(rows.length() == 0 ? "流量不限制" : b.toString(), most);
    } catch (org.json.JSONException invalid) {
      quota = null;
    }
  }

  volatile String process = "等待本机采样";
  volatile long localSamples;
  // 每个阶段依次记录包数和有效载荷字节数。排队和长等待是过程指标。
  static final class H3Stages {
    private static final String[] KEYS = {
      "received", "queued", "submitted", "full", "oversized",
      "closed", "failed", "filtered", "pending", "late"
    };
    private static final String[] LABELS = {
      "收到", "入队", "提交", "队列满或忙", "超长",
      "通道关闭", "提交失败", "策略或限额", "在途", "出队等待 ≥ 500 ms"
    };
    private long[] previous;

    String render(org.json.JSONObject sample, boolean continuous, String title) {
      if (sample == null) {
        previous = null;
        return "";
      }
      long[] v = new long[22];
      for (int i = 0; i < KEYS.length; i++) {
        org.json.JSONArray pair = sample.optJSONArray(KEYS[i]);
        if (pair == null || pair.length() != 2) {
          previous = null;
          return "\n" + title + " · 样本不完整";
        }
        v[2 * i] = pair.optLong(0, -1);
        v[2 * i + 1] = pair.optLong(1, -1);
      }
      v[20] = sample.optLong("wait_us", -1);
      v[21] = sample.optLong("dequeued", -1);
      return summary(v, continuous, title);
    }

    String summary(long[] v, boolean continuous, String title) {
      long[] old = continuous ? previous : null;
      previous = null;
      if (v.length != 22) return "\n" + title + " · 样本不完整";
      for (int i = 0; i < v.length; i++) {
        if (v[i] < 0) return "\n" + title + " · 样本不完整";
        if (old != null && i != 16 && i != 17 && v[i] < old[i]) old = null;
      }
      // 无锁计数器可能跨越两次更新。整组不平时不据此推断丢包。
      for (int unit = 0; unit < 2; unit++) {
        long left = v[unit];
        for (int i = 4 + unit; i < 18; i += 2) {
          if (v[i] > left) return "\n" + title + " · 等待一致样本";
          left -= v[i];
        }
        if (left != 0 || v[2 + unit] > v[unit] || v[18 + unit] > v[2 + unit])
          return "\n" + title + " · 等待一致样本";
      }
      previous = v;
      StringBuilder b = new StringBuilder("\n\n").append(title).append(" · 进程累计");
      for (int i = 0; i < LABELS.length; i++) {
        if (i == 8) b.append("\n当前");
        else b.append('\n');
        b.append(LABELS[i]).append("  ").append(v[2 * i]).append(" 包 · ")
            .append(format(v[2 * i + 1]));
      }
      if (old != null) {
        long lost = (v[0] - old[0]) - (v[4] - old[4]) - (v[16] - old[16]);
        long bytes = (v[1] - old[1]) - (v[5] - old[5]) - (v[17] - old[17]);
        b.append("\n本段本地丢弃  ").append(lost).append(" 包 · ").append(format(bytes));
        long count = v[21] - old[21];
        if (count > 0)
          b.append("\n本段平均排队  ").append((v[20] - old[20]) / count).append(" μs");
      }
      return b.toString();
    }
  }

  final AtomicLong expiredUpBytes = new AtomicLong(), expiredDownBytes = new AtomicLong();

  static final class ServerSample {
    final Object owner;
    final long at;
    final String error, cpu, memory, tcp, udp, activity, totals, features, network;
    final long up, down;

    ServerSample(Object owner, long at, String error, long up, long down, String cpu, String memory,
        String tcp, String udp, String activity, String totals, String features, String network) {
      this.owner = owner;
      this.at = at;
      this.error = error;
      this.up = up;
      this.down = down;
      this.cpu = cpu;
      this.memory = memory;
      this.tcp = tcp;
      this.udp = udp;
      this.activity = activity;
      this.totals = totals;
      this.features = features;
      this.network = network;
    }
  }

  volatile ServerSample remote;

  synchronized void resetRemote() {
    remote = null;
  }

  void publishRemote(Object token, long attempt, String error) {
    publishRemote(attempt, new ServerSample(token, android.os.SystemClock.elapsedRealtime(),
        error, -1, -1, "", "", "", "", "", "", "", ""));
  }

  synchronized void publishRemote(long attempt, ServerSample sample) {
    if (attempt > 0 && attempt == connectedAt && sample.owner == FlowPanel.remoteViewer()
        && MengVpnService.panelConnected(this) && authorizedNow()) {
      remote = sample;
      FlowPanel.sampleReady(sample.owner);
    }
  }

  volatile String healthDetail = "尚未采样 · 可在诊断日志开启内部健康监控";
  volatile long healthUiAt, offPanelSamples;
  volatile int healthAssociations = -1,
      healthAssocLimit = 64,
      healthAssocQuota = 0,
      healthResourceUsed = 0,
      healthResourceLimit = 0;
  volatile long healthQueueBytes = -1, healthQueuePeak = -1;
  volatile String healthTiming = "未开启详细采样";
  volatile long authorizationDeadline = Long.MIN_VALUE;

  // Keep the server's remaining lifetime conservative across suspend and slow probes.
  static long authorizationNow() {
    return android.os.SystemClock.elapsedRealtimeNanos();
  }

  void authorization(String seconds, long requestStart) {
    try {
      long n = Long.parseLong(seconds);
      authorizationDeadline =
          n == -1
              ? Long.MAX_VALUE
              : n >= 0 && n <= 31536000 ? requestStart + n * 1000000000L : Long.MIN_VALUE;
    } catch (Exception e) {
      authorizationDeadline = Long.MIN_VALUE;
    }
  }

  String authorizationLabel() {
    long deadline = authorizationDeadline;
    if (deadline == Long.MAX_VALUE) return "永久授权";
    if (deadline == Long.MIN_VALUE) return "授权期限未知";
    long n = Math.max(0, (deadline - authorizationNow()) / 1000000000L);
    if (n == 0) return "授权到期 / 等待服务端确认";
    return String.format(
        java.util.Locale.ROOT,
        "%d 天 %02d:%02d:%02d",
        n / 86400,
        n / 3600 % 24,
        n / 60 % 60,
        n % 60);
  }

  final AtomicLong relayUp = new AtomicLong(), relayDown = new AtomicLong();
  private boolean capture, ended;
  private volatile boolean overlayCapture;
  private final LinkedHashMap<String, long[]> targetBytes =
      new LinkedHashMap<String, long[]>(16, .75f, true);

  synchronized void overlayCapture(boolean on) {
    overlayCapture = on && !ended;
    if (!overlayCapture) {
      targetBytes.clear();
      overlayBlocks.clear();
    }
  }

  // 结束会话采集并清除临时目标记录。
  synchronized void endCapture() {
    ended = true;
    capture = false;
    overlayCapture = false;
    targetBytes.clear();
    overlayBlocks.clear();
    recent.clear();
    hints.clear();
  }

  private final ArrayDeque<String> overlayBlocks = new ArrayDeque<String>();
  private final ArrayDeque<String> recent = new ArrayDeque<String>();
  private final LinkedHashMap<String, Hint> hints = new LinkedHashMap<String, Hint>();

  private static final class Hint {
    final String name;
    final long until;

    Hint(String n, long t) {
      name = n;
      until = t;
    }
  }

  synchronized void capture(boolean on) {
    capture = on && !ended;
    if (!capture) {
      recent.clear();
      hints.clear();
    }
  }

  synchronized void dnsReply(String name, byte[] reply) {
    if (!capture) return;
    try {
      DnsReply.rememberA(reply, name, this);
    } catch (Exception ignored) {
    }
  }

  synchronized void remember(String ip, String name, long ttl) {
    if (!capture || ttl <= 0) return;
    long now = System.nanoTime();
    Hint old = hints.get(ip);
    if (old != null && old.until > now && !old.name.equals(name)) name = "多域名关联";
    hints.remove(ip);
    hints.put(ip, new Hint(name, now + Math.min(60, ttl) * 1000000000L));
    while (hints.size() > 128) {
      Iterator<String> it = hints.keySet().iterator();
      it.next();
      it.remove();
    }
  }

  synchronized void record(String kind, String host, int port, String rule, String action) {
    boolean blockedTarget = overlayCapture && "拦截".equals(action);
    if (!capture && !blockedTarget) return;
    String line = kind
            + " · "
            + action
            + " · "
            + rule
            + "\n"
            + (host.indexOf(':') >= 0 ? "[" + host + "]" : host)
            + ":"
            + port;
    if (blockedTarget) {
      overlayBlocks.addFirst(line);
      if (overlayBlocks.size() > 12) overlayBlocks.removeLast();
    }
    if (capture) {
      Hint h = hints.get(host);
      if (h != null && h.until > System.nanoTime()) line += "（DNS参考：" + h.name + "）";
      recent.addFirst(line);
      if (recent.size() > 128) recent.removeLast();
    }
  }

  void targetPayload(String action, String host, int port, boolean upload, long bytes) {
    if (!overlayCapture || bytes <= 0) return;
    synchronized (this) {
      if (!overlayCapture) return;
      String key = action + " · " + host + ":" + port;
      long[] v = targetBytes.get(key);
      if (v == null) {
        v = new long[2];
        targetBytes.put(key, v);
      }
      v[upload ? 0 : 1] += bytes;
      while (targetBytes.size() > 128) {
        Iterator<String> it = targetBytes.keySet().iterator();
        it.next();
        it.remove();
      }
    }
  }

  synchronized String overlayHistory() {
    StringBuilder b = new StringBuilder();
    int n = 0;
    java.util.ArrayList<String> keys = new java.util.ArrayList<String>(targetBytes.keySet());
    for (int i = keys.size() - 1; i >= 0 && n < 8; i--, n++) {
      String key = keys.get(i);
      long[] v = targetBytes.get(key);
      if (b.length() > 0) b.append("\n\n");
      b.append(key).append("\n↑ ").append(format(v[0])).append(" ↓ ").append(format(v[1]));
    }
    for (String line : overlayBlocks) {
      if (n++ >= 12) break;
      if (b.length() > 0) b.append("\n\n");
      b.append(line);
    }
    return b.length() == 0 ? "等待新路由记录…" : b.toString();
  }

  synchronized int hintCount() {
    long now = System.nanoTime();
    Iterator<Hint> it = hints.values().iterator();
    while (it.hasNext()) if (it.next().until <= now) it.remove();
    return hints.size();
  }

  synchronized String history() {
    return history("全部", "");
  }

  synchronized String history(String filter, String query) {
    if (!capture) return "实时目标记录已关闭";
    StringBuilder b = new StringBuilder();
    for (String line : recent) {
      if (!"全部".equals(filter)
          && !("DNS".equals(filter)
              ? line.startsWith("DNS ·")
              : (line.contains(" · " + filter + " ·")
                  || line.contains(" · " + filter + "成功 ·")
                  || line.contains(" · " + filter + "失败 ·")
                  || line.contains(" · " + filter + "计划 ·")))) continue;
      if (!line.toLowerCase(java.util.Locale.ROOT)
          .contains(query.toLowerCase(java.util.Locale.ROOT))) continue;
      if (b.length() > 0) b.append("\n\n");
      b.append(line);
    }
    return b.length() == 0 ? "等待新连接…" : b.toString();
  }

  void capacity(String stage) {
    if (stage.startsWith("handshake")) handshakeRejected.incrementAndGet();
    else if (stage.startsWith("tcp")) tcpRejected.incrementAndGet();
    else if (stage.startsWith("udp")) udpRejected.incrementAndGet();
    else dnsRejected.incrementAndGet();
  }

  volatile String route = "尚无", queryProbe = "";
  private String dns = "尚无";
  private long dnsAt;

  synchronized void dnsResult(String result, long millis) {
    dns = result;
    dnsMs.set(millis);
    dnsAt = android.os.SystemClock.elapsedRealtime();
  }

  synchronized String lastDns(long now) {
    if (dnsAt == 0 || dnsAt < connectedAt) return "暂无样本";
    return dns + " · " + dnsMs.get() + " ms · " + Math.max(0, now - dnsAt) / 1000 + " 秒前";
  }

  String decision(Routing.Compiled p, String host, int port, String kind) throws Exception {
    String[] d =
        Routing.literal(host) ? p.decision(host, port, kind) : p.domainDecision(host, port, kind);
    route =
        kind
            + " · "
            + d[1]
            + " · "
            + ("server".equals(d[0]) ? "中转" : "direct".equals(d[0]) ? "直连" : "拦截");
    record(
        kind,
        host,
        port,
        d[1],
        "server".equals(d[0]) ? "中转计划" : "direct".equals(d[0]) ? "直连计划" : "拦截");
    return d[0];
  }

  static String format(long bytes) {
    if (bytes < 1024) return Math.max(0, bytes) + " B";
    double n = bytes;
    int i = 0;
    while (n >= 1024 && i < UNITS.length - 1) {
      n /= 1024;
      i++;
    }
    return String.format(
        java.util.Locale.ROOT, n >= 100 ? "%.0f %s" : n >= 10 ? "%.1f %s" : "%.2f %s", n, UNITS[i]);
  }

  String summary() {
    return "活跃 TCP："
        + active.get()
        + " · UDP/DNS 关联："
        + udpActive.get()
        + "\n累计中转："
        + forward.get()
        + " · 直连："
        + direct.get()
        + " · 拦截："
        + blocked.get()
        + " · 容量拒绝："
        + rejected.get()
        + "\n容量细分：握手 "
        + handshakeRejected.get()
        + " · TCP "
        + tcpRejected.get()
        + " · DNS/关联 "
        + dnsRejected.get()
        + " · UDP "
        + udpRejected.get()
        + "\nUDP 活跃流："
        + udpFlows.get()
        + " · 本地未转发："
        + udpDropped.get()
        + " · 格式/来源拒绝："
        + udpMalformed.get()
        + " · 超长："
        + udpOversized.get()
        + " · 过期："
        + udpExpired.get()
        + "\n上传："
        + format(up.get())
        + " · 下载："
        + format(down.get())
        + "\n内层帧额外开销：↑ "
        + format(frameUp.get())
        + " · ↓ "
        + format(frameDown.get())
        + "\nDNS 成功："
        + dnsOk.get()
        + " · 失败："
        + dnsFail.get()
        + "\n最近路由："
        + route
        + "\n最近 DNS："
        + lastDns(android.os.SystemClock.elapsedRealtime());
  }
}
