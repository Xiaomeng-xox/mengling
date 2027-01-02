package com.example.mengling;

import java.util.concurrent.atomic.AtomicLongArray;

/** 统计诊断开启期间的耗时和次数，不保留业务内容。 */
final class HealthCounters {
  static volatile HealthCounters current;

  static synchronized void install(HealthCounters c) {
    current = c;
  }

  static synchronized HealthCounters forPanel(HealthCounters local) {
    if (current == null) current = local;
    return current;
  }

  static synchronized void uninstall(HealthCounters c) {
    if (current == c) current = null;
  }

  private final AtomicLongArray values = new AtomicLongArray(4 * 6 + 16 + 12 + 4);

  // TCP up/down, UDP up/down: completed frames, payload bytes, pad bytes, <=256, <=1500, >1500.
  static void frame(int max, boolean down, int n, int pad) {
    HealthCounters c = current;
    if (c == null) return;
    int i = (max == 32768 ? 0 : 12) + (down ? 6 : 0);
    c.values.incrementAndGet(i);
    c.values.addAndGet(i + 1, n);
    c.values.addAndGet(i + 2, pad);
    c.values.incrementAndGet(i + (n <= 256 ? 3 : n <= 1500 ? 4 : 5));
    c.values.set(52 + i / 6, 1L + (((long) n << 16) | pad));
  }

  static void batch(long nanos, long queueAge) {
    HealthCounters c = current;
    if (c == null) return;
    c.values.incrementAndGet(24);
    if (nanos >= 10000000L) c.values.incrementAndGet(25);
    if (nanos >= 250000000L) c.values.incrementAndGet(26);
    if (queueAge >= 50000000L) c.values.incrementAndGet(27);
    c.max(28, nanos / 1000000L);
    c.max(29, queueAge / 1000000L);
  }

  static void lease(long nanos, boolean success) {
    HealthCounters c = current;
    if (c == null) return;
    c.values.incrementAndGet(success ? 30 : 31);
    if (nanos >= 50000000L) c.values.incrementAndGet(32);
    c.max(33, nanos / 1000000L);
  }

  static void api(String kind) {
    HealthCounters c = current;
    if (c == null) return;
    int i =
        "tcp".equals(kind)
            ? 34
            : "udp".equals(kind)
                ? 35
                : "dns".equals(kind) || "dns-tcp".equals(kind)
                    ? 36
                    : "status".equals(kind) ? 37 : 38;
    c.values.incrementAndGet(i);
  }

  static void feedback() {
    HealthCounters c = current;
    if (c != null) c.values.incrementAndGet(39);
  }

  static final int H2_WRITE = 0, LOCAL_WRITE = 1, PACING = 2;

  static HealthCounters begin(int op) {
    HealthCounters c = current;
    if (c != null) c.values.incrementAndGet(40 + op * 4);
    return c;
  }

  void end(int op, long nanos) {
    int i = 40 + op * 4;
    values.decrementAndGet(i);
    values.incrementAndGet(i + 1);
    if (nanos >= 50000000L) values.incrementAndGet(i + 2);
    max(i + 3, nanos / 1000000L);
  }

  private void max(int i, long n) {
    long old;
    do {
      old = values.get(i);
      if (n <= old) return;
    } while (!values.compareAndSet(i, old, n));
  }

  private final AtomicLongArray connects = new AtomicLongArray(3);

  static void tcpFinished(java.io.IOException failure) {
    HealthCounters counters = current;
    if (counters == null) return;
    counters.connects.incrementAndGet(failure == null ? 0
        : failure instanceof java.net.SocketTimeoutException ? 2 : 1);
  }

  String uiTiming() {
    long timeouts = connects.get(2);
    long failed = connects.get(1) + timeouts;
    long total = connects.get(0) + failed;
    return "批处理  " + values.get(24) + " 次 · 排队至少 50 ms  " + values.get(27) + " 次"
        + "\nH2 写入峰值 "
        + values.get(43)
        + " ms · 本地写入 "
        + values.get(47)
        + " ms\n批处理排队峰值 "
        + values.get(29)
        + " ms · 租约等待 "
        + values.get(33)
        + " ms\n租约失败 "
        + values.get(31)
        + " · UDP 反馈 "
        + values.get(39)
        + " · 限速等待次数 "
        + values.get(49)
        + "\n节点 TCP 建连失败  " + failed + " / " + total + " · "
        + LinkQuality.percent(failed, total) + " · 其中超时 " + timeouts;
  }

  String summary() {
    StringBuilder b = new StringBuilder();
    String[] groups = {"tcp_up", "tcp_down", "udp_up", "udp_down"};
    String[] fields = {"frames", "payload", "pad", "small", "medium", "large"};
    for (int g = 0; g < 4; g++)
      for (int j = 0; j < 6; j++)
        b.append(' ')
            .append(groups[g])
            .append('_')
            .append(fields[j])
            .append('=')
            .append(values.get(g * 6 + j));
    String[] tail = {
      "batches",
      "write_ge10ms",
      "write_ge250ms",
      "queue_ge50ms",
      "max_write_ms",
      "max_queue_ms",
      "lease_ok",
      "lease_fail",
      "lease_ge50ms",
      "max_lease_ms",
      "api_tcp",
      "api_udp",
      "api_dns",
      "api_status",
      "api_other",
      "udp_feedback"
    };
    for (int i = 0; i < tail.length; i++)
      b.append(' ').append(tail[i]).append('=').append(values.get(24 + i));
    String[] ops = {"h2_write", "local_write", "pacing"};
    String[] opFields = {"active", "done", "ge50ms", "max_ms"};
    for (int i = 0; i < ops.length; i++)
      for (int j = 0; j < 4; j++)
        b.append(' ')
            .append(ops[i])
            .append('_')
            .append(opFields[j])
            .append('=')
            .append(values.get(40 + i * 4 + j));
    for (int i = 0; i < 4; i++) {
      long raw = values.get(52 + i);
      long n = raw == 0 ? -1 : (raw - 1) >>> 16;
      long pad = raw == 0 ? -1 : (raw - 1) & 65535;
      b.append(' ')
          .append(groups[i])
          .append("_last_payload=")
          .append(n)
          .append(' ')
          .append(groups[i])
          .append("_last_pad=")
          .append(pad)
          .append(' ')
          .append(groups[i])
          .append("_last_wire=")
          .append(raw == 0 ? -1 : 4 + n + pad);
    }
    return b.toString();
  }
}
