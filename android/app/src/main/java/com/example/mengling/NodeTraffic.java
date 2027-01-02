package com.example.mengling;

import android.content.Context;
import android.content.SharedPreferences;

/** 按本地节点 ID 保存上下行累计值，不记录访问目标。 */
final class NodeTraffic {
  private static volatile NodeTraffic active, last;
  final String id;
  final FlowStats stats = new FlowStats();
  private final SharedPreferences prefs;
  private final long baseUp, baseDown;
  private volatile boolean finished, started;

  NodeTraffic(Context ctx, String node) {
    if (node == null || !node.matches("[0-9a-fA-F-]{36}"))
      throw new IllegalArgumentException("node_id");
    id = node;
    prefs = prefs(ctx);
    baseUp = prefs.getLong(id + "_up", 0);
    baseDown = prefs.getLong(id + "_down", 0);
  }

  private static SharedPreferences prefs(Context c) {
    return c.getSharedPreferences("ml_traffic_204", Context.MODE_PRIVATE);
  }

  void start() {
    started = true;
    active = this;
    last = this;
    FlowStats.publish(stats);
  }

  private static long total(long a, long b) {
    return a > Long.MAX_VALUE - b ? Long.MAX_VALUE : a + b;
  }

  synchronized void checkpoint() {
    if (started && !finished)
      prefs
          .edit()
          .putLong(id + "_up", total(baseUp, stats.up.get()))
          .putLong(id + "_down", total(baseDown, stats.down.get()))
          .apply();
  }

  // 保存最后一次流量快照，结束后忽略迟到的检查点。
  synchronized void finish() {
    if (finished) return;
    checkpoint();
    stats.endCapture();
    stats.authorizationDeadline = Long.MIN_VALUE;
    stats.egress = "未连接";
    finished = true;
    if (active == this) active = null;
  }

  static String activeId() {
    NodeTraffic n = active;
    return n == null ? null : n.id;
  }

  static String lastId() {
    NodeTraffic n = last;
    return n == null ? null : n.id;
  }

  static String label(Context c, String id) {
    NodeTraffic n = active;
    long u, d;
    if (n != null && id.equals(n.id)) {
      u = total(n.baseUp, n.stats.up.get());
      d = total(n.baseDown, n.stats.down.get());
    } else {
      SharedPreferences p = prefs(c);
      u = p.getLong(id + "_up", 0);
      d = p.getLong(id + "_down", 0);
    }
    return "累计 ↑ " + FlowStats.format(u) + "    ↓ " + FlowStats.format(d);
  }
}
