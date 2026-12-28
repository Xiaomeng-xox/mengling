package com.example.mengling;

/** 根据相邻两次流量计数计算分流速率。 */
final class RouteRates {
  private FlowStats session;
  private long time;
  private final long[] previous = new long[4], rate = new long[4];

  void reset() {
    session = null;
    time = 0;
    java.util.Arrays.fill(rate, 0);
  }

  void sample(FlowStats f, long now) {
    long[] values = {f.relayUp.get(), f.relayDown.get(), f.directUp.get(), f.directDown.get()};
    for (int i = 0; i < 4; i++) {
      rate[i] =
          session == f && now > time
              ? Math.max(0, (long) ((values[i] - previous[i]) * 1000.0 / (now - time)))
              : 0;
      previous[i] = values[i];
    }
    session = f;
    time = now;
  }

  boolean busy(int side) {
    return side >= 0 && side < 2 && (rate[side * 2] > 0 || rate[side * 2 + 1] > 0);
  }

  String label(FlowStats f) {
    return row("中转", 0, f.relayUp.get() + f.relayDown.get())
        + "\n"
        + row("直连", 2, f.directUp.get() + f.directDown.get())
        + "\n拦截 "
        + f.blocked.get()
        + " 次 · 成功传输 0 B";
  }

  private String row(String name, int i, long total) {
    return name
        + " ↑ "
        + FlowStats.format(rate[i])
        + "/s ↓ "
        + FlowStats.format(rate[i + 1])
        + "/s\n累计 "
        + FlowStats.format(total);
  }
}
