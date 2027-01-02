package com.example.mengling;

/** 根据相邻两次流量计数计算分流速率。 */
final class RouteRates {
  private FlowStats session;
  private long time, connectedAt;
  private boolean valid;
  private final long[] previous = new long[4], rate = new long[4];

  void reset() {
    session = null;
    valid = false;
    time = 0;
    java.util.Arrays.fill(rate, 0);
  }

  void sample(FlowStats f, long now) {
    long[] values = {f.relayUp.get(), f.relayDown.get(), f.directUp.get(), f.directDown.get()};
    long start = f.connectedAt;
    valid = start > 0 && start == connectedAt && session == f
        && FlowStats.rateReady(now, time, 2500, values[0], values[1], previous[0], previous[1])
        && FlowStats.rateReady(now, time, 2500, values[2], values[3], previous[2], previous[3]);
    connectedAt = start;
    for (int i = 0; i < 4; i++) {
      rate[i] =
          valid
              ? (long) ((values[i] - previous[i]) * 1000.0 / (now - time))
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
    if (!valid) return "速率采样中";
    return row("中转", 0, f.relayUp.get() + f.relayDown.get())
        + "\n"
        + row("直连", 2, f.directUp.get() + f.directDown.get())
        + "\n拦截 "
        + f.blocked.get()
        + " 次";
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
