package com.example.mengling;

import java.net.Socket;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.Locale;

/** 汇总当前会话的网络质量，向界面提供文本和图表快照。 */
final class LinkQuality {
  private final ArrayList<Socket> sockets = new ArrayList<Socket>();
  private final Window tcp = new Window(), quic = new Window();
  private long last;
  volatile Snapshot snapshot;

  static String percent(long count, long total) {
    if (count < 0 || total <= 0 || count > total) return "—";
    if (count > 0 && count * 100.0 / total < 0.01) return "<0.01%";
    return String.format(Locale.ROOT, "%.2f%%", count * 100.0 / total);
  }

  static String ms(long micros) {
    return micros <= 0 ? "—" : String.format(Locale.ROOT, "%.1f ms", micros / 1000.0);
  }

  void clear() {
    snapshot = null;
    last = 0;
    sockets.clear();
    tcp.reset();
    quic.reset();
  }

  void sample(long now, AuthClient auth, RelayCarriers pool, H3Pool<H3Lane> h3) {
    if (now <= last || now - last > 3000) {
      tcp.reset();
      quic.reset();
    }
    last = now;
    sockets.clear();
    Socket control = auth == null ? null : auth.qualitySocket();
    if (control != null) sockets.add(control);
    if (pool != null) pool.qualitySockets(sockets);
    tcp.begin();
    for (Socket socket : sockets) tcp.add(socket, H3Lane.tcpQuality(socket));
    sockets.clear();
    quic.begin();
    for (H3Pool.Slot<H3Lane> slot : h3.slots()) {
      H3Lane lane = slot.lane;
      if (lane != null) quic.add(lane, lane.quality());
    }
    snapshot = new Snapshot(tcp.finish(now, false), quic.finish(now, true));
  }

  static final class Snapshot {
    final Reading tcp, quic;
    Snapshot(Reading t, Reading q) { tcp = t; quic = q; }
  }

  static final class Reading {
    final String rtt, variation, ratio, info;
    final long[] history;
    final boolean active;
    Reading(String r, String v, String p, String i, long[] h, boolean a) {
      rtt = r; variation = v; ratio = p; info = i; history = h; active = a;
    }
  }

  static final class Window {
    private final long[] at = new long[60], sent = new long[60], lost = new long[60],
        delay = new long[60], change = new long[60], changes = new long[60];
    private IdentityHashMap<Object, long[]> prior = new IdentityHashMap<Object, long[]>(),
        current = new IdentityHashMap<Object, long[]>();
    private int index, overlap, initial;
    private long cwnd, pending, mtu, datagrams, sum, active, delta, retries, diff, pairs;

    void reset() {
      java.util.Arrays.fill(at, 0);
      prior.clear();
      current.clear();
      index = 0;
    }

    void begin() {
      current.clear();
      overlap = initial = 0;
      cwnd = pending = mtu = datagrams = sum = active = delta = retries = diff = pairs = 0;
    }

    void add(Object id, long[] v) {
      if (v == null || v[0] <= 0) return;
      current.put(id, v);
      cwnd += v[4];
      pending += v[5];
      if (v[6] > 0 && (mtu == 0 || v[6] < mtu)) mtu = v[6];
      datagrams += v[7];
      long[] p = prior.get(id);
      if (p == null || v[1] < p[1] || v[2] < p[2] || v[3] < p[3]) {
        initial++;
        return;
      }
      overlap++;
      delta += v[1] - p[1];
      retries += v[2] - p[2];
      if (v[1] != p[1] || v[3] != p[3]) {
        sum += v[0];
        active++;
        diff += Math.abs(v[0] - p[0]);
        pairs++;
      }
    }

    Reading finish(long now, boolean h3) {
      if (overlap == 0) java.util.Arrays.fill(at, 0);
      IdentityHashMap<Object, long[]> tmp = prior;
      prior = current;
      current = tmp;
      current.clear();
      at[index] = now;
      sent[index] = delta;
      lost[index] = retries;
      delay[index] = active == 0 ? 0 : sum / active;
      change[index] = diff;
      changes[index] = pairs;
      long latest = delay[index];
      index = (index + 1) % at.length;
      long n = 0, l = 0, min = Long.MAX_VALUE, max = 0, variation = 0, count = 0;
      long[] history = new long[60];
      for (int i = 0; i < at.length; i++) {
        int j = (index + i) % at.length;
        if (at[j] == 0 || now - at[j] >= 60000) continue;
        history[i] = delay[j];
        if (now - at[j] >= 30000) continue;
        n += sent[j];
        l += lost[j];
        variation += change[j];
        count += changes[j];
        if (delay[j] > 0) {
          min = Math.min(min, delay[j]);
          max = Math.max(max, delay[j]);
        }
      }
      String idle = prior.isEmpty() ? "—" : initial > 0 ? "采样中" : "空闲";
      String ratio = n == 0 ? (l > 0 ? "—" : idle) : percent(l, n);
      String jitter = count < 2 ? "—" : String.format(Locale.ROOT, "%.1f ms", variation / (1000.0 * count));
      String info = prior.isEmpty() ? "暂无可用通道样本"
          : "往返延迟  " + (latest == 0 ? idle : ms(latest))
          + "\n近 30 秒范围  " + (max == 0 ? "—" : ms(min) + " 至 " + ms(max))
          + "\n延迟波动  " + jitter
          + (h3 ? "\n判丢 / 发送包  " : "\n重传 / 发送数据段  ") + l + " / " + n
          + (h3 ? "\n拥塞窗口合计  " + FlowStats.format(cwnd) + "    PTO  " + pending
              + "\n最小路径 MTU  " + mtu + " B    已发数据报  " + datagrams
              : "\n采样通道  " + prior.size() + "    未确认段  " + pending
              + "\n拥塞窗口合计  " + cwnd + " 段");
      return new Reading(latest == 0 ? idle : ms(latest), jitter, ratio, info, history, latest > 0);
    }
  }
}
