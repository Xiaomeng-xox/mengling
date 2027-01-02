package com.example.mengling;

import android.app.ActivityManager;
import android.content.Context;
import android.os.Build;
import android.os.PowerManager;
import android.os.SystemClock;

/** 观察会话阶段和心跳，只报告停滞，不触发重连。 */
final class HealthMonitor implements AutoCloseable {
  static final String PREF = "internal_health_v1";
  private final Context app;
  private final Thread control;
  private final HealthCounters counters = new HealthCounters();
  private volatile boolean closed;
  private volatile String phase = "worker_enter";
  private volatile long last = SystemClock.uptimeMillis();
  private volatile long limit = 60000;
  private long nextSample;
  private int attempts, windowAttempts;
  private long windowStart;
  private final Thread watcher;

  HealthMonitor(Context context, Thread owner) {
    app = context.getApplicationContext();
    control = owner;
    watcher =
        new Thread(
            new Runnable() {
              public void run() {
                watch();
              }
            },
            "ML-Health-Watch");
    watcher.setDaemon(true);
  }

  void start() {
    HealthCounters.install(counters);
    Diagnostics.health("capture", " state=1");
    watcher.start();
  }

  void phase(String name, long threshold) {
    last = SystemClock.uptimeMillis();
    limit = threshold;
    phase = name;
    Diagnostics.health(name, " phase_enter=1");
  }

  void beat() {
    last = SystemClock.uptimeMillis();
  }

  void attempt() {
    attempts++;
    long now = SystemClock.uptimeMillis();
    if (windowAttempts == 0 || now - windowStart >= 60000) {
      windowStart = now;
      windowAttempts = 0;
    }
    windowAttempts++;
    Diagnostics.health("attempt", " count=" + attempts + " window_count=" + windowAttempts);
    if (windowAttempts == 5)
      Diagnostics.health(
          "suspected_retry_burst",
          " attempts=" + windowAttempts + " window_ms=" + (now - windowStart));
  }

  // Called only on VPN control thread, at most once per five seconds. A separate watchdog sees a
  // blocked sampler.
  void sample(
      FlowStats f,
      LocalSocks s,
      RelayCarriers lanes,
      long epoch,
      android.net.ConnectivityManager cm,
      android.net.Network network) {
    long now = SystemClock.uptimeMillis();
    if (now < nextSample) return;
    nextSample = now + 5000;
    Runtime rt = Runtime.getRuntime();
    Diagnostics.health(
        "traffic",
        " epoch="
            + epoch
            + " up="
            + f.up.get()
            + " down="
            + f.down.get()
            + " relay_up="
            + f.relayUp.get()
            + " relay_down="
            + f.relayDown.get()
            + " direct_up="
            + f.directUp.get()
            + " direct_down="
            + f.directDown.get()
            + " blocked="
            + f.blocked.get()
            + " tcp="
            + f.active.get()
            + " udp="
            + f.udpFlows.get()
            + " dns_ok="
            + f.dnsOk.get()
            + " dns_fail="
            + f.dnsFail.get()
            + " dns_ms="
            + f.dnsMs.get()
            + " udp_drop="
            + f.udpDropped.get()
            + " udp_expired="
            + f.udpExpired.get()
            + " udp_malformed="
            + f.udpMalformed.get()
            + " udp_oversize="
            + f.udpOversized.get()
            + " rejected="
            + f.rejected.get()
            + " heap="
            + (rt.totalMemory() - rt.freeMemory()));
    String frames = counters.summary();
    f.healthTiming = counters.uiTiming();
    f.healthDetail =
        "采样阶段："
            + phase
            + "\n"
            + frames
            + (s == null ? "" : "\n" + s.healthSummary())
            + (lanes == null ? "" : "\n" + lanes.healthSummary());
    f.healthDetailAt = SystemClock.elapsedRealtime();
    Diagnostics.health("frames", frames);
    if (s != null) Diagnostics.health("socks", s.healthSummary());
    if (lanes != null) Diagnostics.health("lanes", lanes.healthSummary());
    android.net.NetworkCapabilities caps =
        cm == null || network == null ? null : cm.getNetworkCapabilities(network);
    Diagnostics.health(
        "network",
        " known="
            + (caps == null ? 0 : 1)
            + " wifi="
            + (caps == null
                ? -1
                : caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) ? 1 : 0)
            + " cellular="
            + (caps == null
                ? -1
                : caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) ? 1 : 0)
            + " validated="
            + (caps == null
                ? -1
                : caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                    ? 1
                    : 0)
            + " unmetered="
            + (caps == null
                ? -1
                : caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
                    ? 1
                    : 0));
  }

  void cleanup(LocalSocks s, boolean nativeUnsafe, int protectedCount) {
    Diagnostics.health(
        "cleanup_result",
        " native_stop_unconfirmed="
            + (nativeUnsafe ? 1 : 0)
            + " protected_tracked="
            + protectedCount
            + (s == null ? "" : s.healthSummary()));
  }

  private void watch() {
    boolean alarm = false;
    String alarmPhase = "";
    long nextOs = 0;
    while (!closed) {
      try {
        Thread.sleep(5000);
      } catch (InterruptedException e) {
        return;
      }
      if (closed) return;
      long now = SystemClock.uptimeMillis();
      String p = phase;
      long observed = last;
      long age = Math.max(0, now - observed);
      long threshold = limit;
      if (threshold > 0 && age >= threshold && observed == last && p.equals(phase)) {
        if (!alarm || !p.equals(alarmPhase)) {
          alarm = true;
          alarmPhase = p;
          Diagnostics.healthStall(p, age, control);
        }
      } else if (alarm) {
        alarm = false;
        Diagnostics.health("watch_recovered", " age_ms=" + age);
      }
      if (now >= nextOs) {
        nextOs = now + 15000;
        try {
          PowerManager power = (PowerManager) app.getSystemService(Context.POWER_SERVICE);
          ActivityManager am = (ActivityManager) app.getSystemService(Context.ACTIVITY_SERVICE);
          int restricted =
              Build.VERSION.SDK_INT >= 28 && am != null
                  ? (am.isBackgroundRestricted() ? 1 : 0)
                  : -1;
          Diagnostics.health(
              "android",
              " background_restricted="
                  + restricted
                  + " idle="
                  + (power == null ? -1 : power.isDeviceIdleMode() ? 1 : 0)
                  + " interactive="
                  + (power == null ? -1 : power.isInteractive() ? 1 : 0)
                  + " battery_exempt="
                  + (power == null
                      ? -1
                      : power.isIgnoringBatteryOptimizations(app.getPackageName()) ? 1 : 0)
                  + " phase_age_ms="
                  + age);
        } catch (RuntimeException e) {
          Diagnostics.failure("health", "android_probe", e, -1);
        }
      }
    }
  }

  public void close() {
    closed = true;
    HealthCounters.uninstall(counters);
    watcher.interrupt();
    Diagnostics.health("capture", " state=0");
  }
}
