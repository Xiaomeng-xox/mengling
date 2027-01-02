package com.example.mengling;

import android.app.ActivityManager;
import android.app.ApplicationExitInfo;
import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/** 记录本地诊断事件，事件名只用预定义标识，不写入用户请求。 */
final class Diagnostics {
  private static final int ROTATE_BYTES = 48 * 1024;
  private static final int PREVIEW_LINES = 250;
  private static final int CRITICAL_BYTES = 512 * 1024, CRITICAL_FILES = 4;
  private static final AtomicInteger CRITICAL_LOST = new AtomicInteger();
  private static final int HEALTH_BYTES = 512 * 1024;
  private static final AtomicInteger HEALTH_LOST = new AtomicInteger();
  private static final long STALL_MS = 2500;
  private static final String APP_PREFIX = "com.example.mengling.";
  private static final AtomicInteger LOST = new AtomicInteger();
  private static final AtomicInteger CRASH_ACTIVE = new AtomicInteger();
  private static final class UiThread {
    static final Handler MAIN = new Handler(Looper.getMainLooper());
  }
  private static final ThreadPoolExecutor DISK =
      new ThreadPoolExecutor(
          1,
          1,
          0,
          TimeUnit.MILLISECONDS,
          new ArrayBlockingQueue<Runnable>(96),
          new ThreadFactory() {
            @Override
            public Thread newThread(Runnable r) {
              Thread worker = new Thread(r, "ML-Diagnostics");
              worker.setDaemon(true);
              return worker;
            }
          });
  private static volatile File privateDir;
  private static final AtomicLong BEAT = new AtomicLong();
  private static volatile boolean foreground;
  private static volatile long watchGeneration;

  private Diagnostics() {}

  static synchronized void init(final Context context) {
    if (privateDir != null) return;
    final Context app = context.getApplicationContext();
    privateDir = new File(app.getNoBackupFilesDir(), "ml-diagnostics");
    final Thread.UncaughtExceptionHandler previous = Thread.getDefaultUncaughtExceptionHandler();
    if (previous != null) {
      Thread.setDefaultUncaughtExceptionHandler(
          new Thread.UncaughtExceptionHandler() {
            @Override
            public void uncaughtException(Thread thread, Throwable error) {
              try {
                if (CRASH_ACTIVE.compareAndSet(0, 1) && !(error instanceof OutOfMemoryError)) {
                  // Separate bounded slot: never block waiting on the ordinary writer's queue.
                  final File dir = privateDir;
                  if (dir.isDirectory() || dir.mkdirs()) {
                    File tmp = new File(dir, "fatal.tmp");
                    writeBytes(
                        tmp,
                        format("process", "uncaught", kind(error), -1, exceptionFrames(error)),
                        false);
                    replace(tmp, new File(dir, "fatal.log"));
                  }
                }
              } catch (Throwable ignored) {
                // Reporting must never prevent normal Android crash handling.
              } finally {
                previous.uncaughtException(thread, error);
              }
            }
          });
    }
    AuthClient.observe(
        new AuthClient.Observer() {
          @Override
          public void trace(
              String stage, String step, String result, Throwable error, long elapsed) {
            if (error == null) event(stage, step, result, elapsed);
            else failure(stage, step, error, elapsed);
          }
        });
    execute(
        new Runnable() {
          @Override
          public void run() {
            File dir = privateDir;
            if (!dir.isDirectory() && !dir.mkdirs()) return;
            String boot = format("process", "boot", "sdk_" + Build.VERSION.SDK_INT, -1, "");
            appendCritical(boot);
            append(boot, false);
            if (Build.VERSION.SDK_INT >= 30) ExitHistory.read(app);
          }
        });
  }

  @android.annotation.TargetApi(30)
  private static class ExitHistory {
    static void read(Context app) {
      try {
        ActivityManager manager = (ActivityManager) app.getSystemService(Context.ACTIVITY_SERVICE);
        if (manager == null) return;
        SharedPreferences marks = app.getSharedPreferences("ml_diag_exit", Context.MODE_PRIVATE);
        long last = marks.getLong("cursor", 0), newest = last;
        List<ApplicationExitInfo> recent = manager.getHistoricalProcessExitReasons(null, 0, 5);
        for (int i = recent.size() - 1; i >= 0; i--) {
          ApplicationExitInfo exit = recent.get(i);
          long stamp = exit.getTimestamp();
          if (stamp <= last) continue;
          newest = Math.max(newest, stamp);
          String type;
          switch (exit.getReason()) {
            case ApplicationExitInfo.REASON_ANR:
              type = "os_anr";
              break;
            case ApplicationExitInfo.REASON_CRASH:
              type = "os_java_crash";
              break;
            case ApplicationExitInfo.REASON_CRASH_NATIVE:
              type = "os_native_crash";
              break;
            case ApplicationExitInfo.REASON_LOW_MEMORY:
              type = "os_low_memory";
              break;
            default:
              type = "os_reason_" + exit.getReason();
              break;
          }
          String record = formatAt(stamp, "process", "previous_exit", type, -1, "");
          appendCritical(record);
          append(record, false);
        }
        if (newest > last) marks.edit().putLong("cursor", newest).apply();
      } catch (RuntimeException ignored) {
      }
    }
  }

  // Call only from the UI thread. No samples while this Activity is stopped.
  static void foreground(boolean on) {
    foreground = on;
    if (!on) {
      ++watchGeneration;
      return;
    }
    final long generation = ++watchGeneration;
    final Thread thread = Looper.getMainLooper().getThread();
    BEAT.set(SystemClock.uptimeMillis());
    final AtomicBoolean pending = new AtomicBoolean();
    Thread checker =
        new Thread(
            new Runnable() {
              @Override
              public void run() {
                boolean reported = false;
                while (foreground && generation == watchGeneration) {
                  if (pending.compareAndSet(false, true)) {
                    if (!UiThread.MAIN.post(
                        new Runnable() {
                          @Override
                          public void run() {
                            if (generation == watchGeneration) BEAT.set(SystemClock.uptimeMillis());
                            pending.set(false);
                          }
                        })) pending.set(false);
                  }
                  if (!sleepForProbe() || !foreground || generation != watchGeneration) return;
                  long age = SystemClock.uptimeMillis() - BEAT.get();
                  if (age >= STALL_MS && !reported) {
                    final File dir = privateDir;
                    if (dir != null)
                      enqueue(
                          format(
                              "ui",
                              "main_thread",
                              "suspected_stall",
                              age,
                              frames(thread.getStackTrace())),
                          true);
                    reported = true;
                  } else if (reported && age < STALL_MS) {
                    event("ui", "main_thread", "recovered", age);
                    reported = false;
                  }
                }
              }
            },
            "ML-UI-Stall");
    checker.setDaemon(true);
    checker.start();
  }

  private static boolean sleepForProbe() {
    try {
      Thread.sleep(1000);
      return true;
    } catch (InterruptedException stop) {
      Thread.currentThread().interrupt();
      return false;
    }
  }

  static long mark() {
    return System.nanoTime();
  }

  static long since(long mark) {
    return (System.nanoTime() - mark) / 1000000L;
  }

  static void geo(String event, String phase, String source, String network, int bytes, long ms) {
    if (privateDir == null) return;
    String fields = " phase=" + token(phase) + " source=" + token(source)
        + " network=" + token(network) + " bytes=" + Math.max(0, bytes);
    enqueue(format("vpn", "route_preflight", event, ms, fields), true);
  }

  static void event(String component, String stage, String outcome, long elapsedMs) {
    if (privateDir != null)
      enqueue(
          format(component, stage, outcome, elapsedMs, ""),
          important(component, stage, outcome, elapsedMs));
  }

  static void failure(String component, String stage, Throwable error, long elapsedMs) {
    if (privateDir != null) enqueue(format(component, stage, kind(error), elapsedMs, ""), true);
  }

  static String kind(Throwable error) {
    if (error instanceof java.net.UnknownHostException) return "dns_failed";
    if (error instanceof java.net.SocketTimeoutException) return "timeout";
    // Classify only allowlisted causes; never write raw exception messages or addresses.
    Throwable cause = error;
    for (int i = 0; cause != null && i < 8; i++) {
      String m = cause.getMessage();
      if ("tls_hybrid_policy_failed".equals(m)) return "tls_hybrid_policy_failed";
      if (cause instanceof java.net.NoRouteToHostException) return "network_unreachable";
      if (cause instanceof java.net.SocketException && m != null) {
        String lower = m.toLowerCase(java.util.Locale.ROOT);
        if (lower.contains("econnrefused") || lower.contains("connection refused"))
          return "connect_refused";
        if (lower.contains("enetunreach")
            || lower.contains("ehostunreach")
            || lower.contains("network is unreachable")
            || lower.contains("no route to host")) return "network_unreachable";
        if (lower.contains("etimedout") || lower.contains("timed out")) return "timeout";
      }
      if (cause.getCause() == cause) break;
      cause = cause.getCause();
    }
    if (error instanceof java.net.ConnectException) return "connect_failed";
    if (error instanceof javax.net.ssl.SSLPeerUnverifiedException) return "peer_unverified";
    if (error instanceof javax.net.ssl.SSLHandshakeException) return "tls_handshake_failed";
    if (error instanceof javax.net.ssl.SSLException) return "tls_failed";
    if (error instanceof java.net.ProtocolException) return "protocol_error";
    if (error instanceof java.io.InterruptedIOException || error instanceof InterruptedException)
      return "interrupted";
    if (error instanceof java.io.EOFException) return "eof";
    if (error instanceof LocalSocks.RelayDenied) return "relay_denied";
    if (error instanceof AuthClient.AuthDenied) return "auth_denied";
    if (error instanceof AuthClient.ServerIdentityMismatch) return "server_identity_mismatch";
    if (error instanceof AuthClient.RegistrationRejected) {
      AuthClient.RegistrationRejected r = (AuthClient.RegistrationRejected) error;
      return RegistrationIssue.stage(r.proof) + "_http_" + r.code;
    }
    if (error instanceof java.io.IOException) {
      String m = error.getMessage();
      if ("dns_overloaded".equals(m) || "h3_control_unavailable".equals(m)) return m;
      if ("local_doh_cooldown".equals(m)) return "local_doh_cooldown";
      if ("local_doh_unavailable".equals(m)) return "local_doh_unavailable";
      if ("relay_carrier_draining".equals(m) || "tcp_open_timeout".equals(m)
          || "h3_stream_limit".equals(m) || "h3_stream_blocked".equals(m)
          || "h3_open_cancelled".equals(m)) return m;
      if ("relay_carrier_changed".equals(m)) return "carrier_changed";
      if ("udp_carrier_unavailable".equals(m)) return "udp_carrier_unavailable";
      if ("udp_frame_size".equals(m)) return "udp_frame_size";
      if ("frame_size".equals(m)
          || "frame_padding_budget".equals(m)
          || "frame_offset".equals(m)
          || "frame_receive_padding_rate".equals(m)
          || "frame_receive_padding_capacity".equals(m)
          || "relay_frame_mismatch".equals(m)) return m;
      if (error instanceof okhttp3.internal.http2.ConnectionShutdownException)
        return "h2_carrier_shutdown";
      if ("udp_upload_capacity".equals(m)) return "udp_upload_capacity";
      if ("auth_proof_rejected".equals(m)) return "auth_proof_rejected";
      if ("relay_status".equals(m)) return "relay_status_http";
      if ("relay_xor_mismatch".equals(m)) return "relay_transform_mismatch";
      if (m != null) {
        String lower = m.toLowerCase(java.util.Locale.ROOT);
        if (lower.contains("refused_stream")) return "h2_refused_stream";
        if (lower.contains("stream was reset") || lower.contains("stream reset"))
          return "h2_stream_reset";
        if (lower.contains("connection shutdown") || lower.contains("goaway"))
          return "h2_carrier_shutdown";
        if (lower.contains("broken pipe")) return "broken_pipe";
        if (lower.contains("connection reset")) return "connection_reset";
        if (lower.contains("canceled") || lower.contains("cancelled")) return "cancelled";
      }
      return "io_error";
    }
    if (error instanceof SecurityException) return "security_error";
    if (error instanceof ClassNotFoundException) return "native_class_missing";
    if (error instanceof NoSuchMethodException) return "native_method_missing";
    if (error instanceof UnsatisfiedLinkError) {
      String m = error.getMessage();
      if (m != null) {
        if (m.contains("No implementation found") || m.contains("JNI_ERR"))
          return "native_jni_mismatch";
        if (m.contains("wrong ELF") || m.contains("ELFCLASS") || m.contains("unexpected e_machine"))
          return "native_abi_mismatch";
        if (m.contains("cannot locate symbol")) return "native_symbol_missing";
        if (m.contains("not found")) return "native_library_missing";
      }
      return "native_link_failed";
    }
    if (error instanceof NoClassDefFoundError) return "native_class_definition_failed";
    if (error instanceof LinkageError) return "native_linkage_error";
    if (error instanceof OutOfMemoryError) return "out_of_memory";
    if (error instanceof IllegalArgumentException) return "invalid_argument";
    if (error instanceof IllegalStateException) return "invalid_state";
    return error instanceof Error ? "fatal_error" : "unexpected_error";
  }

  static void exception(String component, String stage, Throwable error) {
    if (privateDir != null)
      enqueue(format(component, stage, kind(error), -1, exceptionFrames(error)), true);
  }

  private static boolean trustedFrame(String cls) {
    return cls.startsWith(APP_PREFIX)
        || cls.startsWith("java.")
        || cls.startsWith("javax.")
        || cls.startsWith("android.")
        || cls.startsWith("androidx.")
        || cls.startsWith("okhttp3.")
        || cls.startsWith("okio.")
        || cls.startsWith("hev.htproxy.")
        || cls.startsWith("dalvik.")
        || cls.startsWith("com.android.");
  }

  private static String safeClass(String cls) {
    if (!trustedFrame(cls) || cls.length() > 160) return "external";
    for (String part : cls.split("\\.")) if (safeFrame(part) == null) return "external";
    return cls.startsWith(APP_PREFIX) ? cls.substring(APP_PREFIX.length()) : cls;
  }

  private static String exceptionFrames(Throwable error) {
    StringBuilder b = new StringBuilder();
    Throwable cur = error;
    for (int cause = 0; cur != null && cause < 3; cause++) {
      b.append(" type=").append(safeClass(cur.getClass().getName()));
      int count = 0;
      for (StackTraceElement frame : cur.getStackTrace()) {
        String cls = safeClass(frame.getClassName()), method = safeFrame(frame.getMethodName());
        if ("external".equals(cls) || method == null) continue;
        b.append(" frame=")
            .append(cls)
            .append('.')
            .append(method)
            .append(':')
            .append(Math.max(0, frame.getLineNumber()));
        if (++count >= 16 || b.length() > 3500) break;
      }
      if (b.length() > 3500) break;
      cur = cur.getCause();
    }
    return b.toString();
  }

  private static String frames(StackTraceElement[] trace) {
    StringBuilder b = new StringBuilder();
    int count = 0;
    for (StackTraceElement frame : trace) {
      String cls = frame.getClassName();
      if (!cls.startsWith(APP_PREFIX) || cls.length() > APP_PREFIX.length() + 70) continue;
      String suffix = safeFrame(cls.substring(APP_PREFIX.length()));
      String method = safeFrame(frame.getMethodName());
      if (suffix == null || method == null) continue;
      b.append(" frame=")
          .append(suffix)
          .append('.')
          .append(method)
          .append(':')
          .append(Math.max(0, frame.getLineNumber()));
      if (++count >= 5) break;
    }
    return b.toString();
  }

  private static String safeFrame(String s) {
    if (s == null || s.isEmpty() || s.length() > 70) return null;
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (!valid(c) && c != '$' && c != '<' && c != '>') return null;
    }
    return s;
  }

  private static boolean valid(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
  }

  static String token(String s) {
    if (s == null || s.isEmpty() || s.length() > 40) return "redacted";
    for (int i = 0; i < s.length(); i++) if (!valid(s.charAt(i))) return "redacted";
    return s;
  }

  static String format(String component, String stage, String outcome, long ms, String safeSuffix) {
    return formatAt(System.currentTimeMillis(), component, stage, outcome, ms, safeSuffix);
  }

  private static String formatAt(
      long stamp, String component, String stage, String outcome, long ms, String safeSuffix) {
    return stamp
        + " "
        + token(component)
        + "."
        + token(stage)
        + " "
        + token(outcome)
        + (ms >= 0 ? " ms=" + Math.min(ms, 86400000L) : "")
        + safeSuffix
        + "\n";
  }

  static boolean important(String component, String stage, String outcome, long ms) {
    if (stage == null || outcome == null) return false;
    return "udp".equals(component) && "transport".equals(stage) || "test".equals(component)
        || "ui".equals(component)
        || stage.contains("slow")
        || stage.contains("stall")
        || stage.contains("recovery")
        || stage.contains("reauth")
        || stage.contains("network_change")
        || stage.equals("network_callback")
        || stage.equals("physical_network")
        || stage.equals("route_preflight")
        || stage.equals("hybrid_policy")
        || stage.equals("registration_state")
        || outcome.equals("rejected")
        || outcome.equals("failed")
        || outcome.equals("blocked")
        || outcome.equals("mismatch")
        || outcome.equals("upgrade_required")
        || outcome.equals("server_disabled")
        || outcome.equals("not_allowed_by_server")
        || outcome.equals("stopping")
        || outcome.equals("degraded")
        || outcome.equals("recovered")
        || outcome.startsWith("http_")
        || outcome.startsWith("rcode_") && !outcome.equals("rcode_0")
        || ms >= 800
            && (stage.equals("tcp_open") || stage.equals("udp_open") || stage.equals("query"));
  }

  // Only source-code constant labels and numerical counters; no host, IP, URL, token or payload.
  static void atsSummary(boolean udp, long batches, long items, long bytes, int cuts, long padding) {
    if (privateDir == null || batches == 0) return;
    enqueue(format("relay", udp ? "ats_udp" : "ats_tcp", "summary", -1,
        " batches=" + batches + " items=" + items + " bytes=" + bytes
            + " reductions=" + cuts + " padding_bytes=" + padding), false);
  }

  static void udpSummary(
      String flow, long drops, long opening, long stale, long peak, long wait, long global) {
    if (privateDir == null) return;
    enqueue(
        format(
            "relay",
            "udp_queue_" + token(flow),
            "summary",
            -1,
            " drops="
                + drops
                + " opening="
                + opening
                + " stale="
                + stale
                + " peak_bytes="
                + peak
                + " max_wait_ms="
                + wait
                + " global_peak_bytes="
                + global),
        drops > 0 || opening > 0 || stale > 0 || wait >= 250);
  }

  static void sample(
      long up,
      long down,
      long tcp,
      long udp,
      long dropped,
      long malformed,
      long oversized,
      long expired,
      long rejected,
      long dnsFailed,
      long dnsMs,
      long heap) {
    if (privateDir == null) return;
    enqueue(
        format(
            "test",
            "transport_sample",
            "cumulative",
            -1,
            " up_bytes="
                + up
                + " down_bytes="
                + down
                + " active_tcp="
                + tcp
                + " active_udp="
                + udp
                + " udp_drops="
                + dropped
                + " udp_malformed="
                + malformed
                + " udp_oversize="
                + oversized
                + " udp_expired="
                + expired
                + " admission_rejected="
                + rejected
                + " dns_failed="
                + dnsFailed
                + " last_dns_ms="
                + dnsMs
                + " java_heap_used="
                + heap),
        true);
  }

  // Callers construct this suffix solely from fixed field labels and numeric values.
  static void health(String stage, String numericFields) {
    if (privateDir != null
        && numericFields != null
        && numericFields.length() <= 4096
        && numericFields.matches("( [a-z0-9_]+=-?[0-9]+)+"))
      enqueueHealth(format("health", stage, "sample", -1, numericFields));
  }

  static void healthStall(String phase, long age, Thread worker) {
    if (privateDir != null) {
      String record =
          format("health", phase, "suspected_stall", age, frames(worker.getStackTrace()));
      enqueue(record, true);
      enqueueHealth(record);
    }
  }

  private static void enqueueHealth(final String record) {
    if (DISK.getQueue().size() >= 64
        || !execute(
            new Runnable() {
              public void run() {
                int missed = 0;
                try {
                  File dir = privateDir;
                  if (dir == null || (!dir.isDirectory() && !dir.mkdirs())) {
                    HEALTH_LOST.incrementAndGet();
                    return;
                  }
                  File active = new File(dir, "health.log");
                  if (active.length() >= HEALTH_BYTES) replace(active, new File(dir, "health.old"));
                  missed = HEALTH_LOST.getAndSet(0);
                  if (missed > 0) {
                    writeBytes(
                        active, format("health", "queue", "dropped", -1, " count=" + missed), true);
                    missed = 0;
                  }
                  writeBytes(active, record, true);
                } catch (java.io.IOException e) {
                  HEALTH_LOST.addAndGet(missed + 1);
                } catch (RuntimeException e) {
                  HEALTH_LOST.addAndGet(missed + 1);
                }
              }
            })) HEALTH_LOST.incrementAndGet();
  }

  static void healthSnapshot(final Snapshot callback) {
    if (!execute(
        new Runnable() {
          public void run() {
            StringBuilder b = new StringBuilder();
            File dir = privateDir;
            if (dir != null) {
              ArrayDeque<String> lines = new ArrayDeque<String>();
              read(new File(dir, "health.old"), lines, HEALTH_BYTES + 8192);
              read(new File(dir, "health.log"), lines, HEALTH_BYTES + 8192);
              java.text.SimpleDateFormat time =
                  new java.text.SimpleDateFormat(
                      "yyyy-MM-dd HH:mm:ss.SSS Z", java.util.Locale.ROOT);
              for (String line : lines) renderLine(b, time, line);
            }
            if (HEALTH_LOST.get() > 0) b.append("\n健康监控待报告丢失数：").append(HEALTH_LOST.get());
            deliver(callback, b.length() == 0 ? "暂无健康监控记录；请在日志操作中开启，下次连接生效。" : b.toString());
          }
        })) deliver(callback, "诊断后台正忙，请稍后重试。");
  }

  private static void enqueue(final String record, final boolean critical) {
    // Leave at least 32 slots for abnormal events. One disk owner, no blocking on network threads.
    if (!critical && DISK.getQueue().size() >= 64) {
      LOST.incrementAndGet();
      return;
    }
    if (!execute(
        new Runnable() {
          @Override
          public void run() {
            if (critical) appendCritical(record);
            append(record, true);
          }
        })) {
      LOST.incrementAndGet();
      if (critical) CRITICAL_LOST.incrementAndGet();
    }
  }

  private static File criticalFile(File dir, int n) {
    return new File(dir, n == 0 ? "critical.log" : "critical." + n + ".log");
  }

  private static void appendCritical(String record) {
    int missed = 0;
    try {
      File dir = privateDir;
      if (dir == null || (!dir.isDirectory() && !dir.mkdirs())) {
        CRITICAL_LOST.incrementAndGet();
        return;
      }
      File active = criticalFile(dir, 0);
      if (active.length() >= CRITICAL_BYTES) {
        for (int i = CRITICAL_FILES - 1; i > 0; i--) {
          File from = criticalFile(dir, i - 1);
          if (from.exists()) replace(from, criticalFile(dir, i));
        }
      }
      missed = CRITICAL_LOST.getAndSet(0);
      if (missed > 0) {
        writeBytes(
            active, format("log", "critical_queue", "dropped", -1, " count=" + missed), true);
        missed = 0;
      }
      writeBytes(active, record, true);
    } catch (java.io.IOException ignored) {
      CRITICAL_LOST.addAndGet(missed + 1);
    } catch (RuntimeException ignored) {
      CRITICAL_LOST.addAndGet(missed + 1);
    }
  }

  private static boolean execute(Runnable task) {
    try {
      DISK.execute(task);
      return true;
    } catch (RejectedExecutionException busy) {
      return false;
    }
  }

  private static void append(String record, boolean reportDrops) {
    int missed = 0;
    try {
      File dir = privateDir;
      if (dir == null || (!dir.isDirectory() && !dir.mkdirs())) {
        LOST.incrementAndGet();
        return;
      }
      File active = new File(dir, "events.log");
      if (active.length() >= ROTATE_BYTES) replace(active, new File(dir, "events.old"));
      missed = reportDrops ? LOST.getAndSet(0) : 0;
      if (missed > 0) {
        writeBytes(active, format("log", "queue", "dropped", -1, " count=" + missed), true);
        missed = 0;
      }
      writeBytes(active, record, true);
    } catch (java.io.IOException ignored) {
      LOST.addAndGet(missed + 1);
    } catch (RuntimeException ignored) {
      LOST.addAndGet(missed + 1);
    }
  }

  private static void replace(File from, File to) throws java.io.IOException {
    if (!from.renameTo(to)) throw new java.io.IOException("diagnostic replace failed");
  }

  private static final AtomicLong[] changes = {new AtomicLong(), new AtomicLong(), new AtomicLong()};

  static long revision(int mode) {
    return changes[mode].get();
  }

  private static void writeBytes(File path, String line, boolean append)
      throws java.io.IOException {
    FileOutputStream out = new FileOutputStream(path, append);
    try {
      out.write(line.getBytes(StandardCharsets.UTF_8));
    } finally {
      out.close();
    }
    String file = path.getName();
    if ("critical.log".equals(file)) changes[0].incrementAndGet();
    else if ("events.log".equals(file)) changes[1].incrementAndGet();
    else if ("health.log".equals(file)) changes[2].incrementAndGet();
  }

  interface Snapshot {
    void ready(String content);
  }

  static void snapshot(final boolean clear, final Snapshot callback) {
    if (!execute(
        new Runnable() {
          @Override
          public void run() {
            File dir = privateDir;
            String body = "暂无诊断记录";
            if (dir != null) {
              File old = new File(dir, "events.old"), active = new File(dir, "events.log");
              File fatal = new File(dir, "fatal.log");
              if (clear) {
                boolean ok =
                    delete(old)
                        & delete(active)
                        & delete(fatal)
                        & delete(new File(dir, "fatal.tmp"));
                for (int i = 0; i < CRITICAL_FILES; i++) ok = delete(criticalFile(dir, i)) & ok;
                ok = delete(new File(dir, "health.log")) & delete(new File(dir, "health.old")) & ok;
                for (AtomicLong change : changes) change.incrementAndGet();
                LOST.set(0);
                CRITICAL_LOST.set(0);
                HEALTH_LOST.set(0);
                body = ok ? "诊断记录已清空。" : "部分记录清理失败。";
              } else {
                ArrayDeque<String> lines = new ArrayDeque<String>();
                read(old, lines);
                read(active, lines);
                StringBuilder result = new StringBuilder();
                java.text.SimpleDateFormat time =
                    new java.text.SimpleDateFormat(
                        "yyyy-MM-dd HH:mm:ss.SSS Z", java.util.Locale.ROOT);
                for (String line : lines) renderLine(result, time, line);
                // Display the most recent uncaught exception separately.
                ArrayDeque<String> fatalLines = new ArrayDeque<String>();
                read(fatal, fatalLines);
                if (!fatalLines.isEmpty()) {
                  result.append("\n最近未捕获异常\n");
                  for (String line : fatalLines) renderLine(result, time, line);
                }
                if (result.length() > 0) body = result.toString();
              }
            }
            deliver(callback, body);
          }
        })) deliver(callback, "诊断后台正忙，请稍后重试。");
  }

  // Match before truncating the preview, so a startup event survives a busy session.
  static void search(final int mode, final String text, final Snapshot callback) {
    search(mode, text, false, callback, callback);
  }

  static void forClipboard(int mode, String text, Snapshot records, Snapshot error) {
    search(mode, text, true, records, error);
  }

  private static void search(final int mode, final String text, final boolean share,
      final Snapshot callback, final Snapshot error) {
    final String term = text.trim().toLowerCase(java.util.Locale.ROOT);
    if (!execute(new Runnable() {
      public void run() {
        File dir = privateDir;
        if (dir == null) {
          deliver(error, "本机日志尚未就绪");
          return;
        }
        ArrayDeque<String> hits = new ArrayDeque<String>();
        int count = 0;
        if (mode == 0) {
          for (int i = CRITICAL_FILES - 1; i >= 0; i--)
            count += scan(criticalFile(dir, i), hits, CRITICAL_BYTES + 8192, term);
        } else {
          String prefix = mode == 2 ? "health" : "events";
          long limit = mode == 2 ? HEALTH_BYTES + 8192 : ROTATE_BYTES + 4096;
          count += scan(new File(dir, prefix + ".old"), hits, limit, term);
          count += scan(new File(dir, prefix + ".log"), hits, limit, term);
        }
        if (mode != 2) count += scan(new File(dir, "fatal.log"), hits, ROTATE_BYTES + 4096, term);
        StringBuilder out = new StringBuilder();
        if (share) {
          for (String line : hits) {
            String record = DiagnosticRecord.forExport(line);
            if (record != null) out.append(record).append('\n');
          }
          if (out.length() == 0) deliver(error, "没有可复制的记录");
          else deliver(callback, out.toString());
          return;
        }
        out.append("匹配 ").append(count).append(" 条");
        if (count > hits.size()) out.append(" · 显示最近 ").append(hits.size()).append(" 条");
        out.append("\n\n");
        java.text.SimpleDateFormat format = new java.text.SimpleDateFormat(
            "yyyy-MM-dd HH:mm:ss.SSS Z", java.util.Locale.ROOT);
        for (String line : hits) renderLine(out, format, line);
        deliver(callback, out.toString());
      }
    })) deliver(error, "日志后台正忙，请稍后重试");
  }

  static void criticalSnapshot(final Snapshot callback) {
    if (!execute(
        new Runnable() {
          @Override
          public void run() {
            StringBuilder result = new StringBuilder();
            File dir = privateDir;
            if (dir != null) {
              ArrayDeque<String> lines = new ArrayDeque<String>();
              for (int i = CRITICAL_FILES - 1; i >= 0; i--)
                read(criticalFile(dir, i), lines, CRITICAL_BYTES + 8192);
              java.text.SimpleDateFormat time =
                  new java.text.SimpleDateFormat(
                      "yyyy-MM-dd HH:mm:ss.SSS Z", java.util.Locale.ROOT);
              for (String line : lines) renderLine(result, time, line);
              lines.clear();
              read(new File(dir, "fatal.log"), lines);
              for (String line : lines) renderLine(result, time, line);
            }
            if (CRITICAL_LOST.get() > 0) result.append("\n关键日志待报告丢失数：").append(CRITICAL_LOST.get());
            deliver(callback, result.length() == 0 ? "暂无关键异常记录" : result.toString());
          }
        })) deliver(callback, "诊断后台正忙，请稍后重试。");
  }

  interface ExportTarget {
    java.io.OutputStream open() throws java.io.IOException;
  }

  static void export(final ExportTarget target, final Snapshot callback) {
    if (!execute(
        new Runnable() {
          @Override
          public void run() {
            String result = "导出失败";
            java.io.OutputStream stream = null;
            java.util.zip.ZipOutputStream zip = null;
            try {
              stream = target.open();
              if (stream == null) throw new java.io.IOException("export_open");
              zip = new java.util.zip.ZipOutputStream(new java.io.BufferedOutputStream(stream));
              File dir = privateDir;
              if (dir == null) throw new java.io.IOException("export_dir");
              for (int i = CRITICAL_FILES - 1; i >= 0; i--)
                zipFile(zip, criticalFile(dir, i), CRITICAL_BYTES + 8192);
              zipFile(zip, new File(dir, "events.old"), ROTATE_BYTES + 8192);
              zipFile(zip, new File(dir, "events.log"), ROTATE_BYTES + 8192);
              zipFile(zip, new File(dir, "fatal.log"), 8192);
              zipFile(zip, new File(dir, "health.old"), HEALTH_BYTES + 8192);
              zipFile(zip, new File(dir, "health.log"), HEALTH_BYTES + 8192);
              zip.putNextEntry(sharedEntry("manifest.txt"));
              zip.write(
                  ("time_resolution=minute"
                          + "\nnormal_pending_lost="
                          + LOST.get()
                          + "\ncritical_pending_lost="
                          + CRITICAL_LOST.get()
                          + "\nhealth_pending_lost="
                          + HEALTH_LOST.get()
                          + "\nrotation=4x512KiB critical,2x48KiB ordinary,2x512KiB health\n")
                      .getBytes(StandardCharsets.UTF_8));
              zip.closeEntry();
              zip.close();
              zip = null;
              stream = null;
              result = "诊断 ZIP 已导出";
            } catch (java.io.IOException ignored) {
            } catch (RuntimeException ignored) {
            } finally {
              if (zip != null) {
                try {
                  zip.close();
                } catch (java.io.IOException ignored) {
                } catch (RuntimeException ignored) {
                }
              }
              if (stream != null) {
                try {
                  stream.close();
                } catch (java.io.IOException ignored) {
                } catch (RuntimeException ignored) {
                }
              }
            }
            deliver(callback, result);
          }
        })) deliver(callback, "诊断后台正忙，请稍后重试。");
  }

  private static java.util.zip.ZipEntry sharedEntry(String name) {
    java.util.zip.ZipEntry entry = new java.util.zip.ZipEntry(name);
    entry.setTime(0L);
    return entry;
  }

  private static void zipFile(java.util.zip.ZipOutputStream zip, File path, long max)
      throws java.io.IOException {
    if (!path.isFile() || path.length() > max) return;
    zip.putNextEntry(sharedEntry(path.getName()));
    try (BufferedReader reader = new BufferedReader(
        new InputStreamReader(new FileInputStream(path), StandardCharsets.UTF_8))) {
      java.io.BufferedWriter writer = new java.io.BufferedWriter(
          new java.io.OutputStreamWriter(zip, StandardCharsets.UTF_8));
      String line;
      while ((line = reader.readLine()) != null) {
        String record = DiagnosticRecord.forExport(line);
        if (record == null) continue;
        writer.write(record);
        writer.write('\n');
      }
      writer.flush();
    }
    zip.closeEntry();
  }

  private static boolean delete(File f) {
    return !f.exists() || f.delete();
  }

  private static void deliver(final Snapshot callback, final String value) {
    UiThread.MAIN.post(
        new Runnable() {
          @Override
          public void run() {
            callback.ready(value);
          }
        });
  }

  private static void renderLine(StringBuilder out, java.text.SimpleDateFormat time, String line) {
    int end = line.indexOf(' ');
    if (end < 1) return;
    try {
      out.append(time.format(new java.util.Date(Long.parseLong(line.substring(0, end)))))
          .append(line.substring(end))
          .append('\n');
    } catch (NumberFormatException ignored) {
    }
  }

  private static void read(File file, ArrayDeque<String> lines) {
    read(file, lines, ROTATE_BYTES + 4096);
  }

  private static void read(File file, ArrayDeque<String> lines, long max) {
    scan(file, lines, max, null);
  }

  private static int scan(File file, ArrayDeque<String> lines, long max, String term) {
    if (file.length() == 0 || file.length() > max) return 0;
    int matched = 0;
    BufferedReader reader = null;
    try {
      reader =
          new BufferedReader(
              new InputStreamReader(new FileInputStream(file), StandardCharsets.UTF_8));
      String line;
      while ((line = reader.readLine()) != null) {
        line = DiagnosticRecord.filter(line);
        if (line == null) continue;
        if (term != null && !line.toLowerCase(java.util.Locale.ROOT).contains(term)) continue;
        matched++;
        if (lines.size() >= PREVIEW_LINES) lines.removeFirst();
        lines.addLast(line);
      }
    } catch (java.io.IOException ignored) {
      LOST.incrementAndGet();
    } finally {
      if (reader != null)
        try {
          reader.close();
        } catch (java.io.IOException ignored) {
          LOST.incrementAndGet();
        }
    }
    return matched;
  }
}
