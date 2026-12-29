package com.example.mengling;

import java.io.Closeable;
import java.io.IOException;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.HashSet;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;

/** 每个 VPN 会话按需启动一个原生 QUIC 驱动，按流分发 UDP 数据报。 */
final class H3Lane implements Runnable, Closeable {
  interface Transport extends Closeable {
    int fd();
  }

  interface Stream {
    void onState(int state);

    void onWritable();

    void onPacket(byte[] data);
  }

  private static native long createBound(
      int fd, String host, String authority, byte[] pin, byte[] cid, boolean hybrid, String ticket);

  private native long step(long ptr);
  private static native long[] measure(long ptr, int fd);

  synchronized long[] quality() {
    if (closed || ptr == 0 || !ready()) return null;
    try {
      return measure(ptr, -1);
    } catch (LinkageError unsupported) {
      return null;
    }
  }

  static long[] tcpQuality(java.net.Socket s) {
    if (android.os.Build.VERSION.SDK_INT < 29 || !supported() || s.isClosed()) return null;
    try (android.os.ParcelFileDescriptor dup = android.os.ParcelFileDescriptor.fromSocket(s)) {
      return dup == null ? null : measure(0, dup.getFd());
    } catch (IOException | RuntimeException | LinkageError unavailable) {
      return null;
    }
  }

  private static native int startupFailure(long ptr, boolean expired);

  private static native void sleepIO(long ptr, long nanos);

  private static native void wake(long ptr);

  private static native String binding(long ptr);

  private static native long connectUdp(long ptr, String ticket, String path);

  private static native int sendSlots(long ptr);

  private static native int submit(long ptr, long id, byte[][] data, int count);

  private static native void resetStream(long ptr, long id);

  private static native void destroy(long ptr);

  private final HashMap<Long, Stream> streams = new HashMap<Long, Stream>();
  private final HashSet<Stream> writers = new HashSet<Stream>();
  private final Transport transport;
  private long ptr;
  private volatile boolean closed;
  private int failure;

  synchronized int startupError() {
    return failure;
  }

  private volatile String nonce;
  private long deadline;
  private final long responseDeadline;

  // A slow but responsive peer gets additional time for certificate and binding checks.
  private boolean timedOut() {
    if (System.nanoTime() < deadline) return false;
    int reason = startupFailure(ptr, true);
    if (deadline != responseDeadline && (reason == 0 || reason == 3)) {
      deadline = responseDeadline;
      return false;
    }
    failure = reason;
    return true;
  }
  private final byte[] boundLeaf;

  private static final class NativeSupport {
    static final boolean available = load();

    private static boolean load() {
      try {
        System.loadLibrary("quiche");
        System.loadLibrary("mlh3");
        startupFailure(0, false); // Reject a stale JNI bridge before starting any stream.
        return true;
      } catch (LinkageError | SecurityException missing) {
        return false;
      }
    }
  }

  private static native String inspectInitial(byte[][] packets);

  static String initialName(byte[][] packets) {
    if (!supported()) return null;
    try {
      String name = inspectInitial(packets);
      if (name == null) return null;
      name = name.toLowerCase(java.util.Locale.ROOT);
      return Routing.valid(name) && !Routing.literal(name) ? name : null;
    } catch (UnsatisfiedLinkError oldLibrary) {
      return null;
    }
  }

  static boolean supported() {
    return NativeSupport.available;
  }

  boolean boundTo(byte[] leaf) {
    return java.util.Arrays.equals(boundLeaf, leaf);
  }

  H3Lane(
      Transport t,
      String host,
      String authority,
      byte[] pin,
      boolean hybrid,
      int timeoutMillis,
      int responseMillis,
      Executor pool,
      String ticket)
      throws IOException {
    transport = t;
    boundLeaf = pin.clone();
    long start = System.nanoTime();
    deadline = start + TimeUnit.MILLISECONDS.toNanos(timeoutMillis);
    responseDeadline = start + TimeUnit.MILLISECONDS.toNanos(Math.max(timeoutMillis, responseMillis));
    try {
      if (!supported()) throw new IOException("h3_abi_unavailable");
      byte[] cid = new byte[16];
      new SecureRandom().nextBytes(cid);
      ptr = createBound(t.fd(), host, authority, pin, cid, hybrid, ticket);
      if (ptr == 0) throw new IOException("h3_init");
      pool.execute(this);
    } catch (LinkageError problem) {
      throw new IOException("h3_abi_unavailable", problem);
    } catch (RuntimeException problem) {
      if (ptr != 0) destroy(ptr);
      throw new IOException("h3_driver_capacity", problem);
    }
  }

  boolean alive() {
    return !closed;
  }

  boolean ready() {
    return !closed && nonce != null;
  }

  // 等待服务端确认绑定，超时或关闭时唤醒等待方。
  synchronized String awaitBinding() throws Exception {
    while (!closed && nonce == null) {
      long remaining = deadline - System.nanoTime();
      if (remaining <= 0) {
        if (!timedOut()) continue;
        close();
        throw new IOException("h3_handshake_timeout");
      }
      TimeUnit.NANOSECONDS.timedWait(this, remaining);
    }
    if (closed) throw new IOException("h3_handshake_failed");
    return nonce;
  }

  synchronized long open(String ticket, String path, Stream stream) throws IOException {
    if (!ready()
        || ticket == null
        || !ticket.matches("[a-f0-9]{64}")
        || path == null
        || !path.matches("/[.]well-known/masque/udp/[a-fA-F0-9.%]+/[0-9]{1,5}/"))
      throw new IOException("h3_grant_invalid");
    long id = connectUdp(ptr, ticket, path);
    if (id <= 0 || id % 4 != 0) throw new IOException("h3_connect_rejected");
    streams.put(id, stream);
    wake(ptr);
    return id;
  }

  // 查询空位和提交同一批数据报期间，调用方持有载体锁。
  synchronized int writableSlots(long id) throws IOException {
    Stream stream = streams.get(id);
    if (closed || stream == null) throw new IOException("h3_stream_closed");
    int available = sendSlots(ptr);
    if (available == 0) writers.add(stream);
    return available;
  }

  synchronized int send(long id, byte[][] batch, int n) throws IOException {
    if (closed || !streams.containsKey(id)) throw new IOException("h3_stream_closed");
    int mask = submit(ptr, id, batch, n);
    wake(ptr);
    return mask;
  }

  synchronized void remove(long id) {
    Stream stream = streams.remove(id);
    if (stream != null && !closed) {
      writers.remove(stream);
      resetStream(ptr, id);
      wake(ptr);
    }
  }

  // Called only inside step(). Keep socket I/O and pacing off the driver.
  private void event(long id, int code, byte[] packet) {
    Stream stream = streams.get(id);
    if (stream == null) return;
    if (code == 2) stream.onPacket(packet);
    else stream.onState(code);
  }

  // 驱动原生事件循环，退出时通知各流并释放原生句柄和套接字。
  public void run() {
    try {
      for (; ; ) {
        long ns;
        synchronized (this) {
          if (closed) return;
          ns = step(ptr);
          if (ns < 0) {
            if (nonce == null) failure = startupFailure(ptr, false);
            return;
          }
          if (!writers.isEmpty() && sendSlots(ptr) > 0) {
            for (Stream stream : writers) stream.onWritable();
            writers.clear();
          }
          if (nonce == null) {
            nonce = binding(ptr);
            if (nonce != null) notifyAll();
            else {
              if (timedOut()) return;
              ns = Math.min(ns, Math.max(0L, deadline - System.nanoTime()));
            }
          }
        }
        if (ns > 0) sleepIO(ptr, ns);
      }
    } finally {
      synchronized (this) {
        closed = true;
        notifyAll();
        for (Stream stream : streams.values()) stream.onState(-1);
        writers.clear();
        streams.clear();
        destroy(ptr);
        ptr = 0;
      }
      try {
        transport.close();
      } catch (IOException ignored) {
      }
    }
  }

  public synchronized void close() {
    if (!closed) {
      closed = true;
      wake(ptr);
      notifyAll();
    }
  }
}
