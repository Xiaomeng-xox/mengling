package com.example.mengling;

import java.io.Closeable;
import java.io.IOException;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;

/** 每条连接独占一个原生 QUIC 驱动，按流分发 UDP 数据报。 */
final class H3Lane implements Runnable, Closeable, H3Pool.Lane {
  interface Transport extends Closeable {
    int fd();
  }

  interface Stream {
    void onState(int state);

    void onWritable();

    void onPacket(byte[] data);

    boolean onCapsule(byte[] data);

    boolean cancelled();
  }

  private static native long createBoundEch(
      int fd, String host, String authority, byte[] pin, byte[] cid, boolean hybrid, String ticket, byte[] ech);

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
  // Under the lane lock, reserve one native queue slot per notified writer.
  // Repeated driver ticks must not advertise the same space a second time.
  static final class Writers {
    private final LinkedHashSet<Stream> waiting = new LinkedHashSet<>();
    private final HashSet<Stream> notified = new HashSet<>();

    boolean isEmpty() {
      return waiting.isEmpty() && notified.isEmpty();
    }

    boolean hasWaiters() {
      return !waiting.isEmpty();
    }

    void signal(int slots) {
      int free = slots - notified.size();
      if (free <= 0 || waiting.isEmpty()) return;
      java.util.Iterator<Stream> it = waiting.iterator();
      while (free > 0 && it.hasNext()) {
        Stream next = it.next();
        it.remove();
        notified.add(next);
        next.onWritable();
        free--;
      }
    }

    int claim(Stream stream, int slots) {
      if (isEmpty() && slots > 0) return slots;
      if (waiting.contains(stream)) return 0;
      boolean turn = notified.remove(stream);
      if (!turn && !waiting.isEmpty()) signal(slots);
      int free = slots - notified.size();
      if (free <= 0) {
        waiting.add(stream);
        return 0;
      }
      if (!waiting.isEmpty()) return 1;
      return Math.max(1, slots / (notified.size() + 1));
    }

    boolean remove(Stream stream) {
      return waiting.remove(stream) || notified.remove(stream);
    }

    void clear() {
      waiting.clear();
      notified.clear();
    }
  }

  private final Writers writers = new Writers();
  private final Transport transport;
  private long ptr;
  private volatile boolean closed;
  private int failure, blockedOpens;
  // Guarded by the lane lock. Empty peers expire after 10 s before the first
  // accepted flow, then 75 s. Leave room for the next control-plane grant.
  static final class Health {
    private long reuseUntil;
    private int timeouts, pendingGrants;

    Health(long start) {
      reuseUntil = start + TimeUnit.SECONDS.toNanos(7);
    }

    void activity(long now) {
      reuseUntil = now + TimeUnit.SECONDS.toNanos(60);
    }

    void confirmed(long now) {
      activity(now);
      timeouts = 0;
    }

    void beginGrant() {
      pendingGrants++;
    }

    void endGrant() {
      pendingGrants--;
    }

    boolean expired(long now) {
      return pendingGrants == 0 && now - reuseUntil >= 0;
    }

    boolean timeout() {
      return ++timeouts == 2;
    }
  }

  private final Health health;
  private volatile boolean retired;
  private boolean unexpectedExit, startupFailed;

  synchronized void beginGrant() {
    health.beginGrant();
  }

  synchronized void endGrant() {
    health.endGrant();
  }

  synchronized boolean retireIdle(long now) {
    if (ready() && streams.isEmpty() && blockedOpens == 0 && health.expired(now)) {
      close();
      return true;
    }
    return false;
  }

  synchronized boolean openTimedOut() {
    if (!ready() || draining() || !health.timeout()) return false;
    retired = true;
    notifyAll();
    if (streams.isEmpty()) close();
    return true;
  }

  synchronized boolean unexpectedExit() {
    return unexpectedExit;
  }

  private volatile long goAway = Long.MAX_VALUE;

  public synchronized boolean waiting() {
    return blockedOpens > 0 || !writers.isEmpty();
  }

  public synchronized int load() {
    return streams.size() + health.pendingGrants;
  }

  public boolean draining() {
    return !closed && (retired || goAway != Long.MAX_VALUE);
  }

  synchronized int startupError() {
    return startupFailed ? failure : -1;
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
    startupFailed = true;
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
      boolean hybrid, byte[] ech,
      int timeoutMillis,
      int responseMillis,
      Executor pool,
      String ticket)
      throws IOException {
    transport = t;
    boundLeaf = pin.clone();
    long start = System.nanoTime();
    health = new Health(start);
    deadline = start + TimeUnit.MILLISECONDS.toNanos(timeoutMillis);
    responseDeadline = start + TimeUnit.MILLISECONDS.toNanos(Math.max(timeoutMillis, responseMillis));
    try {
      if (!supported()) throw new IOException("h3_abi_unavailable");
      byte[] cid = new byte[16];
      new SecureRandom().nextBytes(cid);
      ptr = createBoundEch(t.fd(), host, authority, pin, cid, hybrid, ticket, ech);
      if (ptr == 0) throw new IOException("h3_init");
      pool.execute(this);
    } catch (LinkageError problem) {
      throw new IOException("h3_abi_unavailable", problem);
    } catch (RuntimeException problem) {
      if (ptr != 0) destroy(ptr);
      throw new IOException("h3_driver_capacity", problem);
    }
  }

  public boolean alive() {
    return !closed;
  }

  public boolean ready() {
    return !closed && nonce != null;
  }

  // 等待服务端确认绑定，超时或关闭时唤醒等待方。
  synchronized String awaitBinding(Stream stream) throws Exception {
    while (!closed && nonce == null) {
      if (stream.cancelled()) throw new IOException("h3_open_cancelled");
      long remaining = deadline - System.nanoTime();
      if (remaining <= 0) {
        if (!timedOut()) continue;
        close();
        throw new IOException("h3_handshake_timeout");
      }
      TimeUnit.NANOSECONDS.timedWait(this, remaining);
    }
    if (stream.cancelled()) throw new IOException("h3_open_cancelled");
    if (closed) throw new IOException("h3_handshake_failed");
    return nonce;
  }

  synchronized long open(String ticket, String path, Stream stream, long until)
      throws IOException, InterruptedException {
    if (!ready()
        || ticket == null
        || !ticket.matches("[a-f0-9]{64}")
        || path == null
        || !path.matches("/[.]well-known/masque/udp/[a-fA-F0-9.%]+/[0-9]{1,5}/"))
      throw new IOException("h3_grant_invalid");
    long id = 0;
    for (;;) {
      if (!ready() || draining() || stream.cancelled()) throw new IOException("h3_open_cancelled");
      if (until - System.nanoTime() <= 0)
        throw new IOException(id == -2 ? "h3_stream_blocked"
            : id == -3 ? "h3_stream_limit" : "h3_connect_timeout");
      id = connectUdp(ptr, ticket, path);
      if (id > 0 && id % 4 == 0) break;
      if (id != -2 && id != -3) throw new IOException("h3_connect_rejected");
      long left = until - System.nanoTime();
      if (left <= 0) throw new IOException(id == -2 ? "h3_stream_blocked" : "h3_stream_limit");
      wake(ptr);
      blockedOpens++;
      try {
        TimeUnit.NANOSECONDS.timedWait(this, left);
      } finally {
        blockedOpens--;
      }
    }
    streams.put(id, stream);
    if (blockedOpens > 0) notifyAll();
    wake(ptr);
    return id;
  }

  // 查询空位和提交同一批数据报期间，调用方持有载体锁。
  synchronized int writableSlots(long id) throws IOException {
    Stream stream = streams.get(id);
    if (closed || id >= goAway || stream == null) throw new IOException("h3_stream_closed");
    return writers.claim(stream, sendSlots(ptr));
  }

  synchronized void cancelWrite(long id) {
    Stream stream = streams.get(id);
    if (!closed && stream != null && writers.remove(stream) && writers.hasWaiters())
      writers.signal(sendSlots(ptr));
  }

  synchronized int send(long id, byte[][] batch, int n) throws IOException {
    if (closed || id >= goAway || !streams.containsKey(id)) throw new IOException("h3_stream_closed");
    int mask = submit(ptr, id, batch, n);
    wake(ptr);
    return mask;
  }

  synchronized void remove(long id) {
    Stream stream = streams.remove(id);
    if (stream != null && !closed) {
      writers.remove(stream);
      resetStream(ptr, id);
      if (draining() && streams.isEmpty()) close();
      else wake(ptr);
    }
  }

  // Called only inside step(). Keep socket I/O and pacing off the driver.
  private void event(long id, int code, byte[] packet) {
    if (code == 5) {
      notifyAll();
      return;
    }
    if (id < goAway && streams.containsKey(id)) {
      if (code == 1) health.confirmed(System.nanoTime());
      else if (code == 2 || code == 4) health.activity(System.nanoTime());
    }
    goAway = dispatch(streams, goAway, id, code, packet);
    if (code == 3) notifyAll();
    if (draining() && streams.isEmpty()) close();
  }

  static long dispatch(HashMap<Long, Stream> streams, long limit, long id, int code, byte[] packet) {
    if (code == 3) {
      if (id >= limit) return limit;
      for (java.util.Map.Entry<Long, Stream> entry : streams.entrySet()) {
        long key = entry.getKey();
        if (key >= id && key < limit) entry.getValue().onState(-1);
      }
      return id;
    }
    Stream stream = streams.get(id);
    if (stream == null || id >= limit) return limit;
    if (code == 4) {
      if (!stream.onCapsule(packet)) stream.onState(-1);
    } else if (code == 2) stream.onPacket(packet);
    else stream.onState(code);
    return limit;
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
          if (closed) return;
          if (writers.hasWaiters()) writers.signal(sendSlots(ptr));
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
        if (!closed && nonce == null) startupFailed = true;
        unexpectedExit = !closed && nonce != null && !draining();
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

  synchronized void cancelOpen() {
    if (nonce == null || blockedOpens > 0) notifyAll();
  }

  public synchronized void close() {
    if (!closed) {
      closed = true;
      wake(ptr);
      notifyAll();
    }
  }
}
