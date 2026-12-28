package com.example.mengling;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import okio.BufferedSink;

/** 在已认证的 TLS 通道内编解码中转帧，校验帧长和填充。 */
final class RelayFrame {
  static final String VERSION = "ppl-frame-v2";
  static final int MIN = 32, MAX = 128, TCP_MAX = 32768, UDP_MAX = 16384;
  static final int DATA_MAX = 256, START_CREDIT = 64 * 16, CREDIT_MAX = DATA_MAX * 16;
  private static final SecureRandom RANDOM = new SecureRandom();
  private static long globalAt = System.nanoTime();
  private static int globalCredit = 65536;

  private static synchronized int globalPadding(int requested) {
    long now = System.nanoTime(), ms = (now - globalAt) / 1000000L;
    if (ms > 0) {
      globalCredit = Math.min(65536, globalCredit + (int) Math.min(ms, 1024L) * 64);
      globalAt = now;
    }
    int n = Math.min(requested, globalCredit);
    globalCredit -= n;
    return n;
  }

  private static long metaAt = System.nanoTime();
  private static int metaCredit = 131072;

  private static synchronized int openPadding() {
    long now = System.nanoTime(), ms = (now - metaAt) / 1000000L;
    if (ms > 0) {
      metaCredit = Math.min(131072, metaCredit + (int) Math.min(ms, 4096L) * 32);
      metaAt = now;
    }
    if (metaCredit < MIN) throw new IllegalStateException("metadata_padding_capacity");
    int n = MIN + RANDOM.nextInt(Math.min(MAX, metaCredit) - MIN + 1);
    metaCredit -= n;
    return n;
  }

  private static final java.util.concurrent.Semaphore RECEIVE_PADDING =
      new java.util.concurrent.Semaphore(65536, true);
  private static long rxAt = System.nanoTime();
  private static int rxCredit = 2 * 1024 * 1024;

  private static synchronized boolean receiveRate(int n) {
    long now = System.nanoTime(), ms = (now - rxAt) / 1000000L;
    if (ms > 0) {
      rxCredit = Math.min(2 * 1024 * 1024, rxCredit + (int) Math.min(ms, 1024L) * 2048);
      rxAt = now;
    }
    if (n > rxCredit) return false;
    rxCredit -= n;
    return true;
  }

  static final class Open {
    final byte[] key;
    final String metadata;

    Open(String target) {
      this(target, false);
    }

    static Open udpDomain(String host, int port, String ip, String resolver) {
      return domain(host, port, ip, resolver);
    }

    static Open domain(String host, int port, String ip, String resolver) {
      if (!Routing.valid(host)
          || Routing.literal(host)
          || port < 1
          || port > 65535
          || !Routing.literal(ip)
          || !Routing.literal(resolver)
          || resolver.indexOf(':') >= 0) throw new IllegalArgumentException("udp_domain_target");
      return new Open(host + ":" + port + "|" + ip + "|" + resolver, true);
    }

    private Open(String target, boolean domain) {
      byte[] address = target.getBytes(StandardCharsets.US_ASCII);
      if (address.length < 1 || address.length > (domain ? 324 : 64))
        throw new IllegalArgumentException("target_size");
      key = new byte[MIN + RANDOM.nextInt(MAX - MIN + 1)];
      RANDOM.nextBytes(key);
      int padding = openPadding();
      int prefix = domain ? 3 : 1;
      byte[] body = new byte[prefix + address.length + padding];
      RANDOM.nextBytes(body);
      if (domain) {
        body[0] = 0;
        body[1] = (byte) (address.length >>> 8);
        body[2] = (byte) address.length;
      } else body[0] = (byte) address.length;
      System.arraycopy(address, 0, body, prefix, address.length);
      new RelayXor(key, false).apply(body, body.length);
      byte[] envelope = new byte[1 + key.length + body.length];
      envelope[0] = (byte) key.length;
      System.arraycopy(key, 0, envelope, 1, key.length);
      System.arraycopy(body, 0, envelope, 1 + key.length, body.length);
      metadata = RelayXor.hex(envelope);
    }
  }

  static final class Mask {
    private final RelayXor transform;

    Mask(byte[] key, boolean down) {
      transform = new RelayXor(key, down);
    }

    void apply(byte[] header) {
      transform.apply(header, header.length);
    }
  }

  /**
   * Per-direction initial allowance, then 1/16 of payload bytes. Bounded credit. No padding-only
   * frames, sleeps or replay. Reader applies the same contract.
   */
  static final class Budget {
    private int credit = START_CREDIT;

    int next(int payload, boolean busy, int room) {
      credit = Math.min(CREDIT_MAX, credit + payload);
      int available = Math.min(credit / 16, room);
      if (busy || payload == 0 || available < 1) return 0;
      int pad = 1 + RANDOM.nextInt(available);
      credit -= pad * 16;
      return pad;
    }

    int wirePadding(int payload, boolean busy, int room) {
      int proposed = next(payload, busy, room);
      if (proposed == 0) return 0;
      int granted = globalPadding(proposed);
      credit += (proposed - granted) * 16;
      return granted;
    }
  }

  static final class Writer {
    final Mask mask;
    final Budget budget = new Budget();
    final int max;
    final byte[] header = new byte[4];
    private byte[] padding;

    Writer(byte[] key, boolean down, int max) {
      mask = new Mask(key, down);
      this.max = max;
    }

    int write(BufferedSink sink, byte[] payload, int n, boolean busy) throws IOException {
      return write(sink, payload, n, busy, DATA_MAX);
    }

    int write(BufferedSink sink, byte[] payload, int n, boolean busy, int room) throws IOException {
      if (n < 0 || n > max || n > payload.length || (max == TCP_MAX && n == 0))
        throw new IOException("frame_size");
      int p = budget.wirePadding(n, busy, room);
      header[0] = (byte) (n >>> 8);
      header[1] = (byte) n;
      header[2] = (byte) (p >>> 8);
      header[3] = (byte) p;
      mask.apply(header);
      sink.write(header, 0, 4);
      if (n != 0) sink.write(payload, 0, n);
      if (p != 0) {
        if (padding == null) padding = new byte[DATA_MAX];
        RANDOM.nextBytes(padding);
        sink.write(padding, 0, p);
      }
      HealthCounters.frame(max, false, n, p);
      return 4 + p;
    }
  }

  static final class Reader {
    final Mask mask;
    final int max;
    final boolean enabled;
    final byte[] header = new byte[4];
    private byte[] padding;
    int overhead;
    private int credit = START_CREDIT;
    boolean feedbackEnabled;
    static final int CONGESTION = -2, DOWN_CONGESTION = -3;

    Reader(byte[] key, boolean down, int max) {
      this(key, down, max, true);
    }

    Reader(byte[] key, boolean down, int max, boolean enabled) {
      mask = new Mask(key, down);
      this.max = max;
      this.enabled = enabled;
    }

    // -1 only at a clean frame boundary. A truncated header/payload/padding fails closed.
    int read(InputStream source, byte[] payload) throws IOException {
      return read(source, payload, 0);
    }

    int read(InputStream source, byte[] payload, int offset) throws IOException {
      if (offset < 0 || offset > payload.length) throw new IOException("frame_offset");
      DataInputStream in =
          source instanceof DataInputStream
              ? (DataInputStream) source
              : new DataInputStream(source);
      int first = in.read();
      if (first < 0) return -1;
      header[0] = (byte) first;
      in.readFully(header, 1, 3);
      mask.apply(header);
      int n = ((header[0] & 255) << 8) | (header[1] & 255),
          p = ((header[2] & 255) << 8) | (header[3] & 255);
      if (n == 65535 && (p == 1 || p == 2) && max == UDP_MAX && feedbackEnabled) {
        overhead = 4;
        HealthCounters.feedback();
        return p == 1 ? CONGESTION : DOWN_CONGESTION;
      }
      if (n > max || n > payload.length - offset || (max == TCP_MAX && n == 0) || p > DATA_MAX)
        throw new IOException("frame_size");
      credit = Math.min(CREDIT_MAX, credit + n);
      if ((p != 0 && (n == 0 || !enabled)) || p * 16 > credit)
        throw new IOException("frame_padding_budget");
      credit -= p * 16;
      in.readFully(payload, offset, n);
      if (p != 0) {
        if (!receiveRate(p)) throw new IOException("frame_receive_padding_rate");
        if (!RECEIVE_PADDING.tryAcquire(p)) throw new IOException("frame_receive_padding_capacity");
        try {
          if (padding == null) padding = new byte[DATA_MAX];
          in.readFully(padding, 0, p);
        } finally {
          RECEIVE_PADDING.release(p);
        }
      }
      overhead = 4 + p;
      HealthCounters.frame(max, true, n, p);
      return n;
    }
  }
}
