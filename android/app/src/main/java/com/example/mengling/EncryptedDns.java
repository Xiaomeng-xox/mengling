package com.example.mengling;

import java.io.*;
import java.net.*;
import java.util.*;
import javax.net.SocketFactory;
import javax.net.ssl.*;

/** 优先使用 DoH，失败时按策略尝试 DoT。系统解析由调用方决定。 */
final class EncryptedDns {
  private static final String[][] PROVIDERS = {
    {"1.1.1.1", "cloudflare-dns.com", "one.one.one.one", "cloudflare"},
    {"1.0.0.1", "cloudflare-dns.com", "one.one.one.one", "cloudflare_alt"},
    {"2606:4700:4700::1111", "cloudflare-dns.com", "one.one.one.one", "cloudflare_v6"},
    {"2606:4700:4700::1001", "cloudflare-dns.com", "one.one.one.one", "cloudflare_v6_alt"}
  };
  private static final java.security.SecureRandom RANDOM = new java.security.SecureRandom();

  interface AddressFamily {
    boolean ipv6Available();
  }

  interface PoolOwner {
    Connections dnsConnections();

    void checkDnsReuse() throws IOException;

    boolean dotAllowed();
  }

  // Owned by a physical-network epoch or an authenticated local relay session.
  // No global pool of protected sockets, no reuse across a network or credential change.
  static final class Connections implements Closeable {
    final DohTransport.Pool doh = new DohTransport.Pool();
    private final Map<String, ArrayDeque<Idle>> dot = new HashMap<String, ArrayDeque<Idle>>();
    private boolean closed;

    private static final class Idle {
      final SSLSocket socket;
      final long time = System.nanoTime();

      Idle(SSLSocket s) {
        socket = s;
      }
    }

    SSLSocket take(String key) throws IOException {
      sweep();
      synchronized (this) {
        if (closed) throw new IOException("dns_pool_closed");
        ArrayDeque<Idle> q = dot.get(key);
        if (q == null) return null;
        Idle idle = q.removeFirst();
        if (q.isEmpty()) dot.remove(key);
        return idle.socket;
      }
    }

    boolean save(String key, SSLSocket socket) {
      sweep();
      synchronized (this) {
        if (closed) return false;
        ArrayDeque<Idle> q = dot.get(key);
        if (q == null) {
          if (dot.size() >= 8) return false;
          q = new ArrayDeque<Idle>();
          dot.put(key, q);
        }
        if (q.size() >= 2) return false;
        q.addLast(new Idle(socket));
        return true;
      }
    }

    // 空闲连接按归还时间排列。先摘除再关闭，避免 TLS 关闭阻塞其他查询。
    void sweep() {
      ArrayList<SSLSocket> stale = null;
      synchronized (this) {
        if (dot.isEmpty()) return;
        long now = System.nanoTime();
        Iterator<ArrayDeque<Idle>> i = dot.values().iterator();
        while (i.hasNext()) {
          ArrayDeque<Idle> q = i.next();
          while (!q.isEmpty()) {
            Idle head = q.peekFirst();
            if (!head.socket.isClosed() && now - head.time < 30000000000L) break;
            if (stale == null) stale = new ArrayList<SSLSocket>();
            stale.add(q.removeFirst().socket);
          }
          if (q.isEmpty()) i.remove();
        }
      }
      if (stale != null) for (SSLSocket socket : stale) closeSocket(socket);
    }

    public void close() {
      ArrayList<SSLSocket> sockets = new ArrayList<SSLSocket>();
      synchronized (this) {
        if (closed) return;
        closed = true;
        for (ArrayDeque<Idle> q : dot.values()) for (Idle idle : q) sockets.add(idle.socket);
        dot.clear();
      }
      for (SSLSocket socket : sockets) closeSocket(socket);
      doh.close();
    }
  }

  private static PoolOwner owner(SocketFactory f) {
    return f instanceof PoolOwner ? (PoolOwner) f : null;
  }

  private EncryptedDns() {}

  static byte[] query(String host, int type) throws IOException {
    if (!Routing.valid(host) || Routing.literal(host)) throw new IOException("dns_host");
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    DataOutputStream out = new DataOutputStream(bytes);
    out.writeShort(RANDOM.nextInt(65536));
    out.writeShort(0x0100);
    out.writeShort(1);
    out.writeShort(0);
    out.writeShort(0);
    out.writeShort(0);
    for (String label : host.split("\\.")) {
      byte[] b = label.getBytes("US-ASCII");
      out.writeByte(b.length);
      out.write(b);
    }
    out.writeByte(0);
    out.writeShort(type);
    out.writeShort(1);
    return bytes.toByteArray();
  }

  static byte[] exchange(byte[] q, SocketFactory factory) throws IOException {
    IOException failure = null;
    if (q == null || q.length < 12 || q.length > 4096) throw new IOException("dns_size");
    // Prefer the two primary DoH endpoints, then their DoT counterparts;
    // alternate addresses are tried only after those four fail.
    int[][] attempts = {{0, 0}, {0, 1}, {1, 0}, {1, 1}, {0, 2}, {0, 3}};
    long deadline = System.nanoTime() + 30000000000L;
    for (int[] attempt : attempts) {
      int mode = attempt[0];
      String[] provider = PROVIDERS[attempt[1]];
      if (Thread.currentThread().isInterrupted()) throw new InterruptedIOException("dns_cancelled");
      if (deadline - System.nanoTime() <= 0) break;
      String stage = (mode == 0 ? "doh_" : "dot_") + provider[3];
      long start = System.nanoTime();
      try {
        InetAddress address = numeric(provider[0]);
        if (address instanceof Inet6Address
            && factory instanceof AddressFamily
            && !((AddressFamily) factory).ipv6Available()) continue;
        byte[] answer =
            mode == 0
                ? DohTransport.exchange(q, provider[1], address, factory)
                : dot(q, address, provider[2], factory);
        try {
          DnsReply.validate(q, answer, Routing.compile("server all"), 4096);
        } catch (Exception invalid) {
          throw new IOException("dns_response", invalid);
        }
        int rcode = answer[3] & 15;
        if (rcode == 2 || rcode == 5) throw new IOException("dns_resolver_rcode");
        Diagnostics.event("dns", stage, "ok", (System.nanoTime() - start) / 1000000L);
        return answer;
      } catch (IOException e) {
        failure = e;
        Diagnostics.failure("dns", stage, e, (System.nanoTime() - start) / 1000000L);
        if ("network_changed".equals(e.getMessage()) || "direct_guard".equals(e.getMessage()))
          throw e;
      }
    }
    throw new IOException("encrypted_dns_unavailable", failure);
  }

  // Business-local DNS is opportunistic, not the node bootstrap. Give both primary
  // DoH endpoints one short, shared budget; the caller already has a verified
  // encrypted remote answer. No plaintext or system-resolver fallback here.
  static byte[] exchangeLocal(byte[] q, SocketFactory factory) throws IOException {
    if (q == null || q.length < 12 || q.length > 4096) throw new IOException("dns_size");
    IOException failure = null;
    long deadline = System.nanoTime() + 3000000000L;
    for (int i = 0; i < 2; i++) {
      if (Thread.currentThread().isInterrupted()) throw new InterruptedIOException("dns_cancelled");
      long remaining = (deadline - System.nanoTime()) / 1000000L;
      if (remaining <= 0) break;
      String[] provider = PROVIDERS[i];
      long start = System.nanoTime();
      try {
        byte[] answer =
            DohTransport.exchange(
                q, provider[1], numeric(provider[0]), factory, Math.min(1500, remaining));
        try {
          DnsReply.validate(q, answer, Routing.compile("server all"), 4096);
        } catch (Exception invalid) {
          throw new IOException("dns_response", invalid);
        }
        int rcode = answer[3] & 15;
        if (rcode == 2 || rcode == 5) throw new IOException("dns_resolver_rcode");
        Diagnostics.event(
            "dns", "local_doh_" + provider[3], "ok", (System.nanoTime() - start) / 1000000L);
        return answer;
      } catch (IOException e) {
        failure = e;
        Diagnostics.failure(
            "dns", "local_doh_" + provider[3], e, (System.nanoTime() - start) / 1000000L);
        if ("network_changed".equals(e.getMessage()) || "direct_guard".equals(e.getMessage()))
          throw e;
      }
    }
    throw new IOException("local_doh_unavailable", failure);
  }

  static byte[] exchangeProfile(byte[] q, SocketFactory factory, DnsProfile profile, long budget)
      throws IOException {
    if (q == null || q.length < 12 || q.length > 4096 || factory == null || profile == null)
      throw new IOException("dns_profile");
    IOException failure = null;
    long deadline = System.nanoTime() + budget * 1000000L;
    for (InetAddress address : profile.endpoints) {
      if (address instanceof Inet6Address
          && factory instanceof AddressFamily
          && !((AddressFamily) factory).ipv6Available()) continue;
      if (Thread.currentThread().isInterrupted()) throw new InterruptedIOException("dns_cancelled");
      long remaining = (deadline - System.nanoTime()) / 1000000L;
      if (remaining <= 0) break;
      long begin = System.nanoTime();
      try {
        byte[] answer =
            DohTransport.exchange(q, profile.host, address, factory, Math.min(1200, remaining));
        DnsReply.validate(q, answer, Routing.compile("server all"), 4096);
        int rcode = answer[3] & 15;
        if (rcode == 2 || rcode == 5) throw new IOException("dns_resolver_rcode");
        Diagnostics.event("dns", "configured_doh", "ok", (System.nanoTime() - begin) / 1000000L);
        return answer;
      } catch (Exception e) {
        failure = e instanceof IOException ? (IOException) e : new IOException("dns_response", e);
        Diagnostics.failure(
            "dns", "configured_doh", failure, (System.nanoTime() - begin) / 1000000L);
        if ("network_changed".equals(failure.getMessage())
            || "direct_guard".equals(failure.getMessage())) throw failure;
      }
    }
    if (!profile.customEndpoints
        && (!(factory instanceof PoolOwner) || ((PoolOwner) factory).dotAllowed())
        && ("cloudflare-dns.com".equals(profile.host)
            || "dns.cloudflare.com".equals(profile.host))) {
      for (int i = 0; i < 2; i++) {
        long remaining = (deadline - System.nanoTime()) / 1000000L;
        if (remaining <= 0) break;
        if (Thread.currentThread().isInterrupted())
          throw new InterruptedIOException("dns_cancelled");
        try {
          byte[] answer =
              dot(q, numeric(PROVIDERS[i][0]), PROVIDERS[i][2], factory, Math.min(1000, remaining));
          DnsReply.validate(q, answer, Routing.compile("server all"), 4096);
          if ((answer[3] & 15) == 2 || (answer[3] & 15) == 5)
            throw new IOException("dns_resolver_rcode");
          return answer;
        } catch (Exception e) {
          failure = e instanceof IOException ? (IOException) e : new IOException("dns_response", e);
          if ("network_changed".equals(failure.getMessage())
              || "direct_guard".equals(failure.getMessage())) throw failure;
        }
      }
    }
    throw new IOException("configured_doh_unavailable", failure);
  }

  static Lookup lookupProfile(String name, SocketFactory factory, DnsProfile profile)
      throws UnknownHostException {
    Exception failure = null;
    long deadline = System.nanoTime() + 6000000000L;
    for (int type : new int[] {1, 28})
      try {
        if (type == 28
            && factory instanceof AddressFamily
            && !((AddressFamily) factory).ipv6Available()) break;
        long remaining = (deadline - System.nanoTime()) / 1000000L;
        if (remaining <= 0) break;
        byte[] q = query(name, type);
        long begin = System.nanoTime();
        byte[] answer = exchangeProfile(q, factory, profile, remaining);
        List<InetAddress> addresses = DnsReply.addresses(q, answer);
        if (!addresses.isEmpty() && addresses.size() <= 32)
          return new Lookup(addresses, DnsReply.minimumAnswerTtl(answer), begin);
      } catch (Exception e) {
        failure = e;
        break;
      }
    UnknownHostException ex = new UnknownHostException("configured_node_doh_failed");
    if (failure != null) ex.initCause(failure);
    throw ex;
  }

  private static InetAddress numeric(String value) throws IOException {
    if (value.indexOf(':') >= 0) return InetAddress.getByName(value); // literal IPv6 only
    String[] parts = value.split("\\.");
    byte[] ip = new byte[4];
    for (int i = 0; i < 4; i++) ip[i] = (byte) Integer.parseInt(parts[i]);
    return InetAddress.getByAddress(ip);
  }

  private static byte[] dot(byte[] q, InetAddress ip, String host, SocketFactory factory)
      throws IOException {
    return dot(q, ip, host, factory, 4000);
  }

  private static byte[] dot(
      byte[] q, InetAddress ip, String host, SocketFactory factory, long timeoutMs)
      throws IOException {
    int timeout = (int) Math.max(1, Math.min(4000, timeoutMs));
    PoolOwner owner = owner(factory);
    Connections pool = owner == null ? null : owner.dnsConnections();
    String key = host + "|" + ip.getHostAddress();
    long deadline = System.nanoTime() + timeout * 1000000L;
    IOException failure = null;
    for (int attempt = 0; attempt < 2; attempt++) {
      if (owner != null) owner.checkDnsReuse();
      SSLSocket tls = pool == null ? null : pool.take(key);
      boolean reused = tls != null, saved = false;
      Socket plain = null;
      try {
        int left = (int) Math.max(1, (deadline - System.nanoTime()) / 1000000L);
        if (System.nanoTime() >= deadline) throw new SocketTimeoutException("dot_deadline");
        if (tls == null) {
          plain = factory == null ? new Socket(Proxy.NO_PROXY) : factory.createSocket();
          long phase = System.nanoTime();
          try {
            plain.connect(new InetSocketAddress(ip, 853), left);
          } catch (IOException e) {
            Diagnostics.failure("dns", "dot_tcp", e, (System.nanoTime() - phase) / 1000000L);
            throw e;
          }
          plain.setSoTimeout((int) Math.max(1, (deadline - System.nanoTime()) / 1000000L));
          SSLSocketFactory tlsFactory = (SSLSocketFactory) SSLSocketFactory.getDefault();
          tls = (SSLSocket) tlsFactory.createSocket(plain, host, 853, true);
          SSLParameters parameters = tls.getSSLParameters();
          parameters.setEndpointIdentificationAlgorithm("HTTPS");
          tls.setSSLParameters(parameters);
          tls.setSoTimeout((int) Math.max(1, (deadline - System.nanoTime()) / 1000000L));
          phase = System.nanoTime();
          try {
            tls.startHandshake();
          } catch (IOException e) {
            Diagnostics.failure("dns", "dot_tls", e, (System.nanoTime() - phase) / 1000000L);
            throw e;
          }
        }
        if (owner != null) owner.checkDnsReuse();
        if (System.nanoTime() >= deadline) throw new SocketTimeoutException("dot_deadline");
        tls.setSoTimeout((int) Math.max(1, (deadline - System.nanoTime()) / 1000000L));
        DataOutputStream out = new DataOutputStream(tls.getOutputStream());
        out.writeShort(q.length);
        out.write(q);
        out.flush();
        DataInputStream in = new DataInputStream(tls.getInputStream());
        int length = in.readUnsignedShort();
        if (length < 12 || length > 4096) throw new IOException("dns_size");
        byte[] answer = new byte[length];
        in.readFully(answer);
        try {
          DnsReply.validate(q, answer, Routing.compile("server all"), 4096);
        } catch (Exception e) {
          throw new IOException("dns_response", e);
        }
        if (owner != null) owner.checkDnsReuse();
        if (System.nanoTime() >= deadline) throw new SocketTimeoutException("dot_deadline");
        saved = pool != null && pool.save(key, tls);
        return answer;
      } catch (IOException e) {
        failure = e;
        if (!reused || Thread.currentThread().isInterrupted()) throw e;
      } finally {
        if (!saved) {
          closeSocket(tls);
          closeSocket(plain);
        }
      }
    }
    throw new IOException("dot_unavailable", failure);
  }

  private static void closeSocket(Socket socket) {
    if (socket == null) return;
    try {
      socket.close();
    } catch (IOException ignored) {
    }
  }

  // IPv4-first bootstrap: a usable A result must not wait on or be discarded by AAAA.
  static final class Lookup {
    final List<InetAddress> addresses;
    final long ttlSeconds, started;

    Lookup(List<InetAddress> a, long t, long s) {
      addresses = a;
      ttlSeconds = t;
      started = s;
    }
  }

  static List<InetAddress> lookup(String host, SocketFactory factory) throws UnknownHostException {
    return lookupResult(host, factory).addresses;
  }

  static Lookup lookupResult(String host, SocketFactory factory) throws UnknownHostException {
    if (Routing.literal(host))
      return new Lookup(
          Collections.singletonList(InetAddress.getByName(host)), 0, System.nanoTime());
    Exception failure = null;
    for (int type : new int[] {1, 28}) {
      try {
        byte[] q = query(host, type);
        long started = System.nanoTime();
        byte[] answer = exchange(q, factory);
        List<InetAddress> ips = DnsReply.addresses(q, answer);
        if (!ips.isEmpty() && ips.size() <= 32)
          return new Lookup(ips, DnsReply.minimumAnswerTtl(answer), started);
      } catch (Exception e) {
        failure = e;
        break;
      }
    }
    UnknownHostException ex = new UnknownHostException("encrypted_dns_failed");
    if (failure != null) ex.initCause(failure);
    throw ex;
  }
}
