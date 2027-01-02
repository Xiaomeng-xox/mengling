package com.example.mengling;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.UnknownHostException;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;
import javax.net.SocketFactory;
import okhttp3.Call;
import okhttp3.ConnectionPool;
import okhttp3.Dns;
import okhttp3.EventListener;
import okhttp3.Handshake;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Protocol;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;

/** 通过 HTTPS POST 查询 DNS，用固定地址连接并按域名验证证书。 */
final class DohTransport {
  private static final MediaType DNS = MediaType.parse("application/dns-message");

  private DohTransport() {}

  static byte[] exchange(
      byte[] query, final String host, final InetAddress address, SocketFactory sockets)
      throws IOException {
    return exchange(query, host, address, sockets, 8000);
  }

  static final class Pool implements java.io.Closeable {
    private static final class Entry {
      final ConnectionPool pool;
      final OkHttpClient client;

      Entry(ConnectionPool p, OkHttpClient c) {
        pool = p;
        client = c;
      }
    }

    private final java.util.LinkedHashMap<String, Entry> entries =
        new java.util.LinkedHashMap<String, Entry>(8, .75f, true);
    private boolean closed;

    synchronized Entry get(final String host, final InetAddress address, SocketFactory sockets)
        throws IOException {
      if (closed) throw new IOException("dns_pool_closed");
      String key = host + "|" + address.getHostAddress();
      Entry e = entries.get(key);
      if (e != null) return e;
      if (entries.size() >= 8) {
        String first = entries.keySet().iterator().next();
        entries.remove(first).pool.evictAll();
      }
      ConnectionPool pool = new ConnectionPool(2, 30, TimeUnit.SECONDS);
      OkHttpClient.Builder builder =
          new OkHttpClient.Builder()
              .proxy(Proxy.NO_PROXY)
              .dns(
                  new Dns() {
                    public List<InetAddress> lookup(String name) throws UnknownHostException {
                      if (!host.equalsIgnoreCase(name))
                        throw new UnknownHostException("doh_bootstrap_host");
                      return Collections.singletonList(address);
                    }
                  })
              .connectionPool(pool)
              .followRedirects(false)
              .followSslRedirects(false)
              .retryOnConnectionFailure(false);
      if (sockets != null) builder.socketFactory(sockets);
      e = new Entry(pool, builder.build());
      entries.put(key, e);
      return e;
    }

    public synchronized void close() {
      if (closed) return;
      closed = true;
      for (Entry e : entries.values()) e.pool.evictAll();
      entries.clear();
    }
  }

  static byte[] exchange(
      byte[] query,
      final String host,
      final InetAddress address,
      SocketFactory sockets,
      long timeoutMs)
      throws IOException {
    long timeout = Math.max(1, Math.min(8000, timeoutMs));
    EncryptedDns.PoolOwner owner =
        sockets instanceof EncryptedDns.PoolOwner ? (EncryptedDns.PoolOwner) sockets : null;
    if (owner != null) owner.checkDnsReuse();
    Pool pool = owner == null ? new Pool() : owner.dnsConnections().doh;
    final long started = System.nanoTime();
    Response response = null;
    try {
      Pool.Entry entry = pool.get(host, address, sockets);
      OkHttpClient client =
          entry
              .client
              .newBuilder()
              .eventListener(
                  new EventListener() {
                    private String phase = "http";
                    private long phaseStart = started;
                    private boolean opened;

                    @Override
                    public void connectionAcquired(Call call, okhttp3.Connection connection) {
                      if (!opened) Diagnostics.event("dns", "doh_pool", "reused", -1);
                      opened = false;
                      phase = "http";
                      phaseStart = System.nanoTime();
                    }

                    @Override
                    public void connectStart(Call call, InetSocketAddress endpoint, Proxy proxy) {
                      opened = true;
                      phase = "tcp";
                      phaseStart = System.nanoTime();
                    }

                    @Override
                    public void secureConnectStart(Call call) {
                      long now = System.nanoTime();
                      phase = "tls";
                      Diagnostics.event(
                          "dns", "doh_tcp", "ok", (now - phaseStart) / 1000000L);
                      phaseStart = now;
                    }

                    @Override
                    public void secureConnectEnd(Call call, Handshake handshake) {
                      long now = System.nanoTime();
                      phase = "http";
                      Diagnostics.event(
                          "dns", "doh_tls", "ok", (now - phaseStart) / 1000000L);
                      phaseStart = now;
                    }

                    @Override
                    public void connectFailed(
                        Call call,
                        InetSocketAddress endpoint,
                        Proxy proxy,
                        Protocol protocol,
                        IOException e) {
                      opened = false;
                      Diagnostics.failure(
                          "dns",
                          "tls".equals(phase) ? "doh_tls" : "doh_tcp",
                          e,
                          (System.nanoTime() - phaseStart) / 1000000L);
                    }

                    @Override
                    public void callFailed(Call call, IOException e) {
                      if ("http".equals(phase))
                        Diagnostics.failure(
                            "dns", "doh_http", e, (System.nanoTime() - phaseStart) / 1000000L);
                    }
                  })
              .connectTimeout(Math.min(4000, timeout), TimeUnit.MILLISECONDS)
              .readTimeout(Math.min(5000, timeout), TimeUnit.MILLISECONDS)
              .writeTimeout(Math.min(4000, timeout), TimeUnit.MILLISECONDS)
              .callTimeout(timeout, TimeUnit.MILLISECONDS)
              .build();
      Request request =
          new Request.Builder()
              .url("https://" + host + "/dns-query")
              .header("Accept", "application/dns-message")
              .header("Cache-Control", "no-store")
              .post(RequestBody.create(DNS, query))
              .build();
      if (owner != null) owner.checkDnsReuse();
      response = client.newCall(request).execute();
      if (response.code() != 200 || response.body() == null) throw new IOException("doh_http");
      String type = response.header("Content-Type");
      if (type == null || !"application/dns-message".equalsIgnoreCase(type.split(";", 2)[0].trim()))
        throw new IOException("doh_content_type");
      byte[] result = read(response.body().byteStream());
      if (owner != null) owner.checkDnsReuse();
      return result;
    } finally {
      try {
        if (response != null) response.close();
      } finally {
        if (owner == null) pool.close();
      }
    }
  }

  static byte[] read(InputStream in) throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    byte[] buffer = new byte[1024];
    int n;
    while ((n = in.read(buffer)) != -1) {
      if (n == 0) continue;
      if (out.size() + n > 4096) throw new IOException("dns_size");
      out.write(buffer, 0, n);
    }
    if (out.size() < 12) throw new IOException("dns_size");
    return out.toByteArray();
  }
}
