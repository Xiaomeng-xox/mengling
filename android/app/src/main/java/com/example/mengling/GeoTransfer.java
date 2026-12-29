package com.example.mengling;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import java.io.*;
import java.net.*;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLException;
import okhttp3.Call;
import okhttp3.EventListener;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;

/** One update owns its HTTP calls. Only fixed stage and source names reach diagnostics. */
final class GeoTransfer extends EventListener {
  final Thread owner = Thread.currentThread();
  final GeoDownload.Progress progress;
  final long started = System.nanoTime();
  private final ConnectivityManager manager;
  private final OkHttpClient client;
  private volatile Call current;
  private boolean custom;
  private OkHttpClient customClient;

  private OkHttpClient directClient() {
    if (customClient == null) {
      customClient = client.newBuilder().proxy(Proxy.NO_PROXY).dns(new okhttp3.Dns() {
        public java.util.List<InetAddress> lookup(String host) throws UnknownHostException {
          java.util.List<InetAddress> result = new java.util.ArrayList<InetAddress>();
          for (InetAddress ip : okhttp3.Dns.SYSTEM.lookup(host)) {
            byte[] b = ip.getAddress();
            if (ip.isAnyLocalAddress() || ip.isLinkLocalAddress() || ip.isLoopbackAddress()
                || ip.isSiteLocalAddress() || ip.isMulticastAddress()) continue;
            if (b.length == 16 && (b[0] & 254) == 252) continue;
            if (b.length == 4 && (b[0] == 0 || (b[0] == 100 && (b[1] & 192) == 64))) continue;
            result.add(ip);
          }
          if (result.isEmpty()) throw new UnknownHostException();
          return result;
        }
      }).build();
    }
    return customClient;
  }
  private volatile boolean connected;
  private volatile boolean cancelled;
  private String phase = "version", source = "github";
  private long mark = started, deadline;
  private int bytes;
  private static final int MAX_ATTEMPTS = 4;
  private final java.util.Map<String, Long> retryAt = new java.util.HashMap<String, Long>();
  private final int[] requests = new int[2];
  private final long[] remaining = {300000000000L, 300000000000L};

  GeoTransfer(Context context, GeoDownload.Progress progress) {
    this(context, progress, new OkHttpClient.Builder());
  }

  GeoTransfer(Context context, GeoDownload.Progress progress, OkHttpClient.Builder builder) {
    this.progress = progress;
    manager = context == null ? null : context.getSystemService(ConnectivityManager.class);
    client = builder.eventListener(this).fastFallback(true).followRedirects(false)
        .followSslRedirects(false).connectTimeout(8, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS).build();
  }

  public void requestHeadersStart(Call call) {
    if (call == current) connected = true;
  }

  void cancel() {
    cancelled = true;
    Call active = current;
    if (active != null) active.cancel();
  }

  private void check() throws IOException {
    GeoDownload.checkCancelled();
    if (cancelled || owner.isInterrupted()) throw new InterruptedIOException("geo_cancelled");
    if (deadline != 0 && System.nanoTime() >= deadline) throw new IOException("geo_transfer_timeout");
  }

  private String network() {
    try {
      if (manager != null) {
        NetworkCapabilities caps = manager.getNetworkCapabilities(manager.getActiveNetwork());
        if (caps == null) return "offline";
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return "vpn";
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return "wifi";
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) return "mobile";
      }
    } catch (SecurityException ignored) {}
    return "other";
  }

  private void waitForNetwork() throws IOException {
    if (!"offline".equals(network())) return;
    progress.show("等待网络恢复…", 0, 0);
    for (int i = 0; i < 32 && "offline".equals(network()); i++) {
      check();
      try {
        Thread.sleep(250);
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        throw new InterruptedIOException("geo_cancelled");
      }
    }
    check();
    if ("offline".equals(network())) throw new IOException("geo_offline");
  }

  void stage(String name, String origin, String title) {
    phase = name;
    source = origin;
    mark = System.nanoTime();
    bytes = 0;
    progress.show(title, 0, 0);
  }

  void log(String event) {
    Diagnostics.geo(event, phase, source, network(), bytes,
        (System.nanoTime() - ("geo_success".equals(event) ? started : mark)) / 1000000L);
  }

  boolean canFallback(String code) {
    if (!phase.matches("version|manifest|geoip|geosite")) return false;
    return code.matches("geo_(dns_failed|connect_failed|connect_timeout|read_timeout|transfer_failed|http_[0-9]{3}|range_failed)");
  }

  String reason(Exception e) {
    if (cancelled || owner.isInterrupted()) return "geo_cancelled";
    if (deadline != 0 && System.nanoTime() >= deadline) return "geo_transfer_timeout";
    if ("geo_incompatible".equals(e.getMessage()) || "geo_url".equals(e.getMessage())
        || "geo_import".equals(e.getMessage()))
      return e.getMessage();
    if (e instanceof UnknownHostException) return "geo_dns_failed";
    if (e instanceof SSLException) return "geo_tls_failed";
    if (e instanceof InterruptedIOException) return connected ? "geo_read_timeout" : "geo_connect_timeout";
    String code = String.valueOf(e.getMessage());
    if (code.matches("geo_(http_[0-9]{3}|dns_failed|connect_failed|tls_failed|checksum_failed|"
        + "storage_failed|redirect_failed|range_failed|transfer_failed|connect_timeout|"
        + "read_timeout|transfer_timeout|cancelled|offline|attempts_exhausted)"))
      return code;
    if ("geo_checksum".equals(code) || "geo_digest".equals(code)) return "geo_checksum_failed";
    if ("geo_storage".equals(code) || "storage".equals(phase)) return "geo_storage_failed";
    if ("geo_redirect".equals(code)) return "geo_redirect_failed";
    if ("geo_range".equals(code)) return "geo_range_failed";
    if ("geo_update_cancelled".equals(code)) return "geo_cancelled";
    if ("geo_downgrade".equals(code)) return code;
    if ("index".equals(phase)) return "geo_index_failed";
    if ("rules".equals(phase)) return "geo_rules_failed";
    if (e instanceof SocketException) return "geo_connect_failed";
    if (e instanceof IOException && !code.startsWith("geo_")) return "geo_transfer_failed";
    if ("version".equals(phase) || "manifest".equals(phase)) return "geo_manifest_failed";
    return "geo_transfer_failed";
  }

  private Response open(String address, long offset, String etag) throws IOException {
    URL url = new URL(address);
    String initial = url.getHost();
    boolean fixedHost = (custom && !"github.com".equals(initial))
        || "cdn.jsdelivr.net".equals(initial) || "raw.githubusercontent.com".equals(initial);
    for (int step = 0; step < 5; step++) {
      check();
      String host = url.getHost();
      boolean allowed = fixedHost ? initial.equals(host) :
          "api.github.com".equals(host) || "github.com".equals(host)
          || "release-assets.githubusercontent.com".equals(host)
          || "objects.githubusercontent.com".equals(host);
      if (!allowed || url.getRef() != null || !"https".equals(url.getProtocol()) || url.getUserInfo() != null
          || (url.getPort() != -1 && url.getPort() != 443) || url.toString().contains("\\"))
        throw new IOException("geo_redirect");
      if (custom) GeoOrigin.address(url.toString());
      Request.Builder request = new Request.Builder().url(url).header("User-Agent", "MengLing-Geo")
          .header("Accept-Encoding", "identity");
      if (offset > 0) request.header("Range", "bytes=" + offset + "-").header("If-Range", etag);
      connected = false;
      Call call = (custom ? directClient() : client).newCall(request.build());
      current = call;
      check();
      long budget = deadline - System.nanoTime();
      if (budget <= 0) throw new IOException("geo_transfer_timeout");
      call.timeout().timeout(budget, TimeUnit.NANOSECONDS);
      Response response = call.execute();
      int code = response.code();
      if (code == 200 || (code == 206 && offset > 0)) return response;
      if (code == 429) {
        try (Response limited = response) {
          noteRateLimit(initial, limited);
        }
        throw new IOException("geo_http_429");
      }
      String location = response.header("Location");
      response.close();
      if (location == null || (code != 301 && code != 302 && code != 303
          && code != 307 && code != 308)) throw new IOException("geo_http_" + code);
      url = new URL(url, location);
    }
    throw new IOException("geo_redirect");
  }

  private void noteRateLimit(String host, Response response) {
    String value = response.header("Retry-After", "").trim();
    long delay = 30000;
    if (value.matches("[0-9]{1,12}")) {
      delay = TimeUnit.SECONDS.toMillis(Long.parseLong(value));
    } else {
      java.util.Date date = response.headers().getDate("Retry-After");
      if (date != null) delay = Math.max(0, date.getTime() - System.currentTimeMillis());
    }
    retryAt.put(host, System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(Math.min(delay, 86400000L)));
  }

  private boolean limited(String address) throws MalformedURLException {
    Long until = retryAt.get(new URL(address).getHost());
    return until != null && until - System.nanoTime() > 0;
  }

  String read(String address, int limit) throws IOException {
    waitForNetwork();
    deadline = System.nanoTime() + 30000000000L;
    try (Response response = open(address, 0, null)) {
      InputStream in = response.body().byteStream();
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      byte[] buffer = new byte[4096];
      for (int n; (n = in.read(buffer)) != -1; ) {
        check();
        if (n == 0 || (long) out.size() + n > limit) throw new IOException("geo_manifest");
        out.write(buffer, 0, n);
        bytes = out.size();
      }
      return out.toString("UTF-8");
    } finally {
      current = null;
      deadline = 0;
    }
  }

  void close() {
    cancel();
    client.connectionPool().evictAll();
  }

  private static boolean strong(String tag) {
    return tag != null && tag.matches("\"[!#-~]{1,240}\"");
  }

  private static String validator(File meta, String identity) {
    try (DataInputStream in = new DataInputStream(new FileInputStream(meta))) {
      String tag = in.readUTF();
      if (identity.equals(in.readUTF()) && strong(tag)) return tag;
    } catch (IOException ignored) {}
    return null;
  }

  private static void saveValidator(File meta, String identity, String tag) throws IOException {
    if (meta.exists() && !meta.delete()) throw new IOException("geo_storage");
    if (!strong(tag)) return;
    try (DataOutputStream out = new DataOutputStream(new FileOutputStream(meta))) {
      out.writeUTF(tag);
      out.writeUTF(identity);
    } catch (IOException error) {
      throw new IOException("geo_storage", error);
    }
  }

  void download(GeoRelease release, File target, int i, boolean reserveSnapshot) throws Exception {
    String file = GeoDownload.FILES[i];
    String name = i == 0 ? "geoip" : "geosite";
    String label = i == 0 ? "1/2  GeoIP" : "2/2  GeoSite";
    String hash = release.hashes[i];
    File meta = new File(target.getPath() + ".resume");
    custom = release.provider == GeoOrigin.CUSTOM;
    String identity = release.provider + ":" + (release.provider == 0 ? release.tag : "") + ":" + hash;
    if (custom) identity += ":" + GeoDownload.fingerprint(release.direct[i]);
    check();
    long expectedSize = release.sizes[i];
    if (hash != null && target.isFile() && (expectedSize <= 0 || target.length() == expectedSize)) {
      stage(name, "local", "正在校验缓存 · " + label);
      try (InputStream in = new FileInputStream(target)) {
        GeoDownload.verify(in, null, hash);
        bytes = (int) target.length();
        meta.delete();
        log("geo_reused");
        return;
      } catch (IOException incomplete) {
        check();
      }
    }
    int attempts = MAX_ATTEMPTS - requests[i] - (reserveSnapshot ? 1 : 0);
    if (attempts <= 0) throw new IOException("geo_attempts_exhausted");
    boolean snapshot = release.snapshot();
    String primary = custom ? "custom" : snapshot ? "snapshot" : release.provider == 0 ? "github" : "raw";
    String base = custom ? release.direct[i] : release.base + file;
    String secondary = snapshot ? "raw" : "jsdelivr";
    String backup = custom ? base : release.mirror() + file;
    boolean alternate = snapshot && requests[i] > 0;
    if (target.length() > 0) {
      if (validator(meta, identity + ":" + primary) != null) alternate = false;
      else if (validator(meta, identity + ":" + secondary) != null) alternate = true;
    }
    String last = null;
    boolean retriedPartial = false;
    for (int attempt = 0; attempt < attempts; attempt++) {
      check();
      if (remaining[i] <= 0) throw new IOException("geo_transfer_timeout");
      if (custom) alternate = false;
      if (limited(alternate ? backup : base)) {
        alternate = !alternate;
        if (custom || limited(alternate ? backup : base)) throw new IOException("geo_http_429");
      }
      String origin = alternate ? secondary : primary;
      String provider = custom ? "自定义来源" : snapshot ? (alternate ? "GitHub Raw" : "jsDelivr") + " 快照 " + release.tag
          : alternate ? "jsDelivr" : release.provider == 0 ? "GitHub" : "GitHub Raw";
      String title = label + " · " + provider + (attempt > 0 ? " · 重试 " + attempt : "");
      stage(name, origin, title);
      if (last != null) log(last.equals(origin) ? "geo_retry" : "geo_source_fallback");
      last = origin;
      waitForNetwork();
      String address = alternate ? backup : base;
      String key = identity + ":" + origin;
      String tag = validator(meta, key);
      long offset = tag == null ? 0 : target.length();
      if (offset >= GeoDownload.MAX_FILE || (release.sizes[i] > 0 && offset >= release.sizes[i]))
        offset = 0;
      requests[i]++;
      long begin = System.nanoTime();
      deadline = begin + remaining[i];
      try {
        try (Response response = open(address, offset, tag)) {
          long size = response.body().contentLength();
          boolean resume = response.code() == 206;
          if (resume) {
            String range = response.header("Content-Range");
            if (range == null || !range.matches("bytes [0-9]{1,9}-[0-9]{1,9}/[0-9]{1,9}")
                || !tag.equals(response.header("ETag"))) throw new IOException("geo_range");
            long total = Long.parseLong(range.substring(range.indexOf('/') + 1));
            if (total <= offset || !range.equals("bytes " + offset + "-" + (total - 1) + "/" + total)
                || (size >= 0 && size != total - offset)) throw new IOException("geo_range");
            size = total;
          } else {
            offset = 0;
          }
          long expected = release.sizes[i];
          if (size > GeoDownload.MAX_FILE || expected > GeoDownload.MAX_FILE
              || (expected > 0 && size >= 0 && size != expected)) throw new IOException("geo_range");
          if (expected > 0) size = expected;
          bytes = (int) offset;
          if (resume) log("geo_resume");
          try (FileOutputStream out = new FileOutputStream(target, resume)) {
            if (!resume) saveValidator(meta, key, response.header("ETag"));
            copy(response.body().byteStream(), out, title, size);
          } catch (FileNotFoundException e) {
            throw new IOException("geo_storage", e);
          }
        }
        progress.show("正在校验 · " + label, 0, 0);
        try (InputStream in = new FileInputStream(target)) {
          release.hashes[i] = GeoDownload.verify(in, null, hash);
        }
        meta.delete();
        log("geo_verified");
        return;
      } catch (IOException error) {
        String code = reason(error);
        if ("geo_cancelled".equals(code)) throw error;
        if ("geo_range_failed".equals(code) || "geo_http_416".equals(code)) meta.delete();
        if ("geo_checksum_failed".equals(code)) {
          meta.delete();
          target.delete();
        }
        if (attempt + 1 == attempts || "geo_transfer_timeout".equals(code)
            || error instanceof SSLException
            || "geo_redirect_failed".equals(code) || "geo_storage_failed".equals(code))
          throw new IOException(code, error);
        boolean partial = !retriedPartial && bytes > 0 && target.length() > 0
            && validator(meta, key) != null && (code.equals("geo_transfer_failed")
                || code.equals("geo_read_timeout") || code.equals("geo_connect_failed"));
        // Leave both snapshot paths available when both live sources failed without progress.
        if (reserveSnapshot && attempt == 1 && !retriedPartial && !partial && canFallback(code))
          throw new IOException(code, error);
        if (partial) {
          retriedPartial = true;
        } else {
          alternate = !alternate;
        }
        log(code);
      } finally {
        current = null;
        remaining[i] -= System.nanoTime() - begin;
        deadline = 0;
      }
    }
  }

  private void copy(InputStream in, FileOutputStream out, String title, long size) throws IOException {
    byte[] buffer = new byte[32768];
    long next = System.nanoTime() + 250000000L;
    progress.show(title, bytes, size);
    for (int n; (n = in.read(buffer)) != -1; ) {
      check();
      if (n == 0 || (long) bytes + n > GeoDownload.MAX_FILE || (size >= 0 && (long) bytes + n > size))
        throw new IOException("geo_range");
      try {
        out.write(buffer, 0, n);
      } catch (IOException e) {
        throw new IOException("geo_storage", e);
      }
      bytes += n;
      long now = System.nanoTime();
      if (now >= next) {
        progress.show(title, bytes, size);
        next = now + 250000000L;
      }
    }
    if (size >= 0 && bytes != size) throw new EOFException();
    try {
      out.getFD().sync();
    } catch (IOException e) {
      throw new IOException("geo_storage", e);
    }
    progress.show(title, bytes, bytes);
  }
}
