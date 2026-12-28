package com.example.mengling;

import android.content.Context;
import java.io.*;
import java.net.URL;
import java.security.MessageDigest;
import java.util.*;
import javax.net.ssl.HttpsURLConnection;

/** GeoIP 和 GeoSite 必须来自同一次发布。下载与校验只在后台执行。 */
final class GeoDownload {
  private static final String VERSION = "8cd39ab5316c24bef113be813f26bf5abea58311";
  private static final String BASE =
      "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/" + VERSION + "/";
  private static final String[] FILES = {"geoip.dat", "geosite.dat"};
  private static final String[] HASHES = {
      "ee2eef2e340ee28729eb2a81929e20fc4662a98151f893f1a04bf4b275606ffc",
      "400682ef3f25b6ef6a5881e205409284f79ebd990436d3ebe97d40666e9f824c"
  };
  private static final int MAX_FILE = 64 * 1024 * 1024;
  private static File active;

  private GeoDownload() {}

  private static File directory(Context context) {
    return new File(context.getNoBackupFilesDir(), "geo-" + VERSION);
  }

  static synchronized void check(Context context, String rules) throws Exception {
    try {
      Routing.compile(rules);
    } catch (IOException bundled) {
      File dir = directory(context);
      if (active != null && "geo_group_missing_or_large".equals(bundled.getMessage()))
        throw new IllegalArgumentException("geo_group_missing_or_large", bundled);
      if (!dir.isDirectory()) throw bundled;
      for (int i = 0; i < FILES.length; i++) {
        try (InputStream in = new FileInputStream(new File(dir, FILES[i]))) {
          verify(in, null, i);
        }
      }
      try {
        activate(dir, rules);
      } catch (IOException invalid) {
        if ("geo_group_missing_or_large".equals(invalid.getMessage()))
          throw new IllegalArgumentException("geo_group_missing_or_large", invalid);
        throw invalid;
      }
    }
  }

  static synchronized void install(Context context, String rules) throws Exception {
    File dir = directory(context);
    File tmp = new File(dir.getParentFile(), dir.getName() + ".part");
    if (!tmp.isDirectory() && !tmp.mkdir()) throw new IOException("geo_storage");
    try {
      for (int i = 0; i < FILES.length; i++) {
        checkCancelled();
        download(tmp, i);
      }
      byte[] index = buildIndex(tmp);
      checkCancelled();
      if (dir.exists()) {
        remove(dir);
      }
      if (!tmp.renameTo(dir)) throw new IOException("geo_storage");
      activate(dir, rules, index);
    } finally {
      remove(tmp);
    }
  }

  private static void checkCancelled() throws InterruptedIOException {
    if (Thread.currentThread().isInterrupted()) throw new InterruptedIOException("geo_cancelled");
  }

  private static void remove(File dir) {
    for (String f : FILES) new File(dir, f).delete();
    dir.delete();
  }

  private static void download(File dir, int i) throws Exception {
    HttpsURLConnection c = (HttpsURLConnection) new URL(BASE + FILES[i]).openConnection();
    c.setInstanceFollowRedirects(false);
    c.setUseCaches(false);
    c.setConnectTimeout(15000);
    c.setReadTimeout(30000);
    c.setRequestProperty("Accept-Encoding", "identity");
    try {
      if (c.getResponseCode() != 200 || c.getContentLengthLong() > MAX_FILE)
        throw new IOException("geo_http");
      try (InputStream in = c.getInputStream();
          FileOutputStream out = new FileOutputStream(new File(dir, FILES[i]))) {
        verify(in, out, i);
        out.getFD().sync();
      }
    } finally {
      c.disconnect();
    }
  }

  private static void verify(InputStream in, OutputStream out, int i) throws Exception {
    MessageDigest digest = MessageDigest.getInstance("SHA-256");
    byte[] buf = new byte[32768];
    int total = 0;
    long started = System.nanoTime();
    for (int n; (n = in.read(buf)) != -1; ) {
      checkCancelled();
      total += n;
      if (n == 0 || total > MAX_FILE || System.nanoTime() - started > 180000000000L)
        throw new IOException("geo_transfer");
      digest.update(buf, 0, n);
      if (out != null) out.write(buf, 0, n);
    }
    byte[] bytes = digest.digest();
    for (int j = 0; j < bytes.length; j++)
      if ((bytes[j] & 255) != Integer.parseInt(HASHES[i].substring(j * 2, j * 2 + 2), 16))
        throw new IOException("geo_checksum");
  }

  private static void activate(File dir, String rules) throws Exception {
    activate(dir, rules, buildIndex(dir));
  }

  private static void activate(final File dir, String rules, final byte[] index) throws Exception {
    GeoData.Source files = new GeoData.Source() {
      public InputStream open(String name) throws IOException {
        if ("geo/index.tsv".equals(name)) return new ByteArrayInputStream(index);
        for (String file : FILES)
          if (("geo/" + file).equals(name)) return new FileInputStream(new File(dir, file));
        throw new IOException("geo_file");
      }
    };
    synchronized (Routing.class) {
      synchronized (GeoData.class) {
        GeoData.Source old = GeoData.replace(files);
        try {
          Routing.resetCache();
          Routing.compile(rules);
          active = dir;
        } catch (Exception error) {
          GeoData.replace(old);
          Routing.resetCache();
          throw error;
        }
      }
    }
  }

  // 文件最外层是 repeated GeoIP / GeoSite。逐组扫描，避免将整库载入内存。
  static byte[] buildIndex(File dir) throws IOException {
    StringBuilder rows = new StringBuilder();
    Set<String> names = new HashSet<String>();
    for (String file : FILES) {
      boolean site = file.equals("geosite.dat");
      try (DataInputStream in = new DataInputStream(
          new BufferedInputStream(new FileInputStream(new File(dir, file))))) {
        int offset = 0;
        for (int tag; (tag = in.read()) != -1; ) {
          checkCancelled();
          if (tag != 10) throw new IOException("geo_list");
          offset++;
          int size = 0;
          for (int shift = 0; ; shift += 7) {
            if (shift > 21) throw new IOException("geo_length");
            int b = in.readUnsignedByte();
            offset++;
            size |= (b & 127) << shift;
            if (b < 128) break;
          }
          if (size <= 0 || size > MAX_FILE - offset) throw new IOException("geo_length");
          if (size > 8388608) {
            int left = size;
            while (left > 0) {
              int skip = in.skipBytes(left);
              if (skip == 0) throw new EOFException();
              left -= skip;
            }
          } else {
            byte[] group = new byte[size];
            in.readFully(group);
            appendGroup(rows, names, group, file, site, offset);
          }
          offset += size;
        }
      }
    }
    if (!names.contains("geoip-cn:private") || !names.contains("geoip-cn:cn")
        || !names.contains("geosite:cn")) throw new IOException("geo_incomplete");
    return rows.toString().getBytes("UTF-8");
  }

  private static void appendGroup(StringBuilder rows, Set<String> names, byte[] group,
      String file, boolean site, int offset) throws IOException {
    GeoData.Proto root = new GeoData.Proto(group);
    String code = null;
    int count = 0, regex = 0;
    while (root.more()) {
      int tag = root.tag();
      if (tag == 10) code = root.text().toLowerCase(Locale.ROOT);
      else if (tag == 18) {
        count++;
        GeoData.Proto item = root.sub();
        if (site) while (item.more()) {
          int field = item.tag();
          if (field == 8) {
            if (item.var() == 1) regex++;
          } else item.skip(field);
        }
      } else root.skip(tag);
    }
    if (code == null || code.isEmpty() || code.indexOf('\t') >= 0
        || code.indexOf('\n') >= 0 || code.indexOf('\r') >= 0)
      throw new IOException("geo_code");
    String suffix = "\t" + file + "\t" + offset + "\t" + group.length + "\t" + count
        + "\t" + regex + "\n";
    String name = (site ? "geosite:" : "geoip:") + code;
    if (!names.add(name) || names.size() > 4998) throw new IOException("geo_index");
    rows.append(name).append(suffix);
    if (!site && ("cn".equals(code) || "private".equals(code))) {
      if (count == 0) throw new IOException("geo_empty");
      names.add("geoip-cn:" + code);
      rows.append("geoip-cn:").append(code).append(suffix);
    }
  }
}
