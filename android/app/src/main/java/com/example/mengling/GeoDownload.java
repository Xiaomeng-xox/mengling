package com.example.mengling;

import android.content.Context;
import android.content.SharedPreferences;
import java.io.*;
import java.security.MessageDigest;
import java.util.*;

/** 版本目录只写一次。更新只切换下次连接使用的目录，运行中的会话保留原有数据。 */
final class GeoDownload {
  static final String[] FILES = {"geoip.dat", "geosite.dat"};
  static final int MAX_FILE = 64 * 1024 * 1024;
  private static final String LEGACY = "8cd39ab5316c24bef113be813f26bf5abea58311";
  private static final String BUILTIN = "assets";
  private static final Object UPDATE = new Object();
  private static volatile String active = BUILTIN;

  private GeoDownload() {}

  static SharedPreferences prefs(Context c) {
    return c.getSharedPreferences("ml_geo_updates", Context.MODE_PRIVATE);
  }

  private static File dir(Context c, String key) {
    return new File(c.getNoBackupFilesDir(), "geo-" + key);
  }

  private static String selected(Context c) {
    String key = prefs(c).getString("selected", null);
    if (key != null) return key;
    return dir(c, LEGACY).isDirectory() ? LEGACY : BUILTIN;
  }

  private static String label(String key) {
    if (BUILTIN.equals(key)) return "内置资源";
    if (LEGACY.equals(key)) return "旧版离线库";
    return key.substring(0, 12);
  }

  static String summary(Context c) {
    String key = selected(c);
    String previous = prefs(c).getString("previous", null);
    String origin = BUILTIN.equals(key) ? "APK 内置" : GeoOrigin.NAMES[provider(dir(c, key))];
    StringBuilder info = new StringBuilder("下次连接使用 ").append(origin);
    if (!BUILTIN.equals(key)) info.append("\n版本 ").append(label(key));
    for (String file : FILES) {
      long size = 0;
      if (BUILTIN.equals(key)) {
        try (InputStream in = c.getAssets().open("geo/" + file)) {
          size = in.available();
        } catch (IOException missing) {}
      } else size = new File(dir(c, key), file).length();
      info.append("\n").append(file).append("  ").append(size <= 0 ? "未安装" :
          String.format(Locale.ROOT, "%.2f MB", size / 1000000.0));
    }
    return info.toString()
        + (previous == null ? "" : "\n可回滚至 " + label(previous));
  }

  private static int provider(File folder) {
    try (DataInputStream in = new DataInputStream(new FileInputStream(new File(folder, "hashes")))) {
      in.readUTF();
      in.readUTF();
      int id = in.read();
      return id >= 0 && id <= GeoOrigin.LOCAL ? id : 0;
    } catch (IOException missing) {
      return 0;
    }
  }

  private static String[] hashes(File folder) throws IOException {
    if (folder.getName().equals("geo-" + LEGACY)) {
      // 只用于读取升级前已下载的本地文件。
      return new String[] {
          "ee2eef2e340ee28729eb2a81929e20fc4662a98151f893f1a04bf4b275606ffc",
          "400682ef3f25b6ef6a5881e205409284f79ebd990436d3ebe97d40666e9f824c"
      };
    }
    try (DataInputStream in = new DataInputStream(new FileInputStream(new File(folder, "hashes")))) {
      String[] values = {in.readUTF(), in.readUTF()};
      for (String value : values)
        if (!value.matches("[0-9a-f]{64}")) throw new IOException("geo_manifest");
      return values;
    }
  }

  private static GeoData.Source source(Context c, String key) throws Exception {
    if (BUILTIN.equals(key)) return GeoData.bundled();
    File folder = dir(c, key);
    String[] sums = hashes(folder);
    for (int i = 0; i < FILES.length; i++) {
      try (InputStream in = new FileInputStream(new File(folder, FILES[i]))) {
        verify(in, null, sums[i]);
      }
    }
    return files(folder, buildIndex(folder));
  }

  static synchronized void check(Context c, String rules) throws Exception {
    String key = selected(c);
    try {
      activate(c, key, rules);
    } catch (InterruptedIOException cancelled) {
      throw cancelled;
    } catch (Exception failed) {
      String previous = prefs(c).getString("previous", null);
      String recovered = null;
      for (String candidate : new String[]{BUILTIN, previous}) {
        if (candidate == null || candidate.equals(key)) continue;
        try {
          activate(c, candidate, rules);
          recovered = candidate;
          break;
        } catch (InterruptedIOException cancelled) {
          throw cancelled;
        } catch (Exception unavailable) {
          checkCancelled();
        }
      }
      if (recovered == null) throw failed;
      prefs(c).edit().putString("selected", recovered).remove("previous").apply();
      Diagnostics.event("vpn", "route_preflight", "geo_fallback", -1);
    }
  }

  private static void activate(Context c, String key, String rules) throws Exception {
    if (active.equals(key)) {
      Routing.compile(rules);
      return;
    }
    GeoData.Source next = source(c, key);
    synchronized (Routing.class) {
      synchronized (GeoData.class) {
        GeoData.Source old = GeoData.replace(next);
        try {
          Routing.resetCache();
          Routing.compile(rules);
          active = key;
        } catch (Exception error) {
          GeoData.replace(old);
          Routing.resetCache();
          throw error;
        }
      }
    }
  }

  private static void validate(GeoData.Source candidate, String rules) throws Exception {
    synchronized (Routing.class) {
      synchronized (GeoData.class) {
        GeoData.Source old = GeoData.replace(candidate);
        try {
          Routing.validateDatabase(rules);
        } finally {
          GeoData.replace(old);
        }
      }
    }
  }

  interface Progress {
    void show(String stage, int bytes, long length);
  }

  private static final Progress SILENT = new Progress() {
    public void show(String stage, int bytes, long length) {}
  };

  static void install(Context c, String rules, Progress progress) throws Exception {
    update(c, rules, false, progress, true);
    progress.show("正在加载路由规则…", 0, 0);
    try {
      check(c, rules);
    } catch (Exception error) {
      String code = Thread.currentThread().isInterrupted() ? "geo_cancelled" : "geo_rules_failed";
      Diagnostics.event("vpn", "route_preflight", code, -1);
      throw new IOException(code, error);
    }
  }

  static String update(Context c, String rules, boolean automatic) throws Exception {
    return update(c, rules, automatic, SILENT);
  }

  static String update(Context c, String rules, boolean automatic, Progress progress) throws Exception {
    return update(c, rules, automatic, progress, false);
  }

  private static String update(Context c, String rules, boolean automatic, Progress progress,
      boolean missing) throws Exception {
    synchronized (UPDATE) {
      checkCancelled();
      if (automatic && !prefs(c).getBoolean("auto", false)) return "自动更新已关闭";
      GeoTransfer transfer = new GeoTransfer(c, progress);
      activeTransfer = transfer;
      try {
        transfer.log("geo_start");
        String current = selected(c);
        GeoOrigin origin = GeoOrigin.get(c);
        boolean first = origin.id == 0 && !automatic && missing && BUILTIN.equals(current);
        String result;
        try {
          GeoRelease release = origin.resolve(transfer);
          result = prepare(c, rules, automatic, transfer, current, release, first, origin);
        } catch (IOException error) {
          String code = transfer.reason(error);
          if (!first || !transfer.canFallback(code)) throw error;
          checkCancelled();
          transfer.log(code);
          transfer.stage("version", "snapshot", "正在切换到备用快照…");
          transfer.log("geo_source_fallback");
          result = prepare(c, rules, false, transfer, current, new GeoRelease(), false, origin);
        }
        transfer.log("geo_success");
        return result;
      } catch (Exception error) {
        String reason = transfer.reason(error);
        transfer.log(reason);
        throw new IOException(reason, error);
      } finally {
        activeTransfer = null;
        transfer.close();
      }
    }
  }

  private static volatile GeoTransfer activeTransfer;

  static void cancel(Thread worker) {
    if (worker == null) return;
    worker.interrupt();
    GeoTransfer transfer = activeTransfer;
    if (transfer != null && transfer.owner == worker) transfer.cancel();
  }

  private static String prepare(Context c, String rules, boolean automatic, GeoTransfer transfer,
      String current, GeoRelease release, boolean reserveSnapshot, GeoOrigin origin) throws Exception {
    Progress progress = transfer.progress;
    boolean same = !BUILTIN.equals(current) && provider(dir(c, current)) == release.provider;
    if (same && release.provider == 0 && !LEGACY.equals(current)
        && release.tag.compareTo(label(current)) < 0) throw new IOException("geo_downgrade");
    File old = dir(c, current);
    String[] sums = null;
    if (!BUILTIN.equals(current)) {
      try {
        sums = hashes(old);
        if (same && (release.provider != 0 || release.tag.equals(label(current)))
            && Arrays.equals(sums, release.hashes)) {
          validate(source(c, current), rules);
          return "已是最新版本 · " + GeoOrigin.NAMES[release.provider];
        }
      } catch (IOException damaged) {
        checkCancelled();
      }
    }
    transfer.stage("storage", "local", "正在准备文件…");
    File tmp = dir(c, release.snapshot() ? "snapshot" : "pending");
    if (!tmp.isDirectory() && !tmp.mkdir()) throw new IOException("geo_storage");
    for (int i = 0; i < FILES.length; i++) {
      File out = new File(tmp, FILES[i]);
      if (sums != null && sums[i].equals(release.hashes[i])) {
        try (InputStream in = new FileInputStream(new File(old, FILES[i]));
            FileOutputStream copy = new FileOutputStream(out)) {
          progress.show("正在校验本地 " + FILES[i], 0, 0);
          verify(in, copy, sums[i]);
          copy.getFD().sync();
          new File(out.getPath() + ".resume").delete();
          continue;
        } catch (IOException damaged) {
          checkCancelled();
        }
      }
      if (release.snapshot() && !out.exists()) {
        File cached = new File(dir(c, "pending"), FILES[i]);
        if (cached.isFile() && !new File(cached.getPath() + ".resume").exists()) {
          try (InputStream in = new FileInputStream(cached)) {
            verify(in, null, release.hashes[i]);
            cached.renameTo(out);
          } catch (IOException ignored) {
            checkCancelled();
          }
        }
      }
      transfer.download(release, out, i, reserveSnapshot);
    }
    return publish(c, rules, automatic, transfer, current, release, tmp, origin);
  }

  static String importFiles(Context c, String rules, android.net.Uri[] pair, Progress progress)
      throws Exception {
    synchronized (UPDATE) {
      checkCancelled();
      if (pair == null || pair.length != 2 || pair[0] == null || pair[1] == null
          || pair[0].equals(pair[1])) throw new IOException("geo_import");
      String current = selected(c);
      File tmp = dir(c, "import");
      remove(tmp);
      if (!tmp.mkdir()) throw new IOException("geo_storage_failed");
      GeoRelease release = new GeoRelease(GeoOrigin.LOCAL);
      GeoTransfer transfer = new GeoTransfer(c, progress);
      try {
        for (int i = 0; i < 2; i++) {
          checkCancelled();
          if (!"content".equals(pair[i].getScheme())) throw new IOException("geo_import");
          transfer.stage("import", "local", "正在导入 " + (i + 1) + "/2 · " + FILES[i]);
          try (InputStream in = c.getContentResolver().openInputStream(pair[i]);
              FileOutputStream out = new FileOutputStream(new File(tmp, FILES[i]))) {
            if (in == null) throw new IOException("geo_import");
            release.hashes[i] = verify(in, out, null);
            out.getFD().sync();
          }
        }
        String result = publish(c, rules, false, transfer, current, release, tmp, null);
        GeoUpdateJob.enable(c, false);
        return result;
      } catch (Exception error) {
        String reason = transfer.reason(error);
        if ("geo_transfer_failed".equals(reason)) reason = "geo_import";
        transfer.log(reason);
        throw new IOException(reason, error);
      } finally {
        transfer.close();
        remove(tmp);
      }
    }
  }

  private static String publish(Context c, String rules, boolean automatic, GeoTransfer transfer,
      String current, GeoRelease release, File tmp, GeoOrigin origin) throws Exception {
    String key = release.tag + "-" + UUID.randomUUID();
    File target = dir(c, key);
    transfer.stage("storage", "local", "正在保存校验信息…");
    try (FileOutputStream raw = new FileOutputStream(new File(tmp, "hashes"));
        DataOutputStream out = new DataOutputStream(raw)) {
      for (String sum : release.hashes) out.writeUTF(sum);
      out.writeByte(release.provider);
      raw.getFD().sync();
    }
    transfer.stage("index", "local", "正在生成路由索引…");
    byte[] index = buildIndex(tmp);
    transfer.stage("rules", "local", "正在验证路由规则…");
    try {
      validate(files(tmp, index), rules);
    } catch (InterruptedIOException cancelled) {
      throw cancelled;
    } catch (Exception incompatible) {
      throw new IOException("geo_incompatible", incompatible);
    }
    String previous = current;
    boolean unchanged = false;
    try {
      validate(source(c, current), rules);
      File installed = dir(c, current);
      unchanged = !BUILTIN.equals(current) && provider(installed) == release.provider
          && (release.provider != 0 || release.tag.equals(label(current)))
          && Arrays.equals(hashes(installed), release.hashes);
    } catch (InterruptedIOException cancelled) {
      throw cancelled;
    } catch (Exception invalid) {
      previous = prefs(c).getString("previous", null);
    }
    transfer.stage("storage", "local", "正在保存已验证的版本…");
    synchronized (GeoDownload.class) {
      checkCancelled();
      synchronized (GeoOrigin.class) {
        if ((origin != null && origin.revision != GeoOrigin.get(c).revision)
            || !current.equals(selected(c)) || (automatic && !prefs(c).getBoolean("auto", false)))
          throw new IOException("geo_update_cancelled");
        // 重复导入或无摘要的直链更新，不应挤掉真正可回滚的版本。
        if (unchanged) {
          remove(tmp);
          return "文件与当前版本相同，已保留回滚记录";
        }
        if (!tmp.renameTo(target)) throw new IOException("geo_storage");
        SharedPreferences.Editor change = prefs(c).edit().putString("selected", key)
            .putString("previous", previous);
        if (release.provider == GeoOrigin.LOCAL) change.putBoolean("auto", false);
        if (!change.commit()) throw new IOException("geo_storage");
      }
      prune(c, key, previous);
      remove(dir(c, release.snapshot() ? "pending" : "snapshot"));
    }
    return (release.provider == GeoOrigin.LOCAL ? "导入成功，自动更新已关闭" :
        "已更新 " + GeoOrigin.NAMES[release.provider]) + "，下次连接生效";
  }

  static String restoreBundled(Context c, String rules) throws Exception {
    synchronized (UPDATE) {
      synchronized (GeoDownload.class) {
        validate(GeoData.bundled(), rules);
        checkCancelled();
        String current = selected(c);
        SharedPreferences.Editor edit = prefs(c).edit().putBoolean("auto", false);
        if (!BUILTIN.equals(current)) edit.putString("previous", current).putString("selected", BUILTIN);
        if (!edit.commit()) throw new IOException("geo_storage");
        return "已恢复内置库，下次连接生效。自动更新已关闭";
      }
    }
  }

  static String rollback(Context c, String rules) throws Exception {
    synchronized (UPDATE) {
      synchronized (GeoDownload.class) {
        String previous = prefs(c).getString("previous", null);
        if (previous == null) return "没有可回滚的版本";
        validate(source(c, previous), rules);
        checkCancelled();
        if (!prefs(c).edit().putString("selected", previous).remove("previous")
            .putBoolean("auto", false).commit()) throw new IOException("geo_storage");
        return "已回滚至 " + label(previous) + "，下次连接生效。自动更新已关闭";
      }
    }
  }

  private static void prune(Context c, String key, String previous) {
    File[] dirs = c.getNoBackupFilesDir().listFiles();
    if (dirs == null) return;
    for (File folder : dirs) {
      String name = folder.getName();
      if (!name.matches("geo-[0-9]{12}-[a-f0-9-]{36}")) continue;
      String id = name.substring(4);
      if (!key.equals(id) && !id.equals(previous) && !id.equals(active)) remove(folder);
    }
  }
  static void checkCancelled() throws InterruptedIOException {
    if (Thread.currentThread().isInterrupted()) throw new InterruptedIOException("geo_cancelled");
  }

  private static void remove(File dir) {
    for (String f : FILES) {
      new File(dir, f).delete();
      new File(dir, f + ".resume").delete();
    }
    new File(dir, "hashes").delete();
    dir.delete();
  }

  static String fingerprint(String value) throws Exception {
    return hex(MessageDigest.getInstance("SHA-256").digest(value.getBytes("UTF-8")));
  }

  private static String hex(byte[] digest) {
    StringBuilder result = new StringBuilder(64);
    for (byte b : digest) result.append(Integer.toHexString(256 | (b & 255)).substring(1));
    return result.toString();
  }

  static String verify(InputStream in, OutputStream out, String hash) throws Exception {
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
      if (out != null) {
        try {
          out.write(buf, 0, n);
        } catch (IOException error) {
          throw new IOException("geo_storage", error);
        }
      }
    }
    String actual = hex(digest.digest());
    if (hash != null && !actual.equals(hash)) throw new IOException("geo_checksum");
    return actual;
  }

  private static GeoData.Source files(final File dir, final byte[] index) {
    return new GeoData.Source() {
      public InputStream open(String name) throws IOException {
        if ("geo/index.tsv".equals(name)) return new ByteArrayInputStream(index);
        for (String file : FILES)
          if (("geo/" + file).equals(name)) return new FileInputStream(new File(dir, file));
        throw new IOException("geo_file");
      }
    };
  }

  // 文件最外层是 repeated GeoIP / GeoSite。逐组扫描，避免将整库载入内存。
  static byte[] buildIndex(File dir) throws IOException {
    return buildIndex(files(dir, null));
  }

  static byte[] buildIndex(GeoData.Source assets) throws IOException {
    StringBuilder rows = new StringBuilder();
    Set<String> names = new HashSet<String>();
    for (String file : FILES) {
      int before = names.size();
      boolean site = file.equals("geosite.dat");
      try (DataInputStream in = new DataInputStream(
          new BufferedInputStream(assets.open("geo/" + file)))) {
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
      if (names.size() == before) throw new IOException("geo_incomplete");
    }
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
        boolean found = false;
        while (item.more()) {
          int field = item.tag();
          if (!site && field == 10) {
            GeoData.Proto address = item.sub();
            int length = address.end - address.p;
            if (length != 4 && length != 16) throw new IOException("geo_cidr");
            found = true;
          } else if (site && field == 18) {
            found = item.sub().more();
          } else if (site && field == 8) {
            if (item.var() == 1) regex++;
          } else item.skip(field);
        }
        if (!found) throw new IOException("geo_entry");
      } else root.skip(tag);
    }
    if (code == null || code.isEmpty() || code.length() > 256 || code.indexOf('\t') >= 0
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
