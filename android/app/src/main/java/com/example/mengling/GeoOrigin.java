package com.example.mengling;

import android.content.Context;
import android.content.SharedPreferences;
import java.io.IOException;
import java.util.Locale;
import okhttp3.HttpUrl;

/** 更新来源与当前已安装的数据库分开保存。 */
final class GeoOrigin {
  static final int CUSTOM = 3, LOCAL = 4;
  static final String[] NAMES = {
    "Loyalsoldier/v2ray-rules-dat",
    "runetfreedom/russia-v2ray-rules-dat",
    "Chocolate4U/Iran-v2ray-rules",
    "自定义 HTTPS 地址", "本地导入"
  };
  final int id;
  final String[] urls, sums;
  final long revision;

  private GeoOrigin(int id, String[] urls, String[] sums, long revision) {
    this.id = id;
    this.urls = urls;
    this.sums = sums;
    this.revision = revision;
  }

  static synchronized GeoOrigin get(Context context) {
    SharedPreferences p = GeoDownload.prefs(context);
    int id = p.getInt("provider", 0);
    if (id < 0 || id > CUSTOM) id = 0;
    return new GeoOrigin(id, new String[]{p.getString("ipUrl", ""), p.getString("siteUrl", "")},
        new String[]{p.getString("ipSum", ""), p.getString("siteSum", "")},
        p.getLong("revision", 0));
  }

  static String address(String value) throws IOException {
    if (value == null || value.length() > 4096) throw new IOException("geo_url");
    HttpUrl url = HttpUrl.parse(value);
    if (url == null || !url.isHttps() || url.port() != 443
        || url.fragment() != null || !url.username().isEmpty() || !url.password().isEmpty()
        || value.indexOf('\\') >= 0 || url.host().contains(":") || url.host().matches("[0-9.]+")
        || !url.host().contains(".") || url.host().endsWith(".local"))
      throw new IOException("geo_url");
    return url.toString();
  }

  static synchronized void choose(Context context, int id, String[] values) throws IOException {
    if (id < 0 || id > CUSTOM) throw new IOException("geo_url");
    SharedPreferences p = GeoDownload.prefs(context);
    GeoOrigin current = get(context);
    boolean changed = id != current.id;
    SharedPreferences.Editor edit = p.edit();
    if (id == CUSTOM) {
      String ip = address(values[0].trim()), site = address(values[1].trim());
      if (ip.equals(site)) throw new IOException("geo_url");
      changed |= !ip.equals(current.urls[0]) || !site.equals(current.urls[1]);
      edit.putString("ipUrl", ip).putString("siteUrl", site);
      for (int i = 0; i < 2; i++) {
        String hash = values[2+i].trim().toLowerCase(Locale.ROOT);
        if (!hash.isEmpty() && !hash.matches("[a-f0-9]{64}")) throw new IOException("geo_digest");
        changed |= !hash.equals(current.sums[i]);
        edit.putString(i == 0 ? "ipSum" : "siteSum", hash);
      }
    }
    if (!changed) return;
    edit.putInt("provider", id).putLong("revision", p.getLong("revision", 0) + 1)
        .putBoolean("auto", false).apply();
    GeoUpdateJob.enable(context, false);
  }

  private static String checksum(String text, String file) throws IOException {
    String[] parts = text.trim().split("\\s+");
    if (parts.length != 2 || !parts[0].matches("[0-9A-Fa-f]{64}")
        || !(parts[1].equals(file) || parts[1].equals("release/" + file)))
      throw new IOException("geo_manifest");
    return parts[0].toLowerCase(Locale.ROOT);
  }

  GeoRelease resolve(GeoTransfer transfer) throws Exception {
    if (id == 0) return GeoRelease.latest(transfer);
    GeoRelease release = new GeoRelease(id);
    if (id == CUSTOM) {
      for (int i = 0; i < 2; i++) {
        release.direct[i] = address(urls[i]);
        if (!sums[i].isEmpty()) {
          if (!sums[i].matches("[a-f0-9]{64}")) throw new IOException("geo_digest");
          release.hashes[i] = sums[i];
        }
      }
      return release;
    }
    for (int i = 0; i < 2; i++) {
      transfer.stage("manifest", "raw", "正在检查校验信息 · " + GeoDownload.FILES[i]);
      String file = GeoDownload.FILES[i];
      String suffix = file + ".sha256sum";
      String data;
      try {
        data = transfer.read(release.base + suffix, 512);
      } catch (IOException error) {
        GeoDownload.checkCancelled();
        if (!transfer.canFallback(transfer.reason(error))) throw error;
        transfer.stage("manifest", "jsdelivr", "正在通过同源镜像检查校验信息…");
        data = transfer.read(release.mirror() + suffix, 512);
      }
      release.hashes[i] = checksum(data, file);
    }
    return release;
  }
}
