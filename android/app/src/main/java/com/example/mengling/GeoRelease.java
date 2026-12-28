package com.example.mengling;

import java.io.*;
import java.net.URL;
import java.util.Locale;
import javax.net.ssl.HttpsURLConnection;
import org.json.JSONArray;
import org.json.JSONObject;

/** 先确定发布标签。后续两个数据文件及其摘要始终使用同一个标签。 */
final class GeoRelease {
  private static final String REPO = "Loyalsoldier/v2ray-rules-dat";
  private static final String API = "https://api.github.com/repos/" + REPO + "/releases/latest";
  private final String base;
  final String tag;
  final String[] hashes = new String[2];

  private GeoRelease(JSONObject json) throws Exception {
    tag = json.getString("tag_name");
    if (!tag.matches("[0-9]{12}") || json.getBoolean("draft") || json.getBoolean("prerelease"))
      throw new IOException("geo_release");
    base = "https://github.com/" + REPO + "/releases/download/" + tag + "/";
    JSONArray assets = json.getJSONArray("assets");
    for (int i = 0; i < hashes.length; i++) {
      String file = GeoDownload.FILES[i];
      JSONObject data = asset(assets, file);
      asset(assets, file + ".sha256sum");
      String[] sum = read(base + file + ".sha256sum", 512).trim().split("\\s+");
      if (sum.length != 2 || !sum[0].matches("[0-9a-fA-F]{64}")
          || !(file.equals(sum[1]) || ("*" + file).equals(sum[1])))
        throw new IOException("geo_manifest");
      hashes[i] = sum[0].toLowerCase(Locale.ROOT);
      if (!data.isNull("digest") && !("sha256:" + hashes[i]).equals(data.getString("digest")))
        throw new IOException("geo_digest");
    }
  }

  private static JSONObject asset(JSONArray assets, String name) throws Exception {
    for (int j = 0; j < assets.length(); j++) {
      JSONObject item = assets.getJSONObject(j);
      if (name.equals(item.getString("name")) && "uploaded".equals(item.getString("state")))
        return item;
    }
    throw new IOException("geo_incomplete");
  }

  static GeoRelease latest() throws Exception {
    return new GeoRelease(new JSONObject(read(API, 512 * 1024)));
  }

  private static HttpsURLConnection open(String address, int limit) throws IOException {
    URL url = new URL(address);
    for (int step = 0; step < 5; step++) {
      GeoDownload.checkCancelled();
      String host = url.getHost();
      if (!"https".equals(url.getProtocol()) || url.getUserInfo() != null
          || (url.getPort() != -1 && url.getPort() != 443)
          || !("api.github.com".equals(host) || "github.com".equals(host)
              || "release-assets.githubusercontent.com".equals(host)
              || "objects.githubusercontent.com".equals(host)))
        throw new IOException("geo_redirect");
      HttpsURLConnection c = (HttpsURLConnection) url.openConnection();
      c.setInstanceFollowRedirects(false);
      c.setUseCaches(false);
      c.setConnectTimeout(15000);
      c.setReadTimeout(30000);
      c.setRequestProperty("User-Agent", "MengLing-Geo");
      c.setRequestProperty("Accept-Encoding", "identity");
      boolean ok = false;
      try {
        int code = c.getResponseCode();
        if (code == 200 && c.getContentLengthLong() <= limit) {
          ok = true;
          return c;
        }
        String location = c.getHeaderField("Location");
        if (location == null || (code != 301 && code != 302 && code != 303
            && code != 307 && code != 308)) throw new IOException("geo_http");
        url = new URL(url, location);
      } finally {
        if (!ok) c.disconnect();
      }
    }
    throw new IOException("geo_redirect");
  }

  private static String read(String address, int limit) throws IOException {
    HttpsURLConnection c = open(address, limit);
    try (InputStream in = c.getInputStream()) {
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      byte[] buffer = new byte[4096];
      for (int n; (n = in.read(buffer)) != -1; ) {
        GeoDownload.checkCancelled();
        if (n == 0 || out.size() + n > limit) throw new IOException("geo_manifest");
        out.write(buffer, 0, n);
      }
      return out.toString("UTF-8");
    } finally {
      c.disconnect();
    }
  }

  void download(File target, int i) throws Exception {
    HttpsURLConnection c = open(base + GeoDownload.FILES[i], GeoDownload.MAX_FILE);
    try (InputStream in = c.getInputStream(); FileOutputStream out = new FileOutputStream(target)) {
      GeoDownload.verify(in, out, hashes[i]);
      out.getFD().sync();
    } finally {
      c.disconnect();
    }
  }
}
