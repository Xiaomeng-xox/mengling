package com.example.mengling;

import java.io.*;
import java.util.Locale;
import org.json.JSONArray;
import org.json.JSONObject;

/** 先确定发布标签。后续两个数据文件及其摘要始终使用同一个标签。 */
final class GeoRelease {
  private static final String REPO = "Loyalsoldier/v2ray-rules-dat";
  private static final String API = "https://api.github.com/repos/" + REPO + "/releases/latest";
  static final String CDN = "https://cdn.jsdelivr.net/gh/" + REPO + "@";
  private static final String SNAPSHOT = "4db4dacc2a4c020df2de73dab9e4cbc0fc60288e";
  static final String RAW = "https://raw.githubusercontent.com/" + REPO + "/" + SNAPSHOT + "/";
  final String base;
  final int provider;
  final String[] direct = new String[2];

  GeoRelease(int provider) {
    this.provider = provider;
    tag = new java.text.SimpleDateFormat("yyyyMMddHHmm", Locale.ROOT).format(new java.util.Date());
    base = "https://raw.githubusercontent.com/" + GeoOrigin.NAMES[provider] + "/release/";
  }

  String mirror() {
    return snapshot() ? RAW : "https://cdn.jsdelivr.net/gh/" + GeoOrigin.NAMES[provider] + "@release/";
  }
  final long[] sizes = new long[2];

  // Only for a first installation when the release service is unreachable.
  GeoRelease() {
    provider = 0;
    tag = "202612290344";
    base = CDN + SNAPSHOT + "/";
    hashes[0] = "ee2eef2e340ee28729eb2a81929e20fc4662a98151f893f1a04bf4b275606ffc";
    hashes[1] = "ec84273c9e8512618f0d0afd3b582034b35748b64d903990ba48eb7e9af694dd";
  }

  final String tag;
  final String[] hashes = new String[2];

  private GeoRelease(JSONObject json, GeoTransfer transfer) throws Exception {
    provider = 0;
    tag = json.getString("tag_name");
    if (!tag.matches("[0-9]{12}") || json.getBoolean("draft") || json.getBoolean("prerelease"))
      throw new IOException("geo_release");
    base = "https://github.com/" + REPO + "/releases/download/" + tag + "/";
    transfer.stage("manifest", "github", "正在获取校验信息…");
    JSONArray assets = json.getJSONArray("assets");
    for (int i = 0; i < hashes.length; i++) {
      String file = GeoDownload.FILES[i];
      JSONObject data = asset(assets, file);
      sizes[i] = data.optLong("size", 0);
      asset(assets, file + ".sha256sum");
      String[] sum = transfer.read(base + file + ".sha256sum", 512).trim().split("\\s+");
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

  static GeoRelease latest(GeoTransfer transfer) throws Exception {
    transfer.stage("version", "github", "正在检查最新版本…");
    return new GeoRelease(new JSONObject(transfer.read(API, 512 * 1024)), transfer);
  }

  boolean snapshot() {
    return base.startsWith(CDN);
  }

  static String failure(Exception error) {
    String code = String.valueOf(error.getMessage());
    if ("geo_http_429".equals(code)) return "下载请求过于频繁，请稍后重试";
    if ("geo_http_403".equals(code)) return "下载服务拒绝访问（HTTP 403）";
    if (code.matches("geo_http_[0-9]{3}")) return "下载服务返回 HTTP " + code.substring(9);
    switch (code) {
      case "geo_url": return "请使用两个不同的 HTTPS 文件直链";
      case "geo_digest": return "请填写 64 位十六进制 SHA-256 或留空";
      case "geo_incompatible": return "缺少当前路由规则需要的分组，请检查来源和分流规则";
      case "geo_import": return "无法读取这两个文件，请按 GeoIP、GeoSite 的顺序重新选择";
      case "geo_offline": return "网络尚未恢复，请联网后重试";
      case "geo_attempts_exhausted": return "已达到本次下载的尝试上限";
      case "geo_dns_failed": return "域名解析失败，请检查 DNS";
      case "geo_connect_failed": return "无法连接下载服务";
      case "geo_connect_timeout": return "连接下载服务超时";
      case "geo_transfer_timeout": return "文件传输超时";
      case "geo_read_timeout": return "等待服务器响应超时";
      case "geo_tls_failed": return "安全连接失败，请检查网络和系统时间";
      case "geo_storage_failed": return "保存失败，请检查可用空间";
      case "geo_checksum_failed": return "文件校验失败";
      case "geo_index_failed": return "无法建立索引，请检查两份文件的格式和顺序";
      case "geo_rules_failed": return "请检查路由规则和分组";
      case "geo_range_failed": return "服务器返回的文件范围或长度不符";
      case "geo_manifest_failed": return "无法获取有效的版本或校验信息";
      case "geo_redirect_failed": return "下载地址未通过检查";
      case "geo_downgrade": return "已拒绝旧版本";
      case "geo_cancelled": return "已取消下载";
      default: return "文件传输中断，请检查网络后重试";
    }
  }
}
