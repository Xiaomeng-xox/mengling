package com.example.mengling;

import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.util.*;

/** 解析节点链接，校验连接参数并生成编辑字段。 */
final class NodeFields {
  static final String[] keys = {
    "transport", "security", "sni", "alpn", "ech", "auth_id", "bootstrap_ip", "require_hybrid_kem", "ech_config"
  };
  static final String[] labels = {
    "主通道传输方式",
    "安全层",
    "服务器名称 SNI",
    "主通道 ALPN",
    "节点 ECH（留空或 auto 允许普通 TLS，off 关闭，required 强制）",
    "授权 ID",
    "固定节点 IPv4（可选高级设置）",
    "强制混合密钥协商（true / false）",
    "节点 ECHConfigList（十六进制，由节点提供）"
  };

  static boolean validId(String id) {
    return id != null
        && id.matches(
            "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-7[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}");
  }

  final URI original;
  final Map<String, String> values = new LinkedHashMap<String, String>();
  final List<String> extra = new ArrayList<String>();
  private final List<String> parts = new ArrayList<String>();

  NodeFields(String raw) throws Exception {
    original = new URI(raw);
    if (original.getRawQuery() == null) return;
    for (String part : original.getRawQuery().split("&", -1)) {
      String[] pair = part.split("=", 2);
      String k = parameterName(pair[0]);
      if ("utls".equals(k) || "ars".equals(k)) continue;
      if (Arrays.asList(keys).contains(k)) {
        if (values.containsKey(k)) throw new IllegalArgumentException("参数重复");
        if ("ech".equals(k) && pair.length == 1) {
          values.put(k, "required");
        } else {
          values.put(k, pair.length == 2 ? decode(pair[1]) : "");
        }
      } else extra.add(part);
      parts.add(part);
    }
    bootstrapAddress(values.get("bootstrap_ip"));
    if (values.containsKey("require_hybrid_kem") && values.get("require_hybrid_kem").isEmpty())
      throw new IllegalArgumentException("hybrid_policy_invalid");
    hybridRequired(values.get("require_hybrid_kem"));
  }

  // Use the same key when validating, detecting duplicates and editing a link.
  private static String parameterName(String encoded) throws Exception {
    String key = decode(encoded);
    if ("ech_config".equalsIgnoreCase(key.trim())) return "ech_config";
    return "ech".equalsIgnoreCase(key.trim()) ? "ech" : key;
  }

  enum EchPolicy {
    OFF("ECH 已关闭"),
    AUTO("H2 / H3 暂未启用 ECH，节点域名可能暴露"),
    CONFIGURED("已配置 ECH · 握手失败将阻止连接"),
    REQUIRED("缺少有效 ECH 配置，已阻止连接和测速"),
    INVALID("节点参数无效，已阻止连接和测速");

    final String notice;

    EchPolicy(String notice) {
      this.notice = notice;
    }

    boolean blocksConnection() {
      return this == REQUIRED || this == INVALID;
    }
  }

  EchPolicy echPolicy() {
    String value = values.get("ech");
    if (values.containsKey("ech_config")) {
      if (value == null || !("required".equalsIgnoreCase(value) || "true".equalsIgnoreCase(value)
          || "on".equalsIgnoreCase(value) || "1".equals(value) || "auto".equalsIgnoreCase(value)))
        return EchPolicy.INVALID;
      return echConfig() == null ? EchPolicy.REQUIRED : EchPolicy.CONFIGURED;
    }
    if (value == null || value.isEmpty() || "auto".equalsIgnoreCase(value))
      return EchPolicy.AUTO;
    if ("off".equalsIgnoreCase(value) || "false".equalsIgnoreCase(value))
      return EchPolicy.OFF;
    // Unknown non-empty values have always required protection.
    return EchPolicy.REQUIRED;
  }

  // Only the single RFC 9849 configuration emitted by the paired server is supported.
  byte[] echConfig() {
    String hex = values.get("ech_config");
    if (hex == null || hex.length() > 2048 || (hex.length() & 1) != 0 ||
        !hex.matches("[0-9a-fA-F]+")) return null;
    byte[] raw = new byte[hex.length() / 2];
    for (int i = 0; i < raw.length; i++)
      raw[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
    if (raw.length < 52 || u16(raw,0) != raw.length - 2 || u16(raw,2) != 0xfe0d
        || u16(raw,4) != raw.length - 6 || u16(raw,7) != 32 || u16(raw,9) != 32) return null;
    int suites = u16(raw,43);
    int pos = 45 + suites;
    if (suites == 0 || suites % 4 != 0 || pos + 4 > raw.length) return null;
    int size = raw[pos + 1] & 255;
    if (size == 0 || pos + size + 4 != raw.length || u16(raw,raw.length - 2) != 0) return null;
    String outer = new String(raw,pos + 2,size,java.nio.charset.StandardCharsets.US_ASCII);
    if (outer.equalsIgnoreCase(original.getHost()) || !outer.matches("[a-zA-Z0-9.-]+")) return null;
    return raw;
  }

  private static int u16(byte[] b, int p) {
    return ((b[p] & 255) << 8) | (b[p + 1] & 255);
  }

  boolean echRequired() {
    return echPolicy() == EchPolicy.CONFIGURED || echBlocked();
  }

  boolean echBlocked() {
    return echPolicy().blocksConnection();
  }

  boolean matchesSession(String origin, String authId, java.net.InetAddress bootstrap,
      boolean hybrid) throws Exception {
    return "ml".equalsIgnoreCase(original.getScheme())
        && original.getRawUserInfo() == null && original.getHost() != null
        && (original.getRawPath() == null || original.getRawPath().isEmpty())
        && origin.equalsIgnoreCase("https://" + original.getHost() + ":" + original.getPort())
        && validId(authId) && authId.equalsIgnoreCase(values.get("auth_id"))
        && java.util.Objects.equals(bootstrap, bootstrapAddress(values.get("bootstrap_ip")))
        && hybrid == hybridRequired(values.get("require_hybrid_kem"));
  }

  static boolean hybridRequired(String value) {
    if (value == null || value.isEmpty() || "false".equals(value)) return false;
    if ("true".equals(value)) return true;
    throw new IllegalArgumentException("hybrid_policy_invalid");
  }

  // Explicit per-node address only; never resolve a hostname here.
  static java.net.InetAddress bootstrapAddress(String value) throws java.net.UnknownHostException {
    if (value == null || value.isEmpty()) return null;
    if (!value.matches("([0-9]{1,3}\\.){3}[0-9]{1,3}"))
      throw new java.net.UnknownHostException("bootstrap_ipv4_invalid");
    String[] parts = value.split("\\.");
    byte[] address = new byte[4];
    for (int i = 0; i < 4; i++) {
      int n = Integer.parseInt(parts[i]);
      if (n > 255 || (parts[i].length() > 1 && parts[i].startsWith("0")))
        throw new java.net.UnknownHostException("bootstrap_ipv4_invalid");
      address[i] = (byte) n;
    }
    java.net.InetAddress ip = java.net.InetAddress.getByAddress(address);
    if (ip.isAnyLocalAddress()
        || ip.isMulticastAddress()
        || ip.isLoopbackAddress()
        || ip.isLinkLocalAddress()
        || (address[0] & 255) >= 240)
      throw new java.net.UnknownHostException("bootstrap_ipv4_invalid");
    return ip;
  }

  static String decode(String s) throws Exception {
    return URLDecoder.decode(s.replace("+", "%2B"), "UTF-8");
  }

  static String encode(String s) throws Exception {
    return URLEncoder.encode(s, "UTF-8").replace("+", "%20");
  }

  String build(String name, String host, String port, Map<String, String> fields) throws Exception {
    if (name.trim().isEmpty()
        || name.length() > 100
        || host.isEmpty()
        || host.length() > 255
        || !host.matches("[A-Za-z0-9.:\\[\\]-]+")
        || !port.matches("[0-9]{1,5}")) throw new IllegalArgumentException();
    bootstrapAddress(fields.get("bootstrap_ip"));
    hybridRequired(fields.get("require_hybrid_kem"));
    int number = Integer.parseInt(port);
    if (number < 1 || number > 65535) throw new IllegalArgumentException();
    URI base = new URI("ml", null, host, number, null, null, null);
    if (base.getHost() == null) throw new IllegalArgumentException();
    ArrayList<String> query = new ArrayList<String>();
    for (String part : parts) {
      String k = parameterName(part.split("=", 2)[0]);
      if (!values.containsKey(k) || values.get(k).equals(fields.get(k))) query.add(part);
      else if (!fields.get(k).isEmpty()) query.add(k + "=" + encode(fields.get(k)));
    }
    for (String k : keys)
      if (!values.containsKey(k) && !fields.get(k).isEmpty())
        query.add(k + "=" + encode(fields.get(k)));
    StringBuilder s = new StringBuilder(base.toASCIIString());
    for (int i = 0; i < query.size(); i++) s.append(i == 0 ? '?' : '&').append(query.get(i));
    s.append('#').append(encode(name));
    if (s.length() > 4096) throw new IllegalArgumentException();
    return s.toString();
  }
}
