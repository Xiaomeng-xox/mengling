package com.example.mengling;

import java.net.InetAddress;
import java.util.*;

/** 编译路由规则，按顺序取首个匹配项，未命中时默认中转。 */
final class Routing {
  // Applied before user routes, including the default GeoIP profile.
  private static final java.util.regex.Pattern RTC_LABEL =
      java.util.regex.Pattern.compile("_?(stun|stuns|turn|turns|webrtc)[0-9]{0,3}(-[a-z0-9-]+)?");

  static boolean rtcTarget(String host, int port) {
    if (port == 3478 || port == 5349 || (port >= 19302 && port <= 19309)) return true;
    for (String label : host.toLowerCase(Locale.ROOT).split("\\.")) {
      if (RTC_LABEL.matcher(label).matches()) return true;
    }
    return false;
  }

  private static boolean stun(byte[] b, int i) {
    return (b[i] & 192) == 0
        && (b[i + 3] & 3) == 0
        && b[i + 4] == 0x21
        && b[i + 5] == 0x12
        && (b[i + 6] & 255) == 0xa4
        && b[i + 7] == 0x42;
  }

  static boolean rtcPacket(byte[] b, int i, int n) {
    if (n >= 20 && stun(b, i) && 20 + ((b[i + 2] & 255) << 8) + (b[i + 3] & 255) <= n) return true;
    // DTLS handshake records, without interpreting arbitrary QUIC payload.
    return n >= 25
        && b[i] == 22
        && (b[i + 1] & 255) == 254
        && (b[i + 2] == -1 || b[i + 2] == -3 || b[i + 2] == -4)
        && b[i + 13] == 1
        && 13 + ((b[i + 11] & 255) << 8) + (b[i + 12] & 255) <= n;
  }

  // 收到完整 ClientHello 后才提交名称。最多保留 8 KiB，TLS 记录头可跨任意读取边界。
  static final class NameHint {
    private byte[] bytes;
    private int size, cursor, records;
    private boolean done;

    boolean complete() {
      return done;
    }

    private String finish() {
      done = true;
      bytes = null;
      return null;
    }

    private int word(int i) {
      return ((bytes[i] & 255) << 8) | (bytes[i + 1] & 255);
    }

    private int tlsEnd() {
      while (cursor + 5 <= size) {
        int len = word(cursor + 3);
        if (bytes[cursor] != 22
            || bytes[cursor + 1] != 3
            || len == 0
            || cursor + len + 5 > 8192
            || records >= 32) return -1;
        if (cursor + 5 + len > size) return 0;
        records++;
        cursor += 5 + len;
        if (cursor - 5 * records < 4) continue;
        int head = 0, filled = 0;
        for (int pos = 0; filled < 4; ) {
          int count = word(pos + 3);
          for (int n = 0; n < count && filled < 4; n++, filled++)
            head = (head << 8) | (bytes[pos + 5 + n] & 255);
          pos += 5 + count;
        }
        int total = head & 0xffffff;
        if ((head >>> 24) != 1 || total > 8183) return -1;
        if (cursor - 5 * records < 4 + total) continue;
        int dst = 5;
        for (int pos = 0; pos < cursor; ) {
          int count = word(pos + 3);
          System.arraycopy(bytes, pos + 5, bytes, dst, count);
          dst += count;
          pos += count + 5;
        }
        bytes[3] = (byte) ((dst - 5) >>> 8);
        bytes[4] = (byte) (dst - 5);
        return dst;
      }
      return 0;
    }

    private boolean outerOnly;

    String read(byte[] src, int n) {
      String name = parse(src, n);
      return outerOnly ? null : name;
    }

    private String parse(byte[] src, int n) {
      if (done || n <= 0) return null;
      if (size == 0 && src[0] != 22 && (src[0] < 'A' || src[0] > 'Z')) return finish();
      int old = size, limit = Math.min(8192, size + n);
      if (bytes == null) bytes = new byte[Math.max(64, limit)];
      if (limit > bytes.length)
        bytes = Arrays.copyOf(bytes, Math.min(8192, Math.max(limit, bytes.length * 2)));
      System.arraycopy(src, 0, bytes, size, limit - size);
      size = limit;
      boolean tls = bytes[0] == 22;
      int end = 0;
      if (tls) end = tlsEnd();
      else
        for (int i = Math.max(0, old - 3); i + 3 < size; i++) {
          if (bytes[i] == 13 && bytes[i + 1] == 10 && bytes[i + 2] == 13 && bytes[i + 3] == 10) {
            end = i;
            break;
          }
        }
      if (end == 0 && size < 8192) return null;
      if (end <= 0) return finish();
      try {
        String name = tls ? sni(java.nio.ByteBuffer.wrap(bytes, 0, end)) : http(end);
        if (name == null) return null;
        if (name.endsWith(".")) name = name.substring(0, name.length() - 1);
        name = name.toLowerCase(Locale.ROOT);
        return valid(name) && !literal(name) ? name : null;
      } catch (java.nio.BufferUnderflowException | IllegalArgumentException malformed) {
        return null;
      } finally {
        finish();
      }
    }

    boolean denied(byte[] src, int n, Compiled rules, Compiled server, int port, boolean direct) {
      String name = parse(src, n);
      if (name == null) return false;
      try {
        return "block".equals(rules.domainDecision(name, port, "TCP")[0])
            || direct
                && ("server".equals(rules.explicitDomainAction(name, port, "TCP"))
                    || server == null
                    || "block".equals(server.decision(name, port, "TCP")[0]));
      } catch (Exception unavailable) {
        return true;
      }
    }

    private String http(int end) {
      if (end < 0) return null;
      String[] lines =
          new String(bytes, 0, end, java.nio.charset.StandardCharsets.US_ASCII).split("\\r\\n");
      if (!lines[0].endsWith(" HTTP/1.1") && !lines[0].endsWith(" HTTP/1.0")) return null;
      String result = null;
      for (int i = 1; i < lines.length; i++) {
        int colon = lines[i].indexOf(':');
        if (colon < 1) return null;
        if (!"host".equalsIgnoreCase(lines[i].substring(0, colon))) continue;
        if (result != null) return null;
        result = lines[i].substring(colon + 1).trim();
        int split = result.indexOf(':');
        if (split >= 0) {
          int port = Integer.parseInt(result.substring(split + 1));
          if (port < 0 || port > 65535) return null;
          result = result.substring(0, split);
        }
      }
      return result;
    }

    private static java.nio.ByteBuffer vector(java.nio.ByteBuffer b, boolean small) {
      int len = small ? b.get() & 255 : b.getShort() & 65535;
      if (len > b.remaining()) throw new java.nio.BufferUnderflowException();
      java.nio.ByteBuffer part = b.slice();
      part.limit(len);
      b.position(b.position() + len);
      return part;
    }

    private String sni(java.nio.ByteBuffer b) {
      if (b.getShort() != 0x1603) return null;
      b.get();
      java.nio.ByteBuffer record = vector(b, false);
      if (record.getShort() != 0x0100) return null;
      java.nio.ByteBuffer hello = vector(record, false);
      hello.position(34);
      vector(hello, true);
      vector(hello, false);
      vector(hello, true);
      java.nio.ByteBuffer extensions = vector(hello, false);
      if (hello.hasRemaining()) return null;
      String result = null;
      while (extensions.hasRemaining()) {
        int type = extensions.getShort() & 65535;
        java.nio.ByteBuffer ext = vector(extensions, false);
        if (type == 0xfe0d) outerOnly = true;
        if (type != 0) continue;
        java.nio.ByteBuffer names = vector(ext, false);
        if (result != null || ext.hasRemaining() || names.get() != 0) return null;
        java.nio.ByteBuffer host = vector(names, false);
        if (names.hasRemaining() || host.remaining() > 254) return null;
        result = java.nio.charset.StandardCharsets.US_ASCII.decode(host).toString();
      }
      return result;
    }
  }

  static final class TcpPrefix {
    private final byte[] prefix = new byte[10];
    private int count;

    boolean blocked(byte[] b, int n) {
      if (count == 10) return false;
      int k = Math.min(10 - count, n);
      System.arraycopy(b, 0, prefix, count, k);
      count += k;
      if (count >= 8 && stun(prefix, 0)) return true;
      return count == 10
          && stun(prefix, 2)
          && (((prefix[0] & 255) << 8) + (prefix[1] & 255)
              == 20 + ((prefix[4] & 255) << 8) + (prefix[5] & 255));
    }
  }

  private static final String LEGACY_DEFAULT =
      "block geoip-cn:private\ndirect geoip-cn:cn\nserver all";
  static final String DEFAULT_RULES =
      "block geoip-cn:private\n"
          + "server domain:google.com\n"
          + "server domain:googleapis.com\n"
          + "server domain:googleusercontent.com\n"
          + "server domain:gvt1.com\n"
          + "server domain:gvt2.com\n"
          + "server domain:gstatic.com\n"
          + "server domain:ggpht.com\n"
          + "direct geoip-cn:cn\n"
          + "server all";

  static final String RULES_KEY = "diag_route_rules_v21";

  static String savedRules(android.content.SharedPreferences prefs) {
    String current = prefs.getString(RULES_KEY, null);
    if (current != null) return effectiveRules(current);
    String previous = prefs.getString("diag_route_rules_v20", null);
    return LEGACY_DEFAULT.equals(previous) ? DEFAULT_RULES : effectiveRules(previous);
  }

  static String effectiveRules(String rules) {
    return rules == null || rules.trim().isEmpty() ? DEFAULT_RULES : rules;
  }

  private static final int MAX_RULES = 128, MAX_GEO_RECORDS = 350000, MAX_GEO_GROUPS = 8;
  private static volatile Compiled cached;

  static boolean literal(String s) {
    if (s == null) return false;
    if (s.contains(":") && s.matches("[a-fA-F0-9:.]{2,45}")) {
      try {
        InetAddress.getByName(s);
        return true;
      } catch (Exception e) {
        return false;
      }
    }
    if (!s.matches("([0-9]{1,3}\\.){3}[0-9]{1,3}")) return false;
    for (String part : s.split("\\."))
      if (Integer.parseInt(part) > 255 || (part.length() > 1 && part.startsWith("0"))) return false;
    return true;
  }

  static boolean valid(String h) {
    if (h == null) return false;
    if (literal(h)) return true;
    if (h.length() > 253
        || !h.contains(".")
        || !h.substring(h.lastIndexOf('.') + 1).matches(".*[A-Za-z].*")) return false;
    for (String label : h.split("\\.", -1))
      if (!label.matches("[a-zA-Z0-9-]{1,63}") || label.startsWith("-") || label.endsWith("-"))
        return false;
    return true;
  }

  static boolean validDnsName(String name) {
    if (name == null || name.isEmpty() || name.length() > 253) return false;
    for (String label : name.split("\\.", -1))
      if (!label.matches("[a-zA-Z0-9_-]{1,63}")) return false;
    return true;
  }

  private static final class Rule {
    String action, target, protocol, domainName, domainSuffix;
    int port = -1, prefix = -1;
    byte[] network;
    GeoData.Group geo;

    boolean matches(String host, int destPort, boolean literal) throws Exception {
      if (geo != null) return geo.matches(host, literal);
      if (port >= 0) return port == destPort;
      if (network != null) {
        if (!literal) return false;
        byte[] addr = InetAddress.getByName(host).getAddress();
        if (addr.length != network.length) return false;
        for (int bit = 0; bit < prefix; bit++)
          if (((network[bit / 8] ^ addr[bit / 8]) & (128 >> (bit % 8))) != 0) return false;
        return true;
      }
      if (target.equals("all")) return true;
      if (target.startsWith("full:")) return host.equals(target.substring(5));
      if (domainSuffix != null)
        return host.equals(domainName) || host.endsWith(domainSuffix);
      return host.equals(target) || (!literal(target) && host.endsWith("." + target));
    }
  }

  static final class Compiled {
    final String text;
    private final List<Rule> rules;
    private final GeoData.Group domestic;

    Compiled(String t, List<Rule> r, GeoData.Group d) {
      text = t;
      rules = r;
      domestic = d;
    }

    String[] domainDecision(String host, int port) throws Exception {
      return domainDecision(host, port, port == 53 ? "DNS" : "");
    }

    String[] domainDecision(String host, int port, String protocol) throws Exception {
      return decision(host, port, protocol, domestic);
    }

    // 仅跳过默认 GeoSite 直连提示。显式直连、拦截和 WebRTC 保护不允许降为测试中转。
    boolean permitsRelayTest(String name, int port) throws Exception {
      return port != 53
          && !literal(name)
          && "server".equals(decision(name, port, "TCP")[0])
          && "server".equals(decision(name, 53, "DNS")[0]);
    }

    // 所有候选共享同一次 DNS 回答。先遍历规则再选具体 IP，防止 DNS 顺序颠倒规则优先级。
    static final class Choice {
      final String ip, action;

      Choice(String ip, String action) {
        this.ip = ip;
        this.action = action;
      }
    }

    Choice choose(
        String name, List<String> ips, int port, String protocol, int mode, String original)
        throws Exception {
      if (ips.isEmpty()) throw new java.io.IOException("no_address");
      String first = ips.get(0);
      if (mode == 0 || "block".equals(original)) return new Choice(first, original);
      if (mode == 1) {
        for (Rule r : rules) {
          if (r.protocol != null && !r.protocol.equalsIgnoreCase(protocol)) continue;
          if (r.matches(name, port, false)) return new Choice(first, original);
        }
      }
      for (Rule r : rules) {
        if (r.protocol != null && !r.protocol.equalsIgnoreCase(protocol)) continue;
        if (r.matches(name, port, false)) return new Choice(first, original);
        if (r.network != null || r.target.startsWith("geoip")) {
          for (String ip : ips) if (r.matches(ip, port, true)) return new Choice(ip, r.action);
        }
      }
      return new Choice(first, original);
    }

    String action(String host, int port) throws Exception {
      return decision(host, port)[0];
    }

    String explicitDomainAction(String host, int port, String protocol) throws Exception {
      if (!valid(host) || literal(host)) return null;
      if (rtcTarget(host, port)) return "block";
      for (Rule r : rules)
        if ((r.protocol == null || r.protocol.equalsIgnoreCase(protocol))
            && r.matches(host, port, false))
          return r.target.equals("all") || r.port >= 0 ? null : r.action;
      return null;
    }

    String[] decision(String host, int port) throws Exception {
      return decision(host, port, port == 53 ? "DNS" : "");
    }

    String[] decision(String host, int port, String protocol) throws Exception {
      return decision(host, port, protocol, null);
    }

    private String[] decision(String host, int port, String protocol, GeoData.Group hints)
        throws Exception {
      if ((!valid(host) && !(port == 53 && validDnsName(host))) || port < 1 || port > 65535)
        throw new IllegalArgumentException("route_target");
      host = host.toLowerCase(Locale.ROOT);
      boolean literal = literal(host);
      if (rtcTarget(host, port)) return new String[] {"block", "WebRTC 防护"};
      int i = 0;
      for (Rule r : rules) {
        i++;
        if (r.protocol != null && !r.protocol.equalsIgnoreCase(protocol)) continue;
        if (!r.matches(host, port, literal)) continue;
        // 境内域名提示只用于默认规则的兜底项，不能覆盖显式中转。
        if (hints != null && !literal && r.target.equals("all") && hints.matches(host, false))
          return new String[] {"direct", "境内域名库 · 本地解析"};
        return new String[] {r.action, "规则 " + i + " · " + r.target};
      }
      return new String[] {"server", "默认规则"};
    }
  }

  private static Compiled parse(String text, boolean load) throws Exception {
    if (text == null || text.length() > 16384) throw new IllegalArgumentException("route_length");
    ArrayList<Rule> out = new ArrayList<Rule>();
    HashMap<String, GeoData.Group> groups = new HashMap<String, GeoData.Group>();
    HashSet<String> seen = new HashSet<String>();
    int count = 0;
    for (String line : text.toLowerCase(Locale.ROOT).split("\\r?\\n")) {
      line = line.trim();
      if (line.isEmpty() || line.startsWith("#")) continue;
      String[] f = line.split("\\s+");
      if (f.length != 2 || !f[0].matches("block|direct|server") || out.size() >= MAX_RULES)
        throw new IllegalArgumentException("route_syntax");
      Rule r = new Rule();
      r.action = f[0];
      r.target = f[1];
      String target = f[1];
      int at = target.indexOf('@');
      if (at >= 0) {
        r.protocol = target.substring(0, at);
        if (!r.protocol.matches("tcp|udp|dns"))
          throw new IllegalArgumentException("route_protocol");
        target = target.substring(at + 1);
        r.target = target;
      }
      if (GeoData.isGeo(target)) {
        if (seen.add(target)) {
          count += GeoData.count(target);
          if (GeoData.regex(target) > 0)
            throw new IllegalArgumentException("geo_regex_unsupported");
          if (seen.size() > MAX_GEO_GROUPS || count > MAX_GEO_RECORDS)
            throw new IllegalArgumentException("geo_limit");
        }
        if (load) {
          if (!groups.containsKey(target)) groups.put(target, GeoData.load(target));
          r.geo = groups.get(target);
        }
      } else if (target.startsWith("port=")) {
        r.port = Integer.parseInt(target.substring(5));
        if (r.port < 1 || r.port > 65535) throw new IllegalArgumentException("route_port");
      } else if (target.contains("/")) {
        String[] p = target.split("/", -1);
        if (p.length != 2 || !literal(p[0])) throw new IllegalArgumentException("route_cidr");
        r.network = InetAddress.getByName(p[0]).getAddress();
        r.prefix = Integer.parseInt(p[1]);
        if (r.prefix < 0 || r.prefix > r.network.length * 8)
          throw new IllegalArgumentException("route_prefix");
      } else if (!"all".equals(target)) {
        String h =
            target.startsWith("full:")
                ? target.substring(5)
                : target.startsWith("domain:") ? target.substring(7) : target;
        if (!valid(h)) throw new IllegalArgumentException("route_host");
        if (target.startsWith("domain:")) {
          r.domainName = h;
          r.domainSuffix = "." + h;
        }
        if (literal(h) && target.equals(h)) {
          r.network = InetAddress.getByName(h).getAddress();
          r.prefix = r.network.length * 8;
        }
      }
      out.add(r);
    }
    return new Compiled(
        text, out, load && DEFAULT_RULES.equals(text) ? GeoData.domesticHints() : null);
  }

  static String readRules(java.io.InputStream stream) throws Exception {
    if (stream == null) throw new java.io.IOException("route_source");
    byte[] data = new byte[65537];
    int used = 0, n;
    while (used < data.length && (n = stream.read(data, used, data.length - used)) != -1) {
      if (n == 0) throw new java.io.IOException("route_read");
      used += n;
    }
    if (used == data.length) throw new java.io.IOException("route_size");
    String s =
        java.nio.charset.StandardCharsets.UTF_8
            .newDecoder()
            .decode(java.nio.ByteBuffer.wrap(data, 0, used))
            .toString();
    if (s.startsWith("\ufeff")) s = s.substring(1);
    if (s.indexOf(0) >= 0) throw new java.io.IOException("route_binary");
    s = s.trim();
    if (parse(s, false).rules.isEmpty()) throw new java.io.IOException("route_empty");
    return s;
  }

  static void validate(String text) throws Exception {
    parse(text, false);
  }

  // 规则文本未变化时复用上次编译结果。
  static void validateDatabase(String text) throws Exception {
    parse(DEFAULT_RULES, true);
    if (!DEFAULT_RULES.equals(text)) parse(text, true);
  }

  static synchronized void resetCache() {
    cached = null;
  }

  static synchronized Compiled compile(String text) throws Exception {
    Compiled c = cached;
    if (c != null && c.text.equals(text)) return c;
    c = parse(text, true);
    cached = c;
    return c;
  }

  static String action(String text, String host, int port) throws Exception {
    return compile(text).action(host, port);
  }
}
