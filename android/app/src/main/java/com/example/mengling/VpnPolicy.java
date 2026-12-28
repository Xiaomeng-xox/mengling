package com.example.mengling;

import java.util.ArrayList;
import java.util.Locale;

/** 按预编译的 IPv4 规则判断数据包，原始 IP 包无法确定域名。 */
final class VpnPolicy {
  private final ArrayList<Rule> rules = new ArrayList<Rule>();

  private static final class Rule {
    final boolean server;
    final int port, ip, mask;

    Rule(boolean server, int port, int ip, int mask) {
      this.server = server;
      this.port = port;
      this.ip = ip;
      this.mask = mask;
    }

    boolean match(int addr, int destPort) {
      return port >= 0 ? port == destPort : (addr & mask) == ip;
    }
  }

  private VpnPolicy() {}

  static VpnPolicy compile(String text) throws Exception {
    Routing.action(text, "preview.example", 443);
    VpnPolicy policy = new VpnPolicy();
    for (String row : text.toLowerCase(Locale.ROOT).split("\\r?\\n")) {
      if (row.trim().isEmpty()) continue;
      String[] f = row.trim().split("\\s+");
      boolean server = "server".equals(f[0]);
      if (f[1].startsWith("port=")) {
        policy.rules.add(new Rule(server, Integer.parseInt(f[1].substring(5)), 0, 0));
      } else if (f[1].indexOf(':') < 0) {
        if (f[1].contains("/")) {
          String[] c = f[1].split("/", -1);
          int ip = VpnPacket.ipv4(c[0]), n = Integer.parseInt(c[1]);
          int mask = n == 0 ? 0 : -1 << (32 - n);
          policy.rules.add(new Rule(server, -1, ip & mask, mask));
        } else if (Routing.literal(f[1])) {
          policy.rules.add(new Rule(server, -1, VpnPacket.ipv4(f[1]), -1));
        }
      }
    }
    return policy;
  }

  boolean allowed(byte[] packet, int length, int resolver) {
    if (length < 20 || length > packet.length) return false;
    int ip =
        (packet[16] & 255) << 24
            | (packet[17] & 255) << 16
            | (packet[18] & 255) << 8
            | (packet[19] & 255);
    if (!publicIPv4(ip)) return false;
    int proto = packet[9] & 255;
    if (proto != 1 && length < 24) return false;
    int port = proto == 1 ? 0 : (packet[22] & 255) << 8 | (packet[23] & 255);
    if (proto != 1 && port == 0 || port == 53 && ip != resolver) return false;
    if (proto == 1 && (length < 28 || packet[20] != 8 || packet[21] != 0)) return false;
    if (proto == 6
        && (length < 40
            || ((packet[32] & 255) >>> 4) * 4 < 20
            || ((packet[32] & 255) >>> 4) * 4 > length - 20)) return false;
    if (proto == 17
        && (length < 28 || (((packet[24] & 255) << 8) | (packet[25] & 255)) != length - 20))
      return false;
    if (proto != 1 && proto != 6 && proto != 17) return false;
    for (Rule r : rules) if (r.match(ip, port)) return r.server;
    return true;
  }

  static boolean publicAddress(byte[] raw) {
    if (raw.length == 4)
      return publicIPv4(
          (raw[0] & 255) << 24 | (raw[1] & 255) << 16 | (raw[2] & 255) << 8 | (raw[3] & 255));
    if (raw.length != 16 || (raw[0] & 224) != 32) return false;
    int b0 = raw[0] & 255, b1 = raw[1] & 255, b2 = raw[2] & 255, b3 = raw[3] & 255;
    // Global unicast only; exclude protocol assignments, Teredo, documentation, 6to4.
    return !(b0 == 0x20 && b1 == 1 && (b2 < 2 || b2 == 0x0d && b3 == 0xb8)
        || b0 == 0x20 && b1 == 2
        || b0 == 0x3f && b1 == 0xff && (b2 & 0xf0) == 0);
  }

  static boolean publicIPv4(int ip) {
    int a = ip >>> 24, b = ip >>> 16 & 255, c = ip >>> 8 & 255;
    return !(a == 0
        || a == 10
        || a == 127
        || a >= 224
        || a == 100 && 64 <= b && b <= 127
        || a == 169 && b == 254
        || a == 172 && 16 <= b && b <= 31
        || a == 192 && (b == 168 || b == 0 && (c == 0 || c == 2) || b == 88 && c == 99)
        || a == 198 && (b == 18 || b == 19 || b == 51 && c == 100)
        || a == 203 && b == 0 && c == 113);
  }
}
