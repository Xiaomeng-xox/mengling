package com.example.mengling;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;

/** 读取隧道帧，检查 IPv4 包和路由前缀。 */
final class VpnPacket {
  static final int MTU = 1280;

  private VpnPacket() {}

  static int read(InputStream in, byte[] packet) throws IOException {
    int a = in.read();
    if (a < 0) return -1;
    int b = in.read();
    if (b < 0) throw new EOFException("frame_header");
    int len = (a << 8) | b;
    if (len == 0) return 0;
    if (len < 20 || len > MTU || len > packet.length) throw new IOException("frame_size");
    int n = 0;
    while (n < len) {
      int count = in.read(packet, n, len - n);
      if (count <= 0) throw new EOFException("frame_body");
      n += count;
    }
    return len;
  }

  static boolean valid(byte[] bytes, int size, int address, boolean incoming) {
    if (size < 20 || size > MTU || size > bytes.length || (bytes[0] & 0xf0) != 0x40) return false;
    int ihl = (bytes[0] & 15) * 4;
    if (ihl != 20 || (((bytes[2] & 255) << 8) | (bytes[3] & 255)) != size) return false;
    if (((bytes[6] & 0xbf) | (bytes[7] & 255)) != 0) return false;
    int offset = incoming ? 16 : 12;
    int addr =
        (bytes[offset] & 255) << 24
            | (bytes[offset + 1] & 255) << 16
            | (bytes[offset + 2] & 255) << 8
            | (bytes[offset + 3] & 255);
    return addr == address;
  }

  static boolean dns(byte[] bytes, int size, boolean incoming) {
    int offset = incoming ? 20 : 22;
    return size >= 24
        && (bytes[9] == 6 || bytes[9] == 17)
        && ((bytes[offset] & 255) << 8 | (bytes[offset + 1] & 255)) == 53;
  }

  static int ipv4(String s) {
    if (s == null || s.length() > 15) throw new IllegalArgumentException("ipv4");
    String[] p = s.split("\\.", -1);
    if (p.length != 4) throw new IllegalArgumentException("ipv4");
    int a = 0;
    for (String x : p) {
      if (!x.matches("0|[1-9][0-9]{0,2}")) throw new IllegalArgumentException("ipv4");
      int v = Integer.parseInt(x);
      if (v > 255) throw new IllegalArgumentException("ipv4");
      a = (a << 8) | v;
    }
    return a;
  }

  static int routePrefix(String rule) {
    String[] parts = rule.split("/", -1);
    if (parts.length != 2 || !parts[1].matches("0|[1-9][0-9]?"))
      throw new IllegalArgumentException("cidr");
    int net = ipv4(parts[0]), len = Integer.parseInt(parts[1]);
    if (len > 32) throw new IllegalArgumentException("cidr");
    final int hostBits = len == 32 ? 0 : (len == 0 ? -1 : -1 >>> len);
    if ((net & hostBits) != 0) throw new IllegalArgumentException("cidr");
    return len;
  }

  static boolean covers(String rule, int address) {
    int len = routePrefix(rule), net = ipv4(rule.substring(0, rule.indexOf('/')));
    return len == 0 || (address >>> (32 - len)) == (net >>> (32 - len));
  }
}
