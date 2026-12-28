package com.example.mengling;

import java.io.IOException;
import java.net.InetAddress;
import java.util.Arrays;
import java.util.Locale;

/** 核对 DNS 问题、记录边界、返回地址和 CNAME 策略。 */
final class DnsReply {
  private static int word(byte[] b, int p) throws IOException {
    if (p < 0 || p + 2 > b.length) throw new IOException("dns_bounds");
    return (b[p] & 255) * 256 + (b[p + 1] & 255);
  }

  private static final class Name {
    final String text;
    final int next;

    Name(String s, int p) {
      text = s;
      next = p;
    }
  }

  private static Name name(byte[] b, int start) throws IOException {
    int p = start, next = -1, steps = 0;
    StringBuilder out = new StringBuilder();
    while (true) {
      if (p < 12 || p >= b.length || ++steps > 128) throw new IOException("dns_name_pointer");
      int n = b[p++] & 255;
      if (n == 0) {
        if (next < 0) next = p;
        break;
      }
      if ((n & 192) == 192) {
        if (p >= b.length) throw new IOException("dns_pointer");
        int dest = ((n & 63) << 8) | (b[p++] & 255);
        if (dest >= p - 2 || dest < 12) throw new IOException("dns_pointer");
        if (next < 0) next = p;
        p = dest;
        continue;
      }
      if (n > 63 || p + n > b.length) throw new IOException("dns_label");
      if (out.length() > 0) out.append('.');
      for (int i = 0; i < n; i++) {
        int c = b[p++] & 255;
        if (c < 33 || c > 126 || c == '.') throw new IOException("dns_label");
        out.append((char) c);
      }
      if (out.length() > 253) throw new IOException("dns_name_length");
    }
    return new Name(out.toString().toLowerCase(Locale.ROOT), next);
  }

  // Only called after validate(). A-record answer hints are observational, never routing input.
  static void rememberA(byte[] b, String query, FlowStats stats) throws Exception {
    if ((b[3] & 15) != 0 || (b[2] & 2) != 0) return;
    int p = name(b, 12).next + 4, count = word(b, 6);
    if (count > 128) return;
    for (int i = 0; i < count; i++) {
      Name owner = name(b, p);
      p = owner.next;
      int type = word(b, p), cls = word(b, p + 2), len = word(b, p + 8);
      long ttl = ((long) word(b, p + 4) << 16) | word(b, p + 6);
      p += 10;
      if (p + len > b.length) return;
      // Only exact question owner, not arbitrary aliases or additional records.
      if (cls == 1
          && (type == 1 && len == 4 || type == 28 && len == 16)
          && query.equals(owner.text))
        stats.remember(
            InetAddress.getByAddress(Arrays.copyOfRange(b, p, p + len)).getHostAddress(),
            query,
            ttl);
      p += len;
    }
  }

  static java.util.List<InetAddress> addresses(byte[] q, byte[] b) throws Exception {
    validate(q, b, Routing.compile("server all"), 4096);
    if ((b[3] & 15) != 0 || (b[2] & 2) != 0) throw new IOException("dns_rcode");
    Name question = name(q, 12);
    String owner = question.text;
    int wanted = word(q, question.next);
    java.util.Map<String, String> aliases = new java.util.HashMap<String, String>();
    java.util.Map<String, java.util.List<InetAddress>> ips =
        new java.util.HashMap<String, java.util.List<InetAddress>>();
    int p = name(b, 12).next + 4;
    for (int i = 0; i < word(b, 6); i++) {
      Name n = name(b, p);
      p = n.next;
      int type = word(b, p), cls = word(b, p + 2), len = word(b, p + 8);
      p += 10;
      if (cls == 1 && type == 5 && aliases.put(n.text, name(b, p).text) != null)
        throw new IOException("dns_alias_ambiguous");
      if (cls == 1 && type == wanted && (type == 1 || type == 28)) {
        if (!ips.containsKey(n.text)) ips.put(n.text, new java.util.ArrayList<InetAddress>());
        ips.get(n.text).add(InetAddress.getByAddress(Arrays.copyOfRange(b, p, p + len)));
      }
      p += len;
    }
    java.util.Set<String> seen = new java.util.HashSet<String>();
    while (aliases.containsKey(owner)) {
      if (!seen.add(owner) || seen.size() > 8) throw new IOException("dns_alias_loop");
      owner = aliases.get(owner);
    }
    return ips.containsKey(owner) ? ips.get(owner) : java.util.Collections.<InetAddress>emptyList();
  }

  // Explicit UDP FQDN admission: validate address/alias policy at the actual service port.
  static java.util.List<InetAddress> udpAddresses(
      byte[] q, byte[] b, Routing.Compiled policy, int port) throws Exception {
    validate(q, b, policy, 4096);
    if ((b[3] & 15) != 0 || (b[2] & 2) != 0) throw new IOException("udp_dns_response");
    int p = name(b, 12).next + 4, count = word(b, 6) + word(b, 8) + word(b, 10);
    for (int i = 0; i < count; i++) {
      Name owner = name(b, p);
      p = owner.next;
      int type = word(b, p), cls = word(b, p + 2), len = word(b, p + 8);
      p += 10;
      if (cls == 1 && (type == 1 || type == 28)) {
        byte[] raw = Arrays.copyOfRange(b, p, p + len);
        if (!VpnPolicy.publicAddress(raw)
            || "block".equals(policy.action(InetAddress.getByAddress(raw).getHostAddress(), port)))
          throw new IOException("udp_dns_address_policy");
      } else if (cls == 1 && type == 5 && "block".equals(policy.action(name(b, p).text, port)))
        throw new IOException("udp_dns_alias_policy");
      p += len;
    }
    java.util.List<InetAddress> result = addresses(q, b);
    if (result.size() > 16) throw new IOException("udp_dns_address_count");
    return result;
  }

  // Called only for a validated response. Conservatively include every answer TTL.
  static long minimumAnswerTtl(byte[] b) throws IOException {
    long min = Long.MAX_VALUE;
    int p = name(b, 12).next + 4, count = word(b, 6);
    for (int i = 0; i < count; i++) {
      p = name(b, p).next;
      long ttl = ((long) word(b, p + 4) << 16) | word(b, p + 6);
      int len = word(b, p + 8);
      p += 10 + len;
      if (p > b.length) throw new IOException("dns_record_length");
      min = Math.min(min, ttl);
    }
    return count == 0 ? 0 : min;
  }

  static int questionType(byte[] q) throws IOException {
    return word(q, name(q, 12).next);
  }

  static boolean addressQuestion(byte[] q) throws IOException {
    int type = questionType(q);
    return type == 1 || type == 28;
  }

  // Inputs have already passed validate(). Compare every address/CNAME record in all sections,
  // not just the terminal answer. Other record types remain authoritative on the server path.
  static boolean matchingAddressPolicy(byte[] q, byte[] local, byte[] server) throws Exception {
    if (!addressQuestion(q)
        || (local[2] & 2) != 0
        || (server[2] & 2) != 0
        || (local[3] & 15) != (server[3] & 15)) return false;
    java.util.Set<String> a = policyRecords(local), b = policyRecords(server);
    return a.equals(b)
        && new java.util.HashSet<InetAddress>(addresses(q, local))
            .equals(new java.util.HashSet<InetAddress>(addresses(q, server)));
  }

  private static java.util.Set<String> policyRecords(byte[] b) throws Exception {
    java.util.Set<String> out = new java.util.HashSet<String>();
    int p = name(b, 12).next + 4, count = word(b, 6) + word(b, 8) + word(b, 10);
    for (int i = 0; i < count; i++) {
      Name owner = name(b, p);
      p = owner.next;
      int type = word(b, p), cls = word(b, p + 2), len = word(b, p + 8);
      p += 10;
      if (cls == 1 && (type == 1 || type == 28))
        out.add(
            owner.text
                + "|"
                + type
                + "|"
                + InetAddress.getByAddress(Arrays.copyOfRange(b, p, p + len)).getHostAddress());
      else if (cls == 1 && type == 5) out.add(owner.text + "|5|" + name(b, p).text);
      p += len;
    }
    return out;
  }

  static void validateLocalQuestion(byte[] q) throws IOException {
    int p = name(q, 12).next + 4, additional = word(q, 10);
    if (p > q.length || additional > 1) throw new IOException("dns_sections");
    if (additional == 1) {
      if (p >= q.length || q[p++] != 0 || p + 10 > q.length || word(q, p) != 41)
        throw new IOException("dns_sections");
      int len = word(q, p + 8);
      p += 10;
      int end = p + len;
      if (end != q.length) throw new IOException("dns_sections");
      while (p < end) {
        if (p + 4 > end) throw new IOException("dns_edns_length");
        int n = word(q, p + 2);
        p += 4;
        if (p + n > end) throw new IOException("dns_edns_length");
        p += n;
      }
    }
    if (p != q.length) throw new IOException("dns_sections");
  }

  static void validatePublicAddresses(byte[] b) throws IOException {
    int p = name(b, 12).next + 4, count = word(b, 6) + word(b, 8) + word(b, 10);
    for (int i = 0; i < count; i++) {
      p = name(b, p).next;
      int type = word(b, p), cls = word(b, p + 2), len = word(b, p + 8);
      p += 10;
      if (p + len > b.length) throw new IOException("dns_record_length");
      if (cls == 1
          && (type == 1 || type == 28)
          && !VpnPolicy.publicAddress(Arrays.copyOfRange(b, p, p + len)))
        throw new IOException("dns_address_policy");
      p += len;
    }
  }

  static byte[] truncated(byte[] q) throws IOException {
    byte[] b = refused(q);
    b[2] |= 2;
    b[3] = (byte) (b[3] & 0xf0);
    return b;
  }

  static byte[] refused(byte[] q) throws IOException {
    if (word(q, 4) != 1) throw new IOException("dns_question");
    int end = name(q, 12).next + 4;
    if (end > q.length) throw new IOException("dns_question");
    byte[] b = Arrays.copyOf(q, end);
    b[2] = (byte) (0x80 | (q[2] & 1));
    b[3] = (byte) (0x85 | (q[3] & 0x10));
    Arrays.fill(b, 6, 12, (byte) 0);
    return b;
  }

  static byte[] error(byte[] q, int code) {
    byte[] b;
    try {
      b = refused(q);
    } catch (Exception invalid) {
      b = new byte[12];
      if (q.length >= 2) {
        b[0] = q[0];
        b[1] = q[1];
      }
      b[2] = (byte) (0x80 | (q.length > 2 ? q[2] & 1 : 0));
      b[3] = (byte) 0x80;
    }
    b[3] = (byte) ((b[3] & 0xf0) | (code & 15));
    return b;
  }

  static byte[] servfail(byte[] q) throws IOException {
    byte[] b = refused(q);
    b[3] = (byte) ((b[3] & 0xf0) | 2);
    return b;
  }

  static void validate(byte[] q, byte[] b, Routing.Compiled policy) throws Exception {
    validate(q, b, policy, 1232);
  }

  static void validate(byte[] q, byte[] b, Routing.Compiled policy, int limit) throws Exception {
    if (b.length < 12
        || b.length > limit
        || b[0] != q[0]
        || b[1] != q[1]
        || (b[2] & 128) == 0
        || (b[2] & 0x78) != (q[2] & 0x78)
        || word(b, 4) != 1) throw new IOException("dns_response");
    Name qn = name(q, 12), rn = name(b, 12);
    if (!qn.text.equals(rn.text)
        || word(q, qn.next) != word(b, rn.next)
        || word(q, qn.next + 2) != word(b, rn.next + 2))
      throw new IOException("dns_question_mismatch");
    int count = word(b, 6) + word(b, 8) + word(b, 10), p = rn.next + 4;
    if (count > 128) throw new IOException("dns_record_limit");
    for (int i = 0; i < count; i++) {
      Name owner = name(b, p);
      p = owner.next;
      int type = word(b, p), cls = word(b, p + 2), len = word(b, p + 8);
      p += 10;
      if (p + len > b.length) throw new IOException("dns_record_length");
      if (cls == 1 && (type == 1 || type == 28)) {
        if (len != (type == 1 ? 4 : 16)) throw new IOException("dns_address_length");
        String address =
            InetAddress.getByAddress(Arrays.copyOfRange(b, p, p + len)).getHostAddress();
        if ("block".equals(policy.action(address, 53))) throw new IOException("dns_address_policy");
      } else if (cls == 1 && type == 5) {
        Name alias = name(b, p);
        if (alias.next != p + len
            || !Routing.validDnsName(alias.text)
            || "block".equals(policy.action(alias.text, 53)))
          throw new IOException("dns_alias_policy");
      }
      p += len;
    }
    if (p != b.length) throw new IOException("dns_trailing_data");
  }
}
