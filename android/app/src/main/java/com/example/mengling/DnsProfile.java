package com.example.mengling;

import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** 保存本地 DoH 配置，用指定地址连接解析器。 */
final class DnsProfile {
  static final String LOCAL = "local_doh_v2080",
      REMOTE = "remote_doh_v2080",
      HOSTS = "dns_hosts_v2080",
      COMPARE = "remote_dns_compare_v20927";
  static final String DEFAULT_REMOTE = "1.1.1.1";
  static final String DEFAULT_LOCAL = "https://dns.alidns.com/dns-query";
  final String url, host;
  final boolean customEndpoints;
  final Map<String, List<InetAddress>> hosts;
  final List<InetAddress> endpoints;

  DnsProfile(String url, String custom) throws Exception {
    if (url == null || url.length() > 253 || custom == null || custom.length() > 4096)
      throw new IOException("dns_config_length");
    URI u = new URI(url.trim());
    String h = u.getHost();
    if (!"https".equals(u.getScheme())
        || h == null
        || !Routing.valid(h)
        || Routing.literal(h)
        || u.getUserInfo() != null
        || u.getQuery() != null
        || u.getFragment() != null
        || u.getPort() != -1 && u.getPort() != 443
        || !"/dns-query".equals(u.getRawPath())) throw new IOException("doh_url");
    host = h.toLowerCase(Locale.ROOT);
    this.url = "https://" + host + "/dns-query";
    Map<String, List<InetAddress>> m = new LinkedHashMap<String, List<InetAddress>>();
    put(
        m,
        "dns.alidns.com",
        Arrays.asList("223.5.5.5", "223.6.6.6", "2400:3200::1", "2400:3200:baba::1"));
    put(
        m,
        "dns.cloudflare.com",
        Arrays.asList("162.159.61.8", "172.64.41.8", "2a06:98c1:52::8", "2803:f800:53::8"));
    put(
        m,
        "cloudflare-dns.com",
        Arrays.asList("1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"));
    put(m, "dns.quad9.net", Arrays.asList("9.9.9.9", "149.112.112.112", "2620:fe::fe"));
    put(m, "dns.google", Arrays.asList("8.8.8.8", "8.8.4.4", "2001:4860:4860::8888"));
    java.util.HashSet<String> supplied = new java.util.HashSet<String>();
    for (String line : custom.split("\\r?\\n")) {
      if (line.trim().isEmpty()) continue;
      String[] pair = line.trim().split("=", -1);
      if (pair.length != 2) throw new IOException("hosts_format");
      String name = pair[0].trim().toLowerCase(Locale.ROOT);
      if (!Routing.valid(name)
          || Routing.literal(name)
          || !supplied.add(name)
          || supplied.size() > 32) throw new IOException("hosts_name");
      put(m, name, Arrays.asList(pair[1].split(",", -1)));
    }
    hosts = Collections.unmodifiableMap(m);
    customEndpoints = supplied.contains(host);
    endpoints = hosts.get(host);
    if (endpoints == null || endpoints.isEmpty()) throw new IOException("doh_hosts_required");
  }

  /**
   * Remote resolver specification is sent only through the authenticated relay. The server checks
   * its built-in or operator-approved resolver identity.
   */
  static String remoteSpec(String input) throws Exception {
    String v = input == null ? "" : input.trim();
    if (v.isEmpty()) return "";
    if (v.length() > 253 || v.indexOf('|') >= 0 || !v.matches("[!-~]+"))
      throw new IOException("remote_dns_spec");
    if (Routing.literal(v) && v.indexOf(':') < 0) {
      if (!VpnPolicy.publicIPv4(VpnPacket.ipv4(v))) throw new IOException("remote_dns_public");
      return v;
    }
    boolean doh = v.regionMatches(true, 0, "https://", 0, 8);
    URI u = new URI(doh ? v : v.startsWith("tls://") || v.startsWith("dot://") ? v : "tls://" + v);
    String h = u.getHost();
    if (h == null
        || !Routing.valid(h)
        || Routing.literal(h)
        || u.getUserInfo() != null
        || u.getQuery() != null
        || u.getFragment() != null
        || u.getPort() == 0
        || u.getPort() > 65535) throw new IOException("remote_dns_spec");
    if (doh) {
      if (u.getRawPath() == null || u.getRawPath().isEmpty() || "/".equals(u.getRawPath()))
        throw new IOException("remote_doh_path");
      return "https://"
          + h.toLowerCase(Locale.ROOT)
          + (u.getPort() < 0 || u.getPort() == 443 ? "" : ":" + u.getPort())
          + u.getRawPath();
    }
    if (u.getRawPath() != null && !u.getRawPath().isEmpty())
      throw new IOException("remote_dot_path");
    return "tls://" + h.toLowerCase(Locale.ROOT) + ":" + (u.getPort() < 0 ? 853 : u.getPort());
  }

  private static void put(Map<String, List<InetAddress>> m, String name, List<String> raw)
      throws Exception {
    if (raw.isEmpty() || raw.size() > 8) throw new IOException("hosts_addresses");
    ArrayList<InetAddress> out = new ArrayList<InetAddress>();
    for (String text : raw) {
      String s = text.trim();
      if (!Routing.literal(s) || s.indexOf('%') >= 0) throw new IOException("hosts_numeric_only");
      InetAddress a = InetAddress.getByName(s);
      if (!VpnPolicy.publicAddress(a.getAddress())) throw new IOException("hosts_public_only");
      if (!out.contains(a)) out.add(a);
    }
    m.put(name, Collections.unmodifiableList(out));
  }

  List<InetAddress> addresses(String name) {
    return hosts.get(name.toLowerCase(Locale.ROOT));
  }
}
