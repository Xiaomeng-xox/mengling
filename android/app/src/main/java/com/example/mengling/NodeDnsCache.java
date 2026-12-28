package com.example.mengling;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import javax.net.SocketFactory;

/** 按网络代次和 TTL 缓存单个节点的解析结果。 */
final class NodeDnsCache {
  private final DnsProfile profile;

  NodeDnsCache() {
    this(null);
  }

  NodeDnsCache(DnsProfile p) {
    profile = p;
  }

  private String host;
  private long epoch, expires;
  private List<InetAddress> addresses;

  void clear() {
    List<InetAddress> previous = addresses;
    if (previous != null && HealthCounters.current != null)
      Diagnostics.health("node_cache_clear", " entries=" + previous.size());
    host = null;
    addresses = null;
    expires = 0;
  }

  List<InetAddress> lookup(String name, long generation, SocketFactory factory)
      throws UnknownHostException {
    long now = System.nanoTime();
    if (addresses != null
        && name.equalsIgnoreCase(host)
        && generation == epoch
        && expires - now > 0) {
      Diagnostics.event("vpn", "node_dns_cache", "hit", -1);
      return addresses;
    }
    if (HealthCounters.current != null) {
      List<InetAddress> previous = addresses;
      Diagnostics.health(
          "node_cache_miss",
          " previous="
              + (previous == null ? 0 : previous.size())
              + " expired="
              + (previous != null && expires - now <= 0 ? 1 : 0)
              + " epoch_changed="
              + (previous != null && generation != epoch ? 1 : 0));
    }
    clear();
    EncryptedDns.Lookup result =
        profile == null
            ? EncryptedDns.lookupResult(name, factory)
            : EncryptedDns.lookupProfile(name, factory, profile);
    List<InetAddress> list =
        Collections.unmodifiableList(new ArrayList<InetAddress>(result.addresses));
    if (result.ttlSeconds > 0) {
      host = name;
      epoch = generation;
      addresses = list;
      expires = result.started + Math.min(300L, result.ttlSeconds) * 1000000000L;
    }
    return list;
  }
}
