package com.example.mengling;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import javax.net.SocketFactory;

/** 仅解析节点地址，与应用访问的目标域名分开处理。 */
final class NodeBootstrap {
  interface SystemLookup {
    InetAddress[] resolve(String host) throws UnknownHostException;
  }

  private NodeBootstrap() {}

  // 根据节点配置和网络代次选择解析路径。
  static List<InetAddress> resolve(
      String host,
      InetAddress explicit,
      boolean system,
      SystemLookup resolver,
      NodeDnsCache cache,
      long epoch,
      SocketFactory sockets)
      throws UnknownHostException {
    if (explicit != null) return Collections.singletonList(explicit);
    if (Routing.literal(host)) return Collections.singletonList(InetAddress.getByName(host));
    if (!Routing.valid(host)) throw new UnknownHostException("node_host_invalid");
    try {
      return cache.lookup(host, epoch, sockets);
    } catch (UnknownHostException encrypted) {
      if (!system || Thread.currentThread().isInterrupted()) throw encrypted;
      Diagnostics.event("dns", "privacy", "node_system_fallback", -1);
    }
    // Explicit permission to degrade; caller binds to the physical network and reports it.
    InetAddress[] result = resolver.resolve(host);
    LinkedHashSet<InetAddress> seen = new LinkedHashSet<InetAddress>();
    if (result != null)
      for (InetAddress address : result) {
        if (address != null
            && !address.isAnyLocalAddress()
            && !address.isLoopbackAddress()
            && !address.isLinkLocalAddress()
            && !address.isMulticastAddress()) seen.add(address);
        if (seen.size() >= 32) break;
      }
    if (seen.isEmpty()) throw new UnknownHostException("node_system_dns_empty");
    ArrayList<InetAddress> ips = new ArrayList<InetAddress>();
    for (InetAddress a : seen) if (!(a instanceof Inet6Address)) ips.add(a);
    for (InetAddress a : seen) if (a instanceof Inet6Address) ips.add(a);
    return Collections.unmodifiableList(ips);
  }
}
