package com.example.mengling;

import java.io.IOException;
import javax.net.SocketFactory;

/** 检查任务取消状态，调用 EncryptedDns 查询本地 DNS。并发由会话统一管理。 */
final class LocalDnsGate {
  private final DnsProfile profile;

  LocalDnsGate() {
    this(null);
  }

  LocalDnsGate(DnsProfile p) {
    profile = p;
  }

  byte[] exchange(byte[] query, SocketFactory factory) throws IOException {
    if (Thread.currentThread().isInterrupted())
      throw new java.io.InterruptedIOException("dns_cancelled");
    return profile == null
        ? EncryptedDns.exchangeLocal(query, factory)
        : EncryptedDns.exchangeProfile(query, factory, profile, 3000);
  }
}
