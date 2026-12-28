package com.example.mengling;

import android.content.Context;
import java.io.*;
import java.nio.charset.StandardCharsets;
import org.json.*;

/** 先检查本地路由，再通过已认证的 H2 连接核对服务端解析结果。 */
final class NetworkQuery {
  static String run(
      Context context,
      AuthClient client,
      String origin,
      String server,
      int serverPort,
      boolean dual,
      String host,
      int port,
      String rules,
      javax.net.SocketFactory localSockets)
      throws Exception {
    long started = android.os.SystemClock.elapsedRealtime();
    String action;
    try {
      action = Routing.action(rules, host, port);
    } catch (Exception e) {
      Diagnostics.failure("route", "client_rule", e, -1);
      throw e;
    }
    if ("block".equals(action)) {
      Diagnostics.event(
          "route", "client_rule", "blocked", android.os.SystemClock.elapsedRealtime() - started);
      return "客户端规则已拦截，未提交查询";
    }
    String grant = client.takeGrant();
    if (grant == null) {
      Diagnostics.event("dns", "query_grant", "missing", -1);
      return "服务端尚未提供 DNS 查询凭证，双端核验未完成";
    }
    final java.util.LinkedHashMap<java.net.InetAddress, String> candidates =
        new java.util.LinkedHashMap<java.net.InetAddress, String>();
    JSONObject requestJson = new JSONObject().put("host", host).put("port", port);
    if ("direct".equals(action)) {
      // This branch is explicitly configured to use the local DNS. Send its candidate set
      // to the authenticated node for independent resolution/policy verification.
      try {
        java.net.InetAddress[] results =
            EncryptedDns.lookup(host, localSockets).toArray(new java.net.InetAddress[0]);
        for (java.net.InetAddress a : results) {
          String ip = a.getHostAddress();
          if (!Routing.literal(ip) || "block".equals(Routing.action(rules, ip, port))) {
            Diagnostics.event("route", "client_address", "blocked", -1);
            return "客户端地址规则已拦截";
          }
          candidates.put(a, ip);
          if (candidates.size() > 16) throw new IOException("dns_candidate_limit");
        }
        if (candidates.isEmpty()) throw new IOException("dns_no_candidate");
        JSONArray local = new JSONArray();
        for (String ip : candidates.values()) local.put(ip);
        requestJson.put("client_addresses", local);
        Diagnostics.event(
            "dns", "client_candidates", "ok", android.os.SystemClock.elapsedRealtime() - started);
      } catch (Exception e) {
        Diagnostics.failure(
            "dns", "system_direct", e, android.os.SystemClock.elapsedRealtime() - started);
        throw e;
      }
    }
    byte[] data = requestJson.toString().getBytes(StandardCharsets.UTF_8);
    String used = dual ? "H2 · 严格 DNS 模式" : "H2";
    String body;
    try {
      body = client.queryH2(origin, grant, data);
    } catch (Exception e) {
      Diagnostics.failure(
          "dns", "query_h2", e, android.os.SystemClock.elapsedRealtime() - started);
      throw e;
    }
    JSONObject answer = new JSONObject(body);
    if ("block".equals(answer.getString("route"))) {
      Diagnostics.event(
          "route", "server_policy", "blocked", android.os.SystemClock.elapsedRealtime() - started);
      return used + " · 服务端规则已拦截";
    }
    if (!"direct".equals(answer.getString("route"))) throw new IOException();
    JSONArray list = answer.getJSONArray("addresses");
    if (list.length() == 0 || list.length() > 32) throw new IOException();
    final java.util.LinkedHashMap<java.net.InetAddress, String> verified =
        new java.util.LinkedHashMap<java.net.InetAddress, String>();
    for (int i = 0; i < list.length(); i++) {
      String ip = list.getString(i);
      if (!Routing.literal(ip)) throw new IOException("dns_non_literal");
      if ("block".equals(Routing.action(rules, ip, port))) {
        Diagnostics.event("route", "client_recheck", "blocked", -1);
        return used + " · 客户端复查地址时拦截";
      }
      verified.put(java.net.InetAddress.getByName(ip), ip);
    }
    if (!candidates.isEmpty() && !verified.keySet().containsAll(candidates.keySet())) {
      Diagnostics.event("dns", "candidate_match", "mismatch", -1);
      return used + " · 双端 DNS 结果不一致，拒绝采用";
    }
    StringBuilder display = new StringBuilder(used + " · 双端核验通过（仅查询）");
    for (String ip : (candidates.isEmpty() ? verified : candidates).values())
      display.append("\n").append(ip);
    Diagnostics.event(
        "route", "client_recheck", "ok", android.os.SystemClock.elapsedRealtime() - started);
    return display.toString();
  }
}
