package com.example.mengling;

public final class PrivacyRegression {
  private static void expect(String expected, String line) {
    if (!java.util.Objects.equals(expected, DiagnosticRecord.filter(line)))
      throw new AssertionError("diagnostic record mismatch");
  }

  public static void main(String[] args) throws Exception {
    String base = "1700000000000 vpn.route_preflight download_failed";
    String geo = base + " ms=400 phase=version source=github network=wifi bytes=512";
    expect(base, base);
    expect(geo, geo);
    expect(base + " ms=42 bytes=9", base + " host=private.test ms=42 token=1234"
        + " auth_id=abc url=ml://private.test:443#node bytes=9 key=abc123");
    expect(base, base + " phase=private.test source=unknown network=home ip=192.0.2.1");
    expect(base, base + " frame=private.test:443 type=private.test");
    String crash = "1 process.uncaught io_error type=java.io.IOException"
        + " frame=LocalSocks$1.run:15 frame=java.lang.Thread.run:44";
    expect(crash, crash);
    if (!"0 process.uncaught io_error ms=9".equals(DiagnosticRecord.forExport(
        crash + " ms=9 device=123 flow=42 ech_config=123 private=7")))
      throw new AssertionError("shared fields");
    if (DiagnosticRecord.forExport("9999999999999999999 vpn.start ok") != null)
      throw new AssertionError("invalid timestamp");
    String health = "2 health.frames sample tcp_up_frames=12 udp_down_payload=-1";
    expect(health, health);
    for (String event : new String[]{"h2.lane_reauth", "h3.udp_open", "h3.retire"}) {
      String line = "125678 " + event + " ok ms=17";
      expect(line, line + " token=123");
      String shared = DiagnosticRecord.forExport(line + " type=IOException host=foo flow=9");
      if (!("120000 " + event + " ok ms=17").equals(shared))
        throw new AssertionError("transport export " + event);
    }
    expect(null, "1 h4.open ok");
    expect(null, "ml://private.test:443");
    expect(null, "1 private.test ok");
    expect(null, "1 vpn.start ml://private.test");
    expect(null, base + new String(new char[8192]));
    String node = "ml://example.test:443?";
    for (String flag : new String[] {"ECH=on", "EcH", "%20eCh%20=true", "ech=on", "ech=required", "%65ch=%31", "ech=unknown"})
      if (!new NodeFields(node + flag).echRequired()) throw new AssertionError(flag);
    for (String flag : new String[] {"", "ech=off", "ech=FALSE"})
      if (new NodeFields(node + flag).echRequired()) throw new AssertionError(flag);
    try {
      new NodeFields(node + "ech=off&%45CH=required");
      throw new AssertionError("duplicate ECH accepted");
    } catch (IllegalArgumentException expected) {
      // Duplicate policy must not be resolved by parameter order.
    }
    for (String flag : new String[] {"", "ech=", "ech=auto", "%45ch=AuTo"}) {
      NodeFields parsed = new NodeFields(node + flag);
      if (parsed.echRequired() || parsed.echPolicy() != NodeFields.EchPolicy.AUTO)
        throw new AssertionError(flag);
    }
    for (String flag : new String[] {"ech=OFF", "ech=false"})
      if (new NodeFields(node + flag).echPolicy() != NodeFields.EchPolicy.OFF)
        throw new AssertionError(flag);
    for (String flag : new String[] {"ech=auto%20", "ech=0", "ech=auto&EcH=on"}) {
      try {
        if (!new NodeFields(node + flag).echRequired()) throw new AssertionError(flag);
      } catch (IllegalArgumentException duplicate) {
        if (!flag.contains("&")) throw duplicate;
      }
    }
    NodeFields mixed = new NodeFields(node + "EcH=on&extra=keep");
    java.util.Map<String, String> fields = new java.util.HashMap<String, String>();
    for (String key : NodeFields.keys) fields.put(key, "");
    fields.put("ech", "off");
    String edited = mixed.build("test", "example.test", "443", fields);
    if (new NodeFields(edited).echRequired() || !edited.contains("extra=keep"))
      throw new AssertionError("ECH edit mismatch");
    System.out.println("PrivacyRegression OK");
  }
}
