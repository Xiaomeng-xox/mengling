package com.example.mengling;

import java.util.regex.Pattern;

/** Validate stored records again before displaying or sharing them across upgrades. */
final class DiagnosticRecord {
  private DiagnosticRecord() {}

  private static final Pattern HEADER = Pattern.compile(
      "[0-9]{1,19} (?:identity|socks|dns|process|log|ui|test|route|vpn|relay|health|node|udp"
          + "|h2|h3|vpn_h2|relay_status|dns_h2|register_challenge|register_verify|auth_challenge|auth_verify)"
          + "[.][A-Za-z0-9_]{1,40} [A-Za-z0-9_]{1,40}");
  private static final Pattern FIELD = Pattern.compile(
      "(?!(?:[a-z0-9_]*_)?(?:id|key|token|secret|password|pin|host|auth|ticket|ip|port)=)"
          + "[a-z][a-z0-9_]{0,63}=-?[0-9]{1,19}"
          + "|phase=(?:version|manifest|geoip|geosite|storage|import|index|rules)"
          + "|source=(?:github|snapshot|raw|jsdelivr|local|custom)"
          + "|network=(?:offline|vpn|wifi|mobile|other)");
  private static final String CLASS =
      "(?:(?:java|javax|android|androidx|okhttp3|okio|hev[.]htproxy|dalvik|com[.]android)"
          + "[.](?:[a-z0-9_]+[.])*+)?[A-Z_$][A-Za-z0-9_$]{0,69}";
  private static final Pattern STACK = Pattern.compile(
      "type=(?:external|" + CLASS + ")|frame=" + CLASS + "[.][A-Za-z0-9_$<>]{1,70}:[0-9]{1,10}");

  // Shared archives need timing to the minute, not exact event times or stack frames.
  private static final Pattern SHARED = Pattern.compile(
      "(?:ms|bytes|count|up|down|duration_ms|wait_ms|queue_bytes|drops|errors|retries"
          + "|(?:tcp|udp)_(?:up|down)_(?:frames|payload|bytes)|active|pending|rtt_ms)=-?[0-9]{1,19}"
          + "|(?:phase|network|source)=[a-z_]+");

  static String forExport(String line) {
    String clean = filter(line);
    if (clean == null) return null;
    String[] fields = clean.split(" ");
    long time;
    try {
      time = Long.parseLong(fields[0]);
    } catch (NumberFormatException invalid) {
      return null;
    }
    StringBuilder out = new StringBuilder().append(time / 60000L * 60000L)
        .append(' ').append(fields[1]).append(' ').append(fields[2]);
    for (int i = 3; i < fields.length; i++)
      if (SHARED.matcher(fields[i]).matches()) out.append(' ').append(fields[i]);
    return out.toString();
  }

  static String filter(String line) {
    if (line.length() > 8192) return null;
    // Timestamp, component.stage and outcome are mandatory. Drop unknown suffixes.
    int end = -1;
    for (int i = 0; i < 3; i++) {
      end = line.indexOf(' ', end + 1);
      if (end < 0) return i == 2 && HEADER.matcher(line).matches() ? line : null;
    }
    if (!HEADER.matcher(line).region(0, end).matches()) return null;
    StringBuilder out = null;
    int kept = 0;
    java.util.regex.Matcher field = FIELD.matcher(line);
    while (end < line.length()) {
      int start = end + 1;
      end = line.indexOf(' ', start);
      if (end < 0) end = line.length();
      if (field.region(start, end).matches()) continue;
      if ((line.startsWith("type=", start) || line.startsWith("frame=", start))
          && end - start <= 256 && STACK.matcher(line).region(start, end).matches()) continue;
      if (out == null) out = new StringBuilder();
      out.append(line, kept, start - 1);
      kept = end;
    }
    return out == null ? line : out.append(line, kept, line.length()).toString();
  }
}
