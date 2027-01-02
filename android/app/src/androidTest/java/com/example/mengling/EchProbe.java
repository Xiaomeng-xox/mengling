package com.example.mengling;

import android.app.Activity;
import android.app.Instrumentation;
import android.os.Build;
import android.os.Bundle;
import android.util.Base64;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.conscrypt.Conscrypt;

/** Debug instrumentation only. No node credentials, DNS, HTTP requests or automatic retries. */
public final class EchProbe extends Instrumentation {
  private Bundle args;

  @Override public void onCreate(Bundle arguments) {
    super.onCreate(arguments);
    args = arguments == null ? new Bundle() : arguments;
    start();
  }

  @Override public void onStart() {
    Bundle result = new Bundle();
    result.putInt("sdk", Build.VERSION.SDK_INT);
    result.putString("bundled", runProbe(false));
    result.putString("platform", runProbe(true));
    finish(Activity.RESULT_OK, result);
  }

  private String runProbe(boolean platform) {
    String stage = "provider";
    try {
      if (platform && Build.VERSION.SDK_INT < 31) return "platform_exporter_unavailable";
      SSLContext context = platform ? SSLContext.getInstance("TLS")
          : SSLContext.getInstance("TLS", Conscrypt.newProvider());
      if (platform) {
        context.init(null, null, null);
      } else {
        javax.net.ssl.TrustManagerFactory f = javax.net.ssl.TrustManagerFactory.getInstance(
            javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());
        f.init((java.security.KeyStore) null);
        context.init(null, new javax.net.ssl.TrustManager[]{
            new EchTrust((javax.net.ssl.X509TrustManager) f.getTrustManagers()[0])}, null);
        stage = "policy";
        EchTrust.verifyPolicy(context);
      }
      stage = "public_api";
      Class<?> api = platform ? Class.forName("android.net.ssl.SSLSockets") : Conscrypt.class;
      Class<?> type = platform ? Class.forName("android.net.ssl.EchConfigList") : byte[].class;
      Method setter = api.getMethod("setEchConfigList", SSLSocket.class, type);
      Method supported = api.getMethod(platform ? "isSupportedSocket" : "isConscrypt", SSLSocket.class);
      try (SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket()) {
        if (!Boolean.TRUE.equals(supported.invoke(null, socket))) return "provider_mismatch";
      }
      if (!"yes".equals(args.getString("handshake"))) return "setter_present_no_network";
      stage = "input";
      String host = args.getString("host", "");
      InetAddress ip = NodeFields.bootstrapAddress(args.getString("ip"));
      if (ip == null || !host.matches("(?i)[a-z0-9.-]{1,253}") || !host.matches(".*[a-zA-Z].*"))
        return "invalid_target";
      byte[] raw = Base64.decode(args.getString("config", ""), Base64.DEFAULT);
      if (!validList(raw)) return "invalid_config_list";
      Object config = platform ? type.getMethod("fromBytes", byte[].class).invoke(null, raw) : raw;
      stage = "tcp";
      try (Socket tcp = new Socket()) {
        tcp.connect(new InetSocketAddress(ip, 443), 6000);
        stage = "configure";
        try (SSLSocket tls = (SSLSocket) context.getSocketFactory().createSocket(tcp, host, 443, true)) {
          if (!Boolean.TRUE.equals(supported.invoke(null, tls))) return "provider_mismatch";
          tls.setSoTimeout(8000);
          tls.setEnabledProtocols(new String[]{"TLSv1.3"});
          SSLParameters params = tls.getSSLParameters();
          params.setEndpointIdentificationAlgorithm("HTTPS");
          if (platform) params.setApplicationProtocols(new String[]{"h2"});
          tls.setSSLParameters(params);
          if (!platform) {
            Conscrypt.setHostname(tls, host);
            Conscrypt.setApplicationProtocols(tls, new String[]{"h2"});
          }
          setter.invoke(null, tls, config);
          stage = "handshake";
          tls.startHandshake();
          String protocol = platform ? tls.getApplicationProtocol() : Conscrypt.getApplicationProtocol(tls);
          if (!"h2".equals(protocol) || !"TLSv1.3".equals(tls.getSession().getProtocol()))
            return "unexpected_protocol";
          stage = "exporter";
          byte[] key = (byte[]) api.getMethod("exportKeyingMaterial", SSLSocket.class,
              String.class, byte[].class, int.class).invoke(null, tls, "EXPORTER-ML-ECH-Probe", null, 32);
          if (key == null || key.length != 32) return "exporter_failed";
          java.util.Arrays.fill(key, (byte) 0);
          return "tls13_h2_exporter_ok_ech_unverified";
        }
      }
    } catch (NoSuchMethodException | ClassNotFoundException missing) {
      return stage + "_unavailable";
    } catch (Exception | LinkageError failure) {
      Throwable cause = failure instanceof InvocationTargetException && failure.getCause() != null
          ? failure.getCause() : failure;
      return stage + "_failed_" + cause.getClass().getSimpleName();
    }
  }

  // Validate framing only. Version, key and cipher support belong to the TLS provider.
  static boolean validList(byte[] data) {
    if (data.length < 7 || u16(data, 0) != data.length - 2) return false;
    for (int p = 2; p < data.length; ) {
      if (data.length - p < 4) return false;
      int size = u16(data, p + 2);
      if (size == 0 || size > data.length - p - 4) return false;
      p += 4 + size;
    }
    return true;
  }

  private static int u16(byte[] data, int p) {
    return ((data[p] & 255) << 8) | (data[p + 1] & 255);
  }
}
