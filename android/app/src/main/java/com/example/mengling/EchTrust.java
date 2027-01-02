package com.example.mengling;

import java.net.Socket;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import javax.net.ssl.*;
import org.conscrypt.ConscryptNetworkSecurityPolicy;
import org.conscrypt.DomainEncryptionMode;
import org.conscrypt.NetworkSecurityPolicy;

/** Per-context policy for Conscrypt 2.10.0. Delegate every trust decision unchanged. */
public final class EchTrust extends X509ExtendedTrustManager {
  private final X509ExtendedTrustManager delegate;
  private final NetworkSecurityPolicy policy = new ConscryptNetworkSecurityPolicy() {
    @Override public DomainEncryptionMode getDomainEncryptionMode(String host) {
      return DomainEncryptionMode.REQUIRED;
    }
  };

  EchTrust(X509TrustManager original) throws SSLException {
    if (!(original instanceof X509ExtendedTrustManager))
      throw new SSLException("ech_extended_trust_unavailable");
    delegate = (X509ExtendedTrustManager) original;
  }

  // Conscrypt finds this public callback by name. Keep it through release shrinking.
  public NetworkSecurityPolicy getNetworkSecurityPolicy() { return policy; }

  static void verifyPolicy(SSLContext context) throws SSLException {
    // No network. REQUIRED must reject a missing config before any output is possible.
    SSLEngine engine = context.createSSLEngine("probe.invalid", 443);
    engine.setUseClientMode(true);
    engine.setEnabledProtocols(new String[]{"TLSv1.3"});
    try {
      engine.beginHandshake();
    } catch (SSLException e) {
      for (Throwable t = e; t != null; t = t.getCause())
        if ("No ECH config provided when required".equals(t.getMessage())) return;
      throw e;
    } finally {
      engine.closeOutbound();
    }
    throw new SSLException("ech_policy_unavailable");
  }

  @Override public X509Certificate[] getAcceptedIssuers() { return delegate.getAcceptedIssuers(); }
  @Override public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {
    delegate.checkServerTrusted(c,a);
  }
  @Override public void checkClientTrusted(X509Certificate[] c, String a) throws CertificateException {
    delegate.checkClientTrusted(c,a);
  }
  @Override public void checkServerTrusted(X509Certificate[] c, String a, Socket s) throws CertificateException {
    delegate.checkServerTrusted(c,a,s);
  }
  @Override public void checkClientTrusted(X509Certificate[] c, String a, Socket s) throws CertificateException {
    delegate.checkClientTrusted(c,a,s);
  }
  @Override public void checkServerTrusted(X509Certificate[] c, String a, SSLEngine e) throws CertificateException {
    delegate.checkServerTrusted(c,a,e);
  }
  @Override public void checkClientTrusted(X509Certificate[] c, String a, SSLEngine e) throws CertificateException {
    delegate.checkClientTrusted(c,a,e);
  }
}
