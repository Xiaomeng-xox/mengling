package com.example.mengling;

import android.app.Activity;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.widget.*;
import java.io.*;
import java.net.*;
import java.security.*;
import javax.net.ssl.*;
import org.conscrypt.Conscrypt;

/** Handshake-only companion. No VPN, enrollment, device identity or application requests. */
public final class ProbeActivity extends Activity {
  private TextView report;
  private Button test;
  private EditText link, ip;
  private int dp(int n) { return Math.round(n * getResources().getDisplayMetrics().density); }
  private TextView label(LinearLayout box, String text, int size) {
    TextView v = new TextView(this);
    v.setText(text);
    v.setTextSize(size);
    v.setTextColor(0xff193448);
    v.setPadding(0,dp(8),0,dp(8));
    box.addView(v);
    return v;
  }
  private EditText field(LinearLayout box,String hint) {
    EditText v = new EditText(this);
    v.setHint(hint);
    v.setMaxLines(3);
    v.setInputType(0x91);
    v.setTransformationMethod(null);
    v.setSaveEnabled(false);
    box.addView(v);
    return v;
  }
  @Override public void onCreate(Bundle b) {
    super.onCreate(b);
    ScrollView scroll=new ScrollView(this);
    LinearLayout box=new LinearLayout(this);
    box.setOrientation(LinearLayout.VERTICAL);
    box.setPadding(dp(22),dp(42),dp(22),dp(36));
    scroll.addView(box);
    label(box,"梦灵   /   ECH 实验 4.5",24);
    label(box,"Android " + android.os.Build.VERSION.RELEASE + "   ·   Conscrypt 2.10.0   ·   ARM64",14);
    label(box,"仅用于自己控制的测试节点。请通过可信渠道取得链接。使用直连 IP，无需 VPN、设备授权或 DNS 查询。",15);
    link=field(box,"粘贴含 ech_config 的 ml:// 链接");
    ip=field(box,"测试源站 IPv4");
    test=new Button(this);
    test.setText("验证 H2 与 H3");
    box.addView(test);
    report=label(box,"不保存链接或 IP。握手失败时停止，不降级。",15);
    report.setTextIsSelectable(true);
    test.setOnClickListener(v -> {
      String raw=link.getText().toString().trim(), addr=ip.getText().toString().trim();
      report.setText("");
      test.setEnabled(false);
      new Thread(() -> check(raw,addr),"ECH-Lab").start();
    });
    setContentView(scroll);
  }
  private void line(String s) { runOnUiThread(() -> report.append(s+"\n")); }
  private void check(String raw,String addr) {
    String stage="输入检查";
    try {
      if (raw.length()>4096) throw new IllegalArgumentException();
      NodeFields node=new NodeFields(raw);
      String host=node.original.getHost();
      int port=node.original.getPort();
      InetAddress target=NodeFields.bootstrapAddress(addr);
      if (!"ml".equalsIgnoreCase(node.original.getScheme()) || host==null || !host.matches(".*[a-zA-Z].*")
          || port<1 || port>65535 || target==null || node.echPolicy()!=NodeFields.EchPolicy.CONFIGURED)
        throw new IllegalArgumentException();
      boolean hybrid=NodeFields.hybridRequired(node.values.get("require_hybrid_kem"));
      stage="Conscrypt 强制策略";
      TrustManagerFactory f=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
      f.init((KeyStore)null);
      SSLContext c=SSLContext.getInstance("TLS",Conscrypt.newProvider());
      c.init(null,new TrustManager[]{new EchTrust((X509TrustManager)f.getTrustManagers()[0])},null);
      EchTrust.verifyPolicy(c);
      line("✓ 缺配置时本机已阻止握手");
      stage="TCP 连接";
      byte[] leaf;
      try(Socket tcp=new Socket()) {
        tcp.connect(new InetSocketAddress(target,port),6000);
        stage="H2 握手及证书校验";
        try(SSLSocket s=(SSLSocket)c.getSocketFactory().createSocket(tcp,host,port,true)) {
          s.setSoTimeout(8000);
          s.setEnabledProtocols(new String[]{"TLSv1.3"});
          SSLParameters params=s.getSSLParameters();
          params.setEndpointIdentificationAlgorithm("HTTPS");
          s.setSSLParameters(params);
          Conscrypt.setHostname(s,host);
          Conscrypt.setApplicationProtocols(s,new String[]{"h2"});
          if(hybrid) Conscrypt.setNamedGroups(s,new String[]{"X25519MLKEM768"});
          Conscrypt.setEchConfigList(s,node.echConfig());
          s.startHandshake();
          if (!"h2".equals(Conscrypt.getApplicationProtocol(s))) throw new SSLException("alpn");
          leaf=s.getSession().getPeerCertificates()[0].getEncoded();
          stage="H2 Exporter";
          byte[] key=Conscrypt.exportKeyingMaterial(s,"EXPORTER-MengLing-Auth-v3",null,32);
          if(key==null || key.length!=32) throw new SSLException("exporter");
          java.util.Arrays.fill(key,(byte)0);
          stage="H2 SETTINGS";
          s.getOutputStream().write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".getBytes("US-ASCII"));
          s.getOutputStream().write(new byte[]{0,0,0,4,0,0,0,0,0});
          byte[] header=new byte[9];
          new DataInputStream(s.getInputStream()).readFully(header);
          if(header[3]!=4 || header[4]!=0 || header[5]!=0 || header[6]!=0 || header[7]!=0 || header[8]!=0)
            throw new IOException("settings");
          line("✓ H2 已收到 SETTINGS，Exporter 正常");
          line("请核对服务端 h2_ech_accepted");
        }
      }
      stage="H3 原生库";
      System.loadLibrary("c++_shared");
      System.loadLibrary("quiche");
      System.loadLibrary("probe");
      stage="H3 握手";
      try(DatagramSocket udp=new DatagramSocket()) {
        udp.connect(target,port);
        byte[] cid=new byte[16];
        new SecureRandom().nextBytes(cid);
        try(ParcelFileDescriptor fd=ParcelFileDescriptor.fromDatagramSocket(udp)) {
          int code=probe(fd.getFd(),host,leaf,cid,hybrid,node.echConfig());
          if(code==0) line("✓ H3 已确认 ECH，证书与 H2 一致");
          else line("H3 未通过 · "+(code==1?"初始化失败":code==2?"UDP 超时或不可达":code==3?"QUIC 握手失败":"ECH、ALPN 或证书不匹配"));
        }
      }
      line("请核对服务端 h3_ech_accepted");
    } catch(Exception | LinkageError e) {
      line(stage+"失败 · "+e.getClass().getSimpleName());
    } finally { runOnUiThread(() -> test.setEnabled(true)); }
  }
  private void event(long id,int type,byte[] data) {}
  private static native int probe(int fd,String host,byte[] leaf,byte[] cid,boolean hybrid,byte[] ech);
}
