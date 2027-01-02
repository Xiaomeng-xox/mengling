package com.example.mengling;
import java.io.*;
import java.nio.file.*;
import java.net.*;
import javax.net.ssl.*;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import org.conscrypt.Conscrypt;
public class Local {
 public static void main(String[] args)throws Exception{
  NodeFields node=new NodeFields(Files.readString(Path.of("link")).trim());
  if(node.echBlocked() || node.echConfig()==null)throw new AssertionError();
  KeyStore k=KeyStore.getInstance(KeyStore.getDefaultType()); k.load(null);
  k.setCertificateEntry("leaf",CertificateFactory.getInstance("X.509").generateCertificate(new FileInputStream("leaf.pem")));
  TrustManagerFactory f=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()); f.init(k);
  for(String mode:args.length==0?new String[]{"valid","wrong","default","hybrid"}:args){
   boolean plain=mode.equals("default");
   boolean ok=mode.equals("valid")||mode.equals("hybrid");
   byte[] raw=node.echConfig(); if(mode.equals("wrong"))raw[16]^=1;
   SSLContext c=SSLContext.getInstance("TLS",Conscrypt.newProvider());
   X509TrustManager tm=(X509TrustManager)f.getTrustManagers()[0];
   c.init(null,new TrustManager[]{plain?tm:new EchTrust(tm)},null);
   if(!plain)EchTrust.verifyPolicy(c);
   try(Socket tcp=new Socket("127.0.0.1",args.length==0?28443:29443); SSLSocket s=(SSLSocket)c.getSocketFactory().createSocket(tcp,"inner.example",28443,true)){
    s.setSoTimeout(5000); s.setEnabledProtocols(new String[]{"TLSv1.3"});
    SSLParameters p=s.getSSLParameters(); p.setEndpointIdentificationAlgorithm("HTTPS"); s.setSSLParameters(p);
    Conscrypt.setHostname(s,"inner.example"); Conscrypt.setApplicationProtocols(s,new String[]{"h2"});
    Conscrypt.setEchConfigList(s,raw);
    if(mode.equals("hybrid"))Conscrypt.setNamedGroups(s,new String[]{"X25519MLKEM768"});
    s.startHandshake();
    if(!"h2".equals(Conscrypt.getApplicationProtocol(s))||Conscrypt.exportKeyingMaterial(s,"EXPORTER-MengLing-Auth-v3",null,32).length!=32)throw new AssertionError();
    s.getOutputStream().write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".getBytes("US-ASCII"));
    s.getOutputStream().write(new byte[]{0,0,0,4,0,0,0,0,0});
    int b=s.getInputStream().read();
    System.out.println(mode+" first H2 byte "+b);
    if(mode.equals("retired")||ok!=(b==0))throw new AssertionError(mode);
   }catch(IOException e){System.out.println(mode+" "+e);if(ok || ((mode.equals("wrong")||mode.equals("retired")) && !e.getClass().getSimpleName().equals("EchConfigMismatchException")))throw e;}
  }
 }
}
