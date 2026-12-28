package com.example.mengling;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.net.UnknownHostException;
import java.nio.charset.Charset;
import java.security.Provider;
import java.util.Arrays;
import java.util.Collections;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;
import okhttp3.Connection;
import okhttp3.ConnectionPool;
import okhttp3.ConnectionSpec;
import okhttp3.HttpUrl;
import okhttp3.Interceptor;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Protocol;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import okhttp3.TlsVersion;
import org.conscrypt.Conscrypt;
import org.json.JSONObject;

/** 通过 TLS 1.3 和 H2 注册设备，使用 P-384 与 ML-DSA-65 双签认证并绑定当前连接。 */
public final class AuthClient {

  private static final String EXPORTER_LABEL = "EXPORTER-MengLing-Auth-v3";

  private static final String TRANSCRIPT_DOMAIN = "MengLing-Device-Authentication-TLS-Exporter-v3";

  /*
   * 注册签名专用域。
   * 服务端必须使用完全相同的字符串。
   */
  private static final String REGISTRATION_TRANSCRIPT_DOMAIN =
      "MengLing-Device-Registration-ProofOfPossession-v3";

  private static final String PROTOCOL_VERSION = "3";

  private static final Charset UTF8 = Charset.forName("UTF-8");

  private static final class JsonMedia {
    static final MediaType TYPE = MediaType.parse("application/json; charset=utf-8");
  }

  /*
   * 每个线程独立保存最近一次网络请求的连接。
   */
  private final ThreadLocal<Connection> requestConnection = new ThreadLocal<Connection>();

  private final OkHttpClient client;
  private final OkHttpClient relayControl, relayData, relayUdp;
  private final Object carrierState = new Object();
  private volatile Socket relayCarrier;
  // Keep the underlying protected socket only as a weak observation of the TLS wrapper.
  private static final java.util.Map<Socket, java.lang.ref.WeakReference<Socket>> rawCarriers =
      java.util.Collections.synchronizedMap(
          new java.util.WeakHashMap<Socket, java.lang.ref.WeakReference<Socket>>());

  Socket qualitySocket() {
    Socket tls = relayCarrier;
    if (tls == null || tls.isClosed()) return null;
    java.lang.ref.WeakReference<Socket> raw = rawCarriers.get(tls);
    return raw == null ? null : raw.get();
  }
  private volatile boolean relayRepair = true;
  private volatile boolean relayDraining;
  private volatile long lastCarrierAuth;
  private volatile boolean closed;

  static class AuthDenied extends IOException {
    final String status;

    AuthDenied() {
      this("retry");
    }

    AuthDenied(String status) {
      super("auth_denied");
      this.status = status;
    }
  }

  static final class AuthNotRegistered extends AuthDenied {
    AuthNotRegistered() {
      super("unregistered");
    }
  }

  static final class ServerIdentityMismatch extends IOException {
    ServerIdentityMismatch() {
      super("server_identity_mismatch");
    }
  }

  static final class RegistrationRejected extends IOException {
    final int code;
    final boolean proof;

    RegistrationRejected(int code, boolean proof) {
      super("registration_http_" + code);
      this.code = code;
      this.proof = proof;
    }
  }

  SSLSocket h3Carrier() throws IOException {
    synchronized (carrierState) {
      if (!carrierReady() || !(relayCarrier instanceof SSLSocket))
        throw new IOException("h3_control_unavailable");
      return (SSLSocket) relayCarrier;
    }
  }

  boolean carrierReady() {
    Socket s = relayCarrier;
    return !closed && !relayRepair && !relayDraining && s != null && !s.isClosed();
  }

  boolean carrierDraining() {
    Socket s = relayCarrier;
    return !closed && !relayRepair && relayDraining && s != null && !s.isClosed();
  }

  boolean renewalDue() {
    return !carrierReady()
        || android.os.SystemClock.elapsedRealtimeNanos() - lastCarrierAuth
            >= TimeUnit.MINUTES.toNanos(20);
  }

  void requireCarrierAuth() {
    synchronized (carrierState) {
      relayRepair = true;
      relayDraining = false;
    }
  }

  private void relayTransportFailed(Socket failed, IOException e) {
    boolean report = false;
    synchronized (carrierState) {
      if (failed == null || closed || relayCarrier != failed) return;
      if (failed.isClosed()) {
        report = !relayRepair;
        relayRepair = true;
        relayDraining = false;
      } else if ("ConnectionShutdownException".equals(e.getClass().getSimpleName())) {
        report = !relayDraining;
        relayDraining = true;
      }
    }
    if (report)
      Diagnostics.event(
          "h2", "carrier", carrierDraining() ? "drain_observed" : "repair_requested", -1);
  }

  private volatile String lastRegistrationDetails = "尚未执行注册";

  public String getLastRegistrationDetails() {
    return lastRegistrationDetails;
  }

  public AuthClient() throws Exception {
    this(null);
  }

  AuthClient(javax.net.SocketFactory protectedSockets) throws Exception {
    this(protectedSockets, null);
  }

  AuthClient(javax.net.SocketFactory protectedSockets, okhttp3.Dns pinnedDns) throws Exception {

    this(protectedSockets, pinnedDns, false);
  }

  AuthClient(javax.net.SocketFactory protectedSockets, okhttp3.Dns pinnedDns, boolean requireHybrid)
      throws Exception {
    Provider conscrypt = Conscrypt.newProvider();

    /*
     * 使用 Android 系统默认 CA 信任库。
     * 不关闭证书链验证，不绕过主机名验证。
     */
    TrustManagerFactory trustFactory =
        TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());

    trustFactory.init((java.security.KeyStore) null);

    TrustManager[] managers = trustFactory.getTrustManagers();

    X509TrustManager trustManager = null;

    for (int i = 0; i < managers.length; i++) {
      if (managers[i] instanceof X509TrustManager) {
        trustManager = (X509TrustManager) managers[i];
        break;
      }
    }

    if (trustManager == null) {
      throw new IllegalStateException("Conscrypt 未提供可用的 X.509 信任管理器");
    }

    SSLContext sslContext = SSLContext.getInstance("TLS", conscrypt);

    sslContext.init(null, new TrustManager[] {trustManager}, null);

    SSLSocketFactory alpnSocketFactory =
        new AlpnConscryptSocketFactory(sslContext.getSocketFactory(), requireHybrid);

    ConnectionSpec tls13 =
        new ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
            .tlsVersions(TlsVersion.TLS_1_3)
            .build();

    Interceptor connectionCapture =
        new Interceptor() {
          @Override
          public Response intercept(Chain chain) throws IOException {

            requestConnection.remove();

            try {
              Connection transport = chain.connection();
              if (transport == null
                  || transport.protocol() != Protocol.HTTP_2
                  || transport.handshake() == null
                  || transport.handshake().tlsVersion() != TlsVersion.TLS_1_3)
                throw new IOException("身份请求要求 TLS 1.3 与 HTTP/2");
              // A relay permit belongs to the exact TLS carrier, not the HTTP pool.
              boolean relay = chain.request().url().encodedPath().startsWith("/v3/relay/");
              if (relay) {
                Socket expected = chain.request().tag(Socket.class);
                synchronized (carrierState) {
                  if (expected != relayCarrier || !carrierReady())
                    throw new IOException("relay_carrier_changed");
                  if (transport.socket() != expected) {
                    if (expected != null && !expected.isClosed()) relayDraining = true;
                    else relayRepair = true;
                    throw new IOException("relay_carrier_changed");
                  }
                }
              }
              Response response = chain.proceed(chain.request());

              Connection connection = chain.connection();

              if (relay) {
                if (response.code() == 409)
                  synchronized (carrierState) {
                    if (transport.socket() == relayCarrier) {
                      relayRepair = true;
                      relayDraining = false;
                    }
                  }
              } else if (connection != null) {
                requestConnection.set(connection);
              }

              return response;

            } catch (IOException e) {
              requestConnection.remove();
              throw e;
            }
          }
        };

    OkHttpClient.Builder builder =
        new OkHttpClient.Builder()
            .sslSocketFactory(alpnSocketFactory, trustManager)
            .connectionSpecs(Collections.singletonList(tls13))
            .protocols(Arrays.asList(Protocol.HTTP_2, Protocol.HTTP_1_1))
            .connectionPool(new ConnectionPool(1, 5, TimeUnit.MINUTES))
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(20, TimeUnit.SECONDS)
            .writeTimeout(20, TimeUnit.SECONDS)
            .callTimeout(30, TimeUnit.SECONDS)
            .followRedirects(false)
            .followSslRedirects(false)
            .retryOnConnectionFailure(false)
            .addNetworkInterceptor(connectionCapture)
            .eventListenerFactory(
                new okhttp3.EventListener.Factory() {
                  @Override
                  public okhttp3.EventListener create(okhttp3.Call call) {
                    final String stage = call.request().tag(String.class);
                    final Observer sink = observer;
                    if (call.request().url().encodedPath().startsWith("/v3/relay/")) {
                      final WireTrace trace =
                          stage == null || sink == null ? null : new WireTrace(stage, sink);
                      return new okhttp3.EventListener() {
                        private Socket transport;

                        @Override
                        public void connectionAcquired(okhttp3.Call c, Connection connection) {
                          transport = connection.socket();
                        }

                        @Override
                        public void callStart(okhttp3.Call c) {
                          if (trace != null) trace.callStart(c);
                        }

                        @Override
                        public void dnsStart(okhttp3.Call c, String name) {
                          if (trace != null) trace.dnsStart(c, name);
                        }

                        @Override
                        public void dnsEnd(
                            okhttp3.Call c,
                            String name,
                            java.util.List<java.net.InetAddress> addresses) {
                          if (trace != null) trace.dnsEnd(c, name, addresses);
                        }

                        @Override
                        public void connectStart(
                            okhttp3.Call c,
                            java.net.InetSocketAddress endpoint,
                            java.net.Proxy proxy) {
                          if (trace != null) trace.connectStart(c, endpoint, proxy);
                        }

                        @Override
                        public void connectEnd(
                            okhttp3.Call c,
                            java.net.InetSocketAddress endpoint,
                            java.net.Proxy proxy,
                            Protocol protocol) {
                          if (trace != null) trace.connectEnd(c, endpoint, proxy, protocol);
                        }

                        @Override
                        public void connectFailed(
                            okhttp3.Call c,
                            java.net.InetSocketAddress endpoint,
                            java.net.Proxy proxy,
                            Protocol protocol,
                            IOException error) {
                          if (trace != null)
                            trace.connectFailed(c, endpoint, proxy, protocol, error);
                        }

                        @Override
                        public void secureConnectStart(okhttp3.Call c) {
                          if (trace != null) trace.secureConnectStart(c);
                        }

                        @Override
                        public void secureConnectEnd(okhttp3.Call c, okhttp3.Handshake handshake) {
                          if (trace != null) trace.secureConnectEnd(c, handshake);
                        }

                        @Override
                        public void responseHeadersEnd(okhttp3.Call c, Response r) {
                          if (trace != null) trace.responseHeadersEnd(c, r);
                        }

                        @Override
                        public void callEnd(okhttp3.Call c) {
                          if (trace != null) trace.callEnd(c);
                        }

                        @Override
                        public void callFailed(okhttp3.Call c, IOException e) {
                          // GOAWAY may reject a new stream before connectionAcquired; the request
                          // tag still identifies the exact authorized carrier. Never invalidate
                          // a different/new carrier or an ordinary per-stream reset.
                          if (!c.isCanceled())
                            relayTransportFailed(
                                transport != null ? transport : c.request().tag(Socket.class), e);
                          if (trace != null) trace.callFailed(c, e);
                        }
                      };
                    }
                    return stage == null || sink == null
                        ? okhttp3.EventListener.NONE
                        : new WireTrace(stage, sink);
                  }
                });
    if (protectedSockets != null)
      builder
          .socketFactory(protectedSockets)
          .proxy(java.net.Proxy.NO_PROXY)
          .pingInterval(0, TimeUnit.SECONDS);
    if (pinnedDns != null) builder.dns(pinnedDns);
    else
      builder
          .proxy(java.net.Proxy.NO_PROXY)
          .dns(
              new okhttp3.Dns() {
                public java.util.List<java.net.InetAddress> lookup(String name)
                    throws java.net.UnknownHostException {
                  return EncryptedDns.lookup(name, null);
                }
              });
    client = builder.build();
    // Reuse immutable clients rather than allocating a new builder for each flow.
    relayControl =
        client
            .newBuilder()
            .callTimeout(12, TimeUnit.SECONDS)
            .readTimeout(9, TimeUnit.SECONDS)
            .build();
    relayData =
        client
            .newBuilder()
            .callTimeout(0, TimeUnit.SECONDS)
            .readTimeout(0, TimeUnit.SECONDS)
            .writeTimeout(20, TimeUnit.SECONDS)
            .build();
    relayUdp = relayData.newBuilder().writeTimeout(3, TimeUnit.SECONDS).build();
  }

  interface Observer {
    void trace(String stage, String step, String result, Throwable failure, long millis);
  }

  private static volatile Observer observer;

  static void observe(Observer value) {
    observer = value;
  }

  private static final class WireTrace extends okhttp3.EventListener {
    private final String stage;
    private final Observer target;
    private long started, dns, connect, tls;

    WireTrace(String stage, Observer target) {
      this.stage = stage;
      this.target = target;
    }

    private void record(String part, String state, Throwable e, long from) {
      try {
        target.trace(stage, part, state, e, from == 0 ? -1 : (System.nanoTime() - from) / 1000000L);
      } catch (RuntimeException ignored) {
      }
    }

    @Override
    public void callStart(okhttp3.Call c) {
      started = System.nanoTime();
      record("call", "begin", null, 0);
    }

    @Override
    public void dnsStart(okhttp3.Call c, String name) {
      dns = System.nanoTime();
    }

    @Override
    public void dnsEnd(
        okhttp3.Call c, String name, java.util.List<java.net.InetAddress> addresses) {
      record("node_dns", "ok", null, dns);
    }

    @Override
    public void connectStart(
        okhttp3.Call c, java.net.InetSocketAddress endpoint, java.net.Proxy proxy) {
      tls = 0;
      connect = System.nanoTime();
      record("connect", "begin", null, 0);
    }

    @Override
    public void connectEnd(
        okhttp3.Call c,
        java.net.InetSocketAddress endpoint,
        java.net.Proxy proxy,
        Protocol protocol) {
      record("connect", "ok", null, connect);
    }

    @Override
    public void connectFailed(
        okhttp3.Call c,
        java.net.InetSocketAddress endpoint,
        java.net.Proxy proxy,
        Protocol protocol,
        IOException e) {
      record(tls == 0 ? "connect" : "tls", "failed", e, tls == 0 ? connect : tls);
    }

    @Override
    public void secureConnectStart(okhttp3.Call c) {
      tls = System.nanoTime();
      record("tls", "begin", null, 0);
    }

    @Override
    public void secureConnectEnd(okhttp3.Call c, okhttp3.Handshake handshake) {
      record("tls", "ok", null, tls);
    }

    @Override
    public void responseHeadersEnd(okhttp3.Call c, Response response) {
      record("status", "http_" + response.code(), null, started);
    }

    @Override
    public void callEnd(okhttp3.Call c) {
      record("call", "ok", null, started);
    }

    @Override
    public void callFailed(okhttp3.Call c, IOException e) {
      record("call", "failed", e, started);
    }
  }

  okhttp3.Call vpnCall(String origin, RequestBody body) throws Exception {
    HttpUrl base = validateEndpoint(origin);
    Request request =
        new Request.Builder()
            .url(base.newBuilder().addPathSegments("v3/vpn/tunnel").build())
            .tag(String.class, "vpn_h2")
            .post(body)
            .build();
    return client
        .newBuilder()
        .callTimeout(0, TimeUnit.SECONDS)
        .readTimeout(32, TimeUnit.SECONDS)
        .writeTimeout(18, TimeUnit.SECONDS)
        .build()
        .newCall(request);
  }

  okhttp3.Call relayCall(String origin, String kind, String target, RequestBody body)
      throws Exception {
    return relayCall(origin, kind, target, body, null, false, false);
  }

  okhttp3.Call relayCall(
      String origin, String kind, String target, RequestBody body, String metadata, boolean ppl)
      throws Exception {
    return relayCall(origin, kind, target, body, metadata, false, ppl);
  }

  okhttp3.Call relayCall(
      String origin, String kind, String target, RequestBody body, boolean fallback)
      throws Exception {
    return relayCall(origin, kind, target, body, null, fallback, false);
  }

  private okhttp3.Call relayCall(
      String origin,
      String kind,
      String target,
      RequestBody body,
      String metadata,
      boolean fallback,
      boolean ppl)
      throws Exception {
    Socket expected;
    synchronized (carrierState) {
      if (!carrierReady()) throw new IOException("relay_carrier_changed");
      expected = relayCarrier;
    }
    if (!"status".equals(kind)
        && !"tcp".equals(kind)
        && !"dns".equals(kind)
        && !"dns-tcp".equals(kind)
        && !"udp".equals(kind)
        && !"h3".equals(kind)
        && !"check".equals(kind)) throw new IOException("relay_kind");
    HttpUrl base = validateEndpoint(origin);
    Request.Builder request =
        new Request.Builder()
            .url(base.newBuilder().addPathSegments("v3/relay/" + kind).build())
            .tag(String.class, "status".equals(kind) ? "relay_status" : null)
            .tag(Socket.class, expected)
            .post(body);
    if ("dns".equals(kind) || "dns-tcp".equals(kind)) {
      request.header("Accept", "application/dns-message");
      if (fallback) request.header("x-ml-dns-fallback", "system-v1");
    }
    if ("tcp".equals(kind) || "udp".equals(kind) || "h3".equals(kind) || "check".equals(kind)) {
      if (metadata == null) throw new IOException("relay_metadata_required");
      request
          .header("x-ml-meta", metadata)
          .header("x-ml-transform", RelayFrame.VERSION)
          .header("x-ml-ppl", ppl ? "on" : "off");
      if ("h3".equals(kind)) request.header("x-ml-bind", target);
      if ("udp".equals(kind)) request.header("x-ml-udp-feedback", "v1");
    } else {
      if (metadata != null) throw new IOException("relay_metadata_unexpected");
      if ("status".equals(kind) && "dns-list-v2-h3".equals(target)) {
        request.header("x-ml-h3", "bind-v2");
        target = "dns-list-v2";
      }
      if (target != null) request.header("x-ml-target", target);
    }
    HealthCounters.api(kind);
    return ("udp".equals(kind) ? relayUdp : "tcp".equals(kind) ? relayData : relayControl)
        .newCall(request.build());
  }

  void clearRelayTrace() {
    requestConnection.remove();
  }

  private String networkGrant;

  String takeGrant() {
    String g = networkGrant;
    networkGrant = null;
    return g;
  }

  String queryH2(String origin, String grant, byte[] body) throws Exception {
    HttpUrl base = validateEndpoint(origin);
    Request request =
        new Request.Builder()
            .url(base.newBuilder().addPathSegments("v3/network/resolve").build())
            .header("Authorization", "Bearer " + grant)
            .tag(String.class, "dns_h2")
            .post(RequestBody.create(body, JsonMedia.TYPE))
            .build();

    Response response = null;
    String result;
    try {
      response = client.newCall(request).execute();
      if (response.code() != 200 || response.body() == null) {
        throw new IOException("DNS HTTP " + response.code());
      }
      result = readLimited(response.body());
    } finally {
      requestConnection.remove();
      if (response != null && response.body() != null) {
        response.close();
      }
    }
    return result;
  }

  private final java.util.concurrent.atomic.AtomicBoolean closing =
      new java.util.concurrent.atomic.AtomicBoolean();

  // 禁止新请求，取消正在执行的调用并回收空闲连接。
  void close() {
    if (!closing.compareAndSet(false, true)) return;
    synchronized (carrierState) {
      closed = true;
      relayRepair = true;
      relayDraining = false;
      networkGrant = null;
      relayCarrier = null;
    }
    try {
      client.dispatcher().cancelAll();
    } catch (RuntimeException e) {
      Diagnostics.failure("h2", "cancel_calls", e, -1);
    }
    try {
      client.connectionPool().evictAll();
    } catch (RuntimeException e) {
      Diagnostics.failure("h2", "evict_pool", e, -1);
    }
    if (HealthCounters.current != null)
      try {
        Diagnostics.health(
            "h2_pool_close",
            " connections="
                + client.connectionPool().connectionCount()
                + " idle="
                + client.connectionPool().idleConnectionCount()
                + " running_calls="
                + client.dispatcher().runningCallsCount()
                + " queued_calls="
                + client.dispatcher().queuedCallsCount());
      } catch (RuntimeException e) {
        Diagnostics.failure("health", "pool_sample", e, -1);
      }
  }

  // 重复注册返回服务端记录的授权状态。
  public synchronized String register(
      String endpoint, DeviceIdentity identity, String expectedServerId) throws Exception {

    if (identity == null) {
      throw new IllegalArgumentException("本地设备身份尚未初始化");
    }

    HttpUrl base = validateEndpoint(endpoint);

    byte[] publicKey = identity.getPublicKey();
    byte[] mldsaPublicKey = identity.getMLDSAPublicKey();
    byte[] challenge = null;
    byte[] transcript = null;
    byte[] signature = null;
    byte[] mldsaSignature = null;

    try {

      /*
       * 第一步：
       * 申请一次性注册挑战。
       *
       * 此时服务端不能创建设备记录。
       */
      JSONObject challengeBody = new JSONObject();

      challengeBody.put("device_id", identity.getDeviceId());

      challengeBody.put("public_key", toHex(publicKey));

      challengeBody.put("key_algorithm", identity.getKeyAlgorithm());
      challengeBody.put("mldsa65_public_key", toHex(mldsaPublicKey));

      Request challengeRequest =
          new Request.Builder()
              .url(base.newBuilder().addPathSegments("v3/devices/register/challenge").build())
              .tag(String.class, "register_challenge")
              .post(RequestBody.create(challengeBody.toString(), JsonMedia.TYPE))
              .header("Accept", "application/json")
              .build();

      requestConnection.remove();

      Response challengeResponse = client.newCall(challengeRequest).execute();

      String challengeResponseBody;

      try {

        challengeResponseBody =
            challengeResponse.body() == null ? "" : readLimited(challengeResponse.body());

        if (challengeResponse.code() != 200) {
          throw new RegistrationRejected(challengeResponse.code(), false);
        }

      } finally {
        challengeResponse.close();
        requestConnection.remove();
      }

      JSONObject issued = new JSONObject(challengeResponseBody);

      String serverId = issued.getString("auth_id");

      String registrationId = issued.getString("registration_id");

      if (serverId == null
          || !serverId.equals(expectedServerId)
          || !serverId.equals(serverId.trim())
          || serverId.isEmpty()
          || serverId.length() > 256) {

        throw new ServerIdentityMismatch();
      }

      if (registrationId == null || registrationId.length() != 64 || !isHex(registrationId)) {

        throw new IllegalStateException("注册会话 ID 格式无效");
      }

      challenge = fromHex(issued.getString("challenge"));

      if (challenge.length != 32) {
        throw new IllegalStateException("注册挑战长度必须为 32 字节");
      }

      /*
       * 第二步：
       * 构造注册专用签名消息。
       *
       * 包含：
       * - 注册专用域
       * - 协议版本
       * - auth_id
       * - device_id
       * - registration_id
       * - 随机 challenge
       * - P-384 完整公钥 DER
       * - ML-DSA-65 原始公钥（1952 字节）
       *
       * 每个字段使用 4 字节长度前缀。
       */
      transcript =
          buildRegistrationTranscript(
              serverId,
              identity.getDeviceId(),
              registrationId,
              challenge,
              publicKey,
              mldsaPublicKey);

      /*
       * 第三步：
       * 使用 Android Keystore 私钥签名。
       *
       * DeviceIdentity.sign() 内部执行 Low-S 规范化。
       */
      signature = identity.sign(transcript);
      mldsaSignature = identity.signMLDSA(transcript);

      if (signature == null
          || signature.length < 8
          || signature.length > 104
          || mldsaSignature == null
          || mldsaSignature.length != 3309) {

        throw new IllegalStateException("注册签名长度异常");
      }

      /*
       * 第四步：
       * 提交私钥持有证明。
       *
       * 不提交公钥，因为服务端已经在挑战阶段保存了
       * 与 registration_id 绑定的公钥。
       */
      JSONObject verifyBody = new JSONObject();

      verifyBody.put("device_id", identity.getDeviceId());

      verifyBody.put("registration_id", registrationId);

      verifyBody.put("signature", toHex(signature));
      verifyBody.put("mldsa65_signature", toHex(mldsaSignature));

      Request verifyRequest =
          new Request.Builder()
              .url(base.newBuilder().addPathSegments("v3/devices/register/verify").build())
              .tag(String.class, "register_verify")
              .post(RequestBody.create(verifyBody.toString(), JsonMedia.TYPE))
              .header("Accept", "application/json")
              .build();

      requestConnection.remove();

      Response verifyResponse = client.newCall(verifyRequest).execute();

      try {

        String responseBody =
            verifyResponse.body() == null ? "" : readLimited(verifyResponse.body());

        if (verifyResponse.code() != 201 && verifyResponse.code() != 200) {

          throw new RegistrationRejected(verifyResponse.code(), true);
        }

        JSONObject result = new JSONObject(responseBody);

        String returnedId = result.optString("device_id", "");

        String status = result.optString("status", "");

        if (!identity.getDeviceId().equals(returnedId)) {
          throw new IllegalStateException("服务端返回的设备 ID 与本机身份不一致");
        }

        if ((verifyResponse.code() == 201 && !"pending".equals(status))
            || !("pending".equals(status)
                || "authorized".equals(status)
                || "expired".equals(status)
                || "revoked".equals(status))) {
          throw new IllegalStateException("服务端返回了非预期设备状态");
        }

        lastRegistrationDetails =
            "注册方式：P-384 + ML-DSA-65 双 Proof of Possession\n"
                + "注册挑战：一次性随机挑战\n"
                + "签名算法：ECDSA P-384 + SHA-384 + Low-S；ML-DSA-65（FIPS 204）\n"
                + "绑定字段：auth_id、device_id、两把公钥、"
                + "registration_id、随机挑战\n"
                + "P-384 私钥：Android Keystore 内签名；ML-DSA-65 私钥：Keystore AES-GCM 加密保存，未发送\n"
                + "服务端验证：成功\n"
                + "设备状态："
                + status;

        return status;

      } finally {
        verifyResponse.close();
        requestConnection.remove();
      }

    } finally {

      DeviceIdentity.clear(publicKey);
      DeviceIdentity.clear(mldsaPublicKey);
      DeviceIdentity.clear(challenge);
      DeviceIdentity.clear(transcript);
      DeviceIdentity.clear(signature);
      DeviceIdentity.clear(mldsaSignature);
    }
  }

  // 在同一条 TLS 连接上获取挑战并提交双签名。
  public synchronized void authenticate(String endpoint, String serverId, DeviceIdentity identity)
      throws Exception {

    if (closed) throw new IOException("closed");
    if (identity == null) {
      throw new IllegalArgumentException("本地设备身份尚未初始化");
    }

    if (serverId == null
        || !serverId.equals(serverId.trim())
        || serverId.isEmpty()
        || serverId.length() > 256) {

      throw new IllegalArgumentException("服务端身份标识不能为空");
    }

    HttpUrl base = validateEndpoint(endpoint);

    JSONObject challengeRequest = new JSONObject();
    challengeRequest.put("auth_id", serverId);

    challengeRequest.put("device_id", identity.getDeviceId());

    Request challengeHttpRequest =
        new Request.Builder()
            .url(base.newBuilder().addPathSegments("v3/auth/challenge").build())
            .tag(String.class, "auth_challenge")
            .post(RequestBody.create(challengeRequest.toString(), JsonMedia.TYPE))
            .header("Accept", "application/json")
            .build();

    Connection challengeConnection;
    Socket carrierSocket;

    byte[] exporter = null;
    byte[] challenge = null;
    byte[] transcript = null;
    byte[] signature = null;
    byte[] mldsaSignature = null;

    String sessionId;

    requestConnection.remove();

    Response challengeResponse = client.newCall(challengeHttpRequest).execute();

    try {

      challengeConnection = requestConnection.get();

      if (challengeConnection == null
          || challengeConnection.protocol() != Protocol.HTTP_2
          || challengeConnection.handshake() == null
          || challengeConnection.handshake().tlsVersion() != TlsVersion.TLS_1_3)
        throw new IOException("auth_protocol_mismatch");
      if (challengeResponse.code() == 409) throw new ServerIdentityMismatch();
      if (challengeResponse.code() == 404 && challengeResponse.body() != null) {
        JSONObject missing = new JSONObject(readLimited(challengeResponse.body()));
        if (serverId.equals(missing.optString("auth_id"))
            && "unregistered".equals(missing.optString("status"))) throw new AuthNotRegistered();
        throw new IOException("auth_protocol_mismatch");
      }
      if (challengeResponse.code() == 403) throw new AuthDenied("unknown");
      if (challengeResponse.code() != 200
          || challengeResponse.body() == null
          || challengeConnection == null) {

        throw new IllegalStateException("获取身份 Challenge 失败，HTTP " + challengeResponse.code());
      }

      carrierSocket = challengeConnection.socket();

      if (!(carrierSocket instanceof SSLSocket)
          || !Conscrypt.isConscrypt((SSLSocket) carrierSocket)) {

        throw new IllegalStateException("当前连接未使用 Conscrypt TLS Socket，" + "无法安全导出 TLS Exporter");
      }

      SSLSocket sslSocket = (SSLSocket) carrierSocket;

      if (!sslSocket.isConnected() || sslSocket.isClosed()) {

        throw new IllegalStateException("TLS Carrier 在 Challenge 响应后已关闭");
      }

      String alpn = Conscrypt.getApplicationProtocol(sslSocket);

      if (!"h2".equals(alpn)) {
        throw new IllegalStateException("TLS 已连接，但 ALPN 未协商为 h2，实际：" + alpn);
      }

      if (sslSocket.getSession() == null
          || sslSocket.getSession().getProtocol() == null
          || !"TLSv1.3".equals(sslSocket.getSession().getProtocol())) {

        throw new IllegalStateException("当前 Carrier 未使用 TLS 1.3");
      }

      JSONObject issued = new JSONObject(readLimited(challengeResponse.body()));

      if (!serverId.equals(issued.optString("auth_id"))) throw new ServerIdentityMismatch();
      sessionId = issued.getString("session_id");

      if (sessionId.length() != 64 || !isHex(sessionId)) {

        throw new IllegalStateException("服务端 session_id 格式无效");
      }

      challenge = fromHex(issued.getString("challenge"));

      if (challenge.length != 32) {
        throw new IllegalStateException("服务端 Challenge 必须为 32 字节");
      }

      exporter = Conscrypt.exportKeyingMaterial(sslSocket, EXPORTER_LABEL, null, 32);

      if (exporter == null || exporter.length != 32) {

        throw new IllegalStateException("无法从当前 TLS 1.3 Carrier 导出认证绑定材料");
      }

    } finally {
      challengeResponse.close();
      requestConnection.remove();
    }

    try {

      transcript =
          buildAuthenticationTranscript(
              serverId.trim(), identity.getDeviceId(), sessionId, challenge, exporter);

      signature = identity.sign(transcript);
      mldsaSignature = identity.signMLDSA(transcript);

      if (signature == null
          || signature.length < 8
          || signature.length > 104
          || mldsaSignature == null
          || mldsaSignature.length != 3309) {

        throw new IllegalStateException("本地 P-384 / ML-DSA-65 双签名长度异常");
      }

      JSONObject verifyRequest = new JSONObject();

      verifyRequest.put("device_id", identity.getDeviceId());

      verifyRequest.put("session_id", sessionId);

      verifyRequest.put("challenge", toHex(challenge));

      verifyRequest.put("signature", toHex(signature));
      verifyRequest.put("mldsa65_signature", toHex(mldsaSignature));

      Request verifyHttpRequest =
          new Request.Builder()
              .url(base.newBuilder().addPathSegments("v3/auth/verify").build())
              .tag(String.class, "auth_verify")
              .post(RequestBody.create(verifyRequest.toString(), JsonMedia.TYPE))
              .header("Accept", "application/json")
              .build();

      requestConnection.remove();

      Response verifyResponse = client.newCall(verifyHttpRequest).execute();

      try {

        Connection verifyConnection = requestConnection.get();

        if (verifyConnection == null || verifyConnection.socket() != carrierSocket) {

          throw new IllegalStateException(
              "Challenge 与 Verify 未复用同一 TLS Carrier；" + "认证绑定失效，必须重新发起认证");
        }

        if (verifyResponse.code() == 403) {
          relayRepair = true;
          if (verifyResponse.body() != null) {
            String response = readLimited(verifyResponse.body());
            if (!response.isEmpty()) {
              JSONObject state = new JSONObject(response);
              String status = state.optString("status");
              if (serverId.equals(state.optString("auth_id"))
                  && ("pending".equals(status)
                      || "expired".equals(status)
                      || "revoked".equals(status))) throw new AuthDenied(status);
            }
          }
          throw new IOException("auth_proof_rejected");
        }
        if (verifyResponse.code() == 204) {
          synchronized (carrierState) {
            if (closed) throw new IOException("closed");
            relayCarrier = carrierSocket;
            lastCarrierAuth = android.os.SystemClock.elapsedRealtimeNanos();
            relayRepair = false;
            relayDraining = false;
            String g = verifyResponse.header("x-ml-grant");
            networkGrant = g != null && g.matches("[0-9a-f]{64}") ? g : null;
          }
        }
        if (verifyResponse.code() != 204) {

          throw new IllegalStateException("服务端拒绝设备身份，HTTP " + verifyResponse.code());
        }

      } finally {
        verifyResponse.close();
        requestConnection.remove();
      }

    } finally {

      DeviceIdentity.clear(exporter);
      DeviceIdentity.clear(challenge);
      DeviceIdentity.clear(transcript);
      DeviceIdentity.clear(signature);
      DeviceIdentity.clear(mldsaSignature);
    }
  }

  private static byte[] buildRegistrationTranscript(
      String serverId,
      String deviceId,
      String registrationId,
      byte[] challenge,
      byte[] publicKey,
      byte[] mldsaPublicKey)
      throws Exception {

    ByteArrayOutputStream buffer = new ByteArrayOutputStream(512);

    DataOutputStream output = new DataOutputStream(buffer);

    writeField(output, REGISTRATION_TRANSCRIPT_DOMAIN.getBytes(UTF8));

    writeField(output, PROTOCOL_VERSION.getBytes(UTF8));

    writeField(output, "ecdsa-p384+mldsa65".getBytes(UTF8));

    writeField(output, serverId.getBytes(UTF8));

    writeField(output, deviceId.getBytes(UTF8));

    writeField(output, registrationId.getBytes(UTF8));

    writeField(output, challenge);

    writeField(output, publicKey);

    writeField(output, mldsaPublicKey);

    output.flush();

    return buffer.toByteArray();
  }

  private static byte[] buildAuthenticationTranscript(
      String serverId, String deviceId, String sessionId, byte[] challenge, byte[] exporter)
      throws Exception {

    ByteArrayOutputStream buffer = new ByteArrayOutputStream(256);

    DataOutputStream output = new DataOutputStream(buffer);

    writeField(output, TRANSCRIPT_DOMAIN.getBytes(UTF8));

    writeField(output, PROTOCOL_VERSION.getBytes(UTF8));

    writeField(output, "ecdsa-p384+mldsa65".getBytes(UTF8));

    writeField(output, serverId.getBytes(UTF8));

    writeField(output, deviceId.getBytes(UTF8));

    writeField(output, sessionId.getBytes(UTF8));

    writeField(output, challenge);

    writeField(output, EXPORTER_LABEL.getBytes(UTF8));

    writeField(output, exporter);

    output.flush();

    return buffer.toByteArray();
  }

  private static void writeField(DataOutputStream output, byte[] field) throws Exception {

    if (field == null) {
      throw new IllegalArgumentException("签名字段不能为空");
    }

    output.writeInt(field.length);
    output.write(field);
  }

  private static HttpUrl validateEndpoint(String endpoint) {

    if (endpoint == null || endpoint.trim().length() == 0) {

      throw new IllegalArgumentException("服务端地址不能为空");
    }

    HttpUrl url = HttpUrl.parse(endpoint.trim());

    if (url == null
        || !"https".equals(url.scheme())
        || url.host().length() == 0
        || url.query() != null
        || url.fragment() != null
        || url.username().length() != 0
        || url.password().length() != 0
        || (url.encodedPath().length() > 1 && !"/".equals(url.encodedPath()))) {

      throw new IllegalArgumentException("服务端地址必须是 HTTPS 源站地址，" + "不允许附加路径或用户信息");
    }

    return url.newBuilder().encodedPath("/").query(null).fragment(null).build();
  }

  private static String readLimited(okhttp3.ResponseBody body) throws java.io.IOException {
    final int limit = 32768;
    if (body.contentLength() > limit || body.source().request(limit + 1L))
      throw new java.io.IOException("认证响应超过上限");
    return body.source().readUtf8();
  }

  private static boolean isHex(String value) {

    if (value == null || value.length() == 0) {
      return false;
    }

    for (int i = 0; i < value.length(); i++) {
      if (value.charAt(i) > 127 || Character.digit(value.charAt(i), 16) < 0) {
        return false;
      }
    }

    return true;
  }

  private static String toHex(byte[] data) {

    if (data == null) {
      throw new IllegalArgumentException("待编码数据不能为空");
    }

    StringBuilder result = new StringBuilder(data.length * 2);

    for (int i = 0; i < data.length; i++) {

      int v = data[i] & 255;

      result.append("0123456789abcdef".charAt((v >>> 4) & 15));

      result.append("0123456789abcdef".charAt(v & 15));
    }

    return result.toString();
  }

  private static byte[] fromHex(String value) {

    if (value == null || (value.length() & 1) != 0) {

      throw new IllegalArgumentException("hex 长度无效");
    }

    byte[] result = new byte[value.length() / 2];

    for (int i = 0; i < result.length; i++) {

      int high = Character.digit(value.charAt(i * 2), 16);

      int low = Character.digit(value.charAt(i * 2 + 1), 16);

      if (high < 0 || low < 0) {

        DeviceIdentity.clear(result);

        throw new IllegalArgumentException("hex 内容无效");
      }

      result[i] = (byte) ((high << 4) | low);
    }

    return result;
  }

  private static final class AlpnConscryptSocketFactory extends SSLSocketFactory {

    private final SSLSocketFactory delegate;
    private final boolean requireHybrid;

    AlpnConscryptSocketFactory(SSLSocketFactory delegate, boolean requireHybrid) {

      if (delegate == null) {
        throw new IllegalArgumentException("delegate == null");
      }

      this.delegate = delegate;
      this.requireHybrid = requireHybrid;
    }

    private Socket configure(Socket socket) throws IOException {

      if (!(socket instanceof SSLSocket)) {
        throw new IOException("Conscrypt 未创建 SSLSocket");
      }

      SSLSocket sslSocket = (SSLSocket) socket;

      if (!Conscrypt.isConscrypt(sslSocket)) {

        try {
          sslSocket.close();
        } catch (IOException ignored) {
        }

        throw new IOException("TLS Socket 不是 Conscrypt 实现，拒绝继续");
      }

      try {
        Conscrypt.setApplicationProtocols(sslSocket, new String[] {"h2"});
        if (requireHybrid) {
          // Public Conscrypt 2.6.1 API: restrict the actual offered named groups.
          // No classical alternative; each strict AuthClient owns its own SSLContext and pool.
          Conscrypt.setNamedGroups(sslSocket, new String[] {"X25519MLKEM768"});
        }
        return sslSocket;
      } catch (RuntimeException failure) {
        try {
          sslSocket.close();
        } catch (IOException ignored) {
        }
        throw new IOException(
            requireHybrid ? "tls_hybrid_policy_failed" : "tls_socket_config_failed", failure);
      } catch (LinkageError failure) {
        try {
          sslSocket.close();
        } catch (IOException ignored) {
        }
        throw new IOException(
            requireHybrid ? "tls_hybrid_policy_failed" : "tls_socket_config_failed", failure);
      }
    }

    @Override
    public String[] getDefaultCipherSuites() {
      return delegate.getDefaultCipherSuites();
    }

    @Override
    public String[] getSupportedCipherSuites() {
      return delegate.getSupportedCipherSuites();
    }

    @Override
    public Socket createSocket() throws IOException {

      return configure(delegate.createSocket());
    }

    @Override
    public Socket createSocket(Socket socket, String host, int port, boolean autoClose)
        throws IOException {

      Socket tls = configure(delegate.createSocket(socket, host, port, autoClose));
      rawCarriers.put(tls, new java.lang.ref.WeakReference<Socket>(socket));
      return tls;
    }

    @Override
    public Socket createSocket(String host, int port) throws IOException, UnknownHostException {

      return configure(delegate.createSocket(host, port));
    }

    @Override
    public Socket createSocket(String host, int port, InetAddress localAddress, int localPort)
        throws IOException, UnknownHostException {

      return configure(delegate.createSocket(host, port, localAddress, localPort));
    }

    @Override
    public Socket createSocket(InetAddress host, int port) throws IOException {

      return configure(delegate.createSocket(host, port));
    }

    @Override
    public Socket createSocket(
        InetAddress address, int port, InetAddress localAddress, int localPort) throws IOException {

      return configure(delegate.createSocket(address, port, localAddress, localPort));
    }
  }
}
