package com.example.mengling;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketAddress;
import javax.net.SocketFactory;

/** 建立 TUN 并管理网络切换与重连。中转故障时保留 VPN 路由。 */
public final class MengVpnService extends VpnService {
  static final String START = "com.example.mengling.VPN_START",
      STOP = "com.example.mengling.VPN_STOP";
  private static final String RETRY = "com.example.mengling.VPN_RETRY",
      RESTART = "com.example.mengling.VPN_RESTART";
  static final String EGRESS_MODE = "egress_mode_v6";
  static final String PREFS = "mengling_vpn_v20",
      ROUTES = "routes",
      NODE_SYSTEM_DNS = "node_system_dns_v211",
      BUSINESS_SYSTEM_DNS = "business_system_dns_v211",
      DIRECT_AUDIT = "direct_audit_v211";
  private static final String CH = "ml_vpn", TAG = "vpn";
  private static final int NOTE = 1920;
  private static final String RESUME = "ml_vpn_resume",
      ORIGIN = "origin",
      AUTH = "id",
      NODE = "node_id",
      BOOTSTRAP = "bootstrap_ip",
      HYBRID = "require_hybrid_kem";
  private static volatile String status = "未连接", detail = "点击启动 · 长按测速";
  private volatile Session session;
  private static volatile Session connected;

  static LocalSocks testLane(String node, String origin, String auth, boolean hybrid, byte[] ech) {
    Session current = connected;
    if (current == null
        || current.cancelled
        || !current.traffic.id.equals(node)
        || !current.origin.equals(origin)
        || !current.authId.equals(auth)
        || current.requireHybrid != hybrid
        || !java.util.Arrays.equals(current.sessionEch, ech))
      return null;
    return current.socks;
  }

  static SocketFactory testTransport() throws IOException {
    Session current = connected;
    if (current != null && !current.cancelled && current.testFactory != null)
      return current.testFactory;
    if (running())
      throw new IOException("vpn_transition");
    return SocketFactory.getDefault();
  }

  private static final Object NATIVE_LOCK = new Object();

  static String status() {
    return status;
  }

  static final class ActiveLink {
    final String node, ip, protocol, warning;
    ActiveLink(Session session, LocalSocks lane) {
      node = session.traffic.id;
      ip = session.traffic.stats.egress;
      protocol = lane.recentTransport();
      warning = lane.homeWarning();
    }
  }

  static ActiveLink activeLink() {
    Session c = connected;
    LocalSocks lane = c == null ? null : c.socks;
    if (lane == null || !panelConnected(c.traffic.stats)) return null;
    ActiveLink link = new ActiveLink(c, lane);
    return c == connected && !c.cancelled && lane == c.socks ? link : null;
  }

  static boolean onFallback() {
    Session c = connected;
    LocalSocks s = c == null || c.cancelled ? null : c.socks;
    return s != null && s.onFallback();
  }

  static String protocolBadge() {
    Session c = connected;
    LocalSocks s = c == null || c.cancelled ? null : c.socks;
    return s == null ? "—" : s.protocolBadge();
  }

  static String transportLabel() {
    Session c = connected;
    LocalSocks s = c == null || c.cancelled ? null : c.socks;
    return s == null ? "" : s.transportLabel();
  }

  // Only enqueue work. Network I/O stays on the existing worker pool.
  static void requestSample(Object token, FlowStats stats, long now) {
    Session c = connected;
    if (c == null || c.cancelled || c.traffic.stats != stats || token != FlowPanel.remoteViewer()) return;
    LocalSocks s = c.socks;
    if (s != null) s.updateRemote(token, now);
  }

  static boolean panelConnected(FlowStats stats) {
    Session c = connected;
    LocalSocks lane = c == null ? null : c.socks;
    return lane != null && lane.networkCurrent() && !c.cancelled && c.traffic.stats == stats
        && stats.connectedAt > 0 && status.contains("已连接") && c == connected && lane == c.socks;
  }

  static String controlLabel() {
    Session c = connected;
    LocalSocks s = c == null || c.cancelled ? null : c.socks;
    if (s == null || s.controlAt == 0 || SystemClock.elapsedRealtime() - s.controlAt > 8000)
      return "通道响应 · 待采样";
    return "通道响应  " + s.controlMs + " ms";
  }

  static String detail() {
    return detail;
  }

  static boolean needsAction() {
    return status.startsWith("需处理 · ");
  }

  static void retryRegistration(Context ctx) {
    if (!needsAction())
      return;
    try {
      ctx.startService(new Intent(ctx, MengVpnService.class).setAction(RETRY));
    } catch (RuntimeException e) {
      Diagnostics.failure(TAG, "manual_retry", e, -1);
    }
  }

  static boolean restart(Context ctx) {
    if (!status.startsWith("IPv4 VPN 已连接")
        && !status.startsWith("双栈 VPN 已连接")
        && !status.startsWith("已连接"))
      return false;
    try {
      ctx.startService(new Intent(ctx, MengVpnService.class).setAction(RESTART));
      return true;
    } catch (RuntimeException e) {
      Diagnostics.failure(TAG, "restart_request", e, -1);
      return false;
    }
  }

  static boolean running() {
    return !"未连接".equals(status) && !"VPN 启动失败".equals(status);
  }

  static String[] parseRoutes(String txt) {
    if (txt == null || txt.length() > 2048)
      throw new IllegalArgumentException("routes");
    txt = txt.trim();
    if (txt.isEmpty())
      return new String[]{"0.0.0.0/0"};
    String[] raw = txt.split("\\r?\\n"), parsed = new String[raw.length];
    if (raw.length > 32)
      throw new IllegalArgumentException("routes");
    int n = 0;
    for (String item : raw) {
      String s = item.trim();
      if (s.isEmpty())
        continue;
      VpnPacket.routePrefix(s);
      if ("0.0.0.0/0".equals(s))
        throw new IllegalArgumentException("default_in_split");
      for (int j = 0; j < n; j++)
        if (parsed[j].equals(s))
          throw new IllegalArgumentException("duplicate");
      parsed[n++] = s;
    }
    if (n == 0)
      throw new IllegalArgumentException("routes");
    return java.util.Arrays.copyOf(parsed, n);
  }

  static synchronized void start(
      Context ctx, String origin, String authId, String nodeId, String bootstrap, boolean hybrid) {
    if (running())
      return;
    Intent i = new Intent(ctx, MengVpnService.class)
        .setAction(START)
        .putExtra("origin", origin)
        .putExtra("id", authId)
        .putExtra("node_id", nodeId)
        .putExtra(BOOTSTRAP, bootstrap)
        .putExtra(HYBRID, hybrid);
    status = "正在启动 VPN";
    detail = "准备建立安全通道";
    try {
      if (Build.VERSION.SDK_INT >= 26)
        ctx.startForegroundService(i);
      else
        ctx.startService(i);
    } catch (RuntimeException e) {
      status = "VPN 启动失败";
      detail = "无法启动 VPN 服务";
      throw e;
    }
  }

  static synchronized void stop(Context ctx) {
    if (!running() || "正在断开".equals(status))
      return;
    String before = status;
    status = "正在断开";
    detail = "正在释放 VPN 资源";
    try {
      ctx.startService(new Intent(ctx, MengVpnService.class).setAction(STOP));
    } catch (RuntimeException e) {
      status = before;
      detail = "停止请求失败 · " + Diagnostics.kind(e);
      Diagnostics.exception(TAG, "stop_request", e);
    }
  }

  @Override
  public int onStartCommand(Intent intent, int flags, int id) {
    android.content.SharedPreferences resume = getSharedPreferences(RESUME, MODE_PRIVATE);
    if (intent != null && "com.example.mengling.TEST_MARK".equals(intent.getAction())) {
      if (session != null) {
        Diagnostics.event("test", "manual", "notification_stall", -1);
        return START_STICKY;
      }
      stopSelf(id);
      return START_NOT_STICKY;
    }
    if (intent != null && STOP.equals(intent.getAction())) {
      resume.edit().clear().commit();
      Diagnostics.event(TAG, "user_stop", "requested", -1);
      shutdown();
      if (session == null)
        stopSelf();
      return START_NOT_STICKY;
    }
    if (intent != null && RESTART.equals(intent.getAction())) {
      Session active = session;
      if (active != null && !active.cancelled && status.contains("已连接")) {
        active.restartRequested = true;
        Diagnostics.event(TAG, "user_restart", "requested", -1);
      }
      if (active == null) {
        stopSelf(id);
        return START_NOT_STICKY;
      }
      return START_STICKY;
    }
    if (intent != null && RETRY.equals(intent.getAction())) {
      Session active = session;
      if (active != null) {
        active.manualRetry = true;
        return START_STICKY;
      }
      stopSelf(id);
      return START_NOT_STICKY;
    }
    if (session != null)
      return START_STICKY;
    try {
      startForeground(NOTE, notice("连接中"));
      Diagnostics.init(getApplicationContext());
      Diagnostics.event(TAG, "service_entry", intent == null ? "sticky_restart" : "intent", -1);
      VpnSettings.initGeo(this);
      if (VpnService.prepare(this) != null)
        throw new IOException("permission");
      boolean explicit = intent != null && START.equals(intent.getAction());
      String origin = explicit ? intent.getStringExtra(ORIGIN) : resume.getString(ORIGIN, null);
      String authId = explicit ? intent.getStringExtra(AUTH) : resume.getString(AUTH, null);
      String nodeId = explicit ? intent.getStringExtra(NODE) : resume.getString(NODE, null);
      String bootstrap = explicit ? intent.getStringExtra(BOOTSTRAP) : resume.getString(BOOTSTRAP, "");
      // A resume record written by an older client did not preserve this security policy.
      // Do not silently resume that record with a weaker policy; require a fresh user start.
      if (!explicit && !resume.contains(HYBRID))
        throw new IOException("hybrid_policy_resume_missing");
      if (explicit && !intent.hasExtra(HYBRID))
        throw new IOException("hybrid_policy_resume_missing");
      boolean hybrid = explicit ? intent.getBooleanExtra(HYBRID, false) : resume.getBoolean(HYBRID, false);
      InetAddress bootstrapAddress = NodeFields.bootstrapAddress(bootstrap);
      if (origin == null || !NodeFields.validId(authId) || nodeId == null)
        throw new IOException("parameters");
      okhttp3.HttpUrl endpoint = okhttp3.HttpUrl.parse(origin);
      if (endpoint == null || !"https".equals(endpoint.scheme()))
        throw new IOException("node_endpoint");
      String rules = Routing.savedRules(getSharedPreferences("ml_ui_nodes", MODE_PRIVATE));
      android.content.SharedPreferences vp = getSharedPreferences(PREFS, MODE_PRIVATE);
      String customHosts = vp.getString(DnsProfile.HOSTS, "");
      DnsProfile dnsProfile = new DnsProfile(vp.getString(DnsProfile.LOCAL, DnsProfile.DEFAULT_LOCAL), customHosts);
      String remoteUrl = vp.getString(DnsProfile.REMOTE, DnsProfile.DEFAULT_REMOTE);
      String remoteSpec = DnsProfile.remoteSpec(remoteUrl);
      Session s = new Session(
          origin,
          authId,
          bootstrapAddress,
          hybrid,
          vp.getBoolean(NODE_SYSTEM_DNS, false),
          vp.getBoolean(BUSINESS_SYSTEM_DNS, false),
          vp.getBoolean(DIRECT_AUDIT, false),
          parseRoutes(vp.getString(ROUTES, "")),
          rules,
          VpnSettings.read(vp),
          new NodeTraffic(this, nodeId),
          dnsProfile,
          remoteSpec,
          vp.getBoolean(DnsProfile.COMPARE, true));
      vp.edit()
          .putInt(VpnSettings.MAX, s.settings.max)
          .putInt(VpnSettings.UDP_ASSOC, s.settings.udpAssoc)
          .putInt(VpnSettings.UDP_FLOW, s.settings.udpFlow)
          .putBoolean("vpn_capacity_204", true)
          .putBoolean("vpn_capacity_20926", true)
          .apply();
      if (explicit
          && !resume
              .edit()
              .putString(ORIGIN, origin)
              .putString(AUTH, authId)
              .putString(NODE, nodeId)
              .putString(BOOTSTRAP, bootstrap == null ? "" : bootstrap)
              .putBoolean(HYBRID, hybrid)
              .commit())
        throw new IOException("resume_store");
      session = s;
      status = "连接中";
      new Thread(s, "ML-Vpn-Control").start();
    } catch (Exception ex) {
      status = "VPN 启动失败";
      detail = "服务初始化失败 · " + Diagnostics.kind(ex);
      Diagnostics.failure(TAG, "service_start", ex, -1);
      stopForeground(true);
      stopSelf();
      return START_NOT_STICKY;
    }
    return START_STICKY;
  }

  private Notification notice(String message) {
    NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
    Notification.Builder b;
    if (Build.VERSION.SDK_INT >= 26) {
      nm.createNotificationChannel(
          new NotificationChannel(CH, "梦灵连接", NotificationManager.IMPORTANCE_LOW));
      b = new Notification.Builder(this, CH);
    } else
      b = new Notification.Builder(this);
    PendingIntent show = PendingIntent.getActivity(
        this,
        20,
        new Intent(this, MainActivity.class),
        PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    PendingIntent stop = PendingIntent.getService(
        this,
        21,
        new Intent(this, MengVpnService.class).setAction(STOP),
        PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    PendingIntent mark = PendingIntent.getService(
        this,
        22,
        new Intent(this, MengVpnService.class).setAction("com.example.mengling.TEST_MARK"),
        PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    return b.setSmallIcon(android.R.drawable.ic_lock_lock)
        .setContentTitle("梦灵 VPN")
        .setContentText(message)
        .setContentIntent(show)
        .setOngoing(true)
        .setOnlyAlertOnce(true)
        .addAction(android.R.drawable.ic_menu_info_details, "标记卡顿", mark)
        .addAction(android.R.drawable.ic_menu_close_clear_cancel, "断开", stop)
        .build();
  }

  private void shutdown() {
    Session s = session;
    if (s != null) {
      status = "正在断开";
      s.cancel();
    } else {
      status = "未连接";
      detail = "点击启动 · 长按测速";
    }
  }

  @Override
  public void onDestroy() {
    Diagnostics.event(TAG, "service_destroy", "stopping", -1);
    if (session != null)
      shutdown();
    super.onDestroy();
  }

  @Override
  public void onRevoke() {
    Diagnostics.event(TAG, "os_revoked", "stopping", -1);
    getSharedPreferences(RESUME, MODE_PRIVATE).edit().clear().commit();
    shutdown();
    if (session == null)
      stopSelf();
    super.onRevoke();
  }

  private final class OutsideVpn extends SocketFactory
      implements
        EncryptedDns.AddressFamily,
        EncryptedDns.PoolOwner {
    private final Session owner;
    private final long epoch;
    private final Network network;
    private final boolean direct, dnsOnly;
    private final EncryptedDns.Connections dnsConnections = new EncryptedDns.Connections();

    public EncryptedDns.Connections dnsConnections() {
      return dnsConnections;
    }

    public void checkDnsReuse() throws IOException {
      check();
    }

    public boolean dotAllowed() {
      return true;
    }

    void closeDns() {
      dnsConnections.close();
    }

    public boolean ipv6Available() {
      return owner.hasIpv6Route(
          (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE), network);
    }

    OutsideVpn(Session session, long generation, boolean isDirect) {
      this(session, generation, isDirect, false);
    }

    OutsideVpn(Session session, long generation, boolean isDirect, boolean dnsOnly) {
      this.dnsOnly = dnsOnly;
      owner = session;
      epoch = generation;
      network = session.underlying;
      direct = isDirect;
    }

    private void check() throws IOException {
      if (owner.cancelled
          || epoch != owner.networkEpoch.get()
          || network == null
          || !network.equals(owner.underlying))
        throw new IOException("network_changed");
      if (direct && !owner.directAllowed(epoch))
        throw new IOException("direct_guard");
    }

    @Override
    public Socket createSocket() throws IOException {
      return createProtectedSocket(null);
    }

    private Socket createProtectedSocket(InetSocketAddress local) throws IOException {
      check();
      Socket s = owner.newProtectedSocket(epoch, !direct || dnsOnly);
      String phase = "socket_bind";
      long begin = SystemClock.elapsedRealtime();
      try {
        // Android may allocate the native fd lazily. Bind before protect,
        // but never connect to the remote endpoint before protection succeeds.
        s.bind(local);
        Diagnostics.event(TAG, phase, "ok", SystemClock.elapsedRealtime() - begin);
        phase = "socket_protect";
        begin = SystemClock.elapsedRealtime();
        if (!protect(s)) {
          Diagnostics.event(TAG, phase, "rejected", SystemClock.elapsedRealtime() - begin);
          throw new IOException("protect_socket");
        }
        Diagnostics.event(TAG, phase, "ok", SystemClock.elapsedRealtime() - begin);
        phase = "physical_bind";
        begin = SystemClock.elapsedRealtime();
        network.bindSocket(s);
        check();
        Diagnostics.event(TAG, phase, "ok", SystemClock.elapsedRealtime() - begin);
        return s;
      } catch (IOException e) {
        Diagnostics.failure(TAG, phase, e, SystemClock.elapsedRealtime() - begin);
        closeFailedSocket(s);
        throw e;
      } catch (RuntimeException e) {
        Diagnostics.failure(TAG, phase, e, SystemClock.elapsedRealtime() - begin);
        closeFailedSocket(s);
        throw e;
      }
    }

    private void closeFailedSocket(Socket s) {
      try {
        s.close();
      } catch (IOException e) {
        Diagnostics.failure(TAG, "socket_close", e, -1);
      }
    }

    private Socket connect(InetSocketAddress remote, InetSocketAddress local) throws IOException {
      Socket s = createProtectedSocket(local);
      try {
        s.connect(remote, 15000);
        return s;
      } catch (IOException e) {
        closeFailedSocket(s);
        throw e;
      } catch (RuntimeException e) {
        closeFailedSocket(s);
        throw e;
      }
    }

    @Override
    public Socket createSocket(String host, int port) throws IOException {
      return connect(new InetSocketAddress(EncryptedDns.lookup(host, this).get(0), port), null);
    }

    @Override
    public Socket createSocket(InetAddress addr, int port) throws IOException {
      return connect(new InetSocketAddress(addr, port), null);
    }

    @Override
    public Socket createSocket(String host, int port, InetAddress local, int lp)
        throws IOException {
      return connect(
          new InetSocketAddress(EncryptedDns.lookup(host, this).get(0), port),
          new InetSocketAddress(local, lp));
    }

    @Override
    public Socket createSocket(InetAddress addr, int port, InetAddress local, int lp)
        throws IOException {
      return connect(new InetSocketAddress(addr, port), new InetSocketAddress(local, lp));
    }
  }

  private final class Session implements Runnable {
    private volatile boolean manualRetry, restartRequested;
    private HealthMonitor health;

    private void healthPhase(String name, long limit) {
      if (health != null)
        try {
          health.phase(name, limit);
        } catch (RuntimeException e) {
          Diagnostics.failure("health", "phase", e, -1);
        }
    }

    final String origin, authId, rules;
    final InetAddress bootstrapAddress;
    final boolean systemNodeDns, systemBusinessDns, auditDirect, requireHybrid;
    final String[] routes;
    final VpnSettings settings;
    final NodeTraffic traffic;
    volatile boolean cancelled;
    volatile RelayCarriers carriers;
    volatile LocalSocks socks;
    volatile SocketFactory testFactory;
    volatile Thread worker;
    final DnsProfile dnsProfile;
    final String remoteSpec;
    final boolean compareDns;

    Session(
        String o,
        String a,
        InetAddress bootstrap,
        boolean hybrid,
        boolean systemDns,
        boolean businessDns,
        boolean audit,
        String[] r,
        String p,
        VpnSettings cfg,
        NodeTraffic stats,
        DnsProfile dnsProfile,
        String remoteSpec,
        boolean compareDns) {
      origin = o;
      authId = a;
      bootstrapAddress = bootstrap;
      requireHybrid = hybrid;
      systemNodeDns = systemDns;
      systemBusinessDns = businessDns;
      auditDirect = audit;
      routes = r;
      rules = p;
      settings = cfg;
      traffic = stats;
      this.dnsProfile = dnsProfile;
      this.remoteSpec = remoteSpec;
      this.compareDns = compareDns;
      nodeCache = new NodeDnsCache(dnsProfile);
    }

    private final StopGate stopGate = new StopGate();
    private volatile VpnSettings.Budget budget;
    private final java.util.Set<Socket> protectedSockets = new java.util.HashSet<Socket>();
    private final java.util.Set<java.net.DatagramSocket> protectedDatagrams = new java.util.HashSet<java.net.DatagramSocket>();

    private java.net.DatagramSocket newProtectedDatagram(long epoch, boolean priority) throws IOException {
      synchronized (protectedSockets) {
        if (cancelled
            || epoch != networkEpoch.get()
            || budget == null || !budget.permits(protectedSockets.size() + protectedDatagrams.size(), priority))
          throw new IOException("protected_socket_unavailable");
        java.net.DatagramSocket d = new java.net.DatagramSocket((SocketAddress) null) {
          @Override
          public void close() {
            try {
              super.close();
            } finally {
              synchronized (protectedSockets) {
                protectedDatagrams.remove(this);
              }
            }
          }
        };
        protectedDatagrams.add(d);
        return d;
      }
    }

    private Socket newProtectedSocket(long epoch, boolean priority) throws IOException {
      synchronized (protectedSockets) {
        if (cancelled
            || epoch != networkEpoch.get()
            || budget == null || !budget.permits(protectedSockets.size() + protectedDatagrams.size(), priority))
          throw new IOException("protected_socket_unavailable");
        Socket socket = new Socket(java.net.Proxy.NO_PROXY) {
          @Override
          public void close() throws IOException {
            try {
              super.close();
            } finally {
              synchronized (protectedSockets) {
                protectedSockets.remove(this);
              }
            }
          }
        };
        protectedSockets.add(socket);
        return socket;
      }
    }

    private final class SocketBatch {
      final Socket[] tcp = protectedSockets.toArray(new Socket[0]);
      final java.net.DatagramSocket[] udp =
          protectedDatagrams.toArray(new java.net.DatagramSocket[0]);
    }

    // 持锁切换网络代次并摘下旧连接，锁外关闭，避免拖住新连接的登记。
    private SocketBatch detachSocketsLocked() {
      SocketBatch batch = new SocketBatch();
      protectedSockets.clear();
      protectedDatagrams.clear();
      return batch;
    }

    private void closeProtectedSockets() {
      SocketBatch batch;
      synchronized (protectedSockets) {
        batch = detachSocketsLocked();
      }
      closeBatch(batch);
    }

    private void closeBatch(SocketBatch batch) {
      for (java.net.DatagramSocket d : batch.udp)
        try {
          d.close();
        } catch (RuntimeException e) {
          Diagnostics.exception(TAG, "protected_udp_stop", e);
        }
      for (Socket socket : batch.tcp)
        try {
          socket.close();
        } catch (Exception e) {
          Diagnostics.exception(TAG, "protected_socket_stop", e);
        }
    }

    // 先标记取消，再由后台线程解除阻塞的网络读写。
    void cancel() {
      cancelled = true;
      if (!stopGate.request())
        return;
      Thread t = worker;
      if (t != null)
        t.interrupt();
      // Abort blocking network I/O off the main thread. The control worker
      // alone owns native shutdown, TUN, and final state publication.
      try {
        new Thread(
            new Runnable() {
              public void run() {
                closeTransports();
                closeProtectedSockets();
              }
            },
            "ML-Vpn-Cancel")
            .start();
      } catch (RuntimeException e) {
        Diagnostics.exception(TAG, "cancel_worker", e);
      }
    }

    private void closeTransports() {
      stopGate.release(
          new Runnable() {
            public void run() {
              LocalSocks local = socks;
              RelayCarriers lane = carriers;
              if (local != null)
                try {
                  local.close();
                } catch (RuntimeException e) {
                  Diagnostics.exception(TAG, "socks_stop", e);
                }
              if (lane != null)
                try {
                  lane.close();
                } catch (RuntimeException e) {
                  Diagnostics.exception(TAG, "carrier_stop", e);
                }
            }
          });
    }

    private final Handler stateHandler = new Handler(Looper.getMainLooper());

    private void publishStatus(final String value, final String explanation) {
      stateHandler.post(
          new Runnable() {
            public void run() {
              if (session == Session.this && !cancelled && !"正在断开".equals(status)) {
                status = value;
                detail = explanation;
                try {
                  ((NotificationManager) getSystemService(NOTIFICATION_SERVICE))
                      .notify(NOTE, notice(value));
                } catch (RuntimeException e) {
                  Diagnostics.failure(TAG, "notification", e, -1);
                }
              }
            }
          });
    }

    private void finish(final String result, final String explanation) {
      new Handler(Looper.getMainLooper())
          .post(
              new Runnable() {
                public void run() {
                  if (session != Session.this)
                    return;
                  session = null;
                  status = result;
                  detail = explanation;
                  try {
                    stopForeground(true);
                  } catch (RuntimeException e) {
                    Diagnostics.exception(TAG, "stop_foreground", e);
                  }
                  try {
                    stopSelf();
                  } catch (RuntimeException e) {
                    Diagnostics.exception(TAG, "stop_service", e);
                  }
                }
              });
    }

    public void run() {
      worker = Thread.currentThread();
      synchronized (NATIVE_LOCK) {
        try {
          if (getSharedPreferences(PREFS, MODE_PRIVATE).getBoolean(HealthMonitor.PREF, false)) {
            health = new HealthMonitor(MengVpnService.this, worker);
            health.start();
          }
        } catch (RuntimeException e) {
          if (health != null)
            health.close();
          health = null;
          Diagnostics.failure("health", "start", e, -1);
        }
        try {
          runLocked();
        } finally {
          if (health != null) {
            health.close();
            health = null;
          }
        }
      }
    }

    private final java.util.concurrent.atomic.AtomicLong networkEpoch = new java.util.concurrent.atomic.AtomicLong();
    private volatile Network underlying;
    private final NodeDnsCache nodeCache;

    private Network physical(ConnectivityManager cm) {
      if (cm == null)
        return null;
      Network active = cm.getActiveNetwork();
      Network preferred = underlying;
      if (physicalUsable(cm, active, true))
        return active;
      if (physicalUsable(cm, preferred, true))
        return preferred;
      Network[] all = cm.getAllNetworks();
      for (Network n : all)
        if (physicalUsable(cm, n, true))
          return n;
      if (physicalUsable(cm, active, false))
        return active;
      if (physicalUsable(cm, preferred, false))
        return preferred;
      for (Network n : all)
        if (physicalUsable(cm, n, false))
          return n;
      return null;
    }

    private boolean physicalUsable(ConnectivityManager cm, Network n, boolean validated) {
      if (n == null)
        return false;
      NetworkCapabilities c = cm.getNetworkCapabilities(n);
      return c != null
          && c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
          && c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
          && !c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
          && (!validated || c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED));
    }

    // 切换底层网络时同时作废旧 DNS 缓存和连接。
    private void choosePhysical(ConnectivityManager cm) throws IOException {
      Network next = physical(cm);
      if (next == null)
        throw new IOException("physical_network_unavailable");
      SocketBatch previous = null;
      synchronized (protectedSockets) {
        if (!next.equals(underlying)) {
          underlying = next;
          networkEpoch.incrementAndGet();
          previous = detachSocketsLocked();
          nodeCache.clear();
        }
      }
      if (previous != null) closeBatch(previous);
      if (!setUnderlyingNetworks(new Network[]{next}))
        throw new IOException("underlying_network_rejected");
      NetworkCapabilities c = cm.getNetworkCapabilities(next);
      Diagnostics.event(
          TAG,
          "physical_network",
          c == null
              ? "unknown"
              : c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                  ? "wifi"
                  : c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ? "cellular" : "other",
          -1);
    }

    private boolean hasIpv6Route(ConnectivityManager cm, Network network) {
      if (cm == null || network == null)
        return false;
      android.net.LinkProperties lp = cm.getLinkProperties(network);
      if (lp == null)
        return false;
      boolean address = false, route = false;
      for (android.net.LinkAddress a : lp.getLinkAddresses())
        if (a.getAddress() instanceof java.net.Inet6Address
            && VpnPolicy.publicAddress(a.getAddress().getAddress()))
          address = true;
      for (android.net.RouteInfo r : lp.getRoutes())
        if (r.isDefaultRoute() && r.getDestination().getAddress() instanceof java.net.Inet6Address)
          route = true;
      return address && route;
    }

    private boolean directAllowed(long epoch) {
      long end = traffic.stats.authorizationDeadline;
      RelayCarriers lane = carriers;
      return !cancelled
          && epoch == networkEpoch.get()
          && lane != null
          && lane.usable()
          && socks != null
          && socks.directAuthorized()
          && (end == Long.MAX_VALUE
              || (end != Long.MIN_VALUE && FlowStats.authorizationNow() - end < 0));
    }

    private ParcelFileDescriptor establishGuard() throws IOException {
      Builder b = new Builder()
          .setSession("梦灵 · 安全阻断 / 连接")
          .setMtu(settings.mtu)
          .addAddress("198.18.0.1", 32)
          .addDnsServer(settings.dns)
          .setBlocking(false)
          .addRoute("0.0.0.0", 0);
      // Route every IPv4 packet through the policy engine. No OS-level split bypass.
      if (settings.ipv6) {
        b.addAddress("fd00:6d6c::1", 128);
        b.addRoute("::", 0);
      }
      // With IPv6 disabled, never call allowFamily/allowBypass; Android blocks that family.
      b.setUnderlyingNetworks(underlying == null ? new Network[0] : new Network[]{underlying});
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
        b.setMetered(false);
      }
      ParcelFileDescriptor fd = b.establish();
      if (fd == null)
        throw new IOException("tun_null");
      return fd;
    }

    private void optionalQuery(final okhttp3.HttpUrl endpoint, final RelayCarriers lane) {
      android.content.SharedPreferences prefs = getSharedPreferences("ml_ui_nodes", MODE_PRIVATE);
      final String host = prefs.getString("diag_dns_host_v20", "").trim();
      final int port = prefs.getInt("diag_dns_port_v20", 443);
      if (host.isEmpty())
        return;
      if (!Routing.valid(host) || port < 1 || port > 65535) {
        traffic.stats.queryProbe = "独立查询参数无效";
        return;
      }
      traffic.stats.queryProbe = "独立查询处理中";
      new Thread(
          new Runnable() {
            public void run() {
              try {
                if (cancelled || carriers != lane)
                  return;
                OutsideVpn querySockets = new OutsideVpn(Session.this, networkEpoch.get(), true);
                String result;
                try {
                  result = NetworkQuery.run(
                      getApplicationContext(),
                      lane.control,
                      origin,
                      endpoint.host(),
                      endpoint.port(),
                      false,
                      host,
                      port,
                      rules,
                      querySockets);
                } finally {
                  querySockets.closeDns();
                }
                if (!cancelled && carriers == lane)
                  traffic.stats.queryProbe = result;
              } catch (Exception e) {
                if (!cancelled && carriers == lane) {
                  traffic.stats.queryProbe = "独立查询失败 · " + Diagnostics.kind(e);
                  Diagnostics.failure(TAG, "optional_query", e, -1);
                }
              } catch (LinkageError e) {
                if (!cancelled && carriers == lane) {
                  traffic.stats.queryProbe = "独立查询库不可用";
                  Diagnostics.failure(TAG, "optional_query", e, -1);
                }
              }
            }
          },
          "ML-OptionalQuery")
          .start();
    }

    private String stageLabel(String stage) {
      if ("physical_network".equals(stage))
        return "底层网络选择";
      if ("device_keys".equals(stage))
        return "本机密钥";
      if ("node_dns".equals(stage))
        return "节点地址解析";
      if ("registration".equals(stage))
        return "注册检查";
      if ("dual_auth".equals(stage))
        return "双签认证";
      if ("carrier_start".equals(stage))
        return "H2 载体";
      if ("local_socks".equals(stage)) return "本地转发初始化";
      if ("route_preflight".equals(stage)) return "路由数据库检查";
      if ("relay_status".equals(stage))
        return "服务端能力检查";
      if (stage.startsWith("hev") || "native_load".equals(stage))
        return "Hev 初始化";
      if ("relay_monitor".equals(stage))
        return "传输健康检查";
      return "VPN 连接";
    }

    private final class RetryState {
      boolean nativeUnsafe, probeStarted, routesReady;
      long retry = 250, nextEnrollmentAt;
      String deviceId = "", registrationState = "";
    }

    private final class Attempt {
      HevBridge bridge;
      boolean startAttempted;
      OutsideVpn nodeDnsOwner, businessDnsOwner;
      java.io.File config;
      String stage = "native_load";
      final long begin = SystemClock.elapsedRealtime();
      boolean denied, dnsFailed, manual;
      String failureDetail = "等待重试";
      int registrationCode;
    }

    private void runLocked() {
      ParcelFileDescriptor tun = null;
      ConnectivityManager cm = null;
      ConnectivityManager.NetworkCallback callback = null;
      String terminalDetail = "点击启动 · 长按测速";
      try {
        if (cancelled)
          return;
        healthPhase("tun_guard", 30000);
        // Install full-capture guard before DNS, authentication or native startup.
        cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
        underlying = physical(cm);
        for (int attempt = 0; attempt < 5 && !cancelled; attempt++) {
          if (VpnService.prepare(MengVpnService.this) != null)
            throw new IOException("permission_revoked");
          try {
            tun = establishGuard();
            break;
          } catch (IOException e) {
            if (!"tun_null".equals(e.getMessage()) || attempt == 4)
              throw e;
            Thread.sleep(200L * (attempt + 1));
          }
        }
        if (tun == null)
          return;
        traffic.start();
        Diagnostics.event(TAG, "hybrid_policy", requireHybrid ? "required" : "optional", -1);
        publishStatus("VPN 安全阻断 · 连接中", "已建立 TUN，正在准备节点");
        if (routes.length != 1 || !"0.0.0.0/0".equals(routes[0]))
          Diagnostics.event(TAG, "route_guard", "full_capture_required", -1);
        if (cm != null) {
          callback = new ConnectivityManager.NetworkCallback() {
            private void changed(Network n) {
              LocalSocks active;
              SocketBatch previous;
              long lostEpoch;
              synchronized (protectedSockets) {
                if (cancelled || !n.equals(underlying))
                  return;
                active = socks;
                lostEpoch = networkEpoch.incrementAndGet();
                previous = detachSocketsLocked();
              }
              try {
                if (active != null) active.networkInvalidated();
              } finally {
                closeBatch(previous);
              }
              Diagnostics.event(TAG, "network_callback", "lost", -1);
              // 关闭旧连接期间可能已经重连，迟到的回调不能打断下一轮握手。
              synchronized (protectedSockets) {
                Thread control = worker;
                if (!cancelled && networkEpoch.get() == lostEpoch && control != null)
                  control.interrupt();
              }
            }

            // Registration delivers onAvailable for every existing network.
            // It is not a network change and must not cancel startup.
            public void onLost(Network n) {
              if (!cancelled && n.equals(underlying))
                changed(n);
            }

            public void onCapabilitiesChanged(Network n, NetworkCapabilities caps) {
              if (!cancelled
                  && n.equals(underlying)
                  && (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                      || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)))
                changed(n);
            }
          };
          try {
            cm.registerNetworkCallback(
                new NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build(),
                callback);
          } catch (RuntimeException e) {
            callback = null;
            Diagnostics.failure(TAG, "network_callback", e, -1);
          }
        }
        runConnections(cm, tun);
      } catch (Exception e) {
        if (!cancelled) {
          Diagnostics.failure(TAG, "tun_guard", e, -1);
          terminalDetail = "TUN 建立失败 · " + Diagnostics.kind(e);
        }
      } finally {
        finishSession(cm, callback, tun, terminalDetail);
      }
    }

    private void finishSession(ConnectivityManager cm, ConnectivityManager.NetworkCallback callback,
        ParcelFileDescriptor tun, String terminalDetail) {
      healthPhase("session_cleanup", 45000);
      cancelled = true;
      Thread.interrupted();
      if (cm != null && callback != null)
        try {
          cm.unregisterNetworkCallback(callback);
        } catch (RuntimeException ignored) {
        }
      closeProtectedSockets();
      closeTransports();
      if (tun != null)
        try {
          tun.close();
        } catch (Exception e) {
          Diagnostics.exception(TAG, "tun_close", e);
        }
      try {
        traffic.finish();
      } catch (RuntimeException e) {
        Diagnostics.exception(TAG, "traffic_finish", e);
      } finally {
        worker = null;
      }
      Diagnostics.event(TAG, "stop_cleanup", "complete", -1);
      boolean failed = tun == null && !"正在断开".equals(status);
      finish(failed ? "VPN 启动失败" : "未连接", failed ? terminalDetail : "点击启动 · 长按测速");
    }

    private byte[] sessionEch;
    private boolean policyLoaded;

    private String nodePolicyProblem() {
      try {
        NodeVault vault = new NodeVault(getSharedPreferences("ml_ui_nodes", MODE_PRIVATE));
        NodeFields node = vault.sessionNode(traffic.id);
        if (node.echBlocked()) return node.echPolicy().notice;
        byte[] config = node.echConfig();
        if (policyLoaded && !java.util.Arrays.equals(config, sessionEch))
          return "ECH 配置已变更，请断开后重新连接";
        sessionEch = config;
        policyLoaded = true;
        if (!node.matchesSession(origin, authId, bootstrapAddress, requireHybrid))
          return "节点配置已变更，请断开后重新选择节点";
        return null;
      } catch (Exception unavailable) {
        return "无法确认节点配置，请解锁设备并检查已保存的节点";
      }
    }

    private void runConnections(ConnectivityManager cm, ParcelFileDescriptor tun) {
      RetryState state = new RetryState();
      while (!cancelled) {
        if (health != null)
          health.attempt();
        Attempt attempt = new Attempt();
        manualRetry = false;
        try {
          String problem = nodePolicyProblem();
          if (cancelled) return;
          if (problem != null) {
            attempt.manual = true;
            attempt.failureDetail = problem;
            Diagnostics.event(TAG, "node_policy", "blocked", -1);
          } else if (!connectAndMonitor(cm, tun, state, attempt))
            return;
        } catch (Exception e) {
          if (!cancelled)
            handleFailure(state, attempt, e);
        } catch (LinkageError e) {
          if (!cancelled) {
            state.nativeUnsafe = attempt.startAttempted;
            attempt.failureDetail = stageLabel(attempt.stage) + " · " + Diagnostics.kind(e);
            Diagnostics.failure(TAG, attempt.stage, e, -1);
          }
        } finally {
          cleanupAttempt(state, attempt);
        }
        if (cancelled)
          break;
        if (restartRequested) {
          restartRequested = false;
          if (!state.nativeUnsafe && !attempt.denied && !attempt.manual) {
            state.retry = 250;
            Diagnostics.event(TAG, "user_restart", "reconnect", -1);
            continue;
          }
        }
        // A permanent server rejection is not a network outage. Keep the TUN,
        // release transport resources, and wait for an explicit user retry.
        String label = state.nativeUnsafe
            ? "VPN 安全阻断 · 原生状态异常"
            : attempt.manual
                ? "需处理 · 安全阻断"
                : attempt.registrationCode == 429
                    ? "注册限流 · 安全阻断"
                    : attempt.registrationCode != 0
                        ? "注册暂不可用 · 安全阻断"
                        : attempt.denied
                            ? "等待管理员授权 · 安全阻断"
                            : attempt.dnsFailed ? "节点地址不可用 · 安全阻断" : "VPN 安全阻断 · 正在恢复";
        publishStatus(
            label,
            attempt.failureDetail
                + (attempt.denied && !state.deviceId.isEmpty() ? "\n设备 ID：" + state.deviceId : "")
                + (attempt.manual && !state.nativeUnsafe ? "\n点击此处查看及重试" : ""));
        if (attempt.manual && !state.nativeUnsafe) {
          healthPhase("manual_wait", 35000);
          Diagnostics.event(TAG, "manual_retry", "blocked", -1);
          while (!cancelled && !manualRetry) {
            if (health != null)
              health.beat();
            try {
              Thread.sleep(250);
            } catch (InterruptedException e) {
              if (cancelled)
                break;
            }
          }
          if (cancelled)
            break;
          // Explicit retry does not bypass the registration rate/cooldown.
          state.retry = 250;
          Diagnostics.event(TAG, "manual_retry", "requested", -1);
          continue;
        }
        long delay = attempt.denied ? 15000 : state.nativeUnsafe ? 30000 : state.retry;
        state.retry = Math.min(30000, state.retry * 2);
        if (attempt.dnsFailed)
          delay = Math.max(delay, 1000);
        if (attempt.registrationCode != 0)
          delay = Math.max(delay, RegistrationIssue.retryDelay(attempt.registrationCode));
        if (!attempt.denied && !state.nativeUnsafe)
          delay += java.util.concurrent.ThreadLocalRandom.current().nextLong(1 + Math.min(3000, delay / 5));
        healthPhase("retry_wait", Math.max(35000L, delay + 5000));
        if (health != null)
          Diagnostics.health("retry_delay", " ms=" + delay);
        long until = SystemClock.elapsedRealtime() + delay;
        while (!cancelled && SystemClock.elapsedRealtime() < until) {
          if (health != null)
            health.beat();
          try {
            long remaining = until - SystemClock.elapsedRealtime();
            if (remaining > 0) Thread.sleep(Math.min(250, remaining));
          } catch (InterruptedException e) {
            if (cancelled)
              break;
          }
        }
      }
    }

    private boolean connectAndMonitor(ConnectivityManager cm, ParcelFileDescriptor tun,
        RetryState state, Attempt attempt) throws Exception {
      if (state.nativeUnsafe)
        throw new IOException("native_stop_unconfirmed");
      attempt.stage = "route_preflight";
      healthPhase("route_preflight", 60000);
      if (!state.routesReady) {
        GeoDownload.check(MengVpnService.this, rules);
        state.routesReady = true;
      }
      if (cancelled) return false;
      attempt.stage = "physical_network";
      healthPhase("physical_network", 60000);
      publishStatus("正在检查底层网络", "选择 Wi-Fi / 蜂窝网络");
      choosePhysical(cm);
      final long epoch = networkEpoch.get();
      budget = new VpnSettings.Budget(MengVpnService.this);
      final OutsideVpn transportSockets = new OutsideVpn(Session.this, epoch, false);
      attempt.nodeDnsOwner = transportSockets;
      final OutsideVpn directDnsSockets = new OutsideVpn(Session.this, epoch, true, true);
      final OutsideVpn directTcpSockets = new OutsideVpn(Session.this, epoch, true);
      attempt.businessDnsOwner = directDnsSockets;
      attempt.stage = "device_keys";
      healthPhase("device_keys", 60000);
      publishStatus("正在检查设备身份", "VPN 安全阻断已启用");
      final DeviceIdentity identity = DeviceIdentity.loadOrCreate(getApplicationContext());
      state.deviceId = identity.getDeviceId();
      attempt.stage = "node_dns";
      healthPhase("node_dns", 60000);
      okhttp3.HttpUrl endpoint = okhttp3.HttpUrl.parse(origin);
      if (endpoint == null || !"https".equals(endpoint.scheme()))
        throw new IOException("node_endpoint");
      final String node = endpoint.host();
      final java.util.List<InetAddress> hostMapping = bootstrapAddress == null && !Routing.literal(node)
          ? dnsProfile.addresses(node)
          : null;
      final String bootstrapMode = bootstrapAddress != null
          ? "explicit_ipv4"
          : Routing.literal(node)
              ? "literal_ip"
              : hostMapping != null
                  ? "configured_hosts"
                  : systemNodeDns ? "encrypted_then_system" : "encrypted_only";
      publishStatus("正在准备节点地址", "节点加密优先 · 保留 TLS 域名验证");
      Diagnostics.event(TAG, "node_bootstrap", bootstrapMode, -1);
      long dnsStart = SystemClock.elapsedRealtime();
      final boolean[] bootstrapFallback = {false};
      final java.util.List<InetAddress> resolved = hostMapping != null
          ? hostMapping
          : NodeBootstrap.resolve(
              node,
              bootstrapAddress,
              systemNodeDns,
              new NodeBootstrap.SystemLookup() {
                public InetAddress[] resolve(String name)
                    throws java.net.UnknownHostException {
                  try {
                    transportSockets.check();
                    bootstrapFallback[0] = true;
                    publishStatus("DNS 隐私降级 · 节点系统解析", "加密 DNS 不可用，系统 DNS 可能明文");
                    InetAddress[] result = transportSockets.network.getAllByName(name);
                    transportSockets.check();
                    return result;
                  } catch (java.net.UnknownHostException e) {
                    throw e;
                  } catch (IOException e) {
                    // SystemLookup permits UnknownHostException only. Preserve the
                    // network guard failure and never return addresses from a stale
                    // epoch.
                    java.net.UnknownHostException failure = new java.net.UnknownHostException(e.getMessage());
                    failure.initCause(e);
                    throw failure;
                  }
                }
              },
              nodeCache,
              epoch,
              transportSockets);
      final boolean localV6 = hasIpv6Route(cm, underlying);
      final java.util.List<InetAddress> ips = new java.util.ArrayList<InetAddress>();
      for (InetAddress address : resolved)
        if (!(address instanceof java.net.Inet6Address) || localV6)
          ips.add(address);
      if (ips.isEmpty())
        throw new IOException("node_address_family_unavailable");
      Diagnostics.event(TAG, "node_dns", "ok", SystemClock.elapsedRealtime() - dnsStart);
      transportSockets.check();
      if (cancelled)
        return false;
      carriers = new RelayCarriers(
          transportSockets,
          new okhttp3.Dns() {
            public java.util.List<InetAddress> lookup(String name)
                throws java.net.UnknownHostException {
              if (!node.equalsIgnoreCase(name) || ips.isEmpty())
                throw new java.net.UnknownHostException("node_dns_pinned");
              return ips;
            }
          },
          origin,
          authId,
          identity,
          settings.udpRelay && settings.h2Udp,
          requireHybrid, sessionEch);
      if (cancelled)
        return false;
      // Authentication first. A typed unregistered result from the expected
      // server is the ONLY path to enrollment. No retry on generic 403/timeout.
      attempt.stage = "dual_auth";
      healthPhase("dual_auth", 60000);
      publishStatus("正在进行双签认证", "P-384 + ML-DSA-65");
      try {
        carriers.control.authenticate(origin, authId, identity);
      } catch (AuthClient.AuthNotRegistered missing) {
        if (cancelled)
          return false;
        if (SystemClock.elapsedRealtime() < state.nextEnrollmentAt)
          throw missing;
        state.nextEnrollmentAt = SystemClock.elapsedRealtime() + 120000L;
        attempt.stage = "registration";
        healthPhase("registration", 60000);
        publishStatus("设备尚未注册", "正在提交双签注册申请");
        state.registrationState = carriers.control.register(origin, identity, authId);
        Diagnostics.event(TAG, "registration_state", state.registrationState, -1);
        if (health != null)
          Diagnostics.health("identity_enroll", " submitted=1");
        if (!"authorized".equals(state.registrationState))
          throw new AuthClient.AuthDenied(state.registrationState);
        attempt.stage = "dual_auth";
        healthPhase("dual_auth", 60000);
        carriers.control.authenticate(origin, authId, identity);
      }
      state.registrationState = "authorized";
      if (health != null)
        Diagnostics.health("identity_auth", " authorized=1");
      attempt.stage = "carrier_start";
      healthPhase("carrier_start", 60000);
      publishStatus("正在建立传输通道", "初始化独立 H2 载体");
      carriers.startAfterControl(() -> {
        if (cancelled || epoch != networkEpoch.get()) throw new IOException("network_changed");
      });
      if (cancelled)
        return false;
      if (epoch != networkEpoch.get())
        throw new IOException("network_changed");
      attempt.stage = "local_socks";
      startLocalSocks(attempt, epoch, transportSockets, directDnsSockets, directTcpSockets, localV6);
      attempt.stage = "native_load";
      healthPhase("native_load", 60000);
      publishStatus("正在启动 Hev", "建立本地数据通道");
      attempt.bridge = new HevBridge(MengVpnService.this);
      Routing.compile(rules);
      attempt.stage = "hev_config";
      healthPhase("hev_config", 60000);
      java.io.File[] stale = getCacheDir().listFiles();
      if (stale != null)
        for (java.io.File f : stale)
          if (f.getName().startsWith("hev-") && f.getName().endsWith(".yaml"))
            f.delete();
      attempt.config = java.io.File.createTempFile("hev-", ".yaml", getCacheDir());
      java.io.FileOutputStream out = new java.io.FileOutputStream(attempt.config);
      try {
        out.write(socks.config().getBytes("UTF-8"));
        out.getFD().sync();
      } finally {
        out.close();
      }
      if (cancelled)
        return false;
      attempt.stage = "hev_start";
      healthPhase("hev_start", 60000);
      attempt.startAttempted = true;
      boolean started = attempt.bridge.start(attempt.config.getAbsolutePath(), tun.getFd());
      if (!started)
        throw new IOException("hev_start_failed");
      Thread.sleep(400);
      if (!attempt.bridge.running() || !socks.healthy())
        throw new IOException("hev_early_exit");
      if (epoch != networkEpoch.get())
        throw new IOException("network_changed");
      Diagnostics.event(TAG, "hev_ready", "ok", SystemClock.elapsedRealtime() - attempt.begin);
      testFactory = transportSockets;
      connected = Session.this;
      publishStatus(
          bootstrapFallback[0]
              ? "已连接 · 节点 DNS 曾降级"
              : socks.ipv6Ready() ? "双栈 VPN 已连接" : "IPv4 VPN 已连接",
          "出口 IP：" + traffic.stats.egress);
      state.retry = 250;
      final LocalSocks egressOwner = socks;
      traffic.stats.egress = "检测中";
      new Thread(
          new Runnable() {
            public void run() {
              String ip = egressOwner.probeEgress(
                  getSharedPreferences(PREFS, MODE_PRIVATE).getInt(EGRESS_MODE, 0));
              synchronized (Session.this) {
                if (!cancelled && socks == egressOwner && epoch == networkEpoch.get())
                  traffic.stats.egress = ip;
              }
            }
          },
          "ML-Egress")
          .start();
      if (!state.probeStarted) {
        state.probeStarted = true;
        optionalQuery(endpoint, carriers);
      }
      final android.content.SharedPreferences healthPrefs = getSharedPreferences(PREFS, MODE_PRIVATE);
      traffic.stats.connectedAt = android.os.SystemClock.elapsedRealtime();
      attempt.stage = "relay_monitor";
      healthPhase("relay_monitor", 35000);
      monitorRelay(cm, epoch, attempt.bridge, transportSockets, directDnsSockets,
          healthPrefs, bootstrapFallback[0]);
      return true;
    }

    private void startLocalSocks(Attempt attempt, final long epoch, final OutsideVpn transportSockets,
        final OutsideVpn directDnsSockets, final OutsideVpn directTcpSockets,
        boolean localV6) throws Exception {
      healthPhase("local_socks", 60000);
      final LocalDnsGate localDns = new LocalDnsGate(dnsProfile);
      socks = new LocalSocks(
          carriers.control,
          origin,
          rules,
          settings,
          traffic.stats,
          carriers,
          budget,
          new LocalSocks.DirectSockets() {
            public Socket tcp() throws IOException {
              return directTcpSockets.createSocket();
            }

            public byte[] dns(byte[] query) throws IOException {
              if (!directAllowed(epoch))
                throw new IOException("direct_guard");
              byte[] answer = localDns.exchange(query, directDnsSockets);
              if (!directAllowed(epoch))
                throw new IOException("direct_guard");
              return answer;
            }

            public H3Lane.Transport quic(InetSocketAddress endpoint) throws IOException {
              transportSockets.check();
              final java.net.DatagramSocket d = newProtectedDatagram(epoch, true);
              try {
                d.bind(new InetSocketAddress(0));
                if (!protect(d))
                  throw new IOException("protect_h3");
                transportSockets.network.bindSocket(d);
                settings.applyUdpBuffer(d);
                d.connect(endpoint);
                transportSockets.check();
                final android.os.ParcelFileDescriptor fd = android.os.ParcelFileDescriptor.fromDatagramSocket(d);
                if (fd == null)
                  throw new IOException("h3_fd");
                return new H3Lane.Transport() {
                  public int fd() {
                    return fd.getFd();
                  }

                  public void close() throws IOException {
                    try {
                      fd.close();
                    } finally {
                      d.close();
                    }
                  }
                };
              } catch (IOException e) {
                d.close();
                throw e;
              } catch (RuntimeException e) {
                d.close();
                throw e;
              }
            }

            public java.net.DatagramSocket udp() throws IOException {
              if (!directAllowed(epoch))
                throw new IOException("direct_guard");
              java.net.DatagramSocket d = newProtectedDatagram(epoch, false);
              try {
                d.bind(new InetSocketAddress(0));
                if (!protect(d))
                  throw new IOException("protect_udp");
                transportSockets.network.bindSocket(d);
                transportSockets.check();
                if (!directAllowed(epoch))
                  throw new IOException("direct_guard");
                return d;
              } catch (IOException e) {
                d.close();
                throw e;
              } catch (RuntimeException e) {
                d.close();
                throw e;
              }
            }
          });
      socks.requireH3Hybrid(requireHybrid);
      socks.setH3Ech(sessionEch);
      socks.networkFeatures(localV6, systemBusinessDns);
      socks.configureDirectAudit(auditDirect);
      socks.configureRemoteDns(remoteSpec, compareDns);
      attempt.stage = "relay_status";
      healthPhase("relay_status", 60000);
      publishStatus("正在检查服务端能力", "核对 DNS、授权及转发能力");
      socks.status();
      socks.start();
    }

    private void monitorRelay(ConnectivityManager cm, long epoch, HevBridge bridge,
        OutsideVpn transportSockets, OutsideVpn directDnsSockets,
        android.content.SharedPreferences healthPrefs, boolean bootstrapFallback) throws Exception {
      long healthUiNext = 0,
          next = SystemClock.elapsedRealtime() + 5000,
          checkpoint = SystemClock.elapsedRealtime() + 10000,
          diagnosticSample = SystemClock.elapsedRealtime() + 30000;
      boolean udpReady = socks.udpReady();
      long degradedSince = 0;
      boolean waitingForData = false, waitingForDns = false;
      boolean wasDnsDegraded = bootstrapFallback, wasV6 = socks.ipv6Ready();
      while (!cancelled) {
        Thread.sleep(250);
        if (health != null)
          health.beat();
        if (epoch != networkEpoch.get())
          throw new IOException("network_changed");
        if (!physicalUsable(cm, underlying, false))
          throw new IOException("network_changed");
        if (!bridge.running() || !socks.healthy())
          throw new IOException("hev_or_socks_stopped");
        socks.expireDirect();
        if (carriers.denied())
          throw new AuthClient.AuthDenied();
        long end = traffic.stats.authorizationDeadline;
        if (end != Long.MAX_VALUE
            && end != Long.MIN_VALUE
            && FlowStats.authorizationNow() - end >= 0)
          throw new AuthClient.AuthDenied();
        if (restartRequested) {
          publishStatus("正在重启节点", "保留 VPN 安全阻断 · 释放旧承载");
          break;
        }
        long now = SystemClock.elapsedRealtime();
        if (now >= checkpoint) {
          socks.pruneCaches();
          transportSockets.dnsConnections().sweep();
          directDnsSockets.dnsConnections().sweep();
          try {
            traffic.checkpoint();
          } catch (RuntimeException unavailable) {
            Diagnostics.failure(TAG, "traffic_checkpoint", unavailable, -1);
          }
          checkpoint = now + 10000;
        }
        if (now >= diagnosticSample) {
          FlowStats f = traffic.stats;
          Runtime rt = Runtime.getRuntime();
          Diagnostics.sample(
              f.up.get(),
              f.down.get(),
              f.active.get(),
              f.udpFlows.get(),
              f.udpDropped.get(),
              f.udpMalformed.get(),
              f.udpOversized.get(),
              f.udpExpired.get(),
              f.rejected.get(),
              f.dnsFail.get(),
              f.dnsMs.get(),
              rt.totalMemory() - rt.freeMemory());
          diagnosticSample = now + 30000;
        }

        if (now >= healthUiNext) {
          healthUiNext = now + 1000;
          int tracked;
          synchronized (protectedSockets) {
            tracked = protectedSockets.size() + protectedDatagrams.size();
          }
          socks.sampleBudget(tracked);
          boolean viewing = FlowPanel.viewingHealth();
          if (FlowPanel.wantsHealth(healthPrefs, viewing)) {
            try {
              socks.healthUi();
              if (!viewing)
                traffic.stats.offPanelSamples++;
              traffic.stats.healthUiAt = now;
            } catch (RuntimeException unavailable) {
              traffic.stats.stopSampling();
            }
          } else if (traffic.stats.healthUiAt != 0) {
            traffic.stats.stopSampling();
          }
        }
        if (health != null)
          try {
            health.sample(traffic.stats, socks, carriers, networkEpoch.get(), cm, underlying);
          } catch (RuntimeException e) {
            Diagnostics.failure("health", "sample", e, -1);
          }
        // Application-level status probe rather than OkHttp's all-lane fixed PING timeout.
        if (now >= next) {
          if (health != null)
            healthPhase("control_probe", 35000);
          try {
            carriers.maintainControl();
            socks.status();
          } catch (AuthClient.AuthDenied e) {
            throw e;
          } catch (LocalSocks.RelayDenied e) {
            throw e;
          } catch (Exception transientFailure) {
            traffic.stats.statusAt = 0;
            socks.controlAt = 0;
            Diagnostics.failure(TAG, "control_recover", transientFailure, -1);
            carriers.control.requireCarrierAuth();
          }
          boolean draining = carriers.drainingData();
          boolean dnsMissing = !carriers.dnsReady();
          boolean recovered = degradedSince != 0;
          if (!draining && !carriers.sessionReady()) {
            if (degradedSince == 0) {
              degradedSince = now;
              publishStatus("传输通道正在恢复", "保留健康连接 · 不回落直连");
            }
            long recoveryLimit = carriers.hasDrainingBusiness() ? 30000 : 8000;
            if (SystemClock.elapsedRealtime() - degradedSince > recoveryLimit)
              throw new IOException("carrier_unavailable");
          } else {
            degradedSince = 0;
          }
          socks.networkFeatures(hasIpv6Route(cm, underlying), systemBusinessDns);
          boolean currentDnsDegraded = socks.dnsDegraded(), currentV6 = socks.ipv6Ready();
          if (degradedSince == 0 && (recovered || draining != waitingForData
              || dnsMissing != waitingForDns || currentDnsDegraded != wasDnsDegraded
              || currentV6 != wasV6)) {
            if (draining)
              publishStatus("传输通道正在排空", "保留已有连接 · 等待空闲通道");
            else if (dnsMissing)
              publishStatus("已连接 · DNS 通道恢复中", "保留已有连接 · 解析遵循原有策略");
            else publishStatus(
                currentDnsDegraded
                    ? "已连接 · DNS 隐私降级"
                    : currentV6 ? "双栈 VPN 已连接" : "IPv4 VPN 已连接",
                currentDnsDegraded
                    ? "系统 DNS 可能明文 · 查看诊断日志"
                    : "出口 IP：" + traffic.stats.egress);
          }
          waitingForData = draining;
          waitingForDns = dnsMissing;
          wasDnsDegraded = currentDnsDegraded;
          wasV6 = currentV6;
          boolean currentUdp = socks.udpReady();
          if (settings.udpRelay && currentUdp != udpReady) {
            Diagnostics.event(
                socks.useH2Udp() ? "h2" : "h3",
                "udp_lane",
                currentUdp ? "recovered" : "degraded",
                -1);
            udpReady = currentUdp;
          }
          next = SystemClock.elapsedRealtime() + (degradedSince == 0 ? 2000 : 500);
          if (health != null)
            healthPhase("relay_monitor", 35000);
        }
      }
    }

    private void handleFailure(RetryState state, Attempt attempt, Exception e) {
      if ("route_preflight".equals(attempt.stage)) {
        attempt.manual = true;
        attempt.failureDetail = e instanceof IOException
            ? "路由数据库缺失或损坏，已暂停重连。请手动断开后重新连接以下载修复。"
            : "路由规则无效，已暂停重连。请检查路由设置后重新连接。";
        Diagnostics.event(TAG, attempt.stage,
            e instanceof IOException ? "geo_unavailable" : "invalid_rules", -1);
        return;
      }
      attempt.denied = e instanceof AuthClient.AuthDenied;
      attempt.dnsFailed = "node_dns".equals(attempt.stage);
      if (!attempt.denied
          && !attempt.dnsFailed
          && !(e instanceof AuthClient.RegistrationRejected)
          && ("registration".equals(attempt.stage)
              || "dual_auth".equals(attempt.stage)
              || "carrier_start".equals(attempt.stage)
              || "relay_monitor".equals(attempt.stage)))
        nodeCache.clear();
      if (attempt.denied) {
        String status = ((AuthClient.AuthDenied) e).status;
        state.registrationState = status;
        Diagnostics.event(TAG, "authorization_state", status, -1);
        if (health != null)
          Diagnostics.health(
              "identity_auth",
              " authorized=0 pending="
                  + ("pending".equals(status) ? 1 : 0)
                  + " expired="
                  + ("expired".equals(status) ? 1 : 0)
                  + " revoked="
                  + ("revoked".equals(status) ? 1 : 0)
                  + " unregistered="
                  + ("unregistered".equals(status) ? 1 : 0));
      }
      if (e instanceof AuthClient.RegistrationRejected) {
        AuthClient.RegistrationRejected rejected = (AuthClient.RegistrationRejected) e;
        attempt.registrationCode = rejected.code;
        attempt.manual = RegistrationIssue.manual(attempt.registrationCode);
        attempt.failureDetail = RegistrationIssue.description(attempt.registrationCode, rejected.proof);

      } else if (attempt.denied) {
        attempt.manual = "revoked".equals(state.registrationState) || "unknown".equals(state.registrationState);
        attempt.failureDetail = "pending".equals(state.registrationState)
            ? "设备已注册，等待管理员批准；每 15 秒检查授权。"
            : "expired".equals(state.registrationState)
                ? "授权已到期，请管理员续期。"
                : "revoked".equals(state.registrationState)
                    ? "授权已撤销，请联系管理员；不会自动重注册。"
                    : "unregistered".equals(state.registrationState)
                        ? "尚未注册，等待注册冷却后重试。"
                        : "unknown".equals(state.registrationState)
                            ? "授权未确认或服务端版本不兼容，请检查服务端后重试。"
                            : "正在重新核对服务端授权状态。";
      } else if (e instanceof AuthClient.ServerIdentityMismatch) {
        attempt.manual = true;
        attempt.failureDetail = "节点身份标识与服务端不一致，请断开后重新导入服务端最新节点链接。不要关闭身份检查。";
      } else if ("auth_protocol_mismatch".equals(e.getMessage())) {
        attempt.manual = true;
        attempt.failureDetail = "服务端认证协议不兼容，请更新服务端；不会自动注册。";
      } else if ("auth_proof_rejected".equals(e.getMessage())) {
        attempt.manual = true;
        attempt.failureDetail = "双签认证验证被拒绝，请管理员核查服务端身份与授权后重试。";
      } else if ("device_keys".equals(attempt.stage)) {
        attempt.manual = true;
        attempt.failureDetail = "本地双签身份读取或校验失败，请检查身份自检；不会清除已有密钥。";
      } else if (attempt.dnsFailed) {
        attempt.failureDetail = systemNodeDns ? "加密及系统节点解析失败 · 保持阻断" : "节点加密解析失败 · 保持阻断";
      } else if (e instanceof LocalSocks.RelayDenied) {
        attempt.failureDetail = "服务端能力检查 · " + e.getMessage();
      } else if ("native_stop_unconfirmed".equals(e.getMessage()))
        attempt.failureDetail = "Hev 停止状态未确认 · 请主动断开后重启";
      else if ("network_changed".equals(e.getMessage()))
        attempt.failureDetail = "网络已变化 · 重新建立连接";
      else if ("authorization_expiry_missing".equals(e.getMessage()))
        attempt.failureDetail = "服务端授权有效期缺失或无效";
      else if ("hev_start_failed".equals(e.getMessage())
          || "hev_early_exit".equals(e.getMessage()))
        attempt.failureDetail = "Hev 启动失败或过早退出";
      else {
        String kind = Diagnostics.kind(e);
        if ("connect_refused".equals(kind))
          attempt.failureDetail = "节点拒绝连接 · 检查服务端监听";
        else if ("network_unreachable".equals(kind))
          attempt.failureDetail = "节点网络不可达 · 检查网络";
        else if ("tls_hybrid_policy_failed".equals(kind))
          attempt.failureDetail = "强制混合密钥协商不可用 · 保持安全阻断";
        else if ("tls_handshake_failed".equals(kind) || "tls_failed".equals(kind))
          attempt.failureDetail = "TLS 握手失败 · 检查双端安全配置";
        else
          attempt.failureDetail = stageLabel(attempt.stage) + " · " + kind;
      }
      Diagnostics.failure(TAG, attempt.stage, e, SystemClock.elapsedRealtime() - attempt.begin);
    }

    private void cleanupAttempt(RetryState state, Attempt attempt) {
      healthPhase("transport_cleanup", 45000);
      Thread.interrupted();
      // Close direct and relay sockets before native shutdown; retain TUN ownership.
      if (connected == Session.this)
        connected = null;
      testFactory = null;
      LocalSocks old = socks;
      traffic.stats.authorizationDeadline = Long.MIN_VALUE;
      if (attempt.nodeDnsOwner != null)
        attempt.nodeDnsOwner.closeDns();
      if (attempt.businessDnsOwner != null)
        attempt.businessDnsOwner.closeDns();
      synchronized (protectedSockets) {
        networkEpoch.incrementAndGet();
      }
      closeTransports();
      closeProtectedSockets();
      synchronized (Session.this) {
        socks = null;
        traffic.stats.connectedAt = 0;
        traffic.stats.queryProbe = "";
        traffic.stats.quota = null;
        traffic.stats.statusAt = traffic.stats.healthDetailAt = 0;
        traffic.stats.resetRemote();
        traffic.stats.stopSampling();
        traffic.stats.egress = "阻断 / 待恢复";
      }
      carriers = null;
      if (attempt.startAttempted && attempt.bridge != null) {
        try {
          if (!attempt.bridge.stop() || attempt.bridge.running())
            state.nativeUnsafe = true;
        } catch (Exception e) {
          state.nativeUnsafe = true;
          Diagnostics.failure(TAG, "hev_stop", e, -1);
        } catch (LinkageError e) {
          state.nativeUnsafe = true;
          Diagnostics.failure(TAG, "hev_stop", e, -1);
        }
      }
      if (old != null)
        try {
          old.awaitStopped();
        } catch (RuntimeException e) {
          Diagnostics.exception(TAG, "socks_await", e);
        }
      if (health != null)
        try {
          int tracked;
          synchronized (protectedSockets) {
            tracked = protectedSockets.size() + protectedDatagrams.size();
          }
          health.cleanup(old, state.nativeUnsafe, tracked);
        } catch (RuntimeException e) {
          Diagnostics.failure("health", "cleanup_sample", e, -1);
        }
      try {
        traffic.checkpoint();
      } catch (RuntimeException e) {
        Diagnostics.exception(TAG, "traffic_checkpoint", e);
      }
      traffic.stats.resetRemote();
      traffic.stats.stopSampling();
      traffic.stats.egress = "阻断 / 待恢复";
      traffic.stats.healthAssociations = -1;
      traffic.stats.healthQueueBytes = -1;
      traffic.stats.healthQueuePeak = -1;
      traffic.stats.authorizationDeadline = Long.MIN_VALUE;
      if (attempt.config != null && !attempt.config.delete())
        Diagnostics.event(TAG, "config_delete", "failed", -1);
    }
  }
}
