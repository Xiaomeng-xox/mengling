package com.example.mengling;

import android.content.res.ColorStateList;
import android.graphics.*;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.RippleDrawable;
import android.view.*;
import android.widget.*;

/** 分页展示本机和服务器状态，管理采样订阅与刷新。 */
final class FlowPanel extends ScrollView {
  private final MainActivity host;
  private final Appearance theme;
  private final LinearLayout body;
  private final String node, nodeId;
  private final FlowStats initialStats = FlowStats.latest();
  private final boolean motion;
  private boolean detail, running;
  private static final String HEALTH_UI = "health_panel_v1";
  private static final String HEALTH_BACKGROUND = "health_background_v1";
  private static final java.util.concurrent.atomic.AtomicReference<Object> viewer =
      new java.util.concurrent.atomic.AtomicReference<Object>();
  private final Object viewerToken = new Object();
  private boolean showHealth, serverPage, byBytes = true;
  private TextView quota, resources, upLabel;
  private TextView connectionInfo, protocol;
  private TextView delay, variation, retrans, loss, qualitySource, tcpDetail, quicDetail, udpDetail;
  private ProgressBar cpuBar, heapBar, taskBar;
  private Trend tcpChart, quicChart;

  private static void update(TextView view, String value) {
    if (!value.contentEquals(view.getText())) view.setText(value);
  }

  private ProgressBar bar(LinearLayout into, int color) {
    ProgressBar p = new ProgressBar(host, null, android.R.attr.progressBarStyleHorizontal);
    p.setMax(100);
    p.setProgressTintList(ColorStateList.valueOf(color));
    into.addView(p, new LinearLayout.LayoutParams(-1, dp(10)));
    return p;
  }

  private void fill(ProgressBar p, int percent) {
    p.setVisibility(percent < 0 ? GONE : VISIBLE);
    if (percent >= 0) p.setProgress(Math.min(100, percent));
  }

  private LinearLayout fold(LinearLayout parent, final String title, boolean open) {
    final TextView header = label(parent, "", 16, true);
    header.setGravity(Gravity.CENTER_VERTICAL);
    header.setMinHeight(dp(48));
    final LinearLayout content = new LinearLayout(host);
    content.setOrientation(LinearLayout.VERTICAL);
    parent.addView(content, new LinearLayout.LayoutParams(-1, -2));
    content.setVisibility(open ? VISIBLE : GONE);
    header.setText(title + (open ? "  －" : "  ＋"));
    header.setOnClickListener(new OnClickListener() {
      public void onClick(View v) {
        boolean show = content.getVisibility() != VISIBLE;
        header.setText(title + (show ? "  －" : "  ＋"));
        content.setVisibility(show ? VISIBLE : GONE);
        if (show && status != null) {
          FlowStats f = FlowStats.latest();
          boolean live = MengVpnService.panelConnected(f);
          renderQuality(f, live && FlowStats.fresh(
              android.os.SystemClock.elapsedRealtime(), f.healthUiAt, 3000), live);
        }
      }
    });
    return content;
  }

  private void renderQuality(FlowStats f, boolean fresh, boolean connected) {
    LinkQuality.Snapshot data = fresh ? f.quality.snapshot : null;
    String state = !connected ? "未连接" : fresh ? "指标暂不可用" : f.healthUiAt == 0 ? "采样中" : "数据已过期";
    LinkQuality.Reading primary = data == null ? null
        : data.quic.active || (!data.tcp.active && "—".equals(data.tcp.rtt)) ? data.quic : data.tcp;
    update(delay, primary == null ? "—" : primary.rtt);
    update(variation, primary == null ? "—" : primary.variation);
    update(retrans, data == null ? "—" : data.tcp.ratio);
    update(loss, data == null ? "—" : data.quic.ratio);
    update(qualitySource, data == null ? state : !primary.active ? "等待活跃通道 · — 表示无有效样本"
        : (primary == data.quic ? "延迟取自 QUIC" : "延迟取自 TCP") + " · 比例为近 30 秒本机发送统计");
    fill(cpuBar, fresh ? f.cpuPercent : -1);
    fill(heapBar, fresh ? f.heapPercent : -1);
    if (tcpDetail.isShown() || quicDetail.isShown() || udpDetail.isShown()) {
      update(tcpDetail, data == null ? state : data.tcp.info);
      update(quicDetail, data == null ? state : data.quic.info
          + "\n本次自动回退  " + f.fallbackCount.get() + " 次");
      tcpChart.show(data == null ? null : data.tcp.history);
      quicChart.show(data == null ? null : data.quic.history);
      update(udpDetail, !connected ? state : "队列拒绝  " + f.queueRejected.get()
          + "    过期  " + f.udpExpired.get()
          + "\nUDP 过期载荷  ↑ " + FlowStats.format(f.expiredUpBytes.get())
          + "  ↓ " + FlowStats.format(f.expiredDownBytes.get()) + "\n超长  " + f.udpOversized.get()
          + "    格式或来源拒绝  " + f.udpMalformed.get()
          + "\n策略拦截（全部协议）  " + f.blocked.get());
    }
  }

  private final class Trend extends View {
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Path path = new Path();
    private long[] points;
    Trend(LinearLayout into, int color) {
      super(host);
      paint.setColor(color);
      paint.setStrokeWidth(dp(2));
      paint.setStrokeCap(Paint.Cap.ROUND);
      paint.setStyle(Paint.Style.STROKE);
      into.addView(this, new LinearLayout.LayoutParams(-1, dp(46)));
      setContentDescription("最近一分钟通道延迟趋势，空闲时留空");
    }
    void show(long[] values) {
      if (points == values) return;
      points = values;
      invalidate();
    }
    protected void onDraw(Canvas canvas) {
      if (points == null) return;
      long max = 1;
      for (long v : points) max = Math.max(v, max);
      path.reset();
      boolean gap = true;
      for (int i = 0; i < points.length; i++) {
        if (points[i] == 0) { gap = true; continue; }
        float x = i * getWidth() / (points.length - 1f);
        float y = getHeight() - dp(4) - (getHeight() - dp(8)) * (float) points[i] / max;
        if (gap) { path.moveTo(x, y); canvas.drawPoint(x, y, paint); }
        else path.lineTo(x, y);
        gap = false;
      }
      canvas.drawPath(path, paint);
    }
  }
  private View selectedTab;
  private ProgressBar quotaBar;
  private TextView serverNetwork, serverState, serverSpeed, serverUpload, serverTotals, serverCpu, serverRam,
      serverTcp, serverUdp, serverActivity, serverFeatures;

  private static final class Subscription extends java.lang.ref.WeakReference<FlowPanel>
      implements Runnable {
    Subscription(FlowPanel panel) { super(panel); }

    public void run() {
      FlowPanel panel = get();
      if (panel != null && panel.running && panel.subscription == this && remoteView.get() == this)
        panel.renderServer(FlowStats.latest(), android.os.SystemClock.elapsedRealtime());
    }
  }

  static void sampleReady(Object token) {
    if (!(token instanceof Subscription)) return;
    Subscription owner = (Subscription) token;
    FlowPanel panel = owner.get();
    // 主线程忙时只保留一次待刷新任务，执行时读取最新快照。
    if (panel != null && remoteView.get() == owner) {
      panel.removeCallbacks(owner);
      panel.post(owner);
    }
  }

  private TextView metric(LinearLayout row, String name, int color) {
    LinearLayout cell = new LinearLayout(host);
    cell.setOrientation(LinearLayout.VERTICAL);
    cell.setPadding(dp(10), dp(5), dp(8), dp(5));
    android.graphics.drawable.GradientDrawable tint = new android.graphics.drawable.GradientDrawable();
    tint.setCornerRadius(dp(13));
    tint.setColor(0x16000000 | (color & 0xffffff));
    cell.setBackground(tint);
    LinearLayout.LayoutParams size = new LinearLayout.LayoutParams(0, -2, 1);
    if (row.getChildCount() > 0) size.leftMargin = dp(8);
    row.addView(cell, size);
    label(cell, name, 12, false);
    TextView value = label(cell, "—", 18, true);
    value.setMinHeight(dp(32));
    value.setMaxLines(2);
    int foreground = Color.luminance(theme.menuSurface() | 0xff000000) > 0.45
        ? (color == 0xff9967ed ? 0xff6437a7 : 0xff076b61)
        : (color == 0xff9967ed ? 0xffd9bcff : 0xff83ebd6);
    value.setTextColor(foreground);
    value.setGravity(Gravity.CENTER_VERTICAL);
    if (android.os.Build.VERSION.SDK_INT >= 26)
      value.setAutoSizeTextTypeUniformWithConfiguration(12, 18, 1, android.util.TypedValue.COMPLEX_UNIT_SP);
    return value;
  }

  private LinearLayout pair(LinearLayout parent) {
    LinearLayout row = new LinearLayout(host);
    LinearLayout.LayoutParams size = new LinearLayout.LayoutParams(-1, -2);
    size.topMargin = dp(8);
    parent.addView(row, size);
    return row;
  }
  private LinearLayout serverData;
  private FlowStats.ServerSample displayed;

  private void clearChart() {
    samples = cursor = 0;
    java.util.Arrays.fill(upHistory, 0L);
    java.util.Arrays.fill(downHistory, 0L);
    if (chart != null) chart.invalidate();
  }

  // 展示当前订阅的服务端快照，区分缺失和过期数据。
  private void renderServer(FlowStats f, long now) {
    FlowStats.ServerSample s = f.remote;
    String message = !MengVpnService.panelConnected(f) ? "请先连接节点"
        : !f.authorizedNow() ? "授权失效或待确认"
        : s == null || s.owner != subscription ? "正在获取服务器状态…"
        : s.error != null ? s.error
        : !FlowStats.fresh(now, s.at, 4500) ? "数据已过期 · 等待更新" : null;
    if (message != null) {
      if (!message.contentEquals(serverState.getText())) serverState.setText(message);
      serverData.setVisibility(GONE);
      if (displayed != null) clearChart();
      displayed = null;
      return;
    }
    String age = "请求于 " + (now - s.at) / 1000 + " 秒前   ·   统计全部设备";
    if (!age.contentEquals(serverState.getText())) serverState.setText(age);
    if (s == displayed) return;
    displayed = s;
    serverData.setVisibility(VISIBLE);
    serverCpu.setText(s.cpu);
    serverRam.setText(s.memory);
    serverTcp.setText(s.tcp);
    serverUdp.setText(s.udp);
    serverActivity.setText(s.activity);
    update(serverFeatures, s.features);
    update(serverNetwork, s.network);
    serverTotals.setText(s.totals);
    if (s.up < 0) {
      clearChart();
      serverSpeed.setText("采样中");
      serverUpload.setText("采样中");
      return;
    }
    serverSpeed.setText(FlowStats.format(s.down) + "/s");
    serverUpload.setText(FlowStats.format(s.up) + "/s");
    upHistory[cursor] = s.up;
    downHistory[cursor] = s.down;
    cursor = (cursor + 1) % upHistory.length;
    samples = Math.min(samples + 1, upHistory.length);
    chart.invalidate();
  }
  private Switch remoteToggle;
  private Object subscription;
  private static final java.util.concurrent.atomic.AtomicReference<Object> remoteView =
      new java.util.concurrent.atomic.AtomicReference<Object>();

  static Object remoteViewer() {
    return remoteView.get();
  }

  private void stopRemote() {
    if (subscription instanceof Subscription) removeCallbacks((Subscription) subscription);
    if (subscription != null && remoteView.compareAndSet(subscription, null))
      FlowStats.latest().resetRemote();
    subscription = null;
    displayed = null;
    if (serverData != null) {
      serverData.setVisibility(GONE);
      clearChart();
    }
    if (serverState != null) serverState.setText("未请求 · 需管理员单独授权");
  }

  static boolean viewingHealth() {
    return viewer.get() != null;
  }

  static boolean wantsHealth(android.content.SharedPreferences prefs, boolean viewing) {
    return prefs.getBoolean(HEALTH_UI, false)
        && (viewing || prefs.getBoolean(HEALTH_BACKGROUND, false));
  }

  private void syncViewer() {
    if (running && showHealth && !serverPage) viewer.set(viewerToken);
    else viewer.compareAndSet(viewerToken, null);
  }

  @Override
  protected void onDetachedFromWindow() {
    resumePanel(false);
    super.onDetachedFromWindow();
  }

  private int dp(int v) {
    return Math.round(getResources().getDisplayMetrics().density * v);
  }

  FlowPanel(MainActivity host, Appearance theme, String node, String nodeId, boolean motion) {
    super(host);
    this.host = host;
    this.theme = theme;
    this.node = node;
    this.nodeId = nodeId;
    this.motion = motion;
    showHealth = host.getSharedPreferences(MengVpnService.PREFS, 0).getBoolean(HEALTH_UI, false);
    body = new LinearLayout(host);
    body.setOrientation(LinearLayout.VERTICAL);
    addView(body, new ScrollView.LayoutParams(-1, -2));
    setFillViewport(true);
    setVerticalScrollBarEnabled(false);
    overview();
  }

  @Override
  protected void onScrollChanged(int l, int t, int oldl, int oldt) {
    super.onScrollChanged(l, t, oldl, oldt);
    if (body == null || t == oldt) return;
    if (selectedTab != null && selectedTab.getBackground() instanceof Frost
        && body.getChildCount() > 0 && body.getChildAt(0).getBottom() + body.getTop() > t)
      selectedTab.invalidate();
    int top = t - body.getTop();
    int bottom = top + getHeight();
    for (int i = 0; i < body.getChildCount(); i++) {
      View card = body.getChildAt(i);
      if (card.getBottom() <= top || card.getTop() >= bottom) continue;
      if (card.getBackground() instanceof Frost) card.invalidate();
    }
  }

  private LinearLayout card() {
    return card(body);
  }

  private LinearLayout card(LinearLayout parent) {
    LinearLayout block = new LinearLayout(host);
    block.setOrientation(LinearLayout.VERTICAL);
    block.setPadding(dp(16), dp(12), dp(16), dp(12));
    if (serverPage) {
      android.graphics.drawable.GradientDrawable fill = new android.graphics.drawable.GradientDrawable();
      fill.setCornerRadius(dp(18));
      fill.setColor((theme.menuSurface() & 0xffffff) | 0xf5000000);
      block.setBackground(fill);
    } else {
      block.setBackground(theme.glass(block, (theme.menuSurface() & 0xffffff) | 0xe6000000, 18));
    }
    LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
    lp.bottomMargin = dp(12);
    parent.addView(block, lp);
    return block;
  }

  private TextView label(LinearLayout into, String value, int size, boolean bold) {
    TextView t = new TextView(host);
    t.setText(value);
    t.setTextSize(size);
    t.setLineSpacing(dp(3), 1f);
    t.setTextColor(theme.nodeStatusColor());
    if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
    t.setPadding(0, dp(4), 0, dp(4));
    into.addView(t, new LinearLayout.LayoutParams(-1, -2));
    return t;
  }

  private void action(LinearLayout into, String title, OnClickListener click) {
    TextView t = label(into, title, 15, true);
    t.setMinimumHeight(dp(48));
    t.setGravity(Gravity.CENTER);
    t.setPadding(dp(6), dp(6), dp(6), dp(6));
    android.graphics.drawable.GradientDrawable shape =
        new android.graphics.drawable.GradientDrawable();
    shape.setCornerRadius(dp(16));
    shape.setColor((theme.currentAccent() & 0xffffff) | 0x22000000);
    t.setBackground(new RippleDrawable(ColorStateList.valueOf(0x337653ba), shape, null));
    t.setOnClickListener(click);
    Press.install(t, .98f, motion);
  }

  private TextView status, routeCount, rates, dnsState, details, targets, healthState;
  private Spinner filter;
  private EditText search;
  private Switch captureToggle;
  private FlowStats capturing;
  private Plot diagram, chart;
  private final long[] upHistory = new long[60], downHistory = new long[60];
  private int cursor, samples;
  private long prevUp, prevDown, prevTime, upRate, downRate;
  private FlowStats observed;
  private long observedSince;
  private final Runnable ticker =
      new Runnable() {
        public void run() {
          if (!running || ((!showHealth || serverPage) && !detail && subscription == null)) return;
          sample();
          postDelayed(this, 1000);
        }
      };

  private void sample() {
    FlowStats f = FlowStats.latest();
    long now = android.os.SystemClock.elapsedRealtime(), u = f.up.get(), d = f.down.get();
    if (observedSince != f.connectedAt) {
      if (observedSince != 0) stopCapture();
      observedSince = f.connectedAt;
      prevTime = 0;
      clearChart();
    }
    if (observed != f) {
      if (observed != null && remoteToggle != null) remoteToggle.setChecked(false);
      stopCapture();
      observed = f;
      cursor = 0;
      samples = 0;
      prevTime = 0;
      java.util.Arrays.fill(upHistory, 0);
      java.util.Arrays.fill(downHistory, 0);
    }
    boolean connected = MengVpnService.panelConnected(f);
    long healthAt = f.healthUiAt;
    boolean fresh = connected && FlowStats.fresh(now, healthAt, 3000);
    if (status != null) {
      String duration =
          connected
              ? android.text.format.DateUtils.formatElapsedTime(
                  Math.max(0, now - f.connectedAt) / 1000)
              : "不可用";
      renderQuality(f, fresh, connected);
      update(protocol, connected ? MengVpnService.protocolBadge() : "—");
      status.setTextColor(!connected ? theme.nodeStatusColor() :
          MengVpnService.onFallback() || MengVpnService.status().contains("降级")
              ? (Color.luminance(theme.menuSurface() | 0xff000000) > 0.45 ? 0xff9a4a08 : 0xffffb862)
              : theme.nodeStatusColor());
      update(status,
          (f == initialStats ? node + " · " : "")
              + MengVpnService.status()
              + (connected ? " · " + duration + "\n" + MengVpnService.transportLabel() : ""));
      if (connectionInfo.isShown())
        update(connectionInfo, (connected && f == initialStats ? host.panelMeasurement(nodeId) : "节点延迟 · 暂无有效测量")
            + (connected ? "\n" + MengVpnService.controlLabel() : ""));
      update(resources,
          fresh
              ? "本机采样 · " + (now - healthAt) / 1000 + " 秒前\n" + f.resources + "\nJava 堆占用  " + f.heapPercent + "%  ·  TCP " + f.active.get() + "  ·  UDP " + f.udpFlows.get()
              : connected ? "等待本机采样" : "连接后可查看");
      long checked = f.statusAt;
      boolean recent = connected && FlowStats.fresh(now, checked, 8000) && f.authorizedNow();
      FlowStats.Quota limit = recent ? f.quota : null;
      String quotaText = limit == null ? "配额未获取或已过期" : limit.label;
      int percent = limit == null ? -1 : limit.percent;
      String summary =
          connected
              ? "授权剩余  "
                  + (recent ? f.authorizationLabel() + " · " + (now - checked) / 1000 + " 秒前核对"
                      : "等待服务端确认")
                  + "\n"
                  + quotaText
                  + "\n本次中转  ↓ "
                  + FlowStats.format(f.relayDown.get())
                  + "  ↑ "
                  + FlowStats.format(f.relayUp.get())
              : "连接后获取流量与授权信息";
      if (!summary.contentEquals(quota.getText())) quota.setText(summary);
      boolean showBar = percent >= 0 && !"流量不限制".equals(quotaText);
      if (showBar && (quotaBar.getVisibility() != VISIBLE || quotaBar.getProgress() != percent)) {
        quotaBar.setProgress(percent);
        quotaBar.setContentDescription("最高预留比例 " + percent + "%");
      }
      int visibility = showBar ? VISIBLE : GONE;
      if (quotaBar.getVisibility() != visibility) quotaBar.setVisibility(visibility);
      long elapsed = now - prevTime;
      boolean ready = connected && FlowStats.rateReady(now, prevTime, 2500, u, d, prevUp, prevDown);
      if (ready) {
        upRate = (long) ((u - prevUp) * 1000.0 / elapsed);
        downRate = (long) ((d - prevDown) * 1000.0 / elapsed);
        upHistory[cursor] = upRate;
        downHistory[cursor] = downRate;
        cursor = (cursor + 1) % upHistory.length;
        samples = Math.min(samples + 1, upHistory.length);
      } else if (samples != 0) {
        clearChart();
      }
      prevTime = connected ? now : 0;
      prevUp = u;
      prevDown = d;
      update(rates,
          ready ? FlowStats.format(downRate) + "/s" : connected ? "正在采样" : "未连接");
      update(upLabel, ready ? FlowStats.format(upRate) + "/s" : "");
      if (connected) {
        updateLegend(f);
      } else routeCount.setText("等待连接");
      diagram.setVisibility(connected ? VISIBLE : GONE);
    }
    if (dnsState != null && dnsState.isShown()) {
      long ok = f.dnsOk.get(), failed = f.dnsFail.get();
      update(dnsState, !connected ? "连接后查看 DNS 状态" :
          "累计应答成功率（RCODE 0）  " + LinkQuality.percent(ok, ok + failed)
              + "\n成功 " + ok + " · 失败 " + failed
              + "\n最近 " + f.lastDns(now)
              + "\nUDP/DNS 关联 "
              + f.udpActive.get()
              + " · 临时域名关联 "
              + f.hintCount()
              + (f.queryProbe.isEmpty() ? "" : "\n启动时独立查询 · " + f.queryProbe));
    }
    if (serverState != null && subscription != null) {
      if (connected) MengVpnService.requestSample(subscription, f, now);
      renderServer(f, now);
    }
    if (showHealth && healthState != null && healthState.isShown()) {
      boolean live = fresh;
      int count = live ? f.healthAssociations : -1;
      fill(taskBar, live && f.healthResourceLimit > 0
          ? (int) (100L * f.healthResourceUsed / f.healthResourceLimit) : -1);
      update(healthState,
          (live ? f.process + "\n本机采样 " + f.localSamples + " 次\n" : "")
              + (count < 0
                  ? "未采样"
                  : "UDP 关联 "
                      + count
                      + " / "
                      + f.healthAssocLimit
                      + (f.healthAssocQuota == 0
                          ? "（动态保护）"
                          : "（配置配额 " + f.healthAssocQuota + "）"))
              + "\n共享任务 · 使用 / 动态预算  "
              + (count < 0 ? "未知" : f.healthResourceUsed + " / " + f.healthResourceLimit)
              + "\n队列："
              + (count < 0
                  ? "未知"
                  : FlowStats.format(f.healthQueueBytes)
                      + " · 峰值 "
                      + FlowStats.format(f.healthQueuePeak))
              + "\n拒绝："
              + f.rejected.get()
              + " · UDP 过期："
              + f.udpExpired.get()
              + "\n"
              + (live ? f.healthTiming : "等待有效采样")
              + "\n本次连接 · 面板外累计采样 "
              + f.offPanelSamples
              + " 次");
    }
    if (details != null)
      update(details, (connected ? "" : "历史统计 · 当前未连接\n") + f.summary()
          + (showHealth ? "\n\n内部健康采样\n"
              + (connected && FlowStats.fresh(now, f.healthDetailAt, 8000)
                  ? f.healthDetail : "未开启或样本已过期") : ""));
    if (targets != null)
      update(targets, !connected ? "连接后查看实时目标" :
          f.history(
              filter == null ? "全部" : String.valueOf(filter.getSelectedItem()),
              search == null ? "" : search.getText().toString()));
    if (diagram != null && diagram.isShown()) diagram.invalidate();
    if (!serverPage && chart != null && chart.isShown()) chart.invalidate();
  }

  private void updateLegend(FlowStats f) {
    android.text.SpannableStringBuilder legend = new android.text.SpannableStringBuilder();
    if (byBytes) {
      addSegment(legend, "中转", FlowStats.format(f.relayUp.get() + f.relayDown.get()), 0xff9967ed);
      addSegment(legend, "直连", FlowStats.format(f.directUp.get() + f.directDown.get()), 0xff139c89);
    } else {
      addSegment(legend, "中转", String.valueOf(f.forward.get()), 0xff9967ed);
      addSegment(legend, "直连", String.valueOf(f.direct.get()), 0xff139c89);
      addSegment(legend, "拦截", String.valueOf(f.blocked.get()), 0xffda657e);
    }
    routeCount.setText(legend);
  }

  private static void addSegment(
      android.text.SpannableStringBuilder text, String label, String count, int color) {
    if (text.length() > 0) text.append("    ");
    int start = text.length();
    text.append("● ").append(label).append(" ").append(count);
    text.setSpan(
        new android.text.style.ForegroundColorSpan(color),
        start,
        start + 1,
        android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
  }

  private void stopCapture() {
    if (capturing != null) capturing.capture(false);
    capturing = null;
    if (search != null) search.setText("");
    if (captureToggle != null && captureToggle.isChecked()) captureToggle.setChecked(false);
  }

  private void clearPage() {
    stopRemote();
    serverNetwork = serverState = null;
    serverData = null;
    serverSpeed = serverUpload = serverTotals = serverActivity = serverFeatures = null;
    serverCpu = serverRam = serverTcp = serverUdp = null;
    clearChart();
    remoteToggle = null;
    stopCapture();
    captureToggle = null;
    targets = null;
    filter = null;
    search = null;
    diagram = null;
    chart = null;
    status = routeCount = rates = dnsState = details = null;
    quota = resources = upLabel = null;
    quotaBar = null;
    selectedTab = null;
    healthState = null;
    protocol = connectionInfo = null;
    delay = variation = retrans = loss = qualitySource = tcpDetail = quicDetail = udpDetail = null;
    cpuBar = heapBar = taskBar = null;
    tcpChart = quicChart = null;
    body.removeAllViews();
    scrollTo(0, 0);
  }

  private void restartTicker() {
    removeCallbacks(ticker);
    prevTime = 0;
    syncViewer();
    if (running && ((!serverPage && showHealth) || detail || subscription != null)) post(ticker);
  }

  private void overview() {
    clearPage();
    detail = false;
    restartTicker();
    LinearLayout top = card();
    LinearLayout head = new LinearLayout(host);
    top.addView(head);
    TextView back = label(head, "‹ 返回", 16, true);
    back.setLayoutParams(new LinearLayout.LayoutParams(-2, -2));
    back.setMinHeight(dp(48));
    back.setGravity(Gravity.CENTER);
    back.setOnClickListener(
        new OnClickListener() {
          public void onClick(View v) {
            host.closePanel();
          }
        });
    TextView title = label(head, "监控管理", 21, true);
    title.setGravity(Gravity.CENTER);
    title.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1));
    ImageView mark = new ImageView(host);
    mark.setImageResource(R.drawable.butterfly);
    head.addView(mark, new LinearLayout.LayoutParams(dp(46), dp(26)));
    head.setGravity(Gravity.CENTER_VERTICAL);
    LinearLayout tabs = new LinearLayout(host);
    top.addView(tabs);
    for (int i = 0; i < 2; i++) {
      final boolean remote = i == 1;
      TextView t = label(tabs, remote ? "服务器状态" : "本机状态", 15, true);
      t.setGravity(Gravity.CENTER);
      t.setMinHeight(dp(48));
      t.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1));
      t.setSelected(remote == serverPage);
      if (t.isSelected()) {
        selectedTab = t;
        android.graphics.drawable.GradientDrawable active =
            new android.graphics.drawable.GradientDrawable(
                android.graphics.drawable.GradientDrawable.Orientation.LEFT_RIGHT,
                new int[]{0xff8050c9, 0xff6944bc});
        active.setCornerRadius(dp(22));
        t.setTextColor(Color.WHITE);
        t.setBackground(active);
      }
      t.setOnClickListener(
          new OnClickListener() {
            public void onClick(View v) {
              if (serverPage == remote) return;
              serverPage = remote;
              overview();
            }
          });
    }
    if (serverPage) {
      LinearLayout server = card();
      remoteToggle = new Switch(host);
      remoteToggle.setText("查看服务器状态");
      remoteToggle.setTextColor(theme.nodeStatusColor());
      remoteToggle.setMinHeight(dp(48));
      server.addView(remoteToggle, new LinearLayout.LayoutParams(-1, -2));
      serverState = label(server, "未请求 · 需管理员单独授权", 15, false);
      serverData = new LinearLayout(host);
      serverData.setOrientation(LinearLayout.VERTICAL);
      body.addView(serverData, new LinearLayout.LayoutParams(-1, -2));
      serverData.setVisibility(GONE);
      LinearLayout network = card(serverData);
      label(network, "中转速率 · 最近 60 次采样", 16, true);
      LinearLayout speeds = pair(network);
      serverSpeed = metric(speeds, "↓ 下载", 0xff9967ed);
      serverUpload = metric(speeds, "↑ 上传", 0xff139c89);
      chart = new Plot(true);
      network.addView(chart, new LinearLayout.LayoutParams(-1, dp(88)));
      serverTotals = label(network, "", 13, false);
      LinearLayout cpu = card(serverData);
      label(cpu, "资源与连接", 16, true);
      LinearLayout usage = pair(cpu);
      serverCpu = metric(usage, "CPU · 单核", 0xff9967ed);
      serverRam = metric(usage, "常驻内存", 0xff139c89);
      LinearLayout counts = pair(cpu);
      serverTcp = metric(counts, "TCP 连接", 0xff9967ed);
      serverUdp = metric(counts, "UDP 会话", 0xff139c89);
      serverActivity = label(cpu, "", 13, false);
      LinearLayout advanced = fold(card(serverData), "发送质量 · 服务端至客户端", false);
      serverNetwork = label(advanced, "", 14, false);
      LinearLayout features = card(serverData);
      label(features, "服务器能力", 16, true);
      serverFeatures = label(features, "", 15, false);
      label(features, "监听状态仅表示服务已开放。实际通道见本机状态。", 13, false);
      remoteToggle.setOnCheckedChangeListener(
          new CompoundButton.OnCheckedChangeListener() {
            public void onCheckedChanged(CompoundButton button, boolean enabled) {
              stopRemote();
              if (enabled && running) {
                subscription = new Subscription(FlowPanel.this);
                remoteView.set(subscription);
                serverState.setText("等待服务器采样");
              }
              restartTicker();
            }
          });
      return;
    }
    final android.content.SharedPreferences prefs =
        host.getSharedPreferences(MengVpnService.PREFS, 0);
    LinearLayout controls = card();
    Switch toggle = new Switch(host);
    toggle.setText("本机监控");
    toggle.setTextColor(theme.nodeStatusColor());
    toggle.setMinHeight(dp(48));
    toggle.setChecked(showHealth);
    controls.addView(toggle, new LinearLayout.LayoutParams(-1, -2));
    toggle.setOnCheckedChangeListener(
        new CompoundButton.OnCheckedChangeListener() {
          public void onCheckedChanged(CompoundButton button, boolean checked) {
            showHealth = checked;
            prefs.edit().putBoolean(HEALTH_UI, checked).apply();
            overview();
          }
        });
    if (!showHealth) {
      label(controls, "监控已关闭。开启后可查看本机速率、流量与资源占用。关闭不影响 VPN 或服务器权限。", 14, false);
    } else {
      Switch bg = new Switch(host);
      bg.setText("离开面板后继续采样");
      bg.setMinHeight(dp(48));
      bg.setTextColor(theme.nodeStatusColor());
      bg.setChecked(prefs.getBoolean(HEALTH_BACKGROUND, false));
      bg.setOnCheckedChangeListener(
          new CompoundButton.OnCheckedChangeListener() {
            public void onCheckedChanged(CompoundButton button, boolean checked) {
              prefs.edit().putBoolean(HEALTH_BACKGROUND, checked).apply();
            }
          });
      LinearLayout state = pair(controls);
      state.setGravity(Gravity.CENTER_VERTICAL);
      status = label(state, "等待采样", 14, false);
      status.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1));
      protocol = label(state, "—", 14, true);
      protocol.setLayoutParams(new LinearLayout.LayoutParams(-2, -2));
      protocol.setPadding(dp(9), dp(5), dp(9), dp(5));
      android.graphics.drawable.GradientDrawable badge = new android.graphics.drawable.GradientDrawable();
      badge.setColor(0x297c54ce);
      badge.setCornerRadius(dp(10));
      protocol.setBackground(badge);
      LinearLayout speed = card();
      label(speed, "本机速率 · 最近 60 次采样", 17, true);
      label(speed, "约每秒更新 · 按本机流量增量计算", 13, false);
      LinearLayout ratesRow = pair(speed);
      rates = metric(ratesRow, "↓ 下载", 0xff9967ed);
      upLabel = metric(ratesRow, "↑ 上传", 0xff139c89);
      chart = new Plot(true);
      speed.addView(chart, new LinearLayout.LayoutParams(-1, dp(92)));
      LinearLayout quality = card();
      label(quality, "实时延迟 · 近 30 秒质量", 17, true);
      LinearLayout latency = pair(quality);
      delay = metric(latency, "往返延迟", 0xff9967ed);
      variation = metric(latency, "延迟波动", 0xff139c89);
      LinearLayout reliability = pair(quality);
      retrans = metric(reliability, "TCP 重传率", 0xff9967ed);
      loss = metric(reliability, "QUIC 判丢率", 0xff139c89);
      qualitySource = label(quality, "采样中", 12, false);
      LinearLayout system = card();
      label(system, "资源占用", 17, true);
      resources = label(system, "", 14, false);
      label(system, "CPU · 每核 100%，进度条按单核显示", 12, false);
      cpuBar = bar(system, 0xff9967ed);
      label(system, "Java 堆 · 相对最大堆", 12, false);
      heapBar = bar(system, 0xff139c89);
      LinearLayout info = fold(card(), "高级诊断", false);
      connectionInfo = label(info, "", 13, false);
      LinearLayout tcp = fold(info, "TCP 连接 · H2", true);
      tcpDetail = label(tcp, "", 14, false);
      tcpChart = new Trend(tcp, 0xff9967ed);
      LinearLayout h3 = fold(info, "QUIC 连接 · H3", true);
      quicDetail = label(h3, "", 14, false);
      quicChart = new Trend(h3, 0xff139c89);
      udpDetail = label(fold(info, "本地 UDP 转发", true), "", 14, false);
      dnsState = label(fold(info, "域名解析", false), "", 14, false);
      LinearLayout pool = fold(info, "连接池、调度与资源保护", false);
      taskBar = bar(pool, 0xff9967ed);
      healthState = label(pool, "", 14, false);
      info.addView(bg, new LinearLayout.LayoutParams(-1, -2));
      LinearLayout limits = card();
      label(limits, "流量与授权", 17, true);
      quota = label(limits, "", 15, false);
      quotaBar = new ProgressBar(host, null, android.R.attr.progressBarStyleHorizontal);
      quotaBar.setMax(100);
      quotaBar.setVisibility(GONE);
      limits.addView(quotaBar, new LinearLayout.LayoutParams(-1, dp(12)));
      LinearLayout routes = card();
      final TextView breakdown = label(routes, byBytes
          ? "流量分布 · 上下行合计" : "分流统计 · 按次数", 17, true);
      diagram = new Plot(false);
      routes.addView(diagram, new LinearLayout.LayoutParams(-1, dp(100)));
      routeCount = label(routes, "", 14, true);
      routeCount.setGravity(Gravity.CENTER);
      final TextView change = label(routes, byBytes ? "查看分流次数" : "查看流量分布", 14, true);
      change.setGravity(Gravity.CENTER);
      change.setMinHeight(dp(44));
      change.setOnClickListener(new OnClickListener() {
        public void onClick(View v) {
          byBytes = !byBytes;
          breakdown.setText(byBytes ? "流量分布 · 上下行合计" : "分流统计 · 按次数");
          change.setText(byBytes ? "查看分流次数" : "查看流量分布");
          updateLegend(FlowStats.latest());
          diagram.invalidate();
        }
      });
    }
    LinearLayout tools = card();
    action(
        tools,
        "规则命中与详细诊断",
        new OnClickListener() {
          public void onClick(View v) {
            connections();
          }
        });
    action(
        tools,
        "打开 / 关闭悬浮窗",
        new OnClickListener() {
          public void onClick(View v) {
            host.toggleRouteOverlay();
          }
        });
  }

  private void connections() {
    clearPage();
    detail = true;
    restartTicker();
    LinearLayout head = card();
    action(
        head,
        "‹ 返回监控管理",
        new OnClickListener() {
          public void onClick(View v) {
            overview();
          }
        });
    label(head, "规则命中与传输诊断", 19, true);
    details = label(head, "", 14, false);
    label(head, "直连按 IP 规则执行，DNS 关联仅供参考，不用于共享 IP 路由。目标记录仅在此页主动开启后采集，离页清除，不写磁盘。", 13, false);
    LinearLayout live = card();
    label(live, "实时目标 · 最近 128 条", 17, true);
    final Switch toggle = new Switch(host);
    captureToggle = toggle;
    toggle.setText("临时显示域名 / IP");
    live.addView(toggle);
    toggle.setOnCheckedChangeListener(
        new CompoundButton.OnCheckedChangeListener() {
          public void onCheckedChanged(CompoundButton button, boolean on) {
            if (capturing != null) capturing.capture(false);
            capturing = null;
            if (on) {
              capturing = FlowStats.latest();
              capturing.capture(true);
            }
            if (!on && search != null) search.setText("");
            if (targets != null) {
              FlowStats f = FlowStats.latest();
              targets.setText(MengVpnService.panelConnected(f) ? f.history() : "连接后查看实时目标");
            }
          }
        });
    filter = new Spinner(host);
    filter.setAdapter(
        new ArrayAdapter<String>(
            host,
            android.R.layout.simple_spinner_dropdown_item,
            new String[] {"全部", "中转", "直连", "拦截", "DNS"}));
    live.addView(filter);
    search = new EditText(host);
    search.setSaveEnabled(false);
    search.setSingleLine(true);
    search.setHint("搜索域名 / IP");
    live.addView(search);
    targets = label(live, "实时目标记录已关闭", 13, false);
    sample();
  }

  boolean back() {
    if (serverPage) {
      serverPage = false;
      overview();
      return true;
    }
    if (!detail) return false;
    overview();
    return true;
  }

  // 跟随页面可见状态启停刷新，离开时取消远端订阅。
  void resumePanel(boolean on) {
    if (!on) {
      clearChart();
      stopCapture();
      stopRemote();
      if (remoteToggle != null) remoteToggle.setChecked(false);
    }
    running = on;
    syncViewer();
    removeCallbacks(ticker);
    restartTicker();
  }

  private final class Plot extends View {
    private final Paint pen = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Path line = new Path();
    private final RectF ring = new RectF();
    private final long[] counts = new long[3];
    private final int[] colors = {0xff9967ed, 0xff139c89, 0xffda657e};
    private final boolean graph;
    private final Drawable butterfly;

    Plot(boolean graph) {
      super(host);
      this.graph = graph;
      butterfly = graph ? null : host.getDrawable(R.drawable.butterfly).mutate();
      pen.setStrokeCap(Paint.Cap.ROUND);
      pen.setStrokeWidth(dp(3));
    }

    @Override
    protected void onDraw(Canvas c) {
      super.onDraw(c);
      float w = getWidth(), h = getHeight();
      FlowStats f = FlowStats.latest();
      if (graph) {
        long peak = 1;
        int inset = dp(5);
        for (int i = 0; i < upHistory.length; i++)
          peak = Math.max(peak, Math.max(upHistory[i], downHistory[i]));
        for (int side = 0; side < 2; side++) {
          pen.setColor(side == 0 ? 0xff139c89 : 0xff9967ed);
          pen.setStyle(Paint.Style.STROKE);
          line.reset();
          long[] arr = side == 0 ? upHistory : downHistory;
          for (int i = 0; i < samples; i++) {
            int index = (cursor - samples + i + arr.length) % arr.length;
            float x = w * (arr.length - samples + i) / (arr.length - 1f),
                y = h - inset - (h - 2 * inset) * (float) ((double) arr[index] / peak);
            if (i == 0) line.moveTo(x, y);
            else line.lineTo(x, y);
          }
          c.drawPath(line, pen);
          if (samples > 1) {
            line.lineTo(w, h);
            line.lineTo(w * (arr.length - samples) / (arr.length - 1f), h);
            line.close();
            pen.setStyle(Paint.Style.FILL);
            pen.setAlpha(28);
            c.drawPath(line, pen);
            pen.setAlpha(255);
          }
        }
        return;
      }
      counts[0] = byBytes ? f.relayUp.get() + f.relayDown.get() : f.forward.get();
      counts[1] = byBytes ? f.directUp.get() + f.directDown.get() : f.direct.get();
      counts[2] = byBytes ? 0 : f.blocked.get();
      double total = (double) counts[0] + counts[1] + counts[2];
      float radius = Math.min(w, h) * .38f;
      ring.set(w / 2 - radius, h / 2 - radius, w / 2 + radius, h / 2 + radius);
      pen.setStyle(Paint.Style.STROKE);
      pen.setStrokeCap(Paint.Cap.BUTT);
      pen.setStrokeWidth(dp(13));
      pen.setColor(0x337d7796);
      c.drawOval(ring, pen);
      float start = -90;
      for (int i = 0; i < 3 && total > 0; i++) {
        float sweep = (float) (counts[i] * 360.0 / total);
        pen.setColor(colors[i]);
        c.drawArc(ring, start, sweep, false, pen);
        start += sweep;
      }
      int x = getWidth() / 2, y = getHeight() / 2, r = dp(22);
      butterfly.setBounds(x - r, y - r, x + r, y + r);
      butterfly.draw(c);
    }
  }
}
