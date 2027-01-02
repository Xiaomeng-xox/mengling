package com.example.mengling;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.os.Bundle;
import android.view.*;
import android.widget.*;
import androidx.cardview.widget.CardView;
import java.net.URI;
import java.util.ArrayList;
import org.json.JSONArray;
import org.json.JSONObject;

/** 管理节点列表、测速和 VPN 授权入口。 */
public final class MainActivity extends Activity {
  private static final int BG = 0xfff6f3fb,
      INK = 0xff292238,
      MUTED = 0xff756d84,
      PURPLE = 0xff7355b7;
  private final ArrayList<Node> nodes = new ArrayList<Node>();
  private SharedPreferences prefs;
  private String selected = "";
  private String filter = "";
  private NodeDrag drag;
  private View swipeRow;
  private Node swipeNode;
  private boolean swipingNode;
  private boolean swipeBlocked;
  private boolean pingBusy;
  private volatile java.net.Socket pingSocket;
  private volatile boolean disposed;
  private final ArrayList<Node> visible = new ArrayList<Node>();

  private void rebuildVisibleNodes() {
    visible.clear();
    for (Node n : nodes)
      if (filter.isEmpty() || n.searchKey.contains(filter))
        visible.add(n);
  }

  private TextView current, count;
  private Button connect;
  private NodeAdapter adapter;
  private LinearLayout root;

  private int dp(float n) {
    return Math.round(n * getResources().getDisplayMetrics().density);
  }

  private static final int MAX_LINK_LENGTH = 4096;
  // 每个 UTF-16 代码单元最多占 3 个 UTF-8 字节，另留出换行空间。
  private static final int MAX_IMPORT_LENGTH = MAX_LINK_LENGTH * 4 + 1024;

  private static final class Node {
    final String raw, host, name, query, searchKey;
    final String id;
    final int port;
    final NodeFields.EchPolicy echPolicy;
    final boolean echBlocked;

    Node(String s) throws Exception {
      this(s, java.util.UUID.randomUUID().toString());
    }

    Node(String s, String identity) throws Exception {
      id = identity;
      if (s.length() > MAX_LINK_LENGTH || !s.equals(s.trim()))
        throw new IllegalArgumentException();
      URI u = new URI(s);
      if (!"ml".equalsIgnoreCase(u.getScheme())
          || u.getHost() == null
          || u.getRawUserInfo() != null
          || (u.getRawPath() != null && !u.getRawPath().isEmpty())
          || u.getPort() < 1
          || u.getPort() > 65535)
        throw new IllegalArgumentException();
      raw = s;
      host = u.getHost();
      port = u.getPort();
      NodeFields.EchPolicy policy;
      try {
        policy = new NodeFields(s).echPolicy();
      } catch (Exception malformed) {
        policy = NodeFields.EchPolicy.INVALID;
      }
      echPolicy = policy;
      echBlocked = policy.blocksConnection();
      query = u.getRawQuery() == null ? "" : u.getRawQuery();
      String f = u.getFragment();
      name = f == null || f.trim().isEmpty() ? host : clean(f, 100);
      searchKey = (name + " " + host).toLowerCase(java.util.Locale.ROOT);
    }

    void validateImport() throws Exception {
      String sid = new NodeFields(raw).values.get("auth_id");
      if (sid != null && !NodeFields.validId(sid))
        throw new IllegalArgumentException();
    }

    static String clean(String s, int max) {
      StringBuilder b = new StringBuilder();
      for (int i = 0; i < s.length() && b.length() < max; i++) {
        char c = s.charAt(i);
        if (!Character.isISOControl(c) && Character.getType(c) != Character.FORMAT)
          b.append(c);
      }
      return b.toString();
    }
  }

  private View drawer;
  private final Object[] blurSteps = new Object[9];
  private int lastBlurStep = -1;
  private View wallpaperLayer;
  private boolean motionEnabled;
  private boolean blurEnabled;
  private int accentColor;
  private Appearance appearance;
  private View appearancePage;
  private PopupWindow quickPopup;
  private boolean inAppearance;
  private boolean opened;
  private float progress;
  private float startProgress;
  private android.animation.ValueAnimator drawerAnimator;
  private float downX, downY;
  private long downTime;
  private boolean dragging;

  @Override
  protected void attachBaseContext(Context base) {
    SharedPreferences settings = base.getSharedPreferences("ml_ui_nodes", MODE_PRIVATE);
    int mode = settings.getBoolean("appearance_v6", false) ? settings.getInt("theme", 0) : 0;
    android.content.res.Configuration c = new android.content.res.Configuration(base.getResources().getConfiguration());
    if (mode == 1 || mode == 2)
      c.uiMode = (c.uiMode & ~48) | (mode == 2 ? 32 : 16);
    super.attachBaseContext(mode == 1 || mode == 2 ? base.createConfigurationContext(c) : base);
  }

  @Override
  public void onCreate(Bundle state) {

    Diagnostics.init(this);
    VpnSettings.initGeo(this);
    prefs = getSharedPreferences("ml_ui_nodes", MODE_PRIVATE);
    dnsHost = prefs.getString("diag_dns_host_v20", "");
    dnsPort = prefs.getInt("diag_dns_port_v20", 443);
    routeRules = Routing.savedRules(prefs);
    if (!prefs.getBoolean("appearance_v6", false)) {
      prefs.edit().putInt("theme", 0).putBoolean("appearance_v6", true).apply();
    }
    boolean dark = (getResources().getConfiguration().uiMode & 48) == 32;
    setTheme(R.style.AppTheme);
    super.onCreate(state);
    if (state != null) {
      pendingGeoIp = state.getParcelable("ml_geo_ip");
      pendingVpnNode = state.getString("ml_permission_node");
      pendingVpnOrigin = state.getString("ml_permission_origin");
      pendingVpnAuthId = state.getString("ml_permission_auth");
      permissionPending = state.getBoolean("ml_permission_pending", false);
    }
    getWindow().setBackgroundDrawableResource(R.color.bg);
    vault = new NodeVault(prefs);
    setContentView(R.layout.activity_main);
    getWindow().setStatusBarColor(Color.TRANSPARENT);
    getWindow().setNavigationBarColor(Color.TRANSPARENT);
    getWindow()
        .getDecorView()
        .setSystemUiVisibility(
            View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION);
    if (android.os.Build.VERSION.SDK_INT >= 29) {
      getWindow().setStatusBarContrastEnforced(false);
      getWindow().setNavigationBarContrastEnforced(false);
    }

    root = findViewById(R.id.main_content);
    wallpaperLayer = findViewById(R.id.aurora_scene);
    drawer = findViewById(R.id.drawer);
    motionEnabled = prefs.getBoolean("motion", true)
        && (android.os.Build.VERSION.SDK_INT < 26
            || android.animation.ValueAnimator.areAnimatorsEnabled());
    blurEnabled = prefs.getBoolean("blur", true);
    int[] palette = dark
        ? new int[]{0xffd0bcff, 0xff9abaff, 0xffffa8d1, 0xff79ddc5, 0xffffb77a}
        : new int[]{0xff6750a4, 0xff365eb7, 0xffa43d75, 0xff167765, 0xffa45218};
    accentColor = palette[Math.max(0, Math.min(4, prefs.getInt("accent", 0)))];
    appearance = new Appearance(this, prefs, accentColor, dark);
    appearance.apply(root, drawer);
    appearance.loadImages();
    root.setOutlineProvider(
        new ViewOutlineProvider() {
          @Override
          public void getOutline(View view, android.graphics.Outline outline) {
            outline.setRoundRect(0, 0, view.getWidth(), view.getHeight(), dp(24) * progress);
          }
        });
    root.setClipToOutline(false);
    drawer.setOutlineProvider(
        new ViewOutlineProvider() {
          @Override
          public void getOutline(View view, android.graphics.Outline outline) {
            outline.setRoundRect(0, 0, view.getWidth(), view.getHeight(), dp(24));
          }
        });
    drawer.setClipToOutline(false);
    drawer.setElevation(0f);
    root.setElevation(0f);
    final View shell = findViewById(R.id.shell);
    shell.setOnApplyWindowInsetsListener(
        new View.OnApplyWindowInsetsListener() {
          @Override
          public WindowInsets onApplyWindowInsets(View v, WindowInsets insets) {
            int top = insets.getSystemWindowInsetTop();
            int bottom = insets.getSystemWindowInsetBottom();
            root.setPadding(dp(8), top + dp(4), dp(8), bottom + dp(4));
            drawer.setPadding(0, top + dp(8), 0, bottom + dp(8));
            if (panel != null)
              panel.setPadding(dp(12), top + dp(12), dp(12), bottom + dp(8));
            if (appearancePage != null)
              appearancePage.setPadding(0, top, 0, bottom);
            return insets;
          }
        });
    shell.requestApplyInsets();
    if (android.os.Build.VERSION.SDK_INT >= 29) {
      shell.addOnLayoutChangeListener(
          new View.OnLayoutChangeListener() {
            public void onLayoutChange(
                View v, int l, int t, int r, int b, int ol, int ot, int or, int ob) {
              java.util.ArrayList<android.graphics.Rect> areas = new java.util.ArrayList<android.graphics.Rect>();
              int center = (b - t) / 2;
              areas.add(
                  new android.graphics.Rect(
                      0, Math.max(0, center - dp(90)), dp(24), Math.min(b - t, center + dp(90))));
              v.setSystemGestureExclusionRects(areas);
            }
          });
    }
    shell.addOnLayoutChangeListener(
        new View.OnLayoutChangeListener() {
          @Override
          public void onLayoutChange(
              View v, int l, int t, int r, int b, int ol, int ot, int or, int ob) {
            int width = Math.min(dp(280), Math.round((r - l) * 0.65f));
            if (width > 0 && drawer.getLayoutParams().width != width) {
              drawer.getLayoutParams().width = width;
              drawer.requestLayout();
            }
          }
        });
    bindPreviewPages();
    current = findViewById(R.id.current);
    count = findViewById(R.id.count);
    connect = findViewById(R.id.connect);

    connect.setContentDescription("开始注册或认证，长按测速");
    connect.setTextColor(dark ? 0xff171421 : Color.WHITE);
    ListView list = findViewById(R.id.nodes);
    rebuildVisibleNodes();
    adapter = new NodeAdapter();
    drag = new NodeDrag(
        list,
        motionEnabled,
        new NodeDrag.Commit() {
          public void move(int from, int to) {
            if (from < 0 || to < 0 || from >= visible.size() || to >= visible.size())
              return;
            int a = nodes.indexOf(visible.get(from)), b = nodes.indexOf(visible.get(to));
            if (a < 0 || b < 0)
              return;
            nodes.add(b, nodes.remove(a));
            save();
            refresh();
          }
        });
    list.setOnScrollListener(
        new AbsListView.OnScrollListener() {
          public void onScrollStateChanged(AbsListView v, int state) {
          }

          public void onScroll(AbsListView v, int first, int count, int total) {
            for (int i = 0; i < v.getChildCount(); i++)
              v.getChildAt(i).invalidate();
          }
        });
    list.setAdapter(adapter);
    list.setSelector(android.R.color.transparent);
    list.setVerticalScrollBarEnabled(false);
    list.setHorizontalScrollBarEnabled(false);
    list.setOverScrollMode(View.OVER_SCROLL_NEVER);
    list.setEmptyView(findViewById(R.id.empty));
    list.setOnItemClickListener(
        new AdapterView.OnItemClickListener() {
          public void onItemClick(AdapterView<?> p, View v, int pos, long id) {
            Node n = (Node) adapter.getItem(pos);
            selectNode(n);
          }
        });
    findViewById(R.id.home_avatar)
        .setOnClickListener(
            new View.OnClickListener() {
              public void onClick(View v) {
                slide(!opened);
              }
            });
    findViewById(R.id.search)
        .setOnClickListener(
            new View.OnClickListener() {
              public void onClick(View v) {
                final EditText input = new EditText(MainActivity.this);
                input.setSingleLine(true);
                input.setText(filter);
                dialogBuilder()
                    .setTitle("搜索节点")
                    .setView(input)
                    .setNegativeButton(
                        "清除",
                        new android.content.DialogInterface.OnClickListener() {
                          public void onClick(android.content.DialogInterface d, int w) {
                            filter = "";
                            refresh();
                          }
                        })
                    .setPositiveButton(
                        "搜索",
                        new android.content.DialogInterface.OnClickListener() {
                          public void onClick(android.content.DialogInterface d, int w) {
                            filter = input
                                .getText()
                                .toString()
                                .trim()
                                .toLowerCase(java.util.Locale.ROOT);
                            refresh();
                          }
                        })
                    .show();
              }
            });
    findViewById(R.id.sort)
        .setOnClickListener(
            new View.OnClickListener() {
              public void onClick(View v) {
                locateSelected();
              }
            });
    findViewById(R.id.sort)
        .setOnLongClickListener(
            new View.OnLongClickListener() {
              public boolean onLongClick(View v) {
                java.util.Collections.sort(
                    nodes,
                    new java.util.Comparator<Node>() {
                      public int compare(Node a, Node b) {
                        return a.name.compareToIgnoreCase(b.name);
                      }
                    });
                save();
                refresh();
                return true;
              }
            });
    findViewById(R.id.add)
        .setOnClickListener(
            new View.OnClickListener() {
              public void onClick(View v) {
                importDialog();
              }
            });
    View.OnClickListener theme = new View.OnClickListener() {
      public void onClick(View v) {
        chooseTheme();
      }
    };
    findViewById(R.id.theme).setOnClickListener(theme);
    findViewById(R.id.drawer_theme).setOnClickListener(theme);
    findViewById(R.id.drawer_close)
        .setOnClickListener(
            new View.OnClickListener() {
              public void onClick(View v) {
                slide(false);
              }
            });
    findViewById(R.id.drawer_about)
        .setOnClickListener(
            new View.OnClickListener() {
              public void onClick(View v) {
                dialogBuilder()
                    .setTitle("梦灵")
                    .setMessage(
                        "1.0 · H2 / H3 · 双签 · Hev 双栈/UDP · 安全连接与设置\n创始人与研发：优小梦\n研发与设计：小梦")
                    .setNeutralButton(
                        "双签自检",
                        new android.content.DialogInterface.OnClickListener() {
                          public void onClick(android.content.DialogInterface d, int w) {
                            confirmIdentityCheck();
                          }
                        })
                    .setNegativeButton(
                        "离线动效预览",
                        new android.content.DialogInterface.OnClickListener() {
                          public void onClick(android.content.DialogInterface d, int w) {
                            previewAuth();
                          }
                        })
                    .setPositiveButton("确定", null)
                    .show();
              }
            });
    findViewById(R.id.connection_card)
        .setOnClickListener(
            new View.OnClickListener() {
              public void onClick(View v) {
                connectionDetails();
              }
            });
    current.setOnClickListener(
        new View.OnClickListener() {
          public void onClick(View v) {
            connectionDetails();
          }
        });
    findViewById(R.id.connection_hint)
        .setOnClickListener(
            new View.OnClickListener() {
              public void onClick(View v) {
                connectionDetails();
              }
            });
    connect.setOnClickListener(
        new View.OnClickListener() {
          public void onClick(View v) {
            if (!ready || panel != null || drag.active())
              return;
            if (MengVpnService.running()) {
              MengVpnService.stop(MainActivity.this);
              return;
            }
            for (Node n : nodes)
              if (n.id.equals(selected)) {
                startNode(n);
                return;
              }
            Toast.makeText(MainActivity.this, "请先导入并选择节点", Toast.LENGTH_SHORT).show();
            if (nodes.isEmpty())
              importDialog();
          }
        });
    connect.setOnLongClickListener(
        new View.OnLongClickListener() {
          @Override
          public boolean onLongClick(View v) {
            showQuickMenu();
            return true;
          }
        });
    findViewById(R.id.drawer_scrim)
        .setOnClickListener(
            new View.OnClickListener() {
              public void onClick(View v) {
                slide(false);
              }
            });
    refresh();
    applyDrawerProgress(0f);
    root.setAlpha(1f);
    root.setVisibility(View.INVISIBLE);
    if (state == null && motionEnabled)
      playIntro();
    readStartupNodes();
  }

  private void readStartupNodes() {
    vault.read(
        new NodeVault.Callback() {
          public void done(final String data) {
            runOnUiThread(
                new Runnable() {
                  public void run() {
                    if (isFinishing() || isDestroyed()) return;
                    nodes.clear();
                    if (data == null || !load(data)) {
                      nodes.clear();
                      ready = false;
                      Diagnostics.event("ui", "node_startup", "read_failed", -1);
                      if (intro != null) {
                        intro.finish();
                        intro = null;
                      }
                      new android.app.AlertDialog.Builder(MainActivity.this)
                          .setTitle("节点数据读取失败")
                          .setMessage("无法读取或解密节点数据。原始数据和密钥均已保留，请重试。")
                          .setCancelable(false)
                          .setPositiveButton("重试", new android.content.DialogInterface.OnClickListener() {
                            public void onClick(android.content.DialogInterface dialog, int which) {
                              readStartupNodes();
                            }
                          })
                          .setNegativeButton("退出", new android.content.DialogInterface.OnClickListener() {
                            public void onClick(android.content.DialogInterface dialog, int which) {
                              finish();
                            }
                          }).show();
                      return;
                    }
                    ready = true;
                    refresh();
                    root.setVisibility(View.VISIBLE);
                    if (prefs.contains("nodes") || prefs.contains("selected")) save();
                  }
                });
          }
        });
  }

  private boolean ready;
  private NodeVault vault;
  private FlowPanel panel;

  void toggleRouteOverlay() {
    if (RouteOverlay.closeIfOpen())
      return;
    if (NodeTraffic.activeId() == null) {
      Toast.makeText(this, "请先连接 VPN", Toast.LENGTH_SHORT).show();
      return;
    }
    if (android.os.Build.VERSION.SDK_INT < 26) {
      Toast.makeText(this, "悬浮窗需要 Android 8 或更新版本", Toast.LENGTH_SHORT).show();
      return;
    }
    if (!android.provider.Settings.canDrawOverlays(this)) {
      try {
        startActivity(
            new android.content.Intent(
                android.provider.Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                android.net.Uri.parse("package:" + getPackageName())));
        Toast.makeText(this, "授权后请再次点击悬浮窗", Toast.LENGTH_LONG).show();
      } catch (RuntimeException e) {
        Toast.makeText(this, "无法打开悬浮窗授权设置", Toast.LENGTH_SHORT).show();
      }
      return;
    }
    if (!RouteOverlay.open(this))
      Toast.makeText(this, "悬浮窗开启失败", Toast.LENGTH_SHORT).show();
  }

  private boolean foreground;
  private Runnable logRefresh;
  private boolean fallbackAnnounced;

  private void clearMeasurements(Node n) {
    android.content.SharedPreferences.Editor edit = prefs.edit();
    for (String type : new String[] {"网页", "TCP"}) {
      String key = testKey(n, type);
      edit.remove(key).remove(key + "_at");
    }
    String legacy = "measure_网页_" + n.id;
    edit.remove(legacy).remove(legacy + "_at").apply();
  }
  private String testKey(Node n, String type) {
    return "measure_" + ("TCP".equals(type) ? "TCP_avg3" : "web_fresh3") + "_" + n.id;
  }

  private void saveMeasurement(Node n, String type, String value) {
    if (disposed || !nodes.contains(n)) return;
    String key = testKey(n, type);
    prefs.edit().putString(key, value).putLong(key + "_at", System.currentTimeMillis()).apply();
    refreshTrafficRows();
  }

  private String lastTest(Node n, String type) {
    String key = testKey(n, type);
    long age = System.currentTimeMillis() - prefs.getLong(key + "_at", 0);
    if (age < 0 || age >= 86400000L) return "";
    String value = prefs.getString(key, "");
    String when = age < 60000 ? "刚刚" : age < 3600000 ? age / 60000 + " 分钟前"
        : age / 3600000 + " 小时前";
    return value.isEmpty() ? "" : type + "  " + value + " · " + when;
  }

  private String testSummary(Node n) {
    String tcp = lastTest(n, "TCP"), web = lastTest(n, "网页");
    return tcp.isEmpty() ? web : web.isEmpty() ? tcp : tcp + "\n" + web;
  }

  private final android.os.Handler vpnUiHandler = new android.os.Handler(android.os.Looper.getMainLooper());
  private void renderConnection() {
    TextView hint = findViewById(R.id.connection_hint);
    if (current == null || hint == null) return;
    String title = MengVpnService.status();
    String detail = MengVpnService.detail();
    MengVpnService.ActiveLink active = MengVpnService.activeLink();
    String chosen = "", name = "当前节点";
    String displayId = active == null ? NodeTraffic.activeId() : active.node;
    if (displayId == null) displayId = selected;
    String echNotice = "";
    for (Node node : nodes) {
      if (node.id.equals(displayId)) echNotice = node.echPolicy.notice;
      if (node.id.equals(selected)) chosen = node.name;
      if (active != null && active.node.equals(node.id)) name = node.name;
    }
    if (active != null) {
      String warning = title.contains("降级") || title.contains("恢复中") ? title : "";
      title = name + "  已连接";
      String transport = active.protocol.isEmpty() ? "暂无中转流量"
          : "正在使用 " + active.protocol + " 传输";
      detail = "建连时出口 IP：" + active.ip + "\n" + transport;
      if (!chosen.isEmpty() && !active.node.equals(selected))
        detail = "已选中 " + chosen + " · 尚未切换\n" + detail;
      if (!active.warning.isEmpty()) detail += " · " + active.warning;
      if (!warning.isEmpty()) detail += "\n" + warning.substring(warning.indexOf("·") + 1).trim();
      boolean fallback = MengVpnService.onFallback();
      if (fallback && !fallbackAnnounced)
        Toast.makeText(this, MengVpnService.transportLabel(), Toast.LENGTH_LONG).show();
      fallbackAnnounced = fallback;
    } else {
      fallbackAnnounced = false;
      if ("未连接".equals(title) && !chosen.isEmpty()) title = chosen + "  未连接";
      if (title.contains("已连接")) {
        title = "正在更新连接状态";
        detail = "等待通道就绪";
      }
    }
    if (!echNotice.isEmpty()) detail += (detail.isEmpty() ? "" : "\n") + echNotice;
    if (!title.contentEquals(current.getText())) current.setText(title);
    if (!detail.contentEquals(hint.getText())) hint.setText(detail);
  }

  private final Runnable vpnUi = new Runnable() {
    public void run() {
      if (!foreground)
        return;
      renderConnection();
      if (connect != null)
        connect.setContentDescription(MengVpnService.running() ? "断开 VPN，长按测速" : "启动 VPN，长按测速");
      refreshTrafficRows();
      vpnUiHandler.postDelayed(this, 1000);
    }
  };
  private static final java.util.concurrent.atomic.AtomicBoolean checking = new java.util.concurrent.atomic.AtomicBoolean();

  private void refreshTrafficRows() {
    ListView list = findViewById(R.id.nodes);
    if (list == null)
      return;
    for (int i = 0; i < list.getChildCount(); i++) {
      Object tag = list.getChildAt(i).getTag();
      if (tag instanceof Holder) {
        Holder h = (Holder) tag;
        if (h.node != null && !h.reverse) {
          String label = nodeState(h.node);
          if (!label.contentEquals(h.state.getText()))
            h.state.setText(label);
        }
      }
    }
  }

  private String nodeState(Node n) {
    String label = testSummary(n);
    return (label.isEmpty() ? "" : label + "\n") + NodeTraffic.label(this, n.id);
  }

  private void connectionDetails() {
    if (!MengVpnService.needsAction()) {
      openPanel();
      return;
    }
    dialogBuilder()
        .setTitle("连接需要处理")
        .setMessage(MengVpnService.detail() + "\n\n当前流量已安全阻断。修正问题后重试，无需断开 VPN 或删除本机身份。")
        .setPositiveButton(
            "重试",
            new android.content.DialogInterface.OnClickListener() {
              public void onClick(android.content.DialogInterface d, int w) {
                MengVpnService.retryRegistration(MainActivity.this);
              }
            })
        .setNeutralButton(
            "诊断日志",
            new android.content.DialogInterface.OnClickListener() {
              public void onClick(android.content.DialogInterface d, int w) {
                showDiagnosticMenu();
              }
            })
        .setNegativeButton("关闭", null)
        .show();
  }

  String panelMeasurement(String id) {
    for (Node n : nodes)
      if (n.id.equals(id)) {
        String result = testSummary(n);
        if (!result.isEmpty()) return "上次测试\n" + result;
        break;
      }
    return "长按启动键测试延迟";
  }

  private void openPanel() {
    if (panel != null || inAppearance || drag.active())
      return;
    Node chosen = null;
    String observed = NodeTraffic.lastId();
    for (Node n : nodes)
      if (n.id.equals(observed == null ? selected : observed))
        chosen = n;
    panel = new FlowPanel(
        this, appearance, chosen == null ? "未选择节点" : chosen.name, chosen == null ? null : chosen.id, motionEnabled);
    panel.setPadding(
        dp(12), root.getPaddingTop() + dp(8), dp(12), root.getPaddingBottom() + dp(12));
    ((FrameLayout) findViewById(R.id.shell)).addView(panel, new FrameLayout.LayoutParams(-1, -1));
    root.animate().cancel();
    if (motionEnabled)
      root.animate().alpha(0).setDuration(450).start();
    else
      root.setAlpha(0);
    root.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS);
    panel.setClickable(true);
    panel.resumePanel(foreground);
    if (motionEnabled) {
      panel.setAlpha(0);
      panel.setTranslationY(dp(16));
      panel.animate().alpha(1f).translationY(0).setDuration(540).start();
    }
  }

  void closePanel() {
    if (panel == null)
      return;
    final FlowPanel old = panel;
    old.resumePanel(false);
    old.animate().cancel();
    panel = null;
    root.animate().cancel();
    root.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_AUTO);
    final FrameLayout shell = findViewById(R.id.shell);
    if (motionEnabled) {
      root.animate().alpha(1).setDuration(490).start();
      old.animate()
          .alpha(0)
          .translationY(dp(18))
          .setDuration(360)
          .withEndAction(
              new Runnable() {
                public void run() {
                  shell.removeView(old);
                }
              })
          .start();
    } else {
      shell.removeView(old);
      root.setAlpha(1);
    }
  }

  void showRoute(String[] item, String node) {
    dialogBuilder()
        .setTitle(item[0] + " · 模拟连接")
        .setMessage(
            item[1]
                + "\n命中规则 · "
                + item[3]
                + "\n出口 · "
                + ("中转".equals(item[2]) ? node : item[2])
                + "\n协议 · "
                + item[4])
        .setPositiveButton("关闭", null)
        .show();
  }

  private void confirmIdentityCheck() {
    dialogBuilder()
        .setTitle("本机双签自检")
        .setMessage(
            "将创建或读取独立的 v3 身份，保留旧身份。P-384 要求硬件签名，ML-DSA-65 在软件中签名，私钥由硬件 AES"
                + " 密钥加密，签名时进入进程内存。确认后允许本机使用软件 ML-DSA。不会联网或注册。")
        .setNegativeButton("取消", null)
        .setPositiveButton(
            "同意并检测",
            new android.content.DialogInterface.OnClickListener() {
              public void onClick(android.content.DialogInterface d, int w) {
                checkIdentity();
              }
            })
        .show();
  }

  private void checkIdentity() {
    if (!checking.compareAndSet(false, true))
      return;
    Toast.makeText(this, "正在检查两组签名", Toast.LENGTH_SHORT).show();
    new Thread(
        new Runnable() {
          public void run() {
            String result;
            String identity = null;
            byte[] proof = new byte[64], ec = null, pq = null;
            try {
              if (!MLDSAIdentity.setSoftwareFallbackEnabled(getApplicationContext(), true))
                throw new java.io.IOException();
              DeviceIdentity id = DeviceIdentity.loadOrCreate(getApplicationContext());
              new java.security.SecureRandom().nextBytes(proof);
              byte[] domain = "MengLing-Local-Test-v3".getBytes("UTF-8");
              System.arraycopy(domain, 0, proof, 0, domain.length);
              ec = id.sign(proof);
              pq = id.signMLDSA(proof);
              if (ec.length < 8 || ec.length > 104 || pq.length != 3309)
                throw new IllegalStateException();
              result = "两项本地签名和验签通过。未进行服务端认证或远程证明。\n"
                  + id.getStorageLevel();
              identity = "设备 ID：" + id.getDeviceId()
                  + "\nP-384 公钥 SHA-256："
                  + DeviceIdentity.toHex(
                      java.security.MessageDigest.getInstance("SHA-256")
                          .digest(id.getPublicKey()))
                  + "\nML-DSA 公钥 SHA-256："
                  + DeviceIdentity.toHex(
                      java.security.MessageDigest.getInstance("SHA-256")
                          .digest(id.getMLDSAPublicKey()));
            } catch (Exception failure) {
              result = "自检未通过 · "
                  + failure.getClass().getSimpleName()
                  + "。请检查硬件能力、密钥状态和存储空间。未降级到单签。";
            } catch (LinkageError unavailable) {
              result = "签名库无法加载，自检未通过。";
            } catch (OutOfMemoryError low) {
              result = "可用内存不足，自检已停止。";
            } finally {
              DeviceIdentity.clear(proof);
              DeviceIdentity.clear(ec);
              DeviceIdentity.clear(pq);
              checking.set(false);
            }
            final String text = result;
            final String detailsText = identity;
            prefs.edit().putBoolean("local_check_181", detailsText != null).apply();
            runOnUiThread(
                new Runnable() {
                  public void run() {
                    if (!foreground || isFinishing() || isDestroyed()) return;
                    MengDialog.Builder builder = dialogBuilder()
                        .setTitle("本机双签自检")
                        .setMessage(text)
                        .setPositiveButton("关闭", null);
                    if (detailsText != null) {
                      builder.setNeutralButton("查看设备与指纹", (unused, which) -> {
                        MengDialog details = dialogBuilder().setTitle("本机身份信息")
                            .setMessage(detailsText).setPositiveButton("关闭", null).create();
                        if (details.getWindow() != null)
                          details.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
                        details.show();
                      });
                    }
                    builder.show();
                  }
                });
          }
        },
        "ML-LocalCheck")
        .start();
  }

  private void showQuickMenu() {
    final String[] labels = {"TCP 建连延迟", "网页访问延迟", "重启节点"};
    LinearLayout menu = column();
    if (quickPopup != null)
      quickPopup.dismiss();
    final PopupWindow popup = new PopupWindow(menu, dp(196), -2, true);
    quickPopup = popup;
    popup.setBackgroundDrawable(new android.graphics.drawable.ColorDrawable(Color.TRANSPARENT));
    popup.setOutsideTouchable(true);
    popup.setElevation(0f);
    menu.setPadding(dp(8), dp(8), dp(8), dp(8));
    GradientDrawable surface = new GradientDrawable();
    surface.setCornerRadius(dp(16));
    surface.setColor(appearance.menuSurface());
    menu.setBackground(surface);
    for (int i = 0; i < labels.length; i++) {
      final int action = i;
      Button item = button(labels[i], false);
      menu.addView(item, params(-1, 48, 4));
      item.setOnClickListener(
          new View.OnClickListener() {
            @Override
            public void onClick(View v) {
              popup.dismiss();
              if (action == 0)
                tcpPing();
              else if (action == 2) {
                if (!MengVpnService.restart(MainActivity.this))
                  dialogBuilder()
                      .setTitle("重启节点")
                      .setMessage("请先建立 VPN 连接；重启不会删除设备身份或授权。")
                      .setPositiveButton("关闭", null)
                      .show();
              } else
                urlMenu();
            }
          });
    }
    appearance.paint(menu);
    for (int i = 0; i < menu.getChildCount(); i++) {
      menu.getChildAt(i)
          .setBackground(
              new RippleDrawable(
                  ColorStateList.valueOf(0x33777777),
                  new android.graphics.drawable.ColorDrawable(Color.TRANSPARENT),
                  new android.graphics.drawable.ColorDrawable(Color.WHITE)));
    }
    menu.measure(
        View.MeasureSpec.makeMeasureSpec(dp(196), View.MeasureSpec.EXACTLY),
        View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED));
    popup.showAsDropDown(
        connect, dp(48 - 196), -connect.getHeight() - menu.getMeasuredHeight() - dp(8));
  }

  private android.graphics.drawable.Drawable makePageBackground(int radius) {
    GradientDrawable base = new GradientDrawable();
    base.setColor(getResources().getColor(R.color.bg));
    base.setCornerRadius(dp(radius));
    if (prefs.getInt("style", 0) == 1) {
      return base;
    }
    android.graphics.drawable.LayerDrawable layers = new android.graphics.drawable.LayerDrawable(
        new android.graphics.drawable.Drawable[]{base, getDrawable(R.drawable.aurora)});
    layers.setLayerGravity(1, Gravity.TOP | Gravity.FILL_HORIZONTAL);
    layers.setLayerHeight(1, dp(220));
    return layers;
  }

  private void bindPreviewPages() {
    int[] ids = {
        R.id.drawer_routing,
        R.id.drawer_dns,
        R.id.drawer_vpn,
        R.id.drawer_logs,
        R.id.drawer_stats,
        R.id.drawer_settings
    };
    for (int i = 0; i < ids.length; i++) {
      findViewById(ids[i])
          .setOnClickListener(
              new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                  slide(false);
                  if (v.getId() == R.id.drawer_routing) {
                    networkSettings(true);
                    return;
                  }
                  if (v.getId() == R.id.drawer_dns) {
                    networkSettings(false);
                    return;
                  }
                  if (v.getId() == R.id.drawer_vpn) {
                    vpnPrompt();
                    return;
                  }
                  if (v.getId() == R.id.drawer_logs) {
                    showDiagnosticMenu();
                    return;
                  }
                  if (v.getId() == R.id.drawer_stats) {
                    openPanel();
                    return;
                  }
                  showLicenses();
                }
              });
    }
    findViewById(R.id.drawer_node)
        .setOnClickListener(
            new View.OnClickListener() {
              @Override
              public void onClick(View v) {
                slide(false);
              }
            });
  }

  private static final int DIAGNOSTIC_EXPORT = 19110;

  private void showDiagnosticMenu() {
    final LinearLayout body = column();
    final Spinner filter = new Spinner(this);
    ArrayAdapter<String> modes = new ArrayAdapter<String>(
        this,
        android.R.layout.simple_spinner_item,
        new String[]{"重点事件 / 异常", "最近全部日志", "内部健康监控"});
    modes.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
    filter.setAdapter(modes);
    body.addView(filter);
    final EditText keyword = field(body, "搜索当前分类 · 忽略大小写", "", true);
    keyword.setHint("例如 udp.transport、H3、dns");
    keyword.setFilters(new android.text.InputFilter[] {new android.text.InputFilter.LengthFilter(100)});
    final TextView report = new TextView(this);
    report.setTextSize(12);
    report.setTypeface(Typeface.MONOSPACE);
    report.setTextIsSelectable(true);
    report.setText("正在读取本机日志…");
    report.setMinHeight(dp(280));
    body.addView(report, params(-1, -2, 12));
    final MengDialog dialog = dialogBuilder()
        .setTitle("诊断日志")
        .setMessage("前台每秒检查新记录，选中文字时暂停自动更新。健康监控需单独开启，约 5 秒采样一次。")
        .setView(body)
        .setPositiveButton("关闭", null)
        .setNeutralButton("操作", null)
        .show();
    final class LogRefresh implements Runnable {
      int generation;
      long seen = -1;
      boolean reading;

      void request(long delay) {
        generation++;
        seen = -1;
        vpnUiHandler.removeCallbacks(this);
        if (delay > 0) vpnUiHandler.postDelayed(this, delay);
        else run();
      }

      public void run() {
        vpnUiHandler.removeCallbacks(this);
        if (disposed || !foreground || !dialog.isShowing() || isFinishing() || isDestroyed()) return;
        int mode = filter.getSelectedItemPosition();
        if (reading) return;
        if (mode < 0 || (seen >= 0 && (report.hasSelection()
            || seen == Diagnostics.revision(mode)))) {
          vpnUiHandler.postDelayed(this, 1000);
          return;
        }
        final long revision = Diagnostics.revision(mode);
        final int ticket = generation;
        final boolean manual = seen < 0;
        reading = true;
        Diagnostics.Snapshot callback = new Diagnostics.Snapshot() {
          public void ready(String content) {
            reading = false;
            if (disposed || !foreground || !dialog.isShowing() || isFinishing() || isDestroyed()) return;
            if (ticket != generation) {
              vpnUiHandler.removeCallbacks(LogRefresh.this);
              vpnUiHandler.postDelayed(LogRefresh.this, 300);
              return;
            }
            if (manual || !report.hasSelection()) {
              if (!content.contentEquals(report.getText())) report.setText(content);
              if (!content.startsWith("诊断后台正忙")) seen = revision;
            }
            vpnUiHandler.postDelayed(LogRefresh.this, 1000);
          }
        };
        String term = keyword.getText().toString().trim();
        if (!term.isEmpty()) Diagnostics.search(mode, term, callback);
        else if (mode == 0) Diagnostics.criticalSnapshot(callback);
        else if (mode == 2) Diagnostics.healthSnapshot(callback);
        else Diagnostics.snapshot(false, callback);
      }
    }
    final LogRefresh refresh = new LogRefresh();
    logRefresh = refresh;
    final Runnable reload = () -> refresh.request(0);
    keyword.addOnAttachStateChangeListener(new View.OnAttachStateChangeListener() {
      public void onViewAttachedToWindow(View v) {}
      public void onViewDetachedFromWindow(View v) {
        vpnUiHandler.removeCallbacks(refresh);
        if (logRefresh == refresh) logRefresh = null;
      }
    });
    keyword.addTextChangedListener(new android.text.TextWatcher() {
      public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
      public void onTextChanged(CharSequence s, int start, int before, int count) {}
      public void afterTextChanged(android.text.Editable text) {
        refresh.request(300);
      }
    });
    filter.setOnItemSelectedListener(
        new android.widget.AdapterView.OnItemSelectedListener() {
          public void onItemSelected(
              android.widget.AdapterView<?> parent, View view, int position, long id) {
            reload.run();
          }

          public void onNothingSelected(android.widget.AdapterView<?> parent) {
          }
        });
    dialog
        .getButton(-3)
        .setOnClickListener(
            new View.OnClickListener() {
              public void onClick(View v) {
                final LinearLayout actions = column();
                final Spinner choice = new Spinner(MainActivity.this);
                ArrayAdapter<String> options = new ArrayAdapter<String>(
                    MainActivity.this,
                    android.R.layout.simple_spinner_item,
                    new String[]{
                        "刷新日志", "导出脱敏 ZIP", "复制脱敏日志（当前筛选）", "标记测试现象", "清空本机日志", "内部健康监控（下次连接生效）"
                    });
                options.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
                choice.setAdapter(options);
                actions.addView(choice);
                dialogBuilder()
                    .setTitle("日志操作")
                    .setView(actions)
                    .setPositiveButton(
                        "执行",
                        new android.content.DialogInterface.OnClickListener() {
                          public void onClick(android.content.DialogInterface d, int w) {
                            switch (choice.getSelectedItemPosition()) {
                              case 0 :
                                reload.run();
                                break;
                              case 1 :
                                exportDiagnostics();
                                break;
                              case 2 :
                                Diagnostics.forClipboard(
                                    filter.getSelectedItemPosition(), keyword.getText().toString(),
                                    content -> {
                                      if (foreground && !disposed && dialog.isShowing())
                                        copyDiagnostics(content);
                                    },
                                    error -> {
                                      if (foreground && !disposed && dialog.isShowing())
                                        Toast.makeText(MainActivity.this, error, Toast.LENGTH_SHORT).show();
                                    });
                                break;
                              case 3 :
                                markDiagnostic(reload);
                                break;
                              case 4 :
                                confirmClearDiagnostics(reload);
                                break;
                              case 5 :
                                configureHealthMonitor();
                                break;
                              default :
                                break;
                            }
                          }
                        })
                    .setNegativeButton("取消", null)
                    .show();
              }
            });
    reload.run();
  }

  private void configureHealthMonitor() {
    final SharedPreferences settings = getSharedPreferences(MengVpnService.PREFS, MODE_PRIVATE);
    final android.widget.CheckBox enabled = new android.widget.CheckBox(this);
    enabled.setText("开启内部健康监控");
    enabled.setChecked(settings.getBoolean(HealthMonitor.PREF, false));
    dialogBuilder()
        .setTitle("内部健康监控")
        .setMessage("下次 VPN 连接生效。每 5 秒采集统计，监测生命周期、队列、H2 载体及帧长度；仅本地保存脱敏日志，不抓取业务内容。测试后建议关闭。")
        .setView(enabled)
        .setPositiveButton(
            "保存",
            new android.content.DialogInterface.OnClickListener() {
              public void onClick(android.content.DialogInterface d, int w) {
                settings.edit().putBoolean(HealthMonitor.PREF, enabled.isChecked()).apply();
                Toast.makeText(MainActivity.this, "下次 VPN 连接生效", Toast.LENGTH_SHORT).show();
              }
            })
        .setNegativeButton("取消", null)
        .show();
  }

  private void exportDiagnostics() {
    Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
    intent.addCategory(Intent.CATEGORY_OPENABLE);
    intent.setType("application/zip");
    intent.putExtra(
        Intent.EXTRA_TITLE, "MengLing-diagnostics-" + System.currentTimeMillis() + ".zip");
    try {
      startActivityForResult(intent, DIAGNOSTIC_EXPORT);
    } catch (RuntimeException e) {
      Toast.makeText(this, "无法打开导出选择器", Toast.LENGTH_SHORT).show();
    }
  }

  private void copyDiagnostics(String content) {
    ClipboardManager clipboard = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
    if (clipboard == null)
      return;
    ClipData clip = ClipData.newPlainText("梦灵脱敏诊断", content);
    if (android.os.Build.VERSION.SDK_INT >= 24) {
      android.os.PersistableBundle extras = new android.os.PersistableBundle();
      extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
      clip.getDescription().setExtras(extras);
    }
    clipboard.setPrimaryClip(clip);
    Toast.makeText(this, "诊断已复制", Toast.LENGTH_SHORT).show();
  }

  private void markDiagnostic(final Runnable reload) {
    final LinearLayout body = column();
    final Spinner event = new Spinner(this);
    final String[] marks = {
        "video_4k_stall", "image_missing", "web_slow", "connection_problem", "test_start", "test_end"
    };
    ArrayAdapter<String> types = new ArrayAdapter<String>(
        this,
        android.R.layout.simple_spinner_item,
        new String[]{"视频卡顿", "图片 / 图标失败", "网页缓慢", "断流 / 其他异常", "压测开始", "压测结束"});
    types.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
    event.setAdapter(types);
    body.addView(event);
    dialogBuilder()
        .setTitle("标记测试现象")
        .setMessage("标记是你的观察，不是程序自动判断。")
        .setView(body)
        .setPositiveButton(
            "记录",
            new android.content.DialogInterface.OnClickListener() {
              public void onClick(android.content.DialogInterface d, int w) {
                Diagnostics.event("test", "manual", marks[event.getSelectedItemPosition()], -1);
                reload.run();
              }
            })
        .setNegativeButton("取消", null)
        .show();
  }

  private void confirmClearDiagnostics(final Runnable reload) {
    dialogBuilder()
        .setTitle("清空本机诊断？")
        .setNegativeButton("取消", null)
        .setPositiveButton(
            "清空",
            new android.content.DialogInterface.OnClickListener() {
              public void onClick(android.content.DialogInterface d, int w) {
                Diagnostics.snapshot(
                    true,
                    new Diagnostics.Snapshot() {
                      public void ready(String result) {
                        if (!isFinishing() && !isDestroyed()) {
                          Toast.makeText(MainActivity.this, result, Toast.LENGTH_SHORT).show();
                          reload.run();
                        }
                      }
                    });
              }
            })
        .show();
  }

  private void chooseTheme() {
    if (inAppearance)
      return;
    if (drawerAnimator != null)
      drawerAnimator.cancel();
    opened = false;
    applyDrawerProgress(0f);
    appearance.stop();
    appearancePage = getLayoutInflater().inflate(R.layout.activity_appearance, null);
    final FrameLayout shell = findViewById(R.id.shell);
    shell.addView(appearancePage, new FrameLayout.LayoutParams(-1, -1));
    inAppearance = true;
    appearance.setSettingsVisible(true);
    shell.requestApplyInsets();
    root.setVisibility(View.INVISIBLE);
    drawer.setVisibility(View.INVISIBLE);
    final RadioGroup style = appearancePage.findViewById(R.id.appearance_style);
    final RadioGroup mode = appearancePage.findViewById(R.id.appearance_mode);
    final RadioGroup accent = appearancePage.findViewById(R.id.appearance_accent);
    final Switch wallpaperTone = appearancePage.findViewById(R.id.wallpaper_tone);
    wallpaperTone.setChecked(prefs.getBoolean("wallpaper_tone", true));
    final Switch blur = appearancePage.findViewById(R.id.appearance_blur);
    final Switch motion = appearancePage.findViewById(R.id.appearance_motion);
    selectOption(style, prefs.getInt("style", 0));
    selectOption(mode, prefs.getInt("theme", 0));
    selectOption(accent, prefs.getInt("accent", 0));
    blur.setChecked(blurEnabled);
    motion.setChecked(prefs.getBoolean("motion", true));
    final SeekBar opacity = appearancePage.findViewById(R.id.opacity);
    opacity.setMax(100);
    opacity.setProgress(prefs.getInt("opacity", 38));
    appearance.paint(appearancePage);
    final TextView opacityLabel = appearancePage.findViewById(R.id.opacity_label);
    opacityLabel.setText("界面透明度 " + opacity.getProgress() + "%");
    opacity.setOnSeekBarChangeListener(
        new SeekBar.OnSeekBarChangeListener() {
          @Override
          public void onProgressChanged(SeekBar bar, int value, boolean fromUser) {
            opacityLabel.setText("界面透明度 " + value + "%");
            if (fromUser) {
              appearance.previewOpacity(appearancePage, value);
            }
          }

          @Override
          public void onStartTrackingTouch(SeekBar bar) {
          }

          @Override
          public void onStopTrackingTouch(SeekBar bar) {
            prefs.edit().putInt("opacity", bar.getProgress()).apply();
          }
        });
    final SeekBar wallpaperOpacity = appearancePage.findViewById(R.id.wallpaper_opacity);
    final TextView wallpaperLabel = appearancePage.findViewById(R.id.wallpaper_opacity_label);
    wallpaperOpacity.setMax(100);
    wallpaperOpacity.setProgress(prefs.getInt("wallpaper_opacity", 35));
    wallpaperLabel.setText("背景图片透明度 " + wallpaperOpacity.getProgress() + "%");
    wallpaperOpacity.setOnSeekBarChangeListener(
        new SeekBar.OnSeekBarChangeListener() {
          public void onProgressChanged(SeekBar bar, int value, boolean fromUser) {
            wallpaperLabel.setText("背景图片透明度 " + value + "%");
            if (fromUser)
              appearance.previewWallpaperOpacity(value);
          }

          public void onStartTrackingTouch(SeekBar bar) {
          }

          public void onStopTrackingTouch(SeekBar bar) {
            prefs.edit().putInt("wallpaper_opacity", bar.getProgress()).apply();
          }
        });
    appearancePage
        .findViewById(R.id.appearance_apply)
        .setOnClickListener(
            new View.OnClickListener() {
              @Override
              public void onClick(View v) {
                prefs
                    .edit()
                    .putInt("style", selectedOption(style))
                    .putInt("theme", selectedOption(mode))
                    .putInt("accent", selectedOption(accent))
                    .putBoolean("blur", blur.isChecked())
                    .putBoolean("wallpaper_tone", wallpaperTone.isChecked())
                    .putBoolean("motion", motion.isChecked())
                    .putInt("opacity", opacity.getProgress())
                    .putInt("wallpaper_opacity", wallpaperOpacity.getProgress())
                    .apply();
                recreate();
              }
            });
    appearancePage
        .findViewById(R.id.appearance_back)
        .setOnClickListener(
            new View.OnClickListener() {
              @Override
              public void onClick(View v) {
                closeAppearance();
              }
            });
    appearance.bindPicker(appearancePage, R.id.pick_main, R.id.clear_main, 0);

    appearance.bindPicker(appearancePage, R.id.pick_avatar, R.id.clear_avatar, 2);
  }

  private void closeAppearance() {
    if (!inAppearance)
      return;
    ((FrameLayout) findViewById(R.id.shell)).removeView(appearancePage);
    appearancePage = null;
    inAppearance = false;
    appearance.setSettingsVisible(false);
    appearance.restoreHome();
    root.setVisibility(View.VISIBLE);
    appearance.start();
    slide(false);
  }

  private static final int VPN_REQUEST = 19109;
  private String dnsHost = "", routeRules = "block blocked.example";
  private int dnsPort = 443;
  private String pendingVpnNode, pendingVpnOrigin, pendingVpnAuthId;
  private boolean permissionPending;

  private void presetButton(
      LinearLayout box, String label, final EditText input, final String content) {
    Button b = new Button(this);
    b.setText(label);
    box.addView(b, new LinearLayout.LayoutParams(-1, -2));
    b.setOnClickListener(
        new View.OnClickListener() {
          public void onClick(View v) {
            input.setText(content);
          }
        });
  }

  private EditText numberField(LinearLayout box, String label, int value) {
    EditText e = field(box, label, String.valueOf(value), true);
    e.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);
    return e;
  }

  private void addRoutingRule(final EditText rules) {
    LinearLayout box = column();
    final Spinner action = new Spinner(this);
    final String[] labels = {"拦截 · block", "转发 · server", "直连 · direct"};
    final String[] actions = {"block", "server", "direct"};
    ArrayAdapter<String> choices = new ArrayAdapter<String>(this, android.R.layout.simple_spinner_item, labels);
    choices.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
    action.setAdapter(choices);
    box.addView(action);
    final EditText target = field(box, "匹配对象", "", true);
    target.setHint("geoip:cn / geosite:gfw / domain:example.org");
    final MengDialog d = dialogBuilder()
        .setTitle("新增规则")
        .setMessage("新规则置于列表首行，优先匹配。可在路由文本中继续调整顺序。")
        .setView(box)
        .setPositiveButton("添加", null)
        .setNegativeButton("取消", null)
        .show();
    d.getButton(-1)
        .setOnClickListener(
            new View.OnClickListener() {
              public void onClick(View v) {
                try {
                  String line = actions[action.getSelectedItemPosition()]
                      + " "
                      + target.getText().toString().trim();
                  String old = rules.getText().toString().trim();
                  String joined = line + (old.isEmpty() ? "" : "\n" + old);
                  Routing.validate(joined);
                  rules.setText(joined);
                  d.dismiss();
                } catch (Exception e) {
                  target.setError("请检查分组、正则支持和规则格式");
                }
              }
            });
  }

  private void showGeoGroups() {
    try {
      final String[] groups = GeoData.names();
      LinearLayout box = column();
      final EditText search = field(box, "搜索分组", "cn", true);
      final TextView result = new TextView(this);
      result.setTextSize(14);
      result.setTextIsSelectable(true);
      box.addView(result);
      final Runnable refresh = new Runnable() {
        public void run() {
          String q = search.getText().toString().trim().toLowerCase(java.util.Locale.ROOT);
          StringBuilder b = new StringBuilder();
          int hits = 0;
          for (String g : groups)
            if (g.contains(q)) {
              hits++;
              if (hits <= 60) {
                b.append(g);
                try {
                  if (GeoData.regex(g) > 0)
                    b.append("（含正则，暂不支持）");
                } catch (Exception e) {
                  b.append("（超出限制）");
                }
                b.append('\n');
              }
            }
          if (hits > 60)
            b.append("… 请缩小搜索范围\n");
          b.append("共 ").append(hits).append(" 个匹配");
          result.setText(b.toString());
        }
      };
      search.addTextChangedListener(
          new android.text.TextWatcher() {
            public void beforeTextChanged(CharSequence t, int s, int c, int a) {
            }

            public void onTextChanged(CharSequence t, int s, int before, int c) {
              refresh.run();
            }

            public void afterTextChanged(android.text.Editable e) {
            }
          });
      refresh.run();
      dialogBuilder()
          .setTitle("内置 GeoIP / GeoSite")
          .setView(box)
          .setPositiveButton("关闭", null)
          .show();
    } catch (Exception e) {
      Toast.makeText(MainActivity.this, "资源索引读取失败", Toast.LENGTH_LONG).show();
    }
  }

  private void bindRuleList(final EditText input, final LinearLayout list) {
    final Runnable refresh = new Runnable() {
      public void run() {
        list.removeAllViews();
        final String[] lines = input.getText().toString().split("\\r?\\n", -1);
        for (int i = 0; i < lines.length && i < 256; i++) {
          String line = lines[i].trim();
          if (line.isEmpty() || line.startsWith("#"))
            continue;
          final int index = i;
          LinearLayout row = new LinearLayout(MainActivity.this);
          row.setGravity(Gravity.CENTER_VERTICAL);
          TextView title = new TextView(MainActivity.this);
          title.setText(
              (i + 1)
                  + " · "
                  + line.replaceFirst("^direct ", "直连 ")
                      .replaceFirst("^server ", "中转 ")
                      .replaceFirst("^block ", "拦截 "));
          title.setTextColor(
              line.startsWith("direct ")
                  ? 0xff209b77
                  : line.startsWith("block ") ? 0xffc85b70 : 0xff5976d9);
          row.addView(title, new LinearLayout.LayoutParams(0, -2, 1));
          title.setOnClickListener(
              new View.OnClickListener() {
                public void onClick(View v) {
                  final EditText field = new EditText(MainActivity.this);
                  field.setText(lines[index]);
                  final MengDialog d = dialogBuilder()
                      .setTitle("编辑规则")
                      .setView(field)
                      .setPositiveButton("确定", null)
                      .setNegativeButton("取消", null)
                      .show();
                  d.getButton(-1)
                      .setOnClickListener(
                          new View.OnClickListener() {
                            public void onClick(View v) {
                              String text = field.getText().toString().trim();
                              if (text.isEmpty()
                                  || text.contains("\n")
                                  || text.contains("\r")) {
                                field.setError("请输入单条规则");
                                return;
                              }
                              String old = lines[index];
                              lines[index] = text;
                              String joined = android.text.TextUtils.join("\n", lines);
                              try {
                                Routing.validate(joined);
                                input.setText(joined);
                                d.dismiss();
                              } catch (Exception e) {
                                lines[index] = old;
                                field.setError("规则无效");
                              }
                            }
                          });
                }
              });
          for (int k = 0; k < 3; k++) {
            final int op = k;
            Button b = new Button(MainActivity.this);
            b.setText(k == 0 ? "↑" : k == 1 ? "↓" : "×");
            b.setMinWidth(0);
            b.setMinimumWidth(0);
            row.addView(b, new LinearLayout.LayoutParams(dp(44), dp(48)));
            b.setEnabled(k == 2 || (k == 0 ? i > 0 : i < lines.length - 1));
            b.setOnClickListener(
                new View.OnClickListener() {
                  public void onClick(View v) {
                    if (op == 2) {
                      lines[index] = "";
                    } else {
                      int j = index + (op == 0 ? -1 : 1);
                      String tmp = lines[j];
                      lines[j] = lines[index];
                      lines[index] = tmp;
                    }
                    input.setText(android.text.TextUtils.join("\n", lines));
                  }
                });
          }
          list.addView(row);
        }
      }
    };
    input.addTextChangedListener(
        new android.text.TextWatcher() {
          public void beforeTextChanged(CharSequence s, int a, int c, int f) {
          }

          public void onTextChanged(CharSequence s, int a, int b, int c) {
            refresh.run();
          }

          public void afterTextChanged(android.text.Editable e) {
          }
        });
    refresh.run();
  }

  private static final int ROUTE_IMPORT = 19111;
  private java.lang.ref.WeakReference<EditText> importEditor;

  private void importRoutes(final android.net.Uri uri) {
    final EditText editor = importEditor == null ? null : importEditor.get();
    importEditor = null;
    if (editor == null || uri == null || !"content".equals(uri.getScheme()))
      return;
    final String original = editor.getText().toString();
    new Thread(
        new Runnable() {
          public void run() {
            try (java.io.InputStream input = getContentResolver().openInputStream(uri)) {
              final String rules = Routing.readRules(input);
              runOnUiThread(
                  new Runnable() {
                    public void run() {
                      if (isDestroyed() || isFinishing() || !editor.isAttachedToWindow())
                        return;
                      if (!original.equals(editor.getText().toString())) {
                        editor.setError("编辑内容已变化，请重新导入");
                        return;
                      }
                      editor.setText(rules);
                      Toast.makeText(MainActivity.this, "已载入规则草稿，检查后保存，重连生效", Toast.LENGTH_LONG)
                          .show();
                    }
                  });
            } catch (Exception invalid) {
              runOnUiThread(
                  new Runnable() {
                    public void run() {
                      if (!isDestroyed() && !isFinishing() && editor.isAttachedToWindow())
                        editor.setError("导入失败，请检查 UTF-8 文本、规则格式和分组，原规则未变");
                    }
                  });
            }
          }
        },
        "ML-RuleImport")
        .start();
  }

  private final class RouteProgress implements GeoDownload.Progress {
    final TextView status;
    final ProgressBar bar;

    RouteProgress(LinearLayout box, TextView status) {
      this.status = status;
      bar = new ProgressBar(MainActivity.this, null, android.R.attr.progressBarStyleHorizontal);
      bar.setMax(1000);
      ColorStateList tint = ColorStateList.valueOf(appearance.nodeStatusColor());
      bar.setProgressTintList(tint);
      bar.setIndeterminateTintList(tint);
      bar.setVisibility(View.GONE);
      box.addView(bar, ViewGroup.LayoutParams.MATCH_PARENT, dp(16));
    }

    void start() {
      bar.setIndeterminate(true);
      bar.setVisibility(View.VISIBLE);
    }

    private long baseline;
    private int offset;
    private boolean awaitingBody;
    private String previous;
    private String detail = "";

    private long nextNetworkCheck;
    private String networkName = "当前网络";

    private String networkLabel() {
      try {
        android.net.ConnectivityManager cm = getSystemService(android.net.ConnectivityManager.class);
        if (cm == null) return "当前网络";
        android.net.NetworkCapabilities caps = cm.getNetworkCapabilities(cm.getActiveNetwork());
        if (caps == null) return "未联网";
        if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)) return "VPN";
        if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI)) return "Wi-Fi";
        if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR)) return "移动网络";
      } catch (SecurityException ignored) {}
      return "当前网络";
    }

    public void show(final String stage, final int bytes, final long length) {
      final Thread owner = Thread.currentThread();
      final long now = System.nanoTime();
      if (now >= nextNetworkCheck || length == 0) {
        networkName = networkLabel();
        nextNetworkCheck = now + 1000000000L;
      }
      final String network = networkName;
      runOnUiThread(new Runnable() {
        public void run() {
          if (disposed || isFinishing() || isDestroyed() || owner != routeWorker
              || !bar.isAttachedToWindow()) return;
          if (!stage.equals(previous) || length == 0 || bytes < offset || awaitingBody) {
            awaitingBody = length == 0;
            baseline = now;
            offset = bytes;
            previous = stage;
          }
          bar.setIndeterminate(length <= 0);
          String info = "";
          if (length > 0) {
            int percent = (int) Math.min(1000L, bytes * 1000L / length);
            bar.setProgress(percent);
            info = String.format(java.util.Locale.ROOT, "\n%.1f%%   %.2f / %.2f MB",
                percent / 10.0, bytes / 1000000.0, length / 1000000.0);
          } else if (bytes > 0) {
            info = String.format(java.util.Locale.ROOT, "\n已下载 %.2f MB", bytes / 1000000.0);
          }
          double seconds = (now - baseline) / 1.0e9;
          if (seconds >= 0.5 && bytes > offset) {
            double rate = (bytes - offset) / seconds;
            info += String.format(java.util.Locale.ROOT, "\n%.2f MB/s", rate / 1000000.0);
            if (length > bytes) info += "  ·  预计剩余 " + (long) Math.ceil((length - bytes) / rate) + " 秒";
          }
          detail = stage + info + "\n" + network;
          status.setText(detail);
        }
      });
    }
  }

  private void routeFailure(final Node node, final String origin, final String authId,
      final String reason, final String detail) {
    dialogBuilder().setTitle("路由数据库下载失败").setMessage(reason + "。未启动 VPN。")
        .setNegativeButton("取消", null)
        .setNeutralButton("查看详情", new android.content.DialogInterface.OnClickListener() {
          public void onClick(android.content.DialogInterface dialog, int which) {
            dialogBuilder().setTitle("下载详情").setMessage(reason + "\n" + detail)
                .setPositiveButton("返回", new android.content.DialogInterface.OnClickListener() {
                  public void onClick(android.content.DialogInterface d, int button) {
                    routeFailure(node, origin, authId, reason, detail);
                  }
                }).show();
          }
        })
        .setPositiveButton("重新下载", new android.content.DialogInterface.OnClickListener() {
          public void onClick(android.content.DialogInterface dialog, int which) {
            prepareRoutes(node, origin, authId, true);
          }
        }).show();
  }

  private static final int PICK_GEOIP = 19112, PICK_GEOSITE = 19113;
  private android.net.Uri pendingGeoIp;

  private void pickGeo(int request) {
    Intent picker = new Intent(Intent.ACTION_OPEN_DOCUMENT)
        .addCategory(Intent.CATEGORY_OPENABLE).setType("*/*")
        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
    try {
      startActivityForResult(picker, request);
    } catch (RuntimeException unavailable) {
      pendingGeoIp = null;
      Toast.makeText(this, "无法打开系统文件选择器", Toast.LENGTH_LONG).show();
    }
  }

  private void beginGeoImport() {
    pendingGeoIp = null;
    dialogBuilder().setTitle("导入本地数据库")
        .setMessage("请选择同一版本的两个 V2Ray 数据文件。先选 GeoIP，再选 GeoSite。只在本机读取，验证通过后关闭自动更新。")
        .setNegativeButton("取消", null)
        .setPositiveButton("选择 GeoIP", new android.content.DialogInterface.OnClickListener() {
          public void onClick(android.content.DialogInterface d, int which) {
            pickGeo(PICK_GEOIP);
          }
        }).show();
  }

  private void geoPicked(int request, int result, Intent data) {
    final android.net.Uri uri = data == null ? null : data.getData();
    if (result != RESULT_OK || uri == null || !"content".equals(uri.getScheme())) {
      pendingGeoIp = null;
      return;
    }
    if (request == PICK_GEOIP) {
      pendingGeoIp = uri;
      dialogBuilder().setTitle("已选择 GeoIP").setMessage("接下来请选择配套的 GeoSite 文件。")
          .setNegativeButton("取消", null)
          .setPositiveButton("选择 GeoSite", new android.content.DialogInterface.OnClickListener() {
            public void onClick(android.content.DialogInterface d, int which) {
              pickGeo(PICK_GEOSITE);
            }
          }).show();
      return;
    }
    android.net.Uri first = pendingGeoIp;
    pendingGeoIp = null;
    if (first == null || first.equals(uri)) {
      Toast.makeText(this, "请重新选择两个不同的文件", Toast.LENGTH_LONG).show();
      return;
    }
    showGeoSettings(new android.net.Uri[]{first, uri});
  }

  private void selectGeoSource() {
    final GeoOrigin origin = GeoOrigin.get(this);
    final LinearLayout box = column();
    final RadioGroup group = new RadioGroup(this);
    group.setOrientation(LinearLayout.VERTICAL);
    box.addView(group);
    for (int i = 0; i <= GeoOrigin.CUSTOM; i++) {
      RadioButton item = new RadioButton(this);
      item.setId(View.generateViewId());
      item.setText(GeoOrigin.NAMES[i]);
      item.setMinHeight(dp(52));
      item.setPadding(dp(10), dp(8), dp(6), dp(8));
      group.addView(item);
      if (i == origin.id) group.check(item.getId());
    }
    final LinearLayout details = column();
    details.setPadding(0, 0, 0, 0);
    box.addView(details);
    final EditText[] fields = {
        field(details, "GeoIP 直链", origin.urls[0], true),
        field(details, "GeoSite 直链", origin.urls[1], true),
        field(details, "GeoIP SHA-256（可选）", origin.sums[0], true),
        field(details, "GeoSite SHA-256（可选）", origin.sums[1], true)
    };
    settingNote(details, "仅使用可信来源", "地址保存在本机，请勿填写含私密令牌的链接。仅支持公网 HTTPS 443。未填写摘要时无法独立核对文件。");
    details.setVisibility(origin.id == GeoOrigin.CUSTOM ? View.VISIBLE : View.GONE);
    group.setOnCheckedChangeListener(new RadioGroup.OnCheckedChangeListener() {
      public void onCheckedChanged(RadioGroup g, int id) {
        details.setVisibility(g.indexOfChild(g.findViewById(id)) == GeoOrigin.CUSTOM ? View.VISIBLE : View.GONE);
      }
    });
    settingNote(box, "更换来源会关闭自动更新", "保存后点「检查并更新」才会下载。新库缺少当前规则所需分组时会保留旧库。");
    final Button save = new Button(this);
    save.setText("保存来源");
    box.addView(save);
    final MengDialog dialog = dialogBuilder().setTitle("Geo 文件来源").setView(box)
        .setNegativeButton("取消", null).create();
    save.setOnClickListener(new View.OnClickListener() {
      public void onClick(View v) {
        int id = group.indexOfChild(group.findViewById(group.getCheckedRadioButtonId()));
        String[] values = new String[4];
        for (int i = 0; i < fields.length; i++) values[i] = fields[i].getText().toString();
        try {
          GeoOrigin.choose(MainActivity.this, id, values);
          dialog.dismiss();
          showGeoSettings();
        } catch (java.io.IOException error) {
          Toast.makeText(MainActivity.this, GeoRelease.failure(error), Toast.LENGTH_LONG).show();
        }
      }
    });
    dialog.show();
  }

  private void showGeoSettings() {
    showGeoSettings(null);
  }

  private void showGeoSettings(final android.net.Uri[] pair) {
    final LinearLayout box = column();
    final Button source = new Button(this);
    source.setAllCaps(false);
    source.setText("Geo 文件来源\n" + GeoOrigin.NAMES[GeoOrigin.get(this).id]);
    box.addView(source);
    settingNote(box, "优先使用本地数据", "更换来源不会替换现有文件。更新和导入通过校验后，下次连接生效。");
    final TextView status = text(GeoDownload.summary(this), 14, appearance.nodeStatusColor(), true);
    box.addView(status);
    final RouteProgress meter = new RouteProgress(box, status);
    final Switch automatic = vpnSwitch(box, "每天自动更新 · 仅非计费网络",
        GeoDownload.prefs(this).getBoolean("auto", false));
    automatic.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
      public void onCheckedChanged(CompoundButton button, boolean enabled) {
        if (enabled == GeoDownload.prefs(MainActivity.this).getBoolean("auto", false)) return;
        if (!GeoUpdateJob.enable(MainActivity.this, enabled)) {
          button.setChecked(false);
          Toast.makeText(MainActivity.this, "无法安排后台更新，已关闭", Toast.LENGTH_LONG).show();
        }
      }
    });
    final Button update = new Button(this);
    update.setText("检查并更新");
    box.addView(update);
    final Button cancelUpdate = new Button(this);
    cancelUpdate.setText("取消下载");
    cancelUpdate.setVisibility(View.GONE);
    cancelUpdate.setOnClickListener(new View.OnClickListener() {
      public void onClick(View v) {
        cancelUpdate.setEnabled(false);
        status.setText("正在取消…");
        GeoDownload.cancel(routeWorker);
      }
    });
    box.addView(cancelUpdate);
    final Button local = new Button(this);
    local.setText("从本地导入");
    box.addView(local);
    final Button builtin = new Button(this);
    builtin.setText("恢复 APK 内置版本");
    box.addView(builtin);
    final Button rollback = new Button(this);
    rollback.setText("回滚到上一版");
    rollback.setEnabled(GeoDownload.prefs(this).contains("previous"));
    box.addView(rollback);
    final MengDialog dialog = dialogBuilder().setTitle("路由数据库").setView(box)
        .setNegativeButton("关闭", null).create();
    final View.OnClickListener action = new View.OnClickListener() {
      public void onClick(View v) {
        if (routeWorker != null) {
          Toast.makeText(MainActivity.this, "正在处理路由数据库", Toast.LENGTH_SHORT).show();
          return;
        }
        if (v == source || v == local) {
          dialog.dismiss();
          if (v == source) selectGeoSource();
          else beginGeoImport();
          return;
        }
        final boolean assets = v == builtin;
        final boolean restore = v == rollback || assets;
        final boolean importing = v == null;
        local.setEnabled(false);
        source.setEnabled(false);
        builtin.setEnabled(false);
        final Context app = getApplicationContext();
        final String rules = Routing.savedRules(prefs);
        status.setText(importing ? "正在准备导入…" : "正在校验数据库…");
        meter.start();
        cancelUpdate.setText(importing ? "取消导入" : "取消下载");
        cancelUpdate.setEnabled(true);
        cancelUpdate.setVisibility(restore ? View.GONE : View.VISIBLE);
        update.setEnabled(false);
        rollback.setEnabled(false);
        automatic.setEnabled(false);
        routeWorker = new Thread(new Runnable() {
          public void run() {
            final Thread owner = Thread.currentThread();
            String message;
            try {
              if (importing) {
                message = GeoDownload.importFiles(app, rules, pair, meter);
              } else if (restore) {
                message = assets ? GeoDownload.restoreBundled(app, rules) : GeoDownload.rollback(app, rules);
                if (!GeoDownload.prefs(app).getBoolean("auto", false)) GeoUpdateJob.enable(app, false);
              } else {
                message = GeoDownload.update(app, rules, false, meter);
              }
            } catch (Exception error) {
              message = restore ? "所选版本不可用，已保留当前版本" : GeoRelease.failure(error);
              if (importing && "geo_cancelled".equals(error.getMessage())) message = "已取消导入";
              if (restore) Diagnostics.event("vpn", "route_preflight", "rollback_failed", -1);
            }
            final String result = message;
            runOnUiThread(new Runnable() {
              public void run() {
                if (owner != routeWorker) return;
                routeWorker = null;
                if (disposed || isFinishing() || isDestroyed()) return;
                if (!dialog.isShowing()) {
                  if (foreground) Toast.makeText(MainActivity.this, result, Toast.LENGTH_LONG).show();
                  return;
                }
                cancelUpdate.setVisibility(View.GONE);
                meter.bar.setVisibility(View.GONE);
                status.setText(result + "\n" + GeoDownload.summary(app));
                automatic.setChecked(GeoDownload.prefs(app).getBoolean("auto", false));
                local.setEnabled(true);
                source.setEnabled(true);
                builtin.setEnabled(true);
                automatic.setEnabled(true);
                update.setEnabled(true);
                rollback.setEnabled(GeoDownload.prefs(app).contains("previous"));
              }
            });
          }
        }, "ml-geo-manual");
        routeWorker.start();
      }
    };
    update.setOnClickListener(action);
    rollback.setOnClickListener(action);
    source.setOnClickListener(action);
    local.setOnClickListener(action);
    builtin.setOnClickListener(action);
    dialog.show();
    if (pair != null) action.onClick(null);
  }

  private void networkSettings(final boolean routing) {
    final android.content.SharedPreferences vp = getSharedPreferences(MengVpnService.PREFS, MODE_PRIVATE);
    LinearLayout box = column();
    if (routing) {
      Button database = new Button(this);
      database.setText("路由数据库 · 来源与导入");
      box.addView(database);
      database.setOnClickListener(new View.OnClickListener() {
        public void onClick(View view) { showGeoSettings(); }
      });
      settingNote(
          box,
          "WebRTC 防护 · 默认开启",
          "优先拦截 STUN、TURN 常用域名、端口和可识别握手。语音、视频、游戏可能受影响。不能禁用浏览器 API 或识别所有加密流量。");
      settingNote(box, "规则优先级", "从上到下匹配；蓝色中转、绿色直连、红色拦截。未命中默认中转。");
      final EditText value = field(box, "高级规则文本", routeRules, true);
      value.setSingleLine(false);
      value.setMaxLines(10);
      value.setMinLines(4);
      value.setGravity(Gravity.TOP | Gravity.START);
      value.setHint("block geoip:private\nblock geosite:category-ads-all\nserver all");
      presetButton(box, "预设 · 中国 IP 直连，Google 优先中转", value, Routing.DEFAULT_RULES);
      presetButton(box, "预设 · 全局转发", value, "server all");
      presetButton(box, "预设 · 拦截私网", value, "block geoip-cn:private\nserver all");
      presetButton(
          box,
          "预设 · 拦截广告 + 私网",
          value,
          "block geoip-cn:private\nblock geosite:category-ads-all\nserver all");
      final LinearLayout ruleList = column();
      ruleList.setPadding(0, 0, 0, 0);
      box.addView(ruleList);
      bindRuleList(value, ruleList);
      Button addRule = new Button(this);
      addRule.setText("新增规则");
      box.addView(addRule);
      addRule.setOnClickListener(
          new View.OnClickListener() {
            public void onClick(View v) {
              addRoutingRule(value);
            }
          });
      Button file = new Button(this);
      file.setText("导入规则草稿 · UTF-8 文本");
      box.addView(file);
      file.setOnClickListener(
          new View.OnClickListener() {
            public void onClick(View v) {
              importEditor = new java.lang.ref.WeakReference<EditText>(value);
              try {
                startActivityForResult(
                    new Intent(Intent.ACTION_OPEN_DOCUMENT)
                        .addCategory(Intent.CATEGORY_OPENABLE)
                        .setType("*/*"),
                    ROUTE_IMPORT);
              } catch (android.content.ActivityNotFoundException e) {
                importEditor = null;
                value.setError("未找到文件选择器");
              }
            }
          });
      settingNote(box, "中转出口 IP 查询", "客户端经中转访问所选 HTTPS 查询站。自动模式先试 ipify，再试 AWS。关闭后不发送查询。");
      final Spinner egress = new Spinner(this);
      egress.setAdapter(
          new ArrayAdapter<String>(
              this,
              android.R.layout.simple_spinner_dropdown_item,
              new String[]{"自动选择", "仅 ipify", "仅 AWS", "关闭查询"}));
      egress.setSelection(Math.max(0, Math.min(3, vp.getInt(MengVpnService.EGRESS_MODE, 0))));
      box.addView(egress);
      final Switch sniff = vpnSwitch(box, "识别 HTTP Host / TLS SNI", vp.getBoolean("sniffing", true));
      final Switch routeOnly = vpnSwitch(box, "仅用于路由，保留原始目标", vp.getBoolean("routeOnly", true));
      final Switch quicHint = vpnSwitch(box, "QUIC v1 域名检查（实验）", vp.getBoolean("quicHint", false));
      settingNote(
          box,
          "域名策略 · TCP / UDP",
          "关闭仅用于路由后，只有首包域名和当前 DNS 绑定一致的 TCP 连接才可重新解析。QUIC 仅补充拦截。显式 all 会结束第一轮匹配。");
      final Spinner strategy = new Spinner(this);
      final String[] help = {
          "AsIs · 不为路由额外解析，保留安全复核。",
          "IPIfNonMatch · 首轮无规则命中才按 IP 复查。",
          "IPOnDemand · 按顺序匹配域名与 IP，前面的 IP 规则可优先。"
      };
      final TextView hint = new TextView(this);
      hint.setPadding(0, dp(6), 0, dp(10));
      strategy.setOnItemSelectedListener(
          new AdapterView.OnItemSelectedListener() {
            public void onItemSelected(AdapterView<?> parent, View v, int position, long id) {
              hint.setText(help[position]);
            }

            public void onNothingSelected(AdapterView<?> parent) {
            }
          });

      strategy.setAdapter(
          new ArrayAdapter<String>(
              this,
              android.R.layout.simple_spinner_dropdown_item,
              new String[]{"AsIs", "IPIfNonMatch", "IPOnDemand"}));
      strategy.setSelection(Math.max(0, Math.min(2, vp.getInt("domainStrategy", 0))));
      box.addView(strategy);
      box.addView(hint);
      Button resources = new Button(this);
      resources.setText("搜索内置资源分组");
      box.addView(resources);
      resources.setOnClickListener(
          new View.OnClickListener() {
            public void onClick(View v) {
              showGeoGroups();
            }
          });
      final MengDialog d = dialogBuilder()
          .setTitle("路由设置")
          .setMessage(
              "server / block / direct +"
                  + " IP、CIDR、域名、full:域名、domain:域名、port=端口、geoip:分组、geoip-cn:分组、geosite:分组 或"
                  + " all。默认 server。含正则的 GeoSite 分组暂拒绝保存；域名规则依赖首包和 DNS 关联，不保证识别已缓存"
                  + " IP。可加协议前缀，如 block udp@port=443、server tcp@domain:example.org、block"
                  + " dns@domain:example.org；IP 直连通过受保护的本地套接字；DNS 域名关联可收紧共享 IP"
                  + " 的路由，不能可靠还原原始域名。保存后重连生效。")
          .setView(box)
          .setPositiveButton("保存", null)
          .setNegativeButton("取消", null)
          .show();
      d.getButton(-1)
          .setOnClickListener(
              new View.OnClickListener() {
                public void onClick(View v) {
                  try {
                    String text = value.getText().toString().trim();
                    Routing.validate(text);
                    routeRules = Routing.effectiveRules(text);
                    vp.edit()
                        .putBoolean("sniffing", sniff.isChecked())
                        .putBoolean("routeOnly", routeOnly.isChecked())
                        .putBoolean("quicHint", quicHint.isChecked())
                        .putInt("domainStrategy", strategy.getSelectedItemPosition())
                        .putInt(MengVpnService.EGRESS_MODE, egress.getSelectedItemPosition())
                        .apply();
                    prefs.edit().putString(Routing.RULES_KEY, text).apply();
                    d.dismiss();
                    Toast.makeText(MainActivity.this, "已保存，重连生效", Toast.LENGTH_SHORT).show();
                  } catch (Exception bad) {
                    value.setError("规则无效、分组不存在/含正则，或超过资源限制");
                  }
                }
              });
      return;
    }
    settingNote(
        box,
        "境内 / 直连 DNS",
        "通过本机加密 DoH 解析；默认阿里 DNS。直连域名不发送给 VPS；本地规则与服务端静态封禁策略仍生效。未知域名使用境外加密 DNS。");
    final EditText domestic = field(box, "境内 DoH 地址", vp.getString(DnsProfile.LOCAL, DnsProfile.DEFAULT_LOCAL), true);
    settingNote(box, "境外 / 中转 DNS", "只有一侧配置时使用该侧。两侧均未指定时，须双端允许系统回退，否则解析失败。不会在手机本地解析境外域名。");
    final EditText remote = field(
        box,
        "境外 DNS（IP / DoH / DoT，可选）",
        vp.getString(DnsProfile.REMOTE, DnsProfile.DEFAULT_REMOTE),
        true);
    remote.setHint("默认 Cloudflare，清空后优先使用服务端配置");
    final Switch compareDns = vpnSwitch(box, "比较两侧 DNS 结果", vp.getBoolean(DnsProfile.COMPARE, true));
    settingNote(box, null, "开启时可并行查询并后台比较。关闭时先使用服务端配置，失败后才尝试客户端配置。");
    final Switch systemNodeDns = vpnSwitch(box, "节点地址允许系统解析", vp.getBoolean(MengVpnService.NODE_SYSTEM_DNS, false));
    settingNote(box, null, "仅用于梦灵节点域名；默认关闭，开启可能暴露节点域名。业务 DNS 不受此开关影响。");
    final Switch systemBusinessDns = vpnSwitch(box, "中转 DNS 允许系统回退", vp.getBoolean(MengVpnService.BUSINESS_SYSTEM_DNS, false));
    settingNote(box, null, "双端允许且解析器均未配置或全部失败时使用 VPS 系统 DNS。系统 DNS 可能明文查询。境内直连 DNS 失败不会向 VPS 回退。");
    final Switch auditDirect = vpnSwitch(box, "直连目标服务端审计", vp.getBoolean(MengVpnService.DIRECT_AUDIT, false));
    settingNote(box, null, "默认关闭；开启将直连目标 IP、端口及已知域名发送给 VPS 复核，存在隐私代价。关闭仍使用本地规则与服务端静态封禁策略。");
    final Switch advanced = vpnSwitch(box, "显示高级 DNS 参数", false);
    final LinearLayout extra = column();
    extra.setPadding(0, 0, 0, 0);
    box.addView(extra);
    settingNote(extra, "VPN DNS 接管", "这是 VPN 内部 DNS 接管地址（默认 1.1.1.1），不再决定服务端实际解析器。");
    final EditText resolver = field(
        extra, "VPN DNS 接管 IPv4", vp.getString(VpnSettings.DNS, VpnSettings.DEFAULT_DNS), true);
    settingNote(extra, "引导地址", "自定义 DoH 或节点域名需要时填写，每行 域名=IP,IP；仅接受公网数字地址，TLS 仍验证域名。指定本地 DoH 域名地址后，仅使用指定地址，不再回退到内置 DoT。");
    final EditText hosts = field(extra, "DNS Hosts", vp.getString(DnsProfile.HOSTS, ""), true);
    hosts.setSingleLine(false);
    hosts.setInputType(
        android.text.InputType.TYPE_CLASS_TEXT
            | android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE
            | android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
    hosts.setMinLines(2);
    hosts.setMaxLines(5);
    settingNote(extra, "独立诊断查询", "可选；连接成功后单独检查指定目标的解析及路由。留空不运行，不影响普通业务。");
    final EditText value = field(extra, "测试域名 / IP", dnsHost, true);
    final EditText port = numberField(extra, "测试目标端口", dnsPort);
    advancedSection(advanced, extra);
    final MengDialog d = dialogBuilder()
        .setTitle("DNS 设置")
        .setMessage("普通用户保留默认即可。修改后重新连接生效。")
        .setView(box)
        .setPositiveButton("保存", null)
        .setNegativeButton("取消", null)
        .show();
    d.getButton(-1)
        .setOnClickListener(
            new View.OnClickListener() {
              public void onClick(View v) {
                try {
                  String dns = resolver.getText().toString().trim();
                  if (!VpnPolicy.publicIPv4(VpnPacket.ipv4(dns))) {
                    advanced.setChecked(true);
                    resolver.setError("请输入公网 IPv4");
                    return;
                  }
                  String text = value.getText().toString().trim();
                  int n = Integer.parseInt(port.getText().toString());
                  if (n < 1 || n > 65535) {
                    advanced.setChecked(true);
                    port.setError("端口范围 1–65535");
                    return;
                  }
                  if (!text.isEmpty() && !Routing.valid(text)) {
                    advanced.setChecked(true);
                    value.setError("请输入域名或 IP");
                    return;
                  }
                  DnsProfile profile;
                  try {
                    profile = new DnsProfile(
                        domestic.getText().toString().trim(), hosts.getText().toString());
                  } catch (Exception invalid) {
                    advanced.setChecked(true);
                    domestic.setError("HTTPS /dns-query 或 DNS Hosts 格式无效");
                    return;
                  }
                  String remoteUrl = remote.getText().toString().trim();
                  if (!remoteUrl.isEmpty())
                    try {
                      remoteUrl = DnsProfile.remoteSpec(remoteUrl);
                    } catch (Exception invalid) {
                      advanced.setChecked(true);
                      remote.setError("请输入有效公网 IPv4、DoH URL 或 DoT 域名");
                      return;
                    }
                  vp.edit()
                      .putString(VpnSettings.DNS, dns)
                      .putString(DnsProfile.REMOTE, remoteUrl)
                      .putBoolean(DnsProfile.COMPARE, compareDns.isChecked())
                      .putString(DnsProfile.LOCAL, profile.url)
                      .putString(DnsProfile.HOSTS, hosts.getText().toString())
                      .putBoolean(MengVpnService.NODE_SYSTEM_DNS, systemNodeDns.isChecked())
                      .putBoolean(MengVpnService.BUSINESS_SYSTEM_DNS, systemBusinessDns.isChecked())
                      .putBoolean(MengVpnService.DIRECT_AUDIT, auditDirect.isChecked())
                      .apply();
                  dnsHost = text;
                  dnsPort = n;
                  prefs
                      .edit()
                      .putString("diag_dns_host_v20", text)
                      .putInt("diag_dns_port_v20", n)
                      .apply();
                  d.dismiss();
                  Toast.makeText(MainActivity.this, "已保存，重连生效", Toast.LENGTH_SHORT).show();
                } catch (Exception e) {
                  advanced.setChecked(true);
                  resolver.setError("请检查 DNS IPv4 和端口格式");
                }
              }
            });
  }

  private void settingNote(LinearLayout box, String heading, String message) {
    if (heading != null) {
      TextView h = text(heading, 15, appearance.nodeStatusColor(), true);
      h.setPadding(0, dp(12), 0, dp(4));
      box.addView(h);
    }
    TextView info = text(message, 13, appearance.nodeStatusColor(), false);
    info.setPadding(0, dp(4), 0, dp(8));
    box.addView(info);
  }

  private void advancedSection(Switch toggle, final LinearLayout content) {
    content.setVisibility(toggle.isChecked() ? View.VISIBLE : View.GONE);
    toggle.setOnCheckedChangeListener(
        new android.widget.CompoundButton.OnCheckedChangeListener() {
          public void onCheckedChanged(android.widget.CompoundButton b, boolean checked) {
            content.setVisibility(checked ? View.VISIBLE : View.GONE);
          }
        });
  }

  private Switch vpnSwitch(LinearLayout box, String title, boolean checked) {
    Switch s = new Switch(this);
    s.setText(title);
    s.setChecked(checked);
    s.setPadding(0, dp(8), 0, dp(8));
    box.addView(s);
    return s;
  }

  private void vpnPrompt() {
    final android.content.SharedPreferences vpnPrefs = getSharedPreferences(MengVpnService.PREFS, MODE_PRIVATE);
    LinearLayout box = column();
    settingNote(
        box,
        "安全接管",
        "VPN 全量接管 IPv4/IPv6 后按路由规则决定转发、直连和拦截。断线时保留 TUN 阻断；系统的始终开启 VPN / 禁止无 VPN 连接可补充进程退出后的防泄露。");
    final Switch v6 = vpnSwitch(box, "IPv6 转发", vpnPrefs.getBoolean(VpnSettings.IPV6, false));
    settingNote(box, null, "双端及底层网络具备 IPv6 能力才启用；不可用时不放行 IPv6 业务。");
    final Switch udpCompat = vpnSwitch(box, "强制使用 H2 中转 UDP", vpnPrefs.getBoolean(VpnSettings.H2_UDP, false));
    final Switch udpRelay = vpnSwitch(box, "UDP 转发", vpnPrefs.getBoolean(VpnSettings.UDP_RELAY, false));
    settingNote(
        box, null, "默认优先 H3。环境不支持、初始化失败或 QUIC 无响应时自动回退至 H2，首页显示原因。证书或身份校验失败时阻止该请求。设置在重连后生效。");
    final Switch dualH3 = vpnSwitch(box, "H3 多连接实验", vpnPrefs.getBoolean(VpnSettings.DUAL_H3, false));
    settingNote(box, null, "用于 UDP 中转。关闭时使用单连接。开启后可选固定双连接对照或动态模式，强制 H2 时无效。");
    final Switch adaptiveH3 = vpnSwitch(box, "H3 动态扩缩容实验",
        vpnPrefs.getBoolean(VpnSettings.ADAPTIVE_H3, false));
    adaptiveH3.setEnabled(dualH3.isChecked());
    dualH3.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
      public void onCheckedChanged(CompoundButton button, boolean checked) {
        adaptiveH3.setEnabled(checked);
        if (!checked) adaptiveH3.setChecked(false);
      }
    });
    settingNote(box, null, "按设备资源和服务端压力逐条扩容，观察传输收益，低负载时逐条排空。关闭本项可对照固定双连接。保存并重连生效。");
    final Switch ats = vpnSwitch(box, "ATS 自适应调度", vpnPrefs.getBoolean(VpnSettings.ATS, false));
    settingNote(box, null, "根据负载和流控调整批处理，减少小包开销和拥塞；不改变认证或加密。");
    final Switch ppl = vpnSwitch(box, "PPL 协议帧随机填充", vpnPrefs.getBoolean(VpnSettings.PPL, true));
    settingNote(box, null, "增加有限随机填充以改变内部帧长度，消耗额外带宽；不等于匿名或额外加密。需双端支持。");
    final EditText targetUp = numberField(box, "中转上传目标 Mbps（0 自动）", vpnPrefs.getInt(VpnSettings.TARGET_UP, 0));
    final EditText targetDown = numberField(box, "中转下载目标 Mbps（0 自动）", vpnPrefs.getInt(VpnSettings.TARGET_DOWN, 0));
    settingNote(
        box,
        null,
        "0 不限制业务带宽；正数为 TCP/UDP 共用的本地平滑速率目标（1–10000）。不会主动造流量，不保证达到；UDP 拥塞时仍可能丢包。仅中转业务有效。");
    final Switch advanced = vpnSwitch(box, "显示高级性能参数", false);
    final LinearLayout extra = column();
    extra.setPadding(0, 0, 0, 0);
    box.addView(extra);
    final Switch tfo = vpnSwitch(extra, "Hev TCP Fast Open", vpnPrefs.getBoolean(VpnSettings.TFO, false));
    settingNote(extra, null, "尝试减少本地 TCP 建连等待，依赖内核支持；不保证提速。");
    final Switch pipe = vpnSwitch(extra, "SOCKS5 握手流水线", vpnPrefs.getBoolean(VpnSettings.PIPELINE, false));
    settingNote(extra, null, "合并本地 SOCKS5 握手步骤，减少本地等待；不改变服务端认证。");
    final EditText mtu = numberField(extra, "MTU · 每个 IP 包上限（1280–1500）", vpnPrefs.getInt(VpnSettings.MTU, 1500));
    final EditText max = numberField(extra, "TCP 会话配额（0 自动；仍受资源保护）", VpnSettings.sessionLimit(vpnPrefs));
    final EditText assoc = numberField(extra, "UDP Association 配额（0 自动；仍受资源保护）", VpnSettings.assocLimit(vpnPrefs));
    final EditText flow = numberField(extra, "UDP 流配额（0 自动；仍受资源保护）", VpnSettings.flowLimit(vpnPrefs));
    final EditText per = numberField(
        extra,
        "单 Association 流限制（0 不单独限制）",
        vpnPrefs.getInt(VpnSettings.UDP_PER, VpnSettings.DEFAULT_PER));
    settingNote(extra, null, "0 关闭对应固定业务配额；共享资源预算、DNS 保留资源和队列保护仍生效。运行容量由设备资源估算，正数配额也不能突破资源保护。");
    final EditText tcp = numberField(extra, "TCP 空闲超时/秒（30–180）", vpnPrefs.getInt(VpnSettings.TCP, 180));
    final EditText udp = numberField(extra, "UDP 空闲超时/秒（15–120）", vpnPrefs.getInt(VpnSettings.UDP, 60));
    final EditText tb = numberField(
        extra,
        "TCP 缓冲/B（4096–65536）",
        vpnPrefs.getInt(VpnSettings.TCP_BUF, VpnSettings.DEFAULT_TCP_BUFFER));
    final EditText ub = numberField(
        extra,
        "UDP 收发缓冲/B（0 跟随系统，手动至少 65536）",
        vpnPrefs.getInt(VpnSettings.UDP_BUF, VpnSettings.DEFAULT_UDP_BUFFER));
    final EditText uc = numberField(
        extra,
        "UDP 复制缓冲数量（2–16）",
        vpnPrefs.getInt(VpnSettings.UDP_COPY, VpnSettings.DEFAULT_UDP_COPIES));
    final EditText st = numberField(
        extra,
        "Hev 任务栈/B（86016–262144）",
        vpnPrefs.getInt(VpnSettings.STACK, VpnSettings.DEFAULT_STACK));
    final EditText ct = numberField(extra, "Hev 连接超时/秒（5–30）", vpnPrefs.getInt(VpnSettings.CONNECT, 15));
    final EditText un = numberField(extra, "UDP 新会话超时/秒（5–30）", vpnPrefs.getInt(VpnSettings.UDP_NEW, 10));
    advancedSection(advanced, extra);
    final MengDialog d = dialogBuilder()
        .setTitle("VPN 设置")
        .setMessage("当前：" + MengVpnService.status() + "。保存后下次连接生效。主界面负责连接与断开。")
        .setView(box)
        .setNegativeButton("取消", null)
        .setPositiveButton("保存", null)
        .show();
    d.getButton(-1)
        .setOnClickListener(
            new View.OnClickListener() {
              public void onClick(View v) {
                if (saveVpnSettings(
                    mtu,
                    max,
                    tcp,
                    udp,
                    v6,
                    udpRelay,
                    udpCompat,
                    dualH3,
                    adaptiveH3,
                    ats,
                    ppl,
                    tfo,
                    pipe,
                    tb,
                    ub,
                    uc,
                    st,
                    ct,
                    un,
                    targetUp,
                    targetDown,
                    assoc,
                    flow,
                    per,
                    vpnPrefs)) {
                  d.dismiss();
                  Toast.makeText(MainActivity.this, "已保存，重连生效", Toast.LENGTH_SHORT).show();
                } else
                  advanced.setChecked(true);
              }
            });
  }

  private static int integer(EditText e) {
    return Integer.parseInt(e.getText().toString().trim());
  }

  private boolean saveVpnSettings(
      EditText mtu,
      EditText max,
      EditText tcp,
      EditText udp,
      Switch v6,
      Switch udpRelay,
      Switch udpCompat,
      Switch dualH3,
      Switch adaptiveH3,
      Switch ats,
      Switch ppl,
      Switch tfo,
      Switch pipe,
      EditText tb,
      EditText ub,
      EditText uc,
      EditText st,
      EditText ct,
      EditText un,
      EditText targetUp,
      EditText targetDown,
      EditText assoc,
      EditText flow,
      EditText per,
      android.content.SharedPreferences p) {
    final int up, down;
    try {
      up = integer(targetUp);
      if (up < 0 || up > 10000)
        throw new IllegalArgumentException();
    } catch (Exception e) {
      targetUp.setError("请输入 0–10000");
      return false;
    }
    try {
      down = integer(targetDown);
      if (down < 0 || down > 10000)
        throw new IllegalArgumentException();
    } catch (Exception e) {
      targetDown.setError("请输入 0–10000");
      return false;
    }
    try {
      VpnSettings v = new VpnSettings(
          p.getString(VpnSettings.DNS, VpnSettings.DEFAULT_DNS),
          integer(mtu),
          integer(max),
          integer(tcp),
          integer(udp),
          v6.isChecked(),
          udpRelay.isChecked(),
          tfo.isChecked(),
          pipe.isChecked(),
          integer(tb),
          integer(ub),
          integer(uc),
          integer(st),
          integer(ct),
          integer(un),
          ats.isChecked(),
          ppl.isChecked(),
          up,
          down,
          integer(assoc),
          integer(flow),
          integer(per));
      p.edit()
          .putString(MengVpnService.ROUTES, "")
          .putInt(VpnSettings.MTU, v.mtu)
          .putInt(VpnSettings.MAX, v.max)
          .putBoolean("vpn_capacity_204", true)
          .putBoolean("vpn_capacity_20926", true)
          .putInt(VpnSettings.TCP, v.tcp)
          .putInt(VpnSettings.UDP, v.udp)
          .putBoolean(VpnSettings.IPV6, v.ipv6)
          .putBoolean(VpnSettings.UDP_RELAY, v.udpRelay)
          .putBoolean(VpnSettings.H2_UDP, udpCompat.isChecked())
          .putBoolean(VpnSettings.DUAL_H3, dualH3.isChecked())
          .putBoolean(VpnSettings.ADAPTIVE_H3, dualH3.isChecked() && adaptiveH3.isChecked())
          .putBoolean(VpnSettings.ATS, v.ats)
          .putBoolean(VpnSettings.PPL, v.ppl)
          .putBoolean(VpnSettings.TFO, v.tfo)
          .putBoolean(VpnSettings.PIPELINE, v.pipeline)
          .putInt(VpnSettings.TCP_BUF, v.tcpBuffer)
          .putInt(VpnSettings.UDP_BUF, v.udpBuffer)
          .putInt(VpnSettings.UDP_COPY, v.udpCopies)
          .putInt(VpnSettings.STACK, v.stack)
          .putInt(VpnSettings.CONNECT, v.connect)
          .putInt(VpnSettings.UDP_NEW, v.udpNew)
          .putInt(VpnSettings.TARGET_UP, v.targetUp)
          .putInt(VpnSettings.TARGET_DOWN, v.targetDown)
          .putInt(VpnSettings.UDP_ASSOC, v.udpAssoc)
          .putInt(VpnSettings.UDP_FLOW, v.udpFlow)
          .putInt(VpnSettings.UDP_PER, v.udpPer)
          .apply();
      return true;
    } catch (Exception e) {
      mtu.setError("请检查所有数值是否在规定范围内");
      return false;
    }
  }

  private boolean hasVpnTarget() {
    if (pendingVpnNode == null
        || !pendingVpnNode.equals(selected)
        || pendingVpnOrigin == null
        || pendingVpnAuthId == null)
      return false;
    for (Node n : nodes) {
      if (!selected.equals(n.id) || n.echBlocked)
        continue;
      if (!pendingVpnOrigin.equals("https://" + n.host + ":" + n.port))
        continue;
      try {
        String auth = new NodeFields(n.raw).values.get("auth_id");
        return pendingVpnAuthId.equalsIgnoreCase(auth);
      } catch (Exception invalid) {
        return false;
      }
    }
    return false;
  }

  // 调用 VpnService.prepare 检查授权，必要时启动系统确认页。
  private void askVpnPermission() {
    SharedPreferences settings = getSharedPreferences(MengVpnService.PREFS, MODE_PRIVATE);
    if (permissionPending || !hasVpnTarget() || MengVpnService.running())
      return;
    if (android.os.Build.VERSION.SDK_INT >= 33
        && checkSelfPermission("android.permission.POST_NOTIFICATIONS") != 0
        && !settings.getBoolean("notification_requested", false)) {
      settings.edit().putBoolean("notification_requested", true).apply();
      permissionPending = true;
      try {
        requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 7321);
        return;
      } catch (RuntimeException unavailable) {
        permissionPending = false;
      }
    }
    permissionPending = true;
    try {
      android.content.Intent intent = android.net.VpnService.prepare(this);
      Diagnostics.event("vpn", "permission", "begin", -1);
      if (intent != null)
        startActivityForResult(intent, VPN_REQUEST);
      else
        vpnResult(true);
    } catch (RuntimeException unavailable) {
      Diagnostics.failure("vpn", "permission", unavailable, -1);
      vpnResult(false);
    }
  }

  @Override
  public void onRequestPermissionsResult(int request, String[] permissions, int[] results) {
    super.onRequestPermissionsResult(request, permissions, results);
    if (request == 7321 && permissionPending) {
      permissionPending = false;
      if (!isFinishing() && !isDestroyed())
        askVpnPermission();
    }
  }

  // 处理系统授权结果，核对等待连接的节点。
  private void vpnResult(boolean granted) {
    permissionPending = false;
    Diagnostics.event("vpn", "permission", granted ? "granted" : "denied", -1);
    if (granted && hasVpnTarget()) {
      try {
        String bootstrap = "";
        boolean hybrid = false;
        for (Node n : nodes)
          if (n.id.equals(pendingVpnNode)) {
            NodeFields fields = new NodeFields(n.raw);
            String value = fields.values.get("bootstrap_ip");
            if (value != null)
              bootstrap = value;
            hybrid = NodeFields.hybridRequired(fields.values.get("require_hybrid_kem"));
            break;
          }
        MengVpnService.start(
            this, pendingVpnOrigin, pendingVpnAuthId, pendingVpnNode, bootstrap, hybrid);
      } catch (Exception e) {
        Diagnostics.failure("vpn", "intent_start", e, -1);
        Toast.makeText(this, "VPN 启动失败 · 请查看日志", Toast.LENGTH_LONG).show();
      }
    } else
      Toast.makeText(this, granted ? "当前节点已变更，请重新选择" : "VPN 权限未获得", Toast.LENGTH_LONG).show();
    pendingVpnNode = null;
    pendingVpnOrigin = null;
    pendingVpnAuthId = null;
  }

  @Override
  protected void onSaveInstanceState(Bundle state) {
    super.onSaveInstanceState(state);
    state.putParcelable("ml_geo_ip", pendingGeoIp);
    state.putString("ml_permission_node", pendingVpnNode);
    state.putString("ml_permission_origin", pendingVpnOrigin);
    state.putString("ml_permission_auth", pendingVpnAuthId);
    state.putBoolean("ml_permission_pending", permissionPending);
  }

  @Override
  protected void onActivityResult(int request, int result, android.content.Intent data) {
    super.onActivityResult(request, result, data);
    if (request == PICK_GEOIP || request == PICK_GEOSITE) {
      geoPicked(request, result, data);
      return;
    }
    if (request == ROUTE_IMPORT) {
      if (result == RESULT_OK && data != null)
        importRoutes(data.getData());
      else
        importEditor = null;
      return;
    }
    if (request == DIAGNOSTIC_EXPORT) {
      if (result == RESULT_OK && data != null && data.getData() != null) {
        final android.net.Uri uri = data.getData();
        final android.content.ContentResolver resolver = getContentResolver();
        Diagnostics.export(
            new Diagnostics.ExportTarget() {
              @Override
              public java.io.OutputStream open() throws java.io.IOException {
                return resolver.openOutputStream(uri, "w");
              }
            },
            new Diagnostics.Snapshot() {
              @Override
              public void ready(String text) {
                if (!isFinishing() && !isDestroyed())
                  Toast.makeText(MainActivity.this, text, Toast.LENGTH_LONG).show();
              }
            });
      }
      return;
    }
    if (request == VPN_REQUEST) {
      if (result != RESULT_OK) {
        vpnResult(false);
        return;
      }
      final String target = pendingVpnNode;
      vpnUiHandler.post(
          new Runnable() {
            private int attempts;

            public void run() {
              if (isFinishing()
                  || isDestroyed()
                  || !permissionPending
                  || target == null
                  || !target.equals(pendingVpnNode))
                return;
              if (!hasVpnTarget()) {
                vpnResult(false);
                return;
              }
              try {
                if (android.net.VpnService.prepare(MainActivity.this) == null) {
                  vpnResult(true);
                  return;
                }
              } catch (RuntimeException unavailable) {
                Diagnostics.failure("vpn", "permission_handoff", unavailable, -1);
                vpnResult(false);
                return;
              }
              if (++attempts < 10)
                vpnUiHandler.postDelayed(this, 200);
              else
                vpnResult(false);
            }
          });
      return;
    }
    if (appearance != null)
      appearance.result(request, result, data);
  }

  @Override
  protected void onResume() {
    super.onResume();
    if (permissionPending && hasVpnTarget())
      try {
        if (android.net.VpnService.prepare(this) == null)
          vpnResult(true);
      } catch (RuntimeException e) {
        Diagnostics.failure("vpn", "permission_resume", e, -1);
      }
  }

  @Override
  protected void onStart() {
    super.onStart();
    Diagnostics.foreground(true);
    foreground = true;
    if (logRefresh != null) vpnUiHandler.post(logRefresh);
    vpnUiHandler.removeCallbacks(vpnUi);
    vpnUiHandler.post(vpnUi);
    if (channelRefresh != null) {
      vpnUiHandler.removeCallbacks(channelRefresh);
      vpnUiHandler.post(channelRefresh);
    }
    if (panel != null)
      panel.resumePanel(true);
    if (appearance != null && !inAppearance)
      appearance.start();
  }

  // 停止界面刷新和网页测试，保留正在运行的 VPN。
  @Override
  protected void onStop() {
    if (urlJob != null) {
      urlJob.cancel();
      urlJob.progress.dismiss();
    }
    Diagnostics.foreground(false);
    if (intro != null) {
      intro.finish();
      intro = null;
    }
    foreground = false;
    if (logRefresh != null) vpnUiHandler.removeCallbacks(logRefresh);
    if (channelRefresh != null) vpnUiHandler.removeCallbacks(channelRefresh);
    vpnUiHandler.removeCallbacks(vpnUi);
    if (panel != null)
      panel.resumePanel(false);
    if (quickPopup != null) {
      quickPopup.dismiss();
      quickPopup = null;
    }
    if (drawerAnimator != null) {
      drawerAnimator.cancel();
      drawerAnimator.removeAllUpdateListeners();
    }
    dragging = false;
    if (root != null && appearance != null)
      applyDrawerProgress(opened ? 1f : 0f);
    if (appearance != null)
      appearance.stop();
    if (drag != null)
      drag.cancel();
    super.onStop();
  }

  private static void selectOption(RadioGroup group, int index) {
    group.check(group.getChildAt(Math.max(0, Math.min(index, group.getChildCount() - 1))).getId());
  }

  private static int selectedOption(RadioGroup group) {
    return Math.max(0, group.indexOfChild(group.findViewById(group.getCheckedRadioButtonId())));
  }

  private float drawerDistance() {
    return Math.min(dp(280), ((View) root.getParent()).getWidth() * 0.65f);
  }

  private void applyDrawerProgress(float value) {
    progress = Math.max(0f, Math.min(1f, value));
    float distance = drawerDistance();
    drawer.setVisibility(progress > 0f ? View.VISIBLE : View.INVISIBLE);
    drawer.setTranslationX(-distance * (1f - progress));
    drawer.setAlpha(1f);
    View scrim = findViewById(R.id.drawer_scrim);
    scrim.setVisibility(progress > 0f ? View.VISIBLE : View.GONE);
    scrim.setAlpha(0f);

    if (android.os.Build.VERSION.SDK_INT >= 31 && blurEnabled) {
      int step = Math.round(progress * 8f);
      if (step != lastBlurStep) {

        try {
          if (step != 0 && blurSteps[step] == null) {
            float radius = Math.max(0.1f, dp(3) * step / 8f);
            blurSteps[step] = android.graphics.RenderEffect.createBlurEffect(
                radius, radius, android.graphics.Shader.TileMode.CLAMP);
          }
          wallpaperLayer.setRenderEffect((android.graphics.RenderEffect) blurSteps[step]);
          root.setRenderEffect((android.graphics.RenderEffect) blurSteps[step]);
          lastBlurStep = step;
        } catch (RuntimeException error) {
          blurEnabled = false;
          wallpaperLayer.setRenderEffect(null);
          root.setRenderEffect(null);
          Diagnostics.failure("ui", "drawer_blur", error, -1);
        }
      }
    }
    root.setPivotX(root.getWidth() * 0.25f);
    root.setPivotY(root.getHeight() * 0.5f);
    root.setScaleX(1f - 0.04f * progress);
    root.setScaleY(1f - 0.04f * progress);
    root.setAlpha(1f - 0.15f * progress);
    root.setTranslationX(distance * progress);
    root.setImportantForAccessibility(
        progress > 0.5f
            ? View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
            : View.IMPORTANT_FOR_ACCESSIBILITY_AUTO);
  }

  private void slide(boolean open) {
    opened = open;
    root.animate().cancel();
    if (drawerAnimator != null) {
      drawerAnimator.cancel();
      drawerAnimator.removeAllUpdateListeners();
    }
    if (!motionEnabled
        || (android.os.Build.VERSION.SDK_INT >= 26
            && !android.animation.ValueAnimator.areAnimatorsEnabled())) {
      applyDrawerProgress(open ? 1f : 0f);
      return;
    }
    drawerAnimator = android.animation.ValueAnimator.ofFloat(progress, open ? 1f : 0f);
    drawerAnimator.setDuration(
        Math.max(90L, (long) ((open ? 240 : 220) * Math.abs((open ? 1f : 0f) - progress))));
    drawerAnimator.setInterpolator(new android.view.animation.PathInterpolator(0.2f, 0f, 0f, 1f));
    drawerAnimator.addUpdateListener(
        new android.animation.ValueAnimator.AnimatorUpdateListener() {
          @Override
          public void onAnimationUpdate(android.animation.ValueAnimator animation) {
            applyDrawerProgress((Float) animation.getAnimatedValue());
          }
        });
    drawerAnimator.start();
  }

  private void resetNodeSwipe() {
    if (swipeRow != null)
      swipeRow.setTranslationX(0f);
    swipeRow = null;
    swipeNode = null;
    swipingNode = false;
    swipeBlocked = false;
  }

  private boolean handleNodeSwipe(MotionEvent e) {
    int action = e.getActionMasked();
    if (action == MotionEvent.ACTION_DOWN) {
      resetNodeSwipe();
      if (opened || progress > 0f || drag.active() || inAppearance)
        return false;
      ListView list = findViewById(R.id.nodes);
      int[] pos = new int[2];
      list.getLocationOnScreen(pos);
      int index = list.pointToPosition((int) (e.getRawX() - pos[0]), (int) (e.getRawY() - pos[1]));
      if (index != AdapterView.INVALID_POSITION) {
        View row = list.getChildAt(index - list.getFirstVisiblePosition());
        if (row != null && row.getTag() instanceof Holder) {
          Node n = ((Holder) row.getTag()).node;
          if (n != null) {
            swipeRow = row;
            swipeNode = n;
          }
        }
      }
      return false;
    }
    if (swipeRow == null)
      return false;
    if (drag.active()
        || opened
        || progress > 0f
        || dragging
        || !swipeRow.isShown()
        || !(swipeRow.getTag() instanceof Holder)
        || ((Holder) swipeRow.getTag()).node != swipeNode
        || action == MotionEvent.ACTION_POINTER_DOWN
        || action == MotionEvent.ACTION_CANCEL) {
      boolean consumed = swipingNode;
      resetNodeSwipe();
      return consumed;
    }
    float dx = e.getX() - downX, dy = e.getY() - downY;
    int slop = ViewConfiguration.get(this).getScaledTouchSlop();
    if (action == MotionEvent.ACTION_MOVE) {
      if (!swipingNode && Math.abs(dy) > slop && Math.abs(dy) >= Math.abs(dx))
        swipeBlocked = true;
      if (!swipingNode
          && !swipeBlocked
          && dx < -Math.max(slop, dp(12))
          && -dx > Math.abs(dy) * 1.5f) {
        swipingNode = true;
        MotionEvent cancel = MotionEvent.obtain(e);
        cancel.setAction(MotionEvent.ACTION_CANCEL);
        try {
          super.dispatchTouchEvent(cancel);
        } finally {
          cancel.recycle();
        }
      }
      if (swipingNode) {
        swipeRow.setTranslationX(Math.max(-dp(100), Math.min(0f, dx)));
        return true;
      }
    }
    if (action == MotionEvent.ACTION_UP) {
      boolean consumed = swipingNode;
      View row = swipeRow;
      Node n = swipeNode;
      resetNodeSwipe();
      if (consumed && dx < -dp(56) && ((Holder) row.getTag()).node == n)
        confirmDelete(n);
      return consumed;
    }
    return false;
  }

  @Override
  public boolean dispatchTouchEvent(MotionEvent event) {
    if (intro != null && intro.getParent() != null)
      return super.dispatchTouchEvent(event);
    if (!ready)
      return true;
    if (panel != null)
      return super.dispatchTouchEvent(event);
    if (handleNodeSwipe(event))
      return true;
    if (inAppearance || drag.active())
      return super.dispatchTouchEvent(event);
    float x = event.getX();
    float y = event.getY();
    switch (event.getActionMasked()) {
      case MotionEvent.ACTION_DOWN :
        downX = x;
        downTime = event.getEventTime();
        downY = y;
        dragging = false;
        startProgress = progress;
        break;
      case MotionEvent.ACTION_MOVE :
        if (!dragging
            && Math.abs(x - downX) > Math.max(dp(6), ViewConfiguration.get(this).getScaledTouchSlop())
            && Math.abs(x - downX) > Math.abs(y - downY) * 1.15f
            && ((opened && x < downX) || (!opened && downX < dp(48) && x > downX))) {
          dragging = true;
          if (drawerAnimator != null) {
            drawerAnimator.cancel();
          }
          root.animate().cancel();
          MotionEvent cancel = MotionEvent.obtain(event);
          cancel.setAction(MotionEvent.ACTION_CANCEL);
          try {
            super.dispatchTouchEvent(cancel);
          } finally {
            cancel.recycle();
          }
        }
        if (dragging) {
          applyDrawerProgress(startProgress + (x - downX) / Math.max(1f, drawerDistance()));
          return true;
        }
        break;
      case MotionEvent.ACTION_POINTER_DOWN :
        if (dragging) {
          dragging = false;
          slide(opened);
          return true;
        }
        break;
      case MotionEvent.ACTION_UP :
      case MotionEvent.ACTION_CANCEL :
        if (dragging) {
          dragging = false;
          slide(
              event.getActionMasked() == MotionEvent.ACTION_CANCEL
                  ? opened
                  : (Math.abs(x - downX) > dp(24) && event.getEventTime() - downTime < 220
                      ? x > downX
                      : progress > 0.35f));
          return true;
        }
        if (opened && x >= drawerDistance() && Math.abs(x - downX) < dp(12)) {
          MotionEvent cancel = MotionEvent.obtain(event);
          cancel.setAction(MotionEvent.ACTION_CANCEL);
          try {
            super.dispatchTouchEvent(cancel);
          } finally {
            cancel.recycle();
          }
          slide(false);
          return true;
        }
        break;
      default :
        break;
    }
    return super.dispatchTouchEvent(event);
  }

  @Override
  public void onBackPressed() {
    if (panel != null) {
      if (!panel.back())
        closePanel();
      return;
    }
    if (inAppearance)
      closeAppearance();
    else if (opened || progress > 0f)
      slide(false);
    else
      super.onBackPressed();
  }

  private LinearLayout.LayoutParams params(int w, int h, int top) {
    LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(w < 0 ? w : dp(w), h < 0 ? h : dp(h));
    p.topMargin = dp(top);
    return p;
  }

  private TextView text(String s, int size, int color, boolean bold) {
    TextView t = new TextView(this);
    t.setText(s);
    t.setTextSize(size);
    t.setTextColor(color);
    if (bold)
      t.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
    return t;
  }

  private LinearLayout column() {
    LinearLayout l = new LinearLayout(this);
    l.setOrientation(LinearLayout.VERTICAL);
    l.setPadding(dp(18), dp(16), dp(18), dp(16));
    return l;
  }

  private CardView card() {
    CardView c = new CardView(this);
    c.setRadius(dp(20));
    c.setCardElevation(dp(2));
    c.setUseCompatPadding(true);
    c.setCardBackgroundColor(getResources().getColor(R.color.panel));
    return c;
  }

  private Button button(String s, boolean filled) {
    Button b = new Button(this);
    b.setText(s);
    b.setAllCaps(false);
    b.setTextColor(getResources().getColor(filled ? R.color.on_accent : R.color.accent));
    GradientDrawable d = new GradientDrawable();
    d.setColor(getResources().getColor(filled ? R.color.accent : R.color.soft));
    d.setCornerRadius(dp(15));
    b.setBackground(new RippleDrawable(ColorStateList.valueOf(0x337355b7), d, null));
    return b;
  }

  private boolean load(String data) {
    try {
      JSONArray list = new JSONArray(data);
      if (list.length() > 200)
        return false;
      java.util.HashSet<String> ids = new java.util.HashSet<String>();
      for (int i = 0; i < list.length(); i++) {
        Object entry = list.get(i);
        Node n;
        if (entry instanceof JSONObject) {
          JSONObject row = (JSONObject) entry;
          n = new Node(row.getString("raw"), row.getString("id"));
        } else
          n = new Node(list.getString(i));
        if (n.id.isEmpty() || n.id.length() > 128 || !ids.add(n.id))
          return false;
        nodes.add(n);
      }
      selected = prefs.getString("selected_id", "");
      if (!prefs.contains("selected_id")) {
        String old = prefs.getString("selected", "");
        for (Node n : nodes)
          if (n.raw.equals(old)) {
            selected = n.id;
            break;
          }
      }
      if (!ids.contains(selected))
        selected = "";
      return true;
    } catch (Exception failure) {
      return false;
    }
  }

  // 复制节点快照交给 NodeVault，避免后台写入时列表发生变化。
  private void save() {
    if (!ready)
      return;
    String[][] snapshot = new String[nodes.size()][2];
    for (int i = 0; i < nodes.size(); i++) {
      snapshot[i][0] = nodes.get(i).id;
      snapshot[i][1] = nodes.get(i).raw;
    }
    vault.save(
        snapshot,
        selected,
        new Runnable() {
          public void run() {
            runOnUiThread(
                new Runnable() {
                  public void run() {
                    if (!isDestroyed() && !isFinishing())
                      Toast.makeText(
                          MainActivity.this, "节点保存失败，请勿退出，检查存储与密钥后重试。", Toast.LENGTH_LONG)
                          .show();
                  }
                });
          }
        });
  }

  private void refresh() {
    rebuildVisibleNodes();
    renderConnection();
    connect.setEnabled(true);
    connect.setAlpha(1f);
    count.setText("全部 " + nodes.size());
    findViewById(R.id.sort).setContentDescription("定位选中节点，长按自动排序");
    count.setSelected(true);
    appearance.paint(count);
    adapter.notifyDataSetChanged();
  }

  private void locateSelected() {
    for (Node n : nodes)
      if (n.id.equals(selected)) {
        if (!filter.isEmpty()) {
          filter = "";
          refresh();
        }
        int index = visible.indexOf(n);
        if (index >= 0)
          ((ListView) findViewById(R.id.nodes)).setSelection(index);
        return;
      }
    Toast.makeText(this, "请先选择节点", Toast.LENGTH_SHORT).show();
  }

  private void selectNode(Node n) {
    if (n == null || !nodes.contains(n))
      return;
    boolean changed = !n.id.equals(selected);
    selected = n.id;
    if (changed) save();
    renderConnection();
    ListView list = findViewById(R.id.nodes);
    for (int i = 0; i < list.getChildCount(); i++) {
      View row = list.getChildAt(i);
      Holder holder = (Holder) row.getTag();
      if (holder == null || holder.node == null)
        continue;
      Node item = holder.node;
      boolean active = item.id.equals(selected);
      if (row.isActivated() != active) {
        row.setActivated(active);
        row.setContentDescription(item.name + (active ? "，已选中" : ""));
        appearance.paint(row);
      }
    }
  }

  private MengDialog.Builder dialogBuilder() {
    return new MengDialog.Builder(this, appearance.currentAccent(), motionEnabled);
  }

  private static String encodeNodeLink(String raw) {
    return android.util.Base64.encodeToString(
        raw.getBytes(java.nio.charset.StandardCharsets.UTF_8), android.util.Base64.NO_WRAP);
  }

  private static String decodeNodeLink(String input) throws java.nio.charset.CharacterCodingException {
    if (input.length() > MAX_IMPORT_LENGTH) throw new IllegalArgumentException();
    String text = input.trim();
    if (text.regionMatches(true, 0, "ml://", 0, 5)) return text;

    String encoded = text.replaceAll("[ \\t\\r\\n]", "");
    boolean urlSafe = encoded.indexOf('-') >= 0 || encoded.indexOf('_') >= 0;
    if (urlSafe) {
      if (encoded.indexOf('+') >= 0 || encoded.indexOf('/') >= 0)
        throw new IllegalArgumentException();
      encoded = encoded.replace('-', '+').replace('_', '/');
    }
    if (encoded.isEmpty() || encoded.length() > MAX_LINK_LENGTH * 4)
      throw new IllegalArgumentException();

    // Android 解码器会跳过部分非法字符，回编码比对以拒绝损坏的输入。
    byte[] bytes = android.util.Base64.decode(encoded, android.util.Base64.NO_WRAP);
    int flags = android.util.Base64.NO_WRAP;
    if (encoded.indexOf('=') < 0) flags |= android.util.Base64.NO_PADDING;
    if (!encoded.equals(android.util.Base64.encodeToString(bytes, flags)))
      throw new IllegalArgumentException();
    return java.nio.charset.StandardCharsets.UTF_8.newDecoder()
        .decode(java.nio.ByteBuffer.wrap(bytes)).toString();
  }

  private void importDialog() {
    final EditText input = new EditText(this);
    input.setSaveEnabled(false);
    input.setHint("粘贴 ml:// 链接或 Base64 节点配置");
    input.setInputType(android.text.InputType.TYPE_CLASS_TEXT
        | android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        | android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE);
    input.setMaxLines(4);
    // 额外保留一个字符，让超长粘贴在解析前失败，避免导入被截断的配置。
    input.setFilters(new android.text.InputFilter[]{
        new android.text.InputFilter.LengthFilter(MAX_IMPORT_LENGTH + 1)
    });
    LinearLayout box = column();
    box.addView(input);
    Button paste = button("从剪贴板粘贴", false);
    box.addView(paste, params(-1, 48, 8));
    paste.setOnClickListener(
        new View.OnClickListener() {
          public void onClick(View v) {
            try {
              ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
              ClipData data = cm == null ? null : cm.getPrimaryClip();
              CharSequence s = data == null || data.getItemCount() == 0 ? null : data.getItemAt(0).getText();
              if (s != null && s.length() > MAX_IMPORT_LENGTH)
                input.setError("节点配置过长");
              else if (s != null && s.length() > 0)
                input.setText(s);
              else
                input.setError("剪贴板没有有效文本");
            } catch (RuntimeException e) {
              input.setError("无法读取剪贴板");
            }
          }
        });
    final MengDialog d = dialogBuilder()
        .setTitle("导入节点")
        .setView(box)
        .setNegativeButton("取消", null)
        .setPositiveButton("导入", null)
        .create();
    d.show();
    d.getButton(-1)
        .setOnClickListener(
            new View.OnClickListener() {
              public void onClick(View v) {
                try {
                  Node n = new Node(decodeNodeLink(input.getText().toString()));
                  n.validateImport();
                  for (Node old : nodes)
                    if (old.raw.equals(n.raw)) {
                      input.setError("节点已存在");
                      return;
                    }
                  if (nodes.size() >= 200) {
                    input.setError("最多保存 200 个节点");
                    return;
                  }
                  nodes.add(n);
                  if (selected.isEmpty())
                    selected = n.id;
                  save();
                  refresh();
                  d.dismiss();
                } catch (Exception e) {
                  input.setError("请检查单条 ml:// 链接或 Base64 配置、端口和授权 ID");
                }
              }
            });
  }

  private void shareNode(final Node n) {
    dialogBuilder()
        .setTitle("分享节点")
        .setMessage("完整分享会保留全部参数，可能包含授权 ID 和服务器地址。"
            + "Base64 只是编码，任何收到文本的人都能解码。请仅发给可信对象。"
            + "\n\n仅地址只发送主机和端口，不含参数和名称。")
        .setNegativeButton("取消", null)
        .setNeutralButton(
            "仅地址",
            new android.content.DialogInterface.OnClickListener() {
              public void onClick(android.content.DialogInterface d, int w) {
                sendNodeText("ml://" + n.host + ":" + n.port);
              }
            })
        .setPositiveButton(
            "完整分享",
            new android.content.DialogInterface.OnClickListener() {
              public void onClick(android.content.DialogInterface d, int w) {
                sendNodeText(encodeNodeLink(n.raw));
              }
            })
        .show();
  }

  private void sendNodeText(String text) {
    Intent intent = new Intent(Intent.ACTION_SEND);
    intent.setType("text/plain");
    intent.putExtra(Intent.EXTRA_TEXT, text);
    try {
      startActivity(Intent.createChooser(intent, "分享节点"));
    } catch (RuntimeException e) {
      Toast.makeText(this, "暂时无法分享", Toast.LENGTH_SHORT).show();
    }
  }

  private UrlJob urlJob;

    private void showLicenses() {
        final TextView body = new TextView(this);
        body.setTextIsSelectable(true);
        body.setTextSize(14);
        body.setText("正在读取随包声明…");

        final android.widget.ScrollView scrollView =
            new android.widget.ScrollView(this);

        scrollView.setFillViewport(true);
        scrollView.setVerticalScrollBarEnabled(true);

        scrollView.addView(body,
                           new android.widget.ScrollView.LayoutParams(
                               -1, -2
                           )
                           );

        final android.widget.LinearLayout container =
            new android.widget.LinearLayout(this);

        container.setOrientation(
            android.widget.LinearLayout.VERTICAL
        );

        int contentHeight = (int) (
            getResources().getDisplayMetrics().heightPixels * 0.65f
            );

        container.addView(scrollView,
                          new android.widget.LinearLayout.LayoutParams(
                              -1, contentHeight
                          )
                          );

        dialogBuilder()
            .setTitle("开源许可与第三方组件")
            .setView(container)
            .setPositiveButton("关闭", null)
            .show();

        new Thread(
            new Runnable() {
                public void run() {
                    final StringBuilder result =
                        new StringBuilder();

                    try (java.io.BufferedReader r =
                    new java.io.BufferedReader(
                    new java.io.InputStreamReader(
                    getAssets().open("NOTICE.txt"),
                    "UTF-8"))) {

                    String line;
                    while ((line = r.readLine()) != null)
                    result.append(line).append('\n');

                    } catch (Exception e) {
                        result.append("声明文件读取失败");
                    }

                    runOnUiThread(
                        new Runnable() {
                            public void run() {
                                if (!disposed)
                                    body.setText(result);
                            }
                        }
                    );
                }
            },
            "ML-Notices"
        ).start();
    }

  private void urlMenu() {
    if (urlJob != null) {
      Toast.makeText(this, "上一次测试仍在结束", Toast.LENGTH_SHORT).show();
      return;
    }
    LinearLayout box = column();
    final EditText address = field(box, "HTTPS 地址", "https://www.gstatic.com/generate_204", true);
    final EditText timeout = numberField(box, "每节点总超时（秒，1 至 60）", 12);
    android.content.DialogInterface.OnClickListener start = new android.content.DialogInterface.OnClickListener() {
      public void onClick(android.content.DialogInterface d, int which) {
        try {
          okhttp3.HttpUrl url = okhttp3.HttpUrl.parse(address.getText().toString().trim());
          int seconds = Integer.parseInt(timeout.getText().toString().trim());
          if (url == null
              || !url.isHttps()
              || !url.username().isEmpty()
              || !url.password().isEmpty()
              || url.fragment() != null
              || !Routing.valid(url.host())
              || Routing.literal(url.host())
              || seconds < 1
              || seconds > 60)
            throw new IllegalArgumentException();
          ArrayList<Node> list = new ArrayList<Node>();
          for (Node n : nodes)
            if (which == android.content.DialogInterface.BUTTON_NEUTRAL
                || n.id.equals(selected))
              list.add(n);
          if (list.isEmpty()) {
            Toast.makeText(MainActivity.this, "请先选择节点", Toast.LENGTH_SHORT).show();
            return;
          }
          if (urlJob == null) {
            urlJob = new UrlJob(list, url, seconds);
            urlJob.start();
          }
        } catch (Exception e) {
          Toast.makeText(MainActivity.this, "请检查 HTTPS 域名、地址和超时", Toast.LENGTH_LONG).show();
        }
      }
    };
    dialogBuilder()
        .setTitle("网页访问延迟")
        .setView(box)
        .setMessage("通过节点连续发起 3 次 GET，每次新建 HTTPS 连接，计入目标解析、建连、TLS 和等待响应头的时间。仅 3 次均返回 204 时显示平均值。节点准备耗时单列，计入总超时。")
        .setPositiveButton("当前节点", start)
        .setNeutralButton("全部节点", start)
        .setNegativeButton("取消", null)
        .show();
  }

  private final class UrlJob extends Thread {
    final ArrayList<Node> targets;
    final okhttp3.HttpUrl url;
    final int seconds;
    final TextView output = new TextView(MainActivity.this);
    final java.util.concurrent.atomic.AtomicReference<okhttp3.Call> pending = new java.util.concurrent.atomic.AtomicReference<okhttp3.Call>();
    volatile boolean cancelled;
    volatile AuthClient cold;
    private Object generation;
    private final java.util.concurrent.ScheduledThreadPoolExecutor timer =
        new java.util.concurrent.ScheduledThreadPoolExecutor(1);
    MengDialog progress;

    UrlJob(ArrayList<Node> list, okhttp3.HttpUrl u, int sec) {
      super("ML-UrlTest");
      targets = list;
      url = u;
      seconds = sec;
      output.setText("准备测试…");
      progress = dialogBuilder()
          .setTitle("网页访问延迟")
          .setView(output)
          .setNegativeButton(
              "停止测试",
              new android.content.DialogInterface.OnClickListener() {
                public void onClick(android.content.DialogInterface d, int w) {
                  cancel();
                }
              })
          .show();
      progress.setOnCancelListener(
          new android.content.DialogInterface.OnCancelListener() {
            public void onCancel(android.content.DialogInterface d) {
              cancel();
            }
          });
    }

    void cancel() {
      if (cancelled) return;
      cancelled = true;
      interrupt();
      try {
        timer.execute(new Runnable() {
          public void run() {
            abort(null);
          }
        });
      } catch (java.util.concurrent.RejectedExecutionException finished) {
        // 测试线程已经执行完清理。
      }
    }

    // 超时只取消对应节点的测试，关闭独立连接池时不占用主线程。
    private void abort(Object token) {
      okhttp3.Call call;
      AuthClient client;
      synchronized (this) {
        if (token != null && token != generation) return;
        interrupt();
        call = pending.get();
        client = cold;
      }
      if (call != null) call.cancel();
      if (client != null) client.close();
    }

    private String measure(final Node n, long start) throws Exception {
      if (n.echBlocked)
        return n.echPolicy.notice;
      NodeFields fields = new NodeFields(n.raw);
      String auth = fields.values.get("auth_id");
      if (!NodeFields.validId(auth))
        return "缺少授权 ID";
      auth = auth.toLowerCase(java.util.Locale.ROOT);
      String origin = "https://" + n.host + ":" + n.port;
      byte[] digest = java.security.MessageDigest.getInstance("SHA-256")
          .digest(
              (n.id + "|" + origin + "#" + auth)
                  .getBytes(java.nio.charset.StandardCharsets.UTF_8));
      if (!android.util.Base64.encodeToString(digest, android.util.Base64.NO_WRAP)
          .equals(prefs.getString("consent181_" + n.id, ""))
          || !getSharedPreferences("mengling_client_settings", 0)
              .getBoolean("allow_mldsa_software_v3", false))
        return "请先确认连接授权";
      boolean hybrid = NodeFields.hybridRequired(fields.values.get("require_hybrid_kem"));
      LocalSocks lane = MengVpnService.testLane(n.id, origin, auth, hybrid, fields.echConfig());
      boolean warm = lane != null;
      try {
        if (!warm) {
          final javax.net.SocketFactory factory = MengVpnService.testTransport();
          java.net.InetAddress bootstrap = NodeFields.bootstrapAddress(fields.values.get("bootstrap_ip"));
          final java.util.List<java.net.InetAddress> ips = bootstrap != null
              ? java.util.Collections.singletonList(bootstrap)
              : Routing.literal(n.host)
                  ? java.util.Collections.singletonList(java.net.InetAddress.getByName(n.host))
                  : EncryptedDns.lookup(n.host, factory);
          if (isInterrupted() || cancelled)
            throw new InterruptedException();
          cold = new AuthClient(
              factory,
              new okhttp3.Dns() {
                public java.util.List<java.net.InetAddress> lookup(String name)
                    throws java.net.UnknownHostException {
                  if (!n.host.equalsIgnoreCase(name) || ips.isEmpty())
                    throw new java.net.UnknownHostException();
                  return ips;
                }
              },
              hybrid, fields.echConfig());
          if (isInterrupted() || cancelled)
            throw new InterruptedException();
          cold.authenticate(origin, auth, DeviceIdentity.loadOrCreate(getApplicationContext()));
          if (cancelled || isInterrupted())
            throw new InterruptedException();
          SharedPreferences vp = getSharedPreferences(MengVpnService.PREFS, 0);
          String rules = Routing.savedRules(prefs);
          lane = new LocalSocks(cold, origin, rules, VpnSettings.read(vp));
          lane.configureRemoteDns(
              vp.getString(DnsProfile.REMOTE, DnsProfile.DEFAULT_REMOTE), false);
          lane.status();
          if (cancelled || isInterrupted())
            throw new InterruptedException();
          lane.start();
        }
        return lane.testUrl(url, pending, start, start + seconds * 1000L, warm);
      } finally {
        if (!warm && lane != null)
          lane.close();
        if (cold != null) {
          cold.close();
          cold = null;
        }
      }
    }

    public void run() {
      int index = 0;
      timer.setRemoveOnCancelPolicy(true);
      timer.setExecuteExistingDelayedTasksAfterShutdownPolicy(false);
      try {
        for (final Node n : targets) {
          if (cancelled)
            break;
          final int position = ++index;
          runOnUiThread(new Runnable() {
            public void run() {
              if (!disposed && !cancelled)
                output.setText("正在测试 " + position + " / " + targets.size() + "\n" + n.name);
            }
          });
          final Object token = new Object();
          synchronized (this) {
            generation = token;
          }
          long start = android.os.SystemClock.elapsedRealtime();
          java.util.concurrent.ScheduledFuture<?> timeout = timer.schedule(
              new Runnable() {
                public void run() {
                  abort(token);
                }
              }, seconds, java.util.concurrent.TimeUnit.SECONDS);
          String line;
          try {
            line = measure(n, start);
          } catch (AuthClient.AuthDenied e) {
            line = "未注册或未授权";
          } catch (LocalSocks.RelayDenied e) {
            line = "中转未授权";
          } catch (javax.net.ssl.SSLPeerUnverifiedException e) {
            line = "证书验证失败";
          } catch (javax.net.ssl.SSLHandshakeException e) {
            line = "证书或 TLS 握手失败";
          } catch (java.io.InterruptedIOException e) {
            line = "超时或中断";
          } catch (Exception e) {
            line = "route_denied".equals(e.getMessage()) ? "路由未允许中转" : "连接失败";
          }
          synchronized (this) {
            generation = null;
          }
          timeout.cancel(false);
          boolean timedOut = Thread.interrupted()
              || android.os.SystemClock.elapsedRealtime() - start >= seconds * 1000L;
          if (timedOut) line = "超时";
          final String result = line;
          runOnUiThread(
              new Runnable() {
                public void run() {
                  if (!disposed && !cancelled) {
                    saveMeasurement(n, "网页", result);
                    output.setText(n.name + "  ·  " + result);
                  }
                }
              });
        }
      } finally {
        timer.shutdown();
        runOnUiThread(
            new Runnable() {
              public void run() {
                if (!cancelled && !disposed && progress.isShowing()) {
                  progress.dismiss();
                  Toast.makeText(MainActivity.this, targets.size() == 1
                      ? output.getText() : "测试完成，请在节点列表查看结果", Toast.LENGTH_SHORT).show();
                }
                if (urlJob == UrlJob.this)
                  urlJob = null;
              }
            });
      }
    }
  }

  // 先解析地址，再分别新建三次 TCP 连接，只统计 connect 耗时。
  private void tcpPing() {
    if (pingBusy)
      return;
    Node chosen = null;
    for (Node n : nodes)
      if (n.id.equals(selected))
        chosen = n;
    if (chosen == null || chosen.host.endsWith(".example.com")) {
      Toast.makeText(this, "请选择真实节点", Toast.LENGTH_SHORT).show();
      return;
    }
    if (chosen.echBlocked) {
      Toast.makeText(this, "节点要求 ECH 或参数无效，已跳过 TCP 测速", Toast.LENGTH_SHORT).show();
      return;
    }
    final Node target = chosen;
    pingBusy = true;
    new Thread(
        new Runnable() {
          public void run() {
            String result;
            long diagnosticStart = Diagnostics.mark();
            int completed = 0;
            boolean resolved = false;
            Diagnostics.event("node", "tcp_ping", "begin", -1);
            java.net.Socket socket = null;
            try {
              javax.net.SocketFactory factory = MengVpnService.testTransport();
              NodeFields fields = new NodeFields(target.raw);
              java.net.InetAddress ip = NodeFields.bootstrapAddress(fields.values.get("bootstrap_ip"));
              if (ip == null) ip = Routing.literal(target.host)
                  ? java.net.InetAddress.getByName(target.host)
                  : EncryptedDns.lookup(target.host, factory).get(0);
              java.net.InetSocketAddress endpoint = new java.net.InetSocketAddress(ip, target.port);
              resolved = true;
              long[] times = new long[3];
              for (int i = 0; i < times.length; i++) {
                if (disposed) return;
                socket = factory.createSocket();
                pingSocket = socket;
                if (disposed) return;
                long start = android.os.SystemClock.elapsedRealtimeNanos();
                socket.connect(endpoint, 3000);
                times[i] = android.os.SystemClock.elapsedRealtimeNanos() - start;
                completed++;
                socket.close();
                socket = null;
              }
              result = String.format(java.util.Locale.ROOT, "%.1f ms · 三次平均",
                  (times[0] + times[1] + times[2]) / 3000000.0);
              Diagnostics.event("node", "tcp_ping", "ok",
                  Math.round((times[0] + times[1] + times[2]) / 3000000.0));
            } catch (Exception e) {
              Diagnostics.failure("node", "tcp_ping", e, Diagnostics.since(diagnosticStart));
              result = !resolved ? "节点地址解析失败"
                  : "测试未完成（" + completed + "/3）· 无平均值";
            } finally {
              pingSocket = null;
              if (socket != null) {
                try {
                  socket.close();
                } catch (java.io.IOException ignored) {
                }
              }
            }
            final String message = result;
            runOnUiThread(
                new Runnable() {
                  public void run() {
                    pingBusy = false;
                    if (isDestroyed() || isFinishing())
                      return;
                    saveMeasurement(target, "TCP", message);
                    if (foreground && !drag.active())
                      Toast.makeText(MainActivity.this, target.name + " · TCP " + message,
                          Toast.LENGTH_SHORT).show();
                  }
                });
          }
        })
        .start();
  }

  private android.app.Dialog nodePage;
  private Runnable channelRefresh;

  private TextView fieldLabel(LinearLayout box, String title, int size) {
    TextView label = new TextView(this);
    label.setText(title);
    label.setTextColor(appearance.nodeStatusColor());
    label.setTextSize(size);
    label.setPadding(dp(6), dp(10), dp(6), dp(4));
    box.addView(label, params(-1, -2, 0));
    return label;
  }

  private int editorTone(float fraction) {
    return androidx.core.graphics.ColorUtils.blendARGB(
        appearance.menuSurface() | 0xff000000, appearance.currentAccent() | 0xff000000, fraction);
  }

  private GradientDrawable surface(int color, int radius) {
    GradientDrawable shape = new GradientDrawable();
    shape.setColor(color);
    shape.setCornerRadius(dp(radius));
    return shape;
  }

  private LinearLayout fieldGroup(LinearLayout form) {
    LinearLayout group = column();
    group.setPadding(dp(16), dp(6), dp(16), dp(16));
    group.setBackground(surface(editorTone(0), 24));
    form.addView(group, params(-1, -2, 14));
    return group;
  }

  private EditText field(LinearLayout box, String title, String value, boolean edit) {
    final LinearLayout row = column();
    row.setPadding(dp(14), dp(7), dp(14), dp(7));
    box.addView(row, params(-1, -2, 10));
    final GradientDrawable bg = surface(editorTone(.065f), 13);
    row.setBackground(bg);
    final TextView label = fieldLabel(row, title, 12);
    label.setPadding(0, 0, 0, 0);
    final EditText input = new EditText(this);
    input.setSingleLine(true);
    input.setSaveEnabled(false);
    input.setInputType(
        android.text.InputType.TYPE_CLASS_TEXT
            | android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
    input.setText(value);
    input.setTextSize(16);
    input.setTextColor(appearance.nodeStatusColor());
    input.setHint("未设置");
    input.setHintTextColor((appearance.nodeStatusColor() & 0xffffff) | 0xad000000);
    input.setId(View.generateViewId());
    label.setLabelFor(input.getId());
    input.setFocusable(edit);
    input.setClickable(edit);
    input.setCursorVisible(edit);
    input.setBackground(null);
    input.setPadding(0, dp(2), 0, dp(2));
    input.setMinHeight(dp(32));
    row.addView(input, params(-1, -2, 0));
    if (edit) {
      input.setOnFocusChangeListener(
          new View.OnFocusChangeListener() {
            public void onFocusChange(View v, boolean focus) {
              bg.setStroke(focus ? dp(2) : 0, appearance.currentAccent());
            }
          });
      row.setOnClickListener(
          new View.OnClickListener() {
            public void onClick(View v) {
              input.requestFocus();
              ((android.view.inputmethod.InputMethodManager) getSystemService(INPUT_METHOD_SERVICE))
                  .showSoftInput(input, 0);
            }
          });
    } else {
      input.setKeyListener(null);
      input.setSingleLine(false);
      input.setTextIsSelectable(true);
    }
    return input;
  }

  private Button pageAction(LinearLayout box, String title, View.OnClickListener click) {
    Button action = button(title, false);
    appearance.paint(action);
    action.setOnClickListener(click);
    box.addView(action, params(-1, -2, 8));
    return action;
  }

  private void openNode(final Node n, final boolean editing) {
    if (!nodes.contains(n) || isFinishing() || isDestroyed())
      return;
    final NodeFields data;
    try {
      data = new NodeFields(n.raw);
    } catch (Exception e) {
      Toast.makeText(this, "配置存在重复或无效参数，未修改节点", Toast.LENGTH_LONG).show();
      return;
    }
    final NodeSheet page = new NodeSheet(this, motionEnabled, editorTone(.09f));
    nodePage = page;
    final LinearLayout screen = column();
    screen.setBackgroundColor(editorTone(.09f));
    screen.setPadding(dp(16), dp(8), dp(16), dp(8));
    LinearLayout bar = new LinearLayout(this);
    bar.setGravity(Gravity.CENTER_VERTICAL);
    screen.addView(bar, params(-1, -2, 0));
    Button back = pageAction(
        bar,
        "‹ 返回",
        new View.OnClickListener() {
          public void onClick(View v) {
            page.collapse();
          }
        });
    back.setText("←");
    back.setTextSize(24);
    back.setContentDescription("返回");
    back.setBackground(
        new RippleDrawable(
            ColorStateList.valueOf(editorTone(.2f)), null, surface(Color.WHITE, 24)));
    back.setTextColor(appearance.nodeStatusColor());
    back.setPadding(0, 0, 0, 0);
    back.setLayoutParams(params(48, 48, 0));
    TextView heading = fieldLabel(bar, editing ? "编辑节点" : "节点详情", 20);
    heading.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
    heading.setPadding(dp(12), 0, 0, 0);
    heading.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1));
    final Button done = pageAction(bar, editing ? "保存" : "编辑", null);
    done.setLayoutParams(params(80, 48, 0));
    done.setPadding(0, 0, 0, 0);
    int accent = appearance.currentAccent() | 0xff000000;
    done.setBackground(
        new RippleDrawable(ColorStateList.valueOf(0x44ffffff), surface(accent, 24), null));
    done.setTextColor(
        androidx.core.graphics.ColorUtils.calculateLuminance(accent) > .18
            ? Color.BLACK
            : Color.WHITE);
    bar.setPadding(0, 0, 0, dp(6));
    ScrollView scroll = new ScrollView(this);
    screen.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1));
    LinearLayout form = column();
    scroll.addView(form);
    form.setPadding(0, 0, 0, dp(16));
    LinearLayout basic = fieldGroup(form);
    fieldLabel(basic, "基本信息", 16);
    final EditText name = field(basic, "备注", n.name, editing);
    final EditText host = field(basic, "服务器地址", n.host, editing);
    final EditText port = field(basic, "端口", String.valueOf(n.port), editing);
    final EditText sid = field(basic, "授权 ID", data.values.get("auth_id"), false);
    if (editing)
      port.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);
    port.setFocusable(editing);
    port.setCursorVisible(editing);
    LinearLayout connection = fieldGroup(form);
    fieldLabel(connection, "传输通道", 16);
    final TextView channels = fieldLabel(connection, "", 14);
    channels.setLineSpacing(dp(4), 1f);
    final Runnable refreshChannels = new Runnable() {
      public void run() {
        if (disposed || !foreground || nodePage != page || !page.isShowing()) return;
        String state = "连接后协商";
        try {
          String auth = data.values.get("auth_id");
          boolean hybrid = NodeFields.hybridRequired(data.values.get("require_hybrid_kem"));
          LocalSocks live = auth == null ? null : MengVpnService.testLane(n.id,
              "https://" + n.host + ":" + n.port, auth.toLowerCase(java.util.Locale.ROOT), hybrid, data.echConfig());
          if (live != null) {
            state = live.transportLabel();
          } else {
            SharedPreferences vpn = getSharedPreferences(MengVpnService.PREFS, 0);
            state = !vpn.getBoolean(VpnSettings.UDP_RELAY, false) ? "UDP 中转已关闭"
                : vpn.getBoolean(VpnSettings.H2_UDP, false) ? "已手动指定 H2"
                : "优先 H3 · 连接后协商";
          }
        } catch (Exception invalid) {
          state = "请检查节点参数";
        }
        String label = "认证与 TCP    H2 · TLS 1.3\nUDP 中转    " + state + "\n" + n.echPolicy.notice;
        if (!label.contentEquals(channels.getText())) channels.setText(label);
        vpnUiHandler.postDelayed(this, 1000);
      }
    };
    fieldLabel(connection, "链接参数 · 用于建立主通道", 14);
    final Button more = pageAction(form, "高级参数  ＋", null);
    final LinearLayout advanced = fieldGroup(form);
    advanced.setVisibility(View.GONE);
    more.setOnClickListener(
        new View.OnClickListener() {
          public void onClick(View v) {
            boolean open = advanced.getVisibility() != View.VISIBLE;
            advanced.setVisibility(open ? View.VISIBLE : View.GONE);
            more.setText(open ? "高级参数  －" : "高级参数  ＋");
          }
        });
    final java.util.Map<String, EditText> inputs = new java.util.LinkedHashMap<String, EditText>();
    for (int i = 0; i < NodeFields.keys.length; i++) {
      String key = NodeFields.keys[i];
      if ("auth_id".equals(key)) {
        inputs.put(key, sid);
        continue;
      }
      if ("bootstrap_ip".equals(key)) {
        EditText address = field(advanced, NodeFields.labels[i], data.values.get(key), editing);
        address.setHint("可留空，使用 DNS 设置中的节点解析方式");
        inputs.put(key, address);
        continue;
      }
      inputs.put(
          key,
          field(
              i < 4 ? connection : advanced, NodeFields.labels[i], data.values.get(key), editing));
    }
    if (!data.extra.isEmpty())
      fieldLabel(form, "另有 " + data.extra.size() + " 项扩展参数，保存时原样保留。", 14);
    if (!editing)
      pageAction(
          form,
          "删除节点",
          new View.OnClickListener() {
            public void onClick(View v) {
              page.dismiss();
              confirmDelete(n);
            }
          });
    done.setOnClickListener(
        new View.OnClickListener() {
          public void onClick(View v) {
            if (!editing) {
              page.dismiss();
              openNode(n, true);
              return;
            }
            try {
              java.util.Map<String, String> edited = new java.util.LinkedHashMap<String, String>();
              for (String key : inputs.keySet())
                edited.put(key, inputs.get(key).getText().toString());
              String title = name.getText().toString().trim();
              if (!title.equals(Node.clean(title, 100)) || title.isEmpty()) {
                name.setError("请输入有效备注，最多 100 个字符");
                return;
              }
              Node next = new Node(
                  data.build(
                      title,
                      host.getText().toString().trim(),
                      port.getText().toString(),
                      edited),
                  n.id);
              next.validateImport();
              if (n.id.equals(NodeTraffic.activeId()) && (next.echPolicy != n.echPolicy
                  || !java.util.Objects.equals(edited.get("ech_config"), data.values.getOrDefault("ech_config", "")))) {
                Toast.makeText(MainActivity.this, "请先断开该节点再修改 ECH 配置",
                    Toast.LENGTH_LONG).show();
                return;
              }
              for (Node other : nodes)
                if (other != n && other.raw.equals(next.raw)) {
                  name.setError("节点已存在");
                  return;
                }
              int index = nodes.indexOf(n);
              if (index < 0)
                return;
              if (!next.raw.equals(n.raw)) clearMeasurements(n);
              nodes.set(index, next);
              save();
              refresh();
              page.collapse();
            } catch (Exception invalid) {
              Toast.makeText(MainActivity.this, "请检查地址、端口和配置长度", Toast.LENGTH_LONG).show();
            }
          }
        });
    page.setOnDismissListener(
        new android.content.DialogInterface.OnDismissListener() {
          public void onDismiss(android.content.DialogInterface d) {
            vpnUiHandler.removeCallbacks(refreshChannels);
            if (nodePage == page) {
              channelRefresh = null;
              nodePage = null;
            }
          }
        });
    page.present(screen);
    channelRefresh = refreshChannels;
    if (foreground) vpnUiHandler.post(refreshChannels);
  }

  private void startNode(final Node node) {
    if (!foreground || !nodes.contains(node) || !node.id.equals(selected))
      return;
    if (android.os.Build.VERSION.SDK_INT < 29) {
      dialogBuilder()
          .setTitle("设备版本不支持 VPN")
          .setMessage("当前 Hev 隧道组件需要 Android 10 或以上系统。")
          .setPositiveButton("关闭", null)
          .show();
      return;
    }
    if (permissionPending || MengVpnService.running())
      return;
    if (checking.get()) {
      Toast.makeText(this, "本机自检进行中", Toast.LENGTH_SHORT).show();
      return;
    }
    if (node.echBlocked) {
      dialogBuilder()
          .setTitle("无法连接")
          .setMessage(node.echPolicy.notice)
          .setPositiveButton("关闭", null)
          .show();
      return;
    }
    String value = null;
    try {
      value = new NodeFields(node.raw).values.get("auth_id");
    } catch (Exception invalid) {
      value = null;
    }
    if (!NodeFields.validId(value)) {
      dialogBuilder()
          .setTitle("缺少有效的授权 ID")
          .setMessage("请从新版服务端复制完整节点链接并重新导入，随后选中新节点。")
          .setNegativeButton("取消", null)
          .setPositiveButton(
              "导入节点",
              new android.content.DialogInterface.OnClickListener() {
                public void onClick(android.content.DialogInterface d, int w) {
                  importDialog();
                }
              })
          .show();
      return;
    }
    final String authId = value.toLowerCase(java.util.Locale.ROOT);
    final String origin = "https://" + node.host + ":" + node.port;
    final boolean local = getSharedPreferences("mengling_client_settings", MODE_PRIVATE)
        .getBoolean("allow_mldsa_software_v3", false);
    final String trust = "consent181_" + node.id;
    final String endpoint;
    try {
      byte[] digest = java.security.MessageDigest.getInstance("SHA-256")
          .digest(
              (node.id + "|" + origin + "#" + authId)
                  .getBytes(java.nio.charset.StandardCharsets.UTF_8));
      endpoint = android.util.Base64.encodeToString(digest, android.util.Base64.NO_WRAP);
    } catch (java.security.NoSuchAlgorithmException unavailable) {
      Toast.makeText(this, "无法记录节点确认状态", Toast.LENGTH_LONG).show();
      return;
    }
    if (local && endpoint.equals(prefs.getString(trust, ""))) {
      beginVpn(node, origin, authId);
      return;
    }
    MengDialog confirm = dialogBuilder()
        .setTitle("首次连接确认")
        .setMessage(
            origin
                + "\n"
                + "将使用硬件 P-384 与软件 ML-DSA-65 双签，向该节点发送设备标识、公钥与证明。未注册时自动申请。VPN"
                + " 建立后连接失败将保持阻断；系统级防泄露需开启锁定 VPN。")
        .setNegativeButton("取消", null)
        .setPositiveButton(
            "同意并连接",
            new android.content.DialogInterface.OnClickListener() {
              public void onClick(android.content.DialogInterface d, int w) {
                if (!nodes.contains(node)
                    || !node.id.equals(selected)
                    || MengVpnService.running())
                  return;
                if (!local
                    && !MLDSAIdentity.setSoftwareFallbackEnabled(
                        getApplicationContext(), true)) {
                  Toast.makeText(MainActivity.this, "无法保存签名授权", Toast.LENGTH_LONG).show();
                  return;
                }
                prefs.edit().putString(trust, endpoint).apply();
                beginVpn(node, origin, authId);
              }
            })
        .create();
    confirm.show();
    if (confirm.getWindow() != null)
      confirm.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
  }

  private void beginVpn(final Node node, final String origin, final String authId) {
    if (!nodes.contains(node)
        || !node.id.equals(selected)
        || permissionPending
        || MengVpnService.running())
      return;
    final android.content.SharedPreferences vp = getSharedPreferences(MengVpnService.PREFS, MODE_PRIVATE);
    try {
      new DnsProfile(
          vp.getString(DnsProfile.LOCAL, DnsProfile.DEFAULT_LOCAL),
          vp.getString(DnsProfile.HOSTS, ""));

    } catch (Exception invalid) {
      Toast.makeText(this, "节点解析配置无效", Toast.LENGTH_SHORT).show();
      return;
    }
    prepareRoutes(node, origin, authId, false);
  }

  private Thread routeWorker;

  private void prepareRoutes(final Node node, final String origin, final String authId,
      final boolean download) {
    if (routeWorker != null || !foreground || disposed || !nodes.contains(node)
        || !node.id.equals(selected) || permissionPending || MengVpnService.running()) return;
    final String rules = Routing.savedRules(prefs);
    final android.content.Context app = getApplicationContext();
    final LinearLayout box = download ? column() : null;
    final RouteProgress meter;
    if (download) {
      TextView status = text("正在准备下载…", 14, appearance.nodeStatusColor(), true);
      box.addView(status);
      meter = new RouteProgress(box, status);
      meter.start();
    } else {
      meter = null;
    }
    final MengDialog progress = download ? dialogBuilder().setTitle("正在下载路由数据库")
        .setView(box)
        .setNegativeButton("取消", new android.content.DialogInterface.OnClickListener() {
          public void onClick(android.content.DialogInterface dialog, int which) {
            GeoDownload.cancel(routeWorker);
            routeWorker = null;
          }
        }).create() : null;
    if (progress != null) {
      progress.setCancelable(false);
      progress.show();
    }
    routeWorker = new Thread(new Runnable() {
      public void run() {
        final Thread owner = Thread.currentThread();
        Exception failure = null;
        try {
          if (download) GeoDownload.install(app, rules, meter);
          else GeoDownload.check(app, rules);
        } catch (Exception error) {
          failure = error;
          if (!download) Diagnostics.event("vpn", "route_preflight",
              error instanceof java.io.IOException
                  ? "geo_unavailable" : "invalid_rules", -1);
        }
        final Exception result = failure;
        runOnUiThread(new Runnable() {
          public void run() {
            if (routeWorker != owner) return;
            routeWorker = null;
            if (disposed || isFinishing() || isDestroyed()) return;
            if (progress != null) progress.dismiss();
            if (!foreground || !nodes.contains(node) || !node.id.equals(selected)
                || permissionPending || MengVpnService.running()
                || !rules.equals(Routing.savedRules(prefs))) return;
            if (result == null) {
              continueVpn(node, origin, authId);
            } else if (!download && result instanceof java.io.IOException) {
              confirmGeoDownload(node, origin, authId);
            } else if (download) {
              routeFailure(node, origin, authId, GeoRelease.failure(result), meter.detail);
            } else {
              dialogBuilder().setTitle("路由规则无效")
                  .setMessage("请检查路由设置中的规则和分组，修正后再连接。")
                  .setPositiveButton("知道了", null).show();
            }
          }
        });
      }
    }, "ml-route-check");
    routeWorker.start();
  }

  private void confirmGeoDownload(final Node node, final String origin, final String authId) {
    dialogBuilder().setTitle("路由数据库缺失或损坏")
        .setMessage("未找到可用的本地数据库。是否从 " + GeoOrigin.NAMES[GeoOrigin.get(this).id]
            + " 下载并连接？可能使用移动流量。也可以在数据库管理中选择来源或导入本地文件。")
        .setNegativeButton("取消", null)
        .setNeutralButton("数据库管理", new android.content.DialogInterface.OnClickListener() {
          public void onClick(android.content.DialogInterface d, int which) { showGeoSettings(); }
        })
        .setPositiveButton("下载并连接", new android.content.DialogInterface.OnClickListener() {
          public void onClick(android.content.DialogInterface dialog, int which) {
            prepareRoutes(node, origin, authId, true);
          }
        }).show();
  }

  private void continueVpn(Node node, String origin, String authId) {
    pendingVpnNode = node.id;
    pendingVpnOrigin = origin;
    pendingVpnAuthId = authId;
    askVpnPermission();
  }

  private void previewAuth() {
    dialogBuilder()
        .setTitle("离线动效预览")
        .setMessage("只展示界面，不生成密钥，不发起请求。")
        .setPositiveButton(
            "预览注册",
            new android.content.DialogInterface.OnClickListener() {
              public void onClick(android.content.DialogInterface d, int w) {
                previewStep(true);
              }
            })
        .setNeutralButton(
            "预览认证",
            new android.content.DialogInterface.OnClickListener() {
              public void onClick(android.content.DialogInterface d, int w) {
                previewStep(false);
              }
            })
        .setNegativeButton("关闭", null)
        .show();
  }

  private void previewStep(final boolean register) {
    final MengDialog sample = showAuthProgress("离线演示 · 未联网", register, true);
    sample
        .getWindow()
        .getDecorView()
        .postDelayed(
            new Runnable() {
              public void run() {
                if (!sample.isShowing())
                  return;
                sample.dismiss();
                if (foreground && !isFinishing() && !isDestroyed())
                  dialogBuilder()
                      .setTitle(register ? "演示 · 等待管理员授权" : "演示 · 身份验证通过")
                      .setMessage("离线预览结束，设备状态未改变。")
                      .setPositiveButton("关闭", null)
                      .show();
              }
            },
            2200);
  }

  private MengDialog showAuthProgress(String origin, boolean register, boolean demo) {
    LinearLayout box = column();
    box.setGravity(Gravity.CENTER);
    FrameLayout emblem = new FrameLayout(this);
    box.addView(emblem, params(90, 90, 12));
    TextView power = text("⏻", 31, appearance.currentAccent(), false);
    power.setGravity(Gravity.CENTER);
    power.setBackground(surface(editorTone(.15f), 40));
    emblem.addView(power, new FrameLayout.LayoutParams(dp(74), dp(74), Gravity.CENTER));
    if (motionEnabled) {
      ProgressBar spinner = new ProgressBar(this);
      spinner.setIndeterminate(true);
      spinner.setIndeterminateTintList(ColorStateList.valueOf(appearance.currentAccent()));
      emblem.addView(spinner, new FrameLayout.LayoutParams(-1, -1));
    }
    TextView title = text(
        demo ? (register ? "正在申请注册" : "正在验证身份") : "正在检查注册与授权",
        20,
        appearance.nodeStatusColor(),
        true);
    title.setTag("auth_phase");
    title.setGravity(Gravity.CENTER);
    title.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
    box.addView(title, params(-1, -2, 18));
    TextView server = text(origin, 14, appearance.nodeStatusColor(), false);
    server.setGravity(Gravity.CENTER);
    box.addView(server, params(-1, -2, 8));
    MengDialog dialog = dialogBuilder().setView(box).setNegativeButton(demo ? "关闭预览" : "收起，继续处理", null).create();
    dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
    dialog.show();
    if (motionEnabled) {
      emblem.setAlpha(0);
      emblem.setScaleX(.95f);
      emblem.setScaleY(.95f);
      emblem.animate().alpha(1).scaleX(1).scaleY(1).setDuration(190).start();
    }
    return dialog;
  }

  private void confirmDelete(final Node n) {
    if (!nodes.contains(n))
      return;
    dialogBuilder()
        .setTitle("确认删除节点？")
        .setMessage(n.name + "\n" + n.host + ":" + n.port + "\n\n仅删除本机配置，服务端授权保持不变。")
        .setNegativeButton("取消", null)
        .setPositiveButton(
            "删除",
            new android.content.DialogInterface.OnClickListener() {
              public void onClick(android.content.DialogInterface d, int w) {
                final int index = nodes.indexOf(n);
                if (index < 0)
                  return;
                final boolean wasSelected = n.id.equals(selected);
                nodes.remove(index);
                clearMeasurements(n);
                prefs.edit().remove("consent181_" + n.id).apply();
                if (wasSelected)
                  selected = "";
                save();
                refresh();
                dialogBuilder()
                    .setTitle("节点已删除")
                    .setMessage(n.name)
                    .setNegativeButton("关闭", null)
                    .setPositiveButton(
                        "撤销",
                        new android.content.DialogInterface.OnClickListener() {
                          public void onClick(android.content.DialogInterface dialog, int which) {
                            if (nodes.size() >= 200) {
                              Toast.makeText(MainActivity.this, "节点数量已达上限", Toast.LENGTH_SHORT)
                                  .show();
                              return;
                            }
                            for (Node old : nodes)
                              if (old.id.equals(n.id) || old.raw.equals(n.raw))
                                return;
                            nodes.add(Math.min(index, nodes.size()), n);
                            if (wasSelected && selected.isEmpty())
                              selected = n.id;
                            save();
                            refresh();
                          }
                        })
                    .show();
              }
            })
        .show();
  }

  private ButterflyView intro;

  private void playIntro() {
    intro = new ButterflyView(this, null);
    ((FrameLayout) findViewById(R.id.shell)).addView(intro, new FrameLayout.LayoutParams(-1, -1));
    intro.play();
  }

  private void face(Holder h, boolean reverse) {
    Node n = h.node;
    h.reverse = reverse;
    h.name.setText(reverse ? n.name + " · " + n.port : n.name);
    h.address.setText(reverse ? "认证与 TCP 用 H2 · UDP 见详情" : n.host + ":" + n.port);
    h.state.setText(reverse ? "P-384 + ML-DSA-65" : nodeState(n));
    h.icon.setImageResource(reverse ? R.drawable.toolbar_back : R.drawable.nav_icon_2);
    h.icon.setContentDescription(reverse ? "翻回正面" : "查看认证参数");
    h.share.setImageResource(reverse ? R.drawable.ml_info : R.drawable.md_share);
    h.share.setContentDescription(reverse ? "完整节点详情" : "分享节点");
    h.row.setContentDescription(
        reverse ? n.name + "，查看完整节点详情" : n.name + (n.id.equals(selected) ? "，已选中" : ""));
  }

  private void resetFlip(Holder h) {
    if (h.flip != null) {
      h.flip.removeAllUpdateListeners();
      h.flip.cancel();
      h.flip = null;
    }
    h.row.setRotationY(0);
    h.row.setTranslationZ(0);
    h.row.setScaleX(1);
    h.row.setScaleY(1);
    faceAlpha(h, 1);
  }

  private void faceAlpha(Holder h, float a) {
    h.name.setAlpha(a);
    h.address.setAlpha(a);
    h.state.setAlpha(a);
    h.icon.setAlpha(a);
    h.share.setAlpha(a);
  }

  private void flip(final Holder h) {
    if (h.flip != null && h.flip.isRunning())
      return;
    final boolean next = !h.reverse;
    if (!motionEnabled) {
      face(h, next);
      return;
    }
    h.row.setCameraDistance(Math.max(dp(6000), h.row.getWidth() * 20f));
    h.flip = android.animation.ValueAnimator.ofFloat(0, 1);
    h.flip.setDuration(285);
    h.flip.addUpdateListener(
        new android.animation.ValueAnimator.AnimatorUpdateListener() {
          public void onAnimationUpdate(android.animation.ValueAnimator animator) {
            float f = (Float) animator.getAnimatedValue();
            if (f >= .5f && h.reverse != next)
              face(h, next);
            float depth = 4 * f * (1 - f);
            float angle = 6f * (float) Math.sin(2 * Math.PI * f);
            h.row.setRotationY(next ? angle : -angle);
            h.row.setScaleX(1 - .025f * depth);
            h.row.setScaleY(1 - .025f * depth);
            faceAlpha(h, Math.min(1, Math.max(0, (Math.abs(2 * f - 1) - .10f) * 1.35f)));
          }
        });
    h.flip.start();
  }

  private static final class Holder {
    View row;
    ImageView icon, share;
    boolean reverse;
    android.animation.ValueAnimator flip;
    TextView name, address, state;
    Node node;
    boolean listenersBound;
  }

  private final class NodeAdapter extends BaseAdapter {
    public int getCount() {
      return visible.size();
    }

    public Object getItem(int p) {
      return visible.get(p);
    }

    public long getItemId(int p) {
      return p;
    }

    public View getView(int p, View recycled, android.view.ViewGroup parent) {
      Holder h;
      if (recycled == null) {
        recycled = getLayoutInflater().inflate(R.layout.item_node, parent, false);
        h = new Holder();
        h.row = recycled;
        h.icon = recycled.findViewById(R.id.node_symbol);
        h.share = recycled.findViewById(R.id.node_share);
        h.name = recycled.findViewById(R.id.node_name);
        h.address = recycled.findViewById(R.id.node_address);
        h.state = recycled.findViewById(R.id.node_state);
        recycled.setTag(h);
      } else
        h = (Holder) recycled.getTag();
      final Node n = visible.get(p);
      drag.bind(recycled, p);
      recycled.setTranslationX(0f);
      resetFlip(h);
      h.node = n;
      face(h, false);
      recycled.setActivated(n.id.equals(selected));
      if (!h.listenersBound) {
        h.listenersBound = true;
        Press.install(recycled, .985f, motionEnabled);
        final Holder bound = h;
        recycled.setOnClickListener(
            new View.OnClickListener() {
              public void onClick(View v) {
                if (bound.reverse)
                  openNode(bound.node, false);
                else
                  selectNode(bound.node);
              }
            });

        View handle = recycled;
        handle.setOnLongClickListener(
            new View.OnLongClickListener() {
              public boolean onLongClick(View v) {
                if (!filter.isEmpty() || swipingNode || dragging || progress > 0f)
                  return false;
                resetNodeSwipe();
                resetFlip(bound);
                face(bound, false);
                return drag.start(v);
              }
            });
        recycled
            .findViewById(R.id.node_symbol)
            .setOnClickListener(
                new View.OnClickListener() {
                  public void onClick(View v) {
                    flip(bound);
                  }
                });
        recycled
            .findViewById(R.id.node_edit)
            .setOnClickListener(
                new View.OnClickListener() {
                  public void onClick(View v) {
                    openNode(bound.node, true);
                  }
                });
        recycled
            .findViewById(R.id.node_share)
            .setOnClickListener(
                new View.OnClickListener() {
                  public void onClick(View v) {
                    if (bound.reverse)
                      openNode(bound.node, false);
                    else
                      shareNode(bound.node);
                  }
                });
      }
      recycled.setContentDescription(n.name + (n.id.equals(selected) ? "，已选中" : ""));
      appearance.paint(recycled);

      return recycled;
    }
  }

  @Override
  protected void onDestroy() {
    disposed = true;
    GeoDownload.cancel(routeWorker);
    routeWorker = null;
    vpnUiHandler.removeCallbacksAndMessages(null);
    channelRefresh = null;
    if (nodePage != null)
      nodePage.dismiss();
    java.net.Socket active = pingSocket;
    if (active != null)
      try {
        active.close();
      } catch (java.io.IOException ignored) {
      }
    if (panel != null)
      panel.resumePanel(false);
    if (drag != null)
      drag.cancel();
    resetNodeSwipe();

    if (quickPopup != null) {
      quickPopup.dismiss();
      quickPopup = null;
    }
    if (appearance != null)
      appearance.destroy();
    if (root != null) {
      root.animate().cancel();
      if (android.os.Build.VERSION.SDK_INT >= 31) {
        root.setRenderEffect(null);
        wallpaperLayer.setRenderEffect(null);
      }
    }
    java.util.Arrays.fill(blurSteps, null);
    if (drawerAnimator != null) {
      drawerAnimator.cancel();
      drawerAnimator.removeAllUpdateListeners();
    }
    MengDialog.dismissAll(this);
    super.onDestroy();
  }
}
