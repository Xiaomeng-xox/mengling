package com.example.mengling;

import android.content.Context;
import android.graphics.PixelFormat;
import android.graphics.drawable.GradientDrawable;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.provider.Settings;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.WindowManager;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** 使用应用上下文显示悬浮窗，关闭时停止采样。 */
final class RouteOverlay {
  private static RouteOverlay current;
  private final Context context;
  private final WindowManager wm;
  private final Handler handler = new Handler(Looper.getMainLooper());
  private final RouteRates rates = new RouteRates();
  private final FlowStats stats;
  private final String node;
  private final LinearLayout root, body;
  private final TextView totals, targets;
  private final WindowManager.LayoutParams params;
  private boolean expanded = true, attached;

  private int dp(int n) {
    return Math.round(n * context.getResources().getDisplayMetrics().density);
  }

  static boolean closeIfOpen() {
    if (current == null) return false;
    current.close();
    return true;
  }

  static boolean open(Context c) {
    if (current != null) return true;
    RouteOverlay overlay = null;
    try {
      overlay = new RouteOverlay(c.getApplicationContext());
      overlay.wm.addView(overlay.root, overlay.params);
      overlay.attached = true;
      current = overlay;
      overlay.stats.overlayCapture(true);
      overlay.handler.post(overlay.tick);
      return true;
    } catch (RuntimeException e) {
      if (overlay != null) overlay.close();
      return false;
    }
  }

  private TextView text(LinearLayout parent, String value, int size) {
    TextView t = new TextView(context);
    t.setText(value);
    t.setTextSize(size);
    t.setTextColor(0xff282334);
    t.setPadding(dp(6), dp(5), dp(6), dp(5));
    parent.addView(t);
    return t;
  }

  private RouteOverlay(Context c) {
    context = c;
    wm = (WindowManager) c.getSystemService(Context.WINDOW_SERVICE);
    stats = FlowStats.latest();
    node = NodeTraffic.activeId();
    root = new LinearLayout(c);
    root.setOrientation(LinearLayout.VERTICAL);
    root.setPadding(dp(8), dp(4), dp(8), dp(6));
    GradientDrawable bg = new GradientDrawable();
    bg.setColor(0xf2f1eafa);
    bg.setCornerRadius(dp(18));
    root.setBackground(bg);
    params =
        new WindowManager.LayoutParams(
            Math.min(dp(310), c.getResources().getDisplayMetrics().widthPixels),
            -2,
            (android.os.Build.VERSION.SDK_INT >= 26
                ? WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY
                : WindowManager.LayoutParams.TYPE_PHONE),
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE,
            PixelFormat.TRANSLUCENT);
    params.gravity = Gravity.TOP | Gravity.LEFT;
    params.x = dp(8);
    params.y = dp(100);
    LinearLayout header = new LinearLayout(c);
    header.setGravity(Gravity.CENTER_VERTICAL);
    root.addView(header);
    TextView drag = text(header, "梦灵 · 拖动", 14);
    drag.setLayoutParams(new LinearLayout.LayoutParams(0, dp(44), 1));
    drag.setGravity(Gravity.CENTER_VERTICAL);
    final TextView fold = text(header, "收起", 14);
    fold.setMinHeight(dp(44));
    fold.setGravity(Gravity.CENTER);
    TextView exit = text(header, "关闭", 14);
    exit.setMinHeight(dp(44));
    exit.setGravity(Gravity.CENTER);
    body = new LinearLayout(c);
    body.setOrientation(LinearLayout.VERTICAL);
    root.addView(body);
    totals = text(body, "", 13);
    ScrollView scroll = new ScrollView(c);
    body.addView(scroll, new LinearLayout.LayoutParams(-1, dp(120)));
    LinearLayout content = new LinearLayout(c);
    content.setOrientation(LinearLayout.VERTICAL);
    scroll.addView(content);
    targets = text(content, "", 12);
    text(body, "目标流量仅统计展开期间 · 最近目标", 11);
    fold.setOnClickListener(
        new View.OnClickListener() {
          public void onClick(View v) {
            expanded = !expanded;
            body.setVisibility(expanded ? View.VISIBLE : View.GONE);
            fold.setText(expanded ? "收起" : "展开");
            stats.overlayCapture(expanded);
            if (expanded) rates.reset();
            else {
              totals.setText("");
              targets.setText("");
            }
          }
        });
    exit.setOnClickListener(
        new View.OnClickListener() {
          public void onClick(View v) {
            close();
          }
        });
    drag.setOnTouchListener(
        new View.OnTouchListener() {
          float x, y;
          int ox, oy;

          public boolean onTouch(View v, MotionEvent e) {
            switch (e.getActionMasked()) {
              case MotionEvent.ACTION_DOWN:
                x = e.getRawX();
                y = e.getRawY();
                ox = params.x;
                oy = params.y;
                return true;
              case MotionEvent.ACTION_MOVE:
                params.x = ox + (int) (e.getRawX() - x);
                params.y = oy + (int) (e.getRawY() - y);
                clamp();
                return true;
              case MotionEvent.ACTION_UP:
              case MotionEvent.ACTION_CANCEL:
                clamp();
                return true;
              default:
                return false;
            }
          }
        });
  }

  private void clamp() {
    if (!attached) return;
    android.util.DisplayMetrics dm = context.getResources().getDisplayMetrics();
    params.x = Math.max(0, Math.min(params.x, dm.widthPixels - root.getWidth()));
    params.y = Math.max(0, Math.min(params.y, dm.heightPixels - root.getHeight()));
    try {
      wm.updateViewLayout(root, params);
    } catch (RuntimeException e) {
      close();
    }
  }

  private final Runnable tick =
      new Runnable() {
        public void run() {
          if (!attached) return;
          if (node == null
              || !node.equals(NodeTraffic.activeId())
              || stats != FlowStats.latest()
              || !Settings.canDrawOverlays(context)) {
            close();
            return;
          }
          if (expanded && !MengVpnService.panelConnected(stats)) {
            rates.reset();
            stats.overlayCapture(false);
            totals.setText("等待连接恢复");
            targets.setText("");
          } else if (expanded) {
            stats.overlayCapture(true);
            rates.sample(stats, SystemClock.elapsedRealtime());
            totals.setText(rates.label(stats));
            targets.setText(stats.overlayHistory());
          }
          handler.postDelayed(this, 1000);
        }
      };

  private void close() {
    handler.removeCallbacks(tick);
    stats.overlayCapture(false);
    if (attached) {
      attached = false;
      try {
        wm.removeViewImmediate(root);
      } catch (RuntimeException ignored) {
      }
    }
    if (current == this) current = null;
  }
}
