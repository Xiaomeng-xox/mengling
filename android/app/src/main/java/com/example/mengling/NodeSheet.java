package com.example.mengling;

import android.app.Activity;
import android.app.Dialog;
import android.graphics.Color;
import android.graphics.drawable.ColorDrawable;
import android.view.*;
import android.view.animation.PathInterpolator;

/** 显示节点详情和编辑页，统一处理返回和收起动画。 */
final class NodeSheet extends Dialog {
  private final boolean motion;
  private View content;
  private boolean closing;

  NodeSheet(Activity host, boolean motion, int surface) {
    super(host, android.R.style.Theme_Material_NoActionBar);
    this.motion = motion;
    Window w = getWindow();
    w.setBackgroundDrawable(new ColorDrawable(surface));
    w.setWindowAnimations(0);
    w.clearFlags(
        WindowManager.LayoutParams.FLAG_DIM_BEHIND
            | WindowManager.LayoutParams.FLAG_TRANSLUCENT_STATUS
            | WindowManager.LayoutParams.FLAG_TRANSLUCENT_NAVIGATION);
    w.addFlags(
        WindowManager.LayoutParams.FLAG_SECURE
            | WindowManager.LayoutParams.FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS);
    boolean light = androidx.core.graphics.ColorUtils.calculateLuminance(surface) > .18;
    int flags = light ? View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR : 0;
    if (light && android.os.Build.VERSION.SDK_INT >= 26)
      flags |= View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
    w.getDecorView().setSystemUiVisibility(flags);
    w.setStatusBarColor(surface);
    w.setNavigationBarColor(light && android.os.Build.VERSION.SDK_INT < 26 ? Color.BLACK : surface);
    w.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
  }

  void present(View view) {
    content = view;
    setContentView(view);
    show();
    getWindow().setLayout(-1, -1);
    if (motion) {
      view.setAlpha(0);
      view.setTranslationY(12 * view.getResources().getDisplayMetrics().density);
      view.animate()
          .alpha(1)
          .translationY(0)
          .setDuration(245)
          .setInterpolator(new PathInterpolator(.2f, 0, 0, 1))
          .start();
    }
  }

  void collapse() {
    if (closing) return;
    closing = true;
    if (!motion) {
      dismiss();
      return;
    }
    content.animate().cancel();
    content
        .animate()
        .alpha(0)
        .translationY(8 * content.getResources().getDisplayMetrics().density)
        .setDuration(155)
        .withEndAction(
            new Runnable() {
              public void run() {
                dismiss();
              }
            })
        .start();
  }

  @Override
  public void onBackPressed() {
    collapse();
  }

  @Override
  public boolean dispatchTouchEvent(MotionEvent e) {
    return closing || super.dispatchTouchEvent(e);
  }

  @Override
  public void dismiss() {
    if (content != null) content.animate().cancel();
    super.dismiss();
  }
}
