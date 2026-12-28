package com.example.mengling;

import android.animation.*;
import android.view.*;
import android.view.animation.DecelerateInterpolator;

/** 处理控件按下与松开时的缩放反馈。 */
final class Press implements View.OnTouchListener {
  private final float scale;
  private ObjectAnimator animator;
  private long start;
  private boolean active;

  private Press(float scale) {
    this.scale = scale;
  }

  static void install(View v, float scale, boolean enabled) {
    v.setStateListAnimator(null);
    if (v.getTag(R.id.press_feedback) != null) return;
    if (enabled) {
      Press press = new Press(scale);
      v.setTag(R.id.press_feedback, press);
      v.setOnTouchListener(press);
    }
  }

  private void move(View v, float target, long delay, long duration) {
    if (animator != null) animator.cancel();
    animator =
        ObjectAnimator.ofPropertyValuesHolder(
            v,
            PropertyValuesHolder.ofFloat(View.SCALE_X, v.getScaleX(), target),
            PropertyValuesHolder.ofFloat(View.SCALE_Y, v.getScaleY(), target));
    animator.setStartDelay(delay);
    animator.setDuration(duration);
    animator.setInterpolator(new DecelerateInterpolator());
    animator.start();
  }

  public boolean onTouch(final View v, MotionEvent event) {
    int action = event.getActionMasked();
    if (action == MotionEvent.ACTION_DOWN) {
      active = true;
      start = event.getEventTime();
      move(v, scale, 0, 82);
    } else if (active
        && (action == MotionEvent.ACTION_CANCEL
            || action == MotionEvent.ACTION_UP
            || action == MotionEvent.ACTION_POINTER_DOWN)) {
      active = false;
      if (action == MotionEvent.ACTION_UP && event.getEventTime() - start < 82) {
        if (animator != null) animator.end();
        v.setScaleX(scale);
        v.setScaleY(scale);
      }
      move(v, 1, action == MotionEvent.ACTION_UP ? 38 : 0, 185);
    }
    return false;
  }
}
