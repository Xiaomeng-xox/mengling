package com.example.mengling;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.LinearGradient;
import android.graphics.Matrix;
import android.graphics.Paint;
import android.graphics.Shader;
import android.os.SystemClock;
import android.util.AttributeSet;
import android.view.View;

/** 绘制首页和侧栏共用的背景。 */
public final class AuroraScene extends View {
  private final Paint light = new Paint(Paint.ANTI_ALIAS_FLAG);
  private final Paint shade = new Paint();
  private final Matrix matrix = new Matrix();
  private LinearGradient ribbon;
  private LinearGradient second;
  private boolean animated, running;
  private boolean dark;

  void setDark(boolean value) {
    if (dark == value) return;
    dark = value;
    rebuild(getWidth(), getHeight());
    invalidate();
  }

  private float drawerProgress;
  private int accent = 0xff9977ee;

  void setAccent(int color) {
    if (accent == color) return;
    accent = color;
    rebuild(getWidth(), getHeight());
    invalidate();
  }

  public AuroraScene(Context context, AttributeSet attrs) {
    super(context, attrs);
    setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);
  }

  @Override
  protected void onSizeChanged(int w, int h, int oldW, int oldH) {
    super.onSizeChanged(w, h, oldW, oldH);
    rebuild(w, h);
  }

  private void rebuild(int w, int h) {
    ribbon =
        new LinearGradient(
            0,
            0,
            Math.max(1, w),
            Math.max(1, h / 3f),
            new int[] {
              0x00000000,
              (accent & 0xffffff) | (dark ? 0x38000000 : 0x18000000),
              0x00ffffff,
              (accent & 0xffffff) | (dark ? 0x40000000 : 0x22000000),
              0x00000000
            },
            new float[] {0f, .25f, .48f, .72f, 1f},
            Shader.TileMode.MIRROR);
    second =
        new LinearGradient(
            0,
            h,
            Math.max(1, w),
            0,
            new int[] {
              0x00000000,
              (accent & 0xffffff) | (dark ? 0x66000000 : 0x22000000),
              0x00000000,
              (accent & 0xffffff) | (dark ? 0x40000000 : 0x18000000),
              0x00000000
            },
            new float[] {0f, .28f, .5f, .72f, 1f},
            Shader.TileMode.MIRROR);
    light.setShader(ribbon);
  }

  void setAnimated(boolean value) {
    if (animated == value) return;
    animated = value;
    invalidate();
  }

  void resume(boolean motion) {
    running =
        motion
            && (android.os.Build.VERSION.SDK_INT < 26
                || android.animation.ValueAnimator.areAnimatorsEnabled());
    invalidate();
  }

  void pause() {
    running = false;
  }

  void setDrawerProgress(float value) {
    drawerProgress = value;
    invalidate();
  }

  @Override
  protected void onDraw(Canvas canvas) {
    super.onDraw(canvas);
    if (animated && ribbon != null) {
      float phase = (SystemClock.uptimeMillis() % 18000L) / 18000f;
      float offset = running ? (float) Math.sin(phase * Math.PI * 2) : 0f;
      matrix.setTranslate(offset * getWidth() * .35f, 0);
      ribbon.setLocalMatrix(matrix);
      light.setShader(ribbon);
      canvas.drawRect(0, 0, getWidth(), getHeight(), light);
      matrix.setTranslate(-offset * getWidth() * .24f, offset * getHeight() * .12f);
      second.setLocalMatrix(matrix);
      light.setShader(second);
      canvas.drawRect(0, 0, getWidth(), getHeight(), light);
      if (running && isShown()) postInvalidateDelayed(40);
    }
    shade.setColor(Color.argb((int) (drawerProgress * 38), 15, 10, 30));
    canvas.drawRect(0, 0, getWidth(), getHeight(), shade);
  }
}
