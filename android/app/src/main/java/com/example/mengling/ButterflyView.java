package com.example.mengling;

import android.animation.*;
import android.content.Context;
import android.graphics.*;
import android.util.AttributeSet;
import android.view.*;

/** 绘制蝴蝶图案并控制动画。 */
public final class ButterflyView extends View {
  private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
  private final Path wing = new Path(), veins = new Path(), feelers = new Path();
  private final Shader silk =
      new LinearGradient(
          2,
          -46,
          76,
          22,
          new int[] {0xff7250f0, 0xffbd94ff, 0xff97f4ff, 0xff7850dd},
          new float[] {0, .52f, .78f, 1},
          Shader.TileMode.CLAMP);
  private final Shader light =
      new RadialGradient(195, 360, 310, 0x805e4799, 0x00110f2c, Shader.TileMode.CLAMP);
  private final Typeface serif = Typeface.create("serif", Typeface.NORMAL);
  private final Typeface sans = Typeface.create("sans-serif-medium", Typeface.NORMAL);
  private final Camera camera = new Camera();
  private final Matrix matrix = new Matrix();
  private ValueAnimator animator;
  private float time;

  public ButterflyView(Context c, AttributeSet attrs) {
    super(c, attrs);
    setClickable(true);
    setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);
    wing.moveTo(1, 1);
    wing.quadTo(14, -37, 76, -60);
    wing.cubicTo(91, -66, 77, -23, 68, -12);
    wing.quadTo(51, 7, 1, 6);
    wing.close();
    wing.moveTo(1, 4);
    wing.quadTo(55, -12, 56, 19);
    wing.cubicTo(54, 34, 40, 36, 32, 51);
    wing.lineTo(25, 42);
    wing.quadTo(6, 42, 1, 4);
    wing.close();
    veins.moveTo(1, 3);
    veins.quadTo(25, -16, 78, -56);
    veins.moveTo(1, 3);
    veins.lineTo(68, -12);
    veins.moveTo(1, 3);
    veins.quadTo(18, -14, 39, -39);
    veins.moveTo(1, 4);
    veins.quadTo(27, 13, 55, 21);
    veins.moveTo(1, 4);
    veins.quadTo(13, 30, 32, 48);
    veins.moveTo(1, 4);
    veins.quadTo(24, 19, 40, 36);
    veins.moveTo(27, -13);
    veins.quadTo(49, -15, 56, -28);
    veins.lineTo(65, -22);
    feelers.moveTo(0, -11);
    feelers.quadTo(-1, -22, -12, -29);
    feelers.moveTo(0, -11);
    feelers.quadTo(1, -22, 12, -29);
  }

  public void play() {
    animator = ValueAnimator.ofFloat(0, 2.74f);
    animator.setInterpolator(null);
    animator.setDuration(2740);
    animator.addUpdateListener(
        new ValueAnimator.AnimatorUpdateListener() {
          public void onAnimationUpdate(ValueAnimator a) {
            time = (Float) a.getAnimatedValue();
            setAlpha(1 - ease(2.16f, .58f));
            invalidate();
          }
        });
    animator.addListener(
        new AnimatorListenerAdapter() {
          public void onAnimationEnd(Animator a) {
            finish();
          }
        });
    setOnClickListener(
        new OnClickListener() {
          public void onClick(View v) {
            finish();
          }
        });
    animator.start();
  }

  public void finish() {
    if (animator != null) {
      animator.removeAllListeners();
      animator.removeAllUpdateListeners();
      animator.cancel();
      animator = null;
    }
    if (getParent() instanceof ViewGroup) ((ViewGroup) getParent()).removeView(this);
  }

  @Override
  protected void onDetachedFromWindow() {
    if (animator != null) {
      animator.removeAllListeners();
      animator.removeAllUpdateListeners();
      animator.cancel();
      animator = null;
    }
    super.onDetachedFromWindow();
  }

  private float ease(float s, float length) {
    float u = Math.min(1, Math.max(0, (time - s) / length));
    return .5f - .5f * (float) Math.cos(u * Math.PI);
  }

  @Override
  protected void onDraw(Canvas c) {
    c.drawColor(0xff100d2b);
    float scale = Math.min(getWidth() / 390f, getHeight() / 548f);
    c.translate(getWidth() / 2f, getHeight() / 2f);
    c.scale(scale, scale);
    c.translate(-195, -422);
    paint.setShader(light);
    paint.setAlpha(255);
    c.drawRect(-900, -900, 1300, 1700, paint);
    paint.setShader(null);
    for (int i = 0; i < 36; i++) {
      paint.setColor(0xffecd8ff);
      paint.setAlpha((int) (110 + 100 * Math.sin(i * 12 + time * 3)));
      c.drawCircle(
          i * 71 % 380, 155 + i * 103 % 493 - time * (4 + i % 8), .5f + i % 3 * .48f, paint);
    }
    float fly = ease(0, 1.12f), size = .45f + .55f * fly;
    double pulse = Math.sin(fly < 1 ? 7 * time : Math.PI * 2 * Math.min(1, (time - 1.12) / 1.04));
    float degrees = 12 + 63 * (float) (pulse * pulse);
    c.save();
    c.translate(
        195 - 256 * (1 - fly),
        360
            + 110 * (1 - fly)
            - 65 * (float) Math.sin(Math.PI * fly)
            - 4 * (float) Math.sin(time * 4));
    c.rotate(35 * (1 - fly));
    c.scale(size, size);
    camera.save();
    camera.rotateY(degrees);
    camera.getMatrix(matrix);
    camera.restore();
    for (int sign = -1; sign <= 1; sign += 2) {
      c.save();
      c.scale(sign, 1);
      c.concat(matrix);
      paint.setStyle(Paint.Style.FILL);
      paint.setAlpha(255);
      paint.setShader(silk);
      c.drawPath(wing, paint);
      paint.setShader(null);
      paint.setStyle(Paint.Style.STROKE);
      paint.setStrokeWidth(1.2f);
      paint.setColor(0xa0391c62);
      c.drawPath(veins, paint);
      paint.setStyle(Paint.Style.FILL);
      paint.setColor(0xfff6ecff);
      for (int i = 0; i < 5; i++) c.drawCircle(76 - i * i * .69f, -48 + i * 8, 1.8f, paint);
      c.drawCircle(46, 19, 3, paint);
      c.drawCircle(36, 31, 2, paint);
      c.restore();
    }
    c.drawOval(-2.7f, -14, 2.7f, 22, paint);
    paint.setStyle(Paint.Style.STROKE);
    c.drawPath(feelers, paint);
    c.restore();
    float fade = ease(.78f, .78f);
    paint.setStyle(Paint.Style.FILL);
    paint.setAlpha((int) (255 * fade));
    paint.setTextAlign(Paint.Align.CENTER);
    paint.setTypeface(serif);
    paint.setTextSize(33);
    paint.setLetterSpacing(.28f);
    c.drawText("梦灵", 195, 473 + 14 * (1 - fade), paint);
    paint.setTypeface(sans);
    paint.setTextSize(11);
    paint.setLetterSpacing(.5f);
    c.drawText("MENGLING", 195, 503 + 14 * (1 - fade), paint);
  }
}
