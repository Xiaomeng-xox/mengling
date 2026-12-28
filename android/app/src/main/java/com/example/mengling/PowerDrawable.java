package com.example.mengling;

import android.graphics.*;
import android.graphics.drawable.Drawable;

/** 绘制悬浮连接按钮的电源图标。 */
final class PowerDrawable extends Drawable {
  private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
  private final RectF arc = new RectF();
  private final RectF surface = new RectF();
  private final int accent, foreground, radius, opacity;
  private int alpha = 255;

  PowerDrawable(int accent, int transparency, int foreground, int radius) {
    this.accent = accent;
    this.foreground = foreground;
    this.radius = radius;
    this.opacity = 255 - Math.max(0, Math.min(100, transparency)) * 255 / 100;
  }

  @Override
  public void draw(Canvas canvas) {
    surface.set(getBounds());
    paint.setStyle(Paint.Style.FILL);
    paint.setColor(accent);
    paint.setAlpha(opacity * alpha / 255);
    canvas.drawRoundRect(surface, radius, radius, paint);
    float x = surface.centerX(), y = surface.centerY();
    float r = Math.min(surface.width(), surface.height()) * .19f;
    paint.setColor(foreground);
    paint.setAlpha(alpha);
    paint.setStyle(Paint.Style.STROKE);
    paint.setStrokeWidth(r * .22f);
    paint.setStrokeCap(Paint.Cap.ROUND);
    arc.set(x - r, y - r, x + r, y + r);
    canvas.drawArc(arc, -45, 270, false, paint);
    canvas.drawLine(x, y - r * 1.3f, x, y, paint);
  }

  @Override
  public void setAlpha(int value) {
    alpha = value;
    invalidateSelf();
  }

  @Override
  public void setColorFilter(ColorFilter filter) {
    paint.setColorFilter(filter);
    invalidateSelf();
  }

  @Override
  public int getOpacity() {
    return PixelFormat.TRANSLUCENT;
  }
}
