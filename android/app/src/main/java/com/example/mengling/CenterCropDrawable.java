package com.example.mengling;

import android.graphics.*;
import android.graphics.drawable.Drawable;

/** 保持图片比例，居中裁剪到控件边界。 */
final class CenterCropDrawable extends Drawable {
  private final Bitmap bitmap;
  private final Paint paint = new Paint(Paint.FILTER_BITMAP_FLAG);
  private final RectF target = new RectF();

  CenterCropDrawable(Bitmap bitmap) {
    this.bitmap = bitmap;
  }

  @Override
  protected void onBoundsChange(Rect bounds) {
    float scale =
        Math.max(
            bounds.width() / (float) bitmap.getWidth(),
            bounds.height() / (float) bitmap.getHeight());
    float w = bitmap.getWidth() * scale;
    float h = bitmap.getHeight() * scale;
    target.set(
        bounds.exactCenterX() - w / 2,
        bounds.exactCenterY() - h / 2,
        bounds.exactCenterX() + w / 2,
        bounds.exactCenterY() + h / 2);
  }

  @Override
  public void draw(Canvas canvas) {
    canvas.save();
    canvas.clipRect(getBounds());
    canvas.drawBitmap(bitmap, null, target, paint);
    canvas.restore();
  }

  @Override
  public void setAlpha(int alpha) {
    paint.setAlpha(alpha);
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
