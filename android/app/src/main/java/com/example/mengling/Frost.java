package com.example.mengling;

import android.graphics.*;
import android.graphics.drawable.GradientDrawable;
import android.view.View;

/** 按控件在背景中的位置绘制模糊纹理。 */
final class Frost extends GradientDrawable {
  private final View anchor, scene;
  private final Bitmap blur;
  private final int[] xy = new int[2], origin = new int[2];
  private final Matrix textureMatrix = new Matrix();
  private final BitmapShader texture;
  private final Paint paint = new Paint(Paint.FILTER_BITMAP_FLAG);
  private final int base;
  private float lastScale = -1f, lastX, lastY;

  Frost(View anchor, View scene, Bitmap blur, int base, int opacity) {
    this.anchor = anchor;
    this.scene = scene;
    this.blur = blur;
    this.base = base;
    texture = new BitmapShader(blur, Shader.TileMode.CLAMP, Shader.TileMode.CLAMP);
    paint.setShader(texture);
    paint.setAlpha(opacity);
  }

  @Override
  public void draw(Canvas canvas) {
    if (scene.getWidth() > 0 && scene.getHeight() > 0) {
      anchor.getLocationInWindow(xy);
      scene.getLocationInWindow(origin);
      float scale =
          Math.max(
              scene.getWidth() / (float) blur.getWidth(),
              scene.getHeight() / (float) blur.getHeight());
      float w = blur.getWidth() * scale, h = blur.getHeight() * scale;
      float x = origin[0] - xy[0] + (scene.getWidth() - w) / 2;
      float y = origin[1] - xy[1] + (scene.getHeight() - h) / 2;

      if (scale != lastScale || x != lastX || y != lastY) {
        textureMatrix.setScale(scale, scale);
        textureMatrix.postTranslate(x, y);
        texture.setLocalMatrix(textureMatrix);
        lastScale = scale;
        lastX = x;
        lastY = y;
      }
      int mark = canvas.save();
      canvas.clipRect(getBounds());
      canvas.drawColor(base);
      canvas.drawRect(getBounds(), paint);
      canvas.restoreToCount(mark);
    }
    super.draw(canvas);
  }
  // 缩小背景后计算模糊纹理，失败时返回空值。
  static Bitmap prepare(Bitmap source) {
    try {
      float scale = Math.min(1f, 320f / Math.max(source.getWidth(), source.getHeight()));
      int w = Math.max(1, Math.round(scale * source.getWidth()));
      int h = Math.max(1, Math.round(scale * source.getHeight()));
      Bitmap small = Bitmap.createScaledBitmap(source, w, h, true);
      int[] pixels = new int[w * h], temp = new int[w * h];
      small.getPixels(pixels, 0, w, 0, 0, w, h);
      if (small != source) small.recycle();
      pass(pixels, temp, w, h, true);
      pass(temp, pixels, w, h, false);
      return Bitmap.createBitmap(pixels, w, h, Bitmap.Config.ARGB_8888);
    } catch (OutOfMemoryError low) {
      return null;
    } catch (RuntimeException invalid) {
      return null;
    }
  }

  static void pass(int[] src, int[] dst, int width, int height, boolean horizontal) {
    int step = horizontal ? 1 : width;
    for (int y = 0; y < height; y++) {
      for (int x = 0; x < width; x++) {
        int i = y * width + x;
        int left = src[(horizontal ? x == 0 : y == 0) ? i : i - step];
        int center = src[i];
        int right = src[(horizontal ? x == width - 1 : y == height - 1) ? i : i + step];
        // Original weights 12,40,12 divided by 64, reduced exactly to 3,10,3 / 16.
        int edges = (left & 0xff00ff) + (right & 0xff00ff);
        int rb = (edges * 3 + (center & 0xff00ff) * 10) >>> 4;
        int green = (((left & 0xff00) + (right & 0xff00)) * 3 + (center & 0xff00) * 10) >>> 4;
        dst[i] = 0xff000000 | (rb & 0xff00ff) | (green & 0xff00);
      }
    }
  }
}
