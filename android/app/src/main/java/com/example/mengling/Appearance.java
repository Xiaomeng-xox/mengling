package com.example.mengling;

import android.app.Activity;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.res.ColorStateList;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.LayerDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.Uri;
import android.view.View;
import android.view.ViewGroup;
import android.widget.*;
import androidx.cardview.widget.CardView;
import java.io.*;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** 加载壁纸和头像，按当前主题更新主界面与抽屉。 */
final class Appearance {
  private final Activity activity;
  private final SharedPreferences prefs;
  private final int manualAccent;
  private int accent, background, panel, soft, ink;
  private int toolbarSurface, outline;
  private int scenicInk = Color.WHITE;
  private int wallpaperMean = Color.GRAY;
  private int wallpaperTransparency = 35;
  private CenterCropDrawable wallpaperDrawable;
  private int themeSeed;
  private boolean themeReady;
  private int wallpaperSeed = 0;
  private boolean wallpaperSeedReady;
  private final boolean dark;
  private int transparency;
  private boolean settingsVisible;
  private final ExecutorService worker = Executors.newSingleThreadExecutor();
  private final Bitmap[] images = new Bitmap[3];
  private final int[] versions = new int[3];
  private final int maxDimension;
  private View main, drawer;
  private AuroraScene scene;
  private ButterflyView butterfly;
  private boolean destroyed;
  private boolean picking;
  private boolean introduced;
  private Bitmap displayedWallpaper, blurred;
  private int displayedBackground;
  private boolean backgroundInitialized;

  Appearance(Activity activity, SharedPreferences prefs, int accent, boolean dark) {
    this.activity = activity;
    this.prefs = prefs;
    this.accent = accent;
    this.manualAccent = accent;
    this.dark = dark;
    transparency = Math.max(0, Math.min(100, prefs.getInt("opacity", 38)));
    wallpaperTransparency = Math.max(0, Math.min(100, prefs.getInt("wallpaper_opacity", 35)));
    background = dark ? 0xff141218 : 0xfffaf8fa;
    panel = mix(dark ? 0xff211f26 : 0xfff0edf3, accent, .06f);
    soft = mix(background, accent, 0.18f);
    ink = dark ? 0xfff4f0fa : 0xff24212d;
    maxDimension =
        Math.min(
            1600,
            Math.max(
                512,
                Math.max(
                    activity.getResources().getDisplayMetrics().widthPixels,
                    activity.getResources().getDisplayMetrics().heightPixels)));
  }

  private static int mix(int a, int b, float f) {
    return Color.rgb(
        Math.round(Color.red(a) * (1 - f) + Color.red(b) * f),
        Math.round(Color.green(a) * (1 - f) + Color.green(b) * f),
        Math.round(Color.blue(a) * (1 - f) + Color.blue(b) * f));
  }

  // HSL hue/chroma with a perceptual CIE L* lightness target (not HCT).
  private static int tone(float hue, float saturation, float target) {
    float low = 0f, high = 1f;
    float[] hsl = {hue, saturation, .5f};
    for (int i = 0; i < 15; i++) {
      hsl[2] = (low + high) * .5f;
      int rgb = androidx.core.graphics.ColorUtils.HSLToColor(hsl);
      double y = androidx.core.graphics.ColorUtils.calculateLuminance(rgb);
      double l = y <= .008856 ? 903.296 * y : 116 * Math.cbrt(y) - 16;
      if (l < target) low = hsl[2];
      else high = hsl[2];
    }
    hsl[2] = (low + high) * .5f;
    return androidx.core.graphics.ColorUtils.HSLToColor(hsl);
  }

  private int chip(int color) {
    return images[0] == null ? color : (color & 0xffffff) | 0xb3000000;
  }

  private int selectedSurface() {
    return soft;
  }

  private int readableInk(int surface) {
    return androidx.core.graphics.ColorUtils.calculateContrast(Color.WHITE, surface)
            >= androidx.core.graphics.ColorUtils.calculateContrast(Color.BLACK, surface)
        ? Color.WHITE
        : Color.BLACK;
  }

  private int effectiveWallpaper() {
    return aurora()
        ? (dark ? 0xff242339 : 0xffdcd9ec)
        : mix(background, wallpaperMean, 1f - wallpaperTransparency / 100f);
  }

  private int contentInk(View view) {
    if (!scenic()) return ink;
    View v = view;
    while (v != null) {
      if (v.getId() == R.id.connection_card) {
        int composite =
            blurred == null ? effectiveWallpaper() : mix(panel, effectiveWallpaper(), .4f);
        return androidx.core.graphics.ColorUtils.calculateContrast(ink, composite) >= 4.5
            ? ink
            : readableInk(composite);
      }
      if (v.getId() == R.id.node_card) {
        int surface = v.isActivated() ? soft : panel;
        int composite =
            mix(
                surface,
                effectiveWallpaper(),
                1f - (v.isActivated() ? 205 : 170) * (100 - transparency) / 25500f);
        return androidx.core.graphics.ColorUtils.calculateContrast(ink, composite) >= 4.5
            ? ink
            : readableInk(composite);
      }
      android.view.ViewParent parent = v.getParent();
      v = parent instanceof View ? (View) parent : null;
    }
    return ink;
  }

  private int onAccent() {
    return androidx.core.graphics.ColorUtils.calculateContrast(Color.WHITE, accent)
            >= androidx.core.graphics.ColorUtils.calculateContrast(Color.BLACK, accent)
        ? Color.WHITE
        : Color.BLACK;
  }

  private int dp(int n) {
    return Math.round(n * activity.getResources().getDisplayMetrics().density);
  }

  void apply(View main, View drawer) {
    this.main = main;
    this.drawer = drawer;

    scene = activity.findViewById(R.id.aurora_scene);
    refresh();
  }

  private GradientDrawable shape(int color, int radius) {
    GradientDrawable d = new GradientDrawable();
    d.setColor(color);
    d.setCornerRadius(dp(radius));
    return d;
  }

  private void refresh() {
    if (destroyed || main == null) return;
    int seed =
        images[0] != null && prefs.getBoolean("wallpaper_tone", true) && wallpaperSeedReady
            ? wallpaperSeed
            : manualAccent;
    if (!themeReady || themeSeed != seed) {
      float[] hsl = new float[3];
      androidx.core.graphics.ColorUtils.colorToHSL(seed, hsl);
      float hue = hsl[0];
      float saturation = hsl[1] < .055f ? 0f : Math.min(.48f, hsl[1] * .78f + .025f);
      themeSeed = seed;
      themeReady = true;
      accent = tone(hue, saturation, dark ? 78f : 43f);
      background = tone(hue, saturation * .35f, dark ? 10f : 97f);
      panel = tone(hue, saturation * .80f, dark ? 23f : 88f);
      toolbarSurface = tone(hue, saturation * .70f, dark ? 19f : 92f);
      soft = tone(hue, saturation, dark ? 35f : 79f);
      ink = tone(hue, saturation * .35f, dark ? 95f : 14f);
      outline = tone(hue, saturation * .65f, dark ? 57f : 62f);
    }
    scenicInk = ink;
    if (scenic()) {
      int composite = effectiveWallpaper();
      if (androidx.core.graphics.ColorUtils.calculateContrast(ink, composite) < 4.5)
        scenicInk = readableInk(composite);
    }
    if (!backgroundInitialized
        || displayedWallpaper != images[0]
        || displayedBackground != background) {
      scene.setBackground(page(0));
      displayedWallpaper = images[0];
      displayedBackground = background;
      backgroundInitialized = true;
    }
    scene.setAccent(accent);
    scene.setAnimated(false);
    scene.setDark(dark);
    main.setBackgroundColor(Color.TRANSPARENT);
    drawer.setBackgroundColor(Color.TRANSPARENT);
    updateBars();
    ImageView avatar = drawer.findViewById(R.id.avatar);
    avatar.setBackground(shape(soft, 44));
    avatar.setClipToOutline(true);
    if (images[2] != null) avatar.setImageBitmap(images[2]);
    else avatar.setImageResource(R.drawable.avatar_dream);
    ImageView homeAvatar = main.findViewById(R.id.home_avatar);
    homeAvatar.setBackground(shape(soft, 50));
    homeAvatar.setClipToOutline(true);
    homeAvatar.setImageDrawable(avatar.getDrawable());
    paint(main);
    paint(drawer);
    ListView list = main.findViewById(R.id.nodes);
    if (list.getAdapter() instanceof BaseAdapter)
      ((BaseAdapter) list.getAdapter()).notifyDataSetChanged();
  }

  private android.graphics.drawable.Drawable page(int index) {
    if (images[0] != null) {
      // CenterCropDrawable preserves aspect ratio and clips to the viewport.
      wallpaperDrawable = new CenterCropDrawable(images[0]);
      wallpaperDrawable.setAlpha(255 - wallpaperTransparency * 255 / 100);
      return new LayerDrawable(
          new android.graphics.drawable.Drawable[] {shape(background, 0), wallpaperDrawable});
    }
    if (aurora()) {
      android.graphics.drawable.Drawable d = activity.getDrawable(R.drawable.aurora_landscape);
      if (d instanceof android.graphics.drawable.BitmapDrawable) {
        CenterCropDrawable art =
            new CenterCropDrawable(((android.graphics.drawable.BitmapDrawable) d).getBitmap());
        art.setAlpha(dark ? 235 : 84);
        return new LayerDrawable(
            new android.graphics.drawable.Drawable[] {shape(background, 0), art});
      }
    }
    return shape(background, 0);
  }

  private boolean aurora() {
    return images[0] == null && prefs.getInt("style", 0) == 0;
  }

  boolean scenic() {
    return images[0] != null || aurora();
  }

  void drawerProgress(float progress) {
    scene.setDrawerProgress(progress);
  }

  GradientDrawable glass(View view, int color, int radius) {
    if (blurred == null || scene == null) return shape(color, radius);
    GradientDrawable d =
        new Frost(view, scene, blurred, background, 255 - wallpaperTransparency * 255 / 100);
    d.setCornerRadius(dp(radius));
    d.setColor(color);
    view.setClipToOutline(true);
    return d;
  }

  void paintNodeSurface(View view) {
    int surface = view.isActivated() ? selectedSurface() : panel;
    int alpha =
        aurora()
            ? (view.isActivated() ? 196 : 150)
            : images[0] == null
                ? 255
                : Math.min(255, (view.isActivated() ? 205 : 170) * (100 - transparency) / 100);
    GradientDrawable surfaceShape = shape((surface & 0xffffff) | (alpha << 24), 20);
    if (view.isActivated()) surfaceShape.setStroke(dp(1), outline);
    view.setBackground(surfaceShape);
    view.setForeground(
        new RippleDrawable(
            ColorStateList.valueOf((accent & 0xffffff) | 0x33000000),
            null,
            shape(Color.WHITE, 20)));
    view.setClipToOutline(true);
    view.setElevation(images[0] == null ? dp(1) : 0f);
  }

  void paint(View view) {
    if (view instanceof Button || view instanceof ImageView || view.getId() == R.id.count)
      Press.install(
          view,
          view instanceof ImageView ? .82f : view.getId() == R.id.connect ? .85f : .91f,
          prefs.getBoolean("motion", true));
    if (view.getId() == R.id.home_toolbar)
      view.setBackground(
          glass(
              view,
              blurred != null
                  ? (toolbarSurface & 0xffffff) | 0x99000000
                  : scenic() ? toolbarSurface : Color.TRANSPARENT,
              20));
    if (view.getId() == R.id.appearance_page) view.setBackgroundColor(background);
    if (view.getId() == R.id.connection_card) {
      view.setBackground(blurred == null ? null : glass(view, (panel & 0xffffff) | 0x99000000, 20));
      view.setElevation(0f);
      view.setClipToOutline(blurred != null);
    } else if (view.getId() == R.id.node_card) {
      paintNodeSurface(view);
    } else if (view instanceof CardView) {
      int opacity = transparency;
      int alpha = 255 - opacity * 255 / 100;
      ((CardView) view).setRadius(dp(20));
      ((CardView) view).setCardElevation(images[0] == null ? dp(1) : 0f);
      boolean home = isOnHome(view) || view.getId() == R.id.node_card;
      int surface = view.isSelected() ? selectedSurface() : panel;
      alpha = images[0] == null ? 255 : alpha;
      ((CardView) view).setCardBackgroundColor((surface & 0xffffff) | ((alpha) << 24));
    }
    if (view instanceof ImageView
        && (view.getId() == R.id.node_symbol
            || view.getId() == R.id.node_edit
            || view.getId() == R.id.node_share))
      ((ImageView) view).setColorFilter(contentInk(view));

    if (view instanceof TextView) ((TextView) view).setShadowLayer(0, 0, 0, Color.TRANSPARENT);
    if (view instanceof RadioButton) {
      RadioButton radio = (RadioButton) view;
      radio.setButtonDrawable(null);
      radio.setTextColor(ink);
      radio.setGravity(android.view.Gravity.CENTER);
      radio.setPadding(dp(6), dp(8), dp(6), dp(8));
      int option = view.getId();
      int[] ids = {R.id.accent_0, R.id.accent_1, R.id.accent_2, R.id.accent_3, R.id.accent_4};
      int[] colors = {0xff7355b7, 0xff365eb7, 0xffa43d75, 0xff167765, 0xffa45218};
      int tone = accent;
      for (int i = 0; i < ids.length; i++) if (option == ids[i]) tone = colors[i];
      android.graphics.drawable.StateListDrawable states =
          new android.graphics.drawable.StateListDrawable();
      GradientDrawable checked = shape(mix(panel, tone, .24f), 10);
      checked.setStroke(dp(2), tone);
      GradientDrawable normal = shape(mix(panel, tone, .09f), 10);
      normal.setStroke(dp(1), mix(panel, tone, .35f));
      states.addState(new int[] {android.R.attr.state_checked}, checked);
      states.addState(new int[0], normal);
      radio.setBackgroundTintList(null);
      radio.setBackground(states);
    } else if (view instanceof Switch) {
      ((Switch) view).setThumbTintList(controlTint());
      ((Switch) view).setTrackTintList(ColorStateList.valueOf(soft));
      ((Switch) view).setTextColor(ink);
    } else if (view instanceof SeekBar) {
      ((SeekBar) view).setProgressTintList(ColorStateList.valueOf(accent));
      ((SeekBar) view).setThumbTintList(ColorStateList.valueOf(accent));
    } else if (view instanceof Button) {
      Button button = (Button) view;
      boolean power = view.getId() == R.id.connect;
      boolean scenic = scenic();
      boolean menu =
          view.getParent() instanceof View && ((View) view.getParent()).getParent() == drawer;
      if (power) {
        button.setStateListAnimator(null);
        button.setElevation(0f);
        button.setBackgroundTintList(null);
        button.setBackground(
            new RippleDrawable(
                ColorStateList.valueOf(0x55ffffff),
                new PowerDrawable(accent, 0, onAccent(), dp(20)),
                shape(Color.WHITE, 20)));
        Press.install(button, .94f, prefs.getBoolean("motion", true));
        return;
      }
      if (menu) {
        button.setTextColor(scenic ? scenicInk : ink);
        if (android.os.Build.VERSION.SDK_INT >= 23) {
          button.setCompoundDrawableTintList(ColorStateList.valueOf(scenic ? scenicInk : ink));
        }
        button.setBackgroundTintList(null);
        button.setStateListAnimator(null);
        button.setBackground(
            new RippleDrawable(
                ColorStateList.valueOf(0x33777777),
                shape(
                    view.getId() == R.id.drawer_close
                        ? (scenic ? ((accent & 0xffffff) | 0x66000000) : soft)
                        : Color.TRANSPARENT,
                    16),
                shape(Color.WHITE, 24)));
        return;
      }
      boolean toolbar =
          view.getId() == R.id.menu
              || view.getId() == R.id.theme
              || view.getId() == R.id.appearance_back
              || view.getId() == R.id.search
              || view.getId() == R.id.add
              || view.getId() == R.id.sort;
      if (toolbar) {
        Press.install(button, .91f, prefs.getBoolean("motion", true));
        button.setBackgroundTintList(null);
        button.setStateListAnimator(null);
        int fg = ink;
        android.graphics.drawable.Drawable icon =
            activity
                .getDrawable(
                    view.getId() == R.id.menu
                        ? R.drawable.toolbar_menu
                        : view.getId() == R.id.theme
                            ? R.drawable.nav_icon_8
                            : view.getId() == R.id.search
                                ? R.drawable.md_search
                                : view.getId() == R.id.add
                                    ? R.drawable.md_add
                                    : view.getId() == R.id.sort
                                        ? R.drawable.md_sort
                                        : R.drawable.toolbar_back)
                .mutate();
        icon.setTint(fg);
        icon.setBounds(0, 0, dp(24), dp(24));
        button.setText("");
        button.setPadding(dp(10), 0, dp(10), 0);
        button.setCompoundDrawables(icon, null, null, null);
        button.setBackground(
            new RippleDrawable(
                ColorStateList.valueOf(0x33777777),
                shape(
                    view.getId() == R.id.sort && scenic ? chip(toolbarSurface) : Color.TRANSPARENT,
                    16),
                shape(Color.WHITE, 16)));
        return;
      }
      boolean primary = power || view.getId() == R.id.appearance_apply;
      button.setBackgroundTintList(null);
      button.setStateListAnimator(null);
      button.setAllCaps(false);
      if (android.os.Build.VERSION.SDK_INT >= 23)
        button.setCompoundDrawableTintList(ColorStateList.valueOf(ink));
      button.setTextColor(ink);
      if (primary) button.setTextColor(onAccent());
      button.setBackground(
          new RippleDrawable(
              ColorStateList.valueOf(0x33777777),
              shape(primary ? accent : soft, 16),
              null));
    } else if (view instanceof TextView) {
      TextView text = (TextView) view;
      text.setTextColor(contentInk(view));
      if (scenic() && isInside(view, drawer)) text.setTextColor(scenicInk);
      if (scenic() && view.getId() == R.id.empty)
        text.setTextColor(readableInk(effectiveWallpaper()));

      text.setShadowLayer(0, 0, 0, Color.TRANSPARENT);
      if (view.getId() == R.id.count) {
        text.setBackground(
            new RippleDrawable(
                ColorStateList.valueOf(0x44777777),
                shape(chip(view.isSelected() ? selectedSurface() : panel), 16),
                null));
        text.setTextColor(contentInk(view));
      }
      if (view.getId() == R.id.connection_hint) text.setTextColor(contentInk(view));
    }
    if (view instanceof ViewGroup) {
      ViewGroup group = (ViewGroup) view;
      for (int i = 0; i < group.getChildCount(); i++) paint(group.getChildAt(i));
    }
  }

  private boolean isInside(View view, View ancestor) {
    android.view.ViewParent parent = view.getParent();
    while (parent instanceof View) {
      if (parent == ancestor) return true;
      parent = parent.getParent();
    }
    return false;
  }

  private boolean isOnHome(View view) {
    android.view.ViewParent parent = view.getParent();
    while (parent instanceof View) {
      if (parent == main || parent == drawer) return true;
      parent = parent.getParent();
    }
    return false;
  }

  void drawerCardProgress(float progress) {
    View card = main.findViewById(R.id.connection_card);
    card.setAlpha(1f);
  }

  int menuSurface() {
    int alpha = 255 - transparency * 255 / 100;
    return (panel & 0xffffff) | (Math.max(224, alpha) << 24);
  }

  int currentAccent() {
    return accent;
  }

  int nodeStatusColor() {
    return mix(ink, background, .12f);
  }

  private ColorStateList controlTint() {
    return new ColorStateList(
        new int[][] {new int[] {android.R.attr.state_checked}, new int[0]},
        new int[] {accent, mix(ink, background, 0.5f)});
  }

  private File file(int index) {
    return new File(activity.getFilesDir(), "appearance_" + index + ".jpg");
  }

  void bindPicker(View page, int pick, int clear, final int index) {
    page.findViewById(pick)
        .setOnClickListener(
            new View.OnClickListener() {
              @Override
              public void onClick(View v) {
                if (picking) return;
                Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                intent.setType("image/*");
                intent.addCategory(Intent.CATEGORY_OPENABLE);
                try {
                  activity.startActivityForResult(intent, 610 + index);
                  picking = true;
                } catch (RuntimeException e) {
                  message("无法打开图片选择器");
                }
              }
            });
    page.findViewById(clear)
        .setOnClickListener(
            new View.OnClickListener() {
              @Override
              public void onClick(View v) {
                versions[index]++;
                images[index] = null;
                if (index == 0) {
                  wallpaperSeedReady = false;
                  blurred = null;
                }
                worker.execute(
                    new Runnable() {
                      @Override
                      public void run() {
                        boolean ok = !file(index).exists() || file(index).delete();
                        if (!ok)
                          activity.runOnUiThread(
                              new Runnable() {
                                @Override
                                public void run() {
                                  message("删除背景失败，请重试");
                                }
                              });
                      }
                    });
                refresh();
                message("已恢复默认显示");
              }
            });
  }

  void result(int request, int result, Intent data) {
    if (request < 610 || request > 612) return;
    picking = false;
    if (result != Activity.RESULT_OK || data == null || data.getData() == null) return;
    final int index = request - 610;
    final Uri uri = data.getData();
    if (!"content".equals(uri.getScheme())) {
      message("不支持的图片来源");
      return;
    }
    final int version = ++versions[index];
    worker.execute(
        new Runnable() {
          @Override
          public void run() {
            Bitmap bitmap = null;
            File temp = new File(activity.getFilesDir(), "appearance_" + index + ".tmp");
            try {
              bitmap = decode(uri, index == 2 ? 384 : maxDimension);
              FileOutputStream out = new FileOutputStream(temp);
              try {
                if (!bitmap.compress(Bitmap.CompressFormat.JPEG, 88, out)) throw new IOException();
                out.getFD().sync();
              } finally {
                out.close();
              }
              if (!temp.renameTo(file(index))) throw new IOException();
              deliver(index, version, bitmap);
            } catch (IOException | RuntimeException | OutOfMemoryError e) {
              temp.delete();
              if (bitmap != null) bitmap.recycle();
              activity.runOnUiThread(
                  new Runnable() {
                    @Override
                    public void run() {
                      message("图片加载失败或图片过大");
                    }
                  });
            }
          }
        });
  }

  private Bitmap decode(Uri uri, int limit) throws IOException {
    return loadGlide(uri, limit);
  }

  private Bitmap loadGlide(Object model, int limit) throws IOException {
    com.bumptech.glide.request.FutureTarget<Bitmap> target =
        com.bumptech.glide.Glide.with(activity.getApplicationContext())
            .asBitmap()
            .load(model)
            .fitCenter()
            .disallowHardwareConfig()
            .diskCacheStrategy(com.bumptech.glide.load.engine.DiskCacheStrategy.NONE)
            .skipMemoryCache(true)
            .submit(limit, limit);
    try {
      Bitmap source = target.get(20, java.util.concurrent.TimeUnit.SECONDS);
      Bitmap owned = source.copy(Bitmap.Config.ARGB_8888, false);
      if (owned == null) throw new IOException("Bitmap copy failed");
      return owned;
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IOException(e);
    } catch (java.util.concurrent.TimeoutException e) {
      throw new IOException(e);
    } catch (java.util.concurrent.ExecutionException e) {
      throw new IOException(e);
    } finally {
      com.bumptech.glide.Glide.with(activity.getApplicationContext()).clear(target);
    }
  }

  void loadImages() {
    for (int i = 0; i < 3; i++) {
      if (i == 1) continue;
      final int index = i;
      final int version = versions[i];
      worker.execute(
          new Runnable() {
            @Override
            public void run() {
              try {
                if (!file(index).isFile()) return;
                Bitmap bitmap = loadGlide(file(index), index == 2 ? 384 : maxDimension);
                if (bitmap != null) deliver(index, version, bitmap);
              } catch (Exception error) {
                android.util.Log.w("MengLingAppearance", "Saved image load failed", error);
              } catch (OutOfMemoryError error) {
                android.util.Log.w("MengLingAppearance", "Saved image too large");
              }
            }
          });
    }
  }

  // 在后台提取配色和模糊纹理，主线程只接收当前版本。
  private void deliver(final int index, final int version, final Bitmap bitmap) {
    int seed = manualAccent;
    int mean = Color.GRAY;
    if (index == 0) {
      try {
        androidx.palette.graphics.Palette palette =
            androidx.palette.graphics.Palette.from(bitmap)
                .clearFilters()
                .maximumColorCount(24)
                .resizeBitmapArea(12544)
                .generate();
        // Aggregate nearby hues so a coherent large region beats a tiny accent.
        java.util.List<androidx.palette.graphics.Palette.Swatch> swatches = palette.getSwatches();
        long population = 0, red = 0, green = 0, blue = 0, neutral = 0;
        for (androidx.palette.graphics.Palette.Swatch swatch : swatches) {
          int count = swatch.getPopulation(), rgb = swatch.getRgb();
          population += count;
          red += (long) count * Color.red(rgb);
          green += (long) count * Color.green(rgb);
          blue += (long) count * Color.blue(rgb);
          if (swatch.getHsl()[1] < .09f) neutral += count;
        }
        if (population > 0)
          mean =
              Color.rgb(
                  (int) (red / population), (int) (green / population), (int) (blue / population));
        seed = mean;
        double bestScore = 0;
        double bestCoverage = 0;
        for (androidx.palette.graphics.Palette.Swatch candidate : swatches) {
          float[] h = candidate.getHsl();
          if (h[1] < .09f) continue;
          double score = 0, x = 0, y = 0, sat = 0, light = 0, coverage = 0;
          for (androidx.palette.graphics.Palette.Swatch neighbor : swatches) {
            float[] n = neighbor.getHsl();
            if (n[1] < .09f) continue;
            float distance = Math.abs(h[0] - n[0]);
            distance = Math.min(distance, 360f - distance);
            if (distance > 35f) continue;
            double proximity = 1.0 - distance / 70.0;
            coverage += neighbor.getPopulation() * proximity;
            double chroma = n[1] * (1.0 - Math.abs(2.0 * n[2] - 1.0));
            double weight = neighbor.getPopulation() * (.85 + .15 * chroma) * proximity;
            double radians = Math.toRadians(n[0]);
            score += weight;
            x += weight * Math.cos(radians);
            y += weight * Math.sin(radians);
            sat += weight * n[1];
            light += weight * n[2];
          }
          if (score > bestScore) {
            bestScore = score;
            bestCoverage = coverage;
            float hue = (float) ((Math.toDegrees(Math.atan2(y, x)) + 360.0) % 360.0);
            seed =
                androidx.core.graphics.ColorUtils.HSLToColor(
                    new float[] {hue, (float) (sat / score), (float) (light / score)});
          }
        }
        if (population > 0 && (neutral >= population * .85 || bestCoverage < population * .12)) {
          int gray =
              Math.round(
                  .2126f * Color.red(mean)
                      + .7152f * Color.green(mean)
                      + .0722f * Color.blue(mean));
          seed = Color.rgb(gray, gray, gray);
        } else if (population > 0) {
          float[] chosen = new float[3];
          androidx.core.graphics.ColorUtils.colorToHSL(seed, chosen);
          chosen[1] *= (float) Math.min(1.0, .55 + bestCoverage / population);
          seed = androidx.core.graphics.ColorUtils.HSLToColor(chosen);
        }
      } catch (RuntimeException error) {
        android.util.Log.w("MengLingAppearance", "Palette extraction failed", error);
      }
    }
    final Bitmap texture =
        index == 0 && prefs.getBoolean("blur", true) ? Frost.prepare(bitmap) : null;
    final int extractedMean = mean;
    final int extracted = seed;
    activity.runOnUiThread(
        new Runnable() {
          @Override
          public void run() {
            if (destroyed || versions[index] != version) {
              // 这两张图尚未交给界面，旧请求返回时可直接释放。
              if (texture != null && texture != bitmap) texture.recycle();
              bitmap.recycle();
              return;
            }
            images[index] = bitmap;
            if (index == 0) {
              blurred = texture;
              wallpaperSeed = extracted;
              wallpaperMean = extractedMean;
              wallpaperSeedReady = true;
            }
            refresh();
          }
        });
  }

  private void message(String text) {
    if (!destroyed) Toast.makeText(activity, text, Toast.LENGTH_SHORT).show();
  }

  void previewWallpaperOpacity(int value) {
    wallpaperTransparency = Math.max(0, Math.min(100, value));
    if (wallpaperDrawable != null)
      wallpaperDrawable.setAlpha(255 - wallpaperTransparency * 255 / 100);
  }

  void previewOpacity(View page, int value) {
    transparency = Math.max(0, Math.min(100, value));
    // Settings covers the home; defer repaint until returning.
  }

  void restoreHome() {
    refresh();
  }

  void setSettingsVisible(boolean visible) {
    settingsVisible = visible;
    updateBars();
  }

  private void updateBars() {
    boolean light =
        settingsVisible
            ? !dark
            : (scenic() ? readableInk(effectiveWallpaper()) == Color.BLACK : !dark);
    activity
        .getWindow()
        .getDecorView()
        .setSystemUiVisibility(
            View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
                | (light ? View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR : 0)
                | (light && android.os.Build.VERSION.SDK_INT >= 26
                    ? View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR
                    : 0));
  }

  void start() {
    if (scene != null) scene.resume(prefs.getBoolean("motion", true));
  }

  void stop() {
    if (scene != null) scene.pause();
  }

  void destroy() {
    destroyed = true;
    stop();
    worker.shutdownNow();
    main = null;
    drawer = null;
    scene = null;
    butterfly = null;
    displayedWallpaper = null;
    blurred = null;
    wallpaperDrawable = null;
    java.util.Arrays.fill(images, null);
  }
}
