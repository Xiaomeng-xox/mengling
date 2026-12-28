package com.example.mengling;

import android.app.Activity;
import android.app.Dialog;
import android.content.DialogInterface;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.graphics.Color;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.os.Build;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.util.ArrayList;

/** 管理当前 Activity 的主题对话框，只在主线程操作。 */
final class MengDialog extends Dialog {
  private static final ArrayList<MengDialog> ACTIVE = new ArrayList<MengDialog>();
  private final Builder spec;
  private final Button[] buttons = new Button[3];
  private final int ink, panel, soft, accent, onAccent;

  private MengDialog(Builder spec) {
    super(spec.activity);
    this.spec = spec;
    accent = spec.accent;
    boolean dark = (spec.activity.getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES;
    ink = dark ? 0xfff4f0fa : 0xff24212d;
    panel = blend(dark ? 0xff20202a : Color.WHITE, accent, 0.06f);
    soft = blend(panel, accent, 0.16f);
    onAccent = dark ? 0xff171421 : Color.WHITE;
    requestWindowFeature(Window.FEATURE_NO_TITLE);
    setContentView(R.layout.dialog_meng);
    View surface = findViewById(R.id.dialog_panel);
    surface.setBackground(shape(panel, 24));
    TextView title = findViewById(R.id.dialog_title);
    title.setTextColor(ink);
    title.setText(spec.title);
    title.setVisibility(spec.title == null ? View.GONE : View.VISIBLE);
    TextView message = findViewById(R.id.dialog_message);
    message.setTextColor(ink);
    message.setText(spec.message);
    message.setVisibility(spec.message == null ? View.GONE : View.VISIBLE);
    LinearLayout body = findViewById(R.id.dialog_body);
    if (spec.content != null) {
      body.addView(spec.content);
      tintContent(spec.content);
    }
    ScrollView scroll = findViewById(R.id.dialog_scroll);
    scroll.setLayoutParams(new LinearLayout.LayoutParams(-1, -2));
    LinearLayout actions = findViewById(R.id.dialog_actions);
    addAction(actions, 0, DialogInterface.BUTTON_POSITIVE, spec.positive, spec.positiveAction);
    addAction(actions, 1, DialogInterface.BUTTON_NEGATIVE, spec.negative, spec.negativeAction);
    addAction(actions, 2, DialogInterface.BUTTON_NEUTRAL, spec.neutral, spec.neutralAction);
    Window window = getWindow();
    if (window != null) {
      window.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
      window.addFlags(WindowManager.LayoutParams.FLAG_DIM_BEHIND);
      window.setDimAmount(0.40f);
      window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
      window.setWindowAnimations(0);
    }
    setCanceledOnTouchOutside(true);
    setOnDismissListener(
        new DialogInterface.OnDismissListener() {
          @Override
          public void onDismiss(DialogInterface dialog) {
            ACTIVE.remove(MengDialog.this);
          }
        });
  }

  private int dp(int n) {
    return Math.round(n * getContext().getResources().getDisplayMetrics().density);
  }

  private static int blend(int a, int b, float f) {
    return Color.rgb(
        Math.round(Color.red(a) * (1 - f) + Color.red(b) * f),
        Math.round(Color.green(a) * (1 - f) + Color.green(b) * f),
        Math.round(Color.blue(a) * (1 - f) + Color.blue(b) * f));
  }

  private GradientDrawable shape(int color, int radius) {
    GradientDrawable drawable = new GradientDrawable();
    drawable.setColor(color);
    drawable.setCornerRadius(dp(radius));
    return drawable;
  }

  private void styleButton(Button button, boolean primary) {
    button.setAllCaps(false);
    Press.install(button, .91f, spec.motion);
    button.setBackgroundTintList(null);
    button.setTextColor(primary ? onAccent : ink);
    button.setBackground(
        new RippleDrawable(
            ColorStateList.valueOf(0x33777777), shape(primary ? accent : soft, 14), null));
    button.setMinHeight(dp(48));
  }

  private void tintContent(View view) {
    if (view instanceof EditText) {
      EditText input = (EditText) view;
      input.setTextColor(ink);
      input.setHintTextColor(blend(ink, panel, 0.40f));
      input.setBackgroundTintList(ColorStateList.valueOf(accent));
    } else if (view instanceof android.widget.Switch) {
      ((android.widget.Switch) view).setTextColor(ink);
    } else if (view instanceof Button) {
      styleButton((Button) view, false);
    } else if (view instanceof TextView) {
      ((TextView) view).setTextColor(ink);
    }
    if (view instanceof ViewGroup) {
      ViewGroup group = (ViewGroup) view;
      for (int i = 0; i < group.getChildCount(); i++) {
        tintContent(group.getChildAt(i));
      }
    }
  }

  private void addAction(
      LinearLayout parent,
      int index,
      final int which,
      String label,
      final DialogInterface.OnClickListener action) {
    if (label == null)
      return;
    Button button = new Button(getContext());
    button.setText(label);
    styleButton(button, index == 0);
    if (index == 0 && "删除".equals(label)) {
      button.setTextColor(Color.WHITE);
      button.setBackground(
          new RippleDrawable(ColorStateList.valueOf(0x55ffffff), shape(0xffad293e, 16), null));
    }
    LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
    params.topMargin = dp(6);
    parent.addView(button, params);
    buttons[index] = button;
    button.setOnClickListener(
        new View.OnClickListener() {
          @Override
          public void onClick(View view) {
            dismiss();
            if (action != null)
              action.onClick(MengDialog.this, which);
          }
        });
  }

  Button getButton(int which) {
    return buttons[which == DialogInterface.BUTTON_POSITIVE
        ? 0
        : which == DialogInterface.BUTTON_NEGATIVE ? 1 : 2];
  }

  @Override
  public void show() {
    if (spec.activity.isFinishing() || spec.activity.isDestroyed())
      return;
    super.show();
    if (!ACTIVE.contains(this))
      ACTIVE.add(this);
    Window window = getWindow();
    if (window != null) {
      int width = Math.min(dp(420), getContext().getResources().getDisplayMetrics().widthPixels - dp(32));
      window.setLayout(Math.max(dp(120), width), -2);
    }
    ScrollView scroll = findViewById(R.id.dialog_scroll);
    int screen = getContext().getResources().getDisplayMetrics().heightPixels;
    int width = Math.max(
        dp(80),
        Math.min(dp(420), getContext().getResources().getDisplayMetrics().widthPixels - dp(32))
            - dp(40));
    View title = findViewById(R.id.dialog_title), actions = findViewById(R.id.dialog_actions);
    title.measure(
        View.MeasureSpec.makeMeasureSpec(width, View.MeasureSpec.EXACTLY),
        View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED));
    actions.measure(
        View.MeasureSpec.makeMeasureSpec(width, View.MeasureSpec.EXACTLY),
        View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED));
    int max = Math.max(
        dp(80),
        Math.min(
            screen * 2 / 3,
            screen - title.getMeasuredHeight() - actions.getMeasuredHeight() - dp(136)));
    scroll.measure(
        View.MeasureSpec.makeMeasureSpec(
            Math.max(
                dp(80),
                Math.min(
                    dp(420),
                    getContext().getResources().getDisplayMetrics().widthPixels - dp(32))
                    - dp(40)),
            View.MeasureSpec.AT_MOST),
        View.MeasureSpec.makeMeasureSpec(max, View.MeasureSpec.AT_MOST));
    scroll.setLayoutParams(new LinearLayout.LayoutParams(-1, scroll.getMeasuredHeight()));
    if (spec.motion
        && (Build.VERSION.SDK_INT < 26 || android.animation.ValueAnimator.areAnimatorsEnabled())) {
      View surface = findViewById(R.id.dialog_panel);
      surface.setAlpha(0f);
      surface.setScaleX(0.92f);
      surface.setScaleY(0.92f);
      surface.animate().alpha(1f).scaleX(1f).scaleY(1f).setDuration(180).start();
    }
  }

  @Override
  public void dismiss() {
    View surface = findViewById(R.id.dialog_panel);
    if (surface != null)
      surface.animate().cancel();
    ACTIVE.remove(this);
    super.dismiss();
  }

  static void dismissAll(Activity activity) {
    for (int i = ACTIVE.size() - 1; i >= 0; i--) {
      MengDialog dialog = ACTIVE.get(i);
      if (dialog.spec.activity == activity)
        dialog.dismiss();
    }
  }

  static final class Builder {
    final Activity activity;
    final int accent;
    final boolean motion;
    String title, message, positive, negative, neutral;
    View content;
    DialogInterface.OnClickListener positiveAction, negativeAction, neutralAction;

    Builder(Activity activity, int accent, boolean motion) {
      this.activity = activity;
      this.accent = accent;
      this.motion = motion;
    }

    Builder setTitle(String value) {
      title = value;
      return this;
    }

    Builder setMessage(String value) {
      message = value;
      return this;
    }

    Builder setView(View value) {
      content = value;
      return this;
    }

    Builder setPositiveButton(String label, DialogInterface.OnClickListener action) {
      positive = label;
      positiveAction = action;
      return this;
    }

    Builder setNegativeButton(String label, DialogInterface.OnClickListener action) {
      negative = label;
      negativeAction = action;
      return this;
    }

    Builder setNeutralButton(String label, DialogInterface.OnClickListener action) {
      neutral = label;
      neutralAction = action;
      return this;
    }

    MengDialog create() {
      return new MengDialog(this);
    }

    MengDialog show() {
      MengDialog dialog = create();
      dialog.show();
      return dialog;
    }
  }
}
