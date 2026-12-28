package com.example.mengling;

import android.content.ClipData;
import android.graphics.*;
import android.view.*;
import android.widget.ListView;

/** 根据原始列表位置计算拖动目标，松手后才提交排序。 */
final class NodeDrag implements View.OnDragListener, Runnable {
  interface Commit {
    void move(int from, int to);
  }

  private final ListView list;
  private final Commit commit;
  private final boolean motion;
  private int source = -1, target = -1, step, edge;
  private float cursor;
  private final int threshold;

  NodeDrag(ListView list, boolean motion, Commit commit) {
    this.list = list;
    this.motion = motion;
    this.commit = commit;
    threshold = Math.round(42 * list.getResources().getDisplayMetrics().density);
    list.setOnDragListener(this);
  }

  boolean active() {
    return source >= 0;
  }

  boolean start(final View row) {
    if (active() || !row.isAttachedToWindow() || row.getHeight() == 0) return false;
    source = list.getPositionForView(row);
    if (source < 0) return false;
    target = source;
    step = row.getHeight() + list.getDividerHeight();
    row.setPressed(false);
    row.jumpDrawablesToCurrentState();
    View.DragShadowBuilder shadow =
        new View.DragShadowBuilder(row) {
          @Override
          public void onProvideShadowMetrics(Point size, Point touch) {
            size.set(Math.max(1, row.getWidth()), Math.max(1, row.getHeight()));
            touch.set(size.x / 2, size.y / 2);
          }

          @Override
          public void onDrawShadow(Canvas c) {
            int save = c.save();
            c.scale(.99f, .99f, row.getWidth() / 2f, row.getHeight() / 2f);
            row.draw(c);
            Paint shade = new Paint(Paint.ANTI_ALIAS_FLAG);
            shade.setColor(0x307050bc);
            float radius = row.getResources().getDisplayMetrics().density * 20;
            c.drawRoundRect(0, 0, row.getWidth(), row.getHeight(), radius, radius, shade);
            c.restoreToCount(save);
          }
        };
    boolean ok = false;
    try {
      ClipData empty = ClipData.newPlainText("", "");
      ok =
          android.os.Build.VERSION.SDK_INT >= 24
              ? row.startDragAndDrop(empty, shadow, this, 0)
              : row.startDrag(empty, shadow, this, 0);
      if (ok) {
        row.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
        position(false);
      }
    } catch (RuntimeException unavailable) {
      ok = false;
    }
    if (!ok) cancel();
    return ok;
  }

  static int offset(int index, int from, int to) {
    if (index > from && index <= to) return -1;
    if (index < from && index >= to) return 1;
    return 0;
  }

  void bind(View row, int index) {
    row.animate().cancel();
    row.setAlpha(index == source ? 0f : 1f);
    row.setTranslationY(active() ? offset(index, source, target) * step : 0);
  }

  private void position(boolean animate) {
    for (int j = 0; j < list.getChildCount(); j++) {
      View row = list.getChildAt(j);
      int i = list.getFirstVisiblePosition() + j;
      float y = active() ? offset(i, source, target) * step : 0;
      row.animate().cancel();
      row.setAlpha(i == source ? 0f : 1f);
      if (animate && motion) row.animate().translationY(y).setDuration(165).start();
      else row.setTranslationY(y);
      row.invalidate();
    }
  }

  private void update() {
    int nearest = -1;
    float distance = Float.MAX_VALUE;
    for (int i = 0; i < list.getChildCount(); i++) {
      View v = list.getChildAt(i);
      float d = Math.abs((v.getTop() + v.getBottom()) * .5f - cursor);
      if (d < distance) {
        distance = d;
        nearest = list.getFirstVisiblePosition() + i;
      }
    }
    if (nearest >= 0 && nearest != target) {
      target = nearest;
      position(true);
    }
  }

  @Override
  public void run() {
    if (!active() || edge == 0 || !list.isShown() || !list.canScrollList(edge)) return;
    list.scrollListBy(edge * Math.max(1, threshold / 8));
    update();
    list.postOnAnimation(this);
  }

  void cancel() {
    list.removeCallbacks(this);
    edge = 0;
    source = target = -1;
    position(false);
  }

  @Override
  public boolean onDrag(View v, DragEvent e) {
    if (e.getLocalState() != this || !active()) return false;
    switch (e.getAction()) {
      case DragEvent.ACTION_DRAG_LOCATION:
        cursor = e.getY();
        update();
        int next = cursor < threshold ? -1 : cursor > list.getHeight() - threshold ? 1 : 0;
        if (next != edge) {
          edge = next;
          list.removeCallbacks(this);
          if (edge != 0) list.postOnAnimation(this);
        }
        break;
      case DragEvent.ACTION_DRAG_EXITED:
        edge = 0;
        list.removeCallbacks(this);
        break;
      case DragEvent.ACTION_DROP:
        cursor = e.getY();
        update();
        int a = source, b = target;
        cancel();
        if (a != b) commit.move(a, b);
        if (motion) {
          final int dest = b;
          list.postOnAnimation(
              new Runnable() {
                public void run() {
                  if (active() || !list.isAttachedToWindow()) return;
                  View row = list.getChildAt(dest - list.getFirstVisiblePosition());
                  if (row != null) {
                    row.setAlpha(.65f);
                    row.setTranslationY(-step * .09f);
                    row.animate().alpha(1f).translationY(0).setDuration(185).start();
                  }
                }
              });
        }
        break;
      case DragEvent.ACTION_DRAG_ENDED:
        cancel();
        break;
      default:
        break;
    }
    return true;
  }
}
