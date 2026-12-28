package com.example.mengling;

import java.util.concurrent.atomic.AtomicBoolean;

/** 合并重复停止请求，串行执行资源释放。 */
final class StopGate {
  private final AtomicBoolean requested = new AtomicBoolean();
  private final Object releaseLock = new Object();

  boolean request() {
    return requested.compareAndSet(false, true);
  }

  void release(Runnable cleanup) {
    synchronized (releaseLock) {
      cleanup.run();
    }
  }
}
