package com.example.mengling;

import java.util.concurrent.CountDownLatch;

/** One response or timeout owns the open. Upload starts only after the SOCKS reply. */
final class TcpOpen {
  private final long deadline;
  private final CountDownLatch ready = new CountDownLatch(1);
  private boolean pending = true;
  private boolean accepted;

  TcpOpen(long deadline) {
    this.deadline = deadline;
  }

  synchronized boolean claim() {
    if (!pending || deadline - System.nanoTime() <= 0) return false;
    pending = false;
    return true;
  }

  synchronized boolean expire() {
    if (!pending) return false;
    pending = false;
    ready.countDown();
    return true;
  }

  void startUpload() {
    accepted = true;
    ready.countDown();
  }

  synchronized void abortUpload() {
    pending = false;
    ready.countDown();
  }

  boolean awaitUpload() throws InterruptedException {
    ready.await();
    return accepted;
  }
}
