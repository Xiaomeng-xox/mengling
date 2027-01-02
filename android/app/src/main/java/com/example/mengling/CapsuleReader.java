package com.example.mengling;

import java.util.Arrays;

/** Incremental Capsule Protocol reader for CONNECT-UDP. Unknown types are skipped. */
final class CapsuleReader {
  private long type = -1, remaining = -1, value;
  private int extra, offset;
  private byte[] body;

  boolean feed(byte[] data, H3Lane.Stream stream) {
    for (byte item : data) {
      if (remaining < 0) {
        if (extra == 0) {
          extra = (1 << ((item & 255) >>> 6)) - 1;
          value = item & 63;
        } else {
          value = (value << 8) | (item & 255);
          extra--;
        }
        if (extra != 0) continue;
        if (type < 0) {
          type = value;
          continue;
        }
        remaining = value;
        if (type == 0) {
          if (remaining == 0) return false;
          if (remaining <= 1358) body = new byte[(int) remaining];
        }
      } else {
        if (body != null) body[offset++] = item;
        remaining--;
      }
      if (remaining != 0) continue;
      if (body != null) {
        int size = 1 << ((body[0] & 255) >>> 6);
        if (size > offset) return false;
        boolean known = (body[0] & 63) == 0;
        for (int i = 1; i < size; i++) known &= body[i] == 0;
        if (known && offset - size <= 1350) stream.onPacket(Arrays.copyOfRange(body, size, offset));
        body = null;
        offset = 0;
      }
      type = remaining = -1;
    }
    return true;
  }
}
