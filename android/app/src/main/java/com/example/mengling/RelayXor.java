package com.example.mengling;

/** 只对帧元数据做可逆变换，业务内容由 TLS 保护。 */
final class RelayXor {
  private final byte[] mask;
  private int offset;

  RelayXor(byte[] key, boolean down) {
    if (key.length < RelayFrame.MIN || key.length > RelayFrame.MAX)
      throw new IllegalArgumentException("mask_size");
    mask = key;
    offset = down ? key.length / 2 : 0;
  }

  void apply(byte[] metadata, int n) {
    if (n < 0 || n > metadata.length) throw new IllegalArgumentException("metadata_size");
    for (int i = 0; i < n; i++) {
      metadata[i] ^= mask[offset];
      if (++offset == mask.length) offset = 0;
    }
  }

  static String hex(byte[] data) {
    StringBuilder b = new StringBuilder(data.length * 2);
    for (byte v : data) {
      b.append(Character.forDigit((v & 255) >>> 4, 16));
      b.append(Character.forDigit(v & 15, 16));
    }
    return b.toString();
  }
}
