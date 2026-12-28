package com.example.mengling;

import android.content.Context;
import android.os.Build;
import hev.htproxy.TProxyService;
import java.io.File;
import java.util.zip.ZipFile;

/** 检查设备兼容性，通过 TProxyService 启停 Hev 隧道。 */
final class HevBridge {
  HevBridge(Context context) {
    // Upstream AAR declares minSdkVersion 29. Preserve the app install range.
    if (Build.VERSION.SDK_INT < 29) {
      Diagnostics.event("vpn", "native_sdk", "requires_api_29", -1);
      throw new IllegalStateException("Hev requires Android 10 or later");
    }
    // APKs may load directly from uncompressed lib entries, so absence from
    // nativeLibraryDir alone is not a definitive error.
    String abi = Build.SUPPORTED_ABIS.length == 0 ? "unknown" : Build.SUPPORTED_ABIS[0];
    Diagnostics.event("vpn", "native_abi", abi.replace('-', '_'), -1);
    try {
      File f = new File(context.getApplicationInfo().nativeLibraryDir, "libhev-socks5-tunnel.so");
      Diagnostics.event("vpn", "native_disk", f.isFile() ? "present" : "not_extracted", -1);
      ZipFile z = new ZipFile(context.getApplicationInfo().sourceDir);
      try {
        boolean found = false;
        for (String a : Build.SUPPORTED_ABIS) {
          if (z.getEntry("lib/" + a + "/libhev-socks5-tunnel.so") != null) found = true;
        }
        Diagnostics.event(
            "vpn", "native_apk", found ? "compatible_entry" : "no_compatible_entry", -1);
      } finally {
        z.close();
      }
    } catch (Exception e) {
      Diagnostics.failure("vpn", "native_probe", e, -1);
    }
    TProxyService.ensureLoaded();
    Diagnostics.event("vpn", "native_load", "ok", -1);
  }

  boolean start(String path, int fd) {
    return TProxyService.TProxyStartService(path, fd);
  }

  boolean stop() {
    return TProxyService.TProxyStopService();
  }

  boolean running() {
    return TProxyService.TProxyIsRunning();
  }
}
