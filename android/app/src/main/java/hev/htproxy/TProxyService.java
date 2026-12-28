package hev.htproxy;

/** 加载 Hev 原生库，类名和方法签名须与上游 JNI 接口一致。 */
public final class TProxyService {
  private static boolean loaded;

  private TProxyService() {}

  public static synchronized void ensureLoaded() {
    if (!loaded) {
      System.loadLibrary("hev-socks5-tunnel");
      loaded = true;
    }
  }

  public static native boolean TProxyStartService(String config_path, int fd);

  public static native boolean TProxyStopService();

  public static native boolean TProxyIsRunning();

  public static native long[] TProxyGetStats();
}
