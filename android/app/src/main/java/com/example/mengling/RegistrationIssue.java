package com.example.mengling;

/** 将注册响应映射为提示和重试时间。 */
final class RegistrationIssue {
  private RegistrationIssue() {}

  static boolean manual(int code) {
    return code >= 400 && code < 500 && code != 408 && code != 425 && code != 429;
  }

  static long retryDelay(int code) {
    return code == 429 ? 120000L : 15000L;
  }

  static String stage(boolean proof) {
    return proof ? "register_verify" : "register_challenge";
  }

  static String description(int code, boolean proof) {
    String step = proof ? "注册签名验证" : "申请注册挑战";
    if (code == 403)
      return step
          + "被拒绝（HTTP 403）。"
          + (proof ? "请管理员检查注册开关、挑战有效期和双签验证。" : "请管理员检查是否手动关闭注册；也可能是身份校验失败。")
          + "处理后点击重试。";
    if (code == 409) return step + "身份冲突（HTTP 409）。保留原密钥，请管理员核对设备。";
    if (code == 429) return step + "限流（HTTP 429），120 秒后自动重试。";
    return step + "失败（HTTP " + code + "）。" + (manual(code) ? "请检查节点与服务端后重试。" : "稍后自动重试。");
  }
}
