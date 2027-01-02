# 梦灵 ECH 4.5 真机测试

适用 ARM64 Android 12 和 Linux x86_64 直连测试源站。测试 APK 仅申请联网权限，包名 com.example.mengling.echlab。无需开启 VPN，不读正式节点库，不发设备身份、授权请求或业务数据。独立测试签名，验证结束可卸载。测试机已有同包名且签名不同的实验版时请先核实来源。

## 1. 服务端

仓库提供测试源码。请先按[构建说明](../../BUILDING.md)编译 Linux 服务端，准备 Python 3 和 OpenSSL。下方命令从仓库根目录运行。

用能读取测试证书的普通账号运行。使用自有的两个不同域名，内层域名必须有手机信任的有效证书，建议证书同时覆盖外层。将下列示例域名、证书路径替换为实际值。私钥留在服务端。

```sh
export ML_SERVER="$PWD/server/target/release/mengling-server"
sh tests/android-ech/start.sh node.example.org public.example.org /path/fullchain.pem /path/privkey.pem 8443
```

脚本前台监听所有 IPv4 地址的 TCP 和 UDP 8443，禁用中转功能，使用临时数据库与独立随机 ECH 私钥，不修改现有服务、防火墙或 443。建议只允许测试手机访问这个端口。若 8443 已占用可换一个空闲高端口。确认有 H3 CONNECT-UDP listening 且进程没有退出。保持 SSH 窗口，结束按 Ctrl+C。重启要重新复制链接。

## 2. 手机

1. 安装 MengLing-ECH-Test-4.5.apk，使用能直达该服务器的网络。
2. 从受信任的 SSH 窗口复制完整 ml:// 链接到第一栏。第二栏填写服务器实际公网 IPv4，不能填 CDN 边缘 IP。端口来自链接。
3. 点「验证 H2 与 H3」。检查同一测试时段服务器控制台对应的记录。单人单次测试，避免混入其他连接。

| 观察 | 判定 |
|---|---|
| 缺配置时本机已阻止握手 | 离线策略检查通过，尚未联网验证 |
| 手机 H2 收到 SETTINGS 且 Exporter 正常，服务器出现 h2_ech_accepted | 本次 H2 服务端接受 ECH |
| 手机 H3 确认 ECH 与证书，服务器出现 h3_ech_accepted | 本次 H3 双端确认 ECH |
| 只有 H2 成功 | 排查 UDP 端口、网络、H3 监听及原生库。H2 失败时本工具不会继续 H3，因为缺少可信的叶证书 |
| EchConfigMismatchException | 检查是否重启过服务、链接过期或指向别的端点 |
| 证书失败 | 检查域名、证书链、有效期和手机时间。不要关闭验证 |
| 强制策略失败 | 记录手机系统、ROM 和显示的异常类型。不能仅凭系统版本判断 |

连接结束时可能出现 EOF。没有对应接受记录不能宣称通过。实验不涵盖设备双签、VPN 数据通道、真实业务、断线恢复、会话恢复或性能。手机提示与服务器阶段记录可以用于复核，分享前遮住链接、地址和身份信息。

## 3. 与 Cloudflare 的关系

本实验不要求使用 CDN，也不需要账号权限。普通反向代理在边缘终止 TLS。手机和边缘、边缘和源站是不同握手，不能用边缘 ECH 证明梦灵源站 ECH 或代替同一 TLS 连接的 Exporter 绑定。不要用仅受 Cloudflare 信任的源站证书做手机直连测试。

## 4. 项目接入与复现

在独立测试节点的 TOML 文末加入下方设置。未配置时沿用原来的 rustls H2。启用后 H2 与 H3 都要求 ECH，旧客户端不能继续使用此节点。服务端使用原始 32 字节独立随机密钥，权限 0600，仅在首次配置时创建，切勿覆盖任何已有密钥。

```toml
[node_ech]
public_name = "public.example.org"
key_file = "/absolute/path/ech.secret"
```

可在空目录运行 (umask 077; openssl rand 32 > ech.secret) 创建密钥。启动前先执行 mengling-server node.toml check-config，再用 mengling-server node.toml node-url 生成完整链接，避免复制省略参数的简短分享链接。正式节点的 H3 还需启用相应中转及 UDP 设置。节点面板 34 支持手动双钥轮换，导出仅含当前公有配置。尚未自动发现 DNS HTTPS 记录。自带配置时失败关闭。未带配置的 auto 使用普通 TLS，有域名暴露风险。

在项目 tests/android-ech 目录执行 sh loopback.sh 可复现本地对照，需 Rust 工具链、CMake、libclang、JDK、Python、OpenSSL，并将 CONSCRYPT_JAR 指向 conscrypt-openjdk-uber-2.10.0.jar 绝对路径。使用回环端口 28443 与 29443 和临时自签证书。测试替换内外域名并检查 H2 首条 TLS 记录里是否出现两个合成名字，不还原任何第三方数据。

独立 APK 的 build.sh 需设置 ANDROID_JAR、BUILD_TOOLS、ANDROID_NDK_HOME、CONSCRYPT_AAR 绝对路径。每次构建生成新测试签名。ARM64 库构建见 android/quiche-ech/build-arm64.sh，使用 Linux、NDK r27d、CMake、libclang、Rust aarch64-linux-android 目标，构建前保留原库副本。重建后需更新原生摘要并重新编译 JNI，不能混用旧桥接库。
