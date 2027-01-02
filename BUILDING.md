# 构建 / Building
- Rust: `cd server && cargo build --release --locked`。
- Android: 打开 `android/`；现有桌面配置使用 `gradle -PmlDesktopBuild :app:assembleDebug`，需安装匹配的 SDK/NDK/CMake/Gradle/JDK。AIDE 使用原有非 desktop 配置。
- 依赖树：在 android/ 执行 `gradle -PmlDesktopBuild :app:dependencies --configuration releaseRuntimeClasspath`。保存输出并核对每个解析版本的 POM、AAR/JAR 内许可及原生依赖。
- 原生库校验：`cd android/app/src/main/jniLibs && sha256sum -c SHA256SUMS`。这仅证明文件与清单一致，不证明来源。
- Geo 数据为可选项。若要在 APK 中内置路由数据库，构建前将同一来源、同一版本的 `geoip.dat` 和 `geosite.dat` 放入 `android/app/src/main/assets/geo/` 即可。客户端会根据文件内容生成索引。也可在安装后导入或按需下载。分发前请确认数据许可。详见 [Geo 说明](android/app/src/main/assets/geo/README.md)。
- ARM64 quiche 见 android/quiche-ech，其他原生库上游构建配方尚未取得；CMake 只构建 mlh3 JNI 桥，不会重建 quiche/HEV/libc++。见 THIRD_PARTY.md。

## 故障隔离回归

服务端在 `server/` 执行 `cargo test --locked`，随后执行 `cargo build --release --locked`。Linux 测试需要可用的回环监听端口和临时目录。

客户端回归入口为 `android/tests/RelayRegression.java`，放在应用源码集外。在桌面 JVM 运行时，使用未混淆的应用 class 文件，类路径中优先放 OkHttp JVM 5.5.1、Conscrypt OpenJDK Uber 2.5.2，再放 Android API、Kotlin、Okio 和项目其余依赖。Android 实现的日志接口依赖系统原生库，不能直接用于桌面 JVM。以下命令从项目根目录执行，`ML_TEST_CP` 指向上述类路径。

```sh
out=$(mktemp -d)
javac -proc:none -cp "$ML_TEST_CP" -d "$out" android/tests/RelayRegression.java
java -cp "$out:$ML_TEST_CP" com.example.mengling.RelayRegression --slow
```

`--slow` 让上传线程实际等待 23 秒。测试用未连接的套接字模拟池状态，直接向事件处理函数传入流事件。Android 正式包仍需单独验证混淆、JNI 和真实传输。

### 双端回归与 H3 诊断

在项目根目录配置上述 ML_TEST_CP 后执行 `sh android/tests/run-regression.sh --slow`。脚本分别运行 Rust 单元测试、H3 调度测试和 JVM 回归，退出码 0 表示全部通过，1 表示有失败，2 表示因工具或依赖不足跳过。它不会启动 VPN 或替代真机网络联测。

新版 Android 在已授权的 monitor-v1 请求中附带 `x-ml-h3-stats: 1`。服务端按需返回 h3_up_v1 和 h3_down_v1，旧版继续读取原累计字段。每个阶段记录包数和有效载荷字节数。统计从已绑定连接上可解析的数据报和目标套接字收到的回复开始。超长数据报若被系统截断，只能统计可见字节。

上行提交指服务端 UDP 套接字接受发送，下行提交指 quiche 接受数据报。两者均无法证明送达。本地丢弃按收到增量减提交增量、再减在途增量计算。入队与长等待单列，不重复扣减。等待至少 500 ms 的包仍按既有策略处理。平均排队仅覆盖实际出队的包。监控快照不含目标、内容或票据。


### H3 多连接实验

从项目根目录执行以下命令，仅需 JDK 17 或更高版本。使用模拟连接，不依赖 Android 类或网络。

```sh
out=$(mktemp -d)
java -m jdk.compiler/com.sun.tools.javac.Main -proc:none -d "$out" \
  android/app/src/main/java/com/example/mengling/H3Pool.java android/tests/H3PoolRegression.java
java -cp "$out" com.example.mengling.H3PoolRegression
```

真机对照时开启 UDP 转发、关闭强制 H2，分别关闭和开启「H3 多连接实验」后重连。使用相同总负载和多个并发 UDP 目标。第二条连接需等待独立的绑定票据及新流，确认两条均已绑定再注入单连接故障。对照健康流中断数、受影响流恢复时间和总资源占用。关闭实验并重连可恢复单连接上限。

### H3 动态扩缩容实验

沿用上面的 H3PoolRegression 命令。该用例使用模拟时钟、模拟连接，覆盖持续等待、负载反弹、冷却、控制连接更换、排空时另一条连接故障和 100 次扩缩循环。它不测真实链路性能。

在 VPN 设置中启用 UDP 转发，关闭强制 H2。每次切换方案后保存、断开并重连。用同一设备、节点和 UDP 总负载做三组对照。

| 组别 | H3 多连接实验 | H3 动态扩缩容实验 |
|---|---|---|
| 单连接基线 | 关 | 关 |
| 固定双连接上限 | 开 | 关 |
| 动态多连接 | 开 | 开 |

动态组先观察单条连接，保持多个 UDP 目标并发，在持续开流阻塞或等待可写期间加入新流。检查监控中本机预算、扩容尝试数和每条连接的实际绑定状态。降低负载后保留一条长流，确认排空期间原流不被主动切断。观察约 30 秒低负载采样及最后一条流结束后的回收。再检查冷却期内短时突发不会频繁建连。采样周期和票据刷新会影响实际时刻。

记录有效吞吐、小流延迟 P95/P99、丢包率、CPU、常驻内存、文件描述符、耗电及健康流中断数。若出现健康流中断或收益不可重复，关闭两个实验开关并重连。动态组没有额外流量额度，硬件及服务端压力会阻止扩容。

动态模式从单连接起步，按需分配新槽位，不预建连接。保持每条可用连接均有等待，在此前后分别记录 H3 业务字节与时间。验证动态组可超过两条，也要测试余量充足但持续扩容没有吞吐收益的场景。连接数随本地资源、服务端压力、有效票据和真实负载变化，不保证达到指定数量。两项实验开关默认关闭。

H3PoolRegression 用 1、2、3、7、17 作为模拟预算。多组预算只用于验证资源变化。另设 16 条预算和固定总吞吐以检查暂停扩容。真实运行值来自 VpnSettings.Budget、用户 UDP 并发设置和线程池可用性。已有授权、设备总配额及用户主动设置的速率目标继续有效。
