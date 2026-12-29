# 构建 / Building
- Rust: `cd server && cargo build --release --locked`。
- Android: 打开 `android/`；现有桌面配置使用 `gradle -PmlDesktopBuild :app:assembleDebug`，需安装匹配的 SDK/NDK/CMake/Gradle/JDK。AIDE 使用原有非 desktop 配置。未在本轮验证工具链。
- 依赖树：在 android/ 执行 `gradle -PmlDesktopBuild :app:dependencies --configuration releaseRuntimeClasspath`。保存输出并核对每个解析版本的 POM、AAR/JAR 内许可及原生依赖。
- 原生库校验：`cd android/app/src/main/jniLibs && sha256sum -c SHA256SUMS`。这仅证明文件与清单一致，不证明来源。
- Geo 数据为可选项。若要在 APK 中内置路由数据库，构建前将同一来源、同一版本的 `geoip.dat` 和 `geosite.dat` 放入 `android/app/src/main/assets/geo/` 即可。客户端会根据文件内容生成索引。也可在安装后导入或按需下载。分发前请确认数据许可。详见 [Geo 说明](android/app/src/main/assets/geo/README.md)。
- 原生库上游构建配方尚未取得；CMake 只构建 mlh3 JNI 桥，不会重建 quiche/HEV/libc++。见 THIRD_PARTY.md。
