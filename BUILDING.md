# 构建 / Building
- Rust: `cd server && cargo build --release --locked`。
- Android: 打开 `android/`；现有桌面配置使用 `gradle -PmlDesktopBuild :app:assembleDebug`，需安装匹配的 SDK/NDK/CMake/Gradle/JDK。AIDE 使用原有非 desktop 配置。未在本轮验证工具链。
- 依赖树：在 android/ 执行 `gradle -PmlDesktopBuild :app:dependencies --configuration releaseRuntimeClasspath`。保存输出并核对每个解析版本的 POM、AAR/JAR 内许可及原生依赖。
- 原生库校验：`cd android/app/src/main/jniLibs && sha256sum -c SHA256SUMS`。这仅证明文件与清单一致，不证明来源。
- Geo：仅使用有权取得的匹配数据；在 assets/geo/ 执行 `sha256sum -c SHA256SUMS`。现有索引依赖固定偏移；不同版本不可直接替换。当前没有验证运行时导入或缺失数据时的路由行为。未完成许可确认前不要分发包含数据的 APK。
- 原生库上游构建配方尚未取得；CMake 只构建 mlh3 JNI 桥，不会重建 quiche/HEV/libc++。见 THIRD_PARTY.md。
