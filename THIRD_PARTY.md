# 第三方组件 / Third-party components
第三方许可独立于梦灵 LICENSE。以下为现有文件及候选上游线索，不代表完成版本溯源或许可证审计。

| 组件 | 版本或证据 | 上游线索 / 待核实事项 |
|---|---|---|
| HEV | 官方渠道，具体版本未确认 | https://github.com/heiher/hev-socks5-tunnel — MIT；具体版本及子模块许可待核 |
| lwIP | 是否内嵌及版本待核 | https://savannah.nongnu.org/projects/lwip/ — 对应版权全文 |
| libyaml | 是否内嵌及版本待核 | https://github.com/yaml/libyaml — 对应版权全文 |
| hev-task-system | 是否内嵌及版本待核 | https://github.com/heiher/hev-task-system — 对应版权全文 |
| hev-socks5-core | 上游子模块 | https://github.com/heiher/hev-socks5-core — 对应许可待核 |
| quiche | Android 0.30.2 + boring 5.7.2，见 android/quiche-ech/Cargo.lock | https://github.com/cloudflare/quiche — BSD-2-Clause；内嵌组件许可待核 |
| libc++ | 版本未知 | https://github.com/llvm/llvm-project — 核实 NDK 来源、LLVM 许可及例外 |
| Cronet | Gradle 声明 500.1.0 | https://chromium.googlesource.com/chromium/src — 核实实际发行包及完整第三方通知 |
| Conscrypt | Gradle 声明 2.10.0 | https://github.com/google/conscrypt — 核实原生依赖 |

现有许可文件：`android/licenses/`、`server/licenses/`；现有 NOTICE 保留。quiche 头文件版权正文另存于 android/licenses/quiche-header.txt。不得把 Rust quiche 的许可档案直接视为 Android 二进制的完整许可证明。

## Android 直接依赖（声明值，未解析）
- `androidx.palette:palette:1.1.0`
- `com.github.bumptech.glide:glide:5.0.10`
- `androidx.cardview:cardview:1.0.0`
- `org.jetbrains.kotlin:kotlin-stdlib:2.5.0`
- `com.squareup.okhttp3:okhttp:5.5.1`
- `org.conscrypt:conscrypt-android:2.10.0`
- `org.bouncycastle:bcprov-jdk18on:1.87`
- `org.chromium.net:cronet-bundled:500.1.0`

间接依赖尚未解析；不得将 NOTICE 的名称数量视为完整依赖数。

## 原生文件 SHA-256

- `android/app/src/main/jniLibs/arm64-v8a/libc++_shared.so` — `d523468d62d9b603cb3354294d70d4b2feabf2c3f1e43b0c96c9aabf32813708`
- `android/app/src/main/jniLibs/arm64-v8a/libhev-socks5-tunnel.so` — `1131f5b80dc3e85e90f8868077b70abfe1b9b7de6a10d3dc5c21392c48b6a703`
- `android/app/src/main/jniLibs/arm64-v8a/libquiche.so` — `890ac28c239504ae5984d46bfcff99a66189f07d7e3ad77006b914c35ab1b583`
- `android/app/src/main/jniLibs/armeabi-v7a/libhev-socks5-tunnel.so` — `5ea69fdc1961a6e3915ab15bc75c176cea3391d599417334762c3665a58f7b28`
- `android/app/src/main/jniLibs/x86/libhev-socks5-tunnel.so` — `309d4fa4b0bb7686d8edf82cfd50e400fbd9ccf3cb7b0ecf28d430d8182f0f31`
- `android/app/src/main/jniLibs/x86_64/libhev-socks5-tunnel.so` — `e1b2850a5e76bad81ce4260e98e5510af2198161e308269eeef1fa9142d2148d`

## Rust
Cargo.lock 共 205 个 package 条目（含本项目）。按 name-version 目录核对，缺失许可目录：r-efi 5.3.0, r-efi 6.0.0, winapi-i686-pc-windows-gnu 0.4.0, winapi-x86_64-pc-windows-gnu 0.4.0。目录存在不代表内容完整；原生内嵌组件仍需核实。
