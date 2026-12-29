# 梦灵 MengLing

梦灵是一个处于实验阶段的自托管网络协议项目，包含 Android 客户端和 Rust 服务端。源码公开，仅限许可证允许的非商业用途。

## 协议与参与开发

- [梦灵协议 v3 · 实验草案 02](docs/protocol/v3-draft-02.md) 涵盖设备双签认证、H2 中转帧、H3 UDP 协商与错误处理。
- [协议测试向量](docs/protocol/v3-draft-02.md#10-互操作测试向量) 包含编码示例和异常输入的预期结果。端到端互通仍需双端联测。
- 在 [Discussions](https://github.com/Xiaomeng-xox/mengling/discussions) 讨论协议设计、分享使用经验或提问。
- 欢迎在 [Issues](https://github.com/Xiaomeng-xox/mengling/issues) 报告问题或提出建议，通过 [Pull Requests](https://github.com/Xiaomeng-xox/mengling/pulls) 提交代码与文档。请先阅读[贡献指南](CONTRIBUTING.md)。安全问题请[私下报告](SECURITY.md)。

## 目录

- `server/`：Rust 服务端与 Linux 部署脚本
- `android/`：Android 客户端

## 构建

服务端：

```bash
cd server
cargo build --release --locked
```

Linux 安装脚本为 `server/deploy/install.sh`，请在 `server/` 目录中使用。

Android：用 Android Studio 打开 `android/`。构建配置见 `android/app/build.gradle`。

### Geo 数据

仓库不附带 Geo 数据文件。若要在 APK 中内置路由数据库，构建前将同一来源、同一版本的 `geoip.dat` 和 `geosite.dat` 放入 `android/app/src/main/assets/geo/` 即可。客户端会根据文件内容生成索引。

客户端优先使用可用的本地数据。当前规则所需的数据缺失时，可从本地导入或选择来源下载。自动更新默认关闭。详见 [Geo 说明](android/app/src/main/assets/geo/README.md)。

## License / 项目许可

梦灵自主开发且有权授权的软件代码采用 [PolyForm Noncommercial License 1.0.0](LICENSE) 发布，允许许可证规定的非商业使用、研究、修改及分发。超出许可范围的商业使用须另行授权。第三方组件保留各自许可证，见 [THIRD_PARTY.md](THIRD_PARTY.md)。

Original software code that MengLing has the right to license is available under the PolyForm Noncommercial License 1.0.0. Commercial use outside its permissions requires separate authorization. Third-party components retain their respective licenses.

[许可与版权声明](LICENSING.md)

Copyright © 2026 xiaoyou.

## 使用声明 / Acceptable use

仅限合法用途，使用者须遵守适用法律及第三方许可。本声明不免除依法应承担的责任。 Use only for lawful purposes and comply with applicable laws and third-party licenses. This statement does not waive legal liability.

构建说明见 [BUILDING.md](BUILDING.md)。

## 视觉素材 / Visual assets

梦灵的品牌标识、角色形象及相关 AI 生成视觉素材由 xiaoyou 策划设计，使用 ChatGPT 辅助生成。第三方视觉素材（如有）遵循各自的授权条款。

MengLing branding, character designs and related AI-generated visual assets were directed by xiaoyou with assistance from ChatGPT. Third-party visual assets, if any, remain subject to their respective licenses.
