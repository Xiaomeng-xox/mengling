# 梦灵 MengLing

梦灵是一套实验性的自托管网络工具，包含 Android VPN 客户端和 Rust 服务端。你可以在自己的服务器上管理节点，逐台批准设备接入，查看连接状态和流量使用情况。项目源码公开，使用范围见[非商业许可](LICENSE)。

## 主要功能

- **设备授权**　客户端使用 P-384 和 ML-DSA 双签名认证。服务端可为每台设备设置期限和配额，单独撤销授权。管理菜单 10 默认追加时长，也可选择从现在重设。
- **网络传输**　HTTP/2 承载控制请求和中转流量。启用 HTTP/3 后，兼容设备可通过 QUIC 数据报中转 UDP。客户端支持按规则分流，可分别配置本地和服务端 DNS。
- **可视化监控**　客户端展示连接、流量、队列和丢包等指标。排查故障时可按类别筛选日志，复制脱敏记录或导出 ZIP。分享前请阅读[隐私说明](PRIVACY.md)。
- **静态网站**　节点可选用本机静态站点，为公开路径提供页面和音视频。支持单段范围请求，配置限制与验证方法见[网站测试说明](tests/README.md)。

## 连接安全

节点可通过管理菜单 34 配置 ECH，重启生效后从菜单 20 导出新链接。要求 ECH 的节点在配置缺失或握手失败时会阻止连接。ECH 用于隐藏握手中的实际域名，目标 IP 仍然可见。请通过可信渠道传递完整节点链接。

### 密钥交换策略

服务端省略 `require_hybrid_kem` 时默认关闭强制模式。此时允许协商经典曲线，连接成功不能证明使用了混合密钥交换。H3 在无法设置混合组时还可退回仅经典曲线的配置。需要强制混合交换时，在节点配置中设置 `require_hybrid_kem = true`，并确认客户端兼容 X25519MLKEM768。该选项不改变设备认证的双签名要求。

## 协议与参与开发

- [梦灵协议 v3 · 实验草案 02](docs/protocol/v3-draft-02.md) 涵盖设备双签认证、H2 中转帧、H3 UDP 协商与错误处理。
- [协议测试向量](docs/protocol/v3-draft-02.md#10-互操作测试向量) 包含编码示例和异常输入的预期结果。端到端互通仍需双端联测。
- 在 [Discussions](https://github.com/Xiaomeng-xox/mengling/discussions) 讨论协议设计、分享使用经验或提问。
- 欢迎在 [Issues](https://github.com/Xiaomeng-xox/mengling/issues) 报告问题或提出建议，通过 [Pull Requests](https://github.com/Xiaomeng-xox/mengling/pulls) 提交代码与文档。请先阅读[贡献指南](CONTRIBUTING.md)。安全问题请[私下报告](SECURITY.md)。

## 构建

在项目根目录编译 Rust 服务端。

```bash
cd server
cargo build --release --locked
```

Linux 安装脚本为 `server/deploy/install.sh`，请在 `server/` 目录中使用。

用 Android Studio 打开 `android/`。构建依赖和测试命令见[构建说明](BUILDING.md)。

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

## 视觉素材 / Visual assets

梦灵的品牌标识、角色形象及相关 AI 生成视觉素材由 xiaoyou 策划设计，使用 ChatGPT 辅助生成。第三方视觉素材（如有）遵循各自的授权条款。

MengLing branding, character designs and related AI-generated visual assets were directed by xiaoyou with assistance from ChatGPT. Third-party visual assets, if any, remain subject to their respective licenses.
