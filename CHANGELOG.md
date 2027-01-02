# Changelog

## 未发布 · 节点管理与客户端诊断

- 设备授权支持预览和追加时长。重设期限需明确选择，撤销状态仍受保护。清理过期待授权设备时同步处理配额。
- 移除节点失败时恢复托管站点文件和服务状态。节点 ECH 支持密钥轮换，客户端按链接要求检查握手。
- 修复 H2、H3 日志遗漏和 DNS 失败原因显示。复制和导出共用脱敏规则，双签自检按需显示完整设备信息。
- 统一 DoH 默认端口和主机名匹配。为本地解析器指定地址后，停用该解析器的内置 DoT 回退。

## 未发布 · 静态网页

- 已开启网页回落的节点可通过 HTTP/1.1、H2 及 Linux 上启用的 H3 读取已发布路径。H3 监听可用时发布短期 Alt-Svc。
- 支持音视频 MIME、单段 Range、If-Range 和 GET 条件校验。修复同站媒体被浏览器拦截。仍禁用网页脚本。
- H2 取消请求时可提前停止回源，H3 网页回源与收发循环分开，保留原有公开路径和验证文件限制。
- 普通内容最多 1 MiB，支持的音视频最多 8 MiB。源站需要返回正确的类型和未压缩的静态正文。详见 tests/README.md。

## 未发布 · 故障隔离

- TCP 建连重试和上传共用一个截止时间，DNS 通道独立恢复。
- H2 排空保留已有业务。H3 按流处理 GOAWAY 边界和 Capsule，遇到发送阻塞只重试未提交的开流操作或响应。
- 区分局部容量限制和全局压力。增加监听队列、H3 下行提交量和等待时间诊断。
- 保留原有授权、配额和混合密钥交换默认策略。

## 1.0 — release preparation (not released)
- Consolidate the repository into android/ and server/.
- Remove duplicate build outputs and Geo data copies from this archive.
- Document dependency provenance and outstanding licensing checks.
- No application or server source changes in this preparation pass.
