# Geo 规则数据

## 构建时内置（可选）

将同一来源、同一版本的 `geoip.dat` 和 `geosite.dat` 放入本目录。建议按上游提供的摘要校验文件。客户端会根据实际内容生成索引，并从完整 GeoIP 库读取国内和私有地址分组，无需另放 `geoip-only-cn-private.dat`。仓库中的 `index.tsv` 和 `SHA256SUMS` 对应旧版数据，无需更新，也不能用来校验新文件。

## 连接与导入

连接时优先使用已导入或更新的可用数据库，其次使用 APK 内置数据。当前规则所需的数据缺失时，可选择下载、打开数据库管理或取消。系统在后台恢复 VPN 时不会自行下载。

在「路由设置」打开「路由数据库 · 来源与导入」，点击「从本地导入」，先选 GeoIP，再选 GeoSite。文件只在本机读取。导入成功后自动更新会关闭。

## 来源、更新与回滚

「Geo 文件来源」提供以下选项。

- [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat)（默认）
- [runetfreedom/russia-v2ray-rules-dat](https://github.com/runetfreedom/russia-v2ray-rules-dat)
- [Chocolate4U/Iran-v2ray-rules](https://github.com/Chocolate4U/Iran-v2ray-rules)
- 自定义来源。分别填写两个文件的公网 HTTPS 直链（端口 443），可为每个文件填写 SHA-256。地址保存在本机，请勿填写含私密令牌的链接。

更换来源会关闭自动更新，已有数据库继续生效。点击「检查并更新」才会手动获取新库，可能消耗移动流量。自动更新默认关闭，开启后由 Android 每 24 小时在非计费网络下安排一次任务，具体时间由系统决定。

不同来源提供的分组可能不同。导入或更新时，客户端会检查文件格式和当前规则所需的分组。验证失败时保留原库，成功后在下次连接时使用新库。有可用版本时，可回滚到上一版或恢复 APK 内置版本。这两项操作都会关闭自动更新。

## 数据来源与许可

本地构建用原始数据，来自项目作者通过 v2rayNG 获取并修改的规则。
上游线索：https://github.com/2dust/v2rayNG 、https://github.com/Loyalsoldier/v2ray-rules-dat 。后者采用 GPL-3.0；具体数据版本及底层来源尚未确认。梦灵的 PolyForm 许可不适用于第三方数据。
公开分发这些数据（包括 APK 内置）前，应补齐适用许可、版权及对应规则源文件和生成信息；未确认前仅作为本地构建材料，不提交 Git。
