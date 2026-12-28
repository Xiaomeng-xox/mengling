# Geo 规则数据

本地构建用原始数据，来自项目作者通过 v2rayNG 获取并修改的规则。
上游线索：https://github.com/2dust/v2rayNG 、https://github.com/Loyalsoldier/v2ray-rules-dat 。后者采用 GPL-3.0；具体数据版本及底层来源尚未确认。梦灵的 PolyForm 许可不适用于第三方数据。
公开分发这些数据（包括 APK 内置）前，应补齐适用许可、版权及对应规则源文件和生成信息；未确认前仅作为本地构建材料，不提交 Git。
SHA256SUMS 和 index.tsv 对应当前数据，不能随意替换。

## 缺少内置数据时

连接前按当前规则检查实际需要的分组。缺少数据时可取消，或同意通过当前网络访问 GitHub 下载。取消不会修改分流策略。系统在后台恢复 VPN 时不会自行下载，配置错误会保持阻断并等待手动处理。

## 更新与回滚

在「路由设置」打开「路由数据库 · 更新与回滚」。默认关闭自动更新，未开启时不会定时联系上游。手动点击「检查并更新」会立即检查并下载，也可能消耗移动流量。打开自动更新后，Android JobScheduler 每 24 小时在非计费网络下安排一次任务，具体执行时间由系统决定。声明 RECEIVE_BOOT_COMPLETED 用于在重启后保留已启用的系统任务。

数据来自 [Loyalsoldier/v2ray-rules-dat 稳定发布](https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest)。客户端通过 GitHub Releases API 获取一次发布时间标签，并从同一标签下载 geoip.dat、geosite.dat 及相应的 .sha256sum。若 API 返回文件摘要，也需匹配。校验值来自同一发布源，用于检查内容一致性，未提供独立签名验证。已有下载版本会复用摘要相同且校验通过的本地文件。

校验完成后按实际内容建立索引。geoip-cn:cn 和 geoip-cn:private 使用完整 GeoIP 中的对应分组，内容可能与内置快照不同。新库需通过默认规则和已保存规则检查，下一次连接才启用。失败时保留原库。存在可用旧版本时可以回滚，手动回滚会关闭自动更新。旧客户端已下载的数据仍可离线读取。
