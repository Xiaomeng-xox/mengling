# Geo 规则数据

本地构建用原始数据，来自项目作者通过 v2rayNG 获取并修改的规则。
上游线索：https://github.com/2dust/v2rayNG 、https://github.com/Loyalsoldier/v2ray-rules-dat 。后者采用 GPL-3.0；具体数据版本及底层来源尚未确认。梦灵的 PolyForm 许可不适用于第三方数据。
公开分发这些数据（包括 APK 内置）前，应补齐适用许可、版权及对应规则源文件和生成信息；未确认前仅作为本地构建材料，不提交 Git。
SHA256SUMS 和 index.tsv 对应当前数据，不能随意替换。

## 缺少内置数据时

连接前按当前规则检查实际需要的分组。缺少数据时可取消，或同意通过当前网络访问 GitHub 下载。取消不会修改分流策略。系统在后台恢复 VPN 时不会自行下载，配置错误会保持阻断并等待手动处理。

客户端使用 [Loyalsoldier/v2ray-rules-dat 固定版本](https://github.com/Loyalsoldier/v2ray-rules-dat/tree/8cd39ab5316c24bef113be813f26bf5abea58311) 的 geoip.dat 和 geosite.dat，按 GeoDownload.java 中固定的 SHA-256 校验。下载文件保存在应用私有目录，索引按实际内容生成，geoip-cn:cn 和 geoip-cn:private 使用完整 GeoIP 中的对应分组。此版本与原内置快照可能存在规则差异。更新下载版本时应一起核对版本、两个摘要和分组兼容性。
