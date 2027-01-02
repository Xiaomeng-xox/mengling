# 隐私说明（发布前待维护者确认） / Privacy (pending verification)
梦灵为自托管网络软件。设备认证、授权、路由、DNS、连接状态和诊断可能涉及设备公钥、网络地址及运行信息。实际处理范围取决于版本、节点配置和运营者。节点运营者应说明日志、保存期限、访问权限和删除方式。分享诊断前应脱敏。本文不承诺零日志、匿名性或无第三方网络请求；发布前须核对实际数据流、默认设置及留存机制。
MengLing is self-hosted networking software. Authentication, authorization, routing, DNS and diagnostics may involve device public keys, network addresses and operational information. Actual processing depends on the version, configuration and operator. Operators should disclose logging, retention, access and deletion practices. Redact diagnostics before sharing. This draft does not promise zero logging, anonymity or absence of third-party requests; verify actual data flows and defaults before publication.

## 诊断与分享

服务端把握手按 H2、H3 汇总，授权的 monitor-v1 扩展查询可读进程累计值。无按地址或设备的握手历史。应用事件进入日志队列前移除流、载体、进程标识和已知敏感字段。此处理不接管系统、第三方库、启动错误或之前的日志。

Android 诊断菜单的脱敏复制、ZIP 导出和 ML 菜单 25 的文件日志导出将事件时间向下取整到分钟。Android 导出仅保留受限指标和阶段信息，不分享堆栈。设备本地仍可能保留更详细的故障信息。导出记录仍包含事件顺序、流量、耗时等可关联信息。请在共享前复核。节点链接、配置备份与密钥文件不能当作诊断材料分享。
