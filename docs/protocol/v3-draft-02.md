# 梦灵 MengLing 协议规范

**实验草案 02 · 2026-12-29 · 中文版**

| 项目 | 标识 |
|---|---|
| 参考实现 | [Xiaomeng-xox/mengling · d99245d](https://github.com/Xiaomeng-xox/mengling/tree/d99245dcf5d3fa3acc1e5b985f4ade036262332f) |
| 认证与接口 | v3 |
| H2 中转帧 | `ppl-frame-v2` |
| H3 UDP 扩展 | `connect-udp-v2`，绑定协商 `bind-v2` |
| 文档范围 | Android 客户端与 Rust 服务端之间的线上格式、状态转换和互操作要求 |

梦灵通过 TLS 1.3 和 HTTP/2 建立设备身份，在已认证连接上承载控制请求、DNS 和中转流。支持 HTTP/3 的节点可以为 UDP 单独建立 QUIC 数据报通道。切换 UDP 承载时仍须遵守设备授权和目标策略。

文中的“必须”和“禁止”表示互操作或安全要求，“应”表示推荐行为，“可以”表示可选能力。标注为“参考实现”的时限、容量、线程模型和平台限制可随实现演进。文档修订号、接口版本和软件发行版独立编号。本文依据源码编写，尚未经过独立实现的端到端互通验证。

**修订说明**　沿用草案 01 的实现基线与线上格式。第 6.2 节标明已知标准差异，第 9.1 节区分现有行为和后续提案。

**阅读导航**　[设备认证](#2-注册授权与认证) · [H2 帧](#5-h2-中转帧) · [H3 UDP](#6-http3-udp-扩展) · [测试向量](#10-互操作测试向量)

## 1. 连接模型

- **节点**由证书域名、端口和预期的 `auth_id` 标识。服务端用 `auth_id` 指明认证域。相同认证域不自动赋予其他节点的访问权。
- **设备**由 `device_id` 和已登记的两把公钥识别。设备标识本身不具有授权作用。
- **载体**是客户端与节点之间的一条实际连接。H2 认证结果绑定到完成认证的连接。新建连接必须独立认证。
- **流**在载体上承载一次请求、一个 TCP 连接或一个 UDP 目标关联。H2 流 ID 与 H3 流 ID 分属不同连接，禁止混用。

### 1.1 导入与传输

示例使用保留域名和虚构标识。

```text
ml://node.example.org:443?transport=h2&security=tls&sni=node.example.org&alpn=h2&auth_id=01900000-0000-7000-8000-000000000001&require_hybrid_kem=false#Demo
```

服务端链接生成器使用 UUIDv7 形式的认证域标识，节点名称按 UTF-8 百分号编码。端口范围 1–65535。客户端连接指定地址时仍必须校验证书链和节点域名。H2 使用 ALPN `h2`，参考服务端关闭 TLS 早期数据。H3 使用 ALPN `h3`。导入链接中的 H2 指初始控制连接，UDP 能力由后续协商决定。

`require_hybrid_kem=true` 时要求混合密钥交换，参考服务端 H2 限定为 `X25519MLKEM768`。无法满足时必须失败。关闭该选项不改变双签要求。设备签名、TLS 密钥交换和节点证书验证分别处理，不能互相替代。

### 1.2 编码

除特别说明，整数为无符号大端序，长度以字节计。`||` 表示拼接。`hex` 输出无前缀的小写十六进制，每字节两字符。JSON 使用 UTF-8。路径大小写敏感，下文的 H2 接口均使用 HTTPS POST，不带查询串。空请求体表示零字节，不能用 `{}` 代替。H2 DATA 边界不定义梦灵帧边界。

## 2. 注册、授权与认证

首次连接先向 `/v3/auth/challenge` 发送带 `auth_id` 的认证挑战。仅当该接口返回 HTTP 404、正文是合法 JSON 对象、`auth_id` 与预期值完全相等且 `status` 为 `unregistered` 时，才进入注册。注册申请通过双签验证后进入待审批状态。管理员批准后，设备重新请求认证挑战。已注册设备通常只需要后两步认证请求。

| H2 路径 | JSON 请求字段 | 成功响应 |
|---|---|---|
| `/v3/devices/register/challenge` | `device_id, key_algorithm, public_key, mldsa65_public_key` | 200，返回 `auth_id, registration_id, challenge` |
| `/v3/devices/register/verify` | `device_id, registration_id, signature, mldsa65_signature` | 新登记 201，已登记 200，返回 `device_id, status` |
| `/v3/auth/challenge` | `device_id, auth_id` | 200，返回 `auth_id, session_id, challenge`。未登记见本节 404 分支 |
| `/v3/auth/verify` | `device_id, session_id, challenge, signature, mldsa65_signature` | 204，响应头 `x-ml-grant`，无正文 |

认证请求使用 `application/json`。参考实现拒绝未知 JSON 字段，正文上限 16384 字节。注册验证省略 `challenge` 和 `session_id`，认证验证省略 `registration_id`。旧客户端可省略认证挑战的 `auth_id`，新实现应发送并核对它。

- `device_id` 匹配 `^[A-Za-z0-9_.-]{1,128}$`。同一设备的已登记公钥对不得被普通注册请求覆盖。
- `key_algorithm` 必须为 `ecdsa-p384+mldsa65`。公钥和签名以 hex 写入 JSON。
- `registration_id`、`session_id`、`challenge` 各由独立的 32 字节随机数编码成 64 个字符。参考服务端挑战有效期为 30 秒。服务端取出待验证记录后即消费，失败时需要新挑战。
- 认证域不符返回 409。已明确提供正确认证域但查无设备时返回 404 和 `{"auth_id":"…","status":"unregistered"}`。普通 404 不足以触发注册。关闭新注册时可返回 403。
- 注册返回 `pending` 不授予中转权。认证验证阶段重新核对公钥对、授权状态和有效期。仅当前有效的 `authorized` 可以成功。过期、撤销和待审批均不得放行，以服务端时间为准。

认证验证请求必须携带 `challenge`。服务端按 `session_id` 取出记录后，对保存的随机数进行小写 hex 编码，与请求中的字符串逐字符比较。大小写不一致也会失败。签名输入取保存的随机数字节。缺失字段在选择验证分支时即被拒绝。已取出记录后发现值不符、设备不符、连接不符或签名无效，记录不会放回。

### 2.1 双签字节串

定义 `F(x) = u32be(len(x)) || x`。文本字段取 UTF-8 字节，不含引号、终止符或换行。下列每个参数单独加长度前缀，再按序拼接。两种签名使用相同的完整字节串。不得对 JSON 序列化结果签名。

```text
REG = "MengLing-Device-Registration-ProofOfPossession-v3"
AUTH = "MengLing-Device-Authentication-TLS-Exporter-v3"
ALG = "ecdsa-p384+mldsa65"
LABEL = "EXPORTER-MengLing-Auth-v3"

registration =
    F(REG) || F("3") || F(ALG) || F(auth_id) || F(device_id)
    || F(registration_id) || F(unhex(challenge))
    || F(unhex(public_key)) || F(unhex(mldsa65_public_key))

authentication =
    F(AUTH) || F("3") || F(ALG) || F(auth_id) || F(device_id)
    || F(session_id) || F(unhex(challenge)) || F(LABEL) || F(exporter)
```

标识符保留 64 字符文本形式，挑战解码为 32 字节。`exporter` 由本次认证挑战所在 TLS 连接导出，标签为 LABEL，应用不提供上下文，输出 32 字节。认证挑战和验证必须使用同一 TLS 连接。连接更换后丢弃原挑战。注册消息通过纳入两把公钥绑定密钥对，不含 exporter。

| 算法 | 公钥 | 签名 |
|---|---|---|
| ECDSA P-384 / SHA-384 | 120 字节 DER SubjectPublicKeyInfo | 规范 DER，低 S，参考解析器接受 8–104 字节并检查重编码一致性 |
| ML-DSA-65 | 1952 字节原始公钥 | 3309 字节原始签名，直接签上述消息，空上下文 |

两份签名必须都有效。Android 参考客户端要求 P-384 私钥位于 TEE 或 StrongBox。线上双签本身不提供远程硬件证明。禁止记录私钥、导出材料或有效凭据。

**DER 长度**　8–104 是解析前的包长检查。DER SEQUENCE 头占 2 字节，两个最短正 INTEGER 各占 3 字节，因此语法下界为 8。`30 06 02 01 01 02 01 01` 仅演示结构，不能作为验签成功向量。必须另验标量范围、低 S、重编码一致性及签名本身。没有历史兼容特例，禁止为凑足常见长度补零。

## 3. 能力与访问范围

每个新 H2 载体都要重新认证。`authorization` 按方法和路径处理，不能全局注入。

| 请求 | 凭据要求 |
|---|---|
| H2 POST `/v3/relay/*` | 使用连接身份，禁止 Authorization，包括 status、dns、check 和 h3 |
| H2 POST `/v3/network/resolve` | 必须有唯一 Bearer 头，值取自 `x-ml-grant` |
| H2 POST `/v3/vpn/tunnel` | 单独的连接授权，禁止 Authorization |
| H2 注册和认证 | 按第 2 节提交 JSON，不使用上述 Bearer 凭据 |
| H3 GET `/v3/h3/bind` | 使用 Bearer 凭据 `h3_binding` |
| H3 CONNECT | 按第 6.1 节带 `x-ml-ticket`，不能用其他凭据代替 |

以下三类凭据不能互换。

| 凭据 | 用途 | 参考有效期与次数 |
|---|---|---|
| `x-ml-grant` | H2 路由查询 | 30 秒，最多 2 次 |
| `h3_binding` | 绑定一条 H3 连接 | 签发后最多 60 秒，重复领取不续期，最多消费一次 |
| `x-ml-ticket` | 在已绑定的 H3 连接上建立一个目标关联 | 8 秒，单次 |

**绑定凭据生命周期**（`h3_flow.rs` 中的 `prepare` 和 `consume`）

1. 同一 H2 连接、同一设备重复领取时，若原值未消费且剩余时间严格大于 15 秒，服务端返回原值，截止时间保持不变。
2. 剩余时间小于或等于 15 秒时，再次领取会先移除该连接旧值，再尝试签发新值。未再次领取时，原值仍可使用至到期。
3. 消费时，服务端在锁内按令牌取出并删除记录，随后检查期限、H2 连接存活和设备归属。并发提交同一值至多一次能取得记录。即使后续检查失败或响应丢失，也不会恢复该值。
4. 已绑定 QUIC 连接可以承载多个独立 CONNECT 流。新 QUIC 连接需重新领取绑定凭据。60 秒仅限制待消费凭据的寿命。

### 3.1 查询能力

向 `/v3/relay/status` 发送空正文，建议带 `x-ml-target: dns-list-v2`。申请 H3 绑定时另带 `x-ml-h3: bind-v2`。成功为 200 JSON。

| 字段 | 解释 |
|---|---|
| `tcp_transform`、`udp_relay` | 支持时为 `ppl-frame-v2`，UDP 关闭为 `off` |
| `h3_udp` | `connect-udp-v2`、`off` 或 `error`。能力可用不代表已有 H3 流量 |
| `h3_binding` | 满足请求条件时返回的临时绑定凭据 |
| `dns`、`resolvers`、`dns_plan`、`dns_fallback` | 首选解析器、可用列表、计划版本和系统回退能力 |
| `tcp_fqdn`、`udp_fqdn`、`ipv6_tcp`、`direct_check` | 可用时为 `v1`，缺失时不得假设支持 |
| `auth_remaining_seconds`、`quotas` | 授权剩余秒数、配额概况 |
| `carrier_reauth`、`pool_growth_allowed` | 重新认证能力、允许连接池扩容的布尔提示 |

省略目标头仅返回基础 DNS 信息。`dns-list-v2` 还返回 `direct_policy_rules`。`quota-v1` 仅查询配额和剩余时间。`monitor-v1` 需要单独的设备监控权限，未开放或无权访问返回 403。客户端本地诊断开关不授予远程监控权。

### 3.2 路由查询与直连检查

`/v3/network/resolve` 使用唯一的 `authorization: Bearer <x-ml-grant的值>`，JSON 正文最多 1024 字节。例如：

```json
{"host":"example.org","port":443}
```

可选 `client_addresses` 为 1–16 个 IP 字符串。服务端按 TCP 策略复核。客户端列表只能缩小服务端核准的地址集合。成功响应的 `route` 为 `direct` 或 `block`，`addresses` 为地址数组，阻断时为空。HTTP 200 仅表示查询成功。

`/v3/relay/check` 使用第 4 节的目标元数据和空正文，通过时返回 204。该请求不会向目标建立业务连接。检查通过不保证目标可达，也不替代后续中转策略检查。

## 4. 目标描述与流建立

`/v3/relay/tcp`、`/v3/relay/udp`、`/v3/relay/check`、`/v3/relay/h3` 共用以下三个请求头，每个必须恰好出现一次。禁止附加旧的 `x-ml-xor` 或 `x-ml-target`。

| 请求头 | 值 |
|---|---|
| `x-ml-transform` | `ppl-frame-v2` |
| `x-ml-ppl` | `on` 或 `off`，请求是否允许数据填充 |
| `x-ml-meta` | 下述封装的 hex 文本 |

### 4.1 元数据封装

每次打开流生成随机掩码 K 和独立随机填充 R。长度 k 和 r 都在 32–128 字节之间。地址 A 为 ASCII，n 为其字节数。

```text
IP     B = u8(n) || A || R
域名   B = 0x00 || u16be(n) || A || R
       C[i] = B[i] XOR K[i mod k]
       x-ml-meta = hex(u8(k) || K || C)
```

- IP 格式的 n 为 1–64，A 形如 `192.0.2.1:443` 或 `[2001:db8::1]:443`。
- 域名格式的 n 为 1–324，A 形如 `example.org:443|192.0.2.1|1.1.1.1`，依次表示小写域名与端口、选定 IP、解析器 IPv4。地址示例仅用于展示编码，不保证路由放行。
- 解码必须检查十六进制、长度、地址语法和剩余填充长度。域名形式要复核解析结果与目标地址的对应关系。服务端独立实施目标、端口、协议和本地地址保护。禁止通过改用 IP 形式重试来绕过明确的策略拒绝。

掩码和被变换的元数据一起传输，XOR 不提供保密或完整性。即使关闭数据填充，元数据里的 R 和帧头变换仍保留。日志应隐藏整个目标头。

**接收端检查顺序**

1. 十六进制字符数必须为偶数，最多 1168 个字符（2 × (1 + 128 + 3 + 324 + 128)）。解码后检查存在 k 且 `32 ≤ k ≤ 128`，还须至少剩余一个正文头字节。不得在检查前对 k 取模。
2. 解掩码后，首字节非零时前缀长度为 1，零时必须再读足 2 字节，前缀长度为 3。先检查 n 的范围及剩余字节数，再计算 `r = len(B) - prefix_length - n`。必须满足 `32 ≤ r ≤ 128`。
3. 域名形式必须恰好有两个 ASCII 竖线分隔符。没有转义机制，不做 URL 解码。域名使用小写 ASCII，含至少一个点，总长不超过 253 字节。各标签 1–63 字节，只含字母、数字、连字符，首尾不能为连字符，末标签至少有一个字母。端口为十进制 1–65535。第二段使用不加方括号的 IPv4 或 IPv6 字面量，第三段仅限 IPv4。
4. 已通过认证和准入时，元数据解码失败（含 k=31 或 129、r 越界、多余字段）返回 400。合法填充耗尽元数据接收预算时返回 429。目标策略拒绝和地址绑定不符另见第 9 节。

### 4.2 H2 双向流

TCP 与 H2 UDP 均用一个长寿命 POST 交换双向二进制数据，客户端保持请求方向开放。服务端完成目标检查和套接字建立后返回 200，回显变换版本和实际 `x-ml-ppl`。客户端应等待确认再发业务帧。仅双方都允许才启用数据填充。客户端要求关闭时不得接受服务端开启。可选 `x-ml-flow` 用于诊断。

TCP 按序拼接有效载荷。一个 TCP 帧可包含任意一段字节流。UDP 每帧对应一个完整数据报，同一流内目标固定。禁止跨帧拼接 UDP 包或通过拆包改变数据报边界。

## 5. H2 中转帧

```text
H = u16be(n) || u16be(p)
wire = mask(H) || payload[n] || random_padding[p]
```

每条流的两个方向分别维护掩码游标。客户端发往服务端从 0 开始，服务端发往客户端从 `floor(k/2)` 开始。每处理一个头字节，按当前游标与 K 异或，游标加一并对 k 取模。只处理 4 字节头，游标跨帧连续，独立于元数据封装。有效载荷和填充不消耗游标。

| 帧 | n | p |
|---|---:|---:|
| TCP | 1–32768 | 0–256 |
| H2 UDP | 0–16384 | 0–256，当 n 为 0 时必须为 0 |
| UDP 反馈 | 65535 | 1 或 2，解释为代码，后面没有正文 |

### 5.1 填充预算

每条流、每个方向初始化 `credit = 1024`。普通数据帧在解码长度后执行以下检查。发送端可始终选择零填充。

```text
credit = min(4096, credit + n)
require 0 <= p <= 256
require p == 0 or (enabled and n > 0)
require 16 * p <= credit
credit = credit - 16 * p
```

参考实现还会根据整体资源压力减少填充或拒绝超出接收预算的流。该计数只描述填充开销，不是 H2 流控窗口。H2 层需按实际传输字节处理流控。

### 5.2 反馈、截断和关闭

仅当 H2 UDP 请求和响应都含 `x-ml-udp-feedback: v1` 时，服务端才可下发反馈帧。解掩码后的 `ff ff 00 01` 表示上行拥塞，`ff ff 00 02` 表示下行拥塞。反馈消耗 4 字节掩码游标，不消耗填充额度，不交给 UDP 套接字。其他方向或未协商时按非法长度处理。

允许一个头分散在多个 H2 DATA 中，也允许一次收到多帧。接收端必须先读足头并验证长度，再读足载荷和填充。只有帧边界上的 EOF 可作为正常方向结束。截断、非法长度和预算违规应终止受影响流，禁止尝试猜测下一个帧头。零长度 UDP 数据报与 EOF 必须区分。

## 6. HTTP/3 UDP 扩展

H2 负责授权和目标审批，H3 承载实际 UDP 数据。实现需支持 QUIC DATAGRAM、HTTP Datagram 与扩展 CONNECT。普通 HTTP/3 服务仅支持网页请求时不能据此判定梦灵 UDP 可用。

### 6.1 从设备到目标的绑定顺序

1. 在已认证 H2 上按第 3.1 节请求绑定。只在 `h3_udp=connect-udp-v2` 且取得有效 `h3_binding` 时继续。
2. 建立并验证到节点的 QUIC 连接，等待对端确认扩展 CONNECT 和数据报能力。本版本专门保留客户端双向请求流 ID 0 给绑定 GET，随头结束请求，不能带正文。这是梦灵的实现约束。客户端不得预先用其他请求占用流 0。
3. 收到 200 和 `x-ml-bind` 后保存该连接专属的 64 字符十六进制随机值。每个新 UDP 目标均在已认证 H2 上 POST 到 `/v3/relay/h3`，使用第 4 节头部，另带 `x-ml-bind`，正文为空。
4. H2 返回 200、`x-ml-ticket` 和 `x-ml-path`。在同一条已绑定 H3 连接的非零客户端双向流（如 4、8、12，每次使用新流）上发送下列 CONNECT，保持流开放。服务端核对票据、连接随机值、目标路径、设备和 H2 授权状态。成功消费票据后，返回 200 和 `capsule-protocol: ?1`。
5. 只有成功建立关联的流可以收发对应数据报。关闭或重置 CONNECT 流即结束关联。新建目标必须重新申请票据。票据、绑定凭据和路径不得写入公共日志。

以下为解码后的 HTTP 字段示例。尖括号为占位符，两个请求分别发送。

```text
:method: GET
:scheme: https
:authority: node.example.org
:path: /v3/h3/bind
authorization: Bearer <h3_binding>

:method: CONNECT
:scheme: https
:authority: node.example.org
:protocol: connect-udp
:path: <x-ml-path>
capsule-protocol: ?1
x-ml-ticket: <x-ml-ticket>
```

路径形如 `/.well-known/masque/udp/192.0.2.1/443/`。IPv6 地址中的冒号编码为 `%3A`。客户端应原样使用返回值，包括末尾斜线。H2 的 200 仅确认票据签发，H3 的 CONNECT 成功才代表关联完成。

### 6.2 数据报编码与回退

```text
QUIC DATAGRAM payload =
    quic_varint(request_stream_id / 4) || quic_varint(0) || UDP_payload
```

第一个字段为 Quarter Stream ID，第二个为 Context ID。仅支持上下文 0。接收端拒绝无法解析的字段、四分之一流号达到或超过 2^60 的值及未知关联。剩余内容为一个 UDP 数据报，可以为空。此处不用 H2 的 4 字节头、掩码或填充。参考实现不通过可靠 DATA 帧发送 UDP 载荷。

**流号范围与错误处理**　QUIC 流 ID 上限为 `2^62 − 1`。客户端双向流 ID 必须是 4 的倍数，最大为 `2^62 − 4`。因此 `q = stream_id / 4` 最大为 `2^60 − 1`。乘 4 前必须检查范围。可编码为 8 字节变长整数的值不一定是合法的 q。

| 输入 | 标准要求或本协议行为 |
|---|---|
| q 截断或 q ≥ 2^60 | 按 [RFC 9297 §2.1](https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1)，必须报告 H3 连接错误 `H3_DATAGRAM_ERROR`（0x33） |
| q 合法但 Context ID 缺失、截断或非零 | 本版不交付 UDP 载荷，不套用上一行的 q 解析错误 |
| 对应流已关闭接收方向 | 静默丢弃。发送方向关闭后禁止继续发数据报 |
| 尚无对应关联 | 本版不缓存，丢弃该数据报。流 0 只做绑定 |

**实现差异**　基线 `h3_listener.rs` 的 `unpack` 返回 None，`mlh3.c` 的接收循环跳过非法 q。两个分支均未显式产生 0x33 错误。底层库是否先处理该输入需联测。验收应单独观察连接错误，不能仅凭“没有收到 UDP”判定符合 RFC。

两端代码中的 1350 字节为本地缓冲或报文上界，实际可用长度还要受 QUIC 可写空间和路径约束。发送前扣除两个变长整数的长度。禁止截断后当作完整数据报发送。

| 情形 | Android 参考行为 |
|---|---|
| 主动选择 H2、服务端未提供 H3 或本机原生库不可用 | 在支持且允许 UDP 中转时使用 H2 |
| QUIC 无响应、初始化失败或数据报协商超时 | 允许进入 H2 回退流程，后续由新流尝试恢复 |
| TLS 校验错误或未归类为可回退的握手失败 | 停止本次尝试，报告错误，不自动降级 |
| 票据被拒、设备失权或目标被禁止 | 不得以变换传输方式规避拒绝 |
| 已建立关联中断 | 清理关联，不承诺无损迁移，不自动重放已发送的数据报 |

## 7. DNS 中转

`/v3/relay/dns` 请求上限 1232 字节，`/v3/relay/dns-tcp` 为 4096 字节。两者均使用 `application/dns-message`，正文直接放一个 DNS 报文，均不加 DNS over TCP 的两字节长度前缀。小报文接口响应过大时可返回 TC 位，客户端可改用大报文接口重查。

参考服务端接受单问题 IN 查询。问题名称采用未压缩标签，每段 1–63 字节，仅允许 ASCII 字母、数字、连字符和下划线，拼接后最多 253 字符。不得在查询中附带回答或权威记录，附加部分仅允许 EDNS OPT。支持的 QTYPE 数值为：

```text
1 2 5 6 12 15 16 28 33 35 43 44 46 47 48 50 51 52 64 65 257
```

### 7.1 标签、EDNS 与 DNSSEC

客户端须先把国际化域名标签转换为 IDNA ASCII A-label（如 `xn--` 前缀形式），再写入 DNS 报文。不得直接提交 UTF-8 标签。服务记录中的 `_` 可用于 DNS 查询，不扩大第 4.1 节的目标主机名语法。

EDNS 可选。使用时按 [RFC 6891](https://www.rfc-editor.org/rfc/rfc6891.html) 发送至多一个版本 0 的 OPT，CLASS 表示请求方可接收的 UDP 载荷大小，低于 512 的值按 512 处理。对小报文接口，接收能力允许时建议声明 1232。该声明不提高接口正文上限，也不保证中转器会按较小的声明重新裁剪响应。参考入口没有强制 OPT 载荷值为 1232。

需要 DNSSEC 记录时，可按 [RFC 3225](https://www.rfc-editor.org/rfc/rfc3225.html) 将 OPT 的 DO 位置 1。协议未强制 DO 为 0 或 1。DO 表示请求 DNSSEC 数据，不保证响应经过验证。当前草案不承诺各种上游和回退路径完整保留 OPT 或执行本地 DNSSEC 验证。

### 7.2 解析计划与响应

`x-ml-target` 可以省略、指定允许的解析器 IPv4，或使用计划 `dns-v3|first|<spec>` 和 `dns-v3|compare|<spec>`。spec 可留空，最长 253 字节且不能含竖线。非空选择须被节点识别和允许，例如已有配置的解析器 IP、DoH 地址或 DoT 标识。只有客户端带 `x-ml-dns-fallback: system-v1` 且节点策略允许时才能按该回退机制使用系统解析。

响应头 `x-ml-dns-resolver`、`x-ml-dns-transport`、`x-ml-dns-mode` 分别报告解析器、传输和模式。模式为 `encrypted`、`system` 或 `error`。客户端还需校验 DNS 事务 ID、问题和返回码。HTTP 200 可能封装 DNS 错误响应。比较查询和普通查询不得混用结果缓存。

## 8. 可选 IPv4 隧道

启用 Linux TUN 后端时，可在对应认证连接上使用 `POST /v3/vpn/tunnel`。该接口与 Android 本地 TUN 经 SOCKS 中转的模式相互独立。不得带查询串或 Authorization 头。成功为 200 和 `application/octet-stream`，响应头 `x-ml-vpn-ip`、`x-ml-vpn-dns`、`x-ml-vpn-mtu` 告知租约地址、DNS 和 MTU。

双向帧为 `u16be(n) || IPv4_packet[n]`。n 为 0 表示心跳，其他值必须在 20–1280 之间，仍须校验 IP 包长度、租约源地址、目的策略和协议。参考后端仅处理受支持的 IPv4 流量，拒绝分片。下行心跳间隔参数 12 秒，最长会话参数 12 小时。不能将本节心跳规则应用到第 5 节的 UDP 帧。

`x-ml-vpn-dns` 的值是单个点分十进制 IPv4 地址。没有地址列表语法，也没有分隔符。

- 外层长度 1–19 或大于 1280 时，解帧失败并终止该隧道处理。
- 外层完整且长度合法时，参考服务端对无法解析的 IPv4 包、带分片的包及上行策略拒绝的包逐包静默丢弃，不为此生成控制帧或 ICMP 错误，继续处理后续帧。仅 DF 标志可置位，MF 和片偏移必须为零。IPv4 首字节必须为 `0x45`，TTL 非零，包内总长度必须与帧载荷一致。
- 上行源地址须匹配租约，目的端口 53 只允许访问分配的 DNS。上行 ICMP 仅允许 Echo Request（类型 8、代码 0）。下行找不到有效租约或接收队列已满时可丢包。

## 9. 错误与恢复

| HTTP 状态 | 典型含义 | 建议处理 |
|---|---|---|
| 400 / 413 | 格式错误、字段冲突或正文过大 | 修正编码，禁止原样重试 |
| 403 | 注册关闭、认证失败、授权或目标策略拒绝 | 按接口与响应判断范围，单目标拒绝不代表设备被撤销 |
| 404 | 接口不可用，或明确的未登记响应 | 仅按第 2 节条件进入注册 |
| 409 | 认证域冲突、连接缺少有效身份或隧道占用 | 先区分接口，再核对节点或重新认证 |
| 422 | 路由查询失败或目标与 DNS 绑定不符 | 重新核对解析结果，不放宽策略 |
| 429 | 申请过密、可用容量不足或配额耗尽 | 区分暂时压力与长期额度，避免反复重试 |
| 502 / 503 | 目标连接失败或服务暂不可用 | 对可安全重试的操作进行有界退避 |

在已认证的中转响应中，服务端可对 429 或 503 携带单个 `x-ml-pressure` 字段。仅当值与请求业务匹配时，`tcp`、`dns`（含 DNS TCP）或 `udp`（含 H3 领票）表示对应资源池的局部容量限制。缺失、重复、未知值或范围不匹配时，客户端按全局范围保守限制扩容。该字段不授权重试，不解除已有全局限制。

出现暂时性数据库或调度压力时，新请求可能失败。已有流只能在服务端最近授权仍然有效且满足有限宽限条件时继续。明确撤销、过期和身份不匹配不能依赖宽限。单流失败应限制在该流内，连接失效才清理该载体的相关流。连接池大小、ARM 预算、ATS 调度和操作系统拥塞控制均为实现策略，不新增线上字段。

### 9.1 机器判定与兼容性

优先以接口、HTTP 状态和该接口已规定的 JSON 字段联合判断。认证验证返回 403 且明确给出 `status` 时按该状态处理。空正文 403 不能推断已撤销，监控 403 不能撤销业务身份。认证挑战 409 表示认证域冲突，不能靠重试注册修复。中转 409 应检查当前载体身份。204 无正文，不解析 JSON。

**后续扩展建议，未实现**　可在已定义 JSON 错误对象中增加可选字符串 `code`，例如 `auth_id_mismatch`。未知或缺失时仍执行原有判断。禁止单凭新字段触发注册、删除身份或扩大权限。不得给二进制流插入 JSON，也不得把原本不区分原因的拒绝响应细分为可探测的设备状态。

## 10. 互操作测试向量

以下固定输入仅供编码测试。生产环境必须重新生成随机值。十六进制中的空格仅为排版。

| 输入 | 预期字节或行为 |
|---|---|
| `F("3")` | `00 00 00 01 33` |
| `F(unhex("00ff"))` | `00 00 00 02 00 ff` |
| K 为递增字节 00 至 1f，上行第一帧载荷 ABC，无填充 | `00 02 02 03 41 42 43` |
| 同一上行下一帧仅载荷 D，无填充 | `04 04 06 07 44` |
| 同一 K，下行第一帧载荷 ABC，无填充 | `10 12 12 13 41 42 43` |
| H2 UDP 新上行空数据报，仍用上述 K | `00 01 02 03`，交付一个空数据报 |
| 首帧 n=16，允许填充 | p=65 用完额度，p=66 必须拒绝 |
| H3 请求流 4，载荷 ABC | `01 00 41 42 43` |
| H3 请求流 256，空载荷 | `40 40 00`，前两字节编码 64 |
| H3 请求流 4，上下文为 1 | `01 01 41` 不得交付给目标 |

### 10.1 拒绝与边界向量

每行独立测试。H2 使用本节初始 K、上行游标 0，默认 TCP、允许填充、初始预算。截断用例在所列字节后立即发送 EOF。仅收到一段 DATA 时应等待剩余字节。

| 输入（hex）或条件 | 预期结果 |
|---|---|
| `00 02 02` + EOF | 头只有 3 字节，拒绝 |
| `00 02 02 03 41 42` + EOF | 声明 3 字节载荷，缺 1 字节，拒绝 |
| `00 00 02 02 41` + EOF | n=1，p=1，缺少填充，拒绝 |
| `00 00 03 02` | n=1，p=257，在分配正文前拒绝 |
| `00 11 02 41` 后接 82 个零字节 | n=16，p=66，预算不足 |
| `00 01 02 03` | TCP 长度非法，同字节在 UDP 模式表示空包 |
| `40` 或 `d0 00 00 00 00 00 00 00 00`（H3） | q 截断或 q=2^60，标准期望 0x33，基线差异见第 6.2 节 |
| `cf ff ff ff ff ff ff ff 00`（H3） | q 为合法最大值，仅验证解析边界，不表示该流已存在 |
| TLS A 取挑战，在 exporter 不同的 TLS B 提交相同会话和证明 | 验证失败，参考服务端通常返回 403。原记录已消费，回到 A 重试同一证明也失败 |
| 正确连接，回显的挑战含大写 A–F，与原值仅大小写不同 | 严格比对失败，重新申请挑战 |
| 同一凭据向两条 QUIC 连接并发提交绑定 | 最多一次成功。检查失败也可能两次都失败 |

并发绑定、真实签名、TLS 连接和 H3 关闭码需在联测环境验证。

### 建议互通验收

- 在严格证书校验下，验证未注册、待授权、批准、过期、撤销各状态，确认未授权时无法打开业务流。
- 分别验证有效双签、缺少任一签名、重复消费挑战和更换 TLS 连接后的认证结果。
- 将每种合法帧在所有字节边界拆开再组装，检查连续帧游标和截断处理。分别测试双端关闭填充和仅一端允许填充。
- 依次验证 H2 UDP、H3 绑定、票据领取、CONNECT 成功和双向数据报。记录实际承载，不能只看状态接口。
- 单独检查 DNS 截断重查、系统回退提示、目标拒绝与其他并发流的隔离。

## 11. 实现索引与标准

[固定版本源码](https://github.com/Xiaomeng-xox/mengling/tree/d99245dcf5d3fa3acc1e5b985f4ade036262332f) 中，Rust 路径相对 `server/src/`，Java 路径相对 `android/app/src/main/java/com/example/mengling/`。

| 主题 | 服务端 | 客户端 |
|---|---|---|
| 节点与认证 | `node_url.rs`、`auth.rs`、`main.rs`、`db.rs` | `AuthClient.java`、`DeviceIdentity.java`、`MLDSAIdentity.java` |
| 中转与帧 | `relay.rs`、`ppl.rs` | `RelayFrame.java`、`RelayXor.java`、`LocalSocks.java` |
| QUIC | `h3_flow.rs`、`h3_listener.rs` | `H3Lane.java`、`android/app/src/main/cpp/mlh3.c` |
| 路由、DNS 与隧道 | `network.rs`、`policy.rs`、`doh.rs`、`vpn.rs` | `NetworkQuery.java`、`Routing.java`、`LocalSocks.java`、`VpnPacket.java` |

基础标准包括 [TLS 1.3 与 Exporter](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5)、[HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html)、[QUIC](https://www.rfc-editor.org/rfc/rfc9000.html)、[HTTP/3](https://www.rfc-editor.org/rfc/rfc9114.html)、[QUIC DATAGRAM](https://www.rfc-editor.org/rfc/rfc9221.html)、[HTTP Datagrams](https://www.rfc-editor.org/rfc/rfc9297.html) 和 [CONNECT-UDP](https://www.rfc-editor.org/rfc/rfc9298.html)。梦灵自定义认证、票据、路径和中转帧的语义以本草案指定的版本为准。
