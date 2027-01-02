# 网站回归检查

## 本机启动梦灵服务端

从项目根目录执行。需要 Linux、Rust 构建环境、Python 3.9+、OpenSSL、FFmpeg（含 libvpx 和 libvorbis）和支持 H2、H3、Alt-Svc 的 curl。浏览器检查还需 Python Playwright、Chromium 和 NSS certutil。省略 `--chromium` 会跳过浏览器播放。

```sh
(cd server && cargo build --locked)
python3 tests/site_local.py server/target/debug/mengling-server --chromium /usr/bin/chromium
```

脚本只监听回环地址。临时生成证书、空设备库、验证标识、测试图和静音文件。临时 NSS 信任库位于测试进程独立的 HOME 内。先开启 H3 运行网页、分段、解码及选配的浏览器测试，再以关闭 H3 的配置启动另一实例测试回退。中途取消下载时服务端可能记录连接重置，脚本会继续验证后续页面。浏览器自行选协议，协议分别由 curl 强制验证。

## 已有站点

仅用于自己管理的 HTTPS 测试站。需要 Python 3.9+、支持 HTTP2、HTTP3 和 Alt-Svc 的 curl。命令从项目根目录运行。脚本直连站点，不读取 curl 配置和代理环境变量。使用有效证书，私有 CA 可用 `--ca 文件路径` 指定，浏览器仍需单独信任该 CA。

```sh
python3 tests/site_check.py https://site.example --article /article.html --asset /style.css --mime text/css --video /clip.webm --audio /sound.ogg
python3 tests/site_check.py https://site.example --play
```

第一行列出默认路径。请替换成实际的同源静态资源，普通文件不超过 1 MiB，支持的音视频不超过 8 MiB。媒体应可定位且长于 2 秒。脚本不跟随 curl 重定向。任何已执行检查失败时返回 1，SKIP 表示未测。

- W-04 要求首页引用文章，文章引用资源。检查实际 HTTP 版本、200、正文逐字节一致、MIME 和安全头。HTML 须有 CSP、nosniff、X-Frame-Options 和 Referrer-Policy。动态内容或每次生成的新 nonce 需要另行核对。
- W-05 首次访问用独立 curl 进程分别请求首页、文章和资源，要求重新验证且不存储，检查实际 H2/H3 与正文一致性，输出单次首字节和总耗时。不能保证 CDN 回源。Alt-Svc 测试每次使用空 Alt-Svc 缓存，先以 H2 取得首页，再启动另一个 curl 进程，检查能否自动走 H3。没有清空系统 DNS 缓存，也未测 DNS HTTPS 记录。
- W-08 用 H2 和 H3 比对整文件与随机定位、尾部截断、回跳和续读的分段内容，检查 206、416、Content-Range 和音视频 MIME 大类。可选 `--decode` 需要本机 FFmpeg，仅用于自有可信媒体，分别下载 H2/H3 整文件，在第 1 秒和第 0.25 秒各解码半秒，对比逐帧摘要。此项不能验证在线拖动。加上 `--play` 后需安装 Python Playwright 和 Chromium，可用 `--chromium 路径` 指定浏览器。脚本在文章页插入静音媒体元素，仅允许文章和被测媒体请求。检查起播、暂停、跳到 50%、回拖到 20%、保持暂停和继续推进。不能验证真实播放器控件、声音质量或弱网体验。

先确认 W-04、W-05 通过，再在受控测试环境中停用该站点的 UDP 监听，保持 TCP 可用，运行下列命令后恢复监听。

```sh
python3 tests/site_check.py https://site.example --fallback-only
```

该项用 curl --http3 尝试连接，检查最终由 H2 返回首页。需自行确认 UDP 确实停用。该项不验证浏览器持有旧 Alt-Svc 时的行为。

## 第四批隐私回归

在项目根目录运行。Python 3.9+，本机握手测试另需 Linux、C 编译器、OpenSSL 3 的命令行与开发库。

```sh
python3 -B tests/privacy_check.py
python3 -B tests/h2_local_test.py
sh android/tests/run-regression.sh
```

第一组检查节点 ECH 入口、TLS 配置、面板文件导出与公开网页的合成样本。网站脚本在 curl 返回的响应头和正文中检查明文或常见 URL 编码的节点链接、授权 ID 标记、PEM 私钥标记以及私有响应头。公开站点如果刻意展示这些示例也会报错。任意域名、密钥和编码内容仍需人工检查。真实站点另按上文执行。

第二组临时生成自签测试证书，在回环接口验证完整握手、恢复、无票据、证书名错误和 ALPN 错误。测试完成后清除证书。第三组包含 Android 节点参数和本地记录过滤测试，退出 2 表示部分套件跳过。

### 对本机运行的梦灵节点检查 H2

仅用于自己控制的测试节点。下例在节点主机运行，端口按实际监听端口调整。程序只连接 127.0.0.1，证书域名从标准输入读取，作为 SNI 并进行证书校验。域名不进入命令参数或测试报告。使用私有 CA 时，把 CA 证书路径作为端口后的第二个参数。无需设备凭证。测试会产生少量未完成 HTTP/2 协议交互的连接，服务端可能记录相应错误。

```bash
(
work=$(mktemp -d) || exit 1
trap 'rm -f "$work/observe"; rmdir "$work"' EXIT
cc -O2 -Wall -Wextra tests/h2_handshake.c -o "$work/observe" -lssl -lcrypto || exit 1
read -rs -p '证书域名 ' host
printf '%s\n' "$host" | "$work/observe" 443
result=$?
unset host
echo "$result"
exit "$result"
)
```

首次使用 TLS 1.3 和 h2，最多观察一张可恢复票据，收到后新建第二条连接。仅在内存保留票据。输出的 group_id 为当前 OpenSSL 的组标识。server_key_share 为该次握手是否观察到服务端密钥共享。工具不发送早期数据，ticket_early_data 仅描述被检查票据的许可。

- 0 表示完整握手和会话恢复均观察到服务端密钥共享，且所用票据未许可早期数据。
- 1 表示校验失败、连接失败或所检查的票据允许早期数据。
- 2 表示证据不足，例如未收到票据、未实际恢复或未观察到密钥共享。强制混合模式禁发票据时也预期返回 2。没有收到票据本身不能证明服务端永久禁发。

仅覆盖此 OpenSSL 客户端与本机 TLS 端点。若端口前有其他 TLS 终止服务，结果只适用于该服务。仍需确认 Android 端使用的连接、H3 与真实切网行为，不能由此单独证明完整前向保密。
