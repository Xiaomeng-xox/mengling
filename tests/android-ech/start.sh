#!/bin/sh
# Run in the foreground. No changes to system services, firewall or existing node files.
set -eu
umask 077
cd "$(dirname "$0")"
if [ "$#" -lt 4 ] || [ "$#" -gt 5 ]; then
  echo '用法：sh start.sh 内层域名 外层域名 /完整路径/fullchain.pem /完整路径/privkey.pem [端口]' >&2
  exit 2
fi
server="${ML_SERVER:-$PWD/mengling-server}"
[ -x "$server" ] || { echo '请确认服务端可执行，或指定 ML_SERVER'; exit 1; }
testdir=$(mktemp -d)
trap 'rm -rf "$testdir"' EXIT
python3 - "$testdir" "$@" <<'PY'
import sys, pathlib, re, json, secrets, subprocess
directory,inner,outer,cert,key,*ports=sys.argv[1:]
tmp=pathlib.Path(directory)
port=int(ports[0]) if ports else 8443
if not (1024<=port<=65535): sys.exit("请选择 1024 到 65535 的空闲端口")
if inner.lower()==outer.lower() or not all(re.fullmatch(r'[a-zA-Z0-9.-]+',v) for v in (inner,outer)):
    sys.exit("请使用两个不同的 DNS 域名")
for path in (cert,key):
    if not pathlib.Path(path).is_absolute() or not pathlib.Path(path).is_file(): sys.exit("请给出证书及私钥绝对路径")
if "does match certificate" not in subprocess.check_output(["openssl","x509","-in",cert,"-noout","-checkhost",inner], text=True):
    sys.exit("内层域名与证书不匹配")
(tmp/'ech.secret').write_bytes(secrets.token_bytes(32))
cfg=dict(database_label="ech-test",devices_file=str(tmp/'test.sqlite3'),listen_addr=f"0.0.0.0:{port}",public_host=inner,
         cert_file=cert,key_file=key,relay_enabled=False,relay_udp_enabled=False,h3_enabled=True)
(tmp/'test.toml').write_text(''.join(f'{k} = {json.dumps(v,ensure_ascii=False)}\n' for k,v in cfg.items())+
    '[node_ech]\npublic_name = '+json.dumps(outer)+'\nkey_file = '+json.dumps(str(tmp/'ech.secret'))+'\n')
PY
cd "$testdir"
"$server" "$testdir/test.toml" check-config
echo '复制下方完整链接到独立测试 APK。每次重启都会生成新链接。'
"$server" "$testdir/test.toml" node-url
echo '请同时检查 TCP 和 UDP 监听是否成功，按 Ctrl+C 停止。'
"$server" "$testdir/test.toml"
