#!/bin/sh
# Only loopback endpoints, ephemeral credentials and test database.
set -eu
cd "$(dirname "$0")"
here=$PWD
: "${CONSCRYPT_JAR:?provide absolute path to Conscrypt OpenJDK 2.10.0}"
cd ../../server
panel=$PWD/ml-config.py
cargo build --locked --bin mengling-server --example ech_loopback
target=$(realpath "${CARGO_TARGET_DIR:-target}/debug")
bin=$target/mengling-server
tmp=$(mktemp -d)
stop() {
  if [ -n "${pid:-}" ]; then
    kill "$pid" 2>/dev/null || :
    wait "$pid" || :
    pid=
  fi
}
trap 'stop; rm -rf "$tmp"' EXIT
cd "$tmp"
umask 077
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout leaf.key -out leaf.pem -subj /CN=inner.example -addext 'subjectAltName=DNS:inner.example,DNS:public.example' -days 1
cat >node.toml <<'TOML'
database_label="rotation-test"
devices_file="lab.sqlite3"
listen_addr="127.0.0.1:29443"
public_host="inner.example"
cert_file="leaf.pem"
key_file="leaf.key"
h3_enabled=true
TOML
src="$here/../../android/app/src/main/java/com/example/mengling"
java -m jdk.compiler/com.sun.tools.javac.Main -cp "$CONSCRYPT_JAR" -d . "$here/Local.java" "$src/NodeFields.java" "$src/EchTrust.java"
start() {
  "$bin" node.toml >server.log 2>&1 &
  pid=$!
  sleep 1
  kill -0 "$pid" || { cat server.log; exit 1; }
}
menu() { python3 "$panel" node-ech "$tmp/node.toml" "$bin"; }
h2() { java -cp ".:$CONSCRYPT_JAR" com.example.mengling.Local "$@"; }
both() {
  cp "$1" link
  h2 valid hybrid
  "$target/examples/ech_loopback"
}
counts() {
  sleep 1
  test "$(grep -c h2_ech_accepted server.log)" = "$1"
  test "$(grep -c h3_ech_accepted server.log)" = "$1"
}
cc -O2 "$here/../h2_handshake.c" -o observe -lssl -lcrypto
start
printf 'inner.example\n' | ./observe 29443 leaf.pem
stop
printf '1\npublic.example\nyes\n' | menu
"$bin" node.toml node-url >old
printf '2\nyes\n' | menu
"$bin" node.toml node-url >new
! cmp -s old new || exit 1
start
both old
both new
counts 4
stop
printf '3\nyes\n' | menu
"$bin" node.toml node-url >after
cmp -s new after
start
cp old link
h2 retired
if "$target/examples/ech_loopback" >retired.log 2>&1; then echo 'old H3 key accepted'; exit 1; fi
grep -qx 'Error: TlsFail' retired.log
echo 'retired H3: TLS failed as expected'
both new
counts 2
stop
printf '4\nOFF\nyes\n' | menu
if grep -q node_ech node.toml; then exit 1; fi
echo 'rotation OK'
