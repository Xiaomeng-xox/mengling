#!/bin/sh
set -eu
cd "$(dirname "$0")"
here=$PWD
: "${CONSCRYPT_JAR:?absolute path to conscrypt-openjdk-uber 2.10.0}"
cd ../../server
cargo build --locked --bin mengling-server --example ech_loopback
target=$(realpath "${CARGO_TARGET_DIR:-target}/debug")
tmp=$(mktemp -d)
trap 'if [ -n "${pid:-}" ]; then kill "$pid" 2>/dev/null || :; fi; rm -rf "$tmp"' EXIT
cd "$tmp"
umask 077
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout leaf.key -out leaf.pem -subj /CN=inner.example -addext 'subjectAltName=DNS:inner.example,DNS:public.example' -days 1
openssl rand 32 >hpke
cat >node.toml <<'TOML'
database_label="ech-test"
devices_file="lab.sqlite3"
listen_addr="127.0.0.1:29443"
public_host="inner.example"
cert_file="leaf.pem"
key_file="leaf.key"
h3_enabled=true
[node_ech]
public_name="public.example"
key_file="hpke"
TOML
src="$here/../../android/app/src/main/java/com/example/mengling"
java -m jdk.compiler/com.sun.tools.javac.Main -cp "$CONSCRYPT_JAR" -d . "$here/Local.java" "$src/NodeFields.java" "$src/EchTrust.java"
"$target/mengling-server" node.toml node-url >link
"$target/mengling-server" node.toml >server.log 2>&1 &
pid=$!
python3 "$here/first.py" >hello.log &
forwarder=$!
sleep 1
java -cp ".:$CONSCRYPT_JAR" com.example.mengling.Local
wait "$forwarder"
cat hello.log
test "$(grep -c 'outer True inner False' hello.log)" = 3
grep -q 'default outer False inner True' hello.log
"$target/examples/ech_loopback"
sleep 1
grep 'ech_accepted' server.log
test "$(grep -c h2_ech_accepted server.log)" = 2
test "$(grep -c h3_ech_accepted server.log)" = 2
