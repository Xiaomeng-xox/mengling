#!/bin/sh
# Run the server and JVM suites independently. Missing dependencies are reported as skips.
set -eu
root=$(CDPATH='' cd "$(dirname "$0")/../.." && pwd)
failed=0
skipped=0
out=
if command -v cargo >/dev/null 2>&1; then
    (cd "$root/server" && cargo test --locked) || failed=1
else
    echo "SKIP server: cargo unavailable" >&2
    skipped=1
fi
if command -v java >/dev/null 2>&1 && java --list-modules 2>/dev/null | grep -q '^jdk.compiler@'; then
    out=$(mktemp -d)
    trap 'rm -rf "$out"' EXIT
    src="$root/android/app/src/main/java/com/example/mengling"
    if java -m jdk.compiler/com.sun.tools.javac.Main -proc:none -d "$out" \
        "$src/NodeFields.java" "$src/DiagnosticRecord.java" "$root/android/tests/PrivacyRegression.java"; then
        java -cp "$out" com.example.mengling.PrivacyRegression || failed=1
    else
        failed=1
    fi
    if java -m jdk.compiler/com.sun.tools.javac.Main -proc:none -d "$out" \
        "$root/android/app/src/main/java/com/example/mengling/H3Pool.java" \
        "$root/android/tests/H3PoolRegression.java"; then
        java -cp "$out" com.example.mengling.H3PoolRegression || failed=1
    else
        failed=1
    fi
else
    echo "SKIP privacy and H3 pool: JDK required" >&2
    skipped=1
fi
if [ -n "${ML_TEST_CP:-}" ] && [ -n "${out:-}" ]; then
    if java -m jdk.compiler/com.sun.tools.javac.Main -proc:none -cp "$ML_TEST_CP" \
        -d "$out" "$root/android/tests/RelayRegression.java"; then
        java -cp "$out:$ML_TEST_CP" com.example.mengling.RelayRegression "$@" || failed=1
    else
        failed=1
    fi
else
    echo "SKIP client: JDK 17+ and ML_TEST_CP required" >&2
    skipped=1
fi
if [ "$failed" -ne 0 ]; then exit 1; fi
if [ "$skipped" -ne 0 ]; then exit 2; fi
