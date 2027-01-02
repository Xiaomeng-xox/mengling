"""Exercise the compiled MengLing server on ephemeral loopback ports only."""
import argparse
import hashlib
import http.server
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time

import site_check

HOST = "127.0.0.1"


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        kind, data = self.server.files.get(self.path, ("text/plain", b"missing"))
        if self.path == "/large.mp4" and self.headers.get("Range") == "bytes=-97":
            self.send_response(206)
            self.send_header("Content-Range", f"bytes {len(data)-97}-{len(data)-1}/{len(data)}")
            data = data[-97:]
            self.server.partial_reads += 1
        else:
            self.send_response(200 if self.path in self.server.files else 404)
        self.send_header("Content-Type", kind)
        if self.path == "/oversize.webm":
            self.send_header("Content-Length", str(8388609))
            self.end_headers()
            return
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Set-Cookie", "not-public")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)
    do_HEAD = do_GET


def fixture(root, marker):
    def media(name, source, *codec):
        sp.run(["ffmpeg", "-nostdin", "-v", "error", "-f", "lavfi", "-i", source,
                "-t", "5", *codec, name], cwd=root, check=True)
        return (root / name).read_bytes()

    return {
        "/_ml/fallback-verify.txt": ("text/plain", marker),
        "/": ("text/html", b'<a href="/article.html">Article</a>'),
        "/article.html": ("text/html", b'<link href="/style.css" rel="stylesheet">'),
        "/style.css": ("text/css", b"body{color:#222}"),
        "/clip.webm": ("video/webm", media("clip.webm", "testsrc2=size=320x180:rate=20",
                                            "-c:v", "libvpx", "-b:v", "480k")),
        "/sound.ogg": ("audio/ogg", media("sound.ogg", "anullsrc=r=16000:cl=mono",
                                          "-c:a", "libvorbis")),
        "/large.mp4": ("video/mp4", bytes(range(256)) * 8193),
        "/oversize.webm": ("video/webm", b""),
        "/private": ("text/plain", b"never publish"),
    }


def run(root, origin, args, marker, h3):
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        port = probe.getsockname()[1]
    paths = [p for p in origin.files if not p.startswith("/_ml/") and p != "/private"]
    config = root / "web.toml"
    config.write_text(f'''listen_addr="{HOST}:{port}"
database_label="local"
devices_file="local.sqlite3"
cert_file="cert.pem"
key_file="key.pem"
relay_enabled=true
relay_udp_enabled=true
h3_enabled={str(h3).lower()}
fallback_web_enabled=true
fallback_web_origin="{HOST}:{origin.server_port}"
fallback_web_verify_sha256="{hashlib.sha256(marker).hexdigest()}"
fallback_web_paths={json.dumps(paths)}
''')
    server = sp.Popen([args.binary, config.name], cwd=root, stdout=sp.DEVNULL)
    try:
        args.origin = f"https://{HOST}:{port}"
        args.ca = str(root / "cert.pem")
        curl = ["curl", "-q", "--noproxy", "*", "--cacert", args.ca, "-s", "-o", os.devnull]
        for _ in range(100):
            if server.poll() is not None:
                raise RuntimeError("server exited")
            if not sp.run(curl + ["--max-time", "2", "--http2", "-fI", args.origin + "/"]).returncode:
                break
            time.sleep(.05)
        else:
            raise RuntimeError("server not ready")
        if h3:
            for version, option in [(1.1, "--http1.1"), (2, "--http2"), (3, "--http3-only")]:
                def fetch(path, *flags, status=200):
                    return site_check.fetch(args, path, [option, *flags], version, status)
                headers, data = fetch("/large.mp4")
                site_check.check(data == origin.files["/large.mp4"][1], "large body")
                head, _ = fetch("/large.mp4", "--head")
                site_check.check(int(head["content-length"]) == len(data), "HEAD length")
                before = origin.partial_reads
                _, tail = fetch("/large.mp4", "--range", "-97", status=206)
                site_check.check(tail == data[-97:], "tail")
                site_check.check(origin.partial_reads == before + 1, "origin single-range read")
                _, full = fetch("/large.mp4", "--range", "-97", "-H", 'If-Range: "old"')
                site_check.check(full == data and origin.partial_reads == before + 1, "conditional full GET")
                fetch("/private", status=404)
                fetch("/oversize.webm", status=502)
                _, full = fetch("/style.css", "--range", "0-1", "-H", 'If-Range: "old"')
                site_check.check(full == origin.files["/style.css"][1], "If-Range mismatch")
                interrupted = sp.run(curl + [option, "--max-time", "0.5", "--limit-rate", "32k",
                                             "-w", "%{response_code} %{size_download}",
                                             args.origin + "/large.mp4"], capture_output=True)
                code, received = interrupted.stdout.split()
                site_check.check(interrupted.returncode == 28 and code == b"200"
                                 and 0 < int(received) < len(data), "interrupted download")
                fetch("/article.html")
                fetch("/", "-H", "If-None-Match: " + fetch("/")[0]["etag"], status=304)
                print(f"PASS HTTP/{version} large body, HEAD, suffix, whitelist, oversize, abort, validators", flush=True)
        else:
            h, _ = site_check.fetch(args, "/", ["--http2"], 2)
            site_check.check("alt-svc" not in h, "inactive H3 advertised")
        command = [sys.executable, str(Path(site_check.__file__)), args.origin, "--ca", args.ca]
        if h3:
            command.append("--decode")
            if args.chromium:
                command.extend(["--play", "--chromium", str(args.chromium)])
        else:
            command.append("--fallback-only")
        sp.run(command, check=True, env=dict(os.environ, HOME=str(root)))
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except sp.TimeoutExpired:
            server.kill()
            server.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--chromium", type=Path)
    args = parser.parse_args()
    args.binary = args.binary.resolve(strict=True)
    marker = secrets.token_hex(32).encode()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        sp.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-nodes", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                "-keyout", "key.pem", "-out", "cert.pem", "-days", "1"], cwd=root, check=True)
        if args.chromium:
            store = root / ".pki/nssdb"
            store.mkdir(parents=True)
            sp.run(["certutil", "-N", "--empty-password", "-d", "sql:" + str(store)], check=True)
            sp.run(["certutil", "-A", "-n", "local-test", "-t", "C,,", "-i", str(root / "cert.pem"),
                    "-d", "sql:" + str(store)], check=True)
        with http.server.ThreadingHTTPServer((HOST, 0), Origin) as origin:
            origin.files = fixture(root, marker)
            origin.partial_reads = 0
            thread = threading.Thread(target=origin.serve_forever, daemon=True)
            thread.start()
            try:
                for h3 in (True, False):
                    run(root, origin, args, marker, h3)
            finally:
                origin.shutdown()
                thread.join()


if __name__ == "__main__":
    main()
