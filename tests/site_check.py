"""Black-box checks for a controlled HTTPS test site. See README.md."""
import argparse
from email.parser import BytesParser
from html.parser import HTMLParser
from pathlib import Path
import re
import subprocess
import tempfile
import time
from urllib.parse import urljoin, urlsplit, unquote_to_bytes


class CheckFailed(ValueError):
    pass


def check(ok, reason):
    if not ok:
        raise CheckFailed(reason)


class Links(HTMLParser):
    def __init__(self, url):
        super().__init__()
        self.url = url
        self.links = set()

    def handle_starttag(self, tag, attrs):
        for key, value in attrs:
            if key in ("href", "src") and value:
                self.links.add(urljoin(self.url, value))


def check_public_response(headers, body):
    for key in headers:
        name = key.lower()
        check(not name.startswith("x-ml-") and name not in
              {"authorization", "proxy-authorization", "set-cookie"}, "private response header")
    markers = rb'ml(?:://|%3a%2f%2f)|(?:auth_id|ech_config|session_id|x-ml-ticket|private_key)\s*["\x27]?\s*[:=]|-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----'
    for part in (headers.as_bytes(), body):
        for _ in range(3):
            check(not re.search(markers, part, re.I), "private material in public response")
            if b'%' not in part:
                break
            part = unquote_to_bytes(part)


def fetch(args, path, options, version, status=200, timed=False):
    with tempfile.TemporaryDirectory() as tmp:
        headers, body = Path(tmp, "headers"), Path(tmp, "body")
        body.touch()
        cmd = ["curl", "-q", "--noproxy", "*", "--globoff", "-sS",
               "--max-time", "10", "--max-filesize", "8388608",
               "-D", str(headers), "-o", str(body), "-w", "%{http_version} %{response_code}"]
        if timed:
            cmd[-1] += " %{time_starttransfer} %{time_total}"
        if args.ca:
            cmd.extend(["--cacert", args.ca])
        result = subprocess.run(cmd + options + [args.origin + path], capture_output=True)
        check(result.returncode == 0, f"{path} curl exit {result.returncode}")
        actual = result.stdout.decode().strip()
        if timed:
            actual, first, total = actual.rsplit(" ", 2)
        check(actual == f"{version} {status}", f"{path} expected {version} {status}, got {actual}")
        if timed:
            print(f"H{version} {path} TTFB={float(first)*1000:.1f}ms total={float(total)*1000:.1f}ms")
        block = headers.read_bytes().strip().split(b"\r\n\r\n")[-1]
        response = BytesParser().parsebytes(block.partition(b"\n")[2])
        content = body.read_bytes()
        check_public_response(response, content)
        return response, content


def parity(args):
    fields = ("content-security-policy", "x-content-type-options", "x-frame-options",
              "referrer-policy", "permissions-policy", "strict-transport-security",
              "cross-origin-resource-policy", "cross-origin-opener-policy")
    pages = {}
    for path, mime in [("/", "text/html"), (args.article, "text/html"), (args.asset, args.mime)]:
        h, data = fetch(args, path, ["--http2"], 2)
        other, copy = fetch(args, path, ["--http3-only"], 3)
        check(data and data == copy, path + " body mismatch or empty")
        check(h.get_content_type() == other.get_content_type() == mime, path + " MIME")
        for field in fields:
            check(h.get_all(field) == other.get_all(field), path + " mismatch " + field)
        check(h.get("x-content-type-options", "").lower() == "nosniff", path + " nosniff")
        if mime == "text/html":
            check(all(h.get(k) for k in fields[:4]), path + " missing security headers")
            links = Links(args.origin + path)
            links.feed(data.decode("utf-8"))
            pages[path] = links.links
    check(args.origin + args.article in pages["/"], "no article link")
    check(args.origin + args.asset in pages[args.article], "no article resource link")


def first_visit(args):
    # Independent curl processes, no persisted Alt-Svc or cookie state.
    opts = ["-H", "Cache-Control: no-cache, no-store", "-H", "Pragma: no-cache"]
    for path in ("/", args.article, args.asset):
        _, h2 = fetch(args, path, opts + ["--http2"], 2, timed=True)
        _, h3 = fetch(args, path, opts + ["--http3-only"], 3, timed=True)
        check(h2 and h2 == h3, path + " first visit mismatch")


def cold(args):
    with tempfile.TemporaryDirectory() as tmp:
        cache = Path(tmp, "alt")
        opts = ["--alt-svc", str(cache), "-H", "Cache-Control: no-cache, no-store"]
        _, first = fetch(args, "/", opts, 2)
        check(any(line.split()[3:4] == ["h3"] for line in cache.read_text().splitlines()),
              "no H3 Alt-Svc stored")
        _, second = fetch(args, "/", opts, 3)
        check(first and first == second, "cold/warm body mismatch")


def fallback(args):
    _, data = fetch(args, "/", ["--http3"], 2)
    check(data, "empty fallback")


def ranges(args, path, kind):
    h, data = fetch(args, path, ["--http2"], 2)
    size = len(data)
    check(size >= 4 and h.get_content_maintype() == kind, path + " size/MIME")
    # Jump forward, backward, then resume from the previous boundary.
    spans = [(0, 0), (size // 2, size // 2 + 1), (size - 2, size + 20),
             (size // 4, size // 2 - 1), (size // 2, size - 1), (size, size + 1)]
    for version, flag in ((2, "--http2"), (3, "--http3-only")):
        if version == 3:
            other, copy = fetch(args, path, [flag], version)
            check(copy == data and other.get_content_type() == h.get_content_type(),
                  path + " H3 media mismatch")
        for start, end in spans:
            valid = start < size
            r, chunk = fetch(args, path, [flag, "--range", f"{start}-{end}"],
                             version, 206 if valid else 416)
            last = min(end, size - 1)
            span = f"{start}-{last}" if valid else "*"
            check(r.get("content-range") == f"bytes {span}/{size}", path + " Content-Range")
            if valid:
                check(chunk == data[start:last + 1], path + " wrong bytes")
                check(r.get_content_type() == h.get_content_type(), path + " range MIME")


def decode(args, path, kind):
    # Local decoding checks codec support and seeking, independent of browser playback.
    with tempfile.TemporaryDirectory() as tmp:
        media = Path(tmp, "sample")
        expected = {}
        for version, flag in ((2, "--http2"), (3, "--http3-only")):
            h, data = fetch(args, path, [flag], version)
            check(h.get_content_maintype() == kind, path + " decode MIME")
            media.write_bytes(data)
            for offset in ("1.0", "0.25"):
                result = subprocess.run([
                    "ffmpeg", "-nostdin", "-v", "error", "-xerror", "-protocol_whitelist", "file",
                    "-ss", offset, "-i", str(media), "-map", "0:" + kind[0] + ":0",
                    "-t", "0.5", "-f", "framemd5", "-"
                ], capture_output=True, timeout=10)
                frames = [line for line in result.stdout.splitlines() if line and not line.startswith(b"#")]
                check(result.returncode == 0 and frames, path + " decode failed")
                check(expected.setdefault(offset, frames) == frames, path + " frame mismatch")


def playback(args, path, kind):
    from playwright.sync_api import sync_playwright
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=args.chromium)
        try:
            page = browser.new_page(service_workers="block")
            page.route("**/*", lambda route: route.continue_()
                       if route.request.url in (args.origin + args.article, args.origin + path)
                       else route.abort())
            response = page.goto(args.origin + args.article, timeout=10000)
            check(response and response.status == 200, "article unavailable")
            page.evaluate("""([kind, path]) => {
                const m = window.probe = document.createElement(kind);
                m.muted = true;
                m.src = new URL(path, location.origin);
                document.body.append(m);
                m.play().catch(() => m.dataset.failed = '1');
            }""", [kind, path])
            # Poll from the test process. The site forbids page-side timer scripts.
            def wait(condition, stage):
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    check(page.evaluate("!probe.error && !probe.dataset.failed"), stage + " failed")
                    if page.evaluate(condition):
                        return
                    page.wait_for_timeout(75)
                raise CheckFailed(stage + " timeout")

            wait("probe.currentTime > .1 && isFinite(probe.duration)", "start")
            for fraction in (0.5, 0.2):
                page.evaluate("""f => {
                    probe.pause();
                    probe.currentTime = probe.duration * f;
                }""", fraction)
                wait(f"""!probe.seeking && probe.readyState >= 2 &&
                    Math.abs(probe.currentTime - probe.duration * {fraction}) < .1""", "seek")
                pos = page.evaluate("probe.currentTime")
                page.wait_for_timeout(250)
                check(page.evaluate("probe.paused && probe.currentTime") == pos, "pause drift")
                page.evaluate("() => { probe.play().catch(() => probe.dataset.failed = '1'); }")
                wait(f"!probe.paused && probe.currentTime > {pos} + .2", "resume")
            check(page.evaluate("!probe.error && !probe.dataset.failed && (probe.tagName != 'VIDEO' || probe.videoWidth > 0)"),
                  "media error")
        finally:
            browser.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("origin")
    for name, default in (("article", "/article.html"), ("asset", "/style.css"),
                          ("mime", "text/css"), ("video", "/clip.webm"), ("audio", "/sound.ogg")):
        parser.add_argument("--" + name, default=default)
    parser.add_argument("--ca")
    parser.add_argument("--chromium")
    parser.add_argument("--decode", action="store_true", help="compare decoded samples with FFmpeg")
    parser.add_argument("--play", action="store_true")
    parser.add_argument("--fallback-only", action="store_true")
    args = parser.parse_args()
    args.origin = args.origin.rstrip("/")
    url = urlsplit(args.origin)
    if url.scheme != "https" or not url.hostname or url.username is not None or url.path or url.query or url.fragment:
        parser.error("supply an HTTPS origin without credentials or path")
    for path in (args.article, args.asset, args.video, args.audio):
        if not path.startswith("/") or path.startswith("//") or any(c in path for c in "?#\\"):
            parser.error("use absolute site paths without query or fragment")
    tests = [("W-04", parity), ("W-05 first visit", first_visit), ("W-05 Alt-Svc", cold)]
    for kind in ("video", "audio"):
        path = getattr(args, kind)
        tests.append(("W-08 Range " + kind, ranges, path, kind))
        if args.decode:
            tests.append(("W-08 decode " + kind, decode, path, kind))
        if args.play:
            tests.append(("W-08 playback " + kind, playback, path, kind))
    if args.fallback_only:
        tests = [("W-05 fallback", fallback)]
    else:
        print("SKIP W-05 fallback (run separately with UDP disabled)")
        if not args.play:
            print("SKIP W-08 playback (use --play)")
    failed = False
    for name, test, *params in tests:
        try:
            test(args, *params)
            print("PASS", name)
        except Exception as exc:
            failed = True
            print("FAIL", name, type(exc).__name__, str(exc) if isinstance(exc, CheckFailed) else "")
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
