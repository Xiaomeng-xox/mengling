//! 仅向固定的本机站点转发允许的 GET 和 HEAD 请求。

use super::admission;
use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode};
use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::Semaphore,
    time::timeout,
};
pub fn valid_origin(origin: SocketAddr) -> bool {
    origin.ip().is_loopback() && origin.port() != 0
}
pub(crate) const SITE_QUEUE: usize = 96;
pub(crate) const SITE_PER_IP: usize = 4;
const MAX_HEAD: usize = 8192;
const MAX_BODY: usize = 1024 * 1024;
const DEADLINE: Duration = Duration::from_secs(8);
const UPSTREAM_DEADLINE: Duration = Duration::from_secs(5);
const POLICY: &str = concat!(
    "sandbox; default-src 'none'; script-src 'none'; object-src 'none'; ",
    "connect-src 'none'; frame-src 'none'; worker-src 'none'; ",
    "style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; ",
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
);

// Only local constants and computed length are sent. Never copy an origin
// header map, a request header, or an authentication response into a page.
const PAGE_HEADERS: &[(&str, &str)] = &[
    ("cache-control", "no-store"),
    ("content-security-policy", POLICY),
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("referrer-policy", "no-referrer"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
    (
        "permissions-policy",
        "camera=(), microphone=(), geolocation=(), usb=(), payment=()",
    ),
];

fn public_type(headers: &HeaderMap) -> http::HeaderValue {
    let media = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    http::HeaderValue::from_static(match media.as_str() {
        "text/html" => "text/html; charset=utf-8",
        "text/plain" => "text/plain; charset=utf-8",
        "text/css" => "text/css; charset=utf-8",
        "image/png" => "image/png",
        "image/jpeg" => "image/jpeg",
        "image/gif" => "image/gif",
        "image/webp" => "image/webp",
        "image/avif" => "image/avif",
        "image/svg+xml" => "image/svg+xml",
        "image/x-icon" | "image/vnd.microsoft.icon" => "image/x-icon",
        "font/woff" | "application/font-woff" => "font/woff",
        "font/woff2" => "font/woff2",
        "font/ttf" => "font/ttf",
        "font/otf" => "font/otf",
        _ => "application/octet-stream",
    })
}

fn public_response(
    code: StatusCode,
    kind: http::HeaderValue,
    length: Option<usize>,
) -> http::Result<http::Response<()>> {
    let mut response = http::Response::builder()
        .status(code)
        .header("content-type", kind);
    for &(name, value) in PAGE_HEADERS {
        response = response.header(name, value);
    }
    if let Some(n) = length {
        response = response.header("content-length", n.to_string());
    }
    response.body(())
}

pub fn reject_page(mut tx: h2::server::SendResponse<Bytes>, code: u16) {
    let status = StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST);
    if let Ok(response) = public_response(
        status,
        http::HeaderValue::from_static("text/plain"),
        Some(0),
    ) {
        let _ = tx.send_response(response, true);
    }
}

pub fn page_path(req: &http::Request<h2::RecvStream>) -> bool {
    (req.method() == Method::GET || req.method() == Method::HEAD) && safe_path(req.uri().path())
}

static SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();
// Bound queued requests independently of response storage. The per-source
// semaphore is acquired first so one browser cannot occupy all origin slots.
async fn site_slot(
    ip: IpAddr,
) -> Result<
    (
        tokio::sync::OwnedSemaphorePermit,
        tokio::sync::OwnedSemaphorePermit,
    ),
    u16,
> {
    use std::collections::HashMap;
    use std::sync::{Mutex, Weak};
    static WAIT: OnceLock<Arc<admission::Limits<IpAddr>>> = OnceLock::new();
    static IPS: OnceLock<Mutex<HashMap<IpAddr, Weak<Semaphore>>>> = OnceLock::new();
    static QUEUE: OnceLock<Semaphore> = OnceLock::new();
    let key = super::admission_key(ip);
    let _source = WAIT
        .get_or_init(|| admission::Limits::new(24))
        .acquire(key)
        .ok_or(429u16)?;
    let _queue = QUEUE
        .get_or_init(|| Semaphore::new(SITE_QUEUE))
        .try_acquire()
        .map_err(|_| 503u16)?;
    let local = {
        let mut sources = IPS
            .get_or_init(Default::default)
            .lock()
            .map_err(|_| 503u16)?;
        sources.retain(|_, v| v.strong_count() > 0);
        let slot = sources.entry(key).or_default();
        slot.upgrade().unwrap_or_else(|| {
            let sem = Arc::new(Semaphore::new(SITE_PER_IP));
            *slot = Arc::downgrade(&sem);
            sem
        })
    };
    let local = timeout(Duration::from_millis(800), local.acquire_owned())
        .await
        .map_err(|_| 429u16)?
        .map_err(|_| 503u16)?;
    let global = timeout(
        Duration::from_millis(800),
        SLOTS
            .get_or_init(|| Arc::new(Semaphore::new(8)))
            .clone()
            .acquire_owned(),
    )
    .await
    .map_err(|_| 503u16)?
    .map_err(|_| 503u16)?;
    Ok((local, global))
}

// Reject ambiguous encodings, dot segments, absolute-form, and internal namespaces.
// Never canonicalize an untrusted path into a reserved route.
fn safe_path(path: &str) -> bool {
    if path.len() > 2048
        || !path.starts_with('/')
        || path.contains("//")
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~'))
    {
        return false;
    }
    let first = path.split('/').nth(1).unwrap_or("");
    !first.eq_ignore_ascii_case("v3")
        && !first.eq_ignore_ascii_case("_ml")
        && path.split('/').all(|s| !s.starts_with('.'))
}
fn published(path: &str) -> bool {
    safe_path(path) && BACKEND.get().is_some_and(|p| p.paths.contains(path))
}
fn safe_headers(headers: &HeaderMap) -> bool {
    // 仅接收无请求体的静态访问，拒绝有歧义的主机和分帧信息。
    headers.get_all("host").iter().count() <= 1
        && headers.get("host").is_none_or(|host| {
            host.to_str().ok().is_some_and(|v| {
                !v.contains(['@', ',']) && v.parse::<http::uri::Authority>().is_ok()
            })
        })
        && !headers.keys().any(|n| {
            matches!(
                n.as_str(),
                "authorization"
                    | "proxy-authorization"
                    | "transfer-encoding"
                    | "upgrade"
                    | "expect"
                    | "trailer"
            ) || n.as_str().starts_with("x-ml-")
        })
        && headers.get_all("content-length").iter().count() <= 1
        && headers
            .get("content-length")
            .is_none_or(|v| v.as_bytes() == b"0")
}
pub fn candidate(req: &http::Request<h2::RecvStream>) -> bool {
    (req.method() == Method::GET || req.method() == Method::HEAD)
        && req.uri().query().is_none()
        && published(req.uri().path())
        && safe_headers(req.headers())
        && req.body().is_end_stream()
}
struct Page {
    code: StatusCode,
    kind: http::HeaderValue,
    body: Vec<u8>,
    length: Option<usize>,
}
fn error(code: StatusCode) -> Page {
    let body = code
        .canonical_reason()
        .unwrap_or("Error")
        .as_bytes()
        .to_vec();
    Page {
        code,
        kind: http::HeaderValue::from_static("text/plain; charset=utf-8"),
        length: Some(body.len()),
        body,
    }
}
fn head_end(data: &[u8]) -> Option<usize> {
    data.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
}
fn headers<'a>(lines: impl Iterator<Item = &'a str>) -> Result<HeaderMap> {
    let mut result = HeaderMap::new();
    for line in lines {
        let (name, value) = line.split_once(':').context("header")?;
        ensure!(
            !value.bytes().any(|b| b != b'\t' && b.is_ascii_control()),
            "header control"
        );
        let name = http::HeaderName::from_bytes(name.as_bytes())?;
        let value = http::HeaderValue::from_str(value.trim_matches([' ', '\t']))?;
        result.append(name, value);
    }
    Ok(result)
}
fn parse_request(data: &[u8]) -> Result<(Method, String)> {
    ensure!(
        data.len() <= MAX_HEAD && head_end(data) == Some(data.len()),
        "request size/body"
    );
    let text = std::str::from_utf8(&data[..data.len() - 4])?;
    let mut lines = text.split("\r\n");
    let line = lines.next().context("request line")?;
    let mut parts = line.split(' ');
    let method = Method::from_bytes(parts.next().context("method")?.as_bytes())?;
    let path = parts.next().context("path")?;
    let version = parts.next().context("version")?;
    ensure!(
        (method == Method::GET || method == Method::HEAD)
            && safe_path(path)
            && matches!(version, "HTTP/1.0" | "HTTP/1.1")
            && parts.next().is_none(),
        "not a public static request"
    );
    let h = headers(lines)?;
    ensure!(safe_headers(&h), "request headers");
    if version == "HTTP/1.1" {
        ensure!(
            h.get_all("host").iter().count() == 1
                && h.get("host").is_some_and(|v| !v.as_bytes().is_empty()),
            "host"
        );
    }
    Ok((method, path.to_owned()))
}
pub fn default_marker() -> String {
    "/_ml/fallback-verify.txt".to_owned()
}
const MAX_REDIRECTS: usize = 4;
struct Policy {
    origin: SocketAddr,
    digest: [u8; 32],
    marker: String,
    paths: std::collections::BTreeSet<String>,
}
static BACKEND: OnceLock<Policy> = OnceLock::new();

pub fn valid_policy(hash: &str, paths: &[String], marker: &str) -> bool {
    marker.strip_prefix("/_ml/").is_some_and(|name| {
        name.ends_with(".txt")
            && name.len() <= 128
            && !name.starts_with('.')
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    }) && hash.len() == 64
        && hash.bytes().all(|b| b.is_ascii_hexdigit())
        && !paths.is_empty()
        && paths.iter().all(|p| safe_path(p))
}
pub fn configure(
    origin: SocketAddr,
    hash: &str,
    paths: &[String],
    marker: &str,
) -> Option<SocketAddr> {
    if !valid_origin(origin) || !valid_policy(hash, paths, marker) {
        return None;
    }
    let mut digest = [0; 32];
    hex::decode_to_slice(hash, &mut digest).ok()?;
    BACKEND
        .set(Policy {
            origin,
            digest,
            marker: marker.to_owned(),
            paths: paths.iter().cloned().collect(),
        })
        .ok()?;
    Some(origin)
}

// One origin per server process. No timer task and no network I/O under the lock.
// Only one request probes at startup or after a cooldown.
#[derive(Default)]
struct Health {
    ready: bool,
    probing: bool,
    failures: u32,
    retry: Option<std::time::Instant>,
    generation: u64,
}
static HEALTH: OnceLock<std::sync::Mutex<Health>> = OnceLock::new();
struct Attempt {
    generation: u64,
    probe: bool,
}
impl Attempt {
    fn begin() -> Option<Self> {
        let mut state = HEALTH.get_or_init(Default::default).lock().ok()?;
        if state.probing || state.retry.is_some_and(|t| std::time::Instant::now() < t) {
            return None;
        }
        // Every connection verifies its own marker. Serialize only the
        // recovery probe after an actual failure, not a cold page load.
        let probe = !state.ready && state.failures != 0;
        state.probing = probe;
        Some(Self {
            generation: state.generation,
            probe,
        })
    }
    fn finish(&mut self, ok: bool) -> bool {
        let Ok(mut state) = HEALTH.get_or_init(Default::default).lock() else {
            return false;
        };
        if self.generation != state.generation {
            return false;
        }
        self.probe = false;
        state.probing = false;
        if ok {
            if !state.ready {
                eprintln!("fallback backend verified");
            }
            state.ready = true;
            state.failures = 0;
            state.retry = None;
        } else {
            state.ready = false;
            let delay = (5u64 << state.failures.min(6)).min(300);
            state.failures = state.failures.saturating_add(1);
            state.retry = Some(std::time::Instant::now() + Duration::from_secs(delay));
            state.generation = state.generation.wrapping_add(1);
            eprintln!("WARN fallback unavailable; retry after {delay}s");
        }
        ok
    }
}
impl Drop for Attempt {
    fn drop(&mut self) {
        // A cancelled first request must never leave the single probe occupied.
        if self.probe
            && let Ok(mut state) = HEALTH.get_or_init(Default::default).lock()
            && state.generation == self.generation
        {
            state.probing = false;
        }
    }
}

fn response_head(data: &[u8]) -> Result<(StatusCode, HeaderMap, usize)> {
    let split = head_end(data).context("upstream headers")?;
    ensure!(split <= MAX_HEAD, "upstream header size");
    let text = std::str::from_utf8(&data[..split - 4])?;
    let mut lines = text.split("\r\n");
    let mut first = lines.next().context("status")?.splitn(3, ' ');
    ensure!(
        matches!(first.next(), Some("HTTP/1.0" | "HTTP/1.1")),
        "upstream version"
    );
    let code = StatusCode::from_bytes(first.next().context("status code")?.as_bytes())?;
    let h = headers(lines)?;
    ensure!(
        !h.contains_key("transfer-encoding")
            && !h.contains_key("content-encoding")
            && ["content-length", "content-type", "location"]
                .iter()
                .all(|k| h.get_all(*k).iter().count() <= 1),
        "upstream framing"
    );
    Ok((code, h, split))
}

// Check a private static marker on the very socket used for the next request.
// No user-selected path is sent until this succeeds. Never send the expected digest.
async fn verified_socket(policy: &Policy) -> Result<TcpStream> {
    let mut s = TcpStream::connect(policy.origin).await?;
    let marker_path = &policy.marker;
    let req = format!(
        "GET {marker_path} HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\nAccept-Encoding: identity\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await?;
    let mut data = Vec::new();
    let mut chunk = [0u8; 1024];
    let mut scanned = 0;
    loop {
        let n = s.read(&mut chunk).await?;
        ensure!(n != 0, "marker incomplete");
        data.extend_from_slice(&chunk[..n]);
        if head_end(&data[scanned..]).is_some() {
            break;
        }
        ensure!(data.len() < MAX_HEAD, "marker headers");
        scanned = data.len().saturating_sub(3);
    }
    let (code, h, split) = response_head(&data)?;
    ensure!(
        data.starts_with(b"HTTP/1.1 ")
            && code == StatusCode::OK
            && h.get("content-length")
                .is_some_and(|v| v.as_bytes() == b"64")
            && h.get_all("connection")
                .iter()
                .all(|v| v.as_bytes().eq_ignore_ascii_case(b"keep-alive"))
            && !h.contains_key("upgrade")
            && !h.contains_key("location"),
        "marker unavailable"
    );
    let end = split + 64;
    ensure!(data.len() <= end, "marker trailing data");
    let have = data.len();
    data.resize(end, 0);
    s.read_exact(&mut data[have..]).await?;
    let marker = &data[split..];
    ensure!(marker.iter().all(u8::is_ascii_hexdigit), "marker format");
    let actual = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, marker);
    ensure!(
        actual.as_ref() == policy.digest.as_slice(),
        "marker mismatch"
    );
    Ok(s)
}

fn redirect_path(current: &str, location: &str, policy: &Policy) -> Option<String> {
    if location.is_empty()
        || location.len() > 2048
        || !location.is_ascii()
        || location.starts_with("//")
    {
        return None;
    }
    let next = if location.starts_with('/') {
        location.to_owned()
    } else if let Some(url) = location.strip_prefix("http://") {
        let (authority, path) = url.split_once('/').unwrap_or((url, ""));
        // Compare literal authorities only. Never resolve, connect to or forward a Location host.
        let origin = policy.origin;
        if authority != origin.to_string().as_str()
            && authority != format!("localhost:{}", origin.port()).as_str()
            && !(origin.port() == 80
                && (authority == "localhost" || authority == origin.ip().to_string().as_str()))
        {
            return None;
        }
        format!("/{path}")
    } else {
        let (dir, _) = current.rsplit_once('/')?;
        format!("{dir}/{location}")
    };
    (safe_path(&next) && policy.paths.contains(&next)).then_some(next)
}

async fn follow(method: &Method, path: &str, policy: &Policy) -> Result<Page> {
    let mut current = path.to_owned();
    let mut seen = std::collections::BTreeSet::new();
    for hop in 0..=MAX_REDIRECTS {
        if !safe_path(&current) || !policy.paths.contains(&current) || !seen.insert(current.clone())
        {
            return Ok(error(StatusCode::BAD_GATEWAY));
        }
        let mut s = verified_socket(policy).await?;
        let req = format!(
            "{} {} HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\nAccept-Encoding: identity\r\n\r\n",
            method, current
        );
        s.write_all(req.as_bytes()).await?;
        let mut data = Vec::new();
        s.take((MAX_HEAD + MAX_BODY + 1) as u64)
            .read_to_end(&mut data)
            .await?;
        ensure!(data.len() <= MAX_HEAD + MAX_BODY, "upstream size");
        let (code, h, split) = response_head(&data)?;
        if matches!(code.as_u16(), 301 | 302 | 303 | 307 | 308) {
            if hop == MAX_REDIRECTS {
                return Ok(error(StatusCode::BAD_GATEWAY));
            }
            let Some(next) = h
                .get("location")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| redirect_path(&current, v, policy))
            else {
                return Ok(error(StatusCode::BAD_GATEWAY));
            };
            current = next;
            continue;
        }
        if code.is_server_error() {
            anyhow::bail!("upstream unavailable");
        }
        if code != StatusCode::OK {
            return Ok(error(if matches!(code.as_u16(), 400 | 403 | 404 | 405) {
                code
            } else {
                StatusCode::BAD_GATEWAY
            }));
        }
        return page_body(data, *method == Method::HEAD, code, h, split);
    }
    Ok(error(StatusCode::BAD_GATEWAY))
}

// 复用正常访问的校验流程，避免把“端口在监听”误判为网站可用。
pub async fn preflight(origin: SocketAddr, path: &str) -> Result<()> {
    let page = fetch(&Method::GET, path, origin).await;
    match page.code {
        StatusCode::OK => Ok(()),
        StatusCode::NOT_FOUND => anyhow::bail!("首个公开页面不存在，请检查公开路径"),
        _ => anyhow::bail!(
            "网站检查未通过，请检查本机 Web 服务、验证文件和公开页面（HTTP {}）",
            page.code.as_u16()
        ),
    }
}

async fn fetch(method: &Method, path: &str, origin: SocketAddr) -> Page {
    let Some(policy) = BACKEND.get() else {
        return error(StatusCode::SERVICE_UNAVAILABLE);
    };
    if policy.origin != origin
        || !valid_origin(origin)
        || (*method != Method::GET && *method != Method::HEAD)
        || !safe_path(path)
        || !policy.paths.contains(path)
    {
        return error(StatusCode::NOT_FOUND);
    }
    let Some(mut attempt) = Attempt::begin() else {
        return error(StatusCode::SERVICE_UNAVAILABLE);
    };
    match timeout(UPSTREAM_DEADLINE, follow(method, path, policy)).await {
        Ok(Ok(page)) if attempt.finish(true) => page,
        Ok(Ok(_)) => error(StatusCode::SERVICE_UNAVAILABLE),
        _ => {
            attempt.finish(false);
            error(StatusCode::SERVICE_UNAVAILABLE)
        }
    }
}

fn page_body(
    mut data: Vec<u8>,
    head: bool,
    code: StatusCode,
    h: HeaderMap,
    split: usize,
) -> Result<Page> {
    let actual = data.len() - split;
    // HEAD 的长度描述对应 GET 的正文，不能用空响应推断网页大小。
    let length = match h.get("content-length") {
        Some(v) => {
            ensure!(
                v.as_bytes().iter().all(u8::is_ascii_digit),
                "invalid length"
            );
            Some(v.to_str()?.parse::<usize>()?)
        }
        None if head => None,
        None => Some(actual),
    };
    ensure!(
        length.is_none_or(|n| n <= MAX_BODY)
            && actual <= MAX_BODY
            && (if head {
                actual == 0
            } else {
                Some(actual) == length
            }),
        "upstream body size"
    );
    let kind = public_type(&h);
    data.copy_within(split.., 0);
    data.truncate(actual);
    Ok(Page {
        code,
        kind,
        body: data,
        length,
    })
}
pub async fn h2(
    req: http::Request<h2::RecvStream>,
    mut tx: h2::server::SendResponse<Bytes>,
    ip: IpAddr,
    origin: SocketAddr,
) {
    if !candidate(&req) {
        return reject_page(tx, 404);
    }
    // Hold the public-site quota through response transmission, not just upstream read.
    let _slot = match site_slot(ip).await {
        Ok(permit) => permit,
        Err(code) => return reject_page(tx, code),
    };
    let _ = timeout(DEADLINE, async move {
        let method = req.method().clone();
        let path = req.uri().path().to_owned();
        drop(req);
        let head = method == Method::HEAD;
        let p = fetch(&method, &path, origin).await;
        let resp = public_response(p.code, p.kind, p.length)?;
        let mut out = tx.send_response(resp, head || p.body.is_empty())?;
        if head || p.body.is_empty() {
            return Ok::<(), anyhow::Error>(());
        }
        let mut data = Bytes::from(p.body);
        while !data.is_empty() {
            out.reserve_capacity(data.len());
            let n = if out.capacity() > 0 {
                out.capacity()
            } else {
                std::future::poll_fn(|cx| out.poll_capacity(cx))
                    .await
                    .context("client closed")??
            };
            if n == 0 {
                // 等待下一次窗口更新，让外层请求超时和其他流有机会执行。
                tokio::task::yield_now().await;
                continue;
            }
            let chunk = data.split_to(n.min(data.len()));
            out.send_data(chunk, data.is_empty())?;
        }
        Ok(())
    })
    .await;
}
async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> Result<(Method, String)> {
    let mut buf = Vec::new();
    let mut part = [0u8; 1024];
    loop {
        let n = stream.read(&mut part).await?;
        ensure!(n > 0, "incomplete request");
        buf.extend_from_slice(&part[..n]);
        ensure!(buf.len() <= MAX_HEAD, "header too large");
        if head_end(&buf).is_some() {
            return parse_request(&buf);
        }
    }
}
pub async fn http1<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    ip: IpAddr,
    origin: SocketAddr,
) -> Result<()> {
    timeout(DEADLINE, async move {
        let request = read_request(&mut stream).await;
        let (head, p) = match request {
            Ok((method, path)) => {
                let head = method == Method::HEAD;
                if !published(&path) {
                    return write_http1(&mut stream, error(StatusCode::NOT_FOUND), head).await;
                }
                // Retain quota until client write is finished (no unbounded queued responses).
                let _slot = match site_slot(ip).await {
                    Ok(permit) => permit,
                    Err(code) => {
                        return write_http1(&mut stream, error(StatusCode::from_u16(code)?), head)
                            .await;
                    }
                };
                let p = fetch(&method, &path, origin).await;
                return write_http1(&mut stream, p, head).await;
            }
            Err(_) => (false, error(StatusCode::BAD_REQUEST)),
        };
        write_http1(&mut stream, p, head).await
    })
    .await
    .context("public website timeout")?
}
async fn write_http1<S: AsyncWrite + Unpin>(stream: &mut S, p: Page, head: bool) -> Result<()> {
    let response = public_response(p.code, p.kind, p.length)?;
    let mut header = format!(
        "HTTP/1.1 {} {}\r\nConnection: close\r\n",
        p.code.as_u16(),
        p.code.canonical_reason().unwrap_or("Error")
    );
    for (name, value) in response.headers().iter() {
        header.push_str(name.as_str());
        header.push_str(": ");
        header.push_str(value.to_str()?);
        header.push_str("\r\n");
    }
    header.push_str("\r\n");
    stream.write_all(header.as_bytes()).await?;
    if !head {
        stream.write_all(&p.body).await?;
    }
    stream.shutdown().await?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) mod h3_site {
    use super::*;
    use quiche::h3::{Header, NameValue};
    use tokio::sync::OwnedSemaphorePermit;

    pub struct Request {
        method: Method,
        path: String,
        origin: SocketAddr,
    }

    // 只提取已发布路径与方法。客户端的主机名、Cookie 等不会传给本机站点。
    pub fn request(list: &[Header]) -> Option<Request> {
        let origin = BACKEND.get()?.origin;
        let mut headers = HeaderMap::new();
        let (mut method, mut path, mut scheme, mut authority) = (None, None, None, None);
        for field in list {
            let slot = match field.name() {
                b":method" => &mut method,
                b":path" => &mut path,
                b":scheme" => &mut scheme,
                b":authority" => &mut authority,
                name => {
                    headers.append(
                        http::HeaderName::from_lowercase(name).ok()?,
                        http::HeaderValue::from_bytes(field.value()).ok()?,
                    );
                    continue;
                }
            };
            if !headers.is_empty()
                || slot
                    .replace(std::str::from_utf8(field.value()).ok()?)
                    .is_some()
            {
                return None;
            }
        }
        let method = match method? {
            "GET" => Method::GET,
            "HEAD" => Method::HEAD,
            _ => return None,
        };
        let path = path?;
        let authority = authority?;
        if scheme? != "https"
            || authority.contains(['@', ','])
            || authority.parse::<http::uri::Authority>().is_err()
            || headers
                .get("host")
                .is_some_and(|v| v.as_bytes() != authority.as_bytes())
            || !published(path)
            || !safe_headers(&headers)
        {
            return None;
        }
        Some(Request {
            method,
            path: path.to_owned(),
            origin,
        })
    }

    pub struct Response {
        pub headers: Vec<Header>,
        pub body: Bytes,
        // 与 H2 共用并发额度，直到正文交给 QUIC 或连接被回收。
        _slot: Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)>,
    }

    pub async fn load(req: Request, ip: IpAddr) -> Response {
        let (page, slot) = match site_slot(ip).await {
            Ok(slot) => (fetch(&req.method, &req.path, req.origin).await, Some(slot)),
            Err(code) => (
                error(StatusCode::from_u16(code).unwrap_or(StatusCode::SERVICE_UNAVAILABLE)),
                None,
            ),
        };
        let headers = match public_response(page.code, page.kind, page.length) {
            Ok(response) => {
                let mut fields = Vec::with_capacity(response.headers().len() + 1);
                fields.push(Header::new(
                    b":status",
                    response.status().as_str().as_bytes(),
                ));
                fields.extend(
                    response
                        .headers()
                        .iter()
                        .map(|(k, v)| Header::new(k.as_str().as_bytes(), v.as_bytes())),
                );
                fields
            }
            Err(_) => {
                return Response {
                    headers: vec![Header::new(b":status", b"500")],
                    body: Bytes::new(),
                    _slot: slot,
                };
            }
        };
        let body = if req.method == Method::HEAD {
            Bytes::new()
        } else {
            Bytes::from(page.body)
        };
        Response {
            headers,
            body,
            _slot: slot,
        }
    }
}
