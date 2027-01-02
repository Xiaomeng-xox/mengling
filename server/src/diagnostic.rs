//! 记录运行事件与资源指标，不写入请求内容和凭证。

use std::sync::{
    OnceLock,
    atomic::{AtomicU64, Ordering},
    mpsc::{SyncSender, sync_channel},
};
use std::time::{SystemTime, UNIX_EPOCH};
static LOG: OnceLock<Option<SyncSender<String>>> = OnceLock::new();
static CRITICAL: OnceLock<Option<SyncSender<String>>> = OnceLock::new();
static CRITICAL_LOST: AtomicU64 = AtomicU64::new(0);
const CRITICAL_BYTES: u64 = 2 * 1024 * 1024;
const CRITICAL_FILES: usize = 4;
static LOST: AtomicU64 = AtomicU64::new(0);
static NEXT: AtomicU64 = AtomicU64::new(1);
pub fn id() -> u64 {
    NEXT.fetch_add(1, Ordering::Relaxed)
}
// Drop correlation identifiers before both the journal and the file queue.
fn minimize(line: &str) -> String {
    if line.chars().any(char::is_control) || line.contains("://") {
        return "WARN stage=diagnostic_redacted".into();
    }
    let mut out = String::with_capacity(line.len());
    for item in line.split_ascii_whitespace() {
        if let Some((key, _)) = item.split_once('=') {
            if matches!(
                key,
                "flow"
                    | "carrier"
                    | "pid"
                    | "device"
                    | "peer"
                    | "addr"
                    | "target"
                    | "domain"
                    | "sni"
                    | "host"
                    | "ip"
                    | "url"
                    | "path"
                    | "token"
                    | "ticket"
                    | "auth"
                    | "authorization"
                    | "ech_config"
                    | "secret"
                    | "password"
                    | "key"
            ) || key.ends_with("_id")
                || key.ends_with("_key")
                || key.ends_with("_ip")
                || key.ends_with("_token")
                || key.ends_with("_file")
            {
                continue;
            }
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(item);
    }
    out
}

#[test]
fn redact_before_queues() {
    assert_eq!(
        minimize(
            "WARN flow=3 carrier=1 stage=pressure ms=3 auth_id=foo host=private.test ech_config=abc peer_ip=192.0.2.1"
        ),
        "WARN stage=pressure ms=3"
    );
    for bad in ["WARN reason=ml://host", "INFO stage=closed\nsecret"] {
        assert_eq!(minimize(bad), "WARN stage=diagnostic_redacted");
    }
}

pub fn event(line: String) {
    if line.contains("stage=tls_negotiated")
        || (!is_critical(&line) && (line.contains("flow=") || line.contains("carrier=")))
    {
        return;
    }
    let tx = LOG.get_or_init(|| {
        let (tx, rx) = sync_channel::<String>(256);
        std::thread::Builder::new()
            .name("ml-diagnostics".into())
            .spawn(move || {
                while let Ok(line) = rx.recv() {
                    let lost = LOST.swap(0, Ordering::Relaxed);
                    if lost != 0 {
                        eprintln!("WARN diagnostic dropped={lost}");
                    }
                    eprintln!("{line}");
                }
            })
            .ok()
            .map(|_| tx)
    });
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let critical = is_critical(&line);
    let record = format!("ts_ms={now} {}", minimize(&line));
    if critical {
        critical_record(&record);
    }
    if let Some(tx) = tx {
        if tx.try_send(record).is_err() {
            LOST.fetch_add(1, Ordering::Relaxed);
        }
    } else if LOST.fetch_add(1, Ordering::Relaxed) == 0 {
        eprintln!("WARN diagnostic_worker_unavailable");
    }
}
fn number(line: &str, key: &str) -> u64 {
    line.split_ascii_whitespace()
        .find_map(|part| part.strip_prefix(key).and_then(|v| v.parse().ok()))
        .unwrap_or(0)
}
fn is_critical(line: &str) -> bool {
    line.starts_with("WARN ")
        || line.starts_with("ERROR ")
        || line.contains("outcome=error ")
        || line.contains("outcome=upload_error")
        || line.contains("outcome=download_error")
        || line.contains("outcome=authorization_")
        || line.contains("outcome=carrier_ended")
        || line.contains("outcome=blocked")
        || (line.contains("stage=process_boot")
            || line.contains("stage=process_exit")
            || line.contains("stage=tls_negotiated"))
        || line.contains("stage=pressure")
        || line.contains("stage=slow_")
        || line.contains("h2_goaway")
        || line.contains("h2_reset")
        || number(line, "udp_rate_drops=") > 0
        || number(line, "udp_send_timeout_drops=") > 0
        || number(line, "udp_oversize=") > 0
        || number(line, "h2_wait_ms=") >= 1000
        || ((line.contains("stage=connected") || line.contains("stage=resolve"))
            && number(line, "ms=") >= 800)
        || line
            .split_ascii_whitespace()
            .any(|p| p.starts_with("rcode=") && p != "rcode=0")
}
fn critical_record(record: &str) {
    let tx = CRITICAL.get_or_init(|| {
        let (tx, rx) = sync_channel::<String>(128);
        std::thread::Builder::new()
            .name("ml-critical".into())
            .spawn(move || {
                use std::io::Write;
                let dir = std::env::var_os("LOGS_DIRECTORY")
                    .map(std::path::PathBuf::from)
                    .unwrap_or_else(|| "ml-diagnostics".into());
                for i in 0..CRITICAL_FILES {
                    let path = critical_path(&dir, i);
                    if let Ok(info) = std::fs::symlink_metadata(&path)
                        && info.is_file()
                        && info
                            .modified()
                            .ok()
                            .and_then(|t| t.elapsed().ok())
                            .is_some_and(|age| age.as_secs() > 14 * 86400)
                    {
                        let _ = std::fs::remove_file(path);
                    }
                }
                let mut file: Option<std::fs::File> = None;
                let mut size = 0u64;
                while let Ok(line) = rx.recv() {
                    let result = (|| -> std::io::Result<()> {
                        if file.is_none() {
                            let f = open_critical(&dir)?;
                            size = f.metadata()?.len();
                            file = Some(f);
                        }
                        if size >= CRITICAL_BYTES {
                            drop(file.take());
                            rotate_critical(&dir)?;
                            file = Some(open_critical(&dir)?);
                            size = 0;
                        }
                        let f = file
                            .as_mut()
                            .ok_or_else(|| std::io::Error::other("critical_open"))?;
                        let lost = CRITICAL_LOST.swap(0, Ordering::Relaxed);
                        if lost > 0 {
                            let marker = format!("WARN critical_log_dropped={lost}\n");
                            if let Err(e) = f.write_all(marker.as_bytes()) {
                                CRITICAL_LOST.fetch_add(lost, Ordering::Relaxed);
                                return Err(e);
                            }
                            size += marker.len() as u64;
                        }
                        f.write_all(line.as_bytes())?;
                        f.write_all(b"\n")?;
                        size += line.len() as u64 + 1;
                        Ok(())
                    })();
                    if result.is_err() {
                        file = None;
                        let n = CRITICAL_LOST.fetch_add(1, Ordering::Relaxed);
                        if n == 0 || n % 1024 == 0 {
                            eprintln!("WARN critical_log_unavailable pending_lost={}", n + 1);
                        }
                        // Disk failure must not turn the diagnostic worker into a hot retry loop.
                        // Network tasks still use the bounded, nonblocking queue.
                        std::thread::sleep(std::time::Duration::from_millis(250));
                    }
                }
            })
            .ok()
            .map(|_| tx)
    });
    if let Some(tx) = tx {
        if tx.try_send(record.to_owned()).is_err() {
            CRITICAL_LOST.fetch_add(1, Ordering::Relaxed);
        }
    } else {
        let n = CRITICAL_LOST.fetch_add(1, Ordering::Relaxed);
        if n == 0 {
            eprintln!("WARN critical_log_worker_unavailable");
        }
    }
}
fn critical_path(dir: &std::path::Path, n: usize) -> std::path::PathBuf {
    dir.join(if n == 0 {
        "critical.log".to_owned()
    } else {
        format!("critical.{n}.log")
    })
}
fn open_critical(dir: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::fs::{self, OpenOptions};
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        match fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        };
        let m = fs::symlink_metadata(dir)?;
        if !m.is_dir() || m.permissions().mode() & 0o077 != 0 {
            return Err(std::io::Error::other("critical_dir_permissions"));
        }
    }
    #[cfg(not(unix))]
    fs::create_dir_all(dir)?;
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = options.open(critical_path(dir, 0))?;
    let metadata = f.metadata()?;
    if !metadata.is_file() {
        return Err(std::io::Error::other("critical_not_file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(std::io::Error::other("critical_file_permissions"));
        }
    }
    Ok(f)
}
fn rotate_critical(dir: &std::path::Path) -> std::io::Result<()> {
    for i in (1..CRITICAL_FILES).rev() {
        match std::fs::rename(critical_path(dir, i - 1), critical_path(dir, i)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
pub fn h2_reason(h: &h2::Error) -> String {
    let kind = if h.is_reset() {
        "h2_reset"
    } else if h.is_go_away() {
        "h2_goaway"
    } else {
        "h2_error"
    };
    if let Some(io) = h.get_io() {
        return format!("{kind}:{:?}:os={:?}", io.kind(), io.raw_os_error());
    }
    format!("{kind}:{:?}", h.reason())
}
fn tls_reason(e: &tokio_rustls::rustls::Error) -> &'static str {
    use tokio_rustls::rustls::Error;
    match e {
        Error::PeerIncompatible(_) => "tls_peer_incompatible",
        Error::AlertReceived(_) => "tls_peer_alert",
        Error::InvalidCertificate(_) => "tls_invalid_certificate",
        _ => "tls_error",
    }
}
pub fn reason(e: &anyhow::Error) -> String {
    if let Some(h) = e.downcast_ref::<h2::Error>() {
        return h2_reason(h);
    }
    if let Some(io) = e.downcast_ref::<std::io::Error>() {
        if let Some(tls) = io
            .get_ref()
            .and_then(|x| x.downcast_ref::<tokio_rustls::rustls::Error>())
        {
            return tls_reason(tls).into();
        }
        return format!("io:{:?}:os={:?}", io.kind(), io.raw_os_error());
    }
    if e.downcast_ref::<tokio::time::error::Elapsed>().is_some() {
        return "timeout".into();
    }
    if let Some(tls) = e.downcast_ref::<tokio_rustls::rustls::Error>() {
        return tls_reason(tls).into();
    }
    // Only emit known static labels, never external error strings.
    match e.to_string().as_str() {
        "udp_domain_policy"
        | "udp_dns_response"
        | "udp_dns_question"
        | "udp_dns_address_policy"
        | "udp_dns_alias_policy"
        | "udp_dns_alias_loop"
        | "udp_dns_alias_ambiguous"
        | "udp_dns_pin_mismatch"
        | "dns_header"
        | "dns_name"
        | "dns_label"
        | "dns_question"
        | "dns_type"
        | "dns_sections"
        | "dns_policy"
        | "dns_send"
        | "dns_tcp_length"
        | "dns_udp_length"
        | "dns_response"
        | "dns_mismatch"
        | "dns_answer_policy"
        | "dns_alias_policy"
        | "closed"
        | "body_size"
        | "ALPN"
        | "udp_size"
        | "udp_truncated"
        | "udp_partial"
        | "frame_size"
        | "frame_padding_budget"
        | "frame_truncated_header"
        | "frame_truncated_body"
        | "frame_h2_read"
        | "frame_release_capacity"
        | "frame_buffer_size"
        | "h2_capacity_timeout"
        | "target_write_timeout"
        | "target_read"
        | "target_write"
        | "padding_entropy" => e.to_string(),
        _ => "other_error".into(),
    }
}

#[cfg(target_os = "linux")]
fn namespace_counts(input: &str) -> Option<[u64; 3]> {
    let mut lines = input
        .lines()
        .filter_map(|line| line.strip_prefix("TcpExt:"));
    let keys = lines.next()?.split_whitespace();
    let values = lines.next()?.split_whitespace();
    let mut counters = [None; 3];
    for (key, value) in keys.zip(values) {
        let index = match key {
            "ListenOverflows" => 0,
            "ListenDrops" => 1,
            "SyncookiesSent" => 2,
            _ => continue,
        };
        counters[index] = value.parse().ok();
    }
    Some([counters[0]?, counters[1]?, counters[2]?])
}

#[cfg(target_os = "linux")]
fn listener_sample(totals: &Totals) -> Option<serde_json::Value> {
    use std::os::fd::AsRawFd;
    let listener = totals.listener.get()?.upgrade()?;
    let port = listener.local_addr().ok()?.port();
    let (info, len) = crate::tcp_info(listener.as_raw_fd())?;
    if len < std::mem::offset_of!(libc::tcp_info, tcpi_sacked) + 4 || info.tcpi_sacked == 0 {
        return None;
    }
    Some(serde_json::json!({"port":port,"waiting":info.tcpi_unacked,"capacity":info.tcpi_sacked}))
}

// Only requested after monitor authorization. Namespace totals are shared by all listeners.
#[cfg(target_os = "linux")]
pub fn process_sample(totals: &Totals) -> serde_json::Value {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let rss = status.lines().find_map(|line| {
        line.strip_prefix("VmRSS:")?
            .split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()
    });
    let fd = std::fs::read_dir("/proc/self/fd")
        .ok()
        .map(|dir| dir.count().saturating_sub(1));
    let cpu = {
        let mut t = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: t 是可写的本地 timespec，返回成功后才使用其内容。
        (unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut t) } == 0)
            .then_some(t.tv_sec * 1000 + t.tv_nsec / 1_000_000)
    };
    let load = std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok());
    let counts = std::fs::read_to_string("/proc/self/net/netstat")
        .ok()
        .and_then(|text| namespace_counts(&text));
    serde_json::json!({"rss_kib":rss,"fd":fd,"cpu_ms":cpu,"load1":load,
        "listener":listener_sample(totals),"netns_tcp":counts})
}

// Only authenticated monitor requests read these process-lifetime payload counts.
#[derive(Default)]
struct Payload {
    packets: AtomicU64,
    bytes: AtomicU64,
}

impl Payload {
    fn add(&self, bytes: u64) {
        self.packets.fetch_add(1, Ordering::Relaxed);
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    fn read(&self) -> [u64; 2] {
        [
            self.packets.load(Ordering::Relaxed),
            self.bytes.load(Ordering::Relaxed),
        ]
    }
}

#[derive(Default)]
pub(crate) struct H3Meter {
    received: Payload,
    queued: Payload,
    submitted: Payload,
    full: Payload,
    oversized: Payload,
    closed: Payload,
    failed: Payload,
    filtered: Payload,
    pending: Payload,
    wait_us: AtomicU64,
    dequeued: AtomicU64,
    late: Payload,
}

#[derive(Clone, Copy)]
pub(crate) enum Outcome {
    Submitted,
    Full,
    Oversized,
    Closed,
    Failed,
    Filtered,
}

impl H3Meter {
    pub(crate) fn sample(&self) -> serde_json::Value {
        serde_json::json!({
            "received": self.received.read(), "queued": self.queued.read(),
            "submitted": self.submitted.read(), "full": self.full.read(),
            "oversized": self.oversized.read(), "closed": self.closed.read(),
            "failed": self.failed.read(), "filtered": self.filtered.read(),
            "pending": self.pending.read(), "late": self.late.read(),
            "wait_us": self.wait_us.load(Ordering::Relaxed),
            "dequeued": self.dequeued.load(Ordering::Relaxed)
        })
    }
}

// A channel may discard its remaining messages without returning them to the consumer.
pub(crate) struct Transit {
    meter: Option<std::sync::Arc<H3Meter>>,
    bytes: u64,
    queued: Option<std::time::Instant>,
}

impl Transit {
    pub(crate) fn new(meter: Option<&std::sync::Arc<H3Meter>>, size: usize) -> Self {
        let bytes = size as u64;
        if let Some(m) = meter {
            m.received.add(bytes);
            m.pending.add(bytes);
        }
        Self {
            meter: meter.cloned(),
            bytes,
            queued: None,
        }
    }

    pub(crate) fn enqueue(&mut self) {
        if let Some(m) = &self.meter {
            m.queued.add(self.bytes);
            self.queued = Some(std::time::Instant::now());
        }
    }

    pub(crate) fn dequeue(&mut self) {
        if let (Some(m), Some(start)) = (&self.meter, self.queued.take()) {
            let elapsed = start.elapsed();
            m.wait_us
                .fetch_add(elapsed.as_micros() as u64, Ordering::Relaxed);
            m.dequeued.fetch_add(1, Ordering::Relaxed);
            if elapsed >= std::time::Duration::from_millis(500) {
                m.late.add(self.bytes);
            }
        }
    }

    pub(crate) fn finish(&mut self, result: Outcome) {
        let Some(m) = self.meter.take() else { return };
        let counter = match result {
            Outcome::Submitted => &m.submitted,
            Outcome::Full => &m.full,
            Outcome::Oversized => &m.oversized,
            Outcome::Closed => &m.closed,
            Outcome::Failed => &m.failed,
            Outcome::Filtered => &m.filtered,
        };
        counter.add(self.bytes);
        m.pending.packets.fetch_sub(1, Ordering::Relaxed);
        m.pending.bytes.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

impl Drop for Transit {
    fn drop(&mut self) {
        self.finish(Outcome::Closed);
    }
}

#[derive(Default)]
pub struct Totals {
    pub(crate) h3_up: std::sync::Arc<H3Meter>,
    pub(crate) h3_down: std::sync::Arc<H3Meter>,
    #[cfg(target_os = "linux")]
    pub listener: OnceLock<std::sync::Weak<tokio::net::TcpListener>>,
    pub up: AtomicU64,
    pub down: AtomicU64,
    pub active: [AtomicU64; 2],
    pub tcp_sent: AtomicU64,
    pub tcp_retried: AtomicU64,
    pub h3_queued: AtomicU64,
    pub h3_queued_bytes: AtomicU64,
    pub h3_submitted: AtomicU64,
    pub h3_submitted_bytes: AtomicU64,
    pub h3_queue_full: AtomicU64,
    pub request_paths: tokio::sync::Notify,
    pub paths: std::sync::Mutex<Option<(std::time::Instant, serde_json::Value)>>,
}
pub struct SessionCount {
    pub totals: std::sync::Arc<Totals>,
    kind: usize,
}
impl SessionCount {
    pub(crate) fn start(state: &super::State, kind: usize) -> Option<Self> {
        if state.monitor_devices.is_empty() {
            return None;
        }
        let totals = state.counters.clone();
        totals.active[kind].fetch_add(1, Ordering::Relaxed);
        Some(Self { totals, kind })
    }
}
impl Drop for SessionCount {
    fn drop(&mut self) {
        self.totals.active[self.kind].fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn namespace_metrics_use_field_names() {
        assert_eq!(
            namespace_counts(
                "TcpExt: ListenDrops Other SyncookiesSent ListenOverflows\nTcpExt: 8 7 3 4"
            ),
            Some([4, 8, 3])
        );
        assert_eq!(namespace_counts("TcpExt: ListenDrops\nTcpExt: 1"), None);
    }

    #[tokio::test]
    async fn listener_snapshot_does_not_hold_socket_open() {
        let totals = Totals::default();
        let socket =
            std::sync::Arc::new(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
        let port = socket.local_addr().unwrap().port();
        totals
            .listener
            .set(std::sync::Arc::downgrade(&socket))
            .unwrap();
        let sample = listener_sample(&totals).unwrap();
        assert_eq!(sample["port"], port);
        assert_eq!(sample["waiting"], 0);
        assert!(sample["capacity"].as_u64().unwrap() > 0);
        drop(socket);
        assert!(listener_sample(&totals).is_none());
    }
}

#[cfg(test)]
mod h3_accounting {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn queue_shutdown_counts_each_payload_once() {
        let m = Arc::new(H3Meter::default());
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let mut item = Transit::new(Some(&m), 80);
        item.enqueue();
        assert!(tx.try_send(item).is_ok());
        assert_eq!(m.pending.read(), [1, 80]);
        drop(rx);
        assert_eq!(m.closed.read(), [1, 80]);
        assert_eq!(m.pending.read(), [0, 0]);
        assert_eq!(m.submitted.read(), [0, 0]);
    }

    #[test]
    fn in_flight_packets_can_complete_in_the_next_interval() {
        let m = Arc::new(H3Meter::default());
        let mut packets = Vec::new();
        for bytes in [20, 80, 100, 100, 100] {
            let mut item = Transit::new(Some(&m), bytes);
            item.enqueue();
            packets.push(item);
            if packets.len() == 2 {
                assert_eq!(m.pending.read(), [2, 100]);
            }
        }
        drop(packets.remove(1));
        for mut item in packets {
            item.dequeue();
            item.finish(Outcome::Submitted);
            item.finish(Outcome::Failed);
        }
        let sample = m.sample();
        assert_eq!(sample["received"], serde_json::json!([5, 400]));
        assert_eq!(sample["submitted"], serde_json::json!([4, 320]));
        assert_eq!(sample["closed"], serde_json::json!([1, 80]));
        assert_eq!(sample["pending"], serde_json::json!([0, 0]));
        assert_eq!(sample["failed"], serde_json::json!([0, 0]));
        assert_eq!(sample["dequeued"], 4);
    }

    #[test]
    fn late_is_not_an_additional_drop() {
        let m = Arc::new(H3Meter::default());
        for result in [
            Outcome::Full,
            Outcome::Oversized,
            Outcome::Filtered,
            Outcome::Failed,
        ] {
            let mut item = Transit::new(Some(&m), 17);
            item.finish(result);
        }
        let mut item = Transit::new(Some(&m), 24);
        item.enqueue();
        item.queued = Some(std::time::Instant::now() - std::time::Duration::from_secs(1));
        item.dequeue();
        item.finish(Outcome::Submitted);
        assert_eq!(m.late.read(), [1, 24]);
        assert_eq!(m.received.read(), [5, 92]);
        for count in [&m.full, &m.oversized, &m.filtered, &m.failed] {
            assert_eq!(count.read(), [1, 17]);
        }
        assert_eq!(m.submitted.read(), [1, 24]);
        assert_eq!(m.closed.read(), [0, 0]);
        assert_eq!(m.pending.read(), [0, 0]);
    }
}
