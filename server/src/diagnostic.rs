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
    let record = format!("ts_ms={now} {line}");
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

// 仅在管理权限和设备授权均通过后调用。读取进程自身，避免上报整机流量或其他用户信息。
pub fn process_sample() -> serde_json::Value {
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
    #[cfg(target_os = "linux")]
    let cpu = {
        let mut t = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: t 是可写的本地 timespec，返回成功后才使用其内容。
        (unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut t) } == 0)
            .then_some(t.tv_sec * 1000 + t.tv_nsec / 1_000_000)
    };
    #[cfg(not(target_os = "linux"))]
    let cpu: Option<i64> = None;
    let load = std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok());
    serde_json::json!({"rss_kib":rss,"fd":fd,"cpu_ms":cpu,"load1":load})
}

#[derive(Default)]
pub struct Totals {
    pub up: AtomicU64,
    pub down: AtomicU64,
    pub active: [AtomicU64; 2],
    pub tcp_sent: AtomicU64,
    pub tcp_retried: AtomicU64,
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
