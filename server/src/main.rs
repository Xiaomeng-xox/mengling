//! 解析运行配置，启动监听，分派连接并处理退出信号。

mod admission;
mod auth;
#[cfg(target_os = "linux")]
mod h3_flow;
#[cfg(target_os = "linux")]
mod h3_listener;
#[cfg(target_os = "linux")]
mod overload;
mod task_lifecycle;
use std::sync::atomic::{AtomicBool, Ordering};
mod diagnostic;
use anyhow::Context as _;
mod ats;
mod db;
mod doh;
mod egress;
mod network;
mod node_url;
mod node_ech;
mod handshake;
mod policy;
mod ppl;
#[cfg(target_os = "linux")]
mod relay;
#[cfg(target_os = "linux")]
mod vpn;
mod website;
use anyhow::{Result, ensure};
use auth::*;
use bytes::Bytes;
use h2::server::SendResponse;
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::timeout,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        self,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};
#[derive(Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct H2Settings {
    max_streams: u32,
    stream_window: u32,
    connection_window: u32,
    receive_budget_mib: u32,
}
impl Default for H2Settings {
    fn default() -> Self {
        Self {
            max_streams: 256,
            stream_window: 16777216,
            connection_window: 33554432,
            receive_budget_mib: 0,
        }
    }
}
impl H2Settings {
    fn check(self) -> Result<()> {
        ensure!((128..=512).contains(&self.max_streams), "h2 max_streams");
        ensure!(
            (65535..=0x7fff_ffff).contains(&self.stream_window),
            "h2 stream_window"
        );
        ensure!(
            (self.stream_window..=0x7fff_ffff).contains(&self.connection_window),
            "h2 connection_window"
        );
        ensure!(
            self.receive_budget_mib == 0 || (16..=4096).contains(&self.receive_budget_mib),
            "h2 receive_budget_mib"
        );
        Ok(())
    }
}
// Reserve a 64 KiB floor for each admitted connection. Extra
// receive credit is leased until the H2 driver exits. This bounds advertised
// connection credit, not total RSS or kernel socket memory.
fn connection_slots() -> usize {
    static COUNT: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *COUNT.get_or_init(|| {
        #[cfg(target_os = "linux")]
        {
            let (ram, fd) = relay::Capacity::host_resources();
            return (ram / 2)
                .min(fd.saturating_sub(128) / 4)
                .clamp(1, Semaphore::MAX_PERMITS);
        }
        #[cfg(not(target_os = "linux"))]
        {
            256
        }
    })
}
const H2_FLOOR: u32 = 65536;
struct H2Credit {
    window: u32,
    lease: Option<tokio::sync::OwnedSemaphorePermit>,
}
impl H2Credit {
    fn new(settings: H2Settings) -> Self {
        Self {
            window: settings.connection_window.min(H2_FLOOR),
            lease: None,
        }
    }
    fn grow_if_allowed(&mut self, desired: u32, pool: &Arc<Semaphore>, blocked: bool) -> u32 {
        if blocked {
            return self.window;
        }
        self.grow(desired, pool)
    }
    fn grow(&mut self, desired: u32, pool: &Arc<Semaphore>) -> u32 {
        let mut units = (desired.saturating_sub(self.window) / 1024)
            .min(pool.available_permits().min(u32::MAX as usize) as u32);
        while units > 0 {
            if let Ok(lease) = pool.clone().try_acquire_many_owned(units) {
                self.window += units * 1024;
                if let Some(current) = self.lease.as_mut() {
                    current.merge(lease);
                } else {
                    self.lease = Some(lease);
                }
                break;
            }
            units = (units / 2).min(pool.available_permits().min(u32::MAX as usize) as u32);
        }
        self.window
    }
}
// Linux TCP_INFO is an observation of the outer TCP carrier, not an estimate
// of available link capacity. RTT is in microseconds; bytes_received includes TLS.
#[cfg(target_os = "linux")]
fn tcp_info(fd: std::os::fd::RawFd) -> Option<(libc::tcp_info, usize)> {
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&mut info as *mut libc::tcp_info).cast(),
            &mut len,
        )
    };
    (result == 0).then_some((info, len as usize))
}

#[cfg(target_os = "linux")]
fn tcp_receive_sample(fd: std::os::fd::RawFd) -> Option<(u64, u32, Option<(u32, u32)>)> {
    let (info, len) = tcp_info(fd)?;
    if len < std::mem::offset_of!(libc::tcp_info, tcpi_bytes_received) + std::mem::size_of::<u64>()
        || info.tcpi_rtt == 0
    {
        return None;
    }
    let counters = (len
        >= std::mem::offset_of!(libc::tcp_info, tcpi_data_segs_out) + std::mem::size_of::<u32>())
    .then_some((info.tcpi_data_segs_out, info.tcpi_total_retrans));
    Some((info.tcpi_bytes_received, info.tcpi_rtt, counters))
}
// A bounded receive-side BDP estimate. The observed goodput can be limited by
// the existing window, so this is conservative probing, not a speed guarantee.
fn bdp_target(current: u32, maximum: u32, bytes: u64, rtt_us: u32, elapsed: Duration) -> u32 {
    if elapsed.is_zero() || rtt_us == 0 || bytes == 0 {
        return current;
    }
    let estimate = (u128::from(bytes) * 2 * u128::from(rtt_us) / elapsed.as_micros().max(1))
        .min(u128::from(maximum))
        .min(u128::from(current.saturating_mul(2))) as u32;
    if estimate > current.saturating_add(current / 4) {
        estimate
    } else {
        current
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default)]
    remote_monitor: bool,
    #[serde(default)]
    monitor_devices: Vec<String>,
    #[serde(default)]
    allow_tcp_25: bool,
    // Bidirectional TCP idle timeout; zero explicitly disables it.
    #[serde(default = "default_relay_tcp_idle_seconds")]
    relay_tcp_idle_seconds: u64,
    #[serde(default)]
    ats_enabled: bool,
    #[serde(default = "default_ppl_enabled")]
    ppl_enabled: bool,
    #[cfg(target_os = "linux")]
    #[serde(default = "default_udp_socket_buffer")]
    relay_udp_socket_buffer: u32,
    #[serde(default)]
    relay_udp_system_only: bool,
    #[cfg(target_os = "linux")]
    #[serde(default)]
    udp_limits: relay::UdpLimits,
    #[cfg(target_os = "linux")]
    #[serde(default)]
    relay_capacity: relay::Capacity,
    #[cfg(target_os = "linux")]
    #[serde(default = "default_overload_enabled")]
    relay_overload_enabled: bool,
    #[serde(default)]
    h2: H2Settings,
    #[serde(default)]
    routing: policy::Policy,
    #[serde(default)]
    h3_enabled: Option<bool>,
    #[serde(default)]
    fallback_web_enabled: bool,
    #[serde(default = "default_web_origin")]
    fallback_web_origin: SocketAddr,
    #[serde(default)]
    fallback_web_verify_sha256: String,
    #[serde(default = "website::default_marker")]
    fallback_web_verify_path: String,
    #[serde(default)]
    fallback_web_paths: Vec<String>,
    #[cfg(target_os = "linux")]
    vpn: Option<vpn::Config>,
    #[cfg(target_os = "linux")]
    #[serde(default)]
    relay_enabled: bool,
    #[cfg(target_os = "linux")]
    #[serde(default)]
    relay_ipv6_enabled: bool,
    #[cfg(target_os = "linux")]
    #[serde(default)]
    relay_udp_enabled: bool,
    listen_addr: SocketAddr,
    public_host: Option<String>,
    public_port: Option<u16>,
    node_name: Option<String>,
    // Stable per-node identifier within the shared authorization database.
    node_key: Option<String>,
    #[serde(alias = "server_id")]
    database_label: String,
    devices_file: String,
    node_ech: Option<node_ech::Settings>,
    cert_file: String,
    key_file: String,
    #[serde(default)]
    require_hybrid_kem: bool,
}
#[cfg(target_os = "linux")]
fn default_udp_socket_buffer() -> u32 {
    0
}
#[cfg(target_os = "linux")]
fn default_overload_enabled() -> bool {
    true
}
fn default_relay_tcp_idle_seconds() -> u64 {
    300
}
fn default_ppl_enabled() -> bool {
    true
}
fn default_web_origin() -> SocketAddr {
    "127.0.0.1:80".parse().expect("literal origin")
}
struct Pending {
    device: String,
    nonce: [u8; 32],
    keys: Keys,
    binding: Option<[u8; 32]>,
    until: Instant,
}
struct State {
    started: Instant,
    counters: Arc<diagnostic::Totals>,
    monitor_devices: Vec<String>,
    auth_readers: Arc<Semaphore>,
    allow_tcp_25: bool,
    h3_failed: AtomicBool,
    h3_active: AtomicBool,
    #[cfg(target_os = "linux")]
    relay_tcp_idle_seconds: u64,
    #[cfg(target_os = "linux")]
    ats_enabled: bool,
    #[cfg(target_os = "linux")]
    ppl_enabled: bool,
    #[cfg(target_os = "linux")]
    relay_udp_socket_buffer: u32,
    relay_udp_system_only: bool,
    #[cfg(target_os = "linux")]
    relay_udp_budgets: Arc<relay::UdpBudgetPair>,
    #[cfg(target_os = "linux")]
    relay_capacity: relay::Capacity,
    #[cfg(target_os = "linux")]
    relay_overload: Arc<overload::Gate>,
    policy: policy::Policy,
    #[cfg(target_os = "linux")]
    dns_cache: Mutex<relay::DnsCache>,
    #[cfg(target_os = "linux")]
    vpn: Option<Arc<vpn::Backend>>,
    #[cfg(target_os = "linux")]
    relay_enabled: bool,
    #[cfg(target_os = "linux")]
    relay_ipv6_enabled: bool,
    #[cfg(target_os = "linux")]
    relay_udp_enabled: bool,
    grants: Mutex<HashMap<String, network::Grant>>,
    server: String,
    #[cfg(target_os = "linux")]
    accounts: Mutex<HashMap<String, Arc<relay::Account>>>,
    db: Mutex<rusqlite::Connection>,
    pending: Mutex<HashMap<String, Pending>>,
    rates: [Mutex<HashMap<IpAddr, (Instant, u32)>>; 4],
    jobs: Arc<Semaphore>,
    #[cfg(target_os = "linux")]
    relay_jobs: Arc<Semaphore>,
    #[cfg(target_os = "linux")]
    relay_control_jobs: Arc<Semaphore>,
    #[cfg(target_os = "linux")]
    relay_tcp_jobs: Arc<Semaphore>,
    #[cfg(target_os = "linux")]
    relay_udp_jobs: Arc<Semaphore>,
}
type Reply = (u16, String);
fn random() -> Result<[u8; 32]> {
    let mut n = [0; 32];
    aws_lc_rs::rand::fill(&mut n).map_err(|_| anyhow::anyhow!("entropy unavailable"))?;
    Ok(n)
}
// Use the same pre-authentication key on both transports. Preserve
// loopback separately and collapse IPv4-mapped IPv6 into IPv4.
fn admission_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v) if !v.is_loopback() => IpAddr::V6((u128::from(v) & (u128::MAX << 64)).into()),
        other => other,
    }
}
impl State {
    fn allow(&self, ip: IpAddr) -> bool {
        self.admit_ip(ip, 0)
    }
    // Independent bounded tables for handshakes, authentication and route requests.
    fn admit_ip(&self, ip: IpAddr, stage: usize) -> bool {
        let ip = admission_key(ip);
        let Ok(mut map) = self.rates[stage].lock() else {
            return false;
        };
        if map.len() >= 4096 && !map.contains_key(&ip) {
            map.retain(|_, v| v.0.elapsed().as_secs() < 60);
            if map.len() >= 4096 {
                return false;
            }
        }
        // 120 events of burst credit. Refill continuously at two per second.
        let now = Instant::now();
        let v = map.entry(ip).or_insert((now, 60_000));
        let elapsed = now.duration_since(v.0).as_millis().min(60_000) as u32;
        v.1 = (v.1 + elapsed).min(60_000);
        v.0 += Duration::from_millis(elapsed.into());
        if v.1 < 500 {
            return false;
        }
        v.1 -= 500;
        true
    }
    // RC challenge requests get their own stricter, bounded window; AC login
    // requests are not charged against it. Avoid persistent IP logs.
    fn allow_registration(&self, ip: IpAddr) -> bool {
        let ip = admission_key(ip);
        static RATE: std::sync::OnceLock<Mutex<HashMap<IpAddr, (Instant, u32)>>> =
            std::sync::OnceLock::new();
        let Ok(mut map) = RATE.get_or_init(|| Mutex::new(HashMap::new())).lock() else {
            return false;
        };
        if map.len() >= 4096 && !map.contains_key(&ip) {
            map.retain(|_, v| v.0.elapsed() < Duration::from_secs(600));
            if map.len() >= 4096 {
                return false;
            }
        }
        let v = map.entry(ip).or_insert((Instant::now(), 0));
        if v.0.elapsed() >= Duration::from_secs(600) {
            *v = (Instant::now(), 0);
        }
        if v.1 >= 8 {
            return false;
        }
        static GLOBAL: std::sync::OnceLock<Mutex<(Instant, u32)>> = std::sync::OnceLock::new();
        let Ok(mut global) = GLOBAL
            .get_or_init(|| Mutex::new((Instant::now(), 0)))
            .lock()
        else {
            return false;
        };
        if global.0.elapsed() >= Duration::from_secs(60) {
            *global = (Instant::now(), 0);
        }
        if global.1 >= 64 {
            return false;
        }
        v.1 += 1;
        global.1 += 1;
        true
    }
    fn handle(
        &self,
        source: IpAddr,
        path: &str,
        body: &[u8],
        exporter: [u8; 32],
        #[cfg(target_os = "linux")] vpn_conn: Option<&vpn::Connection>,
    ) -> Result<Reply> {
        let db = || self.db.lock().map_err(|_| anyhow::anyhow!("db"));
        let pending = || self.pending.lock().map_err(|_| anyhow::anyhow!("pending"));
        if path == RC || path == AC {
            let (device, keys, binding) = if path == RC {
                let req: Enroll = serde_json::from_slice(body)?;
                if !db::registration_allowed(&*db()?, &req.device_id)? {
                    return Ok((403, String::new()));
                }
                let keys = Keys::parse(&req)?;
                (req.device_id, keys, None)
            } else {
                let req: Login = serde_json::from_slice(body)?;
                ensure!(valid(&req.device_id), "id");
                let conn = db()?;
                let keys = if let Some(expected) = req.auth_id.as_deref() {
                    if expected != self.server.as_str() {
                        return Ok((409, String::new()));
                    }
                    match db::known_keys(&conn, &req.device_id)? {
                        Some(keys) => keys,
                        None => {
                            return Ok((
                                404,
                                json!({"auth_id":self.server,"status":"unregistered"}).to_string(),
                            ));
                        }
                    }
                } else {
                    // Preserve old-client challenge behavior during staged deployment.
                    db::approved(&conn, &req.device_id)?
                };
                (req.device_id, keys, Some(exporter))
            };
            let nonce = random()?;
            let id = hex::encode(random()?);
            let mut map = pending()?;
            let now = Instant::now();
            map.retain(|_, p| p.until > now);
            if map.len() >= 1024 {
                return Ok((503, String::new()));
            }
            if map.values().filter(|p| p.device == device).count() >= 8 {
                return Ok((429, String::new()));
            }
            map.insert(
                id.clone(),
                Pending {
                    device,
                    nonce,
                    keys,
                    binding,
                    until: now + Duration::from_secs(30),
                },
            );
            let response = if path == RC {
                json!({"auth_id":self.server,"registration_id":id,"challenge":hex::encode(nonce)})
            } else {
                json!({"auth_id":self.server,"session_id":id,"challenge":hex::encode(nonce)})
            };
            return Ok((200, response.to_string()));
        }
        let p: Proof = serde_json::from_slice(body)?;
        let id = match (path, p.registration_id, p.session_id) {
            (RV, Some(id), None) if p.challenge.is_none() => id,
            (AV, None, Some(id)) if p.challenge.is_some() => id,
            _ => anyhow::bail!("fields"),
        };
        ensure!(id.len() == 64 && valid(&p.device_id), "id");
        let entry = pending()?
            .remove(&id)
            .ok_or_else(|| anyhow::anyhow!("consumed"))?;
        ensure!(
            entry.until > Instant::now()
                && entry.device == p.device_id
                && entry.binding == if path == AV { Some(exporter) } else { None },
            "binding"
        );
        if let Some(c) = p.challenge {
            ensure!(c == hex::encode(entry.nonce), "challenge")
        }
        let msg = message(
            &self.server,
            &entry.device,
            &id,
            &entry.nonce,
            &entry.keys,
            entry.binding.as_ref().map(|b| b.as_slice()),
        );
        entry.keys.verify(
            &msg,
            &hex::decode(p.signature)?,
            &hex::decode(p.mldsa65_signature)?,
        )?;
        let conn = db()?;
        ensure!(entry.until > Instant::now(), "expired");
        if path == RV {
            if !db::enroll_from(&conn, &entry.device, &entry.keys, source)? {
                let state = db::status(&conn, &entry.device, &entry.keys)?;
                return Ok((
                    200,
                    json!({"device_id":entry.device,"status":state}).to_string(),
                ));
            }
            Ok((
                201,
                json!({"device_id":entry.device,"status":"pending"}).to_string(),
            ))
        } else {
            // Recheck the exact key pair and current grant AFTER both proofs.
            // A concurrent revoke, expiry, deletion or key change never grants access.
            let status = db::status(&conn, &entry.device, &entry.keys)?;
            if status != "authorized" {
                return Ok((
                    403,
                    json!({"auth_id":self.server,"status":status}).to_string(),
                ));
            }
            // Preserve the original strict, fresh expiry predicate (also rejects NULL).
            let current = db::approved(&conn, &entry.device)?;
            ensure!(
                current.ec == entry.keys.ec && current.pq == entry.keys.pq,
                "changed"
            );
            #[cfg(target_os = "linux")]
            if let Some(tunnel) = vpn_conn {
                if self.relay_enabled && !tunnel.authorize_relay(entry.device.clone()) {
                    return Ok((429, String::new()));
                }
                if self.vpn.is_some() {
                    tunnel.authorize(entry.device.clone());
                }
            }
            let grant = self.issue(entry.device.clone())?;
            Ok((204, grant))
        }
    }
}
// 凭据和目标地址不进入 HTTP/2 动态压缩表，也不在调试输出中展开。
fn private_header(value: &str) -> Result<http::HeaderValue, http::header::InvalidHeaderValue> {
    let mut header = http::HeaderValue::from_str(value)?;
    header.set_sensitive(true);
    Ok(header)
}


fn send(mut tx: SendResponse<Bytes>, code: u16, body: String) {
    let mut builder = http::Response::builder();
    let body = if code == 204 && !body.is_empty() {
        let Ok(grant) = private_header(&body) else {
            return;
        };
        builder = builder.header("x-ml-grant", grant);
        String::new()
    } else {
        body
    };
    let Ok(response) = builder
        .status(code)
        .header("cache-control", "no-store")
        .header("content-type", "application/json")
        .body(())
    else {
        return;
    };
    if let Ok(mut stream) = tx.send_response(response, body.is_empty())
        && !body.is_empty()
    {
        let _ = stream.send_data(Bytes::from(body), true);
    }
}
async fn request(
    local_readers: Arc<Semaphore>,
    req: http::Request<h2::RecvStream>,
    tx: SendResponse<Bytes>,
    state: Arc<State>,
    ip: IpAddr,
    binding: [u8; 32],
    authenticated: Arc<AtomicBool>,
    #[cfg(target_os = "linux")] vpn_conn: Arc<vpn::Connection>,
) {
    let path = req.uri().path().to_owned();
    if path == "/_ml/healthz" && ip.is_loopback() && req.method() == "GET" {
        return send(tx, 204, String::new());
    }
    if !matches!(path.as_str(), RC | RV | AC | AV | network::PATH)
        || req.method() != "POST"
        || req.uri().query().is_some()
    {
        return send(tx, 404, String::new());
    }
    let renewal = authenticated.load(Ordering::Acquire) && matches!(path.as_str(), AC | AV);
    if !state.admit_ip(
        ip,
        if path == network::PATH {
            2
        } else if renewal {
            3
        } else {
            1
        },
    ) {
        return send(tx, 429, String::new());
    }
    if path == RC && !state.allow_registration(ip) {
        diagnostic::event("WARN stage=register_challenge http=429".into());
        return send(tx, 429, String::new());
    }
    let token = network::token(req.headers());
    let is_route = path == network::PATH;
    if is_route && token.is_empty() {
        return send(tx, 403, String::new());
    }
    let local = if is_route {
        None
    } else {
        let Ok(slot) = local_readers.try_acquire_owned() else {
            return send(tx, 503, String::new());
        };
        Some(slot)
    };
    let jobs = if is_route {
        network::route_jobs()
    } else {
        state.auth_readers.clone()
    };
    let Ok(permit) = jobs.try_acquire_owned() else {
        return send(tx, 503, String::new());
    };
    let route_id = if is_route {
        match state.authorize_query(&token).await {
            Some(id) => Some(id),
            None => return send(tx, 403, String::new()),
        }
    } else {
        None
    };
    let mut stream = req.into_body();
    let mut data = Vec::new();
    while let Some(chunk) = stream.data().await {
        let Ok(buf) = chunk else { return };
        if data.len() + buf.len() > (if is_route { 1024 } else { 16384 }) {
            return send(tx, 413, String::new());
        }
        data.extend_from_slice(&buf);
        if stream.flow_control().release_capacity(buf.len()).is_err() {
            return;
        }
    }
    if path == network::PATH {
        if data.len() > 1024 {
            return send(tx, 413, String::new());
        }
        let Some(id) = route_id else {
            return send(tx, 403, String::new());
        };
        let (code, body) = state.query_authorized(id, &data).await;
        let _permit = permit;
        return send(tx, code, body);
    }
    drop(permit);
    drop(local);
    let Ok(permit) = state.jobs.clone().try_acquire_owned() else {
        return send(tx, 503, String::new());
    };
    let auth_stage = match path.as_str() {
        RC => "register_challenge",
        RV => "register_verify",
        AC => "auth_challenge",
        AV => "auth_verify",
        _ => "unknown",
    };
    let r = task_lifecycle::run_blocking(move || {
        let _permit = permit;
        state.handle(
            admission_key(ip),
            &path,
            &data,
            binding,
            #[cfg(target_os = "linux")]
            Some(&vpn_conn),
        )
    })
    .await;
    let (code, out) = match r {
        Ok(Ok(reply)) => reply,
        Ok(Err(e)) => {
            let unavailable = e
                .downcast_ref::<rusqlite::Error>()
                .is_some_and(|err| !matches!(err, rusqlite::Error::QueryReturnedNoRows))
                || matches!(e.to_string().as_str(), "db" | "pending");
            if unavailable {
                (503, String::new())
            } else {
                (403, String::new())
            }
        }
        Err(_) => (503, String::new()),
    };
    if code == 204 {
        authenticated.store(true, Ordering::Release);
    }
    diagnostic::event(format!(
        "{} stage={} http={}",
        if code >= 400 { "WARN" } else { "INFO" },
        auth_stage,
        code
    ));
    send(tx, code, out)
}
async fn connection(
    socket: TcpStream,
    ip: IpAddr,
    accept: node_ech::Listener,
    state: Arc<State>,
    settings: H2Settings,
    fallback_web_origin: Option<SocketAddr>,
    unauth_slot: tokio::sync::OwnedSemaphorePermit,
    unauth_ip: admission::Lease<IpAddr>,
    h2_windows: Arc<Semaphore>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let _ = socket.set_nodelay(true);
    #[cfg(target_os = "linux")]
    let tcp_fd = std::os::fd::AsRawFd::as_raw_fd(&socket);
    let (tls,binding) = timeout(Duration::from_secs(8), accept.accept(socket))
        .await.context("tls_timeout")?.context("tls_accept")?;
    let Some(binding) = binding else {
        return website::http1(tls, ip, fallback_web_origin.context("ALPN")?).await;
    };
    #[cfg(target_os = "linux")]
    let pressured = state.relay_overload.growth_blocked();
    #[cfg(not(target_os = "linux"))]
    let pressured = false;
    #[cfg(target_os = "linux")]
    let adaptive = state.relay_enabled;
    #[cfg(not(target_os = "linux"))]
    let adaptive = false;
    let mut credit = H2Credit::new(settings);
    if !adaptive {
        credit.grow_if_allowed(settings.connection_window, &h2_windows, pressured);
    }
    let connection_window = credit.window;
    // The connection window is the aggregate credit boundary even if the
    // independently configured per-stream window is larger.
    let stream_window = settings.stream_window;
    let mut h2 = timeout(
        Duration::from_secs(8),
        h2::server::Builder::new()
            .max_concurrent_streams(settings.max_streams)
            .initial_window_size(stream_window)
            .initial_connection_window_size(connection_window)
            .max_send_buffer_size(131_072)
            .max_header_list_size(16384)
            .handshake(tls),
    )
    .await
    .context("h2_handshake_timeout")?
    .context("h2_handshake")?;
    #[cfg(target_os = "linux")]
    let vpn_conn = Arc::new(vpn::Connection::default());
    let mut handlers = tokio::task::JoinSet::<()>::new();
    #[cfg(target_os = "linux")]
    let _carrier_guard = {
        struct Guard(Arc<vpn::Connection>);
        impl Drop for Guard {
            fn drop(&mut self) {
                self.0.mark_closed();
                diagnostic::event(format!(
                    "INFO carrier={} stage=closed",
                    self.0.diagnostic_id()
                ));
            }
        }
        diagnostic::event(format!(
            "INFO carrier={} stage=h2_ready",
            vpn_conn.diagnostic_id()
        ));
        Guard(vpn_conn.clone())
    };
    let connection_start = Instant::now();
    let local_readers = Arc::new(Semaphore::new(4));
    let authenticated = Arc::new(AtomicBool::new(false));
    // Track handlers with their carrier: no detached request task after carrier exit.
    // JoinSet drop is the fallback for external parent cancellation.
    #[cfg(target_os = "linux")]
    if state.relay_enabled {
        handlers.spawn(relay::monitor_carrier(
            state.clone(),
            vpn_conn.clone(),
            authenticated.clone(),
        ));
    }
    let mut unauth = Some((unauth_slot, unauth_ip));
    let mut draining = false;
    #[cfg(target_os = "linux")]
    let mut business_seen = false;
    #[cfg(target_os = "linux")]
    let mut previous_receive: Option<(Instant, u64)> = None;
    #[cfg(target_os = "linux")]
    let mut sampled_tcp: Option<(u32, u32)> = None;
    let handler_limit = settings.max_streams as usize + 1;
    let mut handler_rejected = 0u64;
    let result: Result<()> = loop {
        let verified = authenticated.load(Ordering::Acquire);
        if verified {
            drop(unauth.take());
        }
        #[cfg(target_os = "linux")]
        if vpn_conn.is_closed()
            || (verified && state.relay_enabled && vpn_conn.relay_device().is_none())
        {
            break Ok(());
        }
        if !verified && connection_start.elapsed() >= Duration::from_secs(30) {
            break Ok(());
        }
        // Keep driving the H2 state machine and existing streams after GOAWAY.
        // Authorization expiry/revocation above and closed_signal below take priority.
        if !draining && *shutdown.borrow() {
            draining = true;
            h2.graceful_shutdown();
            diagnostic::event("INFO stage=h2_draining".into());
        }
        // Poll auth completion even with no further H2 requests. Authenticated
        // carriers retain the independent global/device caps, not the unauth pool.
        #[cfg(target_os = "linux")]
        let measuring = !draining && adaptive && verified && business_seen && h2.has_streams();
        #[cfg(not(target_os = "linux"))]
        let measuring = false;
        #[cfg(target_os = "linux")]
        if measuring {
            // Retry the initial business window after pressure or budget contention.
            // Previously business_seen prevented a second warm-up attempt.
            if !state.relay_overload.growth_blocked() && credit.window < settings.stream_window {
                let before = credit.window;
                if credit.grow_if_allowed(
                    settings.stream_window.min(settings.connection_window),
                    &h2_windows,
                    state.relay_overload.growth_blocked(),
                ) > before
                {
                    h2.set_target_window_size(credit.window);
                }
            }
            let now = Instant::now();
            if previous_receive.is_none_or(|(when, _)| {
                now.saturating_duration_since(when) >= Duration::from_secs(1)
            }) {
                if let Some((bytes, rtt, counters)) = tcp_receive_sample(tcp_fd) {
                    // Reuse the existing BDP observation. Only count complete intervals
                    // on the same authenticated business carrier, excluding idle gaps.
                    if !state.monitor_devices.is_empty() {
                        if let (Some((a, b)), Some((x, y))) = (sampled_tcp, counters)
                            && previous_receive.is_some_and(|(t, _)| {
                                now.duration_since(t) < Duration::from_secs(3)
                            })
                            && x >= a
                            && y >= b
                        {
                            state
                                .counters
                                .tcp_sent
                                .fetch_add((x - a) as u64, Ordering::Relaxed);
                            state
                                .counters
                                .tcp_retried
                                .fetch_add((y - b) as u64, Ordering::Relaxed);
                        }
                        sampled_tcp = counters;
                    }
                    if let Some((when, old)) = previous_receive
                        && !state.relay_overload.growth_blocked()
                    {
                        let desired = bdp_target(
                            credit.window,
                            settings.connection_window,
                            bytes.saturating_sub(old),
                            rtt,
                            now.saturating_duration_since(when),
                        );
                        let before = credit.window;
                        if desired > before
                            && credit.grow_if_allowed(
                                desired,
                                &h2_windows,
                                state.relay_overload.growth_blocked(),
                            ) > before
                        {
                            h2.set_target_window_size(credit.window);
                            diagnostic::event(format!(
                                "INFO carrier={} stage=h2_bdp rtt_us={rtt} receive_window={} available_kib={}",
                                vpn_conn.diagnostic_id(),
                                credit.window,
                                h2_windows.available_permits()
                            ));
                        }
                    }
                    previous_receive = Some((now, bytes));
                } else {
                    previous_receive = None;
                    // Old kernels without TCP_INFO receive-byte counters keep
                    // the configured fixed window, subject to the same budget.
                    if !state.relay_overload.growth_blocked() {
                        let before = credit.window;
                        if credit.grow_if_allowed(
                            settings.connection_window,
                            &h2_windows,
                            state.relay_overload.growth_blocked(),
                        ) > before
                        {
                            h2.set_target_window_size(credit.window);
                        }
                    }
                }
            }
        } else {
            previous_receive = None;
        }
        let wait = if measuring {
            Duration::from_secs(1)
        } else if verified {
            Duration::from_secs(60)
        } else {
            Duration::from_secs(1)
        };
        #[cfg(target_os = "linux")]
        let accepted = tokio::select! {
            biased;
            _=vpn_conn.closed_signal.notified()=>break Ok(()),
            changed=shutdown.changed(), if !draining=>{if changed.is_err(){break Ok(());}continue;},
            done=handlers.join_next(), if !handlers.is_empty()=>{
                if let Some(Err(error))=done{diagnostic::event("WARN stage=h2_handler_failed".into());break Err(error).context("h2_handler_failed");}
                continue;
            },
            item=timeout(wait,h2.accept())=>item,
        };
        #[cfg(not(target_os = "linux"))]
        let accepted = tokio::select! {
            changed=shutdown.changed(), if !draining=>{if changed.is_err(){break Ok(());}continue;},
            done=handlers.join_next(), if !handlers.is_empty()=>{
                if let Some(Err(error))=done{diagnostic::event("WARN stage=h2_handler_failed".into());break Err(error).context("h2_handler_failed");}
                continue;
            },
            item=timeout(wait,h2.accept())=>item
        };
        let item = match accepted {
            Ok(Some(item)) => item,
            Ok(None) => {
                if draining {
                    diagnostic::event("INFO stage=h2_drained".into());
                }
                break Ok(());
            }
            Err(_) => {
                if verified {
                    #[cfg(target_os = "linux")]
                    if vpn_conn.active() || vpn_conn.relay_device().is_some() {
                        continue;
                    }
                    break Ok(());
                }
                continue;
            }
        };
        #[cfg(target_os = "linux")]
        if let Err(ref e) = item {
            diagnostic::event(format!(
                "WARN carrier={} stage=h2_accept reason={}",
                vpn_conn.diagnostic_id(),
                diagnostic::h2_reason(e)
            ));
        }
        let (req, tx) = match item {
            Ok(pair) => pair,
            Err(error) => break Err(error).context("h2_accept"),
        };
        // JoinSet length includes completed-but-unjoined tasks. Before denying
        // a request, reclaim ready completions without blocking the H2 driver.
        // Retain the original hard limit for reset churn and slow handlers.
        if handlers.len() >= handler_limit {
            if let Err(error) = task_lifecycle::reap_ready(&mut handlers) {
                diagnostic::event("WARN stage=h2_handler_failed".into());
                break Err(error).context("h2_handler_failed");
            }
            if handlers.len() >= handler_limit {
                handler_rejected = handler_rejected.saturating_add(1);
                // Log first and exponentially spaced rejects, not every stream.
                if handler_rejected.is_power_of_two() {
                    #[cfg(target_os = "linux")]
                    diagnostic::event(format!(
                        "WARN carrier={} stage=h2_handler_capacity limit={handler_limit} rejected={handler_rejected}",
                        vpn_conn.diagnostic_id()
                    ));
                    #[cfg(not(target_os = "linux"))]
                    diagnostic::event(format!(
                        "WARN stage=h2_handler_capacity limit={handler_limit} rejected={handler_rejected}"
                    ));
                }
                if fallback_web_origin.is_some() && website::page_path(&req) {
                    website::reject_page(tx, 503);
                } else {
                    send(tx, 503, String::new());
                }
                continue;
            }
        }
        #[cfg(target_os = "linux")]
        if relay::is_path(req.uri().path()) {
            // First request on an authenticated carrier gets a warm window; DNS
            // and control do not consume the full connection credit budget.
            if !draining
                && adaptive
                && verified
                && !business_seen
                && !req.body().is_end_stream()
                && req.method() == "POST"
                && req.uri().query().is_none()
                && matches!(req.uri().path(), "/v3/relay/tcp" | "/v3/relay/udp")
            {
                business_seen = true;
                let desired = settings.stream_window.min(settings.connection_window);
                let before = credit.window;
                if credit.grow_if_allowed(
                    desired,
                    &h2_windows,
                    state.relay_overload.growth_blocked(),
                ) > before
                {
                    h2.set_target_window_size(credit.window);
                }
            }
            let s = state.clone();
            let c = vpn_conn.clone();
            handlers.spawn(async move { relay::serve(s, c, req, tx).await });
            continue;
        }
        #[cfg(target_os = "linux")]
        if req.uri().path() == vpn::PATH {
            let s = state.clone();
            let vpn_conn = vpn_conn.clone();
            handlers.spawn(async move { vpn::serve(s, vpn_conn, req, tx).await });
            continue;
        }
        if let Some(origin) = fallback_web_origin.filter(|_| website::candidate(&req)) {
            // Static GET/HEAD candidates already have END_STREAM. Their response
            // uses peer-granted send credit, never our shared receive budget.
            handlers.spawn(website::h2(req, tx, ip, origin));
            continue;
        }
        if fallback_web_origin.is_some() && website::page_path(&req) {
            website::reject_page(tx, 404);
            continue;
        }
        let request_future = request(
            local_readers.clone(),
            req,
            tx,
            state.clone(),
            ip,
            binding,
            authenticated.clone(),
            #[cfg(target_os = "linux")]
            vpn_conn.clone(),
        );
        handlers.spawn(async move {
            let _ = timeout(Duration::from_secs(12), request_future).await;
        });
    };
    // Both successful exits and driver/handler failures converge here. Mark the
    // carrier closed, close the socket, and cancel/join async handlers before
    // returning the original result and releasing admission/receive credit.
    // Already-started blocking jobs cannot be interrupted by JoinSet shutdown.
    #[cfg(target_os = "linux")]
    vpn_conn.mark_closed();
    drop(h2);
    handlers.shutdown().await;
    result
}
fn fallback_ready(cfg: &Config) -> bool {
    website::valid_origin(cfg.fallback_web_origin)
        && cfg.fallback_web_origin.port() != cfg.listen_addr.port()
        && website::valid_policy(
            &cfg.fallback_web_verify_sha256,
            &cfg.fallback_web_paths,
            &cfg.fallback_web_verify_path,
        )
}
fn check_config(cfg: &Config) -> Result<()> {
    if let Some(key) = cfg.node_key.as_deref() {
        db::validate_node_key(key)?;
    }
    ensure!(cfg.listen_addr.port() != 0, "listen port must be nonzero");
    ensure!(
        cfg.monitor_devices.iter().all(|id| id.len() == 32
            && id
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())),
        "invalid monitor_devices"
    );
    ensure!(
        !cfg.devices_file.trim().is_empty(),
        "devices_file must not be empty"
    );
    ensure!(
        !cfg.cert_file.trim().is_empty() && !cfg.key_file.trim().is_empty(),
        "certificate and key paths must not be empty"
    );
    ensure!(cfg.public_port != Some(0), "public port must be nonzero");
    if let Some(host) = cfg.public_host.as_deref() {
        node_url::build(
            host,
            cfg.public_port.unwrap_or(cfg.listen_addr.port()),
            "00000000-0000-7000-8000-000000000000",
            cfg.node_name.as_deref(),
            cfg.require_hybrid_kem,
        )?;
    }
    cfg.routing.check()?;
    #[cfg(target_os = "linux")]
    ensure!(
        cfg.vpn.is_none(),
        "legacy raw TUN disabled: strict encrypted DNS requires relay mode"
    );
    cfg.h2.check()?;
    #[cfg(target_os = "linux")]
    cfg.udp_limits.check()?;
    #[cfg(target_os = "linux")]
    cfg.relay_capacity.check()?;
    if cfg.fallback_web_enabled && !fallback_ready(cfg) {
        eprintln!(
            "WARN fallback disabled: check loopback origin, port, verification path, SHA-256 and published paths"
        );
    }
    #[cfg(target_os = "linux")]
    ensure!(
        cfg.relay_udp_socket_buffer == 0
            || (!cfg.relay_udp_system_only
                && (65536..=i32::MAX as u32).contains(&cfg.relay_udp_socket_buffer)),
        "relay_udp_socket_buffer range"
    );
    Ok(())
}
#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let cfg: Config = toml::from_str(&std::fs::read_to_string(
        args.first().map(String::as_str).unwrap_or("config.toml"),
    )?)
    .map_err(|e: toml::de::Error| {
        anyhow::anyhow!("invalid config at byte {:?}", e.span().map(|s| s.start))
    })?;
    ensure!(
        !cfg.database_label.is_empty()
            && cfg.database_label.trim() == cfg.database_label
            && cfg.database_label.len() <= 256,
        "invalid database_label"
    );
    let ech = cfg.node_ech.as_ref().map(|e| e.load(cfg.public_host.as_deref())).transpose()?;
    if args.len() == 2 && args[1] == "check-config" {
        if let Some(e) = &ech {
            e.acceptor(&cfg.cert_file,&cfg.key_file,cfg.require_hybrid_kem,false)?;
        }
        check_config(&cfg)?;
        println!("configuration OK (static checks only)");
        return Ok(());
    }
    // 面板检查在独立进程执行，不打开设备库，也不启动公网监听。
    if args.len() == 2 && args[1] == "check-website" {
        check_config(&cfg)?;
        if !cfg.fallback_web_enabled {
            println!("未启用网页回落，跳过网站检查");
            return Ok(());
        }
        ensure!(
            fallback_ready(&cfg),
            "网页回落配置不完整，请检查本机地址、端口、验证文件和公开路径"
        );
        let origin = website::configure(
            cfg.fallback_web_origin,
            &cfg.fallback_web_verify_sha256,
            &cfg.fallback_web_paths,
            &cfg.fallback_web_verify_path,
        )
        .context("网页回落初始化失败")?;
        website::preflight(origin, &cfg.fallback_web_paths[0]).await?;
        println!("网站验证文件和首个公开页面检查通过");
        return Ok(());
    }
    let db = db::open(&cfg.devices_file, &cfg.database_label)?;
    let auth_id = db::node_auth_id(&db, cfg.node_key.as_deref())?;
    if args.len() == 2 && args[1] == "auth-id" {
        println!("{auth_id}");
        return Ok(());
    }
    if args.len() == 2 && args[1] == "node-url" {
        check_config(&cfg)?;
        let link = match cfg.public_host.as_deref() {
            Some(host) => Some(node_url::build(
                host,
                cfg.public_port.unwrap_or(cfg.listen_addr.port()),
                &auth_id,
                cfg.node_name.as_deref(),
                cfg.require_hybrid_kem,
            )?),
            None => None,
        };
        let link = link.context("public_host required")?;
        println!("{}", match &ech { Some(e) => e.link(&link)?, None => link });
        return Ok(());
    }
    if args.len() > 1 {
        return db::admin(&db, &args[1..]);
    }
    check_config(&cfg)?;
    #[cfg(target_os = "linux")]
    let h3_enabled = cfg
        .h3_enabled
        .unwrap_or(cfg.relay_enabled && cfg.relay_udp_enabled);
    #[cfg(not(target_os = "linux"))]
    let h3_enabled = cfg.h3_enabled.unwrap_or(false);
    let mut h2_settings = cfg.h2;
    if h2_settings.receive_budget_mib == 0 {
        #[cfg(target_os = "linux")]
        {
            h2_settings.receive_budget_mib =
                (relay::Capacity::host_resources().0 / 4).clamp(16, 4096) as u32;
        }
        #[cfg(not(target_os = "linux"))]
        {
            h2_settings.receive_budget_mib = 512;
        }
    }
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if cfg.require_hybrid_kem {
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    }
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(
            CertificateDer::pem_file_iter(&cfg.cert_file)?.collect::<Result<Vec<_>, _>>()?,
            PrivateKeyDer::from_pem_file(&cfg.key_file)?,
        )?;
    tls.max_early_data_size = 0;
    if cfg.require_hybrid_kem {
        tls.send_tls13_tickets = 0;
    }
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let fallback_web_origin = if cfg.fallback_web_enabled && fallback_ready(&cfg) {
        website::configure(
            cfg.fallback_web_origin,
            &cfg.fallback_web_verify_sha256,
            &cfg.fallback_web_paths,
            &cfg.fallback_web_verify_path,
        )
    } else {
        None
    };
    if fallback_web_origin.is_some() {
        tls.alpn_protocols.push(b"http/1.1".to_vec());
    }
    eprintln!(
        "public static website fallback={}",
        fallback_web_origin.is_some()
    );
    let accept = match &ech {
        Some(e) => node_ech::Listener::Encrypted(Arc::new(e.acceptor(
            &cfg.cert_file, &cfg.key_file, cfg.require_hybrid_kem, fallback_web_origin.is_some())?)),
        None => node_ech::Listener::Plain(TlsAcceptor::from(Arc::new(tls))),
    };
    #[cfg(target_os = "linux")]
    let vpn = cfg
        .vpn
        .map(|v| vpn::Backend::open(v, &db, &cfg.routing))
        .transpose()?;
    #[cfg(target_os = "linux")]
    let effective_capacity = cfg.relay_capacity.resolve_host();
    #[cfg(target_os = "linux")]
    eprintln!(
        "relay resource envelope tcp={} udp={} dns={} domain_dns={} udp_domain_dns={}",
        effective_capacity.tcp_total,
        effective_capacity.udp_total,
        effective_capacity.dns_total,
        effective_capacity.domain_dns,
        effective_capacity.udp_domain_dns
    );
    let state = Arc::new(State {
        started: Instant::now(),
        h3_failed: AtomicBool::new(false),
        h3_active: AtomicBool::new(false),
        counters: Arc::default(),
        monitor_devices: if cfg.remote_monitor {
            cfg.monitor_devices.clone()
        } else {
            Vec::new()
        },
        ats_enabled: cfg.ats_enabled,
        #[cfg(target_os = "linux")]
        relay_tcp_idle_seconds: cfg.relay_tcp_idle_seconds,
        allow_tcp_25: cfg.allow_tcp_25,
        #[cfg(target_os = "linux")]
        ppl_enabled: cfg.ppl_enabled,
        #[cfg(target_os = "linux")]
        relay_udp_socket_buffer: cfg.relay_udp_socket_buffer,
        relay_udp_system_only: cfg.relay_udp_system_only,
        #[cfg(target_os = "linux")]
        relay_udp_budgets: Arc::new(relay::UdpBudgetPair::new(cfg.udp_limits)),
        #[cfg(target_os = "linux")]
        relay_capacity: effective_capacity,
        #[cfg(target_os = "linux")]
        relay_overload: overload::Gate::new(cfg.relay_overload_enabled),
        policy: cfg.routing,
        #[cfg(target_os = "linux")]
        dns_cache: Mutex::default(),
        #[cfg(target_os = "linux")]
        vpn,
        #[cfg(target_os = "linux")]
        relay_enabled: cfg.relay_enabled,
        #[cfg(target_os = "linux")]
        relay_ipv6_enabled: cfg.relay_ipv6_enabled,
        #[cfg(target_os = "linux")]
        relay_udp_enabled: cfg.relay_udp_enabled,
        grants: Mutex::new(HashMap::new()),
        server: auth_id,
        #[cfg(target_os = "linux")]
        accounts: Default::default(),
        db: Mutex::new(db),
        pending: Mutex::new(HashMap::new()),
        rates: std::array::from_fn(|_| Mutex::new(HashMap::new())),
        auth_readers: Arc::new(Semaphore::new(64)),
        jobs: Arc::new(Semaphore::new(32)),
        #[cfg(target_os = "linux")]
        relay_jobs: Arc::new(Semaphore::new(effective_capacity.dns_total)),
        #[cfg(target_os = "linux")]
        relay_control_jobs: Arc::new(Semaphore::new(8)),
        #[cfg(target_os = "linux")]
        relay_tcp_jobs: Arc::new(Semaphore::new(effective_capacity.tcp_total)),
        #[cfg(target_os = "linux")]
        relay_udp_jobs: Arc::new(Semaphore::new(effective_capacity.udp_total)),
    });
    let listener = Arc::new(TcpListener::bind(cfg.listen_addr).await?);
    #[cfg(target_os = "linux")]
    if !state.monitor_devices.is_empty() {
        let _ = state.counters.listener.set(Arc::downgrade(&listener));
    }
    #[cfg(target_os = "linux")]
    if state.relay_udp_enabled {
        diagnostic::event(format!(
            "INFO stage=udp_limits effective={}",
            state.relay_udp_budgets.status()
        ));
    }
    #[cfg(target_os = "linux")]
    if state.relay_enabled {
        state.relay_overload.start(
            state.relay_tcp_jobs.clone(),
            state.relay_udp_jobs.clone(),
            state.relay_udp_budgets.clone(),
            state.relay_capacity,
        );
    }
    eprintln!(
        "h2 max_streams={} stream_window={} connection_window={} receive_budget_mib={}",
        h2_settings.max_streams,
        h2_settings.stream_window,
        h2_settings.connection_window,
        h2_settings.receive_budget_mib
    );
    #[cfg(target_os = "linux")]
    eprintln!(
        "MengLing {} relay_enabled={} ipv6={} udp={} ats={} ppl={} udp_socket_buffer={}",
        env!("CARGO_PKG_VERSION"),
        state.relay_enabled,
        state.relay_ipv6_enabled,
        state.relay_udp_enabled,
        state.ats_enabled,
        state.ppl_enabled,
        state.relay_udp_socket_buffer
    );
    diagnostic::event(format!(
        "INFO stage=process_boot pid={} version={}",
        std::process::id(),
        env!("CARGO_PKG_VERSION")
    ));
    let slot_count = connection_slots().min(h2_settings.receive_budget_mib as usize * 8);
    let slots = Arc::new(Semaphore::new(slot_count));
    eprintln!(
        "connection slots={slot_count} reserved_kib={}",
        slot_count * 64
    );
    // Configured credit ceiling, not a memory allocation. The existing
    // runtime pressure gate controls adaptive growth; leases remain charged
    // until their carrier exits.
    let h2_windows = Arc::new(Semaphore::new(
        h2_settings.receive_budget_mib as usize * 1024 - slot_count * 64,
    ));
    let unauth_slots = Arc::new(Semaphore::new(64));

    let per_ip_unauth = admission::Limits::new(8);
    eprintln!("MengLing H2 auth + DNS/route | H3 enabled={}", h3_enabled);
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let shutdown = async {
        #[cfg(unix)]
        {
            tokio::select! {r=tokio::signal::ctrl_c()=>{let _=r;},_=terminate.recv()=>{}}
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
    };
    tokio::pin!(shutdown);
    let (drain_tx, drain_rx) = tokio::sync::watch::channel(false);
    let h3_addr = listener.local_addr()?;
    let h3_driver = async {
        if !h3_enabled {
            return std::future::pending::<Result<()>>().await;
        }
        #[cfg(not(target_os = "linux"))]
        anyhow::bail!("H3 requires Linux");
        #[cfg(target_os = "linux")]
        {
            let result = h3_listener::run(
                h3_addr,
                cfg.public_port,
                &cfg.cert_file,
                &cfg.key_file,
                cfg.require_hybrid_kem,
                ech.as_ref(),
                &state,
                &slots,
                &unauth_slots,
                &per_ip_unauth,
            )
            .await;
            state.h3_active.store(false, Ordering::Release);
            if let Err(e) = result {
                state.h3_failed.store(true, Ordering::Release);
                eprintln!(
                    "H3 unavailable, UDP over H3 disabled until restart: {}",
                    diagnostic::reason(&e)
                );
                diagnostic::event("WARN stage=h3_unavailable h2=running".into());
            }
            std::future::pending::<Result<()>>().await
        }
    };
    let mut h3_driver = Box::pin(h3_driver);
    let mut connections = tokio::task::JoinSet::new();
    #[cfg(target_os = "linux")]
    if state.relay_enabled && state.relay_ipv6_enabled {
        tokio::spawn(egress::refresh_ipv6());
    }
    let mut cleanup = tokio::time::interval(Duration::from_secs(15));
    cleanup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let accepted = tokio::select! {
            biased;
            _=&mut shutdown=>break,
            result=&mut h3_driver=>return result,
            _ = cleanup.tick() => {
                // 锁忙则等下次清理。每次使用凭证时仍独立检查有效期。
                let now = Instant::now();
                if let Ok(mut pending) = state.pending.try_lock() {
                    pending.retain(|_, p| p.until > now);
                }
                if let Ok(mut grants) = state.grants.try_lock() {
                    grants.retain(|_, g| g.end > now && g.uses != 0);
                }
                #[cfg(target_os = "linux")]
                {
                    if let Ok(mut cache) = state.dns_cache.try_lock() {
                        cache.prune_expired();
                    }
                    if h3_enabled {
                        h3_flow::prune_expired(now);
                    }
                }
                continue;
            }
            _=connections.join_next(), if !connections.is_empty()=>continue,
            c=listener.accept()=>c,
        };
        let (socket, addr) = match accepted {
            Ok(pair) => pair,
            Err(error) => {
                eprintln!("accept failed: {}", error.kind());
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            }
        };
        if !state.allow(addr.ip()) {
            continue;
        }
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let Ok(unauth) = unauth_slots.clone().try_acquire_owned() else {
            continue;
        };

        let Some(unauth_ip) = per_ip_unauth.acquire(admission_key(addr.ip())) else {
            continue;
        };
        let (a, s) = (accept.clone(), state.clone());
        let windows = h2_windows.clone();
        let drain = drain_rx.clone();
        connections.spawn(async move {
            let _guard = permit;

            // Authenticated relay connections are no longer force-cut at 12h.
            // The relay's periodic approval, carrier expiry and flow idle limits remain.
            match connection(
                socket,
                addr.ip(),
                a,
                s,
                h2_settings,
                fallback_web_origin,
                unauth,
                unauth_ip,
                windows,
                drain,
            )
            .await
            {
                Ok(()) => {}
                Err(e) => {
                    let stage = match e.to_string().as_str() {
                        "tls_timeout"
                        | "tls_accept"
                        | "h2_handshake_timeout"
                        | "h2_handshake"
                        | "h2_accept"
                        | "h2_handler_failed"
                        | "ALPN" => e.to_string(),
                        _ => "carrier".into(),
                    };
                    diagnostic::event(format!(
                        "WARN carrier stage={stage} reason={}",
                        diagnostic::reason(&e)
                    ));
                }
            }
        });
    }
    // Stop listening immediately. Keep all admitted connection drivers alive so
    // existing streams can finish; a single global deadline bounds shutdown.
    drop(h3_driver);
    state.h3_active.store(false, Ordering::Release);
    drop(listener);
    let _ = drain_tx.send(true);
    eprintln!(
        "INFO stage=shutdown_drain connections={}",
        connections.len()
    );
    if timeout(Duration::from_secs(30), async {
        while connections.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        eprintln!(
            "WARN stage=shutdown_deadline remaining={}",
            connections.len()
        );
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }
    // Synchronous stderr: the asynchronous diagnostic worker may exit with the runtime.
    eprintln!("INFO stage=process_exit reason=shutdown_signal");
    Ok(())
}
