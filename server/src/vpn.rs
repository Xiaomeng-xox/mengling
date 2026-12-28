//! 管理 Linux TUN 设备、地址租约和 H2 隧道帧。

use super::*;
use bytes::{Buf, BytesMut};
use ipnet::Ipv4Net;
use rusqlite::{OptionalExtension, params};
use std::{
    ffi::{CStr, CString},
    io,
    net::Ipv4Addr,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    sync::atomic::{AtomicBool, Ordering},
};
use tokio::{io::unix::AsyncFd, sync::mpsc};

pub const PATH: &str = "/v3/vpn/tunnel";
pub const MAX_SESSION: Duration = Duration::from_secs(12 * 60 * 60);
const MTU: usize = 1280;
const HEARTBEAT: Duration = Duration::from_secs(12);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    interface: String,
    subnet: Ipv4Net,
    dns: Ipv4Addr,
}

#[derive(Default)]
pub struct Connection {
    // Only the AV handler of this TLS connection has access to authorize().
    permit: Mutex<Option<(String, Instant)>>,
    streaming: AtomicBool,
    relay: Mutex<Option<(String, Instant)>>,
    relay_lease: Mutex<Option<(String, admission::Lease<String>)>>,
    carrier_closed: AtomicBool,
    pub(crate) closed_signal: tokio::sync::Notify,
    diagnostic_id: std::sync::OnceLock<u64>,
    // FIFO admission for nonblocking H2 DATA submission on this carrier.
    pub(crate) send_gate: Arc<tokio::sync::Mutex<()>>,
}

impl Connection {
    pub fn diagnostic_id(&self) -> u64 {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        *self
            .diagnostic_id
            .get_or_init(|| NEXT.fetch_add(1, Ordering::Relaxed))
    }
    fn carrier_limits() -> &'static Arc<admission::Limits<String>> {
        static LIMIT: std::sync::OnceLock<Arc<admission::Limits<String>>> =
            std::sync::OnceLock::new();
        LIMIT.get_or_init(|| admission::Limits::new(crate::connection_slots().div_ceil(8).max(15)))
    }
    pub fn online_devices() -> Option<usize> {
        Self::carrier_limits().active_keys()
    }
    pub fn authorize_relay(&self, device: String) -> bool {
        let Ok(mut lease) = self.relay_lease.lock() else {
            return false;
        };
        let Ok(mut permit) = self.relay.lock() else {
            return false;
        };
        if self.carrier_closed.load(Ordering::Acquire) {
            return false;
        }
        if let Some((id, _)) = lease.as_ref() {
            if id != &device {
                return false;
            }
        } else {
            let Some(slot) = Self::carrier_limits().acquire(device.clone()) else {
                return false;
            };
            *lease = Some((device.clone(), slot));
        }
        *permit = Some((device, Instant::now() + Duration::from_secs(30 * 60)));
        true
    }
    pub fn allow_relay_request(&self, device: &str, business: bool) -> bool {
        device_request_budget(device, business, Instant::now())
    }
    pub fn mark_closed(&self) {
        self.carrier_closed.store(true, Ordering::Release);
        self.closed_signal.notify_one();
    }
    pub(crate) fn is_closed(&self) -> bool {
        self.carrier_closed.load(Ordering::Acquire)
    }
    pub fn relay_device(&self) -> Option<String> {
        if self.carrier_closed.load(Ordering::Acquire) {
            return None;
        }
        self.relay
            .lock()
            .ok()?
            .as_ref()
            .filter(|(_, end)| *end > Instant::now())
            .map(|(id, _)| id.clone())
    }
    pub fn authorize(&self, device: String) {
        if let Ok(mut permit) = self.permit.lock() {
            *permit = Some((device, Instant::now() + Duration::from_secs(20)));
        }
    }

    fn claim(&self) -> Option<String> {
        self.permit
            .lock()
            .ok()?
            .take()
            .filter(|(_, until)| *until > Instant::now())
            .map(|(id, _)| id)
    }

    pub fn active(&self) -> bool {
        self.streaming.load(Ordering::Acquire)
    }
}

// Independent of the carrier count. Preserve the previous theoretical aggregate
// Device-wide admission protects status/DNS independently of carrier count.
// Fixed shards keep unrelated devices from contending on a single rate map.
fn device_request_budget(device: &str, business: bool, now: Instant) -> bool {
    use std::hash::{Hash, Hasher};
    type Rates = Mutex<HashMap<String, (Instant, u32, u32)>>;
    static RATES: std::sync::OnceLock<[Rates; 16]> = std::sync::OnceLock::new();
    let mut hash = std::collections::hash_map::DefaultHasher::new();
    device.hash(&mut hash);
    let shard = &RATES.get_or_init(|| std::array::from_fn(|_| Mutex::new(HashMap::new())))
        [hash.finish() as usize & 15];
    let Ok(mut rates) = shard.lock() else {
        return false;
    };
    if rates.len() >= 256 && !rates.contains_key(device) {
        rates.retain(|_, v| now.saturating_duration_since(v.0) < Duration::from_secs(10));
        if rates.len() >= 256 {
            return false;
        }
    }
    if !rates.contains_key(device) {
        rates.insert(device.to_owned(), (now, 0, 0));
    }
    let Some(entry) = rates.get_mut(device) else {
        return false;
    };
    if now.saturating_duration_since(entry.0) >= Duration::from_secs(10) {
        *entry = (now, 0, 0);
    }
    let (used, max) = if business {
        (&mut entry.1, 4608)
    } else {
        (&mut entry.2, 1536)
    };
    if *used >= max {
        return false;
    }
    *used += 1;
    true
}

struct StreamGuard(Arc<Connection>);
impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.0.streaming.store(false, Ordering::Release);
    }
}

pub struct Backend {
    tun: AsyncFd<OwnedFd>,
    cfg: Config,
    local: Vec<Ipv4Addr>,
    peers: Mutex<HashMap<Ipv4Addr, mpsc::Sender<Bytes>>>,
    writer: tokio::sync::Mutex<()>,
    live: AtomicBool,
}

struct PeerGuard {
    backend: Arc<Backend>,
    ip: Ipv4Addr,
}

impl Drop for PeerGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.backend.peers.lock() {
            map.remove(&self.ip);
        }
    }
}

fn local_addresses(
    interface: &str,
    gateway: Ipv4Addr,
    netmask: Ipv4Addr,
) -> io::Result<(Vec<Ipv4Addr>, bool)> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // getifaddrs owns the list until freeifaddrs. Inspect only IPv4 entries.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut addresses = Vec::new();
    let mut gateway_configured = false;
    unsafe {
        let mut current = head;
        while let Some(entry) = current.as_ref() {
            if let Some(addr) = entry.ifa_addr.as_ref()
                && addr.sa_family as i32 == libc::AF_INET
            {
                let v4 = &*entry.ifa_addr.cast::<libc::sockaddr_in>();
                let ip = Ipv4Addr::from(v4.sin_addr.s_addr.to_ne_bytes());
                addresses.push(ip);
                if ip == gateway
                    && !entry.ifa_name.is_null()
                    && CStr::from_ptr(entry.ifa_name).to_bytes() == interface.as_bytes()
                    && entry.ifa_flags & (libc::IFF_UP as u32) != 0
                    && let Some(mask) = entry.ifa_netmask.as_ref()
                    && mask.sa_family as i32 == libc::AF_INET
                {
                    let mask = &*entry.ifa_netmask.cast::<libc::sockaddr_in>();
                    gateway_configured |=
                        Ipv4Addr::from(mask.sin_addr.s_addr.to_ne_bytes()) == netmask;
                }
            }
            current = entry.ifa_next;
        }
        libc::freeifaddrs(head);
    }
    Ok((addresses, gateway_configured))
}

fn private_pool(pool: Ipv4Net) -> bool {
    let network = pool.network().octets();
    pool.addr() == pool.network()
        && (24..=29).contains(&pool.prefix_len())
        && match network {
            [10, _, _, _] | [192, 168, _, _] => true,
            [172, x, _, _] => (16..=31).contains(&x),
            _ => false,
        }
}

pub(crate) fn eligible_public(ip: Ipv4Addr) -> bool {
    // Strict public IPv4 baseline; intentionally excludes the whole blocks below.
    !matches!(
        ip.octets(),
        [0 | 10 | 127 | 224..=255, _, _, _]
            | [100, 64..=127, _, _]
            | [169, 254, _, _]
            | [172, 16..=31, _, _]
            | [192, 0, 0 | 2, _]
            | [192, 88, 99, _]
            | [192, 168, _, _]
            | [198, 18 | 19, _, _]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
    )
}

fn init_leases(db: &rusqlite::Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS vpn_ipv4_lease(device TEXT PRIMARY KEY NOT NULL, ip INTEGER UNIQUE NOT NULL);",
    )?;
    Ok(())
}

fn lease(db: &rusqlite::Connection, pool: Ipv4Net, device: &str) -> Result<Ipv4Addr> {
    let base = u32::from(pool.network());
    let last = u32::from(pool.broadcast());
    let tx = db.unchecked_transaction()?;
    let stored = tx
        .query_row(
            "SELECT ip FROM vpn_ipv4_lease WHERE device=?",
            [device],
            |r| r.get::<_, u32>(0),
        )
        .optional()?;
    let ip = if let Some(n) = stored {
        ensure!(
            (base + 2..last).contains(&n),
            "VPN lease outside configured subnet"
        );
        n
    } else {
        let list = {
            let mut query = tx.prepare("SELECT ip FROM vpn_ipv4_lease WHERE ip>=? AND ip<?")?;
            query
                .query_map(params![base + 2, last], |r| r.get::<_, u32>(0))?
                .collect::<std::result::Result<std::collections::HashSet<_>, _>>()?
        };
        let candidate = (base + 2..last)
            .find(|n| !list.contains(n))
            .ok_or_else(|| anyhow::anyhow!("VPN pool exhausted"))?;
        tx.execute(
            "INSERT INTO vpn_ipv4_lease VALUES(?,?)",
            params![device, candidate],
        )?;
        candidate
    };
    tx.commit()?;
    Ok(ip.into())
}

fn valid_interface(name: &str) -> bool {
    !name.is_empty()
        && name.len() < libc::IFNAMSIZ
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}
fn open_tun(name: &str) -> Result<OwnedFd> {
    ensure!(valid_interface(name), "invalid VPN interface name");
    let path = CString::new("/dev/net/tun")?;
    // Open a persistent TUN already prepared with an explicit owner. No subprocess.
    let raw = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (d, s) in req.ifr_name.iter_mut().zip(name.bytes()) {
        *d = s as libc::c_char;
    }
    req.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
    // libc provides the correct ioctl request type/value for this Linux target.
    let ok = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNSETIFF, &mut req) };
    if ok < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(fd)
}

impl Backend {
    pub fn open(
        cfg: Config,
        db: &rusqlite::Connection,
        policy: &policy::Policy,
    ) -> Result<Arc<Self>> {
        ensure!(
            private_pool(cfg.subnet),
            "VPN subnet must be canonical private /24 to /29"
        );
        ensure!(
            valid_interface(&cfg.interface),
            "invalid VPN interface name"
        );
        let gateway = Ipv4Addr::from(u32::from(cfg.subnet.network()) + 1);
        let (local, gateway_configured) =
            local_addresses(&cfg.interface, gateway, cfg.subnet.netmask())?;
        ensure!(
            gateway_configured,
            "configure the VPN gateway IP on the selected, active TUN first"
        );
        let mtu = std::fs::read_to_string(format!("/sys/class/net/{}/mtu", cfg.interface))?;
        ensure!(
            mtu.trim().parse::<usize>()? == MTU,
            "VPN TUN MTU must be 1280"
        );
        ensure!(
            eligible_public(cfg.dns) && !local.contains(&cfg.dns),
            "VPN DNS requires a public nonlocal IPv4"
        );
        ensure!(
            !policy.block_ports.contains(&53)
                && !policy
                    .block_cidrs
                    .iter()
                    .any(|v| v.contains(&IpAddr::V4(cfg.dns))),
            "VPN DNS is blocked by routing policy"
        );
        ensure!(
            std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")?.trim() == "1",
            "VPN gateway IPv4 forwarding is disabled"
        );
        init_leases(db)?;
        // SAFETY: ownership of the newly opened, stable nonblocking descriptor
        // moves wholly to AsyncFd. No external code can close or replace it.
        let tun = unsafe { AsyncFd::register(open_tun(&cfg.interface)?) }
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let out = Arc::new(Self {
            tun,
            cfg,
            local,
            peers: Mutex::new(HashMap::new()),
            writer: tokio::sync::Mutex::new(()),
            live: AtomicBool::new(true),
        });
        let reader = out.clone();
        tokio::spawn(async move {
            if reader.read_loop().await.is_err() {
                reader.live.store(false, Ordering::Release);
                if let Ok(mut peers) = reader.peers.lock() {
                    peers.clear();
                }
                eprintln!("vpn backend=unavailable stage=tun_read");
            }
        });
        Ok(out)
    }

    fn peer(self: &Arc<Self>, ip: Ipv4Addr) -> Result<(PeerGuard, mpsc::Receiver<Bytes>)> {
        let mut peers = self
            .peers
            .lock()
            .map_err(|_| anyhow::anyhow!("peer lock"))?;
        ensure!(self.live.load(Ordering::Acquire), "VPN backend unavailable");
        ensure!(
            peers.len() < 32 && !peers.contains_key(&ip),
            "VPN session limit"
        );
        let (tx, rx) = mpsc::channel(16);
        peers.insert(ip, tx);
        Ok((
            PeerGuard {
                backend: self.clone(),
                ip,
            },
            rx,
        ))
    }

    async fn read_loop(&self) -> Result<()> {
        let mut buf = [0u8; MTU + 1];
        loop {
            let mut guard = self.tun.readable().await?;
            let Ok(result) = guard.try_io(|fd| sys_read(fd.get_ref(), &mut buf)) else {
                continue;
            };
            let n = result?;
            if n == 0 {
                anyhow::bail!("TUN closed");
            }
            if let Some(p) = Packet::parse(&buf[..n])
                && eligible_public(p.source)
                && !self.local.contains(&p.source)
                && let Ok(peers) = self.peers.lock()
                && let Some(peer) = peers.get(&p.dest)
            {
                let _ = peer.try_send(Bytes::copy_from_slice(&buf[..n]));
            }
        }
    }

    async fn inject(&self, packet: &[u8]) -> Result<()> {
        // A single descriptor is shared by up to 32 streams. Serialize the
        // readiness wait and write without overlapping nonblocking writes.
        let _write = self.writer.lock().await;
        loop {
            let mut ready = self.tun.writable().await?;
            if let Ok(result) = ready.try_io(|fd| sys_write(fd.get_ref(), packet)) {
                ensure!(result? == packet.len(), "partial TUN packet");
                return Ok(());
            }
        }
    }
}

fn sys_read(fd: &OwnedFd, b: &mut [u8]) -> io::Result<usize> {
    let rc = unsafe { libc::read(fd.as_raw_fd(), b.as_mut_ptr().cast(), b.len()) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc as usize)
    }
}

fn sys_write(fd: &OwnedFd, b: &[u8]) -> io::Result<usize> {
    let rc = unsafe { libc::write(fd.as_raw_fd(), b.as_ptr().cast(), b.len()) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc as usize)
    }
}

struct Packet {
    source: Ipv4Addr,
    dest: Ipv4Addr,
    protocol: u8,
    dest_port: u16,
}

impl Packet {
    fn parse(b: &[u8]) -> Option<Self> {
        if !(20..=MTU).contains(&b.len())
            || b[0] != 0x45
            || usize::from(u16::from_be_bytes([b[2], b[3]])) != b.len()
            || u16::from_be_bytes([b[6], b[7]]) & !0x4000 != 0
            || b[8] == 0
        {
            return None;
        }
        let protocol = b[9];
        let dest_port = match protocol {
            6 if b.len() >= 40 && (20..=b.len() - 20).contains(&((b[32] as usize >> 4) * 4)) => {
                u16::from_be_bytes([b[22], b[23]])
            }
            17 if b.len() >= 28
                && usize::from(u16::from_be_bytes([b[24], b[25]])) == b.len() - 20 =>
            {
                u16::from_be_bytes([b[22], b[23]])
            }
            1 if b.len() >= 28 => 0,
            _ => return None,
        };
        if protocol != 1 && dest_port == 0 {
            return None;
        }
        Some(Self {
            source: Ipv4Addr::from([b[12], b[13], b[14], b[15]]),
            dest: Ipv4Addr::from([b[16], b[17], b[18], b[19]]),
            protocol,
            dest_port,
        })
    }

    fn allow_uplink(
        &self,
        policy: &policy::Policy,
        backend: &Backend,
        assigned: Ipv4Addr,
        raw: &[u8],
    ) -> bool {
        self.source == assigned
            && eligible_public(self.dest)
            && !backend.local.contains(&self.dest)
            && !policy
                .block_cidrs
                .iter()
                .any(|n| n.contains(&IpAddr::V4(self.dest)))
            && !policy.block_ports.contains(&self.dest_port)
            && (self.dest_port != 53 || self.dest == backend.cfg.dns)
            && (self.protocol != 1 || (raw[20] == 8 && raw[21] == 0))
    }
}

#[derive(Default)]
struct Framer {
    header: [u8; 2],
    n: usize,
    length: usize,
    packet: BytesMut,
}

impl Framer {
    // Return at most one complete payload (empty means heartbeat).
    fn next(&mut self, input: &mut Bytes) -> Result<Option<Bytes>> {
        while self.n < 2 && input.has_remaining() {
            self.header[self.n] = input.get_u8();
            self.n += 1;
            if self.n == 2 {
                self.length = usize::from(u16::from_be_bytes(self.header));
                ensure!(
                    self.length == 0 || (20..=MTU).contains(&self.length),
                    "VPN frame length"
                );
            }
        }
        if self.n != 2 {
            return Ok(None);
        }
        let count = input.len().min(self.length - self.packet.len());
        self.packet.extend_from_slice(&input[..count]);
        input.advance(count);
        if self.packet.len() == self.length {
            self.n = 0;
            return Ok(Some(self.packet.split().freeze()));
        }
        Ok(None)
    }
}

async fn uplink(
    mut input: h2::RecvStream,
    backend: &Backend,
    policy: &policy::Policy,
    assigned: Ipv4Addr,
) -> Result<()> {
    let mut frame = Framer::default();
    let mut last = Instant::now();
    let mut since_yield = 0usize;
    loop {
        let budget = Duration::from_secs(45).saturating_sub(last.elapsed());
        // 数据已就绪时，零时长的 timeout 仍可能成功。只有完整帧能刷新期限。
        ensure!(!budget.is_zero(), "VPN uplink idle");
        let Some(data) = timeout(budget, input.data()).await? else {
            return Ok(());
        };
        let mut chunk = data?;
        let n = chunk.len();
        if n == 0 {
            tokio::task::yield_now().await;
            continue;
        }
        while !chunk.is_empty() {
            if let Some(packet) = frame.next(&mut chunk)? {
                last = Instant::now();
                since_yield += 1;
                if since_yield == 128 {
                    tokio::task::yield_now().await;
                    since_yield = 0;
                }
                if packet.is_empty() {
                    continue;
                }
                if let Some(p) = Packet::parse(&packet)
                    && p.allow_uplink(policy, backend, assigned, &packet)
                {
                    timeout(Duration::from_secs(3), backend.inject(&packet)).await??;
                }
            }
        }
        input.flow_control().release_capacity(n)?;
    }
}

// 写入长度前缀和负载，按 H2 实际可用窗口分段发送。
async fn send_frame(out: &mut h2::SendStream<Bytes>, packet: &[u8]) -> Result<()> {
    let mut data = BytesMut::with_capacity(packet.len() + 2);
    data.extend_from_slice(&(packet.len() as u16).to_be_bytes());
    data.extend_from_slice(packet);
    let mut bytes = data.freeze();
    // 零窗口通知不算发送进度，沿用同一个等待期限。
    let mut progress = Instant::now();
    while !bytes.is_empty() {
        out.reserve_capacity(bytes.len());
        if out.capacity() == 0 {
            let left = Duration::from_secs(12).saturating_sub(progress.elapsed());
            ensure!(!left.is_zero(), "VPN downlink stalled");
            timeout(left, std::future::poll_fn(|cx| out.poll_capacity(cx)))
                .await?
                .ok_or_else(|| anyhow::anyhow!("VPN downlink closed"))??;
        }
        let n = out.capacity().min(bytes.len());
        if n == 0 {
            tokio::task::yield_now().await;
            continue;
        }
        out.send_data(bytes.split_to(n), false)?;
        progress = Instant::now();
    }
    Ok(())
}

async fn downlink(out: &mut h2::SendStream<Bytes>, mut rx: mpsc::Receiver<Bytes>) -> Result<()> {
    loop {
        match timeout(HEARTBEAT, rx.recv()).await {
            Ok(Some(packet)) => send_frame(out, &packet).await?,
            Ok(None) => anyhow::bail!("VPN backend stopped"),
            Err(_) => send_frame(out, &[]).await?,
        }
    }
}

async fn watch_approval(state: Arc<State>, device: String) {
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let s = state.clone();
        let id = device.clone();
        let active = timeout(
            Duration::from_secs(3),
            task_lifecycle::run_blocking(move || {
                s.db.lock().is_ok_and(|db| db::approved(&db, &id).is_ok())
            }),
        )
        .await;
        if !matches!(active, Ok(Ok(true))) {
            return;
        }
    }
}

pub(crate) async fn serve(
    state: Arc<State>,
    conn: Arc<Connection>,
    request: http::Request<h2::RecvStream>,
    mut response: SendResponse<Bytes>,
) {
    if request.method() != http::Method::POST
        || request.uri().query().is_some()
        || request.headers().contains_key("authorization")
    {
        return send(response, 404, String::new());
    }
    let Some(backend) = state.vpn.clone() else {
        return send(response, 404, String::new());
    };
    let Some(device) = conn.claim() else {
        return send(response, 403, String::new());
    };
    if conn.streaming.swap(true, Ordering::AcqRel) {
        return send(response, 409, String::new());
    }
    let _session = StreamGuard(conn);
    let s = state.clone();
    let d = device.clone();
    let pool = backend.cfg.subnet;
    let result = timeout(
        Duration::from_secs(4),
        task_lifecycle::run_blocking(move || -> Result<Option<Ipv4Addr>> {
            let db = s.db.lock().map_err(|_| anyhow::anyhow!("db"))?;
            if db::approved(&db, &d).is_err() {
                return Ok(None);
            }
            Ok(Some(lease(&db, pool, &d)?))
        }),
    )
    .await;
    let ip = match result {
        Ok(Ok(Ok(Some(ip)))) => ip,
        Ok(Ok(Ok(None))) => return send(response, 403, String::new()),
        _ => return send(response, 503, String::new()),
    };
    let Ok((_peer, rx)) = backend.peer(ip) else {
        return send(response, 409, String::new());
    };
    let Ok(head) = http::Response::builder()
        .status(200)
        .header("content-type", "application/octet-stream")
        .header("cache-control", "no-store")
        .header("x-ml-vpn-ip", ip.to_string())
        .header("x-ml-vpn-dns", backend.cfg.dns.to_string())
        .header("x-ml-vpn-mtu", MTU.to_string())
        .body(())
    else {
        return;
    };
    let Ok(mut out) = response.send_response(head, false) else {
        return;
    };
    // Flush a heartbeat immediately, so a client can establish the TUN without
    // waiting for a response body after receiving the headers.
    eprintln!("vpn stage=session outcome=opened");
    let initial = send_frame(&mut out, &[]).await;
    let outcome = if initial.is_err() {
        "downlink_closed"
    } else {
        tokio::select! {
            result = uplink(request.into_body(), &backend, &state.policy, ip) =>
                if result.is_ok() { "uplink_eof" } else { "uplink_stopped" },
            _ = downlink(&mut out, rx) => "downlink_stopped",
            _ = watch_approval(state.clone(), device) => "approval_ended",
            _ = tokio::time::sleep(MAX_SESSION) => "time_limit",
        }
    };
    let _ = out.send_data(Bytes::new(), true);
    eprintln!("vpn stage=session outcome={outcome}");
}


