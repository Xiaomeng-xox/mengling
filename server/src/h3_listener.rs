//! 驱动 QUIC 收发、连接定时器和 HTTP 数据报分发。

use crate::h3_flow::{Link, Reply};
use quiche::h3::NameValue;
use tokio::sync::mpsc;
fn unpack(buf: &[u8]) -> Option<(u64, &[u8])> {
    let mut r = octets::Octets::with_slice(buf);
    let q = r.get_varint().ok()?;
    if q >= (1u64 << 60) || r.get_varint().ok()? != 0 {
        return None;
    }
    Some((q * 4, &buf[r.off()..]))
}
use crate::{State, admission, website::h3_site};
use anyhow::Result;
use aws_lc_rs::hmac;
use quiche::{ConnectionId, h3};
use std::{
    collections::{BTreeSet, HashMap},
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    net::UdpSocket,
    sync::{OwnedSemaphorePermit, Semaphore},
};

const CID: usize = 16;
pub(super) const MTU: usize = 1350;

type Timers = BTreeSet<(Instant, [u8; CID])>;

type PageJobs = tokio::task::JoinSet<([u8; CID], Arc<str>, u64, h3_site::Response)>;

enum PageStream {
    Reading(Option<h3_site::Request>),
    Loading(tokio::task::AbortHandle),
    Sending(h3_site::Response),
}

impl Drop for PageStream {
    fn drop(&mut self) {
        if let Self::Loading(task) = self {
            task.abort();
        }
    }
}

struct Peer {
    pages: HashMap<u64, PageStream>,
    scheduled: Option<Instant>,
    nonce: Arc<str>,
    owner: Option<String>,
    flows: HashMap<u64, mpsc::Sender<(Vec<u8>, usize)>>,
    ingress_full: u64,
    too_large: u64,
    egress_full: u64,
    datagram_error: u64,
    socket_error: u64,
    unauth: Option<(OwnedSemaphorePermit, admission::Lease<IpAddr>)>,
    remote: SocketAddr,
    quic: quiche::Connection,
    http: Option<h3::Connection>,
    pending: Option<(Instant, SocketAddr, Vec<u8>)>,
    retry_send: bool,
    expires: Instant,
    _slot: OwnedSemaphorePermit,
    owner_slot: Option<admission::Lease<String>>,
}

impl Peer {
    fn deadline(&self) -> Instant {
        let timer = self.quic.timeout_instant().unwrap_or(self.expires);
        timer
            .min(self.expires)
            .min(self.pending.as_ref().map_or(self.expires, |p| p.0))
    }

    // One timer per peer. Never accumulate obsolete deadlines on a busy connection.
    fn schedule(&mut self, timers: &mut Timers, cid: [u8; CID]) {
        let next = self.deadline();
        if self.scheduled == Some(next) {
            return;
        }
        if let Some(old) = self.scheduled.replace(next) {
            timers.remove(&(old, cid));
        }
        timers.insert((next, cid));
    }

    // 处理 HTTP/3 事件，只把数据报交给对应的活动流。
    fn process(
        &mut self,
        settings: &h3::Config,
        jobs: &mut PageJobs,
        cid: &[u8],
        down: &mpsc::Sender<Reply>,
        reap: &Arc<tokio::sync::Notify>,
    ) -> Result<()> {
        if !self.quic.is_established() || self.quic.is_draining() {
            return Ok(());
        }
        if self.http.is_none() {
            anyhow::ensure!(self.quic.application_proto() == b"h3");
            self.http = Some(h3::Connection::with_transport(&mut self.quic, settings)?);
        }
        let http = self
            .http
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("missing h3"))?;
        loop {
            match http.poll(&mut self.quic) {
                Ok((id, h3::Event::Headers { list, more_frames })) => {
                    anyhow::ensure!(id % 4 == 0 && !self.flows.contains_key(&id));
                    if self.pages.remove(&id).is_some() {
                        let _ = self.quic.stream_shutdown(id, quiche::Shutdown::Read, 0x10e);
                        let _ = self
                            .quic
                            .stream_shutdown(id, quiche::Shutdown::Write, 0x10e);
                        continue;
                    }
                    let value = |key: &[u8]| {
                        let mut it = list.iter().filter(|h| h.name() == key);
                        let first = it.next()?;
                        if it.next().is_some() {
                            return None;
                        }
                        std::str::from_utf8(first.value()).ok()
                    };
                    let base = value(b":scheme") == Some("https")
                        && value(b":authority").is_some_and(|s| !s.is_empty());
                    if base
                        && value(b":method") == Some("GET")
                        && value(b":path") == Some("/v3/h3/bind")
                        && id == 0
                        && !more_frames
                        && self.owner.is_none()
                        && let Some(owner) =
                            value(b"authorization").and_then(crate::h3_flow::consume)
                    {
                        // After binding, charge the device rather than a shared NAT address.
                        static OWNERS: std::sync::OnceLock<Arc<admission::Limits<String>>> =
                            std::sync::OnceLock::new();
                        self.owner_slot = Some(
                            OWNERS
                                .get_or_init(|| {
                                    admission::Limits::new(
                                        crate::connection_slots().div_ceil(8).max(32),
                                    )
                                })
                                .acquire(owner.clone())
                                .ok_or_else(|| anyhow::anyhow!("H3 owner capacity"))?,
                        );
                        self.owner = Some(owner);
                        http.send_response(
                            &mut self.quic,
                            id,
                            &[
                                h3::Header::new(b":status", b"200"),
                                h3::Header::new(b"cache-control", b"no-store"),
                                h3::Header::new(b"x-ml-bind", self.nonce.as_bytes()),
                            ],
                            true,
                        )?;
                        continue;
                    }
                    if base
                        && self.owner.is_some()
                        && id != 0
                        && more_frames
                        && value(b":method") == Some("CONNECT")
                        && value(b":protocol") == Some("connect-udp")
                        && value(b"capsule-protocol") == Some("?1")
                        && http.dgram_enabled_by_peer(&self.quic)
                        && let (Some(token), Some(path)) = (value(b"x-ml-ticket"), value(b":path"))
                    {
                        let (tx, up) = mpsc::channel(32);
                        let link = Link {
                            reap: reap.clone(),
                            cid: cid.try_into()?,
                            nonce: self.nonce.clone(),
                            up,
                            stream: id,
                            down: down.clone(),
                        };
                        if let Some(owner) =
                            crate::h3_flow::claim(token, path, self.owner.as_deref(), link)
                        {
                            self.owner = Some(owner);
                            self.unauth.take();
                            self.flows.insert(id, tx);
                            http.send_response(
                                &mut self.quic,
                                id,
                                &[
                                    h3::Header::new(b":status", b"200"),
                                    h3::Header::new(b"capsule-protocol", b"?1"),
                                ],
                                false,
                            )?;
                            continue;
                        }
                    }
                    // 网站只接受未绑定连接上的公开请求，不占用中转流。
                    if base
                        && self.owner.is_none()
                        && let Some(req) = h3_site::request(&list)
                    {
                        if self.pages.len() >= crate::website::SITE_PER_IP {
                            http.send_response(
                                &mut self.quic,
                                id,
                                &[h3::Header::new(b":status", b"429")],
                                true,
                            )?;
                            let _ = self.quic.stream_shutdown(id, quiche::Shutdown::Read, 0x10c);
                        } else {
                            self.pages.insert(id, PageStream::Reading(Some(req)));
                        }
                        continue;
                    }
                    http.send_response(
                        &mut self.quic,
                        id,
                        &[h3::Header::new(b":status", b"403")],
                        true,
                    )?;
                    let _ = self.quic.stream_shutdown(id, quiche::Shutdown::Read, 0x10c);
                }
                Ok((id, h3::Event::Finished)) if self.pages.contains_key(&id) => {
                    let Some(PageStream::Reading(req)) = self.pages.get_mut(&id) else {
                        continue;
                    };
                    let Some(req) = req.take() else { continue };
                    if jobs.len() >= crate::website::SITE_QUEUE {
                        self.pages.remove(&id);
                        let _ = self
                            .quic
                            .stream_shutdown(id, quiche::Shutdown::Write, 0x107);
                        continue;
                    }
                    let cid: [u8; CID] = cid.try_into()?;
                    let nonce = self.nonce.clone();
                    let ip = self.remote.ip();
                    let task =
                        jobs.spawn(async move { (cid, nonce, id, h3_site::load(req, ip).await) });
                    self.pages.insert(id, PageStream::Loading(task));
                }
                Ok((id, h3::Event::Data | h3::Event::Reset(_))) if self.pages.contains_key(&id) => {
                    self.pages.remove(&id);
                    let _ = self.quic.stream_shutdown(id, quiche::Shutdown::Read, 0x10c);
                    let _ = self
                        .quic
                        .stream_shutdown(id, quiche::Shutdown::Write, 0x10c);
                }
                Ok((0, h3::Event::Data)) => anyhow::bail!("unexpected binding body"),
                Ok((id, h3::Event::Finished | h3::Event::Reset(_) | h3::Event::Data)) => {
                    // A rejected request already has a final response queued.
                    // Reset only a live CONNECT tunnel, never that response.
                    if self.flows.remove(&id).is_some() {
                        let _ = self.quic.stream_shutdown(id, quiche::Shutdown::Read, 0x10c);
                        let _ = self
                            .quic
                            .stream_shutdown(id, quiche::Shutdown::Write, 0x10c);
                    }
                }
                Ok(_) => (),
                Err(h3::Error::Done) => break,
                Err(e) => return Err(e.into()),
            }
        }
        while let Ok(buf) = self.quic.dgram_recv_buf() {
            if buf.len() > MTU {
                self.too_large += 1;
                continue;
            }
            if let Some((id, body)) = unpack(&buf)
                && let Some(tx) = self.flows.get(&id)
            {
                if let Ok(permit) = tx.try_reserve() {
                    let offset = buf.len() - body.len();
                    permit.send((buf, offset));
                } else {
                    self.ingress_full += 1;
                }
            }
        }
        if !self.flows.is_empty() {
            self.expires = Instant::now() + Duration::from_secs(75);
        }
        Ok(())
    }
    fn reply(&mut self, msg: Reply) {
        if msg.nonce != self.nonce || !self.flows.contains_key(&msg.stream) {
            return;
        }
        if let Some(data) = msg.data {
            if self.flows.get(&msg.stream).is_none_or(|tx| tx.is_closed()) {
                return;
            }
            let n = data.len();
            match self.quic.dgram_max_writable_len() {
                None => self.datagram_error += 1,
                Some(max) if n > max => self.too_large += 1,
                Some(_) if self.quic.is_dgram_send_queue_full() => self.egress_full += 1,
                Some(_) => {
                    if self.quic.dgram_send_buf(data).is_err() {
                        self.datagram_error += 1;
                    }
                }
            }
        } else {
            self.flows.remove(&msg.stream);
            let _ = self
                .quic
                .stream_shutdown(msg.stream, quiche::Shutdown::Read, 0x10c);
            let _ = self
                .quic
                .stream_shutdown(msg.stream, quiche::Shutdown::Write, 0x10c);
        }
    }
    // 流控阻塞时保留未发送部分，等待后续 QUIC 事件，不在这里循环等待。
    fn flush_pages(&mut self) {
        let Some(http) = self.http.as_mut() else {
            return;
        };
        self.pages.retain(|&id, state| {
            let PageStream::Sending(page) = state else {
                return true;
            };
            if !page.headers.is_empty() {
                let fin = page.body.is_empty();
                match http.send_response(&mut self.quic, id, &page.headers, fin) {
                    Ok(()) if fin => return false,
                    Ok(()) => page.headers.clear(),
                    Err(h3::Error::StreamBlocked | h3::Error::Done) => return true,
                    Err(_) => {
                        let _ = self
                            .quic
                            .stream_shutdown(id, quiche::Shutdown::Write, 0x102);
                        return false;
                    }
                }
            }
            match http.send_body(&mut self.quic, id, &page.body, true) {
                Ok(n) => {
                    bytes::Buf::advance(&mut page.body, n);
                    !page.body.is_empty()
                }
                Err(h3::Error::Done | h3::Error::StreamBlocked) => true,
                Err(_) => {
                    let _ = self
                        .quic
                        .stream_shutdown(id, quiche::Shutdown::Write, 0x102);
                    false
                }
            }
        });
    }

    fn flush(&mut self, socket: &UdpSocket) -> Result<()> {
        if !self.pages.is_empty() {
            self.flush_pages();
        }
        if let Some((at, to, data)) = self.pending.take() {
            if at > Instant::now() {
                self.pending = Some((at, to, data));
                return Ok(());
            }
            // One deferred retry at most. A stalled socket cannot starve other datagrams.
            let retried = std::mem::take(&mut self.retry_send);
            if let Err(e) = socket.try_send_to(&data, to) {
                if !retried && e.kind() == std::io::ErrorKind::WouldBlock {
                    self.retry_send = true;
                    self.pending = Some((Instant::now() + Duration::from_millis(1), to, data));
                    return Ok(());
                }
                self.socket_error += 1;
            }
        }
        let mut out = [0; MTU];
        loop {
            match self.quic.send(&mut out) {
                Ok((n, info)) => {
                    anyhow::ensure!(info.to.ip() == self.remote.ip());
                    if info.at > Instant::now() {
                        self.pending = Some((info.at, info.to, out[..n].to_vec()));
                        break;
                    }
                    if let Err(e) = socket.try_send_to(&out[..n], info.to) {
                        if e.kind() == std::io::ErrorKind::WouldBlock {
                            self.retry_send = true;
                            self.pending = Some((
                                Instant::now() + Duration::from_millis(1),
                                info.to,
                                out[..n].to_vec(),
                            ));
                            break;
                        }
                        self.socket_error += 1;
                    }
                }
                Err(quiche::Error::Done) => break,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
}

// Retry authenticates the original CID, source endpoint and a short time bucket.
// No per-peer state is created before the second Initial.
fn retry_id(key: &hmac::Key, addr: SocketAddr, epoch: u64, original: &[u8]) -> [u8; CID] {
    let mut mac = hmac::Context::with_key(key);
    mac.update(&epoch.to_be_bytes());
    mac.update(addr.to_string().as_bytes());
    mac.update(&[0]);
    mac.update(original);
    let mut id = [0; CID];
    id.copy_from_slice(&mac.sign().as_ref()[..CID]);
    id
}

pub(super) async fn run(
    local: SocketAddr,
    cert: &str,
    key: &str,
    hybrid: bool,
    state: &State,
    total: &Arc<Semaphore>,
    slots: &Arc<Semaphore>,
    ips: &Arc<admission::Limits<IpAddr>>,
) -> Result<()> {
    let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION)?;
    config.load_cert_chain_from_pem_file(cert)?;
    config.load_priv_key_from_pem_file(key)?;
    if hybrid {
        config.set_curves_list("X25519MLKEM768")?;
    } else if config
        .set_curves_list("X25519MLKEM768:X25519:P-256:P-384")
        .is_err()
    {
        config.set_curves_list("X25519:P-256:P-384")?;
    }
    config.set_application_protos(&[b"h3"])?;
    config.set_max_idle_timeout(75000);
    config.set_max_recv_udp_payload_size(MTU);
    config.set_max_send_udp_payload_size(MTU);
    config.set_initial_max_data(65536);
    config.set_initial_max_stream_data_bidi_remote(16384);
    config.set_initial_max_stream_data_uni(16384);
    config.set_initial_max_streams_bidi(256);
    config.set_initial_max_streams_uni(3);
    config.set_disable_active_migration(true);
    config.enable_pacing(true);
    config.enable_dgram(true, 128, 128);
    let mut settings = h3::Config::new()?;
    settings.enable_extended_connect(true);
    settings.set_max_field_section_size(8192);
    let mut retry = 1u64;
    loop {
        let since = Instant::now();
        // Keep the initial TLS configuration across socket failures.
        let outcome:Result<()> = async {
            let secret = hmac::Key::new(hmac::HMAC_SHA256, &crate::random()?);
            let start = Instant::now();
            let socket = UdpSocket::bind(local).await?;
            socket.writable().await?;
            state
                .h3_active
                .store(true, std::sync::atomic::Ordering::Release);
            crate::relay::socket_buffers(&socket,state.relay_udp_socket_buffer,"h3_listener");
            eprintln!("H3 CONNECT-UDP listening on {local}");
            let reap = Arc::new(tokio::sync::Notify::new());
            // Backlog is allocated lazily. Preserve the old burst allowance,
            // allow four replies per admitted flow on larger hosts.
            let backlog = state.relay_capacity.udp_total.saturating_mul(4).max(512);
            let (down, mut replies) = mpsc::channel::<Reply>(backlog);
            let mut sampled = None::<Instant>;
            if let Ok(mut cache) = state.counters.paths.lock() {
                *cache = None;
            }
            let mut peers: HashMap<[u8; CID], Peer> = HashMap::new();
            let mut timers = Timers::new();
            let mut jobs = PageJobs::new();
            let mut buf = vec![0; MTU + 1];
            let mut listener_buffer = if state.relay_udp_system_only || state.relay_udp_socket_buffer != 0 {
                None
            } else {
                ListenerBuffer::new(&socket)
            };
            let mut turns = 0u8;
            let mut errors=0u32;
            loop {
                turns = turns.wrapping_add(1);
                if turns % 32 == 0 {
                    if let Some(buffer) = listener_buffer.as_mut()
                        && Instant::now() >= buffer.next
                    {
                        let active = peers.values().any(|peer| !peer.flows.is_empty());
                        buffer.observe(&socket,active,state.relay_overload.growth_blocked());
                    }
                    tokio::task::yield_now().await;
                }
                let mut due = timers.first().map(|entry| entry.0)
                    .unwrap_or_else(|| Instant::now() + Duration::from_secs(60));
                // Once enlarged, let the existing timer reclaim capacity even
                // if the last active device has disconnected.
                if let Some(b) = listener_buffer.as_ref().filter(|b| b.elevated) {
                    due = due.min(b.next);
                }
                let (n, remote) = tokio::select! {
                    _=state.counters.request_paths.notified(), if !state.monitor_devices.is_empty()=>{
                        let now = Instant::now();
                        if sampled.is_some_and(|t| now.duration_since(t) < Duration::from_millis(800)) {
                            continue;
                        }
                        sampled = Some(now);
                        let mut sums = [0u64; 7];
                        for peer in peers.values().filter(|p| p.owner.is_some()) {
                            for p in peer.quic.path_stats().filter(|p| p.active) {
                                sums[0] += p.sent as u64;
                                sums[1] += p.lost as u64;
                                sums[2] += p.dgram_sent as u64;
                                sums[3] += p.dgram_lost as u64;
                                sums[4] += p.total_pto_count as u64;
                            }
                            sums[5] += peer.ingress_full + peer.egress_full;
                            sums[6] += peer.socket_error;
                        }
                        if let Ok(mut cache) = state.counters.paths.try_lock() {
                            *cache = Some((now, serde_json::json!({
                                "sent":sums[0], "lost":sums[1], "datagrams":sums[2],
                                "datagram_lost":sums[3], "pto":sums[4],
                                "queue_full":sums[5], "socket_errors":sums[6]
                            })));
                        }
                        continue;
                    }
                    _=reap.notified()=>{
                        for (&cid,p) in &mut peers {
                            let before=p.flows.len();
                            p.flows.retain(|id,tx|{
                                if !tx.is_closed(){return true;}
                                let _=p.quic.stream_shutdown(*id,quiche::Shutdown::Read,0x10c);
                                let _=p.quic.stream_shutdown(*id,quiche::Shutdown::Write,0x10c);
                                false
                            });
                            if before!=p.flows.len(){
                                if p.flush(&socket).is_err(){p.expires=Instant::now();}
                                p.schedule(&mut timers,cid);
                            }
                        }
                        continue;
                    }
                    Some(result) = jobs.join_next(), if !jobs.is_empty() => {
                        let Ok((cid, nonce, id, page)) = result else { continue };
                        let Some(p) = peers.get_mut(&cid) else { continue };
                        if !Arc::ptr_eq(&p.nonce, &nonce)
                            || !matches!(p.pages.get(&id), Some(PageStream::Loading(_)))
                        {
                            continue;
                        }
                        p.pages.insert(id, PageStream::Sending(page));
                        if p.flush(&socket).is_err() {
                            p.expires = Instant::now();
                        }
                        p.schedule(&mut timers, cid);
                        continue;
                    }
                    Some(msg)=replies.recv()=>{
                        let cid=msg.cid;
                        if let Some(p)=peers.get_mut(&cid){
                            p.reply(msg);
                            if p.flush(&socket).is_err(){p.expires=Instant::now();}
                            p.schedule(&mut timers,cid);
                        }
                        continue;
                    }
                    _ = tokio::time::sleep_until(due.into()) => {
                        let now = Instant::now();
                        if let Some(b) = listener_buffer.as_mut()
                            && b.elevated && now >= b.next {
                            let active = peers.values().any(|peer| !peer.flows.is_empty());
                            b.observe(&socket,active,state.relay_overload.growth_blocked());
                        }
                        // Bound timer work per turn so simultaneous expiries cannot monopolize I/O.
                        for _ in 0..32 {
                            let Some(&(when,cid))=timers.first() else {break};
                            if when>now {break;}
                            let _ = timers.pop_first();
                            let Some(p)=peers.get_mut(&cid) else {continue};
                            p.scheduled=None;
                            if now>=p.expires {
                                peers.remove(&cid);
                                continue;
                            }
                            if p.quic.timeout_instant().is_some_and(|t| t<=now) {p.quic.on_timeout();}
                            if p.quic.is_closed() || p.flush(&socket).is_err() {
                                peers.remove(&cid);
                            } else {
                                p.schedule(&mut timers,cid);
                            }
                        }
                        continue;
                    }
                    r = socket.recv_from(&mut buf) => match r {
                        Ok(pair)=>{errors=0;pair},
                        Err(e) if matches!(e.kind(),std::io::ErrorKind::Interrupted|std::io::ErrorKind::ConnectionRefused|std::io::ErrorKind::ConnectionReset|std::io::ErrorKind::HostUnreachable|std::io::ErrorKind::NetworkUnreachable|std::io::ErrorKind::NetworkDown)||matches!(e.raw_os_error(),Some(libc::EMSGSIZE|libc::ENOBUFS))=>{
                            errors=errors.saturating_add(1);
                            if errors>1{tokio::time::sleep(Duration::from_millis(1u64<<errors.min(6))).await;}
                            continue
                        },
                        Err(e)=>return Err(e.into())
                    },
                };
                if n > MTU {
                    continue;
                }
                let Ok(header) = quiche::Header::from_slice(&mut buf[..n], CID) else {
                    continue;
                };
                if header.dcid.len() > 20 {
                    continue;
                }
                let mut cid_buf = [0u8; 20];
                let id = &mut cid_buf[..header.dcid.len()];
                id.copy_from_slice(&header.dcid);
                let id: &[u8] = id;
                if !peers.contains_key(id) {
                    if n < 1200
                        || header.ty != quiche::Type::Initial
                        || header.version != quiche::PROTOCOL_VERSION
                    {
                        continue;
                    }
                    let epoch = start.elapsed().as_secs() / 5;
                    let token = header.token.as_deref().unwrap_or_default();
                    if token.is_empty() {
                        if !(8..=20).contains(&id.len()) {
                            continue;
                        }
                        let cid = retry_id(&secret, remote, epoch, id);
                        let mut out = [0; MTU];
                        if let Ok(len) = quiche::retry(
                            &header.scid,
                            &header.dcid,
                            &ConnectionId::from_ref(&cid),
                            id,
                            header.version,
                            &mut out,
                        ) {
                            // Stateless retries must never suspend the shared QUIC driver.
                            let _ = socket.try_send_to(&out[..len], remote);
                        }
                        continue;
                    }
                    if !(8..=20).contains(&token.len())
                        || ![epoch, epoch.saturating_sub(1)]
                            .iter()
                            .any(|t| retry_id(&secret, remote, *t, token).as_slice() == id)
                    {
                        continue;
                    }
                    if !state.allow(remote.ip()) {
                        continue;
                    }
                    let Ok(global) = total.clone().try_acquire_owned() else {
                        continue;
                    };
                    let Ok(slot) = slots.clone().try_acquire_owned() else {
                        continue;
                    };
                    let Some(ip) = ips.acquire(crate::admission_key(remote.ip())) else {
                        continue;
                    };
                    let Ok(quic) = quiche::accept(
                        &header.dcid,
                        Some(&ConnectionId::from_ref(token)),
                        local,
                        remote,
                        &mut config,
                    ) else {
                        continue;
                    };
                    let Ok(cid) = <[u8; CID]>::try_from(id) else { continue };
                    peers.insert(
                        cid,
                        Peer {
                            scheduled: None,
                            pages: HashMap::new(),
                            remote,
                            quic,
                            http: None,
                            pending: None,
                            retry_send: false,
                            expires: Instant::now() + Duration::from_secs(10),
                            _slot: global,
                            nonce: hex::encode(crate::random()?).into(),
                            owner: None,
                            flows: HashMap::new(),
                            ingress_full: 0,
                            too_large: 0,
                            egress_full: 0,
                            datagram_error: 0,
                            socket_error: 0,
                            unauth: Some((slot, ip)),
                            owner_slot: None,
                        },
                    );
                }
                let Ok(cid) = <[u8; CID]>::try_from(id) else { continue };
                let Some(peer) = peers.get_mut(&cid) else {
                    continue;
                };
                if peer.remote != remote && (peer.remote.ip()!=remote.ip() || !peer.quic.is_established() || peer.unauth.is_some()) {
                    continue;
                }
                let info = quiche::RecvInfo {
                    from: remote,
                    to: local,
                };
                let received=peer.quic.recv(&mut buf[..n], info).is_ok();
                while let Some(event)=peer.quic.path_event_next(){
                    match event {
                        quiche::PathEvent::New(from,to) if to.ip()==peer.remote.ip() => {
                            let _=peer.quic.probe_path(from,to);
                        }
                        quiche::PathEvent::PeerMigrated(from,to) if to.ip()==peer.remote.ip()
                            && peer.quic.is_path_validated(from,to)==Ok(true) =>peer.remote=to,
                        _=>{}
                    }
                }
                if received && (remote==peer.remote || peer.quic.is_path_validated(local,remote).unwrap_or(false))
                    && peer.process(&settings, &mut jobs, id, &down, &reap).is_err()
                {
                    let _ = peer.quic.close(true, 0x102, b"");
                }
                if peer.flush(&socket).is_err() || peer.quic.is_closed() {
                    if let Some(when) = peer.scheduled {
                        timers.remove(&(when, cid));
                    }
                    peers.remove(&cid);
                } else {
                    peer.schedule(&mut timers, cid);
                }
            }
        }.await;
        state
            .h3_active
            .store(false, std::sync::atomic::Ordering::Release);
        let Err(err) = outcome else { return Ok(()) };
        let Some(io) = err.downcast_ref::<std::io::Error>() else {
            return Err(err);
        };
        if since.elapsed() >= Duration::from_secs(60) {
            retry = 1;
        }
        eprintln!("H3 listener {:?}, retry in {retry}s", io.kind());
        tokio::time::sleep(Duration::from_secs(retry)).await;
        retry = (retry * 2).min(30);
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        let dropped = self.ingress_full
            + self.too_large
            + self.egress_full
            + self.datagram_error
            + self.socket_error;
        if dropped > 0 {
            crate::diagnostic::event(format!(
                "INFO stage=h3_close dropped={dropped} ingress_full={} too_large={} egress_full={} datagram_error={} socket_error={}",
                self.ingress_full,
                self.too_large,
                self.egress_full,
                self.datagram_error,
                self.socket_error
            ));
        }
    }
}

// Linux reports the effective (doubled) SO_RCVBUF. Only adjust the shared
// listener, never the system defaults or the per-target manual setting.
struct ListenerBuffer {
    base: u32,
    drops: u32,
    next: Instant,
    quiet: u8,
    limited: bool,
    elevated: bool,
}
impl ListenerBuffer {
    fn read(socket: &UdpSocket) -> Option<[u32; 9]> {
        use std::os::fd::AsRawFd;
        let mut info = [0u32; 9];
        let mut len = std::mem::size_of_val(&info) as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MEMINFO,
                info.as_mut_ptr().cast(),
                &mut len,
            )
        };
        (rc == 0 && len as usize == std::mem::size_of_val(&info) && info[1] > 0).then_some(info)
    }

    fn new(socket: &UdpSocket) -> Option<Self> {
        let info = Self::read(socket)?;
        Some(Self {
            base: info[1],
            drops: info[8],
            next: Instant::now() + Duration::from_secs(1),
            quiet: 0,
            limited: false,
            elevated: false,
        })
    }

    fn observe(&mut self, socket: &UdpSocket, active: bool, blocked: bool) {
        use std::os::fd::AsRawFd;
        self.next = Instant::now() + Duration::from_secs(1);
        let Some(info) = Self::read(socket) else {
            return;
        };
        let (used, current) = (info[0], info[1]);
        self.elevated = current > self.base;
        let losses = info[8].wrapping_sub(self.drops);
        self.drops = info[8];
        let grow = active && !blocked && losses > 0 && !self.limited;
        if losses == 0 && used < current / 4 {
            self.quiet = self.quiet.saturating_add(1);
        } else {
            self.quiet = 0;
        }
        let shrink = current > self.base && self.quiet >= 30;
        if !grow && !shrink {
            return;
        }
        // At most double per observation. Let the kernel enforce rmem_max.
        let wanted = if grow {
            current
        } else {
            (current / 2).max(self.base).div_ceil(2)
        };
        let Ok(request) = i32::try_from(wanted) else {
            return;
        };
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&request as *const i32).cast(),
                std::mem::size_of::<i32>() as _,
            )
        };
        let actual = Self::read(socket).map_or(current, |v| v[1]);
        self.elevated = actual > self.base;
        self.limited = rc != 0 || (actual <= current && grow);
        self.quiet = 0;
        crate::diagnostic::event(format!(
            "INFO stage=h3_rcvbuf previous={current} requested={wanted} actual={actual} drops={losses} rc={rc}"
        ));
    }
}
