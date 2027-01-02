//! 在已认证的连接上分发 TCP、UDP 和 DNS 请求，跟踪流量与资源占用。

use super::*;
use bytes::BufMut;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
const STATUS: &str = "/v3/relay/status";
const TCP: &str = "/v3/relay/tcp";
const H3_OPEN: &str = "/v3/relay/h3";
const UDP: &str = "/v3/relay/udp";
const CHECK: &str = "/v3/relay/check";
const DNS: &str = "/v3/relay/dns";
const DNS_TCP: &str = "/v3/relay/dns-tcp";
pub fn is_path(path: &str) -> bool {
    matches!(path, STATUS | TCP | UDP | H3_OPEN | DNS | DNS_TCP | CHECK)
}
pub(crate) fn public_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => vpn::eligible_public(v),
        IpAddr::V6(v) => {
            let [a, b, c, d, ..] = v.octets();
            a & 224 == 32
                && !(a == 0x20 && b == 1 && (c < 2 || c == 0x0d && d == 0xb8)
                    || a == 0x20 && b == 2
                    || a == 0x3f && b == 0xff && c & 0xf0 == 0)
        }
    }
}
fn target_allowed(policy: &policy::Policy, ip: IpAddr, port: u16) -> bool {
    port != 0
        && port != 53
        && public_address(ip)
        && !policy.denied(ip)
        && !policy.blocked(&ip.to_string(), port)
}
async fn collect(mut input: h2::RecvStream, limit: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(chunk) = input.data().await {
        let chunk = chunk?;
        ensure!(out.len() + chunk.len() <= limit, "body_size");
        out.extend_from_slice(&chunk);
        input.flow_control().release_capacity(chunk.len())?;
    }
    Ok(out)
}
fn response(code: u16) -> http::Response<()> {
    http::Response::builder()
        .status(code)
        .header("cache-control", "no-store")
        .header("content-type", "application/octet-stream")
        .body(())
        .expect("static headers")
}
async fn write_h2(out: &mut h2::SendStream<Bytes>, data: Bytes) -> Result<()> {
    write_h2_measured(out, data, None).await.map(|_| ())
}
// Dropping a pending write (timeout, revocation or network change) must
// release unused stream credit even if the caller keeps the stream alive.
struct Reservation<'a> {
    stream: &'a mut h2::SendStream<Bytes>,
    activity: Option<&'a Activity>,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        self.stream.reserve_capacity(0);
        if let Some(a) = self.activity {
            a.wait_started.store(0, Ordering::Relaxed);
        }
    }
}

// 等待流窗口，再进入共享发送区，避免单流阻塞其他请求。
async fn write_h2_measured(
    out: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
    activity: Option<&Activity>,
) -> Result<Option<usize>> {
    let reservation = Reservation {
        stream: out,
        activity,
    };
    let out = &mut *reservation.stream;
    let mut tail_after_yield = None;
    // TCP relay uses backpressure and the outer authorization/lifecycle watcher.
    // Keep bounded waits for UDP compatibility and standalone DNS responses.
    let limit = match activity {
        Some(a) if a.udp_identity.is_none() => None,
        Some(_) => Some(Duration::from_secs(3)),
        None => Some(Duration::from_secs(20)),
    };
    let mut last_progress = Instant::now();
    while !data.is_empty() {
        let quantum = activity.map_or(16384, |a| a.h2_quantum());
        let requested = data.len().min(quantum);
        // Reserve only a bounded quantum. A stalled stream never holds the FIFO
        // gate while waiting for stream/connection credit. Short asynchronous
        // capacity notifications alone are not congestion.
        out.reserve_capacity(requested);
        let mut credit_wait = Duration::ZERO;
        if out.capacity() == 0 {
            let remaining = limit.map(|v| v.saturating_sub(last_progress.elapsed()));
            ensure!(
                !remaining.is_some_and(|v| v.is_zero()),
                "h2_capacity_timeout"
            );
            let started = Instant::now();
            if let Some(a) = activity {
                a.wait_started
                    .store(a.start.elapsed().as_millis() as u64 + 1, Ordering::Relaxed);
            }
            let result = match remaining {
                Some(v) => timeout(v, std::future::poll_fn(|cx| out.poll_capacity(cx)))
                    .await
                    .context("h2_capacity_timeout"),
                None => Ok(std::future::poll_fn(|cx| out.poll_capacity(cx)).await),
            };
            credit_wait = started.elapsed();
            if let Some(a) = activity {
                a.wait_started.store(0, Ordering::Relaxed);
                a.credit_ns
                    .fetch_add(credit_wait.as_nanos() as u64, Ordering::Relaxed);
                a.waits.fetch_add(1, Ordering::Relaxed);
            }
            result?
                .ok_or_else(|| anyhow::anyhow!("closed"))?
                .context("h2_capacity")?;
        }
        // A zero-credit notification is not permission to enter the shared send gate.
        // Keep the same no-progress deadline and cooperative fairness on this path.
        if out.capacity() == 0 {
            if let Some(a) = activity {
                a.h2_sample(credit_wait, 0, requested, quantum);
            }
            ensure!(
                !limit.is_some_and(|v| last_progress.elapsed() >= v),
                "h2_capacity_timeout"
            );
            tokio::task::yield_now().await;
            tail_after_yield = Some(0);
            continue;
        }
        let mut gate_wait = Duration::ZERO;
        let mut contended = false;
        let gate = match activity.and_then(|a| a.send_gate.as_ref()) {
            Some(g) => Some(match g.try_lock() {
                Ok(guard) => guard,
                Err(_) => {
                    contended = true;
                    let remaining = limit.map(|v| v.saturating_sub(last_progress.elapsed()));
                    ensure!(!remaining.is_some_and(|v| v.is_zero()), "h2_gate_timeout");
                    let started = Instant::now();
                    let result = match remaining {
                        Some(v) => timeout(v, g.lock()).await.context("h2_gate_timeout"),
                        None => Ok(g.lock().await),
                    };
                    gate_wait = started.elapsed();
                    if let Some(a) = activity {
                        a.gate_ns
                            .fetch_add(gate_wait.as_nanos() as u64, Ordering::Relaxed);
                        a.h2_gate_waits.fetch_add(1, Ordering::Relaxed);
                    }
                    result?
                }
            }),
            None => None,
        };
        // On actual FIFO contention give the next writer a turn after 16 KiB.
        // Uncontended bulk streams keep their 32 KiB fast path.
        let turn = if contended {
            requested.min(16384)
        } else {
            requested
        };
        let n = out.capacity().min(turn);
        if n > 0 {
            out.send_data(data.split_to(n), false)?;
            last_progress = Instant::now();
            if let Some(tail) = tail_after_yield.as_mut() {
                *tail += n;
            }
        }
        drop(gate);
        if contended && requested > turn {
            out.reserve_capacity(0);
        }
        if let Some(a) = activity {
            if contended {
                a.h2_streak.store(0, Ordering::Relaxed);
            }
            a.h2_sample(credit_wait.saturating_add(gate_wait), n, requested, quantum);
        }
        if !data.is_empty() {
            // A peer repeatedly notifying zero capacity cannot reset the deadline.
            ensure!(
                !limit.is_some_and(|v| last_progress.elapsed() >= v),
                "h2_capacity_timeout"
            );
            tokio::task::yield_now().await;
            tail_after_yield = Some(0);
        }
    }
    Ok(tail_after_yield)
}
// A TCP stream is idle only if neither direction makes progress. A download
// must not be cancelled just because the upload has no payload.
#[derive(Default)]
struct Credit {
    revision: i64,
    reset: i64,
    left: i64,
}
#[derive(Default)]
pub(crate) struct Account {
    revision: std::sync::atomic::AtomicI64,
    credit: tokio::sync::Mutex<Credit>,
    refresh: tokio::sync::Mutex<()>,
    verified: Mutex<Option<(Instant, i64)>>,
}
fn account(s: &State, id: &str) -> Result<Arc<Account>> {
    let mut accounts = s
        .accounts
        .lock()
        .map_err(|_| anyhow::anyhow!("account_lock"))?;
    Ok(accounts.entry(id.to_owned()).or_default().clone())
}
struct Meter {
    state: Arc<State>,
    id: String,
    account: Arc<Account>,
}
impl Meter {
    fn attach(state: &Arc<State>, id: &str) -> Result<Self> {
        Ok(Self {
            state: state.clone(),
            id: id.to_owned(),
            account: account(state, id)?,
        })
    }
    async fn take(&self, n: usize) -> Result<()> {
        if self.account.revision.load(Ordering::Acquire) == 0 {
            return Ok(());
        }
        let mut credit = self.account.credit.lock().await;
        let rev = self.account.revision.load(Ordering::Acquire);
        if credit.revision != rev || (credit.reset > 0 && epoch_seconds() >= credit.reset) {
            *credit = Credit::default();
        }
        let need = n.max(1) as i64;
        if credit.left >= 0 && credit.left < need {
            let state = self.state.clone();
            let id = self.id.clone();
            let prev = credit.left;
            let previous_revision = credit.revision;
            let previous_reset = credit.reset;
            let (amount, reset, revision) = task_lifecycle::run_blocking(move || -> Result<_> {
                let db = state.db.lock().map_err(|_| anyhow::anyhow!("db_lock"))?;
                db::reserve(
                    &db,
                    &format!("device:{id}"),
                    n as i64,
                    prev,
                    previous_revision,
                    previous_reset,
                )
            })
            .await??;
            self.account.revision.fetch_max(revision, Ordering::AcqRel);
            *credit = Credit {
                revision,
                reset,
                left: amount,
            };
        }
        if credit.left >= 0 {
            ensure!(credit.left >= n as i64, "quota_exhausted");
            credit.left -= n as i64;
        }
        Ok(())
    }
}

pub(crate) struct Activity {
    meter: Option<Meter>,
    measured: Option<diagnostic::SessionCount>,
    h2_streak: AtomicU64,
    h2_large_sends: AtomicU64,
    h2_gate_waits: AtomicU64,
    send_gate: Option<Arc<tokio::sync::Mutex<()>>>,
    ats_enabled: bool,
    ppl_enabled: bool,
    udp_identity: Option<UdpIdentity>,
    udp_feedback: bool,
    udp_feedback_at: AtomicU64,
    udp_down_feedback_at: AtomicU64,
    udp_feedback_bits: AtomicU64,
    udp_feedback_notify: tokio::sync::Notify,
    udp_policy_drop: AtomicU64,
    udp_queue_drop: AtomicU64,
    udp_socket_busy: AtomicU64,
    udp_rate_drop: AtomicU64,
    udp_budget_waits: AtomicU64,
    udp_budget_recovered: AtomicU64,
    udp_send_drop: AtomicU64,
    udp_batch_expired: AtomicU64,
    udp_has_sent: std::sync::atomic::AtomicBool,
    start: Instant,
    last_ms: AtomicU64,
    up: AtomicU64,
    down: AtomicU64,
    waits: AtomicU64,
    credit_ns: AtomicU64,
    gate_ns: AtomicU64,
    wait_started: AtomicU64,
    frame_up: AtomicU64,
    frame_down: AtomicU64,
    frames_up: AtomicU64,
    frames_down: AtomicU64,
    batches_down: AtomicU64,
    max_batch_frames: AtomicU64,
    udp_oversize: AtomicU64,
    down_frame_open: std::sync::atomic::AtomicBool,
}
impl Activity {
    async fn charge(&self, n: usize) -> Result<()> {
        if n != 0
            && let Some(meter) = &self.meter
        {
            meter.take(n).await?;
        }
        Ok(())
    }
    fn new() -> Self {
        Self {
            meter: None,
            measured: None,
            h2_streak: AtomicU64::new(0),
            h2_large_sends: AtomicU64::new(0),
            h2_gate_waits: AtomicU64::new(0),
            send_gate: None,
            ats_enabled: false,
            ppl_enabled: true,
            udp_identity: None,
            udp_feedback: false,
            udp_feedback_at: AtomicU64::new(0),
            udp_down_feedback_at: AtomicU64::new(0),
            udp_feedback_bits: AtomicU64::new(0),
            udp_feedback_notify: tokio::sync::Notify::new(),
            udp_policy_drop: AtomicU64::new(0),
            udp_queue_drop: AtomicU64::new(0),
            udp_socket_busy: AtomicU64::new(0),
            udp_rate_drop: AtomicU64::new(0),
            udp_budget_waits: AtomicU64::new(0),
            udp_budget_recovered: AtomicU64::new(0),
            udp_send_drop: AtomicU64::new(0),
            udp_batch_expired: AtomicU64::new(0),
            udp_has_sent: std::sync::atomic::AtomicBool::new(false),
            start: Instant::now(),
            last_ms: AtomicU64::new(0),
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            waits: AtomicU64::new(0),
            credit_ns: AtomicU64::new(0),
            gate_ns: AtomicU64::new(0),
            wait_started: AtomicU64::new(0),
            frame_up: AtomicU64::new(0),
            frame_down: AtomicU64::new(0),
            frames_up: AtomicU64::new(0),
            frames_down: AtomicU64::new(0),
            batches_down: AtomicU64::new(0),
            max_batch_frames: AtomicU64::new(0),
            udp_oversize: AtomicU64::new(0),
            down_frame_open: std::sync::atomic::AtomicBool::new(false),
        }
    }
    fn for_relay(ats_enabled: bool, ppl_enabled: bool, gate: Arc<tokio::sync::Mutex<()>>) -> Self {
        let mut a = Self::new();
        a.send_gate = Some(gate);
        a.ats_enabled = ats_enabled;
        a.ppl_enabled = ppl_enabled;
        a
    }
    fn total_wait_ms(&self) -> u64 {
        self.credit_ns
            .load(Ordering::Relaxed)
            .saturating_add(self.gate_ns.load(Ordering::Relaxed))
            / 1_000_000
    }
    fn h2_quantum(&self) -> usize {
        if self.ats_enabled && self.h2_streak.load(Ordering::Relaxed) >= 8 {
            32768
        } else {
            16384
        }
    }
    fn h2_sample(&self, wait: Duration, n: usize, requested: usize, quantum: usize) {
        if !self.ats_enabled {
            return;
        }
        if n > 16384 {
            self.h2_large_sends.fetch_add(1, Ordering::Relaxed);
        }
        if wait >= Duration::from_millis(2) || n == 0 || (requested == quantum && n < quantum / 2) {
            self.h2_streak.store(0, Ordering::Relaxed);
        } else if n == quantum {
            let mut value = self.h2_streak.load(Ordering::Relaxed);
            loop {
                match self.h2_streak.compare_exchange_weak(
                    value,
                    value.saturating_add(1).min(8),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(actual) => value = actual,
                }
            }
        }
    }
    fn udp_allow(&self, n: usize, down: bool, budget: &mut PacketBudget) -> bool {
        if let Some(identity) = &self.udp_identity
            && !identity.allow(n, down, budget)
        {
            return false;
        }
        true
    }
    fn udp_congested(&self, down: bool) {
        if !self.udp_feedback {
            return;
        }
        let stamp = if down {
            &self.udp_down_feedback_at
        } else {
            &self.udp_feedback_at
        };
        let now = self.start.elapsed().as_millis() as u64 + 1;
        let old = stamp.load(Ordering::Relaxed);
        if (old == 0 || now.saturating_sub(old) >= 100)
            && stamp
                .compare_exchange(old, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            self.udp_feedback_bits
                .fetch_or(if down { 2 } else { 1 }, Ordering::Release);
            self.udp_feedback_notify.notify_one();
        }
    }
    fn log_udp_drops(&self, flow: u64, transport: &str) {
        let [policy, queue, busy, rate, oversize] = [
            &self.udp_policy_drop,
            &self.udp_queue_drop,
            &self.udp_socket_busy,
            &self.udp_rate_drop,
            &self.udp_oversize,
        ]
        .map(|c| c.load(Ordering::Relaxed));
        if policy | queue | busy | rate | oversize != 0 {
            diagnostic::event(format!(
                "INFO flow={flow} kind=udp transport={transport} policy_drops={policy} queue_drops={queue} socket_busy={busy} budget_drops={rate} oversize={oversize}"
            ));
        }
    }
    fn udp_drop(&self) {
        self.udp_rate_drop.fetch_add(1, Ordering::Relaxed);
    }
    fn udp_sent(&self) {
        self.udp_has_sent.store(true, Ordering::Release);
    }
    fn udp_response_allowed(&self) -> bool {
        self.udp_has_sent.load(Ordering::Acquire)
    }
    pub(crate) fn submitted(&self, bytes: usize) {
        self.down.fetch_add(bytes as u64, Ordering::Relaxed);
        if let Some(c) = &self.measured {
            c.totals.down.fetch_add(bytes as u64, Ordering::Relaxed);
            c.totals.h3_submitted.fetch_add(1, Ordering::Relaxed);
            c.totals
                .h3_submitted_bytes
                .fetch_add(bytes as u64, Ordering::Relaxed);
        }
        self.touch();
    }

    fn touch(&self) {
        self.last_ms
            .fetch_max(self.start.elapsed().as_millis() as u64, Ordering::Relaxed);
    }
    fn idle(&self, seconds: u64) -> bool {
        Self::idle_at(
            self.start.elapsed().as_millis() as u64,
            self.last_ms.load(Ordering::Relaxed),
            seconds,
        )
    }
    fn idle_at(now_ms: u64, last_ms: u64, seconds: u64) -> bool {
        seconds != 0 && now_ms.saturating_sub(last_ms) >= seconds.saturating_mul(1000)
    }
}
// Socket readiness provides backpressure; the existing bidirectional lifecycle
// watcher owns the idle deadline and authorization cancellation.
// A successful partial write is accounted immediately and is never replayed.
async fn write_target_progress<W: tokio::io::AsyncWrite + Unpin>(
    dest: &mut W,
    mut data: &[u8],
    activity: &Activity,
    scheduler: &mut ats::Scheduler,
    mut written: impl FnMut(usize) -> Result<()>,
) -> Result<()> {
    while !data.is_empty() {
        let n = dest.write(data).await.context("target_write")?;
        ensure!(n > 0, "target_write_zero");
        data = &data[n..];
        written(n)?;
        activity.up.fetch_add(n as u64, Ordering::Relaxed);
        if let Some(c) = &activity.measured {
            c.totals.up.fetch_add(n as u64, Ordering::Relaxed);
        }
        activity.touch();
        scheduler.progress(n).await;
    }
    Ok(())
}
async fn upload(
    policy: &policy::Policy,
    endpoint: SocketAddr,
    input: h2::RecvStream,
    mut dest: tokio::net::tcp::OwnedWriteHalf,
    key: &[u8],
    activity: &Activity,
) -> Result<()> {
    let mut reader = ppl::Reader::new(input, key, false, ppl::TCP_MAX, activity.ppl_enabled);
    let mut scheduler = ats::Scheduler::new(activity.ats_enabled);
    let mut prefix = policy::TcpPrefix::default();
    let mut hint = policy::NameHint::default();
    while let Some((mut n, pad)) = reader.header().await? {
        while n > 0 {
            let chunk = reader.payload(n).await?;
            let len = chunk.len();
            n -= len;
            // Borrow H2-owned bytes directly; no mutable payload transform or copy.
            ensure!(!prefix.blocked(&chunk), "rtc_blocked");
            ensure!(
                !policy.sniffing || !hint.denied(&chunk, policy, endpoint.port(), endpoint.ip()),
                "domain_blocked"
            );
            activity.charge(len).await?;
            write_target_progress(&mut dest, &chunk, activity, &mut scheduler, |n| {
                reader.release(n)
            })
            .await?;
        }
        reader.skip(pad).await?;
        activity
            .frame_up
            .fetch_add((4 + pad) as u64, Ordering::Relaxed);
        activity.frames_up.fetch_add(1, Ordering::Relaxed);
    }
    dest.shutdown().await.context("target_shutdown")?;
    Ok(())
}
async fn write_frame(
    out: &mut h2::SendStream<Bytes>,
    writer: &mut ppl::Writer<'_>,
    scheduler: &mut ats::Scheduler,
    buf: &mut bytes::BytesMut,
    n: usize,
    activity: &Activity,
    queue_age: Duration,
) -> Result<()> {
    ensure!(buf.len() == 4 + n, "frame_buffer_size");
    let room = if writer.is_udp() {
        scheduler.batch_bytes().saturating_sub(4 + n)
    } else {
        ppl::DATA_MAX
    };
    let p = writer.wire_padding(n, !activity.ppl_enabled || scheduler.padding_busy(), room);
    let header = writer.header(n, p)?;
    buf[..4].copy_from_slice(&header);
    // Header space was reserved before reading from the socket. Append only padding,
    // then transfer the owned slice to H2 without concatenating or modifying payload.
    buf.resize(4 + n + p, 0);
    ppl::fill_padding(&mut buf[4 + n..])?;
    activity.down_frame_open.store(true, Ordering::Relaxed);
    let started = Instant::now();
    let tail = write_h2_measured(out, buf.split_to(4 + n + p).freeze(), Some(activity)).await?;
    scheduler.observe_write(activity.total_wait_ms(), started.elapsed(), queue_age);
    activity.down_frame_open.store(false, Ordering::Relaxed);
    activity
        .frame_down
        .fetch_add((4 + p) as u64, Ordering::Relaxed);
    activity.frames_down.fetch_add(1, Ordering::Relaxed);
    activity.batches_down.fetch_add(1, Ordering::Relaxed);
    activity.max_batch_frames.fetch_max(1, Ordering::Relaxed);
    scheduler.progress_after_h2(n.max(1), tail).await;
    Ok(())
}
async fn download(
    mut source: tokio::net::tcp::OwnedReadHalf,
    out: &mut h2::SendStream<Bytes>,
    key: &[u8],
    activity: &Activity,
) -> Result<()> {
    let mut writer = ppl::Writer::new(key, true, ppl::TCP_MAX);
    let mut scheduler = ats::Scheduler::new(activity.ats_enabled);
    let mut buf = bytes::BytesMut::new();
    // No frame allocation while a newly connected target has yet to reply.
    source.readable().await.context("target_read")?;
    loop {
        let cap = scheduler.read_cap();
        let reserve = if activity.ppl_enabled {
            ppl::DATA_MAX
        } else {
            0
        };
        buf.reserve(4 + cap + reserve);
        buf.resize(4, 0);
        let mut n = source
            .read_buf(&mut (&mut buf).limit(cap))
            .await
            .context("target_read")?;
        if n == 0 {
            break;
        }
        // Only consume immediately ready bytes; no extra waiting, bounded by one frame.
        let merge_cap = scheduler.merge_cap(n);
        for _ in 1..scheduler.batch_limit() {
            if n >= merge_cap {
                break;
            }
            match source.try_read_buf(&mut (&mut buf).limit(merge_cap - n)) {
                Ok(0) => break,
                Ok(m) => n += m,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e).context("target_read"),
            }
        }

        activity.charge(n).await?;
        write_frame(
            out,
            &mut writer,
            &mut scheduler,
            &mut buf,
            n,
            activity,
            Duration::ZERO,
        )
        .await
        .context("h2_download_write")?;
        activity.down.fetch_add(n as u64, Ordering::Relaxed);
        if let Some(c) = &activity.measured {
            c.totals.down.fetch_add(n as u64, Ordering::Relaxed);
        }
        activity.touch();
    }
    out.send_data(Bytes::new(), true)
        .context("h2_download_end")?;
    Ok(())
}
fn epoch_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(i64::MAX, |t| t.as_secs() as i64)
}

fn within_grace(age: Duration, expiry: i64, now: i64) -> bool {
    age < Duration::from_secs(5) && now < expiry
}

// New requests must always reach SQLite. Only an already admitted stream
// can use its carrier's last verified lease during transient storage failure.
pub(crate) async fn authorization(
    s: &Arc<State>,
    c: &vpn::Connection,
    id: &str,
    existing: bool,
) -> u16 {
    if c.relay_device().as_deref() != Some(id) {
        return 409;
    }
    let Ok(shared) = account(s, id) else {
        return 503;
    };
    let prior = || shared.verified.lock().ok().and_then(|v| *v);
    let valid = || {
        prior().is_some_and(|(when, expiry)| within_grace(when.elapsed(), expiry, epoch_seconds()))
    };
    let Ok(_refresh) = timeout(Duration::from_millis(2500), shared.refresh.lock()).await else {
        return if existing && valid() { 200 } else { 503 };
    };
    if c.relay_device().as_deref() != Some(id) {
        return 409;
    }
    if existing
        && prior().is_some_and(|(when, expiry)| {
            when.elapsed() < Duration::from_millis(250) && epoch_seconds() < expiry
        })
    {
        return 200;
    }
    let state = s.clone();
    let device = id.to_owned();
    let verified = Instant::now();
    let query = task_lifecycle::run_blocking(move || -> Result<Option<(i64, i64)>> {
        use rusqlite::OptionalExtension;
        let db = state.db.lock().map_err(|_| anyhow::anyhow!("db_lock"))?;
        if !db::current_file(&db)? {
            return Ok(None);
        }
        let expiry = db.query_row(
            "SELECT expiry FROM devices WHERE id=? AND state='authorized' AND expiry>unixepoch()",
            [&device],
            |r| r.get::<_, i64>(0),
        ).optional()?;
        let Some(expiry) = expiry else {
            return Ok(None);
        };
        let revision = db::budget_revision(&db, &format!("device:{device}"))?;
        Ok(Some((expiry, revision)))
    });
    let result = timeout(Duration::from_millis(2250), query).await;
    if c.relay_device().as_deref() != Some(id) {
        return 409;
    }
    match result {
        Ok(Ok(Ok(Some((expiry, revision))))) if epoch_seconds() < expiry => {
            shared.revision.fetch_max(revision, Ordering::AcqRel);
            let Ok(mut cached) = shared.verified.lock() else {
                return 503;
            };
            *cached = Some((verified, expiry));
            200
        }
        Ok(Ok(Ok(_))) => {
            if let Ok(mut cached) = shared.verified.lock() {
                *cached = None;
            }
            c.mark_closed();
            403
        }
        _ if existing && valid() => 200,
        _ => 503,
    }
}
fn lease_remaining(shared: &Account) -> Option<Duration> {
    let (when, expiry) = (*shared.verified.lock().ok()?)?;
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    Some(
        Duration::from_secs(5)
            .saturating_sub(when.elapsed())
            .min(Duration::from_secs(expiry.max(0) as u64).saturating_sub(wall)),
    )
}
// One independent monitor per authenticated carrier, including idle carriers.
// notify_one retains a permit if the H2 driver has not yet entered select.
pub(crate) async fn monitor_carrier(
    s: Arc<State>,
    c: Arc<vpn::Connection>,
    authenticated: Arc<AtomicBool>,
) {
    loop {
        let delay = c
            .relay_device()
            .and_then(|id| account(&s, &id).ok())
            .and_then(|a| lease_remaining(&a))
            .map_or(Duration::from_secs(1), |d| d.min(Duration::from_secs(1)));
        tokio::time::sleep(delay).await;
        if c.is_closed() {
            return;
        }
        if !authenticated.load(Ordering::Acquire) {
            continue;
        }
        let code = match c.relay_device() {
            Some(id) => {
                let Ok(shared) = account(&s, &id) else {
                    c.mark_closed();
                    return;
                };
                let remaining = lease_remaining(&shared).unwrap_or(Duration::from_secs(3));
                match timeout(remaining, authorization(&s, &c, &id, true)).await {
                    Ok(code) => code,
                    Err(_) => {
                        if lease_remaining(&shared).is_some_and(|t| !t.is_zero()) {
                            200
                        } else {
                            503
                        }
                    }
                }
            }
            None => 409,
        };
        if code != 200 {
            diagnostic::event(format!(
                "WARN carrier={} stage=authorization_monitor http={code}",
                c.diagnostic_id()
            ));
            c.mark_closed();
            return;
        }
    }
}
fn pressure(
    flow: u64,
    carrier: u64,
    kind: &str,
    a: &Activity,
    previous: &mut (u64, u64, u64, u64, u64),
) {
    let now = (
        a.credit_ns.load(Ordering::Relaxed) / 1_000_000,
        a.udp_rate_drop.load(Ordering::Relaxed),
        a.udp_send_drop.load(Ordering::Relaxed),
        a.udp_oversize.load(Ordering::Relaxed),
        a.down.load(Ordering::Relaxed),
    );
    let wait = now.0.saturating_sub(previous.0);
    let rate = now.1.saturating_sub(previous.1);
    let send = now.2.saturating_sub(previous.2);
    let size = now.3.saturating_sub(previous.3);
    let started = a.wait_started.load(Ordering::Relaxed);
    let pending = if started == 0 {
        0
    } else {
        (a.start.elapsed().as_millis() as u64 + 1).saturating_sub(started)
    };
    if wait >= 500 || pending >= 500 || rate > 0 || send > 0 || size > 0 {
        diagnostic::event(format!(
            "WARN flow={flow} carrier={carrier} kind={kind} stage=pressure h2_wait_ms={wait} h2_pending_wait_ms={pending} udp_rate_drops={rate} udp_send_timeout_drops={send} udp_oversize={size} down_delta={}",
            now.4.saturating_sub(previous.4)
        ));
    }
    *previous = now;
}
async fn watch(
    s: Arc<State>,
    c: Arc<vpn::Connection>,
    id: String,
    activity: &Activity,
    flow: u64,
) -> &'static str {
    let mut previous = (0, 0, 0, 0, 0);
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        pressure(flow, c.diagnostic_id(), "tcp", activity, &mut previous);
        // The carrier monitor is the sole periodic database reader.
        if c.relay_device().as_deref() != Some(&id) {
            return "carrier_ended";
        }
        if activity.idle(s.relay_tcp_idle_seconds) {
            return "idle_timeout";
        }
    }
}
fn dns_question(data: &[u8]) -> Result<(String, u16)> {
    ensure!(
        (17..=4096).contains(&data.len())
            && data[2] & 0xfe == 0
            && data[3] & 0xcf == 0
            && data[4..6] == [0, 1]
            && data[6..10] == [0, 0, 0, 0],
        "dns_header"
    );
    let mut pos = 12;
    let mut labels = Vec::new();
    loop {
        ensure!(pos < data.len(), "dns_name");
        let n = data[pos] as usize;
        pos += 1;
        if n == 0 {
            break;
        }
        ensure!(n <= 63 && pos + n <= data.len(), "dns_label");
        let label = &data[pos..pos + n];
        ensure!(
            label
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_'),
            "dns_label"
        );
        labels.push(std::str::from_utf8(label)?);
        pos += n;
    }
    let name = labels.join(".").to_ascii_lowercase();
    ensure!(
        !name.is_empty()
            && name.len() <= 253
            && pos + 4 <= data.len()
            && data[pos + 2..pos + 4] == [0, 1],
        "dns_question"
    );
    let qtype = u16::from_be_bytes([data[pos], data[pos + 1]]);
    ensure!(
        matches!(
            qtype,
            1 | 2
                | 5
                | 6
                | 12
                | 15
                | 16
                | 28
                | 33
                | 35
                | 43
                | 44
                | 46
                | 47
                | 48
                | 50
                | 51
                | 52
                | 64
                | 65
                | 257
        ),
        "dns_type"
    );
    // Parse all sections with Hickory; disallow arbitrary additional records, permit only EDNS OPT.
    let msg = hickory_proto::op::Message::from_vec(data)?;
    ensure!(
        msg.queries().len() == 1
            && msg.answers().is_empty()
            && msg.name_servers().is_empty()
            && msg.additionals().is_empty(),
        "dns_sections"
    );
    Ok((name, qtype))
}
fn dns_error(data: &[u8], rcode: u8) -> Vec<u8> {
    let mut out = vec![0; 12];
    if data.len() >= 2 {
        out[..2].copy_from_slice(&data[..2]);
    }
    out[2] = 0x80 | data.get(2).copied().unwrap_or(0) & 1;
    out[3] = 0x80 | (data.get(3).copied().unwrap_or(0) & 0x10) | (rcode & 15);
    if data.len() < 12 || data[4..6] != [0, 1] {
        return out;
    }
    let mut pos = 12;
    while pos < data.len() {
        let n = data[pos] as usize;
        pos += 1;
        if n == 0 {
            if pos + 4 <= data.len() {
                out[5] = 1;
                out.extend_from_slice(&data[12..pos + 4]);
            }
            break;
        }
        if n > 63 || pos + n > data.len() {
            break;
        }
        pos += n;
    }
    out
}
fn allowed_resolver(policy: &policy::Policy, ip: Ipv4Addr) -> bool {
    policy.relay_dns_resolvers.contains(&ip)
        && policy.supports_resolver(ip)
        && vpn::eligible_public(ip)
        && !policy.denied(ip.into())
}
// A server-local, device-isolated DNS cache, keyed by authenticated device, resolver, and the exact query
// excluding the transaction ID. No disk writes or domain logs. The server still checks
// authorization and routing on every request, including a cache hit.
type DnsKey = (String, Option<Ipv4Addr>, Option<String>, Vec<u8>);
type PinKey = (String, Ipv4Addr, hickory_proto::op::Query);
#[derive(Default)]
pub(crate) struct DnsCache {
    probes: u64,
    hits: u64,
    flights: HashMap<FlightKey, (Arc<Cell>, usize)>,
    entries: HashMap<Arc<DnsKey>, (u64, Arc<CachedDns>)>,
    lru: std::collections::BTreeMap<u64, Arc<DnsKey>>,
    pins: HashMap<PinKey, std::collections::HashSet<Arc<DnsKey>>>,
    clock: u64,
}
struct CachedDns {
    pin: PinKey,
    transport: &'static str,
    reply: Vec<u8>,
    ttl: Vec<usize>,
    age: Instant,
    lifetime: u32,
}
fn rr_ttls(reply: &[u8]) -> Option<(Vec<usize>, u32)> {
    fn word(b: &[u8], p: usize) -> Option<u16> {
        Some(u16::from_be_bytes(b.get(p..p + 2)?.try_into().ok()?))
    }
    fn name(b: &[u8], mut p: usize) -> Option<usize> {
        loop {
            let n = *b.get(p)? as usize;
            p += 1;
            if n == 0 {
                return Some(p);
            }
            if n & 192 == 192 {
                b.get(p)?;
                return Some(p + 1);
            }
            if n > 63 {
                return None;
            }
            p = p.checked_add(n)?;
            if p > b.len() {
                return None;
            }
        }
    }
    if reply.len() < 12
        || reply[2] & 2 != 0
        || reply[3] & 15 != 0
        || word(reply, 4)? != 1
        || word(reply, 6)? == 0
    {
        return None;
    }
    let count = word(reply, 6)? as usize + word(reply, 8)? as usize + word(reply, 10)? as usize;
    if count > 128 {
        return None;
    }
    let mut p = name(reply, 12)?.checked_add(4)?;
    let mut offsets = Vec::new();
    let mut lifetime = 60u32;
    for _ in 0..count {
        p = name(reply, p)?;
        let ty = word(reply, p)?;
        let length = word(reply, p + 8)? as usize;
        if ty != 41 {
            // OPT field is not a TTL; do not change EDNS flags.
            let ttl = u32::from_be_bytes(reply.get(p + 4..p + 8)?.try_into().ok()?);
            lifetime = lifetime.min(ttl);
            offsets.push(p + 4);
        }
        p = p.checked_add(10 + length)?;
        if p > reply.len() {
            return None;
        }
    }
    if p != reply.len() || offsets.is_empty() || lifetime == 0 {
        return None;
    }
    Some((offsets, lifetime))
}
impl CachedDns {
    fn fresh(&self) -> bool {
        self.age.elapsed().as_secs() < u64::from(self.lifetime)
    }
    fn answer_at(&self, query: &[u8], at: Instant) -> Option<DnsAnswer> {
        let elapsed = at.saturating_duration_since(self.age).as_secs();
        if elapsed >= u64::from(self.lifetime) {
            return None;
        }
        let mut reply = self.reply.clone();
        reply[..2].copy_from_slice(&query[..2]);
        for &p in &self.ttl {
            let old = u32::from_be_bytes(reply[p..p + 4].try_into().ok()?);
            reply[p..p + 4].copy_from_slice(&old.saturating_sub(elapsed as u32).to_be_bytes());
        }
        Some((reply, self.pin.1, self.transport))
    }
}
impl DnsCache {
    // 统一走 remove，同时撤销 LRU 和地址核验索引，不影响正在解析的查询。
    pub(crate) fn prune_expired(&mut self) {
        let expired: Vec<_> = self
            .entries
            .iter()
            .filter(|(_, (_, reply))| !reply.fresh())
            .map(|(key, _)| key.clone())
            .collect();
        for key in expired {
            self.remove(&key);
        }
    }

    fn remove(&mut self, k: &DnsKey) {
        if let Some((stamp, v)) = self.entries.remove(k) {
            self.lru.remove(&stamp);
            if let Some(keys) = self.pins.get_mut(&v.pin) {
                keys.remove(k);
                if keys.is_empty() {
                    self.pins.remove(&v.pin);
                }
            }
        }
    }
    fn find(&mut self, k: &DnsKey) -> Option<Arc<CachedDns>> {
        self.probes = self.probes.saturating_add(1);
        let (stamp, v) = self.entries.get_mut(k)?;
        if !v.fresh() {
            self.remove(k);
            return None;
        }
        let key = self.lru.remove(stamp)?;
        self.clock = self.clock.wrapping_add(1);
        *stamp = self.clock;
        self.lru.insert(*stamp, key);
        self.hits = self.hits.saturating_add(1);
        Some(v.clone())
    }
    fn candidates(&self, key: &PinKey) -> Vec<Arc<CachedDns>> {
        self.pins
            .get(key)
            .into_iter()
            .flatten()
            .filter_map(|k| {
                let v = &self.entries.get(k)?.1;
                v.fresh().then(|| v.clone())
            })
            .collect()
    }
    fn store(
        cache: &Mutex<Self>,
        key: DnsKey,
        resolver: Ipv4Addr,
        transport: &'static str,
        query: &[u8],
        reply: &[u8],
    ) {
        let Some((ttl, lifetime)) = rr_ttls(reply) else {
            return;
        };
        let Ok(parsed) = hickory_proto::op::Message::from_vec(query) else {
            return;
        };
        let [question] = parsed.queries() else {
            return;
        };
        let pin = (key.0.clone(), resolver, question.clone());
        let value = Arc::new(CachedDns {
            pin: pin.clone(),
            transport,
            reply: reply.to_vec(),
            ttl,
            age: Instant::now(),
            lifetime,
        });
        let key = Arc::new(key);
        let Ok(mut c) = cache.lock() else {
            return;
        };
        c.remove(&key);
        if c.entries.len() >= 512
            && let Some((_, old)) = c.lru.pop_first()
        {
            c.remove(&old);
        }
        c.clock = c.clock.wrapping_add(1);
        let stamp = c.clock;
        c.lru.insert(stamp, key.clone());
        c.pins.entry(pin).or_default().insert(key.clone());
        c.entries.insert(key, (stamp, value));
    }
}
const SYSTEM_RESOLVER: Ipv4Addr = Ipv4Addr::UNSPECIFIED;
fn client_resolver_allowed(policy: &policy::Policy, ip: Ipv4Addr) -> bool {
    crate::doh::supports_client_ip(policy, ip)
        && vpn::eligible_public(ip)
        && !policy.denied(ip.into())
        && not_local(ip.into())
}
fn pin_resolver_allowed(policy: &policy::Policy, ip: Ipv4Addr) -> bool {
    if ip == SYSTEM_RESOLVER {
        policy.dns_system_fallback
    } else {
        allowed_resolver(policy, ip) || client_resolver_allowed(policy, ip)
    }
}
// Only validated, full DNS answers are cached or used to bind a destination. Truncation
// for the client UDP envelope happens after validation and caching.
fn validate_dns_wire(policy: &policy::Policy, data: &[u8], buf: &[u8]) -> Result<()> {
    use hickory_proto::{
        op::{Message, MessageType, ResponseCode},
        rr::RData,
    };
    ensure!(
        (12..=4096).contains(&buf.len()) && buf[..2] == data[..2],
        "dns_response"
    );
    let query = Message::from_vec(data)?;
    let reply = Message::from_vec(buf)?;
    ensure!(
        reply.message_type() == MessageType::Response
            && reply.queries() == query.queries()
            && !reply.truncated(),
        "dns_mismatch"
    );
    ensure!(
        matches!(
            reply.response_code(),
            ResponseCode::NoError | ResponseCode::NXDomain
        ),
        "dns_resolver_rcode"
    );
    for record in reply
        .answers()
        .iter()
        .chain(reply.name_servers())
        .chain(reply.additionals())
    {
        match record.data() {
            RData::A(a) => ensure!(
                public_address(IpAddr::V4(a.0)) && !policy.denied(IpAddr::V4(a.0)),
                "dns_answer_policy"
            ),
            RData::AAAA(a) => ensure!(
                public_address(IpAddr::V6(a.0)) && !policy.denied(IpAddr::V6(a.0)),
                "dns_answer_policy"
            ),
            RData::CNAME(n) => ensure!(
                !policy.blocked(
                    &n.0.to_utf8().trim_end_matches('.').to_ascii_lowercase(),
                    53
                ),
                "dns_alias_policy"
            ),
            _ => {}
        }
    }
    Ok(())
}
fn dns_envelope(data: &[u8], buf: Vec<u8>, tcp: bool) -> Vec<u8> {
    if !tcp && buf.len() > 1232 {
        let mut out = dns_error(data, 0);
        out[2] |= 2;
        out
    } else {
        buf
    }
}
type DnsAnswer = (Vec<u8>, Ipv4Addr, &'static str);
async fn configured_dns(policy: &policy::Policy, data: &[u8]) -> Result<DnsAnswer> {
    for &ip in &policy.relay_dns_resolvers {
        if !allowed_resolver(policy, ip) {
            continue;
        }
        if let Ok((buf, transport)) = crate::doh::client_exchange(
            policy,
            crate::doh::ClientResolver {
                ip,
                transport: crate::doh::ClientTransport::Auto,
            },
            data,
        )
        .await
            && validate_dns_wire(policy, data, &buf).is_ok()
        {
            return Ok((buf, ip, transport));
        }
    }
    anyhow::bail!("dns_configured_unavailable")
}
async fn selected_dns(
    policy: &policy::Policy,
    choice: crate::doh::ClientResolver,
    data: &[u8],
) -> Result<DnsAnswer> {
    ensure!(client_resolver_allowed(policy, choice.ip), "dns_policy");
    let (buf, transport) = crate::doh::client_exchange(policy, choice, data).await?;
    validate_dns_wire(policy, data, &buf)?;
    Ok((buf, choice.ip, transport))
}
async fn system_dns(policy: &policy::Policy, data: &[u8]) -> Result<DnsAnswer> {
    let buf = crate::doh::system_exchange(data).await?;
    validate_dns_wire(policy, data, &buf)?;
    Ok((buf, SYSTEM_RESOLVER, "system"))
}
fn same_dns_answer(a: &[u8], b: &[u8]) -> bool {
    use hickory_proto::op::Message;
    let (Ok(a), Ok(b)) = (Message::from_vec(a), Message::from_vec(b)) else {
        return false;
    };
    // Ignore transaction ID, RR order and TTL; compare answer RR sets and response codes.
    let records = |m: &Message| {
        m.answers()
            .iter()
            .map(|r| {
                format!(
                    "{}|{:?}|{:?}|{:?}",
                    r.name().to_utf8().to_ascii_lowercase(),
                    r.dns_class(),
                    r.record_type(),
                    r.data()
                )
            })
            .collect::<std::collections::BTreeSet<_>>()
    };
    a.response_code() == b.response_code() && records(&a) == records(&b)
}
// One in-flight query per device, exact plan and DNS wire question excluding ID.
// Pending entries never retain state after the last waiter leaves.
type FlightKey = (String, String, Vec<u8>);
type Cell = tokio::sync::OnceCell<DnsAnswer>;
struct Flight<'a> {
    cache: &'a Mutex<DnsCache>,
    key: FlightKey,
    cell: Arc<Cell>,
}
impl Drop for Flight<'_> {
    fn drop(&mut self) {
        if let Ok(mut cache) = self.cache.lock()
            && let Some((cell, users)) = cache.flights.get_mut(&self.key)
            && Arc::ptr_eq(cell, &self.cell)
        {
            *users -= 1;
            if *users == 0 {
                cache.flights.remove(&self.key);
            }
        }
    }
}
async fn compare_later<F>(pending: F, wire: Vec<u8>, permit: tokio::sync::OwnedSemaphorePermit)
where
    F: std::future::Future<Output = Result<DnsAnswer>>,
{
    let _guard = permit;
    let outcome = match timeout(Duration::from_secs(4), pending).await {
        Ok(Ok(other)) if same_dns_answer(&wire, &other.0) => "match",
        Ok(Ok(_)) => "different",
        _ => "unavailable",
    };
    diagnostic::event(format!("INFO stage=dns_compare outcome={outcome}"));
}
async fn choose_dns<A, B>(a: A, b: B, compare: bool, pool: &Arc<Semaphore>) -> Result<DnsAnswer>
where
    A: std::future::Future<Output = Result<DnsAnswer>> + Send + 'static,
    B: std::future::Future<Output = Result<DnsAnswer>> + Send + 'static,
{
    if !compare {
        return match a.await {
            Ok(answer) => Ok(answer),
            Err(_) => b.await,
        };
    }
    let mut first = Box::pin(a);
    let mut second = Box::pin(b);
    // Tie goes to server. Only the first validated wire answer can enter the cache.
    let (result, pending): (
        Result<DnsAnswer>,
        std::pin::Pin<Box<dyn std::future::Future<Output = Result<DnsAnswer>> + Send>>,
    ) = tokio::select! {
        biased;
        v=&mut first=>(v,second),
        v=&mut second=>(v,first)
    };
    let Ok(winner) = result else {
        return pending.await;
    };
    if compare
        && pool.available_permits() > 1
        && let Ok(permit) = pool.clone().try_acquire_owned()
    {
        tokio::spawn(compare_later(pending, winner.0.clone(), permit));
    }
    Ok(winner)
}
async fn bounded_dns<F: std::future::Future<Output = Result<DnsAnswer>>>(
    f: F,
) -> Result<DnsAnswer> {
    timeout(Duration::from_secs(4), f)
        .await
        .context("dns_resolver_timeout")?
}
async fn planned_dns(
    s: &Arc<State>,
    id: &str,
    data: &[u8],
    plan: &str,
    tcp: bool,
    allow_system: bool,
) -> Result<DnsAnswer> {
    let (name, _) = dns_question(data)?;
    ensure!(
        s.policy.dns_enabled && !s.policy.blocked(&name, 53),
        "dns_policy"
    );
    let (mode, spec) = plan
        .strip_prefix("dns-v3|")
        .and_then(|v| v.split_once('|'))
        .context("dns_plan")?;
    ensure!(
        matches!(mode, "compare" | "first") && spec.len() <= 253 && !spec.contains('|'),
        "dns_plan"
    );
    let choice = if spec.is_empty() {
        None
    } else {
        Some(
            crate::doh::client_resolver(&s.policy, spec)
                .context("dns_client_resolver_unsupported")?,
        )
    };
    if let Some(c) = choice {
        ensure!(client_resolver_allowed(&s.policy, c.ip), "dns_policy");
    }
    // A plan is immutable for this request, and separate cache keys prevent a cached
    // first-response result from satisfying a comparison request.
    let key = format!(
        "{}|{}",
        if allow_system && s.policy.dns_system_fallback {
            "fallback"
        } else {
            "strict"
        },
        plan
    );
    let lookup = (id.to_owned(), None, Some(key.clone()), data[2..].to_vec());
    let flight = {
        let mut cache = s
            .dns_cache
            .lock()
            .map_err(|_| anyhow::anyhow!("dns_cache_lock"))?;
        // Freeze age at lookup so crossing a TTL boundary cannot fail a request.
        let at = Instant::now();
        if let Some(v) = cache.find(&lookup) {
            drop(cache);
            let (buf, ip, transport) = v.answer_at(data, at).context("dns_cache_invalid")?;
            return Ok((dns_envelope(data, buf, tcp), ip, transport));
        }
        let k = (id.to_owned(), key.clone(), data[2..].to_vec());
        let (entry, users) = cache.flights.entry(k.clone()).or_default();
        *users += 1;
        let cell = entry.clone();
        Flight {
            cache: &s.dns_cache,
            key: k,
            cell,
        }
    };
    let (mut wire, resolver, transport) = flight
        .cell
        .get_or_try_init(|| async {
            let configured = !s.policy.relay_dns_resolvers.is_empty();
            let answer = match (configured, choice) {
                (false, None) if !allow_system || !s.policy.dns_system_fallback => {
                    anyhow::bail!("dns_policy")
                }
                (false, None) => system_dns(&s.policy, data).await,
                (false, Some(c)) => selected_dns(&s.policy, c, data).await,
                (true, None) => configured_dns(&s.policy, data).await,
                (true, Some(c))
                    if c.transport == crate::doh::ClientTransport::Auto
                        && s.policy.relay_dns_resolvers.first() == Some(&c.ip) =>
                {
                    bounded_dns(configured_dns(&s.policy, data)).await
                }
                (true, Some(c)) => {
                    let (left, right) = (s.clone(), s.clone());
                    let a = Bytes::copy_from_slice(data);
                    let b = a.clone();
                    choose_dns(
                        async move { bounded_dns(configured_dns(&left.policy, &a)).await },
                        async move { bounded_dns(selected_dns(&right.policy, c, &b)).await },
                        mode == "compare" && !s.relay_overload.growth_blocked(),
                        &s.relay_jobs,
                    )
                    .await
                }
            };
            let (buf, ip, transport) = match answer {
                Ok(v) => v,
                Err(e) => {
                    if !(configured || choice.is_some())
                        || !allow_system
                        || !s.policy.dns_system_fallback
                    {
                        return Err(e);
                    }
                    system_dns(&s.policy, data).await?
                }
            };
            DnsCache::store(&s.dns_cache, lookup, ip, transport, data, &buf);
            Ok::<DnsAnswer, anyhow::Error>((buf, ip, transport))
        })
        .await?
        .clone();
    wire[..2].copy_from_slice(&data[..2]);
    Ok((dns_envelope(data, wire, tcp), resolver, transport))
}
async fn dns(
    s: &State,
    c: &vpn::Connection,
    id: &str,
    data: &[u8],
    resolver: Ipv4Addr,
    tcp: bool,
) -> Result<Vec<u8>> {
    Ok(dns_with_mode(s, c, id, data, resolver, tcp, false).await?.0)
}
async fn dns_with_mode(
    s: &State,
    _c: &vpn::Connection,
    id: &str,
    data: &[u8],
    resolver: Ipv4Addr,
    tcp: bool,
    allow_system: bool,
) -> Result<(Vec<u8>, &'static str)> {
    let (name, _) = dns_question(data)?;
    ensure!(
        s.policy.dns_enabled
            && !s.policy.blocked(&name, 53)
            && pin_resolver_allowed(&s.policy, resolver),
        "dns_policy"
    );
    let mut key = (id.to_owned(), Some(resolver), None, data[2..].to_vec());
    let hit = s.dns_cache.lock().ok().and_then(|mut c| c.find(&key));
    if let Some((buf, _, transport)) = hit.and_then(|v| v.answer_at(data, Instant::now())) {
        return Ok((dns_envelope(data, buf, tcp), transport));
    }
    let result = if resolver == SYSTEM_RESOLVER {
        crate::doh::system_exchange(data)
            .await
            .map(|v| (v, "system"))
    } else {
        crate::doh::client_exchange(
            &s.policy,
            crate::doh::ClientResolver {
                ip: resolver,
                transport: crate::doh::ClientTransport::Auto,
            },
            data,
        )
        .await
    };
    let (buf, transport) = match result {
        Ok(v) => v,
        Err(e) => {
            if !allow_system || !s.policy.dns_system_fallback {
                return Err(e);
            }
            (crate::doh::system_exchange(data).await?, "system")
        }
    };
    validate_dns_wire(&s.policy, data, &buf)?;
    let actual = if transport == "system" {
        SYSTEM_RESOLVER
    } else {
        resolver
    };
    key.1 = Some(actual);
    DnsCache::store(&s.dns_cache, key, actual, transport, data, &buf);
    Ok((dns_envelope(data, buf, tcp), transport))
}
// The server independently queries its authenticated encrypted resolver and pins exactly the
// checked address. DNS changes never retarget an existing connected socket.
async fn validate_relay_domain(
    s: &State,
    c: &vpn::Connection,
    id: &str,
    host: &str,
    port: u16,
    ip: IpAddr,
    resolver: Ipv4Addr,
) -> Result<()> {
    use hickory_proto::{
        op::{Message, Query},
        rr::{Name, RecordType},
    };
    ensure!(
        policy::valid(host)
            && !s.policy.blocked(host, port)
            && !s.policy.blocked(host, 53)
            && pin_resolver_allowed(&s.policy, resolver),
        "relay_domain_policy"
    );
    let kind = if ip.is_ipv4() {
        RecordType::A
    } else {
        RecordType::AAAA
    };
    let q = Query::query(Name::from_ascii(format!("{host}."))?, kind);
    let pin = (id.to_owned(), resolver, q.clone());
    let hits = s
        .dns_cache
        .lock()
        .map(|c| c.candidates(&pin))
        .unwrap_or_default();
    if hits.iter().any(|v| {
        Message::from_vec(&v.reply).is_ok_and(|reply| {
            validate_udp_dns_answer(&s.policy, &reply, &q, port, ip).is_ok() && v.fresh()
        })
    }) {
        return Ok(());
    }
    let mut msg = Message::new();
    msg.set_recursion_desired(true).add_query(q.clone());
    let body = msg.to_vec()?;
    ensure!(resolver != SYSTEM_RESOLVER, "dns_policy");
    let mut wire = dns(s, c, id, &body, resolver, false).await?;
    if wire[2] & 2 != 0 {
        wire = dns(s, c, id, &body, resolver, true).await?;
    }
    let reply = Message::from_vec(&wire)?;
    validate_udp_dns_answer(&s.policy, &reply, &q, port, ip)
}
fn validate_udp_dns_answer(
    policy: &policy::Policy,
    reply: &hickory_proto::op::Message,
    q: &hickory_proto::op::Query,
    port: u16,
    ip: IpAddr,
) -> Result<()> {
    use hickory_proto::{
        op::{MessageType, ResponseCode},
        rr::{DNSClass, RData, RecordType},
    };
    ensure!(
        reply.message_type() == MessageType::Response
            && !reply.truncated()
            && reply.response_code() == ResponseCode::NoError
            && reply.queries() == [q.clone()],
        "udp_dns_response"
    );
    let kind = if ip.is_ipv4() {
        RecordType::A
    } else {
        RecordType::AAAA
    };
    ensure!(
        q.query_type() == kind && target_allowed(policy, ip, port),
        "udp_dns_question"
    );
    for r in reply
        .answers()
        .iter()
        .chain(reply.name_servers())
        .chain(reply.additionals())
    {
        if r.dns_class() != DNSClass::IN {
            continue;
        }
        match r.data() {
            RData::A(a) => ensure!(
                target_allowed(policy, IpAddr::V4(a.0), port),
                "udp_dns_address_policy"
            ),
            RData::AAAA(a) => ensure!(
                target_allowed(policy, IpAddr::V6(a.0), port),
                "udp_dns_address_policy"
            ),
            RData::CNAME(n) => ensure!(
                !policy.blocked(
                    &n.0.to_utf8().trim_end_matches('.').to_ascii_lowercase(),
                    port
                ),
                "udp_dns_alias_policy"
            ),
            _ => {}
        }
    }
    let mut owner = q.name().clone();
    let mut seen = std::collections::HashSet::new();
    loop {
        ensure!(
            seen.len() < 9 && seen.insert(owner.clone()),
            "udp_dns_alias_loop"
        );
        let mut aliases = reply.answers().iter().filter_map(|r| match r.data() {
            RData::CNAME(n) if r.name() == &owner && r.dns_class() == DNSClass::IN => {
                Some(n.0.clone())
            }
            _ => None,
        });
        let Some(next) = aliases.next() else {
            break;
        };
        ensure!(aliases.next().is_none(), "udp_dns_alias_ambiguous");
        owner = next;
    }
    ensure!(
        reply.answers().iter().any(|r| r.name() == &owner
            && r.dns_class() == DNSClass::IN
            && r.record_type() == kind
            && match r.data() {
                RData::A(a) => ip == IpAddr::V4(a.0),
                RData::AAAA(a) => ip == IpAddr::V6(a.0),
                _ => false,
            }),
        "udp_dns_pin_mismatch"
    );
    Ok(())
}
#[derive(Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[derive(Default)]
pub(crate) struct Capacity {
    pub tcp_total: usize,
    pub udp_total: usize,
    pub tcp_device: usize,
    pub udp_device: usize,
    pub dns_total: usize,
    pub domain_dns: usize,
    pub udp_domain_dns: usize,
}
impl Capacity {
    pub(crate) fn check(self) -> Result<()> {
        ensure!(
            self.tcp_total == 0 || (16..=4096).contains(&self.tcp_total),
            "relay TCP capacity range"
        );
        ensure!(
            self.udp_total == 0 || (16..=4096).contains(&self.udp_total),
            "relay UDP capacity range"
        );
        ensure!(
            self.tcp_device <= 4096
                && self.udp_device <= 4096
                && (self.tcp_total == 0 || self.tcp_device <= self.tcp_total)
                && (self.udp_total == 0 || self.udp_device <= self.udp_total),
            "device capacity exceeds total"
        );
        ensure!(
            self.dns_total == 0 || (8..=4096).contains(&self.dns_total),
            "DNS total capacity range"
        );
        ensure!(
            self.domain_dns == 0 || (2..4096).contains(&self.domain_dns),
            "domain DNS capacity range"
        );
        ensure!(self.udp_domain_dns < 4096, "UDP domain DNS capacity range");
        ensure!(
            self.domain_dns == 0 || self.dns_total == 0 || self.domain_dns < self.dns_total,
            "DNS capacity must reserve DNS work"
        );
        ensure!(
            self.udp_domain_dns == 0
                || self.domain_dns == 0
                || self.udp_domain_dns < self.domain_dns,
            "DNS capacity must reserve non-UDP work"
        );
        ensure!(
            self.udp_domain_dns == 0
                || self.dns_total == 0
                || self.udp_domain_dns + 1 < self.dns_total,
            "DNS capacity must reserve two classes"
        );
        Ok(())
    }
    // Resource envelope, independent of optional user quotas. Conservative estimates,
    // not measurements of actual per-flow memory; live pressure gate remains active.
    pub(crate) fn resolve(self, mem_mib: usize, fd: usize) -> Self {
        fn cap(quota: usize, guard: usize) -> usize {
            if quota == 0 { guard } else { quota.min(guard) }
        }
        let tcp_guard = (mem_mib / 2)
            .min(fd.saturating_sub(128) / 2)
            .clamp(16, 4096);
        let udp_guard = (mem_mib / 4)
            .min(fd.saturating_sub(128) / 4)
            .clamp(16, 4096);
        let dns_total = cap(
            self.dns_total,
            (mem_mib / 8).min(fd.saturating_sub(128) / 4).clamp(8, 4096),
        );
        let domain_dns = cap(
            self.domain_dns,
            (dns_total - (dns_total / 16).max(2)).clamp(2, dns_total - 1),
        );
        let udp_domain_dns = cap(
            self.udp_domain_dns,
            (domain_dns - (domain_dns / 16).max(1)).clamp(1, domain_dns - 1),
        );
        Self {
            tcp_total: cap(self.tcp_total, tcp_guard),
            udp_total: cap(self.udp_total, udp_guard),
            dns_total,
            domain_dns,
            udp_domain_dns,
            ..self
        }
    }
    pub(crate) fn resolve_host(self) -> Self {
        let (mem, fd) = Self::host_resources();
        self.resolve(mem, fd)
    }
    pub(crate) fn host_resources() -> (usize, usize) {
        static VALUES: std::sync::OnceLock<(usize, usize)> = std::sync::OnceLock::new();
        *VALUES.get_or_init(Self::read_resources)
    }
    fn read_resources() -> (usize, usize) {
        let host = std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|s| {
                s.lines().find_map(|l| {
                    l.strip_prefix("MemTotal:")
                        .and_then(|v| v.split_whitespace().next()?.parse::<usize>().ok())
                })
            })
            .map(|k| k / 1024)
            .unwrap_or(512);
        let cgroup = [
            "/sys/fs/cgroup/memory.max",
            "/sys/fs/cgroup/memory/memory.limit_in_bytes",
        ]
        .iter()
        .filter_map(|p| {
            std::fs::read_to_string(p)
                .ok()?
                .trim()
                .parse::<usize>()
                .ok()
        })
        .filter(|&n| n > 0)
        .map(|n| n / 1048576)
        .min()
        .unwrap_or(host);
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let fd = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0 {
            usize::try_from(limit.rlim_cur).unwrap_or(usize::MAX)
        } else {
            1024
        };
        let group = crate::overload::memory_limit_mib();
        let effective = host.min(cgroup).min(group.unwrap_or(host));
        eprintln!(
            "capacity host_mib={host} hierarchy_mib={group:?} effective_mib={effective} fd_soft={fd} fd_hard={}",
            limit.rlim_max
        );
        (effective, fd)
    }
}
fn dns_admission(s: &State, id: &str) -> Option<admission::Lease<String>> {
    static DNS: std::sync::OnceLock<Arc<admission::Limits<String>>> = std::sync::OnceLock::new();
    let total = s.relay_capacity.dns_total;
    let available = s.relay_jobs.available_permits();
    let ceiling = if available <= total / 4 || s.relay_overload.growth_blocked() {
        total.div_ceil(2)
    } else {
        total
    };
    DNS.get_or_init(|| admission::Limits::new(usize::MAX))
        .acquire_below(id.to_owned(), ceiling)
}

fn capacity_response(path: &str, code: u16, global: bool) -> http::Response<()> {
    let mut reply = response(code);
    let scope = match path {
        TCP => "tcp",
        UDP => "udp",
        DNS | DNS_TCP => "dns",
        _ => return reply,
    };
    if !global {
        reply
            .headers_mut()
            .insert("x-ml-pressure", http::HeaderValue::from_static(scope));
    }
    reply
}

pub async fn serve(
    s: Arc<State>,
    c: Arc<vpn::Connection>,
    req: http::Request<h2::RecvStream>,
    mut tx: SendResponse<Bytes>,
) {
    let h3_open = req.uri().path() == H3_OPEN;
    let path = if h3_open {
        UDP.to_owned()
    } else {
        req.uri().path().to_owned()
    };
    let flow = diagnostic::id();
    let carrier = c.diagnostic_id();
    let started = Instant::now();
    let kind = if path == TCP {
        "tcp"
    } else if path == STATUS {
        "status"
    } else if path == DNS_TCP {
        "dns_tcp"
    } else if path == UDP {
        "udp"
    } else if path == CHECK {
        "route_check"
    } else {
        "dns"
    };
    if !s.relay_enabled
        || req.method() != "POST"
        || req.uri().query().is_some()
        || req.headers().contains_key("authorization")
    {
        return send(tx, 404, String::new());
    }
    let Some(id) = c.relay_device() else {
        return send(tx, 409, String::new());
    };
    if h3_open && !s.h3_active.load(Ordering::Acquire) {
        return send(tx, 503, String::new());
    }
    if s.relay_overload.growth_blocked() && !c.allow_relay_request(&id, path == TCP || path == UDP)
    {
        diagnostic::event(format!(
            "WARN flow={flow} kind={kind} stage=admission outcome=rate_limit"
        ));
        return send(tx, 429, String::new());
    }
    if path == UDP && !s.relay_udp_enabled {
        return send(tx, 403, String::new());
    }
    static TCP_DEVICE: std::sync::OnceLock<Arc<admission::Limits<String>>> =
        std::sync::OnceLock::new();
    static UDP_DEVICE: std::sync::OnceLock<Arc<admission::Limits<String>>> =
        std::sync::OnceLock::new();
    static CONTROL_DEVICE: std::sync::OnceLock<Arc<admission::Limits<String>>> =
        std::sync::OnceLock::new();
    static ROUTE_POOL: std::sync::OnceLock<Arc<Semaphore>> = std::sync::OnceLock::new();
    let limits = if path == CHECK {
        None
    } else if path == UDP {
        if s.relay_capacity.udp_device == 0 {
            None
        } else {
            Some(UDP_DEVICE.get_or_init(|| admission::Limits::new(s.relay_capacity.udp_device)))
        }
    } else if path == TCP {
        if s.relay_capacity.tcp_device == 0 {
            None
        } else {
            Some(TCP_DEVICE.get_or_init(|| admission::Limits::new(s.relay_capacity.tcp_device)))
        }
    } else if path == STATUS {
        Some(CONTROL_DEVICE.get_or_init(|| admission::Limits::new(2)))
    } else {
        None
    };
    let _device_slot = if let Some(limits) = limits {
        let Some(slot) = limits.acquire(id.clone()) else {
            diagnostic::event(format!(
                "WARN flow={flow} carrier={carrier} kind={kind} stage=admission outcome=device_capacity"
            ));
            let reply = capacity_response(&path, 429, s.relay_overload.growth_blocked());
            let _ = tx.send_response(reply, true);
            return;
        };
        Some(slot)
    } else {
        None
    };
    let _dns_fair = if path == DNS || path == DNS_TCP {
        let Some(guard) = dns_admission(&s, &id) else {
            let reply = capacity_response(&path, 429, s.relay_overload.growth_blocked());
            let _ = tx.send_response(reply, true);
            return;
        };
        Some(guard)
    } else {
        None
    };
    let pool = if path == CHECK {
        ROUTE_POOL.get_or_init(|| Arc::new(Semaphore::new(s.relay_capacity.domain_dns)))
    } else if path == UDP {
        &s.relay_udp_jobs
    } else if path == TCP {
        &s.relay_tcp_jobs
    } else if path == STATUS {
        &s.relay_control_jobs
    } else {
        &s.relay_jobs
    };
    let Ok(_slot) = pool.clone().try_acquire_owned() else {
        diagnostic::event(format!(
            "WARN flow={flow} kind={kind} stage=admission outcome=capacity available={}",
            pool.available_permits()
        ));
        let reply = capacity_response(&path, 503, s.relay_overload.growth_blocked());
        let _ = tx.send_response(reply, true);
        return;
    };
    let code = authorization(&s, &c, &id, false).await;
    if code != 200 {
        diagnostic::event(format!(
            "WARN flow={flow} kind={kind} stage=authorization http={code}"
        ));
        return send(tx, code, String::new());
    }
    let meter = if path == TCP || path == UDP {
        let Ok(m) = Meter::attach(&s, &id) else {
            return send(tx, 503, String::new());
        };
        if let Err(err) = m.take(0).await {
            return send(
                tx,
                if err.to_string() == "quota_exhausted" {
                    429
                } else {
                    503
                },
                String::new(),
            );
        }
        Some(m)
    } else {
        None
    };
    if (path == TCP || path == UDP) && s.relay_overload.blocked() {
        return send(tx, 503, String::new());
    }
    if path == STATUS {
        let wants_bind = req.headers().get("x-ml-h3").is_some_and(|h| h == "bind-v2");
        let version = req
            .headers()
            .get("x-ml-target")
            .and_then(|h| h.to_str().ok());
        let monitor = version == Some("monitor-v1");
        let stages = req.headers().get("x-ml-h3-stats").is_some_and(|v| v == "1");
        let v2 = version == Some("dns-list-v2");
        let quota_only = version == Some("quota-v1");
        let extended = quota_only || v2 || version == Some("dns-list-v1");
        if !matches!(
            timeout(Duration::from_secs(3), collect(req.into_body(), 0)).await,
            Ok(Ok(_))
        ) {
            return send(tx, 400, String::new());
        }
        if monitor {
            // 与业务授权取交集。关闭与无权限返回相同响应，不暴露开关状态。
            if !s.monitor_devices.contains(&id) {
                return send(tx, 403, String::new());
            }
            let counters = s.counters.clone();
            let Ok(Ok(mut data)) = timeout(
                Duration::from_millis(800),
                task_lifecycle::run_blocking(move || diagnostic::process_sample(&counters)),
            )
            .await
            else {
                return send(tx, 503, String::new());
            };
            let code = authorization(&s, &c, &id, false).await;
            if code != 200 {
                return send(tx, code, String::new());
            }
            data["tcp_sample_sent"] = s.counters.tcp_sent.load(Ordering::Relaxed).into();
            data["tcp_sample_retried"] = s.counters.tcp_retried.load(Ordering::Relaxed).into();
            data["h3_queued"] = s.counters.h3_queued.load(Ordering::Relaxed).into();
            data["h3_queued_bytes"] = s.counters.h3_queued_bytes.load(Ordering::Relaxed).into();
            data["h3_submitted"] = s.counters.h3_submitted.load(Ordering::Relaxed).into();
            data["h3_submitted_bytes"] =
                s.counters.h3_submitted_bytes.load(Ordering::Relaxed).into();
            if stages {
                data["handshake_v1"] = serde_json::json!({"h2":crate::handshake::H2.sample(),"h3":crate::handshake::H3.sample()});
                data["h3_up_v1"] = s.counters.h3_up.sample();
                data["h3_down_v1"] = s.counters.h3_down.sample();
            }
            data["h3_queue_full"] = s.counters.h3_queue_full.load(Ordering::Relaxed).into();
            if s.h3_active.load(Ordering::Acquire) {
                s.counters.request_paths.notify_one();
                if let Ok(cache) = s.counters.paths.try_lock()
                    && let Some((when, paths)) = cache.as_ref()
                    && when.elapsed() < Duration::from_secs(3)
                {
                    data["paths"] = paths.clone();
                    data["path_age_ms"] = (when.elapsed().as_millis() as u64).into();
                }
            }
            data["online_devices"] = vpn::Connection::online_devices().into();
            data["uptime_ms"] = (s.started.elapsed().as_millis() as u64).into();
            data["route_ech"] = s
                .policy
                .doh_ech
                .as_ref()
                .map_or("off", |d| d.last_handshake())
                .into();
            if let Ok(cache) = s.dns_cache.try_lock() {
                data["cache_probes"] = cache.probes.into();
                data["cache_hits"] = cache.hits.into();
            }
            data["uptime_seconds"] = s.started.elapsed().as_secs().into();
            data["up"] = s.counters.up.load(Ordering::Relaxed).into();
            data["down"] = s.counters.down.load(Ordering::Relaxed).into();
            data["tcp_active"] = s.counters.active[0].load(Ordering::Relaxed).into();
            data["udp_active"] = s.counters.active[1].load(Ordering::Relaxed).into();
            data["ats"] = s.ats_enabled.into();
            data["h3"] = s.h3_active.load(Ordering::Acquire).into();
            data["pressure"] = s.relay_overload.blocked().into();
            data["growth_blocked"] = s.relay_overload.growth_blocked().into();
            data["udp"] = s.relay_udp_enabled.into();
            data["dns"] = s.policy.dns_enabled.into();
            return send(tx, 200, data.to_string());
        }
        let resolvers: Vec<_> = s
            .policy
            .relay_dns_resolvers
            .iter()
            .copied()
            .filter(|ip| allowed_resolver(&s.policy, *ip))
            .collect();
        let primary = resolvers.first().copied().unwrap_or(SYSTEM_RESOLVER);
        if !extended {
            return send(
                tx,
                200,
                serde_json::json!({"dns":primary.to_string()}).to_string(),
            );
        }
        let shared = s.clone();
        let device = id.clone();
        let (remaining, quotas) = match timeout(
            Duration::from_secs(2),
            task_lifecycle::run_blocking(move || {
                let db = shared.db.lock().map_err(|_| anyhow::anyhow!("db_lock"))?;
                Ok::<_, anyhow::Error>((
                    db::remaining(&db, &device)?,
                    db::quota_view(&db, &format!("device:{device}"))?,
                ))
            }),
        )
        .await
        {
            Ok(Ok(Ok(n))) => n,
            Ok(Ok(Err(e)))
                if matches!(
                    e.downcast_ref::<rusqlite::Error>(),
                    Some(rusqlite::Error::QueryReturnedNoRows)
                ) =>
            {
                c.mark_closed();
                return send(tx, 403, String::new());
            }
            _ => return send(tx, 503, String::new()),
        };
        if quota_only {
            return send(
                tx,
                200,
                serde_json::json!({"quotas":quotas,"auth_remaining_seconds":remaining}).to_string(),
            );
        }
        let ipv6 = s.relay_ipv6_enabled && egress::refresh_ipv6().await;
        // Advertise only the effective configured resolver set.
        let mut status = serde_json::json!({"dns": primary.to_string(), "tcp_transform":ppl::VERSION, "dns_transport":"dot-strict-v1", "dns_transport_v2":"doh-dot-v1", "dns_plan":"v3", "dns_configured":!resolvers.is_empty(), "dns_fallback":if s.policy.dns_system_fallback {"system-v1"} else {"off"}, "auth_remaining_seconds":remaining, "egress_ipv4_probe":"", "carrier_reauth":"v1", "pool_growth_allowed":!s.relay_overload.growth_blocked(),  "ipv6_tcp":if ipv6 {"v1"} else {"off"}, "udp_relay":if s.relay_udp_enabled {ppl::VERSION} else {"off"}, "direct_check":"v1", "tcp_fqdn":if s.policy.dns_enabled {"v1"} else {"off"}, "udp_fqdn":if s.relay_udp_enabled && s.policy.dns_enabled {"v1"} else {"off"}, "resolvers": resolvers.iter().map(ToString::to_string).collect::<Vec<_>>()});
        status["quotas"] = quotas;
        status["h3_udp"] = serde_json::json!(if s.h3_failed.load(Ordering::Acquire) {
            "error"
        } else if s.h3_active.load(Ordering::Acquire) && s.relay_udp_enabled {
            "connect-udp-v2"
        } else {
            "off"
        });
        if wants_bind && status["h3_udp"] == "connect-udp-v2" {
            let Some(token) = crate::h3_flow::prepare(&c, &id) else {
                return send(tx, 503, String::new());
            };
            status["h3_binding"] = serde_json::Value::String(token);
        }
        if v2 {
            status["direct_policy_rules"] = serde_json::json!(s.policy.direct_policy_rules());
        }
        return send(tx, 200, status.to_string());
    }
    if path == DNS || path == DNS_TCP {
        let target = req
            .headers()
            .get("x-ml-target")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let planned = target.starts_with("dns-v3|");
        let resolver = if planned {
            SYSTEM_RESOLVER
        } else if target.is_empty() {
            s.policy
                .relay_dns_resolvers
                .first()
                .copied()
                .unwrap_or(SYSTEM_RESOLVER)
        } else {
            match target.parse::<Ipv4Addr>() {
                Ok(ip) => ip,
                Err(_) => return send(tx, 400, String::new()),
            }
        };
        if !planned && !allowed_resolver(&s.policy, resolver) {
            return send(tx, 403, String::new());
        }
        let allow_system = req
            .headers()
            .get("x-ml-dns-fallback")
            .and_then(|h| h.to_str().ok())
            == Some("system-v1");
        let Ok(Ok(data)) = timeout(
            Duration::from_secs(3),
            collect(req.into_body(), if path == DNS_TCP { 4096 } else { 1232 }),
        )
        .await
        else {
            return send(tx, 400, String::new());
        };
        let result = timeout(Duration::from_secs(6), async {
            if planned {
                planned_dns(&s, &id, &data, &target, path == DNS_TCP, allow_system).await
            } else {
                dns_with_mode(&s, &c, &id, &data, resolver, path == DNS_TCP, allow_system)
                    .await
                    .map(|(b, t)| {
                        (
                            b,
                            if t == "system" {
                                SYSTEM_RESOLVER
                            } else {
                                resolver
                            },
                            t,
                        )
                    })
            }
        })
        .await;
        let (reply, winner, transport) = match result {
            Ok(Ok(result)) => result,
            Ok(Err(e)) => {
                diagnostic::event(format!(
                    "WARN flow={flow} kind={kind} stage=resolve reason={} ms={}",
                    diagnostic::reason(&e),
                    started.elapsed().as_millis()
                ));
                let code = match e.to_string().as_str() {
                    "dns_type" => 4,
                    "dns_header" | "dns_name" | "dns_label" | "dns_question" | "dns_sections"
                    | "dns_plan" => 1,
                    "dns_policy"
                    | "dns_answer_policy"
                    | "dns_alias_policy"
                    | "dns_client_resolver_unsupported" => 5,
                    _ => 2,
                };
                (dns_error(&data, code), SYSTEM_RESOLVER, "error")
            }
            Err(_) => {
                diagnostic::event(format!(
                    "WARN flow={flow} kind={kind} stage=resolve reason=timeout"
                ));
                (dns_error(&data, 2), SYSTEM_RESOLVER, "error")
            }
        };
        diagnostic::event(format!(
            "INFO flow={flow} kind={kind} stage=resolve rcode={} bytes={} ms={}",
            reply[3] & 15,
            reply.len(),
            started.elapsed().as_millis()
        ));
        let code = authorization(&s, &c, &id, false).await;
        if code != 200 {
            diagnostic::event(format!(
                "WARN flow={flow} kind={kind} stage=authorization http={code}"
            ));
            return send(tx, code, String::new());
        }
        let mut head = response(200);
        head.headers_mut().insert(
            "content-type",
            http::HeaderValue::from_static("application/dns-message"),
        );
        head.headers_mut().insert(
            "x-ml-dns-resolver",
            http::HeaderValue::from_str(&winner.to_string()).expect("IPv4 header"),
        );
        head.headers_mut().insert(
            "x-ml-dns-transport",
            http::HeaderValue::from_static(transport),
        );
        head.headers_mut().insert(
            "x-ml-dns-mode",
            http::HeaderValue::from_static(if transport == "system" {
                "system"
            } else if transport == "error" {
                "error"
            } else {
                "encrypted"
            }),
        );
        if transport == "system" {
            diagnostic::event(format!(
                "WARN flow={flow} kind={kind} stage=dns_privacy reason=vps_system_resolver"
            ));
        }
        if let Ok(mut stream) = tx.send_response(head, false)
            && write_h2(&mut stream, Bytes::from(reply)).await.is_ok()
        {
            let _ = stream.send_data(Bytes::new(), true);
        }
        return;
    }
    // Both peers explicitly agree on the new budget contract before relay traffic.
    if req.headers().get_all("x-ml-transform").iter().count() != 1
        || req
            .headers()
            .get("x-ml-transform")
            .and_then(|v| v.to_str().ok())
            != Some(ppl::VERSION)
        || req.headers().get_all("x-ml-ppl").iter().count() != 1
    {
        return send(tx, 400, String::new());
    }
    let ppl_enabled = match req.headers().get("x-ml-ppl").and_then(|v| v.to_str().ok()) {
        Some("on") => s.ppl_enabled,
        Some("off") => false,
        _ => return send(tx, 400, String::new()),
    };
    // No legacy data framing or silent fallback. DNS/status remain independent.
    if req.headers().contains_key("x-ml-xor")
        || req.headers().contains_key("x-ml-target")
        || req.headers().get_all("x-ml-meta").iter().count() != 1
    {
        return send(tx, 400, String::new());
    }
    let Some(meta) = req.headers().get("x-ml-meta").and_then(|v| v.to_str().ok()) else {
        return send(tx, 400, String::new());
    };
    let (target, key) = match ppl::open_target(meta, &id) {
        Ok(v) => v,
        Err(e) => {
            return send(
                tx,
                if e.to_string() == "metadata_padding_capacity" {
                    429
                } else {
                    400
                },
                String::new(),
            );
        }
    };
    if path == TCP && !s.allow_tcp_25 {
        let port = match &target {
            ppl::UdpTarget::Ip(addr) => addr.port(),
            ppl::UdpTarget::Domain { port, .. } => *port,
        };
        if port == 25 {
            return send(tx, 403, String::new());
        }
    }
    let protocol = if path == UDP { "udp" } else { "tcp" };
    let dest = {
        match target {
            ppl::UdpTarget::Ip(ip) => {
                if path != CHECK && !s.policy.permits(None, ip.ip(), ip.port(), protocol) {
                    return send(tx, 403, String::new());
                }
                ip
            }
            ppl::UdpTarget::Domain {
                host,
                port,
                ip,
                resolver,
            } => {
                // Bound concurrent DNS work with the existing DNS job pool, not a new unbounded task.
                if !target_allowed(&s.policy, ip, port)
                    || s.policy.blocked(&host, port)
                    || (path != CHECK
                        && ip.is_ipv6()
                        && !(s.relay_ipv6_enabled && egress::ipv6_ready()))
                {
                    return send(tx, 403, String::new());
                }
                // The configured DNS limits reserve room for ordinary DNS and non-UDP
                // validation, so fresh DNS/TCP work
                // cannot be starved by bursts of UDP opens. All permits release by RAII.
                static DOMAIN_DNS: std::sync::OnceLock<Arc<Semaphore>> = std::sync::OnceLock::new();
                static UDP_DOMAIN_DNS: std::sync::OnceLock<Arc<Semaphore>> =
                    std::sync::OnceLock::new();
                let _udp_dns_slot = if path == UDP {
                    let Ok(permit) = UDP_DOMAIN_DNS
                        .get_or_init(|| Arc::new(Semaphore::new(s.relay_capacity.udp_domain_dns)))
                        .clone()
                        .try_acquire_owned()
                    else {
                        return send(tx, 503, String::new());
                    };
                    Some(permit)
                } else {
                    None
                };
                let Ok(_domain_dns_slot) = DOMAIN_DNS
                    .get_or_init(|| Arc::new(Semaphore::new(s.relay_capacity.domain_dns)))
                    .clone()
                    .try_acquire_owned()
                else {
                    return send(tx, 503, String::new());
                };
                let Some(_fair) = dns_admission(&s, &id) else {
                    return send(tx, 429, String::new());
                };
                let Ok(_dns_slot) = s.relay_jobs.clone().try_acquire_owned() else {
                    return send(tx, 503, String::new());
                };
                match timeout(
                    Duration::from_secs(5),
                    validate_relay_domain(&s, &c, &id, &host, port, ip, resolver),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        diagnostic::event(format!(
                            "WARN flow={flow} carrier={carrier} kind={kind} stage=fqdn_validate outcome=rejected reason={} ms={}",
                            diagnostic::reason(&e),
                            started.elapsed().as_millis()
                        ));
                        return send(
                            tx,
                            if e.to_string() == "udp_dns_pin_mismatch" {
                                422
                            } else {
                                403
                            },
                            String::new(),
                        );
                    }
                    Err(_) => {
                        diagnostic::event(format!(
                            "WARN flow={flow} carrier={carrier} kind={kind} stage=fqdn_validate outcome=rejected reason=timeout ms={}",
                            started.elapsed().as_millis()
                        ));
                        return send(tx, 503, String::new());
                    }
                }
                let code = authorization(&s, &c, &id, false).await;
                if code != 200 {
                    return send(tx, code, String::new());
                }
                if path != CHECK && !s.policy.permits(Some(&host), ip, port, protocol) {
                    return send(tx, 403, String::new());
                }
                SocketAddr::new(ip, port)
            }
        }
    };
    if matches!(dest,SocketAddr::V6(v) if v.scope_id()!=0)
        || (path != CHECK && dest.is_ipv6() && !(s.relay_ipv6_enabled && egress::ipv6_ready()))
        || !target_allowed(&s.policy, dest.ip(), dest.port())
    {
        diagnostic::event(format!(
            "INFO flow={flow} kind={kind} stage=route outcome=blocked"
        ));
        return send(tx, 403, String::new());
    }
    if !not_local(dest.ip()) {
        return send(tx, 403, String::new());
    }
    if path == CHECK {
        // The request authenticates before body read; metadata is subject to the same
        // allowlist, DNS pin and local-address protections as relay. Never connect out.
        if !matches!(
            timeout(Duration::from_secs(2), collect(req.into_body(), 0)).await,
            Ok(Ok(_))
        ) {
            return send(tx, 400, String::new());
        }
        let code = authorization(&s, &c, &id, false).await;
        if code != 200 {
            return send(tx, code, String::new());
        }
        return send(tx, 204, String::new());
    }
    if path == UDP {
        if udp_reflection_port(dest.port()) {
            return send(tx, 403, String::new());
        }
        if req.headers().get_all("x-ml-udp-feedback").iter().count() > 1 {
            return send(tx, 400, String::new());
        }
        let feedback = req
            .headers()
            .get("x-ml-udp-feedback")
            .and_then(|v| v.to_str().ok())
            == Some("v1");
        let binding = if h3_open {
            if req.headers().get_all("x-ml-bind").iter().count() != 1 {
                return send(tx, 400, String::new());
            }
            let Some(n) = req.headers().get("x-ml-bind").and_then(|v| v.to_str().ok()) else {
                return send(tx, 400, String::new());
            };
            Some(n.to_owned())
        } else {
            None
        };
        return serve_udp(
            meter,
            s,
            c,
            id,
            flow,
            dest,
            key,
            req.into_body(),
            tx,
            ppl_enabled,
            feedback,
            binding,
        )
        .await;
    }
    let socket = match timeout(Duration::from_secs(10), TcpStream::connect(dest)).await {
        Ok(Ok(socket)) => socket,
        Ok(Err(e)) => {
            diagnostic::event(format!(
                "WARN flow={flow} kind=tcp stage=target_connect reason={:?} os={:?} ms={}",
                e.kind(),
                e.raw_os_error(),
                started.elapsed().as_millis()
            ));
            return send(tx, 502, String::new());
        }
        Err(_) => {
            diagnostic::event(format!(
                "WARN flow={flow} kind=tcp stage=target_connect reason=timeout ms={}",
                started.elapsed().as_millis()
            ));
            return send(tx, 502, String::new());
        }
    };
    let code = authorization(&s, &c, &id, false).await;
    if code != 200 {
        diagnostic::event(format!(
            "WARN flow={flow} kind={kind} stage=authorization http={code}"
        ));
        return send(tx, code, String::new());
    }
    let _ = socket.set_nodelay(true);
    diagnostic::event(format!(
        "INFO flow={flow} carrier={carrier} kind=tcp stage=connected ms={}",
        started.elapsed().as_millis()
    ));
    let mut resp = response(200);
    if let Ok(value) = http::HeaderValue::from_str(&flow.to_string()) {
        resp.headers_mut().insert("x-ml-flow", value);
    }
    resp.headers_mut().insert(
        "x-ml-transform",
        http::HeaderValue::from_static(ppl::VERSION),
    );
    resp.headers_mut().insert(
        "x-ml-ppl",
        http::HeaderValue::from_static(if ppl_enabled { "on" } else { "off" }),
    );
    let Ok(mut out) = tx.send_response(resp, false) else {
        return;
    };
    let (rd, wr) = socket.into_split();
    let mut activity = Activity::for_relay(s.ats_enabled, ppl_enabled, c.send_gate.clone());
    activity.meter = meter;
    activity.measured = diagnostic::SessionCount::start(&s, 0);
    let result = tokio::select! {
        result=async { tokio::try_join!(upload(&s.policy,dest,req.into_body(),wr,&key,&activity),download(rd,&mut out,&key,&activity)) } => match result {
            Ok(_)=>"closed".to_owned(),
            Err(e)=>{
                let stage=match e.to_string().as_str(){"frame_size"|"frame_padding_budget"|"frame_truncated_header"|"frame_truncated_body"|"frame_h2_read"|"frame_release_capacity"|"h2_upload_read"|"target_write_timeout"|"target_write"|"h2_release_capacity"|"target_shutdown"|"target_read"|"h2_download_write"|"h2_download_end"=>e.to_string(),_=>"tcp".into()};
                format!("error stage={stage} reason={}",diagnostic::reason(&e))
            },
        },
        reason=watch(s.clone(),c,id,&activity,flow)=>reason.to_owned(),
    };
    if result != "closed" {
        out.send_reset(h2::Reason::CANCEL);
    }
    diagnostic::event(format!(
        "INFO flow={flow} carrier={carrier} kind=tcp outcome={result} duration_ms={} up={} down={} h2_waits={} h2_wait_ms={} h2_large_sends={} h2_gate_waits={} h2_gate_wait_ms={} h2_credit_ns={} h2_gate_ns={} frame_up={} frame_down={} frames_up={} frames_down={} batches_down={} max_batch_frames={}",
        activity.start.elapsed().as_millis(),
        activity.up.load(Ordering::Relaxed),
        activity.down.load(Ordering::Relaxed),
        activity.waits.load(Ordering::Relaxed),
        activity.credit_ns.load(Ordering::Relaxed) / 1_000_000,
        activity.h2_large_sends.load(Ordering::Relaxed),
        activity.h2_gate_waits.load(Ordering::Relaxed),
        activity.gate_ns.load(Ordering::Relaxed) / 1_000_000,
        activity.credit_ns.load(Ordering::Relaxed),
        activity.gate_ns.load(Ordering::Relaxed),
        activity.frame_up.load(Ordering::Relaxed),
        activity.frame_down.load(Ordering::Relaxed),
        activity.frames_up.load(Ordering::Relaxed),
        activity.frames_down.load(Ordering::Relaxed),
        activity.batches_down.load(Ordering::Relaxed),
        activity.max_batch_frames.load(Ordering::Relaxed)
    ));
}
// Ordered H2 inner frames; UDP datagram boundaries preserved, no direct fallback.
const UDP_MAX: usize = ppl::UDP_MAX;
const UDP_IDLE_SECONDS: u64 = 60;
// Only the aggregate emergency guard is automatic. Normal traffic uses explicit quotas.

#[derive(Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[derive(Default)]
pub(crate) struct UdpLimits {
    pub flow_mbps: u32,
    pub device_mbps: u32,
    pub target_mbps: u32,
    pub global_mbps: u32,
    pub flow_pps: u64,
    pub device_pps: u64,
    pub target_pps: u64,
    pub global_pps: u64,
}
impl UdpLimits {
    pub(crate) fn check(self) -> Result<()> {
        ensure!(
            [
                self.flow_mbps,
                self.device_mbps,
                self.target_mbps,
                self.global_mbps
            ]
            .iter()
            .all(|v| *v <= 100_000),
            "udp limit Mbps range 0..100000"
        );
        // Zero disables the corresponding business quota.
        ensure!(
            self.flow_pps <= 100_000
                && self.device_pps <= 150_000
                && self.target_pps <= 100_000
                && self.global_pps <= 300_000,
            "udp PPS limits out of range"
        );
        Ok(())
    }
    fn bps(mbps: u32) -> u64 {
        u64::from(mbps) * 125_000
    }
    fn effective(mut self, emergency: u64) -> Self {
        if emergency != 0 {
            self.global_pps = if self.global_pps == 0 {
                emergency
            } else {
                self.global_pps.min(emergency)
            };
        }
        self
    }
    fn device(self) -> bool {
        self.device_pps != 0 || self.device_mbps != 0
    }
    fn target(self) -> bool {
        self.target_pps != 0 || self.target_mbps != 0
    }
    fn global(self) -> bool {
        self.global_pps != 0 || self.global_mbps != 0
    }
    fn flow(self) -> bool {
        self.flow_pps != 0 || self.flow_mbps != 0
    }
}
// Selected high-risk UDP reflection service ports are denied for generic relay, not
// for internal encrypted DNS. QUIC (443) and DoQ (853) remain supported.
fn udp_reflection_port(port: u16) -> bool {
    matches!(
        port,
        7 | 9
            | 17
            | 19
            | 111
            | 123
            | 137
            | 138
            | 161
            | 162
            | 389
            | 1434
            | 1900
            | 3702
            | 5353
            | 5355
            | 11211
    )
}
// Bounded token buckets shared across carriers. Keep idle entries to prevent
// immediate reconnect from resetting the burst budget. Count empty datagrams.
struct PacketBudget {
    packets: f64,
    bytes: f64,
    last: Instant,
}
impl PacketBudget {
    // At most 100ms of packet credit (at least two for low nonzero rates).
    // A pressure downgrade clamps accumulated credits before another admission.
    fn packet_burst(pps: u64) -> u64 {
        pps.min((pps / 10).clamp(2, 30_000))
    }
    fn new(now: Instant, pps: u64, bps: u64) -> Self {
        Self {
            packets: if pps == 0 {
                f64::INFINITY
            } else {
                Self::packet_burst(pps) as f64
            },
            bytes: if bps == 0 { f64::INFINITY } else { bps as f64 },
            last: now,
        }
    }
    fn refill(&mut self, now: Instant, pps: u64, bps: u64) {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = self.last.max(now);
        self.packets = if pps == 0 {
            f64::INFINITY
        } else {
            (self.packets + dt * pps as f64).min(Self::packet_burst(pps) as f64)
        };
        self.bytes = if bps == 0 {
            f64::INFINITY
        } else {
            (self.bytes + dt * bps as f64).min(bps as f64)
        };
    }
    fn allows(&self, n: usize) -> bool {
        self.packets >= 1.0 && self.bytes >= (n + 48) as f64
    }
    fn charge(&mut self, n: usize) {
        self.packets -= 1.0;
        self.bytes -= (n + 48) as f64;
    }
}
// Global PPS is exact across all shards. The default (no global byte cap) uses a
// single CAS word with millipacket credits and a monotonic millisecond timestamp.
// 25 bits hold up to 30,000,000 millipackets (300k PPS * 100ms); 39 time bits
// cover about 17 years. Manual byte caps retain a short joint budget mutex.
const GLOBAL_CREDIT_BITS: u32 = 25;
const GLOBAL_CREDIT_MASK: u64 = (1u64 << GLOBAL_CREDIT_BITS) - 1;
struct AtomicPps {
    born: Instant,
    word: AtomicU64,
}
impl AtomicPps {
    fn new(now: Instant, pps: u64) -> Self {
        Self {
            born: now,
            word: AtomicU64::new(PacketBudget::packet_burst(pps) * 1000),
        }
    }
    fn time(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.born)
            .as_millis()
            .min((u64::MAX >> GLOBAL_CREDIT_BITS) as u128) as u64
    }
    fn refill(word: u64, ms: u64, pps: u64) -> (u64, u64) {
        let last = word >> GLOBAL_CREDIT_BITS;
        let stamp = ms.max(last);
        let credit = (word & GLOBAL_CREDIT_MASK)
            .saturating_add(stamp.saturating_sub(last).saturating_mul(pps))
            .min(PacketBudget::packet_burst(pps) * 1000);
        (stamp, credit)
    }
    fn check(&self, charge: bool, refresh: &impl Fn() -> (Instant, UdpLimits)) -> bool {
        let mut word = self.word.load(Ordering::Relaxed);
        for _ in 0..32 {
            let (now, l) = refresh();
            if l.global_pps == 0 {
                return true;
            }
            let (stamp, credit) = Self::refill(word, self.time(now), l.global_pps);
            let allowed = credit >= 1000;
            // A cold-key check does not consume credit. Clamp after a downgrade
            // even when rejected so old burst credit cannot accumulate unchecked.
            let next =
                (stamp << GLOBAL_CREDIT_BITS) | (credit - if charge && allowed { 1000 } else { 0 });
            match self
                .word
                .compare_exchange_weak(word, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return allowed,
                Err(v) => {
                    word = v;
                    std::hint::spin_loop();
                }
            }
        }
        false // bounded contention; safe refusal, never exceed the aggregate cap
    }
}
enum GlobalBudget {
    Pps(AtomicPps),
    Joint(Mutex<PacketBudget>),
}
impl GlobalBudget {
    fn new(now: Instant, l: UdpLimits) -> Self {
        if l.global_mbps == 0 {
            Self::Pps(AtomicPps::new(now, l.global_pps))
        } else {
            Self::Joint(Mutex::new(PacketBudget::new(
                now,
                l.global_pps,
                UdpLimits::bps(l.global_mbps),
            )))
        }
    }
    fn check(&self, n: usize, charge: bool, refresh: &impl Fn() -> (Instant, UdpLimits)) -> bool {
        match self {
            Self::Pps(p) => p.check(charge, refresh),
            Self::Joint(m) => {
                let Ok(mut g) = m.lock() else {
                    return false;
                };
                let (now, l) = refresh();
                g.refill(now, l.global_pps, UdpLimits::bps(l.global_mbps));
                if !g.allows(n) {
                    return false;
                }
                if charge {
                    g.charge(n);
                }
                true
            }
        }
    }
}
const UDP_SHARDS: usize = 16;
struct BudgetShard<K> {
    entries: HashMap<K, PacketBudget>,
    last_sweep: Option<Instant>,
}
impl<K: std::hash::Hash + Eq> BudgetShard<K> {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            last_sweep: None,
        }
    }
    fn get(&mut self, key: K, now: Instant, pps: u64, bps: u64) -> Option<&mut PacketBudget> {
        if !self.entries.contains_key(&key) {
            if self.entries.len() >= 4096 / UDP_SHARDS
                && self.last_sweep.is_none_or(|last| {
                    now.saturating_duration_since(last) >= Duration::from_secs(1)
                })
            {
                self.last_sweep = Some(now);
                self.entries
                    .retain(|_, b| now.saturating_duration_since(b.last) < Duration::from_secs(60));
            }
            if self.entries.len() >= 4096 / UDP_SHARDS {
                return None;
            }
        }
        Some(
            self.entries
                .entry(key)
                .or_insert_with(|| PacketBudget::new(now, pps, bps)),
        )
    }
}
struct UdpBudgets {
    global: GlobalBudget,
    devices: [Mutex<BudgetShard<String>>; UDP_SHARDS],
    targets: [Mutex<BudgetShard<IpAddr>>; UDP_SHARDS],
    hash: std::collections::hash_map::RandomState,
}
impl UdpBudgets {
    fn new(now: Instant, limits: UdpLimits) -> Self {
        let l = limits;
        Self {
            global: GlobalBudget::new(now, l),
            devices: std::array::from_fn(|_| Mutex::new(BudgetShard::new())),
            targets: std::array::from_fn(|_| Mutex::new(BudgetShard::new())),
            hash: std::collections::hash_map::RandomState::new(),
        }
    }
    fn shard<K: std::hash::Hash + ?Sized>(&self, k: &K) -> usize {
        use std::hash::BuildHasher;
        self.hash.hash_one(k) as usize % UDP_SHARDS
    }
    fn allow_with(
        &self,
        id: &str,
        ip: IpAddr,
        n: usize,
        now: Instant,
        l: UdpLimits,
        refresh: impl Fn() -> (Instant, UdpLimits),
        flow: Option<&mut PacketBudget>,
    ) -> bool {
        // Lock only configured dimensions, always device before target.
        let available = || !l.global() || self.global.check(n, false, &refresh);
        let mut devices;
        let mut targets;
        let device = if l.device() {
            let Ok(guard) = self.devices[self.shard(id)].lock() else {
                return false;
            };
            devices = guard;
            if !devices.entries.contains_key(id)
                && (!available()
                    || devices
                        .get(
                            id.to_owned(),
                            now,
                            l.device_pps,
                            UdpLimits::bps(l.device_mbps),
                        )
                        .is_none())
            {
                return false;
            }
            let Some(d) = devices.entries.get_mut(id) else {
                return false;
            };
            d.refill(refresh().0, l.device_pps, UdpLimits::bps(l.device_mbps));
            if !d.allows(n) {
                return false;
            }
            Some(d)
        } else {
            None
        };
        let target = if l.target() {
            let Ok(guard) = self.targets[self.shard(&ip)].lock() else {
                return false;
            };
            targets = guard;
            if !targets.entries.contains_key(&ip) && !available() {
                return false;
            }
            let Some(t) = targets.get(ip, now, l.target_pps, UdpLimits::bps(l.target_mbps)) else {
                return false;
            };
            t.refill(refresh().0, l.target_pps, UdpLimits::bps(l.target_mbps));
            if !t.allows(n) {
                return false;
            }
            Some(t)
        } else {
            None
        };
        if refresh().1.global() && !self.global.check(n, true, &refresh) {
            return false;
        }
        if let Some(f) = flow {
            f.charge(n);
        }
        if let Some(d) = device {
            d.charge(n);
        }
        if let Some(t) = target {
            t.charge(n);
        }
        true
    }
}
pub(crate) struct UdpBudgetPair {
    limits: UdpLimits,
    up: UdpBudgets,
    down: UdpBudgets,
    born: Instant,
    sample: AtomicU64,
    observed: [AtomicU64; 2],
}
impl UdpBudgetPair {
    pub(crate) fn new(limits: UdpLimits) -> Self {
        let now = Instant::now();
        Self {
            limits,
            up: UdpBudgets::new(now, limits),
            down: UdpBudgets::new(now, limits),
            born: now,
            sample: AtomicU64::new(0),
            observed: Default::default(),
        }
    }
    // One writer (the existing host sampler). Count only during the first high
    // interval. An expired sample cannot impose a permanent quota.
    pub(crate) fn measure(&self, enabled: bool) -> u64 {
        let count = self
            .observed
            .iter()
            .map(|v| v.swap(0, Ordering::Relaxed))
            .max()
            .unwrap_or(0);
        self.sample
            .store(if enabled { 1 << 63 } else { 0 }, Ordering::Release);
        count
    }
    pub(crate) fn publish(&self, pps: u64, now: Instant) {
        let seconds = now
            .saturating_duration_since(self.born)
            .as_secs()
            .min(0x7fffffff);
        self.sample.store(
            (seconds << 32) | pps.min(u32::MAX as u64),
            Ordering::Release,
        );
    }
    fn emergency(&self, now: Instant) -> u64 {
        let v = self.sample.load(Ordering::Acquire);
        if now
            .saturating_duration_since(self.born)
            .as_secs()
            .saturating_sub(v >> 32)
            > 8
        {
            0
        } else {
            v & 0xffffffff
        }
    }
    fn effective(&self, now: Instant) -> UdpLimits {
        self.limits.effective(self.emergency(now))
    }
    pub(crate) fn status(&self) -> serde_json::Value {
        let guard = self.emergency(Instant::now());
        let l = self.limits.effective(guard);
        serde_json::json!({"emergency":guard!=0,"pressure_pps":guard,"flow_pps":l.flow_pps,"device_pps":l.device_pps,"target_pps":l.target_pps,"global_pps":l.global_pps,
            "flow_mbps":l.flow_mbps,"device_mbps":l.device_mbps,"target_mbps":l.target_mbps,"global_mbps":l.global_mbps})
    }
    fn allow(&self, id: &str, ip: IpAddr, n: usize, down: bool, flow: &mut PacketBudget) -> bool {
        // A healthy unconfigured path does not touch clocks, maps or shared credits.
        let limits = self.limits;
        let sample = self.sample.load(Ordering::Acquire);
        if sample >> 63 != 0 {
            self.observed[down as usize].fetch_add(1, Ordering::Relaxed);
        }
        if !limits.flow()
            && !limits.device()
            && !limits.target()
            && !limits.global()
            && sample & 0xffffffff == 0
        {
            return true;
        }
        let now = Instant::now();
        let l = self.effective(now);
        let local = if l.flow() {
            flow.refill(now, l.flow_pps, UdpLimits::bps(l.flow_mbps));
            if !flow.allows(n) {
                return false;
            }
            Some(flow)
        } else {
            None
        };
        let state = if down { &self.down } else { &self.up };
        state.allow_with(
            id,
            ip,
            n,
            now,
            l,
            || {
                let now = Instant::now();
                (now, self.effective(now))
            },
            local,
        )
    }
}
struct UdpIdentity {
    id: String,
    ip: IpAddr,
    shared: Arc<UdpBudgetPair>,
}
impl UdpIdentity {
    fn new(id: String, ip: IpAddr, shared: Arc<UdpBudgetPair>) -> Self {
        Self { id, ip, shared }
    }
    fn flow_bps(&self) -> u64 {
        UdpLimits::bps(self.shared.limits.flow_mbps)
    }
    fn flow_pps(&self) -> u64 {
        self.shared.effective(Instant::now()).flow_pps
    }
    fn allow(&self, n: usize, down: bool, b: &mut PacketBudget) -> bool {
        self.shared.allow(&self.id, self.ip, n, down, b)
    }
}
// Reject interface-owned addresses, including public IPv4 and IPv6.
fn not_local(ip: IpAddr) -> bool {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        static REPORTED: std::sync::Once = std::sync::Once::new();
        REPORTED.call_once(|| {
            diagnostic::event(
                "WARN stage=egress_interface_check reason=getifaddrs_unavailable action=deny"
                    .into(),
            )
        });
        return false;
    }
    let mut allowed = true;
    unsafe {
        let mut p = head;
        while let Some(entry) = p.as_ref() {
            if let Some(a) = entry.ifa_addr.as_ref() {
                let local = match a.sa_family as i32 {
                    libc::AF_INET => Some(IpAddr::V4(Ipv4Addr::from(
                        (*entry.ifa_addr.cast::<libc::sockaddr_in>())
                            .sin_addr
                            .s_addr
                            .to_ne_bytes(),
                    ))),
                    libc::AF_INET6 => Some(IpAddr::V6(std::net::Ipv6Addr::from(
                        (*entry.ifa_addr.cast::<libc::sockaddr_in6>())
                            .sin6_addr
                            .s6_addr,
                    ))),
                    _ => None,
                };
                if local.is_some_and(|v| v.to_canonical() == ip.to_canonical()) {
                    allowed = false;
                    break;
                }
            }
            p = entry.ifa_next;
        }
        libc::freeifaddrs(head);
    }
    allowed
}

async fn udp_upload(
    input: h2::RecvStream,
    socket: &UdpSocket,
    key: &[u8],
    activity: &Activity,
) -> Result<()> {
    let mut reader = ppl::Reader::new(input, key, false, UDP_MAX, activity.ppl_enabled);
    let mut scheduler = ats::Scheduler::new(activity.ats_enabled);
    let mut pending = Vec::new();
    let mut budget = PacketBudget::new(
        Instant::now(),
        activity
            .udp_identity
            .as_ref()
            .map_or(0, UdpIdentity::flow_pps),
        activity
            .udp_identity
            .as_ref()
            .map_or(0, UdpIdentity::flow_bps),
    );
    while let Some((expected, pad)) = reader.header().await? {
        // A complete datagram in one H2 chunk can be sent directly. Copy only fragmented datagrams.
        let first = if expected == 0 {
            Bytes::new()
        } else {
            reader.required(expected).await?
        };
        let payload: &[u8] = if first.len() == expected {
            &first
        } else {
            pending.clear();
            pending.extend_from_slice(&first);
            while pending.len() < expected {
                let part = reader.required(expected - pending.len()).await?;
                pending.extend_from_slice(&part);
            }
            &pending
        };
        reader.skip(pad).await?;
        activity
            .frame_up
            .fetch_add((4 + pad) as u64, Ordering::Relaxed);
        activity.frames_up.fetch_add(1, Ordering::Relaxed);
        if policy::rtc_packet(payload) {
            activity.udp_policy_drop.fetch_add(1, Ordering::Relaxed);
            scheduler.progress(expected.max(1)).await;
            continue;
        }
        if !activity.udp_allow(expected, false, &mut budget) {
            activity.udp_congested(false);
            activity.udp_budget_waits.fetch_add(1, Ordering::Relaxed);
            // One short wait, never queue unbounded datagrams or retry after send.
            // Not reading the next frame also applies H2 upload backpressure.
            tokio::time::sleep(Duration::from_millis(2)).await;
            if !activity.udp_allow(expected, false, &mut budget) {
                activity.udp_drop();
                scheduler.progress(expected.max(1)).await;
                continue;
            }
            activity
                .udp_budget_recovered
                .fetch_add(1, Ordering::Relaxed);
        }
        activity.charge(expected).await?;
        // Avoid arming a timer for an immediately writable socket.
        let result = match socket.try_send(payload) {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                activity.udp_socket_busy.fetch_add(1, Ordering::Relaxed);
                timeout(Duration::from_millis(50), socket.send(payload)).await
            }
            sent => Ok(sent),
        };
        match result {
            Ok(Ok(n)) => ensure!(n == expected, "udp_partial"),
            Err(_) => {
                activity.udp_congested(false);
                activity.udp_send_drop.fetch_add(1, Ordering::Relaxed);
                scheduler.progress(expected.max(1)).await;
                continue;
            }
            Ok(Err(e)) if e.raw_os_error() == Some(libc::EMSGSIZE) => {
                activity.udp_oversize.fetch_add(1, Ordering::Relaxed);
                scheduler.progress(expected.max(1)).await;
                continue;
            }
            Ok(Err(e)) => return Err(e).context("udp_send"),
        }
        activity.udp_sent();
        activity.up.fetch_add(expected as u64, Ordering::Relaxed);
        if let Some(c) = &activity.measured {
            c.totals.up.fetch_add(expected as u64, Ordering::Relaxed);
        }
        activity.touch();
        scheduler.progress(expected.max(1)).await;
    }
    Ok(())
}
async fn udp_download(
    socket: &UdpSocket,
    out: &mut h2::SendStream<Bytes>,
    key: &[u8],
    activity: &Activity,
) -> Result<()> {
    let mut buf = bytes::BytesMut::with_capacity(4 + UDP_MAX + 1);
    let mut writer = ppl::Writer::new(key, true, UDP_MAX);
    let mut scheduler = ats::Scheduler::new(activity.ats_enabled);
    // Allocate only on the first batch probe. A pending packet keeps this buffer live.
    let mut scratch = Vec::<u8>::new();
    // Hold at most one already received datagram when the current batch is full.
    let mut pending: Option<(usize, Instant)> = None;
    let mut budget = PacketBudget::new(
        Instant::now(),
        activity
            .udp_identity
            .as_ref()
            .map_or(0, UdpIdentity::flow_pps),
        activity
            .udp_identity
            .as_ref()
            .map_or(0, UdpIdentity::flow_bps),
    );
    loop {
        let feedback = activity.udp_feedback_bits.swap(0, Ordering::AcqRel);
        if feedback != 0 {
            // Controls are serialized with data using the same directional mask.
            // No control can appear on an old client's stream or inside a data frame.
            activity.down_frame_open.store(true, Ordering::Relaxed);
            let mut controls = bytes::BytesMut::with_capacity(8);
            for code in [1u8, 2] {
                if feedback & u64::from(code) != 0 {
                    controls.extend_from_slice(&writer.congestion_header(code)?);
                }
            }
            let size = controls.len();
            let tail = write_h2_measured(out, controls.freeze(), Some(activity)).await?;
            activity.down_frame_open.store(false, Ordering::Relaxed);
            activity
                .frame_down
                .fetch_add(size as u64, Ordering::Relaxed);
            scheduler.progress_after_h2(size, tail).await;
        }
        buf.reserve(4 + UDP_MAX + 1);
        buf.resize(4, 0);
        let mut queue_age = Duration::ZERO;
        let n = if let Some((n, queued)) = pending.take() {
            if queued.elapsed() >= Duration::from_millis(500) {
                activity.udp_batch_expired.fetch_add(1, Ordering::Relaxed);
                buf.clear();
                continue;
            }
            queue_age = queued.elapsed();
            scheduler.observe_queue(queue_age);
            buf.extend_from_slice(&scratch[..n]);
            n
        } else {
            let event = {
                let mut dst = (&mut buf).limit(UDP_MAX + 1);
                tokio::select! {
                    biased;
                    _=activity.udp_feedback_notify.notified(),if activity.udp_feedback=>None,
                    r=socket.recv_buf(&mut dst)=>match r{
                        Err(e) if e.raw_os_error()==Some(libc::EMSGSIZE)=>{activity.udp_oversize.fetch_add(1,Ordering::Relaxed);None},
                        other=>Some(other.context("udp_receive")?),
                    },
                }
            };
            let Some(n) = event else {
                buf.clear();
                continue;
            };
            n
        };
        // Never relay unsolicited responses on a production flow before a successful
        // send to its connected peer. Connected sockets also enforce the peer tuple.
        if !activity.udp_response_allowed() {
            activity.udp_policy_drop.fetch_add(1, Ordering::Relaxed);
            buf.clear();
            scheduler.progress(n.max(1)).await;
            continue;
        }
        if n > UDP_MAX {
            activity.udp_oversize.fetch_add(1, Ordering::Relaxed);
            buf.clear();
            scheduler.progress(1).await;
            continue;
        }
        if !activity.udp_allow(n, true, &mut budget) {
            activity.udp_congested(true);
            activity.udp_budget_waits.fetch_add(1, Ordering::Relaxed);
            let started = Instant::now();
            tokio::time::sleep(Duration::from_millis(2)).await;
            if queue_age.saturating_add(started.elapsed()) >= Duration::from_millis(500) {
                activity.udp_batch_expired.fetch_add(1, Ordering::Relaxed);
                buf.clear();
                continue;
            }
            if !activity.udp_allow(n, true, &mut budget) {
                activity.udp_drop();
                buf.clear();
                scheduler.progress(n.max(1)).await;
                continue;
            }
            activity
                .udp_budget_recovered
                .fetch_add(1, Ordering::Relaxed);
        }
        if scheduler.batch_limit() == 1 {
            activity.charge(n).await?;
            write_frame(
                out,
                &mut writer,
                &mut scheduler,
                &mut buf,
                n,
                activity,
                queue_age,
            )
            .await
            .context("udp_h2_write")?;
            activity.down.fetch_add(n as u64, Ordering::Relaxed);
            if let Some(c) = &activity.measured {
                c.totals.down.fetch_add(n as u64, Ordering::Relaxed);
            }
            activity.touch();
            continue;
        }
        let p = writer.wire_padding(
            n,
            !activity.ppl_enabled || scheduler.padding_busy(),
            scheduler.batch_bytes().saturating_sub(buf.len()),
        );
        buf[..4].copy_from_slice(&writer.header(n, p)?);
        buf.resize(4 + n + p, 0);
        ppl::fill_padding(&mut buf[4 + n..])?;
        let mut total = n;
        let mut count = 1usize;
        let mut padding = p;
        for _ in 1..scheduler.batch_limit() {
            if scheduler.batch_bytes().saturating_sub(buf.len()) < 4 {
                break;
            }
            if scratch.is_empty() {
                scratch.resize(UDP_MAX + 1, 0);
            }
            match socket.try_recv(&mut scratch) {
                Ok(m) if m > UDP_MAX => {
                    activity.udp_oversize.fetch_add(1, Ordering::Relaxed);
                }
                Ok(m) => {
                    if scheduler.batch_bytes().saturating_sub(buf.len()) < 4 + m {
                        pending = Some((m, Instant::now()));
                        break;
                    }
                    if !activity.udp_allow(m, true, &mut budget) {
                        activity.udp_congested(true);
                        pending = Some((m, Instant::now()));
                        break;
                    }
                    let p = writer.wire_padding(
                        m,
                        !activity.ppl_enabled || scheduler.padding_busy(),
                        scheduler.batch_bytes().saturating_sub(buf.len() + 4 + m),
                    );
                    buf.extend_from_slice(&writer.header(m, p)?);
                    buf.extend_from_slice(&scratch[..m]);
                    let start = buf.len();
                    buf.resize(start + p, 0);
                    ppl::fill_padding(&mut buf[start..])?;
                    total += m;
                    count += 1;
                    padding += p;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.raw_os_error() == Some(libc::EMSGSIZE) => {
                    activity.udp_oversize.fetch_add(1, Ordering::Relaxed);
                }
                Err(e) => return Err(e).context("udp_receive"),
            }
        }
        activity.down_frame_open.store(true, Ordering::Relaxed);
        activity.charge(total).await?;
        let wire = buf.split().freeze();
        let started = Instant::now();
        let tail = write_h2_measured(out, wire, Some(activity))
            .await
            .context("udp_h2_write")?;
        scheduler.observe_write(activity.total_wait_ms(), started.elapsed(), queue_age);
        activity.down_frame_open.store(false, Ordering::Relaxed);
        activity
            .frame_down
            .fetch_add((4 * count + padding) as u64, Ordering::Relaxed);
        activity
            .frames_down
            .fetch_add(count as u64, Ordering::Relaxed);
        activity.batches_down.fetch_add(1, Ordering::Relaxed);
        activity
            .max_batch_frames
            .fetch_max(count as u64, Ordering::Relaxed);
        activity.down.fetch_add(total as u64, Ordering::Relaxed);
        if let Some(c) = &activity.measured {
            c.totals.down.fetch_add(total as u64, Ordering::Relaxed);
        }
        activity.touch();
        scheduler.progress_after_h2(total.max(count), tail).await;
    }
}
async fn udp_watch(
    _s: Arc<State>,
    c: Arc<vpn::Connection>,
    id: String,
    activity: &Activity,
    flow: u64,
) -> &'static str {
    let mut previous = (0, 0, 0, 0, 0);
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        pressure(flow, c.diagnostic_id(), "udp", activity, &mut previous);
        // The carrier monitor is the sole periodic database reader.
        if c.relay_device().as_deref() != Some(&id) {
            return "carrier_ended";
        }
        // Both transports touch last_ms only after successful payload progress.
        if activity.idle(UDP_IDLE_SECONDS) {
            return "idle_timeout";
        }
    }
}
async fn serve_udp(
    meter: Option<Meter>,
    s: Arc<State>,
    c: Arc<vpn::Connection>,
    id: String,
    flow: u64,
    dest: SocketAddr,
    key: Vec<u8>,
    input: h2::RecvStream,
    mut tx: SendResponse<Bytes>,
    ppl_enabled: bool,
    feedback: bool,
    binding: Option<String>,
) {
    let start = Instant::now();
    let carrier = c.diagnostic_id();
    let bind = if dest.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = match UdpSocket::bind(bind).await {
        Ok(v) => v,
        Err(e) => {
            diagnostic::event(format!(
                "WARN flow={flow} kind=udp stage=bind reason={:?}",
                e.kind()
            ));
            return send(tx, 502, String::new());
        }
    };
    // Linux PMTU discovery: don't create IP fragments on behalf of a client.
    // IP_MTU_DISCOVER/IPV6_MTU_DISCOVER both accept IP_PMTUDISC_DO (2).
    {
        use std::os::fd::AsRawFd;
        let (level, opt) = if dest.is_ipv6() {
            (libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER)
        } else {
            (libc::IPPROTO_IP, libc::IP_MTU_DISCOVER)
        };
        let mode: libc::c_int = libc::IP_PMTUDISC_DO;
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                opt,
                (&mode as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            diagnostic::event(format!(
                "WARN flow={flow} kind=udp stage=pmtu reason={:?}",
                std::io::Error::last_os_error().kind()
            ));
            return send(tx, 502, String::new());
        }
    }
    socket_buffers(&socket, s.relay_udp_socket_buffer, &flow.to_string());
    if let Err(e) = socket.connect(dest).await {
        diagnostic::event(format!(
            "WARN flow={flow} kind=udp stage=connect reason={:?}",
            e.kind()
        ));
        return send(tx, 502, String::new());
    }
    let code = authorization(&s, &c, &id, false).await;
    if code != 200 {
        return send(tx, code, String::new());
    }
    if let Some(nonce) = binding {
        if !matches!(
            timeout(Duration::from_secs(2), socket.writable()).await,
            Ok(Ok(()))
        ) {
            return send(tx, 502, String::new());
        }
        if !matches!(
            timeout(Duration::from_secs(2), collect(input, 0)).await,
            Ok(Ok(_))
        ) {
            return send(tx, 400, String::new());
        }
        let Ok((grant, rx, path)) = crate::h3_flow::issue(&nonce, dest, id.clone(), c.clone())
        else {
            return send(tx, 400, String::new());
        };
        // 票据是一次性凭据，路径中还包含实际目标地址。
        let (Ok(ticket), Ok(path)) = (private_header(&grant.0), private_header(&path)) else {
            return send(tx, 500, String::new());
        };
        let Ok(head) = http::Response::builder()
            .status(200)
            .header("cache-control", "no-store")
            .header("x-ml-ticket", ticket)
            .header("x-ml-path", path)
            .body(())
        else {
            return;
        };
        if tx.send_response(head, true).is_err() {
            return;
        }
        let Ok(Ok(mut link)) = timeout(Duration::from_secs(8), rx).await else {
            return;
        };
        drop(grant);
        let mut activity = Activity::for_relay(s.ats_enabled, false, c.send_gate.clone());
        activity.meter = meter;
        activity.measured = diagnostic::SessionCount::start(&s, 1);
        activity.udp_identity = Some(UdpIdentity::new(
            id.clone(),
            dest.ip(),
            s.relay_udp_budgets.clone(),
        ));
        let activity = Arc::new(activity);
        if authorization(&s, &c, &id, false).await == 200 {
            tokio::select! {
                _=udp_watch(s,c,id,&activity,flow)=>{},
                _=h3_packets(&socket,&activity,&mut link)=>{},
            }
        }
        activity.log_udp_drops(flow, "h3");
        return;
    }
    let mut resp = response(200);
    resp.headers_mut().insert(
        "x-ml-transform",
        http::HeaderValue::from_static(ppl::VERSION),
    );
    resp.headers_mut().insert(
        "x-ml-ppl",
        http::HeaderValue::from_static(if ppl_enabled { "on" } else { "off" }),
    );
    if let Ok(value) = http::HeaderValue::from_str(&flow.to_string()) {
        resp.headers_mut().insert("x-ml-flow", value);
    }
    if feedback {
        resp.headers_mut()
            .insert("x-ml-udp-feedback", http::HeaderValue::from_static("v1"));
    }
    let Ok(mut out) = tx.send_response(resp, false) else {
        return;
    };
    diagnostic::event(format!(
        "INFO flow={flow} carrier={carrier} kind=udp stage=connected ms={}",
        start.elapsed().as_millis()
    ));
    let mut activity = Activity::for_relay(s.ats_enabled, ppl_enabled, c.send_gate.clone());
    activity.meter = meter;
    activity.measured = diagnostic::SessionCount::start(&s, 1);
    activity.udp_identity = Some(UdpIdentity::new(
        id.clone(),
        dest.ip(),
        s.relay_udp_budgets.clone(),
    ));
    activity.udp_feedback = feedback;
    let result = tokio::select! {
        r=udp_upload(input,&socket,&key,&activity)=>match r {Ok(())=>"closed".into(),Err(e)=>format!("upload_error reason={}",diagnostic::reason(&e))},
        r=udp_download(&socket,&mut out,&key,&activity)=>match r {Ok(())=>"closed".into(),Err(e)=>format!("download_error reason={}",diagnostic::reason(&e))},
        why=udp_watch(s,c,id,&activity,flow)=>why.to_owned(),
    };
    // Idle/clean upload EOF is normal. An unfinished outbound frame must not
    // be advertised as clean EOF, and authorization/error paths are reset.
    if (result == "closed" || result == "idle_timeout")
        && !activity.down_frame_open.load(Ordering::Relaxed)
    {
        if let Err(e) = out.send_data(Bytes::new(), true) {
            diagnostic::event(format!(
                "WARN flow={flow} carrier={carrier} kind=udp stage=end_stream reason={}",
                diagnostic::h2_reason(&e)
            ));
        }
    } else {
        out.send_reset(h2::Reason::CANCEL);
    }
    activity.log_udp_drops(flow, "h2");
    diagnostic::event(format!(
        "INFO flow={flow} carrier={carrier} kind=udp outcome={result} duration_ms={} up={} down={} h2_waits={} h2_wait_ms={} h2_large_sends={} h2_gate_waits={} h2_gate_wait_ms={} h2_credit_ns={} h2_gate_ns={} frame_up={} frame_down={} frames_up={} frames_down={} batches_down={} max_batch_frames={} udp_oversize={} udp_rate_drops={} udp_budget_waits={} udp_budget_recovered={} udp_send_timeout_drops={} udp_batch_expired={}",
        activity.start.elapsed().as_millis(),
        activity.up.load(Ordering::Relaxed),
        activity.down.load(Ordering::Relaxed),
        activity.waits.load(Ordering::Relaxed),
        activity.credit_ns.load(Ordering::Relaxed) / 1_000_000,
        activity.h2_large_sends.load(Ordering::Relaxed),
        activity.h2_gate_waits.load(Ordering::Relaxed),
        activity.gate_ns.load(Ordering::Relaxed) / 1_000_000,
        activity.credit_ns.load(Ordering::Relaxed),
        activity.gate_ns.load(Ordering::Relaxed),
        activity.frame_up.load(Ordering::Relaxed),
        activity.frame_down.load(Ordering::Relaxed),
        activity.frames_up.load(Ordering::Relaxed),
        activity.frames_down.load(Ordering::Relaxed),
        activity.batches_down.load(Ordering::Relaxed),
        activity.max_batch_frames.load(Ordering::Relaxed),
        activity.udp_oversize.load(Ordering::Relaxed),
        activity.udp_rate_drop.load(Ordering::Relaxed),
        activity.udp_budget_waits.load(Ordering::Relaxed),
        activity.udp_budget_recovered.load(Ordering::Relaxed),
        activity.udp_send_drop.load(Ordering::Relaxed),
        activity.udp_batch_expired.load(Ordering::Relaxed)
    ));
}

async fn h3_packets(socket: &UdpSocket, activity: &Arc<Activity>, link: &mut crate::h3_flow::Link) {
    use crate::diagnostic::{Outcome, Transit};
    let down_meter = activity.measured.as_ref().map(|c| &c.totals.h3_down);
    let Some(identity) = activity.udp_identity.as_ref() else {
        return;
    };
    let budget = || PacketBudget::new(Instant::now(), identity.flow_pps(), identity.flow_bps());
    let (mut up, mut down) = (budget(), budget());
    let mut buf = [0u8; crate::h3_listener::MTU + 1];
    let mut scheduler = ats::Scheduler::new(activity.ats_enabled);
    loop {
        // Drops still cost work, but must not extend the idle lifetime.
        let (size, forwarded) = tokio::select! {
            msg=link.up.recv()=>{
                let Some((packet,offset,mut trace))=msg else{break};
                trace.dequeue();
                let data=&packet[offset..];
                // A reset stream may still have buffered uplink datagrams.
                if link.up.is_closed(){break;}
                let n=data.len();
                if policy::rtc_packet(data){
                    trace.finish(Outcome::Filtered);
                    activity.udp_policy_drop.fetch_add(1,Ordering::Relaxed);
                    (n,false)
                }else if !activity.udp_allow(n,false,&mut up){
                    trace.finish(Outcome::Filtered);
                    activity.udp_drop();
                    (n,false)
                }else{
                    if activity.charge(n).await.is_err() {
                        trace.finish(Outcome::Filtered);
                        break;
                    }
                    match socket.try_send(data) {
                        Ok(m) if m==n=>{
                            trace.finish(Outcome::Submitted);
                            activity.udp_sent();
                            activity.up.fetch_add(n as u64,Ordering::Relaxed);if let Some(c)=&activity.measured{c.totals.up.fetch_add(n as u64,Ordering::Relaxed);}
                            (n,true)
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            trace.finish(Outcome::Full);
                            activity.udp_socket_busy.fetch_add(1, Ordering::Relaxed);
                            (n, false)
                        }
                        Err(e) if e.raw_os_error()==Some(libc::EMSGSIZE)=>{
                            trace.finish(Outcome::Oversized);
                            activity.udp_oversize.fetch_add(1,Ordering::Relaxed);
                            (n,false)
                        }
                        _ => {
                            trace.finish(Outcome::Failed);
                            break;
                        }
                    }
                }
            }
            result=socket.recv(&mut buf)=>{
                let n=match result {
                    Ok(n)=>n,
                    Err(e) if e.raw_os_error()==Some(libc::EMSGSIZE)=>{
                        activity.udp_oversize.fetch_add(1,Ordering::Relaxed);
                        scheduler.progress(1).await;
                        continue;
                    }
                    Err(_)=>break,
                };
                let mut trace = Transit::new(down_meter, n);
                if n>=buf.len(){
                    trace.finish(Outcome::Oversized);
                    activity.udp_oversize.fetch_add(1,Ordering::Relaxed);
                    (n,false)
                }else if !activity.udp_response_allowed(){
                    trace.finish(Outcome::Filtered);
                    activity.udp_policy_drop.fetch_add(1,Ordering::Relaxed);
                    (n,false)
                }else if !activity.udp_allow(n,true,&mut down){
                    trace.finish(Outcome::Filtered);
                    activity.udp_drop();
                    (n,false)
                }else{
                    // Reserve before copying, as in the uplink listener.
                    match link.down.try_reserve(){
                        Ok(permit)=>{
                            let Some(mut reply)=link.datagram(&buf[..n], activity) else{
                                trace.finish(Outcome::Oversized);
                                drop(permit);
                                activity.udp_oversize.fetch_add(1,Ordering::Relaxed);
                                scheduler.progress(n.max(1)).await;
                                continue;
                            };
                            // Quota covers admitted payload, even if QUIC later drops it.
                            if activity.charge(n).await.is_err() {
                                trace.finish(Outcome::Filtered);
                                break;
                            }
                            if let Some(c) = &activity.measured {
                                c.totals.h3_queued.fetch_add(1, Ordering::Relaxed);
                                c.totals.h3_queued_bytes.fetch_add(n as u64, Ordering::Relaxed);
                            }
                            if let Some(packet) = reply.data.as_mut() {
                                trace.enqueue();
                                packet.trace = trace;
                            }
                            permit.send(reply);
                            (n,false)
                        }
                        Err(tokio::sync::mpsc::error::TrySendError::Full(_))=>{
                            trace.finish(Outcome::Full);
                            activity.udp_queue_drop.fetch_add(1,Ordering::Relaxed);
                            if let Some(c) = &activity.measured {
                                c.totals.h3_queue_full.fetch_add(1,Ordering::Relaxed);
                            }
                            (n,false)
                        },
                        Err(tokio::sync::mpsc::error::TrySendError::Closed(_))=>break,
                    }
                }
            }
        };
        if forwarded {
            activity.touch();
        }
        scheduler.progress(size.max(1)).await;
    }
}

pub(crate) fn socket_buffers(socket: &UdpSocket, request: u32, tag: &str) {
    // Requests are bounded; Linux may clamp or double SO_*BUF. Log failures and actual values.
    for opt in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
        use std::os::fd::AsRawFd;
        let requested = request as libc::c_int;
        let len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        if requested != 0 {
            let rc = unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    opt,
                    (&requested as *const libc::c_int).cast(),
                    len,
                )
            };
            if rc != 0 {
                diagnostic::event(format!(
                    "WARN socket={tag} kind=udp stage=socket_buffer opt={opt} reason={:?}",
                    std::io::Error::last_os_error().kind()
                ));
            }
        }
        let mut actual: libc::c_int = 0;
        let mut actual_len = len;
        let rc = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                opt,
                (&mut actual as *mut libc::c_int).cast(),
                &mut actual_len,
            )
        };
        if rc == 0 {
            diagnostic::event(format!(
                "INFO socket={tag} kind=udp stage=socket_buffer opt={opt} requested={requested} actual={actual}"
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_scope_is_explicit_only_for_local_limits() {
        for (path, scope) in [(DNS, "dns"), (DNS_TCP, "dns"), (TCP, "tcp"), (UDP, "udp")] {
            assert_eq!(
                capacity_response(path, 429, false).headers()["x-ml-pressure"],
                scope
            );
            assert!(
                !capacity_response(path, 503, true)
                    .headers()
                    .contains_key("x-ml-pressure")
            );
        }
        assert!(
            !capacity_response(STATUS, 503, false)
                .headers()
                .contains_key("x-ml-pressure")
        );
    }

    #[test]
    fn h3_queue_does_not_extend_mapping_lifetime() {
        let mut state = Activity::new();
        state.start -= Duration::from_secs(2);
        let state = Arc::new(state);
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let link = crate::h3_flow::Link {
            reap: Arc::new(tokio::sync::Notify::new()),
            up: tokio::sync::mpsc::channel(1).1,
            down: tx,
            cid: [0; 16],
            stream: 4,
            nonce: "test".into(),
        };
        link.down
            .try_send(link.datagram(b"abc", &state).unwrap())
            .unwrap();
        assert!(link.down.try_reserve().is_err());
        let packet = rx.try_recv().unwrap().data.unwrap();
        assert!(state.idle(1));
        assert_eq!(state.down.load(Ordering::Relaxed), 0);
        packet
            .activity
            .upgrade()
            .unwrap()
            .submitted(packet.payload_len);
        assert!(!state.idle(1));
        assert_eq!(state.down.load(Ordering::Relaxed), 3);
        drop(state);
        assert!(packet.activity.upgrade().is_none());
    }
}

#[cfg(test)]
#[path = "h2_write_tests.rs"]
mod h2_write_tests;
