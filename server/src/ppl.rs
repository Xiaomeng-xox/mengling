//! 编解码 TLS 内的中转帧。元数据掩码不提供加密保护。

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use std::net::SocketAddr;
pub const VERSION: &str = "ppl-frame-v2";
pub const MIN: usize = 32;
pub const MAX: usize = 128;
pub const TCP_MAX: usize = 32768;
pub const UDP_MAX: usize = 16384;
pub const DATA_MAX: usize = 256;
const START_CREDIT: usize = 64 * 16;
const CREDIT_MAX: usize = DATA_MAX * 16;

const DOMAIN_MAX: usize = 324;
// Process-wide sender ceiling, independent of per-flow wire credit. No waiting.
pub(crate) fn global_padding(request: usize) -> usize {
    use std::sync::{Mutex, OnceLock};
    use std::time::Instant;
    const CAP: usize = 65536;
    static BUDGET: OnceLock<Mutex<(Instant, usize)>> = OnceLock::new();
    let Ok(mut b) = BUDGET
        .get_or_init(|| Mutex::new((Instant::now(), CAP)))
        .lock()
    else {
        return 0;
    };
    let now = Instant::now();
    let ms = now.duration_since(b.0).as_millis();
    if ms > 0 {
        b.1 = b.1.saturating_add((ms.min(1024) as usize) * 64).min(CAP);
        b.0 = now;
    }
    let n = request.min(b.1);
    b.1 -= n;
    n
}
// Keep the process ceiling. Reserve the final quarter for light users.
struct MetadataBudget {
    global: usize,
    updated: std::time::Instant,
    swept: std::time::Instant,
    devices: std::collections::HashMap<String, (std::time::Instant, usize)>,
}
impl MetadataBudget {
    const CAP: usize = 524288;
    const DEVICE: usize = 131072;
    fn new(now: std::time::Instant) -> Self {
        Self { global: Self::CAP, updated: now, swept: now, devices: Default::default() }
    }
    fn take(&mut self, id: &str, n: usize, now: std::time::Instant) -> bool {
        let ms = now.duration_since(self.updated).as_millis().min(4096) as usize;
        if ms > 0 {
            self.global = (self.global + ms * 128).min(Self::CAP);
            self.updated += std::time::Duration::from_millis(ms as u64);
            if self.global == Self::CAP { self.updated = now; }
        }
        let window = std::time::Duration::from_millis(4096);
        if now.duration_since(self.swept) >= window {
            self.devices.retain(|_, (at, _)| now.duration_since(*at) < window);
            self.swept = now;
        }
        if n > self.global { return false; }
        if !self.devices.contains_key(id) {
            if self.devices.len() >= 16384 { return false; }
            self.devices.insert(id.to_owned(), (now, Self::DEVICE));
        }
        let Some((at, credit)) = self.devices.get_mut(id) else { return false; };
        let ms = now.duration_since(*at).as_millis().min(4096) as usize;
        *credit = (*credit + ms * 32).min(Self::DEVICE);
        *at += std::time::Duration::from_millis(ms as u64);
        if *credit == Self::DEVICE { *at = now; }
        let reserve = if self.global - n < Self::CAP / 4 { Self::DEVICE * 3 / 4 } else { 0 };
        if *credit < n + reserve { return false; }
        *credit -= n;
        self.global -= n;
        true
    }
}

fn metadata_receive(id: &str, n: usize) -> bool {
    use std::sync::{Mutex, OnceLock};
    use std::time::Instant;
    static B: OnceLock<Mutex<MetadataBudget>> = OnceLock::new();
    let Ok(mut b) = B.get_or_init(|| Mutex::new(MetadataBudget::new(Instant::now()))).lock() else {
        return false;
    };
    b.take(id, n, Instant::now())
}

#[test]
fn sparse_device_keeps_headroom() {
    let now = std::time::Instant::now();
    let mut b = MetadataBudget::new(now);
    for id in ["a", "b", "c"] {
        for _ in 0..1024 { assert!(b.take(id, 128, now)); }
        assert!(!b.take(id, 32, now));
    }
    assert!(b.take("quiet", 128, now));
    assert!(b.take("a", 128, now + std::time::Duration::from_secs(5)));
    assert_eq!(b.devices.len(), 1);
}
// Aggregate receiver safety ceiling, sized above the honest per-device sender rate.
fn receive_padding(n: usize) -> bool {
    use std::sync::{Mutex, OnceLock};
    use std::time::Instant;
    const CAP: usize = 2 * 1024 * 1024;
    static B: OnceLock<Mutex<(Instant, usize)>> = OnceLock::new();
    let Ok(mut b) = B.get_or_init(|| Mutex::new((Instant::now(), CAP))).lock() else {
        return false;
    };
    let now = Instant::now();
    let ms = now.duration_since(b.0).as_millis();
    if ms > 0 {
        b.1 = b.1.saturating_add((ms.min(1024) as usize) * 2048).min(CAP);
        b.0 = now;
    }
    if n > b.1 {
        return false;
    }
    b.1 -= n;
    true
}
#[derive(Debug, PartialEq, Eq)]
pub enum UdpTarget {
    Ip(SocketAddr),
    Domain {
        host: String,
        port: u16,
        ip: std::net::IpAddr,
        resolver: std::net::Ipv4Addr,
    },
}
fn decode_open(value: &str, allow_domain: bool) -> Result<(String, Vec<u8>, bool, usize)> {
    let max = if allow_domain { 3 + DOMAIN_MAX } else { 1 + 64 };
    ensure!(
        value.len() <= 2 * (1 + MAX + max + MAX) && value.len() % 2 == 0,
        "metadata_size"
    );
    let wire = hex::decode(value).context("metadata_hex")?;
    let k = *wire.first().context("metadata_empty")? as usize;
    ensure!(
        (MIN..=MAX).contains(&k) && wire.len() > 1 + k,
        "metadata_mask"
    );
    let key = wire[1..1 + k].to_vec();
    let mut body = wire[1 + k..].to_vec();
    for (i, b) in body.iter_mut().enumerate() {
        *b ^= key[i % k];
    }
    let domain = body[0] == 0;
    let (prefix, n) = if domain {
        ensure!(allow_domain && body.len() >= 3, "metadata_target");
        (3, usize::from(u16::from_be_bytes([body[1], body[2]])))
    } else {
        (1, usize::from(body[0]))
    };
    let cap = if domain { DOMAIN_MAX } else { 64 };
    ensure!(
        (1..=cap).contains(&n) && body.len() >= prefix + n,
        "metadata_target"
    );
    ensure!(
        (MIN..=MAX).contains(&(body.len() - prefix - n)),
        "metadata_padding"
    );
    let target = std::str::from_utf8(&body[prefix..prefix + n])?;
    ensure!(target.is_ascii(), "metadata_address");
    Ok((target.to_owned(), key, domain, body.len() - prefix - n))
}
pub fn open_target(value: &str, device: &str) -> Result<(UdpTarget, Vec<u8>)> {
    let (target, key, domain, padding) = decode_open(value, true)?;
    ensure!(metadata_receive(device, padding), "metadata_padding_capacity");
    if !domain {
        return Ok((
            UdpTarget::Ip(target.parse().context("metadata_address")?),
            key,
        ));
    }
    let mut parts = target.split('|');
    let endpoint = parts.next().context("metadata_domain")?;
    let (host, port) = endpoint.rsplit_once(':').context("metadata_domain")?;
    ensure!(
        crate::policy::valid(host) && host == host.to_ascii_lowercase(),
        "metadata_domain"
    );
    let port = port.parse::<u16>()?;
    ensure!(port != 0, "metadata_port");
    let ip = parts
        .next()
        .context("metadata_ip")?
        .parse::<std::net::IpAddr>()?;
    let resolver = parts
        .next()
        .context("metadata_resolver")?
        .parse::<std::net::Ipv4Addr>()?;
    ensure!(parts.next().is_none(), "metadata_trailing");
    Ok((
        UdpTarget::Domain {
            host: host.to_owned(),
            port,
            ip,
            resolver,
        },
        key,
    ))
}
struct Mask<'a> {
    key: &'a [u8],
    offset: usize,
}
impl<'a> Mask<'a> {
    fn new(key: &'a [u8], down: bool) -> Self {
        Self {
            key,
            offset: if down { key.len() / 2 } else { 0 },
        }
    }
    fn apply(&mut self, header: &mut [u8]) {
        for b in header {
            *b ^= self.key[self.offset];
            self.offset += 1;
            if self.offset == self.key.len() {
                self.offset = 0;
            }
        }
    }
}
pub struct Reader<'a> {
    input: h2::RecvStream,
    chunk: Bytes,
    mask: Mask<'a>,
    max: usize,
    credit: usize,
    enabled: bool,
}
impl<'a> Reader<'a> {
    pub fn new(
        input: h2::RecvStream,
        key: &'a [u8],
        down: bool,
        max: usize,
        enabled: bool,
    ) -> Self {
        Self {
            input,
            chunk: Bytes::new(),
            mask: Mask::new(key, down),
            max,
            credit: START_CREDIT,
            enabled,
        }
    }
    /// Keep at most one H2 chunk locally; no payload copy for whole chunks.
    async fn read_part(&mut self, max: usize) -> Result<Option<Bytes>> {
        ensure!(max != 0, "frame_take_zero");
        while self.chunk.is_empty() {
            match self.input.data().await {
                Some(v) => self.chunk = v.context("frame_h2_read")?,
                None => return Ok(None),
            }
        }
        let n = max.min(self.chunk.len());
        let part = self.chunk.split_to(n);
        Ok(Some(part))
    }
    pub fn release(&mut self, n: usize) -> Result<()> {
        self.input
            .flow_control()
            .release_capacity(n)
            .context("frame_release_capacity")?;
        Ok(())
    }
    pub async fn payload(&mut self, max: usize) -> Result<Bytes> {
        self.read_part(max).await?.context("frame_truncated_body")
    }
    async fn take(&mut self, max: usize) -> Result<Option<Bytes>> {
        let part = self.read_part(max).await?;
        if let Some(bytes) = &part {
            self.release(bytes.len())?;
        }
        Ok(part)
    }
    pub async fn header(&mut self) -> Result<Option<(usize, usize)>> {
        let mut h = [0u8; 4];
        let mut pos = 0;
        while pos < 4 {
            let Some(part) = self.take(4 - pos).await? else {
                ensure!(pos == 0, "frame_truncated_header");
                return Ok(None);
            };
            h[pos..pos + part.len()].copy_from_slice(&part);
            pos += part.len();
        }
        self.mask.apply(&mut h);
        let n = u16::from_be_bytes([h[0], h[1]]) as usize;
        let p = u16::from_be_bytes([h[2], h[3]]) as usize;
        ensure!(
            n <= self.max && (self.max != TCP_MAX || n > 0) && p <= DATA_MAX,
            "frame_size"
        );
        self.credit = (self.credit + n).min(CREDIT_MAX);
        ensure!(
            (p == 0 || (n > 0 && self.enabled)) && p * 16 <= self.credit,
            "frame_padding_budget"
        );
        self.credit -= p * 16;
        Ok(Some((n, p)))
    }
    pub async fn required(&mut self, max: usize) -> Result<Bytes> {
        self.take(max).await?.context("frame_truncated_body")
    }
    pub async fn skip(&mut self, mut n: usize) -> Result<()> {
        if n == 0 {
            return Ok(());
        }
        ensure!(n <= DATA_MAX, "frame_padding_size");
        ensure!(receive_padding(n), "frame_receive_padding_rate");
        static RX: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
        // Receiver limits outstanding padding independently of the sender rate.
        // An arrival burst is not evidence that a sender exceeded its token bucket.
        let _permit = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            RX.get_or_init(|| tokio::sync::Semaphore::new(65536))
                .acquire_many(n as u32),
        )
        .await??;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while n > 0 {
                n -= self.required(n).await?.len();
            }
            Ok::<(), anyhow::Error>(())
        })
        .await??;
        Ok(())
    }
}
pub struct Writer<'a> {
    mask: Mask<'a>,
    max: usize,
    credit: usize,
}
impl<'a> Writer<'a> {
    pub fn new(key: &'a [u8], down: bool, max: usize) -> Self {
        Self {
            mask: Mask::new(key, down),
            max,
            credit: START_CREDIT,
        }
    }
    pub fn is_udp(&self) -> bool {
        self.max == UDP_MAX
    }
    /// Match the receiver's saturating per-direction credit. Entropy failure skips optional padding.
    pub fn padding(&mut self, n: usize, busy: bool, room: usize) -> usize {
        self.credit = self.credit.saturating_add(n).min(CREDIT_MAX);
        let available = (self.credit / 16).min(room);
        if busy || n == 0 || available < 1 {
            return 0;
        }
        let range = available;
        // Rejection sampling avoids modulo bias. Bounded attempts; optional padding may be skipped.
        for _ in 0..4 {
            let mut random = [0u8; 2];
            if aws_lc_rs::rand::fill(&mut random).is_err() {
                return 0;
            }
            let v = u16::from_be_bytes(random) as usize;
            if v >= 65536 - 65536 % range {
                continue;
            }
            let p = 1 + v % range;
            self.credit -= p * 16;
            return p;
        }
        0
    }
    pub fn wire_padding(&mut self, n: usize, busy: bool, room: usize) -> usize {
        let proposed = self.padding(n, busy, room);
        if proposed == 0 {
            return 0;
        }
        let granted = global_padding(proposed);
        self.credit += (proposed - granted) * 16;
        granted
    }
    // Negotiated server-to-client UDP feedback, outside the valid payload range.
    pub fn congestion_header(&mut self, code: u8) -> Result<[u8; 4]> {
        ensure!(self.is_udp() && matches!(code, 1 | 2), "feedback_udp_only");
        let mut h = [255, 255, 0, code];
        self.mask.apply(&mut h);
        Ok(h)
    }
    pub fn header(&mut self, n: usize, p: usize) -> Result<[u8; 4]> {
        ensure!(
            n <= self.max && (self.max != TCP_MAX || n > 0) && p <= DATA_MAX && (p == 0 || n > 0),
            "frame_size"
        );
        let mut h = [(n >> 8) as u8, n as u8, (p >> 8) as u8, p as u8];
        self.mask.apply(&mut h);
        Ok(h)
    }
}
pub fn fill_padding(p: &mut [u8]) -> Result<()> {
    ensure!(p.len() <= DATA_MAX, "padding_size");
    if !p.is_empty() {
        aws_lc_rs::rand::fill(p).map_err(|_| anyhow::anyhow!("padding_entropy"))?;
    }
    Ok(())
}

