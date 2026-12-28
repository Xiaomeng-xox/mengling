//! 由已认证的 H2 会话签发一次性票据，绑定 H3 数据报流和目标地址。

use crate::vpn;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, oneshot};

pub struct Link {
    pub reap: Arc<tokio::sync::Notify>,
    pub up: mpsc::Receiver<(Vec<u8>, usize)>,
    pub down: mpsc::Sender<Reply>,
    pub cid: [u8; 16],
    pub stream: u64,
    pub nonce: Arc<str>,
}
pub struct Reply {
    pub nonce: Arc<str>,
    pub cid: [u8; 16],
    pub stream: u64,
    pub data: Option<Vec<u8>>,
}
impl Link {
    pub fn datagram(&self, body: &[u8]) -> Option<Reply> {
        let mut header = [0; 9];
        let mut w = octets::OctetsMut::with_slice(&mut header);
        w.put_varint(self.stream / 4).ok()?;
        w.put_varint(0).ok()?;
        let len = w.off();
        if len + body.len() > super::h3_listener::MTU {
            return None;
        }
        let mut data = Vec::with_capacity(len + body.len());
        data.extend_from_slice(&header[..len]);
        data.extend_from_slice(body);
        Some(self.reply(Some(data)))
    }
    fn reply(&self, data: Option<Vec<u8>>) -> Reply {
        Reply {
            nonce: self.nonce.clone(),
            cid: self.cid,
            stream: self.stream,
            data,
        }
    }
}
struct Grant {
    deadline: Instant,
    nonce: String,
    path: String,
    id: String,
    carrier: Arc<vpn::Connection>,
    accept: oneshot::Sender<Link>,
}
static GRANTS: OnceLock<Mutex<HashMap<String, Grant>>> = OnceLock::new();
fn grants() -> &'static Mutex<HashMap<String, Grant>> {
    GRANTS.get_or_init(Default::default)
}
pub struct Pending(pub String);
impl Drop for Pending {
    fn drop(&mut self) {
        if let Ok(mut m) = grants().lock() {
            m.remove(&self.0);
        }
    }
}
pub fn issue(
    nonce: &str,
    dest: SocketAddr,
    id: String,
    carrier: Arc<vpn::Connection>,
) -> anyhow::Result<(Pending, oneshot::Receiver<Link>, String)> {
    anyhow::ensure!(nonce.len() == 64 && nonce.bytes().all(|c| c.is_ascii_hexdigit()));
    let token = hex::encode(crate::random()?);
    let path = format!(
        "/.well-known/masque/udp/{}/{}/",
        dest.ip().to_string().replace(':', "%3A"),
        dest.port()
    );
    let (accept, rx) = oneshot::channel();
    let mut map = grants().lock().map_err(|_| anyhow::anyhow!("grant_lock"))?;
    anyhow::ensure!(!map.contains_key(&token));
    map.insert(
        token.clone(),
        Grant {
            nonce: nonce.to_owned(),
            path: path.clone(),
            id,
            carrier,
            accept,
            deadline: Instant::now() + Duration::from_secs(8),
        },
    );
    Ok((Pending(token), rx, path))
}

// 核对连接、设备和路径，匹配成功后一次性移交数据通道。
pub fn claim(token: &str, path: &str, owner: Option<&str>, link: Link) -> Option<String> {
    let mut map = grants().lock().ok()?;
    let g = map.get(token)?;
    if g.nonce != link.nonce.as_ref()
        || g.path != path
        || owner.is_some_and(|o| o != g.id)
        || g.deadline <= Instant::now()
        || g.carrier.relay_device().as_ref() != Some(&g.id)
    {
        return None;
    }
    let g = map.remove(token)?;
    g.accept.send(link).ok()?;
    Some(g.id)
}

// The H2 monitor can cancel the owning handler at any await point.
// Never rely on normal return for stopping a QUIC request stream.
impl Drop for Link {
    fn drop(&mut self) {
        self.up.close();
        if self.down.try_send(self.reply(None)).is_err() {
            self.reap.notify_one();
        }
    }
}

// One short-lived, single-use binding credential per authenticated H2
// carrier. This cannot authorize a target. CONNECT still needs its own grant.
struct Binding {
    carrier: std::sync::Weak<vpn::Connection>,
    until: Instant,
    owner: String,
}
fn bindings() -> &'static Mutex<HashMap<String, Binding>> {
    static TABLE: OnceLock<Mutex<HashMap<String, Binding>>> = OnceLock::new();
    TABLE.get_or_init(Default::default)
}

// 授权过期后释放对 H2 连接的引用，等待领取的任务会收到通道关闭通知。
pub(super) fn prune_expired(now: Instant) {
    if let Some(lock) = GRANTS.get()
        && let Ok(mut table) = lock.try_lock()
    {
        table.retain(|_, grant| grant.deadline > now && !grant.accept.is_closed());
    }
    if let Ok(mut table) = bindings().try_lock() {
        table.retain(|_, b| b.until > now && b.carrier.strong_count() != 0);
    }
}

pub fn prepare(carrier: &Arc<vpn::Connection>, owner: &str) -> Option<String> {
    let now = Instant::now();
    let weak = Arc::downgrade(carrier);
    let mut table = bindings().lock().ok()?;
    table.retain(|_, b| b.until > now && b.carrier.strong_count() != 0);
    if let Some((token, _)) = table.iter().find(|(_, b)| {
        b.carrier.ptr_eq(&weak) && b.until > now + Duration::from_secs(15) && b.owner == owner
    }) {
        return Some(token.clone());
    }
    table.retain(|_, b| !b.carrier.ptr_eq(&weak));
    if table.len() >= crate::connection_slots() {
        return None;
    }
    let token = hex::encode(crate::random().ok()?);
    if table.contains_key(&token) {
        return None;
    }
    table.insert(
        token.clone(),
        Binding {
            carrier: weak,
            until: now + Duration::from_secs(60),
            owner: owner.to_owned(),
        },
    );
    Some(token)
}

pub fn consume(value: &str) -> Option<String> {
    let token = value.strip_prefix("Bearer ")?;
    if token.len() != 64 {
        return None;
    }
    let b = bindings().lock().ok()?.remove(token)?;
    if b.until <= Instant::now() {
        return None;
    }
    let carrier = b.carrier.upgrade()?;
    (carrier.relay_device()? == b.owner).then_some(b.owner)
}
