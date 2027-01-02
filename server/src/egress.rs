//! IPv6 出口探测由进程共享，状态查询首次等待结果，业务流只读缓存。
use super::*;
use std::sync::atomic::{AtomicU8, Ordering};

const UNKNOWN: u8 = 0;
const READY: u8 = 1;
const UNAVAILABLE: u8 = 2;
static RESULT: AtomicU8 = AtomicU8::new(UNKNOWN);
static LAST: tokio::sync::Mutex<Option<Instant>> = tokio::sync::Mutex::const_new(None);

pub fn ipv6_ready() -> bool {
    RESULT.load(Ordering::Acquire) == READY
}

async fn probe(address: &str) -> bool {
    let endpoint: SocketAddr = address.parse().expect("literal v6");
    matches!(timeout(Duration::from_millis(600), TcpStream::connect(endpoint)).await, Ok(Ok(_)))
}

pub async fn refresh_ipv6() -> bool {
    let mut last = LAST.lock().await;
    let ttl = if ipv6_ready() { 30 } else { 5 };
    if last.is_some_and(|t| t.elapsed() < Duration::from_secs(ttl)) {
        return ipv6_ready();
    }
    let ready = probe("[2606:4700:4700::1111]:443").await
        || probe("[2606:4700:4700::1001]:443").await;
    let next = if ready { READY } else { UNAVAILABLE };
    if RESULT.swap(next, Ordering::AcqRel) != next {
        diagnostic::event(format!("INFO stage=ipv6_probe available={ready}"));
    }
    *last = Some(Instant::now());
    ready
}
