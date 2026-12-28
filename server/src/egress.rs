//! IPv6 启用时由进程共享出口探测结果，避免每条流重复探测。

use super::*;
use std::sync::OnceLock;
pub fn ipv6_ready() -> bool {
    static V6: OnceLock<Mutex<(Option<Instant>, bool)>> = OnceLock::new();
    let cache = V6.get_or_init(|| Mutex::new((None, false)));
    let Ok(mut state) = cache.lock() else {
        return false;
    };
    if state
        .0
        .is_none_or(|t| t.elapsed() > Duration::from_secs(30))
    {
        state.0 = Some(Instant::now());
        tokio::spawn(async move {
            let endpoint: SocketAddr = "[2606:4700:4700::1111]:443".parse().expect("literal v6");
            let ready = matches!(
                timeout(Duration::from_millis(1200), TcpStream::connect(endpoint)).await,
                Ok(Ok(_))
            );
            if let Ok(mut v) = cache.lock() {
                if v.1 != ready {
                    diagnostic::event(format!("INFO stage=ipv6_probe available={ready}"));
                }
                v.1 = ready;
            }
        });
    }
    state.1
}
