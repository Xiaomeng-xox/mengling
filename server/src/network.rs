//! 校验路由查询凭证，通过 H2 返回服务端解析与规则判断。

use super::*;

pub const PATH: &str = "/v3/network/resolve";
// H2 route lookups, independent of authentication and relay DNS.
pub fn route_jobs() -> Arc<Semaphore> {
    static JOBS: std::sync::OnceLock<Arc<Semaphore>> = std::sync::OnceLock::new();
    JOBS.get_or_init(|| Arc::new(Semaphore::new(16))).clone()
}
pub struct Grant {
    pub device: String,
    pub end: Instant,
    pub uses: u8,
}
impl State {
    pub fn issue(&self, device: String) -> Result<String> {
        let mut map = self.grants.lock().map_err(|_| anyhow::anyhow!("lock"))?;
        let now = Instant::now();
        map.retain(|_, g| g.end > now && g.uses > 0);
        ensure!(map.len() < 2048, "busy");
        let token = hex::encode(random()?);
        map.insert(
            token.clone(),
            Grant {
                device,
                end: now + Duration::from_secs(30),
                uses: 2,
            },
        );
        Ok(token)
    }
    // 在同一把锁内扣减使用次数并删除失效凭证。
    pub(crate) fn take(&self, token: &str) -> Result<String> {
        let mut map = self.grants.lock().map_err(|_| anyhow::anyhow!("lock"))?;
        let g = map.get_mut(token).ok_or_else(|| anyhow::anyhow!("grant"))?;
        if g.end <= Instant::now() || g.uses == 0 {
            map.remove(token);
            anyhow::bail!("expired");
        }
        let device = g.device.clone();
        g.uses -= 1;
        if g.uses == 0 {
            map.remove(token);
        }
        Ok(device)
    }
    pub(crate) async fn approved(self: &Arc<Self>, id: String) -> bool {
        let s = self.clone();
        task_lifecycle::run_blocking(move || s.db.lock().is_ok_and(|db| db::is_approved(&db, &id)))
            .await
            .unwrap_or(false)
    }
    pub(crate) async fn authorize_query(self: &Arc<Self>, token: &str) -> Option<String> {
        let id = self.take(token).ok()?;
        if self.approved(id.clone()).await {
            Some(id)
        } else {
            None
        }
    }
    pub(crate) async fn query_authorized(self: &Arc<Self>, id: String, data: &[u8]) -> Reply {
        let Ok(result) = self.policy.resolve(data).await else {
            return (422, String::new());
        };
        if !self.approved(id).await {
            return (403, String::new());
        }
        (200, result)
    }
}
pub fn token(h: &http::HeaderMap) -> String {
    if h.get_all("authorization").iter().count() != 1 {
        return String::new();
    }
    h.get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .unwrap_or("")
        .to_owned()
}
