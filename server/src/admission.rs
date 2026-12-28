//! 按活动连接登记资源占用，任务返回或取消时由租约自动归还。

use std::{
    collections::HashMap,
    hash::Hash,
    sync::{Arc, Mutex},
};
pub struct Limits<K: Eq + Hash> {
    counts: Mutex<HashMap<K, usize>>,
    max: usize,
}
impl<K: Eq + Hash + Clone> Limits<K> {
    pub fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            counts: Mutex::new(HashMap::new()),
            max,
        })
    }
    pub fn active_keys(&self) -> Option<usize> {
        self.counts.try_lock().ok().map(|map| map.len())
    }
    pub fn acquire(self: &Arc<Self>, key: K) -> Option<Lease<K>> {
        self.acquire_below(key, self.max)
    }
    pub fn acquire_below(self: &Arc<Self>, key: K, ceiling: usize) -> Option<Lease<K>> {
        let ceiling = ceiling.min(self.max);
        // A zero-capacity gate must not allocate entries for rejected keys.
        if ceiling == 0 {
            return None;
        }
        let mut map = self.counts.lock().ok()?;
        let n = map.entry(key.clone()).or_insert(0);
        if *n >= ceiling {
            return None;
        }
        *n += 1;
        Some(Lease {
            owner: self.clone(),
            key,
        })
    }
}
pub struct Lease<K: Eq + Hash> {
    owner: Arc<Limits<K>>,
    key: K,
}
impl<K: Eq + Hash> Drop for Lease<K> {
    fn drop(&mut self) {
        if let Ok(mut m) = self.owner.counts.lock()
            && let Some(n) = m.get_mut(&self.key)
        {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.key);
            }
        }
    }
}

