//! 根据读写进度和排队时间调整批量与填充，不等待凑包。

pub struct Scheduler {
    enabled: bool,
    recent_waits: u64,
    packets: usize,
    budget: usize,
    good: u8,
    since_yield: usize,
    ops: usize,
    padding_cooldown: u8,
    padding_paused_at: Option<std::time::Instant>,
    pressure: u32,
}
impl Scheduler {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            recent_waits: 0,
            packets: 4,
            budget: 32768,
            good: 0,
            since_yield: 0,
            ops: 0,
            padding_cooldown: 0,
            padding_paused_at: None,
            pressure: 0,
        }
    }
    // Only completed writes are samples. Idle time before reading a packet must not
    // dilute the congestion signal. EWMA tracks the fraction spent waiting for H2 credit.
    pub fn observe_write(
        &mut self,
        total: u64,
        elapsed: std::time::Duration,
        queued: std::time::Duration,
    ) {
        let delta = total.saturating_sub(self.recent_waits);
        self.recent_waits = total;
        let ms = (elapsed.as_millis().min(u64::MAX as u128) as u64).max(1);
        let sample = ((delta.min(ms) as u128) * 256 / (ms as u128)) as u32;
        self.pressure = (self.pressure * 3 + sample) / 4;
        let slow = delta >= 10 && (delta >= 50 || sample >= 64);
        let busy = slow || self.pressure >= 128 || queued >= std::time::Duration::from_millis(50);
        if busy {
            self.padding_cooldown = 4;
            self.padding_paused_at = Some(std::time::Instant::now());
        } else if delta <= 2 && self.padding_cooldown > 0 {
            self.padding_cooldown -= 1;
        }
        if !self.enabled {
            return;
        }
        if slow || (delta >= 3 && self.pressure >= 128) {
            self.packets = (self.packets / 2).max(1);
            self.budget = (self.budget / 2).max(16388);
            self.good = 0;
        } else if delta <= 2 && self.pressure <= 64 {
            self.good += 1;
            let goal = if queued >= std::time::Duration::from_millis(50) {
                2
            } else {
                4
            };
            if self.good >= goal {
                self.packets = (self.packets + 1).min(16);
                self.budget = (self.budget + 8192).min(65536);
                self.good = 0;
            }
        } else {
            self.good = 0;
        }
    }
    pub fn observe_queue(&mut self, age: std::time::Duration) {
        if age >= std::time::Duration::from_millis(50) {
            self.padding_cooldown = 4;
            self.padding_paused_at = Some(std::time::Instant::now());
        }
    }
    pub fn read_cap(&self) -> usize {
        if self.enabled {
            crate::ppl::TCP_MAX.min(self.budget)
        } else {
            crate::ppl::TCP_MAX
        }
    }
    pub fn batch_limit(&self) -> usize {
        if self.enabled { self.packets } else { 1 }
    }
    pub fn batch_bytes(&self) -> usize {
        if self.enabled {
            self.budget
        } else {
            crate::ppl::UDP_MAX + 4 + crate::ppl::DATA_MAX
        }
    }
    pub fn merge_cap(&self, first: usize) -> usize {
        if self.enabled {
            first.max(self.budget.min(self.read_cap()))
        } else {
            first
        }
    }
    pub fn padding_busy(&self) -> bool {
        self.padding_cooldown > 0
            && self
                .padding_paused_at
                .is_some_and(|t| t.elapsed() < std::time::Duration::from_millis(100))
    }
    fn yield_budget(&self) -> usize {
        if self.enabled { self.budget } else { 65536 }
    }
    // Count only work since the last explicit H2 cooperative yield.
    pub async fn progress_after_h2(&mut self, n: usize, tail: Option<usize>) {
        if let Some(bytes) = tail {
            self.since_yield = 0;
            self.ops = 0;
            self.progress(bytes).await;
        } else {
            self.progress(n).await;
        }
    }
    pub async fn progress(&mut self, n: usize) {
        self.since_yield += n;
        self.ops += 1;
        if self.since_yield >= self.yield_budget() || self.ops >= 64 {
            self.since_yield = 0;
            self.ops = 0;
            tokio::task::yield_now().await;
        }
    }
}
