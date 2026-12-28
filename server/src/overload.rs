//! 采样主机压力，为新流准入和 UDP 预算提供依据。

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

pub(crate) struct Gate {
    blocked: AtomicBool,
    growth_blocked: AtomicBool,
    enabled: bool,
}
impl Gate {
    pub(crate) fn new(enabled: bool) -> Arc<Self> {
        Arc::new(Self {
            blocked: AtomicBool::new(false),
            growth_blocked: AtomicBool::new(false),
            enabled,
        })
    }
    pub(crate) fn blocked(&self) -> bool {
        self.enabled && self.blocked.load(Ordering::Relaxed)
    }
    pub(crate) fn growth_blocked(&self) -> bool {
        self.enabled && (self.blocked() || self.growth_blocked.load(Ordering::Relaxed))
    }
    pub(crate) fn start(
        self: &Arc<Self>,
        tcp: Arc<Semaphore>,
        udp: Arc<Semaphore>,
        budgets: Arc<crate::relay::UdpBudgetPair>,
        capacity: crate::relay::Capacity,
    ) {
        let gate = self.clone();
        tokio::spawn(async move {
            let mut state = Hysteresis::default();
            let mut pps = PpsController::default();
            let mut sampling = None;
            let mut guard = 0u64;
            let mut previous = RawPressure::default();
            let mut deadline = Instant::now();
            let mut last_metrics = Instant::now();
            let mut clear_growth = 0u8;
            let clock_ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
            loop {
                let started = Instant::now();
                let lag = started.saturating_duration_since(deadline);
                let raw = tokio::task::spawn_blocking(sample_host)
                    .await
                    .unwrap_or_default();
                let sample = raw.compare(&previous);
                if last_metrics.elapsed() >= Duration::from_secs(30) {
                    let cpu = raw.process.zip(previous.process).and_then(
                        |((when, ticks, _), (before, old, _))| {
                            let elapsed = when.saturating_duration_since(before).as_secs_f64();
                            (clock_ticks > 0 && elapsed > 0.0).then(|| {
                                ticks.saturating_sub(old) as f64 * 100.0
                                    / (clock_ticks as f64 * elapsed)
                            })
                        },
                    );
                    crate::diagnostic::event(format!(
                        "INFO stage=process_resources rss_kib={:?} cpu_core_pct={cpu:?}",
                        raw.process.map(|(_, _, rss)| rss)
                    ));
                    last_metrics = Instant::now();
                }
                previous = raw;
                let now = Instant::now();
                let lag = lag.max(now.saturating_duration_since(started));
                // CPU contention alone is not proof that new-flow admission should stop.
                let busy = tcp.available_permits() <= capacity.tcp_total / 4
                    || udp.available_permits() <= capacity.udp_total / 4;
                if gate.enabled {
                    let before = state.blocked;
                    state.observe(sample.classify(busy));
                    gate.blocked.store(state.blocked, Ordering::Relaxed);
                    if before != state.blocked {
                        crate::diagnostic::event(format!(
                            "WARN stage=relay_overload blocked={} memory_kib={:?} cpu_psi={:?}",
                            state.blocked,
                            sample.memory.map(|(_, a)| a),
                            sample.cpu_psi
                        ));
                    }
                }
                // Active UDP traffic needs independent protection even with few flows
                // or when the administrator disables the new-flow admission gate.
                let mut pressure = sample.packet_pressure(lag);
                // Interface-wide drops can be unrelated to our sockets. Require
                // a second local signal before imposing an automatic PPS guard.
                if pressure == Pressure::High
                    && sample.net == Some(Pressure::High)
                    && sample.classify(false) == Pressure::Low
                    && lag < Duration::from_millis(75)
                    && sample.cpu_psi.is_some_and(|v| v < 15.0)
                    && sample.local != Some(Pressure::Unknown)
                {
                    pressure = Pressure::Middle;
                }
                if gate.enabled {
                    let before = gate.growth_blocked.load(Ordering::Relaxed);
                    let growth_pressure = sample.growth_pressure(lag);
                    let after = match growth_pressure {
                        Pressure::High | Pressure::Middle => {
                            clear_growth = 0;
                            true
                        }
                        Pressure::Low => {
                            clear_growth = clear_growth.saturating_add(1);
                            before && clear_growth < 3
                        }
                        // A kernel without PSI can still report healthy memory and
                        // scheduling. Require twice the normal recovery interval.
                        Pressure::Unknown
                            if sample.memory.is_some()
                                && sample.cpu_psi.is_none()
                                && sample.local != Some(Pressure::Unknown) =>
                        {
                            clear_growth = clear_growth.saturating_add(1);
                            before && clear_growth < 6
                        }
                        // No cgroup counters but healthy host memory, PSI and
                        // event-loop lag. Recover gradually within hard credit caps.
                        Pressure::Unknown
                            if sample.memory.is_some()
                                && sample.cpu_psi.is_some_and(|v| v < 15.0)
                                && lag < Duration::from_millis(75) =>
                        {
                            clear_growth = clear_growth.saturating_add(1);
                            before && clear_growth < 6
                        }
                        Pressure::Unknown => {
                            clear_growth = 0;
                            before
                        }
                    };
                    gate.growth_blocked.store(after, Ordering::Relaxed);
                    if before != after {
                        crate::diagnostic::event(format!(
                            "INFO stage=relay_growth blocked={after} pressure={growth_pressure:?}"
                        ));
                    }
                }
                let before = guard;
                pps.observe(pressure);
                if pps.active {
                    if let Some(start) = sampling.take() {
                        let count = budgets.measure(false);
                        guard = emergency_rate(count, now.saturating_duration_since(start));
                    }
                    budgets.publish(guard, now);
                } else if pps.high == 1 {
                    sampling = Some(now);
                    budgets.measure(true);
                } else if sampling.take().is_some() || guard != 0 {
                    guard = 0;
                    budgets.measure(false);
                }
                if before != guard {
                    crate::diagnostic::event(format!(
                        "INFO stage=udp_pps_protection effective={} lag_ms={} memory_kib={:?} cpu_psi={:?} local_pressure={:?} net_pressure={:?}",
                        budgets.status(),
                        lag.as_millis(),
                        sample.memory.map(|(_, a)| a),
                        sample.cpu_psi,
                        sample.local,
                        sample.net
                    ));
                }
                deadline = Instant::now() + Duration::from_secs(2);
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
    }
}
#[derive(Default, Clone, Copy)]
struct Sample {
    memory: Option<(u64, u64)>,
    cpu_psi: Option<f64>,
    local: Option<Pressure>,
    net: Option<Pressure>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pressure {
    High,
    Middle,
    Low,
    Unknown,
}
impl Sample {
    // H2 receive-credit growth is a host resource decision, not a UDP loss decision.
    fn growth_pressure(self, lag: Duration) -> Pressure {
        let host = self.classify(false);
        if host == Pressure::High
            || lag >= Duration::from_millis(250)
            || self.cpu_psi.is_some_and(|v| v >= 50.0)
        {
            return Pressure::High;
        }
        if host == Pressure::Middle
            || lag >= Duration::from_millis(75)
            || self.cpu_psi.is_some_and(|v| v >= 15.0)
        {
            return Pressure::Middle;
        }
        if self.memory.is_none() || self.cpu_psi.is_none() || self.local == Some(Pressure::Unknown)
        {
            return Pressure::Unknown;
        }
        Pressure::Low
    }
    fn packet_pressure(self, lag: Duration) -> Pressure {
        // Do not require a nearly full flow pool: one busy flow can exhaust CPU.
        if matches!(self.net, Some(Pressure::High))
            || lag >= Duration::from_millis(250)
            || matches!(self.classify(false), Pressure::High)
            || self.cpu_psi.is_some_and(|v| v >= 50.0)
        {
            return Pressure::High;
        }
        if matches!(self.net, Some(Pressure::Middle))
            || lag >= Duration::from_millis(75)
            || matches!(self.classify(false), Pressure::Middle)
            || self.cpu_psi.is_some_and(|v| v >= 15.0)
        {
            return Pressure::Middle;
        }
        // Missing either sensor is not evidence of spare capacity.
        if self.memory.is_none()
            || self.cpu_psi.is_none()
            || self.net.is_none()
            || matches!(self.net, Some(Pressure::Unknown))
            || matches!(self.local, Some(Pressure::Unknown))
        {
            return Pressure::Unknown;
        }
        Pressure::Low
    }
    fn classify(self, busy: bool) -> Pressure {
        let memory = self.memory.map(|(total, available)| {
            let low = (total / 20).clamp(32 * 1024, 256 * 1024);
            let clear = (total / 10).clamp(64 * 1024, 512 * 1024);
            if available < low {
                Pressure::High
            } else if available >= clear {
                Pressure::Low
            } else {
                Pressure::Middle
            }
        });
        if matches!(self.local, Some(Pressure::High))
            || matches!(memory, Some(Pressure::High))
            || busy && self.cpu_psi.is_some_and(|v| v >= 85.0)
        {
            return Pressure::High;
        }
        if matches!(self.local, Some(Pressure::Middle))
            || matches!(memory, Some(Pressure::Middle))
            || busy && self.cpu_psi.is_some_and(|v| v >= 50.0)
        {
            return Pressure::Middle;
        }
        if memory.is_none() && self.cpu_psi.is_none() {
            return Pressure::Unknown;
        }
        Pressure::Low
    }
}
// Only sustained high pressure engages the aggregate circuit breaker.
fn emergency_rate(packets: u64, interval: Duration) -> u64 {
    // 15% relief relative to offered load. The old emergency tier is a floor
    // for sparse samples. Never repeatedly compound the reduction.
    ((packets as f64 * 0.85 / interval.as_secs_f64().max(0.001)) as u64)
        .clamp(18_750, u32::MAX as u64)
}
#[derive(Default)]
struct PpsController {
    active: bool,
    high: u8,
    clear: u8,
}
impl PpsController {
    fn observe(&mut self, p: Pressure) {
        if p == Pressure::High {
            self.high = self.high.saturating_add(1);
            self.clear = 0;
            if self.high >= 2 {
                self.active = true;
            }
        } else {
            self.high = 0;
            self.clear = self.clear.saturating_add(1);
            if self.clear >= 3 {
                self.active = false;
            }
        }
    }
}
#[derive(Default)]
struct Hysteresis {
    blocked: bool,
    high: u8,
    low: u8,
    unknown: u8,
}
impl Hysteresis {
    fn observe(&mut self, p: Pressure) {
        match p {
            Pressure::High => {
                self.high = self.high.saturating_add(1);
                self.low = 0;
                self.unknown = 0;
                if self.high >= 2 {
                    self.blocked = true;
                }
            }
            Pressure::Low => {
                self.low = self.low.saturating_add(1);
                self.high = 0;
                self.unknown = 0;
                if self.low >= 3 {
                    self.blocked = false;
                }
            }
            Pressure::Middle => {
                self.high = 0;
                self.low = 0;
                self.unknown = 0;
            }
            // If sensors disappear, return to the original hard admission caps instead
            // of permanently denying all flows. Authentication and caps never change.
            Pressure::Unknown => {
                self.high = 0;
                self.low = 0;
                self.unknown = self.unknown.saturating_add(1);
                if self.unknown >= 3 {
                    self.blocked = false;
                }
            }
        }
    }
}
fn memory(text: &str) -> Option<(u64, u64)> {
    fn field(text: &str, key: &str) -> Option<u64> {
        text.lines().find_map(|l| {
            l.strip_prefix(key)
                .and_then(|v| v.split_whitespace().next()?.parse().ok())
        })
    }
    let total = field(text, "MemTotal:")?;
    let available = field(text, "MemAvailable:")?;
    (total > 0 && available <= total).then_some((total, available))
}
fn cpu_psi(text: &str) -> Option<f64> {
    let v = text
        .lines()
        .find(|l| l.starts_with("some "))?
        .split_whitespace()
        .find_map(|v| v.strip_prefix("avg10="))?
        .parse::<f64>()
        .ok()?;
    (v.is_finite() && (0.0..=100.0).contains(&v)).then_some(v)
}
// All interfaces in this network namespace, including virtual links. Per-interface
// deltas avoid treating interface creation/reset as new packet loss. These are
// kernel drop/error signals, not a claim to measure link utilization.
#[derive(Clone, Copy, Default)]
struct NetCounters {
    packets: u64,
    drops: u64,
}
fn net_counters(text: &str) -> Option<std::collections::HashMap<String, NetCounters>> {
    let mut out = std::collections::HashMap::new();
    for line in text.lines().skip(2) {
        let (name, values) = line.split_once(':')?;
        let name = name.trim();
        let v = values
            .split_whitespace()
            .map(str::parse::<u64>)
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        if v.len() != 16 || name.is_empty() {
            return None;
        }
        out.insert(
            name.to_owned(),
            NetCounters {
                packets: v[1].saturating_add(v[9]),
                drops: [v[2], v[3], v[10], v[11]]
                    .into_iter()
                    .fold(0u64, u64::saturating_add),
            },
        );
    }
    (!out.is_empty()).then_some(out)
}
fn network_pressure(
    old: &std::collections::HashMap<String, NetCounters>,
    new: &std::collections::HashMap<String, NetCounters>,
) -> Option<Pressure> {
    let mut compared = false;
    let mut result = Pressure::Low;
    for (name, n) in new {
        let Some(o) = old.get(name) else {
            continue;
        };
        let (Some(p), Some(d)) = (
            n.packets.checked_sub(o.packets),
            n.drops.checked_sub(o.drops),
        ) else {
            continue;
        };
        compared = true;
        if d >= 100 && d.saturating_mul(100) >= p.max(1) {
            return Some(Pressure::High);
        }
        if d >= 10 && d.saturating_mul(1000) >= p.max(1) {
            result = Pressure::Middle;
        }
    }
    compared.then_some(result)
}
fn softnet(text: &str) -> Option<(u64, u64)> {
    let mut dropped = 0u64;
    let mut squeeze = 0u64;
    let mut any = false;
    for line in text.lines() {
        let mut v = line.split_whitespace();
        v.next()?;
        dropped = dropped.saturating_add(u64::from_str_radix(v.next()?, 16).ok()?);
        squeeze = squeeze.saturating_add(u64::from_str_radix(v.next()?, 16).ok()?);
        any = true;
    }
    any.then_some((dropped, squeeze))
}
fn udp_errors(text: &str) -> Option<u64> {
    let mut lines = text.lines().filter_map(|l| l.strip_prefix("Udp:"));
    let keys = lines.next()?.split_whitespace();
    let values = lines.next()?.split_whitespace();
    let mut found = 0;
    let mut total = 0u64;
    for (k, v) in keys.zip(values) {
        if matches!(k, "RcvbufErrors" | "SndbufErrors") {
            total = total.saturating_add(v.parse::<u64>().ok()?);
            found += 1;
        }
    }
    (found == 2).then_some(total)
}
fn pressure_max(a: Pressure, b: Pressure) -> Pressure {
    match (a, b) {
        (Pressure::High, _) | (_, Pressure::High) => Pressure::High,
        (Pressure::Middle, _) | (_, Pressure::Middle) => Pressure::Middle,
        (Pressure::Unknown, _) | (_, Pressure::Unknown) => Pressure::Unknown,
        _ => Pressure::Low,
    }
}
fn read(path: impl AsRef<std::path::Path>) -> Option<String> {
    std::fs::read_to_string(path).ok()
}
fn field(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|l| {
        let mut v = l.split_whitespace();
        (v.next()? == key).then(|| v.next()?.parse().ok()).flatten()
    })
}
// Resolve the process's cgroup v2 mount, including delegated mount roots. Reject
// ambiguous escaped paths rather than reading an unrelated cgroup. Walk ancestors
// because a parent may impose a tighter memory or CPU quota than the leaf.
fn cgroup_path(cgroup: &str, mounts: &str) -> Option<(std::path::PathBuf, std::path::PathBuf)> {
    locate_group(cgroup, mounts, false)
}
fn locate_group(
    cgroup: &str,
    mounts: &str,
    legacy: bool,
) -> Option<(std::path::PathBuf, std::path::PathBuf)> {
    use std::path::{Path, PathBuf};
    let group = Path::new(cgroup.lines().find_map(|l| {
        if !legacy {
            return l.strip_prefix("0::");
        }
        let mut parts = l.splitn(3, ':');
        parts.next()?;
        if !parts.next()?.split(',').any(|v| v == "memory") {
            return None;
        }
        parts.next()
    })?);
    if !group.is_absolute()
        || group
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }
    let mut best = None;
    let mut depth = 0;
    for line in mounts.lines() {
        let Some((before, after)) = line.split_once(" - ") else {
            continue;
        };
        let mut fields = after.split_whitespace();
        if fields.next() != Some(if legacy { "cgroup" } else { "cgroup2" })
            || (legacy
                && !fields
                    .nth(1)
                    .is_some_and(|opts| opts.split(',').any(|v| v == "memory")))
        {
            continue;
        }
        let parts = before.split_whitespace().collect::<Vec<_>>();
        if parts.len() < 5 || parts[3].contains('\\') || parts[4].contains('\\') {
            continue;
        }
        let root = Path::new(parts[3]);
        let mount = PathBuf::from(parts[4]);
        if !mount.is_absolute() {
            continue;
        }
        let rel = if let Ok(rel) = group.strip_prefix(root) {
            rel
        } else if group == Path::new("/") {
            Path::new("")
        } else {
            continue;
        };
        let n = root.components().count();
        if n >= depth {
            depth = n;
            best = Some((mount.join(rel), mount));
        }
    }
    best
}
// Reuse the process-aware v2 path for startup capacity as well as live pressure.
pub(crate) fn memory_limit_mib() -> Option<usize> {
    let groups = read("/proc/self/cgroup")?;
    let mounts = read("/proc/self/mountinfo")?;
    [false, true]
        .into_iter()
        .filter_map(|legacy| {
            let (leaf, mount) = locate_group(&groups, &mounts, legacy)?;
            ancestor_memory_limit(&leaf, &mount, |dir| {
                read(dir.join(if legacy {
                    "memory.limit_in_bytes"
                } else {
                    "memory.max"
                }))
            })
        })
        .min()
}
fn ancestor_memory_limit(
    leaf: &std::path::Path,
    mount: &std::path::Path,
    mut read_limit: impl FnMut(&std::path::Path) -> Option<String>,
) -> Option<usize> {
    leaf.ancestors()
        .take(64)
        .take_while(|dir| dir.starts_with(mount))
        .filter_map(|dir| read_limit(dir)?.trim().parse::<u64>().ok())
        .filter(|&bytes| bytes < (1u64 << 60))
        .map(|bytes| usize::try_from(bytes / 1048576).unwrap_or(usize::MAX))
        .min()
}
#[derive(Default)]
struct RawPressure {
    process: Option<(Instant, u64, u64)>,
    memory: Option<(u64, u64)>,
    cpu_psi: Option<f64>,
    local: Option<Pressure>,
    cpu: std::collections::HashMap<std::path::PathBuf, (u64, u64)>,
    net: Option<std::collections::HashMap<String, NetCounters>>,
    soft: Option<(u64, u64)>,
    udp: Option<u64>,
    udp6: Option<u64>,
}
impl RawPressure {
    fn compare(&self, old: &Self) -> Sample {
        let mut local = self.local;
        for (path, (periods, throttled)) in &self.cpu {
            if let Some((op, ot)) = old.cpu.get(path)
                && let (Some(p), Some(t)) = (periods.checked_sub(*op), throttled.checked_sub(*ot))
                && p >= 5
            {
                let pressure = if t.saturating_mul(2) >= p {
                    Pressure::High
                } else if t.saturating_mul(5) >= p {
                    Pressure::Middle
                } else {
                    Pressure::Low
                };
                local = Some(pressure_max(local.unwrap_or(Pressure::Low), pressure));
            }
        }
        let mut net = self
            .net
            .as_ref()
            .zip(old.net.as_ref())
            .and_then(|(n, o)| network_pressure(o, n));
        if let Some((n, o)) = self.soft.zip(old.soft)
            && let (Some(d), Some(t)) = (n.0.checked_sub(o.0), n.1.checked_sub(o.1))
        {
            let p = if d >= 100 || t >= 500 {
                Pressure::High
            } else if d >= 10 || t >= 100 {
                Pressure::Middle
            } else {
                Pressure::Low
            };
            net = Some(pressure_max(net.unwrap_or(Pressure::Unknown), p));
        }
        for pair in [self.udp.zip(old.udp), self.udp6.zip(old.udp6)]
            .into_iter()
            .flatten()
        {
            if let Some(d) = pair.0.checked_sub(pair.1) {
                let p = if d >= 100 {
                    Pressure::High
                } else if d >= 10 {
                    Pressure::Middle
                } else {
                    Pressure::Low
                };
                net = Some(pressure_max(net.unwrap_or(Pressure::Unknown), p));
            }
        }
        Sample {
            memory: self.memory,
            cpu_psi: self.cpu_psi,
            local,
            net,
        }
    }
}
// /proc/self/stat field 14/15 are user/system CPU ticks. The command may
// contain spaces or parentheses, so parse from the last closing parenthesis.
fn process_ticks(stat: &str) -> Option<u64> {
    let (_, fields) = stat.rsplit_once(')')?;
    let mut v = fields.split_whitespace();
    let user = v.nth(11)?.parse::<u64>().ok()?;
    let system = v.next()?.parse::<u64>().ok()?;
    user.checked_add(system)
}
fn sample_host() -> RawPressure {
    let mut raw = RawPressure {
        memory: read("/proc/meminfo").and_then(|v| memory(&v)),
        cpu_psi: read("/proc/pressure/cpu").and_then(|v| cpu_psi(&v)),
        net: read("/proc/net/dev").and_then(|v| net_counters(&v)),
        soft: read("/proc/net/softnet_stat").and_then(|v| softnet(&v)),
        udp: read("/proc/net/snmp").and_then(|v| udp_errors(&v)),
        udp6: read("/proc/net/snmp6").and_then(|v| {
            Some(field(&v, "Udp6RcvbufErrors")?.saturating_add(field(&v, "Udp6SndbufErrors")?))
        }),
        ..RawPressure::default()
    };
    raw.process = read("/proc/self/stat")
        .and_then(|v| process_ticks(&v))
        .zip(read("/proc/self/status").and_then(|v| field(&v, "VmRSS:")))
        .map(|(ticks, rss)| (Instant::now(), ticks, rss));
    if let Some((leaf, mount)) = read("/proc/self/cgroup")
        .zip(read("/proc/self/mountinfo"))
        .and_then(|(c, m)| cgroup_path(&c, &m))
    {
        let mut local = Pressure::Low;
        let mut any = false;
        for dir in leaf.ancestors().take(64) {
            if !dir.starts_with(&mount) {
                break;
            }
            if let Some(current) =
                read(dir.join("memory.current")).and_then(|v| v.trim().parse::<u64>().ok())
            {
                for limit in ["memory.max", "memory.high"] {
                    if let Some(max) =
                        read(dir.join(limit)).and_then(|v| v.trim().parse::<u64>().ok())
                    {
                        any = true;
                        let p = if current.saturating_mul(100) >= max.saturating_mul(95) {
                            Pressure::High
                        } else if current.saturating_mul(100) >= max.saturating_mul(85) {
                            Pressure::Middle
                        } else {
                            Pressure::Low
                        };
                        local = pressure_max(local, p);
                    }
                }
            }
            for sensor in ["cpu.pressure", "memory.pressure", "io.pressure"] {
                if let Some(v) = read(dir.join(sensor)).and_then(|v| cpu_psi(&v)) {
                    any = true;
                    let p = if v >= 50.0 {
                        Pressure::High
                    } else if v >= 15.0 {
                        Pressure::Middle
                    } else {
                        Pressure::Low
                    };
                    local = pressure_max(local, p);
                }
            }
            if let Some((p, t)) = read(dir.join("cpu.stat"))
                .and_then(|v| Some((field(&v, "nr_periods")?, field(&v, "nr_throttled")?)))
            {
                any = true;
                raw.cpu.insert(dir.to_path_buf(), (p, t));
            }
            if dir == mount.as_path() {
                break;
            }
        }
        raw.local = Some(if any { local } else { Pressure::Unknown });
    } else if read("/proc/self/cgroup").is_some_and(|v| v.lines().any(|l| l.starts_with("0::"))) {
        raw.local = Some(Pressure::Unknown);
    }
    raw
}

