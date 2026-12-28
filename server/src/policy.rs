//! 编译服务端路由规则，复核域名、地址和端口。

use super::*;
use ipnet::IpNet;
use serde::Deserialize;

#[derive(Clone, Copy, Default, Deserialize, PartialEq)]
pub enum DomainStrategy {
    #[default]
    AsIs,
    IPIfNonMatch,
    IPOnDemand,
}
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Verdict {
    Allow,
    Block,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressRule {
    action: Verdict,
    domain: Option<String>,
    cidr: Option<IpNet>,
    port: Option<u16>,
    protocol: Option<String>,
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub sniffing: bool,
    #[serde(rename = "domainStrategy", alias = "domain_strategy")]
    pub strategy: DomainStrategy,
    pub egress_rules: Vec<EgressRule>,
    pub block_domains: Vec<String>,
    pub block_cidrs: Vec<IpNet>,
    pub block_ports: Vec<u16>,
    pub dns_enabled: bool,
    #[serde(deserialize_with = "resolver_list")]
    pub relay_dns_resolvers: Vec<std::net::Ipv4Addr>,
    pub dns_system_fallback: bool,
    pub dns_endpoints: Vec<crate::doh::Endpoint>,
    pub doh_ech: Option<crate::doh::Doh>,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            sniffing: true,
            strategy: DomainStrategy::AsIs,
            egress_rules: Vec::new(),
            block_domains: Vec::new(),
            block_cidrs: Vec::new(),
            block_ports: Vec::new(),
            dns_enabled: true,
            relay_dns_resolvers: Vec::new(),
            dns_system_fallback: false,
            dns_endpoints: Vec::new(),
            doh_ech: None,
        }
    }
}
fn resolver_list<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Vec<std::net::Ipv4Addr>, D::Error> {
    use serde::de::Error;
    let values = Vec::<String>::deserialize(d)?;
    let mut out = Vec::new();
    for item in values {
        let ips=match item.as_str(){
            "https://cloudflare-dns.com/dns-query"|"one.one.one.one"|"one.one.one.one:853"|"tls://one.one.one.one:853"=>vec![[1,1,1,1].into(),[1,0,0,1].into()],
            _=>vec![item.parse::<std::net::Ipv4Addr>().map_err(|_|D::Error::custom("unsupported DNS endpoint: use a supported numeric bootstrap or Cloudflare endpoint"))?],
        };
        for ip in ips {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
        if out.len() > 15 {
            return Err(D::Error::custom("relay DNS resolver limit"));
        }
    }
    Ok(out)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    host: String,
    port: u16,
    client_addresses: Option<Vec<IpAddr>>,
}
pub fn valid(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name
            .rsplit('.')
            .next()
            .is_some_and(|s| s.bytes().any(|b| b.is_ascii_alphabetic()))
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
impl Policy {
    // 只决定本节点是否允许出站。域名与地址必须来自同一次绑定验证，规则不能覆盖强制封禁。
    pub(crate) fn permits(
        &self,
        name: Option<&str>,
        ip: IpAddr,
        port: u16,
        protocol: &str,
    ) -> bool {
        if self.denied(ip)
            || self.block_ports.contains(&port)
            || name.is_some_and(|n| self.blocked(n, port))
        {
            return false;
        }
        if self.egress_rules.is_empty() {
            return true;
        }
        let pass = |with_ip: bool| {
            self.egress_rules
                .iter()
                .find(|r| {
                    if r.protocol.as_deref().is_some_and(|p| p != protocol)
                        || r.port.is_some_and(|n| n != port)
                    {
                        return false;
                    }
                    if let Some(d) = r.domain.as_deref() {
                        let Some(n) = name else {
                            return false;
                        };
                        if n != d
                            && !n
                                .strip_suffix(d)
                                .is_some_and(|prefix| prefix.ends_with('.'))
                        {
                            return false;
                        }
                    }
                    r.cidr
                        .is_none_or(|net| with_ip && net.contains(&ip.to_canonical()))
                })
                .map(|r| matches!(r.action, Verdict::Allow))
        };
        let result = match (name, self.strategy) {
            (None, _) | (_, DomainStrategy::IPOnDemand) => pass(true),
            (_, DomainStrategy::AsIs) => pass(false),
            (_, DomainStrategy::IPIfNonMatch) => pass(false).or_else(|| pass(true)),
        };
        result.unwrap_or(true)
    }
    pub fn check(&self) -> Result<()> {
        for rule in &self.egress_rules {
            ensure!(
                rule.port != Some(0)
                    && rule
                        .protocol
                        .as_deref()
                        .is_none_or(|v| matches!(v, "tcp" | "udp"))
                    && rule
                        .domain
                        .as_ref()
                        .is_none_or(|v| valid(v) && v == &v.to_ascii_lowercase()),
                "invalid egress rule"
            );
        }
        ensure!(
            self.relay_dns_resolvers.len() <= 15,
            "relay DNS resolver limit"
        );
        ensure!(self.dns_endpoints.len() <= 15, "custom DNS resolver limit");
        let mut seen = std::collections::HashSet::new();
        for endpoint in &self.dns_endpoints {
            ensure!(
                seen.insert(endpoint.bootstrap) && !self.denied(endpoint.bootstrap.into()),
                "custom DNS bootstrap must be unique and allowed"
            );
            #[cfg(target_os = "linux")]
            ensure!(
                crate::vpn::eligible_public(endpoint.bootstrap),
                "non-public custom DNS resolver"
            );
            endpoint.check()?;
        }
        ensure!(
            self.relay_dns_resolvers
                .iter()
                .all(|ip| !self.denied((*ip).into()) && self.supports_resolver(*ip)),
            "invalid relay DNS resolver"
        );
        #[cfg(target_os = "linux")]
        ensure!(
            self.relay_dns_resolvers
                .iter()
                .all(|ip| crate::vpn::eligible_public(*ip)),
            "non-public relay DNS resolver"
        );
        if let Some(d) = &self.doh_ech {
            ensure!(self.dns_enabled, "DoH requires DNS");
            let addr = d.bootstrap();
            ensure!(
                !self.denied(addr.ip())
                    && !self.block_ports.contains(&addr.port())
                    && !addr.ip().is_loopback()
                    && !addr.ip().is_unspecified()
                    && !addr.ip().is_multicast(),
                "blocked ECH resolver"
            );
            #[cfg(target_os = "linux")]
            ensure!(
                crate::relay::public_address(addr.ip()),
                "non-public ECH resolver"
            );
            d.config()?;
        }
        ensure!(
            self.block_domains
                .iter()
                .all(|s| valid(s) && s == &s.to_ascii_lowercase())
                && !self.block_ports.contains(&0),
            "invalid route rule"
        );
        Ok(())
    }
    // Only the static deny policy is exported, never a user's targets. If too large for
    // the client rule compiler, direct traffic fails closed (relay is unaffected).
    pub(crate) fn direct_policy_rules(&self) -> Option<String> {
        if self.block_domains.len() + self.block_cidrs.len() + self.block_ports.len() > 127 {
            return None;
        }
        let mut out = String::new();
        for domain in &self.block_domains {
            out.push_str(&format!("block domain:{domain}\n"));
        }
        for cidr in &self.block_cidrs {
            out.push_str(&format!("block {cidr}\n"));
        }
        for port in &self.block_ports {
            out.push_str(&format!("block port={port}\n"));
        }
        out.push_str("server all");
        if out.len() > 16384 { None } else { Some(out) }
    }
    pub(crate) fn supports_resolver(&self, ip: std::net::Ipv4Addr) -> bool {
        self.dns_endpoints.iter().any(|e| e.bootstrap == ip) || crate::doh::dot_name(ip).is_some()
    }
    pub(crate) fn blocked(&self, host: &str, port: u16) -> bool {
        rtc_target(host, port)
            || self.block_ports.contains(&port)
            || self
                .block_domains
                .iter()
                .any(|name| host == name || host.ends_with(&format!(".{name}")))
    }
    pub(crate) fn denied(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.block_cidrs.iter().any(|n| n.contains(&ip))
    }
    pub async fn resolve(&self, body: &[u8]) -> Result<String> {
        let q: Query = serde_json::from_slice(body)?;
        let host = q.host.to_ascii_lowercase();
        ensure!(q.port > 0, "port");
        let deny = json!({"route":"block","addresses":[]}).to_string();
        let client_addresses = if let Some(values) = q.client_addresses {
            ensure!(
                (1..=16).contains(&values.len()),
                "invalid client address count"
            );
            let mut canonical = Vec::with_capacity(values.len());
            for ip in values {
                let ip = ip.to_canonical();
                if self.denied(ip) {
                    return Ok(deny);
                }
                if !canonical.contains(&ip) {
                    canonical.push(ip);
                }
            }
            Some(canonical)
        } else {
            None
        };
        if self.blocked(&host, q.port) {
            return Ok(deny);
        }
        let mut addresses = Vec::new();
        if let Ok(ip) = host.parse::<IpAddr>() {
            addresses.push(ip);
        } else if let Some(d) = &self.doh_ech {
            ensure!(
                valid(&host) && !self.blocked(&host, 53),
                "domain or DNS blocked"
            );
            addresses = timeout(Duration::from_secs(5), d.lookup(&host, self, q.port)).await??;
        } else {
            ensure!(self.dns_enabled && valid(&host), "invalid or disabled DNS");
            addresses = timeout(
                Duration::from_secs(8),
                crate::doh::lookup_encrypted(&host, self, q.port),
            )
            .await??;
        }
        ensure!(!addresses.is_empty(), "empty");
        if addresses.iter().any(|ip| self.denied(*ip)) {
            return Ok(deny);
        }
        if addresses.iter().any(|ip| {
            !self.permits(
                host.parse::<IpAddr>().is_err().then_some(host.as_str()),
                *ip,
                q.port,
                "tcp",
            )
        }) {
            return Ok(deny);
        }
        if let Some(client) = client_addresses {
            // Trust neither resolver alone. The client can narrow, never widen,
            // the server-reviewed addresses. Do not expose unchecked extras.
            if client
                .iter()
                .any(|ip| !addresses.iter().any(|a| a.to_canonical() == *ip))
            {
                return Ok(deny);
            }
            return Ok(json!({"route":"direct","addresses":client}).to_string());
        }
        Ok(json!({"route":"direct","addresses":addresses}).to_string())
    }
}


fn rtc_target(host: &str, port: u16) -> bool {
    if matches!(port, 3478 | 5349 | 19302..=19309) {
        return true;
    }
    host.split('.').any(|label| {
        let label = label.strip_prefix('_').unwrap_or(label);
        ["stun", "stuns", "turn", "turns", "webrtc"]
            .iter()
            .any(|base| {
                let Some(tail) = label.strip_prefix(base) else {
                    return false;
                };
                let digits = tail.bytes().take_while(u8::is_ascii_digit).count();
                digits <= 3
                    && (digits == tail.len()
                        || tail[digits..].starts_with('-') && tail.len() > digits + 1)
            })
    })
}
fn stun(b: &[u8]) -> bool {
    b.len() >= 8 && b[0] & 192 == 0 && b[3] & 3 == 0 && b[4..8] == [0x21, 0x12, 0xa4, 0x42]
}
pub(crate) fn rtc_packet(b: &[u8]) -> bool {
    (b.len() >= 20 && stun(b) && 20 + u16::from_be_bytes([b[2], b[3]]) as usize <= b.len())
        || (b.len() >= 25
            && b[0] == 22
            && b[1] == 254
            && matches!(b[2], 255 | 253 | 252)
            && b[13] == 1
            && 13 + u16::from_be_bytes([b[11], b[12]]) as usize <= b.len())
}
#[derive(Default)]
pub(crate) struct TcpPrefix {
    buf: [u8; 10],
    used: usize,
}
impl TcpPrefix {
    pub(crate) fn blocked(&mut self, b: &[u8]) -> bool {
        if self.used == 10 {
            return false;
        }
        let k = b.len().min(10 - self.used);
        self.buf[self.used..self.used + k].copy_from_slice(&b[..k]);
        self.used += k;
        let p = &self.buf[..self.used];
        stun(p)
            || (p.len() == 10
                && stun(&p[2..])
                && u16::from_be_bytes([p[0], p[1]]) as usize
                    == 20 + u16::from_be_bytes([p[4], p[5]]) as usize)
    }
}

// 每条 TCP 流只观察首个请求。分片到达即转发，不因嗅探等待，域名只能收紧原策略。
#[derive(Default)]
pub(crate) struct NameHint {
    buf: Vec<u8>,
    cursor: usize,
    records: usize,
    done: bool,
}
impl NameHint {
    pub fn denied(&mut self, chunk: &[u8], policy: &Policy, port: u16, ip: IpAddr) -> bool {
        if self.done || chunk.is_empty() {
            return false;
        }
        if self.buf.is_empty() && chunk[0] != 22 && !chunk[0].is_ascii_uppercase() {
            self.done = true;
            return false;
        }
        let old = self.buf.len();
        self.buf
            .extend_from_slice(&chunk[..chunk.len().min(8192 - old)]);
        let tls = self.buf[0] == 22;
        if tls {
            // 只检查完整记录的边界。已解析的记录不因短读而反复扫描。
            while self.cursor + 5 <= self.buf.len() {
                let record = &self.buf[self.cursor..];
                let len = word(&record[3..]);
                if record[..2] != [22, 3]
                    || len == 0
                    || self.cursor + 5 + len > 8192
                    || self.records >= 32
                {
                    self.done = true;
                    self.buf = Vec::new();
                    return false;
                }
                if record.len() < len + 5 {
                    break;
                }
                self.cursor += 5 + len;
                self.records += 1;
                let payload = self.cursor - 5 * self.records;
                if payload < 4 {
                    continue;
                }
                let mut head = [0; 4];
                let mut pos = 0;
                let mut filled = 0;
                while filled < 4 {
                    let n = word(&self.buf[pos + 3..]);
                    let take = n.min(4 - filled);
                    head[filled..filled + take].copy_from_slice(&self.buf[pos + 5..pos + 5 + take]);
                    filled += take;
                    pos += 5 + n;
                }
                if head[0] != 1 || head[1] != 0 || word(&head[2..]) > 8183 {
                    self.done = true;
                    self.buf = Vec::new();
                    return false;
                }
                if payload >= 4 + word(&head[2..]) {
                    self.done = true;
                    break;
                }
            }
        } else {
            self.done = self.buf[old.saturating_sub(3)..]
                .windows(4)
                .any(|w| w == b"\r\n\r\n");
        }
        if !self.done {
            if self.buf.len() >= 8192 {
                self.done = true;
                self.buf = Vec::new();
            }
            return false;
        }
        if tls && self.records > 1 {
            let (mut src, mut dst) = (0, 5);
            while src < self.cursor {
                let n = word(&self.buf[src + 3..]);
                self.buf.copy_within(src + 5..src + 5 + n, dst);
                src += n + 5;
                dst += n;
            }
            self.buf[3..5].copy_from_slice(&((dst - 5) as u16).to_be_bytes());
            self.buf.truncate(dst);
        }
        let name = if tls {
            sni(&self.buf)
        } else {
            http_host(&self.buf)
        };
        let denied = name
            .filter(|s| s.is_ascii() && s.len() <= 254)
            .is_some_and(|s| {
                let host = s.strip_suffix('.').unwrap_or(s).to_ascii_lowercase();
                valid(&host) && !policy.permits(Some(&host), ip, port, "tcp")
            });
        self.buf = Vec::new();
        denied
    }
}
fn http_host(buf: &[u8]) -> Option<&str> {
    let end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let mut lines = std::str::from_utf8(&buf[..end]).ok()?.split("\r\n");
    let first = lines.next()?;
    if !first.ends_with(" HTTP/1.1") && !first.ends_with(" HTTP/1.0") {
        return None;
    }
    let mut name = None;
    for line in lines {
        let (key, value) = line.split_once(':')?;
        if key.eq_ignore_ascii_case("host") {
            if name.is_some() {
                return None;
            }
            let value = value.trim();
            name = Some(match value.split_once(':') {
                Some((n, p)) => {
                    p.parse::<u16>().ok()?;
                    n
                }
                None => value,
            });
        }
    }
    name
}
fn word(b: &[u8]) -> usize {
    u16::from_be_bytes([b[0], b[1]]) as usize
}
fn take<'a>(data: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, tail) = data.split_at_checked(n)?;
    *data = tail;
    Some(head)
}
fn vector<'a>(data: &mut &'a [u8], short: bool) -> Option<&'a [u8]> {
    let size = if short {
        take(data, 1)?[0] as usize
    } else {
        word(take(data, 2)?)
    };
    take(data, size)
}
fn sni(mut data: &[u8]) -> Option<&str> {
    if take(&mut data, 2)? != [22, 3] {
        return None;
    }
    take(&mut data, 1)?;
    let mut record = vector(&mut data, false)?;
    if take(&mut record, 2)? != [1, 0] {
        return None;
    }
    let mut hello = vector(&mut record, false)?;
    take(&mut hello, 34)?;
    vector(&mut hello, true)?;
    vector(&mut hello, false)?;
    vector(&mut hello, true)?;
    let mut extensions = vector(&mut hello, false)?;
    if !hello.is_empty() {
        return None;
    }
    let mut name = None;
    while !extensions.is_empty() {
        let kind = word(take(&mut extensions, 2)?);
        let mut ext = vector(&mut extensions, false)?;
        // This parser feeds the deny check only. ECH does not hide outer SNI.
        if kind == 0 {
            let mut names = vector(&mut ext, false)?;
            if !ext.is_empty() || name.is_some() || take(&mut names, 1)?[0] != 0 {
                return None;
            }
            name = Some(std::str::from_utf8(vector(&mut names, false)?).ok()?);
            if !names.is_empty() {
                return None;
            }
        }
    }
    name
}

