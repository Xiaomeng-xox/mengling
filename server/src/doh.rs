//! 处理服务端加密 DNS 查询和按配置启用的系统解析。

use super::*;
use base64::Engine;
use hickory_proto::{
    op::{Message, MessageType, Query, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType},
};
use rustls::client::{EchConfig, EchStatus};
use rustls::pki_types::{EchConfigListBytes, ServerName};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Doh {
    host: String,
    address: SocketAddr,
    ech_config_base64: String,
    #[serde(skip)]
    pool: Arc<H2Pool>,
}
impl Doh {
    pub fn last_handshake(&self) -> &'static str {
        match self
            .pool
            .ech_state
            .load(std::sync::atomic::Ordering::Acquire)
        {
            1 => "accepted",
            2 => "failed",
            _ => "pending",
        }
    }
    pub fn bootstrap(&self) -> SocketAddr {
        self.address
    }
    pub fn config(&self) -> Result<rustls::ClientConfig> {
        ensure!(
            policy::valid(&self.host) && self.address.port() != 0,
            "invalid DoH resolver"
        );
        ensure!(
            self.ech_config_base64.len() <= 90000,
            "oversized ECH config"
        );
        let raw = base64::engine::general_purpose::STANDARD.decode(&self.ech_config_base64)?;
        let ech = EchConfig::new(
            EchConfigListBytes::from(raw),
            rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
        )?;
        let roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_ech(ech.into())?
        .with_root_certificates(roots)
        .with_no_client_auth();
        tls.alpn_protocols = vec![b"h2".to_vec()];
        Ok(tls)
    }
    pub async fn lookup(
        &self,
        host: &str,
        policy: &policy::Policy,
        port: u16,
    ) -> Result<Vec<IpAddr>> {
        ensure!(
            policy.dns_enabled
                && policy::valid(host)
                && !policy.blocked(host, port)
                && !policy.blocked(host, 53),
            "dns_policy"
        );
        let (mut a, b) = tokio::try_join!(
            self.lookup_kind(host, policy, port, RecordType::A),
            self.lookup_kind(host, policy, port, RecordType::AAAA)
        )?;
        for ip in b {
            if !a.contains(&ip) {
                a.push(ip);
            }
        }
        ensure!(a.len() <= 32, "too many addresses");
        Ok(a)
    }
    async fn lookup_kind(
        &self,
        host: &str,
        policy: &policy::Policy,
        port: u16,
        kind: RecordType,
    ) -> Result<Vec<IpAddr>> {
        let q = Query::query(Name::from_ascii(format!("{host}."))?, kind);
        let mut msg = Message::new();
        msg.set_recursion_desired(true)
            .set_id(0)
            .add_query(q.clone());
        let uri = format!("https://{}:{}/dns-query", self.host, self.address.port());
        let data = h2_exchange(
            &self.pool,
            self.address,
            &self.host,
            &uri,
            true,
            &msg.to_vec()?,
            16384,
            || Ok(Arc::new(self.config()?)),
        )
        .await?;
        let reply = Message::from_vec(&data)?;
        ensure!(
            !reply.truncated() && reply.response_code() == ResponseCode::NoError,
            "invalid answer"
        );
        route_addresses(policy, &reply, &q, port)
    }
}
// One multiplexed, authenticated connection per resolver identity. A generation
// prevents a failed old request from evicting a replacement created by another task.
type Sender = h2::client::SendRequest<Bytes>;
struct CachedH2 {
    generation: u64,
    sender: Sender,
    last: Arc<Mutex<Instant>>,
}
struct H2Pool {
    ech_state: std::sync::atomic::AtomicU8,
    slot: tokio::sync::Mutex<Option<CachedH2>>,
}
impl Default for H2Pool {
    fn default() -> Self {
        Self {
            ech_state: Default::default(),
            slot: tokio::sync::Mutex::new(None),
        }
    }
}
impl H2Pool {
    async fn checkout(
        &self,
        addr: SocketAddr,
        host: &str,
        ech: bool,
        config: &impl Fn() -> Result<Arc<rustls::ClientConfig>>,
    ) -> Result<(u64, Sender)> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let mut slot = self.slot.lock().await;
        if let Some(c) = slot.as_mut() {
            let mut last = c
                .last
                .lock()
                .map_err(|_| anyhow::anyhow!("dns_pool_lock"))?;
            if last.elapsed() < Duration::from_secs(30) {
                *last = Instant::now();
                return Ok((c.generation, c.sender.clone()));
            }
        }
        *slot = None;
        let socket = TcpStream::connect(addr).await?;
        socket.set_nodelay(true)?;
        let tls = tokio_rustls::TlsConnector::from(config()?)
            .connect(ServerName::try_from(host.to_owned())?, socket)
            .await
            .inspect_err(|_| {
                if ech {
                    self.ech_state
                        .store(2, std::sync::atomic::Ordering::Release);
                }
            })?;
        if ech {
            let accepted = tls.get_ref().1.ech_status() == EchStatus::Accepted;
            self.ech_state.store(
                if accepted { 1 } else { 2 },
                std::sync::atomic::Ordering::Release,
            );
        }
        ensure!(
            tls.get_ref().1.alpn_protocol() == Some(b"h2")
                && (!ech || tls.get_ref().1.ech_status() == EchStatus::Accepted),
            "dns_tls_policy"
        );
        let (sender, driver) = h2::client::handshake(tls).await?;
        let last = Arc::new(Mutex::new(Instant::now()));
        let driver_last = last.clone();
        tokio::spawn(async move {
            tokio::select! {_ = driver=>{},_ = async {
                loop{tokio::time::sleep(Duration::from_secs(5)).await;
                    if driver_last.lock().map_or(true,|t|t.elapsed()>=Duration::from_secs(30)){break;}}
            }=>{}}
        });
        let generation = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        *slot = Some(CachedH2 {
            generation,
            sender: sender.clone(),
            last,
        });
        Ok((generation, sender))
    }
    async fn evict(&self, generation: u64) {
        let mut slot = self.slot.lock().await;
        if slot.as_ref().is_some_and(|c| c.generation == generation) {
            *slot = None;
        }
    }
}
async fn h2_exchange(
    pool: &H2Pool,
    addr: SocketAddr,
    host: &str,
    uri: &str,
    ech: bool,
    data: &[u8],
    max: usize,
    config: impl Fn() -> Result<Arc<rustls::ClientConfig>>,
) -> Result<Vec<u8>> {
    ensure!((12..=4096).contains(&data.len()), "dns_size");
    // DNS queries are idempotent; retry once on a broken connection, never on another identity or in plaintext.
    for attempt in 0..2 {
        let (generation, sender) = timeout(
            Duration::from_millis(900),
            pool.checkout(addr, host, ech, &config),
        )
        .await
        .context("doh_connect_timeout")??;
        let result = timeout(Duration::from_millis(650), async {
            let mut sender = sender.ready().await?;
            let request = http::Request::post(uri)
                .header("accept", "application/dns-message")
                .header("content-type", "application/dns-message")
                .body(())?;
            let (response, mut tx) = sender.send_request(request, false)?;
            tx.send_data(Bytes::copy_from_slice(data), true)?;
            let response = response.await?;
            ensure!(
                response.status() == 200
                    && response
                        .headers()
                        .get("content-type")
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|v| v.split(';').next() == Some("application/dns-message")),
                "doh_response"
            );
            let mut stream = response.into_body();
            let mut reply = Vec::new();
            while let Some(chunk) = stream.data().await {
                let chunk = chunk?;
                ensure!(reply.len() + chunk.len() <= max, "dns_size");
                reply.extend_from_slice(&chunk);
                stream.flow_control().release_capacity(chunk.len())?;
            }
            validate_exchange(data, &reply)?;
            Ok::<Vec<u8>, anyhow::Error>(reply)
        })
        .await;
        match result {
            Ok(Ok(reply)) => return Ok(reply),
            failure => {
                pool.evict(generation).await;
                if attempt == 1 {
                    return failure.context("doh_timeout")?;
                }
            }
        }
    }
    anyhow::bail!("doh_unavailable")
}


/// Optional custom resolver. Its numeric bootstrap is also the client-visible selector.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub bootstrap: std::net::Ipv4Addr,
    doh_url: Option<String>,
    dot_server: Option<String>,
    #[serde(skip)]
    pool: Arc<H2Pool>,
}
impl Endpoint {
    fn doh_target(&self) -> Result<Option<(String, u16, &str)>> {
        let Some(url) = self.doh_url.as_deref() else {
            return Ok(None);
        };
        let u = url.parse::<http::Uri>()?;
        let host = u.host().context("doh_host")?;
        ensure!(
            u.scheme_str() == Some("https")
                && policy::valid(host)
                && u.authority().is_some_and(|a| !a.as_str().contains('@'))
                && u.path().starts_with('/')
                && u.path() != "/"
                && u.query().is_none()
                && u.port_u16() != Some(0),
            "invalid custom DoH URL"
        );
        Ok(Some((host.to_owned(), u.port_u16().unwrap_or(443), url)))
    }
    fn dot_target(&self) -> Result<Option<(String, u16)>> {
        let Some(server) = self.dot_server.as_deref() else {
            return Ok(None);
        };
        let a = server.parse::<http::uri::Authority>()?;
        ensure!(
            policy::valid(a.host()) && !a.as_str().contains('@') && a.port_u16() != Some(0),
            "invalid custom DoT server"
        );
        Ok(Some((a.host().to_owned(), a.port_u16().unwrap_or(853))))
    }
    pub fn check(&self) -> Result<()> {
        let doh = self.doh_target()?;
        let dot = self.dot_target()?;
        ensure!(
            doh.is_some() || dot.is_some(),
            "custom DNS transport required"
        );
        Ok(())
    }
    async fn exchange(&self, data: &[u8]) -> Result<(Vec<u8>, &'static str)> {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(3500);
        if let Some((host, port, uri)) = self.doh_target()? {
            let tls = doh_tls();
            if let Ok(Ok(reply)) = tokio::time::timeout_at(
                deadline.min(tokio::time::Instant::now() + Duration::from_millis(2200)),
                h2_exchange(
                    &self.pool,
                    SocketAddr::from((self.bootstrap, port)),
                    &host,
                    uri,
                    false,
                    data,
                    4096,
                    || Ok(tls.clone()),
                ),
            )
            .await
            {
                return Ok((reply, "doh"));
            }
        }
        if let Some((host, port)) = self.dot_target()?
            && let Ok(Ok(reply)) = tokio::time::timeout_at(
                deadline,
                dot_exchange_to(SocketAddr::from((self.bootstrap, port)), &host, data),
            )
            .await
        {
            return Ok((reply, "dot"));
        }
        anyhow::bail!("dns_encrypted_unavailable")
    }
}
fn doh_tls() -> Arc<rustls::ClientConfig> {
    static TLS: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    TLS.get_or_init(|| {
        let mut c = (*dot_tls()).clone();
        c.alpn_protocols = vec![b"h2".to_vec()];
        Arc::new(c)
    })
    .clone()
}
// Standard Cloudflare DoH for business queries. TLS certificate verification and
// numeric bootstrap; distinct from the optional explicitly ECH-required resolver.
pub async fn cloudflare_exchange(ip: std::net::Ipv4Addr, data: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        matches!(ip.octets(), [1, 1, 1, 1] | [1, 0, 0, 1]),
        "doh_resolver_unsupported"
    );
    let cfg = doh_tls();
    static PRIMARY: std::sync::OnceLock<H2Pool> = std::sync::OnceLock::new();
    static SECONDARY: std::sync::OnceLock<H2Pool> = std::sync::OnceLock::new();
    let pool = if ip.octets() == [1, 1, 1, 1] {
        &PRIMARY
    } else {
        &SECONDARY
    };
    h2_exchange(
        pool.get_or_init(Default::default),
        SocketAddr::from((ip, 443)),
        "cloudflare-dns.com",
        "https://cloudflare-dns.com/dns-query",
        false,
        data,
        4096,
        || Ok(cfg.clone()),
    )
    .await
}

fn validate_exchange(data: &[u8], reply: &[u8]) -> Result<()> {
    ensure!(
        data.len() >= 12 && reply.len() >= 12 && reply[..2] == data[..2] && reply[2] & 0x80 != 0,
        "dns_response"
    );
    let q = Message::from_vec(data)?;
    let a = Message::from_vec(reply)?;
    ensure!(
        a.message_type() == MessageType::Response && a.queries() == q.queries(),
        "dns_mismatch"
    );
    ensure!(
        !matches!(
            a.response_code(),
            ResponseCode::ServFail | ResponseCode::Refused
        ),
        "dns_resolver_rcode"
    );
    Ok(())
}
// Bounded encrypted attempts. Only Cloudflare automatic fallback; custom resolvers stay explicit.
pub async fn encrypted_exchange(
    policy: &policy::Policy,
    ip: std::net::Ipv4Addr,
    data: &[u8],
) -> Result<(Vec<u8>, &'static str)> {
    ensure!(
        policy.relay_dns_resolvers.contains(&ip) && !policy.denied(ip.into()),
        "dns_resolver_unsupported"
    );
    if let Some(custom) = policy.dns_endpoints.iter().find(|e| e.bootstrap == ip) {
        return custom.exchange(data).await;
    }
    let allow_alt = [
        std::net::Ipv4Addr::new(1, 1, 1, 1),
        std::net::Ipv4Addr::new(1, 0, 0, 1),
    ]
    .iter()
    .all(|ip| {
        policy.relay_dns_resolvers.contains(ip)
            && !policy.dns_endpoints.iter().any(|e| e.bootstrap == *ip)
            && !policy.denied((*ip).into())
    });
    let deadline = tokio::time::Instant::now() + Duration::from_millis(3500);
    if matches!(ip.octets(), [1, 1, 1, 1] | [1, 0, 0, 1]) {
        let alt = if ip.octets() == [1, 1, 1, 1] {
            [1, 0, 0, 1].into()
        } else {
            [1, 1, 1, 1].into()
        };
        for (target, doh) in [(ip, true), (alt, true), (ip, false), (alt, false)] {
            if target != ip && !allow_alt {
                continue;
            }
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            let result = tokio::time::timeout_at(
                deadline.min(
                    tokio::time::Instant::now()
                        + Duration::from_millis(if doh { 1000 } else { 750 }),
                ),
                async {
                    if doh {
                        cloudflare_exchange(target, data).await
                    } else {
                        dot_exchange(target, data).await
                    }
                },
            )
            .await;
            if let Ok(Ok(reply)) = result
                && validate_exchange(data, &reply).is_ok()
            {
                return Ok((reply, if doh { "doh" } else { "dot" }));
            }
        }
    } else if let Ok(Ok(reply)) = tokio::time::timeout_at(deadline, dot_exchange(ip, data)).await {
        validate_exchange(data, &reply)?;
        return Ok((reply, "dot"));
    }
    anyhow::bail!("dns_encrypted_unavailable")
}
// The client may choose a known resolver even when the server's preferred list is empty.
// Custom endpoints must be explicitly configured by the operator; never connect to arbitrary
// client-supplied bootstrap addresses or URLs. Numeric input means encrypted automatic mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClientTransport {
    Auto,
    Doh,
    Dot,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ClientResolver {
    pub ip: std::net::Ipv4Addr,
    pub transport: ClientTransport,
}
fn builtin_doh_host(ip: std::net::Ipv4Addr) -> Option<&'static str> {
    match ip.octets() {
        [1, 1, 1, 1] | [1, 0, 0, 1] => Some("cloudflare-dns.com"),
        [162, 159, 61, 8] | [172, 64, 41, 8] => Some("dns.cloudflare.com"),
        [8, 8, 8, 8] | [8, 8, 4, 4] => Some("dns.google"),
        [9, 9, 9, 9] | [149, 112, 112, 112] => Some("dns.quad9.net"),
        [223, 5, 5, 5] | [223, 6, 6, 6] => Some("dns.alidns.com"),
        _ => None,
    }
}
fn dot_spec_matches(configured: &str, spec: &str) -> bool {
    let raw = spec
        .strip_prefix("tls://")
        .or_else(|| spec.strip_prefix("dot://"))
        .unwrap_or(spec);
    let Ok(a) = configured.parse::<http::uri::Authority>() else {
        return false;
    };
    let Ok(b) = raw.parse::<http::uri::Authority>() else {
        return false;
    };
    a.host().eq_ignore_ascii_case(b.host())
        && a.port_u16().unwrap_or(853) == b.port_u16().unwrap_or(853)
}
// Canonicalize only the authority. Endpoint paths remain byte-for-byte allowlisted.
fn doh_spec(spec: &str) -> Option<(String, u16, &str)> {
    let (scheme, rest) = spec.split_once("://")?;
    let (authority, path) = rest.split_once('/')?;
    if !scheme.eq_ignore_ascii_case("https") || path.is_empty()
        || path.contains(['?', '#']) || authority.contains('@') {
        return None;
    }
    let (host, port) = match authority.split_once(':') {
        Some((name, digits)) if digits.bytes().all(|b| b.is_ascii_digit()) =>
            (name, digits.parse::<u16>().ok()?),
        Some(_) => return None,
        None => (authority, 443),
    };
    if port == 0 || !policy::valid(host) {
        return None;
    }
    Some((host.to_ascii_lowercase(), port, path))
}

pub(crate) fn client_resolver(policy: &policy::Policy, spec: &str) -> Option<ClientResolver> {
    let doh = doh_spec(spec);
    if spec.contains("://") && !spec.starts_with("tls://") && !spec.starts_with("dot://") && doh.is_none() {
        return None;
    }
    let matches_doh = |e: &Endpoint| doh.is_some()
        && e.doh_url.as_deref().and_then(doh_spec) == doh;
    let choice = if let Ok(ip) = spec.parse::<std::net::Ipv4Addr>() {
        if !policy.supports_resolver(ip) && builtin_doh_host(ip).is_none() {
            return None;
        }
        ClientResolver {
            ip,
            transport: ClientTransport::Auto,
        }
    } else if let Some(e) = policy
        .dns_endpoints
        .iter()
        .find(|e| matches_doh(e))
    {
        ClientResolver {
            ip: e.bootstrap,
            transport: ClientTransport::Doh,
        }
    } else if let Some(e) = policy.dns_endpoints.iter().find(|e| {
        e.dot_server
            .as_deref()
            .is_some_and(|x| dot_spec_matches(x, spec))
    }) {
        ClientResolver {
            ip: e.bootstrap,
            transport: ClientTransport::Dot,
        }
    } else {
        let (host, transport) = if let Some((host, port, path)) = &doh {
            if *port != 443 || *path != "dns-query" {
                return None;
            }
            (host.as_str(), ClientTransport::Doh)
        } else {
            let x = spec
                .strip_prefix("tls://")
                .or_else(|| spec.strip_prefix("dot://"))
                .unwrap_or(spec);
            (x.strip_suffix(":853").unwrap_or(x), ClientTransport::Dot)
        };
        let ip = match (host, transport) {
            ("cloudflare-dns.com", ClientTransport::Doh)
            | ("one.one.one.one", ClientTransport::Dot) => [1, 1, 1, 1],
            ("dns.cloudflare.com", ClientTransport::Doh) => [162, 159, 61, 8],
            ("dns.google", _) => [8, 8, 8, 8],
            ("dns.quad9.net", _) => [9, 9, 9, 9],
            ("dns.alidns.com", _) => [223, 5, 5, 5],
            _ => return None,
        }
        .into();
        ClientResolver { ip, transport }
    };
    // Custom override must not silently change an explicitly selected built-in provider.
    if let Some(e) = policy
        .dns_endpoints
        .iter()
        .find(|e| e.bootstrap == choice.ip)
    {
        if choice.transport == ClientTransport::Doh && !matches_doh(e) {
            return None;
        }
        if choice.transport == ClientTransport::Dot
            && !e
                .dot_server
                .as_deref()
                .is_some_and(|x| dot_spec_matches(x, spec))
        {
            return None;
        }
    }
    Some(choice)
}
pub(crate) fn supports_client_ip(policy: &policy::Policy, ip: std::net::Ipv4Addr) -> bool {
    policy.supports_resolver(ip) || builtin_doh_host(ip).is_some()
}
async fn builtin_doh(ip: std::net::Ipv4Addr, data: &[u8]) -> Result<Vec<u8>> {
    let host = builtin_doh_host(ip).context("dns_resolver_unsupported")?;
    // Only a finite set of built-in endpoint identities is used here.
    static POOLS: std::sync::OnceLock<
        Mutex<std::collections::HashMap<std::net::Ipv4Addr, Arc<H2Pool>>>,
    > = std::sync::OnceLock::new();
    let pool = {
        let mut p = POOLS
            .get_or_init(Default::default)
            .lock()
            .map_err(|_| anyhow::anyhow!("dns_pool_lock"))?;
        p.entry(ip).or_default().clone()
    };
    let uri = format!("https://{host}/dns-query");
    let tls = doh_tls();
    h2_exchange(
        &pool,
        SocketAddr::from((ip, 443)),
        host,
        &uri,
        false,
        data,
        4096,
        || Ok(tls.clone()),
    )
    .await
}
pub(crate) async fn client_exchange(
    policy: &policy::Policy,
    choice: ClientResolver,
    data: &[u8],
) -> Result<(Vec<u8>, &'static str)> {
    let ip = choice.ip;
    ensure!(!policy.denied(ip.into()), "dns_policy");
    if let Some(e) = policy.dns_endpoints.iter().find(|e| e.bootstrap == ip) {
        if let Some((host, port, _)) = e.doh_target()? {
            ensure!(
                !policy.blocked(&host, port) && !policy.blocked(&ip.to_string(), port),
                "dns_policy"
            );
        }
        if let Some((host, port)) = e.dot_target()? {
            ensure!(
                !policy.blocked(&host, port) && !policy.blocked(&ip.to_string(), port),
                "dns_policy"
            );
        }
        return match choice.transport {
            ClientTransport::Auto => e.exchange(data).await,
            ClientTransport::Doh => {
                let (host, port, uri) = e.doh_target()?.context("doh_unconfigured")?;
                let tls = doh_tls();
                Ok((
                    h2_exchange(
                        &e.pool,
                        SocketAddr::from((ip, port)),
                        &host,
                        uri,
                        false,
                        data,
                        4096,
                        || Ok(tls.clone()),
                    )
                    .await?,
                    "doh",
                ))
            }
            ClientTransport::Dot => {
                let (host, port) = e.dot_target()?.context("dot_unconfigured")?;
                Ok((
                    dot_exchange_to(SocketAddr::from((ip, port)), &host, data).await?,
                    "dot",
                ))
            }
        };
    }
    if choice.transport != ClientTransport::Dot {
        if let Some(host) = builtin_doh_host(ip) {
            ensure!(
                !policy.blocked(host, 443) && !policy.blocked(&ip.to_string(), 443),
                "dns_policy"
            );
        }
        if let Ok(Ok(answer)) = timeout(Duration::from_millis(2200), builtin_doh(ip, data)).await {
            return Ok((answer, "doh"));
        }
        ensure!(choice.transport == ClientTransport::Auto, "doh_unavailable");
    }
    let host = dot_name(ip).context("dns_resolver_unsupported")?;
    ensure!(
        !policy.blocked(host, 853) && !policy.blocked(&ip.to_string(), 853),
        "dns_policy"
    );
    let answer = dot_exchange(ip, data).await?;
    validate_exchange(data, &answer)?;
    Ok((answer, "dot"))
}
/// Use the VPS configured system DNS, not the Android resolver. Wire queries preserve all
/// supported record types. /etc/resolv.conf may point to a local systemd-resolved stub.
/// The nameserver address is taken exclusively from the VPS configuration.
pub(crate) async fn system_exchange(data: &[u8]) -> Result<Vec<u8>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let cfg = crate::task_lifecycle::run_blocking(|| std::fs::read_to_string("/etc/resolv.conf"))
        .await??;
    let mut ips = Vec::new();
    for l in cfg.lines() {
        let mut v = l.split_whitespace();
        if v.next() == Some("nameserver")
            && let Some(ip) = v.next().and_then(|x| x.parse::<IpAddr>().ok())
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && !ips.contains(&ip)
        {
            ips.push(ip);
        }
    }
    ensure!(!ips.is_empty(), "dns_system_unconfigured");
    let mut q = data.to_vec();
    ensure!((12..=4096).contains(&q.len()), "dns_size");
    aws_lc_rs::rand::fill(&mut q[..2]).map_err(|_| anyhow::anyhow!("entropy unavailable"))?;
    for ip in ips {
        let addr = SocketAddr::new(ip, 53);
        let attempt = async {
            let sock =
                tokio::net::UdpSocket::bind(if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })
                    .await?;
            sock.connect(addr).await?;
            sock.send(&q).await?;
            let mut buf = vec![0; 4097];
            let n = sock.recv(&mut buf).await?;
            ensure!((12..=4096).contains(&n), "dns_size");
            buf.truncate(n);
            ensure!(buf[..2] == q[..2] && buf[2] & 0x80 != 0, "dns_response");
            if buf[2] & 2 != 0 {
                let mut tcp = TcpStream::connect(addr).await?;
                tcp.write_u16(q.len() as u16).await?;
                tcp.write_all(&q).await?;
                let n = tcp.read_u16().await? as usize;
                ensure!((12..=4096).contains(&n), "dns_size");
                buf.resize(n, 0);
                tcp.read_exact(&mut buf).await?;
            }
            validate_exchange(&q, &buf)?;
            buf[..2].copy_from_slice(&data[..2]);
            Ok::<_, anyhow::Error>(buf)
        };
        if let Ok(Ok(answer)) = timeout(Duration::from_millis(1800), attempt).await {
            return Ok(answer);
        }
    }
    anyhow::bail!("dns_system_unavailable")
}
// Strict DNS-over-TLS, fixed bootstrap IPs and certificate names. No system resolver.
pub fn dot_name(ip: std::net::Ipv4Addr) -> Option<&'static str> {
    match ip.octets() {
        [1, 1, 1, 1] | [1, 0, 0, 1] => Some("one.one.one.one"),
        [9, 9, 9, 9] | [149, 112, 112, 112] => Some("dns.quad9.net"),
        [8, 8, 8, 8] | [8, 8, 4, 4] => Some("dns.google"),
        [223, 5, 5, 5] | [223, 6, 6, 6] => Some("dns.alidns.com"),
        _ => None,
    }
}
static DOT_TLS: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
fn dot_tls() -> Arc<rustls::ClientConfig> {
    DOT_TLS
        .get_or_init(|| {
            Arc::new(
                rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .expect("TLS provider supports safe versions")
                .with_root_certificates(rustls::RootCertStore::from_iter(
                    webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
                ))
                .with_no_client_auth(),
            )
        })
        .clone()
}
async fn dot_exchange(ip: std::net::Ipv4Addr, data: &[u8]) -> Result<Vec<u8>> {
    let host = dot_name(ip).ok_or_else(|| anyhow::anyhow!("dns_resolver_unsupported"))?;
    dot_exchange_to(SocketAddr::from((ip, 853)), host, data).await
}
async fn dot_exchange_to(addr: SocketAddr, host: &str, data: &[u8]) -> Result<Vec<u8>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let key = (addr, host.to_owned());
    ensure!((12..=4096).contains(&data.len()), "dns_size");
    type DotStream = tokio_rustls::client::TlsStream<TcpStream>;
    type Idle = std::collections::HashMap<(SocketAddr, String), Vec<(Instant, DotStream)>>;
    static POOL: std::sync::OnceLock<tokio::sync::Mutex<Idle>> = std::sync::OnceLock::new();
    let pool = POOL.get_or_init(Default::default);
    static REAPER: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    REAPER.get_or_init(|| {
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                pool.lock().await.retain(|_, v| {
                    v.retain(|(t, _)| t.elapsed() < Duration::from_secs(30));
                    !v.is_empty()
                });
            }
        });
    });
    let mut cached = {
        let mut all = pool.lock().await;
        all.retain(|_, v| {
            v.retain(|(t, _)| t.elapsed() < Duration::from_secs(30));
            !v.is_empty()
        });
        all.get_mut(&key).and_then(|v| v.pop()).map(|(_, s)| s)
    };
    for attempt in 0..2 {
        let reused = cached.is_some();
        let mut tls = match cached.take() {
            Some(s) => s,
            None => {
                let socket = TcpStream::connect(addr).await?;
                socket.set_nodelay(true)?;
                tokio_rustls::TlsConnector::from(dot_tls())
                    .connect(ServerName::try_from(host.to_owned())?, socket)
                    .await?
            }
        };
        // Cancellation or any error drops the exclusively borrowed stream, including unread replies.
        let result = timeout(Duration::from_millis(500), async {
            tls.write_u16(data.len() as u16).await?;
            tls.write_all(data).await?;
            tls.flush().await?;
            let n = tls.read_u16().await? as usize;
            ensure!((12..=4096).contains(&n), "dns_size");
            let mut reply = vec![0; n];
            tls.read_exact(&mut reply).await?;
            validate_exchange(data, &reply)?;
            Ok::<Vec<u8>, anyhow::Error>(reply)
        })
        .await;
        match result {
            Ok(Ok(reply)) => {
                let mut all = pool.lock().await;
                if !all.contains_key(&key) && all.len() >= 32 {
                    return Ok(reply);
                }
                let list = all.entry(key.clone()).or_default();
                if list.len() < 2 {
                    list.push((Instant::now(), tls));
                }
                return Ok(reply);
            }
            failure => {
                if !reused || attempt == 1 {
                    return failure.context("dot_timeout")?;
                }
            }
        }
    }
    anyhow::bail!("dot_unavailable")
}
pub async fn lookup_encrypted(
    host: &str,
    policy: &policy::Policy,
    port: u16,
) -> Result<Vec<IpAddr>> {
    let (mut a, b) = tokio::try_join!(
        lookup_kind(host, policy, port, RecordType::A),
        lookup_kind(host, policy, port, RecordType::AAAA)
    )?;
    for ip in b {
        if !a.contains(&ip) {
            a.push(ip);
        }
    }
    ensure!(a.len() <= 32, "too many addresses");
    Ok(a)
}
async fn lookup_kind(
    host: &str,
    policy: &policy::Policy,
    port: u16,
    kind: RecordType,
) -> Result<Vec<IpAddr>> {
    ensure!(
        policy.dns_enabled
            && policy::valid(host)
            && !policy.blocked(host, port)
            && !policy.blocked(host, 53),
        "dns_policy"
    );
    let q = Query::query(Name::from_ascii(format!("{host}."))?, kind);
    let mut msg = Message::new();
    msg.set_recursion_desired(true).add_query(q.clone());
    let body = msg.to_vec()?;
    let mut answer = if policy.relay_dns_resolvers.is_empty() {
        Some(system_exchange(&body).await?)
    } else {
        None
    };
    let cf = [
        std::net::Ipv4Addr::new(1, 1, 1, 1),
        std::net::Ipv4Addr::new(1, 0, 0, 1),
    ];
    let both_cf = cf.iter().all(|ip| {
        policy.relay_dns_resolvers.contains(ip)
            && !policy.dns_endpoints.iter().any(|e| e.bootstrap == *ip)
    });
    let mut tried_cf = false;
    for ip in &policy.relay_dns_resolvers {
        if both_cf && cf.contains(ip) {
            if tried_cf {
                continue;
            }
            tried_cf = true;
        }
        if let Ok((buf, _)) = encrypted_exchange(policy, *ip, &body).await {
            answer = Some(buf);
            break;
        }
    }
    let reply =
        Message::from_vec(&answer.ok_or_else(|| anyhow::anyhow!("dns_encrypted_unavailable"))?)?;
    ensure!(
        !reply.truncated() && reply.response_code() == ResponseCode::NoError,
        "invalid answer"
    );
    route_addresses(policy, &reply, &q, port)
}
fn route_addresses(
    policy: &policy::Policy,
    reply: &Message,
    q: &Query,
    port: u16,
) -> Result<Vec<IpAddr>> {
    for r in reply.answers() {
        match r.data() {
            RData::CNAME(n) => ensure!(
                !policy.blocked(
                    n.0.to_utf8()
                        .trim_end_matches('.')
                        .to_ascii_lowercase()
                        .as_str(),
                    port
                ),
                "dns_alias_policy"
            ),
            RData::A(a) => ensure!(!policy.denied(IpAddr::V4(a.0)), "dns_answer_policy"),
            RData::AAAA(a) => ensure!(!policy.denied(IpAddr::V6(a.0)), "dns_answer_policy"),
            _ => {}
        }
    }
    let mut owner = q.name().clone();
    let mut seen = std::collections::HashSet::new();
    loop {
        ensure!(
            seen.len() < 9 && seen.insert(owner.clone()),
            "dns_alias_loop"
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
        ensure!(aliases.next().is_none(), "dns_alias_ambiguous");
        owner = next;
    }
    let mut ips = Vec::new();
    for r in reply.answers() {
        if r.name() != &owner || r.dns_class() != DNSClass::IN || r.record_type() != q.query_type()
        {
            continue;
        }
        let ip = match r.data() {
            RData::A(a) => IpAddr::V4(a.0),
            RData::AAAA(a) => IpAddr::V6(a.0),
            _ => continue,
        };
        if !ips.contains(&ip) {
            ips.push(ip);
        }
        ensure!(ips.len() <= 32, "too many addresses");
    }
    Ok(ips)
}



#[test]
fn resolver_default_port_only() {
    let mut p = policy::Policy::default();
    let expected = client_resolver(&p, "https://dns.google/dns-query");
    assert!(expected.is_some());
    p.dns_endpoints.push(Endpoint {
        bootstrap: [9, 9, 9, 9].into(),
        doh_url: Some("https://RESOLVER.example:443/Custom".into()),
        dot_server: None,
        pool: Default::default(),
    });
    assert!(client_resolver(&p, "https://resolver.example/Custom").is_some());
    assert!(client_resolver(&p, "https://resolver.example/custom").is_none());
    assert!(client_resolver(&p, "https://dns.quad9.net/dns-query").is_none());
    assert_eq!(client_resolver(&p, "https://DNS.GOOGLE:443/dns-query"), expected);
    for url in ["https://dns.google:444/dns-query", "https://dns.google/DNS-query",
        "https://dns.google:99999/dns-query", "https://dns.google/dns-query?x"] {
        assert!(client_resolver(&p, url).is_none());
    }
}
