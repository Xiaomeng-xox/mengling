// Local test only. Trust the ephemeral test certificate, never the system store.
use anyhow::{Result, ensure};
use std::{
    net::UdpSocket,
    time::{Duration, Instant},
};
fn main() -> Result<()> {
    let link = std::fs::read_to_string("link")?;
    let raw = hex::decode(
        link.split_once("&ech_config=")
            .unwrap()
            .1
            .split('#')
            .next()
            .unwrap(),
    )?;
    for hybrid in [false, true] {
        probe(&raw, hybrid)?;
    }
    Ok(())
}
fn probe(raw: &[u8], hybrid: bool) -> Result<()> {
    let sock = UdpSocket::bind("127.0.0.1:0")?;
    sock.connect("127.0.0.1:29443")?;
    sock.set_read_timeout(Some(Duration::from_millis(100)))?;
    let local = sock.local_addr()?;
    let remote = sock.peer_addr()?;
    let mut cfg = quiche::Config::new(quiche::PROTOCOL_VERSION)?;
    cfg.load_verify_locations_from_file("leaf.pem")?;
    cfg.verify_peer(true);
    cfg.set_application_protos(&[b"h3"])?;
    if hybrid {
        cfg.set_curves_list("X25519MLKEM768")?;
    }
    cfg.set_initial_max_data(65536);
    cfg.set_initial_max_streams_uni(3);
    cfg.set_initial_max_stream_data_uni(16384);
    cfg.enable_dgram(true, 16, 16);
    let mut cid = [0; 16];
    boring::rand::rand_bytes(&mut cid)?;
    let mut q = quiche::connect(
        Some("inner.example"),
        &quiche::ConnectionId::from_ref(&cid),
        local,
        remote,
        &mut cfg,
    )?;
    let ssl: &mut boring::ssl::SslRef = q.as_mut();
    ssl.set_ech_config_list(raw)?;
    let mut packet = [0; 1350];
    let mut buf = [0; 65536];
    let start = Instant::now();
    loop {
        ensure!(
            start.elapsed() < Duration::from_secs(6) && !q.is_closed(),
            "QUIC timeout"
        );
        loop {
            match q.send(&mut packet) {
                Ok((n, _)) => {
                    sock.send(&packet[..n])?;
                }
                Err(quiche::Error::Done) => break,
                Err(e) => return Err(e.into()),
            }
        }
        if q.is_established() {
            let ssl: &mut boring::ssl::SslRef = q.as_mut();
            ensure!(
                !ssl.session_reused()
                    && !ssl.in_early_data()
                    && ssl.early_data_reason() != boring::ssl::SslEarlyDataReason::ACCEPTED,
                "unexpected resumption or early data"
            );
            let group = ssl
                .curve()
                .ok_or_else(|| anyhow::anyhow!("missing key exchange"))?;
            ensure!(!hybrid || group == 4588);
            ensure!(
                ssl.ech_accepted() && q.application_proto() == b"h3",
                "H3 ECH not accepted"
            );
            println!("H3 ECH accepted, hybrid_required={hybrid} group={group} resumed=false");
            std::thread::sleep(Duration::from_millis(80));
            return Ok(());
        }
        match sock.recv(&mut buf) {
            Ok(n) => {
                q.recv(
                    &mut buf[..n],
                    quiche::RecvInfo {
                        from: remote,
                        to: local,
                    },
                )?;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                q.on_timeout()
            }
            Err(e) => return Err(e.into()),
        }
    }
}
