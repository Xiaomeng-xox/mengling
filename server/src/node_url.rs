//! 校验节点参数并生成客户端导入链接。

use anyhow::{Result, ensure};

fn escape(value: &str) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            write!(out, "%{b:02X}").unwrap();
        }
    }
    out
}

pub fn build(host: &str, port: u16, id: &str, name: Option<&str>, hybrid: bool) -> Result<String> {
    ensure!(crate::db::valid_uuid7(id), "invalid auth_id");
    let label = name.unwrap_or(host);
    ensure!(
        port != 0
            && host.len() <= 253
            && host.contains('.')
            && host
                .rsplit('.')
                .next()
                .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_alphabetic()))
            && host.split('.').all(|s| !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')),
        "public_host must be the certificate DNS name, public_port must be nonzero"
    );
    ensure!(
        !label.trim().is_empty()
            && label.encode_utf16().count() <= 100
            && !label.chars().chain(id.chars()).any(char::is_control),
        "invalid node name or auth_id"
    );
    Ok(format!(
        "ml://{host}:{port}?transport=h2&security=tls&sni={host}&alpn=h2&auth_id={}&require_hybrid_kem={hybrid}#{}",
        escape(id),
        escape(label)
    ))
}

