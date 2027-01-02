//! Node ECH. The HPKE key is separate from the website certificate and routing DoH.
use anyhow::{Result, ensure};
use boring::{hpke::HpkeKey, ssl::*};
use foreign_types::ForeignType;
use std::{ffi::CString, sync::Arc};
use tokio::io::{AsyncRead, AsyncWrite};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub public_name: String,
    pub key_file: String,
    pub previous_key_file: Option<String>,
}

pub struct Material {
    pub keys: SslEchKeys,
    pub list: Vec<u8>,
}

impl Settings {
    pub fn load(&self, inner: Option<&str>) -> Result<Material> {
        let inner = inner.ok_or_else(|| anyhow::anyhow!("ECH requires public_host"))?;
        ensure!(
            !inner.eq_ignore_ascii_case(&self.public_name)
                && self.public_name.contains('.')
                && self.public_name.len() <= 253
                && self.public_name.parse::<std::net::IpAddr>().is_err()
                && self.public_name.split('.').all(|s| !s.is_empty()
                    && s.len() <= 63
                    && !s.starts_with('-')
                    && !s.ends_with('-')
                    && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')),
            "invalid ECH public name"
        );
        let (config, key, id) = Self::read_key(&self.public_name, &self.key_file)?;
        let mut builder = SslEchKeys::builder()?;
        builder.add_key(true, &config, key)?;
        if let Some(path) = &self.previous_key_file {
            let (old, old_key, old_id) = Self::read_key(&self.public_name, path)?;
            ensure!(id != old_id, "duplicate ECH config ID, generate a new key");
            ensure!(config[5..] != old[5..], "duplicate ECH public key");
            builder.add_key(false, &old, old_key)?;
        }
        let mut list = u16::try_from(config.len())?.to_be_bytes().to_vec();
        list.extend_from_slice(&config);
        Ok(Material {
            keys: builder.build(),
            list,
        })
    }
    fn read_key(name: &str, path: &str) -> Result<(Vec<u8>, HpkeKey, u8)> {
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = options.open(path)?;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.len() == 32,
            "expected a raw 32-byte ECH secret"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                meta.permissions().mode() & 0o077 == 0,
                "ECH key must be private"
            );
        }
        let mut secret = zeroize::Zeroizing::new([0u8; 32]);
        std::io::Read::read_exact(&mut &file, &mut *secret)?;
        ensure!(*secret != [0; 32], "invalid ECH secret");
        Self::material(name, &secret)
    }

    fn material(name: &str, secret: &[u8; 32]) -> Result<(Vec<u8>, HpkeKey, u8)> {
        // Despite its historical Rust name, boring 5.7.2 constructs an X25519 HPKE key here.
        let key = HpkeKey::dhkem_p256_sha256(secret)?;
        let name = CString::new(name)?;
        let mut raw = std::ptr::null_mut();
        let mut len = 0;
        let id = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, secret).as_ref()[0];
        // SAFETY: name and key live through the call. On success BoringSSL owns the
        // allocation until OPENSSL_free. Copy before releasing it.
        let config = unsafe {
            ensure!(
                boring_sys::SSL_marshal_ech_config(
                    &mut raw,
                    &mut len,
                    id,
                    key.as_ptr(),
                    name.as_ptr(),
                    0
                ) == 1,
                "ECH config generation failed"
            );
            let bytes = std::slice::from_raw_parts(raw, len).to_vec();
            boring_sys::OPENSSL_free(raw.cast());
            bytes
        };
        Ok((config, key, id))
    }
}

impl Material {
    pub fn link(&self, link: &str) -> Result<String> {
        let (base, label) = link
            .split_once('#')
            .ok_or_else(|| anyhow::anyhow!("node label"))?;
        Ok(format!(
            "{base}&ech=required&ech_config={}#{label}",
            hex::encode(&self.list)
        ))
    }

    pub fn acceptor(&self, cert: &str, key: &str, hybrid: bool, web: bool) -> Result<SslAcceptor> {
        let mut b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
        b.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        b.set_max_proto_version(Some(SslVersion::TLS1_3))?;
        b.set_certificate_chain_file(cert)?;
        b.set_private_key_file(key, SslFiletype::PEM)?;
        b.check_private_key()?;
        b.set_options(SslOptions::NO_TICKET);
        b.set_early_data_enabled(false);
        b.set_session_cache_mode(SslSessionCacheMode::OFF);
        b.set_curves_list(if hybrid {
            "X25519MLKEM768"
        } else {
            "X25519MLKEM768:X25519:P-256:P-384"
        })?;
        b.set_ech_keys(&self.keys)?;
        b.set_alpn_select_callback(move |_, offered| {
            let supported: &[u8] = if web {
                b"\x02h2\x08http/1.1"
            } else {
                b"\x02h2"
            };
            select_next_proto(supported, offered).ok_or(AlpnError::ALERT_FATAL)
        });
        Ok(b.build())
    }
}

#[derive(Clone)]
pub enum Listener {
    Plain(tokio_rustls::TlsAcceptor),
    Encrypted(Arc<SslAcceptor>),
}
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

impl Listener {
    pub async fn accept(
        &self,
        socket: tokio::net::TcpStream,
    ) -> Result<(Box<dyn Stream>, Option<[u8; 32]>)> {
        match self {
            Self::Plain(a) => {
                let tls = a.accept(socket).await?;
                let c = &tls.get_ref().1;
                let binding = match c.alpn_protocol() {
                    Some(b"h2") => {
                        use tokio_rustls::rustls::HandshakeKind;
                        let kind = c
                            .handshake_kind()
                            .ok_or_else(|| anyhow::anyhow!("missing handshake kind"))?;
                        let group = c
                            .negotiated_key_exchange_group()
                            .map(|g| u16::from(g.name()));
                        crate::handshake::H2.record(
                            kind == HandshakeKind::Resumed,
                            group,
                            false,
                            false,
                            false,
                        )?;
                        Some(c.export_keying_material([0u8; 32], crate::LABEL, None)?)
                    }
                    None | Some(b"http/1.1") => None,
                    _ => anyhow::bail!("ALPN"),
                };
                Ok((Box::new(tls), binding))
            }
            Self::Encrypted(a) => {
                let tls = tokio_boring::accept(a, socket).await?;
                let c = tls.ssl();
                let binding = match c.selected_alpn_protocol() {
                    Some(b"h2") => {
                        crate::handshake::H2.boring(c, true)?;
                        let mut out = [0; 32];
                        c.export_keying_material(
                            &mut out,
                            std::str::from_utf8(crate::LABEL)?,
                            None,
                        )?;
                        crate::diagnostic::event("INFO carrier stage=h2_ech_accepted".into());
                        Some(out)
                    }
                    None | Some(b"http/1.1") => None,
                    _ => anyhow::bail!("ALPN"),
                };
                Ok((Box::new(tls), binding))
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    #[test]
    fn key_policy_and_publication() -> Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "ml-keys-{}-{}",
            std::process::id(),
            crate::diagnostic::id()
        ));
        std::fs::create_dir(&dir)?;
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(dir.clone());
        let active = dir.join("active");
        let old = dir.join("old");
        let mut cfg = Settings {
            public_name: "public.example".into(),
            key_file: active.display().to_string(),
            previous_key_file: None,
        };
        let load = |c: &Settings| c.load(Some("inner.example"));
        std::fs::write(&active, [1u8; 32])?;
        std::fs::set_permissions(&active, std::fs::Permissions::from_mode(0o644))?;
        assert!(load(&cfg).is_err());
        std::fs::set_permissions(&active, std::fs::Permissions::from_mode(0o600))?;
        let list = load(&cfg)?.list;
        assert!(cfg.load(Some("PUBLIC.EXAMPLE")).is_err());
        cfg.previous_key_file = Some(old.display().to_string());
        symlink(&active, &old)?;
        assert!(load(&cfg).is_err());
        std::fs::remove_file(&old)?;
        std::fs::write(&old, [1u8; 32])?;
        std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o600))?;
        assert!(load(&cfg).is_err());
        std::fs::write(&old, [2u8; 32])?;
        assert_eq!(load(&cfg)?.list, list);
        std::fs::write(&old, [0u8; 32])?;
        assert!(load(&cfg).is_err());
        Ok(())
    }
}
