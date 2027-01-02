//! Process totals for the authorized diagnostics endpoint. No per-peer history.
use anyhow::Result;
use boring::ssl::{SslEarlyDataReason, SslRef};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

#[derive(Default)]
pub struct Totals {
    full: AtomicU64,
    resumed: AtomicU64,
    hybrid_full: AtomicU64,
    ech: AtomicU64,
    rejected: AtomicU64,
}
pub static H2: Totals = Totals::new();
pub static H3: Totals = Totals::new();

impl Totals {
    const fn new() -> Self {
        Self {
            full: AtomicU64::new(0),
            resumed: AtomicU64::new(0),
            hybrid_full: AtomicU64::new(0),
            ech: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
        }
    }
    pub fn sample(&self) -> serde_json::Value {
        serde_json::json!({"full":self.full.load(Relaxed),"resumed":self.resumed.load(Relaxed),
            "hybrid_full":self.hybrid_full.load(Relaxed),"ech":self.ech.load(Relaxed),
            "policy_rejected":self.rejected.load(Relaxed)})
    }

    pub fn boring(&self, ssl: &SslRef, required: bool) -> Result<()> {
        self.record(
            ssl.session_reused(),
            ssl.curve(),
            ssl.ech_accepted(),
            required,
            ssl.in_early_data() || ssl.early_data_reason() == SslEarlyDataReason::ACCEPTED,
        )
    }

    pub fn record(
        &self,
        resumed: bool,
        group: Option<u16>,
        ech: bool,
        required: bool,
        early: bool,
    ) -> Result<()> {
        if early || (required && !ech) || group.unwrap_or(0) == 0 {
            self.rejected.fetch_add(1, Relaxed);
            anyhow::bail!("TLS handshake policy rejected");
        }
        if resumed {
            // Session group metadata alone cannot establish fresh KEX on resumption.
            self.resumed.fetch_add(1, Relaxed);
        } else {
            self.full.fetch_add(1, Relaxed);
            if group == Some(4588) {
                self.hybrid_full.fetch_add(1, Relaxed);
            }
        }
        if ech {
            self.ech.fetch_add(1, Relaxed);
        }
        Ok(())
    }
}
#[test]
fn policy_and_accounting() {
    let t = Totals::default();
    for (g, ech, early) in [
        (None, true, false),
        (Some(0), true, false),
        (Some(4588), false, false),
        (Some(4588), true, true),
    ] {
        assert!(t.record(false, g, ech, true, early).is_err());
    }
    t.record(false, Some(4588), true, true, false).unwrap();
    t.record(true, Some(4588), false, false, false).unwrap();
    assert_eq!(
        t.sample(),
        serde_json::json!({"full":1,"resumed":1,"hybrid_full":1,"ech":1,"policy_rejected":4})
    );
}
