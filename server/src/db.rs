//! 管理 SQLite 设备记录、授权有效期和流量配额。

use super::auth::{Keys, valid};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use std::{path::Path, time::Duration};
// 检查数据库文件和权限，打开后初始化表结构。
pub fn open(path: &str, server: &str) -> Result<Connection> {
    let path = Path::new(path);
    ensure!(
        path.extension().and_then(|v| v.to_str()) == Some("sqlite3") && !path.is_symlink(),
        "use a separate .sqlite3 file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        if !path.exists() {
            std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(path)?;
        }
        ensure!(
            path.metadata()?.permissions().mode() & 0o077 == 0,
            "database must be private (chmod 600)"
        );
    }
    let db = Connection::open(path)?;
    db.busy_timeout(Duration::from_secs(2))?;
    // Legacy column retained for database compatibility: -1=open, 0=closed.
    // Convert old timed gates once; do not reopen an existing closed gate.
    db.execute_batch("PRAGMA trusted_schema=OFF;
 CREATE TABLE IF NOT EXISTS authority(id INTEGER PRIMARY KEY CHECK(id=1),server TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY,ec BLOB UNIQUE NOT NULL,pq BLOB UNIQUE NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('pending','authorized','revoked')), expiry INTEGER, created INTEGER NOT NULL DEFAULT(unixepoch()));
 CREATE TABLE IF NOT EXISTS registration_gate(singleton INTEGER PRIMARY KEY CHECK(singleton=1),until_epoch INTEGER NOT NULL);
 INSERT OR IGNORE INTO registration_gate VALUES(1,-1);
 UPDATE registration_gate SET until_epoch=CASE WHEN until_epoch>unixepoch() THEN -1 ELSE 0 END WHERE until_epoch>0;")?;
    db.execute("INSERT OR IGNORE INTO authority VALUES(1,?)", [server])?;
    ensure!(
        db.query_row("SELECT server FROM authority WHERE id=1", [], |r| r
            .get::<_, String>(0))?
            == server,
        "database label mismatch"
    );
    db.execute_batch("CREATE TABLE IF NOT EXISTS pending_origin(id TEXT PRIMARY KEY, tag BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS origin_secret(singleton INTEGER PRIMARY KEY CHECK(singleton=1),salt BLOB NOT NULL);
        INSERT OR IGNORE INTO origin_secret VALUES(1,randomblob(32));
        CREATE TRIGGER IF NOT EXISTS clear_pending_origin AFTER UPDATE OF state ON devices WHEN NEW.state!='pending'
        BEGIN DELETE FROM pending_origin WHERE id=NEW.id; END;
        CREATE TRIGGER IF NOT EXISTS remove_pending_origin AFTER DELETE ON devices
        BEGIN DELETE FROM pending_origin WHERE id=OLD.id; END;")?;
    quota_schema(&db)?;
    Ok(db)
}
pub fn enroll_from(db: &Connection, id: &str, k: &Keys, source: std::net::IpAddr) -> Result<bool> {
    use aws_lc_rs::hmac;
    let tx = rusqlite::Transaction::new_unchecked(db, rusqlite::TransactionBehavior::Immediate)?;
    tx.execute(
        "DELETE FROM devices WHERE state='pending' AND created<=unixepoch()-86400",
        [],
    )?;
    let salt: Vec<u8> = tx.query_row(
        "SELECT salt FROM origin_secret WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, &salt);
    let tag = hmac::sign(&key, source.to_string().as_bytes());
    let (pending,own):(usize,usize)=tx.query_row("SELECT count(*),count(CASE WHEN tag=? THEN 1 END) FROM devices LEFT JOIN pending_origin USING(id) WHERE state='pending'",[tag.as_ref()],|r|Ok((r.get(0)?,r.get(1)?)))?;
    // Preserve space for new sources as the review queue fills.
    let share = if pending < 64 {
        32
    } else if pending < 96 {
        16
    } else {
        4
    };
    let n = if pending < 128 && own < share {
        tx.execute("INSERT OR IGNORE INTO devices(id,ec,pq,state) SELECT ?1,?2,?3,'pending' WHERE (SELECT until_epoch FROM registration_gate WHERE singleton=1)=-1 AND (SELECT count(*) FROM devices)<10000",params![id,k.ec,k.pq])?
    } else {
        0
    };
    if n == 1 {
        tx.execute(
            "INSERT INTO pending_origin VALUES(?,?)",
            params![id, tag.as_ref()],
        )?;
    }
    tx.commit()?;
    Ok(n == 1)
}
pub fn registration_allowed(db: &Connection, id: &str) -> Result<bool> {
    Ok(db.query_row("SELECT EXISTS(SELECT 1 FROM devices WHERE id=? AND (state!='pending' OR created>unixepoch()-86400)) OR (SELECT until_epoch FROM registration_gate WHERE singleton=1)=-1",[id],|r|r.get(0))?)
}
pub fn approval_result(db: &Connection, id: &str) -> rusqlite::Result<bool> {
    db.query_row(
        "SELECT 1 FROM devices WHERE id=? AND state='authorized' AND expiry>unixepoch()",
        [id],
        |r| r.get::<_, i64>(0),
    )
    .optional()
    .map(|row| row.is_some())
}
pub fn remaining(db: &Connection, id: &str) -> rusqlite::Result<i64> {
    db.query_row("SELECT CASE WHEN expiry=253402300799 THEN -1 ELSE expiry-unixepoch() END FROM devices WHERE id=? AND state='authorized' AND expiry>unixepoch()", [id], |r| r.get(0))
}
pub fn is_approved(db: &Connection, id: &str) -> bool {
    approval_result(db, id).unwrap_or(false)
}
// Do not confuse a missing row with database I/O failure. Existing pending,
// expired and revoked identities can prove possession, but receive no grant.
pub fn known_keys(db: &Connection, id: &str) -> rusqlite::Result<Option<Keys>> {
    db.query_row("SELECT ec,pq FROM devices WHERE id=?", [id], |r| {
        Ok(Keys {
            ec: r.get(0)?,
            pq: r.get(1)?,
        })
    })
    .optional()
}
pub fn current_file(db: &Connection) -> Result<bool> {
    if db.path().is_none_or(str::is_empty) {
        return Ok(true);
    }
    let mut moved: std::ffi::c_int = 0;
    // The bundled SQLite Unix VFS compares the open inode with its path.
    // The borrowed connection and out parameter live for the whole call.
    let rc = unsafe {
        rusqlite::ffi::sqlite3_file_control(
            db.handle(),
            c"main".as_ptr(),
            rusqlite::ffi::SQLITE_FCNTL_HAS_MOVED,
            (&mut moved as *mut std::ffi::c_int).cast(),
        )
    };
    ensure!(
        rc == rusqlite::ffi::SQLITE_OK,
        "database_identity_unavailable"
    );
    Ok(moved == 0)
}
pub fn approved(db: &Connection, id: &str) -> Result<Keys> {
    ensure!(current_file(db)?, "database_replaced");
    Ok(db.query_row(
        "SELECT ec,pq FROM devices WHERE id=? AND state='authorized' AND expiry>unixepoch()",
        [id],
        |r| {
            Ok(Keys {
                ec: r.get(0)?,
                pq: r.get(1)?,
            })
        },
    )?)
}
const PERMANENT: i64 = 253402300799;

fn grant(db: &Connection, id: &str, ttl: &str, mode: &str, preview: bool) -> Result<()> {
    let tx = rusqlite::Transaction::new_unchecked(db, rusqlite::TransactionBehavior::Immediate)?;
    let (prior, now): (Option<i64>, i64) = tx.query_row(
        "SELECT expiry,unixepoch() FROM devices WHERE id=? AND state!='revoked'",
        [id], |r| Ok((r.get(0)?, r.get(1)?)),
    ).optional()?.context("unknown or revoked device")?;
    let end = if ttl == "permanent" {
        PERMANENT
    } else {
        let seconds = humantime::parse_duration(ttl)?.as_secs();
        ensure!((1..=31536000).contains(&seconds), "duration must be 1s to 365d");
        let start = if mode == "extend" { now.max(prior.unwrap_or(now)) } else { now };
        let end = start + seconds as i64;
        ensure!(end < PERMANENT, "永久授权无需追加，缩短有效期请明确选择重设");
        ensure!(mode == "reset-expiry" || end >= prior.unwrap_or(0),
            "授权将缩短，请使用 extend 追加或 reset-expiry 明确重设");
        end
    };
    let label = |value: Option<i64>| -> rusqlite::Result<String> {
        match value {
            None => Ok("未授权".into()),
            Some(PERMANENT) => Ok("永久".into()),
            Some(ts) => tx.query_row("SELECT datetime(?,'unixepoch')||' UTC'", [ts], |r| r.get(0)),
        }
    };
    println!("设备 {id}  {} → {}", label(prior)?, label(Some(end))?);
    if end < prior.unwrap_or(0) {
        println!("注意：此操作将缩短原有授权期限。");
    }
    if !preview {
        ensure!(tx.execute("UPDATE devices SET state='authorized',expiry=? WHERE id=? AND state!='revoked'",
            params![end,id])? == 1, "unknown or revoked device");
    }
    tx.commit()?;
    Ok(())
}

pub fn admin(db: &Connection, args: &[String]) -> Result<()> {
    db.execute(
        "DELETE FROM devices WHERE state='pending' AND created<=unixepoch()-86400",
        [],
    )?;
    if args.first().is_some_and(|v| v == "quota") {
        return quota_admin(db, &args[1..]);
    }
    match args {
        [op, action] if op == "registration" && action == "open" => {
            db.execute(
                "UPDATE registration_gate SET until_epoch=-1 WHERE singleton=1",
                [],
            )?;
            println!("registration open (no expiry; manual approval required)");
        }
        [op, action] if op == "registration" && action == "close" => {
            db.execute(
                "UPDATE registration_gate SET until_epoch=0 WHERE singleton=1",
                [],
            )?;
            println!("registration closed");
        }
        [op, action] if op == "registration" && action == "status" => {
            let open: bool = db.query_row(
                "SELECT until_epoch=-1 FROM registration_gate WHERE singleton=1",
                [],
                |r| r.get(0),
            )?;
            println!(
                "registration {}",
                if open { "open (no expiry)" } else { "closed" }
            );
        }
        [op] if op == "list" => {
            let mut s=db.prepare("SELECT id,CASE WHEN state='authorized' AND expiry<=unixepoch() THEN 'expired' ELSE state END,coalesce(datetime(expiry,'unixepoch'),'-') FROM devices ORDER BY created")?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                println!(
                    "{}  {}  {} UTC",
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?
                );
            }
        }
        [op, id, ttl] if valid(id) && matches!(op.as_str(), "approve" | "extend" | "reset-expiry") => {
            grant(db, id, ttl, op, false)?;
        }
        [op, mode, id, ttl] if op == "preview-grant" && valid(id)
            && matches!(mode.as_str(), "extend" | "reset-expiry") => {
            grant(db, id, ttl, mode, true)?;
        }
        [op, id] if op == "revoke" && valid(id) => {
            ensure!(
                db.execute(
                    "UPDATE devices SET state='revoked',expiry=NULL WHERE id=?",
                    [id]
                )? == 1,
                "unknown device"
            );
            println!("revoked {id}");
        }
        _ => anyhow::bail!(
            "expected list | approve ID 24h | extend ID 24h | reset-expiry ID 24h | revoke ID | registration open | registration close | registration status"
        ),
    }
    Ok(())
}

// RFC 9562 section 5.7. The public identifier is stable for the lifetime of this DB.
fn uuid7() -> Result<String> {
    use std::time::{SystemTime, UNIX_EPOCH};
    let millis = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
    ensure!(millis < (1u128 << 48), "clock out of range");
    let mut bytes = super::random()?;
    bytes[..6].copy_from_slice(&millis.to_be_bytes()[10..]);
    bytes[6] = (bytes[6] & 15) | 0x70;
    bytes[8] = (bytes[8] & 63) | 0x80;
    let s = hex::encode(&bytes[..16]);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &s[..8],
        &s[8..12],
        &s[12..16],
        &s[16..20],
        &s[20..]
    ))
}

pub fn valid_uuid7(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            14 => b == b'7',
            19 => matches!(b, b'8' | b'9' | b'a' | b'b'),
            _ => b.is_ascii_hexdigit() && !b.is_ascii_uppercase(),
        })
}

pub fn auth_id(db: &Connection) -> Result<String> {
    let tx = rusqlite::Transaction::new_unchecked(db, rusqlite::TransactionBehavior::Immediate)?;
    tx.execute_batch("CREATE TABLE IF NOT EXISTS public_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1), auth_id TEXT NOT NULL)")?;
    if !tx.query_row("SELECT EXISTS(SELECT 1 FROM public_identity)", [], |r| {
        r.get::<_, bool>(0)
    })? {
        tx.execute("INSERT INTO public_identity VALUES(1,?)", [uuid7()?])?;
    }
    let value: String = tx.query_row(
        "SELECT auth_id FROM public_identity WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    ensure!(valid_uuid7(&value), "invalid stored auth_id");
    tx.commit()?;
    Ok(value)
}

// Missing node_key preserves the original public identity and existing links.
pub fn validate_node_key(key: &str) -> Result<()> {
    ensure!(
        !key.is_empty()
            && key.len() <= 128
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
        "invalid node_key"
    );
    Ok(())
}
pub fn node_auth_id(db: &Connection, key: Option<&str>) -> Result<String> {
    let Some(key) = key else {
        return auth_id(db);
    };
    validate_node_key(key)?;
    // Acquire the write lock before reading/creating the identity, so concurrent
    // process startups cannot race a deferred read-to-write transaction.
    let tx = rusqlite::Transaction::new_unchecked(db, rusqlite::TransactionBehavior::Immediate)?;
    tx.execute_batch("CREATE TABLE IF NOT EXISTS node_identity(node_key TEXT PRIMARY KEY, auth_id TEXT NOT NULL UNIQUE)")?;
    let existing: Option<String> = tx
        .query_row(
            "SELECT auth_id FROM node_identity WHERE node_key=?",
            [key],
            |r| r.get(0),
        )
        .optional()?;
    let value = match existing {
        Some(value) => value,
        None => {
            let value = uuid7()?;
            tx.execute(
                "INSERT INTO node_identity(node_key,auth_id) VALUES(?,?)",
                params![key, &value],
            )?;
            value
        }
    };
    ensure!(valid_uuid7(&value), "invalid stored node auth_id");
    tx.commit()?;
    Ok(value)
}

// Called only after both possession proofs have been verified.
pub fn status(db: &Connection, id: &str, k: &Keys) -> Result<String> {
    Ok(db.query_row("SELECT CASE WHEN state='authorized' AND (expiry IS NULL OR expiry<=unixepoch()) THEN 'expired' ELSE state END FROM devices WHERE id=?1 AND ec=?2 AND pq=?3",params![id,k.ec,k.pq], |r| r.get(0))?)
}

// SQLite owns the credit. Workers may spend only committed reservations.
fn quota_schema(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS traffic_budget(
        owner TEXT PRIMARY KEY, cap INTEGER NOT NULL CHECK(cap>=0),
        spent INTEGER NOT NULL CHECK(spent>=0), period TEXT NOT NULL,
        reset_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS traffic_audit(
        seq INTEGER PRIMARY KEY, at INTEGER NOT NULL DEFAULT(unixepoch()),
        owner TEXT NOT NULL, action TEXT NOT NULL, cap INTEGER, period TEXT, prior_spent INTEGER);
        CREATE INDEX IF NOT EXISTS traffic_by_owner ON traffic_audit(owner,seq);
        CREATE TRIGGER IF NOT EXISTS remove_pending_budget AFTER DELETE ON devices
        WHEN OLD.state='pending'
        BEGIN DELETE FROM traffic_budget WHERE owner='device:'||OLD.id; END;
        CREATE TRIGGER IF NOT EXISTS clear_legacy_pending_budget AFTER INSERT ON devices
        WHEN NEW.state='pending'
        BEGIN DELETE FROM traffic_budget WHERE owner='device:'||NEW.id; END;",
    )?;
    Ok(())
}
fn next_reset(db: &Connection, period: &str) -> Result<i64> {
    Ok(match period {
        "day" => db.query_row("SELECT unixepoch('now','start of day','+1 day')", [], |r| {
            r.get(0)
        })?,
        "month" => db.query_row(
            "SELECT unixepoch('now','start of month','+1 month')",
            [],
            |r| r.get(0),
        )?,
        "auth" => 0,
        _ => anyhow::bail!("period: day, month or auth"),
    })
}
fn rollover(db: &Connection, owner: &str) -> Result<()> {
    db.execute("UPDATE traffic_budget SET spent=0,reset_at=CASE period WHEN 'day' THEN unixepoch('now','start of day','+1 day') WHEN 'month' THEN unixepoch('now','start of month','+1 month') END WHERE owner IN ('total',?1) AND reset_at>0 AND reset_at<=unixepoch()",[owner])?;
    Ok(())
}
fn quota_admin(db: &Connection, args: &[String]) -> Result<()> {
    let input = args
        .first()
        .context("quota total|DEVICE show|reset|set BYTES day|month|auth")?;
    ensure!(
        input == "total"
            || (valid(input)
                && db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM devices WHERE id=?)",
                    [input],
                    |r| r.get::<_, bool>(0)
                )?),
        "unknown device"
    );
    let owner = if input == "total" {
        "total".to_owned()
    } else {
        format!("device:{input}")
    };
    let owner = &owner;
    let tx = rusqlite::Transaction::new_unchecked(db, rusqlite::TransactionBehavior::Immediate)?;
    rollover(&tx, owner)?;
    let before: i64 = tx.query_row(
        "SELECT coalesce((SELECT spent FROM traffic_budget WHERE owner=?),0)",
        [owner],
        |r| r.get(0),
    )?;
    match &args[1..] {
        [op] if op == "show" => {}
        [op] if op == "reset" => {
            ensure!(
                tx.execute("UPDATE traffic_budget SET spent=0 WHERE owner=?", [owner])? == 1,
                "no budget"
            );
        }
        [op, bytes, period] if op == "set" => {
            let cap = bytes.parse::<i64>()?;
            ensure!(cap >= 0, "negative cap");
            let reset = next_reset(&tx, period)?;
            tx.execute("INSERT INTO traffic_budget(owner,cap,spent,period,reset_at) VALUES(?,?,0,?,?) ON CONFLICT(owner) DO UPDATE SET cap=excluded.cap,period=excluded.period,reset_at=excluded.reset_at",params![owner,cap,period,reset])?;
        }
        _ => anyhow::bail!("quota total|DEVICE show|reset|set BYTES day|month|auth"),
    }
    if args[1] != "show" {
        tx.execute("INSERT INTO traffic_audit(owner,action,cap,period,prior_spent) SELECT owner,?,cap,period,? FROM traffic_budget WHERE owner=?",params![args[1],before,owner])?;
    }
    let view = quota_view(&tx, owner)?;
    tx.commit()?;
    println!("{view}");
    Ok(())
}
pub fn quota_view(db: &Connection, id: &str) -> Result<serde_json::Value> {
    let mut stmt=db.prepare("SELECT owner,cap,spent,period,reset_at,unixepoch() FROM traffic_budget WHERE owner IN ('total',?1) AND cap>0 ORDER BY owner")?;
    let mut result = Vec::new();
    let mut rows = stmt.query([id])?;
    while let Some(row) = rows.next()? {
        let owner: String = row.get(0)?;
        let cap: i64 = row.get(1)?;
        let mut used: i64 = row.get(2)?;
        let period: String = row.get(3)?;
        let mut reset: i64 = row.get(4)?;
        if reset > 0 && reset <= row.get::<_, i64>(5)? {
            used = 0;
            reset = next_reset(db, &period)?;
        }
        result.push(serde_json::json!({"scope":if owner=="total"{"total"}else{"device"},"cap":cap,"used":used,"left":(cap-used).max(0),"reset":reset,"period":period}));
    }
    Ok(result.into())
}
pub fn budget_revision(db: &Connection, id: &str) -> Result<i64> {
    Ok(db.query_row(
        "SELECT coalesce(max(seq),0) FROM traffic_audit WHERE owner IN ('total',?)",
        [id],
        |r| r.get(0),
    )?)
}
pub fn reserve(
    db: &Connection,
    id: &str,
    need: i64,
    prev: i64,
    previous_revision: i64,
    previous_reset: i64,
) -> Result<(i64, i64, i64)> {
    ensure!(need >= 0, "invalid reservation");
    let tx = rusqlite::Transaction::new_unchecked(db, rusqlite::TransactionBehavior::Immediate)?;
    rollover(&tx, id)?;
    let rev = budget_revision(&tx, id)?;
    let (available,reset):(Option<i64>,i64)=tx.query_row("SELECT min(cap-spent),coalesce(min(nullif(reset_at,0)),0) FROM traffic_budget WHERE owner IN ('total',?1) AND cap>0",[id],|r|Ok((r.get(0)?,r.get(1)?)))?;
    let amount = if let Some(left) = available {
        let prior = if rev == previous_revision && previous_reset == reset {
            prev.max(0)
        } else {
            0
        };
        let need = need - prior;
        ensure!(left >= need, "quota_exhausted");
        if need == 0 {
            ensure!(left > 0, "quota_exhausted");
            tx.commit()?;
            return Ok((0, reset, rev));
        }
        let amount = left.min(need.max(65536));
        tx.execute(
            "UPDATE traffic_budget SET spent=spent+?1 WHERE owner IN ('total',?2) AND cap>0",
            params![amount, id],
        )?;
        amount + prior
    } else {
        -1
    };
    tx.commit()?;
    Ok((amount, reset, rev))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grants_and_pending_budgets() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE devices(id TEXT PRIMARY KEY, state TEXT, expiry INTEGER, created INTEGER);
            INSERT INTO devices VALUES('a','authorized',unixepoch()+2592000,unixepoch());
            INSERT INTO devices VALUES('b','pending',NULL,unixepoch()-86401);")?;
        quota_schema(&db)?;
        db.execute_batch("INSERT INTO traffic_budget VALUES('device:b',100,0,'auth',0),
            ('total',500,1,'auth',0),('device:a',200,10,'auth',0);")?;
        let expiry = || db.query_row("SELECT expiry FROM devices WHERE id='a'", [], |r| r.get::<_,i64>(0));
        let before = expiry()?;
        grant(&db, "a", "24h", "extend", true)?;
        assert_eq!(expiry()?, before);
        grant(&db, "a", "24h", "extend", false)?;
        assert_eq!(expiry()?, before + 86400);
        grant(&db, "a", "permanent", "approve", false)?;
        assert!(grant(&db, "a", "24h", "approve", false).is_err());
        assert!(grant(&db, "a", "24h", "extend", false).is_err());
        assert_eq!(expiry()?, PERMANENT);
        grant(&db, "a", "24h", "reset-expiry", false)?;
        assert!(expiry()? < before);
        admin(&db, &["revoke".into(), "a".into()])?;
        assert!(grant(&db, "a", "24h", "extend", false).is_err());
        assert_eq!(db.query_row("SELECT count(*) FROM traffic_budget", [], |r| r.get::<_,i64>(0))?, 2);
        assert_eq!(quota_view(&db, "device:a")?.as_array().unwrap().len(), 2);
        Ok(())
    }

    #[test]
    fn revocation_and_expiry_end_access() -> Result<()> {
        let path = std::env::temp_dir().join(format!("{}.sqlite3", hex::encode(crate::random()?)));
        let db = open(path.to_str().unwrap(), "test")?;
        let keys = Keys {
            ec: vec![1],
            pq: vec![2],
        };
        db.execute(
            "INSERT INTO devices(id,ec,pq,state,expiry)
                    VALUES ('test',?1,?2,'authorized',unixepoch()+3600)",
            params![keys.ec, keys.pq],
        )?;
        assert!(is_approved(&db, "test"));
        assert!(remaining(&db, "test")? > 0);
        assert!(approved(&db, "test").is_ok());
        db.execute("UPDATE devices SET expiry=unixepoch()", [])?;
        for expected in ["expired", "revoked"] {
            if expected == "revoked" {
                db.execute("UPDATE devices SET expiry=unixepoch()+3600", [])?;
                admin(&db, &["revoke".into(), "test".into()])?;
            }
            assert_eq!(status(&db, "test", &keys)?, expected);
            assert!(!is_approved(&db, "test"));
            assert!(remaining(&db, "test").is_err());
            assert!(approved(&db, "test").is_err());
        }
        drop(db);
        std::fs::remove_file(path)?;
        Ok(())
    }
}
