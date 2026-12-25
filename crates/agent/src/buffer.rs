//! Encrypted store-and-forward queue for when the backend is unreachable.

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};
use saiph_core::{crypto::SealKey, model::Envelope, policy::WhenFull};
use std::{
    path::Path,
    sync::{Mutex, MutexGuard},
};

pub struct Buffer {
    db: Mutex<Connection>,
    key: SealKey,
}

pub struct Batch {
    pub events: Vec<Envelope>,
    last_seq: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Pushed {
    Stored { evicted: usize },
    Full,
}

impl Buffer {
    pub fn open(path: &Path, key: &[u8; 32]) -> Result<Self> {
        let db = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA secure_delete = ON;
             CREATE TABLE IF NOT EXISTS events (
                 seq  INTEGER PRIMARY KEY AUTOINCREMENT,
                 id   TEXT NOT NULL,
                 body BLOB NOT NULL
             );",
        )?;
        Ok(Self {
            db: Mutex::new(db),
            key: SealKey::new(key),
        })
    }

    fn db(&self) -> MutexGuard<'_, Connection> {
        // A panic elsewhere cannot leave SQLite half-written; carry on.
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn push(&self, event: &Envelope, max_bytes: u64, when_full: WhenFull) -> Result<Pushed> {
        let id = event.id.to_string();
        let body = self.key.seal(id.as_bytes(), &serde_json::to_vec(event)?);
        let mut db = self.db();
        let tx = db.transaction()?;
        let used: i64 = tx.query_row(
            "SELECT coalesce(sum(length(body)), 0) FROM events",
            [],
            |r| r.get(0),
        )?;
        let mut free = max_bytes as i64 - used;
        let mut evicted = 0;
        while free < body.len() as i64 {
            let oldest = tx
                .query_row(
                    "SELECT seq, length(body) FROM events ORDER BY seq LIMIT 1",
                    [],
                    |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
                )
                .optional()?;
            match (when_full, oldest) {
                (WhenFull::DropOldest, Some((seq, len))) => {
                    tx.execute("DELETE FROM events WHERE seq = ?1", [seq])?;
                    free += len;
                    evicted += 1;
                }
                _ => return Ok(Pushed::Full),
            }
        }
        tx.execute(
            "INSERT INTO events (id, body) VALUES (?1, ?2)",
            params![id, body],
        )?;
        tx.commit()?;
        Ok(Pushed::Stored { evicted })
    }

    /// The oldest events, up to `max_events` or about `max_bytes`.
    pub fn peek(&self, max_events: usize, max_bytes: usize) -> Result<Option<Batch>> {
        let db = self.db();
        let mut stmt =
            db.prepare_cached("SELECT seq, id, body FROM events ORDER BY seq LIMIT ?1")?;
        let mut rows = stmt.query([max_events as i64])?;
        let (mut events, mut last_seq, mut bytes) = (Vec::new(), 0, 0);
        while let Some(row) = rows.next()? {
            let (seq, id, body): (i64, String, Vec<u8>) = (row.get(0)?, row.get(1)?, row.get(2)?);
            bytes += body.len();
            if !events.is_empty() && bytes > max_bytes {
                break;
            }
            last_seq = seq;
            // An unreadable row can never be sent, so let it be acknowledged.
            match self.key.open(id.as_bytes(), &body) {
                Ok(plain) => events.push(serde_json::from_slice(&plain)?),
                Err(e) => tracing::warn!(id, "skipping a buffered event: {e}"),
            }
        }
        Ok((last_seq > 0).then_some(Batch { events, last_seq }))
    }

    pub fn acknowledge(&self, batch: &Batch) -> Result<()> {
        self.db()
            .execute("DELETE FROM events WHERE seq <= ?1", [batch.last_seq])?;
        Ok(())
    }

    pub fn len(&self) -> Result<u64> {
        let n: i64 = self
            .db()
            .query_row("SELECT count(*) FROM events", [], |r| r.get(0))?;
        Ok(n as u64)
    }

    pub fn is_empty(&self) -> Result<bool> {
        Ok(self.len()? == 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use saiph_core::model::{Channel, Payload};

    fn event(reason: &str) -> Envelope {
        Envelope {
            id: uuid::Uuid::now_v7(),
            captured_at: chrono::Utc::now(),
            os_user: "someone".into(),
            channel: Channel::Cli,
            app: None,
            service: "claude".into(),
            parser: "anthropic-api".into(),
            host: "api.anthropic.com".into(),
            method: "POST".into(),
            path: "/v1/messages".into(),
            status: 200,
            duration_ms: 1,
            truncated: false,
            policy_version: 1,
            agent_version: "test".into(),
            blocked: false,
            payload: Payload::MetadataOnly {
                reason: reason.into(),
            },
        }
    }

    /// A directory, because SQLite puts its log beside the database.
    fn temp(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("saiph-{name}-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir(&dir).unwrap();
        dir.join("buffer.db")
    }

    #[test]
    fn events_survive_a_restart_in_order_and_never_in_the_clear() {
        let path = temp("order");
        let key = [7; 32];
        let sent = [event("marker-one"), event("marker-two")];
        {
            let b = Buffer::open(&path, &key).unwrap();
            for e in &sent {
                b.push(e, 1 << 20, WhenFull::DropOldest).unwrap();
            }
        }
        for file in [path.clone(), path.with_extension("db-wal")] {
            let raw = std::fs::read(file).unwrap_or_default();
            assert!(!raw.windows(6).any(|w| w == b"marker"));
        }
        let b = Buffer::open(&path, &key).unwrap();
        let batch = b.peek(10, 1 << 20).unwrap().unwrap();
        assert_eq!(batch.events, sent);
        b.push(&event("late"), 1 << 20, WhenFull::DropOldest)
            .unwrap();
        b.acknowledge(&batch).unwrap();
        assert_eq!(b.len().unwrap(), 1, "only what was sent is removed");
        drop(b);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_full_buffer_follows_policy() {
        let path = temp("full");
        let b = Buffer::open(&path, &[7; 32]).unwrap();
        let room_for_two = 1000;
        for _ in 0..2 {
            b.push(&event("x"), room_for_two, WhenFull::StopCapturing)
                .unwrap();
        }
        let full = b
            .push(&event("x"), room_for_two, WhenFull::StopCapturing)
            .unwrap();
        assert_eq!(full, Pushed::Full);
        let rolled = b
            .push(&event("x"), room_for_two, WhenFull::DropOldest)
            .unwrap();
        assert_eq!(rolled, Pushed::Stored { evicted: 1 });
        assert_eq!(b.len().unwrap(), 2);
        drop(b);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}
