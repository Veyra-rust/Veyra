//! SQLite project store. Each derived value is keyed by image, stage revision and analysis policy.
use crate::{Result, image::Header};
use rusqlite::{Connection, OptionalExtension, params};
use std::{collections::BTreeMap, path::Path, time::Duration};
const APP: i32 = 0x56455952;
const SCHEMA: i32 = 2;
const MAX_ITEM: usize = 16 << 20;
const CACHE_BYTES: i64 = 128 << 20;
pub trait Storage {
    fn read(&self, stage: &str, key: &str) -> Result<Option<Vec<u8>>>;
    fn write(&mut self, stage: &str, key: &str, data: &[u8]) -> Result<()> {
        self.write_batch(stage, &[(key, data)])
    }
    fn write_batch(&mut self, stage: &str, rows: &[(&str, &[u8])]) -> Result<()>;
}
pub trait ProjectStore: Storage {
    /// Import annotations from older keys that identified the same physical slice.
    fn adopt_annotations(&mut self, _aliases: &[String]) -> Result<()> {
        Ok(())
    }
    fn remember(&self, header: &Header) -> Result<()>;
    fn annotations(&self, kind: &str) -> Result<BTreeMap<u64, String>>;
    fn annotate(&mut self, address: u64, kind: &str, value: &str) -> Result<()>;
    fn setting(&self, key: &str) -> Result<Option<String>>;
    fn set(&self, key: &str, value: &str) -> Result<()>;
}
pub struct Project {
    db: Connection,
    id: String,
}
impl Project {
    pub fn open(path: &Path, id: String) -> Result<Self> {
        let mut db = Connection::open(path)?;
        db.busy_timeout(Duration::from_secs(8))?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let app: i32 = tx.query_row("PRAGMA application_id", [], |r| r.get(0))?;
        let mut v: i32 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if app != APP
            && (app != 0
                || v != 0
                || tx.query_row(
                    "SELECT count(*) FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'",
                    [],
                    |r| r.get::<_, i64>(0),
                )? > 0)
        {
            return Err("file is not a Veyra project".into());
        }
        if v > SCHEMA {
            return Err(format!("project schema {v} is newer than {SCHEMA}").into());
        }
        if v == 0 {
            tx.pragma_update(None, "application_id", APP)?;
            tx.execute_batch("CREATE TABLE images(id TEXT PRIMARY KEY, metadata TEXT NOT NULL);
            CREATE TABLE annotations(image TEXT NOT NULL,address TEXT NOT NULL,kind TEXT NOT NULL,value TEXT NOT NULL,PRIMARY KEY(image,address,kind));
            PRAGMA user_version=1;")?;
            v = 1
        }
        if v == 1 {
            tx.execute_batch("CREATE TABLE cache(seq INTEGER PRIMARY KEY,image TEXT NOT NULL,stage TEXT NOT NULL,key TEXT NOT NULL,value BLOB NOT NULL,UNIQUE(image,stage,key));
            CREATE TABLE settings(image TEXT NOT NULL,key TEXT NOT NULL,value TEXT NOT NULL,PRIMARY KEY(image,key)); PRAGMA user_version=2;")?
        }
        tx.commit()?;
        Ok(Self { db, id })
    }
}
impl ProjectStore for Project {
    fn adopt_annotations(&mut self, aliases: &[String]) -> Result<()> {
        if aliases.is_empty() || self.setting("migrated_slice")?.is_some() {
            return Ok(());
        }
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        for alias in aliases {
            tx.execute("INSERT OR IGNORE INTO annotations SELECT ?1,address,kind,value FROM annotations a WHERE image=?2 AND (kind!='name' OR NOT EXISTS (SELECT 1 FROM annotations b WHERE b.image=?1 AND b.kind='name' AND b.value=a.value))", params![self.id, alias])?;
            tx.execute(
                "INSERT OR IGNORE INTO settings SELECT ?1,key,value FROM settings WHERE image=?2",
                params![self.id, alias],
            )?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO settings VALUES(?1,'migrated_slice','1')",
            [&self.id],
        )?;
        tx.commit()?;
        Ok(())
    }
    fn remember(&self, header: &Header) -> Result<()> {
        self.db.execute(
            "INSERT OR IGNORE INTO images(id,metadata) VALUES(?1,?2)",
            params![self.id, serde_json::to_string(header)?],
        )?;
        Ok(())
    }
    fn annotations(&self, kind: &str) -> Result<BTreeMap<u64, String>> {
        let mut s = self.db.prepare(
            "SELECT address,value FROM annotations WHERE image=? AND kind=? ORDER BY address",
        )?;
        let mut out = BTreeMap::new();
        let rows = s.query_map(params![self.id, kind], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (a, v) = row?;
            out.insert(u64::from_str_radix(&a, 16)?, v);
        }
        Ok(out)
    }
    fn annotate(&mut self, address: u64, kind: &str, value: &str) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let a = format!("{address:016x}");
        if kind=="name"&&tx.query_row("SELECT EXISTS(SELECT 1 FROM annotations WHERE image=? AND kind='name' AND value=? AND address<>?)",params![self.id,value,a],|r|r.get::<_,bool>(0))?{return Err("name already in use".into())}
        tx.execute("INSERT INTO annotations VALUES(?1,?2,?3,?4) ON CONFLICT(image,address,kind) DO UPDATE SET value=excluded.value",params![self.id,a,kind,value])?;
        tx.commit()?;
        Ok(())
    }
    fn setting(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .db
            .query_row(
                "SELECT value FROM settings WHERE image=? AND key=?",
                params![self.id, key],
                |r| r.get(0),
            )
            .optional()?)
    }
    fn set(&self, key: &str, value: &str) -> Result<()> {
        self.db.execute("INSERT INTO settings VALUES(?,?,?) ON CONFLICT(image,key) DO UPDATE SET value=excluded.value",params![self.id,key,value])?;
        Ok(())
    }
}
impl Storage for Project {
    fn read(&self, stage: &str, key: &str) -> Result<Option<Vec<u8>>> {
        Ok(self
            .db
            .query_row(
                "SELECT value FROM cache WHERE image=? AND stage=? AND key=? AND length(value)<=?",
                params![self.id, stage, key, MAX_ITEM],
                |r| r.get(0),
            )
            .optional()?)
    }
    fn write_batch(&mut self, stage: &str, rows: &[(&str, &[u8])]) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        {
            let mut statement = tx.prepare_cached(
                "INSERT OR REPLACE INTO cache(image,stage,key,value) VALUES(?,?,?,?)",
            )?;
            for &(key, data) in rows {
                if data.len() <= MAX_ITEM {
                    statement.execute(params![self.id, stage, key, data])?;
                }
            }
        }
        // Evict oldest entries across images, preserving independent annotations and settings.
        let mut total: i64 = tx.query_row(
            "SELECT coalesce(sum(length(value)),0) FROM cache",
            [],
            |r| r.get(0),
        )?;
        while total > CACHE_BYTES {
            let (seq, len): (i64, i64) = tx.query_row(
                "SELECT seq,length(value) FROM cache ORDER BY seq LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            tx.execute("DELETE FROM cache WHERE seq=?", [seq])?;
            total -= len
        }
        tx.commit()?;
        Ok(())
    }
}
