//! PostgreSQL store (feature `postgres`), on the `postgres` client. Same
//! tables, rows and locks as the Go, TypeScript and Python PostgreSQL stores.
//! The caller connects the [`Client`], so it owns credentials and TLS; the
//! store serializes its own operations on that one connection.
//!
//! [`TxStore::put_tx`] and [`TxStore::get_tx`] take another [`Client`] on the
//! same database that is inside a transaction block: one the caller began with
//! `BEGIN`, or the client a CLL PostgreSQL transaction's `connection()`
//! returns. A client outside a transaction is refused, and `put_tx` requires
//! `READ COMMITTED`.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// The driver whose [`Client`] the store takes. Its minor version is part of
/// this crate's public API.
pub use ::postgres;

use ::postgres::error::SqlState;
use ::postgres::types::{FromSqlOwned, ToSql};
use ::postgres::{Client, Row};

use crate::error::{ArtifactError, Result};
use crate::index::{normalize_paths, IndexStore, Page, Query};
use crate::index_sql::{Dialect, Param, SqlIndex, SqlTx};
use crate::record::{
    from_rows, has_purged, storage_checksum, valid_id, Record, RecordClass, StoreConfig,
    StoreOptions, StoredArtifact,
};
use crate::store::{Store, TxStore};

/// The v1 DDL, identical to `go/artifact/postgres/schema.sql`.
pub const SCHEMA: &str = include_str!("postgres_schema.sql");

static DIALECT: Dialect = Dialect {
    tables_exist: "SELECT COUNT(to_regclass(name::text)) FROM unnest(ARRAY['capsule_store_index_paths','capsule_store_index_records','capsule_store_index']) AS name",
    lock_shared: " FOR SHARE",
    lock_update: " FOR UPDATE",
    insert_ignore: "INSERT INTO",
    insert_returning_seq: true,
    // The table the statements use, wherever search_path resolves it.
    class_column_exists: "SELECT COUNT(*) FROM pg_attribute WHERE attrelid=to_regclass('capsule_store_capsules') AND attname='record_class' AND NOT attisdropped",
    cache_class_column: false, // PostgreSQL DDL can be rolled back
};

const ADD_CLASS_COLUMN: &str = "ALTER TABLE capsule_store_capsules ADD COLUMN IF NOT EXISTS record_class VARCHAR(32) COLLATE \"C\" NOT NULL DEFAULT 'capsule'";

// The five tables, in schema order: the two record tables, then the three index
// tables. For those search_path resolves, wherever that is: how many are record
// tables, how many index tables, how many schemas hold them, and how many are in
// the schema that CREATE TABLE writes to.
const RESOLVED_TABLES: &str = "SELECT COUNT(*) FILTER (WHERE t.i<=2), COUNT(*) FILTER (WHERE t.i>2), COUNT(DISTINCT c.relnamespace), COUNT(*) FILTER (WHERE n.nspname=pg_catalog.current_schema()) FROM pg_catalog.unnest(ARRAY['capsule_store_capsules','capsule_store_artifacts','capsule_store_index_paths','capsule_store_index_records','capsule_store_index']) WITH ORDINALITY AS t(name,i) JOIN pg_catalog.pg_class c ON c.oid=pg_catalog.to_regclass(t.name::text) JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace";

/// The schema text `init` has to run, `None` for none; a layout it must not add
/// to is `invalid`.
fn missing_tables(client: &mut Client) -> Result<Option<String>> {
    let row = client.query_one(RESOLVED_TABLES, &[]).map_err(storage)?;
    let [records, indexes, schemas, current] = [0, 1, 2, 3].map(|i| row.get::<_, i64>(i));
    match (records, indexes) {
        (0, 0) => Ok(Some(SCHEMA.to_string())),
        (2, 3) if schemas == 1 => Ok(None),
        // After the two record tables.
        (2, 0) if current == 2 => Ok(Some(SCHEMA.split(';').skip(2).collect::<Vec<_>>().join(";"))),
        _ => Err(ArtifactError::Invalid(
            "search_path resolves only some of the artifact tables, finds them in more than one schema, or finds the record tables behind another schema; provision them explicitly".into(),
        )),
    }
}

const READ_COMMITTED: &str = "BEGIN ISOLATION LEVEL READ COMMITTED";
const SNAPSHOT: &str = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY";
const MAX_RETRIES: u32 = 4;

fn storage(e: ::postgres::Error) -> ArtifactError {
    ArtifactError::storage(e)
}

fn sqlstate(e: &ArtifactError) -> Option<&SqlState> {
    match e {
        ArtifactError::Storage(inner) => inner.downcast_ref::<::postgres::Error>()?.code(),
        _ => None,
    }
}

fn retryable(code: Option<&SqlState>) -> bool {
    matches!(
        code,
        Some(c) if *c == SqlState::T_R_SERIALIZATION_FAILURE || *c == SqlState::T_R_DEADLOCK_DETECTED
    )
}

/// Runs `attempt` once, then again after a deadlock or serialization failure at
/// most four more times with bounded backoff. Safe only for a transaction
/// `attempt` owns and fully rolls back.
fn retry(mut attempt: impl FnMut() -> Result<()>) -> Result<()> {
    let mut retries = 0;
    loop {
        match attempt() {
            Err(e) if retryable(sqlstate(&e)) && retries < MAX_RETRIES => {
                std::thread::sleep(Duration::from_millis(10 << retries));
                retries += 1;
            }
            result => return result,
        }
    }
}

fn column<T: FromSqlOwned>(row: &Row, index: usize) -> Result<T> {
    row.try_get(index)
        .map_err(|e| ArtifactError::Corrupt(format!("unexpected column: {e}")))
}

/// Rewrites `?` placeholders to `$1`, `$2`, ... None of this crate's
/// statements holds a literal question mark.
fn rebind(sql: &str) -> String {
    let mut parts = sql.split('?');
    let mut out = parts.next().unwrap_or_default().to_string();
    for (i, part) in parts.enumerate() {
        out.push('$');
        out.push_str(&(i + 1).to_string());
        out.push_str(part);
    }
    out
}

/// A client inside a transaction as the index logic's [`SqlTx`].
struct Tx<'a>(&'a mut Client);

impl Tx<'_> {
    fn rows(&mut self, sql: &str, params: Vec<Param>) -> Result<Vec<Row>> {
        let owned: Vec<Box<dyn ToSql + Sync>> = boxed(params);
        let borrowed: Vec<&(dyn ToSql + Sync)> = owned.iter().map(AsRef::as_ref).collect();
        self.0.query(&rebind(sql), &borrowed).map_err(storage)
    }
}

fn boxed(params: Vec<Param>) -> Vec<Box<dyn ToSql + Sync>> {
    params
        .into_iter()
        .map(|p| match p {
            Param::Text(s) => Box::new(s) as Box<dyn ToSql + Sync>,
            Param::Int(n) => Box::new(n),
            // The only NULL the index writes is a record's missing time.
            Param::Null => Box::new(None::<i64>),
        })
        .collect()
}

impl SqlTx for Tx<'_> {
    fn query_int(&mut self, sql: &str, params: Vec<Param>) -> Result<Option<i64>> {
        self.rows(sql, params)?
            .first()
            .map(|r| column(r, 0))
            .transpose()
    }

    fn query_text(&mut self, sql: &str, params: Vec<Param>) -> Result<Option<String>> {
        self.rows(sql, params)?
            .first()
            .map(|r| column(r, 0))
            .transpose()
    }

    fn exec(&mut self, sql: &str, params: Vec<Param>) -> Result<u64> {
        let owned = boxed(params);
        let borrowed: Vec<&(dyn ToSql + Sync)> = owned.iter().map(AsRef::as_ref).collect();
        self.0.execute(&rebind(sql), &borrowed).map_err(storage)
    }

    fn last_insert_id(&mut self) -> Result<i64> {
        // PostgreSQL returns the number from the insert itself.
        Err(ArtifactError::Corrupt("no insert id".into()))
    }

    fn query_capsules(
        &mut self,
        sql: &str,
        params: Vec<Param>,
    ) -> Result<Vec<(String, Vec<u8>, RecordClass)>> {
        self.rows(sql, params)?
            .iter()
            .map(|r| {
                // A class that is not text names no class: get reports it.
                let class: String = column(r, 2).unwrap_or_default();
                Ok((column(r, 0)?, column(r, 1)?, class.into()))
            })
            .collect()
    }

    fn query_seq_ids(&mut self, sql: &str, params: Vec<Param>) -> Result<Vec<(i64, String)>> {
        self.rows(sql, params)?
            .iter()
            .map(|r| Ok((column(r, 0)?, column(r, 1)?)))
            .collect()
    }
}

/// Refuses a client outside a transaction block or in a failed one: each
/// statement would commit on its own, releasing every lock and splitting a put
/// in parts. The driver exposes no transaction status, so this sets a
/// savepoint, which fails in both cases, and releases it at once.
fn require_transaction(client: &mut Client) -> Result<()> {
    client
        .batch_execute("SAVEPOINT capsule_store_probe; RELEASE SAVEPOINT capsule_store_probe")
        .map_err(|e| match e.code() {
            Some(c)
                if *c == SqlState::NO_ACTIVE_SQL_TRANSACTION
                    || *c == SqlState::IN_FAILED_SQL_TRANSACTION =>
            {
                ArtifactError::Invalid("the client is not inside an open transaction".into())
            }
            _ => storage(e),
        })
}

/// Refuses a client inside a transaction block, probed as
/// [`require_transaction`] does: outside a block `SAVEPOINT` fails.
fn require_idle(client: &mut Client) -> Result<()> {
    let refused = || ArtifactError::Invalid("the client is inside a transaction".into());
    match client
        .batch_execute("SAVEPOINT capsule_store_probe; RELEASE SAVEPOINT capsule_store_probe")
    {
        Ok(()) => Err(refused()),
        Err(error) => match error.code() {
            Some(code) if *code == SqlState::NO_ACTIVE_SQL_TRANSACTION => Ok(()),
            Some(code) if *code == SqlState::IN_FAILED_SQL_TRANSACTION => Err(refused()),
            _ => Err(storage(error)),
        },
    }
}

/// A transaction on the store's own client; rolled back unless committed.
struct Own<'a> {
    client: &'a mut Client,
    open: bool,
}

impl Drop for Own<'_> {
    fn drop(&mut self) {
        if self.open {
            // A connection that cannot roll back is gone, with its transaction.
            let _ = self.client.batch_execute("ROLLBACK");
        }
    }
}

/// A PostgreSQL store over one connection.
#[derive(Clone)]
pub struct PostgresStore {
    client: Arc<Mutex<Client>>,
    namespace: String,
    config: StoreConfig,
    lookup: Arc<SqlIndex>,
}

impl std::fmt::Debug for PostgresStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresStore")
            .field("namespace", &self.namespace)
            .finish_non_exhaustive()
    }
}

impl PostgresStore {
    /// Takes a connection that is outside any transaction, and refuses one
    /// inside a transaction: the store's own `COMMIT` would commit the
    /// caller's earlier writes.
    pub fn new<K: AsRef<[u8]>>(
        client: Client,
        namespace: &str,
        trusted: impl IntoIterator<Item = K>,
    ) -> Result<Self> {
        Self::with_options(client, namespace, trusted, StoreOptions::default())
    }

    /// [`PostgresStore::new`] with [`StoreOptions`].
    pub fn with_options<K: AsRef<[u8]>>(
        client: Client,
        namespace: &str,
        trusted: impl IntoIterator<Item = K>,
        options: StoreOptions,
    ) -> Result<Self> {
        let mut client = client;
        require_idle(&mut client)?;
        Ok(PostgresStore {
            config: StoreConfig::new(namespace, trusted, options)?,
            namespace: namespace.to_string(),
            client: Arc::new(Mutex::new(client)),
            lookup: Arc::new(SqlIndex::new(&DIALECT, namespace)),
        })
    }

    /// Adds the `record_class` column to a database provisioned before it
    /// existed; does nothing once it is there. Run during provisioning.
    pub fn migrate(&self) -> Result<()> {
        self.with_tx(READ_COMMITTED, |client| {
            client.batch_execute(ADD_CLASS_COLUMN).map_err(storage)
        })
    }

    fn lock(&self) -> MutexGuard<'_, Client> {
        // A panic inside a transaction rolled it back as it unwound.
        self.client.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn with_tx<T>(&self, begin: &str, run: impl FnOnce(&mut Client) -> Result<T>) -> Result<T> {
        let mut client = self.lock();
        client.batch_execute(begin).map_err(storage)?;
        let mut own = Own {
            client: &mut client,
            open: true,
        };
        let value = run(own.client)?;
        own.client.batch_execute("COMMIT").map_err(storage)?;
        own.open = false;
        Ok(value)
    }

    /// The exclusive lock of an index declaration. The tables may have changed
    /// since `init` committed, so it goes on only if all five still resolve in
    /// one schema.
    fn lock_declaration(&self, client: &mut Client) -> Result<()> {
        self.lock_index(client, false)?;
        match missing_tables(client)? {
            None => Ok(()),
            Some(_) => Err(ArtifactError::Invalid(
                "the artifact tables changed during provisioning; provision them explicitly".into(),
            )),
        }
    }

    /// Orders writes against index declaration for the namespace until the
    /// transaction ends: a PostgreSQL locking read does not see, or wait for,
    /// another transaction's uncommitted row.
    fn lock_index(&self, client: &mut Client, shared: bool) -> Result<()> {
        let function = if shared {
            "pg_advisory_xact_lock_shared"
        } else {
            "pg_advisory_xact_lock"
        };
        client
            .execute(
                &format!(
                    "SELECT {function}(hashtextextended('capsule_store_index:' || $1::text, 0))"
                ),
                &[&self.namespace],
            )
            .map_err(storage)?;
        Ok(())
    }

    fn read(&self, client: &mut Client, id: &str, lock: &str) -> Result<Record> {
        if !valid_id(id) {
            return Err(ArtifactError::Invalid("capsule id".into()));
        }
        let class = self.lookup.class_column(&mut Tx(client))?;
        let row = client
            .query_opt(
                &format!("SELECT capsule_bytes,producer_envelope,record_sha256,{class} FROM capsule_store_capsules WHERE namespace=$1 AND capsule_id=$2{lock}"),
                &[&self.namespace, &id],
            )
            .map_err(storage)?
            .ok_or(ArtifactError::NotFound)?;
        let rows = client
            .query(
                &format!("SELECT name,digest_field,content_bytes,content_sha256,retention_state FROM capsule_store_artifacts WHERE namespace=$1 AND capsule_id=$2 ORDER BY name{lock}"),
                &[&self.namespace, &id],
            )
            .map_err(storage)?;
        let mut artifacts = Vec::with_capacity(rows.len());
        for a in &rows {
            artifacts.push(StoredArtifact {
                name: column(a, 0)?,
                binding: column(a, 1)?,
                content: column(a, 2)?,
                content_sha256: column(a, 3)?,
                state: column(a, 4)?,
            });
        }
        let class: String = column(&row, 3)?;
        let expected: String = column(&row, 2)?;
        let record = from_rows(
            id,
            class.into(),
            column(&row, 0)?,
            column(&row, 1)?,
            artifacts,
            &expected,
        )?;
        self.config.verify(&record)?;
        Ok(record)
    }
}

impl Store for PostgresStore {
    fn namespace(&self) -> &str {
        &self.namespace
    }

    /// Creates the tables that do not exist yet. Run during provisioning.
    ///
    /// A new table goes to the first schema of `search_path`, where it would
    /// hide one of the same name in a later schema. So this creates all five
    /// tables when `search_path` resolves none, the three index tables when it
    /// resolves only the two record tables and both are in the first schema,
    /// and nothing when it resolves all five in one schema. Anything else is
    /// `invalid`: provision those tables explicitly.
    fn init(&self) -> Result<()> {
        self.with_tx(READ_COMMITTED, |client| {
            // Held to commit, so that no other init is halfway through creating.
            client
                .batch_execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended('capsule_store_init',0))",
                )
                .map_err(storage)?;
            match missing_tables(client)? {
                Some(statements) => client.batch_execute(&statements).map_err(storage),
                None => Ok(()),
            }
        })
    }

    /// Admits a record in its own transaction, retrying a deadlock or
    /// serialization failure at most four times with bounded backoff.
    /// [`TxStore::put_tx`] never retries.
    fn put(&self, record: &Record) -> Result<()> {
        retry(|| self.with_tx(READ_COMMITTED, |client| self.put_tx(client, record)))
    }

    fn get(&self, id: &str) -> Result<Record> {
        if !valid_id(id) {
            return Err(ArtifactError::Invalid("capsule id".into()));
        }
        self.with_tx(SNAPSHOT, |client| self.read(client, id, ""))
    }

    /// Erases present originals. Requires only the record's existence in the
    /// namespace, not its integrity or signer.
    fn purge(&self, id: &str) -> Result<()> {
        if !valid_id(id) {
            return Err(ArtifactError::Invalid("capsule id".into()));
        }
        self.with_tx(READ_COMMITTED, |client| {
            client
                .query_opt(
                    "SELECT capsule_id FROM capsule_store_capsules WHERE namespace=$1 AND capsule_id=$2 FOR UPDATE",
                    &[&self.namespace, &id],
                )
                .map_err(storage)?
                .ok_or(ArtifactError::NotFound)?;
            client
                .execute(
                    "UPDATE capsule_store_artifacts SET content_bytes=NULL,retention_state='purged',purged_at=now() WHERE namespace=$1 AND capsule_id=$2 AND retention_state='present'",
                    &[&self.namespace, &id],
                )
                .map_err(storage)?;
            Ok(())
        })
    }

    fn as_index_store(&self) -> Option<&dyn IndexStore> {
        Some(self)
    }
}

/// The declaration persists in `capsule_store_index_paths`, so every store
/// opened on the namespace indexes its writes.
impl IndexStore for PostgresStore {
    /// Provisions the tables as `init` does, then declares paths for the
    /// namespace and indexes its stored records, retrying as `put` does.
    fn init_index(&self, paths: &[&str]) -> Result<()> {
        normalize_paths(paths)?;
        self.init()?;
        retry(|| {
            self.with_tx(READ_COMMITTED, |client| {
                self.lock_declaration(client)?;
                self.lookup.declare(&mut Tx(client), paths)
            })
        })
    }

    fn reindex(&self, paths: &[&str]) -> Result<()> {
        normalize_paths(paths)?;
        self.init()?;
        retry(|| {
            self.with_tx(READ_COMMITTED, |client| {
                self.lock_declaration(client)?;
                self.lookup.reindex(&mut Tx(client), paths)
            })
        })
    }

    fn find(&self, query: &Query) -> Result<Page> {
        self.with_tx(SNAPSHOT, |client| self.lookup.find(&mut Tx(client), query))
    }
}

impl TxStore for PostgresStore {
    type Tx<'t> = Client;

    fn put_tx(&self, client: &mut Client, record: &Record) -> Result<()> {
        let prepared = self.config.prepare(record)?;
        let checksum = storage_checksum(&prepared);
        require_transaction(client)?;
        // A REPEATABLE READ snapshot could predate an index declaration that
        // committed before the insert.
        let row = client
            .query_one("SELECT current_setting('transaction_isolation')", &[])
            .map_err(storage)?;
        let level: String = column(&row, 0)?;
        if level != "read committed" {
            return Err(ArtifactError::Invalid(format!(
                "put_tx requires a READ COMMITTED transaction, got {level}"
            )));
        }
        self.lock_index(client, true)?;
        // A failed statement aborts a PostgreSQL transaction, so a duplicate is
        // detected with ON CONFLICT DO NOTHING. A capsule record takes the
        // class column's default, so it is written the same way before and
        // after migrate.
        let class = prepared.class.as_str();
        let mut params: Vec<&(dyn ToSql + Sync)> = vec![
            &self.namespace,
            &prepared.capsule_id,
            &prepared.capsule,
            &prepared.producer_envelope,
            &checksum,
        ];
        let (class_column, class_value) = if prepared.class.is_capsule() {
            ("", "")
        } else {
            if !self.lookup.has_class_column(&mut Tx(client))? {
                return Err(ArtifactError::storage(std::io::Error::other(
                    "capsule_store_capsules has no record_class column: run migrate()",
                )));
            }
            params.push(&class);
            (",record_class", ",$6")
        };
        let inserted = client
            .execute(
                &format!("INSERT INTO capsule_store_capsules (namespace,capsule_id,capsule_bytes,producer_envelope,record_sha256{class_column}) VALUES($1,$2,$3,$4,$5{class_value}) ON CONFLICT (namespace,capsule_id) DO NOTHING"),
                &params,
            )
            .map_err(storage)?;
        if inserted == 0 {
            let existing = self.read(client, &prepared.capsule_id, DIALECT.lock_update)?;
            if storage_checksum(&existing) != checksum {
                return Err(ArtifactError::Conflict);
            }
            if has_purged(&existing) {
                return Err(ArtifactError::Purged);
            }
            return Ok(());
        }
        for a in &prepared.artifacts {
            client
                .execute(
                    "INSERT INTO capsule_store_artifacts (namespace,capsule_id,name,digest_field,content_bytes,content_sha256,retention_state) VALUES($1,$2,$3,$4,$5,$6,$7)",
                    &[
                        &self.namespace,
                        &prepared.capsule_id,
                        &a.name,
                        &a.binding,
                        &a.content,
                        &a.content_sha256,
                        &a.state.as_str(),
                    ],
                )
                .map_err(storage)?;
        }
        self.lookup.admit(
            &mut Tx(client),
            &prepared.capsule_id,
            &prepared.capsule,
            &prepared.class,
        )
    }

    fn get_tx(&self, client: &mut Client, id: &str, lock: bool) -> Result<Record> {
        require_transaction(client)?;
        let lock = if lock { DIALECT.lock_update } else { "" };
        self.read(client, id, lock)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_deadlocks_and_serialization_failures_retry() {
        assert!(retryable(Some(&SqlState::T_R_SERIALIZATION_FAILURE)));
        assert!(retryable(Some(&SqlState::T_R_DEADLOCK_DETECTED)));
        assert!(!retryable(Some(&SqlState::UNIQUE_VIOLATION)));
        assert!(!retryable(None));
        let mut calls = 0;
        assert!(retry(|| {
            calls += 1;
            Err(ArtifactError::Conflict)
        })
        .is_err());
        assert_eq!(calls, 1);
    }

    #[test]
    fn placeholders_are_numbered() {
        assert_eq!(rebind("a=? AND b=?"), "a=$1 AND b=$2");
        assert_eq!(rebind("SELECT 1"), "SELECT 1");
    }
}
