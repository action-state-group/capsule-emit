//! Record classes and the construction options where the shared suite cannot
//! reach: option validation, size limits at real sizes, the `record_class`
//! column and its migration, and transactions.

use capsule_emit_artifact::conformance::{self, diff};
use capsule_emit_artifact::jsonl::JsonlStore;
use capsule_emit_artifact::memory::MemoryStore;
use capsule_emit_artifact::{
    verify, verify_with, Artifact, Record, RecordClass, RetentionState, Store, StoreOptions,
    DEFAULT_MAX_RECORD_BYTES, MAX_RECORD_BYTES_CEILING,
};

const MIB: usize = 1024 * 1024;

fn record(name: &str) -> Record {
    conformance::vectors().record(name).unwrap()
}

fn trusted() -> Vec<[u8; 32]> {
    let key = hex::decode(&conformance::vectors().keys["trusted"]).unwrap();
    vec![key.try_into().unwrap()]
}

fn admit(classes: &[RecordClass]) -> StoreOptions {
    StoreOptions {
        admit: classes.to_vec(),
        ..StoreOptions::default()
    }
}

fn limit(max_record_bytes: usize) -> StoreOptions {
    StoreOptions {
        max_record_bytes,
        ..admit(&[RecordClass::ENTRY])
    }
}

fn entry(id: &str, capsule: Vec<u8>) -> Record {
    Record {
        capsule_id: id.repeat(64),
        class: RecordClass::ENTRY,
        capsule,
        producer_envelope: Vec::new(),
        artifacts: Vec::new(),
    }
}

/// A signed capsule record whose Capsule, envelope and one unbound original
/// total `size` bytes.
fn sized(size: usize) -> Record {
    let mut record = record("empty");
    let content = vec![0; size - record.capsule.len() - record.producer_envelope.len()];
    record.artifacts = vec![Artifact {
        name: "blob".into(),
        binding: String::new(),
        content: Some(content),
        state: RetentionState::Present,
        content_sha256: String::new(),
    }];
    record
}

fn code<T: std::fmt::Debug>(result: capsule_emit_artifact::Result<T>) -> &'static str {
    result.unwrap_err().code().unwrap_or("storage")
}

#[test]
fn verify_refuses_other_classes_unless_admitted() {
    let (entry, unsigned) = (record("class.entry"), record("class.unsigned"));
    for candidate in [&entry, &unsigned] {
        assert_eq!(code(verify(candidate, &trusted())), "unsupported");
    }
    let options = admit(&[RecordClass::ENTRY]);
    assert!(verify_with(&entry, &trusted(), &options)
        .unwrap()
        .is_empty());
    assert_eq!(
        code(verify_with(&unsigned, &trusted(), &options)),
        "unsupported"
    );
    let options = admit(&[RecordClass::UNSIGNED_CAPSULE]);
    assert!(verify_with(&unsigned, &trusted(), &options).unwrap()["payload"].verified);
    let untrusted = record("untrusted");
    assert_eq!(code(verify(&untrusted, &trusted())), "untrusted_signer");
    let any = StoreOptions {
        any_signer: true,
        ..StoreOptions::default()
    };
    verify_with(&untrusted, &[], &any).unwrap();
    // Pinned keys are never ignored.
    assert_eq!(code(verify_with(&untrusted, &trusted(), &any)), "invalid");
    for unknown in [RecordClass::CAPSULE, RecordClass::from("archived")] {
        assert_eq!(
            code(verify_with(&entry, &trusted(), &admit(&[unknown]))),
            "invalid"
        );
    }
}

#[test]
fn construction_options_are_validated() {
    let open = |keys: &[[u8; 32]], options| MemoryStore::with_options("ns", keys, options);
    assert!(open(&trusted(), limit(MAX_RECORD_BYTES_CEILING)).is_ok());
    assert_eq!(MAX_RECORD_BYTES_CEILING, 256 * MIB);
    assert_eq!(DEFAULT_MAX_RECORD_BYTES, 8 * MIB);
    for options in [
        limit(0),
        limit(MAX_RECORD_BYTES_CEILING + 1),
        admit(&[RecordClass::CAPSULE]),
        admit(&[RecordClass::from("")]),
    ] {
        assert_eq!(code(open(&trusted(), options)), "invalid");
    }
    assert_eq!(code(open(&[], StoreOptions::default())), "invalid");
}

/// Every backend of a fresh storage, with `options`, initialized.
fn stores(options: &StoreOptions, dir: &tempfile::TempDir) -> Vec<(&'static str, Box<dyn Store>)> {
    let jsonl = JsonlStore::with_options(
        dir.path().join("classes.jsonl"),
        "ns",
        trusted(),
        options.clone(),
    );
    #[allow(unused_mut)]
    let mut stores: Vec<(&'static str, Box<dyn Store>)> = vec![
        (
            "memory",
            Box::new(MemoryStore::with_options("ns", trusted(), options.clone()).unwrap()),
        ),
        ("jsonl", Box::new(jsonl.unwrap())),
    ];
    #[cfg(feature = "sqlite")]
    stores.push((
        "sqlite",
        Box::new(sqlite::store(&dir.path().join("classes.db"), "ns", options)),
    ));
    for (_, store) in &stores {
        store.init().unwrap();
    }
    stores
}

#[test]
fn a_class_is_never_inferred_from_content() {
    let dir = tempfile::tempdir().unwrap();
    let options = admit(&[RecordClass::ENTRY, RecordClass::UNSIGNED_CAPSULE]);
    for (backend, store) in stores(&options, &dir) {
        let damaged = record("empty.capsule_tampered");
        assert!(damaged.class.is_capsule());
        assert_eq!(code(store.put(&damaged)), "invalid", "{backend}");
        assert_eq!(code(store.get(&damaged.capsule_id)), "not_found");
        // Capsule bytes stored as an entry come back as an entry.
        let capsule = record("empty");
        let as_entry = Record {
            class: RecordClass::ENTRY,
            producer_envelope: Vec::new(),
            ..capsule
        };
        store.put(&as_entry).unwrap();
        let got = store.get(&as_entry.capsule_id).unwrap();
        assert_eq!(got.class, RecordClass::ENTRY, "{backend}");
        // Empty bytes are bytes.
        let nothing = entry("a", Vec::new());
        store.put(&nothing).unwrap();
        store.put(&nothing).unwrap();
        assert_eq!(
            store.get(&nothing.capsule_id).unwrap(),
            nothing,
            "{backend}"
        );
    }
}

/// A record one byte over `max` is refused and not stored; one at `max` is
/// stored, read back and retried.
fn boundary(store: &dyn Store, max: usize) {
    let make: [fn(usize) -> Record; 2] = [sized, |n| entry("e", vec![0; n])];
    for make in make {
        let over = make(max + 1);
        assert_eq!(code(store.put(&over)), "invalid");
        assert_eq!(code(store.get(&over.capsule_id)), "not_found");
        let exact = make(max);
        store.put(&exact).unwrap();
        let stored = store.get(&exact.capsule_id).unwrap();
        assert_eq!(stored.capsule, exact.capsule);
        let contents = |r: &Record| -> Vec<Option<Vec<u8>>> {
            r.artifacts.iter().map(|a| a.content.clone()).collect()
        };
        assert!(contents(&stored) == contents(&exact));
        store.put(&exact).unwrap();
    }
}

/// A default store reads and purges lines beyond its own admission limit.
#[test]
fn a_large_jsonl_record_is_read_by_a_default_store() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.jsonl");
    let large = sized(20 * MIB);
    let writer =
        JsonlStore::with_options(&path, "ns", trusted(), limit(MAX_RECORD_BYTES_CEILING)).unwrap();
    writer.init().unwrap();
    writer.put(&large).unwrap();
    writer.put(&record("basic")).unwrap();

    let store = JsonlStore::new(&path, "ns", trusted()).unwrap();
    let got = store.get(&large.capsule_id).unwrap();
    assert_eq!(
        got.artifacts[0].content.as_ref().map(Vec::len),
        large.artifacts[0].content.as_ref().map(Vec::len)
    );
    assert_eq!(code(store.put(&large)), "invalid");
    store.purge(&record("basic").capsule_id).unwrap();
    assert_eq!(
        diff(
            &record("basic.purged"),
            &store.get(&record("basic").capsule_id).unwrap()
        ),
        None
    );
    assert!(store.get(&large.capsule_id).unwrap() == got);
    store.purge(&large.capsule_id).unwrap();
    let reopened = JsonlStore::new(&path, "ns", trusted()).unwrap();
    let purged = reopened.get(&large.capsule_id).unwrap();
    assert_eq!(purged.artifacts[0].state, RetentionState::Purged);
}

#[cfg(feature = "sqlite")]
mod sqlite {
    use super::*;
    use capsule_emit_artifact::sqlite::{SqliteStore, SCHEMA};
    use capsule_emit_artifact::{storage_checksum, IndexStore, Query, TxStore};
    use rusqlite::Connection;
    use std::path::Path;

    fn open(path: &Path) -> Connection {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch("PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;")
            .unwrap();
        conn
    }

    pub fn store(path: &Path, namespace: &str, options: &StoreOptions) -> SqliteStore {
        SqliteStore::with_options(open(path), namespace, trusted(), options.clone()).unwrap()
    }

    fn initialized(path: &Path, options: &StoreOptions) -> SqliteStore {
        let store = store(path, "ns", options);
        store.init().unwrap();
        store
    }

    /// The DDL as it was before the `record_class` column.
    fn old_schema() -> String {
        let old: Vec<&str> = SCHEMA
            .lines()
            .filter(|l| !l.contains("record_class"))
            .collect();
        let old = old.join("\n");
        assert!(!old.contains("record_class") && old.len() < SCHEMA.len());
        old
    }

    fn columns(path: &Path) -> Vec<String> {
        let conn = open(path);
        let statement = conn
            .prepare("SELECT * FROM capsule_store_capsules")
            .unwrap();
        statement
            .column_names()
            .iter()
            .map(|n| n.to_string())
            .collect()
    }

    fn checksums(path: &Path) -> Vec<(String, String)> {
        let conn = open(path);
        let mut statement = conn
            .prepare(
                "SELECT capsule_id,record_sha256 FROM capsule_store_capsules ORDER BY capsule_id",
            )
            .unwrap();
        let rows = statement
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        rows.collect::<rusqlite::Result<_>>().unwrap()
    }

    #[test]
    fn migrate_a_database_provisioned_before_record_classes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("old.db");
        open(&path).execute_batch(&old_schema()).unwrap();
        let options = admit(&[RecordClass::ENTRY]);
        let store = initialized(&path, &options);
        // Opened, and its schema loaded, before the migration.
        let other = super::sqlite::store(&path, "ns", &StoreOptions::default());
        assert!(
            !columns(&path).contains(&"record_class".to_string()),
            "init must not alter an existing table"
        );
        // Unmigrated, capsule records work as before and another class does not.
        let (basic, entry) = (record("basic"), record("class.entry"));
        store.put(&basic).unwrap();
        store.put(&basic).unwrap();
        for s in [&store, &other] {
            let got = s.get(&basic.capsule_id).unwrap();
            assert_eq!(diff(&record("basic.stored"), &got), None);
        }
        store.init_index(&["operator"]).unwrap();
        let refused = store.put(&entry).unwrap_err();
        assert_eq!(refused.code(), None, "a backend error: {refused}");
        assert!(refused.to_string().contains("migrate"), "{refused}");
        assert_eq!(code(store.get(&entry.capsule_id)), "not_found");
        let before = checksums(&path);
        assert_eq!(
            before,
            [(
                basic.capsule_id.clone(),
                storage_checksum(&record("basic.stored"))
            )]
        );

        store.migrate().unwrap();
        store.migrate().unwrap();
        other.migrate().unwrap();
        assert_eq!(columns(&path).last().unwrap(), "record_class");
        assert_eq!(checksums(&path), before);
        let got = store.get(&basic.capsule_id).unwrap();
        assert_eq!(diff(&record("basic.stored"), &got), None);
        store.put(&entry).unwrap();
        assert_eq!(
            store.get(&entry.capsule_id).unwrap().class,
            RecordClass::ENTRY
        );
        assert_eq!(code(other.get(&entry.capsule_id)), "unsupported");
        other.reindex(&["operator"]).unwrap();
        let mut ids = other.find(&Query::default()).unwrap().ids;
        ids.sort();
        let mut want = vec![basic.capsule_id, entry.capsule_id];
        want.sort();
        assert_eq!(ids, want);
    }

    /// SQLite DDL can be rolled back, so the store must not remember a column
    /// it saw inside a transaction.
    #[test]
    fn a_rolled_back_migration_leaves_the_open_store_readable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("old.db");
        open(&path).execute_batch(&old_schema()).unwrap();
        let store = super::sqlite::store(&path, "ns", &StoreOptions::default());
        let basic = record("basic");
        store.put(&basic).unwrap();
        let mut conn = open(&path);
        let mut tx = conn.transaction().unwrap();
        // The statement migrate runs, in a transaction that rolls back.
        tx.execute_batch(
            "ALTER TABLE capsule_store_capsules ADD COLUMN record_class TEXT NOT NULL DEFAULT 'capsule'",
        )
        .unwrap();
        store.get_tx(&mut tx, &basic.capsule_id, false).unwrap();
        tx.rollback().unwrap();
        store.get(&basic.capsule_id).unwrap();
        store.put(&basic).unwrap();
    }

    fn count(path: &Path, table: &str) -> i64 {
        open(path)
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn a_class_record_follows_the_transaction() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.db");
        let options = admit(&[RecordClass::ENTRY, RecordClass::UNSIGNED_CAPSULE]);
        let store = initialized(&path, &options);
        store.init_index(&["operator"]).unwrap();
        for name in ["class.entry", "class.unsigned"] {
            let candidate = record(name);
            let mut conn = open(&path);
            let mut tx = conn.transaction().unwrap();
            store.put_tx(&mut tx, &candidate).unwrap();
            let got = store.get_tx(&mut tx, &candidate.capsule_id, true).unwrap();
            assert_eq!(got.class, candidate.class);
            tx.rollback().unwrap();
            assert_eq!(code(store.get(&candidate.capsule_id)), "not_found");
            for table in [
                "capsule_store_capsules",
                "capsule_store_artifacts",
                "capsule_store_index_records",
                "capsule_store_index",
            ] {
                assert_eq!(count(&path, table), 0, "{name} {table}");
            }
        }
    }

    #[test]
    fn a_changed_record_class_column_is_corrupt() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.db");
        let options = admit(&[RecordClass::ENTRY, RecordClass::UNSIGNED_CAPSULE]);
        let store = initialized(&path, &options);
        let (capsule, entry) = (record("empty"), record("class.entry"));
        store.put(&capsule).unwrap();
        store.put(&entry).unwrap();
        let set = |id: &str, class: &str| {
            open(&path)
                .execute(
                    &format!(
                        "UPDATE capsule_store_capsules SET record_class={class} WHERE capsule_id=?"
                    ),
                    [id],
                )
                .unwrap();
        };
        for (id, class) in [
            (&capsule.capsule_id, "'entry'"),
            (&capsule.capsule_id, "''"),
            (&capsule.capsule_id, "X'00'"),
            (&entry.capsule_id, "'capsule'"),
            (&entry.capsule_id, "'archived'"),
        ] {
            set(id, class);
            assert_eq!(code(store.get(id)), "corrupt", "{class}");
        }
    }

    #[test]
    fn empty_bytes_are_stored_as_empty_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.db");
        let store = initialized(&path, &admit(&[RecordClass::ENTRY]));
        store.put(&entry("a", Vec::new())).unwrap();
        let types: (String, String, i64) = open(&path)
            .query_row(
                "SELECT typeof(capsule_bytes),typeof(producer_envelope),length(capsule_bytes)+length(producer_envelope) FROM capsule_store_capsules",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(types, ("blob".into(), "blob".into(), 0));
    }

    #[test]
    fn size_limits() {
        for (options, max) in [
            (admit(&[RecordClass::ENTRY]), DEFAULT_MAX_RECORD_BYTES),
            (limit(24 * MIB), 24 * MIB),
        ] {
            let dir = tempfile::tempdir().unwrap();
            boundary(&initialized(&dir.path().join("a.db"), &options), max);
        }
    }
}

/// Opt in with `CAPSULE_STORAGE_TEST_MYSQL`, as the other MySQL tests do. Each
/// test works in a database of its own.
#[cfg(feature = "mysql")]
mod mysql_classes {
    use super::*;
    use capsule_emit_artifact::mysql::{MysqlStore, SCHEMA};
    use capsule_emit_artifact::{storage_checksum, IndexStore, Query, TxStore};
    use mysql::prelude::Queryable;
    use mysql::{Opts, OptsBuilder, Pool, PoolConstraints, PoolOpts, TxOpts};

    struct Database {
        pool: Pool,
        admin: Pool,
        name: String,
    }

    impl Database {
        /// A fresh database with the tables `schema` creates.
        fn new(label: &str, schema: &str) -> Option<Database> {
            let addr = match std::env::var("CAPSULE_STORAGE_TEST_MYSQL") {
                Ok(addr) => addr,
                Err(_) if std::env::var_os("CI").is_some() => {
                    panic!("CI runs the MySQL tests: set CAPSULE_STORAGE_TEST_MYSQL")
                }
                Err(_) => return None,
            };
            assert!(
                addr.starts_with("127.0.0.1:"),
                "local disposable server only"
            );
            let url = |db: &str| format!("mysql://root@{addr}/{db}");
            // The default pool opens ten connections, and these tests run in
            // parallel against a server with few.
            let pool_of = |db: &str| {
                let constraints = PoolConstraints::new(0, 3).unwrap();
                let options = OptsBuilder::from_opts(Opts::from_url(&url(db)).unwrap())
                    .pool_opts(PoolOpts::default().with_constraints(constraints));
                Pool::new(options).unwrap()
            };
            let admin = pool_of("capsule_storage_test");
            let name = format!("capsule_rust_{label}_{}", std::process::id());
            let mut conn = admin.get_conn().unwrap();
            conn.query_drop(format!("DROP DATABASE IF EXISTS {name}"))
                .unwrap();
            conn.query_drop(format!("CREATE DATABASE {name}")).unwrap();
            let pool = pool_of(&name);
            let mut conn = pool.get_conn().unwrap();
            for statement in schema.split(';').filter(|s| !s.trim().is_empty()) {
                conn.query_drop(statement).unwrap();
            }
            Some(Database { pool, admin, name })
        }

        fn store(&self, options: &StoreOptions) -> MysqlStore {
            MysqlStore::with_options(self.pool.clone(), "ns", trusted(), options.clone()).unwrap()
        }

        fn strings(&self, sql: &str) -> Vec<String> {
            self.pool.get_conn().unwrap().query(sql).unwrap()
        }

        fn count(&self, table: &str) -> i64 {
            let sql = format!("SELECT COUNT(*) FROM {table}");
            let mut conn = self.pool.get_conn().unwrap();
            conn.query_first(sql).unwrap().unwrap()
        }
    }

    impl Drop for Database {
        fn drop(&mut self) {
            if let Ok(mut conn) = self.admin.get_conn() {
                let _ = conn.query_drop(format!("DROP DATABASE {}", self.name));
            }
        }
    }

    #[test]
    fn migrate_a_database_provisioned_before_record_classes() {
        let old: Vec<&str> = SCHEMA
            .lines()
            .filter(|l| !l.contains("record_class"))
            .collect();
        let Some(db) = Database::new("migrate", &old.join("\n")) else {
            return;
        };
        let columns = || {
            db.strings(
                "SELECT column_name FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='capsule_store_capsules' ORDER BY ordinal_position",
            )
        };
        let checksums = || {
            db.strings(
                "SELECT record_sha256 FROM capsule_store_capsules WHERE record_sha256<>'' ORDER BY capsule_id",
            )
        };
        let store = db.store(&admit(&[RecordClass::ENTRY]));
        let other = db.store(&StoreOptions::default());
        store.init().unwrap();
        assert!(
            !columns().contains(&"record_class".to_string()),
            "init must not alter an existing table"
        );
        let (basic, entry) = (record("basic"), record("class.entry"));
        store.put(&basic).unwrap();
        store.put(&basic).unwrap();
        for s in [&store, &other] {
            let got = s.get(&basic.capsule_id).unwrap();
            assert_eq!(diff(&record("basic.stored"), &got), None);
        }
        store.init_index(&["operator"]).unwrap();
        let refused = store.put(&entry).unwrap_err();
        assert_eq!(refused.code(), None, "a backend error: {refused}");
        assert!(refused.to_string().contains("migrate"), "{refused}");
        assert_eq!(code(store.get(&entry.capsule_id)), "not_found");
        let before = checksums();
        assert_eq!(before, [storage_checksum(&record("basic.stored"))]);

        store.migrate().unwrap();
        store.migrate().unwrap();
        other.migrate().unwrap();
        assert_eq!(columns().last().unwrap(), "record_class");
        assert_eq!(checksums(), before);
        let got = store.get(&basic.capsule_id).unwrap();
        assert_eq!(diff(&record("basic.stored"), &got), None);
        store.put(&entry).unwrap();
        assert_eq!(
            store.get(&entry.capsule_id).unwrap().class,
            RecordClass::ENTRY
        );
        assert_eq!(code(other.get(&entry.capsule_id)), "unsupported");
        other.reindex(&["operator"]).unwrap();
        let mut ids = other.find(&Query::default()).unwrap().ids;
        ids.sort();
        let mut want = vec![basic.capsule_id, entry.capsule_id];
        want.sort();
        assert_eq!(ids, want);
    }

    #[test]
    fn a_class_record_follows_the_transaction() {
        let Some(db) = Database::new("tx", SCHEMA) else {
            return;
        };
        let store = db.store(&admit(&[RecordClass::ENTRY, RecordClass::UNSIGNED_CAPSULE]));
        store.init_index(&["operator"]).unwrap();
        for name in ["class.entry", "class.unsigned"] {
            let candidate = record(name);
            let mut conn = db.pool.get_conn().unwrap();
            let mut tx = conn.start_transaction(TxOpts::default()).unwrap();
            store.put_tx(&mut tx, &candidate).unwrap();
            let got = store.get_tx(&mut tx, &candidate.capsule_id, true).unwrap();
            assert_eq!(got.class, candidate.class);
            tx.rollback().unwrap();
            assert_eq!(code(store.get(&candidate.capsule_id)), "not_found");
            for table in [
                "capsule_store_capsules",
                "capsule_store_artifacts",
                "capsule_store_index_records",
                "capsule_store_index",
            ] {
                assert_eq!(db.count(table), 0, "{name} {table}");
            }
        }
    }

    #[test]
    fn a_changed_record_class_column_is_corrupt() {
        let Some(db) = Database::new("changed", SCHEMA) else {
            return;
        };
        let store = db.store(&admit(&[RecordClass::ENTRY, RecordClass::UNSIGNED_CAPSULE]));
        let (capsule, entry) = (record("empty"), record("class.entry"));
        store.put(&capsule).unwrap();
        store.put(&entry).unwrap();
        for (id, class) in [
            (&capsule.capsule_id, "entry"),
            (&capsule.capsule_id, ""),
            (&entry.capsule_id, "capsule"),
            (&entry.capsule_id, "archived"),
        ] {
            db.pool
                .get_conn()
                .unwrap()
                .exec_drop(
                    "UPDATE capsule_store_capsules SET record_class=? WHERE capsule_id=?",
                    (class, id),
                )
                .unwrap();
            assert_eq!(code(store.get(id)), "corrupt", "{class:?}");
        }
    }

    #[test]
    fn empty_bytes_are_stored_as_empty_blobs() {
        let Some(db) = Database::new("empty", SCHEMA) else {
            return;
        };
        let store = db.store(&admit(&[RecordClass::ENTRY]));
        let nothing = entry("a", Vec::new());
        store.put(&nothing).unwrap();
        assert_eq!(store.get(&nothing.capsule_id).unwrap(), nothing);
        assert_eq!(
            db.count("capsule_store_capsules WHERE LENGTH(capsule_bytes)=0 AND LENGTH(producer_envelope)=0"),
            1
        );
    }

    #[test]
    fn size_limits() {
        for (label, options, max) in [
            (
                "default",
                admit(&[RecordClass::ENTRY]),
                DEFAULT_MAX_RECORD_BYTES,
            ),
            // Twice it is below MySQL's default max_allowed_packet.
            ("configured", limit(16 * MIB), 16 * MIB),
        ] {
            let Some(db) = Database::new(label, SCHEMA) else {
                return;
            };
            boundary(&db.store(&options), max);
        }
    }
}
