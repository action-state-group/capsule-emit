//! PostgreSQL backend behavior the shared suite cannot express: caller
//! transactions, isolation, locking and migration. Opt in as
//! `tests/conformance.rs` describes.
#![cfg(feature = "postgres")]

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use capsule_emit_artifact::conformance::{self, diff};
use capsule_emit_artifact::postgres::postgres::{Client, NoTls};
use capsule_emit_artifact::postgres::{PostgresStore, SCHEMA};
use capsule_emit_artifact::{
    IndexStore, Query, Record, RecordClass, RetentionState, Store, StoreOptions, TxStore,
};
use cll::log::{postgres::PostgresStore as CllStore, AppendInput, LogTransaction, Transactional};

const NAMESPACE: &str = "rust-tx";

fn record(name: &str) -> Record {
    conformance::vectors().record(name).unwrap()
}

fn trusted() -> Vec<Vec<u8>> {
    vec![hex::decode(&conformance::vectors().keys["trusted"]).unwrap()]
}

fn code<T: std::fmt::Debug>(result: capsule_emit_artifact::Result<T>) -> &'static str {
    result.unwrap_err().code().unwrap_or("storage")
}

/// The basic record's ID with different retention: a conflicting put.
fn different_record() -> Record {
    let mut other = record("basic");
    other.artifacts[0].content = None;
    other.artifacts[0].content_sha256 = String::new();
    other.artifacts[0].state = RetentionState::NeverRetained;
    other
}

/// The disposable server, with its tables fresh for [`NAMESPACE`]. One test at
/// a time: they share the namespace and the server's lock view.
struct Database {
    url: String,
    admin: Client,
    _serial: MutexGuard<'static, ()>,
}

impl Database {
    fn open() -> Option<Self> {
        static SERIAL: Mutex<()> = Mutex::new(());
        let serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        let addr = match std::env::var("CAPSULE_STORAGE_TEST_POSTGRES") {
            Ok(addr) => addr,
            Err(_) if std::env::var_os("CI").is_some() => {
                panic!("CI runs the PostgreSQL tests: set CAPSULE_STORAGE_TEST_POSTGRES")
            }
            Err(_) => return None,
        };
        assert!(
            addr.starts_with("127.0.0.1:"),
            "local disposable server only"
        );
        let url = format!("postgresql://postgres@{addr}/capsule_storage_test");
        let mut admin = Client::connect(&url, NoTls).unwrap();
        admin.batch_execute(SCHEMA).unwrap();
        for table in [
            "capsule_store_artifacts",
            "capsule_store_capsules",
            "capsule_store_index",
            "capsule_store_index_records",
            "capsule_store_index_paths",
        ] {
            admin
                .execute(
                    &format!("DELETE FROM {table} WHERE namespace=$1"),
                    &[&NAMESPACE],
                )
                .unwrap();
        }
        admin
            .batch_execute(
                "CREATE TABLE IF NOT EXISTS rust_business (note TEXT NOT NULL); DELETE FROM rust_business",
            )
            .unwrap();
        Some(Database {
            url,
            admin,
            _serial: serial,
        })
    }

    fn client(&self) -> Client {
        Client::connect(&self.url, NoTls).unwrap()
    }

    fn store(&self) -> Arc<PostgresStore> {
        Arc::new(PostgresStore::new(self.client(), NAMESPACE, trusted()).unwrap())
    }

    fn business_rows(&mut self) -> i64 {
        self.admin
            .query_one("SELECT COUNT(*) FROM rust_business", &[])
            .unwrap()
            .get(0)
    }

    fn wait_for_lock_waiter(&mut self) {
        for _ in 0..1500 {
            let waiting: i64 = self
                .admin
                .query_one(
                    "SELECT COUNT(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'",
                    &[],
                )
                .unwrap()
                .get(0);
            if waiting > 0 {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("no statement waited on a lock");
    }
}

#[test]
fn identical_record_commits_and_different_record_rolls_back() {
    let Some(mut db) = Database::open() else {
        return;
    };
    let (store, mut client) = (db.store(), db.client());
    let basic = record("basic");
    store.put(&basic).unwrap();
    client
        .batch_execute("BEGIN; INSERT INTO rust_business VALUES ('identical')")
        .unwrap();
    store.put_tx(&mut client, &basic).unwrap();
    client.batch_execute("COMMIT").unwrap();
    assert_eq!(db.business_rows(), 1);
    let before = store.get(&basic.capsule_id).unwrap();
    client
        .batch_execute("BEGIN; INSERT INTO rust_business VALUES ('different')")
        .unwrap();
    assert_eq!(
        code(store.put_tx(&mut client, &different_record())),
        "conflict"
    );
    client.batch_execute("ROLLBACK").unwrap();
    assert_eq!(db.business_rows(), 1);
    assert_eq!(diff(&before, &store.get(&basic.capsule_id).unwrap()), None);
}

#[test]
fn put_tx_joins_a_cll_transaction() {
    let Some(db) = Database::open() else {
        return;
    };
    let log_id = format!("rust-artifact-{}", std::process::id());
    CllStore::init(&db.url, &log_id).unwrap();
    let log = CllStore::open(&db.url, &log_id).unwrap();
    let store = db.store();
    let basic = record("basic");
    let input = |value: u8| AppendInput {
        value: vec![value; 32],
        appended_at: cll::log::Timestamp::now(),
    };
    let mut txn = log.transaction().unwrap();
    txn.append(&input(1)).unwrap();
    store.put_tx(txn.connection().unwrap(), &basic).unwrap();
    txn.commit().unwrap();
    assert!(store.get(&basic.capsule_id).is_ok());

    let mut txn = log.transaction().unwrap();
    txn.append(&input(2)).unwrap();
    assert_eq!(
        code(store.put_tx(txn.connection().unwrap(), &different_record())),
        "conflict"
    );
    txn.rollback().unwrap();
    let entries: i64 = db
        .client()
        .query_one(
            "SELECT COUNT(*) FROM cll_entries WHERE log_id=$1",
            &[&log_id],
        )
        .unwrap()
        .get(0);
    assert_eq!(entries, 1, "the refused append rolled back");
}

#[test]
fn a_client_without_a_usable_read_committed_transaction_is_refused() {
    let Some(db) = Database::open() else {
        return;
    };
    let (store, mut client) = (db.store(), db.client());
    let basic = record("basic");
    // Outside a transaction block.
    assert_eq!(code(store.put_tx(&mut client, &basic)), "invalid");
    assert_eq!(
        code(store.get_tx(&mut client, &basic.capsule_id, true)),
        "invalid"
    );
    // A failed transaction.
    client.batch_execute("BEGIN").unwrap();
    client.batch_execute("SELECT 1/0").unwrap_err();
    assert_eq!(code(store.put_tx(&mut client, &basic)), "invalid");
    assert_eq!(
        code(store.get_tx(&mut client, &basic.capsule_id, false)),
        "invalid"
    );
    client.batch_execute("ROLLBACK").unwrap();
    for level in ["REPEATABLE READ", "SERIALIZABLE"] {
        client
            .batch_execute(&format!("BEGIN ISOLATION LEVEL {level}"))
            .unwrap();
        assert_eq!(
            code(store.put_tx(&mut client, &basic)),
            "invalid",
            "{level}"
        );
        client.batch_execute("ROLLBACK").unwrap();
    }
    assert_eq!(code(store.get(&basic.capsule_id)), "not_found");
}

#[test]
fn a_rolled_back_put_tx_leaves_no_index_rows() {
    let Some(db) = Database::open() else {
        return;
    };
    let (store, mut client) = (db.store(), db.client());
    store.init_index(&["operator"]).unwrap();
    client.batch_execute("BEGIN").unwrap();
    store.put_tx(&mut client, &record("index.a")).unwrap();
    client.batch_execute("ROLLBACK").unwrap();
    assert!(store.find(&Query::default()).unwrap().ids.is_empty());
}

#[test]
fn a_second_writer_waits_for_the_first() {
    let Some(mut db) = Database::open() else {
        return;
    };
    for end in ["COMMIT", "ROLLBACK"] {
        let (store, other, mut first) = (db.store(), db.store(), db.client());
        db.admin
            .execute(
                "DELETE FROM capsule_store_artifacts WHERE namespace=$1",
                &[&NAMESPACE],
            )
            .unwrap();
        db.admin
            .execute(
                "DELETE FROM capsule_store_capsules WHERE namespace=$1",
                &[&NAMESPACE],
            )
            .unwrap();
        let basic = record("basic");
        first.batch_execute("BEGIN").unwrap();
        store.put_tx(&mut first, &basic).unwrap();
        let waiter = {
            let record = basic.clone();
            std::thread::spawn(move || other.put(&record))
        };
        db.wait_for_lock_waiter();
        first.batch_execute(end).unwrap();
        waiter.join().unwrap().unwrap();
        let got = store.get(&basic.capsule_id).unwrap();
        assert_eq!(diff(&record("basic.stored"), &got), None, "{end}");
    }
}

#[test]
fn a_locked_read_blocks_purge_and_a_declaration_waits_for_a_put() {
    let Some(mut db) = Database::open() else {
        return;
    };
    let (store, mut client) = (db.store(), db.client());
    let basic = record("basic");
    store.put(&basic).unwrap();
    client.batch_execute("BEGIN").unwrap();
    store.get_tx(&mut client, &basic.capsule_id, true).unwrap();
    let purger = {
        let (other, id) = (db.store(), basic.capsule_id.clone());
        std::thread::spawn(move || other.purge(&id))
    };
    db.wait_for_lock_waiter();
    assert!(!purger.is_finished());
    client.batch_execute("COMMIT").unwrap();
    purger.join().unwrap().unwrap();

    client.batch_execute("BEGIN").unwrap();
    store.put_tx(&mut client, &record("index.a")).unwrap();
    let declarer = {
        let other = db.store();
        std::thread::spawn(move || other.init_index(&["operator"]))
    };
    db.wait_for_lock_waiter();
    client.batch_execute("COMMIT").unwrap();
    declarer.join().unwrap().unwrap();
    let ids = store.find(&Query::default()).unwrap().ids;
    assert!(ids.contains(&record("index.a").capsule_id));
}

#[test]
fn migrate_a_database_provisioned_before_record_classes() {
    let Some(mut db) = Database::open() else {
        return;
    };
    let schema = format!("capsule_migrate_{}", std::process::id());
    let old: Vec<&str> = SCHEMA
        .lines()
        .filter(|l| !l.contains("record_class"))
        .collect();
    db.admin
        .batch_execute(&format!(
            "DROP SCHEMA IF EXISTS {schema} CASCADE; CREATE SCHEMA {schema}; SET search_path TO {schema}"
        ))
        .unwrap();
    db.admin.batch_execute(&old.join("\n")).unwrap();
    let mut client = db.client();
    client
        .batch_execute(&format!("SET search_path TO {schema}"))
        .unwrap();
    let options = StoreOptions {
        admit: vec![RecordClass::ENTRY],
        ..StoreOptions::default()
    };
    let store = PostgresStore::with_options(client, NAMESPACE, trusted(), options).unwrap();
    let (basic, entry) = (record("basic"), record("class.entry"));
    store.put(&basic).unwrap();
    let refused = store.put(&entry).unwrap_err();
    assert!(refused.to_string().contains("migrate"), "{refused}");
    store.migrate().unwrap();
    store.migrate().unwrap();
    store.put(&entry).unwrap();
    assert_eq!(
        store.get(&entry.capsule_id).unwrap().class,
        RecordClass::ENTRY
    );
    assert_eq!(
        diff(
            &record("basic.stored"),
            &store.get(&basic.capsule_id).unwrap()
        ),
        None
    );
    db.admin
        .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .unwrap();
}

#[test]
fn a_client_inside_a_transaction_is_refused_at_construction() {
    let Some(mut db) = Database::open() else {
        return;
    };
    for failed in [false, true] {
        let mut client = Client::connect(&db.url, NoTls).unwrap();
        client
            .batch_execute("BEGIN; INSERT INTO rust_business VALUES ('earlier')")
            .unwrap();
        if failed {
            assert!(client.batch_execute("SELECT 1/0").is_err());
        }
        assert_eq!(
            code(PostgresStore::new(client, NAMESPACE, trusted())),
            "invalid"
        );
    }
    let row = db
        .admin
        .query_one("SELECT COUNT(*) FROM rust_business", &[])
        .unwrap();
    assert_eq!(row.get::<_, i64>(0), 0);
}

#[test]
fn index_tables_are_found_where_search_path_resolves_them() {
    let Some(mut db) = Database::open() else {
        return;
    };
    let declare = Client::connect(&db.url, NoTls).unwrap();
    let declarer = PostgresStore::new(declare, NAMESPACE, trusted()).unwrap();
    declarer.init_index(&["operator"]).unwrap();
    db.admin
        .batch_execute("CREATE SCHEMA IF NOT EXISTS rust_first")
        .unwrap();
    let mut client = Client::connect(&db.url, NoTls).unwrap();
    client
        .batch_execute("SET search_path TO rust_first, public")
        .unwrap();
    let store = PostgresStore::new(client, NAMESPACE, trusted()).unwrap();
    let put = store.put(&record("index.a"));
    let found = store.find(&Query::default());
    db.admin
        .batch_execute("DROP SCHEMA rust_first CASCADE")
        .unwrap();
    put.unwrap();
    assert_eq!(found.unwrap().ids, vec![record("index.a").capsule_id]);
}

const INDEX_TABLES: [&str; 3] = [
    "capsule_store_index_paths",
    "capsule_store_index_records",
    "capsule_store_index",
];

/// Two empty schemas, `{tag}_app_*` and `{tag}_shared_*`, dropped at the end.
struct TwoSchemas {
    db: Database,
    app: String,
    shared: String,
}

impl TwoSchemas {
    fn open(tag: &str) -> Option<Self> {
        let mut db = Database::open()?;
        let app = format!("{tag}_app_{}", std::process::id());
        let shared = format!("{tag}_shared_{}", std::process::id());
        db.admin
            .batch_execute(&format!(
                "DROP SCHEMA IF EXISTS {app}, {shared} CASCADE; CREATE SCHEMA {app}; CREATE SCHEMA {shared}"
            ))
            .unwrap();
        Some(TwoSchemas { db, app, shared })
    }

    fn client(&self, search_path: &str) -> Client {
        let mut client = self.db.client();
        client
            .batch_execute(&format!("SET search_path TO {search_path}"))
            .unwrap();
        client
    }

    fn owner(&self) -> PostgresStore {
        PostgresStore::new(self.client(&self.shared), NAMESPACE, trusted()).unwrap()
    }

    fn later(&self) -> PostgresStore {
        let path = format!("{}, {}", self.app, self.shared);
        PostgresStore::new(self.client(&path), NAMESPACE, trusted()).unwrap()
    }

    /// An index declared in the shared schema, holding `index.a`.
    fn declared(&self) -> PostgresStore {
        let owner = self.owner();
        owner.init_index(&["operator"]).unwrap();
        owner.put(&record("index.a")).unwrap();
        owner.put(&record("basic")).unwrap();
        owner
    }

    fn tables_in(&mut self, schema: &str) -> i64 {
        self.db
            .admin
            .query_one(
                "SELECT COUNT(*) FROM pg_tables WHERE schemaname=$1",
                &[&schema],
            )
            .unwrap()
            .get(0)
    }

    fn drop_tables(&mut self, tables: &[&str]) {
        for table in tables {
            self.db
                .admin
                .batch_execute(&format!("DROP TABLE {}.{table}", self.shared))
                .unwrap();
        }
    }
}

impl Drop for TwoSchemas {
    fn drop(&mut self) {
        let _ = self.db.admin.batch_execute(&format!(
            "DROP SCHEMA IF EXISTS {}, {} CASCADE",
            self.app, self.shared
        ));
    }
}

fn provision(store: &PostgresStore) -> [capsule_emit_artifact::Result<()>; 3] {
    [
        store.init(),
        store.init_index(&["operator"]),
        store.reindex(&["operator"]),
    ]
}

fn by_operator(store: &PostgresStore) -> Vec<String> {
    let query = Query {
        r#where: [("operator".to_string(), "op-a".to_string())].into(),
        ..Query::default()
    };
    store.find(&query).unwrap().ids
}

#[test]
fn provisioning_leaves_a_whole_set_in_a_later_schema_in_use() {
    let Some(mut s) = TwoSchemas::open("whole") else {
        return;
    };
    s.declared();
    let store = s.later();
    for result in provision(&store) {
        result.unwrap();
    }
    assert_eq!(s.tables_in(&s.app.clone()), 0);
    let id = record("index.a").capsule_id;
    let basic = store.get(&record("basic").capsule_id).unwrap();
    assert_eq!(diff(&record("basic.stored"), &basic), None);
    assert_eq!(by_operator(&store), vec![id]);
}

#[test]
fn provisioning_refuses_a_partial_set_in_a_later_schema() {
    let cases: [&[&str]; 3] = [
        &INDEX_TABLES,
        &["capsule_store_artifacts"],
        &["capsule_store_index"],
    ];
    for missing in cases {
        let Some(mut s) = TwoSchemas::open("partial") else {
            return;
        };
        s.declared();
        s.drop_tables(missing);
        for result in provision(&s.later()) {
            let refused = result.unwrap_err();
            assert_eq!(refused.code(), Some("invalid"), "{missing:?}: {refused}");
            assert!(refused.to_string().contains("provision them explicitly"));
        }
        assert_eq!(s.tables_in(&s.app.clone()), 0, "{missing:?}");
        assert_eq!(s.tables_in(&s.shared.clone()), 5 - missing.len() as i64);
    }
}

#[test]
fn reindex_refuses_a_records_table_in_front_of_the_records() {
    for temporary in [true, false] {
        let Some(s) = TwoSchemas::open("front") else {
            return;
        };
        let owner = s.declared();
        let front = if temporary {
            "TEMPORARY TABLE capsule_store_capsules".to_string()
        } else {
            format!("TABLE {}.capsule_store_capsules", s.app)
        };
        let mut client = s.client(&format!("{}, {}", s.app, s.shared));
        client
            .batch_execute(&format!(
                "CREATE {front} (LIKE {}.capsule_store_capsules INCLUDING ALL)",
                s.shared
            ))
            .unwrap();
        let later = PostgresStore::new(client, NAMESPACE, trusted()).unwrap();
        assert_eq!(code(later.reindex(&["operator"])), "invalid", "{front}");
        assert_eq!(by_operator(&owner), vec![record("index.a").capsule_id]);
    }
}

#[test]
fn init_looks_for_the_tables_once_it_holds_the_lock() {
    let Some(mut s) = TwoSchemas::open("locked") else {
        return;
    };
    let mut holder = s.client(&s.shared);
    holder
        .batch_execute(
            "BEGIN; SELECT pg_advisory_xact_lock(hashtextextended('capsule_store_init',0))",
        )
        .unwrap();
    holder.batch_execute(SCHEMA).unwrap();
    let later = s.later();
    let waiter = std::thread::spawn(move || later.init());
    s.db.wait_for_lock_waiter();
    holder.batch_execute("COMMIT").unwrap();
    waiter.join().unwrap().unwrap();
    assert_eq!(s.tables_in(&s.app.clone()), 0);
}

/// Compatibility: a database provisioned before the index tables existed.
#[test]
fn init_adds_the_index_tables_beside_the_records() {
    let Some(mut s) = TwoSchemas::open("legacy") else {
        return;
    };
    let store = s.owner();
    store.init().unwrap();
    s.drop_tables(&INDEX_TABLES);
    store.init_index(&["operator"]).unwrap();
    assert_eq!(s.tables_in(&s.shared.clone()), 5);
}

#[test]
fn reindex_checks_the_tables_again_once_it_holds_the_lock() {
    let Some(mut s) = TwoSchemas::open("recheck") else {
        return;
    };
    let owner = s.declared();
    let mut holder = s.client(&s.shared);
    holder
        .batch_execute(&format!(
            "BEGIN; SELECT pg_advisory_xact_lock(hashtextextended('capsule_store_index:{NAMESPACE}',0))"
        ))
        .unwrap();
    let later = s.later();
    let waiter = std::thread::spawn(move || later.reindex(&["operator"]));
    s.db.wait_for_lock_waiter();
    s.db.admin
        .batch_execute(&format!(
            "CREATE TABLE {}.capsule_store_capsules (LIKE {}.capsule_store_capsules)",
            s.app, s.shared
        ))
        .unwrap();
    holder.batch_execute("COMMIT").unwrap();
    assert_eq!(code(waiter.join().unwrap()), "invalid");
    assert_eq!(by_operator(&owner), vec![record("index.a").capsule_id]);
}
