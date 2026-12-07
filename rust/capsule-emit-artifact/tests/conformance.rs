//! The shared conformance suite on every backend, plus the cross-language
//! codec, checksum and DDL goldens.

use std::path::{Path, PathBuf};

use capsule_emit_artifact::conformance::{self, Extensions, Harness, Limits, Status};
use capsule_emit_artifact::jsonl::JsonlStore;
use capsule_emit_artifact::memory::MemoryStore;
use capsule_emit_artifact::{decode_record, encode_record, storage_checksum, Store};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn assert_conformant<B>(backend: &str, harness: &Harness<B>, durable_index: bool) {
    let extensions = Extensions { durable_index };
    let outcomes = conformance::run_with(harness, &Limits::default(), &extensions);
    let failures: Vec<_> = outcomes
        .iter()
        .filter(|o| o.status == Status::Fail)
        .map(|o| format!("{}: {}", o.name, o.detail))
        .collect();
    assert!(failures.is_empty(), "{backend}:\n{}", failures.join("\n"));
    assert!(outcomes.iter().any(|o| o.status == Status::Pass));
    // Every built-in backend implements the index extension, so its cases
    // run unless they need durable_index or shared_backing the backend lacks.
    let v = conformance::vectors();
    for case in v.cases.iter().filter(|c| c.name.starts_with("index_")) {
        let runs = (durable_index || !case.requires.iter().any(|r| r == "durable_index"))
            && (harness.shared_backing || !case.requires.iter().any(|r| r == "shared_backing"));
        let outcome = outcomes.iter().find(|o| o.name == case.name).unwrap();
        assert_eq!(
            outcome.status == Status::Pass,
            runs,
            "{backend}: {outcome:?}"
        );
    }
}

#[test]
fn memory_conforms() {
    assert_conformant(
        "memory",
        &Harness {
            new_backing: Box::new(|| ()),
            open: Box::new(|_: &(), ns: &str, keys: &[Vec<u8>]| {
                Ok(Box::new(MemoryStore::new(ns, keys)?) as Box<dyn Store>)
            }),
            durable: false,
            shared_backing: false,
        },
        false,
    );
}

#[test]
fn jsonl_conforms() {
    assert_conformant(
        "jsonl",
        &Harness {
            new_backing: Box::new(|| {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("artifacts.jsonl");
                (dir, path)
            }),
            open: Box::new(
                |b: &(tempfile::TempDir, PathBuf), ns: &str, keys: &[Vec<u8>]| {
                    Ok(Box::new(JsonlStore::new(&b.1, ns, keys)?) as Box<dyn Store>)
                },
            ),
            durable: true,
            shared_backing: false,
        },
        false,
    );
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_conforms() {
    use capsule_emit_artifact::sqlite::SqliteStore;
    assert_conformant(
        "sqlite",
        &Harness {
            new_backing: Box::new(|| {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("artifacts.db");
                (dir, path)
            }),
            open: Box::new(
                |b: &(tempfile::TempDir, PathBuf), ns: &str, keys: &[Vec<u8>]| {
                    let conn = rusqlite::Connection::open(&b.1).unwrap();
                    conn.execute_batch("PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;")
                        .unwrap();
                    Ok(Box::new(SqliteStore::new(conn, ns, keys)?) as Box<dyn Store>)
                },
            ),
            durable: true,
            shared_backing: true,
        },
        true,
    );
}

/// Opt in with `CAPSULE_STORAGE_TEST_MYSQL=127.0.0.1:3306` (a disposable
/// MySQL 8.4 with database `capsule_storage_test` and passwordless root).
#[cfg(feature = "mysql")]
#[test]
fn mysql_conforms() {
    use capsule_emit_artifact::mysql::MysqlStore;
    use mysql::prelude::Queryable;
    let addr = match std::env::var("CAPSULE_STORAGE_TEST_MYSQL") {
        Ok(addr) => addr,
        // Under CI a missing variable fails, so MySQL coverage cannot vanish.
        Err(_) if std::env::var_os("CI").is_some() => {
            panic!("CI runs the MySQL tests: set CAPSULE_STORAGE_TEST_MYSQL")
        }
        Err(_) => {
            eprintln!("skipped: set CAPSULE_STORAGE_TEST_MYSQL for MySQL integration tests");
            return;
        }
    };
    assert!(
        addr.starts_with("127.0.0.1:"),
        "local disposable server only"
    );
    let pool =
        mysql::Pool::new(format!("mysql://root@{addr}/capsule_storage_test").as_str()).unwrap();
    assert_conformant(
        "mysql",
        &Harness {
            new_backing: Box::new(move || {
                let store = MysqlStore::new(pool.clone(), "conformance", [[0u8; 32]]).unwrap();
                store.init().unwrap();
                let mut conn = pool.get_conn().unwrap();
                for table in [
                    "capsule_store_artifacts",
                    "capsule_store_capsules",
                    "capsule_store_index",
                    "capsule_store_index_records",
                    "capsule_store_index_paths",
                ] {
                    conn.query_drop(format!(
                        "DELETE FROM {table} WHERE namespace IN ('conformance','alpha','beta')"
                    ))
                    .unwrap();
                }
                pool.clone()
            }),
            open: Box::new(|pool: &mysql::Pool, ns: &str, keys: &[Vec<u8>]| {
                Ok(Box::new(MysqlStore::new(pool.clone(), ns, keys)?) as Box<dyn Store>)
            }),
            durable: true,
            shared_backing: true,
        },
        true,
    );
}

#[test]
fn vectors_copy_is_byte_identical() {
    let canonical =
        std::fs::read_to_string(repo().join("test-vectors/artifact-store/vectors.json")).unwrap();
    assert_eq!(conformance::VECTORS_JSON, canonical);
}

#[test]
fn schemas_match_go() {
    for (ours, go) in [
        (
            include_str!("../src/sqlite_schema.sql"),
            "go/artifact/sqlite/schema.sql",
        ),
        (
            include_str!("../src/mysql_schema.sql"),
            "go/artifact/mysql/schema.sql",
        ),
    ] {
        assert_eq!(
            ours,
            std::fs::read_to_string(repo().join(go)).unwrap(),
            "{go}"
        );
    }
}

#[test]
fn checksum_and_line_goldens() {
    let v = conformance::vectors();
    for c in v
        .checksums
        .iter()
        .filter(|c| !conformance::pending_record_classes(&c.record))
    {
        assert_eq!(
            storage_checksum(&v.record(&c.record).unwrap()),
            c.storage_checksum,
            "{}",
            c.record
        );
    }
    let synthetic = storage_checksum(&v.record("synthetic.stored").unwrap());
    assert_eq!(
        synthetic,
        "ac78a7aa2b9206e55c1932931afa35f3f5bee9ec836724e925c8e5256cf1ddb9"
    );
    let empty = storage_checksum(&v.record("synthetic.empty").unwrap());
    assert_eq!(
        empty,
        "33be5d36fbe3fcd89e5ec0a3ac5feb0ea764fa08053c34d0978c99fc2dfb71f4"
    );
    for l in v
        .lines
        .iter()
        .filter(|l| !conformance::pending_record_classes(&l.record))
    {
        let record = v.record(&l.record).unwrap();
        assert_eq!(encode_record(&record), l.line, "{}", l.record);
        assert_eq!(
            decode_record(l.line.as_bytes()).unwrap(),
            record,
            "{}",
            l.record
        );
    }
}

#[test]
fn jsonl_put_after_torn_tail_starts_a_new_line() {
    let v = conformance::vectors();
    let keys = vec![hex::decode(&v.keys["trusted"]).unwrap()];
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.jsonl");
    let store = JsonlStore::new(&path, "ns", &keys).unwrap();
    store.init().unwrap();
    store.put(&v.record("basic").unwrap()).unwrap();
    let mut data = std::fs::read(&path).unwrap();
    data.extend_from_slice(br#"{"capsule_id":"#);
    std::fs::write(&path, &data).unwrap();
    let store = JsonlStore::new(&path, "ns", &keys).unwrap();
    store.put(&v.record("empty").unwrap()).unwrap();
    let reopened = JsonlStore::new(&path, "ns", &keys).unwrap();
    let empty = v.record("empty").unwrap();
    let got = reopened.get(&empty.capsule_id).unwrap();
    assert_eq!(
        conformance::diff(&v.record("empty.stored").unwrap(), &got),
        None
    );
}

/// Every case that needs record classes is skipped by name, and no other.
#[test]
fn pending_record_class_cases_are_named() {
    for case in conformance::vectors().cases {
        assert_eq!(
            case.requires.iter().any(|r| r == "record_classes"),
            conformance::pending_record_classes(&case.name),
            "{}",
            case.name
        );
    }
}

/// A store that predates record classes reads another class's SQL row as
/// corrupt, and still reads a capsule row beside it. The same rows under the
/// classless checksum are not corrupt, so the class is what makes them so.
#[cfg(feature = "sqlite")]
#[test]
fn an_older_store_reads_a_new_class_row_as_corrupt() {
    use capsule_emit_artifact::sqlite::SqliteStore;
    use capsule_emit_artifact::ArtifactError;
    let v = conformance::vectors();
    let keys = vec![hex::decode(&v.keys["trusted"]).unwrap()];
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.db");
    let store = SqliteStore::new(rusqlite::Connection::open(&path).unwrap(), "ns", &keys).unwrap();
    store.init().unwrap();
    let empty = v.record("empty").unwrap();
    store.put(&empty).unwrap();
    let raw = rusqlite::Connection::open(&path).unwrap();
    let mut checked = 0;
    for golden in v
        .checksums
        .iter()
        .filter(|c| conformance::pending_record_classes(&c.record))
    {
        let class = v.records[&golden.record]["class"].as_str().unwrap();
        let record = v.record(&golden.record).unwrap();
        assert_ne!(storage_checksum(&record), golden.storage_checksum);
        for table in ["capsule_store_artifacts", "capsule_store_capsules"] {
            raw.execute(
                &format!("DELETE FROM {table} WHERE capsule_id=?"),
                [&record.capsule_id],
            )
            .unwrap();
        }
        raw.execute(
            "INSERT INTO capsule_store_capsules (namespace,capsule_id,capsule_bytes,producer_envelope,record_sha256,record_class) VALUES(?,?,?,?,?,?)",
            rusqlite::params![
                "ns",
                record.capsule_id,
                record.capsule,
                record.producer_envelope,
                storage_checksum(&record),
                class
            ],
        )
        .unwrap();
        let artifacts = serde_json::to_value(&record).unwrap()["artifacts"].clone();
        for (a, wire) in record.artifacts.iter().zip(artifacts.as_array().unwrap()) {
            let state = wire["state"].as_str().unwrap();
            raw.execute(
                "INSERT INTO capsule_store_artifacts (namespace,capsule_id,name,digest_field,content_bytes,content_sha256,retention_state,purged_at) VALUES(?,?,?,?,?,?,?,?)",
                rusqlite::params![
                    "ns",
                    record.capsule_id,
                    a.name,
                    wire["binding"].as_str().unwrap_or_default(),
                    (state == "present").then_some(&a.content),
                    a.content_sha256,
                    state,
                    (state == "purged").then_some("2026-01-01T00:00:00Z"),
                ],
            )
            .unwrap();
        }
        let control = store.get(&record.capsule_id);
        assert!(
            !matches!(control, Err(ArtifactError::Corrupt(_))),
            "{control:?}"
        );
        raw.execute(
            "UPDATE capsule_store_capsules SET record_sha256=? WHERE capsule_id=?",
            [&golden.storage_checksum, &record.capsule_id],
        )
        .unwrap();
        let got = store.get(&record.capsule_id);
        assert!(matches!(got, Err(ArtifactError::Corrupt(_))), "{got:?}");
        checked += 1;
    }
    assert_eq!(checked, 4);
    store.get(&empty.capsule_id).unwrap();
}

/// A JSONL store that predates record classes ignores the class member and
/// refuses the record as invalid, because it has no producer envelope.
#[test]
fn an_older_jsonl_store_refuses_a_new_class_line() {
    use capsule_emit_artifact::jsonl::JsonlStore;
    use capsule_emit_artifact::ArtifactError;
    let v = conformance::vectors();
    let keys = vec![hex::decode(&v.keys["trusted"]).unwrap()];
    let mut checked = 0;
    for line in v
        .lines
        .iter()
        .filter(|l| conformance::pending_record_classes(&l.record))
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.jsonl");
        std::fs::write(&path, format!("{}\n", line.line)).unwrap();
        let store = JsonlStore::new(&path, "ns", &keys).unwrap();
        let id = v.records[&line.record]["capsule_id"].as_str().unwrap();
        let got = store.get(id);
        assert!(matches!(got, Err(ArtifactError::Invalid(_))), "{got:?}");
        checked += 1;
    }
    assert_eq!(checked, 4);
}
