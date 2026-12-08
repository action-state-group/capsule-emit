//! The shared conformance suite on every backend, plus the cross-language
//! codec, checksum and DDL goldens.

use std::path::{Path, PathBuf};

use capsule_emit_artifact::conformance::{
    self, Extensions, Harness, Limits, OpenWithOptions, Status,
};
use capsule_emit_artifact::jsonl::JsonlStore;
use capsule_emit_artifact::memory::MemoryStore;
use capsule_emit_artifact::{
    decode_record, encode_record, storage_checksum, verify_with, ArtifactError, Record,
    RecordClass, Store, StoreOptions,
};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn assert_conformant<B>(
    backend: &str,
    harness: &Harness<B>,
    durable_index: bool,
    open: OpenWithOptions<B>,
) {
    let extensions = Extensions { durable_index };
    let outcomes = conformance::run_record_classes(harness, &Limits::default(), &extensions, &open);
    let failures: Vec<_> = outcomes
        .iter()
        .filter(|o| o.status == Status::Fail)
        .map(|o| format!("{}: {}", o.name, o.detail))
        .collect();
    assert!(failures.is_empty(), "{backend}:\n{}", failures.join("\n"));
    assert!(outcomes.iter().any(|o| o.status == Status::Pass));
    // Only a capability the backend lacks skips a vector.
    for o in outcomes.iter().filter(|o| o.status == Status::Skip) {
        let lacked = [
            ("durable", harness.durable),
            ("shared_backing", harness.shared_backing),
            ("durable_index", durable_index),
        ]
        .iter()
        .any(|(name, has)| !has && o.detail.ends_with(&format!("capability {name}")));
        assert!(lacked, "{backend}: {o:?}");
    }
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
        Box::new(|_: &(), ns: &str, keys: &[Vec<u8>], options| {
            Ok(Box::new(MemoryStore::with_options(ns, keys, options)?) as Box<dyn Store>)
        }),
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
        Box::new(
            |b: &(tempfile::TempDir, PathBuf), ns: &str, keys: &[Vec<u8>], options| {
                let store = JsonlStore::with_options(&b.1, ns, keys, options)?;
                Ok(Box::new(store) as Box<dyn Store>)
            },
        ),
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
        Box::new(
            |b: &(tempfile::TempDir, PathBuf), ns: &str, keys: &[Vec<u8>], options| {
                let conn = rusqlite::Connection::open(&b.1).unwrap();
                conn.execute_batch("PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;")
                    .unwrap();
                let store = SqliteStore::with_options(conn, ns, keys, options)?;
                Ok(Box::new(store) as Box<dyn Store>)
            },
        ),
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
        Box::new(|pool: &mysql::Pool, ns: &str, keys: &[Vec<u8>], options| {
            let store = MysqlStore::with_options(pool.clone(), ns, keys, options)?;
            Ok(Box::new(store) as Box<dyn Store>)
        }),
    );
}

/// Opt in with `CAPSULE_STORAGE_TEST_POSTGRES=127.0.0.1:5432` (a disposable
/// PostgreSQL with database `capsule_storage_test` and user `postgres` without
/// a password).
#[cfg(feature = "postgres")]
#[test]
fn postgres_conforms() {
    use capsule_emit_artifact::postgres::postgres::{Client, NoTls};
    use capsule_emit_artifact::postgres::PostgresStore;
    let addr = match std::env::var("CAPSULE_STORAGE_TEST_POSTGRES") {
        Ok(addr) => addr,
        // Under CI a missing variable fails, so coverage cannot vanish.
        Err(_) if std::env::var_os("CI").is_some() => {
            panic!("CI runs the PostgreSQL tests: set CAPSULE_STORAGE_TEST_POSTGRES")
        }
        Err(_) => {
            eprintln!("skipped: set CAPSULE_STORAGE_TEST_POSTGRES for PostgreSQL tests");
            return;
        }
    };
    assert!(
        addr.starts_with("127.0.0.1:"),
        "local disposable server only"
    );
    let url = format!("postgresql://postgres@{addr}/capsule_storage_test");
    let connect = |url: &str| Client::connect(url, NoTls).unwrap();
    assert_conformant(
        "postgres",
        &Harness {
            new_backing: Box::new(move || {
                let store = PostgresStore::new(connect(&url), "conformance", [[0u8; 32]]).unwrap();
                store.init().unwrap();
                let mut client = connect(&url);
                for table in [
                    "capsule_store_artifacts",
                    "capsule_store_capsules",
                    "capsule_store_index",
                    "capsule_store_index_records",
                    "capsule_store_index_paths",
                ] {
                    client
                        .batch_execute(&format!(
                            "DELETE FROM {table} WHERE namespace IN ('conformance','alpha','beta')"
                        ))
                        .unwrap();
                }
                url.clone()
            }),
            open: Box::new(move |url: &String, ns: &str, keys: &[Vec<u8>]| {
                Ok(Box::new(PostgresStore::new(connect(url), ns, keys)?) as Box<dyn Store>)
            }),
            durable: true,
            shared_backing: true,
        },
        true,
        Box::new(move |url: &String, ns: &str, keys: &[Vec<u8>], options| {
            let store = PostgresStore::with_options(connect(url), ns, keys, options)?;
            Ok(Box::new(store) as Box<dyn Store>)
        }),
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
        (
            include_str!("../src/postgres_schema.sql"),
            "go/artifact/postgres/schema.sql",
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
    assert!(v.checksums.iter().any(|c| c.record.starts_with("class.")));
    for c in &v.checksums {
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
    assert!(v.lines.iter().any(|l| l.record.starts_with("class.")));
    for l in &v.lines {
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

/// The suite without options skips exactly the vectors that need them.
#[test]
fn a_harness_without_options_skips_record_classes() {
    let harness = Harness {
        new_backing: Box::new(|| ()),
        open: Box::new(|_: &(), ns: &str, keys: &[Vec<u8>]| {
            Ok(Box::new(MemoryStore::new(ns, keys)?) as Box<dyn Store>)
        }),
        durable: false,
        shared_backing: false,
    };
    let outcomes = conformance::run(&harness);
    assert!(outcomes.iter().all(|o| o.status != Status::Fail));
    for name in ["class_entry_roundtrip", "open/any_signer_without_keys"] {
        let o = outcomes.iter().find(|o| o.name == name).unwrap();
        assert_eq!(o.status, Status::Skip);
        assert_eq!(o.detail, "backend lacks capability record_classes");
    }
}

/// A class record's checksum differs from the one a library that predates
/// classes computes, so that library reads such a SQL row as corrupt.
#[test]
fn a_class_record_checksum_differs_from_the_classless_one() {
    let v = conformance::vectors();
    for name in ["class.entry", "class.entry.json", "class.unsigned.stored"] {
        let record = v.record(name).unwrap();
        let classless = Record {
            class: RecordClass::CAPSULE,
            ..record.clone()
        };
        assert_ne!(storage_checksum(&record), storage_checksum(&classless));
    }
}

#[test]
fn jsonl_class_member_follows_the_capsule_id() {
    let v = conformance::vectors();
    let record = v.record("class.entry").unwrap();
    let line = encode_record(&record);
    let prefix = format!(r#"{{"capsule_id":"{}","class":"entry","#, record.capsule_id);
    assert!(line.starts_with(&prefix), "{line}");
    for bad in ["null", "1", r#"["entry"]"#] {
        let line = line.replace(r#""class":"entry""#, &format!(r#""class":{bad}"#));
        let err = decode_record(line.as_bytes()).unwrap_err();
        assert_eq!(err.code(), Some("corrupt"), "{bad}");
    }
    // A string this library does not know decodes, and is invalid in use; so
    // is an empty one. An explicit default is the default.
    for (class, code) in [("archived", Some("invalid")), ("", Some("invalid"))] {
        let line = line.replace(r#""class":"entry""#, &format!(r#""class":"{class}""#));
        let decoded = decode_record(line.as_bytes()).unwrap();
        assert_eq!(decoded.class.as_str(), class);
        assert_eq!(encode_record(&decoded), line);
        let options = StoreOptions {
            admit: vec![RecordClass::ENTRY],
            ..StoreOptions::default()
        };
        assert_eq!(
            verify_with(&decoded, &[], &options)
                .err()
                .and_then(|e| e.code()),
            code
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.jsonl");
        std::fs::write(&path, format!("{line}\n")).unwrap();
        let keys = vec![hex::decode(&v.keys["trusted"]).unwrap()];
        let store = JsonlStore::new(&path, "ns", keys).unwrap();
        assert_eq!(
            store.get(&record.capsule_id).unwrap_err().code(),
            code,
            "{class:?}"
        );
    }
    let explicit = line.replace(r#""class":"entry""#, r#""class":"capsule""#);
    let decoded = decode_record(explicit.as_bytes()).unwrap();
    assert_eq!(decoded.class, RecordClass::CAPSULE);
}

/// Envelope and content validity, checked separately as the vectors state
/// them; then an admitting store accepts the class a ledger would choose. The
/// choice itself belongs to a writer, not to this library.
#[test]
fn class_choice_vectors() {
    use base64::Engine;
    let all: serde_json::Value = serde_json::from_str(conformance::VECTORS_JSON).unwrap();
    let trusted = conformance::vectors().keys["trusted"].clone();
    let trusted = vec![hex::decode(trusted).unwrap()];
    let choices = all["class_choice"].as_array().unwrap();
    assert!(!choices.is_empty());
    let admit = StoreOptions {
        admit: vec![RecordClass::UNSIGNED_CAPSULE, RecordClass::ENTRY],
        ..StoreOptions::default()
    };
    for vector in choices {
        let name = vector["name"].as_str().unwrap();
        let id = vector["capsule_id"].as_str().unwrap().to_string();
        let body = base64::engine::general_purpose::STANDARD
            .decode(vector["body"].as_str().unwrap())
            .unwrap();
        let signature = vector["signature"].as_str();
        let key_id = vector["key_id"].as_str();
        if vector["writer"] == "capsule" {
            let envelope = envelope_validity(&id, signature, key_id);
            assert_eq!(envelope, vector["envelope"], "{name}");
            let content = content_validity(&id, &body, &admit);
            assert_eq!(content, vector["content"], "{name}");
        }
        let chosen = vector["expect"].as_str().unwrap();
        if chosen == "refused" {
            assert_eq!(vector["envelope"], "failed", "{name}");
            continue;
        }
        let class = RecordClass::from(chosen);
        let record = Record {
            capsule_id: id.clone(),
            producer_envelope: if class.is_capsule() {
                hex::decode(signature.unwrap()).unwrap()
            } else {
                Vec::new()
            },
            class: class.clone(),
            capsule: body,
            artifacts: Vec::new(),
        };
        let store = MemoryStore::with_options("conformance", &trusted, admit.clone()).unwrap();
        store.put(&record).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(store.get(&id).unwrap().class, class, "{name}");
    }
}

/// One CBOR item, tag 18 around a four-element array.
fn is_cose_sign1(envelope: &[u8]) -> bool {
    envelope.starts_with(&[0xd2, 0x84])
}

fn envelope_validity(id: &str, signature: Option<&str>, key_id: Option<&str>) -> &'static str {
    if signature.is_none() && key_id.is_none() {
        return "absent";
    }
    let Some(envelope) = signature
        .and_then(|s| hex::decode(s).ok())
        .filter(|e| is_cose_sign1(e))
    else {
        return "undecodable";
    };
    let result = agent_action_capsule::envelope::verify(id, &envelope);
    if result.ok && Some(hex::encode(&result.public_key).as_str()) == key_id {
        "verified"
    } else {
        "failed"
    }
}

/// `capsule` or `padding` when the body passes that content check, through
/// `verify_with` over a record that carries no signature: an unsigned capsule
/// is only content checked, and a padding record reaches its signer check
/// only once its form passes.
fn content_validity(id: &str, body: &[u8], admit: &StoreOptions) -> &'static str {
    let candidate = |class: RecordClass| Record {
        capsule_id: id.to_string(),
        class,
        capsule: body.to_vec(),
        producer_envelope: Vec::new(),
        artifacts: Vec::new(),
    };
    if verify_with(&candidate(RecordClass::UNSIGNED_CAPSULE), &[], admit).is_ok() {
        return "capsule";
    }
    let padding = capsule_emit_artifact::decode_strict_json(body)
        .is_ok_and(|v| capsule_emit_artifact::is_padding(&v));
    match verify_with(&candidate(RecordClass::CAPSULE), &[], admit) {
        Err(ArtifactError::Invalid(why)) if padding && why.starts_with("envelope:") => "padding",
        _ => "invalid",
    }
}
