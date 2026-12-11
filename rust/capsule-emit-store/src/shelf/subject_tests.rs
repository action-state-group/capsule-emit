//! The subject convention on a shelf's book (Go `subject_test.go`'s book
//! cases; evidencebook#1012): its admission, `seal_subject_root` and
//! `close_subject`, the lazy `subject_id` index, the correlation reader, and
//! a book an older writer left holding a `subject_root` that does not read as
//! one.

use super::record_time_tests::open;
use super::{BookEntry, ShelfBook, ShelfError};
use crate::record::{record_types, EpistemicType, Link, LinkType};
use crate::store::RecordSource;
use crate::subject::{SubjectRootStatement, MEMBERSHIP_LOG};
use serde_json::{json, Value};

const SUBJECT: &str = "s-1";

fn field_root() -> SubjectRootStatement {
    SubjectRootStatement {
        subject_kind: "session".into(),
        subject_id: SUBJECT.into(),
        membership: "field:/subject_ref".into(),
    }
}

fn member(root: &str, id: &str) -> BookEntry {
    let mut e = BookEntry::new("turn", EpistemicType::ObservedEvent);
    e.subject_ref = Some(id.into());
    e.links = vec![Link {
        link_type: LinkType::Cites,
        target: root.into(),
    }];
    e
}

fn plain() -> BookEntry {
    BookEntry::new("turn", EpistemicType::ObservedEvent)
}

/// The `index` member of each `index_root` record of the book, in log order.
fn committed(book: &ShelfBook) -> Vec<(String, u64)> {
    book.records()
        .iter()
        .filter(|r| {
            r.header.get("record_type").and_then(Value::as_str) == Some(record_types::INDEX_ROOT)
        })
        .map(|r| {
            let s = &r.header["statement"];
            (
                s["index"].as_str().unwrap().to_string(),
                s["size"].as_u64().unwrap(),
            )
        })
        .collect()
}

fn invalid<T: std::fmt::Debug>(got: Result<T, ShelfError>) -> bool {
    matches!(got, Err(ShelfError::Invalid(_)))
}

#[test]
fn a_book_with_no_subject_commits_no_subject_id_root() {
    let dir = tempfile::tempdir().unwrap();
    let shelf = open(&dir.path().join("shelf.db"));
    let book = shelf.open("plain").unwrap();
    book.append(&plain()).unwrap();
    book.checkpoint().unwrap();
    assert_eq!(
        committed(&book),
        vec![("record_id".to_string(), 1), ("subject_ref".to_string(), 0)]
    );
    let root = book
        .seal_subject_root(
            &field_root(),
            &BookEntry::new("", EpistemicType::ProducerClaim),
        )
        .unwrap();
    book.append(&member(&root.record_id, SUBJECT)).unwrap();
    book.checkpoint().unwrap();
    let after = committed(&book);
    assert!(
        after.contains(&("subject_id".to_string(), 2)),
        "the root and the member: {after:?}"
    );
    shelf.release().unwrap();
}

#[test]
fn refusals_and_close() {
    let dir = tempfile::tempdir().unwrap();
    let shelf = open(&dir.path().join("shelf.db"));
    let book = shelf.open("subjects").unwrap();
    book.append(&plain()).unwrap();
    let none = BookEntry::new("", EpistemicType::ProducerClaim);
    let root = book
        .seal_subject_root(&field_root(), &none)
        .unwrap()
        .record_id;
    assert!(
        invalid(book.seal_subject_root(&field_root(), &none)),
        "a second root for one id"
    );
    let log = SubjectRootStatement {
        subject_kind: "deal".into(),
        subject_id: "d".into(),
        membership: MEMBERSHIP_LOG.into(),
    };
    assert!(
        invalid(book.seal_subject_root(&log, &none)),
        "a log root after seq 1"
    );
    for bad in ["", "field:", "field:x", "field:/a~2", "logs"] {
        let s = SubjectRootStatement {
            membership: bad.into(),
            subject_id: format!("x{bad}"),
            ..field_root()
        };
        assert!(
            invalid(book.seal_subject_root(&s, &none)),
            "membership {bad:?}"
        );
    }
    let mut direct = BookEntry::new("subject_root", EpistemicType::ProducerClaim);
    direct.statement =
        json!({"subject_kind": "k", "subject_id": "y", "membership": "log", "extra": 1});
    assert!(
        invalid(book.append(&direct)),
        "a root appended directly is read strictly"
    );
    assert!(
        invalid(book.append(&member(&root, "another"))),
        "a record citing the root carries its id"
    );
    let m1 = book.append(&member(&root, SUBJECT)).unwrap().record_id;
    let mut wrong = BookEntry::new("subject_close", EpistemicType::ProducerClaim);
    wrong.links = vec![Link {
        link_type: LinkType::Closes,
        target: root.clone(),
    }];
    wrong.statement = json!({"members": 2, "last": m1});
    assert!(
        invalid(book.append(&wrong)),
        "a close states the count the book holds"
    );
    let close = book.close_subject(&root).unwrap();
    assert_eq!(close.header["statement"], json!({"last": m1, "members": 1}));
    assert!(invalid(book.close_subject(&root)), "a subject closes once");
    assert!(matches!(
        book.close_subject(&"0".repeat(64)),
        Err(ShelfError::NotFound(_))
    ));
    assert!(
        invalid(book.append(&member(&root, SUBJECT))),
        "a member after the close"
    );
    book.checkpoint().unwrap();
    // The correlation reader answers with the records that carry the id.
    let mut other = member(&root, SUBJECT);
    other.links.clear();
    other.subject_ref = Some("elsewhere".into());
    book.append(&other).unwrap();
    let held = book.correlation(SUBJECT);
    assert_eq!(
        held,
        vec![2],
        "the member, leaf 2, carries the id as its subject_ref"
    );
    assert_eq!(book.correlation("elsewhere").len(), 1);
    shelf.release().unwrap();
}

#[test]
fn a_correlation_subject_does_not_follow_a_cited_root() {
    let dir = tempfile::tempdir().unwrap();
    let shelf = open(&dir.path().join("shelf.db"));
    let book = shelf.open("cited").unwrap();
    let log_root = SubjectRootStatement {
        membership: MEMBERSHIP_LOG.into(),
        ..field_root()
    };
    let none = BookEntry::new("", EpistemicType::ProducerClaim);
    let root = book.seal_subject_root(&log_root, &none).unwrap().record_id;
    // A member that carries the subject id in no header member.
    let mut cites_only = member(&root, SUBJECT);
    cites_only.subject_ref = None;
    book.append(&cites_only).unwrap();
    book.append(&member(&root, SUBJECT)).unwrap();
    assert_eq!(book.correlation(SUBJECT), vec![2]);
    shelf.release().unwrap();
}

#[test]
fn a_record_is_a_member_of_one_subject() {
    let dir = tempfile::tempdir().unwrap();
    let shelf = open(&dir.path().join("shelf.db"));
    let book = shelf.open("two").unwrap();
    let none = BookEntry::new("", EpistemicType::ProducerClaim);
    let a = book
        .seal_subject_root(
            &SubjectRootStatement {
                subject_id: "a".into(),
                ..field_root()
            },
            &none,
        )
        .unwrap()
        .record_id;
    let b = book
        .seal_subject_root(
            &SubjectRootStatement {
                subject_id: "b".into(),
                membership: "field:/principal_ref".into(),
                ..field_root()
            },
            &none,
        )
        .unwrap()
        .record_id;
    for links in [[a.clone(), b.clone()], [b.clone(), a.clone()]] {
        let mut both = member(&links[0], "a");
        both.principal_ref = Some("b".into());
        both.links.push(Link {
            link_type: LinkType::Cites,
            target: links[1].clone(),
        });
        both.subject_ref = Some("a".into());
        assert!(invalid(book.append(&both)));
    }
    shelf.release().unwrap();
}

/// A book an older writer left holding a `subject_root` whose statement does
/// not read as one (Go's `trackSubjectLocked`): it reopens with no subject,
/// commits no `subject_id` root and holds its records as before; the same
/// root is refused when appended now.
#[test]
fn an_old_malformed_root_declares_no_subject() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shelf.db");
    let mut bad = BookEntry::new("subject_root", EpistemicType::ProducerClaim);
    bad.statement = json!({"subject_kind": "k", "subject_id": "old", "membership": "field:x"});
    {
        let shelf = open(&path);
        let book = shelf.open("old").unwrap();
        book.0.lock().forge_subjects = true;
        let root = book.append(&bad).unwrap().record_id;
        let mut cites = member(&root, "anything");
        cites.subject_ref = Some("old-ref".into());
        book.append(&cites).unwrap();
        book.0.lock().forge_subjects = false;
        shelf.release().unwrap();
    }
    let shelf = open(&path);
    let book = shelf.open("old").unwrap();
    assert!(book.subjects().all().is_empty());
    book.checkpoint().unwrap();
    assert!(!committed(&book).iter().any(|(i, _)| i == "subject_id"));
    assert_eq!(
        book.correlation("old-ref"),
        vec![1],
        "answered under its own subject_ref"
    );
    assert!(invalid(book.append(&bad)));
    shelf.release().unwrap();
}

/// Go's lazy rule exactly: an empty `subject_id` root is skipped only while
/// the book has never committed that index; once it has, a changed root,
/// empty included, is committed.
#[test]
fn an_empty_subject_id_root_is_committed_once_the_index_was() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shelf.db");
    let shelf = open(&path);
    let book = shelf.open("lazy").unwrap();
    book.append(&plain()).unwrap();
    // A caller's own index_root record naming the index, as a book whose
    // subjects an older writer committed and this one no longer reads.
    let mut entry = BookEntry::new(record_types::INDEX_ROOT, EpistemicType::DerivedMetric);
    entry.statement = json!({"index": "subject_id", "root": "00", "size": 1, "as_of_seq": 1});
    book.append(&entry).unwrap();
    shelf.release().unwrap();
    let shelf = open(&path);
    let book = shelf.open("lazy").unwrap();
    book.checkpoint().unwrap();
    assert!(
        committed(&book).contains(&("subject_id".to_string(), 0)),
        "{:?}",
        committed(&book)
    );
    shelf.release().unwrap();
}
