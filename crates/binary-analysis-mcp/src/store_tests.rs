use std::path::PathBuf;

use rusqlite::{params, Connection};
use serde_json::json;
use tempfile::tempdir;
use xsec_binary_analysis_core::{
    AnalysisMode, AnalysisRevision, AnalysisSnapshot, Coverage, CrossReference, ManagedSample,
    ReferenceDirection,
};

use super::xrefs::MAX_XREF_RESULTS;
use super::Store;

fn sample_snapshot(revision_id: &str) -> AnalysisSnapshot {
    AnalysisSnapshot {
        revision: AnalysisRevision {
            id: revision_id.into(),
            sample_sha256: "a".repeat(64),
            slice: None,
            mode: AnalysisMode::Full,
            engine_version: "radare2-6.2.2+r2ghidra-6.2.2".into(),
            config_sha256: "b".repeat(64),
            coverage: Coverage {
                state: "complete".into(),
                indexed: true,
                truncated: false,
                detail: "radare2 full analysis completed".into(),
            },
        },
        summary: json!({ "bin": { "arch": "arm" } }),
        functions: vec![json!({ "name": "sym._main.greetSandbox" })],
        strings: vec![json!({ "string": "XSEC_SANDBOX_HELLO_MARKER:" })],
        imports: vec![json!({ "name": "_exit" })],
        xrefs: Vec::new(),
    }
}

fn sample_meta() -> ManagedSample {
    ManagedSample {
        sample_id: "sample-1".into(),
        sample_sha256: "a".repeat(64),
        format: "macho".into(),
        architecture: Some("x86_64".into()),
        slice: None,
        managed_path: PathBuf::from("/nonexistent"),
    }
}

#[test]
fn repeat_and_cross_assignment_completion_persists_snapshots_without_collision() {
    let dir = tempdir().expect("temp plugin data");
    let store = Store::open(dir.path()).expect("open store");
    let snapshot = sample_snapshot("full-deadbeefcafebabe00001111");

    let job_a1 = store.create_job("assign-a", "analysis").unwrap();
    store
        .complete_job(&job_a1.id, "assign-a", "sample-1", &snapshot)
        .expect("first completion for assign-a");

    let job_a2 = store.create_job("assign-a", "analysis").unwrap();
    store
        .complete_job(&job_a2.id, "assign-a", "sample-1", &snapshot)
        .expect("repeat completion for assign-a");
    assert_eq!(store.job(&job_a2.id, "assign-a").unwrap().state, "completed");

    let job_b = store.create_job("assign-b", "analysis").unwrap();
    store
        .complete_job(&job_b.id, "assign-b", "sample-2", &snapshot)
        .expect("cross-assignment completion for assign-b");
    assert_eq!(store.job(&job_b.id, "assign-b").unwrap().state, "completed");

    let stored_a = store.snapshot(&snapshot.revision.id, "assign-a").unwrap();
    let stored_b = store.snapshot(&snapshot.revision.id, "assign-b").unwrap();
    assert_eq!(stored_a.sample_id, "sample-1");
    assert_eq!(stored_b.sample_id, "sample-2");
    assert!(store.snapshot(&snapshot.revision.id, "assign-c").is_err());
}

#[test]
fn migrates_legacy_single_column_snapshot_primary_key_preserving_rows() {
    let dir = tempdir().expect("temp plugin data");
    let db_path = dir.path().join("binary-analysis.sqlite");
    let snapshot = sample_snapshot("fast-111122223333444455556666");
    let snapshot_json = serde_json::to_string(&snapshot).unwrap();

    let legacy = Connection::open(&db_path).expect("create legacy sqlite");
    legacy
        .execute_batch(
            "CREATE TABLE snapshots(revision_id TEXT PRIMARY KEY, assignment_id TEXT NOT NULL, sample_id TEXT NOT NULL, snapshot_json TEXT NOT NULL, created_at INTEGER NOT NULL);",
        )
        .expect("create legacy table");
    legacy
        .execute(
            "INSERT INTO snapshots(revision_id, assignment_id, sample_id, snapshot_json, created_at) VALUES(?1, ?2, ?3, ?4, 1)",
            params![snapshot.revision.id, "assign-old", "sample-old", snapshot_json],
        )
        .expect("seed legacy row");
    drop(legacy);

    let store = Store::open(dir.path()).expect("open and migrate legacy store");
    let preserved = store.snapshot(&snapshot.revision.id, "assign-old").unwrap();
    assert_eq!(preserved.sample_id, "sample-old");

    let job_new = store.create_job("assign-new", "analysis").unwrap();
    store
        .complete_job(&job_new.id, "assign-new", "sample-new", &snapshot)
        .expect("insert same revision for new assignment after migration");
    assert_eq!(
        store.snapshot(&snapshot.revision.id, "assign-new").unwrap().sample_id,
        "sample-new"
    );
}

#[test]
fn persists_and_queries_indexed_xrefs_without_bloating_snapshot_json() {
    let dir = tempdir().expect("temp plugin data");
    let store = Store::open(dir.path()).expect("open store");
    let mut snapshot = sample_snapshot("full-1234567890abcdef12345678");
    snapshot.xrefs = vec![
        CrossReference {
            from: 0x100010,
            to: 0x200000,
            ref_type: "CALL".into(),
            perm: Some("--x".into()),
            name: Some("sym.main+16".into()),
            refname: Some("sym.target".into()),
        },
        CrossReference {
            from: 0x100020,
            to: 0x200000,
            ref_type: "DATA".into(),
            perm: Some("r--".into()),
            name: None,
            refname: Some("sym.target".into()),
        },
    ];
    let serialized = serde_json::to_string(&snapshot).unwrap();
    assert!(
        !serialized.contains("xrefs"),
        "xrefs must stay out of snapshot_json"
    );

    let job = store.create_job("assign-a", "analysis").unwrap();
    store
        .complete_job(&job.id, "assign-a", "sample-1", &snapshot)
        .expect("complete job");

    // Re-running completion replaces xrefs rather than duplicating them.
    let job2 = store.create_job("assign-a", "analysis").unwrap();
    store
        .complete_job(&job2.id, "assign-a", "sample-1", &snapshot)
        .expect("repeat complete job");

    let sample = sample_meta();
    let to_refs = store
        .query_references(
            &snapshot.revision.id,
            "assign-a",
            &sample,
            0x200000,
            ReferenceDirection::To,
        )
        .expect("query to-refs");
    assert_eq!(to_refs.item.as_array().unwrap().len(), 2);
    assert!(!to_refs.truncated);

    let from_refs = store
        .query_references(
            &snapshot.revision.id,
            "assign-a",
            &sample,
            0x100010,
            ReferenceDirection::From,
        )
        .expect("query from-refs");
    let from_items = from_refs.item.as_array().unwrap();
    assert_eq!(from_items.len(), 1);
    assert_eq!(from_items[0]["type"], "CALL");
    assert_eq!(from_items[0]["to"]["value"], "0x200000");

    // Unreferenced address in an indexed revision returns empty array cleanly.
    let none = store
        .query_references(
            &snapshot.revision.id,
            "assign-a",
            &sample,
            0x999999,
            ReferenceDirection::To,
        )
        .expect("query empty address");
    assert_eq!(none.item.as_array().unwrap().len(), 0);

    // Other assignment is not authorized / not indexed.
    assert!(store
        .query_references(
            &snapshot.revision.id,
            "assign-other",
            &sample,
            0x200000,
            ReferenceDirection::To,
        )
        .is_err());
}

#[test]
fn truncates_large_xref_sets_and_rejects_legacy_unindexed_revisions() {
    let dir = tempdir().expect("temp plugin data");
    let store = Store::open(dir.path()).expect("open store");
    let mut snapshot = sample_snapshot("full-999988887777666655554444");
    snapshot.xrefs = (0..=(MAX_XREF_RESULTS as u64))
        .map(|i| CrossReference {
            from: 0x100000 + i * 4,
            to: 0x300000,
            ref_type: "CALL".into(),
            perm: None,
            name: None,
            refname: None,
        })
        .collect();
    let job = store.create_job("assign-a", "analysis").unwrap();
    store
        .complete_job(&job.id, "assign-a", "sample-1", &snapshot)
        .expect("complete large xref job");

    let sample = sample_meta();
    let res = store
        .query_references(
            &snapshot.revision.id,
            "assign-a",
            &sample,
            0x300000,
            ReferenceDirection::To,
        )
        .expect("query truncated xrefs");
    assert_eq!(res.item.as_array().unwrap().len(), MAX_XREF_RESULTS);
    assert!(res.truncated);

    // Legacy revision without an xref_revisions row fails fast instead of returning empty.
    let legacy_err = store
        .query_references(
            "full-legacy0000000000000000",
            "assign-a",
            &sample,
            0x300000,
            ReferenceDirection::To,
        )
        .unwrap_err();
    assert!(
        legacy_err.to_string().contains("rebuild the index"),
        "{legacy_err}"
    );
}
