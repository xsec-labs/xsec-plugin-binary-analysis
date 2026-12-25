use rusqlite::{params, Connection};
use serde_json::json;
use tempfile::tempdir;
use xsec_binary_analysis_core::{AnalysisMode, AnalysisRevision, AnalysisSnapshot, Coverage};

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
