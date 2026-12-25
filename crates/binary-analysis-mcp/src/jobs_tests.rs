use std::sync::Arc;
use std::time::{Duration, Instant};

use tempfile::tempdir;
use xsec_binary_analysis_core::{AnalysisMode, ManagedSample};

use super::JobCoordinator;
use crate::host::HostContext;
use crate::store::{JobRecord, Store};

const JOB_WAIT_TIMEOUT: Duration = Duration::from_secs(15);
const JOB_POLL_INTERVAL: Duration = Duration::from_millis(25);

fn host_context(assignment_id: &str) -> HostContext {
    HostContext {
        assignment_id: assignment_id.into(),
        project_id: Some("proj-test".into()),
        lease_generation: 1,
        role: "parent".into(),
        artifact_sha256: Some("a".repeat(64)),
        capability_hash: Some("b".repeat(64)),
        allowed_tools: vec!["binary_analysis_start".into(), "binary_job_get".into()],
    }
}

fn current_exe_sample(sample_id: &str) -> ManagedSample {
    let path = std::env::current_exe().expect("current test executable");
    ManagedSample {
        sample_id: sample_id.into(),
        sample_sha256: "a".repeat(64),
        format: "native".into(),
        architecture: None,
        slice: None,
        managed_path: path,
    }
}

async fn wait_for_job(store: &Store, job_id: &str, assignment_id: &str) -> JobRecord {
    let deadline = Instant::now() + JOB_WAIT_TIMEOUT;
    loop {
        let record = store.job(job_id, assignment_id).expect("read job");
        if record.state != "running" {
            return record;
        }
        assert!(Instant::now() < deadline, "job {job_id} timed out in running state");
        tokio::time::sleep(JOB_POLL_INTERVAL).await;
    }
}

#[tokio::test]
async fn repeat_and_cross_assignment_jobs_complete_and_errors_fail_cleanly() {
    let dir = tempdir().expect("temp plugin data");
    let store = Arc::new(Store::open(dir.path()).expect("open store"));
    let jobs = JobCoordinator::new(store.clone(), None);
    let sample = current_exe_sample("sample-exe");

    let j1 = jobs
        .start_analysis(host_context("assign-1"), sample.clone(), AnalysisMode::Fast)
        .expect("start first analysis");
    let done1 = wait_for_job(&store, &j1.id, "assign-1").await;
    assert_eq!(done1.state, "completed", "{done1:?}");

    let j2 = jobs
        .start_analysis(host_context("assign-1"), sample.clone(), AnalysisMode::Fast)
        .expect("start repeat analysis in same assignment");
    let done2 = wait_for_job(&store, &j2.id, "assign-1").await;
    assert_eq!(done2.state, "completed", "{done2:?}");
    assert_eq!(done1.revision_id, done2.revision_id);

    let j3 = jobs
        .start_analysis(host_context("assign-2"), sample, AnalysisMode::Fast)
        .expect("start analysis in second assignment");
    let done3 = wait_for_job(&store, &j3.id, "assign-2").await;
    assert_eq!(done3.state, "completed", "{done3:?}");
    assert_eq!(done1.revision_id, done3.revision_id);

    let missing = ManagedSample {
        sample_id: "sample-missing".into(),
        sample_sha256: "c".repeat(64),
        format: "macho".into(),
        architecture: None,
        slice: None,
        managed_path: dir.path().join("does-not-exist"),
    };
    let j4 = jobs
        .start_analysis(host_context("assign-1"), missing, AnalysisMode::Fast)
        .expect("start failing analysis");
    let failed = wait_for_job(&store, &j4.id, "assign-1").await;
    assert_eq!(failed.state, "failed", "{failed:?}");
    assert!(failed.error.as_deref().is_some_and(|msg| !msg.is_empty()));
}
