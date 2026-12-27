use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::engine_env::set_engine_library_search_path;
use crate::xrefs::parse_functions_and_xrefs;
use crate::{
    resolve_static_address, AnalysisMode, AnalysisRevision, AnalysisSnapshot, BinaryAddress,
    Coverage, ManagedSample, Query, QueryResult, ReferenceDirection,
};

const ENGINE_VERSION: &str = "radare2-6.2.2+r2ghidra-6.2.2";
const R2_TIMEOUT: Duration = Duration::from_secs(120);
const POLL_INTERVAL: Duration = Duration::from_millis(25);
const SUMMARY_SCRIPT: &str = "ij";
const FUNCTIONS_AND_XREFS_SCRIPT: &str = "aaaa;aflj;axlj";
const STRINGS_SCRIPT: &str = "izzj";
const IMPORTS_SCRIPT: &str = "iij";

#[derive(Clone, Copy, Default)]
pub struct QueryOptions<'a> {
    pub target_function_va: Option<u64>,
    pub cancelled: Option<&'a AtomicBool>,
}

/// Locations are release-artifact-owned, canonicalized and never accepted from
/// an MCP argument. The Factory validates this layout before publication.
#[derive(Clone, Debug)]
pub struct EngineBundle {
    pub engine_root: PathBuf,
    pub r2: PathBuf,
    pub r2_prefix: PathBuf,
    pub plugin_dir: PathBuf,
    pub sleigh_dir: PathBuf,
    pub r2_home: PathBuf,
}

impl EngineBundle {
    pub fn from_plugin_root(plugin_root: &Path, plugin_data: &Path) -> Result<Self> {
        let root = plugin_root
            .canonicalize()
            .context("canonicalize plugin root")?;
        let engine_root = checked_child(&root, "engine")?;
        let executable = if cfg!(windows) {
            "radare2/bin/r2.exe"
        } else {
            "radare2/bin/r2"
        };
        let r2 = checked_child(&engine_root, executable)?;
        let r2_prefix = checked_child(&engine_root, "radare2")?;
        let plugin_dir = checked_child(&r2_prefix, "plugins")?;
        let sleigh_dir = checked_child(&engine_root, "sleigh")?;
        if !r2.is_file() || !plugin_dir.is_dir() || !sleigh_dir.is_dir() {
            bail!("reviewed radare2/r2ghidra engine bundle is incomplete");
        }
        if !contains_ghidra_plugin(&plugin_dir)? {
            bail!("reviewed radare2 engine bundle has no core_ghidra plugin");
        }
        Ok(Self {
            engine_root,
            r2,
            r2_prefix,
            plugin_dir,
            sleigh_dir,
            r2_home: plugin_data.join("r2-home"),
        })
    }
}

pub fn full_analysis(sample: &ManagedSample, bundle: &EngineBundle) -> Result<AnalysisSnapshot> {
    let summary = r2_json(bundle, sample, SUMMARY_SCRIPT, None)?;
    let stdout = run_r2(bundle, sample, FUNCTIONS_AND_XREFS_SCRIPT, None)?;
    let (functions, xrefs) = parse_functions_and_xrefs(&stdout)?;
    let strings = r2_array(bundle, sample, STRINGS_SCRIPT, None)?;
    let imports = r2_array(bundle, sample, IMPORTS_SCRIPT, None)?;
    let revision = full_revision(sample, bundle)?;
    Ok(AnalysisSnapshot {
        revision,
        summary: normalize_json(sample, summary),
        functions: functions
            .into_iter()
            .map(|item| normalize_json(sample, item))
            .collect(),
        strings: json_array(strings)?
            .into_iter()
            .map(|item| normalize_json(sample, item))
            .collect(),
        imports: json_array(imports)?
            .into_iter()
            .map(|item| normalize_json(sample, item))
            .collect(),
        xrefs,
    })
}

pub fn full_query(
    sample: &ManagedSample,
    request: &Query,
    bundle: &EngineBundle,
) -> Result<QueryResult> {
    full_query_with_options(sample, request, bundle, QueryOptions::default())
}

pub fn full_query_with_options(
    sample: &ManagedSample,
    request: &Query,
    bundle: &EngineBundle,
    options: QueryOptions<'_>,
) -> Result<QueryResult> {
    let cancel = options.cancelled;
    let item = match request {
        Query::Disassemble { address, count } => r2_array(
            bundle,
            sample,
            &disassemble_script(sample, address, *count)?,
            cancel,
        )?,
        Query::Cfg { address } => r2_array(
            bundle,
            sample,
            &function_script(sample, address, options.target_function_va, "agfj")?,
            cancel,
        )?,
        Query::References { address, direction } => r2_array(
            bundle,
            sample,
            &references_script(sample, address, *direction)?,
            cancel,
        )?,
        Query::Decompile { address } => r2_json(
            bundle,
            sample,
            &function_script(sample, address, options.target_function_va, "pdgj")?,
            cancel,
        )?,
    };
    Ok(QueryResult {
        item: normalize_json(sample, item),
        coverage: full_coverage(),
        truncated: false,
    })
}

fn full_revision(sample: &ManagedSample, bundle: &EngineBundle) -> Result<AnalysisRevision> {
    let engine_config = engine_config_digest(bundle)?;
    let digest = Sha256::digest(format!(
        "sample={};slice={};mode=full;engine={ENGINE_VERSION};config={engine_config}",
        sample.sample_sha256,
        sample.slice.as_deref().unwrap_or("default")
    ));
    Ok(AnalysisRevision {
        id: format!("full-{}", hex::encode(&digest[..12])),
        sample_sha256: sample.sample_sha256.clone(),
        slice: sample.slice.clone(),
        mode: AnalysisMode::Full,
        engine_version: ENGINE_VERSION.into(),
        config_sha256: engine_config,
        coverage: full_coverage(),
    })
}

fn engine_config_digest(bundle: &EngineBundle) -> Result<String> {
    let mut files = Vec::new();
    append_engine_files(&bundle.engine_root, &mut files)?;
    files.sort();
    let mut digest = Sha256::new();
    digest.update(ENGINE_VERSION.as_bytes());
    for path in files {
        let relative = path
            .strip_prefix(&bundle.engine_root)
            .context("resolve reviewed engine-relative path")?;
        digest.update(relative.to_string_lossy().as_bytes());
        digest.update(
            fs::read(&path)
                .with_context(|| format!("read reviewed engine file {}", path.display()))?,
        );
    }
    Ok(hex::encode(digest.finalize()))
}

fn append_engine_files(path: &Path, files: &mut Vec<PathBuf>) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("read reviewed engine path {}", path.display()))?;
    if metadata.file_type().is_symlink() {
        bail!(
            "reviewed engine bundle contains a symbolic link: {}",
            path.display()
        );
    }
    if metadata.is_file() {
        files.push(path.to_path_buf());
    } else if metadata.is_dir() {
        for entry in fs::read_dir(path)
            .with_context(|| format!("read reviewed engine directory {}", path.display()))?
        {
            append_engine_files(&entry.context("read reviewed engine entry")?.path(), files)?;
        }
    } else {
        bail!(
            "reviewed engine bundle contains a non-regular entry: {}",
            path.display()
        );
    }
    Ok(())
}

fn contains_ghidra_plugin(plugin_dir: &Path) -> Result<bool> {
    for entry in fs::read_dir(plugin_dir).context("read reviewed r2 plugin directory")? {
        let entry = entry.context("read reviewed r2 plugin entry")?;
        if entry
            .file_type()
            .context("read reviewed r2 plugin type")?
            .is_file()
            && entry
                .file_name()
                .to_string_lossy()
                .starts_with("core_ghidra")
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn full_coverage() -> Coverage {
    Coverage {
        state: "complete".into(),
        indexed: true,
        truncated: false,
        detail: "radare2 full analysis completed".into(),
    }
}

fn disassemble_script(
    sample: &ManagedSample,
    address: &BinaryAddress,
    count: Option<usize>,
) -> Result<String> {
    let count = count.unwrap_or(64).clamp(1, 512);
    Ok(format!("s {};pdj {count}", parse_address(sample, address)?))
}

fn function_script(
    sample: &ManagedSample,
    address: &BinaryAddress,
    target_function_va: Option<u64>,
    command: &str,
) -> Result<String> {
    let va = resolve_static_address(sample, address)?;
    let target = target_function_va.unwrap_or(va);
    Ok(format!("s 0x{target:x};af;{command}"))
}

fn references_script(
    sample: &ManagedSample,
    address: &BinaryAddress,
    direction: ReferenceDirection,
) -> Result<String> {
    let va = parse_address(sample, address)?;
    match direction {
        ReferenceDirection::To => Ok(format!("aaaa;s {va};axtj")),
        ReferenceDirection::From => Ok(format!("s {va};af;axfj")),
    }
}

fn parse_address(sample: &ManagedSample, address: &BinaryAddress) -> Result<String> {
    let value = resolve_static_address(sample, address)?;
    Ok(format!("0x{value:x}"))
}

fn r2_array(
    bundle: &EngineBundle,
    sample: &ManagedSample,
    script: &str,
    cancelled: Option<&AtomicBool>,
) -> Result<Value> {
    let value = r2_json(bundle, sample, script, cancelled)?;
    if !value.is_array() {
        bail!("reviewed radare2 command returned a non-array result");
    }
    Ok(value)
}

fn json_array(value: Value) -> Result<Vec<Value>> {
    value
        .as_array()
        .cloned()
        .context("reviewed radare2 returned a non-array result")
}

fn r2_json(
    bundle: &EngineBundle,
    sample: &ManagedSample,
    script: &str,
    cancelled: Option<&AtomicBool>,
) -> Result<Value> {
    let stdout = run_r2(bundle, sample, script, cancelled)?;
    serde_json::from_str(stdout.trim_matches('\0').trim())
        .context("parse structured radare2 result")
}

fn run_r2(
    bundle: &EngineBundle,
    sample: &ManagedSample,
    script: &str,
    cancelled: Option<&AtomicBool>,
) -> Result<String> {
    let mut command = Command::new(&bundle.r2);
    command
        .args(["-2", "-q0", "-c", script])
        .arg(&sample.managed_path)
        .env_clear()
        .env("R2_PREFIX", &bundle.r2_prefix)
        .env("R2_HOME", &bundle.r2_home)
        .env("R2_LIBR_PLUGINS", &bundle.plugin_dir)
        .env("SLEIGHHOME", &bundle.sleigh_dir)
        .stdin(Stdio::null());
    set_engine_library_search_path(&mut command, &bundle.r2_prefix, &bundle.plugin_dir)?;
    let output = run_with_timeout(&mut command, R2_TIMEOUT, cancelled)?;
    if !output.status.success() {
        bail!(
            "radare2 analysis failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    String::from_utf8(output.stdout).context("radare2 emitted non-UTF-8 JSON")
}

/// Runs the child, collecting stdout and stderr, and kills it once `timeout` has passed
/// or `cancelled` is set.
///
/// The pipes must be drained while the child runs. Reading them only after the child exits
/// deadlocks any child whose output passes the pipe buffer (about 64 KiB): it blocks on the
/// write and never exits, so the timeout fires whatever its value. This is how the full
/// analysis of /bin/ls stalled.
fn run_with_timeout(
    command: &mut Command,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
) -> Result<std::process::Output> {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("start reviewed radare2")?;
    let stdout = child.stdout.take().context("capture radare2 stdout")?;
    let stderr = child.stderr.take().context("capture radare2 stderr")?;
    let stdout_reader = thread::spawn(move || read_pipe(stdout));
    let stderr_reader = thread::spawn(move || read_pipe(stderr));
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if cancelled.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            child.kill().context("terminate cancelled radare2")?;
            let _ = child.wait();
            bail!("radare2 analysis cancelled");
        }
        if started.elapsed() > timeout {
            child.kill().context("terminate timed-out radare2")?;
            let _ = child.wait();
            bail!(
                "radare2 analysis timed out after {} seconds",
                timeout.as_secs()
            );
        }
        thread::sleep(POLL_INTERVAL);
    };
    let stdout = join_pipe(stdout_reader, "stdout")?;
    let stderr = join_pipe(stderr_reader, "stderr")?;
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

fn read_pipe(mut pipe: impl Read) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    pipe.read_to_end(&mut buf)?;
    Ok(buf)
}

fn join_pipe(reader: thread::JoinHandle<std::io::Result<Vec<u8>>>, name: &str) -> Result<Vec<u8>> {
    reader
        .join()
        .map_err(|_| anyhow::anyhow!("radare2 {name} reader panicked"))?
        .with_context(|| format!("collect radare2 {name}"))
}

fn normalize_json(sample: &ManagedSample, value: Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item| normalize_json(sample, item))
                .collect(),
        ),
        Value::Object(mut object) => {
            normalize_address_fields(sample, &mut object);
            Value::Object(
                object
                    .into_iter()
                    .map(|(key, value)| (key, normalize_json(sample, value)))
                    .collect(),
            )
        }
        other => other,
    }
}

fn normalize_address_fields(sample: &ManagedSample, object: &mut serde_json::Map<String, Value>) {
    for key in [
        "addr", "offset", "vaddr", "from", "to", "jump", "fail", "plt",
    ] {
        let Some(value) = object.remove(key) else {
            continue;
        };
        let converted = value
            .as_u64()
            .map(|number| {
                json!(BinaryAddress::static_va(
                    sample.sample_sha256.clone(),
                    sample.slice.clone(),
                    number
                ))
            })
            .unwrap_or(value);
        object.insert(
            if key == "addr" {
                "address".into()
            } else {
                key.into()
            },
            converted,
        );
    }
}

fn checked_child(root: &Path, relative: &str) -> Result<PathBuf> {
    let child = root
        .join(relative)
        .canonicalize()
        .with_context(|| format!("canonicalize engine path {relative}"))?;
    if !child.starts_with(root) {
        bail!("engine path escapes the plugin artifact");
    }
    Ok(child)
}

#[cfg(all(test, unix))]
mod pipe_tests {
    use std::sync::Arc;

    use super::*;

    fn test_sample() -> ManagedSample {
        ManagedSample {
            sample_id: "s1".into(),
            sample_sha256: "a".repeat(64),
            format: "macho".into(),
            architecture: Some("x86_64".into()),
            slice: None,
            managed_path: PathBuf::from("/nonexistent"),
        }
    }

    #[test]
    fn output_larger_than_a_pipe_buffer_is_collected_while_the_child_runs() {
        let mut command = Command::new("sh");
        command.args(["-c", "head -c 3000000 /dev/zero"]);
        let output = run_with_timeout(&mut command, Duration::from_secs(10), None).unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout.len(), 3_000_000);
    }

    #[test]
    fn full_analysis_scans_whole_binary_strings_and_runs_aaaa_once_for_functions_and_xrefs() {
        assert_eq!(SUMMARY_SCRIPT, "ij");
        assert_eq!(FUNCTIONS_AND_XREFS_SCRIPT, "aaaa;aflj;axlj");
        assert_eq!(STRINGS_SCRIPT, "izzj");
        assert_eq!(IMPORTS_SCRIPT, "iij");
    }

    #[test]
    fn address_query_scripts_avoid_whole_binary_aaaa() {
        let sample = test_sample();
        let addr = BinaryAddress::static_va(sample.sample_sha256.clone(), None, 0x100020);
        let disasm = disassemble_script(&sample, &addr, Some(32)).unwrap();
        assert_eq!(disasm, "s 0x100020;pdj 32");
        let cfg = function_script(&sample, &addr, Some(0x100000), "agfj").unwrap();
        assert_eq!(cfg, "s 0x100000;af;agfj");
        let decompile = function_script(&sample, &addr, None, "pdgj").unwrap();
        assert_eq!(decompile, "s 0x100020;af;pdgj");
        let refs_from = references_script(&sample, &addr, ReferenceDirection::From).unwrap();
        assert_eq!(refs_from, "s 0x100020;af;axfj");
    }

    #[test]
    fn a_child_that_runs_past_the_limit_is_killed_and_reported() {
        let mut command = Command::new("sh");
        command.args(["-c", "exec sleep 30"]);
        let err = run_with_timeout(&mut command, Duration::from_secs(1), None).unwrap_err();
        assert!(
            err.to_string().contains("timed out after 1 seconds"),
            "{err}"
        );
    }

    #[test]
    fn a_cancelled_child_is_killed_promptly() {
        let mut command = Command::new("sh");
        command.args(["-c", "exec sleep 30"]);
        let cancelled = Arc::new(AtomicBool::new(false));
        let trigger = Arc::clone(&cancelled);
        let handle = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            trigger.store(true, Ordering::Release);
        });
        let started = Instant::now();
        let err =
            run_with_timeout(&mut command, Duration::from_secs(30), Some(&cancelled)).unwrap_err();
        handle.join().unwrap();
        assert!(err.to_string().contains("cancelled"), "{err}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "cancellation took {:?}",
            started.elapsed()
        );
    }
}
