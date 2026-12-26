//! Hardened Bubblewrap (bwrap) sandbox launcher, Landlock kernel probe,
//! symlink-rejecting template hashing/copying (H-02), and stateless Cron Runner.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::backends::AnchorBackend;
use crate::gateway::{GatewayConfig, WitnessGateway};
use crate::lease::{now_ms, TaskLease};

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("symlink forbidden in workspace template (H-02): {0}")]
    SymlinkNotAllowed(String),
    #[error("gateway error: {0}")]
    Gateway(String),
    #[error("sandbox execution failed: {0}")]
    Execution(String),
}

/// Probe Linux Landlock LSM support honestly via SYS_landlock_create_ruleset (B-05).
pub fn probe_landlock_abi() -> Option<u32> {
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if rc >= 1 {
        Some(rc as u32)
    } else {
        None
    }
}

/// Walk a directory deterministically, REJECTING any symlink (closes H-02).
pub fn compute_directory_hash(dir: &Path) -> Result<String, SandboxError> {
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    collect_files_no_symlinks(dir, dir, &mut entries)?;
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut hasher = Sha256::new();
    for (rel, abs) in entries {
        hasher.update(rel.as_bytes());
        hasher.update([0x00]);
        let bytes = fs::read(&abs)?;
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(&bytes);
        hasher.update([0x01]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn collect_files_no_symlinks(
    root: &Path,
    cur: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), SandboxError> {
    for entry in fs::read_dir(cur)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(SandboxError::SymlinkNotAllowed(
                path.to_string_lossy().into_owned(),
            ));
        }
        if meta.is_dir() {
            collect_files_no_symlinks(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
    Ok(())
}

/// Copy a workspace template directory strictly rejecting any symlinks (closes H-02).
pub fn copy_dir_no_symlinks(src: &Path, dst: &Path) -> Result<(), SandboxError> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let meta = fs::symlink_metadata(&src_path)?;
        if meta.file_type().is_symlink() {
            return Err(SandboxError::SymlinkNotAllowed(
                src_path.to_string_lossy().into_owned(),
            ));
        }
        let dst_path = dst.join(entry.file_name());
        if meta.is_dir() {
            copy_dir_no_symlinks(&src_path, &dst_path)?;
        } else if meta.is_file() {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

/// Controls how the workspace is exposed to the sandboxed agent (C-01: NEVER ReadWrite).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceMountMode {
    /// Do not mount workspace inside the sandbox at all; all reads/writes go via Witness Gateway UDS.
    None,
    /// Mount workspace read-only inside the sandbox; all writes MUST go via Witness Gateway UDS.
    ReadOnly,
}

#[derive(Debug, Clone)]
pub struct SandboxConfig {
    pub workspace_dir: PathBuf,
    pub socket_path: PathBuf,
    pub workspace_mode: WorkspaceMountMode,
    pub tmpfs_size_bytes: u64,
    pub timeout: Duration,
}

impl SandboxConfig {
    pub fn hardened(workspace_dir: PathBuf, socket_path: PathBuf) -> Self {
        Self {
            workspace_dir,
            socket_path,
            workspace_mode: WorkspaceMountMode::None,
            tmpfs_size_bytes: 64 * 1024 * 1024,
            timeout: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub elapsed_ms: u64,
    pub landlock_abi: Option<u32>,
}

/// Build hardened bwrap command (H-01 & C-01):
/// - --unshare-all (no network, new IPC/PID/UTS/mount/user namespaces)
/// - --die-with-parent
/// - --new-session (blocks TIOCSTI terminal injection)
/// - --cap-drop ALL
/// - --clearenv
/// - --size <bytes> --tmpfs /tmp
/// - --ro-bind <socket_file> /run/witness/gateway.sock (single socket file RO: cannot unlink/replace)
pub fn build_bwrap_args(cfg: &SandboxConfig, agent_cmd: &[String]) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "--unshare-all".into(),
        "--die-with-parent".into(),
        "--new-session".into(),
        "--cap-drop".into(),
        "ALL".into(),
        "--clearenv".into(),
        "--setenv".into(),
        "PATH".into(),
        "/usr/bin:/bin".into(),
        "--setenv".into(),
        "WITNESS_SOCKET".into(),
        "/run/witness/gateway.sock".into(),
        "--proc".into(),
        "/proc".into(),
        "--dev".into(),
        "/dev".into(),
        "--ro-bind".into(),
        "/usr".into(),
        "/usr".into(),
    ];

    for sys_dir in ["/bin", "/lib", "/lib64", "/etc/alternatives"] {
        if Path::new(sys_dir).exists() {
            args.push("--ro-bind".into());
            args.push(sys_dir.into());
            args.push(sys_dir.into());
        }
    }

    args.push("--size".into());
    args.push(cfg.tmpfs_size_bytes.to_string());
    args.push("--tmpfs".into());
    args.push("/tmp".into());

    // Mount /run/witness as tmpfs, then bind ONLY the single socket file read-only (H-01)
    args.push("--size".into());
    args.push("65536".into());
    args.push("--tmpfs".into());
    args.push("/run".into());
    args.push("--dir".into());
    args.push("/run/witness".into());
    args.push("--ro-bind".into());
    args.push(cfg.socket_path.to_string_lossy().into_owned());
    args.push("/run/witness/gateway.sock".into());

    if cfg.workspace_mode == WorkspaceMountMode::ReadOnly {
        args.push("--ro-bind".into());
        args.push(cfg.workspace_dir.to_string_lossy().into_owned());
        args.push("/workspace".into());
        args.push("--chdir".into());
        args.push("/workspace".into());
    } else {
        args.push("--chdir".into());
        args.push("/tmp".into());
    }

    args.push("--".into());
    args.extend(agent_cmd.iter().cloned());
    args
}

pub fn run_in_sandbox(
    cfg: &SandboxConfig,
    agent_cmd: &[String],
) -> Result<SandboxResult, SandboxError> {
    let args = build_bwrap_args(cfg, agent_cmd);
    let t0 = Instant::now();
    let output = Command::new("bwrap")
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?;
    let elapsed_ms = t0.elapsed().as_millis() as u64;
    Ok(SandboxResult {
        exit_code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        elapsed_ms,
        landlock_abi: probe_landlock_abi(),
    })
}

pub struct ScheduledRunOutcome {
    pub sandbox: SandboxResult,
    pub workspace_dir: PathBuf,
    pub log_dir: PathBuf,
    pub gateway_pubkey: String,
    pub teardown_ms: u64,
}

/// Stateless Cron Runner: fresh workspace copy from template (rejecting symlinks),
/// dedicated Rust Witness Gateway, hardened bwrap run, close receipt, and instant teardown.
#[allow(clippy::too_many_arguments)]
pub fn run_scheduled_lease(
    lease: TaskLease,
    trusted_issuer_pubkeys: Vec<String>,
    gateway_signing_key: SigningKey,
    backend: Arc<dyn AnchorBackend>,
    template_dir: &Path,
    run_root: &Path,
    agent_cmd: &[String],
) -> Result<ScheduledRunOutcome, SandboxError> {
    let workspace_dir = run_root.join("workspace");
    let log_dir = run_root.join("ledger");
    let sock_path = run_root.join("gateway.sock");

    copy_dir_no_symlinks(template_dir, &workspace_dir)?;
    backend
        .register_lease(&lease, now_ms())
        .map_err(|e| SandboxError::Gateway(e.to_string()))?;

    let gw = WitnessGateway::new(
        GatewayConfig {
            lease,
            trusted_issuer_pubkeys,
            gateway_signing_key,
            workspace_dir: workspace_dir.clone(),
            log_dir: log_dir.clone(),
            socket_path: sock_path.clone(),
        },
        backend,
    )
    .map_err(|e| SandboxError::Gateway(e.to_string()))?;

    let gateway_pubkey = gw.gateway_pubkey();
    gw.start()
        .map_err(|e| SandboxError::Gateway(e.to_string()))?;

    let sb_cfg = SandboxConfig::hardened(workspace_dir.clone(), sock_path);
    let sandbox = run_in_sandbox(&sb_cfg, agent_cmd);

    let _ = gw.emit_close_receipt(serde_json::json!({"status": "completed"}));
    let _ = gw.emit_heartbeat();

    let t_stop = Instant::now();
    gw.stop();
    let teardown_ms = t_stop.elapsed().as_millis() as u64;

    Ok(ScheduledRunOutcome {
        sandbox: sandbox?,
        workspace_dir,
        log_dir,
        gateway_pubkey,
        teardown_ms,
    })
}
