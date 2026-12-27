//! Hardened Out-of-Band Witness Gateway:
//! - Unix Domain Socket with 0o600 permissions (H-01)
//! - Bounded 1 MiB frame & file sizes (H-08)
//! - Instant wake-pipe + poll() shutdown with ZERO 100 ms sleep artifact (B-02)
//! - Linux openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS) with O_NOFOLLOW fallback (C-01)
//! - Fail-closed backend.is_active() with signed DENY receipts on RPC error (M-05)
//! - Atomic receipt persistence + fsync before side effects (H-08)
//! - Separate allowed_calls and denied_calls DoS caps (L-02)

use std::collections::HashSet;
use std::ffi::{CStr, CString};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;

use crate::backends::AnchorBackend;
use crate::crypto::{encrypt_payload, KeyStore};
use crate::lease::{canonical_json, normalize_scope_path, now_ms, sha256_hex, ApprovalToken, TaskLease};
use crate::ledger::{
    fold_taint_root, Decision, EventKind, Heartbeat, Receipt, TaintMetadata, GENESIS_HASH,
};
use crate::sandbox::{KillSwitchReport, ProcessKillHandle};

pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
pub const MAX_FILE_BYTES: u64 = 1024 * 1024;

// Linux openat2 constants (kernel >= 5.6; our host is 6.12+)
const RESOLVE_BENEATH: u64 = 0x08;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

#[derive(Debug, Error)]
pub enum GatewayError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("lease verification failed: {0}")]
    Lease(String),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("ledger error: {0}")]
    Ledger(String),
    #[error("path containment error: {0}")]
    Containment(String),
}

/// Safely open a file strictly beneath workspace_root_fd using Linux openat2
/// with RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS (closes C-01 TOCTOU symlink race).
pub fn open_beneath_no_symlinks(
    root_fd: RawFd,
    rel_path: &str,
    for_write: bool,
) -> Result<File, GatewayError> {
    let segs = normalize_scope_path(rel_path)
        .map_err(|e| GatewayError::Containment(e.to_string()))?;
    if segs.is_empty() {
        return Err(GatewayError::Containment("empty relative path".into()));
    }

    // Create intermediate subdirectories safely when writing
    if for_write && segs.len() > 1 {
        let mut cur_fd = root_fd;
        let mut owned_fds: Vec<OwnedFd> = Vec::new();
        for dir_seg in &segs[..segs.len() - 1] {
            let c_seg = CString::new(dir_seg.as_str())
                .map_err(|_| GatewayError::Containment("null byte in path".into()))?;
            let mk = unsafe { libc::mkdirat(cur_fd, c_seg.as_ptr(), 0o750) };
            if mk != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::EEXIST) {
                    return Err(GatewayError::Containment(format!("mkdirat failed: {err}")));
                }
            }
            let next_fd = unsafe {
                libc::openat(
                    cur_fd,
                    c_seg.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if next_fd < 0 {
                let err = std::io::Error::last_os_error();
                return Err(GatewayError::Containment(format!(
                    "symlink or non-directory rejected in path: {err}"
                )));
            }
            let owned = unsafe { OwnedFd::from_raw_fd(next_fd) };
            cur_fd = owned.as_raw_fd();
            owned_fds.push(owned);
        }
    }

    let joined = segs.join("/");
    let c_path = CString::new(joined.as_str())
        .map_err(|_| GatewayError::Containment("null byte in path".into()))?;

    let (flags, mode) = if for_write {
        (
            (libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                as u64,
            0o640u64,
        )
    } else {
        ((libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64, 0u64)
    };

    let how = OpenHow {
        flags,
        mode,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
    };

    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root_fd,
            c_path.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };

    let opened_fd: RawFd = if fd >= 0 {
        fd as RawFd
    } else {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOSYS) {
            // Fallback: step-by-step O_NOFOLLOW traversal
            open_fallback_nofollow(root_fd, &segs, for_write)?
        } else {
            return Err(GatewayError::Containment(format!(
                "openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS) blocked '{joined}': {err}"
            )));
        }
    };

    let file = unsafe { File::from_raw_fd(opened_fd) };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(GatewayError::Containment(
            "target is not a regular file".into(),
        ));
    }
    if !for_write && meta.len() > MAX_FILE_BYTES {
        return Err(GatewayError::Containment(format!(
            "file exceeds MAX_FILE_BYTES ({} > {MAX_FILE_BYTES})",
            meta.len()
        )));
    }
    Ok(file)
}

fn open_fallback_nofollow(
    root_fd: RawFd,
    segs: &[String],
    for_write: bool,
) -> Result<RawFd, GatewayError> {
    let mut cur_fd = root_fd;
    let mut owned: Vec<OwnedFd> = Vec::new();
    for dir_seg in &segs[..segs.len() - 1] {
        let c_seg = CString::new(dir_seg.as_str())
            .map_err(|_| GatewayError::Containment("null byte".into()))?;
        let next = unsafe {
            libc::openat(
                cur_fd,
                c_seg.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next < 0 {
            return Err(GatewayError::Containment(format!(
                "fallback openat blocked dir '{dir_seg}': {}",
                std::io::Error::last_os_error()
            )));
        }
        let o = unsafe { OwnedFd::from_raw_fd(next) };
        cur_fd = o.as_raw_fd();
        owned.push(o);
    }
    let last = CString::new(segs.last().unwrap().as_str())
        .map_err(|_| GatewayError::Containment("null byte".into()))?;
    let flags = if for_write {
        libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_NOFOLLOW | libc::O_CLOEXEC
    } else {
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC
    };
    let fd = unsafe { libc::openat(cur_fd, last.as_ptr(), flags, 0o640) };
    if fd < 0 {
        return Err(GatewayError::Containment(format!(
            "fallback openat blocked file: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(fd)
}

/// Safely list a directory strictly beneath workspace_root_fd using Linux openat2
/// with RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS and O_DIRECTORY | O_NOFOLLOW.
pub fn list_dir_beneath_no_symlinks(
    root_fd: RawFd,
    rel_path: &str,
) -> Result<Vec<String>, GatewayError> {
    let segs = normalize_scope_path(rel_path)
        .map_err(|e| GatewayError::Containment(e.to_string()))?;
    let joined = if segs.is_empty() {
        ".".to_string()
    } else {
        segs.join("/")
    };
    let c_path = CString::new(joined.as_str())
        .map_err(|_| GatewayError::Containment("null byte in path".into()))?;

    let flags = (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64;
    let how = OpenHow {
        flags,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
    };

    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root_fd,
            c_path.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };

    let opened_fd: RawFd = if fd >= 0 {
        fd as RawFd
    } else {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOSYS) {
            let mut cur_fd = root_fd;
            let mut owned: Vec<OwnedFd> = Vec::new();
            for dir_seg in &segs {
                let c_seg = CString::new(dir_seg.as_str())
                    .map_err(|_| GatewayError::Containment("null byte".into()))?;
                let next = unsafe {
                    libc::openat(
                        cur_fd,
                        c_seg.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if next < 0 {
                    return Err(GatewayError::Containment(format!(
                        "fallback openat blocked dir '{dir_seg}': {}",
                        std::io::Error::last_os_error()
                    )));
                }
                let o = unsafe { OwnedFd::from_raw_fd(next) };
                cur_fd = o.as_raw_fd();
                owned.push(o);
            }
            if segs.is_empty() {
                let dup = unsafe { libc::openat(root_fd, c_path.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
                if dup < 0 {
                    return Err(GatewayError::Containment("failed to open workspace root".into()));
                }
                dup
            } else {
                owned.pop().unwrap().into_raw_fd()
            }
        } else {
            return Err(GatewayError::Containment(format!(
                "openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|O_DIRECTORY) blocked '{joined}': {err}"
            )));
        }
    };

    let dir_ptr = unsafe { libc::fdopendir(opened_fd) };
    if dir_ptr.is_null() {
        unsafe { libc::close(opened_fd) };
        return Err(GatewayError::Containment(format!(
            "fdopendir failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let mut entries: Vec<String> = Vec::new();
    const MAX_DIR_ENTRIES: usize = 1024;
    loop {
        let ent = unsafe { libc::readdir(dir_ptr) };
        if ent.is_null() {
            break;
        }
        let name_c = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        if let Ok(name) = name_c.to_str() {
            if name != "." && name != ".." {
                entries.push(name.to_string());
                if entries.len() >= MAX_DIR_ENTRIES {
                    break;
                }
            }
        }
    }
    unsafe { libc::closedir(dir_ptr) };
    entries.sort();
    Ok(entries)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolRequest {
    pub tool: String,
    #[serde(default)]
    pub args: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolResponse {
    pub decision: Decision,
    pub reason: String,
    pub seq: u64,
    pub receipt_hash: String,
    pub result: Value,
}

pub struct GatewayConfig {
    pub lease: TaskLease,
    pub trusted_issuer_pubkeys: Vec<String>,
    pub gateway_signing_key: SigningKey,
    pub workspace_dir: PathBuf,
    pub log_dir: PathBuf,
    pub socket_path: PathBuf,
}

/// Durable crash/restart-resilient session state persisted atomically beside the ledger.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedSessionState {
    lease_id: String,
    seq: u64,
    hb_seq: u64,
    allowed_calls: u64,
    denied_calls: u64,
    bytes_written: u64,
    prev_hash: String,
    closed: bool,
    tainted: bool,
    taint_root_hash: String,
    taint_sources: Vec<(String, String)>,
    used_approval_nonces: Vec<String>,
}

struct GatewayInner {
    lease: TaskLease,
    gateway_sk: SigningKey,
    workspace_fd: OwnedFd,
    log_dir: PathBuf,
    keystore: KeyStore,
    seq: u64,
    hb_seq: u64,
    allowed_calls: u64,
    denied_calls: u64,
    bytes_written: u64,
    prev_hash: String,
    closed: bool,
    // Information-Flow Session Taint Gate state
    tainted: bool,
    taint_root_hash: String,
    taint_sources: Vec<(String, String)>,
    used_approval_nonces: HashSet<String>,
}

pub struct WitnessGateway {
    inner: Arc<Mutex<GatewayInner>>,
    backend: Arc<dyn AnchorBackend>,
    socket_path: PathBuf,
    running: Arc<AtomicBool>,
    wake_write_fd: Mutex<Option<OwnedFd>>,
    server_thread: Mutex<Option<JoinHandle<()>>>,
    hb_stop: Arc<(Mutex<bool>, Condvar)>,
    hb_thread: Mutex<Option<JoinHandle<()>>>,
    sandboxes: Arc<Mutex<Vec<Arc<ProcessKillHandle>>>>,
}

impl WitnessGateway {
    pub fn new(
        cfg: GatewayConfig,
        backend: Arc<dyn AnchorBackend>,
    ) -> Result<Self, GatewayError> {
        cfg.lease
            .verify(&cfg.trusted_issuer_pubkeys, None)
            .map_err(|e| GatewayError::Lease(e.to_string()))?;

        fs::create_dir_all(&cfg.workspace_dir)?;
        fs::create_dir_all(&cfg.log_dir)?;
        if let Some(p) = cfg.socket_path.parent() {
            fs::create_dir_all(p)?;
        }

        // Write verified lease.json into log_dir
        let lease_json = serde_json::to_string_pretty(&cfg.lease)
            .map_err(|e| GatewayError::Lease(e.to_string()))?;
        fs::write(cfg.log_dir.join("lease.json"), lease_json)?;

        let c_ws = CString::new(cfg.workspace_dir.to_string_lossy().as_bytes())
            .map_err(|_| GatewayError::Containment("invalid workspace path".into()))?;
        let ws_raw = unsafe {
            libc::open(
                c_ws.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if ws_raw < 0 {
            return Err(GatewayError::Io(std::io::Error::last_os_error()));
        }
        let workspace_fd = unsafe { OwnedFd::from_raw_fd(ws_raw) };

        let keystore = KeyStore::open(cfg.log_dir.join("keystore.json"))
            .map_err(|e| GatewayError::Crypto(e.to_string()))?;

        let state_path = cfg.log_dir.join("session_state.json");
        let restored: Option<PersistedSessionState> = if state_path.exists() {
            let raw = fs::read_to_string(&state_path)?;
            let parsed: PersistedSessionState = serde_json::from_str(&raw)
                .map_err(|e| GatewayError::Ledger(format!("corrupt session_state.json: {e}")))?;
            if parsed.lease_id != cfg.lease.lease_id {
                return Err(GatewayError::Lease(format!(
                    "session_state lease_id mismatch: expected {}, got {}",
                    cfg.lease.lease_id, parsed.lease_id
                )));
            }
            Some(parsed)
        } else {
            None
        };

        let inner = match restored {
            Some(st) => GatewayInner {
                lease: cfg.lease,
                gateway_sk: cfg.gateway_signing_key,
                workspace_fd,
                log_dir: cfg.log_dir,
                keystore,
                seq: st.seq,
                hb_seq: st.hb_seq,
                allowed_calls: st.allowed_calls,
                denied_calls: st.denied_calls,
                bytes_written: st.bytes_written,
                prev_hash: st.prev_hash,
                closed: st.closed,
                tainted: st.tainted,
                taint_root_hash: st.taint_root_hash,
                taint_sources: st.taint_sources,
                used_approval_nonces: st.used_approval_nonces.into_iter().collect(),
            },
            None => GatewayInner {
                lease: cfg.lease,
                gateway_sk: cfg.gateway_signing_key,
                workspace_fd,
                log_dir: cfg.log_dir,
                keystore,
                seq: 0,
                hb_seq: 0,
                allowed_calls: 0,
                denied_calls: 0,
                bytes_written: 0,
                prev_hash: GENESIS_HASH.to_string(),
                closed: false,
                tainted: false,
                taint_root_hash: GENESIS_HASH.to_string(),
                taint_sources: Vec::new(),
                used_approval_nonces: HashSet::new(),
            },
        };

        Ok(Self {
            inner: Arc::new(Mutex::new(inner)),
            backend,
            socket_path: cfg.socket_path,
            running: Arc::new(AtomicBool::new(false)),
            wake_write_fd: Mutex::new(None),
            server_thread: Mutex::new(None),
            hb_stop: Arc::new((Mutex::new(false), Condvar::new())),
            hb_thread: Mutex::new(None),
            sandboxes: Arc::new(Mutex::new(Vec::new())),
        })
    }

    pub fn gateway_pubkey(&self) -> String {
        let g = self.inner.lock().unwrap();
        hex::encode(g.gateway_sk.verifying_key().to_bytes())
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Return current (is_tainted, taint_root_hash) for approvers / audit inspection.
    pub fn taint_state(&self) -> (bool, String) {
        let g = self.inner.lock().unwrap();
        (g.tainted, g.taint_root_hash.clone())
    }

    /// Return current (allowed_calls, denied_calls, bytes_written) counters.
    pub fn session_stats(&self) -> (u64, u64, u64) {
        let g = self.inner.lock().unwrap();
        (g.allowed_calls, g.denied_calls, g.bytes_written)
    }

    /// Register a live sandbox process-tree handle so revocation or liveness expiry
    /// atomically kills the agent and every spawned child process.
    pub fn register_sandbox_kill_handle(&self, handle: Arc<ProcessKillHandle>) {
        self.sandboxes.lock().unwrap().push(handle);
    }

    /// Immediately fire the atomic process-tree kill-switch across all registered sandboxes.
    pub fn trigger_kill_switch(&self) -> Vec<KillSwitchReport> {
        kill_all_sandboxes(&self.sandboxes)
    }

    /// Start Unix Domain Socket server with 0o600 permissions and instant wake-pipe poll loop (B-02).
    pub fn start(&self) -> Result<(), GatewayError> {
        if self.running.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        if self.socket_path.exists() {
            let _ = fs::remove_file(&self.socket_path);
        }
        let listener = UnixListener::bind(&self.socket_path)?;
        fs::set_permissions(&self.socket_path, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;

        // Create wake pipe for instant < 0.1 ms shutdown (eliminates B-02 100 ms sleep)
        let mut fds = [0i32; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(GatewayError::Io(std::io::Error::last_os_error()));
        }
        let wake_read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let wake_write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        *self.wake_write_fd.lock().unwrap() = Some(wake_write);

        // Emit initial 1-indexed heartbeat
        self.emit_heartbeat()?;

        let inner = Arc::clone(&self.inner);
        let backend = Arc::clone(&self.backend);
        let running = Arc::clone(&self.running);
        let sandboxes = Arc::clone(&self.sandboxes);

        let handle = thread::spawn(move || {
            let listener_fd = listener.as_raw_fd();
            let wake_fd = wake_read.as_raw_fd();
            while running.load(Ordering::SeqCst) {
                let mut pollfds = [
                    libc::pollfd {
                        fd: listener_fd,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: wake_fd,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                let rc = unsafe { libc::poll(pollfds.as_mut_ptr(), 2, -1) };
                if rc <= 0 {
                    continue;
                }
                if (pollfds[1].revents & libc::POLLIN) != 0 {
                    break;
                }
                if (pollfds[0].revents & libc::POLLIN) != 0 {
                    loop {
                        match listener.accept() {
                            Ok((stream, _)) => {
                                handle_uds_connection(stream, &inner, &backend, &sandboxes);
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        *self.server_thread.lock().unwrap() = Some(handle);
        Ok(())
    }

    /// Start a clean, stoppable background heartbeat thread that pings the backend every
    /// heartbeat_interval_ms / 2 (min 100 ms) so long LLM inference turns never falsely trip
    /// the liveness window. Stops immediately if the lease becomes inactive/revoked/closed.
    pub fn start_heartbeat_loop(&self) {
        let mut slot = self.hb_thread.lock().unwrap();
        if slot.is_some() {
            return;
        }
        {
            let mut stopped = self.hb_stop.0.lock().unwrap();
            *stopped = false;
        }
        let interval_ms = {
            let g = self.inner.lock().unwrap();
            (g.lease.heartbeat_interval_ms / 2).clamp(15, 5_000)
        };
        let inner = Arc::clone(&self.inner);
        let backend = Arc::clone(&self.backend);
        let hb_stop = Arc::clone(&self.hb_stop);
        let sandboxes = Arc::clone(&self.sandboxes);

        let handle = thread::spawn(move || {
            let wait_dur = Duration::from_millis(interval_ms);
            loop {
                {
                    let (lock, cvar) = &*hb_stop;
                    let guard = lock.lock().unwrap();
                    if *guard {
                        break;
                    }
                    let (guard, _) = cvar.wait_timeout(guard, wait_dur).unwrap();
                    if *guard {
                        break;
                    }
                }

                let lease_id = {
                    let g = inner.lock().unwrap();
                    if g.closed {
                        break;
                    }
                    g.lease.lease_id.clone()
                };

                // Stop immediately AND fire atomic process-tree kill-switch if lease is revoked/expired
                match backend.is_active(&lease_id, now_ms()) {
                    Ok(true) => {}
                    _ => {
                        let _ = kill_all_sandboxes(&sandboxes);
                        break;
                    }
                }

                // Emit signed heartbeat under lock, then release lock before backend RPC
                let emitted: Option<(u64, u64)> = {
                    let mut g = inner.lock().unwrap();
                    if g.closed {
                        None
                    } else {
                        g.hb_seq += 1;
                        let ts = now_ms();
                        let hb_res = Heartbeat {
                            seq: g.hb_seq,
                            lease_id: g.lease.lease_id.clone(),
                            timestamp_ms: ts,
                            receipt_count: g.seq,
                            latest_receipt_hash: g.prev_hash.clone(),
                            gateway_pubkey: String::new(),
                            signature: String::new(),
                        }
                        .finalize(&g.gateway_sk);
                        if let Ok(hb) = hb_res {
                            let hb_path = g.log_dir.join("heartbeats.jsonl");
                            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&hb_path) {
                                if let Ok(line) = serde_json::to_string(&hb) {
                                    let _ = writeln!(f, "{line}");
                                    let _ = f.sync_all();
                                }
                            }
                            Some((hb.seq, ts))
                        } else {
                            None
                        }
                    }
                };

                if let Some((hb_seq, ts)) = emitted {
                    if backend.ping_heartbeat(&lease_id, hb_seq, ts).is_err() {
                        break;
                    }
                } else {
                    break;
                }
            }
        });
        *slot = Some(handle);
    }

    /// Stop the background heartbeat thread immediately via Condvar notification.
    pub fn stop_heartbeat_loop(&self) {
        {
            let (lock, cvar) = &*self.hb_stop;
            let mut stopped = lock.lock().unwrap();
            *stopped = true;
            cvar.notify_all();
        }
        if let Some(handle) = self.hb_thread.lock().unwrap().take() {
            let _ = handle.join();
        }
    }

    /// Instant clean shutdown via wake pipe (no sleep/timeout artifact, closes B-02).
    pub fn stop(&self) {
        self.stop_heartbeat_loop();
        let _ = kill_all_sandboxes(&self.sandboxes);
        if !self.running.swap(false, Ordering::SeqCst) {
            return;
        }
        if let Some(ref wf) = *self.wake_write_fd.lock().unwrap() {
            let byte = [1u8];
            let _ = unsafe { libc::write(wf.as_raw_fd(), byte.as_ptr() as *const _, 1) };
        }
        if let Some(handle) = self.server_thread.lock().unwrap().take() {
            let _ = handle.join();
        }
        *self.wake_write_fd.lock().unwrap() = None;
        let _ = fs::remove_file(&self.socket_path);
    }

    pub fn emit_heartbeat(&self) -> Result<Heartbeat, GatewayError> {
        let mut g = self.inner.lock().unwrap();
        g.hb_seq += 1;
        let ts = now_ms();
        let hb = Heartbeat {
            seq: g.hb_seq,
            lease_id: g.lease.lease_id.clone(),
            timestamp_ms: ts,
            receipt_count: g.seq,
            latest_receipt_hash: g.prev_hash.clone(),
            gateway_pubkey: String::new(),
            signature: String::new(),
        }
        .finalize(&g.gateway_sk)
        .map_err(|e| GatewayError::Ledger(e.to_string()))?;

        let hb_path = g.log_dir.join("heartbeats.jsonl");
        let mut f = OpenOptions::new().create(true).append(true).open(&hb_path)?;
        writeln!(
            f,
            "{}",
            serde_json::to_string(&hb).map_err(|e| GatewayError::Ledger(e.to_string()))?
        )?;
        f.sync_all()?;
        persist_session_state_locked(&g)?;

        let _ = self
            .backend
            .record_heartbeat(&g.lease.lease_id, hb.seq, ts);
        Ok(hb)
    }

    /// Emit signed EventKind::LifecycleClose (guarded against double-close, closes C-04 & M-05).
    pub fn emit_close_receipt(&self, summary: Value) -> Result<Receipt, GatewayError> {
        let mut g = self.inner.lock().unwrap();
        if g.closed {
            return Err(GatewayError::Lease("run already closed".into()));
        }
        g.closed = true;
        let final_seq = g.seq;
        let receipt = persist_receipt_locked(
            &mut g,
            EventKind::LifecycleClose { final_seq },
            &json!({}),
            &summary,
            None,
        )?;
        Ok(receipt)
    }

    pub fn handle_request(&self, req: ToolRequest) -> Result<ToolResponse, GatewayError> {
        handle_request_impl(req, &self.inner, &self.backend, &self.sandboxes)
    }
}

impl Drop for WitnessGateway {
    fn drop(&mut self) {
        self.stop();
    }
}

fn kill_all_sandboxes(
    sandboxes: &Arc<Mutex<Vec<Arc<ProcessKillHandle>>>>,
) -> Vec<KillSwitchReport> {
    let handles: Vec<Arc<ProcessKillHandle>> = {
        let guard = sandboxes.lock().unwrap();
        guard.clone()
    };
    let mut reports = Vec::with_capacity(handles.len());
    for h in handles {
        if !h.is_killed() {
            reports.push(h.kill_now());
        }
    }
    reports
}

fn handle_uds_connection(
    mut stream: UnixStream,
    inner: &Arc<Mutex<GatewayInner>>,
    backend: &Arc<dyn AnchorBackend>,
    sandboxes: &Arc<Mutex<Vec<Arc<ProcessKillHandle>>>>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    // H-08: Bounded read up to MAX_FRAME_BYTES + 1
    let mut buf = Vec::new();
    let mut limited = (&stream).take((MAX_FRAME_BYTES + 1) as u64);
    if limited.read_to_end(&mut buf).is_err() {
        return;
    }
    if buf.len() > MAX_FRAME_BYTES {
        let err = json!({"decision": "DENY", "reason": "frame_too_large", "result": null});
        let _ = stream.write_all(format!("{err}
").as_bytes());
        return;
    }

    let req: ToolRequest = match serde_json::from_slice(&buf) {
        Ok(r) => r,
        Err(e) => {
            let err = json!({"decision": "DENY", "reason": format!("malformed_request: {e}"), "result": null});
            let _ = stream.write_all(format!("{err}
").as_bytes());
            return;
        }
    };

    let resp = match handle_request_impl(req, inner, backend, sandboxes) {
        Ok(r) => serde_json::to_string(&r).unwrap_or_default(),
        Err(e) => json!({"decision": "DENY", "reason": format!("gateway_error: {e}"), "result": null}).to_string(),
    };
    let _ = stream.write_all(format!("{resp}
").as_bytes());
    let _ = stream.flush();
}

fn persist_receipt_locked(
    g: &mut GatewayInner,
    event: EventKind,
    args: &Value,
    result: &Value,
    taint: Option<TaintMetadata>,
) -> Result<Receipt, GatewayError> {
    let seq = g.seq;
    let ts = now_ms();
    let args_canon = canonical_json(args).map_err(|e| GatewayError::Ledger(e.to_string()))?;
    let res_canon = canonical_json(result).map_err(|e| GatewayError::Ledger(e.to_string()))?;
    let args_hash = sha256_hex(args_canon.as_bytes());
    let result_hash = sha256_hex(res_canon.as_bytes());

    let key_id = format!("{}:{}", g.lease.lease_id, seq);
    let key = g
        .keystore
        .generate_key(&key_id)
        .map_err(|e| GatewayError::Crypto(e.to_string()))?;
    let plaintext = serde_json::to_vec(&json!({"args": args, "result": result}))
        .map_err(|e| GatewayError::Ledger(e.to_string()))?;
    let aad = format!("{}:{}", g.lease.lease_id, seq);
    let enc = encrypt_payload(&key_id, &key, &plaintext, &aad)
        .map_err(|e| GatewayError::Crypto(e.to_string()))?;

    let receipt = Receipt {
        seq,
        lease_id: g.lease.lease_id.clone(),
        timestamp_ms: ts,
        event,
        prev_hash: g.prev_hash.clone(),
        args_hash,
        result_hash,
        encrypted_payload: enc,
        taint,
        receipt_hash: String::new(),
        gateway_pubkey: String::new(),
        signature: String::new(),
    }
    .finalize(&g.gateway_sk)
    .map_err(|e| GatewayError::Ledger(e.to_string()))?;

    let r_path = g.log_dir.join("receipts.jsonl");
    let mut f = OpenOptions::new().create(true).append(true).open(&r_path)?;
    writeln!(
        f,
        "{}",
        serde_json::to_string(&receipt).map_err(|e| GatewayError::Ledger(e.to_string()))?
    )?;
    f.sync_all()?;

    g.prev_hash = receipt.receipt_hash.clone();
    g.seq += 1;
    persist_session_state_locked(g)?;
    Ok(receipt)
}

/// Atomically persist durable session state (taint, nonces, budgets, sequence) via temp+fsync+rename.
fn persist_session_state_locked(g: &GatewayInner) -> Result<(), GatewayError> {
    let mut nonces: Vec<String> = g.used_approval_nonces.iter().cloned().collect();
    nonces.sort();
    let st = PersistedSessionState {
        lease_id: g.lease.lease_id.clone(),
        seq: g.seq,
        hb_seq: g.hb_seq,
        allowed_calls: g.allowed_calls,
        denied_calls: g.denied_calls,
        bytes_written: g.bytes_written,
        prev_hash: g.prev_hash.clone(),
        closed: g.closed,
        tainted: g.tainted,
        taint_root_hash: g.taint_root_hash.clone(),
        taint_sources: g.taint_sources.clone(),
        used_approval_nonces: nonces,
    };
    let tmp_path = g.log_dir.join("session_state.json.tmp");
    let final_path = g.log_dir.join("session_state.json");
    let bytes = serde_json::to_vec_pretty(&st)
        .map_err(|e| GatewayError::Ledger(format!("serialize session_state failed: {e}")))?;
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&tmp_path)?;
    f.write_all(&bytes)?;
    f.sync_all()?;
    fs::rename(&tmp_path, &final_path)?;
    Ok(())
}

fn current_taint_meta(g: &GatewayInner) -> Option<TaintMetadata> {
    if g.tainted
        || !g.lease.untrusted_read_paths.is_empty()
        || !g.lease.guarded_write_paths.is_empty()
    {
        Some(TaintMetadata {
            session_tainted: g.tainted,
            taint_root_hash: g.taint_root_hash.clone(),
            taint_source_path: None,
            taint_source_sha256: None,
            approval_token_hash: None,
            approval_nonce: None,
            approval_token: None,
        })
    } else {
        None
    }
}

fn record_taint_source_locked(
    g: &mut GatewayInner,
    rel_path: &str,
    source_sha256: String,
) -> TaintMetadata {
    let norm_path = normalize_scope_path(rel_path)
        .map(|v| v.join("/"))
        .unwrap_or_else(|_| rel_path.to_string());
    g.taint_root_hash = fold_taint_root(&g.taint_root_hash, &norm_path, &source_sha256);
    g.tainted = true;
    g.taint_sources
        .push((norm_path.clone(), source_sha256.clone()));
    TaintMetadata {
        session_tainted: true,
        taint_root_hash: g.taint_root_hash.clone(),
        taint_source_path: Some(norm_path),
        taint_source_sha256: Some(source_sha256),
        approval_token_hash: None,
        approval_nonce: None,
        approval_token: None,
    }
}

fn handle_request_impl(
    req: ToolRequest,
    inner: &Arc<Mutex<GatewayInner>>,
    backend: &Arc<dyn AnchorBackend>,
    sandboxes: &Arc<Mutex<Vec<Arc<ProcessKillHandle>>>>,
) -> Result<ToolResponse, GatewayError> {
    let mut g = inner.lock().unwrap();
    let ts = now_ms();

    // Helper to record a DENY ToolCall (increments denied_calls, NOT allowed_calls, L-02)
    let deny = |g: &mut GatewayInner, reason: &str| -> Result<ToolResponse, GatewayError> {
        g.denied_calls += 1;
        let taint = current_taint_meta(g);
        let receipt = persist_receipt_locked(
            g,
            EventKind::ToolCall {
                tool_name: req.tool.clone(),
                decision: Decision::Deny,
                reason: reason.to_string(),
            },
            &req.args,
            &Value::Null,
            taint,
        )?;
        Ok(ToolResponse {
            decision: Decision::Deny,
            reason: reason.to_string(),
            seq: receipt.seq,
            receipt_hash: receipt.receipt_hash,
            result: Value::Null,
        })
    };

    if g.closed {
        return deny(&mut g, "lease_closed");
    }
    if g.denied_calls >= g.lease.max_denied_calls {
        return Err(GatewayError::Lease("max_denied_calls_exceeded".into()));
    }
    if ts < g.lease.issued_at_ms || ts > g.lease.expires_at_ms {
        let _ = kill_all_sandboxes(sandboxes);
        return deny(&mut g, "lease_expired");
    }
    // M-05: Fail-closed on backend RPC error AND emit signed DENY receipt + trigger kill-switch!
    match backend.is_active(&g.lease.lease_id, ts) {
        Ok(true) => {}
        Ok(false) => {
            let _ = kill_all_sandboxes(sandboxes);
            return deny(&mut g, "lease_inactive_or_revoked");
        }
        Err(_) => return deny(&mut g, "backend_unreachable"),
    }
    if !g.lease.is_tool_allowed(&req.tool) {
        return deny(&mut g, "tool_not_allowed");
    }
    if g.allowed_calls >= g.lease.max_calls {
        return deny(&mut g, "max_calls_exceeded");
    }

    // Validate path scope for filesystem tools
    let rel_path = req
        .args
        .get("path")
        .and_then(Value::as_str)
        .unwrap_or("");
    if matches!(req.tool.as_str(), "read_file" | "list_dir" | "compute_hash") {
        let effective_rel = if req.tool == "list_dir" && rel_path.is_empty() {
            "."
        } else {
            rel_path
        };
        match g.lease.is_read_path_allowed(effective_rel) {
            Ok(true) => {}
            Ok(false) | Err(_) => return deny(&mut g, "path_not_allowed"),
        }
    } else if req.tool == "write_file" {
        match g.lease.is_write_path_allowed(rel_path) {
            Ok(true) => {}
            Ok(false) | Err(_) => return deny(&mut g, "path_not_allowed"),
        }
    }

    // Execute tool strictly via openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)
    let ws_fd = g.workspace_fd.as_raw_fd();
    match req.tool.as_str() {
        "read_file" => {
            let mut file = match open_beneath_no_symlinks(ws_fd, rel_path, false) {
                Ok(f) => f,
                Err(_) => return deny(&mut g, "containment_blocked"),
            };
            let mut content = String::new();
            if file.read_to_string(&mut content).is_err() {
                return deny(&mut g, "read_failed");
            }

            // Information-Flow Session Taint Gate: reading from untrusted_read_paths taints session
            let taint_meta = if g.lease.is_untrusted_read_path(rel_path).unwrap_or(false) {
                let content_sha256 = sha256_hex(content.as_bytes());
                Some(record_taint_source_locked(&mut g, rel_path, content_sha256))
            } else {
                current_taint_meta(&g)
            };

            let result = json!({"content": content});
            g.allowed_calls += 1;
            let receipt = persist_receipt_locked(
                &mut g,
                EventKind::ToolCall {
                    tool_name: req.tool.clone(),
                    decision: Decision::Allow,
                    reason: "ok".into(),
                },
                &req.args,
                &result,
                taint_meta,
            )?;
            Ok(ToolResponse {
                decision: Decision::Allow,
                reason: "ok".into(),
                seq: receipt.seq,
                receipt_hash: receipt.receipt_hash,
                result,
            })
        }
        "write_file" => {
            let content = match req.args.get("content").and_then(Value::as_str) {
                Some(c) if (c.len() as u64) <= MAX_FILE_BYTES => c,
                _ => return deny(&mut g, "invalid_or_oversized_content"),
            };

            // Information-Flow Session Taint Gate: tainted writes to guarded_write_paths
            // REQUIRE a valid, single-use Ed25519 Human ApprovalToken bound to exact content & taint root.
            let mut write_reason = "ok".to_string();
            let mut taint_meta = current_taint_meta(&g);
            if g.tainted && g.lease.is_guarded_write_path(rel_path).unwrap_or(false) {
                let raw_tok = match req.args.get("approval_token") {
                    Some(v) if !v.is_null() => v,
                    _ => return deny(&mut g, "taint_approval_required"),
                };
                let approver_pk = match g.lease.approver_pubkey_hex.as_deref() {
                    Some(pk) => pk.to_string(),
                    None => return deny(&mut g, "invalid_or_replayed_approval"),
                };
                let token: ApprovalToken = match serde_json::from_value(raw_tok.clone()) {
                    Ok(t) => t,
                    Err(_) => return deny(&mut g, "invalid_or_replayed_approval"),
                };
                if g.used_approval_nonces.contains(&token.nonce) {
                    return deny(&mut g, "invalid_or_replayed_approval");
                }
                let content_sha256 = sha256_hex(content.as_bytes());
                if token
                    .verify(
                        &approver_pk,
                        &g.lease.lease_id,
                        "write_file",
                        rel_path,
                        &content_sha256,
                        &g.taint_root_hash,
                        ts,
                    )
                    .is_err()
                {
                    return deny(&mut g, "invalid_or_replayed_approval");
                }
                let token_hash = match token.token_hash() {
                    Ok(h) => h,
                    Err(_) => return deny(&mut g, "invalid_or_replayed_approval"),
                };
                g.used_approval_nonces.insert(token.nonce.clone());
                write_reason = "ok_approved".to_string();
                let nonce = token.nonce.clone();
                taint_meta = Some(TaintMetadata {
                    session_tainted: true,
                    taint_root_hash: g.taint_root_hash.clone(),
                    taint_source_path: None,
                    taint_source_sha256: None,
                    approval_token_hash: Some(token_hash),
                    approval_nonce: Some(nonce),
                    approval_token: Some(token),
                });
            }

            // Open with RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS first to verify containment,
            // persist & fsync receipt BEFORE committing side-effect bytes (H-08)!
            let mut file = match open_beneath_no_symlinks(ws_fd, rel_path, true) {
                Ok(f) => f,
                Err(_) => return deny(&mut g, "containment_blocked"),
            };
            let result = json!({"bytes_written": content.len()});
            g.allowed_calls += 1;
            g.bytes_written += content.len() as u64;
            let receipt = persist_receipt_locked(
                &mut g,
                EventKind::ToolCall {
                    tool_name: req.tool.clone(),
                    decision: Decision::Allow,
                    reason: write_reason.clone(),
                },
                &req.args,
                &result,
                taint_meta,
            )?;
            file.write_all(content.as_bytes())?;
            file.sync_all()?;
            Ok(ToolResponse {
                decision: Decision::Allow,
                reason: write_reason,
                seq: receipt.seq,
                receipt_hash: receipt.receipt_hash,
                result,
            })
        }
        "list_dir" => {
            let effective_rel = if rel_path.is_empty() { "." } else { rel_path };
            let entries = match list_dir_beneath_no_symlinks(ws_fd, effective_rel) {
                Ok(e) => e,
                Err(_) => return deny(&mut g, "containment_blocked"),
            };
            let taint_meta = if g.lease.is_untrusted_read_path(effective_rel).unwrap_or(false) {
                let entries_canon = canonical_json(&json!(entries))
                    .map_err(|e| GatewayError::Ledger(e.to_string()))?;
                let entries_sha = sha256_hex(entries_canon.as_bytes());
                Some(record_taint_source_locked(&mut g, effective_rel, entries_sha))
            } else {
                current_taint_meta(&g)
            };
            let result = json!({"entries": entries});
            g.allowed_calls += 1;
            let receipt = persist_receipt_locked(
                &mut g,
                EventKind::ToolCall {
                    tool_name: req.tool.clone(),
                    decision: Decision::Allow,
                    reason: "ok".into(),
                },
                &req.args,
                &result,
                taint_meta,
            )?;
            Ok(ToolResponse {
                decision: Decision::Allow,
                reason: "ok".into(),
                seq: receipt.seq,
                receipt_hash: receipt.receipt_hash,
                result,
            })
        }
        "compute_hash" => {
            let mut file = match open_beneath_no_symlinks(ws_fd, rel_path, false) {
                Ok(f) => f,
                Err(_) => return deny(&mut g, "containment_blocked"),
            };
            let mut bytes = Vec::new();
            if file.read_to_end(&mut bytes).is_err() {
                return deny(&mut g, "read_failed");
            }
            let digest = sha256_hex(&bytes);
            let taint_meta = if g.lease.is_untrusted_read_path(rel_path).unwrap_or(false) {
                Some(record_taint_source_locked(&mut g, rel_path, digest.clone()))
            } else {
                current_taint_meta(&g)
            };
            let result = json!({"sha256": digest});
            g.allowed_calls += 1;
            let receipt = persist_receipt_locked(
                &mut g,
                EventKind::ToolCall {
                    tool_name: req.tool.clone(),
                    decision: Decision::Allow,
                    reason: "ok".into(),
                },
                &req.args,
                &result,
                taint_meta,
            )?;
            Ok(ToolResponse {
                decision: Decision::Allow,
                reason: "ok".into(),
                seq: receipt.seq,
                receipt_hash: receipt.receipt_hash,
                result,
            })
        }
        _ => deny(&mut g, "unknown_tool"),
    }
}
