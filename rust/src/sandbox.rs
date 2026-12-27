//! Hardened Bubblewrap (bwrap) sandbox launcher, Linux seccomp-bpf syscall filter,
//! Atomic Process-Tree Kill-Switch (cgroups v2 + killpg), Landlock kernel probe,
//! symlink-rejecting template hashing/copying (H-02), and stateless Cron Runner.

use std::fs;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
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

// Linux BPF & Seccomp constants (architecture-verified, zero external crate dependencies)
const BPF_LD_W_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
const BPF_JMP_JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
const BPF_JMP_JSET_K: u16 = 0x45; // BPF_JMP | BPF_JSET | BPF_K
const BPF_RET_K: u16 = 0x06; // BPF_RET | BPF_K

const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

const OFFSET_NR: u32 = 0; // offsetof(struct seccomp_data, nr)
const OFFSET_ARCH: u32 = 4; // offsetof(struct seccomp_data, arch)
const OFFSET_ARG0_LO: u32 = 16; // offsetof(struct seccomp_data, args[0]) on little-endian

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH_CURRENT: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH_CURRENT: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64

// Namespace-escalation clone flags blocked inside the sandbox
const CLONE_NS_ESCALATION_FLAGS: u32 = (libc::CLONE_NEWNS
    | libc::CLONE_NEWCGROUP
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET) as u32;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[derive(Debug, Clone, Copy)]
enum JumpTarget {
    Next,
    Skip(u8),
    Allow,
    Eperm,
    Enosys,
    Kill,
}

#[derive(Debug, Clone, Copy)]
enum BpfOp {
    LoadAbs(u32),
    Jeq { k: u32, jt: JumpTarget, jf: JumpTarget },
    Jset { k: u32, jt: JumpTarget, jf: JumpTarget },
}

/// Generate a raw Linux seccomp-bpf program (`struct sock_filter[]` in native endianness)
/// suitable for `bwrap --seccomp <fd>`.
///
/// Enforces:
/// 1. Architecture validation (`AUDIT_ARCH_X86_64` / `AUDIT_ARCH_AARCH64`; mismatch -> KILL_PROCESS).
/// 2. Unconditional `EPERM` denylist on high-risk kernel escape & persistence syscalls:
///    `ptrace`, `bpf`, `io_uring_{setup,enter,register}`, `userfaultfd`, `mount`, `umount2`,
///    `kexec_{load,file_load}`, `{init,finit,delete}_module`, `process_vm_{readv,writev}`,
///    `unshare`, `setns`, `keyctl`, `add_key`, `request_key`, `perf_event_open`.
/// 3. `clone3` -> `ENOSYS` (clean glibc fallback to `clone`) + `clone` namespace-escalation
///    flags (`CLONE_NEW*`) -> `EPERM`.
/// 4. Optional `socket(AF_INET | AF_INET6)` -> `EPERM` while keeping `AF_UNIX` open for UDS.
pub fn build_seccomp_bpf_filter(block_inet_sockets: bool) -> Vec<u8> {
    let mut ops: Vec<BpfOp> = Vec::with_capacity(48);

    // 1. Verify syscall ABI architecture
    ops.push(BpfOp::LoadAbs(OFFSET_ARCH));
    ops.push(BpfOp::Jeq {
        k: AUDIT_ARCH_CURRENT,
        jt: JumpTarget::Next,
        jf: JumpTarget::Kill,
    });

    // 2. Load syscall number
    ops.push(BpfOp::LoadAbs(OFFSET_NR));

    // 3. High-risk escape & persistence syscalls -> EPERM
    let blocked_syscalls: &[libc::c_long] = &[
        libc::SYS_ptrace,
        libc::SYS_bpf,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_userfaultfd,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_kexec_load,
        libc::SYS_kexec_file_load,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_perf_event_open,
    ];
    for &nr in blocked_syscalls {
        ops.push(BpfOp::Jeq {
            k: nr as u32,
            jt: JumpTarget::Eperm,
            jf: JumpTarget::Next,
        });
    }

    // 4. clone3 -> ENOSYS (so glibc pthread_create cleanly falls back to clone)
    ops.push(BpfOp::Jeq {
        k: libc::SYS_clone3 as u32,
        jt: JumpTarget::Enosys,
        jf: JumpTarget::Next,
    });

    // 5. clone with namespace-escalation flags -> EPERM
    ops.push(BpfOp::Jeq {
        k: libc::SYS_clone as u32,
        jt: JumpTarget::Next,
        jf: JumpTarget::Skip(2),
    });
    ops.push(BpfOp::LoadAbs(OFFSET_ARG0_LO));
    ops.push(BpfOp::Jset {
        k: CLONE_NS_ESCALATION_FLAGS,
        jt: JumpTarget::Eperm,
        jf: JumpTarget::Allow,
    });

    // 6. socket(AF_INET / AF_INET6) -> EPERM (AF_UNIX remains allowed for Witness Gateway UDS)
    if block_inet_sockets {
        ops.push(BpfOp::Jeq {
            k: libc::SYS_socket as u32,
            jt: JumpTarget::Next,
            jf: JumpTarget::Skip(3),
        });
        ops.push(BpfOp::LoadAbs(OFFSET_ARG0_LO));
        ops.push(BpfOp::Jeq {
            k: libc::AF_INET as u32,
            jt: JumpTarget::Eperm,
            jf: JumpTarget::Next,
        });
        ops.push(BpfOp::Jeq {
            k: libc::AF_INET6 as u32,
            jt: JumpTarget::Eperm,
            jf: JumpTarget::Allow,
        });
    }

    // Terminal RET instructions placed immediately after ops
    let n = ops.len();
    let idx_allow = n;
    let idx_eperm = n + 1;
    let idx_enosys = n + 2;
    let idx_kill = n + 3;

    let resolve = |cur_idx: usize, target: JumpTarget| -> u8 {
        let dest = match target {
            JumpTarget::Next => cur_idx + 1,
            JumpTarget::Skip(k) => cur_idx + 1 + (k as usize),
            JumpTarget::Allow => idx_allow,
            JumpTarget::Eperm => idx_eperm,
            JumpTarget::Enosys => idx_enosys,
            JumpTarget::Kill => idx_kill,
        };
        let rel = dest
            .checked_sub(cur_idx + 1)
            .expect("BPF jump must be forward");
        u8::try_from(rel).expect("BPF jump offset exceeds u8")
    };

    let mut prog: Vec<SockFilter> = Vec::with_capacity(n + 4);
    for (i, op) in ops.iter().enumerate() {
        match *op {
            BpfOp::LoadAbs(off) => prog.push(SockFilter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: off,
            }),
            BpfOp::Jeq { k, jt, jf } => prog.push(SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: resolve(i, jt),
                jf: resolve(i, jf),
                k,
            }),
            BpfOp::Jset { k, jt, jf } => prog.push(SockFilter {
                code: BPF_JMP_JSET_K,
                jt: resolve(i, jt),
                jf: resolve(i, jf),
                k,
            }),
        }
    }

    prog.push(SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    prog.push(SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO | (libc::EPERM as u32),
    });
    prog.push(SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO | (libc::ENOSYS as u32),
    });
    prog.push(SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS,
    });

    // Serialize SockFilter array in native endianness for bwrap --seccomp <fd>
    let mut bytes = Vec::with_capacity(prog.len() * std::mem::size_of::<SockFilter>());
    for insn in &prog {
        bytes.extend_from_slice(&insn.code.to_ne_bytes());
        bytes.push(insn.jt);
        bytes.push(insn.jf);
        bytes.extend_from_slice(&insn.k.to_ne_bytes());
    }
    bytes
}

/// Create a pipe containing the serialized seccomp-bpf program with FD_CLOEXEC cleared
/// on the read end so bwrap can inherit it via `--seccomp <fd>`.
fn create_seccomp_pipe(bpf_bytes: &[u8]) -> Result<OwnedFd, SandboxError> {
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(SandboxError::Io(std::io::Error::last_os_error()));
    }
    let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let mut write_file = unsafe { fs::File::from_raw_fd(fds[1]) };

    // Ensure read_fd is inheritable across execve for bwrap --seccomp <fd>
    if unsafe { libc::fcntl(read_fd.as_raw_fd(), libc::F_SETFD, 0) } != 0 {
        return Err(SandboxError::Io(std::io::Error::last_os_error()));
    }

    write_file.write_all(bpf_bytes)?;
    drop(write_file);
    Ok(read_fd)
}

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
    pub enable_seccomp: bool,
    pub block_inet_sockets: bool,
}

impl SandboxConfig {
    pub fn hardened(workspace_dir: PathBuf, socket_path: PathBuf) -> Self {
        Self {
            workspace_dir,
            socket_path,
            workspace_mode: WorkspaceMountMode::None,
            tmpfs_size_bytes: 64 * 1024 * 1024,
            timeout: Duration::from_secs(30),
            enable_seccomp: true,
            block_inet_sockets: true,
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

/// Report returned when the Atomic Process-Tree Kill-Switch fires.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KillSwitchReport {
    pub pgid: i32,
    pub used_cgroup_kill: bool,
    pub elapsed_us: u64,
}

/// Thread-safe handle registered with WitnessGateway so revocation or liveness expiry
/// can atomically terminate the sandboxed agent and every spawned descendant process.
pub struct ProcessKillHandle {
    pgid: libc::pid_t,
    cgroup_dir: Option<PathBuf>,
    killed: AtomicBool,
}

impl ProcessKillHandle {
    pub fn pgid(&self) -> libc::pid_t {
        self.pgid
    }

    pub fn is_killed(&self) -> bool {
        self.killed.load(Ordering::SeqCst)
    }

    /// Atomically terminate the entire sandbox process tree:
    /// 1. If a delegated cgroup v2 directory is attached, write `1` to `cgroup.kill`.
    /// 2. Send `SIGKILL` to the entire process group (`killpg(pgid, SIGKILL)`), which
    ///    kills the bwrap PID-1 namespace init and causes the Linux kernel to SIGKILL
    ///    every child and background grandchild inside the sandbox namespace.
    pub fn kill_now(&self) -> KillSwitchReport {
        let t0 = Instant::now();
        self.killed.store(true, Ordering::SeqCst);

        let mut used_cgroup_kill = false;
        if let Some(ref dir) = self.cgroup_dir {
            if fs::write(dir.join("cgroup.kill"), b"1").is_ok() {
                used_cgroup_kill = true;
            }
        }
        if self.pgid > 0 {
            unsafe {
                libc::killpg(self.pgid, libc::SIGKILL);
                libc::kill(self.pgid, libc::SIGKILL);
            }
        }
        KillSwitchReport {
            pgid: self.pgid,
            used_cgroup_kill,
            elapsed_us: t0.elapsed().as_micros() as u64,
        }
    }
}

/// RAII guard owning a live hardened bwrap sandbox child process, its dedicated process group,
/// and optional per-lease cgroup v2 delegation.
pub struct SandboxProcessGuard {
    child: Child,
    handle: Arc<ProcessKillHandle>,
}

impl SandboxProcessGuard {
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn pgid(&self) -> libc::pid_t {
        self.handle.pgid()
    }

    pub fn kill_handle(&self) -> Arc<ProcessKillHandle> {
        Arc::clone(&self.handle)
    }

    pub fn kill_tree(&mut self) -> KillSwitchReport {
        let report = self.handle.kill_now();
        let _ = self.child.wait();
        if let Some(ref dir) = self.handle.cgroup_dir {
            let _ = fs::remove_dir(dir);
        }
        report
    }

    pub fn wait_with_output(self) -> Result<std::process::Output, SandboxError> {
        let cgroup_dir = self.handle.cgroup_dir.clone();
        // Prevent Drop from killing a normally awaited process by disarming after wait
        let mut this = std::mem::ManuallyDrop::new(self);
        // Take ownership of child safely via ptr::read after disarmed ManuallyDrop
        let child = unsafe { std::ptr::read(&this.child) };
        let handle = unsafe { std::ptr::read(&this.handle) };
        let out = child.wait_with_output()?;
        handle.killed.store(true, Ordering::SeqCst);
        if let Some(ref dir) = cgroup_dir {
            let _ = fs::remove_dir(dir);
        }
        let _ = &mut this;
        Ok(out)
    }
}

impl Drop for SandboxProcessGuard {
    fn drop(&mut self) {
        if !self.handle.is_killed() {
            let _ = self.handle.kill_now();
        }
        let _ = self.child.wait();
        if let Some(ref dir) = self.handle.cgroup_dir {
            let _ = fs::remove_dir(dir);
        }
    }
}

/// Best-effort cgroup v2 per-lease sub-cgroup creation when delegation is writable.
fn try_attach_cgroup_v2(pid: u32) -> Option<PathBuf> {
    let self_cg = fs::read_to_string("/proc/self/cgroup").ok()?;
    let rel_path = self_cg
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .unwrap_or("/")
        .trim_start_matches('/');
    let base = if rel_path.is_empty() {
        PathBuf::from("/sys/fs/cgroup")
    } else {
        PathBuf::from("/sys/fs/cgroup").join(rel_path)
    };
    let candidate = base.join(format!("wl-lease-{pid}-{}", now_ms()));
    if fs::create_dir(&candidate).is_err() {
        return None;
    }
    if fs::write(candidate.join("cgroup.procs"), format!("{pid}\n")).is_err() {
        let _ = fs::remove_dir(&candidate);
        return None;
    }
    Some(candidate)
}

/// Build hardened bwrap command (H-01, C-01, and v1.5 seccomp-bpf):
/// - --unshare-all (no network, new IPC/PID/UTS/mount/user namespaces)
/// - --die-with-parent
/// - --new-session (blocks TIOCSTI terminal injection)
/// - --cap-drop ALL
/// - --clearenv
/// - --seccomp <fd> (when seccomp_fd is provided)
/// - --size <bytes> --tmpfs /tmp
/// - --ro-bind <socket_file> /run/witness/gateway.sock (single socket file RO: cannot unlink/replace)
pub fn build_bwrap_args_with_seccomp(
    cfg: &SandboxConfig,
    agent_cmd: &[String],
    seccomp_fd: Option<RawFd>,
) -> Vec<String> {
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

    if let Some(fd) = seccomp_fd {
        args.push("--seccomp".into());
        args.push(fd.to_string());
    }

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

pub fn build_bwrap_args(cfg: &SandboxConfig, agent_cmd: &[String]) -> Vec<String> {
    build_bwrap_args_with_seccomp(cfg, agent_cmd, None)
}

/// Spawn a hardened bwrap sandbox in its own process group (and cgroup v2 when delegated),
/// with Linux seccomp-bpf loaded via `--seccomp <fd>` when enabled.
pub fn spawn_in_sandbox(
    cfg: &SandboxConfig,
    agent_cmd: &[String],
) -> Result<SandboxProcessGuard, SandboxError> {
    let seccomp_pipe = if cfg.enable_seccomp {
        let bpf = build_seccomp_bpf_filter(cfg.block_inet_sockets);
        Some(create_seccomp_pipe(&bpf)?)
    } else {
        None
    };
    let seccomp_fd = seccomp_pipe.as_ref().map(|f| f.as_raw_fd());
    let args = build_bwrap_args_with_seccomp(cfg, agent_cmd, seccomp_fd);

    let mut cmd = Command::new("bwrap");
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // Place bwrap in its own process group so killpg(pgid, SIGKILL) atomically kills
    // bwrap's PID-1 namespace init and every descendant process inside the sandbox.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let child = cmd.spawn()?;
    // Parent closes its copy of the seccomp pipe read-end immediately after spawn
    drop(seccomp_pipe);

    let pid = child.id();
    let pgid = pid as libc::pid_t;
    let cgroup_dir = try_attach_cgroup_v2(pid);

    let handle = Arc::new(ProcessKillHandle {
        pgid,
        cgroup_dir,
        killed: AtomicBool::new(false),
    });

    Ok(SandboxProcessGuard { child, handle })
}

pub fn run_in_sandbox(
    cfg: &SandboxConfig,
    agent_cmd: &[String],
) -> Result<SandboxResult, SandboxError> {
    let t0 = Instant::now();
    let guard = spawn_in_sandbox(cfg, agent_cmd)?;
    let output = guard.wait_with_output()?;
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
/// dedicated Rust Witness Gateway, hardened bwrap+seccomp run, close receipt, and instant teardown.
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
