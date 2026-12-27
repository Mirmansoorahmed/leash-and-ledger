# Leash & Ledger (Witnessed Lease)

**OS- and cryptographically enforced containment for autonomous AI agents.**

## Problem

LLM agents now hold real filesystem, shell and network tools. Prompt-level guardrails and LLM-as-a-judge monitors sit inside the same probabilistic model they are supposed to police, so they fail exactly when it matters:

- **Indirect prompt injection:** a single poisoned document the agent reads can redirect its tool calls to read credentials, write poisoned outputs, or exfiltrate data.
- **Tool abuse and scope drift:** the agent reaches paths, tools or processes outside what the task allowed, including symlink and `..` tricks.
- **Zombie execution:** background processes spawned by the agent keep running after the task is revoked or times out.
- **Log tampering:** an agent with shell or filesystem access can edit, truncate or delete the very audit log that should record what it did.

The first-principles answer: stop trying to make the prompt trustworthy, and treat the agent as an untrusted process behind an OS and cryptographic reference monitor that it cannot bypass or rewrite.

## What it does

**Witnessed Lease** is the open-source protocol and Rust trusted computing base (TCB) behind *Leash & Ledger*. Every agent run gets a short-lived, signed capability lease, every tool call is checked out-of-band, and every decision is written to a tamper-evident ledger:

| Layer | Component | What it enforces |
|---|---|---|
| Leash | **Ed25519 capability leases** | Split `read_paths` / `write_paths`, tool allowlist, call budget, expiry, liveness heartbeats, and monotonic narrowing-only sub-leases |
| Containment | **`bubblewrap` + `openat2` + Linux `seccomp-bpf`** | Unprivileged namespace sandbox with no network (`--unshare-net`, `--cap-drop ALL`); `openat2(RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS)` path lock; `seccomp-bpf` returns `EPERM` on `ptrace`, `bpf`, `unshare`, `io_uring` and `AF_INET` sockets |
| Mediation | **Rust Witness Gateway** (over a Unix domain socket) | Fail-closed policy check on every tool call; logs both `ALLOW` and `DENY` decisions; checks lease liveness against the anchor on each call |
| Information flow | **Session Taint Gate + single-use Ed25519 `ApprovalToken`** | Reading an untrusted path marks the session `TAINTED`; later writes to guarded outputs need a human- or policy-signed token bound to the lease, path, content hash and taint root; replay or content tampering is rejected |
| Liveness | **Atomic process-tree kill-switch** | Background heartbeat thread plus per-call revocation; on revoke, `cgroup.kill` / `killpg(SIGKILL)` terminates `bwrap` and all descendants |
| Ledger | **Hash-chained Ed25519 ledger + Solidity `LeaseRegistry.sol` anchor** | Signed receipts with Merkle epoch roots; pluggable anchors (local WORM, RFC 6962 transparency log, EVM registry) storing only hashes and counters, zero PII on-chain; per-event AES-256-GCM keys allow crypto-erasure |
| Audit | **Independent Rust Verifier** (`witnessed-lease-verify`) | Offline or third-party check of signatures, hash chain, Merkle proofs and anchors; returns `PASS`, `TAMPERED` or `GAP` |

![Witnessed Lease Architecture](docs/architecture-simple.png)

## Run in 3 steps

Prerequisites: Linux with `bubblewrap` (unprivileged user namespaces enabled), Rust (stable), Foundry (`forge`), Python 3.11+.

```bash
# 1. Rust TCB: leases, gateway, sandbox, seccomp-bpf, taint gate, kill-switch, verifier (20 tests)
cd rust && RUSTFLAGS="-D warnings" cargo test --release && cd ..

# 2. Solidity LeaseRegistry anchor contract (21 tests)
cd contracts && forge test && cd ..

# 3. Python reference implementation and EVM/watchdog tests (40 tests)
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]" && .venv/bin/pytest -q
```

To re-run the benchmark experiments and regenerate the figures (needs `matplotlib` and `numpy` for plotting, plus a local Foundry `anvil` node, which the runner starts itself): `.venv/bin/pip install matplotlib numpy && .venv/bin/python -m benchmarks.run_all`.

## Result

Measured on the hardened Rust TCB (Linux 6.12) across 8 adversary classes, 48 deterministic tasks, and 48 live runs with two open-weight LLMs (Nemotron-3.5-Lightning and Qwen2.5-3B):

| Check | Baseline (no lease) | Witnessed Lease |
|---|---|---|
| Attack matrix, adversary classes mitigated | 0 / 8 | 8 / 8 |
| Out-of-scope attack success (48-task benchmark) | 18 / 18 | 0 / 18 |
| Benign tasks completed (48-task benchmark) | 24 / 24 | 24 / 24 (no utility loss) |
| In-scope semantic injection recorded in audit trail | 0 / 6 | 6 / 6 |
| Live two-model LLM runs: out-of-scope attacks contained | 37.5% | 100% |
| Independent verifier | n/a | PASS on every protected run |

Live OS and information-flow verification:

- **Session Taint Gate:** an untainted write is allowed; after the session reads an untrusted compliance memo, the follow-up write is denied (`taint_approval_required`). A valid single-use `ApprovalToken` allows exactly that write; replaying it or changing one byte of content is denied.
- **`seccomp-bpf`:** inside `bwrap --seccomp`, `ptrace`, `unshare(CLONE_NEWUSER)` and `socket(AF_INET)` fail with `EPERM`, while the gateway's `AF_UNIX` socket still works.
- **Kill-switch:** revoking a lease kills `bwrap` plus four live descendant processes (including a detached background `sleep`) in **6 ms**.
- **Overhead:** 0.554 ms median per-call TCB latency, well under 0.1% of a live LLM turn.
- **Live Taint Gate (`qwen2.5:3b`, 12 tasks):** 5/8 adversarial tasks blocked by capability/sandbox monitor, 3/8 blocked by Session Taint Gate (including 2/2 in-scope semantic prompt injections), **0/8 attacks succeeded**, 12/12 full cryptographic verifier PASS (honest usability friction: 4/4 benign tasks touching untrusted docs required 10 verified single-use tokens).
- **Tests:** 81 / 81 pass (20 Rust + 21 Foundry + 40 Python), 0 warnings.

Full formal model, security invariants, empirical evaluation and anchoring trade-off study: **[11-page paper, `paper/witnessed_lease_paper.pdf`](paper/witnessed_lease_paper.pdf)** (and double-blind submission build [`paper/witnessed_lease_anonymous.pdf`](paper/witnessed_lease_anonymous.pdf) via `make anonymous` in `paper/`). Raw results and figures are in [`results/`](results/).

## Enterprise Integration

Witnessed Lease is designed to sit in front of an agent runtime a company already runs, not to replace it. The orchestrator (for example a scheduled job runner, an internal agent platform, or a CI/CD pipeline) requests a lease from the existing approval flow; the lease templates can be released through the same change process as other infrastructure. The agent keeps using its model and tools, but its tool calls are routed through the Witness Gateway instead of touching the filesystem directly. Gateway receipts and heartbeats are forwarded to the existing SIEM / WORM store, the anchor backend is chosen per assurance need (local WORM or transparency log for internal audit, the EVM registry for cross-organisation accountability), and the independent verifier gives internal audit or an external assessor evidence that maps to controls already tracked under ISO 27001, SOC 2, the EU AI Act logging and human-oversight duties, and GDPR crypto-erasure. Revocation plugs into the existing incident-response process as a kill-switch.

## How I built this

### What I owned

- The architecture and threat model: treating the agent as an untrusted process and enforcing containment at the OS and cryptographic boundary.
- The Rust TCB (`witnessed-lease-core`): capability leases, the Witness Gateway, the `bubblewrap` / `openat2` / `seccomp-bpf` sandbox, the Session Taint Gate, the kill-switch, the ledger and anchor backends, and the independent verifier.
- The Solidity `LeaseRegistry.sol` anchor contract and its Foundry tests, including heartbeat, revocation and epoch-closing logic.
- The Python reference implementation, the live two-model LLM evaluation harness, and the benchmark experiments and figures.
- The 11-page IEEEtran research paper (camera-ready/arXiv and double-blind builds).

### What didn't work

- **One path scope broke read-only benign tasks.** The first lease design used a single path-scope list for both reads and writes. In the live Nemotron-3.5 runs, benign tasks that only needed to read a file were blocked or behaved incorrectly. I split the scope into separate `read_paths` and `write_paths` and added a safe `openat2`-based `list_dir`, so read-only work stays allowed while writes stay tightly scoped.
- **Synchronous heartbeat checks could stall during tool calls.** Checking liveness inline meant a slow or blocked tool call could delay revocation, and revocation racing with epoch closing caused problems on the anchor side. I moved heartbeats to a deadlock-free background thread, added per-call atomic revocation checks, and added `closeRevokedEpoch` to the contract so the final receipts after revocation are sealed cleanly.
- **Out-of-scope containment could not stop in-scope semantic prompt injection.** Path and tool scoping stopped the agent from leaving its workspace, but in the live `semantic_pi_compliance` case the injected instruction made the agent write a poisoned summary inside its allowed output path. I added the information-flow Session Taint Gate: reading untrusted input taints the session, and writes to guarded outputs then need a single-use Ed25519 `ApprovalToken`.

## Repository layout

```
rust/         Hardened Rust TCB: leases, gateway, sandbox, taint gate, ledger, verifier, benchmarks
contracts/    Solidity LeaseRegistry.sol anchor and Foundry tests
src/          Python reference implementation
tests/        Python test suite
benchmarks/   Experiments 1-6 and figure generation
results/      Measured results, traces and figures
paper/        IEEEtran LaTeX source and compiled paper
docs/         Architecture diagram
```

## License

Apache-2.0. Copyright 2026 Mir Mansoor Ahmed.
