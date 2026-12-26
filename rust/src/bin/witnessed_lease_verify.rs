//! CLI binary for Independent Verifier (exit codes: 0=PASS, 2=TAMPERED, 3=GAP, 4=INVALID_LEASE).

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use witnessed_lease_core::backends::{AnchorBackend, EvmLeaseRegistryBackend, LocalWormBackend};
use witnessed_lease_core::crypto::KeyStore;
use witnessed_lease_core::lease::TaskLease;
use witnessed_lease_core::ledger::{Heartbeat, Receipt};
use witnessed_lease_core::verifier::{verify_run, Verdict, VerifyParams};
use witnessed_lease_core::watchdog::load_jsonl;

#[derive(Parser, Debug)]
#[command(name = "witnessed-lease-verify", about = "Independent Verifier for Witnessed Lease")]
struct Args {
    #[arg(long)]
    ledger_dir: PathBuf,
    #[arg(long)]
    trusted_issuer_pubkey: String,
    #[arg(long)]
    gateway_pubkey: String,
    #[arg(long, default_value_t = false)]
    require_close_receipt: bool,
    #[arg(long, default_value = "worm")]
    backend: String,
    #[arg(long)]
    evm_rpc_url: Option<String>,
    #[arg(long)]
    evm_contract: Option<String>,
    #[arg(long, default_value = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266")]
    evm_sender: String,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let lease: TaskLease = match fs::read_to_string(args.ledger_dir.join("lease.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
    {
        Some(l) => l,
        None => {
            eprintln!("failed to load lease.json");
            return ExitCode::from(4);
        }
    };
    let receipts: Vec<Receipt> =
        load_jsonl(&args.ledger_dir.join("receipts.jsonl")).unwrap_or_default();
    let heartbeats: Vec<Heartbeat> =
        load_jsonl(&args.ledger_dir.join("heartbeats.jsonl")).unwrap_or_default();
    let keystore = KeyStore::open(args.ledger_dir.join("keystore.json")).ok();

    let backend: Box<dyn AnchorBackend> = match args.backend.as_str() {
        "evm" => {
            let Some(rpc) = args.evm_rpc_url.as_deref() else {
                eprintln!("--evm-rpc-url required for --backend evm");
                return ExitCode::from(2);
            };
            let Some(contract) = args.evm_contract.as_deref() else {
                eprintln!("--evm-contract required for --backend evm");
                return ExitCode::from(2);
            };
            Box::new(EvmLeaseRegistryBackend::attach(rpc, contract, &args.evm_sender))
        }
        _ => match LocalWormBackend::new(args.ledger_dir.join("backend")) {
            Ok(b) => {
                let _ = b.register_lease(&lease, lease.issued_at_ms);
                Box::new(b)
            }
            Err(e) => {
                eprintln!("backend open failed: {e}");
                return ExitCode::from(2);
            }
        },
    };

    let report = verify_run(VerifyParams {
        lease: &lease,
        trusted_issuer_pubkeys: &[args.trusted_issuer_pubkey],
        gateway_pubkey: &args.gateway_pubkey,
        trusted_log_pubkeys: &[],
        receipts: &receipts,
        heartbeats: &heartbeats,
        backend: backend.as_ref(),
        keystore: keystore.as_ref(),
        erasure_records: &[],
        require_close_receipt: args.require_close_receipt,
        evaluation_time_ms: None,
    });

    println!(
        "{}",
        serde_json::to_string_pretty(&report).unwrap_or_default()
    );
    match report.verdict {
        Verdict::Pass => ExitCode::SUCCESS,
        Verdict::Tampered => ExitCode::from(2),
        Verdict::Gap => ExitCode::from(3),
        Verdict::InvalidLease => ExitCode::from(4),
    }
}
