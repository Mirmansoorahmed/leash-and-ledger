//! CLI binary for running the hardened Rust Witness Gateway over a Unix Domain Socket.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use ed25519_dalek::SigningKey;
use witnessed_lease_core::backends::{
    AnchorBackend, EvmLeaseRegistryBackend, LocalJsonlBackend, LocalWormBackend,
};
use witnessed_lease_core::gateway::{GatewayConfig, WitnessGateway};
use witnessed_lease_core::lease::{now_ms, TaskLease};

#[derive(Parser, Debug)]
#[command(name = "witnessed-lease-gateway", about = "Hardened Rust Witness Gateway")]
struct Args {
    #[arg(long)]
    lease: PathBuf,
    #[arg(long)]
    trusted_issuer_pubkey: String,
    #[arg(long)]
    gateway_secret_hex: String,
    #[arg(long)]
    workspace_dir: PathBuf,
    #[arg(long)]
    log_dir: PathBuf,
    #[arg(long)]
    socket_path: PathBuf,
    #[arg(long, default_value = "worm")]
    backend: String,
    #[arg(long)]
    evm_rpc_url: Option<String>,
    #[arg(long)]
    evm_contract: Option<String>,
    #[arg(long, default_value = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266")]
    evm_sender: String,
    #[arg(long, default_value_t = false)]
    skip_register: bool,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let lease: TaskLease = serde_json::from_str(&fs::read_to_string(&args.lease)?)?;
    let sk_bytes: [u8; 32] = hex::decode(args.gateway_secret_hex.trim())?
        .try_into()
        .map_err(|_| "gateway_secret_hex must be 32 bytes")?;
    let sk = SigningKey::from_bytes(&sk_bytes);

    let backend: Arc<dyn AnchorBackend> = match args.backend.as_str() {
        "jsonl" => Arc::new(LocalJsonlBackend::new(args.log_dir.join("backend"))?),
        "evm" => {
            let rpc = args
                .evm_rpc_url
                .as_deref()
                .ok_or("--evm-rpc-url required for --backend evm")?;
            let contract = args
                .evm_contract
                .as_deref()
                .ok_or("--evm-contract required for --backend evm")?;
            Arc::new(EvmLeaseRegistryBackend::attach(rpc, contract, &args.evm_sender))
        }
        _ => Arc::new(LocalWormBackend::new(args.log_dir.join("backend"))?),
    };
    if !args.skip_register {
        backend.register_lease(&lease, now_ms())?;
    }

    let gw = WitnessGateway::new(
        GatewayConfig {
            lease,
            trusted_issuer_pubkeys: vec![args.trusted_issuer_pubkey],
            gateway_signing_key: sk,
            workspace_dir: args.workspace_dir,
            log_dir: args.log_dir,
            socket_path: args.socket_path,
        },
        backend,
    )?;

    gw.start()?;
    gw.start_heartbeat_loop();
    eprintln!("witnessed-lease-gateway listening on {}", gw.socket_path().display());
    loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
    }
}
