use std::sync::Arc;
use rapid_gossip_sync_server::RapidSyncProcessor;
use rapid_gossip_sync_server::pruning::PruningConfig;
use rapid_gossip_sync_server::snapshot_config::SnapshotConfig;
use rapid_gossip_sync_server::types::RGSSLogger;
use rapid_gossip_sync_server::utxo_check::UtxoCheckConfig;

#[tokio::main]
async fn main() {
	let pruning_config = match PruningConfig::from_env() {
		Ok(config) => config,
		Err(err) => {
			eprintln!("Invalid pruning configuration: {}", err);
			std::process::exit(1);
		}
	};
	let snapshot_config = match SnapshotConfig::from_env() {
		Ok(config) => config,
		Err(err) => {
			eprintln!("Invalid snapshot configuration: {}", err);
			std::process::exit(1);
		}
	};
	let utxo_check_config = match UtxoCheckConfig::from_env() {
		Ok(config) => config,
		Err(err) => {
			eprintln!("Invalid UTXO check configuration: {}", err);
			std::process::exit(1);
		}
	};
	let logger = Arc::new(RGSSLogger::new());
	RapidSyncProcessor::with_utxo_check_config(
		logger,
		pruning_config,
		snapshot_config,
		utxo_check_config,
	)
	.start_sync()
	.await;
}
