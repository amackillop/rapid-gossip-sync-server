use std::sync::Arc;
use rapid_gossip_sync_server::RapidSyncProcessor;
use rapid_gossip_sync_server::pruning::PruningConfig;
use rapid_gossip_sync_server::types::RGSSLogger;

#[tokio::main]
async fn main() {
	let pruning_config = match PruningConfig::from_env() {
		Ok(config) => config,
		Err(err) => {
			eprintln!("Invalid pruning configuration: {}", err);
			std::process::exit(1);
		}
	};
	let logger = Arc::new(RGSSLogger::new());
	RapidSyncProcessor::with_pruning(logger, pruning_config).start_sync().await;
}
