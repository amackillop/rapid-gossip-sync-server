use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::SocketAddr;
use std::ops::Deref;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bitcoin::secp256k1::PublicKey;
use hex_conservative::display::DisplayHex;
use lightning::ln::peer_handler::{
	ErroringMessageHandler, IgnoringMessageHandler, MessageHandler, PeerManager,
};
use lightning::{log_info, log_warn};
use lightning::routing::gossip::NetworkGraph;
use lightning::sign::KeysManager;
use lightning::util::logger::Logger;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use crate::config;
use crate::downloader::GossipRouter;
use crate::types::{GossipMessage, GossipPeerManager};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CachedGossipCounts {
	pub(crate) channel_announcements: u64,
	pub(crate) channel_updates: u64,
}

pub(crate) fn is_caught_up(
	iteration: u32,
	new_message_count: u64,
	previous_announcement_count: u64,
	previous_update_count: u64,
	current_update_count: u64,
	cached: CachedGossipCounts,
) -> bool {
	// Snapshots require updates for both directions before including a channel.
	iteration > 1
		&& new_message_count < 20
		&& previous_announcement_count.saturating_add(cached.channel_announcements) > 0
		&& previous_update_count.saturating_add(cached.channel_updates) > 0
		&& current_update_count.saturating_add(cached.channel_updates) > 1
}

pub(crate) async fn download_gossip<L: Deref + Clone + Send + Sync + 'static>(
	persistence_sender: mpsc::Sender<GossipMessage>,
	completion_sender: mpsc::Sender<()>,
	network_graph: Arc<NetworkGraph<L>>,
	logger: L,
	cached: CachedGossipCounts,
) where L::Target: Logger {
	let mut key = [42; 32];
	let mut random_data = [43; 32];
	// Get something psuedo-random from std.
	let mut key_hasher = RandomState::new().build_hasher();
	key_hasher.write_u8(1);
	key[0..8].copy_from_slice(&key_hasher.finish().to_ne_bytes());
	let mut rand_hasher = RandomState::new().build_hasher();
	rand_hasher.write_u8(2);
	random_data[0..8].copy_from_slice(&rand_hasher.finish().to_ne_bytes());

	let keys_manager = Arc::new(KeysManager::new(&key, 0xdeadbeef, 0xdeadbeef));

	let router = Arc::new(GossipRouter::new(network_graph, persistence_sender.clone(), logger.clone()));

	let message_handler = MessageHandler {
		chan_handler: ErroringMessageHandler::new(),
		route_handler: Arc::clone(&router),
		onion_message_handler: IgnoringMessageHandler {},
		custom_message_handler: IgnoringMessageHandler {},
	};
	let peer_handler = Arc::new(PeerManager::new(
		message_handler,
		0xdeadbeef,
		&random_data,
		logger.clone(),
		keys_manager,
	));
	router.set_pm(Arc::clone(&peer_handler));

	let ph_timer = Arc::clone(&peer_handler);
	tokio::spawn(async move {
		let mut intvl = tokio::time::interval(Duration::from_secs(10));
		loop {
			intvl.tick().await;
			ph_timer.timer_tick_occurred();
		}
	});

	log_info!(logger, "Connecting to Lightning peers...");
	let peers = config::ln_peers();
	let mut handles = JoinSet::new();
	let mut connected_peer_count = 0;

	if peers.len() <= config::CONNECTED_PEER_ASSERTION_LIMIT {
		log_warn!(logger, "Peer assertion threshold is {}, but only {} peers specified.", config::CONNECTED_PEER_ASSERTION_LIMIT, peers.len());
	}

	for current_peer in peers {
		let peer_handler_clone = peer_handler.clone();
		let logger_clone = logger.clone();
		handles.spawn(async move {
			connect_peer(current_peer, peer_handler_clone, logger_clone).await
		});
	}

	while let Some(connection_result) = handles.join_next().await {
		if let Ok(connection) = connection_result {
			if connection {
				connected_peer_count += 1;
				if connected_peer_count >= config::CONNECTED_PEER_ASSERTION_LIMIT {
					break;
				}
			}
		}
	}

	if connected_peer_count < 1 {
		panic!("Failed to connect to any peer.");
	}

	log_info!(logger, "Connected to {} Lightning peers!", connected_peer_count);

	let mut previous_announcement_count = 0u64;
	let mut previous_update_count = 0u64;
	let mut is_caught_up_with_gossip = false;

	let mut i = 0u32;
	let mut latest_new_gossip_time = Instant::now();
	let mut needs_to_notify_persister = false;

	loop {
		i += 1; // count the background activity
		let sleep = tokio::time::sleep(Duration::from_secs(5));
		sleep.await;

		{
			let counter = router.counter.read().unwrap();
			let total_message_count = counter.channel_announcements + counter.channel_updates;
			let new_message_count = total_message_count - previous_announcement_count - previous_update_count;

			let was_previously_caught_up_with_gossip = is_caught_up_with_gossip;
			// TODO: make new message threshold (20) adjust based on connected peer count
			is_caught_up_with_gossip = is_caught_up(
				i,
				new_message_count,
				previous_announcement_count,
				previous_update_count,
				counter.channel_updates,
				cached,
			);

			if new_message_count > 0 {
				latest_new_gossip_time = Instant::now();
			}

			// if we either aren't caught up, or just stopped/started being caught up
			if !is_caught_up_with_gossip || (is_caught_up_with_gossip != was_previously_caught_up_with_gossip) {
				log_info!(
					logger,
					"gossip count (iteration {}): {} (delta: {}):\n\tannouncements: {}\n\t\tmismatched scripts: {}\n\tupdates: {}\n\t\tno HTLC max: {}\n",
					i,
					total_message_count,
					new_message_count,
					counter.channel_announcements,
					counter.channel_announcements_with_mismatched_scripts,
					counter.channel_updates,
					counter.channel_updates_without_htlc_max_msats
				);
			} else {
				log_info!(logger, "Monitoring for gossip…")
			}

			if is_caught_up_with_gossip && !was_previously_caught_up_with_gossip {
				log_info!(logger, "caught up with gossip!");
				needs_to_notify_persister = true;
			} else if !is_caught_up_with_gossip && was_previously_caught_up_with_gossip {
				log_info!(logger, "Received new messages since catching up with gossip!");
			}

			let continuous_caught_up_duration = latest_new_gossip_time.elapsed();
			if continuous_caught_up_duration.as_secs() > 600 {
				log_warn!(logger, "No new gossip messages in 10 minutes! Something's amiss!");
			}

			previous_announcement_count = counter.channel_announcements;
			previous_update_count = counter.channel_updates;
		}

		if needs_to_notify_persister {
			needs_to_notify_persister = false;
			completion_sender.send(()).await.unwrap();
		}
	}
}

async fn connect_peer<L: Deref + Clone + Send + Sync + 'static>(current_peer: (PublicKey, SocketAddr), peer_manager: GossipPeerManager<L>, logger: L) -> bool where L::Target: Logger {
	// we seek to find out if the first connection attempt was successful
	let (sender, mut receiver) = mpsc::channel::<bool>(1);
	tokio::spawn(async move {
		let current_peer_pubkey_hex = current_peer.0.serialize().to_lower_hex_string();
		log_info!(logger, "Connecting to peer {}@{}...", current_peer_pubkey_hex, current_peer.1);
		let mut is_first_iteration = true;
		loop {
			if let Some(disconnection_future) = lightning_net_tokio::connect_outbound(
				Arc::clone(&peer_manager),
				current_peer.0,
				current_peer.1,
			).await {
				log_info!(logger, "Connected to peer {}@{}!", current_peer_pubkey_hex, current_peer.1);
				if is_first_iteration {
					sender.send(true).await.unwrap();
				}
				disconnection_future.await;
				log_warn!(logger, "Disconnected from peer {}@{}", current_peer_pubkey_hex, current_peer.1);
			} else {
				log_warn!(logger, "Failed to connect to peer {}@{}!", current_peer_pubkey_hex, current_peer.1);
				if is_first_iteration {
					sender.send(false).await.unwrap();
				}
			}
			is_first_iteration = false;
			tokio::time::sleep(Duration::from_secs(10)).await;
			log_warn!(logger, "Reconnecting to peer {}@{}...", current_peer_pubkey_hex, current_peer.1);
		}
	});

	let success = receiver.recv().await.unwrap();
	success
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn fresh_start() {
		let cached = CachedGossipCounts::default();
		assert!(!is_caught_up(1, 0, 1, 2, 2, cached));
		assert!(!is_caught_up(2, 0, 1, 1, 1, cached));
		assert!(!is_caught_up(2, 20, 1, 2, 2, cached));
		assert!(is_caught_up(2, 19, 1, 2, 2, cached));
		assert!(is_caught_up(2, 0, 1, 2, 2, cached));
	}

	#[test]
	fn populated_cache_quiet_restart() {
		for cached in [
			CachedGossipCounts { channel_announcements: 1, channel_updates: 2 },
			CachedGossipCounts { channel_announcements: 100, channel_updates: 200 },
		] {
			assert!(!is_caught_up(1, 0, 0, 0, 0, cached));
			assert!(is_caught_up(2, 0, 0, 0, 0, cached));
		}
	}

	#[test]
	fn populated_cache_busy_backlog() {
		let cached = CachedGossipCounts { channel_announcements: 100, channel_updates: 200 };
		assert!(!is_caught_up(2, 20, 0, 0, 20, cached));
		assert!(!is_caught_up(3, 50, 0, 20, 70, cached));
		assert!(is_caught_up(4, 19, 0, 70, 89, cached));
		assert!(is_caught_up(5, 0, 0, 89, 89, cached));
	}

	#[test]
	fn empty_cache_matches_fresh_start() {
		let cached = CachedGossipCounts { channel_announcements: 0, channel_updates: 0 };
		assert!(!is_caught_up(2, 0, 0, 0, 0, cached));
		assert!(!is_caught_up(2, 0, 1, 1, 1, cached));
		assert!(is_caught_up(2, 19, 1, 2, 2, cached));
	}

	#[test]
	fn half_populated_cache() {
		let ann_and_one_update = CachedGossipCounts { channel_announcements: 1, channel_updates: 1 };
		assert!(!is_caught_up(2, 0, 0, 0, 0, ann_and_one_update));
		assert!(is_caught_up(2, 1, 0, 0, 1, ann_and_one_update));

		let ann_only = CachedGossipCounts { channel_announcements: 1, channel_updates: 0 };
		assert!(!is_caught_up(2, 0, 0, 0, 0, ann_only));
		assert!(!is_caught_up(2, 1, 0, 0, 1, ann_only));
		assert!(!is_caught_up(2, 2, 0, 0, 2, ann_only));
		assert!(!is_caught_up(2, 0, 0, 1, 1, ann_only));
		assert!(is_caught_up(2, 1, 0, 1, 2, ann_only));

		let updates_only = CachedGossipCounts { channel_announcements: 0, channel_updates: 2 };
		assert!(!is_caught_up(2, 0, 0, 0, 0, updates_only));
		assert!(is_caught_up(2, 0, 1, 0, 0, updates_only));
	}

	#[test]
	fn overflow_safety() {
		let cached = CachedGossipCounts {
			channel_announcements: u64::MAX,
			channel_updates: u64::MAX,
		};
		assert!(is_caught_up(2, 0, u64::MAX, u64::MAX, u64::MAX, cached));
	}
}
