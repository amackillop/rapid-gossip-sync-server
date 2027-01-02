#![deny(unsafe_code)]
#![deny(broken_intra_doc_links)]
#![deny(private_intra_doc_links)]
#![deny(non_upper_case_globals)]
#![deny(non_camel_case_types)]
#![deny(non_snake_case)]
#![deny(unused_variables)]
#![deny(unused_imports)]

extern crate core;

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::ops::Deref;
use std::sync::Arc;
use std::time::Duration;

use bitcoin::blockdata::constants::ChainHash;

use lightning::{log_info, log_warn};
use lightning::routing::gossip::{NetworkGraph, NodeId};
use lightning::util::logger::Logger;
use lightning::util::ser::{ReadableArgs, Writeable};

use tokio::runtime::Builder;
use tokio::sync::mpsc;
use tokio_postgres::{Client, NoTls};

use crate::lookup::{
	ChannelAnnouncementSource, DeltaSet, ManagedSnapshotView, NodeDeltaSet, NodeUpdateSource,
};
use crate::persistence::GossipPersister;
use crate::pruning::PruningConfig;
use crate::serialization::{MutatedNodeProperties, NodeSerializationStrategy, SerializationSet, UpdateSerialization};
use crate::snapshot::Snapshotter;
use crate::snapshot_config::SnapshotConfig;
use crate::types::{RGSSLogger, GossipMessage};
use crate::utxo_check::UtxoCheckConfig;

mod downloader;
mod tracking;
mod lookup;
mod persistence;
mod pruning_store;
mod serialization;
mod snapshot;
mod config;
mod hex_utils;
mod utxo_http;
mod utxo_store;
mod verifier;

pub mod pruning;
pub mod snapshot_config;
pub mod types;
pub mod utxo_check;

#[cfg(test)]
mod tests;

/// The purpose of this prefix is to identify the serialization format, should other rapid gossip
/// sync formats arise in the future.
///
/// The fourth byte is the protocol version in case our format gets updated.
const GOSSIP_PREFIX: [u8; 3] = [76, 68, 75];

pub struct RapidSyncProcessor<L: Deref> where L::Target: Logger {
	network_graph: Arc<NetworkGraph<L>>,
	logger: L,
	pruning_config: PruningConfig,
	snapshot_config: SnapshotConfig,
	utxo_check_config: UtxoCheckConfig,
}

pub struct SerializedResponse {
	pub data: Vec<u8>,
	pub message_count: u32,
	pub node_announcement_count: u32,
	/// Despite the name, the count of node announcements that have associated updates, be those
	/// features, addresses, or both
	pub node_update_count: u32,
	pub node_feature_update_count: u32,
	pub node_address_update_count: u32,
	pub channel_announcement_count: u32,
	pub update_count: u32,
	pub update_count_full: u32,
	pub update_count_incremental: u32,
}

impl<L: Deref + Clone + Send + Sync + 'static> RapidSyncProcessor<L> where L::Target: Logger {
	pub fn new(logger: L) -> Self {
		let pruning_config = PruningConfig::from_env()
			.unwrap_or_else(|err| panic!("Invalid pruning configuration: {}", err));
		let snapshot_config = SnapshotConfig::from_env()
			.unwrap_or_else(|err| panic!("Invalid snapshot configuration: {}", err));
		let utxo_check_config = UtxoCheckConfig::from_env()
			.unwrap_or_else(|err| panic!("Invalid UTXO check configuration: {}", err));
		Self::with_utxo_check_config(logger, pruning_config, snapshot_config, utxo_check_config)
	}

	pub fn with_config(
		logger: L,
		pruning_config: PruningConfig,
		snapshot_config: SnapshotConfig,
	) -> Self {
		Self::with_utxo_check_config(
			logger,
			pruning_config,
			snapshot_config,
			UtxoCheckConfig::default(),
		)
	}

	pub fn with_utxo_check_config(
		logger: L,
		pruning_config: PruningConfig,
		snapshot_config: SnapshotConfig,
		utxo_check_config: UtxoCheckConfig,
	) -> Self {
		pruning_config
			.validate()
			.unwrap_or_else(|err| panic!("Invalid pruning configuration: {}", err));
		snapshot_config
			.validate()
			.unwrap_or_else(|err| panic!("Invalid snapshot configuration: {}", err));
		utxo_check_config
			.validate()
			.unwrap_or_else(|err| panic!("Invalid UTXO check configuration: {}", err));
		if !pruning_config.is_active() && !pruning_config.pinned_nodes.is_empty() {
			log_warn!(
				logger,
				"{} specifies {} node(s), but snapshot pruning is inactive (no max_channels, max_nodes, or min_capacity_sats limit configured)",
				pruning::ENV_PINNED_NODES,
				pruning_config.pinned_nodes.len()
			);
		}
		if utxo_check_config.enabled && !pruning_config.is_active() {
			log_warn!(
				logger,
				"{} is enabled, but snapshot pruning is inactive (no max_channels, max_nodes, or min_capacity_sats limit configured)",
				utxo_check::ENV_CHECK_UTXO_SPENTNESS
			);
		}
		let network = config::network();
		let network_graph = if let Ok(file) = File::open(&config::network_graph_cache_path()) {
			log_info!(logger, "Initializing from cached network graph…");
			let mut buffered_reader = BufReader::new(file);
			let network_graph_result = NetworkGraph::read(&mut buffered_reader, logger.clone());
			if let Ok(network_graph) = network_graph_result {
				log_info!(logger, "Initialized from cached network graph!");
				network_graph
			} else {
				log_info!(logger, "Initialization from cached network graph failed: {}", network_graph_result.err().unwrap());
				NetworkGraph::new(network, logger.clone())
			}
		} else {
			NetworkGraph::new(network, logger.clone())
		};
		let arc_network_graph = Arc::new(network_graph);
		Self {
			network_graph: arc_network_graph,
			logger,
			pruning_config,
			snapshot_config,
			utxo_check_config,
		}
	}

	pub async fn start_sync(&self) {
		log_info!(self.logger, "Starting Rapid Gossip Sync Server");
		log_info!(
			self.logger,
			"Snapshot interval: {} seconds (symlink granularity: {} seconds, enable_v1: {}, bound_symlinks_to_scope: {})",
			self.snapshot_config.snapshot_interval,
			self.snapshot_config.symlink_granularity_interval,
			self.snapshot_config.enable_v1,
			self.snapshot_config.bound_symlinks_to_scope
		);
		log_info!(
			self.logger,
			"UTXO spentness check: enabled={} recheck_secs={} exclusion_delay_blocks={} max_new_absent_pct={}",
			self.utxo_check_config.enabled,
			self.utxo_check_config.recheck_secs,
			self.utxo_check_config.exclusion_delay_blocks,
			self.utxo_check_config.max_new_absent_pct
		);
		snapshot::recover_interrupted_swap(&config::cache_path(), &self.logger);

		// means to indicate sync completion status within this module
		let (sync_completion_sender, mut sync_completion_receiver) = mpsc::channel::<()>(1);

		if config::DOWNLOAD_NEW_GOSSIP {
			let (mut persister, persistence_sender) =
				GossipPersister::new(self.logger.clone()).await;

			log_info!(self.logger, "Starting gossip db persistence listener");
			// We persist gossip to postgres in a separate runtime as we can end up blocking on it
			// (indirectly via the async queue getting full) with sync mutexes held (esp
			// PeerManager's peers mutex). Otherwise, blocking on it could result in blocking the
			// tokio reactor which we're waiting on to complete postgres writes.
			let runtime = Builder::new_multi_thread()
				.enable_all().worker_threads(2).thread_name("postgres-writer") .build().unwrap();
			runtime.spawn(async move { persister.persist_gossip().await; });
			Box::leak(Box::new(runtime));

			// Prune stale channels before counting so expired cache entries cannot short-circuit catch-up.
			self.network_graph.remove_stale_channels_and_tracking();

			let mut cached_counts = tracking::CachedGossipCounts::default();
			{
				log_info!(self.logger, "Backfilling latest gossip from cached network graph…");
				let graph = self.network_graph.read_only();
				for (_, chan) in graph.channels().unordered_iter() {
					if let Some(announcement) = &chan.announcement_message {
						if let Some(funding) = chan.capacity_sats {
							let gossip_msg = GossipMessage::ChannelAnnouncement(announcement.clone(), funding, None);
							persistence_sender.send(gossip_msg).await.unwrap();
							cached_counts.channel_announcements += 1;
						}
					}
					if let Some(update) = chan.one_to_two.as_ref().map(|i| i.last_update_message.as_ref()).flatten() {
						persistence_sender.send(GossipMessage::ChannelUpdate(update.clone(), None)).await.unwrap();
						cached_counts.channel_updates += 1;
					}
					if let Some(update) = chan.two_to_one.as_ref().map(|i| i.last_update_message.as_ref()).flatten() {
						persistence_sender.send(GossipMessage::ChannelUpdate(update.clone(), None)).await.unwrap();
						cached_counts.channel_updates += 1;
					}
				}
			}

			log_info!(self.logger, "Starting gossip download");
			tokio::spawn(tracking::download_gossip(persistence_sender, sync_completion_sender,
				Arc::clone(&self.network_graph), self.logger.clone(), cached_counts));
		} else {
			sync_completion_sender.send(()).await.unwrap();
		}

		let sync_completion = sync_completion_receiver.recv().await;
		if sync_completion.is_none() {
			panic!("Sync failed!");
		}
		log_info!(self.logger, "Initial sync complete!");

		if config::DOWNLOAD_NEW_GOSSIP {
			let graph = Arc::clone(&self.network_graph);
			let logger = self.logger.clone();
			// Persist before snapshotting and defer the periodic tick so only one writer touches the cache file.
			tokio::task::spawn_blocking(move || persist_network_graph(&logger, &*graph)).await.unwrap();

			let graph = Arc::clone(&self.network_graph);
			let logger = self.logger.clone();
			tokio::spawn(async move {
				let period = Duration::from_secs(60 * 10);
				let mut intvl = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
				loop {
					intvl.tick().await;
					let graph = Arc::clone(&graph);
					let logger = logger.clone();
					tokio::task::spawn_blocking(move || persist_network_graph(&logger, &*graph)).await.unwrap();
				}
			});
		}

		// start the gossip snapshotting service
		Snapshotter::with_utxo_check_config(
			Arc::clone(&self.network_graph),
			self.logger.clone(),
			self.pruning_config.clone(),
			self.snapshot_config,
			self.utxo_check_config,
		)
		.snapshot_gossip()
		.await;
	}
}

fn persist_network_graph<L: Deref>(logger: &L, graph: &NetworkGraph<L>) where L::Target: Logger {
	log_info!(logger, "Caching network graph…");
	let cache_path = config::network_graph_cache_path();
	let file = std::fs::OpenOptions::new()
		.create(true)
		.write(true)
		.truncate(true)
		.open(&cache_path)
		.unwrap();
	graph.remove_stale_channels_and_tracking();
	let mut writer = BufWriter::new(file);
	graph.write(&mut writer).unwrap();
	writer.flush().unwrap();
	log_info!(logger, "Cached network graph!");
}

pub(crate) async fn connect_to_db() -> Client {
	let connection_config = config::db_connection_config();
	let (client, connection) = connection_config.connect(NoTls).await.unwrap();

	tokio::spawn(async move {
		if let Err(e) = connection.await {
			panic!("connection error: {}", e);
		}
	});

	#[cfg(test)]
	{
		let schema_name = tests::db_test_schema();
		let schema_creation_command = format!("CREATE SCHEMA IF NOT EXISTS {}", schema_name);
		client.execute(&schema_creation_command, &[]).await.unwrap();
		client.execute(&format!("SET search_path TO {}", schema_name), &[]).await.unwrap();
	}

	client.execute("set time zone UTC", &[]).await.unwrap();
	client
}

/// This method generates a no-op blob that can be used as a delta where none exists.
///
/// The primary purpose of this method is the scenario of a client retrieving and processing a
/// given snapshot, and then immediately retrieving the would-be next snapshot at the timestamp
/// indicated by the one that was just processed.
/// Previously, there would not be a new snapshot to be processed for that particular timestamp yet,
/// and the server would return a 404 error.
///
/// In principle, this method could also be used to address another unfortunately all too common
/// pitfall: requesting snapshots from intermediate timestamps, i. e. those that are not multiples
/// of the granularity parameter. Note that for that purpose, this method could be very dangerous,
/// because if consumed, the `timestamp` value calculated here will overwrite the timestamp that
/// the client previously had, which could result in duplicated or omitted gossip down the line.
fn serialize_empty_blob(current_timestamp: u64, serialization_version: u8, granularity_interval: u64) -> Vec<u8> {
	let mut blob = GOSSIP_PREFIX.to_vec();
	serialization_version.write(&mut blob).unwrap();

	let network = config::network();
	let chain_hash = ChainHash::using_genesis_block(network);
	chain_hash.write(&mut blob).unwrap();

	let blob_timestamp = Snapshotter::<Arc<RGSSLogger>>::round_down_to_nearest_multiple(current_timestamp, granularity_interval) as u32;
	blob_timestamp.write(&mut blob).unwrap();

	if serialization_version >= 2 {
		0u8.write(&mut blob).unwrap(); // default node feature count
	}

	0u32.write(&mut blob).unwrap(); // node count
	0u32.write(&mut blob).unwrap(); // announcement count
	0u32.write(&mut blob).unwrap(); // update count

	blob
}

#[cfg(test)]
async fn calculate_delta<L: Deref + Clone>(network_graph: &NetworkGraph<L>, last_sync_timestamp: u32, snapshot_reference_timestamp: Option<u64>, logger: L) -> SerializationSet where L::Target: Logger {
	let client = connect_to_db().await;
	let current_timestamp = std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)
		.unwrap()
		.as_secs();
	calculate_delta_unpruned(
		network_graph,
		&client,
		last_sync_timestamp,
		snapshot_reference_timestamp,
		current_timestamp,
		logger,
	)
	.await
}

pub(crate) async fn calculate_delta_unpruned<L: Deref + Clone>(
	network_graph: &NetworkGraph<L>,
	client: &Client,
	last_sync_timestamp: u32,
	snapshot_reference_timestamp: Option<u64>,
	current_timestamp: u64,
	logger: L,
) -> SerializationSet where L::Target: Logger {
	network_graph.remove_stale_channels_and_tracking_with_time(current_timestamp);

	// set a flag if the chain hash is prepended
	// chain hash only necessary if either channel announcements or non-incremental updates are present
	// for announcement-free incremental-only updates, chain hash can be skipped

	let mut delta_set = DeltaSet::new();
	lookup::fetch_channel_announcements(
		&mut delta_set,
		ChannelAnnouncementSource::LiveGraph(network_graph),
		client,
		last_sync_timestamp,
		snapshot_reference_timestamp,
		logger.clone(),
	)
	.await;
	log_info!(logger, "announcement channel count: {}", delta_set.len());
	lookup::fetch_channel_updates(
		&mut delta_set,
		client,
		last_sync_timestamp,
		&[],
		logger.clone(),
	)
	.await;
	log_info!(logger, "update-fetched channel count: {}", delta_set.len());
	let node_delta_set = lookup::fetch_node_updates(
		NodeUpdateSource::LiveGraph(network_graph),
		client,
		last_sync_timestamp,
		snapshot_reference_timestamp,
		logger.clone(),
	)
	.await;
	log_info!(logger, "update-fetched node count: {}", node_delta_set.len());
	lookup::filter_delta_set(&mut delta_set, logger.clone());
	log_info!(logger, "update-filtered channel count: {}", delta_set.len());
	serialization::serialize_delta_set_at(
		delta_set,
		node_delta_set,
		last_sync_timestamp,
		current_timestamp as u32,
		None,
	)
}

pub(crate) async fn calculate_managed_deltas<L: Deref + Clone, F>(
	client: &Client,
	last_sync_timestamp: u32,
	snapshot_reference_timestamp: Option<u64>,
	current_timestamp: u64,
	view: &ManagedSnapshotView,
	logger: L,
	on_pruned: F,
) -> SerializationSet
where
	L::Target: Logger,
	F: FnOnce(SerializationSet),
{
	let clamp_reference_timestamp =
		Some(snapshot_reference_timestamp.unwrap_or(current_timestamp) as u32);
	let legacy_v2_drain_active_for_scope = last_sync_timestamp > 0
		&& view
			.legacy_v2_drain_at
			.map_or(false, |d| i64::from(last_sync_timestamp) <= d);

	let mut base_delta_set = DeltaSet::new();
	lookup::fetch_channel_announcements::<L>(
		&mut base_delta_set,
		ChannelAnnouncementSource::Managed {
			channel_ids: &view.candidate_channels,
			channel_enabled_flags: &view.channel_enabled_flags,
		},
		client,
		last_sync_timestamp,
		snapshot_reference_timestamp,
		logger.clone(),
	)
	.await;
	log_info!(logger, "announcement channel count: {}", base_delta_set.len());

	let union_reentered_scids: Vec<i64> = if last_sync_timestamp == 0 {
		Vec::new()
	} else if legacy_v2_drain_active_for_scope {
		base_delta_set
			.iter()
			.filter(|(_, delta)| delta.announcement.is_some())
			.map(|(&scid, _)| scid as i64)
			.collect()
	} else if let Some(pruned) = view.pruned.as_ref() {
		base_delta_set
			.iter()
			.filter(|(&scid, delta)| {
				delta.announcement.is_some()
					&& pruned
						.channel_entered_at
						.get(&scid)
						.copied()
						.map_or(false, |ts| ts >= last_sync_timestamp)
			})
			.map(|(&scid, _)| scid as i64)
			.collect()
	} else {
		Vec::new()
	};

	lookup::fetch_channel_updates(
		&mut base_delta_set,
		client,
		last_sync_timestamp,
		&union_reentered_scids,
		logger.clone(),
	)
	.await;
	log_info!(logger, "update-fetched channel count: {}", base_delta_set.len());

	let mut base_node_delta_set = lookup::fetch_node_updates::<L>(
		NodeUpdateSource::Captured(&view.captured_node_details),
		client,
		last_sync_timestamp,
		snapshot_reference_timestamp,
		logger.clone(),
	)
	.await;
	log_info!(logger, "update-fetched node count: {}", base_node_delta_set.len());

	// Clone only the selected subset, emit and drop pruned buffers before building unpruned output.
	if let Some(pruned_view) = view.pruned.as_ref() {
		let mut pruned_delta_set: DeltaSet = base_delta_set
			.iter()
			.filter(|(&scid, _)| pruned_view.selected_channels.contains(&scid))
			.map(|(&scid, delta)| {
				let mut cloned = delta.clone();
				if last_sync_timestamp > 0
					&& cloned.announcement.is_some()
					&& pruned_view
						.channel_entered_at
						.get(&scid)
						.copied()
						.map_or(false, |ts| ts >= last_sync_timestamp)
				{
					cloned.forced_reentry = true;
				}
				(scid, cloned)
			})
			.collect();

		let pruned_node_delta_set: NodeDeltaSet = base_node_delta_set
			.iter()
			.filter(|(node_id, _)| pruned_view.selected_nodes.contains(*node_id))
			.map(|(&node_id, node_delta)| {
				let mut cloned = node_delta.clone();
				if cloned.latest_details.is_some() {
					if last_sync_timestamp == 0 {
						cloned.strategy = Some(NodeSerializationStrategy::Full);
					} else if pruned_view
						.node_details_entered_at
						.get(&node_id)
						.copied()
						.flatten()
						.map_or(false, |ts| ts >= last_sync_timestamp)
					{
						cloned.strategy = Some(NodeSerializationStrategy::Full);
						cloned.forced_reentry = true;
					}
				}
				(node_id, cloned)
			})
			.collect();

		lookup::filter_delta_set(&mut pruned_delta_set, logger.clone());
		log_info!(logger, "update-filtered pruned channel count: {}", pruned_delta_set.len());
		let pruned_set = serialization::serialize_delta_set_at(
			pruned_delta_set,
			pruned_node_delta_set,
			last_sync_timestamp,
			current_timestamp as u32,
			clamp_reference_timestamp,
		);
		on_pruned(pruned_set);
	}

	if legacy_v2_drain_active_for_scope {
		for delta in base_delta_set.values_mut() {
			if delta.announcement.is_some() {
				delta.forced_reentry = true;
			}
		}
		for (node_id, node_delta) in base_node_delta_set.iter_mut() {
			if view.candidate_nodes.contains(node_id) && node_delta.latest_details.is_some() {
				node_delta.strategy = Some(NodeSerializationStrategy::Full);
				node_delta.forced_reentry = true;
			}
		}
	} else if last_sync_timestamp == 0 {
		for (node_id, node_delta) in base_node_delta_set.iter_mut() {
			if view.candidate_nodes.contains(node_id) && node_delta.latest_details.is_some() {
				node_delta.strategy = Some(NodeSerializationStrategy::Full);
			}
		}
	}

	lookup::filter_delta_set(&mut base_delta_set, logger.clone());
	log_info!(logger, "update-filtered channel count: {}", base_delta_set.len());
	serialization::serialize_delta_set_at(
		base_delta_set,
		base_node_delta_set,
		last_sync_timestamp,
		current_timestamp as u32,
		clamp_reference_timestamp,
	)
}

fn serialize_delta<L: Deref + Clone>(
	serialization_details: &SerializationSet,
	serialization_version: u8,
	snapshot_interval: u32,
	logger: L,
) -> SerializedResponse where L::Target: Logger {
	let mut output: Vec<u8> = vec![];

	let mut node_id_set: HashSet<NodeId> = HashSet::new();
	let mut node_id_indices: HashMap<NodeId, usize> = HashMap::new();
	let mut node_ids: Vec<NodeId> = Vec::new();
	let mut duplicate_node_ids: i32 = 0;

	let mut get_node_id_index = |node_id: NodeId| {
		if node_id_set.insert(node_id) {
			node_ids.push(node_id);
			let index = node_ids.len() - 1;
			node_id_indices.insert(node_id, index);
			return index;
		}
		duplicate_node_ids += 1;
		node_id_indices[&node_id]
	};

	// process announcements
	// write the number of channel announcements to the output
	let announcement_count = serialization_details.announcements.len() as u32;
	announcement_count.write(&mut output).unwrap();
	let mut previous_announcement_scid = 0;
	for (current_announcement, funding_sats) in &serialization_details.announcements {
		let id_index_1 = get_node_id_index(current_announcement.node_id_1);
		let id_index_2 = get_node_id_index(current_announcement.node_id_2);
		let mut stripped_announcement = serialization::serialize_stripped_channel_announcement(&current_announcement, *funding_sats, id_index_1, id_index_2, previous_announcement_scid, serialization_version);
		output.append(&mut stripped_announcement);

		previous_announcement_scid = current_announcement.short_channel_id;
	}

	// process updates
	let mut previous_update_scid = 0;
	let update_count = serialization_details.updates.len() as u32;
	update_count.write(&mut output).unwrap();

	let default_update_values = &serialization_details.full_update_defaults;
	if update_count > 0 {
		default_update_values.cltv_expiry_delta.write(&mut output).unwrap();
		default_update_values.htlc_minimum_msat.write(&mut output).unwrap();
		default_update_values.fee_base_msat.write(&mut output).unwrap();
		default_update_values.fee_proportional_millionths.write(&mut output).unwrap();
		default_update_values.htlc_maximum_msat.write(&mut output).unwrap();
	}

	let mut update_count_full = 0;
	let mut update_count_incremental = 0;
	for current_update in &serialization_details.updates {
		match &current_update {
			UpdateSerialization::Full(_) => {
				update_count_full += 1;
			}
			UpdateSerialization::Incremental(_, _) | UpdateSerialization::Reminder(_, _) => {
				update_count_incremental += 1;
			}
		};

		let mut stripped_update = serialization::serialize_stripped_channel_update(&current_update, &default_update_values, previous_update_scid);
		output.append(&mut stripped_update);

		previous_update_scid = current_update.scid();
	}

	// some stats
	let message_count = announcement_count + update_count;

	let mut prefixed_output = GOSSIP_PREFIX.to_vec();
	prefixed_output.push(serialization_version);

	// always write the chain hash
	serialization_details.chain_hash.write(&mut prefixed_output).unwrap();
	// always write the latest seen timestamp
	let latest_seen_timestamp = serialization_details.latest_seen;
	let overflow_seconds = latest_seen_timestamp % snapshot_interval;
	let serialized_seen_timestamp = latest_seen_timestamp.saturating_sub(overflow_seconds);
	serialized_seen_timestamp.write(&mut prefixed_output).unwrap();

	if serialization_version >= 2 { // serialize the most common node features
		for mutated_node_id in serialization_details.node_mutations.keys() {
			// consider mutated nodes outside channel announcements
			get_node_id_index(mutated_node_id.clone());
		}

		let default_feature_count = serialization_details.node_announcement_feature_defaults.len() as u8;
		debug_assert!(default_feature_count <= config::NODE_DEFAULT_FEATURE_COUNT, "Default feature count cannot exceed maximum");
		default_feature_count.write(&mut prefixed_output).unwrap();

		for current_feature in &serialization_details.node_announcement_feature_defaults {
			current_feature.write(&mut prefixed_output).unwrap();
		}
	}

	let node_id_count = node_ids.len() as u32;
	node_id_count.write(&mut prefixed_output).unwrap();

	let mut node_update_count = 0u32;
	let mut node_feature_update_count = 0u32;
	let mut node_address_update_count = 0u32;

	for current_node_id in node_ids {
		let mut current_node_delta_serialization: Vec<u8> = Vec::new();
		current_node_id.write(&mut current_node_delta_serialization).unwrap();

		if serialization_version >= 2 {
			if let Some(node_delta) = serialization_details.node_mutations.get(&current_node_id) {
				let strategy = node_delta.strategy.as_ref().unwrap();
				let mut node_has_update = false;

				/*
				Bitmap:
				7: expect extra data after the pubkey (a u16 for the count, and then that number of bytes)
				5-3: index of new features among default (1-6). If index is 7 (all 3 bits are set, it's
				outside the present default range). 0 means no feature changes.
				2: addresses have changed

				1: used for all keys
				0: used for odd keys
				*/

				match strategy {
					NodeSerializationStrategy::Mutated(MutatedNodeProperties { addresses: true, .. }) | NodeSerializationStrategy::Full => {
						let address_set = &node_delta.latest_details.as_ref().unwrap().addresses;
						let mut address_serialization = Vec::new();

						// we don't know a priori how many are <= 255 bytes
						let mut total_address_count = 0u8;

						for address in address_set.iter() {
							if total_address_count == u8::MAX {
								// don't serialize more than 255 addresses
								break;
							}
							if let Ok(serialized_length) = u8::try_from(address.serialized_length()) {
								total_address_count += 1;
								serialized_length.write(&mut address_serialization).unwrap();
								address.write(&mut address_serialization).unwrap();
							};
						}

						node_address_update_count += 1;
						node_has_update = true;

						// signal the presence of node addresses
						current_node_delta_serialization[0] |= 1 << 2;
						// serialize the actual addresses and count
						total_address_count.write(&mut current_node_delta_serialization).unwrap();
						current_node_delta_serialization.append(&mut address_serialization);
					},
					_ => {}
				}

				match strategy {
					NodeSerializationStrategy::Mutated(MutatedNodeProperties { features: true, .. }) | NodeSerializationStrategy::Full => {
						let latest_features = &node_delta.latest_details.as_ref().unwrap().features;
						node_feature_update_count += 1;
						node_has_update = true;

						// are these features among the most common ones?
						if let Some(index) = serialization_details.node_announcement_feature_defaults.iter().position(|f| f == latest_features) {
							// this feature set is among the 6 defaults
							current_node_delta_serialization[0] |= ((index + 1) as u8) << 3;
						} else {
							current_node_delta_serialization[0] |= 0b_0011_1000; // 7 << 3
							latest_features.write(&mut current_node_delta_serialization).unwrap();
						}
					},
					_ => {}
				}

				if node_has_update {
					node_update_count += 1;
				} else if let NodeSerializationStrategy::Reminder = strategy {
					current_node_delta_serialization[0] |= 1 << 6;
				}
			}
		}

		prefixed_output.append(&mut current_node_delta_serialization);
	}

	prefixed_output.append(&mut output);

	log_info!(logger, "duplicated node ids: {}", duplicate_node_ids);
	log_info!(logger, "latest seen timestamp: {:?}", serialization_details.latest_seen);

	SerializedResponse {
		data: prefixed_output,
		message_count,
		node_announcement_count: node_id_count,
		node_update_count,
		node_feature_update_count,
		node_address_update_count,
		channel_announcement_count: announcement_count,
		update_count,
		update_count_full,
		update_count_incremental,
	}
}
