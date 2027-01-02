use std::collections::{HashMap, HashSet};
use std::fs;
use std::ops::Deref;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use lightning::{log_error, log_info, log_warn};

use lightning::routing::gossip::{NetworkGraph, NodeId};
use lightning::util::logger::Logger;
use tokio_postgres::Client;

use crate::config;
use crate::config::cache_path;
use crate::lookup::{ManagedSnapshotView, NodeDetails, PrunedSubsetView};
use crate::pruning::{select_pruned_graph, CandidateChannel, PreviousPrunedState, PruningConfig};
use crate::pruning_store::{
	self, ChurnEventRow, ChurnWindowTotals, PruningMetaRow, SnapshotBranch, SnapshotStats,
	PRUNING_STATE_VERSION,
};
use crate::snapshot_config::SnapshotConfig;
use crate::utxo_check::UtxoCheckConfig;
use crate::utxo_http::RestEndpoint;
use crate::utxo_store::{self, UtxoCheckCycleOutcome, UtxoCheckStats};

pub(crate) fn recover_interrupted_swap<L: Deref>(cache_path: &str, logger: &L)
where
	L::Target: Logger,
{
	let finalized_snapshots = format!("{}/snapshots", cache_path);
	let finalized_symlinks = format!("{}/symlinks", cache_path);
	let pending_snapshots = format!("{}/snapshots_pending", cache_path);
	let pending_symlinks = format!("{}/symlinks_pending", cache_path);
	let old_snapshots = format!("{}/snapshots_old", cache_path);
	let old_symlinks = format!("{}/symlinks_old", cache_path);

	// Roll forward when snapshots already moved into place and symlinks_pending remains;
	// requiring snapshots_pending absent separates this from a crash mid-rollback.
	if Path::new(&finalized_snapshots).exists()
		&& !Path::new(&pending_snapshots).exists()
		&& !Path::new(&finalized_symlinks).exists()
		&& Path::new(&pending_symlinks).exists()
	{
		fs::rename(&pending_symlinks, &finalized_symlinks).unwrap_or_else(|err| {
			panic!(
				"Failed to roll forward interrupted symlink directory swap ({} -> {}): {}",
				pending_symlinks, finalized_symlinks, err
			)
		});
		log_warn!(
			logger,
			"Recovered interrupted swap by rolling forward {} -> {}",
			pending_symlinks,
			finalized_symlinks
		);
		return;
	}

	let pairs = [
		(finalized_snapshots, old_snapshots),
		(finalized_symlinks, old_symlinks),
	];
	for (finalized, old) in pairs {
		if !Path::new(&finalized).exists() && Path::new(&old).exists() {
			fs::rename(&old, &finalized).unwrap_or_else(|err| {
				panic!(
					"Failed to recover interrupted snapshot directory swap ({} -> {}): {}",
					old, finalized, err
				)
			});
			log_warn!(logger, "Recovered interrupted swap by restoring {} -> {}", old, finalized);
		}
	}
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SnapshotCycleReport {
	pub(crate) reference_timestamp: u32,
	pub(crate) max_published_reference: i64,
	pub(crate) force_restamp_all: bool,
	pub(crate) db_matches_published: bool,
	pub(crate) forward_gap: bool,
	pub(crate) backward_step: bool,
	pub(crate) stats: SnapshotStats,
	pub(crate) utxo_check_stats: Option<UtxoCheckStats>,
}

pub(crate) struct Snapshotter<L: Deref + Clone> where L::Target: Logger {
	network_graph: Arc<NetworkGraph<L>>,
	logger: L,
	pruning_config: PruningConfig,
	snapshot_config: SnapshotConfig,
	utxo_check_config: UtxoCheckConfig,
	utxo_rest_endpoint: Option<RestEndpoint>,
}

impl<L: Deref + Clone> Snapshotter<L> where L::Target: Logger {
	#[cfg(test)]
	pub fn new(network_graph: Arc<NetworkGraph<L>>, logger: L) -> Self {
		Self::with_pruning(network_graph, logger, PruningConfig::unbounded())
	}

	#[cfg(test)]
	pub fn with_pruning(
		network_graph: Arc<NetworkGraph<L>>,
		logger: L,
		pruning_config: PruningConfig,
	) -> Self {
		Self::with_config(network_graph, logger, pruning_config, SnapshotConfig::default())
	}

	#[cfg(test)]
	pub fn with_config(
		network_graph: Arc<NetworkGraph<L>>,
		logger: L,
		pruning_config: PruningConfig,
		snapshot_config: SnapshotConfig,
	) -> Self {
		Self::with_utxo_check_config(
			network_graph,
			logger,
			pruning_config,
			snapshot_config,
			UtxoCheckConfig::default(),
		)
	}

	pub fn with_utxo_check_config(
		network_graph: Arc<NetworkGraph<L>>,
		logger: L,
		pruning_config: PruningConfig,
		snapshot_config: SnapshotConfig,
		utxo_check_config: UtxoCheckConfig,
	) -> Self {
		Self {
			network_graph,
			logger,
			pruning_config,
			snapshot_config,
			utxo_check_config,
			utxo_rest_endpoint: None,
		}
	}

	#[cfg(test)]
	pub(crate) fn with_utxo_check_endpoint(
		network_graph: Arc<NetworkGraph<L>>,
		logger: L,
		pruning_config: PruningConfig,
		snapshot_config: SnapshotConfig,
		utxo_check_config: UtxoCheckConfig,
		endpoint: RestEndpoint,
	) -> Self {
		Self {
			network_graph,
			logger,
			pruning_config,
			snapshot_config,
			utxo_check_config,
			utxo_rest_endpoint: Some(endpoint),
		}
	}

	pub(crate) async fn snapshot_gossip(&self) {
		log_info!(self.logger, "Initiating snapshotting service");

		let snapshot_interval = self.snapshot_config.snapshot_interval as u64;
		let granularity_interval = self.snapshot_config.symlink_granularity_interval as u64;
		let snapshot_scopes =
			compute_snapshot_scopes(snapshot_interval, config::MAX_SNAPSHOT_SCOPE as u64);

		// this is gonna be a never-ending background job
		loop {
			let reference_timestamp = self
				.generate_snapshots(
					granularity_interval,
					snapshot_interval,
					&snapshot_scopes,
					&cache_path(),
					None,
				)
				.await;

			// No symlinks are emitted for timestamps > R; a mid-slot switch with granularity < interval can 404 until the next slot.
			let current_time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
			let sleep_secs =
				next_snapshot_sleep_secs(reference_timestamp, current_time, snapshot_interval);

			log_info!(self.logger, "Sleeping until next snapshot capture: {}s", sleep_secs);
			if sleep_secs > 0 {
				let sleep = tokio::time::sleep(Duration::from_secs(sleep_secs));
				sleep.await;
			}
		}
	}

	pub(crate) async fn generate_snapshots(
		&self,
		granularity_interval: u64,
		snapshot_interval: u64,
		snapshot_scopes: &[u64],
		cache_path: &str,
		max_symlink_count: Option<u64>,
	) -> u64 {
		let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
		let report = self
			.generate_snapshots_inner(
				granularity_interval,
				snapshot_interval,
				snapshot_scopes,
				cache_path,
				max_symlink_count,
				now_secs,
				None,
			)
			.await;
		u64::from(report.reference_timestamp)
	}

	#[cfg(test)]
	pub(crate) async fn generate_snapshots_at(
		&self,
		granularity_interval: u64,
		snapshot_interval: u64,
		snapshot_scopes: &[u64],
		cache_path: &str,
		max_symlink_count: Option<u64>,
		now_secs: u64,
	) -> SnapshotCycleReport {
		self.generate_snapshots_inner(
			granularity_interval,
			snapshot_interval,
			snapshot_scopes,
			cache_path,
			max_symlink_count,
			now_secs,
			Some(now_secs),
		)
		.await
	}

	async fn generate_snapshots_inner(
		&self,
		granularity_interval: u64,
		snapshot_interval: u64,
		snapshot_scopes: &[u64],
		cache_path: &str,
		max_symlink_count: Option<u64>,
		now_secs: u64,
		fixed_update_time: Option<u64>,
	) -> SnapshotCycleReport {
		let pending_snapshot_directory = format!("{}/snapshots_pending", cache_path);
		let pending_symlink_directory = format!("{}/symlinks_pending", cache_path);
		let finalized_snapshot_directory = format!("{}/snapshots", cache_path);
		let finalized_symlink_directory = format!("{}/symlinks", cache_path);
		let old_snapshot_directory = format!("{}/snapshots_old", cache_path);
		let old_symlink_directory = format!("{}/symlinks_old", cache_path);
		let relative_symlink_to_snapshot_path = "../snapshots";

		recover_interrupted_swap(cache_path, &self.logger);

		// 1. get the current timestamp
		let snapshot_interval_u32 =
			u32::try_from(snapshot_interval).expect("snapshot_interval must fit in u32");
		let reference_timestamp = Self::round_down_to_nearest_multiple(now_secs, snapshot_interval);
		let reference_timestamp_u32 = reference_timestamp as u32;
		log_info!(self.logger, "Capturing snapshots at {} for: {}", now_secs, reference_timestamp);

		let mut client = crate::connect_to_db().await;
		let published_stats = match pruning_store::read_published_stats(&finalized_symlink_directory) {
			Ok(stats) => stats,
			Err(err) => {
				log_warn!(self.logger, "Ignoring unreadable published snapshot stats: {}", err);
				None
			}
		};
		let published_update_time =
			match pruning_store::read_published_update_time(&finalized_symlink_directory) {
				Ok(ts) => ts,
				Err(err) => {
					log_warn!(self.logger, "Ignoring unreadable published update_time.txt: {}", err);
					None
				}
			};
		let meta = pruning_store::read_pruning_meta(&client).await;
		let branch = pruning_store::evaluate_publish_guard(
			self.pruning_config.is_active(),
			meta.as_ref(),
			published_stats.as_ref(),
			published_update_time,
			reference_timestamp_u32,
			snapshot_interval,
		);

		let previous_nonce = meta
			.as_ref()
			.map(|m| m.last_publish_nonce)
			.or_else(|| published_stats.as_ref().map(|s| s.publish_nonce));
		let publish_nonce = pruning_store::generate_publish_nonce(previous_nonce);

		// 2. sleep until the next round interval
		// 3. refresh all snapshots

		// the stored snapshots should adhere to the following format
		// from one day ago
		// from two days ago
		// …
		// from a week ago
		// from two weeks ago
		// from three weeks ago
		// full
		// That means that at any given moment, there should only ever be
		// 6 (daily) + 3 (weekly) + 1 (total) = 10 cached snapshots
		// The snapshots, unlike dynamic updates, should account for all intermediate
		// channel updates

		// Remove pending and leftover old roots once before creating suffix subdirs.
		// Delete symlinks_pending before snapshots_pending so a crash here cannot trigger roll-forward.
		for dir in [
			&pending_symlink_directory,
			&pending_snapshot_directory,
			&old_snapshot_directory,
			&old_symlink_directory,
		] {
			if Path::new(dir).exists() {
				fs::remove_dir_all(dir).unwrap_or_else(|err| {
					panic!("Failed to remove staging snapshot directory {}: {}", dir, err)
				});
			}
		}
		let dual_endpoints = self.pruning_config.is_active();
		let suffixes = active_suffixes(self.snapshot_config.enable_v1, dual_endpoints);
		for &(suffix, _) in suffixes {
			let versioned_snapshot_directory = format!("{}{}", pending_snapshot_directory, suffix);
			let versioned_symlink_directory = format!("{}{}", pending_symlink_directory, suffix);

			fs::create_dir_all(&versioned_snapshot_directory).expect("Failed to create pending snapshot directory");
			fs::create_dir_all(&versioned_symlink_directory).expect("Failed to create pending symlink directory");
		}

		let mut snapshot_sync_timestamps: Vec<(u64, u64)> = Vec::new();
		for current_scope in snapshot_scopes {
			let timestamp = reference_timestamp.saturating_sub(*current_scope);
			snapshot_sync_timestamps.push((*current_scope, timestamp));
		}

		match branch {
			SnapshotBranch::Unpruned { max_published_reference } => {
				let (snapshot_filenames_by_scope, full_counts) = self
					.write_unpruned_scoped_snapshots(
						&client,
						&pending_snapshot_directory,
						&snapshot_sync_timestamps,
						reference_timestamp,
						snapshot_interval_u32,
						now_secs,
					)
					.await;

				self.write_dummy_and_symlinks(
					&pending_snapshot_directory,
					&pending_symlink_directory,
					relative_symlink_to_snapshot_path,
					suffixes,
					reference_timestamp,
					granularity_interval,
					snapshot_scopes,
					max_symlink_count,
					&snapshot_filenames_by_scope,
				);

				let update_time = fixed_update_time
					.unwrap_or_else(|| SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs());
				let stats = self.build_unpruned_stats(
					reference_timestamp,
					max_published_reference,
					update_time,
					publish_nonce,
					full_counts,
				);
				Self::write_pending_metadata(&pending_symlink_directory, update_time, &stats);
				Self::swap_pending_directories(
					&pending_snapshot_directory,
					&pending_symlink_directory,
					&finalized_snapshot_directory,
					&finalized_symlink_directory,
					&old_snapshot_directory,
					&old_symlink_directory,
				);
				self.log_snapshot_summary(&stats, None);

				SnapshotCycleReport {
					reference_timestamp: reference_timestamp_u32,
					max_published_reference,
					force_restamp_all: false,
					db_matches_published: false,
					forward_gap: false,
					backward_step: false,
					stats,
					utxo_check_stats: None,
				}
			}
			SnapshotBranch::Managed {
				next_max_published_reference,
				stamp_ts,
				db_matches_published,
				forward_gap,
				backward_step,
				force_restamp_all,
				upgraded_from_single_endpoint,
				existing_legacy_v2_drain,
			} => {
				pruning_store::ensure_pruning_tables(&client).await;
				let next_legacy_v2_drain_at = pruning_store::evaluate_legacy_v2_drain(
					upgraded_from_single_endpoint,
					existing_legacy_v2_drain,
					forward_gap,
					backward_step,
					reference_timestamp_u32,
					stamp_ts,
					snapshot_scopes,
				);

				if !dual_endpoints && next_legacy_v2_drain_at.is_none() {
					let (snapshot_filenames_by_scope, full_counts) = self
						.write_unpruned_scoped_snapshots(
							&client,
							&pending_snapshot_directory,
							&snapshot_sync_timestamps,
							reference_timestamp,
							snapshot_interval_u32,
							now_secs,
						)
						.await;

					self.write_dummy_and_symlinks(
						&pending_snapshot_directory,
						&pending_symlink_directory,
						relative_symlink_to_snapshot_path,
						suffixes,
						reference_timestamp,
						granularity_interval,
						snapshot_scopes,
						max_symlink_count,
						&snapshot_filenames_by_scope,
					);

					let update_time = fixed_update_time.unwrap_or_else(|| {
						SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
					});
					let stats = self.build_unpruned_stats(
						reference_timestamp,
						next_max_published_reference,
						update_time,
						publish_nonce,
						full_counts,
					);
					Self::write_pending_metadata(&pending_symlink_directory, update_time, &stats);
					pruning_store::clear_pruning_state(&mut client).await;
					Self::swap_pending_directories(
						&pending_snapshot_directory,
						&pending_symlink_directory,
						&finalized_snapshot_directory,
						&finalized_symlink_directory,
						&old_snapshot_directory,
						&old_symlink_directory,
					);
					self.log_snapshot_summary(&stats, None);

					return SnapshotCycleReport {
						reference_timestamp: reference_timestamp_u32,
						max_published_reference: next_max_published_reference,
						force_restamp_all,
						db_matches_published,
						forward_gap,
						backward_step,
						stats,
						utxo_check_stats: None,
					};
				}

				if upgraded_from_single_endpoint {
					log_info!(
						self.logger,
						"Upgraded from single-endpoint pruning state; draining legacy /v2 deltas anchored at {}",
						next_legacy_v2_drain_at.unwrap()
					);
				}
				if dual_endpoints {
					if meta.is_some() && !db_matches_published {
						log_warn!(
							self.logger,
							"Published snapshot metadata does not match rgs_pruning_meta at {}; forcing full re-entry restamp",
							reference_timestamp
						);
					}
					if forward_gap {
						log_warn!(
							self.logger,
							"Forward reference timestamp gap exceeded {}s at {}; forcing full re-entry restamp",
							snapshot_interval,
							reference_timestamp
						);
					}
					if backward_step {
						log_warn!(
							self.logger,
							"Reference timestamp stepped backward to {} (high-water mark {}); forcing full re-entry restamp",
							reference_timestamp,
							next_max_published_reference
						);
					}
				}

				self.network_graph.remove_stale_channels_and_tracking_with_time(now_secs);

				let mut utxo_check_outcome: Option<UtxoCheckCycleOutcome> = None;
				let mut db_capacities = HashMap::new();
				if dual_endpoints && self.utxo_check_config.enabled {
					let preflight_scids = self.collect_bidirectional_scids();
					let preflight_scids_i64: Vec<i64> =
						preflight_scids.iter().map(|&scid| scid as i64).collect();
					db_capacities =
						pruning_store::load_db_candidate_capacities(&client, &preflight_scids_i64)
							.await;
					let mut candidate_scids: Vec<u64> = db_capacities.keys().copied().collect();
					candidate_scids.sort_unstable();

					let endpoint_res = match self.utxo_rest_endpoint.clone() {
						Some(ep) => Ok(ep),
						None => RestEndpoint::from_env(),
					};
					let outcome = match endpoint_res {
						Ok(endpoint) => {
							utxo_store::run_utxo_check_cycle(
								&client,
								&endpoint,
								config::network(),
								&candidate_scids,
								&self.utxo_check_config,
								now_secs,
								reference_timestamp as i64,
								&self.logger,
							)
							.await
						}
						Err(err) => {
							log_error!(
								self.logger,
								"UTXO spentness check degraded due to invalid REST endpoint configuration: {}",
								err
							);
							utxo_store::degraded_outcome_from_cache(
								&client,
								&candidate_scids,
								reference_timestamp as i64,
								Instant::now(),
							)
							.await
						}
					};
					utxo_check_outcome = Some(outcome);
				}

				let (graph_channels, captured_node_details) = self.capture_graph_snapshot();
				if db_capacities.is_empty() {
					let graph_scids: Vec<i64> =
						graph_channels.iter().map(|c| c.scid as i64).collect();
					db_capacities =
						pruning_store::load_db_candidate_capacities(&client, &graph_scids).await;
				} else {
					let new_scids: Vec<i64> = graph_channels
						.iter()
						.filter(|c| !db_capacities.contains_key(&c.scid))
						.map(|c| c.scid as i64)
						.collect();
					if !new_scids.is_empty() {
						let extra =
							pruning_store::load_db_candidate_capacities(&client, &new_scids).await;
						db_capacities.extend(extra);
					}
				}

				let mut candidates = Vec::with_capacity(db_capacities.len());
				let mut candidate_channels = Vec::with_capacity(db_capacities.len());
				let mut candidate_nodes = HashSet::with_capacity(db_capacities.len());
				let mut enabled_by_scid = HashMap::with_capacity(db_capacities.len());
				for ch in graph_channels {
					if let Some(&capacity_sats) = db_capacities.get(&ch.scid) {
						candidate_channels.push(ch.scid);
						candidate_nodes.insert(ch.node_one);
						candidate_nodes.insert(ch.node_two);
						enabled_by_scid.insert(ch.scid, (ch.dir0_enabled, ch.dir1_enabled));
						candidates.push(CandidateChannel {
							scid: ch.scid,
							node_one: ch.node_one,
							node_two: ch.node_two,
							capacity_sats,
							dir0_enabled: ch.dir0_enabled,
							dir1_enabled: ch.dir1_enabled,
						});
					}
				}
				let pre_filter_candidate_channels = candidates.len();
				let pre_filter_candidate_nodes = candidate_nodes.len();

				let drain_active = next_legacy_v2_drain_at.is_some();
				if dual_endpoints {
					let is_pruning_bootstrap = meta.as_ref().map_or(true, |m| !m.pruning_active);
					let prev = if is_pruning_bootstrap {
						PreviousPrunedState::default()
					} else {
						pruning_store::load_previous_pruned_state(&client).await
					};
					let prior_churn_7d = if is_pruning_bootstrap {
						ChurnWindowTotals::default()
					} else {
						pruning_store::load_churn_window_totals(&client, reference_timestamp_u32).await
					};
					let nodes_with_details: HashSet<NodeId> =
						captured_node_details.keys().copied().collect();

					// Exclude spent channels from /snapshot/v2/pruned only, keeping ManagedSnapshotView unfiltered.
					let (pruning_candidates, excluded_pinned_channels) =
						if let Some(outcome) = utxo_check_outcome.as_ref() {
							let mut eligible = Vec::with_capacity(candidates.len());
							let mut excl_pinned = 0usize;
							for c in &candidates {
								if outcome.excluded_scids.contains(&c.scid) {
									if self.pruning_config.pinned_nodes.contains(&c.node_one)
										|| self.pruning_config.pinned_nodes.contains(&c.node_two)
									{
										excl_pinned += 1;
									}
								} else {
									eligible.push(*c);
								}
							}
							(eligible, excl_pinned)
						} else {
							(candidates, 0)
						};

					let selection = select_pruned_graph(
						&pruning_candidates,
						&nodes_with_details,
						&self.pruning_config,
						&prev,
						reference_timestamp_u32,
						stamp_ts,
						force_restamp_all || is_pruning_bootstrap,
					);

					let selected_channels_set: HashSet<u64> =
						selection.selected_channels.iter().copied().collect();
					let selected_nodes_set: HashSet<NodeId> =
						selection.selected_nodes.iter().copied().collect();
					let channel_entered_at: HashMap<u64, u32> = selection
						.next_state
						.channels
						.iter()
						.map(|(&scid, st)| (scid, st.last_entered_at))
						.collect();
					let node_details_entered_at: HashMap<NodeId, Option<u32>> = selection
						.next_state
						.nodes
						.iter()
						.map(|(&node_id, st)| (node_id, st.details_entered_at))
						.collect();
					let managed_view = ManagedSnapshotView {
						candidate_channels,
						candidate_nodes,
						channel_enabled_flags: enabled_by_scid,
						captured_node_details,
						pruned: Some(PrunedSubsetView {
							selected_channels: selected_channels_set,
							selected_nodes: selected_nodes_set,
							channel_entered_at,
							node_details_entered_at,
						}),
						legacy_v2_drain_at: next_legacy_v2_drain_at,
					};

					let snapshot_filenames_by_scope = self
						.write_managed_scoped_snapshots(
							&client,
							&pending_snapshot_directory,
							&snapshot_sync_timestamps,
							reference_timestamp,
							snapshot_interval_u32,
							now_secs,
							&managed_view,
						)
						.await;

					self.write_dummy_and_symlinks(
						&pending_snapshot_directory,
						&pending_symlink_directory,
						relative_symlink_to_snapshot_path,
						suffixes,
						reference_timestamp,
						granularity_interval,
						snapshot_scopes,
						max_symlink_count,
						&snapshot_filenames_by_scope,
					);

					let (entered_channels, evicted_channels, entered_nodes, evicted_nodes) =
						if is_pruning_bootstrap {
							(0, 0, 0, 0)
						} else {
							(
								selection.entered_channels,
								selection.evicted_channels,
								selection.entered_nodes,
								selection.evicted_nodes,
							)
						};
					let entered_channels_7d =
						prior_churn_7d.entered_channels.saturating_add(entered_channels as u64);
					let evicted_channels_7d =
						prior_churn_7d.evicted_channels.saturating_add(evicted_channels as u64);
					let entered_nodes_7d =
						prior_churn_7d.entered_nodes.saturating_add(entered_nodes as u64);
					let evicted_nodes_7d =
						prior_churn_7d.evicted_nodes.saturating_add(evicted_nodes as u64);

					let update_time = fixed_update_time.unwrap_or_else(|| {
						SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
					});
					let stats = SnapshotStats {
						reference_timestamp: reference_timestamp as i64,
						max_published_reference: next_max_published_reference,
						update_time: update_time as i64,
						publish_nonce,
						pruning_enabled: true,
						drain_active,
						dual_endpoints: true,
						legacy_v2_drain_at: next_legacy_v2_drain_at,
						from_legacy_v1_stats: false,
						candidate_channels: pre_filter_candidate_channels,
						kept_channels: selection.selected_channels.len(),
						max_channels: self.pruning_config.max_channels,
						candidate_nodes: pre_filter_candidate_nodes,
						kept_nodes: selection.selected_nodes.len(),
						max_nodes: self.pruning_config.max_nodes,
						pinned_nodes_count: self.pruning_config.pinned_nodes.len(),
						pinned_channels: selection.pinned_channels_kept,
						entered_channels,
						evicted_channels,
						entered_nodes,
						evicted_nodes,
						entered_channels_7d,
						evicted_channels_7d,
						entered_nodes_7d,
						evicted_nodes_7d,
					};
					Self::write_pending_metadata(&pending_symlink_directory, update_time, &stats);
					let utxo_check_stats = utxo_check_outcome.as_ref().map(|o| o.stats);
					if let Some(utxo_stats) = utxo_check_stats.as_ref() {
						utxo_store::write_utxo_check_stats_atomic(
							&pending_symlink_directory,
							utxo_stats,
						);
					}

					let next_meta = PruningMetaRow {
						state_version: PRUNING_STATE_VERSION,
						pruning_active: true,
						last_reference_timestamp: reference_timestamp as i64,
						max_published_reference: next_max_published_reference,
						last_publish_nonce: publish_nonce,
						last_update_time: update_time as i64,
						legacy_v2_drain_at: next_legacy_v2_drain_at,
					};
					let event = if is_pruning_bootstrap {
						None
					} else {
						Some(ChurnEventRow {
							reference_timestamp: reference_timestamp as i64,
							entered_channels,
							evicted_channels,
							entered_nodes,
							evicted_nodes,
						})
					};
					pruning_store::commit_pruning_state(
						&mut client,
						&prev,
						&selection.next_state,
						&next_meta,
						is_pruning_bootstrap,
						event,
					)
					.await;

					Self::swap_pending_directories(
						&pending_snapshot_directory,
						&pending_symlink_directory,
						&finalized_snapshot_directory,
						&finalized_symlink_directory,
						&old_snapshot_directory,
						&old_symlink_directory,
					);
					self.log_snapshot_summary(&stats, utxo_check_stats.as_ref());
					self.log_pruning_warnings(
						&stats,
						selection.candidate_channels,
						selection.unmatched_pinned_nodes,
						selection.pinned_channels_candidate,
						selection.pinned_channels_induced,
						excluded_pinned_channels,
					);

					SnapshotCycleReport {
						reference_timestamp: reference_timestamp_u32,
						max_published_reference: next_max_published_reference,
						force_restamp_all,
						db_matches_published,
						forward_gap,
						backward_step,
						stats,
						utxo_check_stats,
					}
				} else {
					let candidate_channel_count = candidates.len();
					let candidate_node_count = candidate_nodes.len();
					let pinned_channels = candidates
						.iter()
						.filter(|c| {
							self.pruning_config.pinned_nodes.contains(&c.node_one)
								|| self.pruning_config.pinned_nodes.contains(&c.node_two)
						})
						.count();
					let managed_view = ManagedSnapshotView {
						candidate_channels,
						candidate_nodes,
						channel_enabled_flags: enabled_by_scid,
						captured_node_details,
						pruned: None,
						legacy_v2_drain_at: next_legacy_v2_drain_at,
					};

					let snapshot_filenames_by_scope = self
						.write_managed_scoped_snapshots(
							&client,
							&pending_snapshot_directory,
							&snapshot_sync_timestamps,
							reference_timestamp,
							snapshot_interval_u32,
							now_secs,
							&managed_view,
						)
						.await;

					self.write_dummy_and_symlinks(
						&pending_snapshot_directory,
						&pending_symlink_directory,
						relative_symlink_to_snapshot_path,
						suffixes,
						reference_timestamp,
						granularity_interval,
						snapshot_scopes,
						max_symlink_count,
						&snapshot_filenames_by_scope,
					);

					let update_time = fixed_update_time.unwrap_or_else(|| {
						SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
					});
					let stats = SnapshotStats {
						reference_timestamp: reference_timestamp as i64,
						max_published_reference: next_max_published_reference,
						update_time: update_time as i64,
						publish_nonce,
						pruning_enabled: false,
						drain_active: true,
						dual_endpoints: false,
						legacy_v2_drain_at: next_legacy_v2_drain_at,
						from_legacy_v1_stats: false,
						candidate_channels: candidate_channel_count,
						kept_channels: candidate_channel_count,
						max_channels: None,
						candidate_nodes: candidate_node_count,
						kept_nodes: candidate_node_count,
						max_nodes: None,
						pinned_nodes_count: self.pruning_config.pinned_nodes.len(),
						pinned_channels,
						entered_channels: 0,
						evicted_channels: 0,
						entered_nodes: 0,
						evicted_nodes: 0,
						entered_channels_7d: 0,
						evicted_channels_7d: 0,
						entered_nodes_7d: 0,
						evicted_nodes_7d: 0,
					};
					Self::write_pending_metadata(&pending_symlink_directory, update_time, &stats);

					let next_meta = PruningMetaRow {
						state_version: PRUNING_STATE_VERSION,
						pruning_active: false,
						last_reference_timestamp: reference_timestamp as i64,
						max_published_reference: next_max_published_reference,
						last_publish_nonce: publish_nonce,
						last_update_time: update_time as i64,
						legacy_v2_drain_at: next_legacy_v2_drain_at,
					};
					pruning_store::commit_legacy_drain_meta(&mut client, &next_meta).await;

					Self::swap_pending_directories(
						&pending_snapshot_directory,
						&pending_symlink_directory,
						&finalized_snapshot_directory,
						&finalized_symlink_directory,
						&old_snapshot_directory,
						&old_symlink_directory,
					);
					self.log_snapshot_summary(&stats, None);

					SnapshotCycleReport {
						reference_timestamp: reference_timestamp_u32,
						max_published_reference: next_max_published_reference,
						force_restamp_all,
						db_matches_published,
						forward_gap,
						backward_step,
						stats,
						utxo_check_stats: None,
					}
				}
			}
		}
	}

	fn build_unpruned_stats(
		&self,
		reference_timestamp: u64,
		max_published_reference: i64,
		update_time: u64,
		publish_nonce: i64,
		full_counts: FullSnapshotCounts,
	) -> SnapshotStats {
		SnapshotStats {
			reference_timestamp: reference_timestamp as i64,
			max_published_reference,
			update_time: update_time as i64,
			publish_nonce,
			pruning_enabled: false,
			drain_active: false,
			dual_endpoints: false,
			legacy_v2_drain_at: None,
			from_legacy_v1_stats: false,
			candidate_channels: full_counts.channels,
			kept_channels: full_counts.channels,
			max_channels: None,
			candidate_nodes: full_counts.nodes,
			kept_nodes: full_counts.nodes,
			max_nodes: None,
			pinned_nodes_count: self.pruning_config.pinned_nodes.len(),
			pinned_channels: full_counts.pinned_channels,
			entered_channels: 0,
			evicted_channels: 0,
			entered_nodes: 0,
			evicted_nodes: 0,
			entered_channels_7d: 0,
			evicted_channels_7d: 0,
			entered_nodes_7d: 0,
			evicted_nodes_7d: 0,
		}
	}

	fn log_snapshot_summary(&self, stats: &SnapshotStats, utxo_stats: Option<&UtxoCheckStats>) {
		let max_channels = stats
			.max_channels
			.map_or_else(|| "none".to_string(), |v| v.to_string());
		let max_nodes = stats
			.max_nodes
			.map_or_else(|| "none".to_string(), |v| v.to_string());
		let utxo_suffix = match utxo_stats {
			Some(u) => format!(
				" utxo_degraded={} utxo_breaker={} utxo_breaker_absent={} utxo_excluded={} utxo_absent_grace={} utxo_unchecked={} utxo_needs_backfill={} utxo_requests={} utxo_backfill_blocks={} utxo_txid_refresh_blocks={} utxo_duration_ms={} utxo_tip={}",
				u.utxo_check_degraded,
				u.utxo_mass_spend_breaker_tripped,
				u.utxo_breaker_observed_absent,
				u.utxo_excluded_channels,
				u.utxo_absent_grace_channels,
				u.utxo_unchecked_channels,
				u.utxo_needs_backfill_channels,
				u.utxo_requests,
				u.utxo_backfill_blocks,
				u.utxo_txid_refresh_blocks,
				u.utxo_check_duration_ms,
				u.utxo_last_tip_height.map_or_else(|| "none".to_string(), |h| h.to_string()),
			),
			None => String::new(),
		};
		log_info!(
			self.logger,
			"Snapshot summary at {}: pruning={} drain={} channels={}/{} (cap={}) nodes={}/{} (cap={}) pinned_nodes={} pinned_channels={} entered_channels={} (7d={}) evicted_channels={} (7d={}) entered_nodes={} (7d={}) evicted_nodes={} (7d={}){}",
			stats.reference_timestamp,
			stats.pruning_enabled,
			stats.drain_active,
			stats.kept_channels,
			stats.candidate_channels,
			max_channels,
			stats.kept_nodes,
			stats.candidate_nodes,
			max_nodes,
			stats.pinned_nodes_count,
			stats.pinned_channels,
			stats.entered_channels,
			stats.entered_channels_7d,
			stats.evicted_channels,
			stats.evicted_channels_7d,
			stats.entered_nodes,
			stats.entered_nodes_7d,
			stats.evicted_nodes,
			stats.evicted_nodes_7d,
			utxo_suffix,
		);
	}

	fn log_pruning_warnings(
		&self,
		stats: &SnapshotStats,
		eligible_candidate_channels: usize,
		unmatched_pinned_nodes: usize,
		pinned_channels_candidate: usize,
		pinned_channels_induced: usize,
		excluded_pinned_channels: usize,
	) {
		if self.pruning_config.pinned_nodes.is_empty()
			&& stats.kept_channels < eligible_candidate_channels
		{
			log_warn!(
				self.logger,
				"Pruning evicted {} of {} candidate channels with zero pinned nodes configured",
				eligible_candidate_channels - stats.kept_channels,
				eligible_candidate_channels
			);
		}
		let pinned_nodes_len = self.pruning_config.pinned_nodes.len();
		if unmatched_pinned_nodes > 0 {
			let excluded_note = if excluded_pinned_channels > 0 {
				format!(" ({} pinned channel(s) excluded by UTXO spentness check)", excluded_pinned_channels)
			} else {
				String::new()
			};
			if unmatched_pinned_nodes == pinned_nodes_len {
				log_warn!(
					self.logger,
					"Configured {} pinned node(s) matched zero public bidirectional channels{}",
					pinned_nodes_len,
					excluded_note
				);
			} else {
				log_warn!(
					self.logger,
					"{} of {} configured pinned node(s) matched zero public bidirectional channels{}",
					unmatched_pinned_nodes,
					pinned_nodes_len,
					excluded_note
				);
			}
		}
		if pinned_channels_induced < pinned_channels_candidate {
			if let Some(max_nodes) = self.pruning_config.max_nodes {
				log_warn!(
					self.logger,
					"Stage 1 node cap (max_nodes={}) dropped {} of {} matched pinned channel(s) ({} induced)",
					max_nodes,
					pinned_channels_candidate - pinned_channels_induced,
					pinned_channels_candidate,
					pinned_channels_induced
				);
			}
		}
		if let Some(max_channels) = self.pruning_config.max_channels {
			if pinned_channels_induced > max_channels {
				log_warn!(
					self.logger,
					"Induced pinned channels ({}) exceed max_channels ({}); truncated to {} to enforce hard cap",
					pinned_channels_induced,
					max_channels,
					stats.pinned_channels
				);
			}
		}
	}

	async fn write_unpruned_scoped_snapshots(
		&self,
		client: &Client,
		pending_snapshot_directory: &str,
		snapshot_sync_timestamps: &[(u64, u64)],
		reference_timestamp: u64,
		snapshot_interval: u32,
		now_secs: u64,
	) -> (HashMap<u64, String>, FullSnapshotCounts) {
		let mut snapshot_filenames_by_scope = HashMap::with_capacity(snapshot_sync_timestamps.len());
		let mut full_counts = FullSnapshotCounts::default();

		for &(current_scope, current_last_sync_timestamp) in snapshot_sync_timestamps {
			log_info!(self.logger, "Calculating {}-second snapshot", current_scope);
			let delta = super::calculate_delta_unpruned(
				&*self.network_graph,
				client,
				current_last_sync_timestamp as u32,
				Some(reference_timestamp),
				now_secs,
				self.logger.clone(),
			)
			.await;
			if current_scope == u64::MAX {
				full_counts.channels = delta.announcements.len();
				let mut nodes = HashSet::with_capacity(delta.announcements.len() * 2);
				for (ann, _) in &delta.announcements {
					nodes.insert(ann.node_id_1);
					nodes.insert(ann.node_id_2);
					if self.pruning_config.pinned_nodes.contains(&ann.node_id_1)
						|| self.pruning_config.pinned_nodes.contains(&ann.node_id_2)
					{
						full_counts.pinned_channels += 1;
					}
				}
				full_counts.nodes = nodes.len();
			}
			let snapshot_v2 =
				super::serialize_delta(&delta, 2, snapshot_interval, self.logger.clone());

			let snapshot_filename = format!(
				"snapshot__calculated-at:{}__range:{}-scope__previous-sync:{}.lngossip",
				reference_timestamp, current_scope, current_last_sync_timestamp
			);
			let snapshot_path_v2 = format!("{}/v2/{}", pending_snapshot_directory, snapshot_filename);
			log_info!(
				self.logger,
				"Persisting {}-second snapshot: {} ({} messages, {} announcements, {} updates ({} full, {} incremental))",
				current_scope,
				snapshot_filename,
				snapshot_v2.message_count,
				snapshot_v2.channel_announcement_count,
				snapshot_v2.update_count,
				snapshot_v2.update_count_full,
				snapshot_v2.update_count_incremental
			);
			if self.snapshot_config.enable_v1 {
				let snapshot_v1 =
					super::serialize_delta(&delta, 1, snapshot_interval, self.logger.clone());
				let snapshot_path_v1 =
					format!("{}/{}", pending_snapshot_directory, snapshot_filename);
				fs::write(&snapshot_path_v1, snapshot_v1.data).unwrap();
			}
			fs::write(&snapshot_path_v2, snapshot_v2.data).unwrap();
			snapshot_filenames_by_scope.insert(current_scope, snapshot_filename);
		}

		(snapshot_filenames_by_scope, full_counts)
	}

	async fn write_managed_scoped_snapshots(
		&self,
		client: &Client,
		pending_snapshot_directory: &str,
		snapshot_sync_timestamps: &[(u64, u64)],
		reference_timestamp: u64,
		snapshot_interval: u32,
		now_secs: u64,
		managed_view: &ManagedSnapshotView,
	) -> HashMap<u64, String> {
		let mut snapshot_filenames_by_scope = HashMap::with_capacity(snapshot_sync_timestamps.len());

		for &(current_scope, current_last_sync_timestamp) in snapshot_sync_timestamps {
			log_info!(self.logger, "Calculating {}-second snapshot", current_scope);
			let snapshot_filename = format!(
				"snapshot__calculated-at:{}__range:{}-scope__previous-sync:{}.lngossip",
				reference_timestamp, current_scope, current_last_sync_timestamp
			);
			let logger_for_pruned = self.logger.clone();
			let unpruned_delta = super::calculate_managed_deltas(
				client,
				current_last_sync_timestamp as u32,
				Some(reference_timestamp),
				now_secs,
				managed_view,
				self.logger.clone(),
				|pruned_delta| {
					let pruned_v2 = super::serialize_delta(
						&pruned_delta,
						2,
						snapshot_interval,
						logger_for_pruned.clone(),
					);
					let snapshot_path_v2_pruned =
						format!("{}/v2/pruned/{}", pending_snapshot_directory, snapshot_filename);
					log_info!(
						logger_for_pruned,
						"Persisting {}-second pruned snapshot: {} ({} messages, {} announcements, {} updates ({} full, {} incremental))",
						current_scope,
						snapshot_filename,
						pruned_v2.message_count,
						pruned_v2.channel_announcement_count,
						pruned_v2.update_count,
						pruned_v2.update_count_full,
						pruned_v2.update_count_incremental
					);
					fs::write(&snapshot_path_v2_pruned, pruned_v2.data).unwrap();
				},
			)
			.await;

			let snapshot_v2 = super::serialize_delta(
				&unpruned_delta,
				2,
				snapshot_interval,
				self.logger.clone(),
			);
			let snapshot_path_v2 = format!("{}/v2/{}", pending_snapshot_directory, snapshot_filename);
			log_info!(
				self.logger,
				"Persisting {}-second snapshot: {} ({} messages, {} announcements, {} updates ({} full, {} incremental))",
				current_scope,
				snapshot_filename,
				snapshot_v2.message_count,
				snapshot_v2.channel_announcement_count,
				snapshot_v2.update_count,
				snapshot_v2.update_count_full,
				snapshot_v2.update_count_incremental
			);
			if self.snapshot_config.enable_v1 {
				let snapshot_v1 = super::serialize_delta(
					&unpruned_delta,
					1,
					snapshot_interval,
					self.logger.clone(),
				);
				let snapshot_path_v1 =
					format!("{}/{}", pending_snapshot_directory, snapshot_filename);
				fs::write(&snapshot_path_v1, snapshot_v1.data).unwrap();
			}
			fs::write(&snapshot_path_v2, snapshot_v2.data).unwrap();
			snapshot_filenames_by_scope.insert(current_scope, snapshot_filename);
		}

		snapshot_filenames_by_scope
	}

	fn collect_bidirectional_scids(&self) -> Vec<u64> {
		let read_only_graph = self.network_graph.read_only();
		let mut scids = Vec::new();
		for (_, channel_info) in read_only_graph.channels().unordered_iter() {
			if let (Some(announcement), Some(_), Some(_)) = (
				channel_info.announcement_message.as_ref(),
				channel_info.one_to_two.as_ref(),
				channel_info.two_to_one.as_ref(),
			) {
				scids.push(announcement.contents.short_channel_id);
			}
		}
		scids
	}

	fn capture_graph_snapshot(&self) -> (Vec<GraphChannelSnapshot>, HashMap<NodeId, NodeDetails>) {
		let read_only_graph = self.network_graph.read_only();
		let mut channels = Vec::new();
		for (_, channel_info) in read_only_graph.channels().unordered_iter() {
			if let (Some(announcement), Some(one_to_two), Some(two_to_one)) = (
				channel_info.announcement_message.as_ref(),
				channel_info.one_to_two.as_ref(),
				channel_info.two_to_one.as_ref(),
			) {
				channels.push(GraphChannelSnapshot {
					scid: announcement.contents.short_channel_id,
					node_one: announcement.contents.node_id_1,
					node_two: announcement.contents.node_id_2,
					dir0_enabled: one_to_two.enabled,
					dir1_enabled: two_to_one.enabled,
				});
			}
		}

		let mut captured_node_details = HashMap::new();
		for (node_id, node_info) in read_only_graph.nodes().unordered_iter() {
			if let Some(details) = node_info.announcement_info.as_ref() {
				captured_node_details.insert(
					*node_id,
					NodeDetails {
						seen: None,
						features: details.features().clone(),
						addresses: details.addresses().into_iter().cloned().collect(),
					},
				);
			}
		}

		(channels, captured_node_details)
	}

	fn write_dummy_and_symlinks(
		&self,
		pending_snapshot_directory: &str,
		pending_symlink_directory: &str,
		relative_symlink_to_snapshot_path: &str,
		suffixes: &[(&str, &str)],
		reference_timestamp: u64,
		granularity_interval: u64,
		snapshot_scopes: &[u64],
		max_symlink_count: Option<u64>,
		snapshot_filenames_by_scope: &HashMap<u64, String>,
	) {
		{
			// create dummy snapshots and symlinks for every active suffix
			let dummy_filename = "empty_delta.lngossip";
			let dummy_snapshot_v1 = self
				.snapshot_config
				.enable_v1
				.then(|| super::serialize_empty_blob(reference_timestamp, 1, granularity_interval));
			let dummy_snapshot_v2 =
				super::serialize_empty_blob(reference_timestamp, 2, granularity_interval);

			// The timestamp written into every snapshot header must exist for
			// every published variant so immediate post-sync polls return 200.
			for &(suffix, path_to_root) in suffixes {
				let dummy_snapshot_path =
					format!("{}{}/{}", pending_snapshot_directory, suffix, dummy_filename);
				let bytes = if suffix.is_empty() {
					dummy_snapshot_v1
						.as_deref()
						.expect("v1 suffix is only active when enable_v1 is true")
				} else {
					&dummy_snapshot_v2
				};
				fs::write(&dummy_snapshot_path, bytes).unwrap();

				let dummy_symlink_path =
					format!("{}{}/{}.bin", pending_symlink_directory, suffix, reference_timestamp);
				let relative_dummy_snapshot_path = format!(
					"{}{}{}/{}",
					path_to_root, relative_symlink_to_snapshot_path, suffix, dummy_filename
				);
				log_info!(self.logger, "Symlinking dummy: {} -> {}", dummy_symlink_path, relative_dummy_snapshot_path);
				symlink(&relative_dummy_snapshot_path, &dummy_symlink_path).unwrap();
			}
		}

		let symlink_count = compute_symlink_count(
			reference_timestamp,
			granularity_interval,
			snapshot_scopes,
			self.snapshot_config.bound_symlinks_to_scope,
			max_symlink_count,
		);

		for i in 0..symlink_count {
			// let's create non-dummy-symlinks

			// first, determine which snapshot range should be referenced
			let referenced_scope = if i == 0 {
				// special-case 0 to always refer to a full/initial sync
				u64::MAX
			} else {
				/*
				We have snapshots for 6-day- and 7-day-intervals, but the next interval is
				14 days. So if somebody requests an update with a timestamp that is 10 days old,
				there is no longer a snapshot for that specific interval.

				The correct snapshot will be the next highest interval, i. e. for 14 days.

				The `snapshot_sync_day_factors` array is sorted ascendingly, so find() will
				return on the first iteration that is at least equal to the requested interval.

				Note, however, that the last value in the array is u64::max, which means that
				multiplying it with snapshot_interval will overflow. To avoid that, we use
				saturating_mul.
				 */

				// find min(x) in snapshot_scopes where i * granularity <= x (the current scope)
				*snapshot_scopes.iter().find(|current_scope| {
					i * granularity_interval <= **current_scope
				}).unwrap()
			};
			log_info!(self.logger, "i: {}, referenced scope: {}", i, referenced_scope);

			for &(suffix, path_to_root) in suffixes {
				let snapshot_filename = snapshot_filenames_by_scope.get(&referenced_scope).unwrap();
				let relative_snapshot_path = format!("{}{}{}/{}", path_to_root, relative_symlink_to_snapshot_path, suffix, snapshot_filename);

				let canonical_last_sync_timestamp = if i == 0 {
					// special-case 0 to always refer to a full/initial sync
					0
				} else {
					reference_timestamp.saturating_sub(granularity_interval.saturating_mul(i))
				};
				let symlink_path = format!("{}{}/{}.bin", pending_symlink_directory, suffix, canonical_last_sync_timestamp);

				log_info!(self.logger, "Symlinking: {} -> {} ({} -> {}", i, referenced_scope, symlink_path, relative_snapshot_path);
				symlink(&relative_snapshot_path, &symlink_path).unwrap();
			}
		}
	}

	fn write_pending_metadata(pending_symlink_directory: &str, update_time: u64, stats: &SnapshotStats) {
		let update_time_path = format!("{}/update_time.txt", pending_symlink_directory);
		fs::write(&update_time_path, format!("{}", update_time)).unwrap();

		let stats_path = format!("{}/snapshot_stats.json", pending_symlink_directory);
		fs::write(&stats_path, stats.to_json()).unwrap();
	}

	fn swap_pending_directories(
		pending_snapshot_directory: &str,
		pending_symlink_directory: &str,
		finalized_snapshot_directory: &str,
		finalized_symlink_directory: &str,
		old_snapshot_directory: &str,
		old_symlink_directory: &str,
	) {
		if Path::new(old_snapshot_directory).exists() {
			fs::remove_dir_all(old_snapshot_directory).unwrap_or_else(|err| {
				panic!(
					"Failed to remove leftover old snapshot directory {}: {}",
					old_snapshot_directory, err
				)
			});
		}
		if Path::new(old_symlink_directory).exists() {
			fs::remove_dir_all(old_symlink_directory).unwrap_or_else(|err| {
				panic!(
					"Failed to remove leftover old symlink directory {}: {}",
					old_symlink_directory, err
				)
			});
		}

		let had_finalized_snapshots = Path::new(finalized_snapshot_directory).exists();
		let had_finalized_symlinks = Path::new(finalized_symlink_directory).exists();
		if had_finalized_snapshots {
			fs::rename(finalized_snapshot_directory, old_snapshot_directory).unwrap_or_else(|err| {
				panic!(
					"Failed to move finalized snapshot directory aside ({} -> {}): {}",
					finalized_snapshot_directory, old_snapshot_directory, err
				)
			});
		}
		if had_finalized_symlinks {
			fs::rename(finalized_symlink_directory, old_symlink_directory).unwrap_or_else(|err| {
				panic!(
					"Failed to move finalized symlink directory aside ({} -> {}): {}",
					finalized_symlink_directory, old_symlink_directory, err
				)
			});
		}

		fs::rename(pending_snapshot_directory, finalized_snapshot_directory).unwrap_or_else(|err| {
			panic!(
				"Failed to finalize snapshot directory ({} -> {}): {}",
				pending_snapshot_directory, finalized_snapshot_directory, err
			)
		});
		fs::rename(pending_symlink_directory, finalized_symlink_directory).unwrap_or_else(|err| {
			panic!(
				"Failed to finalize symlink directory ({} -> {}): {}",
				pending_symlink_directory, finalized_symlink_directory, err
			)
		});

		if had_finalized_snapshots {
			fs::remove_dir_all(old_snapshot_directory).unwrap_or_else(|err| {
				panic!("Failed to remove old snapshot directory {}: {}", old_snapshot_directory, err)
			});
		}
		if had_finalized_symlinks {
			fs::remove_dir_all(old_symlink_directory).unwrap_or_else(|err| {
				panic!("Failed to remove old symlink directory {}: {}", old_symlink_directory, err)
			});
		}
	}

	pub(super) fn round_down_to_nearest_multiple(number: u64, multiple: u64) -> u64 {
		let round_multiple_delta = number % multiple;
		number - round_multiple_delta
	}
}

#[derive(Default)]
struct FullSnapshotCounts {
	channels: usize,
	nodes: usize,
	pinned_channels: usize,
}

struct GraphChannelSnapshot {
	scid: u64,
	node_one: NodeId,
	node_two: NodeId,
	dir0_enabled: bool,
	dir1_enabled: bool,
}

fn active_suffixes(enable_v1: bool, dual_endpoints: bool) -> &'static [(&'static str, &'static str)] {
	match (enable_v1, dual_endpoints) {
		(true, true) => &[("", ""), ("/v2", "../"), ("/v2/pruned", "../../")],
		(true, false) => &[("", ""), ("/v2", "../")],
		(false, true) => &[("/v2", "../"), ("/v2/pruned", "../../")],
		(false, false) => &[("/v2", "../")],
	}
}

fn compute_symlink_count(
	reference_timestamp: u64,
	granularity_interval: u64,
	snapshot_scopes: &[u64],
	bound_symlinks_to_scope: bool,
	max_symlink_count: Option<u64>,
) -> u64 {
	// Jan 1, 2022 00:00:00 UTC, a few months before RGS server was released.
	const RGS_HISTORY_EPOCH: u64 = 1_640_995_200;
	let history_count =
		reference_timestamp.saturating_sub(RGS_HISTORY_EPOCH) / granularity_interval;
	let mut symlink_count = if bound_symlinks_to_scope {
		let max_finite_scope = snapshot_scopes
			.iter()
			.copied()
			.filter(|&s| s != u64::MAX)
			.max()
			.unwrap_or(0);
		let bounded_count = (max_finite_scope / granularity_interval).saturating_add(1);
		std::cmp::min(history_count.max(1), bounded_count)
	} else {
		history_count
	};
	if let Some(max_symlink_count) = max_symlink_count {
		// this is primarily useful for testing
		symlink_count = std::cmp::min(symlink_count, max_symlink_count);
	}
	symlink_count
}

fn compute_snapshot_scopes(snapshot_interval: u64, max_snapshot_scope: u64) -> Vec<u64> {
	let mut snapshot_scopes = Vec::new();
	let mut current_scope = snapshot_interval;
	loop {
		snapshot_scopes.push(current_scope);
		if current_scope >= max_snapshot_scope {
			snapshot_scopes.push(u64::MAX);
			break;
		}
		current_scope = current_scope.saturating_mul(2);
	}
	snapshot_scopes
}

fn next_snapshot_sleep_secs(
	reference_timestamp: u64,
	current_time: u64,
	snapshot_interval: u64,
) -> u64 {
	// Keep a 5-second margin past the slot boundary so rounding lands on the new slot.
	const BOUNDARY_MARGIN_SECS: u64 = 5;
	let current_slot = current_time - (current_time % snapshot_interval);
	if current_slot > reference_timestamp {
		BOUNDARY_MARGIN_SECS.saturating_sub(current_time - current_slot)
	} else {
		let remainder = current_time % snapshot_interval;
		(snapshot_interval - remainder).saturating_add(BOUNDARY_MARGIN_SECS)
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::path::PathBuf;
	use std::sync::atomic::{AtomicU64, Ordering};

	use crate::types::tests::TestLogger;

	struct TempCacheDir(PathBuf);

	impl TempCacheDir {
		fn new(label: &str) -> Self {
			static COUNTER: AtomicU64 = AtomicU64::new(0);
			let id = COUNTER.fetch_add(1, Ordering::Relaxed);
			let dir = std::env::temp_dir().join(format!(
				"rgs-swap-test-{}-{}-{}",
				label,
				std::process::id(),
				id
			));
			if dir.exists() {
				fs::remove_dir_all(&dir).unwrap();
			}
			fs::create_dir_all(&dir).unwrap();
			Self(dir)
		}

		fn path_str(&self) -> String {
			self.0.to_string_lossy().into_owned()
		}
	}

	impl Drop for TempCacheDir {
		fn drop(&mut self) {
			let _ = fs::remove_dir_all(&self.0);
		}
	}

	fn seed_generation(snap_dir: &str, sym_dir: &str, gen: &str) {
		let snap_v2 = format!("{}/v2", snap_dir);
		let sym_v2 = format!("{}/v2", sym_dir);
		fs::create_dir_all(&snap_v2).unwrap();
		fs::create_dir_all(&sym_v2).unwrap();

		let scoped_file = format!("snapshot__gen-{}.lngossip", gen);
		fs::write(format!("{}/{}", snap_v2, scoped_file), format!("scoped-{}", gen)).unwrap();
		fs::write(format!("{}/empty_delta.lngossip", snap_v2), format!("empty-{}", gen)).unwrap();
		fs::write(format!("{}/update_time.txt", sym_dir), gen).unwrap();

		symlink(format!("../../snapshots/v2/{}", scoped_file), format!("{}/0.bin", sym_v2)).unwrap();
		symlink("../../snapshots/v2/empty_delta.lngossip", format!("{}/ref.bin", sym_v2)).unwrap();
	}

	fn assert_live_generation(cache: &str, gen: &str) {
		assert_eq!(
			fs::read_to_string(format!("{}/symlinks/v2/0.bin", cache)).unwrap(),
			format!("scoped-{}", gen)
		);
		assert_eq!(
			fs::read_to_string(format!("{}/symlinks/v2/ref.bin", cache)).unwrap(),
			format!("empty-{}", gen)
		);
		assert_eq!(fs::read_to_string(format!("{}/symlinks/update_time.txt", cache)).unwrap(), gen);
	}

	#[test]
	fn recover_interrupted_swap_crash_point_1_snapshots_moved_aside() {
		let dir = TempCacheDir::new("crash-1");
		let cache = dir.path_str();
		let logger = Arc::new(TestLogger::with_id("swap_test".to_string()));

		seed_generation(&format!("{}/snapshots_old", cache), &format!("{}/symlinks", cache), "1");
		seed_generation(
			&format!("{}/snapshots_pending", cache),
			&format!("{}/symlinks_pending", cache),
			"2",
		);

		recover_interrupted_swap(&cache, &logger);

		assert_live_generation(&cache, "1");
		assert!(!Path::new(&format!("{}/snapshots_old", cache)).exists());
	}

	#[test]
	fn recover_interrupted_swap_crash_point_2_both_moved_aside() {
		let dir = TempCacheDir::new("crash-2");
		let cache = dir.path_str();
		let logger = Arc::new(TestLogger::with_id("swap_test".to_string()));

		seed_generation(
			&format!("{}/snapshots_old", cache),
			&format!("{}/symlinks_old", cache),
			"1",
		);
		seed_generation(
			&format!("{}/snapshots_pending", cache),
			&format!("{}/symlinks_pending", cache),
			"2",
		);

		recover_interrupted_swap(&cache, &logger);

		assert_live_generation(&cache, "1");
		assert!(!Path::new(&format!("{}/snapshots_old", cache)).exists());
		assert!(!Path::new(&format!("{}/symlinks_old", cache)).exists());
	}

	#[test]
	fn recover_interrupted_swap_crash_mid_rollback_restores_matching_old_symlinks() {
		let dir = TempCacheDir::new("crash-mid-rollback");
		let cache = dir.path_str();
		let logger = Arc::new(TestLogger::with_id("swap_test".to_string()));

		// Crash after snapshots_old -> snapshots during rollback: snapshots_pending still exists,
		// so recovery must finish rolling back symlinks_old instead of rolling forward symlinks_pending.
		seed_generation(&format!("{}/snapshots", cache), &format!("{}/symlinks_old", cache), "1");
		seed_generation(
			&format!("{}/snapshots_pending", cache),
			&format!("{}/symlinks_pending", cache),
			"2",
		);

		recover_interrupted_swap(&cache, &logger);

		assert_live_generation(&cache, "1");
		assert!(!Path::new(&format!("{}/symlinks_old", cache)).exists());
	}

	#[test]
	fn recover_interrupted_swap_crash_point_3_rolls_forward_pending_symlinks() {
		for with_old in [true, false] {
			let dir = TempCacheDir::new(if with_old { "crash-3-old" } else { "crash-3-fresh" });
			let cache = dir.path_str();
			let logger = Arc::new(TestLogger::with_id("swap_test".to_string()));

			// Crash after snapshots_pending -> snapshots and before symlinks_pending -> symlinks:
			// snapshots_pending is gone while symlinks_pending remains.
			if with_old {
				seed_generation(
					&format!("{}/snapshots_old", cache),
					&format!("{}/symlinks_old", cache),
					"1",
				);
			}
			seed_generation(
				&format!("{}/snapshots", cache),
				&format!("{}/symlinks_pending", cache),
				"2",
			);

			recover_interrupted_swap(&cache, &logger);

			assert_live_generation(&cache, "2");
			assert!(!Path::new(&format!("{}/symlinks_pending", cache)).exists());
		}
	}

	#[test]
	fn recover_interrupted_swap_crash_point_4_leaves_finalized_untouched() {
		let dir = TempCacheDir::new("crash-4");
		let cache = dir.path_str();
		let logger = Arc::new(TestLogger::with_id("swap_test".to_string()));

		seed_generation(&format!("{}/snapshots", cache), &format!("{}/symlinks", cache), "2");
		seed_generation(
			&format!("{}/snapshots_old", cache),
			&format!("{}/symlinks_old", cache),
			"1",
		);

		recover_interrupted_swap(&cache, &logger);

		assert_live_generation(&cache, "2");
		assert!(Path::new(&format!("{}/snapshots_old", cache)).exists());
		assert!(Path::new(&format!("{}/symlinks_old", cache)).exists());
	}

	#[test]
	fn swap_pending_directories_replaces_finalized_and_removes_old() {
		let dir = TempCacheDir::new("swap");
		let cache = dir.path_str();

		let pending_snap = format!("{}/snapshots_pending", cache);
		let pending_sym = format!("{}/symlinks_pending", cache);
		let final_snap = format!("{}/snapshots", cache);
		let final_sym = format!("{}/symlinks", cache);
		let old_snap = format!("{}/snapshots_old", cache);
		let old_sym = format!("{}/symlinks_old", cache);

		// First swap with no pre-existing finalized directories.
		fs::create_dir_all(&pending_snap).unwrap();
		fs::write(format!("{}/gen", pending_snap), "1").unwrap();
		fs::create_dir_all(&pending_sym).unwrap();
		fs::write(format!("{}/gen", pending_sym), "1").unwrap();

		Snapshotter::<Arc<TestLogger>>::swap_pending_directories(
			&pending_snap,
			&pending_sym,
			&final_snap,
			&final_sym,
			&old_snap,
			&old_sym,
		);
		assert_eq!(fs::read_to_string(format!("{}/gen", final_snap)).unwrap(), "1");
		assert_eq!(fs::read_to_string(format!("{}/gen", final_sym)).unwrap(), "1");
		assert!(!Path::new(&pending_snap).exists());
		assert!(!Path::new(&pending_sym).exists());
		assert!(!Path::new(&old_snap).exists());
		assert!(!Path::new(&old_sym).exists());

		// Second swap with pre-existing finalized dirs and leftover *_old dirs.
		fs::create_dir_all(&old_snap).unwrap();
		fs::create_dir_all(&old_sym).unwrap();
		fs::create_dir_all(&pending_snap).unwrap();
		fs::write(format!("{}/gen", pending_snap), "2").unwrap();
		fs::create_dir_all(&pending_sym).unwrap();
		fs::write(format!("{}/gen", pending_sym), "2").unwrap();

		Snapshotter::<Arc<TestLogger>>::swap_pending_directories(
			&pending_snap,
			&pending_sym,
			&final_snap,
			&final_sym,
			&old_snap,
			&old_sym,
		);
		assert_eq!(fs::read_to_string(format!("{}/gen", final_snap)).unwrap(), "2");
		assert_eq!(fs::read_to_string(format!("{}/gen", final_sym)).unwrap(), "2");
		assert!(!Path::new(&pending_snap).exists());
		assert!(!Path::new(&pending_sym).exists());
		assert!(!Path::new(&old_snap).exists());
		assert!(!Path::new(&old_sym).exists());
	}

	#[test]
	fn compute_snapshot_scopes_for_hourly_three_hourly_and_wide_intervals() {
		let hourly = compute_snapshot_scopes(3_600, config::MAX_SNAPSHOT_SCOPE as u64);
		assert_eq!(
			hourly,
			vec![
				3_600,
				7_200,
				14_400,
				28_800,
				57_600,
				115_200,
				230_400,
				460_800,
				921_600,
				1_843_200,
				u64::MAX,
			]
		);
		assert_eq!(hourly.len(), 11);
		assert_eq!(hourly[hourly.len() - 2], 512 * 3_600);

		let three_hourly = compute_snapshot_scopes(10_800, config::MAX_SNAPSHOT_SCOPE as u64);
		assert_eq!(three_hourly.len(), 10);
		assert_eq!(three_hourly[three_hourly.len() - 2], 768 * 3_600);

		let huge = compute_snapshot_scopes(u32::MAX as u64, config::MAX_SNAPSHOT_SCOPE as u64);
		assert_eq!(huge, vec![u32::MAX as u64, u64::MAX]);
	}

	#[test]
	fn next_snapshot_sleep_secs_does_not_skip_crossed_slot() {
		assert_eq!(next_snapshot_sleep_secs(3_600, 3_660, 3_600), 3_545);
		assert_eq!(next_snapshot_sleep_secs(3_600, 7_200, 3_600), 5);
		assert_eq!(next_snapshot_sleep_secs(3_600, 7_202, 3_600), 3);
		assert_eq!(next_snapshot_sleep_secs(3_600, 7_205, 3_600), 0);
		assert_eq!(next_snapshot_sleep_secs(3_600, 7_260, 3_600), 0);
		assert_eq!(next_snapshot_sleep_secs(7_200, 3_660, 3_600), 3_545);
	}

	#[test]
	fn active_suffixes_respects_enable_v1_and_dual_endpoints() {
		assert_eq!(active_suffixes(true, true), &[("", ""), ("/v2", "../"), ("/v2/pruned", "../../")]);
		assert_eq!(active_suffixes(true, false), &[("", ""), ("/v2", "../")]);
		assert_eq!(active_suffixes(false, true), &[("/v2", "../"), ("/v2/pruned", "../../")]);
		assert_eq!(active_suffixes(false, false), &[("/v2", "../")]);
	}

	#[test]
	fn compute_symlink_count_bounds_to_max_finite_scope() {
		let ts_2027 = 1_798_761_600u64;
		let scopes_1h = compute_snapshot_scopes(3_600, config::MAX_SNAPSHOT_SCOPE as u64);
		let scopes_3h = compute_snapshot_scopes(10_800, config::MAX_SNAPSHOT_SCOPE as u64);

		// Add 1 for the dummy <reference>.bin link when comparing total links per variant.
		assert_eq!(compute_symlink_count(ts_2027, 3_600, &scopes_1h, true, None) + 1, 514);
		assert_eq!(compute_symlink_count(ts_2027, 3_600, &scopes_3h, true, None) + 1, 770);
		assert_eq!(compute_symlink_count(ts_2027, 10_800, &scopes_3h, true, None) + 1, 258);
		assert_eq!(compute_symlink_count(ts_2027, 3_600, &scopes_1h, false, None), 43_824);
		assert_eq!(compute_symlink_count(ts_2027, 3_600, &scopes_1h, true, Some(10)), 10);
		assert_eq!(compute_symlink_count(1_600_000_000, 3_600, &scopes_1h, true, None), 1);
	}
}
