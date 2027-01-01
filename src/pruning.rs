use std::collections::{HashMap, HashSet};
use std::env;
use std::ffi::OsString;
use std::fmt;
use std::num::ParseIntError;

use bitcoin::hashes::hex::{FromHex, HexToBytesError};
use bitcoin::secp256k1::{self, PublicKey};
use lightning::routing::gossip::NodeId;

pub const ENV_MAX_CHANNELS: &str = "RAPID_GOSSIP_SYNC_SERVER_PRUNE_MAX_CHANNELS";
pub const ENV_MAX_NODES: &str = "RAPID_GOSSIP_SYNC_SERVER_PRUNE_MAX_NODES";
pub const ENV_MIN_CAPACITY_SATS: &str = "RAPID_GOSSIP_SYNC_SERVER_PRUNE_MIN_CAPACITY_SATS";
pub const ENV_PINNED_NODES: &str = "RAPID_GOSSIP_SYNC_SERVER_PRUNE_PINNED_NODES";
pub const ENV_HYSTERESIS_BPS: &str = "RAPID_GOSSIP_SYNC_SERVER_PRUNE_HYSTERESIS_BPS";
pub const ENV_DISABLE_GRACE_SECS: &str = "RAPID_GOSSIP_SYNC_SERVER_PRUNE_DISABLE_GRACE_SECS";

pub const DEFAULT_HYSTERESIS_BPS: u32 = 2_000;
pub const MAX_HYSTERESIS_BPS: u32 = 10_000;
pub const DEFAULT_DISABLE_GRACE_SECS: u64 = 86_400;
pub const MIN_MAX_NODES: usize = 2;

const COMPRESSED_PUBKEY_HEX_LEN: usize = 66;
const BPS_DENOMINATOR: u128 = 10_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PubkeyParseError {
	/// Compressed secp256k1 public keys require 66 hex characters (33 bytes).
	WrongLength { len: usize },
	InvalidHex(HexToBytesError),
	InvalidCurvePoint(secp256k1::Error),
}

impl fmt::Display for PubkeyParseError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			PubkeyParseError::WrongLength { len } => write!(
				f,
				"expected {} hex characters for a compressed secp256k1 public key, got {}",
				COMPRESSED_PUBKEY_HEX_LEN, len
			),
			PubkeyParseError::InvalidHex(err) => write!(f, "invalid hex: {}", err),
			PubkeyParseError::InvalidCurvePoint(err) => {
				write!(f, "invalid compressed secp256k1 public key: {}", err)
			}
		}
	}
}

impl std::error::Error for PubkeyParseError {
	fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
		match self {
			PubkeyParseError::WrongLength { .. } => None,
			PubkeyParseError::InvalidHex(err) => Some(err),
			PubkeyParseError::InvalidCurvePoint(err) => Some(err),
		}
	}
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PruningConfigError {
	NonUtf8EnvVar {
		var: &'static str,
		value: OsString,
	},
	InvalidInteger {
		var: &'static str,
		value: String,
		source: ParseIntError,
	},
	MaxChannelsZero,
	MaxNodesTooSmall {
		value: usize,
	},
	HysteresisBpsOutOfRange {
		value: u32,
	},
	InvalidPinnedNodePubkey {
		index: usize,
		value: String,
		reason: PubkeyParseError,
	},
	PinnedNodesExceedMaxNodes {
		pinned_count: usize,
		max_nodes: usize,
	},
}

impl fmt::Display for PruningConfigError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			PruningConfigError::NonUtf8EnvVar { var, value } => {
				write!(f, "{} must be valid UTF-8 (got {:?})", var, value)
			}
			PruningConfigError::InvalidInteger { var, value, source } => {
				write!(f, "{} has invalid integer value {:?}: {}", var, value, source)
			}
			PruningConfigError::MaxChannelsZero => {
				write!(f, "{} must be at least 1", ENV_MAX_CHANNELS)
			}
			PruningConfigError::MaxNodesTooSmall { value } => {
				write!(f, "{} must be at least {} (got {})", ENV_MAX_NODES, MIN_MAX_NODES, value)
			}
			PruningConfigError::HysteresisBpsOutOfRange { value } => {
				write!(
					f,
					"{} must be between 0 and {} (got {})",
					ENV_HYSTERESIS_BPS, MAX_HYSTERESIS_BPS, value
				)
			}
			PruningConfigError::InvalidPinnedNodePubkey { index, value, reason } => {
				write!(
					f,
					"{} entry {} ({:?}) is invalid: {}",
					ENV_PINNED_NODES, index, value, reason
				)
			}
			PruningConfigError::PinnedNodesExceedMaxNodes { pinned_count, max_nodes } => {
				write!(
					f,
					"{} has {} distinct nodes, exceeding {} ({})",
					ENV_PINNED_NODES, pinned_count, ENV_MAX_NODES, max_nodes
				)
			}
		}
	}
}

impl std::error::Error for PruningConfigError {
	fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
		match self {
			PruningConfigError::InvalidInteger { source, .. } => Some(source),
			PruningConfigError::InvalidPinnedNodePubkey { reason, .. } => Some(reason),
			_ => None,
		}
	}
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PruningConfig {
	/// Upper bound on kept channels (`>= 1` when `Some`).
	pub max_channels: Option<usize>,
	/// Upper bound on kept nodes (`>= 2` when `Some`).
	pub max_nodes: Option<usize>,
	/// Minimum channel funding capacity in satoshis for non-pinned channels.
	pub min_capacity_sats: u64,
	/// Nodes whose incident channels bypass `min_capacity_sats` and rank ahead of non-pinned entries.
	pub pinned_nodes: HashSet<NodeId>,
	/// Incumbent capacity bonus in basis points (`0..=10000`).
	pub hysteresis_bps: u32,
	/// Seconds an incumbent channel disabled in both directions retains active-tier priority.
	pub disable_grace_secs: u64,
}

impl PruningConfig {
	pub fn unbounded() -> Self {
		Self {
			max_channels: None,
			max_nodes: None,
			min_capacity_sats: 0,
			pinned_nodes: HashSet::new(),
			hysteresis_bps: DEFAULT_HYSTERESIS_BPS,
			disable_grace_secs: DEFAULT_DISABLE_GRACE_SECS,
		}
	}

	pub fn is_active(&self) -> bool {
		self.max_channels.is_some() || self.max_nodes.is_some() || self.min_capacity_sats > 0
	}

	pub fn validate(&self) -> Result<(), PruningConfigError> {
		if self.max_channels == Some(0) {
			return Err(PruningConfigError::MaxChannelsZero);
		}
		if let Some(max_nodes) = self.max_nodes {
			if max_nodes < MIN_MAX_NODES {
				return Err(PruningConfigError::MaxNodesTooSmall { value: max_nodes });
			}
			if self.pinned_nodes.len() > max_nodes {
				return Err(PruningConfigError::PinnedNodesExceedMaxNodes {
					pinned_count: self.pinned_nodes.len(),
					max_nodes,
				});
			}
		}
		if self.hysteresis_bps > MAX_HYSTERESIS_BPS {
			return Err(PruningConfigError::HysteresisBpsOutOfRange {
				value: self.hysteresis_bps,
			});
		}
		Ok(())
	}

	pub fn from_env() -> Result<Self, PruningConfigError> {
		Self::from_lookup_result(|var| map_env_var(var, env::var(var)))
	}

	pub fn from_lookup<F>(lookup: F) -> Result<Self, PruningConfigError>
	where
		F: Fn(&str) -> Option<String>,
	{
		Self::from_lookup_result(|var| Ok(lookup(var)))
	}

	fn from_lookup_result<F>(lookup: F) -> Result<Self, PruningConfigError>
	where
		F: Fn(&'static str) -> Result<Option<String>, PruningConfigError>,
	{
		let max_channels = match lookup(ENV_MAX_CHANNELS)? {
			Some(raw) => {
				let parsed = raw.parse::<usize>().map_err(|source| {
					PruningConfigError::InvalidInteger {
						var: ENV_MAX_CHANNELS,
						value: raw,
						source,
					}
				})?;
				Some(parsed)
			}
			None => None,
		};

		let max_nodes = match lookup(ENV_MAX_NODES)? {
			Some(raw) => {
				let parsed = raw.parse::<usize>().map_err(|source| {
					PruningConfigError::InvalidInteger {
						var: ENV_MAX_NODES,
						value: raw,
						source,
					}
				})?;
				Some(parsed)
			}
			None => None,
		};

		let min_capacity_sats = match lookup(ENV_MIN_CAPACITY_SATS)? {
			Some(raw) => raw.parse::<u64>().map_err(|source| {
				PruningConfigError::InvalidInteger {
					var: ENV_MIN_CAPACITY_SATS,
					value: raw,
					source,
				}
			})?,
			None => 0,
		};

		let mut pinned_nodes = HashSet::new();
		if let Some(raw) = lookup(ENV_PINNED_NODES)? {
			for (index, entry) in raw.split(',').enumerate() {
				let trimmed = entry.trim();
				if trimmed.is_empty() {
					continue;
				}
				let node_id = parse_compressed_node_id(trimmed).map_err(|reason| {
					PruningConfigError::InvalidPinnedNodePubkey {
						index,
						value: trimmed.to_string(),
						reason,
					}
				})?;
				pinned_nodes.insert(node_id);
			}
		}

		let hysteresis_bps = match lookup(ENV_HYSTERESIS_BPS)? {
			Some(raw) => raw.parse::<u32>().map_err(|source| {
				PruningConfigError::InvalidInteger {
					var: ENV_HYSTERESIS_BPS,
					value: raw,
					source,
				}
			})?,
			None => DEFAULT_HYSTERESIS_BPS,
		};

		let disable_grace_secs = match lookup(ENV_DISABLE_GRACE_SECS)? {
			Some(raw) => raw.parse::<u64>().map_err(|source| {
				PruningConfigError::InvalidInteger {
					var: ENV_DISABLE_GRACE_SECS,
					value: raw,
					source,
				}
			})?,
			None => DEFAULT_DISABLE_GRACE_SECS,
		};

		let config = Self {
			max_channels,
			max_nodes,
			min_capacity_sats,
			pinned_nodes,
			hysteresis_bps,
			disable_grace_secs,
		};
		config.validate()?;
		Ok(config)
	}
}

fn map_env_var(
	var: &'static str,
	result: Result<String, env::VarError>,
) -> Result<Option<String>, PruningConfigError> {
	match result {
		Ok(value) => Ok(Some(value)),
		Err(env::VarError::NotPresent) => Ok(None),
		Err(env::VarError::NotUnicode(value)) => {
			Err(PruningConfigError::NonUtf8EnvVar { var, value })
		}
	}
}

fn parse_compressed_node_id(hex: &str) -> Result<NodeId, PubkeyParseError> {
	// Check length before PublicKey::from_slice, which otherwise accepts 65-byte uncompressed keys.
	if hex.len() != COMPRESSED_PUBKEY_HEX_LEN {
		return Err(PubkeyParseError::WrongLength { len: hex.len() });
	}
	let bytes = Vec::from_hex(hex).map_err(PubkeyParseError::InvalidHex)?;
	let pubkey = PublicKey::from_slice(&bytes).map_err(PubkeyParseError::InvalidCurvePoint)?;
	Ok(NodeId::from_pubkey(&pubkey))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CandidateChannel {
	pub scid: u64,
	pub node_one: NodeId,
	pub node_two: NodeId,
	pub capacity_sats: u64,
	pub dir0_enabled: bool,
	pub dir1_enabled: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrevChannelState {
	pub last_entered_at: u32,
	pub first_disabled_at: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrevNodeState {
	pub details_entered_at: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PreviousPrunedState {
	pub channels: HashMap<u64, PrevChannelState>,
	pub nodes: HashMap<NodeId, PrevNodeState>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrunedSelection {
	/// Sorted ascending.
	pub selected_channels: Vec<u64>,
	/// Sorted ascending by compressed bytes; equals `endpoints(selected_channels)`.
	pub selected_nodes: Vec<NodeId>,
	pub next_state: PreviousPrunedState,
	/// Count before `min_capacity_sats` filtering.
	pub candidate_channels: usize,
	/// Distinct endpoints in `candidates` before `min_capacity_sats` filtering.
	pub candidate_nodes: usize,
	/// Configured pinned nodes with zero incident channels in `candidates`.
	pub unmatched_pinned_nodes: usize,
	pub pinned_channels_candidate: usize,
	/// Pinned channels whose endpoints both survived Stage 1.
	pub pinned_channels_induced: usize,
	pub pinned_channels_kept: usize,
	pub entered_channels: usize,
	pub evicted_channels: usize,
	pub entered_nodes: usize,
	pub evicted_nodes: usize,
}

struct EvaluatedChannel {
	scid: u64,
	node_one: NodeId,
	node_two: NodeId,
	capacity_sats: u64,
	is_pinned: bool,
	effective_active: bool,
	effective_capacity: u128,
	next_first_disabled_at: Option<u32>,
}

struct NodeStats {
	protection_tier: u8,
	pinned_link_capacity_sats: u128,
	raw_active_capacity: u128,
	total_capacity: u128,
	active_neighbors: HashSet<NodeId>,
}

struct RankedNode {
	node_id: NodeId,
	protection_tier: u8,
	pinned_link_capacity_sats: u128,
	has_active: bool,
	effective_node_capacity: u128,
	raw_active_capacity: u128,
	total_capacity: u128,
	active_neighbor_count: usize,
}

fn apply_hysteresis(capacity: u128, is_incumbent: bool, hysteresis_bps: u32) -> u128 {
	if is_incumbent {
		let factor = BPS_DENOMINATOR + u128::from(hysteresis_bps);
		capacity.saturating_mul(factor) / BPS_DENOMINATOR
	} else {
		capacity
	}
}

fn record_node_incident(
	stats_by_node: &mut HashMap<NodeId, NodeStats>,
	node: NodeId,
	other: NodeId,
	channel: &EvaluatedChannel,
	pinned_nodes: &HashSet<NodeId>,
) {
	let entry = stats_by_node.entry(node).or_insert_with(|| NodeStats {
		protection_tier: if pinned_nodes.contains(&node) { 2 } else { 0 },
		pinned_link_capacity_sats: 0,
		raw_active_capacity: 0,
		total_capacity: 0,
		active_neighbors: HashSet::new(),
	});

	if pinned_nodes.contains(&other) {
		if entry.protection_tier == 0 {
			entry.protection_tier = 1;
		}
		entry.pinned_link_capacity_sats = entry
			.pinned_link_capacity_sats
			.saturating_add(u128::from(channel.capacity_sats));
	}

	entry.total_capacity = entry
		.total_capacity
		.saturating_add(u128::from(channel.capacity_sats));

	if channel.effective_active {
		entry.raw_active_capacity = entry
			.raw_active_capacity
			.saturating_add(u128::from(channel.capacity_sats));
		entry.active_neighbors.insert(other);
	}
}

fn select_candidate_nodes(
	post_floor_channels: &[EvaluatedChannel],
	config: &PruningConfig,
	prev: &PreviousPrunedState,
) -> HashSet<NodeId> {
	let mut post_floor_nodes = HashSet::new();
	for c in post_floor_channels {
		post_floor_nodes.insert(c.node_one);
		post_floor_nodes.insert(c.node_two);
	}

	let max_nodes = match config.max_nodes {
		Some(limit) if post_floor_nodes.len() > limit => limit,
		_ => return post_floor_nodes,
	};

	let mut stats_by_node: HashMap<NodeId, NodeStats> =
		HashMap::with_capacity(post_floor_nodes.len());
	for c in post_floor_channels {
		record_node_incident(
			&mut stats_by_node,
			c.node_one,
			c.node_two,
			c,
			&config.pinned_nodes,
		);
		if c.node_two != c.node_one {
			record_node_incident(
				&mut stats_by_node,
				c.node_two,
				c.node_one,
				c,
				&config.pinned_nodes,
			);
		}
	}

	let mut ranked_nodes: Vec<RankedNode> = stats_by_node
		.into_iter()
		.map(|(node_id, stats)| {
			let is_incumbent = prev.nodes.contains_key(&node_id);
			let effective_node_capacity = apply_hysteresis(
				stats.raw_active_capacity,
				is_incumbent,
				config.hysteresis_bps,
			);
			RankedNode {
				node_id,
				protection_tier: stats.protection_tier,
				pinned_link_capacity_sats: stats.pinned_link_capacity_sats,
				has_active: stats.raw_active_capacity > 0,
				effective_node_capacity,
				raw_active_capacity: stats.raw_active_capacity,
				total_capacity: stats.total_capacity,
				active_neighbor_count: stats.active_neighbors.len(),
			}
		})
		.collect();

	ranked_nodes.sort_unstable_by(|a, b| {
		b.protection_tier
			.cmp(&a.protection_tier)
			.then_with(|| b.pinned_link_capacity_sats.cmp(&a.pinned_link_capacity_sats))
			.then_with(|| b.has_active.cmp(&a.has_active))
			.then_with(|| b.effective_node_capacity.cmp(&a.effective_node_capacity))
			.then_with(|| b.raw_active_capacity.cmp(&a.raw_active_capacity))
			.then_with(|| b.total_capacity.cmp(&a.total_capacity))
			.then_with(|| b.active_neighbor_count.cmp(&a.active_neighbor_count))
			.then_with(|| a.node_id.as_slice().cmp(b.node_id.as_slice()))
	});

	ranked_nodes
		.into_iter()
		.take(max_nodes)
		.map(|n| n.node_id)
		.collect()
}

fn select_induced_channels(
	post_floor_channels: Vec<EvaluatedChannel>,
	v_cand: &HashSet<NodeId>,
	max_channels: Option<usize>,
) -> (Vec<EvaluatedChannel>, usize) {
	let mut selected_eval: Vec<EvaluatedChannel> = post_floor_channels
		.into_iter()
		.filter(|c| v_cand.contains(&c.node_one) && v_cand.contains(&c.node_two))
		.collect();
	let pinned_channels_induced = selected_eval.iter().filter(|c| c.is_pinned).count();

	if let Some(limit) = max_channels {
		if selected_eval.len() > limit {
			selected_eval.sort_unstable_by(|a, b| {
				b.is_pinned
					.cmp(&a.is_pinned)
					.then_with(|| b.effective_active.cmp(&a.effective_active))
					.then_with(|| b.effective_capacity.cmp(&a.effective_capacity))
					.then_with(|| b.capacity_sats.cmp(&a.capacity_sats))
					.then_with(|| a.scid.cmp(&b.scid))
			});
			selected_eval.truncate(limit);
		}
	}

	(selected_eval, pinned_channels_induced)
}

/// Precondition: `candidates` contains distinct `scid` values.
///
/// Guarantees `selected_channels.len() <= max_channels`, `selected_nodes.len() <= max_nodes`,
/// and `selected_nodes == endpoints(selected_channels)`. Retained channels, and retained nodes
/// that already have a details stamp and still have details, keep their previous stamp unless
/// `force_restamp_all`; new or force-restamped entries get `stamp_ts.max(reference_timestamp)`,
/// and nodes without details get `None`.
pub fn select_pruned_graph(
	candidates: &[CandidateChannel],
	nodes_with_details: &HashSet<NodeId>,
	config: &PruningConfig,
	prev: &PreviousPrunedState,
	reference_timestamp: u32,
	stamp_ts: u32,
	force_restamp_all: bool,
) -> PrunedSelection {
	let effective_stamp_ts = stamp_ts.max(reference_timestamp);
	let candidate_channels = candidates.len();

	let mut all_candidate_nodes = HashSet::with_capacity(candidates.len());
	#[cfg(debug_assertions)]
	let mut seen_scids = HashSet::with_capacity(candidates.len());
	let mut pinned_channels_candidate = 0usize;
	let mut post_floor_channels = Vec::with_capacity(candidates.len());

	for c in candidates {
		#[cfg(debug_assertions)]
		debug_assert!(seen_scids.insert(c.scid), "duplicate candidate scid {}", c.scid);
		all_candidate_nodes.insert(c.node_one);
		all_candidate_nodes.insert(c.node_two);

		let is_pinned = config.pinned_nodes.contains(&c.node_one)
			|| config.pinned_nodes.contains(&c.node_two);
		if is_pinned {
			pinned_channels_candidate += 1;
		} else if c.capacity_sats < config.min_capacity_sats {
			continue;
		}

		let raw_active = c.dir0_enabled || c.dir1_enabled;
		let next_first_disabled_at = if raw_active {
			None
		} else {
			prev.channels
				.get(&c.scid)
				.and_then(|p| p.first_disabled_at)
				.filter(|&t| t <= reference_timestamp)
				.or(Some(reference_timestamp))
		};

		let was_included = prev.channels.contains_key(&c.scid);
		let within_disable_grace = was_included
			&& next_first_disabled_at.map_or(false, |t| {
				u64::from(reference_timestamp.saturating_sub(t)) < config.disable_grace_secs
			});
		let effective_active = raw_active || within_disable_grace;
		let effective_capacity =
			apply_hysteresis(u128::from(c.capacity_sats), was_included, config.hysteresis_bps);

		post_floor_channels.push(EvaluatedChannel {
			scid: c.scid,
			node_one: c.node_one,
			node_two: c.node_two,
			capacity_sats: c.capacity_sats,
			is_pinned,
			effective_active,
			effective_capacity,
			next_first_disabled_at,
		});
	}

	let candidate_nodes = all_candidate_nodes.len();
	let unmatched_pinned_nodes = config
		.pinned_nodes
		.iter()
		.filter(|node_id| !all_candidate_nodes.contains(node_id))
		.count();
	let v_cand = select_candidate_nodes(&post_floor_channels, config, prev);
	let (selected_eval, pinned_channels_induced) =
		select_induced_channels(post_floor_channels, &v_cand, config.max_channels);

	let mut selected_channels = Vec::with_capacity(selected_eval.len());
	let mut next_channels = HashMap::with_capacity(selected_eval.len());
	let mut selected_node_set = HashSet::new();
	let mut pinned_channels_kept = 0usize;

	for c in selected_eval {
		if c.is_pinned {
			pinned_channels_kept += 1;
		}
		let last_entered_at = if force_restamp_all {
			effective_stamp_ts
		} else {
			prev.channels
				.get(&c.scid)
				.map_or(effective_stamp_ts, |p| p.last_entered_at)
		};
		next_channels.insert(
			c.scid,
			PrevChannelState {
				last_entered_at,
				first_disabled_at: c.next_first_disabled_at,
			},
		);
		selected_channels.push(c.scid);
		selected_node_set.insert(c.node_one);
		selected_node_set.insert(c.node_two);
	}
	selected_channels.sort_unstable();

	let mut selected_nodes: Vec<NodeId> = selected_node_set.into_iter().collect();
	selected_nodes.sort_unstable_by(|a, b| a.as_slice().cmp(b.as_slice()));

	let mut next_nodes = HashMap::with_capacity(selected_nodes.len());
	for &node_id in &selected_nodes {
		let details_entered_at = if !nodes_with_details.contains(&node_id) {
			None
		} else if force_restamp_all {
			Some(effective_stamp_ts)
		} else {
			Some(
				prev.nodes
					.get(&node_id)
					.and_then(|p| p.details_entered_at)
					.unwrap_or(effective_stamp_ts),
			)
		};
		next_nodes.insert(node_id, PrevNodeState { details_entered_at });
	}

	let entered_channels = next_channels
		.keys()
		.filter(|scid| !prev.channels.contains_key(scid))
		.count();
	let evicted_channels = prev
		.channels
		.keys()
		.filter(|scid| !next_channels.contains_key(scid))
		.count();
	let entered_nodes = next_nodes
		.keys()
		.filter(|node_id| !prev.nodes.contains_key(node_id))
		.count();
	let evicted_nodes = prev
		.nodes
		.keys()
		.filter(|node_id| !next_nodes.contains_key(node_id))
		.count();

	PrunedSelection {
		selected_channels,
		selected_nodes,
		next_state: PreviousPrunedState {
			channels: next_channels,
			nodes: next_nodes,
		},
		candidate_channels,
		candidate_nodes,
		unmatched_pinned_nodes,
		pinned_channels_candidate,
		pinned_channels_induced,
		pinned_channels_kept,
		entered_channels,
		evicted_channels,
		entered_nodes,
		evicted_nodes,
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::error::Error;
	use std::num::IntErrorKind;
	#[cfg(unix)]
	use std::os::unix::ffi::OsStringExt;

	use bitcoin::secp256k1::{Secp256k1, SecretKey};
	use hex_conservative::DisplayHex;

	fn test_pubkey(seed: u64) -> PublicKey {
		let secp = Secp256k1::new();
		let mut key_bytes = [0u8; 32];
		let non_zero = seed.wrapping_add(1);
		key_bytes[24..32].copy_from_slice(&non_zero.to_be_bytes());
		let sk = SecretKey::from_slice(&key_bytes).unwrap();
		PublicKey::from_secret_key(&secp, &sk)
	}

	fn test_node(seed: u64) -> NodeId {
		NodeId::from_pubkey(&test_pubkey(seed))
	}

	fn test_pubkey_hex(seed: u64) -> String {
		test_pubkey(seed).serialize().to_lower_hex_string()
	}

	fn chan(scid: u64, a: NodeId, b: NodeId, capacity_sats: u64) -> CandidateChannel {
		CandidateChannel {
			scid,
			node_one: a,
			node_two: b,
			capacity_sats,
			dir0_enabled: true,
			dir1_enabled: true,
		}
	}

	fn disabled_chan(scid: u64, a: NodeId, b: NodeId, capacity_sats: u64) -> CandidateChannel {
		CandidateChannel {
			scid,
			node_one: a,
			node_two: b,
			capacity_sats,
			dir0_enabled: false,
			dir1_enabled: false,
		}
	}

	fn lookup_from_pairs<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
		move |key| {
			pairs
				.iter()
				.find(|(k, _)| *k == key)
				.map(|(_, v)| (*v).to_string())
		}
	}

	#[test]
	fn channel_cap_and_deterministic_tie_breaking() {
		let n0 = test_node(0);
		let n1 = test_node(1);
		let n2 = test_node(2);

		let candidates = vec![
			chan(30, n0, n1, 1_000_000),
			chan(10, n0, n1, 1_000_000),
			chan(20, n1, n2, 1_000_000),
			chan(40, n0, n2, 2_000_000),
			chan(50, n0, n2, 500_000),
		];
		let config = PruningConfig {
			max_channels: Some(3),
			..PruningConfig::unbounded()
		};

		let sel = select_pruned_graph(
			&candidates,
			&HashSet::new(),
			&config,
			&PreviousPrunedState::default(),
			10_800,
			10_800,
			true,
		);

		assert_eq!(sel.selected_channels, vec![10, 20, 40]);
		assert_eq!(sel.candidate_channels, 5);
		assert_eq!(sel.candidate_nodes, 3);
		assert_eq!(sel.selected_nodes.len(), 3);
		assert_eq!(sel.entered_channels, 3);
		assert_eq!(sel.evicted_channels, 0);

		let reversed: Vec<_> = candidates.into_iter().rev().collect();
		let sel_rev = select_pruned_graph(
			&reversed,
			&HashSet::new(),
			&config,
			&PreviousPrunedState::default(),
			10_800,
			10_800,
			true,
		);
		assert_eq!(sel, sel_rev);
	}

	#[test]
	fn min_capacity_floor_filters_non_pinned_only() {
		let p = test_node(0);
		let a = test_node(1);
		let b = test_node(2);
		let c = test_node(3);

		let candidates = vec![
			chan(1, p, a, 10_000),
			chan(2, a, b, 50_000),
			chan(3, b, c, 200_000),
		];
		let mut config = PruningConfig {
			min_capacity_sats: 100_000,
			..PruningConfig::unbounded()
		};
		config.pinned_nodes.insert(p);

		let sel = select_pruned_graph(
			&candidates,
			&HashSet::new(),
			&config,
			&PreviousPrunedState::default(),
			10_800,
			10_800,
			true,
		);

		assert_eq!(sel.selected_channels, vec![1, 3]);
		assert_eq!(sel.candidate_channels, 3);
		assert_eq!(sel.candidate_nodes, 4);
		assert_eq!(sel.pinned_channels_candidate, 1);
		assert_eq!(sel.pinned_channels_kept, 1);
	}

	#[test]
	fn node_cap_bounds_induced_subgraph_when_top_channels_span_too_many_nodes() {
		let c0 = test_node(1);
		let c1 = test_node(2);
		let c2 = test_node(3);

		let l0 = test_node(10);
		let l1 = test_node(11);
		let l2 = test_node(12);
		let l3 = test_node(13);
		let l4 = test_node(14);
		let l5 = test_node(15);

		let candidates = vec![
			chan(1, l0, l1, 1_500_000),
			chan(2, l2, l3, 1_500_000),
			chan(3, l4, l5, 1_500_000),
			chan(4, c0, c1, 1_000_000),
			chan(5, c1, c2, 1_000_000),
			chan(6, c2, c0, 1_000_000),
		];
		let config = PruningConfig {
			max_channels: Some(3),
			max_nodes: Some(3),
			..PruningConfig::unbounded()
		};

		let sel = select_pruned_graph(
			&candidates,
			&HashSet::new(),
			&config,
			&PreviousPrunedState::default(),
			10_800,
			10_800,
			true,
		);

		assert_eq!(sel.selected_channels, vec![4, 5, 6]);
		assert_eq!(sel.selected_nodes.len(), 3);
		assert!(sel.selected_nodes.contains(&c0));
		assert!(sel.selected_nodes.contains(&c1));
		assert!(sel.selected_nodes.contains(&c2));
	}

	#[test]
	fn stage1_has_active_and_node_id_tie_breakers() {
		let mut ordered_pair = [test_node(10), test_node(11)];
		ordered_pair.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
		let low_id = ordered_pair[0];
		let high_id = ordered_pair[1];

		let anchor = test_node(1);
		let disabled_1 = test_node(2);
		let disabled_2 = test_node(3);

		let sel = select_pruned_graph(
			&[
				chan(1, anchor, low_id, 500_000),
				chan(2, anchor, high_id, 500_000),
				disabled_chan(3, disabled_1, disabled_2, 50_000_000),
			],
			&HashSet::new(),
			&PruningConfig {
				max_nodes: Some(2),
				..PruningConfig::unbounded()
			},
			&PreviousPrunedState::default(),
			10_800,
			10_800,
			true,
		);
		let mut expected_nodes = vec![anchor, low_id];
		expected_nodes.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
		assert_eq!(sel.selected_nodes, expected_nodes);
		assert_eq!(sel.selected_channels, vec![1]);
	}

	#[test]
	fn stage1_raw_active_capacity_tie_breaker() {
		let hub = test_node(20);
		let incumbent = test_node(21);
		let challenger = test_node(22);
		let extra_peer = test_node(23);
		let config = PruningConfig {
			max_nodes: Some(2),
			hysteresis_bps: 2_000,
			..PruningConfig::unbounded()
		};
		let prev = select_pruned_graph(
			&[chan(10, hub, incumbent, 1_000_000)],
			&HashSet::new(),
			&config,
			&PreviousPrunedState::default(),
			10_800,
			10_800,
			true,
		)
		.next_state;
		let sel = select_pruned_graph(
			&[
				chan(10, hub, incumbent, 1_000_000),
				disabled_chan(12, incumbent, extra_peer, 500_000),
				chan(11, hub, challenger, 1_200_000),
			],
			&HashSet::new(),
			&config,
			&prev,
			21_600,
			21_600,
			false,
		);
		assert_eq!(sel.selected_channels, vec![11]);
		assert!(sel.selected_nodes.contains(&challenger));
		assert!(!sel.selected_nodes.contains(&incumbent));
	}

	#[test]
	fn stage1_total_capacity_tie_breaker() {
		let mut ordered_pair = [test_node(10), test_node(11)];
		ordered_pair.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
		let low_id = ordered_pair[0];
		let high_id = ordered_pair[1];
		let hub = test_node(20);
		let extra_disabled_peer = test_node(23);

		let sel = select_pruned_graph(
			&[
				chan(20, hub, low_id, 1_000_000),
				chan(21, hub, high_id, 1_000_000),
				disabled_chan(22, high_id, extra_disabled_peer, 500_000),
			],
			&HashSet::new(),
			&PruningConfig {
				max_nodes: Some(2),
				..PruningConfig::unbounded()
			},
			&PreviousPrunedState::default(),
			10_800,
			10_800,
			true,
		);
		assert_eq!(sel.selected_channels, vec![21]);
		assert!(sel.selected_nodes.contains(&high_id));
		assert!(!sel.selected_nodes.contains(&low_id));
	}

	#[test]
	fn stage1_active_neighbor_count_tie_breaker() {
		let mut ordered_pair = [test_node(10), test_node(11)];
		ordered_pair.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
		let low_id = ordered_pair[0];
		let high_id = ordered_pair[1];
		let bridge_a = test_node(30);
		let bridge_b = test_node(31);
		let shared_top = test_node(32);

		let sel = select_pruned_graph(
			&[
				chan(30, shared_top, bridge_a, 2_000_000),
				chan(31, shared_top, bridge_b, 2_000_000),
				chan(32, low_id, bridge_a, 500_000),
				chan(33, low_id, bridge_a, 500_000),
				chan(34, high_id, bridge_a, 500_000),
				chan(35, high_id, bridge_b, 500_000),
			],
			&HashSet::new(),
			&PruningConfig {
				max_nodes: Some(4),
				..PruningConfig::unbounded()
			},
			&PreviousPrunedState::default(),
			10_800,
			10_800,
			true,
		);
		let mut expected_nodes = vec![shared_top, bridge_a, bridge_b, high_id];
		expected_nodes.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
		assert_eq!(sel.selected_nodes, expected_nodes);
		assert_eq!(sel.selected_channels, vec![30, 31, 34, 35]);
	}

	#[test]
	fn pinned_nodes_and_one_hop_neighbors_retained_unconditionally() {
		let pinned = test_node(1);
		let neighbor_small = test_node(2);
		let neighbor_large = test_node(3);
		let whale_a = test_node(4);
		let whale_b = test_node(5);

		let candidates = vec![
			disabled_chan(1, pinned, neighbor_small, 1_000),
			chan(2, pinned, neighbor_large, 50_000),
			chan(3, whale_a, whale_b, 100_000_000),
		];

		let mut config = PruningConfig {
			max_channels: Some(2),
			max_nodes: Some(3),
			min_capacity_sats: 10_000_000,
			..PruningConfig::unbounded()
		};
		config.pinned_nodes.insert(pinned);

		let sel = select_pruned_graph(
			&candidates,
			&HashSet::new(),
			&config,
			&PreviousPrunedState::default(),
			10_800,
			10_800,
			true,
		);
		assert_eq!(sel.selected_channels, vec![1, 2]);
		assert_eq!(sel.pinned_channels_candidate, 2);
		assert_eq!(sel.pinned_channels_kept, 2);

		let mut tight_nodes = PruningConfig {
			max_channels: Some(2),
			max_nodes: Some(2),
			..PruningConfig::unbounded()
		};
		tight_nodes.pinned_nodes.insert(pinned);

		let sel_tight = select_pruned_graph(
			&candidates,
			&HashSet::new(),
			&tight_nodes,
			&PreviousPrunedState::default(),
			10_800,
			10_800,
			true,
		);
		assert_eq!(sel_tight.selected_channels, vec![2]);
		assert_eq!(sel_tight.selected_nodes.len(), 2);
		assert!(sel_tight.selected_nodes.contains(&pinned));
		assert!(sel_tight.selected_nodes.contains(&neighbor_large));
		assert_eq!(sel_tight.pinned_channels_candidate, 2);
		assert_eq!(sel_tight.pinned_channels_induced, 1);
		assert_eq!(sel_tight.pinned_channels_kept, 1);
	}

	#[test]
	fn stage1_pinned_link_capacity_tie_breaker() {
		let pinned = test_node(1);
		let neighbor_large_pin = test_node(2);
		let neighbor_small_pin_whale = test_node(3);
		let whale = test_node(4);

		let mut config = PruningConfig {
			max_nodes: Some(2),
			..PruningConfig::unbounded()
		};
		config.pinned_nodes.insert(pinned);

		let sel = select_pruned_graph(
			&[
				chan(1, pinned, neighbor_large_pin, 500_000),
				chan(2, pinned, neighbor_small_pin_whale, 100_000),
				chan(3, neighbor_small_pin_whale, whale, 10_000_000),
			],
			&HashSet::new(),
			&config,
			&PreviousPrunedState::default(),
			10_800,
			10_800,
			true,
		);

		let mut expected_nodes = vec![pinned, neighbor_large_pin];
		expected_nodes.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
		assert_eq!(sel.selected_nodes, expected_nodes);
		assert_eq!(sel.selected_channels, vec![1]);
		assert_eq!(sel.pinned_channels_candidate, 2);
		assert_eq!(sel.pinned_channels_induced, 1);
		assert_eq!(sel.pinned_channels_kept, 1);
	}

	#[test]
	fn pathological_pinned_channels_exceed_max_channels_enforces_hard_cap() {
		let pinned = test_node(1);
		let peers: Vec<NodeId> = (2..=6).map(test_node).collect();
		let candidates = vec![
			chan(1, pinned, peers[0], 100_000),
			chan(2, pinned, peers[1], 500_000),
			chan(3, pinned, peers[2], 300_000),
			disabled_chan(4, pinned, peers[3], 900_000),
			chan(5, pinned, peers[4], 400_000),
		];
		let mut config = PruningConfig {
			max_channels: Some(3),
			max_nodes: Some(10),
			..PruningConfig::unbounded()
		};
		config.pinned_nodes.insert(pinned);

		let sel = select_pruned_graph(
			&candidates,
			&HashSet::new(),
			&config,
			&PreviousPrunedState::default(),
			10_800,
			10_800,
			true,
		);

		assert_eq!(sel.selected_channels, vec![2, 3, 5]);
		assert_eq!(sel.pinned_channels_candidate, 5);
		assert_eq!(sel.pinned_channels_induced, 5);
		assert_eq!(sel.pinned_channels_kept, 3);
		assert_eq!(sel.selected_nodes.len(), 4);
	}

	#[test]
	fn hysteresis_prevents_boundary_flapping_and_allows_strong_challenger() {
		let a = test_node(1);
		let b = test_node(2);
		let config = PruningConfig {
			max_channels: Some(1),
			hysteresis_bps: 2_000,
			..PruningConfig::unbounded()
		};

		let c1 = select_pruned_graph(
			&[chan(1, a, b, 1_000_000)],
			&HashSet::new(),
			&config,
			&PreviousPrunedState::default(),
			10_800,
			10_800,
			true,
		);
		assert_eq!(c1.selected_channels, vec![1]);

		for challenger_cap in [850_000, 1_150_000, 1_199_999] {
			let c2 = select_pruned_graph(
				&[chan(1, a, b, 1_000_000), chan(2, a, b, challenger_cap)],
				&HashSet::new(),
				&config,
				&c1.next_state,
				21_600,
				21_600,
				false,
			);
			assert_eq!(c2.selected_channels, vec![1]);
			assert_eq!(c2.entered_channels, 0);
			assert_eq!(c2.evicted_channels, 0);
			assert_eq!(c2.next_state.channels[&1].last_entered_at, 10_800);
		}

		for challenger_cap in [1_200_000, 1_200_001] {
			let c3 = select_pruned_graph(
				&[chan(1, a, b, 1_000_000), chan(2, a, b, challenger_cap)],
				&HashSet::new(),
				&config,
				&c1.next_state,
				32_400,
				32_400,
				false,
			);
			assert_eq!(c3.selected_channels, vec![2]);
			assert_eq!(c3.entered_channels, 1);
			assert_eq!(c3.evicted_channels, 1);
			assert_eq!(c3.next_state.channels[&2].last_entered_at, 32_400);
		}
	}

	#[test]
	fn stage1_node_hysteresis_applies_without_node_details() {
		let hub = test_node(1);
		let incumbent = test_node(2);
		let challenger = test_node(3);
		let config = PruningConfig {
			max_nodes: Some(2),
			hysteresis_bps: 2_000,
			..PruningConfig::unbounded()
		};

		let c1 = select_pruned_graph(
			&[chan(1, hub, incumbent, 1_000_000)],
			&HashSet::new(),
			&config,
			&PreviousPrunedState::default(),
			10_800,
			10_800,
			true,
		);
		assert_eq!(c1.next_state.nodes[&incumbent].details_entered_at, None);

		let c2 = select_pruned_graph(
			&[
				chan(1, hub, incumbent, 1_000_000),
				chan(2, hub, challenger, 1_150_000),
			],
			&HashSet::new(),
			&config,
			&c1.next_state,
			21_600,
			21_600,
			false,
		);
		assert_eq!(c2.selected_channels, vec![1]);
		assert!(c2.selected_nodes.contains(&incumbent));
		assert!(!c2.selected_nodes.contains(&challenger));

		let c3 = select_pruned_graph(
			&[
				chan(1, hub, incumbent, 1_000_000),
				chan(2, hub, challenger, 1_200_001),
			],
			&HashSet::new(),
			&config,
			&c1.next_state,
			32_400,
			32_400,
			false,
		);
		assert_eq!(c3.selected_channels, vec![2]);
		assert!(c3.selected_nodes.contains(&challenger));
		assert!(!c3.selected_nodes.contains(&incumbent));
	}

	#[test]
	fn leaf_vs_new_neighbor_boundary_obeys_both_caps() {
		let core_a = test_node(1);
		let core_b = test_node(2);
		let incumbent_leaf = test_node(3);
		let new_neighbor = test_node(4);

		let config = PruningConfig {
			max_channels: Some(4),
			max_nodes: Some(3),
			hysteresis_bps: 2_000,
			..PruningConfig::unbounded()
		};

		let c1 = select_pruned_graph(
			&[
				chan(1, core_a, core_b, 5_000_000),
				chan(2, incumbent_leaf, core_a, 1_000_000),
			],
			&HashSet::new(),
			&config,
			&PreviousPrunedState::default(),
			10_800,
			10_800,
			true,
		);
		assert_eq!(c1.selected_nodes.len(), 3);
		assert!(c1.next_state.nodes.contains_key(&incumbent_leaf));

		let c2 = select_pruned_graph(
			&[
				chan(1, core_a, core_b, 5_000_000),
				chan(3, incumbent_leaf, new_neighbor, 1_000_000),
			],
			&HashSet::new(),
			&config,
			&c1.next_state,
			21_600,
			21_600,
			false,
		);

		assert_eq!(c2.selected_channels, vec![1]);
		assert_eq!(c2.selected_nodes.len(), 2);
		assert!(c2.selected_nodes.contains(&core_a));
		assert!(c2.selected_nodes.contains(&core_b));
		assert!(!c2.selected_nodes.contains(&incumbent_leaf));
		assert!(!c2.selected_nodes.contains(&new_neighbor));
	}

	#[test]
	fn disable_grace_window_re_enable_and_backward_clock_reset() {
		let a = test_node(1);
		let b = test_node(2);
		let config = PruningConfig {
			max_channels: Some(1),
			hysteresis_bps: 0,
			disable_grace_secs: 86_400,
			..PruningConfig::unbounded()
		};

		let c1 = select_pruned_graph(
			&[chan(1, a, b, 2_000_000)],
			&HashSet::new(),
			&config,
			&PreviousPrunedState::default(),
			100_000,
			100_000,
			true,
		);
		assert_eq!(c1.next_state.channels[&1].first_disabled_at, None);

		let c2 = select_pruned_graph(
			&[disabled_chan(1, a, b, 2_000_000), chan(2, a, b, 1_000_000)],
			&HashSet::new(),
			&config,
			&c1.next_state,
			110_000,
			110_000,
			false,
		);
		assert_eq!(c2.selected_channels, vec![1]);
		assert_eq!(c2.next_state.channels[&1].first_disabled_at, Some(110_000));

		let c3 = select_pruned_graph(
			&[disabled_chan(1, a, b, 2_000_000), chan(2, a, b, 1_000_000)],
			&HashSet::new(),
			&config,
			&c2.next_state,
			110_000 + 86_399,
			110_000 + 86_399,
			false,
		);
		assert_eq!(c3.selected_channels, vec![1]);
		assert_eq!(c3.next_state.channels[&1].first_disabled_at, Some(110_000));

		let c4_evict = select_pruned_graph(
			&[disabled_chan(1, a, b, 2_000_000), chan(2, a, b, 1_000_000)],
			&HashSet::new(),
			&config,
			&c3.next_state,
			110_000 + 86_400,
			110_000 + 86_400,
			false,
		);
		assert_eq!(c4_evict.selected_channels, vec![2]);

		let half_enabled = CandidateChannel {
			scid: 1,
			node_one: a,
			node_two: b,
			capacity_sats: 2_000_000,
			dir0_enabled: true,
			dir1_enabled: false,
		};
		let c4_reenabled = select_pruned_graph(
			&[half_enabled, chan(2, a, b, 1_000_000)],
			&HashSet::new(),
			&config,
			&c3.next_state,
			110_000 + 86_400,
			110_000 + 86_400,
			false,
		);
		assert_eq!(c4_reenabled.selected_channels, vec![1]);
		assert_eq!(c4_reenabled.next_state.channels[&1].first_disabled_at, None);

		let c_backstep = select_pruned_graph(
			&[disabled_chan(1, a, b, 2_000_000), chan(2, a, b, 1_000_000)],
			&HashSet::new(),
			&config,
			&c2.next_state,
			50_000,
			110_000,
			true,
		);
		assert_eq!(c_backstep.selected_channels, vec![1]);
		assert_eq!(c_backstep.next_state.channels[&1].first_disabled_at, Some(50_000));

		let c_after_reset = select_pruned_graph(
			&[disabled_chan(1, a, b, 2_000_000), chan(2, a, b, 1_000_000)],
			&HashSet::new(),
			&config,
			&c_backstep.next_state,
			50_000 + 86_400,
			50_000 + 86_400,
			false,
		);
		assert_eq!(c_after_reset.selected_channels, vec![2]);

		let c_new_disabled = select_pruned_graph(
			&[disabled_chan(1, a, b, 9_000_000), chan(2, a, b, 1_000_000)],
			&HashSet::new(),
			&config,
			&PreviousPrunedState::default(),
			100_000,
			100_000,
			true,
		);
		assert_eq!(c_new_disabled.selected_channels, vec![2]);

		let zero_grace = PruningConfig {
			disable_grace_secs: 0,
			..config
		};
		let c_zero_grace = select_pruned_graph(
			&[disabled_chan(1, a, b, 2_000_000), chan(2, a, b, 1_000_000)],
			&HashSet::new(),
			&zero_grace,
			&c1.next_state,
			110_000,
			110_000,
			false,
		);
		assert_eq!(c_zero_grace.selected_channels, vec![2]);
	}

	#[test]
	fn node_details_entered_at_transitions() {
		let a = test_node(1);
		let b = test_node(2);
		let c = test_node(3);
		let config = PruningConfig {
			max_channels: Some(1),
			hysteresis_bps: 0,
			..PruningConfig::unbounded()
		};

		let mut details = HashSet::new();
		details.insert(a);
		let s1 = select_pruned_graph(
			&[chan(1, a, b, 1_000_000)],
			&details,
			&config,
			&PreviousPrunedState::default(),
			10_800,
			10_800,
			true,
		);
		assert_eq!(s1.next_state.nodes[&a].details_entered_at, Some(10_800));
		assert_eq!(s1.next_state.nodes[&b].details_entered_at, None);

		let s2 = select_pruned_graph(
			&[chan(1, a, b, 1_000_000)],
			&details,
			&config,
			&s1.next_state,
			21_600,
			21_600,
			false,
		);
		assert_eq!(s2.next_state.nodes[&a].details_entered_at, Some(10_800));
		assert_eq!(s2.next_state.nodes[&b].details_entered_at, None);

		details.insert(b);
		let s3 = select_pruned_graph(
			&[chan(1, a, b, 1_000_000)],
			&details,
			&config,
			&s2.next_state,
			32_400,
			32_400,
			false,
		);
		assert_eq!(s3.next_state.nodes[&a].details_entered_at, Some(10_800));
		assert_eq!(s3.next_state.nodes[&b].details_entered_at, Some(32_400));

		let s4 = select_pruned_graph(
			&[chan(1, a, b, 1_000_000)],
			&details,
			&config,
			&s3.next_state,
			43_200,
			43_200,
			false,
		);
		assert_eq!(s4.next_state.nodes[&a].details_entered_at, Some(10_800));
		assert_eq!(s4.next_state.nodes[&b].details_entered_at, Some(32_400));

		details.insert(c);
		let s5 = select_pruned_graph(
			&[chan(1, a, b, 1_000_000), chan(2, a, c, 2_000_000)],
			&details,
			&config,
			&s4.next_state,
			54_000,
			54_000,
			false,
		);
		assert!(!s5.next_state.nodes.contains_key(&b));
		assert_eq!(s5.next_state.nodes[&a].details_entered_at, Some(10_800));
		assert_eq!(s5.next_state.nodes[&c].details_entered_at, Some(54_000));

		let s6 = select_pruned_graph(
			&[chan(1, a, b, 1_000_000)],
			&details,
			&config,
			&s5.next_state,
			64_800,
			64_800,
			false,
		);
		assert_eq!(s6.next_state.nodes[&a].details_entered_at, Some(10_800));
		assert_eq!(s6.next_state.nodes[&b].details_entered_at, Some(64_800));

		details.remove(&b);
		let s7 = select_pruned_graph(
			&[chan(1, a, b, 1_000_000)],
			&details,
			&config,
			&s6.next_state,
			75_600,
			75_600,
			true,
		);
		assert_eq!(s7.next_state.channels[&1].last_entered_at, 75_600);
		assert_eq!(s7.next_state.nodes[&a].details_entered_at, Some(75_600));
		assert_eq!(s7.next_state.nodes[&b].details_entered_at, None);
	}

	#[test]
	fn backward_clock_step_preserves_monotonic_stamp_ts_and_raw_grace() {
		let a = test_node(1);
		let b = test_node(2);
		let c = test_node(3);
		let mut details = HashSet::new();
		details.insert(a);
		details.insert(b);
		details.insert(c);

		let config = PruningConfig {
			max_channels: Some(2),
			..PruningConfig::unbounded()
		};

		let s1 = select_pruned_graph(
			&[chan(1, a, b, 1_000_000)],
			&details,
			&config,
			&PreviousPrunedState::default(),
			200_000,
			200_000,
			true,
		);

		let s2 = select_pruned_graph(
			&[disabled_chan(1, a, b, 1_000_000), chan(2, b, c, 2_000_000)],
			&details,
			&config,
			&s1.next_state,
			100_000,
			200_000,
			true,
		);
		assert_eq!(s2.next_state.channels[&1].last_entered_at, 200_000);
		assert_eq!(s2.next_state.channels[&2].last_entered_at, 200_000);
		assert_eq!(s2.next_state.nodes[&c].details_entered_at, Some(200_000));
		assert_eq!(s2.next_state.channels[&1].first_disabled_at, Some(100_000));

		let s3 = select_pruned_graph(
			&[chan(2, b, c, 2_000_000)],
			&details,
			&config,
			&PreviousPrunedState::default(),
			300_000,
			250_000,
			true,
		);
		assert_eq!(s3.next_state.channels[&2].last_entered_at, 300_000);
		assert_eq!(s3.next_state.nodes[&c].details_entered_at, Some(300_000));
	}

	#[test]
	fn config_from_lookup_defaults_and_valid_values() {
		let empty = PruningConfig::from_lookup(lookup_from_pairs(&[])).unwrap();
		assert_eq!(empty, PruningConfig::unbounded());
		assert!(!empty.is_active());

		let pk0 = test_pubkey_hex(0);
		let pk1_upper = test_pubkey_hex(1).to_uppercase();
		let pinned_only_val = format!(" {}, , {} , ", pk0, pk1_upper);
		let pinned_only = PruningConfig::from_lookup(lookup_from_pairs(&[
			(ENV_PINNED_NODES, &pinned_only_val),
			(ENV_MIN_CAPACITY_SATS, "0"),
		]))
		.unwrap();
		assert!(!pinned_only.is_active());
		assert_eq!(pinned_only.pinned_nodes.len(), 2);
		assert!(pinned_only.pinned_nodes.contains(&test_node(0)));
		assert!(pinned_only.pinned_nodes.contains(&test_node(1)));

		let full = PruningConfig::from_lookup(lookup_from_pairs(&[
			(ENV_MAX_CHANNELS, "26000"),
			(ENV_MAX_NODES, "2"),
			(ENV_MIN_CAPACITY_SATS, "50000"),
			(ENV_PINNED_NODES, &pinned_only_val),
			(ENV_HYSTERESIS_BPS, "10000"),
			(ENV_DISABLE_GRACE_SECS, "0"),
		]))
		.unwrap();
		assert!(full.is_active());
		assert_eq!(full.max_channels, Some(26_000));
		assert_eq!(full.max_nodes, Some(2));
		assert_eq!(full.min_capacity_sats, 50_000);
		assert_eq!(full.pinned_nodes.len(), 2);
		assert_eq!(full.hysteresis_bps, 10_000);
		assert_eq!(full.disable_grace_secs, 0);

		let only_floor = PruningConfig::from_lookup(lookup_from_pairs(&[
			(ENV_MIN_CAPACITY_SATS, "1"),
			(ENV_HYSTERESIS_BPS, "0"),
			(ENV_PINNED_NODES, "   "),
		]))
		.unwrap();
		assert!(only_floor.is_active());
		assert_eq!(only_floor.hysteresis_bps, 0);
		assert!(only_floor.pinned_nodes.is_empty());
	}

	#[test]
	fn config_from_lookup_rejects_every_error_variant() {
		assert_eq!(
			PruningConfig::from_lookup(lookup_from_pairs(&[(ENV_MAX_CHANNELS, "0")])),
			Err(PruningConfigError::MaxChannelsZero)
		);

		for bad_nodes in ["0", "1"] {
			let expected = bad_nodes.parse::<usize>().unwrap();
			assert_eq!(
				PruningConfig::from_lookup(lookup_from_pairs(&[(ENV_MAX_NODES, bad_nodes)])),
				Err(PruningConfigError::MaxNodesTooSmall { value: expected })
			);
		}

		assert_eq!(
			PruningConfig::from_lookup(lookup_from_pairs(&[(ENV_HYSTERESIS_BPS, "10001")])),
			Err(PruningConfigError::HysteresisBpsOutOfRange { value: 10_001 })
		);

		for (var, bad_val, expected_kind) in [
			(ENV_MAX_CHANNELS, "", IntErrorKind::Empty),
			(ENV_MAX_CHANNELS, "-5", IntErrorKind::InvalidDigit),
			(ENV_MAX_NODES, "abc", IntErrorKind::InvalidDigit),
			(ENV_MIN_CAPACITY_SATS, "10.5", IntErrorKind::InvalidDigit),
			(ENV_HYSTERESIS_BPS, "not_a_num", IntErrorKind::InvalidDigit),
			(ENV_DISABLE_GRACE_SECS, "-1", IntErrorKind::InvalidDigit),
		] {
			let err = PruningConfig::from_lookup(lookup_from_pairs(&[(var, bad_val)])).unwrap_err();
			match &err {
				PruningConfigError::InvalidInteger { var: got_var, value, source } => {
					assert_eq!(*got_var, var);
					assert_eq!(value, bad_val);
					assert_eq!(*source.kind(), expected_kind);
				}
				other => panic!("expected InvalidInteger for {}, got {:?}", var, other),
			}
			assert!(err.source().is_some());
			assert!(err.to_string().contains(var));
		}

		assert_eq!(
			PruningConfig::from_lookup(lookup_from_pairs(&[(ENV_PINNED_NODES, "02abcd")])),
			Err(PruningConfigError::InvalidPinnedNodePubkey {
				index: 0,
				value: "02abcd".to_string(),
				reason: PubkeyParseError::WrongLength { len: 6 },
			})
		);

		let uncompressed = test_pubkey(0).serialize_uncompressed().to_lower_hex_string();
		assert_eq!(uncompressed.len(), 130);
		assert_eq!(
			PruningConfig::from_lookup(lookup_from_pairs(&[(ENV_PINNED_NODES, &uncompressed)])),
			Err(PruningConfigError::InvalidPinnedNodePubkey {
				index: 0,
				value: uncompressed,
				reason: PubkeyParseError::WrongLength { len: 130 },
			})
		);

		let pk0 = test_pubkey_hex(0);
		let bad_hex = format!("02{}", "z".repeat(64));
		let second_entry_bad_hex = format!("{},{}", pk0, bad_hex);
		let err_hex = PruningConfig::from_lookup(lookup_from_pairs(&[(
			ENV_PINNED_NODES,
			&second_entry_bad_hex,
		)]))
		.unwrap_err();
		match &err_hex {
			PruningConfigError::InvalidPinnedNodePubkey {
				index: 1,
				value,
				reason: PubkeyParseError::InvalidHex(hex_err),
			} => {
				assert_eq!(value, &bad_hex);
				assert!(!hex_err.to_string().is_empty());
			}
			other => panic!("expected InvalidHex, got {:?}", other),
		}
		assert!(err_hex.source().and_then(Error::source).is_some());

		let bad_prefix = format!("04{}", &pk0[2..]);
		let err_prefix =
			PruningConfig::from_lookup(lookup_from_pairs(&[(ENV_PINNED_NODES, &bad_prefix)]))
				.unwrap_err();
		assert_eq!(
			err_prefix,
			PruningConfigError::InvalidPinnedNodePubkey {
				index: 0,
				value: bad_prefix,
				reason: PubkeyParseError::InvalidCurvePoint(secp256k1::Error::InvalidPublicKey),
			}
		);
		assert!(err_prefix.source().and_then(Error::source).is_some());

		let off_curve = format!("02{}", "f".repeat(64));
		let err_curve =
			PruningConfig::from_lookup(lookup_from_pairs(&[(ENV_PINNED_NODES, &off_curve)]))
				.unwrap_err();
		assert_eq!(
			err_curve,
			PruningConfigError::InvalidPinnedNodePubkey {
				index: 0,
				value: off_curve,
				reason: PubkeyParseError::InvalidCurvePoint(secp256k1::Error::InvalidPublicKey),
			}
		);

		let three_pinned = format!(
			"{},{},{}",
			test_pubkey_hex(0),
			test_pubkey_hex(1),
			test_pubkey_hex(2)
		);
		assert_eq!(
			PruningConfig::from_lookup(lookup_from_pairs(&[
				(ENV_MAX_NODES, "2"),
				(ENV_PINNED_NODES, &three_pinned),
			])),
			Err(PruningConfigError::PinnedNodesExceedMaxNodes {
				pinned_count: 3,
				max_nodes: 2,
			})
		);

		#[cfg(unix)]
		{
			let raw_non_utf8 = OsString::from_vec(vec![0xff, 0xfe]);
			let err_utf8 = PruningConfig::from_lookup_result(|var| {
				let res = if var == ENV_MAX_CHANNELS {
					Err(env::VarError::NotUnicode(raw_non_utf8.clone()))
				} else {
					Err(env::VarError::NotPresent)
				};
				map_env_var(var, res)
			})
			.unwrap_err();
			assert_eq!(
				err_utf8,
				PruningConfigError::NonUtf8EnvVar {
					var: ENV_MAX_CHANNELS,
					value: raw_non_utf8,
				}
			);
			assert!(err_utf8.to_string().contains(ENV_MAX_CHANNELS));
		}
	}

	#[test]
	fn multi_cycle_randomized_invariants() {
		struct XorShift64(u64);
		impl XorShift64 {
			fn next(&mut self) -> u64 {
				let mut x = self.0;
				x ^= x << 13;
				x ^= x >> 7;
				x ^= x << 17;
				self.0 = x;
				x
			}
			fn range(&mut self, upper: usize) -> usize {
				(self.next() as usize) % upper
			}
		}

		let mut rng = XorShift64(0x9e37_79b9_7f4a_7c15);
		let nodes: Vec<NodeId> = (0..40).map(|i| test_node(i as u64)).collect();
		let mut config = PruningConfig {
			max_channels: Some(25),
			max_nodes: Some(15),
			min_capacity_sats: 100_000,
			pinned_nodes: HashSet::new(),
			hysteresis_bps: 2_000,
			disable_grace_secs: 86_400,
		};
		config.pinned_nodes.insert(nodes[0]);
		config.pinned_nodes.insert(nodes[1]);

		let mut graph: Vec<CandidateChannel> = Vec::new();
		let mut next_scid = 1u64;
		let mut nodes_with_details: HashSet<NodeId> = HashSet::new();
		let mut prev = PreviousPrunedState::default();
		let mut now: u32 = 1_700_000_000;
		let mut max_published_ref: u32 = 0;

		for cycle in 0..60u32 {
			let mut force_restamp = cycle == 0;
			if cycle == 25 {
				now = now.saturating_sub(43_200);
				force_restamp = true;
			} else if cycle > 0 {
				now += 10_800;
			}
			max_published_ref = max_published_ref.max(now);
			let stamp_ts = now.max(max_published_ref);

			graph.retain(|_| rng.range(100) >= 15);
			for c in &mut graph {
				if rng.range(100) < 20 {
					c.dir0_enabled = rng.range(100) < 70;
					c.dir1_enabled = rng.range(100) < 70;
				}
			}

			let add_count = 10 + rng.range(15);
			for _ in 0..add_count {
				let a = rng.range(nodes.len());
				let mut b = rng.range(nodes.len());
				if b == a {
					b = (b + 1) % nodes.len();
				}
				let (n1, n2) = if nodes[a].as_slice() < nodes[b].as_slice() {
					(nodes[a], nodes[b])
				} else {
					(nodes[b], nodes[a])
				};
				let cap = ((rng.next() % 200) + 1) * 25_000;
				graph.push(CandidateChannel {
					scid: next_scid,
					node_one: n1,
					node_two: n2,
					capacity_sats: cap,
					dir0_enabled: rng.range(100) < 80,
					dir1_enabled: rng.range(100) < 80,
				});
				next_scid += 1;
			}

			for &n in &nodes {
				if rng.range(100) < 15 {
					nodes_with_details.insert(n);
				}
			}

			let sel = select_pruned_graph(
				&graph,
				&nodes_with_details,
				&config,
				&prev,
				now,
				stamp_ts,
				force_restamp,
			);

			let reversed: Vec<_> = graph.iter().copied().rev().collect();
			let sel_rev = select_pruned_graph(
				&reversed,
				&nodes_with_details,
				&config,
				&prev,
				now,
				stamp_ts,
				force_restamp,
			);
			assert_eq!(sel, sel_rev);

			assert!(sel.selected_channels.len() <= config.max_channels.unwrap());
			assert!(sel.selected_nodes.len() <= config.max_nodes.unwrap());

			assert!(sel.selected_channels.windows(2).all(|w| w[0] < w[1]));
			assert!(sel
				.selected_nodes
				.windows(2)
				.all(|w| w[0].as_slice() < w[1].as_slice()));
			assert_eq!(sel.selected_channels.len(), sel.next_state.channels.len());
			assert_eq!(sel.selected_nodes.len(), sel.next_state.nodes.len());

			let by_scid: HashMap<u64, &CandidateChannel> =
				graph.iter().map(|c| (c.scid, c)).collect();
			let mut expected_nodes = HashSet::new();
			let mut kept_non_pinned = false;
			for &scid in &sel.selected_channels {
				let c = by_scid[&scid];
				let is_pinned = config.pinned_nodes.contains(&c.node_one)
					|| config.pinned_nodes.contains(&c.node_two);
				if !is_pinned {
					assert!(c.capacity_sats >= config.min_capacity_sats);
					kept_non_pinned = true;
				}
				expected_nodes.insert(c.node_one);
				expected_nodes.insert(c.node_two);

				let ch_state = sel.next_state.channels[&scid];
				let expected_disabled_at = if c.dir0_enabled || c.dir1_enabled {
					None
				} else {
					prev.channels
						.get(&scid)
						.and_then(|p| p.first_disabled_at)
						.filter(|&t| t <= now)
						.or(Some(now))
				};
				assert_eq!(ch_state.first_disabled_at, expected_disabled_at);
				if force_restamp || !prev.channels.contains_key(&scid) {
					assert_eq!(ch_state.last_entered_at, stamp_ts);
				} else {
					assert_eq!(ch_state.last_entered_at, prev.channels[&scid].last_entered_at);
				}
			}

			let actual_nodes: HashSet<NodeId> = sel.selected_nodes.iter().copied().collect();
			assert_eq!(actual_nodes, expected_nodes);

			if kept_non_pinned {
				for c in &graph {
					let is_pinned = config.pinned_nodes.contains(&c.node_one)
						|| config.pinned_nodes.contains(&c.node_two);
					if is_pinned && actual_nodes.contains(&c.node_one) && actual_nodes.contains(&c.node_two) {
						assert!(sel.next_state.channels.contains_key(&c.scid));
					}
				}
			}

			for &node_id in &sel.selected_nodes {
				let node_state = sel.next_state.nodes[&node_id];
				if nodes_with_details.contains(&node_id) {
					let ts = node_state.details_entered_at.unwrap();
					if force_restamp
						|| prev
							.nodes
							.get(&node_id)
							.and_then(|p| p.details_entered_at)
							.is_none()
					{
						assert_eq!(ts, stamp_ts);
					} else {
						assert_eq!(ts, prev.nodes[&node_id].details_entered_at.unwrap());
					}
				} else {
					assert_eq!(node_state.details_entered_at, None);
				}
			}

			let expected_entered_ch = sel
				.selected_channels
				.iter()
				.filter(|scid| !prev.channels.contains_key(scid))
				.count();
			let expected_evicted_ch = prev
				.channels
				.keys()
				.filter(|scid| !sel.next_state.channels.contains_key(scid))
				.count();
			let expected_entered_nodes = sel
				.selected_nodes
				.iter()
				.filter(|node_id| !prev.nodes.contains_key(node_id))
				.count();
			let expected_evicted_nodes = prev
				.nodes
				.keys()
				.filter(|node_id| !sel.next_state.nodes.contains_key(node_id))
				.count();
			assert_eq!(sel.entered_channels, expected_entered_ch);
			assert_eq!(sel.evicted_channels, expected_evicted_ch);
			assert_eq!(sel.entered_nodes, expected_entered_nodes);
			assert_eq!(sel.evicted_nodes, expected_evicted_nodes);
			assert!(sel.unmatched_pinned_nodes <= config.pinned_nodes.len());
			assert!(sel.pinned_channels_induced <= sel.pinned_channels_candidate);
			assert!(sel.pinned_channels_kept <= sel.pinned_channels_induced);

			prev = sel.next_state;
		}
	}

	#[test]
	fn unmatched_pinned_nodes_counts_configured_pins_without_candidate_channels() {
		let n0 = test_node(0);
		let n1 = test_node(1);
		let n2 = test_node(2);
		let n3 = test_node(3);

		let candidates = vec![chan(10, n0, n1, 1_000_000)];
		let mut config = PruningConfig {
			max_channels: Some(5),
			..PruningConfig::unbounded()
		};
		config.pinned_nodes.insert(n0);
		config.pinned_nodes.insert(n2);

		let sel = select_pruned_graph(
			&candidates,
			&HashSet::new(),
			&config,
			&PreviousPrunedState::default(),
			10_800,
			10_800,
			true,
		);
		assert_eq!(sel.unmatched_pinned_nodes, 1);
		assert_eq!(sel.pinned_channels_candidate, 1);
		assert_eq!(sel.pinned_channels_induced, 1);
		assert_eq!(sel.pinned_channels_kept, 1);

		let mut all_unmatched = PruningConfig {
			max_channels: Some(5),
			..PruningConfig::unbounded()
		};
		all_unmatched.pinned_nodes.insert(n2);
		all_unmatched.pinned_nodes.insert(n3);
		let sel_none = select_pruned_graph(
			&candidates,
			&HashSet::new(),
			&all_unmatched,
			&PreviousPrunedState::default(),
			10_800,
			10_800,
			true,
		);
		assert_eq!(sel_none.unmatched_pinned_nodes, 2);
		assert_eq!(sel_none.pinned_channels_candidate, 0);
	}

	#[test]
	fn stage1_max_nodes_pinned_truncation_partial_and_total() {
		let p1 = test_node(10);
		let p2 = test_node(11);
		let a = test_node(12);
		let b = test_node(13);

		// Partial loss: 1 pinned node with 2 counterparties under max_nodes=2 keeps 1 pinned channel.
		let partial_candidates = vec![
			chan(100, p1, a, 2_000_000),
			chan(101, p1, b, 1_000_000),
		];
		let mut partial_cfg = PruningConfig {
			max_nodes: Some(2),
			..PruningConfig::unbounded()
		};
		partial_cfg.pinned_nodes.insert(p1);
		let sel_partial = select_pruned_graph(
			&partial_candidates,
			&HashSet::new(),
			&partial_cfg,
			&PreviousPrunedState::default(),
			10_800,
			10_800,
			true,
		);
		assert_eq!(sel_partial.unmatched_pinned_nodes, 0);
		assert_eq!(sel_partial.pinned_channels_candidate, 2);
		assert_eq!(sel_partial.pinned_channels_induced, 1);
		assert_eq!(sel_partial.pinned_channels_kept, 1);
		assert_eq!(sel_partial.selected_channels, vec![100]);

		// Total Stage 1 loss: 2 pinned nodes without an edge between them under max_nodes=2
		// consume both Stage 1 slots, dropping both pinned counterparties and keeping 0 channels.
		let total_candidates = vec![
			chan(200, p1, a, 2_000_000),
			chan(201, p2, b, 1_500_000),
		];
		let mut total_cfg = PruningConfig {
			max_nodes: Some(2),
			..PruningConfig::unbounded()
		};
		total_cfg.pinned_nodes.insert(p1);
		total_cfg.pinned_nodes.insert(p2);
		let sel_total = select_pruned_graph(
			&total_candidates,
			&HashSet::new(),
			&total_cfg,
			&PreviousPrunedState::default(),
			10_800,
			10_800,
			true,
		);
		assert_eq!(sel_total.unmatched_pinned_nodes, 0);
		assert_eq!(sel_total.pinned_channels_candidate, 2);
		assert_eq!(sel_total.pinned_channels_induced, 0);
		assert_eq!(sel_total.pinned_channels_kept, 0);
		assert!(sel_total.selected_channels.is_empty());
	}
}
