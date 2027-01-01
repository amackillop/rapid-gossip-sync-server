use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::num::ParseIntError;

use bitcoin::hashes::hex::FromHex;
use bitcoin::secp256k1::PublicKey;
use hex_conservative::DisplayHex;
use lightning::routing::gossip::NodeId;
use tokio_postgres::Client;

use crate::config;
use crate::pruning::{PrevChannelState, PrevNodeState, PreviousPrunedState};

pub(crate) const PRUNING_STATE_VERSION: i32 = 1;
pub(crate) const CHURN_WINDOW_SECS: i64 = 7 * 24 * 3600;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PruningMetaRow {
	pub(crate) state_version: i32,
	pub(crate) pruning_active: bool,
	pub(crate) last_reference_timestamp: i64,
	pub(crate) max_published_reference: i64,
	pub(crate) last_publish_nonce: i64,
	pub(crate) last_update_time: i64,
	pub(crate) disabled_at: Option<i64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ChurnWindowTotals {
	pub(crate) entered_channels: u64,
	pub(crate) evicted_channels: u64,
	pub(crate) entered_nodes: u64,
	pub(crate) evicted_nodes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SnapshotStats {
	pub(crate) reference_timestamp: i64,
	pub(crate) max_published_reference: i64,
	pub(crate) update_time: i64,
	pub(crate) publish_nonce: i64,
	pub(crate) pruning_enabled: bool,
	pub(crate) drain_active: bool,
	pub(crate) candidate_channels: usize,
	pub(crate) kept_channels: usize,
	pub(crate) max_channels: Option<usize>,
	pub(crate) candidate_nodes: usize,
	pub(crate) kept_nodes: usize,
	pub(crate) max_nodes: Option<usize>,
	pub(crate) pinned_nodes_count: usize,
	pub(crate) pinned_channels: usize,
	pub(crate) entered_channels: usize,
	pub(crate) evicted_channels: usize,
	pub(crate) entered_nodes: usize,
	pub(crate) evicted_nodes: usize,
	pub(crate) entered_channels_7d: u64,
	pub(crate) evicted_channels_7d: u64,
	pub(crate) entered_nodes_7d: u64,
	pub(crate) evicted_nodes_7d: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SnapshotStatsParseError {
	UnexpectedToken { position: usize, expected: &'static str },
	UnexpectedEof { expected: &'static str },
	InvalidStringEscape { position: usize },
	DuplicateField { field: String },
	UnknownField { field: String },
	InvalidFieldValue { field: &'static str, value: String },
	MissingField { field: &'static str },
	TrailingData { position: usize },
}

impl fmt::Display for SnapshotStatsParseError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			SnapshotStatsParseError::UnexpectedToken { position, expected } => {
				write!(f, "unexpected token at byte {}, expected {}", position, expected)
			}
			SnapshotStatsParseError::UnexpectedEof { expected } => {
				write!(f, "unexpected end of JSON, expected {}", expected)
			}
			SnapshotStatsParseError::InvalidStringEscape { position } => {
				write!(f, "invalid string escape at byte {}", position)
			}
			SnapshotStatsParseError::DuplicateField { field } => {
				write!(f, "duplicate JSON field {:?}", field)
			}
			SnapshotStatsParseError::UnknownField { field } => {
				write!(f, "unknown JSON field {:?}", field)
			}
			SnapshotStatsParseError::InvalidFieldValue { field, value } => {
				write!(f, "invalid value {:?} for JSON field {:?}", value, field)
			}
			SnapshotStatsParseError::MissingField { field } => {
				write!(f, "missing required JSON field {:?}", field)
			}
			SnapshotStatsParseError::TrailingData { position } => {
				write!(f, "unexpected trailing data at byte {}", position)
			}
		}
	}
}

impl std::error::Error for SnapshotStatsParseError {}

impl SnapshotStats {
	pub(crate) fn to_json(&self) -> String {
		fn opt_usize_json(value: Option<usize>) -> String {
			match value {
				Some(v) => v.to_string(),
				None => "null".to_string(),
			}
		}

		format!(
			"{{\n\
\x20\x20\"reference_timestamp\": {},\n\
\x20\x20\"max_published_reference\": {},\n\
\x20\x20\"update_time\": {},\n\
\x20\x20\"publish_nonce\": {},\n\
\x20\x20\"pruning_enabled\": {},\n\
\x20\x20\"drain_active\": {},\n\
\x20\x20\"candidate_channels\": {},\n\
\x20\x20\"kept_channels\": {},\n\
\x20\x20\"max_channels\": {},\n\
\x20\x20\"candidate_nodes\": {},\n\
\x20\x20\"kept_nodes\": {},\n\
\x20\x20\"max_nodes\": {},\n\
\x20\x20\"pinned_nodes_count\": {},\n\
\x20\x20\"pinned_channels\": {},\n\
\x20\x20\"entered_channels\": {},\n\
\x20\x20\"evicted_channels\": {},\n\
\x20\x20\"entered_nodes\": {},\n\
\x20\x20\"evicted_nodes\": {},\n\
\x20\x20\"entered_channels_7d\": {},\n\
\x20\x20\"evicted_channels_7d\": {},\n\
\x20\x20\"entered_nodes_7d\": {},\n\
\x20\x20\"evicted_nodes_7d\": {}\n\
}}\n",
			self.reference_timestamp,
			self.max_published_reference,
			self.update_time,
			self.publish_nonce,
			self.pruning_enabled,
			self.drain_active,
			self.candidate_channels,
			self.kept_channels,
			opt_usize_json(self.max_channels),
			self.candidate_nodes,
			self.kept_nodes,
			opt_usize_json(self.max_nodes),
			self.pinned_nodes_count,
			self.pinned_channels,
			self.entered_channels,
			self.evicted_channels,
			self.entered_nodes,
			self.evicted_nodes,
			self.entered_channels_7d,
			self.evicted_channels_7d,
			self.entered_nodes_7d,
			self.evicted_nodes_7d,
		)
	}

	pub(crate) fn from_json(input: &str) -> Result<Self, SnapshotStatsParseError> {
		let mut parser = FlatJsonObjectParser::new(input);
		let fields = parser.parse_object()?;

		let mut reference_timestamp: Option<i64> = None;
		let mut max_published_reference: Option<i64> = None;
		let mut update_time: Option<i64> = None;
		let mut publish_nonce: Option<i64> = None;
		let mut pruning_enabled: Option<bool> = None;
		let mut drain_active: Option<bool> = None;
		let mut candidate_channels: Option<usize> = None;
		let mut kept_channels: Option<usize> = None;
		let mut max_channels: Option<Option<usize>> = None;
		let mut candidate_nodes: Option<usize> = None;
		let mut kept_nodes: Option<usize> = None;
		let mut max_nodes: Option<Option<usize>> = None;
		let mut pinned_nodes_count: Option<usize> = None;
		let mut pinned_channels: Option<usize> = None;
		let mut entered_channels: Option<usize> = None;
		let mut evicted_channels: Option<usize> = None;
		let mut entered_nodes: Option<usize> = None;
		let mut evicted_nodes: Option<usize> = None;
		let mut entered_channels_7d: Option<u64> = None;
		let mut evicted_channels_7d: Option<u64> = None;
		let mut entered_nodes_7d: Option<u64> = None;
		let mut evicted_nodes_7d: Option<u64> = None;

		for (key, raw_value) in fields {
			match key.as_str() {
				"reference_timestamp" => {
					reference_timestamp = Some(parse_i64_field("reference_timestamp", &raw_value)?);
				}
				"max_published_reference" => {
					max_published_reference =
						Some(parse_i64_field("max_published_reference", &raw_value)?);
				}
				"update_time" => {
					update_time = Some(parse_i64_field("update_time", &raw_value)?);
				}
				"publish_nonce" => {
					publish_nonce = Some(parse_i64_field("publish_nonce", &raw_value)?);
				}
				"pruning_enabled" => {
					pruning_enabled = Some(parse_bool_field("pruning_enabled", &raw_value)?);
				}
				"drain_active" => {
					drain_active = Some(parse_bool_field("drain_active", &raw_value)?);
				}
				"candidate_channels" => {
					candidate_channels = Some(parse_usize_field("candidate_channels", &raw_value)?);
				}
				"kept_channels" => {
					kept_channels = Some(parse_usize_field("kept_channels", &raw_value)?);
				}
				"max_channels" => {
					max_channels = Some(parse_opt_usize_field("max_channels", &raw_value)?);
				}
				"candidate_nodes" => {
					candidate_nodes = Some(parse_usize_field("candidate_nodes", &raw_value)?);
				}
				"kept_nodes" => {
					kept_nodes = Some(parse_usize_field("kept_nodes", &raw_value)?);
				}
				"max_nodes" => {
					max_nodes = Some(parse_opt_usize_field("max_nodes", &raw_value)?);
				}
				"pinned_nodes_count" => {
					pinned_nodes_count = Some(parse_usize_field("pinned_nodes_count", &raw_value)?);
				}
				"pinned_channels" => {
					pinned_channels = Some(parse_usize_field("pinned_channels", &raw_value)?);
				}
				"entered_channels" => {
					entered_channels = Some(parse_usize_field("entered_channels", &raw_value)?);
				}
				"evicted_channels" => {
					evicted_channels = Some(parse_usize_field("evicted_channels", &raw_value)?);
				}
				"entered_nodes" => {
					entered_nodes = Some(parse_usize_field("entered_nodes", &raw_value)?);
				}
				"evicted_nodes" => {
					evicted_nodes = Some(parse_usize_field("evicted_nodes", &raw_value)?);
				}
				"entered_channels_7d" => {
					entered_channels_7d = Some(parse_u64_field("entered_channels_7d", &raw_value)?);
				}
				"evicted_channels_7d" => {
					evicted_channels_7d = Some(parse_u64_field("evicted_channels_7d", &raw_value)?);
				}
				"entered_nodes_7d" => {
					entered_nodes_7d = Some(parse_u64_field("entered_nodes_7d", &raw_value)?);
				}
				"evicted_nodes_7d" => {
					evicted_nodes_7d = Some(parse_u64_field("evicted_nodes_7d", &raw_value)?);
				}
				_ => return Err(SnapshotStatsParseError::UnknownField { field: key }),
			}
		}

		Ok(SnapshotStats {
			reference_timestamp: reference_timestamp
				.ok_or(SnapshotStatsParseError::MissingField { field: "reference_timestamp" })?,
			max_published_reference: max_published_reference.ok_or(
				SnapshotStatsParseError::MissingField { field: "max_published_reference" },
			)?,
			update_time: update_time
				.ok_or(SnapshotStatsParseError::MissingField { field: "update_time" })?,
			publish_nonce: publish_nonce
				.ok_or(SnapshotStatsParseError::MissingField { field: "publish_nonce" })?,
			pruning_enabled: pruning_enabled
				.ok_or(SnapshotStatsParseError::MissingField { field: "pruning_enabled" })?,
			drain_active: drain_active
				.ok_or(SnapshotStatsParseError::MissingField { field: "drain_active" })?,
			candidate_channels: candidate_channels
				.ok_or(SnapshotStatsParseError::MissingField { field: "candidate_channels" })?,
			kept_channels: kept_channels
				.ok_or(SnapshotStatsParseError::MissingField { field: "kept_channels" })?,
			max_channels: max_channels
				.ok_or(SnapshotStatsParseError::MissingField { field: "max_channels" })?,
			candidate_nodes: candidate_nodes
				.ok_or(SnapshotStatsParseError::MissingField { field: "candidate_nodes" })?,
			kept_nodes: kept_nodes
				.ok_or(SnapshotStatsParseError::MissingField { field: "kept_nodes" })?,
			max_nodes: max_nodes
				.ok_or(SnapshotStatsParseError::MissingField { field: "max_nodes" })?,
			pinned_nodes_count: pinned_nodes_count
				.ok_or(SnapshotStatsParseError::MissingField { field: "pinned_nodes_count" })?,
			pinned_channels: pinned_channels
				.ok_or(SnapshotStatsParseError::MissingField { field: "pinned_channels" })?,
			entered_channels: entered_channels
				.ok_or(SnapshotStatsParseError::MissingField { field: "entered_channels" })?,
			evicted_channels: evicted_channels
				.ok_or(SnapshotStatsParseError::MissingField { field: "evicted_channels" })?,
			entered_nodes: entered_nodes
				.ok_or(SnapshotStatsParseError::MissingField { field: "entered_nodes" })?,
			evicted_nodes: evicted_nodes
				.ok_or(SnapshotStatsParseError::MissingField { field: "evicted_nodes" })?,
			entered_channels_7d: entered_channels_7d
				.ok_or(SnapshotStatsParseError::MissingField { field: "entered_channels_7d" })?,
			evicted_channels_7d: evicted_channels_7d
				.ok_or(SnapshotStatsParseError::MissingField { field: "evicted_channels_7d" })?,
			entered_nodes_7d: entered_nodes_7d
				.ok_or(SnapshotStatsParseError::MissingField { field: "entered_nodes_7d" })?,
			evicted_nodes_7d: evicted_nodes_7d
				.ok_or(SnapshotStatsParseError::MissingField { field: "evicted_nodes_7d" })?,
		})
	}
}

struct FlatJsonObjectParser<'a> {
	input: &'a str,
	bytes: &'a [u8],
	pos: usize,
}

impl<'a> FlatJsonObjectParser<'a> {
	fn new(input: &'a str) -> Self {
		Self { input, bytes: input.as_bytes(), pos: 0 }
	}

	fn skip_ws(&mut self) {
		while self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b' ' | b'\n' | b'\r' | b'\t') {
			self.pos += 1;
		}
	}

	fn expect_byte(&mut self, expected: u8, desc: &'static str) -> Result<(), SnapshotStatsParseError> {
		self.skip_ws();
		if self.pos >= self.bytes.len() {
			return Err(SnapshotStatsParseError::UnexpectedEof { expected: desc });
		}
		if self.bytes[self.pos] != expected {
			return Err(SnapshotStatsParseError::UnexpectedToken { position: self.pos, expected: desc });
		}
		self.pos += 1;
		Ok(())
	}

	fn parse_string(&mut self) -> Result<String, SnapshotStatsParseError> {
		self.expect_byte(b'"', "string key")?;
		let mut out = String::new();
		while self.pos < self.bytes.len() {
			let b = self.bytes[self.pos];
			if b == b'"' {
				self.pos += 1;
				return Ok(out);
			}
			if b == b'\\' {
				return Err(SnapshotStatsParseError::InvalidStringEscape { position: self.pos });
			}
			if b < 0x20 {
				return Err(SnapshotStatsParseError::UnexpectedToken {
					position: self.pos,
					expected: "string character",
				});
			}
			let ch = self.input[self.pos..].chars().next().unwrap();
			out.push(ch);
			self.pos += ch.len_utf8();
		}
		Err(SnapshotStatsParseError::UnexpectedEof { expected: "closing quote" })
	}

	fn parse_bare_token(&mut self) -> Result<String, SnapshotStatsParseError> {
		self.skip_ws();
		let start = self.pos;
		while self.pos < self.bytes.len() {
			let b = self.bytes[self.pos];
			if matches!(b, b',' | b'}' | b' ' | b'\n' | b'\r' | b'\t') {
				break;
			}
			self.pos += 1;
		}
		if self.pos == start {
			return Err(SnapshotStatsParseError::UnexpectedToken {
				position: self.pos,
				expected: "scalar value",
			});
		}
		Ok(self.input[start..self.pos].to_string())
	}

	fn parse_object(&mut self) -> Result<Vec<(String, String)>, SnapshotStatsParseError> {
		self.expect_byte(b'{', "'{'")?;
		self.skip_ws();
		let mut fields = Vec::new();
		let mut seen_keys = HashSet::new();
		if self.pos < self.bytes.len() && self.bytes[self.pos] == b'}' {
			self.pos += 1;
			self.skip_ws();
			if self.pos != self.bytes.len() {
				return Err(SnapshotStatsParseError::TrailingData { position: self.pos });
			}
			return Ok(fields);
		}
		loop {
			let key = self.parse_string()?;
			if !seen_keys.insert(key.clone()) {
				return Err(SnapshotStatsParseError::DuplicateField { field: key });
			}
			self.expect_byte(b':', "':'")?;
			let value = self.parse_bare_token()?;
			fields.push((key, value));

			self.skip_ws();
			if self.pos >= self.bytes.len() {
				return Err(SnapshotStatsParseError::UnexpectedEof { expected: "',' or '}'" });
			}
			match self.bytes[self.pos] {
				b',' => {
					self.pos += 1;
				}
				b'}' => {
					self.pos += 1;
					break;
				}
				_ => {
					return Err(SnapshotStatsParseError::UnexpectedToken {
						position: self.pos,
						expected: "',' or '}'",
					});
				}
			}
		}
		self.skip_ws();
		if self.pos != self.bytes.len() {
			return Err(SnapshotStatsParseError::TrailingData { position: self.pos });
		}
		Ok(fields)
	}
}

fn parse_i64_field(field: &'static str, raw: &str) -> Result<i64, SnapshotStatsParseError> {
	raw.parse::<i64>().map_err(|_| SnapshotStatsParseError::InvalidFieldValue {
		field,
		value: raw.to_string(),
	})
}

fn parse_u64_field(field: &'static str, raw: &str) -> Result<u64, SnapshotStatsParseError> {
	raw.parse::<u64>().map_err(|_| SnapshotStatsParseError::InvalidFieldValue {
		field,
		value: raw.to_string(),
	})
}

fn parse_usize_field(field: &'static str, raw: &str) -> Result<usize, SnapshotStatsParseError> {
	raw.parse::<usize>().map_err(|_| SnapshotStatsParseError::InvalidFieldValue {
		field,
		value: raw.to_string(),
	})
}

fn parse_opt_usize_field(
	field: &'static str,
	raw: &str,
) -> Result<Option<usize>, SnapshotStatsParseError> {
	if raw == "null" {
		Ok(None)
	} else {
		parse_usize_field(field, raw).map(Some)
	}
}

fn parse_bool_field(field: &'static str, raw: &str) -> Result<bool, SnapshotStatsParseError> {
	match raw {
		"true" => Ok(true),
		"false" => Ok(false),
		_ => Err(SnapshotStatsParseError::InvalidFieldValue { field, value: raw.to_string() }),
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SnapshotBranch {
	Unpruned {
		max_published_reference: i64,
	},
	Managed {
		next_max_published_reference: i64,
		stamp_ts: u32,
		db_matches_published: bool,
		forward_gap: bool,
		backward_step: bool,
		force_restamp_all: bool,
	},
}

pub(crate) fn evaluate_publish_guard(
	config_active: bool,
	meta: Option<&PruningMetaRow>,
	published_stats: Option<&SnapshotStats>,
	published_update_time: Option<i64>,
	reference_timestamp: u32,
	snapshot_interval: u64,
) -> SnapshotBranch {
	let disk_had_pruning =
		published_stats.map_or(false, |s| s.pruning_enabled || s.drain_active);
	let next_max_published_reference = [
		i64::from(reference_timestamp),
		meta.map_or(0, |m| m.max_published_reference),
		published_stats.map_or(0, |s| s.reference_timestamp),
		published_stats.map_or(0, |s| s.max_published_reference),
	]
	.into_iter()
	.max()
	.unwrap();

	if !config_active && meta.is_none() && !disk_had_pruning {
		return SnapshotBranch::Unpruned {
			max_published_reference: next_max_published_reference,
		};
	}

	let db_matches_published = match (meta, published_stats, published_update_time) {
		(Some(m), Some(s), Some(ut)) => {
			m.state_version == PRUNING_STATE_VERSION
				&& s.publish_nonce == m.last_publish_nonce
				&& s.reference_timestamp == m.last_reference_timestamp
				&& ut == m.last_update_time
		}
		_ => false,
	};
	let forward_gap = meta.map_or(false, |m| {
		i64::from(reference_timestamp).saturating_sub(m.last_reference_timestamp)
			> snapshot_interval as i64
	});
	let backward_step =
		meta.map_or(false, |m| i64::from(reference_timestamp) < m.last_reference_timestamp);
	let force_restamp_all =
		meta.is_none() || !db_matches_published || forward_gap || backward_step;
	let stamp_ts = u32::try_from(next_max_published_reference).unwrap_or(u32::MAX);

	SnapshotBranch::Managed {
		next_max_published_reference,
		stamp_ts,
		db_matches_published,
		forward_gap,
		backward_step,
		force_restamp_all,
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DrainDecision {
	PruningActive,
	Draining { disabled_at: i64 },
	Complete,
}

pub(crate) fn evaluate_drain_decision(
	config_active: bool,
	meta_disabled_at: Option<i64>,
	force_restamp_all: bool,
	reference_timestamp: u32,
	stamp_ts: u32,
	snapshot_scopes: &[u64],
) -> DrainDecision {
	if config_active {
		return DrainDecision::PruningActive;
	}
	let max_finite_scope = snapshot_scopes
		.iter()
		.copied()
		.filter(|&scope| scope != u64::MAX)
		.max()
		.unwrap_or(0);
	let drain_horizon = std::cmp::max(2 * u64::from(config::MAX_SNAPSHOT_SCOPE), max_finite_scope);
	let next_disabled_at = if force_restamp_all {
		i64::from(stamp_ts)
	} else {
		meta_disabled_at.unwrap_or_else(|| i64::from(stamp_ts))
	};
	if i64::from(reference_timestamp).saturating_sub(next_disabled_at) <= drain_horizon as i64 {
		DrainDecision::Draining { disabled_at: next_disabled_at }
	} else {
		DrainDecision::Complete
	}
}

pub(crate) fn generate_publish_nonce(previous: Option<i64>) -> i64 {
	loop {
		let mut hasher = RandomState::new().build_hasher();
		hasher.write_u8(0x52);
		let raw_u64 = hasher.finish();
		let nonce = ((raw_u64 & (i64::MAX as u64)) as i64).max(1);
		if previous != Some(nonce) {
			return nonce;
		}
	}
}

#[derive(Debug)]
pub(crate) enum SnapshotStatsReadError {
	Io { path: String, source: io::Error },
	Parse { path: String, source: SnapshotStatsParseError },
}

impl fmt::Display for SnapshotStatsReadError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			SnapshotStatsReadError::Io { path, source } => {
				write!(f, "failed to read {}: {}", path, source)
			}
			SnapshotStatsReadError::Parse { path, source } => {
				write!(f, "failed to parse {}: {}", path, source)
			}
		}
	}
}

impl std::error::Error for SnapshotStatsReadError {
	fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
		match self {
			SnapshotStatsReadError::Io { source, .. } => Some(source),
			SnapshotStatsReadError::Parse { source, .. } => Some(source),
		}
	}
}

#[derive(Debug)]
pub(crate) enum UpdateTimeReadError {
	Io { path: String, source: io::Error },
	InvalidInteger { path: String, value: String, source: ParseIntError },
}

impl fmt::Display for UpdateTimeReadError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			UpdateTimeReadError::Io { path, source } => {
				write!(f, "failed to read {}: {}", path, source)
			}
			UpdateTimeReadError::InvalidInteger { path, value, source } => {
				write!(f, "invalid integer {:?} in {}: {}", value, path, source)
			}
		}
	}
}

impl std::error::Error for UpdateTimeReadError {
	fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
		match self {
			UpdateTimeReadError::Io { source, .. } => Some(source),
			UpdateTimeReadError::InvalidInteger { source, .. } => Some(source),
		}
	}
}

pub(crate) fn read_published_stats(
	finalized_symlink_dir: &str,
) -> Result<Option<SnapshotStats>, SnapshotStatsReadError> {
	let path = format!("{}/snapshot_stats.json", finalized_symlink_dir);
	let content = match fs::read_to_string(&path) {
		Ok(content) => content,
		Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
		Err(source) => return Err(SnapshotStatsReadError::Io { path, source }),
	};
	SnapshotStats::from_json(&content)
		.map(Some)
		.map_err(|source| SnapshotStatsReadError::Parse { path, source })
}

pub(crate) fn read_published_update_time(
	finalized_symlink_dir: &str,
) -> Result<Option<i64>, UpdateTimeReadError> {
	let path = format!("{}/update_time.txt", finalized_symlink_dir);
	let content = match fs::read_to_string(&path) {
		Ok(content) => content,
		Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
		Err(source) => return Err(UpdateTimeReadError::Io { path, source }),
	};
	let trimmed = content.trim();
	trimmed.parse::<i64>().map(Some).map_err(|source| UpdateTimeReadError::InvalidInteger {
		path,
		value: trimmed.to_string(),
		source,
	})
}

pub(crate) async fn pruning_meta_table_exists(client: &Client) -> bool {
	let row = client
		.query_one(
			"SELECT to_regclass(format('%I.rgs_pruning_meta', current_schema())) IS NOT NULL",
			&[],
		)
		.await
		.unwrap();
	row.get(0)
}

pub(crate) async fn read_pruning_meta(client: &Client) -> Option<PruningMetaRow> {
	if !pruning_meta_table_exists(client).await {
		return None;
	}
	let row = client
		.query_opt(
			"SELECT state_version, pruning_active, last_reference_timestamp, \
			 max_published_reference, last_publish_nonce, last_update_time, disabled_at \
			 FROM rgs_pruning_meta WHERE id = 1",
			&[],
		)
		.await
		.unwrap()?;
	Some(PruningMetaRow {
		state_version: row.get("state_version"),
		pruning_active: row.get("pruning_active"),
		last_reference_timestamp: row.get("last_reference_timestamp"),
		max_published_reference: row.get("max_published_reference"),
		last_publish_nonce: row.get("last_publish_nonce"),
		last_update_time: row.get("last_update_time"),
		disabled_at: row.get("disabled_at"),
	})
}

pub(crate) async fn ensure_pruning_tables(client: &Client) {
	client
		.batch_execute(
			"
			CREATE TABLE IF NOT EXISTS rgs_pruning_meta (
				id integer PRIMARY KEY CHECK (id = 1),
				state_version integer NOT NULL,
				pruning_active boolean NOT NULL,
				last_reference_timestamp bigint NOT NULL,
				max_published_reference bigint NOT NULL,
				last_publish_nonce bigint NOT NULL,
				last_update_time bigint NOT NULL,
				disabled_at bigint
			);
			CREATE TABLE IF NOT EXISTS rgs_pruned_channels (
				short_channel_id bigint PRIMARY KEY,
				last_entered_at bigint NOT NULL,
				first_disabled_at bigint
			);
			CREATE TABLE IF NOT EXISTS rgs_pruned_nodes (
				public_key varchar(66) PRIMARY KEY,
				details_entered_at bigint
			);
			CREATE TABLE IF NOT EXISTS rgs_pruning_events (
				id SERIAL PRIMARY KEY,
				reference_timestamp bigint NOT NULL,
				entered_channels integer NOT NULL,
				evicted_channels integer NOT NULL,
				entered_nodes integer NOT NULL,
				evicted_nodes integer NOT NULL
			);
			",
		)
		.await
		.unwrap();
}

pub(crate) async fn load_previous_pruned_state(client: &Client) -> PreviousPrunedState {
	let channel_rows = client
		.query(
			"SELECT short_channel_id, last_entered_at, first_disabled_at FROM rgs_pruned_channels",
			&[],
		)
		.await
		.unwrap();
	let mut channels = HashMap::with_capacity(channel_rows.len());
	for row in channel_rows {
		let scid = row.get::<_, i64>("short_channel_id") as u64;
		let last_entered_at = row.get::<_, i64>("last_entered_at") as u32;
		let first_disabled_at = row.get::<_, Option<i64>>("first_disabled_at").map(|t| t as u32);
		channels.insert(scid, PrevChannelState { last_entered_at, first_disabled_at });
	}

	let node_rows = client
		.query("SELECT public_key, details_entered_at FROM rgs_pruned_nodes", &[])
		.await
		.unwrap();
	let mut nodes = HashMap::with_capacity(node_rows.len());
	for row in node_rows {
		let hex: String = row.get("public_key");
		let bytes = Vec::from_hex(&hex).unwrap_or_else(|err| {
			panic!("invalid hex public key {:?} in rgs_pruned_nodes: {}", hex, err)
		});
		let pubkey = PublicKey::from_slice(&bytes).unwrap_or_else(|err| {
			panic!("invalid compressed public key {:?} in rgs_pruned_nodes: {}", hex, err)
		});
		let node_id = NodeId::from_pubkey(&pubkey);
		let details_entered_at = row.get::<_, Option<i64>>("details_entered_at").map(|t| t as u32);
		nodes.insert(node_id, PrevNodeState { details_entered_at });
	}

	PreviousPrunedState { channels, nodes }
}

pub(crate) async fn load_churn_window_totals(
	client: &Client,
	reference_timestamp: u32,
) -> ChurnWindowTotals {
	let upper = i64::from(reference_timestamp);
	let lower = upper.saturating_sub(CHURN_WINDOW_SECS);
	let row = client
		.query_one(
			"SELECT \
				COALESCE(SUM(entered_channels), 0)::bigint AS entered_channels, \
				COALESCE(SUM(evicted_channels), 0)::bigint AS evicted_channels, \
				COALESCE(SUM(entered_nodes), 0)::bigint AS entered_nodes, \
				COALESCE(SUM(evicted_nodes), 0)::bigint AS evicted_nodes \
			 FROM rgs_pruning_events \
			 WHERE reference_timestamp >= $1 AND reference_timestamp <= $2",
			&[&lower, &upper],
		)
		.await
		.unwrap();
	ChurnWindowTotals {
		entered_channels: row.get::<_, i64>("entered_channels").max(0) as u64,
		evicted_channels: row.get::<_, i64>("evicted_channels").max(0) as u64,
		entered_nodes: row.get::<_, i64>("entered_nodes").max(0) as u64,
		evicted_nodes: row.get::<_, i64>("evicted_nodes").max(0) as u64,
	}
}

pub(crate) async fn load_db_candidate_capacities(
	client: &Client,
	graph_scids: &[i64],
) -> HashMap<u64, u64> {
	if graph_scids.is_empty() {
		return HashMap::new();
	}
	let rows = client
		.query(
			"SELECT ca.short_channel_id, ca.funding_amount_sats \
			 FROM channel_announcements ca \
			 WHERE ca.short_channel_id = ANY($1::bigint[]) \
			   AND ca.announcement_signed IS NOT NULL \
			   AND EXISTS ( \
			       SELECT 1 FROM channel_updates cu \
			       WHERE cu.short_channel_id = ca.short_channel_id AND cu.direction = false \
			   ) \
			   AND EXISTS ( \
			       SELECT 1 FROM channel_updates cu \
			       WHERE cu.short_channel_id = ca.short_channel_id AND cu.direction = true \
			   )",
			&[&graph_scids],
		)
		.await
		.unwrap();

	let mut capacities = HashMap::with_capacity(rows.len());
	for row in rows {
		let scid = row.get::<_, i64>("short_channel_id") as u64;
		let funding_sats = row.get::<_, i64>("funding_amount_sats");
		let capacity = u64::try_from(funding_sats).unwrap_or_else(|_| {
			panic!("negative funding_amount_sats {} for scid {}", funding_sats, scid)
		});
		capacities.insert(scid, capacity);
	}
	capacities
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChurnEventRow {
	pub(crate) reference_timestamp: i64,
	pub(crate) entered_channels: usize,
	pub(crate) evicted_channels: usize,
	pub(crate) entered_nodes: usize,
	pub(crate) evicted_nodes: usize,
}

pub(crate) async fn commit_pruning_state(
	client: &mut Client,
	prev: &PreviousPrunedState,
	next_state: &PreviousPrunedState,
	meta_row: &PruningMetaRow,
	is_bootstrap: bool,
	event: Option<ChurnEventRow>,
) {
	let tx = client.transaction().await.unwrap();

	if is_bootstrap {
		tx.execute("DELETE FROM rgs_pruned_channels", &[]).await.unwrap();
		tx.execute("DELETE FROM rgs_pruned_nodes", &[]).await.unwrap();
		tx.execute("DELETE FROM rgs_pruning_events", &[]).await.unwrap();
	} else {
		let deleted_channels: Vec<i64> = prev
			.channels
			.keys()
			.filter(|scid| !next_state.channels.contains_key(scid))
			.map(|&scid| scid as i64)
			.collect();
		if !deleted_channels.is_empty() {
			tx.execute(
				"DELETE FROM rgs_pruned_channels WHERE short_channel_id = ANY($1::bigint[])",
				&[&deleted_channels],
			)
			.await
			.unwrap();
		}

		let deleted_nodes: Vec<String> = prev
			.nodes
			.keys()
			.filter(|node_id| !next_state.nodes.contains_key(node_id))
			.map(|node_id| node_id.as_slice().to_lower_hex_string())
			.collect();
		if !deleted_nodes.is_empty() {
			tx.execute(
				"DELETE FROM rgs_pruned_nodes WHERE public_key = ANY($1::varchar[])",
				&[&deleted_nodes],
			)
			.await
			.unwrap();
		}
	}

	let mut upsert_scids: Vec<i64> = Vec::new();
	let mut upsert_entered: Vec<i64> = Vec::new();
	let mut upsert_disabled: Vec<Option<i64>> = Vec::new();
	for (&scid, state) in &next_state.channels {
		if is_bootstrap || prev.channels.get(&scid) != Some(state) {
			upsert_scids.push(scid as i64);
			upsert_entered.push(i64::from(state.last_entered_at));
			upsert_disabled.push(state.first_disabled_at.map(i64::from));
		}
	}
	if !upsert_scids.is_empty() {
		tx.execute(
			"INSERT INTO rgs_pruned_channels (short_channel_id, last_entered_at, first_disabled_at) \
			 SELECT * FROM UNNEST($1::bigint[], $2::bigint[], $3::bigint[]) \
			 ON CONFLICT (short_channel_id) DO UPDATE SET \
			     last_entered_at = EXCLUDED.last_entered_at, \
			     first_disabled_at = EXCLUDED.first_disabled_at",
			&[&upsert_scids, &upsert_entered, &upsert_disabled],
		)
		.await
		.unwrap();
	}

	let mut upsert_pubkeys: Vec<String> = Vec::new();
	let mut upsert_details_entered: Vec<Option<i64>> = Vec::new();
	for (node_id, state) in &next_state.nodes {
		if is_bootstrap || prev.nodes.get(node_id) != Some(state) {
			upsert_pubkeys.push(node_id.as_slice().to_lower_hex_string());
			upsert_details_entered.push(state.details_entered_at.map(i64::from));
		}
	}
	if !upsert_pubkeys.is_empty() {
		tx.execute(
			"INSERT INTO rgs_pruned_nodes (public_key, details_entered_at) \
			 SELECT * FROM UNNEST($1::varchar[], $2::bigint[]) \
			 ON CONFLICT (public_key) DO UPDATE SET \
			     details_entered_at = EXCLUDED.details_entered_at",
			&[&upsert_pubkeys, &upsert_details_entered],
		)
		.await
		.unwrap();
	}

	if !is_bootstrap {
		let upper = meta_row.last_reference_timestamp;
		let lower = upper.saturating_sub(CHURN_WINDOW_SECS);
		tx.execute(
			"DELETE FROM rgs_pruning_events WHERE reference_timestamp < $1 OR reference_timestamp > $2",
			&[&lower, &upper],
		)
		.await
		.unwrap();

		if let Some(ev) = event {
			let entered_channels = i32::try_from(ev.entered_channels).unwrap_or(i32::MAX);
			let evicted_channels = i32::try_from(ev.evicted_channels).unwrap_or(i32::MAX);
			let entered_nodes = i32::try_from(ev.entered_nodes).unwrap_or(i32::MAX);
			let evicted_nodes = i32::try_from(ev.evicted_nodes).unwrap_or(i32::MAX);
			tx.execute(
				"INSERT INTO rgs_pruning_events \
				 (reference_timestamp, entered_channels, evicted_channels, entered_nodes, evicted_nodes) \
				 VALUES ($1, $2, $3, $4, $5)",
				&[
					&ev.reference_timestamp,
					&entered_channels,
					&evicted_channels,
					&entered_nodes,
					&evicted_nodes,
				],
			)
			.await
			.unwrap();
		}
	}

	tx.execute(
		"INSERT INTO rgs_pruning_meta ( \
		     id, state_version, pruning_active, last_reference_timestamp, \
		     max_published_reference, last_publish_nonce, last_update_time, disabled_at \
		 ) VALUES (1, $1, $2, $3, $4, $5, $6, $7) \
		 ON CONFLICT (id) DO UPDATE SET \
		     state_version = EXCLUDED.state_version, \
		     pruning_active = EXCLUDED.pruning_active, \
		     last_reference_timestamp = EXCLUDED.last_reference_timestamp, \
		     max_published_reference = EXCLUDED.max_published_reference, \
		     last_publish_nonce = EXCLUDED.last_publish_nonce, \
		     last_update_time = EXCLUDED.last_update_time, \
		     disabled_at = EXCLUDED.disabled_at",
		&[
			&meta_row.state_version,
			&meta_row.pruning_active,
			&meta_row.last_reference_timestamp,
			&meta_row.max_published_reference,
			&meta_row.last_publish_nonce,
			&meta_row.last_update_time,
			&meta_row.disabled_at,
		],
	)
	.await
	.unwrap();

	tx.commit().await.unwrap();
}

pub(crate) async fn clear_pruning_state(client: &mut Client) {
	let tx = client.transaction().await.unwrap();
	tx.execute(
		"TRUNCATE rgs_pruned_channels, rgs_pruned_nodes, rgs_pruning_events",
		&[],
	)
	.await
	.unwrap();
	tx.execute("DELETE FROM rgs_pruning_meta", &[]).await.unwrap();
	tx.commit().await.unwrap();
}

#[cfg(test)]
mod tests {
	use super::*;

	fn sample_stats(max_channels: Option<usize>, max_nodes: Option<usize>) -> SnapshotStats {
		SnapshotStats {
			reference_timestamp: 1_767_225_600,
			max_published_reference: 1_767_236_400,
			update_time: 1_767_225_612,
			publish_nonce: 849_201_749_201_748_192,
			pruning_enabled: true,
			drain_active: false,
			candidate_channels: 38_412,
			kept_channels: 26_000,
			max_channels,
			candidate_nodes: 9_120,
			kept_nodes: 6_500,
			max_nodes,
			pinned_nodes_count: 1,
			pinned_channels: 14,
			entered_channels: 42,
			evicted_channels: 41,
			entered_nodes: 5,
			evicted_nodes: 4,
			entered_channels_7d: 318,
			evicted_channels_7d: 310,
			entered_nodes_7d: 37,
			evicted_nodes_7d: 35,
		}
	}

	fn sample_meta() -> PruningMetaRow {
		PruningMetaRow {
			state_version: PRUNING_STATE_VERSION,
			pruning_active: true,
			last_reference_timestamp: 1_767_225_600,
			max_published_reference: 1_767_225_600,
			last_publish_nonce: 849_201_749_201_748_192,
			last_update_time: 1_767_225_612,
			disabled_at: None,
		}
	}

	#[test]
	fn snapshot_stats_json_round_trip_bounded_and_unbounded() {
		let bounded = sample_stats(Some(26_000), Some(6_500));
		let json = bounded.to_json();
		assert!(json.contains("\"max_channels\": 26000"));
		assert!(json.contains("\"max_nodes\": 6500"));
		assert_eq!(SnapshotStats::from_json(&json), Ok(bounded));

		let unbounded = sample_stats(None, None);
		let json_null = unbounded.to_json();
		assert!(json_null.contains("\"max_channels\": null"));
		assert!(json_null.contains("\"max_nodes\": null"));
		assert_eq!(SnapshotStats::from_json(&json_null), Ok(unbounded));
	}

	#[test]
	fn snapshot_stats_json_rejects_malformed_inputs() {
		let valid = sample_stats(Some(10), Some(4)).to_json();

		assert!(matches!(
			SnapshotStats::from_json(&valid[..valid.len() / 2]),
			Err(SnapshotStatsParseError::UnexpectedEof { .. })
				| Err(SnapshotStatsParseError::UnexpectedToken { .. })
		));

		let with_trailing = format!("{} extra", valid);
		assert!(matches!(
			SnapshotStats::from_json(&with_trailing),
			Err(SnapshotStatsParseError::TrailingData { .. })
		));

		let bad_bool = valid.replace("\"pruning_enabled\": true", "\"pruning_enabled\": 1");
		assert_eq!(
			SnapshotStats::from_json(&bad_bool),
			Err(SnapshotStatsParseError::InvalidFieldValue {
				field: "pruning_enabled",
				value: "1".to_string(),
			})
		);

		let missing_field = valid.replace("  \"publish_nonce\": 849201749201748192,\n", "");
		assert_eq!(
			SnapshotStats::from_json(&missing_field),
			Err(SnapshotStatsParseError::MissingField { field: "publish_nonce" })
		);

		let dup_field = valid.replace(
			"  \"publish_nonce\": 849201749201748192,\n",
			"  \"publish_nonce\": 849201749201748192,\n  \"publish_nonce\": 849201749201748192,\n",
		);
		assert_eq!(
			SnapshotStats::from_json(&dup_field),
			Err(SnapshotStatsParseError::DuplicateField { field: "publish_nonce".to_string() })
		);
	}

	#[test]
	fn publish_guard_selects_unpruned_branch_only_when_no_config_no_meta_no_disk_pruning() {
		let unpruned_stats = SnapshotStats {
			pruning_enabled: false,
			drain_active: false,
			..sample_stats(None, None)
		};
		assert_eq!(
			evaluate_publish_guard(
				false,
				None,
				Some(&unpruned_stats),
				Some(unpruned_stats.update_time),
				1_767_236_400,
				10_800,
			),
			SnapshotBranch::Unpruned { max_published_reference: 1_767_236_400 }
		);

		// Disk had pruning_enabled=true -> forces Managed even when config is off and DB meta is absent.
		let disk_pruned = sample_stats(Some(26_000), Some(6_500));
		assert_eq!(
			evaluate_publish_guard(
				false,
				None,
				Some(&disk_pruned),
				Some(disk_pruned.update_time),
				1_767_236_400,
				10_800,
			),
			SnapshotBranch::Managed {
				next_max_published_reference: 1_767_236_400,
				stamp_ts: 1_767_236_400,
				db_matches_published: false,
				forward_gap: false,
				backward_step: false,
				force_restamp_all: true,
			}
		);
	}

	#[test]
	fn publish_guard_steady_state_and_mismatch_conditions() {
		let meta = sample_meta();
		let mut stats = sample_stats(Some(26_000), Some(6_500));
		stats.max_published_reference = meta.max_published_reference;

		assert_eq!(
			evaluate_publish_guard(
				true,
				Some(&meta),
				Some(&stats),
				Some(meta.last_update_time),
				1_767_236_400,
				10_800,
			),
			SnapshotBranch::Managed {
				next_max_published_reference: 1_767_236_400,
				stamp_ts: 1_767_236_400,
				db_matches_published: true,
				forward_gap: false,
				backward_step: false,
				force_restamp_all: false,
			}
		);

		assert_eq!(
			evaluate_publish_guard(
				true,
				Some(&meta),
				Some(&stats),
				Some(meta.last_update_time),
				1_767_225_600,
				10_800,
			),
			SnapshotBranch::Managed {
				next_max_published_reference: 1_767_225_600,
				stamp_ts: 1_767_225_600,
				db_matches_published: true,
				forward_gap: false,
				backward_step: false,
				force_restamp_all: false,
			}
		);

		let mut wrong_nonce = stats;
		wrong_nonce.publish_nonce += 1;
		assert_eq!(
			evaluate_publish_guard(
				true,
				Some(&meta),
				Some(&wrong_nonce),
				Some(meta.last_update_time),
				1_767_236_400,
				10_800,
			),
			SnapshotBranch::Managed {
				next_max_published_reference: 1_767_236_400,
				stamp_ts: 1_767_236_400,
				db_matches_published: false,
				forward_gap: false,
				backward_step: false,
				force_restamp_all: true,
			}
		);

		assert_eq!(
			evaluate_publish_guard(
				true,
				Some(&meta),
				Some(&stats),
				Some(meta.last_update_time + 1),
				1_767_236_400,
				10_800,
			),
			SnapshotBranch::Managed {
				next_max_published_reference: 1_767_236_400,
				stamp_ts: 1_767_236_400,
				db_matches_published: false,
				forward_gap: false,
				backward_step: false,
				force_restamp_all: true,
			}
		);

		assert_eq!(
			evaluate_publish_guard(
				true,
				Some(&meta),
				Some(&stats),
				Some(meta.last_update_time),
				1_767_247_200,
				10_800,
			),
			SnapshotBranch::Managed {
				next_max_published_reference: 1_767_247_200,
				stamp_ts: 1_767_247_200,
				db_matches_published: true,
				forward_gap: true,
				backward_step: false,
				force_restamp_all: true,
			}
		);

		assert_eq!(
			evaluate_publish_guard(
				true,
				Some(&meta),
				Some(&stats),
				Some(meta.last_update_time),
				1_767_214_800,
				10_800,
			),
			SnapshotBranch::Managed {
				next_max_published_reference: 1_767_225_600,
				stamp_ts: 1_767_225_600,
				db_matches_published: true,
				forward_gap: false,
				backward_step: true,
				force_restamp_all: true,
			}
		);
	}

	#[test]
	fn publish_nonce_is_positive_and_does_not_repeat_previous() {
		let first = generate_publish_nonce(None);
		assert!(first >= 1);
		let second = generate_publish_nonce(Some(first));
		assert!(second >= 1);
		assert_ne!(first, second);
	}

	#[test]
	fn drain_decision_respects_horizon_restamp_and_re_enable() {
		let day = 86_400u64;
		let scopes = [day, 2 * day, 4 * day, 8 * day, 16 * day, 32 * day, u64::MAX];
		let d0 = 1_767_225_600u32;

		assert_eq!(
			evaluate_drain_decision(true, Some(i64::from(d0)), false, d0 + 86_400, d0 + 86_400, &scopes),
			DrainDecision::PruningActive
		);

		assert_eq!(
			evaluate_drain_decision(false, None, false, d0, d0, &scopes),
			DrainDecision::Draining { disabled_at: i64::from(d0) }
		);

		let d42 = d0 + 42 * day as u32;
		assert_eq!(
			evaluate_drain_decision(false, Some(i64::from(d0)), false, d42, d42, &scopes),
			DrainDecision::Draining { disabled_at: i64::from(d0) }
		);

		let d43 = d0 + 43 * day as u32;
		assert_eq!(
			evaluate_drain_decision(false, Some(i64::from(d0)), false, d43, d43, &scopes),
			DrainDecision::Complete
		);

		assert_eq!(
			evaluate_drain_decision(false, Some(i64::from(d0)), true, d43, d43, &scopes),
			DrainDecision::Draining { disabled_at: i64::from(d43) }
		);

		// Backward clock step keeps stamp_ts high-water mark so drain cannot expire early.
		assert_eq!(
			evaluate_drain_decision(false, Some(i64::from(d0)), true, d0 - 86_400, d0 + 86_400, &scopes),
			DrainDecision::Draining { disabled_at: i64::from(d0 + 86_400) }
		);

		// Larger finite scope overrides 2 * MAX_SNAPSHOT_SCOPE.
		let wide_scopes = [day, 50 * day, u64::MAX];
		assert_eq!(
			evaluate_drain_decision(false, Some(i64::from(d0)), false, d43, d43, &wide_scopes),
			DrainDecision::Draining { disabled_at: i64::from(d0) }
		);
	}
}
