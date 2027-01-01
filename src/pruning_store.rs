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

pub(crate) const PRUNING_STATE_VERSION: i32 = 2;
pub(crate) const CHURN_WINDOW_SECS: i64 = 7 * 24 * 3600;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PruningMetaRow {
	pub(crate) state_version: i32,
	pub(crate) pruning_active: bool,
	pub(crate) last_reference_timestamp: i64,
	pub(crate) max_published_reference: i64,
	pub(crate) last_publish_nonce: i64,
	pub(crate) last_update_time: i64,
	pub(crate) legacy_v2_drain_at: Option<i64>,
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
	pub(crate) dual_endpoints: bool,
	pub(crate) legacy_v2_drain_at: Option<i64>,
	/// True only when parsed from a pre-dual-endpoint 22-field JSON lacking `dual_endpoints`.
	pub(crate) from_legacy_v1_stats: bool,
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

		fn opt_i64_json(value: Option<i64>) -> String {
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
\x20\x20\"dual_endpoints\": {},\n\
\x20\x20\"legacy_v2_drain_at\": {},\n\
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
			self.dual_endpoints,
			opt_i64_json(self.legacy_v2_drain_at),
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
		let mut dual_endpoints: Option<bool> = None;
		let mut legacy_v2_drain_at: Option<Option<i64>> = None;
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
				"dual_endpoints" => {
					dual_endpoints = Some(parse_bool_field("dual_endpoints", &raw_value)?);
				}
				"legacy_v2_drain_at" => {
					legacy_v2_drain_at = Some(parse_opt_i64_field("legacy_v2_drain_at", &raw_value)?);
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

		let (dual_endpoints, legacy_v2_drain_at, from_legacy_v1_stats) =
			match (dual_endpoints, legacy_v2_drain_at) {
				(None, None) => (false, None, true),
				(Some(dual), Some(drain_at)) => (dual, drain_at, false),
				(Some(_), None) => {
					return Err(SnapshotStatsParseError::MissingField {
						field: "legacy_v2_drain_at",
					});
				}
				(None, Some(_)) => {
					return Err(SnapshotStatsParseError::MissingField { field: "dual_endpoints" });
				}
			};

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
			dual_endpoints,
			legacy_v2_drain_at,
			from_legacy_v1_stats,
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

fn parse_opt_i64_field(
	field: &'static str,
	raw: &str,
) -> Result<Option<i64>, SnapshotStatsParseError> {
	if raw == "null" {
		Ok(None)
	} else {
		parse_i64_field(field, raw).map(Some)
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
		upgraded_from_single_endpoint: bool,
		existing_legacy_v2_drain: Option<i64>,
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
	let upgraded_from_single_endpoint = meta.map_or(false, |m| m.state_version == 1)
		|| published_stats.map_or(false, |s| {
			s.from_legacy_v1_stats && (s.pruning_enabled || s.drain_active)
		});
	let existing_legacy_v2_drain = [
		meta.and_then(|m| m.legacy_v2_drain_at),
		published_stats.and_then(|s| s.legacy_v2_drain_at),
	]
	.into_iter()
	.flatten()
	.max();
	let next_max_published_reference = [
		i64::from(reference_timestamp),
		meta.map_or(0, |m| m.max_published_reference),
		published_stats.map_or(0, |s| s.reference_timestamp),
		published_stats.map_or(0, |s| s.max_published_reference),
	]
	.into_iter()
	.max()
	.unwrap();

	if !config_active
		&& meta.is_none()
		&& !upgraded_from_single_endpoint
		&& existing_legacy_v2_drain.is_none()
	{
		return SnapshotBranch::Unpruned {
			max_published_reference: next_max_published_reference,
		};
	}

	let db_matches_published = match (meta, published_stats, published_update_time) {
		(Some(m), Some(s), Some(ut)) => {
			m.state_version == PRUNING_STATE_VERSION
				&& !s.from_legacy_v1_stats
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
		upgraded_from_single_endpoint,
		existing_legacy_v2_drain,
	}
}

pub(crate) fn evaluate_legacy_v2_drain(
	upgraded_from_single_endpoint: bool,
	existing_legacy_v2_drain: Option<i64>,
	forward_gap: bool,
	backward_step: bool,
	reference_timestamp: u32,
	stamp_ts: u32,
	snapshot_scopes: &[u64],
) -> Option<i64> {
	if upgraded_from_single_endpoint {
		return Some(std::cmp::max(existing_legacy_v2_drain.unwrap_or(0), i64::from(stamp_ts)));
	}
	let prev_drain = existing_legacy_v2_drain?;
	if backward_step {
		return Some(std::cmp::max(prev_drain, i64::from(stamp_ts)));
	}
	let max_finite_scope = snapshot_scopes
		.iter()
		.copied()
		.filter(|&scope| scope != u64::MAX)
		.max()
		.unwrap_or(0);
	let drain_horizon = std::cmp::max(2 * u64::from(config::MAX_SNAPSHOT_SCOPE), max_finite_scope);
	if i64::from(reference_timestamp).saturating_sub(prev_drain) > drain_horizon as i64
		&& !forward_gap
	{
		None
	} else {
		Some(prev_drain)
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

async fn pruning_meta_has_legacy_v2_drain_col(client: &Client) -> bool {
	let row = client
		.query_one(
			"SELECT EXISTS ( \
				SELECT 1 FROM pg_attribute \
				WHERE attrelid = to_regclass(format('%I.rgs_pruning_meta', current_schema())) \
				  AND attname = 'legacy_v2_drain_at' \
				  AND NOT attisdropped \
			 )",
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
	// Check pg_attribute before querying so reading a v1 table stays DDL-free.
	if pruning_meta_has_legacy_v2_drain_col(client).await {
		let row = client
			.query_opt(
				"SELECT state_version, pruning_active, last_reference_timestamp, \
				 max_published_reference, last_publish_nonce, last_update_time, \
				 legacy_v2_drain_at \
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
			legacy_v2_drain_at: row.get("legacy_v2_drain_at"),
		})
	} else {
		let row = client
			.query_opt(
				"SELECT state_version, pruning_active, last_reference_timestamp, \
				 max_published_reference, last_publish_nonce, last_update_time \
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
			legacy_v2_drain_at: None,
		})
	}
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
				disabled_at bigint,
				legacy_v2_drain_at bigint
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

	// Guard ALTER TABLE behind a catalog check to avoid per-cycle ACCESS EXCLUSIVE locks.
	if !pruning_meta_has_legacy_v2_drain_col(client).await {
		client
			.execute(
				"ALTER TABLE rgs_pruning_meta ADD COLUMN IF NOT EXISTS legacy_v2_drain_at bigint",
				&[],
			)
			.await
			.unwrap();
	}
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

	upsert_pruning_meta_tx(&tx, meta_row).await;
	tx.commit().await.unwrap();
}

pub(crate) async fn commit_legacy_drain_meta(client: &mut Client, meta_row: &PruningMetaRow) {
	let tx = client.transaction().await.unwrap();
	// Use DELETE instead of TRUNCATE to avoid per-cycle ACCESS EXCLUSIVE locks during pg_dump.
	tx.execute("DELETE FROM rgs_pruned_channels", &[]).await.unwrap();
	tx.execute("DELETE FROM rgs_pruned_nodes", &[]).await.unwrap();
	tx.execute("DELETE FROM rgs_pruning_events", &[]).await.unwrap();
	upsert_pruning_meta_tx(&tx, meta_row).await;
	tx.commit().await.unwrap();
}

async fn upsert_pruning_meta_tx(tx: &tokio_postgres::Transaction<'_>, meta_row: &PruningMetaRow) {
	// Keep disabled_at column written as NULL so downgrades to state_version=1 readers succeed.
	tx.execute(
		"INSERT INTO rgs_pruning_meta ( \
		     id, state_version, pruning_active, last_reference_timestamp, \
		     max_published_reference, last_publish_nonce, last_update_time, disabled_at, \
		     legacy_v2_drain_at \
		 ) VALUES (1, $1, $2, $3, $4, $5, $6, NULL, $7) \
		 ON CONFLICT (id) DO UPDATE SET \
		     state_version = EXCLUDED.state_version, \
		     pruning_active = EXCLUDED.pruning_active, \
		     last_reference_timestamp = EXCLUDED.last_reference_timestamp, \
		     max_published_reference = EXCLUDED.max_published_reference, \
		     last_publish_nonce = EXCLUDED.last_publish_nonce, \
		     last_update_time = EXCLUDED.last_update_time, \
		     disabled_at = NULL, \
		     legacy_v2_drain_at = EXCLUDED.legacy_v2_drain_at",
		&[
			&meta_row.state_version,
			&meta_row.pruning_active,
			&meta_row.last_reference_timestamp,
			&meta_row.max_published_reference,
			&meta_row.last_publish_nonce,
			&meta_row.last_update_time,
			&meta_row.legacy_v2_drain_at,
		],
	)
	.await
	.unwrap();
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
			dual_endpoints: true,
			legacy_v2_drain_at: None,
			from_legacy_v1_stats: false,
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
			legacy_v2_drain_at: None,
		}
	}

	#[test]
	fn snapshot_stats_json_round_trip_bounded_and_unbounded() {
		let bounded = sample_stats(Some(26_000), Some(6_500));
		let json = bounded.to_json();
		assert!(json.contains("\"max_channels\": 26000"));
		assert!(json.contains("\"max_nodes\": 6500"));
		assert!(json.contains("\"dual_endpoints\": true"));
		assert!(json.contains("\"legacy_v2_drain_at\": null"));
		assert_eq!(SnapshotStats::from_json(&json), Ok(bounded));

		let mut draining = sample_stats(None, None);
		draining.dual_endpoints = false;
		draining.drain_active = true;
		draining.legacy_v2_drain_at = Some(1_767_225_600);
		let json_drain = draining.to_json();
		assert!(json_drain.contains("\"max_channels\": null"));
		assert!(json_drain.contains("\"max_nodes\": null"));
		assert!(json_drain.contains("\"dual_endpoints\": false"));
		assert!(json_drain.contains("\"legacy_v2_drain_at\": 1767225600"));
		assert_eq!(SnapshotStats::from_json(&json_drain), Ok(draining));
	}

	#[test]
	fn snapshot_stats_json_backward_compat_with_legacy_v1_22_field_json() {
		let legacy_json = "{\n\
  \"reference_timestamp\": 1767225600,\n\
  \"max_published_reference\": 1767236400,\n\
  \"update_time\": 1767225612,\n\
  \"publish_nonce\": 849201749201748192,\n\
  \"pruning_enabled\": true,\n\
  \"drain_active\": false,\n\
  \"candidate_channels\": 38412,\n\
  \"kept_channels\": 26000,\n\
  \"max_channels\": 26000,\n\
  \"candidate_nodes\": 9120,\n\
  \"kept_nodes\": 6500,\n\
  \"max_nodes\": 6500,\n\
  \"pinned_nodes_count\": 1,\n\
  \"pinned_channels\": 14,\n\
  \"entered_channels\": 42,\n\
  \"evicted_channels\": 41,\n\
  \"entered_nodes\": 5,\n\
  \"evicted_nodes\": 4,\n\
  \"entered_channels_7d\": 318,\n\
  \"evicted_channels_7d\": 310,\n\
  \"entered_nodes_7d\": 37,\n\
  \"evicted_nodes_7d\": 35\n\
}\n";
		let parsed = SnapshotStats::from_json(legacy_json).unwrap();
		assert!(!parsed.dual_endpoints);
		assert_eq!(parsed.legacy_v2_drain_at, None);
		assert!(parsed.from_legacy_v1_stats);
		assert!(parsed.pruning_enabled);

		// Partial presence of only one of the two v2 fields must be rejected.
		let valid = sample_stats(Some(10), Some(4)).to_json();
		let missing_drain_at = valid.replace("  \"legacy_v2_drain_at\": null,\n", "");
		assert_eq!(
			SnapshotStats::from_json(&missing_drain_at),
			Err(SnapshotStatsParseError::MissingField { field: "legacy_v2_drain_at" })
		);
		let missing_dual = valid.replace("  \"dual_endpoints\": true,\n", "");
		assert_eq!(
			SnapshotStats::from_json(&missing_dual),
			Err(SnapshotStatsParseError::MissingField { field: "dual_endpoints" })
		);
		let bad_dual = valid.replace("\"dual_endpoints\": true", "\"dual_endpoints\": 1");
		assert_eq!(
			SnapshotStats::from_json(&bad_dual),
			Err(SnapshotStatsParseError::InvalidFieldValue {
				field: "dual_endpoints",
				value: "1".to_string(),
			})
		);
		let bad_drain_at =
			valid.replace("\"legacy_v2_drain_at\": null", "\"legacy_v2_drain_at\": true");
		assert_eq!(
			SnapshotStats::from_json(&bad_drain_at),
			Err(SnapshotStatsParseError::InvalidFieldValue {
				field: "legacy_v2_drain_at",
				value: "true".to_string(),
			})
		);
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
	fn publish_guard_selects_unpruned_branch_for_pure_dual_off_without_meta() {
		let unpruned_stats = SnapshotStats {
			pruning_enabled: false,
			drain_active: false,
			dual_endpoints: false,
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

		// Crash between clear_pruning_state and swap on a pure v2 host leaves v2 disk stats
		// with pruning_enabled=true and legacy_v2_drain_at=None -> enters Unpruned cleanly.
		let v2_disk_pruned = sample_stats(Some(26_000), Some(6_500));
		assert_eq!(
			evaluate_publish_guard(
				false,
				None,
				Some(&v2_disk_pruned),
				Some(v2_disk_pruned.update_time),
				1_767_236_400,
				10_800,
			),
			SnapshotBranch::Unpruned { max_published_reference: 1_767_236_400 }
		);

		// Legacy v1 disk stats with pruning_enabled=true and no DB meta (PITR) -> Managed + upgraded.
		let legacy_v1_disk = SnapshotStats {
			dual_endpoints: false,
			from_legacy_v1_stats: true,
			..sample_stats(Some(26_000), Some(6_500))
		};
		assert_eq!(
			evaluate_publish_guard(
				false,
				None,
				Some(&legacy_v1_disk),
				Some(legacy_v1_disk.update_time),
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
				upgraded_from_single_endpoint: true,
				existing_legacy_v2_drain: None,
			}
		);
	}

	#[test]
	fn publish_guard_upgraded_detection_and_disk_meta_drain_merge() {
		let d0 = 1_767_225_600i64;
		let r_next = (d0 + 10_800) as u32;

		// 1. Normal v1 -> v2 upgrade via meta.state_version == 1.
		let v1_meta = PruningMetaRow { state_version: 1, ..sample_meta() };
		let legacy_v1_disk = SnapshotStats {
			dual_endpoints: false,
			from_legacy_v1_stats: true,
			max_published_reference: d0,
			..sample_stats(Some(26_000), Some(6_500))
		};
		assert_eq!(
			evaluate_publish_guard(
				true,
				Some(&v1_meta),
				Some(&legacy_v1_disk),
				Some(v1_meta.last_update_time),
				r_next,
				10_800,
			),
			SnapshotBranch::Managed {
				next_max_published_reference: i64::from(r_next),
				stamp_ts: r_next,
				db_matches_published: false,
				forward_gap: false,
				backward_step: false,
				force_restamp_all: true,
				upgraded_from_single_endpoint: true,
				existing_legacy_v2_drain: None,
			}
		);

		// 2. Cycle 2 of legacy drain does not re-trigger upgraded_from_single_endpoint.
		let v2_draining_meta = PruningMetaRow {
			legacy_v2_drain_at: Some(d0),
			..sample_meta()
		};
		let v2_draining_disk = SnapshotStats {
			drain_active: true,
			legacy_v2_drain_at: Some(d0),
			max_published_reference: d0,
			..sample_stats(Some(26_000), Some(6_500))
		};
		assert_eq!(
			evaluate_publish_guard(
				true,
				Some(&v2_draining_meta),
				Some(&v2_draining_disk),
				Some(v2_draining_meta.last_update_time),
				r_next,
				10_800,
			),
			SnapshotBranch::Managed {
				next_max_published_reference: i64::from(r_next),
				stamp_ts: r_next,
				db_matches_published: true,
				forward_gap: false,
				backward_step: false,
				force_restamp_all: false,
				upgraded_from_single_endpoint: false,
				existing_legacy_v2_drain: Some(d0),
			}
		);

		// 3. Compound v2 -> v1 -> PITR to v2 backup -> v2: disk has legacy v1 stats while DB has v2.
		let v2_backup_meta = sample_meta();
		assert_eq!(
			evaluate_publish_guard(
				true,
				Some(&v2_backup_meta),
				Some(&legacy_v1_disk),
				Some(v2_backup_meta.last_update_time),
				r_next,
				10_800,
			),
			SnapshotBranch::Managed {
				next_max_published_reference: i64::from(r_next),
				stamp_ts: r_next,
				db_matches_published: false,
				forward_gap: false,
				backward_step: false,
				force_restamp_all: true,
				upgraded_from_single_endpoint: true,
				existing_legacy_v2_drain: None,
			}
		);

		// 4. Compound v2 -> v1 -> v2 (drain D0) -> PITR to first v2 backup (meta has legacy=None):
		// disk carries legacy_v2_drain_at=Some(D0) into existing_legacy_v2_drain.
		assert_eq!(
			evaluate_publish_guard(
				false,
				Some(&v2_backup_meta),
				Some(&v2_draining_disk),
				Some(v2_backup_meta.last_update_time),
				r_next,
				10_800,
			),
			SnapshotBranch::Managed {
				next_max_published_reference: i64::from(r_next),
				stamp_ts: r_next,
				db_matches_published: true,
				forward_gap: false,
				backward_step: false,
				force_restamp_all: false,
				upgraded_from_single_endpoint: false,
				existing_legacy_v2_drain: Some(d0),
			}
		);

		// 5. Max merge picks the larger timestamp when both meta and disk carry legacy_v2_drain_at.
		let meta_earlier = PruningMetaRow {
			legacy_v2_drain_at: Some(d0),
			..sample_meta()
		};
		let disk_later = SnapshotStats {
			legacy_v2_drain_at: Some(d0 + 3600),
			max_published_reference: d0,
			..sample_stats(Some(26_000), Some(6_500))
		};
		match evaluate_publish_guard(
			true,
			Some(&meta_earlier),
			Some(&disk_later),
			Some(meta_earlier.last_update_time),
			r_next,
			10_800,
		) {
			SnapshotBranch::Managed { existing_legacy_v2_drain, .. } => {
				assert_eq!(existing_legacy_v2_drain, Some(d0 + 3600));
			}
			other => panic!("expected Managed, got {:?}", other),
		}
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
				upgraded_from_single_endpoint: false,
				existing_legacy_v2_drain: None,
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
				upgraded_from_single_endpoint: false,
				existing_legacy_v2_drain: None,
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
				upgraded_from_single_endpoint: false,
				existing_legacy_v2_drain: None,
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
				upgraded_from_single_endpoint: false,
				existing_legacy_v2_drain: None,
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
				upgraded_from_single_endpoint: false,
				existing_legacy_v2_drain: None,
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
				upgraded_from_single_endpoint: false,
				existing_legacy_v2_drain: None,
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
	fn legacy_v2_drain_horizon_expiry_forward_jump_and_backward_step() {
		let day = 86_400u64;
		let scopes = [day, 2 * day, 4 * day, 8 * day, 16 * day, 32 * day, u64::MAX];
		let d0 = 1_767_225_600u32;

		// Upgrade initializes drain anchor to stamp_ts.
		assert_eq!(
			evaluate_legacy_v2_drain(true, None, false, false, d0, d0, &scopes),
			Some(i64::from(d0))
		);

		// Pure v2 host (no existing drain) never enters drain, even on forward_gap or backward_step.
		assert_eq!(evaluate_legacy_v2_drain(false, None, true, false, d0 + 100 * day as u32, d0 + 100 * day as u32, &scopes), None);
		assert_eq!(evaluate_legacy_v2_drain(false, None, false, true, d0, d0 + 365 * day as u32, &scopes), None);

		// Day 42 stays active; Day 43 expires cleanly to None.
		let d42 = d0 + 42 * day as u32;
		assert_eq!(
			evaluate_legacy_v2_drain(false, Some(i64::from(d0)), false, false, d42, d42, &scopes),
			Some(i64::from(d0))
		);
		let d43 = d0 + 43 * day as u32;
		assert_eq!(
			evaluate_legacy_v2_drain(false, Some(i64::from(d0)), false, false, d43, d43, &scopes),
			None
		);

		// One-cycle +50d forward jump retains prev_drain instead of expiring prematurely.
		let d50 = d0 + 50 * day as u32;
		assert_eq!(
			evaluate_legacy_v2_drain(false, Some(i64::from(d0)), true, false, d50, d50, &scopes),
			Some(i64::from(d0))
		);

		// Backward clock step while drain is active raises anchor to high-water mark stamp_ts.
		assert_eq!(
			evaluate_legacy_v2_drain(false, Some(i64::from(d0)), false, true, d0 + day as u32, d50, &scopes),
			Some(i64::from(d50))
		);

		// Larger finite scope overrides 2 * MAX_SNAPSHOT_SCOPE (42d).
		let wide_scopes = [day, 50 * day, u64::MAX];
		assert_eq!(
			evaluate_legacy_v2_drain(false, Some(i64::from(d0)), false, false, d43, d43, &wide_scopes),
			Some(i64::from(d0))
		);
		let d51 = d0 + 51 * day as u32;
		assert_eq!(
			evaluate_legacy_v2_drain(false, Some(i64::from(d0)), false, false, d51, d51, &wide_scopes),
			None
		);

		// Switching 1h (512h max scope) -> 3h (768h max scope) on day 25 keeps the 42-day drain intact.
		let scopes_1h = [3_600, 512 * 3_600, u64::MAX];
		let scopes_3h = [10_800, 768 * 3_600, u64::MAX];
		let d25 = d0 + 25 * day as u32;
		assert_eq!(
			evaluate_legacy_v2_drain(false, Some(i64::from(d0)), false, false, d25, d25, &scopes_1h),
			Some(i64::from(d0))
		);
		assert_eq!(
			evaluate_legacy_v2_drain(false, Some(i64::from(d0)), false, false, d25, d25, &scopes_3h),
			Some(i64::from(d0))
		);
		assert_eq!(
			evaluate_legacy_v2_drain(false, Some(i64::from(d0)), false, false, d42, d42, &scopes_3h),
			Some(i64::from(d0))
		);
		assert_eq!(
			evaluate_legacy_v2_drain(false, Some(i64::from(d0)), false, false, d43, d43, &scopes_3h),
			None
		);
	}
}
