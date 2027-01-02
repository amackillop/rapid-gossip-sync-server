use std::collections::{BTreeMap, HashMap, HashSet};
#[cfg(test)]
use std::fmt;
use std::fs::{self, File};
#[cfg(test)]
use std::io;
use std::io::Write;
use std::time::{Duration, Instant};

use bitcoin::hashes::Hash;
use bitcoin::{BlockHash, Network, Txid};
use lightning::{log_error, log_info, log_warn};
use lightning::util::logger::Logger;
#[cfg(test)]
use serde_json::{Map, Value};
use tokio_postgres::Client;

use crate::utxo_check::{
	self, CheckedMeta, ObservationResult, ProposedObservation, UtxoCheckConfig, UtxoRecord,
	CONSECUTIVE_ERROR_LIMIT, UTXO_BACKFILL_BUDGET_SECS, UTXO_BACKFILL_MAX_BLOCKS,
	UTXO_SWEEP_BUDGET_SECS, UTXO_TXID_REFRESH_BUDGET_SECS, UTXO_TXID_REFRESH_MAX_BLOCKS,
};
use crate::utxo_http::{RestEndpoint, RestHttpClient, UtxoHttpError};

#[cfg(not(test))]
const UTXO_CHECK_STATS_FILENAME: &str = "utxo_check_stats.json";
#[cfg(test)]
pub(crate) const UTXO_CHECK_STATS_FILENAME: &str = "utxo_check_stats.json";
const UTXO_CHECK_STATS_TMP_FILENAME: &str = ".utxo_check_stats.json.tmp";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CycleBudgets {
	backfill_budget: Duration,
	backfill_max_blocks: usize,
	sweep_budget: Duration,
	txid_refresh_budget: Duration,
	txid_refresh_max_blocks: usize,
}

impl Default for CycleBudgets {
	fn default() -> Self {
		Self {
			backfill_budget: Duration::from_secs(UTXO_BACKFILL_BUDGET_SECS),
			backfill_max_blocks: UTXO_BACKFILL_MAX_BLOCKS,
			sweep_budget: Duration::from_secs(UTXO_SWEEP_BUDGET_SECS),
			txid_refresh_budget: Duration::from_secs(UTXO_TXID_REFRESH_BUDGET_SECS),
			txid_refresh_max_blocks: UTXO_TXID_REFRESH_MAX_BLOCKS,
		}
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UtxoCheckStats {
	pub(crate) reference_timestamp: i64,
	pub(crate) utxo_check_enabled: bool,
	pub(crate) utxo_check_degraded: bool,
	pub(crate) utxo_mass_spend_breaker_tripped: bool,
	pub(crate) utxo_breaker_observed_absent: usize,
	pub(crate) utxo_excluded_channels: usize,
	pub(crate) utxo_absent_grace_channels: usize,
	pub(crate) utxo_unchecked_channels: usize,
	pub(crate) utxo_needs_backfill_channels: usize,
	pub(crate) utxo_requests: usize,
	pub(crate) utxo_backfill_blocks: usize,
	pub(crate) utxo_txid_refresh_blocks: usize,
	pub(crate) utxo_check_duration_ms: u64,
	pub(crate) utxo_last_tip_height: Option<u32>,
}

impl UtxoCheckStats {
	fn empty(reference_timestamp: i64) -> Self {
		Self {
			reference_timestamp,
			utxo_check_enabled: true,
			utxo_check_degraded: false,
			utxo_mass_spend_breaker_tripped: false,
			utxo_breaker_observed_absent: 0,
			utxo_excluded_channels: 0,
			utxo_absent_grace_channels: 0,
			utxo_unchecked_channels: 0,
			utxo_needs_backfill_channels: 0,
			utxo_requests: 0,
			utxo_backfill_blocks: 0,
			utxo_txid_refresh_blocks: 0,
			utxo_check_duration_ms: 0,
			utxo_last_tip_height: None,
		}
	}

	pub(crate) fn to_json(&self) -> String {
		let value = serde_json::json!({
			"reference_timestamp": self.reference_timestamp,
			"utxo_check_enabled": self.utxo_check_enabled,
			"utxo_check_degraded": self.utxo_check_degraded,
			"utxo_mass_spend_breaker_tripped": self.utxo_mass_spend_breaker_tripped,
			"utxo_breaker_observed_absent": self.utxo_breaker_observed_absent,
			"utxo_excluded_channels": self.utxo_excluded_channels,
			"utxo_absent_grace_channels": self.utxo_absent_grace_channels,
			"utxo_unchecked_channels": self.utxo_unchecked_channels,
			"utxo_needs_backfill_channels": self.utxo_needs_backfill_channels,
			"utxo_requests": self.utxo_requests,
			"utxo_backfill_blocks": self.utxo_backfill_blocks,
			"utxo_txid_refresh_blocks": self.utxo_txid_refresh_blocks,
			"utxo_check_duration_ms": self.utxo_check_duration_ms,
			"utxo_last_tip_height": self.utxo_last_tip_height,
		});
		let mut encoded = serde_json::to_string_pretty(&value)
			.expect("UtxoCheckStats JSON serialization cannot fail");
		encoded.push('\n');
		encoded
	}

	#[cfg(test)]
	pub(crate) fn from_json(input: &str) -> Result<Self, UtxoCheckStatsParseError> {
		let value: Value = serde_json::from_str(input)
			.map_err(|source| UtxoCheckStatsParseError::InvalidJson { source: source.to_string() })?;
		let map = match value {
			Value::Object(map) => map,
			_ => return Err(UtxoCheckStatsParseError::NotAnObject),
		};

		const KNOWN_FIELDS: &[&str] = &[
			"reference_timestamp",
			"utxo_check_enabled",
			"utxo_check_degraded",
			"utxo_mass_spend_breaker_tripped",
			"utxo_breaker_observed_absent",
			"utxo_excluded_channels",
			"utxo_absent_grace_channels",
			"utxo_unchecked_channels",
			"utxo_needs_backfill_channels",
			"utxo_requests",
			"utxo_backfill_blocks",
			"utxo_txid_refresh_blocks",
			"utxo_check_duration_ms",
			"utxo_last_tip_height",
		];

		for key in map.keys() {
			if !KNOWN_FIELDS.contains(&key.as_str()) {
				return Err(UtxoCheckStatsParseError::UnknownField { field: key.clone() });
			}
		}

		Ok(Self {
			reference_timestamp: take_i64(&map, "reference_timestamp")?,
			utxo_check_enabled: take_bool(&map, "utxo_check_enabled")?,
			utxo_check_degraded: take_bool(&map, "utxo_check_degraded")?,
			utxo_mass_spend_breaker_tripped: take_bool(&map, "utxo_mass_spend_breaker_tripped")?,
			utxo_breaker_observed_absent: take_usize(&map, "utxo_breaker_observed_absent")?,
			utxo_excluded_channels: take_usize(&map, "utxo_excluded_channels")?,
			utxo_absent_grace_channels: take_usize(&map, "utxo_absent_grace_channels")?,
			utxo_unchecked_channels: take_usize(&map, "utxo_unchecked_channels")?,
			utxo_needs_backfill_channels: take_usize(&map, "utxo_needs_backfill_channels")?,
			utxo_requests: take_usize(&map, "utxo_requests")?,
			utxo_backfill_blocks: take_usize(&map, "utxo_backfill_blocks")?,
			utxo_txid_refresh_blocks: take_usize(&map, "utxo_txid_refresh_blocks")?,
			utxo_check_duration_ms: take_u64(&map, "utxo_check_duration_ms")?,
			utxo_last_tip_height: take_opt_u32(&map, "utxo_last_tip_height")?,
		})
	}
}

#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum UtxoCheckStatsParseError {
	InvalidJson { source: String },
	NotAnObject,
	UnknownField { field: String },
	MissingField { field: &'static str },
	InvalidFieldType { field: &'static str, expected: &'static str },
}

#[cfg(test)]
impl fmt::Display for UtxoCheckStatsParseError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			UtxoCheckStatsParseError::InvalidJson { source } => {
				write!(f, "invalid JSON: {}", source)
			}
			UtxoCheckStatsParseError::NotAnObject => {
				write!(f, "expected top-level JSON object")
			}
			UtxoCheckStatsParseError::UnknownField { field } => {
				write!(f, "unknown JSON field {:?}", field)
			}
			UtxoCheckStatsParseError::MissingField { field } => {
				write!(f, "missing required JSON field {:?}", field)
			}
			UtxoCheckStatsParseError::InvalidFieldType { field, expected } => {
				write!(f, "JSON field {:?} must be {}", field, expected)
			}
		}
	}
}

#[cfg(test)]
impl std::error::Error for UtxoCheckStatsParseError {}

#[cfg(test)]
#[derive(Debug)]
pub(crate) enum UtxoCheckStatsReadError {
	Io { path: String, source: io::Error },
	Parse { path: String, source: UtxoCheckStatsParseError },
}

#[cfg(test)]
impl fmt::Display for UtxoCheckStatsReadError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			UtxoCheckStatsReadError::Io { path, source } => {
				write!(f, "failed to read {}: {}", path, source)
			}
			UtxoCheckStatsReadError::Parse { path, source } => {
				write!(f, "failed to parse {}: {}", path, source)
			}
		}
	}
}

#[cfg(test)]
impl std::error::Error for UtxoCheckStatsReadError {
	fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
		match self {
			UtxoCheckStatsReadError::Io { source, .. } => Some(source),
			UtxoCheckStatsReadError::Parse { source, .. } => Some(source),
		}
	}
}

#[cfg(test)]
fn take_field<'a>(
	map: &'a Map<String, Value>,
	field: &'static str,
) -> Result<&'a Value, UtxoCheckStatsParseError> {
	map.get(field).ok_or(UtxoCheckStatsParseError::MissingField { field })
}

#[cfg(test)]
fn take_bool(map: &Map<String, Value>, field: &'static str) -> Result<bool, UtxoCheckStatsParseError> {
	take_field(map, field)?
		.as_bool()
		.ok_or(UtxoCheckStatsParseError::InvalidFieldType { field, expected: "a boolean" })
}

#[cfg(test)]
fn take_i64(map: &Map<String, Value>, field: &'static str) -> Result<i64, UtxoCheckStatsParseError> {
	take_field(map, field)?
		.as_i64()
		.ok_or(UtxoCheckStatsParseError::InvalidFieldType { field, expected: "an i64 integer" })
}

#[cfg(test)]
fn take_u64(map: &Map<String, Value>, field: &'static str) -> Result<u64, UtxoCheckStatsParseError> {
	take_field(map, field)?
		.as_u64()
		.ok_or(UtxoCheckStatsParseError::InvalidFieldType { field, expected: "a non-negative u64 integer" })
}

#[cfg(test)]
fn take_usize(
	map: &Map<String, Value>,
	field: &'static str,
) -> Result<usize, UtxoCheckStatsParseError> {
	let raw = take_u64(map, field)?;
	usize::try_from(raw)
		.map_err(|_| UtxoCheckStatsParseError::InvalidFieldType { field, expected: "a usize integer" })
}

#[cfg(test)]
fn take_opt_u32(
	map: &Map<String, Value>,
	field: &'static str,
) -> Result<Option<u32>, UtxoCheckStatsParseError> {
	match take_field(map, field)? {
		Value::Null => Ok(None),
		val => {
			let raw = val.as_u64().ok_or(UtxoCheckStatsParseError::InvalidFieldType {
				field,
				expected: "a u32 integer or null",
			})?;
			u32::try_from(raw).map(Some).map_err(|_| UtxoCheckStatsParseError::InvalidFieldType {
				field,
				expected: "a u32 integer or null",
			})
		}
	}
}

pub(crate) fn write_utxo_check_stats_atomic(dir: &str, stats: &UtxoCheckStats) {
	let tmp_path = format!("{}/{}", dir, UTXO_CHECK_STATS_TMP_FILENAME);
	let final_path = format!("{}/{}", dir, UTXO_CHECK_STATS_FILENAME);
	let payload = stats.to_json();
	let mut file = File::create(&tmp_path).unwrap_or_else(|err| {
		panic!("Failed to create temporary UTXO check stats file {}: {}", tmp_path, err)
	});
	file.write_all(payload.as_bytes()).unwrap_or_else(|err| {
		panic!("Failed to write temporary UTXO check stats file {}: {}", tmp_path, err)
	});
	file.sync_all().unwrap_or_else(|err| {
		panic!("Failed to sync temporary UTXO check stats file {}: {}", tmp_path, err)
	});
	drop(file);
	fs::rename(&tmp_path, &final_path).unwrap_or_else(|err| {
		panic!("Failed to move UTXO check stats file {} -> {}: {}", tmp_path, final_path, err)
	});
}

#[cfg(test)]
pub(crate) fn read_utxo_check_stats(
	symlink_dir: &str,
) -> Result<Option<UtxoCheckStats>, UtxoCheckStatsReadError> {
	let path = format!("{}/{}", symlink_dir, UTXO_CHECK_STATS_FILENAME);
	let content = match fs::read_to_string(&path) {
		Ok(content) => content,
		Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
		Err(source) => return Err(UtxoCheckStatsReadError::Io { path, source }),
	};
	UtxoCheckStats::from_json(&content)
		.map(Some)
		.map_err(|source| UtxoCheckStatsReadError::Parse { path, source })
}

async fn utxo_state_table_exists_inner(client: &Client) -> bool {
	let row = client
		.query_one(
			"SELECT to_regclass(format('%I.rgs_channel_utxo_state', current_schema())) IS NOT NULL",
			&[],
		)
		.await
		.unwrap();
	row.get(0)
}

#[cfg(test)]
pub(crate) async fn utxo_state_table_exists(client: &Client) -> bool {
	utxo_state_table_exists_inner(client).await
}

async fn ensure_utxo_state_table_inner(client: &Client) {
	client
		.batch_execute(
			"
			CREATE TABLE IF NOT EXISTS rgs_channel_utxo_state (
				short_channel_id BIGINT PRIMARY KEY,
				status SMALLINT NOT NULL,
				funding_txid BYTEA,
				first_absent_height INTEGER,
				last_checked_height INTEGER,
				last_checked_at BIGINT,
				last_checked_tip_hash BYTEA,
				backfill_attempts INTEGER NOT NULL DEFAULT 0,
				backfill_next_retry_at BIGINT,
				last_refresh_attempt_at BIGINT,
				CONSTRAINT chk_utxo_status_range CHECK (status BETWEEN 0 AND 4),
				CONSTRAINT chk_utxo_funding_txid_null CHECK ((status = 0) = (funding_txid IS NULL)),
				CONSTRAINT chk_utxo_funding_txid_len CHECK (funding_txid IS NULL OR octet_length(funding_txid) = 32),
				CONSTRAINT chk_utxo_checked_present CHECK (
					(status IN (2, 3, 4)
						AND last_checked_at IS NOT NULL
						AND last_checked_height IS NOT NULL
						AND last_checked_tip_hash IS NOT NULL)
					OR (status NOT IN (2, 3, 4)
						AND last_checked_at IS NULL
						AND last_checked_height IS NULL
						AND last_checked_tip_hash IS NULL)
				),
				CONSTRAINT chk_utxo_tip_hash_len CHECK (last_checked_tip_hash IS NULL OR octet_length(last_checked_tip_hash) = 32),
				CONSTRAINT chk_utxo_first_absent CHECK ((status IN (3, 4)) = (first_absent_height IS NOT NULL)),
				CONSTRAINT chk_utxo_refresh_attempt CHECK (last_refresh_attempt_at IS NULL OR status = 3)
			);
			",
		)
		.await
		.unwrap();
}

#[cfg(test)]
pub(crate) async fn ensure_utxo_state_table(client: &Client) {
	ensure_utxo_state_table_inner(client).await;
}

async fn load_utxo_records(client: &Client, scids: &[u64]) -> HashMap<u64, UtxoRecord> {
	if scids.is_empty() {
		return HashMap::new();
	}
	let query_scids: Vec<i64> = scids.iter().map(|&scid| scid as i64).collect();
	let rows = client
		.query(
			"SELECT short_channel_id, status, funding_txid, first_absent_height, \
			        last_checked_height, last_checked_at, last_checked_tip_hash, \
			        backfill_attempts, backfill_next_retry_at, last_refresh_attempt_at \
			 FROM rgs_channel_utxo_state \
			 WHERE short_channel_id = ANY($1::bigint[])",
			&[&query_scids],
		)
		.await
		.unwrap();

	let mut records = HashMap::with_capacity(rows.len());
	for row in rows {
		let scid = row.get::<_, i64>("short_channel_id") as u64;
		let status: i16 = row.get("status");
		let funding_txid: Option<Vec<u8>> = row.get("funding_txid");
		let first_absent_height: Option<i32> = row.get("first_absent_height");
		let last_checked_height: Option<i32> = row.get("last_checked_height");
		let last_checked_at: Option<i64> = row.get("last_checked_at");
		let last_checked_tip_hash: Option<Vec<u8>> = row.get("last_checked_tip_hash");
		let backfill_attempts: i32 = row.get("backfill_attempts");
		let backfill_next_retry_at: Option<i64> = row.get("backfill_next_retry_at");
		let last_refresh_attempt_at: Option<i64> = row.get("last_refresh_attempt_at");

		let record = decode_utxo_row(
			scid,
			status,
			funding_txid,
			first_absent_height,
			last_checked_height,
			last_checked_at,
			last_checked_tip_hash,
			backfill_attempts,
			backfill_next_retry_at,
			last_refresh_attempt_at,
		);
		records.insert(scid, record);
	}
	records
}

fn decode_hash32(scid: u64, column: &str, bytes: Vec<u8>) -> [u8; 32] {
	bytes.try_into().unwrap_or_else(|bad: Vec<u8>| {
		panic!(
			"invalid {} length {} for SCID {} in rgs_channel_utxo_state",
			column,
			bad.len(),
			scid
		)
	})
}

fn decode_height(scid: u64, column: &str, value: i32) -> u32 {
	u32::try_from(value).unwrap_or_else(|_| {
		panic!("negative {} {} for SCID {} in rgs_channel_utxo_state", column, value, scid)
	})
}

fn decode_timestamp(scid: u64, column: &str, value: i64) -> u64 {
	u64::try_from(value).unwrap_or_else(|_| {
		panic!("negative {} {} for SCID {} in rgs_channel_utxo_state", column, value, scid)
	})
}

#[allow(clippy::too_many_arguments)]
fn decode_utxo_row(
	scid: u64,
	status: i16,
	funding_txid: Option<Vec<u8>>,
	first_absent_height: Option<i32>,
	last_checked_height: Option<i32>,
	last_checked_at: Option<i64>,
	last_checked_tip_hash: Option<Vec<u8>>,
	backfill_attempts: i32,
	backfill_next_retry_at: Option<i64>,
	last_refresh_attempt_at: Option<i64>,
) -> UtxoRecord {
	let checked_meta = || {
		let height = last_checked_height.unwrap_or_else(|| {
			panic!("missing last_checked_height for status {} SCID {}", status, scid)
		});
		let at = last_checked_at.unwrap_or_else(|| {
			panic!("missing last_checked_at for status {} SCID {}", status, scid)
		});
		let tip = last_checked_tip_hash.unwrap_or_else(|| {
			panic!("missing last_checked_tip_hash for status {} SCID {}", status, scid)
		});
		CheckedMeta {
			last_checked_at: decode_timestamp(scid, "last_checked_at", at),
			last_checked_height: decode_height(scid, "last_checked_height", height),
			last_checked_tip_hash: decode_hash32(scid, "last_checked_tip_hash", tip),
		}
	};
	let required_txid = |raw: Option<Vec<u8>>| {
		let bytes = raw.unwrap_or_else(|| {
			panic!("missing funding_txid for status {} SCID {}", status, scid)
		});
		Txid::from_byte_array(decode_hash32(scid, "funding_txid", bytes))
	};

	match status {
		0 => UtxoRecord::NeedsBackfill {
			attempts: u32::try_from(backfill_attempts).unwrap_or(0),
			retry_after_secs: backfill_next_retry_at
				.map(|ts| decode_timestamp(scid, "backfill_next_retry_at", ts))
				.unwrap_or(0),
		},
		1 => UtxoRecord::Unchecked { txid: required_txid(funding_txid) },
		2 => UtxoRecord::Unspent { txid: required_txid(funding_txid), meta: checked_meta() },
		3 => UtxoRecord::Absent {
			txid: required_txid(funding_txid),
			first_absent_height: decode_height(
				scid,
				"first_absent_height",
				first_absent_height.unwrap_or_else(|| {
					panic!("missing first_absent_height for status 3 SCID {}", scid)
				}),
			),
			last_refresh_attempt_at: last_refresh_attempt_at
				.map(|ts| decode_timestamp(scid, "last_refresh_attempt_at", ts)),
			meta: checked_meta(),
		},
		4 => UtxoRecord::Excluded {
			txid: required_txid(funding_txid),
			first_absent_height: decode_height(
				scid,
				"first_absent_height",
				first_absent_height.unwrap_or_else(|| {
					panic!("missing first_absent_height for status 4 SCID {}", scid)
				}),
			),
			meta: checked_meta(),
		},
		_ => panic!("invalid status {} for SCID {} in rgs_channel_utxo_state", status, scid),
	}
}

async fn upsert_utxo_records_inner(client: &Client, records: &[(u64, UtxoRecord)]) {
	if records.is_empty() {
		return;
	}
	let n = records.len();
	let mut scids = Vec::with_capacity(n);
	let mut statuses = Vec::with_capacity(n);
	let mut txids: Vec<Option<Vec<u8>>> = Vec::with_capacity(n);
	let mut first_absent_heights: Vec<Option<i32>> = Vec::with_capacity(n);
	let mut last_checked_heights: Vec<Option<i32>> = Vec::with_capacity(n);
	let mut last_checked_ats: Vec<Option<i64>> = Vec::with_capacity(n);
	let mut last_checked_tip_hashes: Vec<Option<Vec<u8>>> = Vec::with_capacity(n);
	let mut backfill_attempts = Vec::with_capacity(n);
	let mut backfill_next_retry_ats: Vec<Option<i64>> = Vec::with_capacity(n);
	let mut last_refresh_attempt_ats: Vec<Option<i64>> = Vec::with_capacity(n);

	for &(scid, record) in records {
		scids.push(scid as i64);
		statuses.push(record.status_code());
		match record {
			UtxoRecord::NeedsBackfill { attempts, retry_after_secs } => {
				txids.push(None);
				first_absent_heights.push(None);
				last_checked_heights.push(None);
				last_checked_ats.push(None);
				last_checked_tip_hashes.push(None);
				backfill_attempts.push(i32::try_from(attempts).unwrap_or(i32::MAX));
				backfill_next_retry_ats
					.push(Some(i64::try_from(retry_after_secs).unwrap_or(i64::MAX)));
				last_refresh_attempt_ats.push(None);
			}
			UtxoRecord::Unchecked { txid } => {
				txids.push(Some(txid.to_byte_array().to_vec()));
				first_absent_heights.push(None);
				last_checked_heights.push(None);
				last_checked_ats.push(None);
				last_checked_tip_hashes.push(None);
				backfill_attempts.push(0);
				backfill_next_retry_ats.push(None);
				last_refresh_attempt_ats.push(None);
			}
			UtxoRecord::Unspent { txid, meta } => {
				txids.push(Some(txid.to_byte_array().to_vec()));
				first_absent_heights.push(None);
				last_checked_heights.push(Some(i32::try_from(meta.last_checked_height).expect("block height fits in i32")));
				last_checked_ats.push(Some(i64::try_from(meta.last_checked_at).unwrap_or(i64::MAX)));
				last_checked_tip_hashes.push(Some(meta.last_checked_tip_hash.to_vec()));
				backfill_attempts.push(0);
				backfill_next_retry_ats.push(None);
				last_refresh_attempt_ats.push(None);
			}
			UtxoRecord::Absent { txid, first_absent_height, last_refresh_attempt_at, meta } => {
				txids.push(Some(txid.to_byte_array().to_vec()));
				first_absent_heights.push(Some(i32::try_from(first_absent_height).expect("block height fits in i32")));
				last_checked_heights.push(Some(i32::try_from(meta.last_checked_height).expect("block height fits in i32")));
				last_checked_ats.push(Some(i64::try_from(meta.last_checked_at).unwrap_or(i64::MAX)));
				last_checked_tip_hashes.push(Some(meta.last_checked_tip_hash.to_vec()));
				backfill_attempts.push(0);
				backfill_next_retry_ats.push(None);
				last_refresh_attempt_ats
					.push(last_refresh_attempt_at.map(|ts| i64::try_from(ts).unwrap_or(i64::MAX)));
			}
			UtxoRecord::Excluded { txid, first_absent_height, meta } => {
				txids.push(Some(txid.to_byte_array().to_vec()));
				first_absent_heights.push(Some(i32::try_from(first_absent_height).expect("block height fits in i32")));
				last_checked_heights.push(Some(i32::try_from(meta.last_checked_height).expect("block height fits in i32")));
				last_checked_ats.push(Some(i64::try_from(meta.last_checked_at).unwrap_or(i64::MAX)));
				last_checked_tip_hashes.push(Some(meta.last_checked_tip_hash.to_vec()));
				backfill_attempts.push(0);
				backfill_next_retry_ats.push(None);
				last_refresh_attempt_ats.push(None);
			}
		}
	}

	client
		.execute(
			"INSERT INTO rgs_channel_utxo_state ( \
			     short_channel_id, status, funding_txid, first_absent_height, \
			     last_checked_height, last_checked_at, last_checked_tip_hash, \
			     backfill_attempts, backfill_next_retry_at, last_refresh_attempt_at \
			 ) \
			 SELECT * FROM UNNEST( \
			     $1::bigint[], $2::smallint[], $3::bytea[], $4::integer[], \
			     $5::integer[], $6::bigint[], $7::bytea[], \
			     $8::integer[], $9::bigint[], $10::bigint[] \
			 ) \
			 ON CONFLICT (short_channel_id) DO UPDATE SET \
			     status = EXCLUDED.status, \
			     funding_txid = EXCLUDED.funding_txid, \
			     first_absent_height = EXCLUDED.first_absent_height, \
			     last_checked_height = EXCLUDED.last_checked_height, \
			     last_checked_at = EXCLUDED.last_checked_at, \
			     last_checked_tip_hash = EXCLUDED.last_checked_tip_hash, \
			     backfill_attempts = EXCLUDED.backfill_attempts, \
			     backfill_next_retry_at = EXCLUDED.backfill_next_retry_at, \
			     last_refresh_attempt_at = EXCLUDED.last_refresh_attempt_at",
			&[
				&scids,
				&statuses,
				&txids,
				&first_absent_heights,
				&last_checked_heights,
				&last_checked_ats,
				&last_checked_tip_hashes,
				&backfill_attempts,
				&backfill_next_retry_ats,
				&last_refresh_attempt_ats,
			],
		)
		.await
		.unwrap();
}

#[cfg(test)]
pub(crate) async fn upsert_utxo_records(client: &Client, records: &[(u64, UtxoRecord)]) {
	upsert_utxo_records_inner(client, records).await;
}

pub(crate) struct UtxoCheckCycleOutcome {
	pub(crate) excluded_scids: HashSet<u64>,
	pub(crate) stats: UtxoCheckStats,
}

fn summarize_outcome(
	candidate_scids: &[u64],
	records: &HashMap<u64, UtxoRecord>,
	mut stats: UtxoCheckStats,
	cycle_start: Instant,
) -> UtxoCheckCycleOutcome {
	let mut excluded_scids = HashSet::new();
	let mut absent_grace = 0usize;
	let mut unchecked = 0usize;
	let mut needs_backfill = 0usize;

	for &scid in candidate_scids {
		match records.get(&scid) {
			None | Some(UtxoRecord::NeedsBackfill { .. }) => needs_backfill += 1,
			Some(UtxoRecord::Unchecked { .. }) => unchecked += 1,
			Some(UtxoRecord::Unspent { .. }) => {}
			Some(UtxoRecord::Absent { .. }) => absent_grace += 1,
			Some(rec) => {
				if !utxo_check::is_pruning_eligible(rec) {
					excluded_scids.insert(scid);
				}
			}
		}
	}

	stats.utxo_excluded_channels = excluded_scids.len();
	stats.utxo_absent_grace_channels = absent_grace;
	stats.utxo_unchecked_channels = unchecked;
	stats.utxo_needs_backfill_channels = needs_backfill;
	stats.utxo_check_duration_ms = cycle_start.elapsed().as_millis() as u64;

	UtxoCheckCycleOutcome { excluded_scids, stats }
}

pub(crate) async fn degraded_outcome_from_cache(
	pg_client: &Client,
	candidate_scids: &[u64],
	reference_timestamp: i64,
	cycle_start: Instant,
) -> UtxoCheckCycleOutcome {
	let records = if utxo_state_table_exists_inner(pg_client).await {
		load_utxo_records(pg_client, candidate_scids).await
	} else {
		HashMap::new()
	};
	let mut stats = UtxoCheckStats::empty(reference_timestamp);
	stats.utxo_check_degraded = true;
	summarize_outcome(candidate_scids, &records, stats, cycle_start)
}

fn is_backfill_transport_error(err: &UtxoHttpError) -> bool {
	matches!(
		err,
		UtxoHttpError::Connect { .. }
			| UtxoHttpError::UnexpectedEof { .. }
			| UtxoHttpError::Io { .. }
			| UtxoHttpError::HttpStatus { status: 503, .. }
	)
}

fn is_sweep_error(err: &UtxoHttpError) -> bool {
	matches!(
		err,
		UtxoHttpError::Connect { .. }
			| UtxoHttpError::Timeout { .. }
			| UtxoHttpError::UnexpectedEof { .. }
			| UtxoHttpError::Io { .. }
			| UtxoHttpError::HttpStatus { status: 500 | 503, .. }
			| UtxoHttpError::DecodeGetUtxos(_)
			| UtxoHttpError::MalformedResponse { .. }
	)
}

fn mark_backfill_backoff(
	records: &HashMap<u64, UtxoRecord>,
	scids: &[u64],
	now_secs: u64,
) -> Vec<(u64, UtxoRecord)> {
	scids
		.iter()
		.map(|&scid| {
			let prev_attempts = match records.get(&scid) {
				Some(UtxoRecord::NeedsBackfill { attempts, .. }) => *attempts,
				_ => 0,
			};
			let next_attempts = prev_attempts.saturating_add(1);
			let retry_after_secs =
				now_secs.saturating_add(utxo_check::backfill_retry_delay_secs(next_attempts));
			(scid, UtxoRecord::NeedsBackfill { attempts: next_attempts, retry_after_secs })
		})
		.collect()
}

pub(crate) async fn run_utxo_check_cycle<L>(
	pg_client: &Client,
	endpoint: &RestEndpoint,
	network: Network,
	candidate_scids: &[u64],
	config: &UtxoCheckConfig,
	now_secs: u64,
	reference_timestamp: i64,
	logger: &L,
) -> UtxoCheckCycleOutcome
where
	L: std::ops::Deref,
	L::Target: Logger,
{
	let http_client = RestHttpClient::new(endpoint.clone());
	run_utxo_check_cycle_with_client(
		pg_client,
		http_client,
		network,
		candidate_scids,
		config,
		CycleBudgets::default(),
		now_secs,
		reference_timestamp,
		logger,
	)
	.await
}

#[allow(clippy::too_many_arguments)]
async fn run_utxo_check_cycle_with_client<L>(
	pg_client: &Client,
	mut http_client: RestHttpClient,
	network: Network,
	candidate_scids: &[u64],
	config: &UtxoCheckConfig,
	budgets: CycleBudgets,
	now_secs: u64,
	reference_timestamp: i64,
	logger: &L,
) -> UtxoCheckCycleOutcome
where
	L: std::ops::Deref,
	L::Target: Logger,
{
	let cycle_start = Instant::now();
	let mut stats = UtxoCheckStats::empty(reference_timestamp);

	ensure_utxo_state_table_inner(pg_client).await;
	let mut records = load_utxo_records(pg_client, candidate_scids).await;

	stats.utxo_requests += 1;
	if let Err(err) = http_client.verify_genesis_hash(network).await {
		match err {
			UtxoHttpError::WrongChainGenesis { .. } => {
				log_error!(logger, "UTXO spentness check aborted: {}", err);
			}
			UtxoHttpError::HttpStatus { status: 404, .. } => {
				log_warn!(
					logger,
					"UTXO spentness check degraded (ensure bitcoind runs with -rest=1): {}",
					err
				);
			}
			_ => {
				log_warn!(logger, "UTXO spentness check preflight failed: {}", err);
			}
		}
		stats.utxo_check_degraded = true;
		return summarize_outcome(candidate_scids, &records, stats, cycle_start);
	}

	stats.utxo_requests += 1;
	let chain_info = match http_client.fetch_chain_info().await {
		Ok(info) => info,
		Err(err) => {
			match err {
				UtxoHttpError::HttpStatus { status: 404, .. } => {
					log_warn!(
						logger,
						"UTXO spentness check degraded (ensure bitcoind runs with -rest=1): {}",
						err
					);
				}
				_ => {
					log_warn!(logger, "UTXO spentness check chaininfo preflight failed: {}", err);
				}
			}
			stats.utxo_check_degraded = true;
			return summarize_outcome(candidate_scids, &records, stats, cycle_start);
		}
	};
	stats.utxo_last_tip_height = Some(chain_info.blocks);

	let backfill_aborted = run_backfill_phase(
		pg_client,
		&mut http_client,
		candidate_scids,
		&mut records,
		chain_info.blocks,
		now_secs,
		budgets,
		&mut stats,
		logger,
	)
	.await;
	if backfill_aborted {
		return summarize_outcome(candidate_scids, &records, stats, cycle_start);
	}

	let (observations, sweep_aborted, skipped_behind_tip) = run_sweep_phase(
		&mut http_client,
		candidate_scids,
		&records,
		chain_info.best_block_hash,
		config.recheck_secs,
		now_secs,
		budgets,
		&mut stats,
		logger,
	)
	.await;
	if skipped_behind_tip > 0 {
		log_info!(
			logger,
			"UTXO spentness check skipped {} outpoint(s) ahead of reported tip height",
			skipped_behind_tip
		);
	}

	let breaker = utxo_check::evaluate_mass_spend_breaker(&observations, config.max_new_absent_pct);
	if breaker.tripped {
		stats.utxo_check_degraded = true;
		stats.utxo_mass_spend_breaker_tripped = true;
		stats.utxo_breaker_observed_absent = breaker.new_absent_count;
		log_error!(
			logger,
			"UTXO mass-spend breaker tripped: {}/{} newly absent (threshold {}%); persisting Unchecked->Unspent only. Verify bitcoind chain; for a genuine wave set {}=100 until backfill drains and one recheck window passes",
			breaker.new_absent_count,
			breaker.checked_eligible_count,
			config.max_new_absent_pct,
			utxo_check::ENV_UTXO_MAX_NEW_ABSENT_PCT
		);
	}

	let to_persist = utxo_check::select_observations_to_persist(&observations, breaker);
	for &(scid, next) in &to_persist {
		records.insert(scid, next);
	}
	upsert_utxo_records_inner(pg_client, &to_persist).await;

	if !breaker.tripped && !sweep_aborted {
		run_txid_refresh_phase(
			pg_client,
			&mut http_client,
			&observations,
			&mut records,
			config.exclusion_delay_blocks,
			now_secs,
			budgets,
			&mut stats,
			logger,
		)
		.await;
	}

	summarize_outcome(candidate_scids, &records, stats, cycle_start)
}

#[allow(clippy::too_many_arguments)]
async fn run_backfill_phase<L>(
	pg_client: &Client,
	http_client: &mut RestHttpClient,
	candidate_scids: &[u64],
	records: &mut HashMap<u64, UtxoRecord>,
	preflight_blocks: u32,
	now_secs: u64,
	budgets: CycleBudgets,
	stats: &mut UtxoCheckStats,
	logger: &L,
) -> bool
where
	L: std::ops::Deref,
	L::Target: Logger,
{
	let mut by_height: BTreeMap<u32, Vec<u64>> = BTreeMap::new();
	for &scid in candidate_scids {
		let due = match records.get(&scid) {
			None => true,
			Some(UtxoRecord::NeedsBackfill { retry_after_secs, .. }) => {
				now_secs >= *retry_after_secs
			}
			Some(_) => false,
		};
		if !due {
			continue;
		}
		let height = utxo_check::scid_funding_height(scid);
		if height > preflight_blocks {
			continue;
		}
		by_height.entry(height).or_default().push(scid);
	}

	let start = Instant::now();
	let mut attempted_blocks = 0usize;
	let mut consecutive_transport_errors = 0usize;
	let mut backfill_degraded = false;
	let mut aborted = false;

	for (height, mut scids) in by_height.into_iter().rev() {
		if attempted_blocks >= budgets.backfill_max_blocks {
			break;
		}
		if utxo_check::remaining_budget(start.elapsed(), budgets.backfill_budget).is_none() {
			break;
		}
		scids.sort_unstable();
		attempted_blocks += 1;

		stats.utxo_requests += 1;
		let block_hash_bytes = match http_client.fetch_block_hash_by_height(height).await {
			Ok(hash) => hash,
			Err(UtxoHttpError::HttpStatus { status: 404, .. }) => {
				consecutive_transport_errors = 0;
				continue;
			}
			Err(err) => {
				consecutive_transport_errors += 1;
				backfill_degraded = true;
				log_warn!(
					logger,
					"UTXO backfill blockhashbyheight/{} failed (consecutive {}): {}",
					height,
					consecutive_transport_errors,
					err
				);
				if consecutive_transport_errors >= CONSECUTIVE_ERROR_LIMIT {
					aborted = true;
					break;
				}
				continue;
			}
		};
		let block_hash = BlockHash::from_byte_array(block_hash_bytes);

		stats.utxo_requests += 1;
		match http_client.fetch_block(block_hash).await {
			Ok(block) => {
				consecutive_transport_errors = 0;
				stats.utxo_backfill_blocks += 1;
				let mut updates = Vec::with_capacity(scids.len());
				let mut missing = Vec::new();
				for &scid in &scids {
					let tx_idx = utxo_check::scid_tx_index(scid) as usize;
					let vout = utxo_check::scid_vout(scid) as usize;
					match block.txdata.get(tx_idx).and_then(|tx| tx.output.get(vout).map(|_| tx)) {
						Some(tx) => {
							updates.push((scid, UtxoRecord::Unchecked { txid: tx.compute_txid() }));
						}
						None => missing.push(scid),
					}
				}
				if !missing.is_empty() {
					log_warn!(
						logger,
						"UTXO backfill block {} height {} missing {} SCID outpoint(s)",
						block_hash,
						height,
						missing.len()
					);
					updates.extend(mark_backfill_backoff(records, &missing, now_secs));
				}
				for &(scid, rec) in &updates {
					records.insert(scid, rec);
				}
				upsert_utxo_records_inner(pg_client, &updates).await;
			}
			Err(err) if is_backfill_transport_error(&err) => {
				consecutive_transport_errors += 1;
				backfill_degraded = true;
				log_warn!(
					logger,
					"UTXO backfill transport error for block {} height {} (consecutive {}): {}",
					block_hash,
					height,
					consecutive_transport_errors,
					err
				);
				if consecutive_transport_errors >= CONSECUTIVE_ERROR_LIMIT {
					aborted = true;
					break;
				}
			}
			Err(err) => {
				// Per-block errors persist backoff without tripping the transport abort limit.
				consecutive_transport_errors = 0;
				log_warn!(
					logger,
					"UTXO backfill block {} height {} failed; backing off {} SCID(s): {}",
					block_hash,
					height,
					scids.len(),
					err
				);
				let updates = mark_backfill_backoff(records, &scids, now_secs);
				for &(scid, rec) in &updates {
					records.insert(scid, rec);
				}
				upsert_utxo_records_inner(pg_client, &updates).await;
			}
		}
	}

	if backfill_degraded {
		stats.utxo_check_degraded = true;
	}
	aborted
}

#[allow(clippy::too_many_arguments)]
async fn run_sweep_phase<L>(
	http_client: &mut RestHttpClient,
	candidate_scids: &[u64],
	records: &HashMap<u64, UtxoRecord>,
	preflight_tip_hash: [u8; 32],
	recheck_secs: u64,
	now_secs: u64,
	budgets: CycleBudgets,
	stats: &mut UtxoCheckStats,
	logger: &L,
) -> (Vec<ProposedObservation>, bool, usize)
where
	L: std::ops::Deref,
	L::Target: Logger,
{
	let candidate_records: Vec<(u64, UtxoRecord)> = candidate_scids
		.iter()
		.filter_map(|&scid| records.get(&scid).map(|&rec| (scid, rec)))
		.collect();
	let batches =
		utxo_check::plan_sweep_batches(&candidate_records, preflight_tip_hash, now_secs, recheck_secs);

	let start = Instant::now();
	let mut observations = Vec::new();
	let mut consecutive_errors = 0usize;
	let mut sweep_degraded = false;
	let mut sweep_aborted = false;
	let mut skipped_behind_tip = 0usize;

	for batch in batches {
		if utxo_check::remaining_budget(start.elapsed(), budgets.sweep_budget).is_none() {
			log_info!(logger, "UTXO sweep budget exhausted; deferring remaining batches");
			break;
		}
		let outpoints: Vec<(Txid, u32)> = batch.iter().map(|t| (t.txid, t.vout)).collect();
		stats.utxo_requests += 1;
		match http_client.fetch_getutxos(&outpoints).await {
			Ok(resp) => {
				consecutive_errors = 0;
				for (target, is_unspent) in batch.iter().zip(resp.bitmap.into_iter()) {
					let res = utxo_check::apply_utxo_observation(
						target.scid,
						target.record,
						is_unspent,
						resp.chain_height,
						resp.chain_tip_hash,
						now_secs,
					)
					.expect("plan_sweep_batches excludes NeedsBackfill");
					match res {
						ObservationResult::SkippedBehindTip => skipped_behind_tip += 1,
						ObservationResult::Applied { kind, next } => {
							observations.push(ProposedObservation {
								scid: target.scid,
								kind,
								next,
							});
						}
					}
				}
			}
			Err(err) => {
				log_warn!(
					logger,
					"UTXO getutxos batch of {} failed: {}",
					batch.len(),
					err
				);
				sweep_degraded = true;
				if is_sweep_error(&err) {
					consecutive_errors += 1;
					if consecutive_errors >= CONSECUTIVE_ERROR_LIMIT {
						sweep_aborted = true;
						break;
					}
				}
			}
		}
	}

	if sweep_degraded {
		stats.utxo_check_degraded = true;
	}

	(observations, sweep_aborted, skipped_behind_tip)
}

#[allow(clippy::too_many_arguments)]
async fn run_txid_refresh_phase<L>(
	pg_client: &Client,
	http_client: &mut RestHttpClient,
	observations: &[ProposedObservation],
	records: &mut HashMap<u64, UtxoRecord>,
	exclusion_delay_blocks: u32,
	now_secs: u64,
	budgets: CycleBudgets,
	stats: &mut UtxoCheckStats,
	logger: &L,
) where
	L: std::ops::Deref,
	L::Target: Logger,
{
	let groups = utxo_check::plan_txid_refreshes(
		observations,
		exclusion_delay_blocks,
		budgets.txid_refresh_max_blocks,
	);
	if groups.is_empty() {
		return;
	}

	let start = Instant::now();
	let mut consecutive_transport_errors = 0usize;
	let mut refresh_degraded = false;

	for group in groups {
		if utxo_check::remaining_budget(start.elapsed(), budgets.txid_refresh_budget).is_none() {
			log_info!(logger, "UTXO txid refresh budget exhausted; deferring remaining blocks");
			break;
		}

		stats.utxo_requests += 1;
		let block_hash_bytes = match http_client.fetch_block_hash_by_height(group.funding_height).await {
			Ok(hash) => hash,
			Err(err) if is_backfill_transport_error(&err) => {
				consecutive_transport_errors += 1;
				refresh_degraded = true;
				log_warn!(
					logger,
					"UTXO txid refresh transport error for blockhashbyheight/{} (consecutive {}): {}",
					group.funding_height,
					consecutive_transport_errors,
					err
				);
				persist_failed_refresh_group(pg_client, records, &group.targets, now_secs).await;
				if consecutive_transport_errors >= CONSECUTIVE_ERROR_LIMIT {
					break;
				}
				continue;
			}
			Err(err) => {
				consecutive_transport_errors = 0;
				log_warn!(
					logger,
					"UTXO txid refresh blockhashbyheight/{} failed: {}",
					group.funding_height,
					err
				);
				persist_failed_refresh_group(pg_client, records, &group.targets, now_secs).await;
				continue;
			}
		};
		let block_hash = BlockHash::from_byte_array(block_hash_bytes);

		stats.utxo_requests += 1;
		match http_client.fetch_block(block_hash).await {
			Ok(block) => {
				consecutive_transport_errors = 0;
				stats.utxo_txid_refresh_blocks += 1;
				let mut updates = Vec::with_capacity(group.targets.len());
				for target in &group.targets {
					let tx_idx = utxo_check::scid_tx_index(target.scid) as usize;
					let vout = utxo_check::scid_vout(target.scid) as usize;
					let found_txid = block
						.txdata
						.get(tx_idx)
						.and_then(|tx| tx.output.get(vout).map(|_| tx.compute_txid()));
					let next = utxo_check::apply_txid_refresh(target.record, found_txid, now_secs)
						.expect("plan_txid_refreshes yields Absent records");
					if matches!(next, UtxoRecord::Unchecked { .. }) {
						log_warn!(
							logger,
							"UTXO txid refresh detected funding txid change for SCID {}; resetting to Unchecked",
							target.scid
						);
					}
					updates.push((target.scid, next));
				}
				for &(scid, rec) in &updates {
					records.insert(scid, rec);
				}
				upsert_utxo_records_inner(pg_client, &updates).await;
			}
			Err(err) if is_backfill_transport_error(&err) => {
				consecutive_transport_errors += 1;
				refresh_degraded = true;
				log_warn!(
					logger,
					"UTXO txid refresh transport error for block {} height {} (consecutive {}): {}",
					block_hash,
					group.funding_height,
					consecutive_transport_errors,
					err
				);
				persist_failed_refresh_group(pg_client, records, &group.targets, now_secs).await;
				if consecutive_transport_errors >= CONSECUTIVE_ERROR_LIMIT {
					break;
				}
			}
			Err(err) => {
				consecutive_transport_errors = 0;
				log_warn!(
					logger,
					"UTXO txid refresh block {} height {} failed; rotating {} SCID(s): {}",
					block_hash,
					group.funding_height,
					group.targets.len(),
					err
				);
				persist_failed_refresh_group(pg_client, records, &group.targets, now_secs).await;
			}
		}
	}

	if refresh_degraded {
		stats.utxo_check_degraded = true;
	}
}

async fn persist_failed_refresh_group(
	pg_client: &Client,
	records: &mut HashMap<u64, UtxoRecord>,
	targets: &[utxo_check::TxidRefreshTarget],
	now_secs: u64,
) {
	let mut updates = Vec::with_capacity(targets.len());
	for target in targets {
		let next = utxo_check::apply_txid_refresh(target.record, None, now_secs)
			.expect("plan_txid_refreshes yields Absent records");
		updates.push((target.scid, next));
	}
	for &(scid, rec) in &updates {
		records.insert(scid, rec);
	}
	upsert_utxo_records_inner(pg_client, &updates).await;
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::path::PathBuf;
	use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
	use std::sync::{Arc, Mutex};
	use std::time::{SystemTime, UNIX_EPOCH};

	use bitcoin::blockdata::block::{Header, Version};
	use bitcoin::blockdata::constants::ChainHash;
	use bitcoin::consensus::Encodable;
	use bitcoin::hashes::sha256d::Hash as Sha256dHash;
	use bitcoin::locktime::absolute::LockTime;
	use bitcoin::transaction::Version as TxVersion;
	use bitcoin::{
		Amount, Block, CompactTarget, OutPoint, ScriptBuf, Sequence, Transaction, TxIn,
		TxMerkleNode, TxOut, Witness,
	};
	use hex_conservative::DisplayHex;
	use tokio::io::{AsyncReadExt, AsyncWriteExt};
	use tokio::net::{TcpListener, TcpStream};
	use tokio_postgres::NoTls;

	use crate::config;
	use crate::types::tests::TestLogger;

	struct PgTestSchema {
		name: String,
		client: Client,
	}

	impl PgTestSchema {
		async fn new() -> Self {
			let cfg = config::db_connection_config();
			let (client, connection) = cfg.connect(NoTls).await.unwrap();
			tokio::spawn(async move {
				if let Err(err) = connection.await {
					panic!("test postgres connection error: {}", err);
				}
			});
			let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
			let preimage = format!("utxo-store-{:?}-{}", std::thread::current().id(), nanos);
			let digest = Sha256dHash::hash(preimage.as_bytes());
			let name = format!("utxo_store_test_{}", &digest.to_byte_array()[..8].to_lower_hex_string());
			client.execute(&format!("CREATE SCHEMA {}", name), &[]).await.unwrap();
			client.execute(&format!("SET search_path TO {}", name), &[]).await.unwrap();
			client.execute("SET time zone UTC", &[]).await.unwrap();
			Self { name, client }
		}

		async fn cleanup(self) {
			self.client
				.execute(&format!("DROP SCHEMA IF EXISTS {} CASCADE", self.name), &[])
				.await
				.unwrap();
		}
	}

	struct TempDir(PathBuf);

	impl TempDir {
		fn new(label: &str) -> Self {
			static COUNTER: AtomicU64 = AtomicU64::new(0);
			let id = COUNTER.fetch_add(1, Ordering::Relaxed);
			let path = std::env::temp_dir().join(format!(
				"rgs-utxo-store-test-{}-{}-{}",
				label,
				std::process::id(),
				id
			));
			let _ = fs::remove_dir_all(&path);
			fs::create_dir_all(&path).unwrap();
			Self(path)
		}

		fn path_str(&self) -> String {
			self.0.to_string_lossy().into_owned()
		}
	}

	impl Drop for TempDir {
		fn drop(&mut self) {
			let _ = fs::remove_dir_all(&self.0);
		}
	}

	fn make_scid(height: u32, tx_index: u32, vout: u32) -> u64 {
		(u64::from(height) << 40) | (u64::from(tx_index) << 16) | u64::from(vout)
	}

	fn make_tx(seed: u8, output_count: usize) -> Transaction {
		let input = TxIn {
			previous_output: OutPoint {
				txid: Txid::from_byte_array([seed; 32]),
				vout: 0,
			},
			script_sig: ScriptBuf::new(),
			sequence: Sequence::MAX,
			witness: Witness::new(),
		};
		let outputs = (0..output_count)
			.map(|i| TxOut {
				value: Amount::from_sat(100_000 + i as u64),
				script_pubkey: ScriptBuf::new(),
			})
			.collect();
		Transaction {
			version: TxVersion::TWO,
			lock_time: LockTime::ZERO,
			input: vec![input],
			output: outputs,
		}
	}

	fn make_block(nonce: u32, txs: Vec<Transaction>) -> Block {
		Block {
			header: Header {
				version: Version::TWO,
				prev_blockhash: BlockHash::all_zeros(),
				merkle_root: TxMerkleNode::all_zeros(),
				time: 1_700_000_000 + nonce,
				bits: CompactTarget::from_consensus(0x207fffff),
				nonce,
			},
			txdata: txs,
		}
	}

	fn encode_block(block: &Block) -> Vec<u8> {
		let mut out = Vec::new();
		block.consensus_encode(&mut out).unwrap();
		out
	}

	fn encode_getutxos(height: i32, tip: [u8; 32], bits: &[bool]) -> Vec<u8> {
		let mut out = Vec::new();
		out.extend_from_slice(&height.to_le_bytes());
		out.extend_from_slice(&tip);
		let bitmap_len = (bits.len() + 7) / 8;
		out.push(bitmap_len as u8);
		let mut bitmap = vec![0u8; bitmap_len];
		let mut set_count = 0usize;
		for (i, &hit) in bits.iter().enumerate() {
			if hit {
				bitmap[i / 8] |= 1 << (i % 8);
				set_count += 1;
			}
		}
		out.extend_from_slice(&bitmap);
		out.push(set_count as u8);
		for _ in 0..set_count {
			out.extend_from_slice(&0u32.to_le_bytes());
			out.extend_from_slice(&100u32.to_le_bytes());
			TxOut { value: Amount::from_sat(100_000), script_pubkey: ScriptBuf::new() }
				.consensus_encode(&mut out)
				.unwrap();
		}
		out
	}

	fn display_hex_from_internal(bytes: [u8; 32]) -> String {
		let mut rev = bytes;
		rev.reverse();
		rev.to_lower_hex_string()
	}

	async fn read_request_path(stream: &mut TcpStream) -> Option<String> {
		let mut buf = Vec::new();
		let mut scratch = [0u8; 2048];
		loop {
			if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
				let head = String::from_utf8(buf[..pos].to_vec()).unwrap();
				let first_line = head.lines().next().unwrap();
				let path = first_line.split_whitespace().nth(1).unwrap();
				return Some(path.to_string());
			}
			let n = stream.read(&mut scratch).await.unwrap();
			if n == 0 {
				return None;
			}
			buf.extend_from_slice(&scratch[..n]);
		}
	}

	async fn write_response(stream: &mut TcpStream, status: &str, body: &[u8]) {
		let header = format!(
			"HTTP/1.1 {}\r\nContent-Length: {}\r\n\r\n",
			status,
			body.len()
		);
		let _ = stream.write_all(header.as_bytes()).await;
		let _ = stream.write_all(body).await;
		let _ = stream.flush().await;
	}

	enum MockAction {
		Reply { status: &'static str, body: Vec<u8> },
		DelayThenClose { delay: Duration },
	}

	async fn spawn_mock_rest<F>(handler: F) -> (RestEndpoint, Arc<Mutex<Vec<String>>>)
	where
		F: Fn(&str) -> MockAction + Send + Sync + 'static,
	{
		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let addr = listener.local_addr().unwrap();
		let endpoint = RestEndpoint::new(addr.ip().to_string(), addr.port(), "/rest/").unwrap();
		let requests = Arc::new(Mutex::new(Vec::new()));
		let requests_srv = Arc::clone(&requests);
		let handler = Arc::new(handler);

		tokio::spawn(async move {
			while let Ok((mut stream, _)) = listener.accept().await {
				let requests_conn = Arc::clone(&requests_srv);
				let handler_conn = Arc::clone(&handler);
				tokio::spawn(async move {
					while let Some(path) = read_request_path(&mut stream).await {
						requests_conn.lock().unwrap().push(path.clone());
						match handler_conn(&path) {
							MockAction::Reply { status, body } => {
								write_response(&mut stream, status, &body).await;
							}
							MockAction::DelayThenClose { delay } => {
								tokio::time::sleep(delay).await;
								break;
							}
						}
					}
				});
			}
		});

		(endpoint, requests)
	}

	fn genesis_bytes() -> [u8; 32] {
		ChainHash::using_genesis_block(Network::Regtest).to_bytes()
	}

	fn chaininfo_body(blocks: u32, tip_internal: [u8; 32]) -> Vec<u8> {
		format!(
			"{{\"blocks\":{},\"bestblockhash\":\"{}\"}}",
			blocks,
			display_hex_from_internal(tip_internal)
		)
		.into_bytes()
	}

	fn short_client(endpoint: RestEndpoint) -> RestHttpClient {
		RestHttpClient::with_timeouts(endpoint, Duration::from_millis(200), Duration::from_millis(250))
	}

	#[tokio::test]
	async fn schema_table_absent_initially_and_check_constraints_enforced() {
		let pg = PgTestSchema::new().await;
		assert!(!utxo_state_table_exists(&pg.client).await);

		ensure_utxo_state_table(&pg.client).await;
		assert!(utxo_state_table_exists(&pg.client).await);

		let hash32 = vec![0xaa_u8; 32];
		let hash31 = vec![0xaa_u8; 31];
		let no_params: &[&(dyn tokio_postgres::types::ToSql + Sync)] = &[];
		let one_h32: &[&(dyn tokio_postgres::types::ToSql + Sync)] = &[&hash32];
		let one_h31: &[&(dyn tokio_postgres::types::ToSql + Sync)] = &[&hash31];
		let h32_h31: &[&(dyn tokio_postgres::types::ToSql + Sync)] = &[&hash32, &hash31];

		let invalid_inserts: Vec<(&str, &str, &[&(dyn tokio_postgres::types::ToSql + Sync)], &str)> = vec![
			("status=5", "INSERT INTO rgs_channel_utxo_state (short_channel_id, status, funding_txid) VALUES (1, 5, $1)", one_h32, "chk_utxo_status_range"),
			("status=-1", "INSERT INTO rgs_channel_utxo_state (short_channel_id, status, funding_txid) VALUES (2, -1, $1)", one_h32, "chk_utxo_status_range"),
			("status=0 with txid", "INSERT INTO rgs_channel_utxo_state (short_channel_id, status, funding_txid) VALUES (3, 0, $1)", one_h32, "chk_utxo_funding_txid_null"),
			("status=1 without txid", "INSERT INTO rgs_channel_utxo_state (short_channel_id, status) VALUES (4, 1)", no_params, "chk_utxo_funding_txid_null"),
			("status=1 short txid", "INSERT INTO rgs_channel_utxo_state (short_channel_id, status, funding_txid) VALUES (5, 1, $1)", one_h31, "chk_utxo_funding_txid_len"),
			("status=2 missing last_checked", "INSERT INTO rgs_channel_utxo_state (short_channel_id, status, funding_txid) VALUES (6, 2, $1)", one_h32, "chk_utxo_checked_present"),
			("status=0 partial last_checked_at", "INSERT INTO rgs_channel_utxo_state (short_channel_id, status, last_checked_at) VALUES (16, 0, 1000)", no_params, "chk_utxo_checked_present"),
			("status=1 partial last_checked_height", "INSERT INTO rgs_channel_utxo_state (short_channel_id, status, funding_txid, last_checked_height) VALUES (17, 1, $1, 100)", one_h32, "chk_utxo_checked_present"),
			("status=2 short tip hash", "INSERT INTO rgs_channel_utxo_state (short_channel_id, status, funding_txid, last_checked_height, last_checked_at, last_checked_tip_hash) VALUES (7, 2, $1, 100, 1000, $2)", h32_h31, "chk_utxo_tip_hash_len"),
			("status=1 with last_checked", "INSERT INTO rgs_channel_utxo_state (short_channel_id, status, funding_txid, last_checked_height, last_checked_at, last_checked_tip_hash) VALUES (8, 1, $1, 100, 1000, $1)", one_h32, "chk_utxo_checked_present"),
			("status=3 missing first_absent_height", "INSERT INTO rgs_channel_utxo_state (short_channel_id, status, funding_txid, last_checked_height, last_checked_at, last_checked_tip_hash) VALUES (9, 3, $1, 100, 1000, $1)", one_h32, "chk_utxo_first_absent"),
			("status=4 missing first_absent_height", "INSERT INTO rgs_channel_utxo_state (short_channel_id, status, funding_txid, last_checked_height, last_checked_at, last_checked_tip_hash) VALUES (10, 4, $1, 100, 1000, $1)", one_h32, "chk_utxo_first_absent"),
			("status=2 with first_absent_height", "INSERT INTO rgs_channel_utxo_state (short_channel_id, status, funding_txid, first_absent_height, last_checked_height, last_checked_at, last_checked_tip_hash) VALUES (11, 2, $1, 90, 100, 1000, $1)", one_h32, "chk_utxo_first_absent"),
			("status=0 with last_refresh_attempt_at", "INSERT INTO rgs_channel_utxo_state (short_channel_id, status, last_refresh_attempt_at) VALUES (12, 0, 500)", no_params, "chk_utxo_refresh_attempt"),
			("status=1 with last_refresh_attempt_at", "INSERT INTO rgs_channel_utxo_state (short_channel_id, status, funding_txid, last_refresh_attempt_at) VALUES (13, 1, $1, 500)", one_h32, "chk_utxo_refresh_attempt"),
			("status=2 with last_refresh_attempt_at", "INSERT INTO rgs_channel_utxo_state (short_channel_id, status, funding_txid, last_checked_height, last_checked_at, last_checked_tip_hash, last_refresh_attempt_at) VALUES (14, 2, $1, 100, 1000, $1, 500)", one_h32, "chk_utxo_refresh_attempt"),
			("status=4 with last_refresh_attempt_at", "INSERT INTO rgs_channel_utxo_state (short_channel_id, status, funding_txid, first_absent_height, last_checked_height, last_checked_at, last_checked_tip_hash, last_refresh_attempt_at) VALUES (15, 4, $1, 90, 100, 1000, $1, 500)", one_h32, "chk_utxo_refresh_attempt"),
		];

		for (label, sql, params, expected_constraint) in invalid_inserts {
			let err = pg
				.client
				.execute(sql, params)
				.await
				.expect_err(&format!("expected CHECK violation for {}", label));
			let db_err = err
				.as_db_error()
				.unwrap_or_else(|| panic!("expected DB error for {}, got {:?}", label, err));
			assert_eq!(
				db_err.code(),
				&tokio_postgres::error::SqlState::CHECK_VIOLATION,
				"wrong SQLSTATE for {}",
				label
			);
			assert_eq!(
				db_err.constraint(),
				Some(expected_constraint),
				"wrong constraint name for {}",
				label
			);
		}

		// Valid Absent row with last_refresh_attempt_at round-trips through upsert + load.
		let meta = CheckedMeta {
			last_checked_at: 1000,
			last_checked_height: 200,
			last_checked_tip_hash: [0xbb; 32],
		};
		let scid = make_scid(100, 1, 0);
		let absent = UtxoRecord::Absent {
			txid: Txid::from_byte_array([0x11; 32]),
			first_absent_height: 120,
			last_refresh_attempt_at: Some(950),
			meta,
		};
		upsert_utxo_records(&pg.client, &[(scid, absent)]).await;
		let loaded = load_utxo_records(&pg.client, &[scid]).await;
		assert_eq!(loaded.get(&scid), Some(&absent));

		pg.cleanup().await;
	}

	#[tokio::test]
	async fn backfill_groups_heights_skips_future_and_survives_three_bad_blocks() {
		let pg = PgTestSchema::new().await;
		let logger = Arc::new(TestLogger::with_id("utxo_store_backfill".to_string()));
		let tip = [0x01; 32];

		let tx_a = make_tx(1, 2);
		let tx_b = make_tx(2, 1);
		let blk100 = make_block(100, vec![tx_a.clone(), tx_b.clone()]);
		let hash100 = blk100.block_hash();
		let blk200 = make_block(200, vec![make_tx(3, 1)]);
		let hash200 = blk200.block_hash();
		let blk300 = make_block(300, vec![make_tx(4, 1)]);
		let hash300 = blk300.block_hash();
		let blk400 = make_block(400, vec![make_tx(5, 1)]);
		let hash400 = blk400.block_hash();

		let raw100 = encode_block(&blk100);
		let hash100_bytes = hash100.to_byte_array();
		let hash200_bytes = hash200.to_byte_array();
		let hash300_bytes = hash300.to_byte_array();
		let hash400_bytes = hash400.to_byte_array();
		let hash100_path = format!("/rest/block/{}.bin", hash100);
		let hash200_path = format!("/rest/block/{}.bin", hash200);
		let hash300_path = format!("/rest/block/{}.bin", hash300);
		let hash400_path = format!("/rest/block/{}.bin", hash400);

		let (endpoint, requests) = spawn_mock_rest(move |path| match path {
			"/rest/blockhashbyheight/0.bin" => {
				MockAction::Reply { status: "200 OK", body: genesis_bytes().to_vec() }
			}
			"/rest/chaininfo.json" => {
				MockAction::Reply { status: "200 OK", body: chaininfo_body(500, tip) }
			}
			"/rest/blockhashbyheight/450.bin" => {
				MockAction::Reply { status: "404 Not Found", body: b"Block height out of range".to_vec() }
			}
			"/rest/blockhashbyheight/400.bin" => {
				MockAction::Reply { status: "200 OK", body: hash400_bytes.to_vec() }
			}
			"/rest/blockhashbyheight/300.bin" => {
				MockAction::Reply { status: "200 OK", body: hash300_bytes.to_vec() }
			}
			"/rest/blockhashbyheight/200.bin" => {
				MockAction::Reply { status: "200 OK", body: hash200_bytes.to_vec() }
			}
			"/rest/blockhashbyheight/100.bin" => {
				MockAction::Reply { status: "200 OK", body: hash100_bytes.to_vec() }
			}
			p if p == hash400_path => {
				MockAction::Reply { status: "404 Not Found", body: b"pruned data".to_vec() }
			}
			p if p == hash300_path => {
				MockAction::Reply { status: "500 Internal Server Error", body: b"IO error".to_vec() }
			}
			p if p == hash200_path => {
				MockAction::DelayThenClose { delay: Duration::from_millis(450) }
			}
			p if p == hash100_path => MockAction::Reply { status: "200 OK", body: raw100.clone() },
			p if p.starts_with("/rest/getutxos/") => {
				MockAction::Reply { status: "200 OK", body: encode_getutxos(500, tip, &[true, true]) }
			}
			other => panic!("unexpected mock path {}", other),
		})
		.await;

		let scid_100_a = make_scid(100, 0, 1);
		let scid_100_b = make_scid(100, 1, 0);
		let scid_200 = make_scid(200, 0, 0);
		let scid_300 = make_scid(300, 0, 0);
		let scid_400 = make_scid(400, 0, 0);
		let scid_450_404 = make_scid(450, 0, 0);
		let scid_600_future = make_scid(600, 0, 0);
		let all_scids = [
			scid_100_a,
			scid_100_b,
			scid_200,
			scid_300,
			scid_400,
			scid_450_404,
			scid_600_future,
		];

		let now = 10_000u64;
		let cfg = UtxoCheckConfig { enabled: true, ..UtxoCheckConfig::default() };
		let outcome = run_utxo_check_cycle_with_client(
			&pg.client,
			short_client(endpoint.clone()),
			Network::Regtest,
			&all_scids,
			&cfg,
			CycleBudgets::default(),
			now,
			9_900,
			&logger,
		)
		.await;

		assert!(!outcome.stats.utxo_check_degraded);
		assert_eq!(outcome.stats.utxo_backfill_blocks, 1);
		assert_eq!(outcome.stats.utxo_needs_backfill_channels, 5);

		let reqs = requests.lock().unwrap().clone();
		assert_eq!(
			reqs.iter().filter(|p| p.as_str() == format!("/rest/block/{}.bin", hash100)).count(),
			1,
			"expected 1 grouped fetch for height 100"
		);
		assert!(!reqs.iter().any(|p| p.contains("600")));

		let loaded = load_utxo_records(&pg.client, &all_scids).await;
		assert!(matches!(loaded.get(&scid_100_a), Some(UtxoRecord::Unspent { txid, .. }) if *txid == tx_a.compute_txid()));
		assert!(matches!(loaded.get(&scid_100_b), Some(UtxoRecord::Unspent { txid, .. }) if *txid == tx_b.compute_txid()));
		for bad_scid in [scid_200, scid_300, scid_400] {
			assert_eq!(
				loaded.get(&bad_scid),
				Some(&UtxoRecord::NeedsBackfill { attempts: 1, retry_after_secs: now + 3_600 }),
				"bad block scid {} must persist backoff immediately",
				bad_scid
			);
		}
		assert!(loaded.get(&scid_450_404).is_none());
		assert!(loaded.get(&scid_600_future).is_none());

		// Second cycle before backoff expires must not re-fetch heights 200, 300, or 400.
		requests.lock().unwrap().clear();
		let _ = run_utxo_check_cycle_with_client(
			&pg.client,
			short_client(endpoint),
			Network::Regtest,
			&all_scids,
			&cfg,
			CycleBudgets::default(),
			now + 60,
			9_960,
			&logger,
		)
		.await;
		let reqs2 = requests.lock().unwrap().clone();
		assert!(!reqs2.iter().any(|p| {
			p.contains(&hash200.to_string())
				|| p.contains(&hash300.to_string())
				|| p.contains(&hash400.to_string())
		}));

		pg.cleanup().await;
	}

	#[tokio::test]
	async fn backfill_503_aborts_without_incrementing_attempts_and_resumes_idempotently() {
		let pg = PgTestSchema::new().await;
		let logger = Arc::new(TestLogger::with_id("utxo_store_503".to_string()));
		let tip = [0x02; 32];

		let tx_old = make_tx(10, 1);
		let blk100 = make_block(100, vec![tx_old.clone()]);
		let hash100 = blk100.block_hash();
		let raw100 = encode_block(&blk100);
		let hash100_path = format!("/rest/block/{}.bin", hash100);
		let hash100_bytes = hash100.to_byte_array();

		let blk200 = make_block(200, vec![make_tx(20, 1)]);
		let hash200 = blk200.block_hash();
		let raw200 = encode_block(&blk200);
		let hash200_path = format!("/rest/block/{}.bin", hash200);
		let hash200_bytes = hash200.to_byte_array();

		let blk300 = make_block(300, vec![make_tx(30, 1)]);
		let hash300 = blk300.block_hash();
		let hash300_path = format!("/rest/block/{}.bin", hash300);
		let hash300_bytes = hash300.to_byte_array();

		let blk400 = make_block(400, vec![tx_old.clone()]);
		let hash400 = blk400.block_hash();
		let raw400 = encode_block(&blk400);
		let hash400_path = format!("/rest/block/{}.bin", hash400);
		let hash400_bytes = hash400.to_byte_array();

		let fail_with_503 = Arc::new(AtomicUsize::new(1));
		let fail_flag = Arc::clone(&fail_with_503);

		let (endpoint, requests) = spawn_mock_rest(move |path| match path {
			"/rest/blockhashbyheight/0.bin" => {
				MockAction::Reply { status: "200 OK", body: genesis_bytes().to_vec() }
			}
			"/rest/chaininfo.json" => {
				MockAction::Reply { status: "200 OK", body: chaininfo_body(500, tip) }
			}
			"/rest/blockhashbyheight/400.bin" => {
				MockAction::Reply { status: "200 OK", body: hash400_bytes.to_vec() }
			}
			"/rest/blockhashbyheight/300.bin" => {
				MockAction::Reply { status: "200 OK", body: hash300_bytes.to_vec() }
			}
			"/rest/blockhashbyheight/200.bin" => {
				MockAction::Reply { status: "200 OK", body: hash200_bytes.to_vec() }
			}
			"/rest/blockhashbyheight/100.bin" => {
				MockAction::Reply { status: "200 OK", body: hash100_bytes.to_vec() }
			}
			p if p == hash400_path => MockAction::Reply { status: "200 OK", body: raw400.clone() },
			p if (p == hash300_path || p == hash200_path || p == hash100_path)
				&& fail_flag.load(Ordering::SeqCst) == 1 =>
			{
				MockAction::Reply { status: "503 Service Unavailable", body: b"warmup".to_vec() }
			}
			p if p == hash200_path => MockAction::Reply { status: "200 OK", body: raw200.clone() },
			p if p == hash100_path => MockAction::Reply { status: "200 OK", body: raw100.clone() },
			p if p.starts_with("/rest/getutxos/") => {
				MockAction::Reply { status: "200 OK", body: encode_getutxos(500, tip, &[true, true]) }
			}
			other => panic!("unexpected path {}", other),
		})
		.await;

		let scid_400 = make_scid(400, 0, 0);
		let scid_300 = make_scid(300, 0, 0);
		let scid_200 = make_scid(200, 0, 0);
		let scid_100 = make_scid(100, 0, 0);
		let cfg = UtxoCheckConfig { enabled: true, ..UtxoCheckConfig::default() };

		// Run 1: height 400 persists Unchecked, then 300/200/100 return 503 and abort without backoff.
		let out1 = run_utxo_check_cycle_with_client(
			&pg.client,
			short_client(endpoint.clone()),
			Network::Regtest,
			&[scid_400, scid_300, scid_200, scid_100],
			&cfg,
			CycleBudgets::default(),
			5_000,
			4_800,
			&logger,
		)
		.await;
		assert!(out1.stats.utxo_check_degraded);
		assert_eq!(out1.stats.utxo_backfill_blocks, 1);
		let loaded1 = load_utxo_records(&pg.client, &[scid_400, scid_300, scid_200, scid_100]).await;
		assert_eq!(loaded1.get(&scid_400), Some(&UtxoRecord::Unchecked { txid: tx_old.compute_txid() }));
		assert!(loaded1.get(&scid_300).is_none());
		assert!(loaded1.get(&scid_200).is_none());
		assert!(loaded1.get(&scid_100).is_none());
		assert!(
			!requests.lock().unwrap().iter().any(|p| p.starts_with("/rest/getutxos/")),
			"sweep must be skipped after backfill transport abort"
		);

		// Run 2 (crash resume): scid_400 is already Unchecked and never re-fetched; scid_200 backfills and both sweep.
		fail_with_503.store(0, Ordering::SeqCst);
		requests.lock().unwrap().clear();
		let out2 = run_utxo_check_cycle_with_client(
			&pg.client,
			short_client(endpoint),
			Network::Regtest,
			&[scid_400, scid_200],
			&cfg,
			CycleBudgets::default(),
			5_100,
			4_800,
			&logger,
		)
		.await;
		assert!(!out2.stats.utxo_check_degraded);
		assert_eq!(out2.stats.utxo_backfill_blocks, 1);
		let reqs2 = requests.lock().unwrap().clone();
		assert!(!reqs2.iter().any(|p| p.contains("400") || p.contains(&hash400.to_string())));
		let loaded2 = load_utxo_records(&pg.client, &[scid_400, scid_200]).await;
		assert!(matches!(loaded2.get(&scid_400), Some(UtxoRecord::Unspent { .. })));
		assert!(matches!(loaded2.get(&scid_200), Some(UtxoRecord::Unspent { .. })));

		pg.cleanup().await;
	}

	#[tokio::test]
	async fn txid_refresh_rotation_across_two_cycles_and_mismatch_reset() {
		let pg = PgTestSchema::new().await;
		let logger = Arc::new(TestLogger::with_id("utxo_store_rotate".to_string()));
		ensure_utxo_state_table(&pg.client).await;

		let tx_a = make_tx(1, 1);
		let tx_b = make_tx(2, 1);
		let tx_c_orig = make_tx(3, 1);
		let tx_d_new = make_tx(4, 1);
		let tx_d_old = make_tx(99, 1);

		let blk100 = make_block(100, vec![tx_a.clone()]);
		let blk101 = make_block(101, vec![tx_b.clone()]);
		let blk102 = make_block(102, vec![tx_c_orig.clone()]);
		let blk103 = make_block(103, vec![tx_d_new.clone()]);

		let hash100_bytes = blk100.block_hash().to_byte_array();
		let hash101_bytes = blk101.block_hash().to_byte_array();
		let hash102_bytes = blk102.block_hash().to_byte_array();
		let hash103_bytes = blk103.block_hash().to_byte_array();
		let path100 = format!("/rest/block/{}.bin", blk100.block_hash());
		let path101 = format!("/rest/block/{}.bin", blk101.block_hash());
		let path102 = format!("/rest/block/{}.bin", blk102.block_hash());
		let path103 = format!("/rest/block/{}.bin", blk103.block_hash());
		let raw102 = encode_block(&blk102);
		let raw103 = encode_block(&blk103);

		let tip_state = Arc::new(Mutex::new((183u32, [0x10; 32])));
		let tip_srv = Arc::clone(&tip_state);
		let (endpoint, requests) = spawn_mock_rest(move |path| {
			let (height, tip) = *tip_srv.lock().unwrap();
			match path {
				"/rest/blockhashbyheight/0.bin" => {
					MockAction::Reply { status: "200 OK", body: genesis_bytes().to_vec() }
				}
				"/rest/chaininfo.json" => {
					MockAction::Reply { status: "200 OK", body: chaininfo_body(height, tip) }
				}
				"/rest/blockhashbyheight/100.bin" => {
					MockAction::Reply { status: "200 OK", body: hash100_bytes.to_vec() }
				}
				"/rest/blockhashbyheight/101.bin" => {
					MockAction::Reply { status: "200 OK", body: hash101_bytes.to_vec() }
				}
				"/rest/blockhashbyheight/102.bin" => {
					MockAction::Reply { status: "200 OK", body: hash102_bytes.to_vec() }
				}
				"/rest/blockhashbyheight/103.bin" => {
					MockAction::Reply { status: "200 OK", body: hash103_bytes.to_vec() }
				}
				p if p == path100 || p == path101 => {
					MockAction::Reply { status: "500 Internal Server Error", body: b"slow".to_vec() }
				}
				p if p == path102 => MockAction::Reply { status: "200 OK", body: raw102.clone() },
				p if p == path103 => MockAction::Reply { status: "200 OK", body: raw103.clone() },
				p if p.starts_with("/rest/getutxos/") => {
					let count = p.trim_start_matches("/rest/getutxos/").split('/').count();
					MockAction::Reply {
						status: "200 OK",
						body: encode_getutxos(height as i32, tip, &vec![false; count]),
					}
				}
				other => panic!("unexpected path {}", other),
			}
		})
		.await;

		let scid_a = make_scid(100, 0, 0);
		let scid_b = make_scid(101, 0, 0);
		let scid_c = make_scid(102, 0, 0);
		let scid_d = make_scid(103, 0, 0);
		let init_meta = CheckedMeta {
			last_checked_at: 1000,
			last_checked_height: 182,
			last_checked_tip_hash: [0x01; 32],
		};
		upsert_utxo_records(
			&pg.client,
			&[
				(
					scid_a,
					UtxoRecord::Absent {
						txid: tx_a.compute_txid(),
						first_absent_height: 110,
						last_refresh_attempt_at: None,
						meta: init_meta,
					},
				),
				(
					scid_b,
					UtxoRecord::Absent {
						txid: tx_b.compute_txid(),
						first_absent_height: 110,
						last_refresh_attempt_at: None,
						meta: init_meta,
					},
				),
				(
					scid_c,
					UtxoRecord::Absent {
						txid: tx_c_orig.compute_txid(),
						first_absent_height: 110,
						last_refresh_attempt_at: None,
						meta: init_meta,
					},
				),
				(
					scid_d,
					UtxoRecord::Absent {
						txid: tx_d_old.compute_txid(),
						first_absent_height: 110,
						last_refresh_attempt_at: None,
						meta: init_meta,
					},
				),
			],
		)
		.await;

		let cfg = UtxoCheckConfig {
			enabled: true,
			exclusion_delay_blocks: 72,
			..UtxoCheckConfig::default()
		};
		let budgets = CycleBudgets { txid_refresh_max_blocks: 2, ..CycleBudgets::default() };

		// Cycle 1: sweep updates last_checked_at to 2000; refresh picks 100 and 101 and both fail.
		let out1 = run_utxo_check_cycle_with_client(
			&pg.client,
			short_client(endpoint.clone()),
			Network::Regtest,
			&[scid_a, scid_b, scid_c, scid_d],
			&cfg,
			budgets,
			2000,
			1800,
			&logger,
		)
		.await;
		assert!(out1.excluded_scids.is_empty());
		let after1 = load_utxo_records(&pg.client, &[scid_a, scid_b, scid_c, scid_d]).await;
		assert!(matches!(after1.get(&scid_a), Some(UtxoRecord::Absent { last_refresh_attempt_at: Some(2000), meta, .. }) if meta.last_checked_at == 2000));
		assert!(matches!(after1.get(&scid_b), Some(UtxoRecord::Absent { last_refresh_attempt_at: Some(2000), meta, .. }) if meta.last_checked_at == 2000));
		assert!(matches!(after1.get(&scid_c), Some(UtxoRecord::Absent { last_refresh_attempt_at: None, meta, .. }) if meta.last_checked_at == 2000));
		assert!(matches!(after1.get(&scid_d), Some(UtxoRecord::Absent { last_refresh_attempt_at: None, meta, .. }) if meta.last_checked_at == 2000));

		// Cycle 2: sweep overwrites last_checked_at to 3000; refresh must rotate to 102 (Excluded) and 103 (mismatch -> Unchecked).
		*tip_state.lock().unwrap() = (184, [0x20; 32]);
		requests.lock().unwrap().clear();
		let out2 = run_utxo_check_cycle_with_client(
			&pg.client,
			short_client(endpoint),
			Network::Regtest,
			&[scid_a, scid_b, scid_c, scid_d],
			&cfg,
			budgets,
			3000,
			2700,
			&logger,
		)
		.await;
		assert_eq!(out2.excluded_scids, HashSet::from([scid_c]));
		assert_eq!(out2.stats.utxo_txid_refresh_blocks, 2);

		let after2 = load_utxo_records(&pg.client, &[scid_a, scid_b, scid_c, scid_d]).await;
		assert!(matches!(after2.get(&scid_a), Some(UtxoRecord::Absent { last_refresh_attempt_at: Some(2000), meta, .. }) if meta.last_checked_at == 3000));
		assert!(matches!(after2.get(&scid_c), Some(UtxoRecord::Excluded { first_absent_height: 110, .. })));
		assert_eq!(after2.get(&scid_d), Some(&UtxoRecord::Unchecked { txid: tx_d_new.compute_txid() }));

		pg.cleanup().await;
	}

	#[tokio::test]
	async fn breaker_trip_and_sweep_abort_preserve_prior_state() {
		let pg = PgTestSchema::new().await;
		let logger = Arc::new(TestLogger::with_id("utxo_store_breaker".to_string()));
		ensure_utxo_state_table(&pg.client).await;

		let tip = [0x33; 32];
		let (endpoint, requests) = spawn_mock_rest(move |path| match path {
			"/rest/blockhashbyheight/0.bin" => {
				MockAction::Reply { status: "200 OK", body: genesis_bytes().to_vec() }
			}
			"/rest/chaininfo.json" => {
				MockAction::Reply { status: "200 OK", body: chaininfo_body(140, tip) }
			}
			p if p.starts_with("/rest/getutxos/") => {
				let ops: Vec<&str> = p
					.trim_start_matches("/rest/getutxos/")
					.trim_end_matches(".bin")
					.split('/')
					.collect();
				let bits: Vec<bool> = ops
					.iter()
					.map(|op| {
						let txid_hex = op.split('-').next().unwrap();
						txid_hex.ends_with("14") || txid_hex.ends_with("15")
					})
					.collect();
				MockAction::Reply {
					status: "200 OK",
					body: encode_getutxos(140, tip, &bits),
				}
			}
			other => panic!("unexpected path {}", other),
		})
		.await;

		let mut scids = Vec::new();
		let mut seed = Vec::new();
		for i in 1..=12u32 {
			let scid = make_scid(100, i, 0);
			scids.push(scid);
			seed.push((scid, UtxoRecord::Unchecked { txid: Txid::from_byte_array([i as u8; 32]) }));
		}
		let unchecked_unspent_scid = make_scid(100, 20, 0);
		scids.push(unchecked_unspent_scid);
		seed.push((
			unchecked_unspent_scid,
			UtxoRecord::Unchecked { txid: Txid::from_byte_array([0x14; 32]) },
		));
		let unspent_scid = make_scid(100, 21, 0);
		scids.push(unspent_scid);
		let unspent_prev = UtxoRecord::Unspent {
			txid: Txid::from_byte_array([0x15; 32]),
			meta: CheckedMeta {
				last_checked_at: 100,
				last_checked_height: 130,
				last_checked_tip_hash: [0x01; 32],
			},
		};
		seed.push((unspent_scid, unspent_prev));
		let absent_scid = make_scid(100, 50, 0);
		scids.push(absent_scid);
		let absent_prev = UtxoRecord::Absent {
			txid: Txid::from_byte_array([50; 32]),
			first_absent_height: 150,
			last_refresh_attempt_at: None,
			meta: CheckedMeta {
				last_checked_at: 1000,
				last_checked_height: 250,
				last_checked_tip_hash: [0x01; 32],
			},
		};
		seed.push((absent_scid, absent_prev));
		let excl_scid = make_scid(100, 51, 0);
		scids.push(excl_scid);
		let excl_prev = UtxoRecord::Excluded {
			txid: Txid::from_byte_array([51; 32]),
			first_absent_height: 160,
			meta: CheckedMeta {
				last_checked_at: 100,
				last_checked_height: 250,
				last_checked_tip_hash: [0x01; 32],
			},
		};
		seed.push((excl_scid, excl_prev));
		upsert_utxo_records(&pg.client, &seed).await;

		let cfg = UtxoCheckConfig {
			enabled: true,
			recheck_secs: 600,
			exclusion_delay_blocks: 72,
			max_new_absent_pct: 5,
		};
		let out = run_utxo_check_cycle_with_client(
			&pg.client,
			short_client(endpoint),
			Network::Regtest,
			&scids,
			&cfg,
			CycleBudgets::default(),
			2000,
			1800,
			&logger,
		)
		.await;
		assert!(out.stats.utxo_check_degraded);
		assert!(out.stats.utxo_mass_spend_breaker_tripped);
		assert_eq!(out.stats.utxo_breaker_observed_absent, 12);
		assert!(!requests.lock().unwrap().iter().any(|p| p.contains("/rest/block/")));

		let loaded = load_utxo_records(&pg.client, &scids).await;
		for i in 1..=12u32 {
			assert!(matches!(loaded.get(&make_scid(100, i, 0)), Some(UtxoRecord::Unchecked { .. })));
		}
		assert!(matches!(loaded.get(&unchecked_unspent_scid), Some(UtxoRecord::Unspent { .. })));
		assert_eq!(loaded.get(&unspent_scid), Some(&unspent_prev));
		assert_eq!(loaded.get(&absent_scid), Some(&absent_prev));
		assert_eq!(loaded.get(&excl_scid), Some(&excl_prev));

		pg.cleanup().await;
	}

	#[tokio::test]
	async fn sweep_three_error_abort_skips_txid_refresh() {
		let pg = PgTestSchema::new().await;
		let logger = Arc::new(TestLogger::with_id("utxo_store_sweep_abort".to_string()));
		ensure_utxo_state_table(&pg.client).await;

		let tip = [0x44; 32];
		let call_count = Arc::new(AtomicUsize::new(0));
		let count_srv = Arc::clone(&call_count);
		let (endpoint, requests) = spawn_mock_rest(move |path| match path {
			"/rest/blockhashbyheight/0.bin" => {
				MockAction::Reply { status: "200 OK", body: genesis_bytes().to_vec() }
			}
			"/rest/chaininfo.json" => {
				MockAction::Reply { status: "200 OK", body: chaininfo_body(300, tip) }
			}
			p if p.starts_with("/rest/getutxos/") => {
				match count_srv.fetch_add(1, Ordering::SeqCst) {
					0 => MockAction::Reply { status: "500 Internal Server Error", body: b"err".to_vec() },
					1 => MockAction::Reply { status: "200 OK", body: b"bad".to_vec() },
					_ => MockAction::Reply { status: "503 Service Unavailable", body: b"busy".to_vec() },
				}
			}
			other => panic!("unexpected path {}", other),
		})
		.await;

		let mut scids = Vec::new();
		let mut seed = Vec::new();
		for i in 1..=60u32 {
			let scid = make_scid(100, i, 0);
			scids.push(scid);
			seed.push((scid, UtxoRecord::Unchecked { txid: Txid::from_byte_array([i as u8; 32]) }));
		}
		upsert_utxo_records(&pg.client, &seed).await;

		let cfg = UtxoCheckConfig { enabled: true, ..UtxoCheckConfig::default() };
		let out = run_utxo_check_cycle_with_client(
			&pg.client,
			short_client(endpoint),
			Network::Regtest,
			&scids,
			&cfg,
			CycleBudgets::default(),
			2000,
			1800,
			&logger,
		)
		.await;
		assert!(out.stats.utxo_check_degraded);
		assert_eq!(call_count.load(Ordering::SeqCst), 3);
		assert!(!requests.lock().unwrap().iter().any(|p| p.contains("/rest/block/")));

		pg.cleanup().await;
	}

	#[test]
	fn utxo_check_stats_json_atomic_round_trip_and_strict_parsing() {
		let dir = TempDir::new("stats");
		let stats = UtxoCheckStats {
			reference_timestamp: 1_767_225_600,
			utxo_check_enabled: true,
			utxo_check_degraded: false,
			utxo_mass_spend_breaker_tripped: true,
			utxo_breaker_observed_absent: 14,
			utxo_excluded_channels: 22,
			utxo_absent_grace_channels: 5,
			utxo_unchecked_channels: 3,
			utxo_needs_backfill_channels: 1,
			utxo_requests: 19,
			utxo_backfill_blocks: 4,
			utxo_txid_refresh_blocks: 2,
			utxo_check_duration_ms: 420,
			utxo_last_tip_height: Some(880_000),
		};

		assert_eq!(read_utxo_check_stats(&dir.path_str()).unwrap(), None);
		write_utxo_check_stats_atomic(&dir.path_str(), &stats);
		let encoded = fs::read_to_string(format!("{}/{}", dir.path_str(), UTXO_CHECK_STATS_FILENAME)).unwrap();
		assert!(!encoded.contains("utxo_check_shadow"));
		assert!(!std::path::Path::new(&format!("{}/{}", dir.path_str(), UTXO_CHECK_STATS_TMP_FILENAME)).exists());

		let decoded = read_utxo_check_stats(&dir.path_str()).unwrap().unwrap();
		assert_eq!(decoded, stats);

		let null_tip = UtxoCheckStats { utxo_last_tip_height: None, ..stats };
		assert_eq!(UtxoCheckStats::from_json(&null_tip.to_json()).unwrap(), null_tip);

		let with_unknown = encoded.replace(
			"\"utxo_check_enabled\": true,",
			"\"utxo_check_enabled\": true,\n  \"utxo_check_shadow\": false,",
		);
		assert!(matches!(
			UtxoCheckStats::from_json(&with_unknown).unwrap_err(),
			UtxoCheckStatsParseError::UnknownField { field } if field == "utxo_check_shadow"
		));
	}

	#[tokio::test]
	async fn degraded_outcome_from_cache_handles_missing_table_and_preserves_excluded() {
		let pg = PgTestSchema::new().await;
		let scid_excl = make_scid(100, 1, 0);
		let scid_absent = make_scid(100, 2, 0);
		let scid_new = make_scid(100, 3, 0);

		let before = degraded_outcome_from_cache(
			&pg.client,
			&[scid_excl, scid_absent, scid_new],
			1_000,
			Instant::now(),
		)
		.await;
		assert!(before.stats.utxo_check_degraded);
		assert!(before.excluded_scids.is_empty());
		assert_eq!(before.stats.utxo_needs_backfill_channels, 3);
		assert!(!utxo_state_table_exists(&pg.client).await);

		ensure_utxo_state_table(&pg.client).await;
		let meta = CheckedMeta {
			last_checked_at: 900,
			last_checked_height: 200,
			last_checked_tip_hash: [0xaa; 32],
		};
		upsert_utxo_records(
			&pg.client,
			&[
				(
					scid_excl,
					UtxoRecord::Excluded {
						txid: Txid::from_byte_array([1; 32]),
						first_absent_height: 100,
						meta,
					},
				),
				(
					scid_absent,
					UtxoRecord::Absent {
						txid: Txid::from_byte_array([2; 32]),
						first_absent_height: 150,
						last_refresh_attempt_at: None,
						meta,
					},
				),
			],
		)
		.await;

		let after = degraded_outcome_from_cache(
			&pg.client,
			&[scid_excl, scid_absent, scid_new],
			1_100,
			Instant::now(),
		)
		.await;
		assert!(after.stats.utxo_check_degraded);
		assert_eq!(after.excluded_scids, HashSet::from([scid_excl]));
		assert_eq!(after.stats.utxo_excluded_channels, 1);
		assert_eq!(after.stats.utxo_absent_grace_channels, 1);
		assert_eq!(after.stats.utxo_needs_backfill_channels, 1);

		pg.cleanup().await;
	}

	#[tokio::test]
	async fn txid_refresh_transport_errors_rotate_and_trailing_sweep_error_keeps_refresh() {
		let pg = PgTestSchema::new().await;
		let logger = Arc::new(TestLogger::with_id("utxo_store_refresh_503".to_string()));
		ensure_utxo_state_table(&pg.client).await;

		let tip = [0x66; 32];
		let tx1 = make_tx(1, 1);
		let blk100 = make_block(100, vec![tx1.clone()]);
		let hash100_bytes = blk100.block_hash().to_byte_array();
		let path100 = format!("/rest/block/{}.bin", blk100.block_hash());
		let blk101 = make_block(101, vec![make_tx(2, 1)]);
		let hash101_bytes = blk101.block_hash().to_byte_array();
		let path101 = format!("/rest/block/{}.bin", blk101.block_hash());
		let blk102 = make_block(102, vec![make_tx(3, 1)]);
		let hash102_bytes = blk102.block_hash().to_byte_array();
		let path102 = format!("/rest/block/{}.bin", blk102.block_hash());
		let blk103 = make_block(103, vec![make_tx(4, 1)]);
		let hash103_bytes = blk103.block_hash().to_byte_array();
		let path103 = format!("/rest/block/{}.bin", blk103.block_hash());
		let raw103 = encode_block(&blk103);

		let sweep_call = Arc::new(AtomicUsize::new(0));
		let sweep_srv = Arc::clone(&sweep_call);
		let (endpoint, _) = spawn_mock_rest(move |path| match path {
			"/rest/blockhashbyheight/0.bin" => {
				MockAction::Reply { status: "200 OK", body: genesis_bytes().to_vec() }
			}
			"/rest/chaininfo.json" => {
				MockAction::Reply { status: "200 OK", body: chaininfo_body(200, tip) }
			}
			"/rest/blockhashbyheight/100.bin" => {
				MockAction::Reply { status: "200 OK", body: hash100_bytes.to_vec() }
			}
			"/rest/blockhashbyheight/101.bin" => {
				MockAction::Reply { status: "200 OK", body: hash101_bytes.to_vec() }
			}
			"/rest/blockhashbyheight/102.bin" => {
				MockAction::Reply { status: "200 OK", body: hash102_bytes.to_vec() }
			}
			"/rest/blockhashbyheight/103.bin" => {
				MockAction::Reply { status: "200 OK", body: hash103_bytes.to_vec() }
			}
			p if p == path100 || p == path101 || p == path102 => {
				MockAction::Reply { status: "503 Service Unavailable", body: b"busy".to_vec() }
			}
			p if p == path103 => MockAction::Reply { status: "200 OK", body: raw103.clone() },
			p if p.starts_with("/rest/getutxos/") => {
				let idx = sweep_srv.fetch_add(1, Ordering::SeqCst);
				if idx == 1 {
					MockAction::Reply { status: "500 Internal Server Error", body: b"trailing".to_vec() }
				} else {
					let count = p.trim_start_matches("/rest/getutxos/").split('/').count();
					MockAction::Reply {
						status: "200 OK",
						body: encode_getutxos(200, tip, &vec![false; count]),
					}
				}
			}
			other => panic!("unexpected path {}", other),
		})
		.await;

		let init_meta = CheckedMeta {
			last_checked_at: 1000,
			last_checked_height: 199,
			last_checked_tip_hash: [0x01; 32],
		};
		let mut scids = Vec::new();
		let mut seed = Vec::new();
		for (i, h) in [(1u32, 100u32), (2, 101), (3, 102), (4, 103)] {
			let scid = make_scid(h, 0, 0);
			scids.push(scid);
			seed.push((
				scid,
				UtxoRecord::Absent {
					txid: Txid::from_byte_array([i as u8; 32]),
					first_absent_height: 100,
					last_refresh_attempt_at: None,
					meta: init_meta,
				},
			));
		}
		// Add 12 more rows so sweep splits into 2 batches (15 + 1 trailing error batch).
		for i in 5..=16u32 {
			let scid = make_scid(103, i, 0);
			scids.push(scid);
			seed.push((
				scid,
				UtxoRecord::Absent {
					txid: Txid::from_byte_array([i as u8; 32]),
					first_absent_height: 190,
					last_refresh_attempt_at: None,
					meta: init_meta,
				},
			));
		}
		upsert_utxo_records(&pg.client, &seed).await;

		let cfg = UtxoCheckConfig {
			enabled: true,
			exclusion_delay_blocks: 72,
			..UtxoCheckConfig::default()
		};
		let out = run_utxo_check_cycle_with_client(
			&pg.client,
			short_client(endpoint),
			Network::Regtest,
			&scids,
			&cfg,
			CycleBudgets::default(),
			2000,
			1800,
			&logger,
		)
		.await;
		// Trailing sweep error sets degraded=true WITHOUT suppressing txid refresh;
		// heights 100, 101, 102 hit 503 and STILL record last_refresh_attempt_at=Some(2000).
		assert!(out.stats.utxo_check_degraded);
		assert_eq!(sweep_call.load(Ordering::SeqCst), 2);
		let loaded = load_utxo_records(&pg.client, &scids[..4]).await;
		for scid in &scids[..3] {
			assert!(
				matches!(loaded.get(scid), Some(UtxoRecord::Absent { last_refresh_attempt_at: Some(2000), .. })),
				"expected last_refresh_attempt_at persisted on 503 for scid {}",
				scid
			);
		}
		assert!(matches!(
			loaded.get(&scids[3]),
			Some(UtxoRecord::Absent { last_refresh_attempt_at: None, .. })
		));

		pg.cleanup().await;
	}

	#[tokio::test]
	async fn mid_sweep_error_followed_by_success_marks_degraded() {
		let pg = PgTestSchema::new().await;
		let logger = Arc::new(TestLogger::with_id("utxo_store_mid_sweep".to_string()));
		ensure_utxo_state_table(&pg.client).await;

		let tip = [0x67; 32];
		let sweep_call = Arc::new(AtomicUsize::new(0));
		let sweep_srv = Arc::clone(&sweep_call);
		let (endpoint, _) = spawn_mock_rest(move |path| match path {
			"/rest/blockhashbyheight/0.bin" => {
				MockAction::Reply { status: "200 OK", body: genesis_bytes().to_vec() }
			}
			"/rest/chaininfo.json" => {
				MockAction::Reply { status: "200 OK", body: chaininfo_body(200, tip) }
			}
			p if p.starts_with("/rest/getutxos/") => {
				if sweep_srv.fetch_add(1, Ordering::SeqCst) == 0 {
					MockAction::Reply { status: "500 Internal Server Error", body: b"blip".to_vec() }
				} else {
					let count = p.trim_start_matches("/rest/getutxos/").split('/').count();
					MockAction::Reply {
						status: "200 OK",
						body: encode_getutxos(200, tip, &vec![true; count]),
					}
				}
			}
			other => panic!("unexpected path {}", other),
		})
		.await;

		let mut scids = Vec::new();
		let mut seed = Vec::new();
		for i in 1..=16u32 {
			let scid = make_scid(100, i, 0);
			scids.push(scid);
			seed.push((scid, UtxoRecord::Unchecked { txid: Txid::from_byte_array([i as u8; 32]) }));
		}
		upsert_utxo_records(&pg.client, &seed).await;

		let out = run_utxo_check_cycle_with_client(
			&pg.client,
			short_client(endpoint),
			Network::Regtest,
			&scids,
			&UtxoCheckConfig { enabled: true, ..UtxoCheckConfig::default() },
			CycleBudgets::default(),
			2000,
			1800,
			&logger,
		)
		.await;
		assert!(out.stats.utxo_check_degraded);
		assert_eq!(sweep_call.load(Ordering::SeqCst), 2);
		let loaded = load_utxo_records(&pg.client, &scids).await;
		assert!(matches!(loaded.get(&scids[15]), Some(UtxoRecord::Unspent { .. })));

		pg.cleanup().await;
	}
}
