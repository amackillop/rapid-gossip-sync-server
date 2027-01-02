use std::collections::HashMap;
use std::env;
use std::ffi::OsString;
use std::fmt;
use std::num::ParseIntError;
use std::str::FromStr;
use std::time::Duration;

use bitcoin::consensus::Decodable;
use bitcoin::hashes::hex::{FromHex, HexToArrayError};
use bitcoin::io::{Cursor, Read};
use bitcoin::{TxOut, Txid, VarInt};

pub const ENV_CHECK_UTXO_SPENTNESS: &str = "RAPID_GOSSIP_SYNC_SERVER_PRUNE_CHECK_UTXO_SPENTNESS";
pub const ENV_UTXO_RECHECK_SECS: &str = "RAPID_GOSSIP_SYNC_SERVER_UTXO_RECHECK_SECS";
pub const ENV_UTXO_EXCLUSION_DELAY_BLOCKS: &str =
	"RAPID_GOSSIP_SYNC_SERVER_UTXO_EXCLUSION_DELAY_BLOCKS";
pub const ENV_UTXO_MAX_NEW_ABSENT_PCT: &str = "RAPID_GOSSIP_SYNC_SERVER_UTXO_MAX_NEW_ABSENT_PCT";

pub const DEFAULT_CHECK_UTXO_SPENTNESS: bool = false;
pub const DEFAULT_UTXO_RECHECK_SECS: u64 = 21_600;
pub const DEFAULT_UTXO_EXCLUSION_DELAY_BLOCKS: u32 = 72;
pub const MIN_UTXO_EXCLUSION_DELAY_BLOCKS: u32 = 1;
pub const DEFAULT_UTXO_MAX_NEW_ABSENT_PCT: u8 = 5;
pub const MIN_UTXO_MAX_NEW_ABSENT_PCT: u8 = 1;
pub const MAX_UTXO_MAX_NEW_ABSENT_PCT: u8 = 100;

/// Bitcoin Core `MAX_GETUTXOS_OUTPOINTS` (`src/rest.cpp`).
pub const MAX_GETUTXOS_OUTPOINTS: usize = 15;
pub const UTXO_CHECK_TIMEOUT_SECS: u64 = 5;
pub const UTXO_BLOCK_TIMEOUT_SECS: u64 = 15;
pub const UTXO_SWEEP_BUDGET_SECS: u64 = 60;
pub const UTXO_BACKFILL_BUDGET_SECS: u64 = 60;
pub const UTXO_BACKFILL_MAX_BLOCKS: usize = 2_000;
pub const UTXO_TXID_REFRESH_BUDGET_SECS: u64 = 30;
pub const UTXO_TXID_REFRESH_MAX_BLOCKS: usize = 50;
pub const MASS_SPEND_BREAKER_MIN: usize = 10;
pub const CONSECUTIVE_ERROR_LIMIT: usize = 3;

const BACKFILL_RETRY_1_SECS: u64 = 3_600;
const BACKFILL_RETRY_2_SECS: u64 = 21_600;
const BACKFILL_RETRY_3_SECS: u64 = 86_400;
const BACKFILL_RETRY_CAP_SECS: u64 = 604_800;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UtxoCheckConfigError {
	NonUtf8EnvVar {
		var: &'static str,
		value: OsString,
	},
	InvalidInteger {
		var: &'static str,
		value: String,
		source: ParseIntError,
	},
	InvalidBool {
		var: &'static str,
		value: String,
	},
	ExclusionDelayBlocksZero,
	MaxNewAbsentPctOutOfRange {
		value: u8,
		min: u8,
		max: u8,
	},
}

impl fmt::Display for UtxoCheckConfigError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			UtxoCheckConfigError::NonUtf8EnvVar { var, value } => {
				write!(f, "{} must be valid UTF-8 (got {:?})", var, value)
			}
			UtxoCheckConfigError::InvalidInteger { var, value, source } => {
				write!(f, "{} has invalid integer value {:?}: {}", var, value, source)
			}
			UtxoCheckConfigError::InvalidBool { var, value } => {
				write!(
					f,
					"{} must be a boolean ('true', 'false', '1', or '0'), got {:?}",
					var, value
				)
			}
			UtxoCheckConfigError::ExclusionDelayBlocksZero => {
				write!(
					f,
					"{} must be at least {}",
					ENV_UTXO_EXCLUSION_DELAY_BLOCKS, MIN_UTXO_EXCLUSION_DELAY_BLOCKS
				)
			}
			UtxoCheckConfigError::MaxNewAbsentPctOutOfRange { value, min, max } => {
				write!(
					f,
					"{} must be between {} and {} (got {})",
					ENV_UTXO_MAX_NEW_ABSENT_PCT, min, max, value
				)
			}
		}
	}
}

impl std::error::Error for UtxoCheckConfigError {
	fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
		match self {
			UtxoCheckConfigError::InvalidInteger { source, .. } => Some(source),
			_ => None,
		}
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UtxoCheckConfig {
	pub enabled: bool,
	/// Seconds before re-checking `Unspent` or `Excluded` rows (`0` re-checks on every tip change).
	pub recheck_secs: u64,
	/// Blocks a channel must remain freshly observed `Absent` before `txid` refresh (`>= 1`).
	pub exclusion_delay_blocks: u32,
	/// Percentage in `1..=100` above which the mass-spend breaker trips (`100` disables it).
	pub max_new_absent_pct: u8,
}

impl Default for UtxoCheckConfig {
	fn default() -> Self {
		Self {
			enabled: DEFAULT_CHECK_UTXO_SPENTNESS,
			recheck_secs: DEFAULT_UTXO_RECHECK_SECS,
			exclusion_delay_blocks: DEFAULT_UTXO_EXCLUSION_DELAY_BLOCKS,
			max_new_absent_pct: DEFAULT_UTXO_MAX_NEW_ABSENT_PCT,
		}
	}
}

impl UtxoCheckConfig {
	pub fn validate(&self) -> Result<(), UtxoCheckConfigError> {
		if self.exclusion_delay_blocks < MIN_UTXO_EXCLUSION_DELAY_BLOCKS {
			return Err(UtxoCheckConfigError::ExclusionDelayBlocksZero);
		}
		if self.max_new_absent_pct < MIN_UTXO_MAX_NEW_ABSENT_PCT
			|| self.max_new_absent_pct > MAX_UTXO_MAX_NEW_ABSENT_PCT
		{
			return Err(UtxoCheckConfigError::MaxNewAbsentPctOutOfRange {
				value: self.max_new_absent_pct,
				min: MIN_UTXO_MAX_NEW_ABSENT_PCT,
				max: MAX_UTXO_MAX_NEW_ABSENT_PCT,
			});
		}
		Ok(())
	}

	pub fn from_env() -> Result<Self, UtxoCheckConfigError> {
		Self::from_lookup_result(|var| map_env_var(var, env::var(var)))
	}

	#[cfg(test)]
	fn from_lookup<F>(lookup: F) -> Result<Self, UtxoCheckConfigError>
	where
		F: Fn(&str) -> Option<String>,
	{
		Self::from_lookup_result(|var| Ok(lookup(var)))
	}

	fn from_lookup_result<F>(lookup: F) -> Result<Self, UtxoCheckConfigError>
	where
		F: Fn(&'static str) -> Result<Option<String>, UtxoCheckConfigError>,
	{
		let enabled =
			parse_bool_or_default(&lookup, ENV_CHECK_UTXO_SPENTNESS, DEFAULT_CHECK_UTXO_SPENTNESS)?;
		let recheck_secs =
			parse_int_or_default(&lookup, ENV_UTXO_RECHECK_SECS, DEFAULT_UTXO_RECHECK_SECS)?;
		let exclusion_delay_blocks = parse_int_or_default(
			&lookup,
			ENV_UTXO_EXCLUSION_DELAY_BLOCKS,
			DEFAULT_UTXO_EXCLUSION_DELAY_BLOCKS,
		)?;
		let max_new_absent_pct = parse_int_or_default(
			&lookup,
			ENV_UTXO_MAX_NEW_ABSENT_PCT,
			DEFAULT_UTXO_MAX_NEW_ABSENT_PCT,
		)?;

		let config = Self {
			enabled,
			recheck_secs,
			exclusion_delay_blocks,
			max_new_absent_pct,
		};
		config.validate()?;
		Ok(config)
	}
}

fn parse_bool_or_default<F>(
	lookup: &F,
	var: &'static str,
	default: bool,
) -> Result<bool, UtxoCheckConfigError>
where
	F: Fn(&'static str) -> Result<Option<String>, UtxoCheckConfigError>,
{
	match lookup(var)? {
		Some(raw) => match raw.to_ascii_lowercase().as_str() {
			"true" | "1" => Ok(true),
			"false" | "0" => Ok(false),
			_ => Err(UtxoCheckConfigError::InvalidBool { var, value: raw }),
		},
		None => Ok(default),
	}
}

fn parse_int_or_default<T, F>(
	lookup: &F,
	var: &'static str,
	default: T,
) -> Result<T, UtxoCheckConfigError>
where
	T: FromStr<Err = ParseIntError>,
	F: Fn(&'static str) -> Result<Option<String>, UtxoCheckConfigError>,
{
	match lookup(var)? {
		Some(raw) => raw.parse::<T>().map_err(|source| UtxoCheckConfigError::InvalidInteger {
			var,
			value: raw,
			source,
		}),
		None => Ok(default),
	}
}

fn map_env_var(
	var: &'static str,
	result: Result<String, env::VarError>,
) -> Result<Option<String>, UtxoCheckConfigError> {
	match result {
		Ok(value) => Ok(Some(value)),
		Err(env::VarError::NotPresent) => Ok(None),
		Err(env::VarError::NotUnicode(value)) => {
			Err(UtxoCheckConfigError::NonUtf8EnvVar { var, value })
		}
	}
}

pub fn scid_funding_height(scid: u64) -> u32 {
	(scid >> 40) as u32
}

pub fn scid_tx_index(scid: u64) -> u32 {
	((scid >> 16) & 0xff_ffff) as u32
}

pub fn scid_vout(scid: u64) -> u32 {
	(scid & 0xffff) as u32
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplayHashError {
	pub value: String,
	pub source: HexToArrayError,
}

impl fmt::Display for DisplayHashError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "invalid 32-byte display-order hex hash {:?}: {}", self.value, self.source)
	}
}

impl std::error::Error for DisplayHashError {
	fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
		Some(&self.source)
	}
}

/// Decodes a 64-character display-order block hash hex string into internal byte order.
pub fn decode_display_order_hash_hex(hex: &str) -> Result<[u8; 32], DisplayHashError> {
	let mut bytes = <[u8; 32]>::from_hex(hex).map_err(|source| DisplayHashError {
		value: hex.to_string(),
		source,
	})?;
	bytes.reverse();
	Ok(bytes)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetUtxosCoin {
	pub tx_ver_dummy: u32,
	pub height: u32,
	pub tx_out: TxOut,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetUtxosResponse {
	pub chain_height: u32,
	/// Internal byte order matching `blockhashbyheight/*.bin`.
	pub chain_tip_hash: [u8; 32],
	pub bitmap: Vec<bool>,
	pub coins: Vec<GetUtxosCoin>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GetUtxosDecodeError {
	InvalidExpectedCount { count: usize },
	Truncated { field: &'static str },
	NegativeChainHeight { value: i32 },
	InvalidVarInt { field: &'static str, message: String },
	InvalidBitmapLength { expected: usize, actual: usize },
	PaddingBitSet { byte_index: usize, value: u8 },
	UtxoCountMismatch { expected: usize, actual: usize },
	InvalidTxOut { index: usize, message: String },
	TrailingBytes { remaining: usize },
}

impl fmt::Display for GetUtxosDecodeError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			GetUtxosDecodeError::InvalidExpectedCount { count } => {
				write!(
					f,
					"expected outpoint count must be between 1 and {}, got {}",
					MAX_GETUTXOS_OUTPOINTS, count
				)
			}
			GetUtxosDecodeError::Truncated { field } => {
				write!(f, "truncated BIP-64 getutxos response while reading {}", field)
			}
			GetUtxosDecodeError::NegativeChainHeight { value } => {
				write!(f, "negative chain height {} in BIP-64 getutxos response", value)
			}
			GetUtxosDecodeError::InvalidVarInt { field, message } => {
				write!(f, "invalid CompactSize for {}: {}", field, message)
			}
			GetUtxosDecodeError::InvalidBitmapLength { expected, actual } => {
				write!(f, "invalid bitmap length: expected {} bytes, got {}", expected, actual)
			}
			GetUtxosDecodeError::PaddingBitSet { byte_index, value } => {
				write!(
					f,
					"nonzero padding bit in bitmap byte {} (0x{:02x})",
					byte_index, value
				)
			}
			GetUtxosDecodeError::UtxoCountMismatch { expected, actual } => {
				write!(
					f,
					"UTXO count mismatch: bitmap has {} set bits, response has {} coins",
					expected, actual
				)
			}
			GetUtxosDecodeError::InvalidTxOut { index, message } => {
				write!(f, "failed to decode CTxOut at index {}: {}", index, message)
			}
			GetUtxosDecodeError::TrailingBytes { remaining } => {
				write!(f, "unexpected {} trailing byte(s) in BIP-64 getutxos response", remaining)
			}
		}
	}
}

impl std::error::Error for GetUtxosDecodeError {}

fn read_exact_array<const N: usize>(
	cursor: &mut Cursor<&[u8]>,
	field: &'static str,
) -> Result<[u8; N], GetUtxosDecodeError> {
	let mut buf = [0u8; N];
	cursor
		.read_exact(&mut buf)
		.map_err(|_| GetUtxosDecodeError::Truncated { field })?;
	Ok(buf)
}

fn read_varint(
	cursor: &mut Cursor<&[u8]>,
	field: &'static str,
) -> Result<usize, GetUtxosDecodeError> {
	let varint = VarInt::consensus_decode(cursor).map_err(|err| {
		GetUtxosDecodeError::InvalidVarInt { field, message: err.to_string() }
	})?;
	usize::try_from(varint.0).map_err(|_| GetUtxosDecodeError::InvalidVarInt {
		field,
		message: format!("value {} overflows usize", varint.0),
	})
}

/// Decodes a Bitcoin Core `/rest/getutxos/*.bin` (BIP-64) response body.
pub fn decode_getutxos_bin(
	bytes: &[u8],
	expected_count: usize,
) -> Result<GetUtxosResponse, GetUtxosDecodeError> {
	if expected_count == 0 || expected_count > MAX_GETUTXOS_OUTPOINTS {
		return Err(GetUtxosDecodeError::InvalidExpectedCount { count: expected_count });
	}

	let mut cursor = Cursor::new(bytes);
	let raw_height = i32::from_le_bytes(read_exact_array(&mut cursor, "chain_height")?);
	if raw_height < 0 {
		return Err(GetUtxosDecodeError::NegativeChainHeight { value: raw_height });
	}
	let chain_height = raw_height as u32;
	let chain_tip_hash = read_exact_array(&mut cursor, "chain_tip_hash")?;

	let expected_bitmap_len = (expected_count + 7) / 8;
	let actual_bitmap_len = read_varint(&mut cursor, "bitmap_len")?;
	if actual_bitmap_len != expected_bitmap_len {
		return Err(GetUtxosDecodeError::InvalidBitmapLength {
			expected: expected_bitmap_len,
			actual: actual_bitmap_len,
		});
	}

	let mut raw_bitmap = vec![0u8; actual_bitmap_len];
	cursor
		.read_exact(&mut raw_bitmap)
		.map_err(|_| GetUtxosDecodeError::Truncated { field: "bitmap" })?;

	// Reject set padding bits beyond `expected_count` in the final LSB-first byte.
	let rem_bits = expected_count % 8;
	if rem_bits != 0 {
		let last_idx = raw_bitmap.len() - 1;
		let pad_mask = 0xffu8 << rem_bits;
		if raw_bitmap[last_idx] & pad_mask != 0 {
			return Err(GetUtxosDecodeError::PaddingBitSet {
				byte_index: last_idx,
				value: raw_bitmap[last_idx],
			});
		}
	}

	let mut bitmap = Vec::with_capacity(expected_count);
	let mut set_bits = 0usize;
	for i in 0..expected_count {
		let hit = (raw_bitmap[i / 8] >> (i % 8)) & 1 == 1;
		if hit {
			set_bits += 1;
		}
		bitmap.push(hit);
	}

	let coin_count = read_varint(&mut cursor, "utxo_count")?;
	if coin_count != set_bits {
		return Err(GetUtxosDecodeError::UtxoCountMismatch {
			expected: set_bits,
			actual: coin_count,
		});
	}

	let mut coins = Vec::with_capacity(coin_count);
	for index in 0..coin_count {
		let tx_ver_dummy = u32::from_le_bytes(read_exact_array(&mut cursor, "tx_ver_dummy")?);
		let height = u32::from_le_bytes(read_exact_array(&mut cursor, "coin_height")?);
		let tx_out = TxOut::consensus_decode(&mut cursor).map_err(|err| {
			GetUtxosDecodeError::InvalidTxOut { index, message: err.to_string() }
		})?;
		coins.push(GetUtxosCoin { tx_ver_dummy, height, tx_out });
	}

	let consumed = cursor.position() as usize;
	if consumed != bytes.len() {
		return Err(GetUtxosDecodeError::TrailingBytes { remaining: bytes.len() - consumed });
	}

	Ok(GetUtxosResponse { chain_height, chain_tip_hash, bitmap, coins })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckedMeta {
	pub last_checked_at: u64,
	pub last_checked_height: u32,
	/// Internal byte order matching `blockhashbyheight/*.bin` and `chaintip_hash`.
	pub last_checked_tip_hash: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UtxoRecord {
	NeedsBackfill {
		attempts: u32,
		retry_after_secs: u64,
	},
	Unchecked {
		txid: Txid,
	},
	Unspent {
		txid: Txid,
		meta: CheckedMeta,
	},
	/// Remains eligible until freshly observed absent past `exclusion_delay_blocks` and txid-refreshed.
	Absent {
		txid: Txid,
		first_absent_height: u32,
		last_refresh_attempt_at: Option<u64>,
		meta: CheckedMeta,
	},
	/// Persisted ineligible state; never derived implicitly from chain tip height.
	Excluded {
		txid: Txid,
		first_absent_height: u32,
		meta: CheckedMeta,
	},
}

impl UtxoRecord {
	pub fn status_code(&self) -> i16 {
		match self {
			UtxoRecord::NeedsBackfill { .. } => 0,
			UtxoRecord::Unchecked { .. } => 1,
			UtxoRecord::Unspent { .. } => 2,
			UtxoRecord::Absent { .. } => 3,
			UtxoRecord::Excluded { .. } => 4,
		}
	}

	#[cfg(test)]
	pub fn txid(&self) -> Option<Txid> {
		match self {
			UtxoRecord::NeedsBackfill { .. } => None,
			UtxoRecord::Unchecked { txid }
			| UtxoRecord::Unspent { txid, .. }
			| UtxoRecord::Absent { txid, .. }
			| UtxoRecord::Excluded { txid, .. } => Some(*txid),
		}
	}
}

pub fn is_pruning_eligible(record: &UtxoRecord) -> bool {
	!matches!(record, UtxoRecord::Excluded { .. })
}

pub fn backfill_retry_delay_secs(attempts: u32) -> u64 {
	match attempts {
		0 | 1 => BACKFILL_RETRY_1_SECS,
		2 => BACKFILL_RETRY_2_SECS,
		3 => BACKFILL_RETRY_3_SECS,
		_ => BACKFILL_RETRY_CAP_SECS,
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidObservationState {
	pub scid: u64,
	pub status: i16,
}

impl fmt::Display for InvalidObservationState {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(
			f,
			"cannot apply getutxos observation to SCID {} in status {}",
			self.scid, self.status
		)
	}
}

impl std::error::Error for InvalidObservationState {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObservationKind {
	UncheckedToUnspent,
	UnspentRefresh,
	AbsentToUnspent,
	ExcludedToUnspent,
	UncheckedToAbsent,
	UnspentToAbsent,
	AbsentRefresh,
	ExcludedRefresh,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObservationResult {
	SkippedBehindTip,
	Applied {
		kind: ObservationKind,
		next: UtxoRecord,
	},
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProposedObservation {
	pub scid: u64,
	pub kind: ObservationKind,
	pub next: UtxoRecord,
}

pub fn apply_utxo_observation(
	scid: u64,
	current: UtxoRecord,
	is_unspent: bool,
	chain_height: u32,
	chain_tip_hash: [u8; 32],
	checked_at: u64,
) -> Result<ObservationResult, InvalidObservationState> {
	if matches!(current, UtxoRecord::NeedsBackfill { .. }) {
		return Err(InvalidObservationState { scid, status: current.status_code() });
	}
	if chain_height < scid_funding_height(scid) {
		return Ok(ObservationResult::SkippedBehindTip);
	}

	let meta = CheckedMeta {
		last_checked_at: checked_at,
		last_checked_height: chain_height,
		last_checked_tip_hash: chain_tip_hash,
	};

	let (kind, next) = match (current, is_unspent) {
		(UtxoRecord::Unchecked { txid }, true) => {
			(ObservationKind::UncheckedToUnspent, UtxoRecord::Unspent { txid, meta })
		}
		(UtxoRecord::Unspent { txid, .. }, true) => {
			(ObservationKind::UnspentRefresh, UtxoRecord::Unspent { txid, meta })
		}
		(UtxoRecord::Absent { txid, .. }, true) => {
			(ObservationKind::AbsentToUnspent, UtxoRecord::Unspent { txid, meta })
		}
		(UtxoRecord::Excluded { txid, .. }, true) => {
			(ObservationKind::ExcludedToUnspent, UtxoRecord::Unspent { txid, meta })
		}
		(UtxoRecord::Unchecked { txid }, false) => (
			ObservationKind::UncheckedToAbsent,
			UtxoRecord::Absent {
				txid,
				first_absent_height: chain_height,
				last_refresh_attempt_at: None,
				meta,
			},
		),
		(UtxoRecord::Unspent { txid, .. }, false) => (
			ObservationKind::UnspentToAbsent,
			UtxoRecord::Absent {
				txid,
				first_absent_height: chain_height,
				last_refresh_attempt_at: None,
				meta,
			},
		),
		(
			UtxoRecord::Absent {
				txid,
				first_absent_height,
				last_refresh_attempt_at,
				..
			},
			false,
		) => (
			ObservationKind::AbsentRefresh,
			UtxoRecord::Absent {
				txid,
				first_absent_height: first_absent_height.min(chain_height),
				last_refresh_attempt_at,
				meta,
			},
		),
		(UtxoRecord::Excluded { txid, first_absent_height, .. }, false) => (
			ObservationKind::ExcludedRefresh,
			UtxoRecord::Excluded {
				txid,
				first_absent_height: first_absent_height.min(chain_height),
				meta,
			},
		),
		(UtxoRecord::NeedsBackfill { .. }, _) => unreachable!("checked above"),
	};

	Ok(ObservationResult::Applied { kind, next })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidRefreshState {
	pub status: i16,
}

impl fmt::Display for InvalidRefreshState {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "cannot apply txid refresh to record in status {}", self.status)
	}
}

impl std::error::Error for InvalidRefreshState {}

pub fn apply_txid_refresh(
	current: UtxoRecord,
	refreshed_txid: Option<Txid>,
	attempted_at: u64,
) -> Result<UtxoRecord, InvalidRefreshState> {
	let (txid, first_absent_height, meta) = match current {
		UtxoRecord::Absent { txid, first_absent_height, meta, .. } => {
			(txid, first_absent_height, meta)
		}
		other => return Err(InvalidRefreshState { status: other.status_code() }),
	};
	match refreshed_txid {
		Some(found_txid) if found_txid == txid => {
			Ok(UtxoRecord::Excluded { txid, first_absent_height, meta })
		}
		Some(found_txid) => Ok(UtxoRecord::Unchecked { txid: found_txid }),
		None => Ok(UtxoRecord::Absent {
			txid,
			first_absent_height,
			last_refresh_attempt_at: Some(attempted_at),
			meta,
		}),
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BreakerDecision {
	pub tripped: bool,
	pub checked_eligible_count: usize,
	pub new_absent_count: usize,
}

pub fn evaluate_mass_spend_breaker(
	observations: &[ProposedObservation],
	max_new_absent_pct: u8,
) -> BreakerDecision {
	let mut checked_eligible_count = 0usize;
	let mut new_absent_count = 0usize;

	for obs in observations {
		match obs.kind {
			ObservationKind::UncheckedToUnspent | ObservationKind::UnspentRefresh => {
				checked_eligible_count += 1;
			}
			ObservationKind::UncheckedToAbsent | ObservationKind::UnspentToAbsent => {
				checked_eligible_count += 1;
				new_absent_count += 1;
			}
			ObservationKind::AbsentToUnspent
			| ObservationKind::ExcludedToUnspent
			| ObservationKind::AbsentRefresh
			| ObservationKind::ExcludedRefresh => {}
		}
	}

	let tripped = new_absent_count > MASS_SPEND_BREAKER_MIN
		&& (new_absent_count as u128) * 100
			> (checked_eligible_count as u128) * (max_new_absent_pct as u128);

	BreakerDecision { tripped, checked_eligible_count, new_absent_count }
}

/// On breaker trip, keeps only first-time `Unchecked -> Unspent` writes so due rows stay stable.
pub fn select_observations_to_persist(
	observations: &[ProposedObservation],
	breaker: BreakerDecision,
) -> Vec<(u64, UtxoRecord)> {
	observations
		.iter()
		.filter(|obs| {
			!breaker.tripped || matches!(obs.kind, ObservationKind::UncheckedToUnspent)
		})
		.map(|obs| (obs.scid, obs.next))
		.collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxidRefreshTarget {
	pub scid: u64,
	pub record: UtxoRecord,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxidRefreshGroup {
	pub funding_height: u32,
	pub targets: Vec<TxidRefreshTarget>,
}

/// Plans height-grouped `txid` refreshes ordered by `last_refresh_attempt_at ASC NULLS FIRST, scid ASC`.
pub fn plan_txid_refreshes(
	fresh_observations: &[ProposedObservation],
	exclusion_delay_blocks: u32,
	max_blocks: usize,
) -> Vec<TxidRefreshGroup> {
	if max_blocks == 0 {
		return Vec::new();
	}

	let mut due: Vec<(Option<u64>, u64, UtxoRecord)> = Vec::new();
	for obs in fresh_observations {
		if obs.kind != ObservationKind::AbsentRefresh {
			continue;
		}
		if let UtxoRecord::Absent {
			first_absent_height,
			last_refresh_attempt_at,
			meta,
			..
		} = obs.next
		{
			if meta.last_checked_height.saturating_sub(first_absent_height)
				>= exclusion_delay_blocks
			{
				due.push((last_refresh_attempt_at, obs.scid, obs.next));
			}
		}
	}

	// `Option<u64>` orders `None` before `Some(_)`, matching `NULLS FIRST`.
	due.sort_by_key(|(last_attempt, scid, _)| (*last_attempt, *scid));

	let mut groups: Vec<TxidRefreshGroup> = Vec::new();
	let mut group_indices: HashMap<u32, usize> = HashMap::new();

	for (_, scid, record) in due {
		let funding_height = scid_funding_height(scid);
		if let Some(&idx) = group_indices.get(&funding_height) {
			groups[idx].targets.push(TxidRefreshTarget { scid, record });
		} else if groups.len() < max_blocks {
			let idx = groups.len();
			group_indices.insert(funding_height, idx);
			groups.push(TxidRefreshGroup {
				funding_height,
				targets: vec![TxidRefreshTarget { scid, record }],
			});
		}
	}

	groups
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SweepTarget {
	pub scid: u64,
	pub txid: Txid,
	pub vout: u32,
	pub record: UtxoRecord,
}

/// Orders due rows as `Unchecked`, then `Absent`, then TTL-expired `Unspent`/`Excluded`, in batches of up to 15.
pub fn plan_sweep_batches(
	records: &[(u64, UtxoRecord)],
	preflight_tip_hash: [u8; 32],
	now_secs: u64,
	recheck_secs: u64,
) -> Vec<Vec<SweepTarget>> {
	let mut unchecked: Vec<SweepTarget> = Vec::new();
	let mut absent: Vec<(u64, SweepTarget)> = Vec::new();
	let mut recheck: Vec<(u64, SweepTarget)> = Vec::new();

	for &(scid, record) in records {
		let vout = scid_vout(scid);
		match record {
			UtxoRecord::NeedsBackfill { .. } => {}
			UtxoRecord::Unchecked { txid } => {
				unchecked.push(SweepTarget { scid, txid, vout, record });
			}
			UtxoRecord::Absent { txid, meta, .. } => {
				if meta.last_checked_tip_hash != preflight_tip_hash {
					absent.push((
						meta.last_checked_at,
						SweepTarget { scid, txid, vout, record },
					));
				}
			}
			UtxoRecord::Unspent { txid, meta } | UtxoRecord::Excluded { txid, meta, .. } => {
				if meta.last_checked_tip_hash != preflight_tip_hash
					&& now_secs.saturating_sub(meta.last_checked_at) >= recheck_secs
				{
					recheck.push((
						meta.last_checked_at,
						SweepTarget { scid, txid, vout, record },
					));
				}
			}
		}
	}

	unchecked.sort_by_key(|t| t.scid);
	absent.sort_by_key(|(last_checked_at, t)| (*last_checked_at, t.scid));
	recheck.sort_by_key(|(last_checked_at, t)| (*last_checked_at, t.scid));

	let ordered: Vec<SweepTarget> = unchecked
		.into_iter()
		.chain(absent.into_iter().map(|(_, t)| t))
		.chain(recheck.into_iter().map(|(_, t)| t))
		.collect();

	ordered.chunks(MAX_GETUTXOS_OUTPOINTS).map(|chunk| chunk.to_vec()).collect()
}

pub fn remaining_budget(elapsed: Duration, budget: Duration) -> Option<Duration> {
	budget.checked_sub(elapsed).filter(|d| !d.is_zero())
}

#[cfg(test)]
mod tests {
	use super::*;
	use bitcoin::hashes::Hash;
	use bitcoin::{Amount, ScriptBuf};
	use std::os::unix::ffi::OsStringExt;

	fn lookup_map<'a>(pairs: &[(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> {
		let map: HashMap<String, String> =
			pairs.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect();
		move |var| map.get(var).cloned()
	}

	fn make_scid(height: u32, tx_index: u32, vout: u32) -> u64 {
		(u64::from(height) << 40) | (u64::from(tx_index) << 16) | u64::from(vout)
	}

	fn make_txid(seed: u8) -> Txid {
		Txid::from_byte_array([seed; 32])
	}

	fn make_tip(seed: u8) -> [u8; 32] {
		[seed; 32]
	}

	fn make_meta(at: u64, height: u32, tip_seed: u8) -> CheckedMeta {
		CheckedMeta {
			last_checked_at: at,
			last_checked_height: height,
			last_checked_tip_hash: make_tip(tip_seed),
		}
	}

	fn encode_txout(sats: u64, script_bytes: &[u8]) -> Vec<u8> {
		let mut out = Vec::new();
		out.extend_from_slice(&sats.to_le_bytes());
		encode_varint(&mut out, script_bytes.len() as u64);
		out.extend_from_slice(script_bytes);
		out
	}

	fn encode_varint(buf: &mut Vec<u8>, value: u64) {
		if value < 0xfd {
			buf.push(value as u8);
		} else if value <= 0xffff {
			buf.push(0xfd);
			buf.extend_from_slice(&(value as u16).to_le_bytes());
		} else if value <= 0xffff_ffff {
			buf.push(0xfe);
			buf.extend_from_slice(&(value as u32).to_le_bytes());
		} else {
			buf.push(0xff);
			buf.extend_from_slice(&value.to_le_bytes());
		}
	}

	fn encode_getutxos_response(
		height: i32,
		tip_hash: [u8; 32],
		bitmap_bytes: &[u8],
		coins: &[(u32, u32, u64, Vec<u8>)],
	) -> Vec<u8> {
		let mut buf = Vec::new();
		buf.extend_from_slice(&height.to_le_bytes());
		buf.extend_from_slice(&tip_hash);
		encode_varint(&mut buf, bitmap_bytes.len() as u64);
		buf.extend_from_slice(bitmap_bytes);
		encode_varint(&mut buf, coins.len() as u64);
		for (ver, coin_height, sats, script) in coins {
			buf.extend_from_slice(&ver.to_le_bytes());
			buf.extend_from_slice(&coin_height.to_le_bytes());
			buf.extend_from_slice(&encode_txout(*sats, script));
		}
		buf
	}

	fn p2wsh_script(fill: u8) -> Vec<u8> {
		let mut script = vec![0x00, 0x20];
		script.extend_from_slice(&[fill; 32]);
		script
	}

	#[test]
	fn config_defaults_and_valid_overrides() {
		let default_cfg = UtxoCheckConfig::from_lookup(lookup_map(&[])).unwrap();
		assert_eq!(default_cfg, UtxoCheckConfig::default());
		assert!(!default_cfg.enabled);
		assert_eq!(default_cfg.recheck_secs, 21_600);
		assert_eq!(default_cfg.exclusion_delay_blocks, 72);
		assert_eq!(default_cfg.max_new_absent_pct, 5);

		let override_cfg = UtxoCheckConfig::from_lookup(lookup_map(&[
			(ENV_CHECK_UTXO_SPENTNESS, "1"),
			(ENV_UTXO_RECHECK_SECS, "0"),
			(ENV_UTXO_EXCLUSION_DELAY_BLOCKS, "1"),
			(ENV_UTXO_MAX_NEW_ABSENT_PCT, "100"),
		]))
		.unwrap();
		assert!(override_cfg.enabled);
		assert_eq!(override_cfg.recheck_secs, 0);
		assert_eq!(override_cfg.exclusion_delay_blocks, 1);
		assert_eq!(override_cfg.max_new_absent_pct, 100);
	}

	#[test]
	fn config_rejects_invalid_values() {
		let zero_delay = UtxoCheckConfig::from_lookup(lookup_map(&[(
			ENV_UTXO_EXCLUSION_DELAY_BLOCKS,
			"0",
		)]))
		.unwrap_err();
		assert_eq!(zero_delay, UtxoCheckConfigError::ExclusionDelayBlocksZero);

		for bad_pct in ["0", "101"] {
			let err = UtxoCheckConfig::from_lookup(lookup_map(&[(
				ENV_UTXO_MAX_NEW_ABSENT_PCT,
				bad_pct,
			)]))
			.unwrap_err();
			assert_eq!(
				err,
				UtxoCheckConfigError::MaxNewAbsentPctOutOfRange {
					value: bad_pct.parse().unwrap(),
					min: 1,
					max: 100,
				}
			);
		}

		for bad_bool in ["yes", "no", "2", ""] {
			let err = UtxoCheckConfig::from_lookup(lookup_map(&[(
				ENV_CHECK_UTXO_SPENTNESS,
				bad_bool,
			)]))
			.unwrap_err();
			assert_eq!(
				err,
				UtxoCheckConfigError::InvalidBool {
					var: ENV_CHECK_UTXO_SPENTNESS,
					value: bad_bool.to_string(),
				}
			);
		}

		let bad_int =
			UtxoCheckConfig::from_lookup(lookup_map(&[(ENV_UTXO_RECHECK_SECS, "nope")]))
				.unwrap_err();
		assert!(matches!(
			bad_int,
			UtxoCheckConfigError::InvalidInteger {
				var: ENV_UTXO_RECHECK_SECS,
				value,
				..
			} if value == "nope"
		));

		let raw = OsString::from_vec(vec![0xff]);
		let bad_utf8 = map_env_var(
			ENV_UTXO_MAX_NEW_ABSENT_PCT,
			Err(env::VarError::NotUnicode(raw.clone())),
		)
		.unwrap_err();
		assert_eq!(
			bad_utf8,
			UtxoCheckConfigError::NonUtf8EnvVar {
				var: ENV_UTXO_MAX_NEW_ABSENT_PCT,
				value: raw,
			}
		);
	}

	#[test]
	fn scid_helpers_and_display_hash_reversal() {
		let scid = make_scid(880_123, 456, 7);
		assert_eq!(scid_funding_height(scid), 880_123);
		assert_eq!(scid_tx_index(scid), 456);
		assert_eq!(scid_vout(scid), 7);

		let display_hex = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
		let internal = decode_display_order_hash_hex(display_hex).unwrap();
		assert_eq!(internal[0], 0x6f);
		assert_eq!(internal[31], 0x00);
		assert_eq!(internal[26], 0x19);

		let bad = decode_display_order_hash_hex("abcd").unwrap_err();
		assert_eq!(bad.value, "abcd");
	}

	#[test]
	fn decode_getutxos_bin_vectors() {
		let tip = make_tip(0xab);
		let s1 = p2wsh_script(0x11);
		let single_unspent = encode_getutxos_response(850_000, tip, &[0x01], &[(0, 800_000, 100_000, s1.clone())]);
		let decoded = decode_getutxos_bin(&single_unspent, 1).unwrap();
		assert_eq!(decoded.chain_height, 850_000);
		assert_eq!(decoded.chain_tip_hash, tip);
		assert_eq!(decoded.bitmap, vec![true]);
		assert_eq!(decoded.coins.len(), 1);
		assert_eq!(decoded.coins[0].tx_ver_dummy, 0);
		assert_eq!(decoded.coins[0].height, 800_000);
		assert_eq!(decoded.coins[0].tx_out.value, Amount::from_sat(100_000));
		assert_eq!(decoded.coins[0].tx_out.script_pubkey, ScriptBuf::from_bytes(s1.clone()));

		// Bits 0, 3, 7, 8, 9 set across two LSB-first bitmap bytes for 10 outpoints.
		let mixed_coins: Vec<_> =
			(0..5).map(|i| (0, 700_000 + i, 50_000 + u64::from(i), p2wsh_script(i as u8))).collect();
		let mixed = encode_getutxos_response(850_001, tip, &[0b1000_1001, 0b0000_0011], &mixed_coins);
		let decoded_mixed = decode_getutxos_bin(&mixed, 10).unwrap();
		assert_eq!(
			decoded_mixed.bitmap,
			vec![true, false, false, true, false, false, false, true, true, true]
		);
		assert_eq!(decoded_mixed.coins.len(), 5);

		let all_spent = encode_getutxos_response(850_002, tip, &[0x00, 0x00], &[]);
		let decoded_spent = decode_getutxos_bin(&all_spent, 15).unwrap();
		assert_eq!(decoded_spent.bitmap, vec![false; 15]);
		assert!(decoded_spent.coins.is_empty());

		assert_eq!(
			decode_getutxos_bin(&all_spent, 0).unwrap_err(),
			GetUtxosDecodeError::InvalidExpectedCount { count: 0 }
		);
		assert_eq!(
			decode_getutxos_bin(&all_spent, 16).unwrap_err(),
			GetUtxosDecodeError::InvalidExpectedCount { count: 16 }
		);

		let neg_height = encode_getutxos_response(-1, tip, &[0x00], &[]);
		assert_eq!(
			decode_getutxos_bin(&neg_height, 1).unwrap_err(),
			GetUtxosDecodeError::NegativeChainHeight { value: -1 }
		);

		let bad_bitmap_len = encode_getutxos_response(100, tip, &[0x00, 0x00], &[]);
		assert_eq!(
			decode_getutxos_bin(&bad_bitmap_len, 1).unwrap_err(),
			GetUtxosDecodeError::InvalidBitmapLength { expected: 1, actual: 2 }
		);

		let padding_set = encode_getutxos_response(100, tip, &[0b0000_0010], &[]);
		assert_eq!(
			decode_getutxos_bin(&padding_set, 1).unwrap_err(),
			GetUtxosDecodeError::PaddingBitSet { byte_index: 0, value: 0b0000_0010 }
		);

		let count_mismatch = encode_getutxos_response(100, tip, &[0x01], &[]);
		assert_eq!(
			decode_getutxos_bin(&count_mismatch, 1).unwrap_err(),
			GetUtxosDecodeError::UtxoCountMismatch { expected: 1, actual: 0 }
		);

		let truncated = &single_unspent[..single_unspent.len() - 3];
		assert!(matches!(
			decode_getutxos_bin(truncated, 1).unwrap_err(),
			GetUtxosDecodeError::InvalidTxOut { index: 0, .. }
		));
		assert_eq!(
			decode_getutxos_bin(&single_unspent[..10], 1).unwrap_err(),
			GetUtxosDecodeError::Truncated { field: "chain_tip_hash" }
		);

		let mut trailing = single_unspent.clone();
		trailing.push(0x99);
		assert_eq!(
			decode_getutxos_bin(&trailing, 1).unwrap_err(),
			GetUtxosDecodeError::TrailingBytes { remaining: 1 }
		);

		let mut non_canonical_varint = Vec::new();
		non_canonical_varint.extend_from_slice(&100i32.to_le_bytes());
		non_canonical_varint.extend_from_slice(&tip);
		non_canonical_varint.extend_from_slice(&[0xfd, 0x01, 0x00, 0x00, 0x00]);
		assert!(matches!(
			decode_getutxos_bin(&non_canonical_varint, 1).unwrap_err(),
			GetUtxosDecodeError::InvalidVarInt { field: "bitmap_len", .. }
		));
	}

	#[test]
	fn state_transitions_and_refresh_rules() {
		let scid = make_scid(500, 1, 0);
		let txid = make_txid(1);
		let new_txid = make_txid(2);

		let behind = apply_utxo_observation(
			scid,
			UtxoRecord::Unchecked { txid },
			false,
			499,
			make_tip(1),
			100,
		)
		.unwrap();
		assert_eq!(behind, ObservationResult::SkippedBehindTip);

		let invalid = apply_utxo_observation(
			scid,
			UtxoRecord::NeedsBackfill { attempts: 1, retry_after_secs: 3600 },
			true,
			600,
			make_tip(1),
			100,
		)
		.unwrap_err();
		assert_eq!(invalid, InvalidObservationState { scid, status: 0 });

		let absent_res = apply_utxo_observation(
			scid,
			UtxoRecord::Unchecked { txid },
			false,
			510,
			make_tip(1),
			100,
		)
		.unwrap();
		let absent = match absent_res {
			ObservationResult::Applied { kind: ObservationKind::UncheckedToAbsent, next } => next,
			other => panic!("expected UncheckedToAbsent, got {:?}", other),
		};
		assert!(is_pruning_eligible(&absent));

		// Failed refresh sets last_refresh_attempt_at and keeps row eligible.
		let failed_refresh = apply_txid_refresh(absent, None, 150).unwrap();
		assert!(is_pruning_eligible(&failed_refresh));
		assert!(matches!(
			failed_refresh,
			UtxoRecord::Absent { last_refresh_attempt_at: Some(150), .. }
		));

		// Subsequent Absent observation clamps first_absent_height on rollback and keeps last_refresh_attempt_at.
		let rolled_back =
			apply_utxo_observation(scid, failed_refresh, false, 505, make_tip(2), 200).unwrap();
		let rolled_absent = match rolled_back {
			ObservationResult::Applied { kind: ObservationKind::AbsentRefresh, next } => next,
			other => panic!("expected AbsentRefresh, got {:?}", other),
		};
		assert_eq!(
			rolled_absent,
			UtxoRecord::Absent {
				txid,
				first_absent_height: 505,
				last_refresh_attempt_at: Some(150),
				meta: make_meta(200, 505, 2),
			}
		);

		// Matching refresh promotes to Excluded; mismatched refresh resets to Unchecked.
		let excluded = apply_txid_refresh(rolled_absent, Some(txid), 250).unwrap();
		assert!(!is_pruning_eligible(&excluded));
		assert!(matches!(excluded, UtxoRecord::Excluded { first_absent_height: 505, .. }));

		let reset = apply_txid_refresh(rolled_absent, Some(new_txid), 250).unwrap();
		assert_eq!(reset, UtxoRecord::Unchecked { txid: new_txid });
		assert!(is_pruning_eligible(&reset));

		// Excluded rollback clamps first_absent_height; Unspent recovers from Excluded.
		let excl_clamped =
			apply_utxo_observation(scid, excluded, false, 502, make_tip(3), 300).unwrap();
		assert!(matches!(
			excl_clamped,
			ObservationResult::Applied {
				kind: ObservationKind::ExcludedRefresh,
				next: UtxoRecord::Excluded { first_absent_height: 502, .. }
			}
		));
		let recovered =
			apply_utxo_observation(scid, excluded, true, 590, make_tip(4), 400).unwrap();
		assert_eq!(
			recovered,
			ObservationResult::Applied {
				kind: ObservationKind::ExcludedToUnspent,
				next: UtxoRecord::Unspent { txid, meta: make_meta(400, 590, 4) },
			}
		);

		assert_eq!(
			apply_txid_refresh(UtxoRecord::Unchecked { txid }, Some(txid), 10).unwrap_err(),
			InvalidRefreshState { status: 1 }
		);

		assert_eq!(backfill_retry_delay_secs(0), 3_600);
		assert_eq!(backfill_retry_delay_secs(1), 3_600);
		assert_eq!(backfill_retry_delay_secs(2), 21_600);
		assert_eq!(backfill_retry_delay_secs(3), 86_400);
		assert_eq!(backfill_retry_delay_secs(4), 604_800);
		assert_eq!(backfill_retry_delay_secs(99), 604_800);
	}

	fn propose(
		scid: u64,
		current: UtxoRecord,
		is_unspent: bool,
		height: u32,
		tip_seed: u8,
		at: u64,
	) -> ProposedObservation {
		let (kind, next) = match apply_utxo_observation(
			scid,
			current,
			is_unspent,
			height,
			make_tip(tip_seed),
			at,
		)
		.unwrap()
		{
			ObservationResult::Applied { kind, next } => (kind, next),
			other => panic!("expected Applied observation for scid {}, got {:?}", scid, other),
		};
		ProposedObservation { scid, kind, next }
	}

	#[test]
	fn mass_spend_breaker_three_cycle_trip_hold_release() {
		let mut cycle1 = Vec::new();
		// 12 Unchecked -> Absent, 10 Unchecked -> Unspent, 2 Unspent -> Unspent, plus non-eligible rows.
		for i in 1..=12u32 {
			cycle1.push(propose(make_scid(100, i, 0), UtxoRecord::Unchecked { txid: make_txid(i as u8) }, false, 200, 2, 1000));
		}
		for i in 13..=22u32 {
			cycle1.push(propose(make_scid(100, i, 0), UtxoRecord::Unchecked { txid: make_txid(i as u8) }, true, 200, 2, 1000));
		}
		for i in 23..=24u32 {
			let prev = UtxoRecord::Unspent { txid: make_txid(i as u8), meta: make_meta(100, 150, 1) };
			cycle1.push(propose(make_scid(100, i, 0), prev, true, 200, 2, 1000));
		}
		let absent_scid = make_scid(100, 30, 0);
		let absent_prev = UtxoRecord::Absent {
			txid: make_txid(30),
			first_absent_height: 120,
			last_refresh_attempt_at: None,
			meta: make_meta(100, 150, 1),
		};
		cycle1.push(propose(absent_scid, absent_prev, false, 110, 2, 1000));
		let excl_scid = make_scid(100, 31, 0);
		let excl_prev = UtxoRecord::Excluded {
			txid: make_txid(31),
			first_absent_height: 100,
			meta: make_meta(100, 180, 1),
		};
		cycle1.push(propose(excl_scid, excl_prev, false, 110, 2, 1000));

		// Cycle 1 trip: checked_eligible_count = 24 (excludes AbsentRefresh and ExcludedRefresh), new_absent = 12 (50%).
		let d1 = evaluate_mass_spend_breaker(&cycle1, 5);
		assert_eq!(d1, BreakerDecision { tripped: true, checked_eligible_count: 24, new_absent_count: 12 });
		let persisted1 = select_observations_to_persist(&cycle1, d1);
		assert_eq!(persisted1.len(), 10);
		assert!(persisted1.iter().all(|(scid, rec)| {
			scid_tx_index(*scid) >= 13
				&& scid_tx_index(*scid) <= 22
				&& matches!(rec, UtxoRecord::Unspent { .. })
		}));

		// Cycle 2 hold: same 12 Unchecked rows still report absent alongside 100 Unspent refreshes.
		let mut cycle2 = Vec::new();
		for i in 1..=12u32 {
			cycle2.push(propose(make_scid(100, i, 0), UtxoRecord::Unchecked { txid: make_txid(i as u8) }, false, 201, 3, 2000));
		}
		for i in 13..=112u32 {
			let prev = UtxoRecord::Unspent { txid: make_txid(i as u8), meta: make_meta(1000, 200, 2) };
			cycle2.push(propose(make_scid(100, i, 0), prev, true, 201, 3, 2000));
		}
		let d2 = evaluate_mass_spend_breaker(&cycle2, 5);
		assert_eq!(d2, BreakerDecision { tripped: true, checked_eligible_count: 112, new_absent_count: 12 });
		assert!(select_observations_to_persist(&cycle2, d2).is_empty());

		// Cycle 3 release: healthy response drops new_absent below MASS_SPEND_BREAKER_MIN.
		let mut cycle3 = Vec::new();
		for i in 1..=12u32 {
			cycle3.push(propose(make_scid(100, i, 0), UtxoRecord::Unchecked { txid: make_txid(i as u8) }, true, 202, 4, 3000));
		}
		let d3 = evaluate_mass_spend_breaker(&cycle3, 5);
		assert_eq!(d3, BreakerDecision { tripped: false, checked_eligible_count: 12, new_absent_count: 0 });
		assert_eq!(select_observations_to_persist(&cycle3, d3).len(), 12);

		// Strict threshold boundary: 10 absent never trips; 11 / 220 (exact 5%) never trips; 11 / 219 trips.
		let mut ten_absent = Vec::new();
		for i in 1..=10u32 {
			ten_absent.push(propose(make_scid(100, i, 0), UtxoRecord::Unchecked { txid: make_txid(i as u8) }, false, 200, 1, 1));
		}
		assert!(!evaluate_mass_spend_breaker(&ten_absent, 1).tripped);

		let mut exact_five_pct = Vec::new();
		for i in 1..=11u32 {
			exact_five_pct.push(propose(make_scid(100, i, 0), UtxoRecord::Unchecked { txid: make_txid(i as u8) }, false, 200, 1, 1));
		}
		for i in 12..=220u32 {
			exact_five_pct.push(propose(make_scid(100, i, 0), UtxoRecord::Unchecked { txid: make_txid(i as u8) }, true, 200, 1, 1));
		}
		assert!(!evaluate_mass_spend_breaker(&exact_five_pct, 5).tripped);
		exact_five_pct.pop();
		assert!(evaluate_mass_spend_breaker(&exact_five_pct, 5).tripped);
	}

	#[test]
	fn mass_spend_breaker_operator_override_to_excluded() {
		let wave: Vec<ProposedObservation> = (1..=12u32)
			.map(|i| {
				propose(
					make_scid(100, i, 0),
					UtxoRecord::Unchecked { txid: make_txid(i as u8) },
					false,
					200,
					2,
					1000,
				)
			})
			.collect();

		let held = evaluate_mass_spend_breaker(&wave, 5);
		assert!(held.tripped);
		assert!(select_observations_to_persist(&wave, held).is_empty());

		let overridden = evaluate_mass_spend_breaker(&wave, 100);
		assert!(!overridden.tripped);
		let absent_rows = select_observations_to_persist(&wave, overridden);
		assert_eq!(absent_rows.len(), 12);

		let matured: Vec<ProposedObservation> = absent_rows
			.into_iter()
			.map(|(scid, rec)| propose(scid, rec, false, 272, 3, 2000))
			.collect();
		let refresh_groups = plan_txid_refreshes(&matured, 72, 50);
		assert_eq!(refresh_groups.len(), 1);
		assert_eq!(refresh_groups[0].targets.len(), 12);

		for target in &refresh_groups[0].targets {
			let txid = target.record.txid().unwrap();
			let excluded = apply_txid_refresh(target.record, Some(txid), 2001).unwrap();
			assert!(!is_pruning_eligible(&excluded));
		}
	}

	#[test]
	fn txid_refresh_rotation_survives_sweep_last_checked_at_updates() {
		let scid_a = make_scid(100, 1, 0);
		let scid_b = make_scid(101, 1, 0);
		let scid_c = make_scid(102, 1, 0);
		let scid_c_same_height = make_scid(102, 2, 0);

		let mut state: HashMap<u64, UtxoRecord> = [scid_a, scid_b, scid_c, scid_c_same_height]
			.into_iter()
			.enumerate()
			.map(|(idx, scid)| {
				(
					scid,
					UtxoRecord::Absent {
						txid: make_txid(idx as u8 + 1),
						first_absent_height: 110,
						last_refresh_attempt_at: None,
						meta: make_meta(1000, 182, 1),
					},
				)
			})
			.collect();

		// Cycle 1: sweep updates last_checked_at to 2000; refresh picks heights 100 and 101 and both fail.
		let cycle1_obs: Vec<ProposedObservation> = state
			.iter()
			.map(|(&scid, &rec)| propose(scid, rec, false, 183, 2, 2000))
			.collect();
		for obs in &cycle1_obs {
			state.insert(obs.scid, obs.next);
		}
		let g1 = plan_txid_refreshes(&cycle1_obs, 72, 2);
		assert_eq!(
			g1.iter().map(|g| g.funding_height).collect::<Vec<_>>(),
			vec![100, 101]
		);
		for group in g1 {
			for target in group.targets {
				let failed = apply_txid_refresh(target.record, None, 2015).unwrap();
				state.insert(target.scid, failed);
			}
		}

		// Cycle 2: sweep overwrites last_checked_at to 3000; planner still rotates to height 102 first.
		let cycle2_obs: Vec<ProposedObservation> = state
			.iter()
			.map(|(&scid, &rec)| propose(scid, rec, false, 184, 3, 3000))
			.collect();
		let g2 = plan_txid_refreshes(&cycle2_obs, 72, 2);
		assert_eq!(
			g2.iter().map(|g| g.funding_height).collect::<Vec<_>>(),
			vec![102, 100]
		);
		assert_eq!(
			g2[0].targets.iter().map(|t| t.scid).collect::<Vec<_>>(),
			vec![scid_c, scid_c_same_height]
		);
		assert_eq!(g2[1].targets.iter().map(|t| t.scid).collect::<Vec<_>>(), vec![scid_a]);
	}

	#[test]
	fn sweep_batch_planner_priority_chunking_and_budget() {
		let tip = make_tip(9);
		let now = 50_000;
		let recheck_secs = 21_600;
		let mut records = Vec::new();

		records.push((make_scid(1, 1, 0), UtxoRecord::NeedsBackfill { attempts: 0, retry_after_secs: 0 }));
		records.push((
			make_scid(1, 2, 0),
			UtxoRecord::Absent {
				txid: make_txid(2),
				first_absent_height: 10,
				last_refresh_attempt_at: None,
				meta: CheckedMeta { last_checked_at: 49_000, last_checked_height: 20, last_checked_tip_hash: tip },
			},
		));
		records.push((
			make_scid(1, 3, 0),
			UtxoRecord::Unspent { txid: make_txid(3), meta: make_meta(now - 100, 20, 1) },
		));

		let unspent_new = make_scid(2, 1, 0);
		let unspent_old = make_scid(2, 2, 0);
		let excluded_mid = make_scid(2, 3, 0);
		let absent_old = make_scid(3, 1, 0);
		let absent_new = make_scid(3, 2, 0);
		records.push((unspent_new, UtxoRecord::Unspent { txid: make_txid(10), meta: make_meta(10_000, 20, 1) }));
		records.push((unspent_old, UtxoRecord::Unspent { txid: make_txid(11), meta: make_meta(1_000, 20, 1) }));
		records.push((
			excluded_mid,
			UtxoRecord::Excluded { txid: make_txid(12), first_absent_height: 1, meta: make_meta(5_000, 20, 1) },
		));
		records.push((
			absent_old,
			UtxoRecord::Absent {
				txid: make_txid(13),
				first_absent_height: 5,
				last_refresh_attempt_at: None,
				meta: make_meta(40_000, 20, 1),
			},
		));
		records.push((
			absent_new,
			UtxoRecord::Absent {
				txid: make_txid(14),
				first_absent_height: 5,
				last_refresh_attempt_at: None,
				meta: make_meta(45_000, 20, 1),
			},
		));

		// 12 Unchecked rows force batch splitting at 15 (12 + 2 Absent + 1 Unspent = 15, then 2 remaining).
		let mut unchecked_scids = Vec::new();
		for i in 1..=12u32 {
			let scid = make_scid(4, i, 0);
			unchecked_scids.push(scid);
			records.push((scid, UtxoRecord::Unchecked { txid: make_txid(50 + i as u8) }));
		}

		let batches = plan_sweep_batches(&records, tip, now, recheck_secs);
		assert_eq!(batches.len(), 2);
		assert_eq!(batches[0].len(), 15);
		assert_eq!(batches[1].len(), 2);

		let flat: Vec<u64> = batches.into_iter().flatten().map(|t| t.scid).collect();
		let mut expected = unchecked_scids;
		expected.extend([absent_old, absent_new, unspent_old, excluded_mid, unspent_new]);
		assert_eq!(flat, expected);

		assert_eq!(remaining_budget(Duration::from_secs(10), Duration::from_secs(60)), Some(Duration::from_secs(50)));
		assert_eq!(remaining_budget(Duration::from_secs(60), Duration::from_secs(60)), None);
		assert_eq!(remaining_budget(Duration::from_secs(61), Duration::from_secs(60)), None);
	}
}
