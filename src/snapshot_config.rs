use std::env;
use std::ffi::OsString;
use std::fmt;
use std::num::ParseIntError;

pub const ENV_SNAPSHOT_INTERVAL: &str = "RAPID_GOSSIP_SYNC_SERVER_SNAPSHOT_INTERVAL";
pub const ENV_SYMLINK_GRANULARITY_INTERVAL: &str =
	"RAPID_GOSSIP_SYNC_SERVER_SYMLINK_GRANULARITY_INTERVAL";
pub const ENV_ENABLE_V1: &str = "RAPID_GOSSIP_SYNC_SERVER_ENABLE_V1";
pub const ENV_BOUND_SYMLINKS_TO_SCOPE: &str =
	"RAPID_GOSSIP_SYNC_SERVER_BOUND_SYMLINKS_TO_SCOPE";

pub const DEFAULT_SNAPSHOT_INTERVAL: u32 = 3600 * 3;
pub const DEFAULT_SYMLINK_GRANULARITY_INTERVAL: u32 = 3600 * 3;
pub const MIN_SYMLINK_GRANULARITY_INTERVAL: u32 = 3600;
pub const DEFAULT_ENABLE_V1: bool = true;
pub const DEFAULT_BOUND_SYMLINKS_TO_SCOPE: bool = false;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapshotConfigError {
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
	SnapshotIntervalZero,
	SymlinkGranularityTooSmall {
		value: u32,
		min: u32,
	},
	SnapshotIntervalNotMultipleOfGranularity {
		snapshot_interval: u32,
		symlink_granularity_interval: u32,
	},
}

impl fmt::Display for SnapshotConfigError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			SnapshotConfigError::NonUtf8EnvVar { var, value } => {
				write!(f, "{} must be valid UTF-8 (got {:?})", var, value)
			}
			SnapshotConfigError::InvalidInteger { var, value, source } => {
				write!(f, "{} has invalid integer value {:?}: {}", var, value, source)
			}
			SnapshotConfigError::InvalidBool { var, value } => {
				write!(
					f,
					"{} must be a boolean ('true', 'false', '1', or '0'), got {:?}",
					var, value
				)
			}
			SnapshotConfigError::SnapshotIntervalZero => {
				write!(f, "{} must be positive", ENV_SNAPSHOT_INTERVAL)
			}
			SnapshotConfigError::SymlinkGranularityTooSmall { value, min } => {
				write!(
					f,
					"{} must be at least {} seconds (got {})",
					ENV_SYMLINK_GRANULARITY_INTERVAL, min, value
				)
			}
			SnapshotConfigError::SnapshotIntervalNotMultipleOfGranularity {
				snapshot_interval,
				symlink_granularity_interval,
			} => {
				write!(
					f,
					"{} ({}) must be a multiple of {} ({})",
					ENV_SNAPSHOT_INTERVAL,
					snapshot_interval,
					ENV_SYMLINK_GRANULARITY_INTERVAL,
					symlink_granularity_interval
				)
			}
		}
	}
}

impl std::error::Error for SnapshotConfigError {
	fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
		match self {
			SnapshotConfigError::InvalidInteger { source, .. } => Some(source),
			_ => None,
		}
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotConfig {
	/// Seconds between snapshot generations (`> 0`, multiple of `symlink_granularity_interval`).
	pub snapshot_interval: u32,
	/// Seconds between generated timestamp symlinks (`>= MIN_SYMLINK_GRANULARITY_INTERVAL`).
	pub symlink_granularity_interval: u32,
	/// Emit legacy v1 snapshots and root symlinks alongside v2 outputs.
	pub enable_v1: bool,
	/// Emit timestamp symlinks only through the largest finite scope instead of back to 2022-01-01.
	pub bound_symlinks_to_scope: bool,
}

impl Default for SnapshotConfig {
	fn default() -> Self {
		Self {
			snapshot_interval: DEFAULT_SNAPSHOT_INTERVAL,
			symlink_granularity_interval: DEFAULT_SYMLINK_GRANULARITY_INTERVAL,
			enable_v1: DEFAULT_ENABLE_V1,
			bound_symlinks_to_scope: DEFAULT_BOUND_SYMLINKS_TO_SCOPE,
		}
	}
}

impl SnapshotConfig {
	pub fn validate(&self) -> Result<(), SnapshotConfigError> {
		if self.snapshot_interval == 0 {
			return Err(SnapshotConfigError::SnapshotIntervalZero);
		}
		if self.symlink_granularity_interval < MIN_SYMLINK_GRANULARITY_INTERVAL {
			return Err(SnapshotConfigError::SymlinkGranularityTooSmall {
				value: self.symlink_granularity_interval,
				min: MIN_SYMLINK_GRANULARITY_INTERVAL,
			});
		}
		if self.snapshot_interval % self.symlink_granularity_interval != 0 {
			return Err(SnapshotConfigError::SnapshotIntervalNotMultipleOfGranularity {
				snapshot_interval: self.snapshot_interval,
				symlink_granularity_interval: self.symlink_granularity_interval,
			});
		}
		Ok(())
	}

	pub fn from_env() -> Result<Self, SnapshotConfigError> {
		Self::from_lookup_result(|var| map_env_var(var, env::var(var)))
	}

	#[cfg(test)]
	fn from_lookup<F>(lookup: F) -> Result<Self, SnapshotConfigError>
	where
		F: Fn(&str) -> Option<String>,
	{
		Self::from_lookup_result(|var| Ok(lookup(var)))
	}

	fn from_lookup_result<F>(lookup: F) -> Result<Self, SnapshotConfigError>
	where
		F: Fn(&'static str) -> Result<Option<String>, SnapshotConfigError>,
	{
		let snapshot_interval =
			parse_u32_or_default(&lookup, ENV_SNAPSHOT_INTERVAL, DEFAULT_SNAPSHOT_INTERVAL)?;
		let symlink_granularity_interval = parse_u32_or_default(
			&lookup,
			ENV_SYMLINK_GRANULARITY_INTERVAL,
			DEFAULT_SYMLINK_GRANULARITY_INTERVAL,
		)?;
		let enable_v1 = parse_bool_or_default(&lookup, ENV_ENABLE_V1, DEFAULT_ENABLE_V1)?;
		let bound_symlinks_to_scope = parse_bool_or_default(
			&lookup,
			ENV_BOUND_SYMLINKS_TO_SCOPE,
			DEFAULT_BOUND_SYMLINKS_TO_SCOPE,
		)?;

		let config = Self {
			snapshot_interval,
			symlink_granularity_interval,
			enable_v1,
			bound_symlinks_to_scope,
		};
		config.validate()?;
		Ok(config)
	}
}

fn parse_bool_or_default<F>(
	lookup: &F,
	var: &'static str,
	default: bool,
) -> Result<bool, SnapshotConfigError>
where
	F: Fn(&'static str) -> Result<Option<String>, SnapshotConfigError>,
{
	match lookup(var)? {
		Some(raw) => match raw.to_ascii_lowercase().as_str() {
			"true" | "1" => Ok(true),
			"false" | "0" => Ok(false),
			_ => Err(SnapshotConfigError::InvalidBool { var, value: raw }),
		},
		None => Ok(default),
	}
}

fn parse_u32_or_default<F>(
	lookup: &F,
	var: &'static str,
	default: u32,
) -> Result<u32, SnapshotConfigError>
where
	F: Fn(&'static str) -> Result<Option<String>, SnapshotConfigError>,
{
	match lookup(var)? {
		Some(raw) => raw.parse::<u32>().map_err(|source| SnapshotConfigError::InvalidInteger {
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
) -> Result<Option<String>, SnapshotConfigError> {
	match result {
		Ok(value) => Ok(Some(value)),
		Err(env::VarError::NotPresent) => Ok(None),
		Err(env::VarError::NotUnicode(value)) => {
			Err(SnapshotConfigError::NonUtf8EnvVar { var, value })
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::collections::HashMap;
	use std::os::unix::ffi::OsStringExt;

	fn lookup_map<'a>(pairs: &[(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> {
		let map: HashMap<String, String> =
			pairs.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect();
		move |var| map.get(var).cloned()
	}

	#[test]
	fn defaults_match_upstream() {
		let cfg = SnapshotConfig::from_lookup(lookup_map(&[])).unwrap();
		assert_eq!(cfg, SnapshotConfig::default());
		assert_eq!(cfg.snapshot_interval, 10_800);
		assert_eq!(cfg.symlink_granularity_interval, 10_800);
		assert!(cfg.enable_v1);
		assert!(!cfg.bound_symlinks_to_scope);
	}

	#[test]
	fn parses_enable_v1_and_bound_symlinks_booleans() {
		for truthy in ["true", "TRUE", "True", "1"] {
			let cfg = SnapshotConfig::from_lookup(lookup_map(&[
				(ENV_ENABLE_V1, truthy),
				(ENV_BOUND_SYMLINKS_TO_SCOPE, truthy),
			]))
			.unwrap();
			assert!(cfg.enable_v1);
			assert!(cfg.bound_symlinks_to_scope);
		}
		for falsy in ["false", "FALSE", "False", "0"] {
			let cfg = SnapshotConfig::from_lookup(lookup_map(&[
				(ENV_ENABLE_V1, falsy),
				(ENV_BOUND_SYMLINKS_TO_SCOPE, falsy),
			]))
			.unwrap();
			assert!(!cfg.enable_v1);
			assert!(!cfg.bound_symlinks_to_scope);
		}
		for invalid in ["yes", "no", "2", ""] {
			let err_v1 = SnapshotConfig::from_lookup(lookup_map(&[(ENV_ENABLE_V1, invalid)]))
				.unwrap_err();
			assert_eq!(
				err_v1,
				SnapshotConfigError::InvalidBool {
					var: ENV_ENABLE_V1,
					value: invalid.to_string(),
				}
			);
			let err_bound =
				SnapshotConfig::from_lookup(lookup_map(&[(ENV_BOUND_SYMLINKS_TO_SCOPE, invalid)]))
					.unwrap_err();
			assert_eq!(
				err_bound,
				SnapshotConfigError::InvalidBool {
					var: ENV_BOUND_SYMLINKS_TO_SCOPE,
					value: invalid.to_string(),
				}
			);
		}
	}

	#[test]
	fn accepts_hourly_and_multi_day_aligned_intervals() {
		let hourly = SnapshotConfig::from_lookup(lookup_map(&[
			(ENV_SNAPSHOT_INTERVAL, "3600"),
			(ENV_SYMLINK_GRANULARITY_INTERVAL, "3600"),
		]))
		.unwrap();
		assert_eq!(hourly.snapshot_interval, 3_600);
		assert_eq!(hourly.symlink_granularity_interval, 3_600);

		let three_hourly_with_hourly_gran = SnapshotConfig::from_lookup(lookup_map(&[
			(ENV_SNAPSHOT_INTERVAL, "10800"),
			(ENV_SYMLINK_GRANULARITY_INTERVAL, "3600"),
		]))
		.unwrap();
		assert_eq!(three_hourly_with_hourly_gran.snapshot_interval, 10_800);
		assert_eq!(three_hourly_with_hourly_gran.symlink_granularity_interval, 3_600);

		let two_day =
			SnapshotConfig::from_lookup(lookup_map(&[(ENV_SNAPSHOT_INTERVAL, "172800")])).unwrap();
		assert_eq!(two_day.snapshot_interval, 172_800);
		assert_eq!(two_day.symlink_granularity_interval, 10_800);
	}

	#[test]
	fn rejects_hourly_interval_without_matching_granularity() {
		let err = SnapshotConfig::from_lookup(lookup_map(&[(ENV_SNAPSHOT_INTERVAL, "3600")]))
			.unwrap_err();
		assert_eq!(
			err,
			SnapshotConfigError::SnapshotIntervalNotMultipleOfGranularity {
				snapshot_interval: 3_600,
				symlink_granularity_interval: 10_800,
			}
		);
		let msg = err.to_string();
		assert!(msg.contains(ENV_SNAPSHOT_INTERVAL));
		assert!(msg.contains(ENV_SYMLINK_GRANULARITY_INTERVAL));
	}

	#[test]
	fn rejects_non_multiple_zero_and_small_granularity() {
		let non_multiple = SnapshotConfig::from_lookup(lookup_map(&[
			(ENV_SNAPSHOT_INTERVAL, "5400"),
			(ENV_SYMLINK_GRANULARITY_INTERVAL, "3600"),
		]))
		.unwrap_err();
		assert_eq!(
			non_multiple,
			SnapshotConfigError::SnapshotIntervalNotMultipleOfGranularity {
				snapshot_interval: 5_400,
				symlink_granularity_interval: 3_600,
			}
		);

		let zero =
			SnapshotConfig::from_lookup(lookup_map(&[(ENV_SNAPSHOT_INTERVAL, "0")])).unwrap_err();
		assert_eq!(zero, SnapshotConfigError::SnapshotIntervalZero);

		let too_small = SnapshotConfig::from_lookup(lookup_map(&[
			(ENV_SNAPSHOT_INTERVAL, "3600"),
			(ENV_SYMLINK_GRANULARITY_INTERVAL, "3599"),
		]))
		.unwrap_err();
		assert_eq!(
			too_small,
			SnapshotConfigError::SymlinkGranularityTooSmall { value: 3_599, min: 3_600 }
		);
	}

	#[test]
	fn rejects_invalid_integer_and_non_utf8() {
		let bad_int = SnapshotConfig::from_lookup(lookup_map(&[(ENV_SNAPSHOT_INTERVAL, "abc")]))
			.unwrap_err();
		assert!(matches!(
			bad_int,
			SnapshotConfigError::InvalidInteger {
				var: ENV_SNAPSHOT_INTERVAL,
				value,
				..
			} if value == "abc"
		));

		let raw = OsString::from_vec(vec![0xff]);
		let bad_utf8 = map_env_var(ENV_SYMLINK_GRANULARITY_INTERVAL, Err(env::VarError::NotUnicode(raw.clone())))
			.unwrap_err();
		assert_eq!(
			bad_utf8,
			SnapshotConfigError::NonUtf8EnvVar {
				var: ENV_SYMLINK_GRANULARITY_INTERVAL,
				value: raw,
			}
		);
	}
}
