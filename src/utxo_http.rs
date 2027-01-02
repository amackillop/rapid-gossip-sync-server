#![allow(dead_code)]

use std::env;
use std::fmt;
use std::io;
use std::time::Duration;

use bitcoin::blockdata::block::Block;
use bitcoin::blockdata::constants::ChainHash;
use bitcoin::consensus::Decodable;
use bitcoin::io::Cursor;
use bitcoin::{BlockHash, Network, Txid};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::utxo_check::{
	self, GetUtxosDecodeError, GetUtxosResponse, MAX_GETUTXOS_OUTPOINTS, UTXO_BLOCK_TIMEOUT_SECS,
	UTXO_CHECK_TIMEOUT_SECS,
};

/// Upper bound on an HTTP response body, matching lightning-block-sync's `2 * 4_000_000 + 32_000` (2x Core `MAX_BLOCK_SERIALIZED_SIZE`).
pub(crate) const MAX_BODY_BYTES: usize = 8_032_000;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const BODY_PREVIEW_BYTES: usize = 256;
const READ_CHUNK_BYTES: usize = 16 * 1024;

#[derive(Debug)]
pub(crate) enum UtxoHttpError {
	Connect {
		addr: String,
		source: io::Error,
	},
	Timeout {
		operation: &'static str,
		timeout: Duration,
	},
	UnexpectedEof {
		operation: &'static str,
	},
	Io {
		operation: &'static str,
		source: io::Error,
	},
	HttpStatus {
		operation: &'static str,
		status: u16,
		body_preview: String,
	},
	MalformedResponse {
		operation: &'static str,
		detail: String,
	},
	DecodeGetUtxos(GetUtxosDecodeError),
	WrongChainGenesis {
		expected: [u8; 32],
		actual: [u8; 32],
	},
	InvalidRequest {
		detail: String,
	},
}

impl fmt::Display for UtxoHttpError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			UtxoHttpError::Connect { addr, source } => {
				write!(f, "failed to connect to Bitcoin REST endpoint {}: {}", addr, source)
			}
			UtxoHttpError::Timeout { operation, timeout } => {
				write!(f, "Bitcoin REST {} timed out after {:?}", operation, timeout)
			}
			UtxoHttpError::UnexpectedEof { operation } => {
				write!(f, "unexpected EOF from Bitcoin REST during {}", operation)
			}
			UtxoHttpError::Io { operation, source } => {
				write!(f, "I/O error during Bitcoin REST {}: {}", operation, source)
			}
			UtxoHttpError::HttpStatus { operation, status, body_preview } => {
				if body_preview.is_empty() {
					write!(f, "Bitcoin REST {} returned HTTP {}", operation, status)
				} else {
					write!(
						f,
						"Bitcoin REST {} returned HTTP {}: {}",
						operation, status, body_preview
					)
				}
			}
			UtxoHttpError::MalformedResponse { operation, detail } => {
				write!(f, "malformed Bitcoin REST {} response: {}", operation, detail)
			}
			UtxoHttpError::DecodeGetUtxos(err) => {
				write!(f, "failed to decode getutxos binary response: {}", err)
			}
			UtxoHttpError::WrongChainGenesis { expected, actual } => {
				write!(
					f,
					"Bitcoin REST genesis hash mismatch: expected {:02x?}, got {:02x?}",
					expected, actual
				)
			}
			UtxoHttpError::InvalidRequest { detail } => {
				write!(f, "invalid Bitcoin REST request: {}", detail)
			}
		}
	}
}

impl std::error::Error for UtxoHttpError {
	fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
		match self {
			UtxoHttpError::Connect { source, .. } | UtxoHttpError::Io { source, .. } => {
				Some(source)
			}
			UtxoHttpError::DecodeGetUtxos(err) => Some(err),
			_ => None,
		}
	}
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RestEndpoint {
	host: String,
	port: u16,
	path: String,
}

impl RestEndpoint {
	pub(crate) fn new(host: impl Into<String>, port: u16, path: impl Into<String>) -> Result<Self, UtxoHttpError> {
		let raw_host = host.into();
		let bare_host = strip_ipv6_brackets(&raw_host);
		if bare_host.is_empty()
			|| bare_host.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
		{
			return Err(UtxoHttpError::InvalidRequest {
				detail: format!("invalid REST host {:?}", raw_host),
			});
		}
		let path = normalize_rest_path(&path.into())?;
		Ok(Self { host: bare_host.to_string(), port, path })
	}

	pub(crate) fn from_env() -> Result<Self, UtxoHttpError> {
		let host = env::var("BITCOIN_REST_DOMAIN").unwrap_or_else(|_| "127.0.0.1".to_string());
		let port_raw = env::var("BITCOIN_REST_PORT").unwrap_or_else(|_| "8332".to_string());
		let port = port_raw.parse::<u16>().map_err(|err| UtxoHttpError::InvalidRequest {
			detail: format!("invalid BITCOIN_REST_PORT {:?}: {}", port_raw, err),
		})?;
		let path = env::var("BITCOIN_REST_PATH").unwrap_or_else(|_| "/rest/".to_string());
		Self::new(host, port, path)
	}

	pub(crate) fn host_header(&self) -> String {
		if self.host.contains(':') {
			format!("[{}]:{}", self.host, self.port)
		} else {
			format!("{}:{}", self.host, self.port)
		}
	}

	pub(crate) fn display_addr(&self) -> String {
		self.host_header()
	}

	fn full_path(&self, suffix: &str) -> String {
		format!("{}{}", self.path, suffix.trim_start_matches('/'))
	}
}

fn strip_ipv6_brackets(host: &str) -> &str {
	if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
		inner
	} else {
		host
	}
}

fn normalize_rest_path(raw: &str) -> Result<String, UtxoHttpError> {
	if raw.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
		return Err(UtxoHttpError::InvalidRequest {
			detail: format!("REST path contains whitespace or control bytes: {:?}", raw),
		});
	}
	let mut path = if raw.is_empty() {
		"/".to_string()
	} else if raw.starts_with('/') {
		raw.to_string()
	} else {
		format!("/{}", raw)
	};
	if !path.ends_with('/') {
		path.push('/');
	}
	Ok(path)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChainInfo {
	pub(crate) blocks: u32,
	/// Internal byte order matching `chaintip_hash` and `blockhashbyheight/*.bin`.
	pub(crate) best_block_hash: [u8; 32],
}

pub(crate) struct RestHttpClient {
	endpoint: RestEndpoint,
	stream: Option<TcpStream>,
	metadata_timeout: Duration,
	block_timeout: Duration,
}

impl RestHttpClient {
	pub(crate) fn new(endpoint: RestEndpoint) -> Self {
		Self {
			endpoint,
			stream: None,
			metadata_timeout: Duration::from_secs(UTXO_CHECK_TIMEOUT_SECS),
			block_timeout: Duration::from_secs(UTXO_BLOCK_TIMEOUT_SECS),
		}
	}

	#[cfg(test)]
	pub(crate) fn with_timeouts(
		endpoint: RestEndpoint,
		metadata_timeout: Duration,
		block_timeout: Duration,
	) -> Self {
		Self { endpoint, stream: None, metadata_timeout, block_timeout }
	}

	pub(crate) async fn verify_genesis_hash(
		&mut self,
		network: Network,
	) -> Result<[u8; 32], UtxoHttpError> {
		let operation = "blockhashbyheight/0.bin";
		let path = self.endpoint.full_path(operation);
		let body = self.get_bytes(operation, &path, self.metadata_timeout).await?;
		let actual: [u8; 32] = body.try_into().map_err(|bytes: Vec<u8>| {
			self.drop_stream();
			UtxoHttpError::MalformedResponse {
				operation,
				detail: format!("expected 32-byte genesis hash, got {} bytes", bytes.len()),
			}
		})?;
		let expected = ChainHash::using_genesis_block(network).to_bytes();
		if actual != expected {
			return Err(UtxoHttpError::WrongChainGenesis { expected, actual });
		}
		Ok(actual)
	}

	pub(crate) async fn fetch_chain_info(&mut self) -> Result<ChainInfo, UtxoHttpError> {
		let operation = "chaininfo.json";
		let path = self.endpoint.full_path(operation);
		let body = self.get_bytes(operation, &path, self.metadata_timeout).await?;
		let parsed: serde_json::Value = serde_json::from_slice(&body).map_err(|err| {
			self.drop_stream();
			UtxoHttpError::MalformedResponse {
				operation,
				detail: format!("invalid JSON: {}", err),
			}
		})?;
		let blocks_u64 = parsed.get("blocks").and_then(|v| v.as_u64()).ok_or_else(|| {
			self.drop_stream();
			UtxoHttpError::MalformedResponse {
				operation,
				detail: "missing or non-integer 'blocks' field".to_string(),
			}
		})?;
		let blocks = u32::try_from(blocks_u64).map_err(|_| {
			self.drop_stream();
			UtxoHttpError::MalformedResponse {
				operation,
				detail: format!("'blocks' value {} exceeds u32::MAX", blocks_u64),
			}
		})?;
		let best_hex =
			parsed.get("bestblockhash").and_then(|v| v.as_str()).ok_or_else(|| {
				self.drop_stream();
				UtxoHttpError::MalformedResponse {
					operation,
					detail: "missing or non-string 'bestblockhash' field".to_string(),
				}
			})?;
		let best_block_hash = utxo_check::decode_display_order_hash_hex(best_hex).map_err(|err| {
			self.drop_stream();
			UtxoHttpError::MalformedResponse {
				operation,
				detail: format!("invalid 'bestblockhash': {}", err),
			}
		})?;
		Ok(ChainInfo { blocks, best_block_hash })
	}

	pub(crate) async fn fetch_getutxos(
		&mut self,
		outpoints: &[(Txid, u32)],
	) -> Result<GetUtxosResponse, UtxoHttpError> {
		if outpoints.is_empty() || outpoints.len() > MAX_GETUTXOS_OUTPOINTS {
			return Err(UtxoHttpError::InvalidRequest {
				detail: format!(
					"getutxos batch size must be between 1 and {}, got {}",
					MAX_GETUTXOS_OUTPOINTS,
					outpoints.len()
				),
			});
		}
		let mut suffix = String::from("getutxos/");
		for (idx, (txid, vout)) in outpoints.iter().enumerate() {
			if idx > 0 {
				suffix.push('/');
			}
			suffix.push_str(&format!("{}-{}", txid, vout));
		}
		suffix.push_str(".bin");
		let operation = "getutxos";
		let path = self.endpoint.full_path(&suffix);
		let body = self.get_bytes(operation, &path, self.metadata_timeout).await?;
		utxo_check::decode_getutxos_bin(&body, outpoints.len()).map_err(|err| {
			self.drop_stream();
			UtxoHttpError::DecodeGetUtxos(err)
		})
	}

	pub(crate) async fn fetch_block_hash_by_height(
		&mut self,
		height: u32,
	) -> Result<[u8; 32], UtxoHttpError> {
		let operation = "blockhashbyheight";
		let path = self.endpoint.full_path(&format!("blockhashbyheight/{}.bin", height));
		let body = self.get_bytes(operation, &path, self.metadata_timeout).await?;
		body.try_into().map_err(|bytes: Vec<u8>| {
			self.drop_stream();
			UtxoHttpError::MalformedResponse {
				operation,
				detail: format!("expected 32-byte block hash, got {} bytes", bytes.len()),
			}
		})
	}

	pub(crate) async fn fetch_block(&mut self, block_hash: BlockHash) -> Result<Block, UtxoHttpError> {
		let operation = "block";
		let path = self.endpoint.full_path(&format!("block/{}.bin", block_hash));
		let body = self.get_bytes(operation, &path, self.block_timeout).await?;
		let mut cursor = Cursor::new(body.as_slice());
		let block = Block::consensus_decode(&mut cursor).map_err(|err| {
			self.drop_stream();
			UtxoHttpError::MalformedResponse {
				operation,
				detail: format!("failed to decode block {}: {}", block_hash, err),
			}
		})?;
		let consumed = cursor.position() as usize;
		if consumed != body.len() {
			self.drop_stream();
			return Err(UtxoHttpError::MalformedResponse {
				operation,
				detail: format!(
					"block {} response had {} trailing byte(s)",
					block_hash,
					body.len() - consumed
				),
			});
		}
		if block.block_hash() != block_hash {
			self.drop_stream();
			return Err(UtxoHttpError::MalformedResponse {
				operation,
				detail: format!(
					"block hash mismatch: requested {}, decoded {}",
					block_hash,
					block.block_hash()
				),
			});
		}
		Ok(block)
	}

	fn drop_stream(&mut self) {
		self.stream = None;
	}

	async fn get_bytes(
		&mut self,
		operation: &'static str,
		path: &str,
		timeout: Duration,
	) -> Result<Vec<u8>, UtxoHttpError> {
		if path.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
			return Err(UtxoHttpError::InvalidRequest {
				detail: format!("request path contains whitespace or control bytes: {:?}", path),
			});
		}
		let request = format!(
			"GET {} HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\n\r\n",
			path,
			self.endpoint.host_header()
		);
		let deadline = Instant::now() + timeout;

		// Take ownership before awaiting so any timeout or error drops the socket immediately.
		let mut reused = self.stream.take();
		loop {
			let was_reused = reused.is_some();
			let now = Instant::now();
			let remaining = deadline
				.checked_duration_since(now)
				.filter(|d| !d.is_zero())
				.ok_or(UtxoHttpError::Timeout { operation, timeout })?;

			let attempt = self.execute_once(operation, &request, reused.take());
			match tokio::time::timeout(remaining, attempt).await {
				Ok(Ok((body, keep_alive_stream))) => {
					self.stream = keep_alive_stream;
					return Ok(body);
				}
				Ok(Err(AttemptError::PreResponseIdleClose)) if was_reused => {
					// Single reconnect only when a cached keep-alive socket closed before any reply byte.
					continue;
				}
				Ok(Err(AttemptError::PreResponseIdleClose)) => {
					return Err(UtxoHttpError::UnexpectedEof { operation });
				}
				Ok(Err(AttemptError::FatalWithReusable(err, keep_alive_stream))) => {
					self.stream = Some(keep_alive_stream);
					return Err(err);
				}
				Ok(Err(AttemptError::Fatal(err))) => {
					return Err(err);
				}
				Err(_) => {
					return Err(UtxoHttpError::Timeout { operation, timeout });
				}
			}
		}
	}

	async fn execute_once(
		&self,
		operation: &'static str,
		request: &str,
		existing_stream: Option<TcpStream>,
	) -> Result<(Vec<u8>, Option<TcpStream>), AttemptError> {
		let was_reused = existing_stream.is_some();
		let mut stream = match existing_stream {
			Some(s) => s,
			None => TcpStream::connect((self.endpoint.host.as_str(), self.endpoint.port))
				.await
				.map_err(|source| {
					AttemptError::Fatal(UtxoHttpError::Connect {
						addr: self.endpoint.display_addr(),
						source,
					})
				})?,
		};

		if let Err(source) = stream.write_all(request.as_bytes()).await {
			return Err(map_pre_response_io(operation, was_reused, source));
		}
		if let Err(source) = stream.flush().await {
			return Err(map_pre_response_io(operation, was_reused, source));
		}

		let (header, body_prefix) = read_headers(&mut stream, operation, was_reused).await?;
		let mut body = body_prefix;
		if body.len() > header.content_length {
			return Err(AttemptError::Fatal(UtxoHttpError::MalformedResponse {
				operation,
				detail: format!(
					"received {} body bytes exceeding Content-Length {}",
					body.len(),
					header.content_length
				),
			}));
		}

		let mut scratch = [0u8; READ_CHUNK_BYTES];
		while body.len() < header.content_length {
			let remaining = header.content_length - body.len();
			let to_read = remaining.min(scratch.len());
			let n = stream.read(&mut scratch[..to_read]).await.map_err(|source| {
				AttemptError::Fatal(UtxoHttpError::Io { operation, source })
			})?;
			if n == 0 {
				return Err(AttemptError::Fatal(UtxoHttpError::UnexpectedEof { operation }));
			}
			body.extend_from_slice(&scratch[..n]);
		}

		let reusable = if header.close_after { None } else { Some(stream) };
		if header.status != 200 {
			let preview_len = body.len().min(BODY_PREVIEW_BYTES);
			let body_preview = String::from_utf8_lossy(&body[..preview_len]).trim().to_string();
			let err = UtxoHttpError::HttpStatus {
				operation,
				status: header.status,
				body_preview,
			};
			// Preserve keep-alive socket only when non-200 body finished cleanly with no close.
			return match reusable {
				Some(s) => Err(AttemptError::FatalWithReusable(err, s)),
				None => Err(AttemptError::Fatal(err)),
			};
		}

		Ok((body, reusable))
	}
}

enum AttemptError {
	PreResponseIdleClose,
	Fatal(UtxoHttpError),
	FatalWithReusable(UtxoHttpError, TcpStream),
}

fn map_pre_response_io(
	operation: &'static str,
	was_reused: bool,
	source: io::Error,
) -> AttemptError {
	if was_reused
		&& matches!(
			source.kind(),
			io::ErrorKind::BrokenPipe
				| io::ErrorKind::ConnectionReset
				| io::ErrorKind::ConnectionAborted
				| io::ErrorKind::UnexpectedEof
		) {
		AttemptError::PreResponseIdleClose
	} else {
		AttemptError::Fatal(UtxoHttpError::Io { operation, source })
	}
}

struct ParsedHeaders {
	status: u16,
	content_length: usize,
	close_after: bool,
}

async fn read_headers(
	stream: &mut TcpStream,
	operation: &'static str,
	was_reused: bool,
) -> Result<(ParsedHeaders, Vec<u8>), AttemptError> {
	let mut buf = Vec::with_capacity(1024);
	let mut scratch = [0u8; 4096];

	loop {
		if buf.len() >= MAX_HEADER_BYTES {
			return Err(AttemptError::Fatal(UtxoHttpError::MalformedResponse {
				operation,
				detail: format!("response headers exceed {} bytes", MAX_HEADER_BYTES),
			}));
		}

		let n = stream.read(&mut scratch).await.map_err(|source| {
			if buf.is_empty() {
				map_pre_response_io(operation, was_reused, source)
			} else {
				AttemptError::Fatal(UtxoHttpError::Io { operation, source })
			}
		})?;
		if n == 0 {
			return if buf.is_empty() && was_reused {
				Err(AttemptError::PreResponseIdleClose)
			} else {
				Err(AttemptError::Fatal(UtxoHttpError::UnexpectedEof { operation }))
			};
		}
		let scan_from = buf.len().saturating_sub(3);
		buf.extend_from_slice(&scratch[..n]);
		if let Some(rel) = find_header_end(&buf[scan_from..]) {
			let header_end = scan_from + rel;
			let body_prefix = buf.split_off(header_end + 4);
			buf.truncate(header_end);
			let parsed = parse_headers(&buf, operation).map_err(AttemptError::Fatal)?;
			return Ok((parsed, body_prefix));
		}
	}
}

fn find_header_end(haystack: &[u8]) -> Option<usize> {
	haystack.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_headers(raw: &[u8], operation: &'static str) -> Result<ParsedHeaders, UtxoHttpError> {
	let text = std::str::from_utf8(raw).map_err(|err| UtxoHttpError::MalformedResponse {
		operation,
		detail: format!("non-UTF-8 response headers: {}", err),
	})?;
	let mut lines = text.split("\r\n");
	let status_line = lines.next().ok_or_else(|| UtxoHttpError::MalformedResponse {
		operation,
		detail: "empty HTTP status line".to_string(),
	})?;

	let (is_http_1_0, rest) = if let Some(rest) = status_line.strip_prefix("HTTP/1.1 ") {
		(false, rest)
	} else if let Some(rest) = status_line.strip_prefix("HTTP/1.0 ") {
		(true, rest)
	} else {
		return Err(UtxoHttpError::MalformedResponse {
			operation,
			detail: format!("unsupported HTTP version in status line {:?}", status_line),
		});
	};

	let status_code_str = rest.get(..3).ok_or_else(|| UtxoHttpError::MalformedResponse {
		operation,
		detail: format!("missing 3-digit status code in {:?}", status_line),
	})?;
	if !status_code_str.bytes().all(|b| b.is_ascii_digit()) {
		return Err(UtxoHttpError::MalformedResponse {
			operation,
			detail: format!("invalid status code {:?}", status_code_str),
		});
	}
	if let Some(after) = rest.as_bytes().get(3) {
		if *after != b' ' {
			return Err(UtxoHttpError::MalformedResponse {
				operation,
				detail: format!("invalid status line {:?}", status_line),
			});
		}
	}
	let status = status_code_str.parse::<u16>().map_err(|_| UtxoHttpError::MalformedResponse {
		operation,
		detail: format!("invalid status code {:?}", status_code_str),
	})?;

	let mut content_length: Option<usize> = None;
	let mut saw_close = false;
	let mut saw_keep_alive = false;

	for line in lines {
		let (name, value) = line.split_once(':').ok_or_else(|| UtxoHttpError::MalformedResponse {
			operation,
			detail: format!("malformed header line {:?}", line),
		})?;
		let value = value.trim();
		if name.eq_ignore_ascii_case("transfer-encoding") {
			return Err(UtxoHttpError::MalformedResponse {
				operation,
				detail: format!("unsupported Transfer-Encoding: {}", value),
			});
		} else if name.eq_ignore_ascii_case("content-length") {
			let parsed = value.parse::<usize>().map_err(|_| UtxoHttpError::MalformedResponse {
				operation,
				detail: format!("invalid Content-Length {:?}", value),
			})?;
			if parsed > MAX_BODY_BYTES {
				return Err(UtxoHttpError::MalformedResponse {
					operation,
					detail: format!(
						"Content-Length {} exceeds limit {}",
						parsed, MAX_BODY_BYTES
					),
				});
			}
			if let Some(prev) = content_length {
				if prev != parsed {
					return Err(UtxoHttpError::MalformedResponse {
						operation,
						detail: format!(
							"conflicting Content-Length headers: {} and {}",
							prev, parsed
						),
					});
				}
			}
			content_length = Some(parsed);
		} else if name.eq_ignore_ascii_case("connection") {
			for token in value.split(',') {
				let token = token.trim();
				if token.eq_ignore_ascii_case("close") {
					saw_close = true;
				} else if token.eq_ignore_ascii_case("keep-alive") {
					saw_keep_alive = true;
				}
			}
		}
	}

	let content_length = content_length.ok_or_else(|| UtxoHttpError::MalformedResponse {
		operation,
		detail: "missing Content-Length header".to_string(),
	})?;
	let close_after = saw_close || (is_http_1_0 && !saw_keep_alive);

	Ok(ParsedHeaders { status, content_length, close_after })
}

#[cfg(test)]
mod tests {
	use super::*;
	use bitcoin::blockdata::block::{Header, Version};
	use bitcoin::consensus::Encodable;
	use bitcoin::hashes::Hash;
	use bitcoin::{CompactTarget, ScriptBuf, TxMerkleNode, TxOut};
	use std::sync::atomic::{AtomicUsize, Ordering};
	use std::sync::{Arc, Mutex};
	use tokio::net::TcpListener;

	async fn read_http_request(stream: &mut TcpStream) -> Option<String> {
		let mut buf = Vec::new();
		let mut scratch = [0u8; 2048];
		loop {
			if find_header_end(&buf).is_some() {
				return Some(String::from_utf8(buf).unwrap());
			}
			let n = stream.read(&mut scratch).await.unwrap();
			if n == 0 {
				return None;
			}
			buf.extend_from_slice(&scratch[..n]);
		}
	}

	async fn write_http_response(
		stream: &mut TcpStream,
		status_line: &str,
		extra_headers: &[(&str, &str)],
		body: &[u8],
	) {
		let mut resp = format!("{}\r\nContent-Length: {}\r\n", status_line, body.len());
		for (k, v) in extra_headers {
			resp.push_str(&format!("{}: {}\r\n", k, v));
		}
		resp.push_str("\r\n");
		let _ = stream.write_all(resp.as_bytes()).await;
		let _ = stream.write_all(body).await;
		let _ = stream.flush().await;
	}

	fn make_getutxos_bin(height: i32, tip: [u8; 32], unspent: bool) -> Vec<u8> {
		let mut out = Vec::new();
		out.extend_from_slice(&height.to_le_bytes());
		out.extend_from_slice(&tip);
		out.push(1);
		if unspent {
			out.push(1);
			out.push(1);
			out.extend_from_slice(&0u32.to_le_bytes());
			out.extend_from_slice(&100u32.to_le_bytes());
			let txout = TxOut {
				value: bitcoin::Amount::from_sat(50_000),
				script_pubkey: ScriptBuf::new(),
			};
			txout.consensus_encode(&mut out).unwrap();
		} else {
			out.push(0);
			out.push(0);
		}
		out
	}

	fn make_dummy_block() -> Block {
		Block {
			header: Header {
				version: Version::TWO,
				prev_blockhash: BlockHash::all_zeros(),
				merkle_root: TxMerkleNode::all_zeros(),
				time: 1_700_000_000,
				bits: CompactTarget::from_consensus(0x207fffff),
				nonce: 42,
			},
			txdata: Vec::new(),
		}
	}

	fn client_for_addr(addr: std::net::SocketAddr) -> RestHttpClient {
		let endpoint = RestEndpoint::new(addr.ip().to_string(), addr.port(), "/rest/").unwrap();
		RestHttpClient::with_timeouts(
			endpoint,
			Duration::from_millis(500),
			Duration::from_millis(1_000),
		)
	}

	#[test]
	fn default_timeouts_and_host_header_formatting() {
		let v4 = RestEndpoint::new("127.0.0.1", 8332, "/rest/").unwrap();
		assert_eq!(v4.host_header(), "127.0.0.1:8332");
		let default_client = RestHttpClient::new(v4);
		assert_eq!(default_client.metadata_timeout, Duration::from_secs(5));
		assert_eq!(default_client.block_timeout, Duration::from_secs(15));

		let v6 = RestEndpoint::new("::1", 18332, "rest").unwrap();
		assert_eq!(v6.host_header(), "[::1]:18332");
		assert_eq!(v6.path, "/rest/");

		let v6_bracketed = RestEndpoint::new("[2001:db8::1]", 8332, "/rest").unwrap();
		assert_eq!(v6_bracketed.host_header(), "[2001:db8::1]:8332");
		assert_eq!(v6_bracketed.path, "/rest/");

		assert!(matches!(
			RestEndpoint::new("127.0.0.1\r\nEvil: 1", 8332, "/rest/").unwrap_err(),
			UtxoHttpError::InvalidRequest { .. }
		));
	}

	#[tokio::test]
	async fn keep_alive_reuse_after_200_and_non_200() {
		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let addr = listener.local_addr().unwrap();
		let accepts = Arc::new(AtomicUsize::new(0));
		let accepts_srv = Arc::clone(&accepts);

		let server = tokio::spawn(async move {
			let (mut stream, _) = listener.accept().await.unwrap();
			accepts_srv.fetch_add(1, Ordering::SeqCst);

			let req1 = read_http_request(&mut stream).await.unwrap();
			assert!(req1.starts_with("GET /rest/blockhashbyheight/1.bin HTTP/1.1\r\n"));
			write_http_response(&mut stream, "HTTP/1.1 200 OK", &[], &[0x11; 32]).await;

			let req2 = read_http_request(&mut stream).await.unwrap();
			assert!(req2.starts_with("GET /rest/blockhashbyheight/2.bin HTTP/1.1\r\n"));
			write_http_response(
				&mut stream,
				"HTTP/1.1 404 Not Found",
				&[],
				b"Block height out of range\r\n",
			)
			.await;

			let req3 = read_http_request(&mut stream).await.unwrap();
			assert!(req3.starts_with("GET /rest/blockhashbyheight/3.bin HTTP/1.1\r\n"));
			write_http_response(&mut stream, "HTTP/1.1 200 OK", &[], &[0x33; 32]).await;
		});

		let mut client = client_for_addr(addr);
		assert_eq!(client.fetch_block_hash_by_height(1).await.unwrap(), [0x11; 32]);
		let err = client.fetch_block_hash_by_height(2).await.unwrap_err();
		assert!(matches!(
			err,
			UtxoHttpError::HttpStatus { status: 404, body_preview, .. }
			if body_preview == "Block height out of range"
		));
		assert_eq!(client.fetch_block_hash_by_height(3).await.unwrap(), [0x33; 32]);
		assert_eq!(accepts.load(Ordering::SeqCst), 1);
		server.await.unwrap();
	}

	#[tokio::test]
	async fn delayed_reply_after_timeout_drops_socket_without_desync() {
		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let addr = listener.local_addr().unwrap();
		let accepts = Arc::new(AtomicUsize::new(0));
		let accepts_srv = Arc::clone(&accepts);

		let server = tokio::spawn(async move {
			// Socket 1 delays longer than client timeout, then writes a stale all-absent reply.
			let (mut s1, _) = listener.accept().await.unwrap();
			accepts_srv.fetch_add(1, Ordering::SeqCst);
			let _ = read_http_request(&mut s1).await.unwrap();
			let delayed_writer = tokio::spawn(async move {
				tokio::time::sleep(Duration::from_millis(250)).await;
				let stale = make_getutxos_bin(500, [0xaa; 32], false);
				write_http_response(&mut s1, "HTTP/1.1 200 OK", &[], &stale).await;
			});

			// Socket 2 must be opened for batch 2 and receive the fresh unspent reply.
			let (mut s2, _) = listener.accept().await.unwrap();
			accepts_srv.fetch_add(1, Ordering::SeqCst);
			let _ = read_http_request(&mut s2).await.unwrap();
			let fresh = make_getutxos_bin(501, [0xbb; 32], true);
			write_http_response(&mut s2, "HTTP/1.1 200 OK", &[], &fresh).await;
			let _ = delayed_writer.await;
		});

		let endpoint = RestEndpoint::new(addr.ip().to_string(), addr.port(), "/rest/").unwrap();
		let mut client = RestHttpClient::with_timeouts(
			endpoint,
			Duration::from_millis(100),
			Duration::from_millis(500),
		);
		let op1 = [(Txid::from_byte_array([1; 32]), 0)];
		let op2 = [(Txid::from_byte_array([2; 32]), 1)];

		let err = client.fetch_getutxos(&op1).await.unwrap_err();
		assert!(matches!(err, UtxoHttpError::Timeout { operation: "getutxos", .. }));

		let resp2 = client.fetch_getutxos(&op2).await.unwrap();
		assert_eq!(resp2.chain_height, 501);
		assert_eq!(resp2.chain_tip_hash, [0xbb; 32]);
		assert_eq!(resp2.bitmap, vec![true]);
		assert_eq!(accepts.load(Ordering::SeqCst), 2);
		server.await.unwrap();
	}

	#[tokio::test]
	async fn connection_close_and_500_drop_socket() {
		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let addr = listener.local_addr().unwrap();
		let accepts = Arc::new(AtomicUsize::new(0));
		let accepts_srv = Arc::clone(&accepts);

		let server = tokio::spawn(async move {
			let (mut s1, _) = listener.accept().await.unwrap();
			accepts_srv.fetch_add(1, Ordering::SeqCst);
			let _ = read_http_request(&mut s1).await.unwrap();
			write_http_response(
				&mut s1,
				"HTTP/1.1 500 Internal Server Error",
				&[("Connection", "close")],
				b"I/O error reading block\r\n",
			)
			.await;

			let (mut s2, _) = listener.accept().await.unwrap();
			accepts_srv.fetch_add(1, Ordering::SeqCst);
			let _ = read_http_request(&mut s2).await.unwrap();
			write_http_response(&mut s2, "HTTP/1.1 200 OK", &[], &[0x22; 32]).await;
		});

		let mut client = client_for_addr(addr);
		let err = client.fetch_block_hash_by_height(10).await.unwrap_err();
		assert!(matches!(
			err,
			UtxoHttpError::HttpStatus { status: 500, body_preview, .. }
			if body_preview == "I/O error reading block"
		));
		assert_eq!(client.fetch_block_hash_by_height(11).await.unwrap(), [0x22; 32]);
		assert_eq!(accepts.load(Ordering::SeqCst), 2);
		server.await.unwrap();
	}

	#[tokio::test]
	async fn idle_close_eof_retries_once_on_cached_socket_only() {
		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let addr = listener.local_addr().unwrap();
		let accepts = Arc::new(AtomicUsize::new(0));
		let accepts_srv = Arc::clone(&accepts);

		let server = tokio::spawn(async move {
			let (mut s1, _) = listener.accept().await.unwrap();
			accepts_srv.fetch_add(1, Ordering::SeqCst);
			let _ = read_http_request(&mut s1).await.unwrap();
			write_http_response(&mut s1, "HTTP/1.1 200 OK", &[], &[0x01; 32]).await;
			drop(s1);

			let (mut s2, _) = listener.accept().await.unwrap();
			accepts_srv.fetch_add(1, Ordering::SeqCst);
			let _ = read_http_request(&mut s2).await.unwrap();
			write_http_response(&mut s2, "HTTP/1.1 200 OK", &[], &[0x02; 32]).await;
			drop(s2);

			// Fresh socket closing cleanly before reply must fail with UnexpectedEof without retrying.
			let (mut s3, _) = listener.accept().await.unwrap();
			accepts_srv.fetch_add(1, Ordering::SeqCst);
			let _ = read_http_request(&mut s3).await;
			let _ = s3.shutdown().await;
			drop(s3);
		});

		let mut client = client_for_addr(addr);
		assert_eq!(client.fetch_block_hash_by_height(1).await.unwrap(), [0x01; 32]);
		assert_eq!(client.fetch_block_hash_by_height(2).await.unwrap(), [0x02; 32]);
		let err = client.fetch_block_hash_by_height(3).await.unwrap_err();
		assert!(
			matches!(err, UtxoHttpError::UnexpectedEof { operation: "blockhashbyheight" }),
			"unexpected error: {:?}",
			err
		);
		assert_eq!(accepts.load(Ordering::SeqCst), 3);
		server.await.unwrap();
	}

	#[tokio::test]
	async fn separate_metadata_and_block_timeouts() {
		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let addr = listener.local_addr().unwrap();
		let block = make_dummy_block();
		let block_hash = block.block_hash();
		let mut block_bytes = Vec::new();
		block.consensus_encode(&mut block_bytes).unwrap();
		let block_bytes_srv = block_bytes.clone();

		let server = tokio::spawn(async move {
			// Slow getutxos (200 ms) exceeds metadata timeout (100 ms).
			let (mut s1, _) = listener.accept().await.unwrap();
			let _ = read_http_request(&mut s1).await.unwrap();
			tokio::time::sleep(Duration::from_millis(200)).await;
			drop(s1);

			// Block fetch (200 ms) fits under block timeout (400 ms).
			let (mut s2, _) = listener.accept().await.unwrap();
			let _ = read_http_request(&mut s2).await.unwrap();
			tokio::time::sleep(Duration::from_millis(200)).await;
			write_http_response(&mut s2, "HTTP/1.1 200 OK", &[], &block_bytes_srv).await;

			// Block fetch (550 ms) exceeds block timeout (400 ms).
			let _ = read_http_request(&mut s2).await.unwrap();
			tokio::time::sleep(Duration::from_millis(550)).await;
			drop(s2);
		});

		let endpoint = RestEndpoint::new(addr.ip().to_string(), addr.port(), "/rest/").unwrap();
		let mut client = RestHttpClient::with_timeouts(
			endpoint,
			Duration::from_millis(100),
			Duration::from_millis(400),
		);
		let op = [(Txid::from_byte_array([9; 32]), 0)];
		assert!(matches!(
			client.fetch_getutxos(&op).await.unwrap_err(),
			UtxoHttpError::Timeout { operation: "getutxos", .. }
		));
		assert_eq!(client.fetch_block(block_hash).await.unwrap(), block);
		assert!(matches!(
			client.fetch_block(block_hash).await.unwrap_err(),
			UtxoHttpError::Timeout { operation: "block", .. }
		));
		server.await.unwrap();
	}

	#[tokio::test]
	async fn hung_accept_queue_times_out() {
		let socket = tokio::net::TcpSocket::new_v4().unwrap();
		socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
		let listener = socket.listen(1).unwrap();
		let addr = listener.local_addr().unwrap();

		// Fill backlog without calling accept() so subsequent SYN stalls in the kernel queue.
		let mut fillers = Vec::new();
		for _ in 0..8 {
			match tokio::time::timeout(
				Duration::from_millis(40),
				TcpStream::connect(addr),
			)
			.await
			{
				Ok(Ok(s)) => fillers.push(s),
				Ok(Err(_)) | Err(_) => break,
			}
		}

		let endpoint = RestEndpoint::new(addr.ip().to_string(), addr.port(), "/rest/").unwrap();
		let mut client = RestHttpClient::with_timeouts(
			endpoint,
			Duration::from_millis(100),
			Duration::from_millis(100),
		);
		let err = client.fetch_chain_info().await.unwrap_err();
		assert!(matches!(err, UtxoHttpError::Timeout { operation: "chaininfo.json", .. }));
		drop(fillers);
		drop(listener);
	}

	#[tokio::test]
	async fn status_classifications_503_404_and_wrong_genesis() {
		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let addr = listener.local_addr().unwrap();
		let regtest_genesis = ChainHash::using_genesis_block(Network::Regtest).to_bytes();
		let bitcoin_genesis = ChainHash::using_genesis_block(Network::Bitcoin).to_bytes();
		let missing_hash = BlockHash::all_zeros();

		let server = tokio::spawn(async move {
			let (mut s, _) = listener.accept().await.unwrap();

			let _ = read_http_request(&mut s).await.unwrap();
			write_http_response(
				&mut s,
				"HTTP/1.1 503 Service Unavailable",
				&[],
				b"Loading block index...\r\n",
			)
			.await;

			let _ = read_http_request(&mut s).await.unwrap();
			write_http_response(&mut s, "HTTP/1.1 404 Not Found", &[], b"not found\r\n").await;

			let _ = read_http_request(&mut s).await.unwrap();
			write_http_response(
				&mut s,
				"HTTP/1.1 404 Not Found",
				&[],
				b"Block height out of range\r\n",
			)
			.await;

			let _ = read_http_request(&mut s).await.unwrap();
			write_http_response(
				&mut s,
				"HTTP/1.1 404 Not Found",
				&[],
				b"0000 not available (pruned data)\r\n",
			)
			.await;

			let _ = read_http_request(&mut s).await.unwrap();
			write_http_response(
				&mut s,
				"HTTP/1.1 404 Not Found",
				&[],
				b"0000 not available (not fully downloaded)\r\n",
			)
			.await;

			let _ = read_http_request(&mut s).await.unwrap();
			write_http_response(&mut s, "HTTP/1.1 200 OK", &[], &regtest_genesis).await;

			let _ = read_http_request(&mut s).await.unwrap();
			write_http_response(&mut s, "HTTP/1.1 200 OK", &[], &bitcoin_genesis).await;
		});

		let mut client = client_for_addr(addr);
		assert!(matches!(
			client.fetch_chain_info().await.unwrap_err(),
			UtxoHttpError::HttpStatus { operation: "chaininfo.json", status: 503, .. }
		));
		assert!(matches!(
			client.verify_genesis_hash(Network::Bitcoin).await.unwrap_err(),
			UtxoHttpError::HttpStatus { operation: "blockhashbyheight/0.bin", status: 404, .. }
		));
		assert!(matches!(
			client.fetch_block_hash_by_height(999).await.unwrap_err(),
			UtxoHttpError::HttpStatus { operation: "blockhashbyheight", status: 404, body_preview }
			if body_preview == "Block height out of range"
		));
		assert!(matches!(
			client.fetch_block(missing_hash).await.unwrap_err(),
			UtxoHttpError::HttpStatus { operation: "block", status: 404, body_preview }
			if body_preview.contains("pruned data")
		));
		assert!(matches!(
			client.fetch_block(missing_hash).await.unwrap_err(),
			UtxoHttpError::HttpStatus { operation: "block", status: 404, body_preview }
			if body_preview.contains("not fully downloaded")
		));
		assert!(matches!(
			client.verify_genesis_hash(Network::Bitcoin).await.unwrap_err(),
			UtxoHttpError::WrongChainGenesis { expected, actual }
			if expected == bitcoin_genesis && actual == regtest_genesis
		));
		assert_eq!(
			client.verify_genesis_hash(Network::Bitcoin).await.unwrap(),
			bitcoin_genesis
		);
		server.await.unwrap();
	}

	#[tokio::test]
	async fn chaininfo_reverses_bestblockhash_and_rejects_bad_json() {
		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let addr = listener.local_addr().unwrap();
		let display_hex = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
		let expected_internal = utxo_check::decode_display_order_hash_hex(display_hex).unwrap();
		let json_ok = format!(
			"{{\"chain\":\"main\",\"blocks\":880000,\"bestblockhash\":\"{}\"}}",
			display_hex
		);

		let server = tokio::spawn(async move {
			let (mut s1, _) = listener.accept().await.unwrap();
			let _ = read_http_request(&mut s1).await.unwrap();
			write_http_response(&mut s1, "HTTP/1.1 200 OK", &[], json_ok.as_bytes()).await;

			let _ = read_http_request(&mut s1).await.unwrap();
			write_http_response(&mut s1, "HTTP/1.1 200 OK", &[], b"{\"blocks\":10}").await;

			let (mut s2, _) = listener.accept().await.unwrap();
			let _ = read_http_request(&mut s2).await.unwrap();
			write_http_response(&mut s2, "HTTP/1.1 200 OK", &[], b"not-json").await;
		});

		let mut client = client_for_addr(addr);
		let info = client.fetch_chain_info().await.unwrap();
		assert_eq!(info, ChainInfo { blocks: 880_000, best_block_hash: expected_internal });
		assert!(matches!(
			client.fetch_chain_info().await.unwrap_err(),
			UtxoHttpError::MalformedResponse { operation: "chaininfo.json", .. }
		));
		assert!(matches!(
			client.fetch_chain_info().await.unwrap_err(),
			UtxoHttpError::MalformedResponse { operation: "chaininfo.json", .. }
		));
		server.await.unwrap();
	}

	#[tokio::test]
	async fn rejects_transfer_encoding_and_malformed_getutxos_dropping_socket() {
		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let addr = listener.local_addr().unwrap();
		let accepts = Arc::new(AtomicUsize::new(0));
		let accepts_srv = Arc::clone(&accepts);

		let server = tokio::spawn(async move {
			let (mut s1, _) = listener.accept().await.unwrap();
			accepts_srv.fetch_add(1, Ordering::SeqCst);
			let _ = read_http_request(&mut s1).await.unwrap();
			let _ = s1
				.write_all(
					b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
				)
				.await;

			let (mut s2, _) = listener.accept().await.unwrap();
			accepts_srv.fetch_add(1, Ordering::SeqCst);
			let _ = read_http_request(&mut s2).await.unwrap();
			write_http_response(&mut s2, "HTTP/1.1 200 OK", &[], b"short").await;

			let (mut s3, _) = listener.accept().await.unwrap();
			accepts_srv.fetch_add(1, Ordering::SeqCst);
			let req3 = read_http_request(&mut s3).await.unwrap();
			let tx1 = Txid::from_byte_array([0x11; 32]);
			let tx2 = Txid::from_byte_array([0x22; 32]);
			assert!(req3.starts_with(&format!(
				"GET /rest/getutxos/{}-0/{}-3.bin HTTP/1.1\r\n",
				tx1, tx2
			)));
			let mut two_spent = Vec::new();
			two_spent.extend_from_slice(&600i32.to_le_bytes());
			two_spent.extend_from_slice(&[0x44; 32]);
			two_spent.extend_from_slice(&[1, 0, 0]);
			write_http_response(&mut s3, "HTTP/1.1 200 OK", &[], &two_spent).await;
		});

		let mut client = client_for_addr(addr);
		let err1 = client.fetch_block_hash_by_height(1).await.unwrap_err();
		assert!(matches!(
			err1,
			UtxoHttpError::MalformedResponse { detail, .. } if detail.contains("Transfer-Encoding")
		));

		let err2 = client
			.fetch_getutxos(&[(Txid::from_byte_array([0x11; 32]), 0)])
			.await
			.unwrap_err();
		assert!(matches!(err2, UtxoHttpError::DecodeGetUtxos(_)));

		let outpoints = [
			(Txid::from_byte_array([0x11; 32]), 0),
			(Txid::from_byte_array([0x22; 32]), 3),
		];
		let resp3 = client.fetch_getutxos(&outpoints).await.unwrap();
		assert_eq!(resp3.chain_height, 600);
		assert_eq!(resp3.bitmap, vec![false, false]);
		assert_eq!(accepts.load(Ordering::SeqCst), 3);
		server.await.unwrap();
	}

	#[tokio::test]
	async fn ipv6_host_header_is_bracketed() {
		let listener = TcpListener::bind("[::1]:0").await.unwrap();
		let addr = listener.local_addr().unwrap();
		let captured = Arc::new(Mutex::new(String::new()));
		let captured_srv = Arc::clone(&captured);

		let server = tokio::spawn(async move {
			let (mut s, _) = listener.accept().await.unwrap();
			let req = read_http_request(&mut s).await.unwrap();
			*captured_srv.lock().unwrap() = req;
			write_http_response(&mut s, "HTTP/1.1 200 OK", &[], &[0x55; 32]).await;
		});

		let endpoint = RestEndpoint::new("::1", addr.port(), "/rest/").unwrap();
		let mut client = RestHttpClient::with_timeouts(
			endpoint,
			Duration::from_millis(500),
			Duration::from_millis(500),
		);
		assert_eq!(client.fetch_block_hash_by_height(0).await.unwrap(), [0x55; 32]);
		let req = captured.lock().unwrap().clone();
		assert!(req.contains(&format!("\r\nHost: [::1]:{}\r\n", addr.port())));
		server.await.unwrap();
	}
}
