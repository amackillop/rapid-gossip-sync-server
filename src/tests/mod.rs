//! Multi-module tests that use database fixtures

use std::cell::RefCell;
use std::sync::Arc;
use std::{fs, thread};
use std::time::{SystemTime, UNIX_EPOCH};
use bitcoin::blockdata::constants::ChainHash;
use bitcoin::Network;
use bitcoin::secp256k1::ecdsa::Signature;
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use bitcoin::hashes::Hash;
use bitcoin::hashes::sha256d::Hash as Sha256dHash;
use hex_conservative::DisplayHex;
use lightning::ln::msgs::{ChannelAnnouncement, ChannelUpdate, NodeAnnouncement, SocketAddress, UnsignedChannelAnnouncement, UnsignedChannelUpdate, UnsignedNodeAnnouncement};
use lightning::routing::gossip::{NetworkGraph, NodeAlias, NodeId};
use lightning::types::features::{ChannelFeatures, NodeFeatures};
use lightning::util::ser::Writeable;
use lightning_rapid_gossip_sync::RapidGossipSync;
use crate::{calculate_delta, config, serialize_delta, serialize_empty_blob, snapshot_config};
use crate::persistence::GossipPersister;
use crate::snapshot::Snapshotter;
use crate::types::{GossipMessage, tests::TestLogger};

const CLIENT_BACKDATE_INTERVAL: u32 = 3600 * 24 * 7; // client backdates RGS by a week

thread_local! {
	static DB_TEST_SCHEMA: RefCell<Option<String>> = RefCell::new(None);
	static IS_TEST_SCHEMA_CLEAN: RefCell<Option<bool>> = RefCell::new(None);
}

fn blank_signature() -> Signature {
	Signature::from_compact(&[0u8; 64]).unwrap()
}

fn genesis_hash() -> ChainHash {
	ChainHash::using_genesis_block(Network::Bitcoin)
}

fn current_time() -> u32 {
	SystemTime::now().duration_since(UNIX_EPOCH).expect("Time must be > 1970").as_secs() as u32
}

pub(crate) fn db_test_schema() -> String {
	DB_TEST_SCHEMA.with(|suffix_reference| {
		let suffix_option = suffix_reference.borrow();
		suffix_option.as_ref().unwrap().clone()
	})
}

fn generate_node_announcement(private_key: Option<SecretKey>) -> NodeAnnouncement {
	let secp_context = Secp256k1::new();

	let random_private_key = private_key.unwrap_or(SecretKey::from_slice(&[1; 32]).unwrap());
	let random_public_key = random_private_key.public_key(&secp_context);
	let node_id = NodeId::from_pubkey(&random_public_key);

	let announcement = UnsignedNodeAnnouncement {
		features: NodeFeatures::empty(),
		timestamp: 0,
		node_id,
		rgb: [0, 128, 255],
		alias: NodeAlias([0; 32]),
		addresses: vec![],
		excess_data: vec![],
		excess_address_data: vec![],
	};

	let msg_hash = bitcoin::secp256k1::Message::from_slice(&Sha256dHash::hash(&announcement.encode()[..])[..]).unwrap();
	let signature = secp_context.sign_ecdsa(&msg_hash, &random_private_key);

	NodeAnnouncement {
		signature,
		contents: announcement,
	}
}


fn generate_channel_announcement_between_nodes(short_channel_id: u64, random_private_key_1: &SecretKey, random_private_key_2: &SecretKey) -> ChannelAnnouncement {
	let secp_context = Secp256k1::new();

	let random_public_key_1 = random_private_key_1.public_key(&secp_context);
	let node_id_1 = NodeId::from_pubkey(&random_public_key_1);

	let random_public_key_2 = random_private_key_2.public_key(&secp_context);
	let node_id_2 = NodeId::from_pubkey(&random_public_key_2);

	let announcement = UnsignedChannelAnnouncement {
		features: ChannelFeatures::empty(),
		chain_hash: genesis_hash(),
		short_channel_id,
		node_id_1,
		node_id_2,
		bitcoin_key_1: node_id_1,
		bitcoin_key_2: node_id_2,
		excess_data: vec![],
	};

	let msg_hash = bitcoin::secp256k1::Message::from_slice(&Sha256dHash::hash(&announcement.encode()[..])[..]).unwrap();
	let node_signature_1 = secp_context.sign_ecdsa(&msg_hash, random_private_key_1);
	let node_signature_2 = secp_context.sign_ecdsa(&msg_hash, random_private_key_2);

	ChannelAnnouncement {
		node_signature_1,
		node_signature_2,
		bitcoin_signature_1: node_signature_1,
		bitcoin_signature_2: node_signature_2,
		contents: announcement,
	}
}

fn generate_channel_announcement(short_channel_id: u64) -> ChannelAnnouncement {
	let random_private_key_1 = SecretKey::from_slice(&[1; 32]).unwrap();
	let random_private_key_2 = SecretKey::from_slice(&[2; 32]).unwrap();
	generate_channel_announcement_between_nodes(short_channel_id, &random_private_key_1, &random_private_key_2)
}

fn generate_update(scid: u64, direction: bool, timestamp: u32, expiry_delta: u16, min_msat: u64, max_msat: u64, base_msat: u32, fee_rate: u32) -> ChannelUpdate {
	let flag_mask = if direction { 1 } else { 0 };
	ChannelUpdate {
		signature: blank_signature(),
		contents: UnsignedChannelUpdate {
			chain_hash: genesis_hash(),
			short_channel_id: scid,
			timestamp,
			message_flags: 0,
			channel_flags: flag_mask,
			cltv_expiry_delta: expiry_delta,
			htlc_minimum_msat: min_msat,
			htlc_maximum_msat: max_msat,
			fee_base_msat: base_msat,
			fee_proportional_millionths: fee_rate,
			excess_data: vec![],
		},
	}
}

struct SchemaSanitizer {}

impl SchemaSanitizer {
	fn new() -> Self {
		IS_TEST_SCHEMA_CLEAN.with(|cleanliness_reference| {
			let mut is_clean_option = cleanliness_reference.borrow_mut();
			assert!(is_clean_option.is_none());
			*is_clean_option = Some(false);
		});

		DB_TEST_SCHEMA.with(|suffix_reference| {
			let mut suffix_option = suffix_reference.borrow_mut();
			let current_time = SystemTime::now();
			let unix_time = current_time.duration_since(UNIX_EPOCH).expect("Time went backwards");
			let timestamp_seconds = unix_time.as_secs();
			let timestamp_nanos = unix_time.as_nanos();
			// sometimes Rust thinks two tests start at the same nanosecond, causing a schema conflict
			let thread_id = thread::current().id();
			let preimage = format!("{:?}-{}", thread_id, timestamp_nanos);
			println!("test schema preimage: {}", preimage);
			let suffix = Sha256dHash::hash(preimage.as_bytes()).encode();
			// the schema must start with a letter
			let schema = format!("test_{}_{}", timestamp_seconds, suffix.as_hex());
			*suffix_option = Some(schema);
		});

		return Self {};
	}
}

impl Drop for SchemaSanitizer {
	fn drop(&mut self) {
		IS_TEST_SCHEMA_CLEAN.with(|cleanliness_reference| {
			let is_clean_option = cleanliness_reference.borrow();
			if let Some(is_clean) = *is_clean_option {
				if std::thread::panicking() {
					return;
				}
				assert_eq!(is_clean, true);
			}
		});
	}
}

struct CacheSanitizer {}

impl CacheSanitizer {
	/// The CacheSanitizer instantiation requires that there be a schema sanitizer
	fn new(_: &SchemaSanitizer) -> Self {
		Self {}
	}

	fn cache_path(&self) -> String {
		format!("./res/{}/", db_test_schema())
	}
}

impl Drop for CacheSanitizer {
	fn drop(&mut self) {
		let cache_path = self.cache_path();
		fs::remove_dir_all(cache_path).unwrap();
	}
}


async fn clean_test_db() {
	let client = crate::connect_to_db().await;
	let schema = db_test_schema();
	client.execute(&format!("DROP SCHEMA IF EXISTS {} CASCADE", schema), &[]).await.unwrap();
	IS_TEST_SCHEMA_CLEAN.with(|cleanliness_reference| {
		let mut is_clean_option = cleanliness_reference.borrow_mut();
		*is_clean_option = Some(true);
	});
}

#[tokio::test]
async fn test_persistence_runtime() {
	let _sanitizer = SchemaSanitizer::new();
	let logger = Arc::new(TestLogger::new());
	let (_persister, _receiver) = GossipPersister::new(logger.clone()).await;

	tokio::task::spawn_blocking(move || {
		drop(_persister);
	}).await.unwrap();

	clean_test_db().await;
}


#[test]
fn test_no_op() {
	let logger = Arc::new(TestLogger::with_id("test_no_op".to_string()));
	for serialization_version in 1..3 {
		for granularity in [3_600u64, 10_800u64] {
			let serialization =
				serialize_empty_blob(current_time() as u64, serialization_version, granularity);

			let client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
			let rgs = RapidGossipSync::new(&client_graph, logger.clone());
			rgs.update_network_graph(&serialization).unwrap();
		}
	}
}

#[test]
fn test_serialize_empty_blob_uses_explicit_granularity() {
	let one_am_utc = TEST_BASE_TS + 3_600;
	let v2_hourly = serialize_empty_blob(one_am_utc, 2, 3_600);
	assert_eq!(v2_hourly.len(), 53);
	assert_eq!(wire_header_timestamp(&v2_hourly), one_am_utc as u32);

	let v2_three_hourly = serialize_empty_blob(one_am_utc, 2, 10_800);
	assert_eq!(v2_three_hourly.len(), 53);
	assert_eq!(wire_header_timestamp(&v2_three_hourly), TEST_BASE_TS as u32);

	let v1_hourly = serialize_empty_blob(one_am_utc, 1, 3_600);
	assert_eq!(wire_header_timestamp(&v1_hourly), one_am_utc as u32);
}

#[tokio::test]
async fn test_trivial_setup() {
	let _sanitizer = SchemaSanitizer::new();
	let logger = Arc::new(TestLogger::new());
	let network_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let (mut persister, receiver) = GossipPersister::new(logger.clone()).await;

	let short_channel_id = 1;
	let timestamp = current_time() - 10;
	println!("timestamp: {}", timestamp);

	{ // seed the db
		let announcement = generate_channel_announcement(short_channel_id);
		let update_1 = generate_update(short_channel_id, false, timestamp, 0, 0, 0, 5, 0);
		let update_2 = generate_update(short_channel_id, true, timestamp, 0, 0, 0, 10, 0);

		network_graph.update_channel_from_announcement_no_lookup(&announcement).unwrap();
		network_graph.update_channel_unsigned(&update_1.contents).unwrap();
		network_graph.update_channel_unsigned(&update_2.contents).unwrap();

		receiver.send(GossipMessage::ChannelAnnouncement(announcement, 100, None)).await.unwrap();
		receiver.send(GossipMessage::ChannelUpdate(update_1, None)).await.unwrap();
		receiver.send(GossipMessage::ChannelUpdate(update_2, None)).await.unwrap();
		drop(receiver);
		persister.persist_gossip().await;
	}

	let delta = calculate_delta(&network_graph, 0, None, logger.clone()).await;
	let serialization = serialize_delta(&delta, 1, snapshot_config::DEFAULT_SNAPSHOT_INTERVAL, logger.clone());
	logger.assert_log_contains("rapid_gossip_sync_server", "announcement channel count: 1", 1);
	clean_test_db().await;

	let channel_count = network_graph.read_only().channels().len();

	assert_eq!(channel_count, 1);
	assert_eq!(serialization.message_count, 3);
	assert_eq!(serialization.channel_announcement_count, 1);
	assert_eq!(serialization.update_count, 2);

	let client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let rgs = RapidGossipSync::new(&client_graph, logger.clone());
	let update_result = rgs.update_network_graph(&serialization.data).unwrap();
	println!("update result: {}", update_result);
	// the update result must be a multiple of our snapshot granularity
	assert_eq!(update_result % snapshot_config::DEFAULT_SNAPSHOT_INTERVAL, 0);
	assert!(update_result < timestamp);

	let timestamp_delta = timestamp - update_result;
	println!("timestamp delta: {}", timestamp_delta);
	assert!(timestamp_delta < snapshot_config::DEFAULT_SNAPSHOT_INTERVAL);

	let readonly_graph = client_graph.read_only();
	let channels = readonly_graph.channels();
	let client_channel_count = channels.len();
	assert_eq!(client_channel_count, 1);

	let first_channel = channels.get(&short_channel_id).unwrap();
	assert!(&first_channel.announcement_message.is_none());
	assert_eq!(first_channel.one_to_two.as_ref().unwrap().fees.base_msat, 5);
	assert_eq!(first_channel.two_to_one.as_ref().unwrap().fees.base_msat, 10);
	let last_update_seen_a = first_channel.one_to_two.as_ref().unwrap().last_update;
	let last_update_seen_b = first_channel.two_to_one.as_ref().unwrap().last_update;
	println!("last update a: {}", last_update_seen_a);
	println!("last update b: {}", last_update_seen_b);
	assert_eq!(last_update_seen_a, update_result - CLIENT_BACKDATE_INTERVAL);
	assert_eq!(last_update_seen_b, update_result - CLIENT_BACKDATE_INTERVAL);

	tokio::task::spawn_blocking(move || {
		drop(persister);
	}).await.unwrap();
}

#[tokio::test]
async fn test_node_announcement_persistence() {
	let _sanitizer = SchemaSanitizer::new();
	let logger = Arc::new(TestLogger::new());
	let (mut persister, receiver) = GossipPersister::new(logger.clone()).await;

	{ // seed the db
		let mut announcement = generate_node_announcement(None);
		receiver.send(GossipMessage::NodeAnnouncement(announcement.clone(), None)).await.unwrap();
		receiver.send(GossipMessage::NodeAnnouncement(announcement.clone(), Some(12345))).await.unwrap();

		{
			// modify announcement to contain a bunch of addresses
			announcement.contents.addresses.push(SocketAddress::Hostname {
				hostname: "google.com".to_string().try_into().unwrap(),
				port: 443,
			});
			announcement.contents.addresses.push(SocketAddress::TcpIpV4 { addr: [127, 0, 0, 1], port: 9635 });
			announcement.contents.addresses.push(SocketAddress::TcpIpV6 { addr: [1; 16], port: 1337 });
			announcement.contents.addresses.push(SocketAddress::OnionV2([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]));
			announcement.contents.addresses.push(SocketAddress::OnionV3 {
				ed25519_pubkey: [1; 32],
				checksum: 2,
				version: 3,
				port: 4,
			});
		}
		receiver.send(GossipMessage::NodeAnnouncement(announcement, Some(12345))).await.unwrap();

		drop(receiver);
		persister.persist_gossip().await;

		tokio::task::spawn_blocking(move || {
			drop(persister);
		}).await.unwrap();
	}
	clean_test_db().await;
}

#[tokio::test]
async fn test_node_announcement_delta_detection() {
	let _sanitizer = SchemaSanitizer::new();
	let logger = Arc::new(TestLogger::new());
	let network_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let (mut persister, receiver) = GossipPersister::new(logger.clone()).await;

	let timestamp = current_time() - 10;

	{ // seed the db
		let third_node = SecretKey::from_slice(&[3; 32]).unwrap();
		let fourth_node = SecretKey::from_slice(&[4; 32]).unwrap();

		{ // necessary for the node announcements to be considered relevant
			let announcement = generate_channel_announcement(1);
			let update_1 = generate_update(1, false, timestamp - 10, 0, 0, 0, 6, 0);
			let update_2 = generate_update(1, true, timestamp - 10, 0, 0, 0, 6, 0);

			network_graph.update_channel_from_announcement_no_lookup(&announcement).unwrap();
			network_graph.update_channel_unsigned(&update_1.contents).unwrap();
			network_graph.update_channel_unsigned(&update_2.contents).unwrap();

			receiver.send(GossipMessage::ChannelAnnouncement(announcement, 100, Some(timestamp - 10))).await.unwrap();
			receiver.send(GossipMessage::ChannelUpdate(update_1, Some(timestamp - 10))).await.unwrap();
			receiver.send(GossipMessage::ChannelUpdate(update_2, Some(timestamp - 10))).await.unwrap();
		}

		{ // necessary for the second node announcements to be considered relevant
			let announcement = generate_channel_announcement_between_nodes(2, &third_node, &fourth_node);
			let update_1 = generate_update(2, false, timestamp - 10, 0, 0, 0, 6, 0);
			let update_2 = generate_update(2, true, timestamp - 10, 0, 0, 0, 6, 0);

			network_graph.update_channel_from_announcement_no_lookup(&announcement).unwrap();
			network_graph.update_channel_unsigned(&update_1.contents).unwrap();
			network_graph.update_channel_unsigned(&update_2.contents).unwrap();

			receiver.send(GossipMessage::ChannelAnnouncement(announcement, 100, Some(timestamp - 10))).await.unwrap();
			receiver.send(GossipMessage::ChannelUpdate(update_1, Some(timestamp - 10))).await.unwrap();
			receiver.send(GossipMessage::ChannelUpdate(update_2, Some(timestamp - 10))).await.unwrap();
		}

		{
			// Add some node announcements from before the last sync for node 1.
			let mut announcement = generate_node_announcement(None);
			announcement.contents.timestamp = timestamp - 10;
			network_graph.update_node_from_unsigned_announcement(&announcement.contents).unwrap();
			receiver.send(GossipMessage::NodeAnnouncement(announcement.clone(), Some(announcement.contents.timestamp))).await.unwrap();
			announcement.contents.timestamp = timestamp - 8;
			network_graph.update_node_from_unsigned_announcement(&announcement.contents).unwrap();
			receiver.send(GossipMessage::NodeAnnouncement(announcement.clone(), Some(announcement.contents.timestamp))).await.unwrap();
		}

		{
			// Add a node announcement from before the last sync for node 4.
			let mut announcement = generate_node_announcement(Some(fourth_node.clone()));
			announcement.contents.timestamp = timestamp - 10;
			network_graph.update_node_from_unsigned_announcement(&announcement.contents).unwrap();
			receiver.send(GossipMessage::NodeAnnouncement(announcement.clone(), Some(announcement.contents.timestamp))).await.unwrap();
		}

		{
			// Add current announcement for node two, which should be included in its entirety as
			// its new since the last sync time
			let mut current_announcement = generate_node_announcement(Some(SecretKey::from_slice(&[2; 32]).unwrap()));
			current_announcement.contents.features = NodeFeatures::from_be_bytes(vec![23, 48]);
			current_announcement.contents.timestamp = timestamp;
			network_graph.update_node_from_unsigned_announcement(&current_announcement.contents).unwrap();
			receiver.send(GossipMessage::NodeAnnouncement(current_announcement, Some(timestamp))).await.unwrap();
		}

		{
			// Note that we do *not* add the node announcement for node three to the network graph,
			// simulating its channels having timed out, and thus the node announcement (which is
			// new) will not be included.
			let mut current_announcement = generate_node_announcement(Some(third_node));
			current_announcement.contents.features = NodeFeatures::from_be_bytes(vec![22, 49]);
			current_announcement.contents.timestamp = timestamp;
			receiver.send(GossipMessage::NodeAnnouncement(current_announcement, Some(timestamp))).await.unwrap();
		}

		{
			// modify announcement of node 1 to contain a bunch of addresses
			let mut announcement = generate_node_announcement(None);
			announcement.contents.addresses.push(SocketAddress::Hostname {
				hostname: "google.com".to_string().try_into().unwrap(),
				port: 443,
			});
			announcement.contents.addresses.push(SocketAddress::TcpIpV4 { addr: [127, 0, 0, 1], port: 9635 });
			announcement.contents.addresses.push(SocketAddress::TcpIpV6 { addr: [1; 16], port: 1337 });
			announcement.contents.addresses.push(SocketAddress::OnionV2([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]));
			announcement.contents.addresses.push(SocketAddress::OnionV3 {
				ed25519_pubkey: [1; 32],
				checksum: 2,
				version: 3,
				port: 4,
			});
			announcement.contents.timestamp = timestamp;
			network_graph.update_node_from_unsigned_announcement(&announcement.contents).unwrap();
			receiver.send(GossipMessage::NodeAnnouncement(announcement, Some(timestamp))).await.unwrap();
		}

		drop(receiver);
		persister.persist_gossip().await;

		tokio::task::spawn_blocking(move || {
			drop(persister);
		}).await.unwrap();
	}

	let delta = calculate_delta(&network_graph, timestamp - 5, None, logger.clone()).await;
	let serialization = serialize_delta(&delta, 2, snapshot_config::DEFAULT_SNAPSHOT_INTERVAL, logger.clone());
	clean_test_db().await;

	// All channel updates completed prior to the last sync timestamp, so none are included.
	assert_eq!(serialization.message_count, 0);
	// We should have updated addresses for node 1, full announcements for node 2 and 3, and no
	// announcement for node 4.
	assert_eq!(serialization.node_announcement_count, 2);
	assert_eq!(serialization.node_update_count, 2);
	assert_eq!(serialization.node_feature_update_count, 1);
	assert_eq!(serialization.node_address_update_count, 2);
}

/// If a channel has only seen updates in one direction, it should not be announced
#[tokio::test]
async fn test_unidirectional_intermediate_update_consideration() {
	let _sanitizer = SchemaSanitizer::new();

	let logger = Arc::new(TestLogger::new());
	let network_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let (mut persister, receiver) = GossipPersister::new(logger.clone()).await;

	let short_channel_id = 1;
	let timestamp = current_time() - 10;
	println!("timestamp: {}", timestamp);

	{ // seed the db
		let announcement = generate_channel_announcement(short_channel_id);
		let update_1 = generate_update(short_channel_id, false, timestamp, 0, 0, 0, 6, 0);
		let update_2 = generate_update(short_channel_id, true, timestamp + 1, 0, 0, 0, 3, 0);
		let update_3 = generate_update(short_channel_id, true, timestamp + 2, 0, 0, 0, 4, 0);

		network_graph.update_channel_from_announcement_no_lookup(&announcement).unwrap();
		network_graph.update_channel_unsigned(&update_1.contents).unwrap();
		network_graph.update_channel_unsigned(&update_2.contents).unwrap();
		network_graph.update_channel_unsigned(&update_3.contents).unwrap();

		receiver.send(GossipMessage::ChannelAnnouncement(announcement, 100, Some(timestamp))).await.unwrap();
		receiver.send(GossipMessage::ChannelUpdate(update_1, None)).await.unwrap();
		receiver.send(GossipMessage::ChannelUpdate(update_2, None)).await.unwrap();
		receiver.send(GossipMessage::ChannelUpdate(update_3, None)).await.unwrap();
		drop(receiver);
		persister.persist_gossip().await;
	}

	let channel_count = network_graph.read_only().channels().len();
	assert_eq!(channel_count, 1);

	let client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let rgs = RapidGossipSync::new(&client_graph, logger.clone());

	let delta = calculate_delta(&network_graph, timestamp + 1, None, logger.clone()).await;
	let serialization = serialize_delta(&delta, 1, snapshot_config::DEFAULT_SNAPSHOT_INTERVAL, logger.clone());

	logger.assert_log_contains("rapid_gossip_sync_server::lookup", "Fetched 1 update rows of the first update in a new direction", 1);
	logger.assert_log_contains("rapid_gossip_sync_server::lookup", "Fetched + processed 1 reference rows", 1);
	logger.assert_log_contains("rapid_gossip_sync_server::lookup", "Fetched + processed intermediate rows (2)", 1);

	assert_eq!(serialization.message_count, 3);
	assert_eq!(serialization.channel_announcement_count, 1);
	assert_eq!(serialization.update_count, 2);
	assert_eq!(serialization.update_count_full, 2);
	assert_eq!(serialization.update_count_incremental, 0);

	let update_result = rgs.update_network_graph(&serialization.data).unwrap();
	println!("update result: {}", update_result);
	// the update result must be a multiple of our snapshot granularity

	let readonly_graph = client_graph.read_only();
	let channels = readonly_graph.channels();
	let client_channel_count = channels.len();
	assert_eq!(client_channel_count, 1);

	tokio::task::spawn_blocking(move || {
		drop(persister);
	}).await.unwrap();

	clean_test_db().await;
}

/// If a channel has only seen updates in one direction, it should not be announced
#[tokio::test]
async fn test_bidirectional_intermediate_update_consideration() {
	let _sanitizer = SchemaSanitizer::new();

	let logger = Arc::new(TestLogger::new());
	let network_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let (mut persister, receiver) = GossipPersister::new(logger.clone()).await;

	let short_channel_id = 1;
	let timestamp = current_time() - 10;
	println!("timestamp: {}", timestamp);

	{ // seed the db
		let announcement = generate_channel_announcement(short_channel_id);
		let update_1 = generate_update(short_channel_id, false, timestamp, 0, 0, 0, 5, 0);
		let update_2 = generate_update(short_channel_id, false, timestamp + 1, 0, 0, 0, 4, 0);
		let update_3 = generate_update(short_channel_id, false, timestamp + 2, 0, 0, 0, 3, 0);
		let update_4 = generate_update(short_channel_id, true, timestamp, 0, 0, 0, 3, 0);

		network_graph.update_channel_from_announcement_no_lookup(&announcement).unwrap();
		network_graph.update_channel_unsigned(&update_1.contents).unwrap();
		network_graph.update_channel_unsigned(&update_2.contents).unwrap();
		network_graph.update_channel_unsigned(&update_3.contents).unwrap();
		network_graph.update_channel_unsigned(&update_4.contents).unwrap();

		receiver.send(GossipMessage::ChannelAnnouncement(announcement, 100, Some(timestamp))).await.unwrap();
		receiver.send(GossipMessage::ChannelUpdate(update_1, None)).await.unwrap();
		receiver.send(GossipMessage::ChannelUpdate(update_2, None)).await.unwrap();
		receiver.send(GossipMessage::ChannelUpdate(update_3, None)).await.unwrap();
		receiver.send(GossipMessage::ChannelUpdate(update_4, None)).await.unwrap();
		drop(receiver);
		persister.persist_gossip().await;
	}

	let channel_count = network_graph.read_only().channels().len();
	assert_eq!(channel_count, 1);

	let delta = calculate_delta(&network_graph, timestamp + 1, None, logger.clone()).await;
	let serialization = serialize_delta(&delta, 1, snapshot_config::DEFAULT_SNAPSHOT_INTERVAL, logger.clone());

	logger.assert_log_contains("rapid_gossip_sync_server::lookup", "Fetched 0 update rows of the first update in a new direction", 1);
	logger.assert_log_contains("rapid_gossip_sync_server::lookup", "Fetched + processed 2 reference rows", 1);
	logger.assert_log_contains("rapid_gossip_sync_server::lookup", "Fetched + processed intermediate rows (2)", 1);

	assert_eq!(serialization.message_count, 1);
	assert_eq!(serialization.channel_announcement_count, 0);
	assert_eq!(serialization.update_count, 1);
	assert_eq!(serialization.update_count_full, 0);
	assert_eq!(serialization.update_count_incremental, 1);

	tokio::task::spawn_blocking(move || {
		drop(persister);
	}).await.unwrap();

	clean_test_db().await;
}

#[tokio::test]
async fn test_channel_reminders() {
	let _sanitizer = SchemaSanitizer::new();

	let logger = Arc::new(TestLogger::new());
	let network_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let (mut persister, receiver) = GossipPersister::new(logger.clone()).await;

	let timestamp = current_time();
	println!("timestamp: {}", timestamp);
	let channel_reminder_delta = config::CHANNEL_REMINDER_AGE.as_secs() as u32;

	{ // seed the db
		{ // unupdated channel
			let short_channel_id = 1;
			let announcement = generate_channel_announcement(short_channel_id);
			let update_1 = generate_update(short_channel_id, false, timestamp - channel_reminder_delta - 1, 0, 0, 0, 5, 0);
			let update_2 = generate_update(short_channel_id, true, timestamp - channel_reminder_delta - 1, 0, 0, 0, 3, 0);

			network_graph.update_channel_from_announcement_no_lookup(&announcement).unwrap();
			network_graph.update_channel_unsigned(&update_1.contents).unwrap();
			network_graph.update_channel_unsigned(&update_2.contents).unwrap();

			receiver.send(GossipMessage::ChannelAnnouncement(announcement, 100, Some(timestamp - channel_reminder_delta - 1))).await.unwrap();
			receiver.send(GossipMessage::ChannelUpdate(update_1, Some(timestamp - channel_reminder_delta - 1))).await.unwrap();
			receiver.send(GossipMessage::ChannelUpdate(update_2, Some(timestamp - channel_reminder_delta - 1))).await.unwrap();
		}
		{ // unmodified but updated channel
			let short_channel_id = 2;
			let announcement = generate_channel_announcement(short_channel_id);
			let update_1 = generate_update(short_channel_id, false, timestamp - channel_reminder_delta - 10, 0, 0, 0, 5, 0);
			// in the false direction, we have one update that's different prior
			let update_2 = generate_update(short_channel_id, false, timestamp - channel_reminder_delta - 5, 0, 1, 0, 5, 0);
			let update_3 = generate_update(short_channel_id, false, timestamp - channel_reminder_delta - 1, 0, 0, 0, 5, 0);
			let update_4 = generate_update(short_channel_id, true, timestamp - channel_reminder_delta - 1, 0, 0, 0, 3, 0);
			let update_5 = generate_update(short_channel_id, false, timestamp - channel_reminder_delta + 10, 0, 0, 0, 5, 0);
			let update_6 = generate_update(short_channel_id, true, timestamp - channel_reminder_delta + 10, 0, 0, 0, 3, 0);
			let update_7 = generate_update(short_channel_id, false, timestamp - channel_reminder_delta + 20, 0, 0, 0, 5, 0);
			let update_8 = generate_update(short_channel_id, true, timestamp - channel_reminder_delta + 20, 0, 0, 0, 3, 0);

			network_graph.update_channel_from_announcement_no_lookup(&announcement).unwrap();
			network_graph.update_channel_unsigned(&update_7.contents).unwrap();
			network_graph.update_channel_unsigned(&update_8.contents).unwrap();

			receiver.send(GossipMessage::ChannelAnnouncement(announcement, 100, Some(timestamp - channel_reminder_delta - 1))).await.unwrap();
			receiver.send(GossipMessage::ChannelUpdate(update_1, Some(timestamp - channel_reminder_delta - 10))).await.unwrap();
			receiver.send(GossipMessage::ChannelUpdate(update_2, Some(timestamp - channel_reminder_delta - 5))).await.unwrap();
			receiver.send(GossipMessage::ChannelUpdate(update_3, Some(timestamp - channel_reminder_delta - 1))).await.unwrap();
			receiver.send(GossipMessage::ChannelUpdate(update_4, Some(timestamp - channel_reminder_delta - 1))).await.unwrap();

			receiver.send(GossipMessage::ChannelUpdate(update_5, Some(timestamp - channel_reminder_delta + 10))).await.unwrap();
			receiver.send(GossipMessage::ChannelUpdate(update_6, Some(timestamp - channel_reminder_delta + 10))).await.unwrap();

			receiver.send(GossipMessage::ChannelUpdate(update_7, Some(timestamp - channel_reminder_delta + 20))).await.unwrap();
			receiver.send(GossipMessage::ChannelUpdate(update_8, Some(timestamp - channel_reminder_delta + 20))).await.unwrap();
		}
		drop(receiver);
		persister.persist_gossip().await;
	}

	let channel_count = network_graph.read_only().channels().len();
	assert_eq!(channel_count, 2);

	let delta = calculate_delta(&network_graph, timestamp - channel_reminder_delta + 15, None, logger.clone()).await;
	let serialization = serialize_delta(&delta, 1, snapshot_config::DEFAULT_SNAPSHOT_INTERVAL, logger.clone());

	logger.assert_log_contains("rapid_gossip_sync_server::lookup", "Fetched 0 update rows of the first update in a new direction", 1);
	logger.assert_log_contains("rapid_gossip_sync_server::lookup", "Fetched 4 update rows of the latest update in the less recently updated direction", 1);
	logger.assert_log_contains("rapid_gossip_sync_server::lookup", "Fetched + processed 2 reference rows", 1);
	logger.assert_log_contains("rapid_gossip_sync_server::lookup", "Fetched + processed intermediate rows (2)", 1);

	assert_eq!(serialization.message_count, 4);
	assert_eq!(serialization.channel_announcement_count, 0);
	assert_eq!(serialization.update_count, 4);
	assert_eq!(serialization.update_count_full, 0);
	assert_eq!(serialization.update_count_incremental, 4);

	tokio::task::spawn_blocking(move || {
		drop(persister);
	}).await.unwrap();

	clean_test_db().await;
}

#[tokio::test]
async fn test_full_snapshot_recency() {
	let _sanitizer = SchemaSanitizer::new();
	let logger = Arc::new(TestLogger::new());
	let network_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());

	let short_channel_id = 1;
	let timestamp = current_time();
	println!("timestamp: {}", timestamp);

	{ // seed the db
		let (mut persister, receiver) = GossipPersister::new(logger.clone()).await;
		let announcement = generate_channel_announcement(short_channel_id);
		network_graph.update_channel_from_announcement_no_lookup(&announcement).unwrap();
		receiver.send(GossipMessage::ChannelAnnouncement(announcement, 100, None)).await.unwrap();

		{ // direction false
			{ // first update
				let update = generate_update(short_channel_id, false, timestamp - 1, 0, 0, 0, 0, 38);
				network_graph.update_channel_unsigned(&update.contents).unwrap();
				receiver.send(GossipMessage::ChannelUpdate(update, None)).await.unwrap();
			}
			{ // second update
				let update = generate_update(short_channel_id, false, timestamp, 0, 0, 0, 0, 39);
				network_graph.update_channel_unsigned(&update.contents).unwrap();
				receiver.send(GossipMessage::ChannelUpdate(update, None)).await.unwrap();
			}
		}
		{ // direction true
			{ // first and only update
				let update = generate_update(short_channel_id, true, timestamp, 0, 0, 0, 0, 10);
				network_graph.update_channel_unsigned(&update.contents).unwrap();
				receiver.send(GossipMessage::ChannelUpdate(update, None)).await.unwrap();
			}
		}

		drop(receiver);
		persister.persist_gossip().await;

		tokio::task::spawn_blocking(move || {
			drop(persister);
		}).await.unwrap();
	}

	let client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());

	{ // sync after initial seed
		let delta = calculate_delta(&network_graph, 0, None, logger.clone()).await;
		let serialization = serialize_delta(&delta, 1, snapshot_config::DEFAULT_SNAPSHOT_INTERVAL, logger.clone());
		logger.assert_log_contains("rapid_gossip_sync_server", "announcement channel count: 1", 1);

		let channel_count = network_graph.read_only().channels().len();

		assert_eq!(channel_count, 1);
		assert_eq!(serialization.message_count, 3);
		assert_eq!(serialization.channel_announcement_count, 1);
		assert_eq!(serialization.update_count, 2);

		let rgs = RapidGossipSync::new(&client_graph, logger.clone());
		let update_result = rgs.update_network_graph(&serialization.data).unwrap();
		// the update result must be a multiple of our snapshot granularity
		assert_eq!(update_result % snapshot_config::DEFAULT_SNAPSHOT_INTERVAL, 0);
		assert!(update_result < timestamp);

		let readonly_graph = client_graph.read_only();
		let channels = readonly_graph.channels();
		let client_channel_count = channels.len();
		assert_eq!(client_channel_count, 1);

		let first_channel = channels.get(&short_channel_id).unwrap();
		assert!(&first_channel.announcement_message.is_none());
		// ensure the update in one direction shows the latest fee
		assert_eq!(first_channel.one_to_two.as_ref().unwrap().fees.proportional_millionths, 39);
		assert_eq!(first_channel.two_to_one.as_ref().unwrap().fees.proportional_millionths, 10);
	}

	clean_test_db().await;
}

#[tokio::test]
async fn test_full_snapshot_recency_with_wrong_seen_order() {
	let _sanitizer = SchemaSanitizer::new();
	let logger = Arc::new(TestLogger::new());
	let network_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());

	let short_channel_id = 1;
	let timestamp = current_time();
	println!("timestamp: {}", timestamp);

	{ // seed the db
		let (mut persister, receiver) = GossipPersister::new(logger.clone()).await;
		let announcement = generate_channel_announcement(short_channel_id);
		network_graph.update_channel_from_announcement_no_lookup(&announcement).unwrap();
		receiver.send(GossipMessage::ChannelAnnouncement(announcement, 100, None)).await.unwrap();

		{ // direction false
			{ // first update, seen latest
				let update = generate_update(short_channel_id, false, timestamp - 1, 0, 0, 0, 0, 38);
				network_graph.update_channel_unsigned(&update.contents).unwrap();
				receiver.send(GossipMessage::ChannelUpdate(update, Some(timestamp))).await.unwrap();
			}
			{ // second update, seen first
				let update = generate_update(short_channel_id, false, timestamp, 0, 0, 0, 0, 39);
				network_graph.update_channel_unsigned(&update.contents).unwrap();
				receiver.send(GossipMessage::ChannelUpdate(update, Some(timestamp - 1))).await.unwrap();
			}
		}
		{ // direction true
			{ // first and only update
				let update = generate_update(short_channel_id, true, timestamp, 0, 0, 0, 0, 10);
				network_graph.update_channel_unsigned(&update.contents).unwrap();
				receiver.send(GossipMessage::ChannelUpdate(update, None)).await.unwrap();
			}
		}

		drop(receiver);
		persister.persist_gossip().await;

		tokio::task::spawn_blocking(move || {
			drop(persister);
		}).await.unwrap();
	}

	let client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());

	{ // sync after initial seed
		let delta = calculate_delta(&network_graph, 0, None, logger.clone()).await;
		let serialization = serialize_delta(&delta, 1, snapshot_config::DEFAULT_SNAPSHOT_INTERVAL, logger.clone());
		logger.assert_log_contains("rapid_gossip_sync_server", "announcement channel count: 1", 1);

		let channel_count = network_graph.read_only().channels().len();

		assert_eq!(channel_count, 1);
		assert_eq!(serialization.message_count, 3);
		assert_eq!(serialization.channel_announcement_count, 1);
		assert_eq!(serialization.update_count, 2);

		let rgs = RapidGossipSync::new(&client_graph, logger.clone());
		let update_result = rgs.update_network_graph(&serialization.data).unwrap();
		// the update result must be a multiple of our snapshot granularity
		assert_eq!(update_result % snapshot_config::DEFAULT_SNAPSHOT_INTERVAL, 0);
		assert!(update_result < timestamp);

		let readonly_graph = client_graph.read_only();
		let channels = readonly_graph.channels();
		let client_channel_count = channels.len();
		assert_eq!(client_channel_count, 1);

		let first_channel = channels.get(&short_channel_id).unwrap();
		assert!(&first_channel.announcement_message.is_none());
		// ensure the update in one direction shows the latest fee
		assert_eq!(first_channel.one_to_two.as_ref().unwrap().fees.proportional_millionths, 39);
		assert_eq!(first_channel.two_to_one.as_ref().unwrap().fees.proportional_millionths, 10);
	}

	clean_test_db().await;
}

#[tokio::test]
async fn test_full_snapshot_recency_with_wrong_propagation_order() {
	let _sanitizer = SchemaSanitizer::new();
	let logger = Arc::new(TestLogger::new());
	let network_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());

	let short_channel_id = 1;
	let timestamp = current_time();
	println!("timestamp: {}", timestamp);

	{ // seed the db
		let (mut persister, receiver) = GossipPersister::new(logger.clone()).await;
		let announcement = generate_channel_announcement(short_channel_id);
		network_graph.update_channel_from_announcement_no_lookup(&announcement).unwrap();
		receiver.send(GossipMessage::ChannelAnnouncement(announcement, 100, None)).await.unwrap();

		{ // direction false
			// apply updates in their timestamp order
			let update_1 = generate_update(short_channel_id, false, timestamp - 1, 0, 0, 0, 0, 38);
			let update_2 = generate_update(short_channel_id, false, timestamp, 0, 0, 0, 0, 39);
			network_graph.update_channel_unsigned(&update_1.contents).unwrap();
			network_graph.update_channel_unsigned(&update_2.contents).unwrap();

			// propagate updates in their seen order
			receiver.send(GossipMessage::ChannelUpdate(update_2, Some(timestamp - 1))).await.unwrap();
			receiver.send(GossipMessage::ChannelUpdate(update_1, Some(timestamp))).await.unwrap();
		}
		{ // direction true
			{ // first and only update
				let update = generate_update(short_channel_id, true, timestamp, 0, 0, 0, 0, 10);
				network_graph.update_channel_unsigned(&update.contents).unwrap();
				receiver.send(GossipMessage::ChannelUpdate(update, None)).await.unwrap();
			}
		}

		drop(receiver);
		persister.persist_gossip().await;

		tokio::task::spawn_blocking(move || {
			drop(persister);
		}).await.unwrap();
	}

	let client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());

	{ // sync after initial seed
		let delta = calculate_delta(&network_graph, 0, None, logger.clone()).await;
		let serialization = serialize_delta(&delta, 1, snapshot_config::DEFAULT_SNAPSHOT_INTERVAL, logger.clone());
		logger.assert_log_contains("rapid_gossip_sync_server", "announcement channel count: 1", 1);

		let channel_count = network_graph.read_only().channels().len();

		assert_eq!(channel_count, 1);
		assert_eq!(serialization.message_count, 3);
		assert_eq!(serialization.channel_announcement_count, 1);
		assert_eq!(serialization.update_count, 2);

		let rgs = RapidGossipSync::new(&client_graph, logger.clone());
		let update_result = rgs.update_network_graph(&serialization.data).unwrap();
		// the update result must be a multiple of our snapshot granularity
		assert_eq!(update_result % snapshot_config::DEFAULT_SNAPSHOT_INTERVAL, 0);
		assert!(update_result < timestamp);

		let readonly_graph = client_graph.read_only();
		let channels = readonly_graph.channels();
		let client_channel_count = channels.len();
		assert_eq!(client_channel_count, 1);

		let first_channel = channels.get(&short_channel_id).unwrap();
		assert!(&first_channel.announcement_message.is_none());
		// ensure the update in one direction shows the latest fee
		assert_eq!(first_channel.one_to_two.as_ref().unwrap().fees.proportional_millionths, 39);
		assert_eq!(first_channel.two_to_one.as_ref().unwrap().fees.proportional_millionths, 10);
	}

	clean_test_db().await;
}

#[tokio::test]
async fn test_full_snapshot_mutiny_scenario() {
	let _sanitizer = SchemaSanitizer::new();
	let logger = Arc::new(TestLogger::new());
	let network_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());

	let short_channel_id = 873706024403271681;
	let timestamp = current_time();
	// let oldest_simulation_timestamp = 1693300588;
	let latest_simulation_timestamp = 1695909301;
	let timestamp_offset = timestamp - latest_simulation_timestamp;
	println!("timestamp: {}", timestamp);

	{ // seed the db
		let (mut persister, receiver) = GossipPersister::new(logger.clone()).await;
		let announcement = generate_channel_announcement(short_channel_id);
		network_graph.update_channel_from_announcement_no_lookup(&announcement).unwrap();
		receiver.send(GossipMessage::ChannelAnnouncement(announcement, 100, None)).await.unwrap();

		{ // direction false
			{
				let update = generate_update(short_channel_id, false, 1693507369 + timestamp_offset, 0, 0, 0, 0, 38);
				network_graph.update_channel_unsigned(&update.contents).unwrap();
				receiver.send(GossipMessage::ChannelUpdate(update, None)).await.unwrap();
			}
			{
				let update = generate_update(short_channel_id, false, 1693680390 + timestamp_offset, 0, 0, 0, 0, 38);
				network_graph.update_channel_unsigned(&update.contents).unwrap();
				receiver.send(GossipMessage::ChannelUpdate(update, None)).await.unwrap();
			}
			{
				let update = generate_update(short_channel_id, false, 1693749109 + timestamp_offset, 0, 0, 0, 0, 200);
				network_graph.update_channel_unsigned(&update.contents).unwrap();
				receiver.send(GossipMessage::ChannelUpdate(update, None)).await.unwrap();
			}
			{
				let update = generate_update(short_channel_id, false, 1693925190 + timestamp_offset, 0, 0, 0, 0, 200);
				network_graph.update_channel_unsigned(&update.contents).unwrap();
				receiver.send(GossipMessage::ChannelUpdate(update, None)).await.unwrap();
			}
			{
				let update = generate_update(short_channel_id, false, 1694008323 + timestamp_offset, 0, 0, 0, 0, 209);
				network_graph.update_channel_unsigned(&update.contents).unwrap();
				receiver.send(GossipMessage::ChannelUpdate(update, None)).await.unwrap();
			}
			{
				let update = generate_update(short_channel_id, false, 1694219924 + timestamp_offset, 0, 0, 0, 0, 209);
				network_graph.update_channel_unsigned(&update.contents).unwrap();
				receiver.send(GossipMessage::ChannelUpdate(update, None)).await.unwrap();
			}
			{
				let update = generate_update(short_channel_id, false, 1694267536 + timestamp_offset, 0, 0, 0, 0, 210);
				network_graph.update_channel_unsigned(&update.contents).unwrap();
				receiver.send(GossipMessage::ChannelUpdate(update, None)).await.unwrap();
			}
			{
				let update = generate_update(short_channel_id, false, 1694458808 + timestamp_offset, 0, 0, 0, 0, 210);
				network_graph.update_channel_unsigned(&update.contents).unwrap();
				receiver.send(GossipMessage::ChannelUpdate(update, None)).await.unwrap();
			}
			{
				let update = generate_update(short_channel_id, false, 1694526734 + timestamp_offset, 0, 0, 0, 0, 200);
				network_graph.update_channel_unsigned(&update.contents).unwrap();
				receiver.send(GossipMessage::ChannelUpdate(update, None)).await.unwrap();
			}
			{
				let update = generate_update(short_channel_id, false, 1694794765 + timestamp_offset, 0, 0, 0, 0, 200);
				network_graph.update_channel_unsigned(&update.contents).unwrap();
				receiver.send(GossipMessage::ChannelUpdate(update, Some(1695909301 + 2 * snapshot_config::DEFAULT_SYMLINK_GRANULARITY_INTERVAL + timestamp_offset))).await.unwrap();
			}
			{
				let update = generate_update(short_channel_id, false, 1695909301 + timestamp_offset, 0, 0, 0, 0, 130);
				// network_graph.update_channel_unsigned(&update.contents).unwrap();
				receiver.send(GossipMessage::ChannelUpdate(update, None)).await.unwrap();
			}
		}
		{ // direction true
			{
				let update = generate_update(short_channel_id, true, 1693300588 + timestamp_offset, 0, 0, 0, 0, 10);
				network_graph.update_channel_unsigned(&update.contents).unwrap();
				receiver.send(GossipMessage::ChannelUpdate(update, None)).await.unwrap();
			}
			{
				let update = generate_update(short_channel_id, true, 1695003621 + timestamp_offset, 0, 0, 0, 0, 10);
				network_graph.update_channel_unsigned(&update.contents).unwrap();
				receiver.send(GossipMessage::ChannelUpdate(update, None)).await.unwrap();
			}
		}

		drop(receiver);
		persister.persist_gossip().await;

		tokio::task::spawn_blocking(move || {
			drop(persister);
		}).await.unwrap();
	}

	let client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());

	{ // sync after initial seed
		let delta = calculate_delta(&network_graph, 0, None, logger.clone()).await;
		let serialization = serialize_delta(&delta, 1, snapshot_config::DEFAULT_SNAPSHOT_INTERVAL, logger.clone());
		logger.assert_log_contains("rapid_gossip_sync_server", "announcement channel count: 1", 1);

		let channel_count = network_graph.read_only().channels().len();

		assert_eq!(channel_count, 1);
		assert_eq!(serialization.message_count, 3);
		assert_eq!(serialization.channel_announcement_count, 1);
		assert_eq!(serialization.update_count, 2);

		let rgs = RapidGossipSync::new(&client_graph, logger.clone());
		let update_result = rgs.update_network_graph(&serialization.data).unwrap();
		println!("update result: {}", update_result);
		// the update result must be a multiple of our snapshot granularity
		assert_eq!(update_result % snapshot_config::DEFAULT_SNAPSHOT_INTERVAL, 0);
		assert!(update_result < timestamp);

		let timestamp_delta = timestamp - update_result;
		println!("timestamp delta: {}", timestamp_delta);
		assert!(timestamp_delta < snapshot_config::DEFAULT_SNAPSHOT_INTERVAL);

		let readonly_graph = client_graph.read_only();
		let channels = readonly_graph.channels();
		let client_channel_count = channels.len();
		assert_eq!(client_channel_count, 1);

		let first_channel = channels.get(&short_channel_id).unwrap();
		assert!(&first_channel.announcement_message.is_none());
		assert_eq!(first_channel.one_to_two.as_ref().unwrap().fees.proportional_millionths, 130);
		assert_eq!(first_channel.two_to_one.as_ref().unwrap().fees.proportional_millionths, 10);
	}

	clean_test_db().await;
}

#[tokio::test]
async fn test_full_snapshot_interlaced_channel_timestamps() {
	let _sanitizer = SchemaSanitizer::new();
	let logger = Arc::new(TestLogger::new());
	let network_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());

	let main_channel_id = 1;
	let timestamp = current_time();
	println!("timestamp: {}", timestamp);

	{ // seed the db
		let (mut persister, receiver) = GossipPersister::new(logger.clone()).await;
		let secondary_channel_id = main_channel_id + 1;

		{ // main channel
			let announcement = generate_channel_announcement(main_channel_id);
			network_graph.update_channel_from_announcement_no_lookup(&announcement).unwrap();
			receiver.send(GossipMessage::ChannelAnnouncement(announcement, 100, None)).await.unwrap();
		}

		{ // secondary channel
			let announcement = generate_channel_announcement(secondary_channel_id);
			network_graph.update_channel_from_announcement_no_lookup(&announcement).unwrap();
			receiver.send(GossipMessage::ChannelAnnouncement(announcement, 100, None)).await.unwrap();
		}

		{ // main channel
			{ // direction false
				let update = generate_update(main_channel_id, false, timestamp - 2, 0, 0, 0, 0, 10);
				network_graph.update_channel_unsigned(&update.contents).unwrap();
				receiver.send(GossipMessage::ChannelUpdate(update, None)).await.unwrap();
			}
			{ // direction true
				let update = generate_update(main_channel_id, true, timestamp - 2, 0, 0, 0, 0, 5);
				network_graph.update_channel_unsigned(&update.contents).unwrap();
				receiver.send(GossipMessage::ChannelUpdate(update, None)).await.unwrap();
			}
		}

		{ // in-between channel
			{ // direction false
				let update = generate_update(secondary_channel_id, false, timestamp - 1, 0, 0, 0, 0, 42);
				network_graph.update_channel_unsigned(&update.contents).unwrap();
				receiver.send(GossipMessage::ChannelUpdate(update, None)).await.unwrap();
			}
			{ // direction true
				let update = generate_update(secondary_channel_id, true, timestamp - 1, 0, 0, 0, 0, 42);
				network_graph.update_channel_unsigned(&update.contents).unwrap();
				receiver.send(GossipMessage::ChannelUpdate(update, None)).await.unwrap();
			}
		}

		{ // main channel
			{ // direction false
				let update = generate_update(main_channel_id, false, timestamp, 0, 0, 0, 0, 11);
				network_graph.update_channel_unsigned(&update.contents).unwrap();
				receiver.send(GossipMessage::ChannelUpdate(update, None)).await.unwrap();
			}
			{ // direction true
				let update = generate_update(main_channel_id, true, timestamp, 0, 0, 0, 0, 6);
				network_graph.update_channel_unsigned(&update.contents).unwrap();
				receiver.send(GossipMessage::ChannelUpdate(update, None)).await.unwrap();
			}
		}

		drop(receiver);
		persister.persist_gossip().await;

		tokio::task::spawn_blocking(move || {
			drop(persister);
		}).await.unwrap();
	}

	let client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());

	{ // sync after initial seed
		let delta = calculate_delta(&network_graph, 0, None, logger.clone()).await;
		let serialization = serialize_delta(&delta, 1, snapshot_config::DEFAULT_SNAPSHOT_INTERVAL, logger.clone());
		logger.assert_log_contains("rapid_gossip_sync_server", "announcement channel count: 2", 1);

		let channel_count = network_graph.read_only().channels().len();

		assert_eq!(channel_count, 2);
		assert_eq!(serialization.message_count, 6);
		assert_eq!(serialization.channel_announcement_count, 2);
		assert_eq!(serialization.update_count, 4);

		let rgs = RapidGossipSync::new(&client_graph, logger.clone());
		let update_result = rgs.update_network_graph(&serialization.data).unwrap();
		// the update result must be a multiple of our snapshot granularity
		assert_eq!(update_result % snapshot_config::DEFAULT_SNAPSHOT_INTERVAL, 0);
		assert!(update_result < timestamp);

		let readonly_graph = client_graph.read_only();
		let channels = readonly_graph.channels();
		let client_channel_count = channels.len();
		assert_eq!(client_channel_count, 2);

		let first_channel = channels.get(&main_channel_id).unwrap();
		assert!(&first_channel.announcement_message.is_none());
		// ensure the update in one direction shows the latest fee
		assert_eq!(first_channel.one_to_two.as_ref().unwrap().fees.proportional_millionths, 11);
		assert_eq!(first_channel.two_to_one.as_ref().unwrap().fees.proportional_millionths, 6);
	}

	clean_test_db().await;
}

#[tokio::test]
async fn test_full_snapshot_persistence() {
	let schema_sanitizer = SchemaSanitizer::new();
	let logger = Arc::new(TestLogger::new());
	let network_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let network_graph_arc = Arc::new(network_graph);
	let snapshotter = Snapshotter::new(network_graph_arc.clone(), logger.clone());
	let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);

	let short_channel_id = 1;
	let timestamp = current_time();
	println!("timestamp: {}", timestamp);

	{ // seed the db
		let (mut persister, receiver) = GossipPersister::new(logger.clone()).await;
		let announcement = generate_channel_announcement(short_channel_id);
		network_graph_arc.update_channel_from_announcement_no_lookup(&announcement).unwrap();
		receiver.send(GossipMessage::ChannelAnnouncement(announcement, 100, None)).await.unwrap();

		{ // direction true
			let update = generate_update(short_channel_id, true, timestamp, 0, 0, 0, 0, 10);
			network_graph_arc.update_channel_unsigned(&update.contents).unwrap();
			receiver.send(GossipMessage::ChannelUpdate(update, None)).await.unwrap();
		}

		{ // direction false
			let update = generate_update(short_channel_id, false, timestamp - 1, 0, 0, 0, 0, 38);
			network_graph_arc.update_channel_unsigned(&update.contents).unwrap();
			receiver.send(GossipMessage::ChannelUpdate(update, None)).await.unwrap();
		}


		drop(receiver);
		persister.persist_gossip().await;

		tokio::task::spawn_blocking(move || {
			drop(persister);
		}).await.unwrap();
	}

	let cache_path = cache_sanitizer.cache_path();
	let symlink_path = format!("{}/symlinks/0.bin", cache_path);

	// generate snapshots
	{
		snapshotter.generate_snapshots(5, 5, &[5, u64::MAX], &cache_path, Some(10)).await;

		let symlinked_data = fs::read(&symlink_path).unwrap();
		let client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());

		let rgs = RapidGossipSync::new(&client_graph, logger.clone());
		let update_result = rgs.update_network_graph(&symlinked_data).unwrap();
		// the update result must be a multiple of our snapshot granularity
		assert_eq!(update_result % 5, 0);

		// v2 clients request this generation's reference timestamp next.
		// That symlink used to be v1-only, so the follow-up sync was HTTP 404.
		let v2_dir = std::env::current_dir().unwrap().join(&cache_path).join("symlinks/v2");
		let reference_symlink = fs::read_dir(&v2_dir)
			.unwrap()
			.flatten()
			.filter_map(|e| {
				let ts = e.path().file_stem().and_then(|s| s.to_str()).and_then(|s| s.parse::<u32>().ok())?;
				(ts != 0).then_some((ts, e.path()))
			})
			.max_by_key(|(ts, _)| *ts)
			.unwrap()
			.1;
		let v2_empty = fs::read(&reference_symlink).unwrap();
		let v2_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
		let v2_rgs = RapidGossipSync::new(&v2_graph, logger.clone());
		let applied = v2_rgs.update_network_graph(&v2_empty).unwrap();
		assert_eq!(applied % 5, 0);
		assert!(v2_graph.read_only().channels().is_empty());

		let readonly_graph = client_graph.read_only();
		let channels = readonly_graph.channels();
		let client_channel_count = channels.len();
		assert_eq!(client_channel_count, 1);

		let first_channel = channels.get(&short_channel_id).unwrap();
		assert!(&first_channel.announcement_message.is_none());
		// ensure the update in one direction shows the latest fee
		assert_eq!(first_channel.one_to_two.as_ref().unwrap().fees.proportional_millionths, 38);
		assert_eq!(first_channel.two_to_one.as_ref().unwrap().fees.proportional_millionths, 10);
	}

	{ // update the db
		let (mut persister, receiver) = GossipPersister::new(logger.clone()).await;

		{ // second update
			let update = generate_update(short_channel_id, false, timestamp + 30, 0, 0, 0, 0, 39);
			network_graph_arc.update_channel_unsigned(&update.contents).unwrap();
			receiver.send(GossipMessage::ChannelUpdate(update, None)).await.unwrap();
		}

		drop(receiver);
		persister.persist_gossip().await;

		tokio::task::spawn_blocking(move || {
			drop(persister);
		}).await.unwrap();
	}

	// regenerate snapshots
	{
		snapshotter.generate_snapshots(5, 5, &[5, u64::MAX], &cache_path, Some(10)).await;

		let symlinked_data = fs::read(&symlink_path).unwrap();
		let client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());

		let rgs = RapidGossipSync::new(&client_graph, logger.clone());
		let update_result = rgs.update_network_graph(&symlinked_data).unwrap();
		// the update result must be a multiple of our snapshot granularity
		assert_eq!(update_result % 5, 0);

		let readonly_graph = client_graph.read_only();
		let channels = readonly_graph.channels();
		let client_channel_count = channels.len();
		assert_eq!(client_channel_count, 1);

		let first_channel = channels.get(&short_channel_id).unwrap();
		assert!(&first_channel.announcement_message.is_none());
		// ensure the update in one direction shows the latest fee
		assert_eq!(first_channel.one_to_two.as_ref().unwrap().fees.proportional_millionths, 39);
		assert_eq!(first_channel.two_to_one.as_ref().unwrap().fees.proportional_millionths, 10);
	}

	// clean up afterwards
	clean_test_db().await;
}

const TEST_BASE_TS: u64 = 1_767_225_600; // 2026-01-01T00:00:00Z (multiple of 10_800 and 86_400)
const SLOT_1H: u64 = snapshot_config::MIN_SYMLINK_GRANULARITY_INTERVAL as u64;
const SLOT_3H: u64 = snapshot_config::DEFAULT_SYMLINK_GRANULARITY_INTERVAL as u64;

fn test_secret_key(seed: u64) -> SecretKey {
	let mut bytes = [0u8; 32];
	bytes[24..32].copy_from_slice(&seed.wrapping_add(1).to_be_bytes());
	SecretKey::from_slice(&bytes).unwrap()
}

fn test_node_id(seed: u64) -> NodeId {
	let secp = Secp256k1::new();
	let sk = test_secret_key(seed);
	NodeId::from_pubkey(&sk.public_key(&secp))
}

fn wire_header_timestamp(blob: &[u8]) -> u32 {
	assert!(blob.len() >= 40, "RGS blob shorter than 40-byte header: {}", blob.len());
	assert_eq!(&blob[0..3], &[76, 68, 75]);
	u32::from_be_bytes(blob[36..40].try_into().unwrap())
}

fn v2_wire_node_id_count(blob: &[u8]) -> u32 {
	v2_wire_summary(blob).node_id_count
}

#[derive(Debug, PartialEq, Eq)]
struct V2WireSummary {
	header_timestamp: u32,
	node_id_count: u32,
	announcement_count: u32,
	update_count: u32,
}

fn v2_wire_summary(blob: &[u8]) -> V2WireSummary {
	use lightning::util::ser::{BigSize, Readable};
	assert!(blob.len() >= 45, "v2 RGS blob shorter than header: {}", blob.len());
	assert_eq!(&blob[0..4], &[76, 68, 75, 2]);
	let header_timestamp = wire_header_timestamp(blob);
	let mut cursor = bitcoin::io::Cursor::new(&blob[40..]);
	let default_feature_count = u8::read(&mut cursor).unwrap();
	for _ in 0..default_feature_count {
		let _ = NodeFeatures::read(&mut cursor).unwrap();
	}
	let node_id_count = u32::read(&mut cursor).unwrap();
	for _ in 0..node_id_count {
		let mut pk = [0u8; 33];
		bitcoin::io::Read::read_exact(&mut cursor, &mut pk).unwrap();
		let flags = pk[0];
		if flags & (1 << 2) != 0 {
			let addr_count = u8::read(&mut cursor).unwrap();
			for _ in 0..addr_count {
				let len = u8::read(&mut cursor).unwrap() as usize;
				let mut buf = vec![0u8; len];
				bitcoin::io::Read::read_exact(&mut cursor, &mut buf).unwrap();
			}
		}
		if ((flags >> 3) & 0b111) == 7 {
			let _ = NodeFeatures::read(&mut cursor).unwrap();
		}
	}
	let announcement_count = u32::read(&mut cursor).unwrap();
	for _ in 0..announcement_count {
		let _ = ChannelFeatures::read(&mut cursor).unwrap();
		let _ = BigSize::read(&mut cursor).unwrap(); // scid delta
		let _ = BigSize::read(&mut cursor).unwrap(); // node_id_1 index
		let node_id_2_index = BigSize::read(&mut cursor).unwrap();
		if node_id_2_index.0 & (1 << 63) != 0 {
			let _ = Vec::<u8>::read(&mut cursor).unwrap(); // extra funding_sats data
		}
	}
	let update_count = u32::read(&mut cursor).unwrap();
	V2WireSummary { header_timestamp, node_id_count, announcement_count, update_count }
}

fn make_node_announcement(
	seed: u64,
	timestamp: u32,
	features: NodeFeatures,
	addresses: Vec<SocketAddress>,
) -> NodeAnnouncement {
	let mut ann = generate_node_announcement(Some(test_secret_key(seed)));
	ann.contents.timestamp = timestamp;
	ann.contents.features = features;
	ann.contents.addresses = addresses;
	ann
}

async fn seed_channel_with_updates<L: std::ops::Deref + Clone + Send + Sync + 'static>(
	network_graph: &NetworkGraph<L>,
	logger: L,
	scid: u64,
	node_a_seed: u64,
	node_b_seed: u64,
	capacity_sats: u64,
	update_ts: u32,
	seen_ts: u32,
	fee_dir0: u32,
	fee_dir1: u32,
) where L::Target: lightning::util::logger::Logger {
	let (mut persister, receiver) = GossipPersister::new(logger).await;
	let sk_a = test_secret_key(node_a_seed);
	let sk_b = test_secret_key(node_b_seed);
	let ann = generate_channel_announcement_between_nodes(scid, &sk_a, &sk_b);
	let u0 = generate_update(scid, false, update_ts, 40, 1_000, 100_000_000, fee_dir0, 100);
	let u1 = generate_update(scid, true, update_ts, 40, 1_000, 100_000_000, fee_dir1, 200);

	network_graph.update_channel_from_announcement_no_lookup(&ann).unwrap();
	network_graph.update_channel_unsigned(&u0.contents).unwrap();
	network_graph.update_channel_unsigned(&u1.contents).unwrap();

	receiver.send(GossipMessage::ChannelAnnouncement(ann, capacity_sats, Some(seen_ts))).await.unwrap();
	receiver.send(GossipMessage::ChannelUpdate(u0, Some(seen_ts))).await.unwrap();
	receiver.send(GossipMessage::ChannelUpdate(u1, Some(seen_ts))).await.unwrap();
	drop(receiver);
	persister.persist_gossip().await;
	tokio::task::spawn_blocking(move || drop(persister)).await.unwrap();
}

async fn seed_node_announcement<L: std::ops::Deref + Clone + Send + Sync + 'static>(
	network_graph: &NetworkGraph<L>,
	logger: L,
	seed: u64,
	timestamp: u32,
	seen_ts: u32,
	features: NodeFeatures,
	addresses: Vec<SocketAddress>,
) where L::Target: lightning::util::logger::Logger {
	let (mut persister, receiver) = GossipPersister::new(logger).await;
	let ann = make_node_announcement(seed, timestamp, features, addresses);
	network_graph.update_node_from_unsigned_announcement(&ann.contents).unwrap();
	receiver.send(GossipMessage::NodeAnnouncement(ann, Some(seen_ts))).await.unwrap();
	drop(receiver);
	persister.persist_gossip().await;
	tokio::task::spawn_blocking(move || drop(persister)).await.unwrap();
}

#[tokio::test]
async fn test_pruning_unpruned_byte_identical_and_no_tables() {
	// Golden v1/v2 snapshots captured from commit 7958856 by running lookup + serialization
	// directly at r1 without remove_stale_channels_and_tracking (which reads SystemTime::now):
	// three channels have dir0 before T_scope (fee_base_msat=555) and dir1 after T_scope
	// (fee_base_msat=10, 10, 20), so ungating the pre-scope histogram flips the delta mode.
	const GOLDEN_FULL_V1: &[u8] = &[
		76, 68, 75, 1, 111, 226, 140, 10, 182, 241, 179, 114, 193, 166, 162, 70, 174, 99, 247,
		79, 147, 30, 131, 101, 225, 90, 8, 156, 104, 214, 25, 0, 0, 0, 0, 0, 105, 85, 142, 208,
		0, 0, 0, 6, 2, 198, 4, 127, 148, 65, 237, 125, 109, 48, 69, 64, 110, 149, 192, 124, 216,
		92, 119, 142, 75, 140, 239, 60, 167, 171, 172, 9, 185, 92, 112, 158, 229, 2, 249, 48,
		138, 1, 146, 88, 195, 16, 73, 52, 79, 133, 248, 157, 82, 41, 181, 49, 200, 69, 131, 111,
		153, 176, 134, 1, 241, 19, 188, 224, 54, 249, 2, 228, 147, 219, 241, 193, 13, 128, 243,
		88, 30, 73, 4, 147, 11, 20, 4, 204, 108, 19, 144, 14, 224, 117, 132, 116, 250, 148, 171,
		232, 196, 205, 19, 2, 47, 139, 222, 77, 26, 7, 32, 147, 85, 180, 167, 37, 10, 92, 81, 40,
		232, 139, 132, 189, 220, 97, 154, 183, 203, 168, 213, 105, 178, 64, 239, 228, 3, 255,
		249, 123, 213, 117, 94, 238, 164, 32, 69, 58, 20, 53, 82, 53, 211, 130, 246, 71, 47, 133,
		104, 161, 139, 47, 5, 122, 20, 96, 41, 117, 86, 2, 92, 189, 240, 100, 110, 93, 180, 234,
		163, 152, 243, 101, 242, 234, 122, 14, 61, 65, 155, 126, 3, 48, 227, 156, 233, 43, 221,
		237, 202, 196, 249, 188, 0, 0, 0, 3, 0, 0, 101, 0, 1, 0, 0, 1, 2, 3, 0, 0, 1, 4, 5, 0, 0,
		0, 6, 0, 40, 0, 0, 0, 0, 0, 0, 3, 232, 0, 0, 2, 43, 0, 0, 0, 100, 0, 0, 0, 0, 5, 245,
		225, 0, 101, 0, 0, 17, 0, 0, 0, 10, 1, 0, 0, 17, 0, 0, 0, 10, 1, 0, 0, 17, 0, 0, 0, 20,
	];
	const GOLDEN_FULL_V2: &[u8] = &[
		76, 68, 75, 2, 111, 226, 140, 10, 182, 241, 179, 114, 193, 166, 162, 70, 174, 99, 247,
		79, 147, 30, 131, 101, 225, 90, 8, 156, 104, 214, 25, 0, 0, 0, 0, 0, 105, 85, 142, 208,
		0, 0, 0, 0, 6, 62, 198, 4, 127, 148, 65, 237, 125, 109, 48, 69, 64, 110, 149, 192, 124,
		216, 92, 119, 142, 75, 140, 239, 60, 167, 171, 172, 9, 185, 92, 112, 158, 229, 1, 7, 1,
		127, 0, 0, 1, 38, 7, 0, 2, 23, 48, 2, 249, 48, 138, 1, 146, 88, 195, 16, 73, 52, 79, 133,
		248, 157, 82, 41, 181, 49, 200, 69, 131, 111, 153, 176, 134, 1, 241, 19, 188, 224, 54,
		249, 2, 228, 147, 219, 241, 193, 13, 128, 243, 88, 30, 73, 4, 147, 11, 20, 4, 204, 108,
		19, 144, 14, 224, 117, 132, 116, 250, 148, 171, 232, 196, 205, 19, 2, 47, 139, 222, 77,
		26, 7, 32, 147, 85, 180, 167, 37, 10, 92, 81, 40, 232, 139, 132, 189, 220, 97, 154, 183,
		203, 168, 213, 105, 178, 64, 239, 228, 3, 255, 249, 123, 213, 117, 94, 238, 164, 32, 69,
		58, 20, 53, 82, 53, 211, 130, 246, 71, 47, 133, 104, 161, 139, 47, 5, 122, 20, 96, 41,
		117, 86, 2, 92, 189, 240, 100, 110, 93, 180, 234, 163, 152, 243, 101, 242, 234, 122, 14,
		61, 65, 155, 126, 3, 48, 227, 156, 233, 43, 221, 237, 202, 196, 249, 188, 0, 0, 0, 3, 0,
		0, 101, 0, 255, 128, 0, 0, 0, 0, 0, 0, 1, 0, 5, 254, 0, 30, 132, 128, 0, 0, 1, 2, 255,
		128, 0, 0, 0, 0, 0, 0, 3, 0, 5, 254, 0, 22, 227, 96, 0, 0, 1, 4, 255, 128, 0, 0, 0, 0, 0,
		0, 5, 0, 5, 254, 0, 15, 66, 64, 0, 0, 0, 6, 0, 40, 0, 0, 0, 0, 0, 0, 3, 232, 0, 0, 2, 43,
		0, 0, 0, 100, 0, 0, 0, 0, 5, 245, 225, 0, 101, 0, 0, 17, 0, 0, 0, 10, 1, 0, 0, 17, 0, 0,
		0, 10, 1, 0, 0, 17, 0, 0, 0, 20,
	];
	const GOLDEN_DELTA_V1: &[u8] = &[
		76, 68, 75, 1, 111, 226, 140, 10, 182, 241, 179, 114, 193, 166, 162, 70, 174, 99, 247,
		79, 147, 30, 131, 101, 225, 90, 8, 156, 104, 214, 25, 0, 0, 0, 0, 0, 105, 85, 142, 208,
		0, 0, 0, 6, 2, 198, 4, 127, 148, 65, 237, 125, 109, 48, 69, 64, 110, 149, 192, 124, 216,
		92, 119, 142, 75, 140, 239, 60, 167, 171, 172, 9, 185, 92, 112, 158, 229, 2, 249, 48,
		138, 1, 146, 88, 195, 16, 73, 52, 79, 133, 248, 157, 82, 41, 181, 49, 200, 69, 131, 111,
		153, 176, 134, 1, 241, 19, 188, 224, 54, 249, 2, 228, 147, 219, 241, 193, 13, 128, 243,
		88, 30, 73, 4, 147, 11, 20, 4, 204, 108, 19, 144, 14, 224, 117, 132, 116, 250, 148, 171,
		232, 196, 205, 19, 2, 47, 139, 222, 77, 26, 7, 32, 147, 85, 180, 167, 37, 10, 92, 81, 40,
		232, 139, 132, 189, 220, 97, 154, 183, 203, 168, 213, 105, 178, 64, 239, 228, 3, 255,
		249, 123, 213, 117, 94, 238, 164, 32, 69, 58, 20, 53, 82, 53, 211, 130, 246, 71, 47, 133,
		104, 161, 139, 47, 5, 122, 20, 96, 41, 117, 86, 2, 92, 189, 240, 100, 110, 93, 180, 234,
		163, 152, 243, 101, 242, 234, 122, 14, 61, 65, 155, 126, 3, 48, 227, 156, 233, 43, 221,
		237, 202, 196, 249, 188, 0, 0, 0, 3, 0, 0, 101, 0, 1, 0, 0, 1, 2, 3, 0, 0, 1, 4, 5, 0, 0,
		0, 6, 0, 40, 0, 0, 0, 0, 0, 0, 3, 232, 0, 0, 0, 10, 0, 0, 0, 100, 0, 0, 0, 0, 5, 245,
		225, 0, 101, 16, 0, 0, 2, 43, 0, 1, 1, 16, 0, 0, 2, 43, 0, 1, 1, 16, 0, 0, 2, 43, 0, 17,
		0, 0, 0, 20,
	];
	const GOLDEN_DELTA_V2: &[u8] = &[
		76, 68, 75, 2, 111, 226, 140, 10, 182, 241, 179, 114, 193, 166, 162, 70, 174, 99, 247,
		79, 147, 30, 131, 101, 225, 90, 8, 156, 104, 214, 25, 0, 0, 0, 0, 0, 105, 85, 142, 208,
		0, 0, 0, 0, 6, 62, 198, 4, 127, 148, 65, 237, 125, 109, 48, 69, 64, 110, 149, 192, 124,
		216, 92, 119, 142, 75, 140, 239, 60, 167, 171, 172, 9, 185, 92, 112, 158, 229, 1, 7, 1,
		127, 0, 0, 1, 38, 7, 0, 2, 23, 48, 2, 249, 48, 138, 1, 146, 88, 195, 16, 73, 52, 79, 133,
		248, 157, 82, 41, 181, 49, 200, 69, 131, 111, 153, 176, 134, 1, 241, 19, 188, 224, 54,
		249, 2, 228, 147, 219, 241, 193, 13, 128, 243, 88, 30, 73, 4, 147, 11, 20, 4, 204, 108,
		19, 144, 14, 224, 117, 132, 116, 250, 148, 171, 232, 196, 205, 19, 2, 47, 139, 222, 77,
		26, 7, 32, 147, 85, 180, 167, 37, 10, 92, 81, 40, 232, 139, 132, 189, 220, 97, 154, 183,
		203, 168, 213, 105, 178, 64, 239, 228, 3, 255, 249, 123, 213, 117, 94, 238, 164, 32, 69,
		58, 20, 53, 82, 53, 211, 130, 246, 71, 47, 133, 104, 161, 139, 47, 5, 122, 20, 96, 41,
		117, 86, 2, 92, 189, 240, 100, 110, 93, 180, 234, 163, 152, 243, 101, 242, 234, 122, 14,
		61, 65, 155, 126, 3, 48, 227, 156, 233, 43, 221, 237, 202, 196, 249, 188, 0, 0, 0, 3, 0,
		0, 101, 0, 255, 128, 0, 0, 0, 0, 0, 0, 1, 0, 5, 254, 0, 30, 132, 128, 0, 0, 1, 2, 255,
		128, 0, 0, 0, 0, 0, 0, 3, 0, 5, 254, 0, 22, 227, 96, 0, 0, 1, 4, 255, 128, 0, 0, 0, 0, 0,
		0, 5, 0, 5, 254, 0, 15, 66, 64, 0, 0, 0, 6, 0, 40, 0, 0, 0, 0, 0, 0, 3, 232, 0, 0, 0, 10,
		0, 0, 0, 100, 0, 0, 0, 0, 5, 245, 225, 0, 101, 16, 0, 0, 2, 43, 0, 1, 1, 16, 0, 0, 2, 43,
		0, 1, 1, 16, 0, 0, 2, 43, 0, 17, 0, 0, 0, 20,
	];

	let schema_sanitizer = SchemaSanitizer::new();
	let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
	let logger = Arc::new(TestLogger::new());
	let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

	let r1 = TEST_BASE_TS;
	let t_before = (r1 - SLOT_3H - 600) as u32;
	let t_after = (r1 - 600) as u32;
	{
		let (mut persister, receiver) = GossipPersister::new(logger.clone()).await;
		let cases: [(u64, u64, u64, u64, u32); 3] = [
			(101, 1, 2, 2_000_000, 10),
			(102, 3, 4, 1_500_000, 10),
			(103, 5, 6, 1_000_000, 20),
		];
		for (scid, a, b, cap, post_fee) in cases {
			let ann =
				generate_channel_announcement_between_nodes(scid, &test_secret_key(a), &test_secret_key(b));
			let u0 = generate_update(scid, false, t_before, 40, 1_000, 100_000_000, 555, 100);
			let u1 = generate_update(scid, true, t_after, 40, 1_000, 100_000_000, post_fee, 100);
			network_graph.update_channel_from_announcement_no_lookup(&ann).unwrap();
			network_graph.update_channel_unsigned(&u0.contents).unwrap();
			network_graph.update_channel_unsigned(&u1.contents).unwrap();
			receiver
				.send(GossipMessage::ChannelAnnouncement(ann, cap, Some(t_before)))
				.await
				.unwrap();
			receiver.send(GossipMessage::ChannelUpdate(u0, Some(t_before))).await.unwrap();
			receiver.send(GossipMessage::ChannelUpdate(u1, Some(t_after))).await.unwrap();
		}
		let na1 = make_node_announcement(
			1,
			t_after,
			NodeFeatures::from_be_bytes(vec![23, 48]),
			vec![SocketAddress::TcpIpV4 { addr: [127, 0, 0, 1], port: 9735 }],
		);
		network_graph.update_node_from_unsigned_announcement(&na1.contents).unwrap();
		receiver.send(GossipMessage::NodeAnnouncement(na1, Some(t_after))).await.unwrap();
		drop(receiver);
		persister.persist_gossip().await;
		tokio::task::spawn_blocking(move || drop(persister)).await.unwrap();
	}

	let snapshotter = Snapshotter::new(network_graph.clone(), logger.clone());
	let cache_path = cache_sanitizer.cache_path();
	let scopes = [SLOT_3H, u64::MAX];
	let report = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), r1)
		.await;

	assert!(!report.force_restamp_all);
	assert!(!report.stats.pruning_enabled);
	assert!(!report.stats.drain_active);
	assert!(!report.stats.dual_endpoints);
	assert_eq!(report.stats.legacy_v2_drain_at, None);
	assert!(!std::path::Path::new(&format!("{}/symlinks/v2/pruned", cache_path)).exists());
	assert!(!std::path::Path::new(&format!("{}/snapshots/v2/pruned", cache_path)).exists());
	assert_eq!(report.stats.candidate_channels, 3);
	assert_eq!(report.stats.kept_channels, 3);
	assert_eq!(report.stats.candidate_nodes, 6);
	assert_eq!(report.stats.kept_nodes, 6);
	assert_eq!(report.stats.max_channels, None);
	assert_eq!(report.stats.max_nodes, None);

	let client = crate::connect_to_db().await;
	for table in [
		"rgs_pruning_meta",
		"rgs_pruned_channels",
		"rgs_pruned_nodes",
		"rgs_pruning_events",
	] {
		let exists: bool = client
			.query_one(
				&format!("SELECT to_regclass(format('%I.{}', current_schema())) IS NOT NULL", table),
				&[],
			)
			.await
			.unwrap()
			.get(0);
		assert!(!exists, "Unpruned mode must not create {}", table);
	}

	assert_eq!(fs::read(format!("{}/symlinks/0.bin", cache_path)).unwrap(), GOLDEN_FULL_V1);
	assert_eq!(fs::read(format!("{}/symlinks/v2/0.bin", cache_path)).unwrap(), GOLDEN_FULL_V2);
	assert_eq!(
		fs::read(format!("{}/symlinks/{}.bin", cache_path, r1 - SLOT_3H)).unwrap(),
		GOLDEN_DELTA_V1
	);
	assert_eq!(
		fs::read(format!("{}/symlinks/v2/{}.bin", cache_path, r1 - SLOT_3H)).unwrap(),
		GOLDEN_DELTA_V2
	);

	let stats_json = fs::read_to_string(format!("{}/symlinks/snapshot_stats.json", cache_path)).unwrap();
	assert_eq!(crate::pruning_store::SnapshotStats::from_json(&stats_json), Ok(report.stats));

	clean_test_db().await;
}

#[tokio::test]
async fn test_pruning_caps_steady_state_and_omits_pruned_nodes() {
	let schema_sanitizer = SchemaSanitizer::new();
	let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
	let logger = Arc::new(TestLogger::new());
	let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

	let r1 = TEST_BASE_TS;
	let t1 = (r1 - 600) as u32;
	// 4 channels across 6 distinct nodes: (1,2) 5M, (2,3) 4M, (3,4) 3M, (5,6) 2M.
	// With max_nodes = 4, max_channels = 2: nodes {1,2,3,4} win; channels (1,2) and (2,3) win;
	// node 4 (incident only to dropped (3,4)) and nodes 5,6 are excluded from V_selected.
	seed_channel_with_updates(&network_graph, logger.clone(), 201, 1, 2, 5_000_000, t1, t1, 10, 11).await;
	seed_channel_with_updates(&network_graph, logger.clone(), 202, 2, 3, 4_000_000, t1, t1, 20, 21).await;
	seed_channel_with_updates(&network_graph, logger.clone(), 203, 3, 4, 3_000_000, t1, t1, 30, 31).await;
	seed_channel_with_updates(&network_graph, logger.clone(), 204, 5, 6, 2_000_000, t1, t1, 40, 41).await;

	for seed in 1..=6u64 {
		seed_node_announcement(
			&network_graph,
			logger.clone(),
			seed,
			t1,
			t1,
			NodeFeatures::from_be_bytes(vec![seed as u8]),
			vec![SocketAddress::TcpIpV4 { addr: [10, 0, 0, seed as u8], port: 9735 }],
		)
		.await;
	}

	// With max_channels=3 and max_nodes=3, the node cap decides: nodes {1,2,3} win over
	// {4,5,6}, keeping only channels 201 and 202 instead of 3 channels.
	let config = crate::pruning::PruningConfig {
		max_channels: Some(3),
		max_nodes: Some(3),
		..crate::pruning::PruningConfig::unbounded()
	};
	let snapshotter = Snapshotter::with_pruning(network_graph.clone(), logger.clone(), config);
	let cache_path = cache_sanitizer.cache_path();
	let scopes = [SLOT_3H, 2 * SLOT_3H, u64::MAX];

	let report1 = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), r1)
		.await;
	assert!(report1.force_restamp_all);
	assert!(report1.stats.dual_endpoints);
	assert_eq!(report1.stats.legacy_v2_drain_at, None);
	assert_eq!(report1.stats.kept_channels, 2);
	assert_eq!(report1.stats.kept_nodes, 3);
	assert_eq!(report1.stats.entered_channels, 0);

	let r2 = r1 + SLOT_3H;
	let report2 = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), r2)
		.await;
	assert!(report2.db_matches_published);
	assert!(!report2.force_restamp_all);
	assert!(report2.stats.dual_endpoints);

	// Both /v2/<ref_ts>.bin and /v2/pruned/<ref_ts>.bin resolve to valid empty_delta.lngossip.
	let dummy_v2_link = format!("{}/symlinks/v2/{}.bin", cache_path, r2);
	let dummy_pruned_link = format!("{}/symlinks/v2/pruned/{}.bin", cache_path, r2);
	assert_eq!(
		fs::read_link(&dummy_v2_link).unwrap().to_string_lossy(),
		"../../snapshots/v2/empty_delta.lngossip"
	);
	assert_eq!(
		fs::read_link(&dummy_pruned_link).unwrap().to_string_lossy(),
		"../../../snapshots/v2/pruned/empty_delta.lngossip"
	);
	let dummy_v2 = fs::read(&dummy_v2_link).unwrap();
	let dummy_pruned = fs::read(&dummy_pruned_link).unwrap();
	assert_eq!(dummy_v2, dummy_pruned);
	assert_eq!(wire_header_timestamp(&dummy_pruned), r2 as u32);

	// Unpruned /v2/0.bin and v1 /0.bin both contain all 4 channels and all 6 nodes.
	let full_client_logger = Arc::new(TestLogger::with_id("client_full".to_string()));
	let full_v1_graph = NetworkGraph::new(Network::Bitcoin, full_client_logger.clone());
	RapidGossipSync::new(&full_v1_graph, full_client_logger.clone())
		.update_network_graph_no_std(&fs::read(format!("{}/symlinks/0.bin", cache_path)).unwrap(), Some(r2))
		.unwrap();
	assert_eq!(full_v1_graph.read_only().channels().len(), 4);

	let full_client_graph = NetworkGraph::new(Network::Bitcoin, full_client_logger.clone());
	let full_rgs = RapidGossipSync::new(&full_client_graph, full_client_logger.clone());
	let full_unpruned_v2 = fs::read(format!("{}/symlinks/v2/0.bin", cache_path)).unwrap();
	assert_eq!(v2_wire_node_id_count(&full_unpruned_v2), 6);
	full_rgs.update_network_graph_no_std(&full_unpruned_v2, Some(r2)).unwrap();
	{
		let ro = full_client_graph.read_only();
		assert_eq!(ro.channels().len(), 4);
		for scid in [201u64, 202, 203, 204] {
			assert!(ro.channel(scid).is_some(), "unpruned /v2 must include channel {}", scid);
		}
		assert_eq!(ro.nodes().len(), 6);
	}

	// Pruned /v2/pruned/0.bin obeys max_nodes=3 / max_channels=3 -> keeps 2 channels and 3 nodes.
	let client_logger = Arc::new(TestLogger::with_id("client_caps".to_string()));
	let client_graph = NetworkGraph::new(Network::Bitcoin, client_logger.clone());
	let rgs = RapidGossipSync::new(&client_graph, client_logger.clone());
	let full_v2_pruned = fs::read(format!("{}/symlinks/v2/pruned/0.bin", cache_path)).unwrap();
	assert_eq!(v2_wire_node_id_count(&full_v2_pruned), 3);
	let synced_ts = rgs.update_network_graph_no_std(&full_v2_pruned, Some(r2)).unwrap();
	assert!(synced_ts <= r2 as u32);
	{
		let ro = client_graph.read_only();
		assert_eq!(ro.channels().len(), 2);
		assert!(ro.channel(201).is_some());
		assert!(ro.channel(202).is_some());
		assert_eq!(ro.nodes().len(), 3);
		for seed in [1u64, 2, 3] {
			let node = ro.node(&test_node_id(seed)).unwrap();
			assert_eq!(node.announcement_info.as_ref().unwrap().features(), &NodeFeatures::from_be_bytes(vec![seed as u8]));
		}
		assert!(ro.node(&test_node_id(5)).is_none());
		assert!(ro.node(&test_node_id(6)).is_none());
	}

	let r3 = r2 + SLOT_3H;
	let t3 = (r2 + 600) as u32;
	{
		let (mut persister, receiver) = GossipPersister::new(logger.clone()).await;
		let u201 = generate_update(201, false, t3, 40, 1_000, 100_000_000, 777, 100);
		let u204 = generate_update(204, false, t3, 40, 1_000, 100_000_000, 888, 100);
		network_graph.update_channel_unsigned(&u201.contents).unwrap();
		network_graph.update_channel_unsigned(&u204.contents).unwrap();
		receiver.send(GossipMessage::ChannelUpdate(u201, Some(t3))).await.unwrap();
		receiver.send(GossipMessage::ChannelUpdate(u204, Some(t3))).await.unwrap();

		let na5 = make_node_announcement(
			5,
			t3,
			NodeFeatures::from_be_bytes(vec![99]),
			vec![SocketAddress::TcpIpV4 { addr: [10, 0, 0, 99], port: 9735 }],
		);
		network_graph.update_node_from_unsigned_announcement(&na5.contents).unwrap();
		receiver.send(GossipMessage::NodeAnnouncement(na5, Some(t3))).await.unwrap();
		drop(receiver);
		persister.persist_gossip().await;
		tokio::task::spawn_blocking(move || drop(persister)).await.unwrap();
	}

	let report3 = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), r3)
		.await;
	assert!(report3.db_matches_published);
	assert!(!report3.force_restamp_all);
	logger.assert_log_contains(
		"rapid_gossip_sync_server::snapshot",
		&format!(
			"Persisting {}-second pruned snapshot: snapshot__calculated-at:{}__range:{}-scope__previous-sync:{}.lngossip (1 messages, 0 announcements, 1 updates (0 full, 1 incremental))",
			SLOT_3H, r3, SLOT_3H, r2
		),
		1,
	);
	logger.assert_log_contains(
		"rapid_gossip_sync_server::snapshot",
		&format!(
			"Persisting {}-second snapshot: snapshot__calculated-at:{}__range:{}-scope__previous-sync:{}.lngossip (2 messages, 0 announcements, 2 updates (0 full, 2 incremental))",
			SLOT_3H, r3, SLOT_3H, r2
		),
		1,
	);

	// Unpruned delta delivers both 201 and 204 updates plus node 5 update.
	let delta_v2_unpruned = fs::read(format!("{}/symlinks/v2/{}.bin", cache_path, r2)).unwrap();
	full_rgs.update_network_graph_no_std(&delta_v2_unpruned, Some(r3)).unwrap();
	{
		let ro = full_client_graph.read_only();
		assert_eq!(ro.channel(201).unwrap().one_to_two.as_ref().unwrap().fees.base_msat, 777);
		assert_eq!(ro.channel(204).unwrap().one_to_two.as_ref().unwrap().fees.base_msat, 888);
		assert_eq!(
			ro.node(&test_node_id(5)).unwrap().announcement_info.as_ref().unwrap().features(),
			&NodeFeatures::from_be_bytes(vec![99])
		);
	}

	// Pruned delta omits 204 and node 5 completely.
	let delta_v2_pruned = fs::read(format!("{}/symlinks/v2/pruned/{}.bin", cache_path, r2)).unwrap();
	assert_eq!(v2_wire_node_id_count(&delta_v2_pruned), 0);
	rgs.update_network_graph_no_std(&delta_v2_pruned, Some(r3)).unwrap();
	{
		let ro = client_graph.read_only();
		assert_eq!(ro.channels().len(), 2);
		assert_eq!(ro.channel(201).unwrap().one_to_two.as_ref().unwrap().fees.base_msat, 777);
		assert!(ro.channel(204).is_none());
		assert!(ro.node(&test_node_id(5)).is_none());
		assert!(ro.node(&test_node_id(6)).is_none());
	}
	client_logger.assert_log_contains(
		"lightning_rapid_gossip_sync::processing",
		"No existing channels for node_announcement",
		0,
	);

	clean_test_db().await;
}

#[tokio::test]
async fn test_pruning_channel_reentry_without_new_updates() {
	let schema_sanitizer = SchemaSanitizer::new();
	let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
	let logger = Arc::new(TestLogger::new());
	let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

	let r1 = TEST_BASE_TS;
	let t1 = (r1 - 600) as u32;
	seed_channel_with_updates(&network_graph, logger.clone(), 301, 1, 2, 3_000_000, t1, t1, 11, 12).await;
	seed_channel_with_updates(&network_graph, logger.clone(), 302, 2, 3, 2_000_000, t1, t1, 21, 22).await;
	seed_channel_with_updates(&network_graph, logger.clone(), 303, 4, 5, 1_000_000, t1, t1, 31, 32).await;

	let addr4 = SocketAddress::TcpIpV4 { addr: [192, 0, 2, 4], port: 9735 };
	let addr5 = SocketAddress::TcpIpV4 { addr: [192, 0, 2, 5], port: 9735 };
	let feat4 = NodeFeatures::from_be_bytes(vec![0x14, 0x24]);
	let feat5 = NodeFeatures::from_be_bytes(vec![0x15, 0x25]);
	seed_node_announcement(&network_graph, logger.clone(), 4, t1, t1, feat4.clone(), vec![addr4.clone()]).await;
	seed_node_announcement(&network_graph, logger.clone(), 5, t1, t1, feat5.clone(), vec![addr5.clone()]).await;

	let config = crate::pruning::PruningConfig {
		max_channels: Some(2),
		..crate::pruning::PruningConfig::unbounded()
	};
	let snapshotter = Snapshotter::with_pruning(network_graph.clone(), logger.clone(), config);
	let cache_path = cache_sanitizer.cache_path();
	let scopes = [SLOT_3H, 2 * SLOT_3H, u64::MAX];

	let report1 = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), r1)
		.await;
	assert!(report1.force_restamp_all);

	// Unpruned /v2/0.bin already contains 303 while /v2/pruned/0.bin omits it.
	let unpruned_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
	RapidGossipSync::new(&unpruned_graph, logger.clone())
		.update_network_graph_no_std(&fs::read(format!("{}/symlinks/v2/0.bin", cache_path)).unwrap(), Some(r1))
		.unwrap();
	assert!(unpruned_graph.read_only().channel(303).is_some());

	let client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let rgs = RapidGossipSync::new(&client_graph, logger.clone());
	let full_v2 = fs::read(format!("{}/symlinks/v2/pruned/0.bin", cache_path)).unwrap();
	rgs.update_network_graph_no_std(&full_v2, Some(r1)).unwrap();
	assert!(client_graph.read_only().channel(303).is_none());

	// Remove channel 301 from the server graph so 303 re-enters with ZERO new updates since R1.
	network_graph.channel_failed_permanent(301);
	let r2 = r1 + SLOT_3H;
	let report2 = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), r2)
		.await;
	assert!(report2.db_matches_published);
	assert!(!report2.force_restamp_all);
	assert_eq!(report2.stats.entered_channels, 1);
	assert_eq!(report2.stats.evicted_channels, 1);

	let delta_v2 = fs::read(format!("{}/symlinks/v2/pruned/{}.bin", cache_path, r1)).unwrap();
	assert_eq!(wire_header_timestamp(&delta_v2), r2 as u32);
	let applied_ts = rgs.update_network_graph_no_std(&delta_v2, Some(r2)).unwrap();
	assert_eq!(applied_ts, r2 as u32);

	let ro = client_graph.read_only();
	let ch303 = ro.channel(303).expect("re-entered channel 303 must be present");
	assert_eq!(ch303.one_to_two.as_ref().unwrap().fees.base_msat, 31);
	assert_eq!(ch303.two_to_one.as_ref().unwrap().fees.base_msat, 32);
	let n4 = ro.node(&test_node_id(4)).unwrap().announcement_info.as_ref().unwrap();
	let n5 = ro.node(&test_node_id(5)).unwrap().announcement_info.as_ref().unwrap();
	assert_eq!(n4.features(), &feat4);
	assert_eq!(n4.addresses(), &[addr4]);
	assert_eq!(n5.features(), &feat5);
	assert_eq!(n5.addresses(), &[addr5]);

	clean_test_db().await;
}

#[tokio::test]
async fn test_pruning_late_node_announcement_node_only_delta() {
	let schema_sanitizer = SchemaSanitizer::new();
	let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
	let logger = Arc::new(TestLogger::new());
	let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

	let r1 = TEST_BASE_TS;
	let t1 = (r1 - 600) as u32;
	seed_channel_with_updates(&network_graph, logger.clone(), 401, 1, 2, 2_000_000, t1, t1, 15, 25).await;

	let config = crate::pruning::PruningConfig {
		max_channels: Some(10),
		..crate::pruning::PruningConfig::unbounded()
	};
	let snapshotter = Snapshotter::with_pruning(network_graph.clone(), logger.clone(), config);
	let cache_path = cache_sanitizer.cache_path();
	let scopes = [SLOT_3H, 2 * SLOT_3H, u64::MAX];

	let report1 = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), r1)
		.await;
	assert!(report1.force_restamp_all);

	// Advance one steady slot so channel 401 has last_entered_at (r1) < r2 and will not be forced at r3.
	let r2 = r1 + SLOT_3H;
	let report2 = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), r2)
		.await;
	assert!(report2.db_matches_published);
	assert!(!report2.force_restamp_all);

	let client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let rgs = RapidGossipSync::new(&client_graph, logger.clone());
	let full_v2 = fs::read(format!("{}/symlinks/v2/pruned/0.bin", cache_path)).unwrap();
	rgs.update_network_graph_no_std(&full_v2, Some(r2)).unwrap();
	assert!(client_graph.read_only().node(&test_node_id(1)).unwrap().announcement_info.is_none());

	// Late node announcement arrives for node 1 with seen BEFORE r2 and zero channel updates.
	let r3 = r2 + SLOT_3H;
	let late_feat = NodeFeatures::from_be_bytes(vec![0xab, 0xcd]);
	let late_addr = SocketAddress::TcpIpV4 { addr: [198, 51, 100, 1], port: 9735 };
	seed_node_announcement(
		&network_graph,
		logger.clone(),
		1,
		t1,
		t1,
		late_feat.clone(),
		vec![late_addr.clone()],
	)
	.await;

	let report3 = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), r3)
		.await;
	assert!(report3.db_matches_published);
	assert!(!report3.force_restamp_all);
	logger.assert_log_contains(
		"rapid_gossip_sync_server::snapshot",
		&format!(
			"Persisting {}-second pruned snapshot: snapshot__calculated-at:{}__range:{}-scope__previous-sync:{}.lngossip (0 messages, 0 announcements, 0 updates (0 full, 0 incremental))",
			SLOT_3H, r3, SLOT_3H, r2
		),
		1,
	);

	let delta_v2 = fs::read(format!("{}/symlinks/v2/pruned/{}.bin", cache_path, r2)).unwrap();
	assert_eq!(wire_header_timestamp(&delta_v2), r3 as u32);
	let applied_ts = rgs.update_network_graph_no_std(&delta_v2, Some(r3)).unwrap();
	assert_eq!(applied_ts, r3 as u32);

	let ro = client_graph.read_only();
	let n1_info = ro
		.node(&test_node_id(1))
		.unwrap()
		.announcement_info
		.as_ref()
		.expect("late node_announcement must be delivered on node-only delta");
	assert_eq!(n1_info.features(), &late_feat);
	assert_eq!(n1_info.addresses(), &[late_addr]);

	clean_test_db().await;
}

#[tokio::test]
async fn test_pruning_coarsened_bucket_reentry() {
	let schema_sanitizer = SchemaSanitizer::new();
	let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
	let logger = Arc::new(TestLogger::new());
	let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

	let r_end = TEST_BASE_TS;
	let r_m15 = r_end - 5 * SLOT_3H;
	let r_m12 = r_end - 4 * SLOT_3H;
	let r_m9 = r_end - 3 * SLOT_3H;
	let r_m6 = r_end - 2 * SLOT_3H;
	let r_m3 = r_end - SLOT_3H;
	let t_seed = (r_m15 - 600) as u32;

	// Bootstrap at R-15h (< T_scope = R-12h) so eviction at R-9h must delete C's row for re-entry at R.
	seed_channel_with_updates(&network_graph, logger.clone(), 501, 1, 2, 2_000_000, t_seed, t_seed, 10, 11).await;
	seed_channel_with_updates(&network_graph, logger.clone(), 503, 3, 4, 1_000_000, t_seed, t_seed, 30, 31).await;
	let feat3 = NodeFeatures::from_be_bytes(vec![0x33]);
	let addr3 = SocketAddress::TcpIpV4 { addr: [203, 0, 113, 3], port: 9735 };
	seed_node_announcement(&network_graph, logger.clone(), 3, t_seed, t_seed, feat3.clone(), vec![addr3.clone()]).await;

	let config = crate::pruning::PruningConfig {
		max_channels: Some(2),
		..crate::pruning::PruningConfig::unbounded()
	};
	let snapshotter = Snapshotter::with_pruning(network_graph.clone(), logger.clone(), config);
	let cache_path = cache_sanitizer.cache_path();
	let scopes = [SLOT_3H, 2 * SLOT_3H, 4 * SLOT_3H, 8 * SLOT_3H, u64::MAX];

	let rep_m15 = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(20), r_m15)
		.await;
	assert!(rep_m15.force_restamp_all);

	let rep_m12 = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(20), r_m12)
		.await;
	assert!(!rep_m12.force_restamp_all);

	// At R-9h: B (3M, > 1.2 * 1M) enters and evicts C. Client does full sync at R-9h (misses C).
	let t_b = (r_m9 - 600) as u32;
	seed_channel_with_updates(&network_graph, logger.clone(), 502, 5, 6, 3_000_000, t_b, t_b, 20, 21).await;
	let rep_m9 = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(20), r_m9)
		.await;
	assert!(!rep_m9.force_restamp_all);

	let unpruned_at_m9_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
	RapidGossipSync::new(&unpruned_at_m9_graph, logger.clone())
		.update_network_graph_no_std(&fs::read(format!("{}/symlinks/v2/0.bin", cache_path)).unwrap(), Some(r_m9))
		.unwrap();
	assert!(unpruned_at_m9_graph.read_only().channel(503).is_some());

	let client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let rgs = RapidGossipSync::new(&client_graph, logger.clone());
	let full_at_m9 = fs::read(format!("{}/symlinks/v2/pruned/0.bin", cache_path)).unwrap();
	rgs.update_network_graph_no_std(&full_at_m9, Some(r_m9)).unwrap();
	assert!(client_graph.read_only().channel(503).is_none());

	// Step every single 3h slot so forward_gap never triggers!
	let rep_m6 = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(20), r_m6)
		.await;
	assert!(!rep_m6.force_restamp_all);

	let rep_m3 = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(20), r_m3)
		.await;
	assert!(!rep_m3.force_restamp_all);

	// At R: B leaves, so C re-enters with NO new updates since R-12h.
	network_graph.channel_failed_permanent(502);
	let rep_end = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(20), r_end)
		.await;
	assert!(!rep_end.force_restamp_all);

	// Client synced at R-9h fetches (R-9h).bin, which maps to the coarsened 12h bucket (T_scope = R-12h).
	let bucket_symlink = format!("{}/symlinks/v2/pruned/{}.bin", cache_path, r_m9);
	let target = fs::read_link(&bucket_symlink).unwrap();
	assert!(
		target.to_string_lossy().starts_with("../../../snapshots/v2/pruned/")
			&& target.to_string_lossy().contains(&format!("range:{}-scope", 4 * SLOT_3H)),
		"expected 12h pruned bucket, got {:?}",
		target
	);

	let delta_v2 = fs::read(&bucket_symlink).unwrap();
	assert_eq!(wire_header_timestamp(&delta_v2), r_end as u32);
	rgs.update_network_graph_no_std(&delta_v2, Some(r_end)).unwrap();

	let ro = client_graph.read_only();
	let ch503 = ro.channel(503).expect("coarsened bucket must re-emit C");
	assert_eq!(ch503.one_to_two.as_ref().unwrap().fees.base_msat, 30);
	assert_eq!(ch503.two_to_one.as_ref().unwrap().fees.base_msat, 31);
	let n3 = ro.node(&test_node_id(3)).unwrap().announcement_info.as_ref().unwrap();
	assert_eq!(n3.features(), &feat3);
	assert_eq!(n3.addresses(), &[addr3]);

	clean_test_db().await;
}

#[tokio::test]
async fn test_pruning_same_slot_restart_delivers_new_entry() {
	let schema_sanitizer = SchemaSanitizer::new();
	let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
	let logger = Arc::new(TestLogger::new());
	let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

	let r1 = TEST_BASE_TS;
	let t1 = (r1 - 600) as u32;
	seed_channel_with_updates(&network_graph, logger.clone(), 601, 1, 2, 3_000_000, t1, t1, 10, 11).await;
	seed_channel_with_updates(&network_graph, logger.clone(), 602, 2, 3, 2_000_000, t1, t1, 20, 21).await;

	let config = crate::pruning::PruningConfig {
		max_channels: Some(2),
		..crate::pruning::PruningConfig::unbounded()
	};
	let snapshotter = Snapshotter::with_pruning(network_graph.clone(), logger.clone(), config);
	let cache_path = cache_sanitizer.cache_path();
	let scopes = [SLOT_3H, 2 * SLOT_3H, u64::MAX];

	snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), r1)
		.await;

	let client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let rgs = RapidGossipSync::new(&client_graph, logger.clone());
	let full_v2 = fs::read(format!("{}/symlinks/v2/pruned/0.bin", cache_path)).unwrap();
	rgs.update_network_graph_no_std(&full_v2, Some(r1)).unwrap();
	assert!(client_graph.read_only().channel(603).is_none());

	// Server restarts in the SAME slot R1 (+60s) adding higher-capacity channel 603 (5M),
	// seeded with pre-R1 timestamp to prove last_entered_at == R1 >= T_scope == R1 delivers it.
	seed_channel_with_updates(&network_graph, logger.clone(), 603, 4, 5, 5_000_000, t1, t1, 30, 31).await;
	let rep_restart = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), r1 + 60)
		.await;
	assert!(rep_restart.db_matches_published);
	assert!(!rep_restart.force_restamp_all);
	assert_eq!(rep_restart.reference_timestamp, r1 as u32);

	let r2 = r1 + SLOT_3H;
	let rep_next = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), r2)
		.await;
	assert!(rep_next.db_matches_published);
	assert!(!rep_next.force_restamp_all);

	let delta_v2 = fs::read(format!("{}/symlinks/v2/pruned/{}.bin", cache_path, r1)).unwrap();
	rgs.update_network_graph_no_std(&delta_v2, Some(r2)).unwrap();
	let ro = client_graph.read_only();
	let ch603 = ro.channel(603).expect("same-slot entry 603 must be delivered at next slot");
	assert_eq!(ch603.one_to_two.as_ref().unwrap().fees.base_msat, 30);
	assert_eq!(ch603.two_to_one.as_ref().unwrap().fees.base_msat, 31);

	clean_test_db().await;
}

#[tokio::test]
async fn test_pruning_backward_clock_step_and_future_seen_clamp() {
	let schema_sanitizer = SchemaSanitizer::new();
	let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
	let logger = Arc::new(TestLogger::new());
	let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

	let r_09 = TEST_BASE_TS;
	let r_12 = r_09 + SLOT_3H;
	let r_15 = r_09 + 2 * SLOT_3H;
	let r_18 = r_09 + 3 * SLOT_3H;
	let r_21 = r_09 + 4 * SLOT_3H;
	let future_seen = (r_18 + 10 * 86_400) as u32;
	let old_ts = (r_09 - 600) as u32;

	// Channel 701 has future DB seen rows (+10 days from an earlier fast clock); 703 is normal.
	seed_channel_with_updates(&network_graph, logger.clone(), 701, 1, 2, 3_000_000, old_ts, future_seen, 10, 11).await;
	seed_channel_with_updates(&network_graph, logger.clone(), 703, 3, 4, 1_000_000, old_ts, old_ts, 30, 31).await;

	let config = crate::pruning::PruningConfig {
		max_channels: Some(2),
		..crate::pruning::PruningConfig::unbounded()
	};
	let snapshotter = Snapshotter::with_pruning(network_graph.clone(), logger.clone(), config);
	let cache_path = cache_sanitizer.cache_path();
	let scopes = [SLOT_3H, 2 * SLOT_3H, 4 * SLOT_3H, u64::MAX];

	// Bootstrap at 15:00 with 701 and 703, then advance to 18:00 adding 702 (5M) so 703 is evicted.
	snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(20), r_15)
		.await;
	seed_channel_with_updates(&network_graph, logger.clone(), 702, 5, 6, 5_000_000, old_ts, old_ts, 20, 21).await;
	let rep_18 = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(20), r_18)
		.await;
	assert!(!rep_18.force_restamp_all);

	// Pruned client syncs at 18:00: sees 701 and 702, misses 703; wire header clamped to 18:00.
	let client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let rgs = RapidGossipSync::new(&client_graph, logger.clone());
	let full_18 = fs::read(format!("{}/symlinks/v2/pruned/0.bin", cache_path)).unwrap();
	assert_eq!(wire_header_timestamp(&full_18), r_18 as u32);
	rgs.update_network_graph_no_std(&full_18, Some(r_18)).unwrap();
	assert!(client_graph.read_only().channel(703).is_none());

	let unpruned_18 = fs::read(format!("{}/symlinks/v2/0.bin", cache_path)).unwrap();
	assert_eq!(wire_header_timestamp(&unpruned_18), r_18 as u32);

	// Clock steps backward 9h to 09:00; 702 drops out so 703 re-enters with stamp_ts = 18:00.
	network_graph.channel_failed_permanent(702);
	let rep_09 = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(20), r_09)
		.await;
	assert!(rep_09.backward_step);
	assert!(rep_09.force_restamp_all);
	assert_eq!(rep_09.max_published_reference, r_18 as i64);

	let full_09 = fs::read(format!("{}/symlinks/v2/pruned/0.bin", cache_path)).unwrap();
	let delta_09 = fs::read(format!("{}/symlinks/v2/pruned/{}.bin", cache_path, r_09 - SLOT_3H)).unwrap();
	assert_eq!(wire_header_timestamp(&full_09), r_09 as u32);
	assert_eq!(wire_header_timestamp(&delta_09), r_09 as u32);

	// Step every 3h slot forward through 12:00, 15:00, 18:00, 21:00 with zero restamps.
	for ts in [r_12, r_15, r_18, r_21] {
		let rep = snapshotter
			.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(20), ts)
			.await;
		assert!(rep.db_matches_published, "mismatch at {}", ts);
		assert!(!rep.forward_gap, "unexpected forward_gap at {}", ts);
		assert!(!rep.backward_step, "unexpected backward_step at {}", ts);
		assert!(!rep.force_restamp_all, "unexpected restamp at {}", ts);
	}

	// Client synced at 18:00 fetches 18:00.bin at 21:00 and receives 703!
	let delta_from_18 = fs::read(format!("{}/symlinks/v2/pruned/{}.bin", cache_path, r_18)).unwrap();
	assert_eq!(wire_header_timestamp(&delta_from_18), r_21 as u32);
	rgs.update_network_graph_no_std(&delta_from_18, Some(r_21)).unwrap();
	let ro = client_graph.read_only();
	let ch703 = ro.channel(703).expect("monotonic stamp_ts must deliver 703 after backward clock step");
	assert_eq!(ch703.one_to_two.as_ref().unwrap().fees.base_msat, 30);
	assert_eq!(ch703.two_to_one.as_ref().unwrap().fees.base_msat, 31);

	clean_test_db().await;
}

#[tokio::test]
async fn test_pruning_publish_mismatch_and_pitr_recovery() {
	let schema_sanitizer = SchemaSanitizer::new();
	let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
	let logger = Arc::new(TestLogger::new());
	let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

	let mut now = TEST_BASE_TS;
	let t1 = (now - 600) as u32;
	seed_channel_with_updates(&network_graph, logger.clone(), 801, 1, 2, 2_000_000, t1, t1, 10, 11).await;
	let feat1 = NodeFeatures::from_be_bytes(vec![0x81, 0x82]);
	let addr1 = SocketAddress::TcpIpV4 { addr: [192, 0, 2, 81], port: 9735 };
	seed_node_announcement(&network_graph, logger.clone(), 1, t1, t1, feat1.clone(), vec![addr1.clone()]).await;

	let config = crate::pruning::PruningConfig {
		max_channels: Some(10),
		..crate::pruning::PruningConfig::unbounded()
	};
	let snapshotter = Snapshotter::with_pruning(network_graph.clone(), logger.clone(), config);
	let cache_path = cache_sanitizer.cache_path();
	let scopes = [SLOT_3H, 2 * SLOT_3H, u64::MAX];

	snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), now)
		.await;

	let client = crate::connect_to_db().await;

	// (a) PITR to before pruning was enabled (pruning tables dropped, disk snapshot_stats.json still present)
	// AND (b) PITR with network_graph.bin kept (node_announcements deleted in DB, kept in network_graph).
	client
		.batch_execute(
			"DROP TABLE rgs_pruning_meta, rgs_pruned_channels, rgs_pruned_nodes, rgs_pruning_events; \
			 DELETE FROM node_announcements;",
		)
		.await
		.unwrap();

	now += SLOT_3H;
	let rep_pitr = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), now)
		.await;
	assert!(rep_pitr.force_restamp_all);

	for variant in ["v2", "v2/pruned"] {
		let fresh_client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
		let fresh_rgs = RapidGossipSync::new(&fresh_client_graph, logger.clone());
		let full_v2 = fs::read(format!("{}/symlinks/{}/0.bin", cache_path, variant)).unwrap();
		fresh_rgs.update_network_graph_no_std(&full_v2, Some(now)).unwrap();
		let fresh_ro = fresh_client_graph.read_only();
		let n1_info = fresh_ro
			.node(&test_node_id(1))
			.unwrap()
			.announcement_info
			.as_ref()
			.expect("T=0 full sync must preserve v2 node details even when node_announcements table lacks the row");
		assert_eq!(n1_info.features(), &feat1);
		assert_eq!(n1_info.addresses(), &[addr1.clone()]);
	}

	// Step one steady cycle before each recovery case so 801's stamp is strictly older than prev_slot.
	now += SLOT_3H;
	let steady_c = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), now)
		.await;
	assert!(!steady_c.force_restamp_all);
	let prev_slot_c = now;
	fs::remove_file(format!("{}/symlinks/snapshot_stats.json", cache_path)).unwrap();
	now += SLOT_3H;
	let rep_missing_stats = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), now)
		.await;
	assert!(!rep_missing_stats.db_matches_published);
	assert!(rep_missing_stats.force_restamp_all);
	{
		let delta_client = NetworkGraph::new(Network::Bitcoin, logger.clone());
		let delta_rgs = RapidGossipSync::new(&delta_client, logger.clone());
		let delta_v2 = fs::read(format!("{}/symlinks/v2/pruned/{}.bin", cache_path, prev_slot_c)).unwrap();
		assert_eq!(wire_header_timestamp(&delta_v2), now as u32);
		delta_rgs.update_network_graph_no_std(&delta_v2, Some(now)).unwrap();
		assert!(delta_client.read_only().channel(801).is_some());
	}

	now += SLOT_3H;
	let steady_d = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), now)
		.await;
	assert!(!steady_d.force_restamp_all);
	let prev_slot_d = now;
	client
		.execute("UPDATE rgs_pruning_meta SET last_publish_nonce = last_publish_nonce + 1 WHERE id = 1", &[])
		.await
		.unwrap();
	now += SLOT_3H;
	let rep_crash = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), now)
		.await;
	assert!(!rep_crash.db_matches_published);
	assert!(rep_crash.force_restamp_all);
	{
		let delta_client = NetworkGraph::new(Network::Bitcoin, logger.clone());
		let delta_rgs = RapidGossipSync::new(&delta_client, logger.clone());
		let delta_v2 = fs::read(format!("{}/symlinks/v2/pruned/{}.bin", cache_path, prev_slot_d)).unwrap();
		assert_eq!(wire_header_timestamp(&delta_v2), now as u32);
		delta_rgs.update_network_graph_no_std(&delta_v2, Some(now)).unwrap();
		assert!(delta_client.read_only().channel(801).is_some());
	}

	now += SLOT_3H;
	let steady_e = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), now)
		.await;
	assert!(!steady_e.force_restamp_all);
	let prev_slot_e = now;
	now += 2 * SLOT_3H;
	let rep_gap = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), now)
		.await;
	assert!(rep_gap.db_matches_published);
	assert!(rep_gap.forward_gap);
	assert!(rep_gap.force_restamp_all);
	{
		let delta_client = NetworkGraph::new(Network::Bitcoin, logger.clone());
		let delta_rgs = RapidGossipSync::new(&delta_client, logger.clone());
		let delta_v2 = fs::read(format!("{}/symlinks/v2/pruned/{}.bin", cache_path, prev_slot_e)).unwrap();
		assert_eq!(wire_header_timestamp(&delta_v2), now as u32);
		delta_rgs.update_network_graph_no_std(&delta_v2, Some(now)).unwrap();
		assert!(delta_client.read_only().channel(801).is_some());
	}

	clean_test_db().await;
}

#[tokio::test]
async fn test_pruning_managed_reminders_use_captured_enabled_flags() {
	let schema_sanitizer = SchemaSanitizer::new();
	let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
	let logger = Arc::new(TestLogger::new());
	let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

	let r1 = TEST_BASE_TS;
	let reminder_age = config::CHANNEL_REMINDER_AGE.as_secs();
	let old_ts = (r1 - reminder_age - 600) as u32;
	{
		let (mut persister, receiver) = GossipPersister::new(logger.clone()).await;
		let ann = generate_channel_announcement_between_nodes(901, &test_secret_key(1), &test_secret_key(2));
		let u0 = generate_update(901, false, old_ts, 40, 1_000, 100_000_000, 10, 100);
		let mut u1 = generate_update(901, true, old_ts, 40, 1_000, 100_000_000, 20, 100);
		u1.contents.channel_flags |= 2;
		network_graph.update_channel_from_announcement_no_lookup(&ann).unwrap();
		network_graph.update_channel_unsigned(&u0.contents).unwrap();
		network_graph.update_channel_unsigned(&u1.contents).unwrap();
		receiver.send(GossipMessage::ChannelAnnouncement(ann, 2_000_000, Some(old_ts))).await.unwrap();
		receiver.send(GossipMessage::ChannelUpdate(u0, Some(old_ts))).await.unwrap();
		receiver.send(GossipMessage::ChannelUpdate(u1, Some(old_ts))).await.unwrap();
		drop(receiver);
		persister.persist_gossip().await;
		tokio::task::spawn_blocking(move || drop(persister)).await.unwrap();
	}

	let config = crate::pruning::PruningConfig {
		max_channels: Some(10),
		..crate::pruning::PruningConfig::unbounded()
	};
	let snapshotter = Snapshotter::with_pruning(network_graph.clone(), logger.clone(), config);
	let cache_path = cache_sanitizer.cache_path();
	// 54h scope (> 50h) triggers should_snapshot_include_reminders in managed mode.
	let scope_54h = 18 * SLOT_3H;
	let scopes = [SLOT_3H, scope_54h, u64::MAX];

	snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(25), r1)
		.await;
	let r2 = r1 + SLOT_3H;
	let rep2 = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(25), r2)
		.await;
	assert!(!rep2.force_restamp_all);

	let client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let rgs = RapidGossipSync::new(&client_graph, logger.clone());
	let full_v2 = fs::read(format!("{}/symlinks/v2/0.bin", cache_path)).unwrap();
	rgs.update_network_graph_no_std(&full_v2, Some(r2)).unwrap();

	let r3 = r2 + SLOT_3H;
	let rep3 = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(25), r3)
		.await;
	assert!(!rep3.force_restamp_all);

	// Step to the next 5th-day midnight (day 20455 % 5 == 0) so the 3h scope triggers reminders.
	let day5_midnight = 20_455u64 * 86_400;
	let mut cur = r3;
	while cur + SLOT_3H <= day5_midnight {
		cur += SLOT_3H;
		let rep = snapshotter
			.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(25), cur)
			.await;
		assert!(!rep.force_restamp_all);
	}
	assert_eq!(cur, day5_midnight);
	logger.assert_log_contains(
		"rapid_gossip_sync_server::snapshot",
		&format!(
			"Persisting {}-second pruned snapshot: snapshot__calculated-at:{}__range:{}-scope__previous-sync:{}.lngossip (2 messages, 0 announcements, 2 updates (0 full, 2 incremental))",
			SLOT_3H,
			day5_midnight,
			SLOT_3H,
			day5_midnight - SLOT_3H
		),
		1,
	);
	logger.assert_log_contains(
		"rapid_gossip_sync_server::snapshot",
		&format!(
			"Persisting {}-second snapshot: snapshot__calculated-at:{}__range:{}-scope__previous-sync:{}.lngossip (2 messages, 0 announcements, 2 updates (0 full, 2 incremental))",
			SLOT_3H,
			day5_midnight,
			SLOT_3H,
			day5_midnight - SLOT_3H
		),
		1,
	);
	for variant in ["v2", "v2/pruned"] {
		let reminder_v2 =
			fs::read(format!("{}/symlinks/{}/{}.bin", cache_path, variant, day5_midnight - SLOT_3H))
				.unwrap();
		rgs.update_network_graph_no_std(&reminder_v2, Some(day5_midnight)).unwrap();
		let ro = client_graph.read_only();
		let ch = ro.channel(901).unwrap();
		assert!(ch.one_to_two.as_ref().unwrap().enabled);
		assert!(!ch.two_to_one.as_ref().unwrap().enabled);
	}

	clean_test_db().await;
}

const SLOT_1D: u64 = 86_400;

async fn refresh_channel_keepalive<L: std::ops::Deref + Clone + Send + Sync + 'static>(
	network_graph: &NetworkGraph<L>,
	logger: L,
	scid: u64,
	ts: u32,
	fee_dir0: u32,
	fee_dir1: u32,
) where L::Target: lightning::util::logger::Logger {
	let (mut persister, receiver) = GossipPersister::new(logger).await;
	let u0 = generate_update(scid, false, ts, 40, 1_000, 100_000_000, fee_dir0, 100);
	let u1 = generate_update(scid, true, ts, 40, 1_000, 100_000_000, fee_dir1, 200);
	network_graph.update_channel_unsigned(&u0.contents).unwrap();
	network_graph.update_channel_unsigned(&u1.contents).unwrap();
	receiver.send(GossipMessage::ChannelUpdate(u0, Some(ts))).await.unwrap();
	receiver.send(GossipMessage::ChannelUpdate(u1, Some(ts))).await.unwrap();
	drop(receiver);
	persister.persist_gossip().await;
	tokio::task::spawn_blocking(move || drop(persister)).await.unwrap();
}

fn assert_network_graphs_equivalent<L: std::ops::Deref>(
	actual: &NetworkGraph<L>,
	expected: &NetworkGraph<L>,
	context: &str,
) where
	L::Target: lightning::util::logger::Logger,
{
	let ro_actual = actual.read_only();
	let ro_expected = expected.read_only();

	let actual_scids: std::collections::BTreeSet<u64> =
		ro_actual.channels().unordered_iter().map(|(&scid, _)| scid).collect();
	let expected_scids: std::collections::BTreeSet<u64> =
		ro_expected.channels().unordered_iter().map(|(&scid, _)| scid).collect();
	assert_eq!(actual_scids, expected_scids, "{}: channel SCID sets differ", context);

	for scid in expected_scids {
		let ch_a = ro_actual.channel(scid).unwrap();
		let ch_e = ro_expected.channel(scid).unwrap();
		assert_eq!(ch_a.node_one, ch_e.node_one, "{}: scid {} node_one", context, scid);
		assert_eq!(ch_a.node_two, ch_e.node_two, "{}: scid {} node_two", context, scid);
		assert_eq!(
			ch_a.capacity_sats, ch_e.capacity_sats,
			"{}: scid {} capacity_sats",
			context, scid
		);
		for (dir_name, dir_a, dir_e) in [
			("one_to_two", ch_a.one_to_two.as_ref(), ch_e.one_to_two.as_ref()),
			("two_to_one", ch_a.two_to_one.as_ref(), ch_e.two_to_one.as_ref()),
		] {
			match (dir_a, dir_e) {
				(Some(a), Some(e)) => {
					assert_eq!(a.enabled, e.enabled, "{}: scid {} {} enabled", context, scid, dir_name);
					assert_eq!(a.cltv_expiry_delta, e.cltv_expiry_delta, "{}: scid {} {} cltv", context, scid, dir_name);
					assert_eq!(a.htlc_minimum_msat, e.htlc_minimum_msat, "{}: scid {} {} htlc_min", context, scid, dir_name);
					assert_eq!(a.htlc_maximum_msat, e.htlc_maximum_msat, "{}: scid {} {} htlc_max", context, scid, dir_name);
					assert_eq!(a.fees.base_msat, e.fees.base_msat, "{}: scid {} {} fee_base", context, scid, dir_name);
					assert_eq!(a.fees.proportional_millionths, e.fees.proportional_millionths, "{}: scid {} {} fee_prop", context, scid, dir_name);
				}
				(None, None) => {}
				_ => panic!("{}: scid {} {} presence mismatch", context, scid, dir_name),
			}
		}
	}

	let actual_nodes: std::collections::BTreeSet<NodeId> =
		ro_actual.nodes().unordered_iter().map(|(&id, _)| id).collect();
	let expected_nodes: std::collections::BTreeSet<NodeId> =
		ro_expected.nodes().unordered_iter().map(|(&id, _)| id).collect();
	assert_eq!(actual_nodes, expected_nodes, "{}: node sets differ", context);

	for node_id in expected_nodes {
		let n_a = ro_actual.node(&node_id).unwrap().announcement_info.as_ref();
		let n_e = ro_expected.node(&node_id).unwrap().announcement_info.as_ref();
		match (n_a, n_e) {
			(Some(a), Some(e)) => {
				assert_eq!(a.features(), e.features(), "{}: node {} features", context, node_id);
				let mut addrs_a = a.addresses().to_vec();
				let mut addrs_e = e.addresses().to_vec();
				addrs_a.sort_by_key(|addr| addr.encode());
				addrs_e.sort_by_key(|addr| addr.encode());
				assert_eq!(addrs_a, addrs_e, "{}: node {} addresses", context, node_id);
			}
			(None, None) => {}
			_ => panic!("{}: node {} announcement_info presence mismatch", context, node_id),
		}
	}
}

async fn seed_legacy_v1_pruning_state(
	client: &tokio_postgres::Client,
	cache_path: &str,
	ref_ts: u64,
	update_time: u64,
	nonce: i64,
	kept_scids: &[u64],
	kept_nodes: &[(NodeId, Option<u32>)],
) {
	// Real 8-column pre-dual-endpoint rgs_pruning_meta table (no legacy_v2_drain_at column).
	client
		.batch_execute(
			"
			CREATE TABLE rgs_pruning_meta (
				id integer PRIMARY KEY CHECK (id = 1),
				state_version integer NOT NULL,
				pruning_active boolean NOT NULL,
				last_reference_timestamp bigint NOT NULL,
				max_published_reference bigint NOT NULL,
				last_publish_nonce bigint NOT NULL,
				last_update_time bigint NOT NULL,
				disabled_at bigint
			);
			CREATE TABLE rgs_pruned_channels (
				short_channel_id bigint PRIMARY KEY,
				last_entered_at bigint NOT NULL,
				first_disabled_at bigint
			);
			CREATE TABLE rgs_pruned_nodes (
				public_key varchar(66) PRIMARY KEY,
				details_entered_at bigint
			);
			CREATE TABLE rgs_pruning_events (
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

	client
		.execute(
			"INSERT INTO rgs_pruning_meta \
			 (id, state_version, pruning_active, last_reference_timestamp, max_published_reference, last_publish_nonce, last_update_time, disabled_at) \
			 VALUES (1, 1, true, $1, $1, $2, $3, NULL)",
			&[&(ref_ts as i64), &nonce, &(update_time as i64)],
		)
		.await
		.unwrap();
	for &scid in kept_scids {
		client
			.execute(
				"INSERT INTO rgs_pruned_channels (short_channel_id, last_entered_at, first_disabled_at) \
				 VALUES ($1, $2, NULL)",
				&[&(scid as i64), &(ref_ts as i64)],
			)
			.await
			.unwrap();
	}
	for &(node_id, details_entered_at) in kept_nodes {
		client
			.execute(
				"INSERT INTO rgs_pruned_nodes (public_key, details_entered_at) VALUES ($1, $2)",
				&[
					&node_id.as_slice().to_lower_hex_string(),
					&details_entered_at.map(i64::from),
				],
			)
			.await
			.unwrap();
	}

	write_legacy_v1_stats_files(cache_path, ref_ts, update_time, nonce, kept_scids.len(), kept_nodes.len());
}

fn write_legacy_v1_stats_files(
	cache_path: &str,
	ref_ts: u64,
	update_time: u64,
	nonce: i64,
	kept_channels: usize,
	kept_nodes: usize,
) {
	let symlinks_dir = format!("{}/symlinks", cache_path);
	fs::create_dir_all(&symlinks_dir).unwrap();
	fs::write(format!("{}/update_time.txt", symlinks_dir), format!("{}", update_time)).unwrap();
	// Exact 22-field legacy JSON (no dual_endpoints or legacy_v2_drain_at).
	let legacy_json = format!(
		"{{\n\
  \"reference_timestamp\": {ref_ts},\n\
  \"max_published_reference\": {ref_ts},\n\
  \"update_time\": {update_time},\n\
  \"publish_nonce\": {nonce},\n\
  \"pruning_enabled\": true,\n\
  \"drain_active\": false,\n\
  \"candidate_channels\": 2,\n\
  \"kept_channels\": {kept_channels},\n\
  \"max_channels\": 1,\n\
  \"candidate_nodes\": 4,\n\
  \"kept_nodes\": {kept_nodes},\n\
  \"max_nodes\": null,\n\
  \"pinned_nodes_count\": 1,\n\
  \"pinned_channels\": 1,\n\
  \"entered_channels\": 0,\n\
  \"evicted_channels\": 0,\n\
  \"entered_nodes\": 0,\n\
  \"evicted_nodes\": 0,\n\
  \"entered_channels_7d\": 0,\n\
  \"evicted_channels_7d\": 0,\n\
  \"entered_nodes_7d\": 0,\n\
  \"evicted_nodes_7d\": 0\n\
}}\n"
	);
	fs::write(format!("{}/snapshot_stats.json", symlinks_dir), legacy_json).unwrap();
}

#[tokio::test]
async fn test_dual_mode_v2_matches_unpruned_branch_including_reminder_plus_pruned_reentry() {
	let schema_sanitizer = SchemaSanitizer::new();
	let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
	let logger = Arc::new(TestLogger::new());
	let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

	// Pick a 5th-day midnight (20455 % 5 == 0) so the 3h scope triggers reminders!
	let day5_midnight = 20_455u64 * SLOT_1D;
	let r1 = day5_midnight - SLOT_3H;
	let r2 = day5_midnight;
	let reminder_age = config::CHANNEL_REMINDER_AGE.as_secs();
	let old_ts = (r1 - reminder_age - 1_800) as u32;
	let fresh_ts = (r1 - 600) as u32;
	let scope_54h = 18 * SLOT_3H;
	let scopes = [SLOT_3H, scope_54h, u64::MAX];

	// 1501 (5M, fresh): kept in cycle 1, then closed before cycle 2 so 1502 re-enters.
	seed_channel_with_updates(&network_graph, logger.clone(), 1501, 1, 2, 5_000_000, fresh_ts, fresh_ts, 10, 11).await;
	// 1502 (3M, old_ts, dir0 enabled, dir1 disabled): evicted at r1, re-enters at r2 ->
	// simultaneously requires_reminder == true AND pruned_reentered == true!
	{
		let (mut persister, receiver) = GossipPersister::new(logger.clone()).await;
		let ann = generate_channel_announcement_between_nodes(1502, &test_secret_key(3), &test_secret_key(4));
		let u0 = generate_update(1502, false, old_ts, 40, 1_000, 100_000_000, 20, 100);
		let mut u1 = generate_update(1502, true, old_ts, 40, 1_000, 100_000_000, 21, 100);
		u1.contents.channel_flags |= 2;
		network_graph.update_channel_from_announcement_no_lookup(&ann).unwrap();
		network_graph.update_channel_unsigned(&u0.contents).unwrap();
		network_graph.update_channel_unsigned(&u1.contents).unwrap();
		receiver.send(GossipMessage::ChannelAnnouncement(ann, 3_000_000, Some(old_ts))).await.unwrap();
		receiver.send(GossipMessage::ChannelUpdate(u0, Some(old_ts))).await.unwrap();
		receiver.send(GossipMessage::ChannelUpdate(u1, Some(old_ts))).await.unwrap();
		drop(receiver);
		persister.persist_gossip().await;
		tokio::task::spawn_blocking(move || drop(persister)).await.unwrap();
	}
	// 1503 (4M, fresh): kept in both cycles, gets mutated fee update before r2.
	seed_channel_with_updates(&network_graph, logger.clone(), 1503, 5, 6, 4_000_000, fresh_ts, fresh_ts, 30, 31).await;
	// 1504 (1M, old_ts): stays evicted in both cycles, requires_reminder == true.
	seed_channel_with_updates(&network_graph, logger.clone(), 1504, 7, 8, 1_000_000, old_ts, old_ts, 40, 41).await;

	let feat3 = NodeFeatures::from_be_bytes(vec![0x33]);
	let addr3 = SocketAddress::TcpIpV4 { addr: [192, 0, 2, 33], port: 9735 };
	seed_node_announcement(&network_graph, logger.clone(), 3, old_ts, old_ts, feat3.clone(), vec![addr3.clone()]).await;
	let feat5 = NodeFeatures::from_be_bytes(vec![0x55]);
	let addr5 = SocketAddress::TcpIpV4 { addr: [192, 0, 2, 55], port: 9735 };
	seed_node_announcement(&network_graph, logger.clone(), 5, fresh_ts, fresh_ts, feat5, vec![addr5]).await;

	let cache_dual = format!("{}/dual", cache_sanitizer.cache_path());
	let cache_branch_a = format!("{}/branch_a", cache_sanitizer.cache_path());
	let dual_cfg = crate::pruning::PruningConfig {
		max_channels: Some(2),
		..crate::pruning::PruningConfig::unbounded()
	};
	let snap_dual = Snapshotter::with_pruning(network_graph.clone(), logger.clone(), dual_cfg);

	// Cycle 1 (r1): keeps {1501, 1503}; 1502 and 1504 are excluded from v2/pruned.
	snap_dual
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_dual, Some(25), r1)
		.await;
	let client_pruned = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let rgs_pruned = RapidGossipSync::new(&client_pruned, logger.clone());
	rgs_pruned
		.update_network_graph_no_std(&fs::read(format!("{}/symlinks/v2/pruned/0.bin", cache_dual)).unwrap(), Some(r1))
		.unwrap();
	assert!(client_pruned.read_only().channel(1502).is_none());

	// Baseline unpruned client synced at r1 before cycle 2 changes.
	let client_dual_3h = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let client_branch_a_3h = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let client_dual_54h = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let client_branch_a_54h = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let full_at_r1 = fs::read(format!("{}/symlinks/v2/0.bin", cache_dual)).unwrap();
	for g in [&client_dual_3h, &client_branch_a_3h, &client_dual_54h, &client_branch_a_54h] {
		RapidGossipSync::new(g, logger.clone())
			.update_network_graph_no_std(&full_at_r1, Some(r1))
			.unwrap();
	}

	// Before r2: close 1501 (so 1502 re-enters pruned set with requires_reminder=true) and update 1503 + node 5.
	network_graph.channel_failed_permanent(1501);
	let t2 = (r1 + 600) as u32;
	{
		let (mut persister, receiver) = GossipPersister::new(logger.clone()).await;
		let u1503 = generate_update(1503, false, t2, 40, 1_000, 100_000_000, 333, 100);
		network_graph.update_channel_unsigned(&u1503.contents).unwrap();
		receiver.send(GossipMessage::ChannelUpdate(u1503, Some(t2))).await.unwrap();
		let na5 = make_node_announcement(
			5,
			t2,
			NodeFeatures::from_be_bytes(vec![0x56]),
			vec![SocketAddress::TcpIpV4 { addr: [192, 0, 2, 56], port: 9735 }],
		);
		network_graph.update_node_from_unsigned_announcement(&na5.contents).unwrap();
		receiver.send(GossipMessage::NodeAnnouncement(na5, Some(t2))).await.unwrap();
		drop(receiver);
		persister.persist_gossip().await;
		tokio::task::spawn_blocking(move || drop(persister)).await.unwrap();
	}

	// Run Dual Mode at r2.
	let rep_dual = snap_dual
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_dual, Some(25), r2)
		.await;
	assert!(rep_dual.db_matches_published);
	assert!(!rep_dual.force_restamp_all);

	// Confirm 1502 truly had pruned_reentered == true by decoding v2/pruned/{r1}.bin.
	let pruned_delta_3h = fs::read(format!("{}/symlinks/v2/pruned/{}.bin", cache_dual, r1)).unwrap();
	rgs_pruned.update_network_graph_no_std(&pruned_delta_3h, Some(r2)).unwrap();
	let ro_pruned = client_pruned.read_only();
	let ch1502_pruned = ro_pruned
		.channel(1502)
		.expect("1502 must re-enter v2/pruned delta");
	assert!(ch1502_pruned.one_to_two.as_ref().unwrap().enabled);
	assert!(!ch1502_pruned.two_to_one.as_ref().unwrap().enabled);

	// Drop pruning tables and run the unpruned branch on the exact same DB + NetworkGraph at r2.
	let client = crate::connect_to_db().await;
	client
		.batch_execute("DROP TABLE rgs_pruning_meta, rgs_pruned_channels, rgs_pruned_nodes, rgs_pruning_events;")
		.await
		.unwrap();
	let snap_unpruned = Snapshotter::new(network_graph.clone(), logger.clone());
	let rep_a = snap_unpruned
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_branch_a, Some(25), r2)
		.await;
	assert!(!rep_a.stats.dual_endpoints);

	// Compare both wire header/counts and decoded /v2 across every scope: full (0.bin), 3h, and 54h!
	let dual_full_bytes = fs::read(format!("{}/symlinks/v2/0.bin", cache_dual)).unwrap();
	let unpruned_full_bytes = fs::read(format!("{}/symlinks/v2/0.bin", cache_branch_a)).unwrap();
	let dual_full_wire = v2_wire_summary(&dual_full_bytes);
	let unpruned_full_wire = v2_wire_summary(&unpruned_full_bytes);
	assert_eq!(dual_full_wire, unpruned_full_wire, "full scope (T=0) wire summary mismatch");

	let full_dual = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let full_a = NetworkGraph::new(Network::Bitcoin, logger.clone());
	RapidGossipSync::new(&full_dual, logger.clone())
		.update_network_graph_no_std(&dual_full_bytes, Some(r2))
		.unwrap();
	RapidGossipSync::new(&full_a, logger.clone())
		.update_network_graph_no_std(&unpruned_full_bytes, Some(r2))
		.unwrap();
	assert_network_graphs_equivalent(&full_dual, &full_a, "full scope (T=0)");

	// 3h delta: if forced_reentry leaked onto 1502 in /v2/, announcement_count would be 1 instead of 0
	// and header_timestamp would jump to r2 instead of matching the unpruned branch's t2 slot.
	let dual_3h_bytes = fs::read(format!("{}/symlinks/v2/{}.bin", cache_dual, r1)).unwrap();
	let unpruned_3h_bytes = fs::read(format!("{}/symlinks/v2/{}.bin", cache_branch_a, r1)).unwrap();
	let dual_3h_wire = v2_wire_summary(&dual_3h_bytes);
	let unpruned_3h_wire = v2_wire_summary(&unpruned_3h_bytes);
	assert_eq!(dual_3h_wire.announcement_count, 0, "3h unpruned /v2 delta must not leak forced re-entry");
	assert_eq!(dual_3h_wire, unpruned_3h_wire, "3h delta wire summary mismatch");

	RapidGossipSync::new(&client_dual_3h, logger.clone())
		.update_network_graph_no_std(&dual_3h_bytes, Some(r2))
		.unwrap();
	RapidGossipSync::new(&client_branch_a_3h, logger.clone())
		.update_network_graph_no_std(&unpruned_3h_bytes, Some(r2))
		.unwrap();
	assert_network_graphs_equivalent(&client_dual_3h, &client_branch_a_3h, "3h delta (reminder + pruned_reentered)");

	let prev_54h = r2 - scope_54h;
	let dual_54h_bytes = fs::read(format!("{}/symlinks/v2/{}.bin", cache_dual, prev_54h)).unwrap();
	let unpruned_54h_bytes = fs::read(format!("{}/symlinks/v2/{}.bin", cache_branch_a, prev_54h)).unwrap();
	assert_eq!(
		v2_wire_summary(&dual_54h_bytes),
		v2_wire_summary(&unpruned_54h_bytes),
		"54h delta wire summary mismatch"
	);
	RapidGossipSync::new(&client_dual_54h, logger.clone())
		.update_network_graph_no_std(&dual_54h_bytes, Some(r2))
		.unwrap();
	RapidGossipSync::new(&client_branch_a_54h, logger.clone())
		.update_network_graph_no_std(&unpruned_54h_bytes, Some(r2))
		.unwrap();
	assert_network_graphs_equivalent(&client_dual_54h, &client_branch_a_54h, "54h delta");

	clean_test_db().await;
}

#[tokio::test]
async fn test_stream_switch_between_v2_and_v2_pruned() {
	let schema_sanitizer = SchemaSanitizer::new();
	let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
	let logger = Arc::new(TestLogger::new());
	let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

	let r1 = TEST_BASE_TS;
	let r2 = r1 + SLOT_3H;
	let t_seed = (r1 - 600) as u32;
	seed_channel_with_updates(&network_graph, logger.clone(), 1601, 1, 2, 1_000_000, t_seed, t_seed, 10, 11).await;
	seed_channel_with_updates(&network_graph, logger.clone(), 1602, 3, 4, 3_000_000, t_seed, t_seed, 20, 21).await;
	seed_channel_with_updates(&network_graph, logger.clone(), 1603, 5, 6, 2_000_000, t_seed, t_seed, 30, 31).await;

	let mut config = crate::pruning::PruningConfig {
		max_channels: Some(1),
		..crate::pruning::PruningConfig::unbounded()
	};
	// Pin node 1 so lower-capacity 1601 wins over 1602 and 1603 on /v2/pruned.
	config.pinned_nodes.insert(test_node_id(1));
	let snapshotter = Snapshotter::with_pruning(network_graph.clone(), logger.clone(), config);
	let cache_path = cache_sanitizer.cache_path();
	let scopes = [SLOT_3H, 2 * SLOT_3H, u64::MAX];

	snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), r1)
		.await;
	snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), r2)
		.await;

	// 1. Pruned -> Full WITHOUT graph reset to 0: omits evicted channels 1602 and 1603!
	let no_reset_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let no_reset_rgs = RapidGossipSync::new(&no_reset_graph, logger.clone());
	no_reset_rgs
		.update_network_graph_no_std(&fs::read(format!("{}/symlinks/v2/pruned/0.bin", cache_path)).unwrap(), Some(r1))
		.unwrap();
	assert_eq!(no_reset_graph.read_only().channels().len(), 1);
	assert!(no_reset_graph.read_only().channel(1601).is_some());
	no_reset_rgs
		.update_network_graph_no_std(&fs::read(format!("{}/symlinks/v2/{}.bin", cache_path, r1)).unwrap(), Some(r2))
		.unwrap();
	assert!(no_reset_graph.read_only().channel(1602).is_none());
	assert!(no_reset_graph.read_only().channel(1603).is_none());

	// 2. Pruned -> Full WITH graph reset to 0: recovers all 3 channels.
	let reset_to_full = NetworkGraph::new(Network::Bitcoin, logger.clone());
	RapidGossipSync::new(&reset_to_full, logger.clone())
		.update_network_graph_no_std(&fs::read(format!("{}/symlinks/v2/0.bin", cache_path)).unwrap(), Some(r2))
		.unwrap();
	{
		let ro = reset_to_full.read_only();
		assert_eq!(ro.channels().len(), 3);
		assert!(ro.channel(1601).is_some());
		assert!(ro.channel(1602).is_some());
		assert!(ro.channel(1603).is_some());
	}

	// 3. Full -> Pruned WITH graph reset to 0: fits within max_channels=1 and retains pinned 1601.
	let reset_to_pruned = NetworkGraph::new(Network::Bitcoin, logger.clone());
	RapidGossipSync::new(&reset_to_pruned, logger.clone())
		.update_network_graph_no_std(&fs::read(format!("{}/symlinks/v2/pruned/0.bin", cache_path)).unwrap(), Some(r2))
		.unwrap();
	{
		let ro = reset_to_pruned.read_only();
		assert_eq!(ro.channels().len(), 1);
		assert!(ro.channel(1601).is_some());
		assert!(ro.channel(1602).is_none());
	}

	clean_test_db().await;
}

#[tokio::test]
async fn test_legacy_v1_upgrade_drain_42_days_pruning_off() {
	let schema_sanitizer = SchemaSanitizer::new();
	let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
	let logger = Arc::new(TestLogger::new());
	let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

	let d0 = TEST_BASE_TS;
	let d1 = d0 + SLOT_1D;
	let d_off = d0 + 2 * SLOT_1D;
	let t_seed = (d0 - 600) as u32;
	let t_old_seen = (d0 - 10 * SLOT_1D) as u32;
	seed_channel_with_updates(&network_graph, logger.clone(), 1001, 1, 2, 3_000_000, t_seed, t_seed, 10, 11).await;
	seed_channel_with_updates(&network_graph, logger.clone(), 1002, 3, 4, 1_000_000, t_seed, t_old_seen, 20, 21).await;
	let feat3 = NodeFeatures::from_be_bytes(vec![0x42]);
	let addr3 = SocketAddress::TcpIpV4 { addr: [192, 0, 2, 42], port: 9735 };
	seed_node_announcement(&network_graph, logger.clone(), 3, t_seed, t_old_seen, feat3.clone(), vec![addr3.clone()]).await;

	let cache_path = cache_sanitizer.cache_path();
	let scopes = [SLOT_1D, 2 * SLOT_1D, 4 * SLOT_1D, 8 * SLOT_1D, 16 * SLOT_1D, 32 * SLOT_1D, u64::MAX];
	let client = crate::connect_to_db().await;

	// Seed real 8-column v1 pruning state + 22-field snapshot_stats.json at d1 where 1002 was excluded.
	seed_legacy_v1_pruning_state(
		&client,
		&cache_path,
		d1,
		d1,
		123_456,
		&[1001],
		&[(test_node_id(1), None), (test_node_id(2), None)],
	)
	.await;

	// Legacy clients synced at d1 under v1 have only 1001 (missing 1002 and node 3).
	let client_immediate = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let rgs_immediate = RapidGossipSync::new(&client_immediate, logger.clone());
	let client_day22 = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let rgs_day22 = RapidGossipSync::new(&client_day22, logger.clone());
	{
		let ann1 = generate_channel_announcement_between_nodes(1001, &test_secret_key(1), &test_secret_key(2));
		let u0 = generate_update(1001, false, t_seed, 40, 1_000, 100_000_000, 10, 100);
		let u1 = generate_update(1001, true, t_seed, 40, 1_000, 100_000_000, 11, 200);
		for g in [&client_immediate, &client_day22] {
			g.update_channel_from_announcement_no_lookup(&ann1).unwrap();
			g.update_channel_unsigned(&u0.contents).unwrap();
			g.update_channel_unsigned(&u1.contents).unwrap();
		}
	}

	let mut off_config = crate::pruning::PruningConfig::unbounded();
	off_config.pinned_nodes.insert(test_node_id(1));
	let snap_off = Snapshotter::with_pruning(network_graph.clone(), logger.clone(), off_config);

	// Upgrade cycle (d_off) with pruning OFF: zero SQL error, legacy-drain-only mode, no v2/pruned/.
	let rep_off0 = snap_off
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(60), d_off)
		.await;
	assert!(!rep_off0.db_matches_published);
	assert!(rep_off0.force_restamp_all);
	assert!(!rep_off0.stats.pruning_enabled);
	assert!(rep_off0.stats.drain_active);
	assert!(!rep_off0.stats.dual_endpoints);
	assert_eq!(rep_off0.stats.legacy_v2_drain_at, Some(d_off as i64));
	assert_eq!(rep_off0.stats.candidate_channels, 2);
	assert_eq!(rep_off0.stats.kept_channels, 2);
	assert_eq!(rep_off0.stats.candidate_nodes, 4);
	assert_eq!(rep_off0.stats.kept_nodes, 4);
	assert_eq!(rep_off0.stats.pinned_channels, 1);
	assert_eq!(rep_off0.stats.entered_channels, 0);
	assert_eq!(rep_off0.stats.entered_channels_7d, 0);
	assert!(!std::path::Path::new(&format!("{}/symlinks/v2/pruned", cache_path)).exists());

	let meta0 = crate::pruning_store::read_pruning_meta(&client).await.unwrap();
	assert_eq!(meta0.state_version, crate::pruning_store::PRUNING_STATE_VERSION);
	assert!(!meta0.pruning_active);
	assert_eq!(meta0.legacy_v2_drain_at, Some(d_off as i64));
	for table in ["rgs_pruned_channels", "rgs_pruned_nodes", "rgs_pruning_events"] {
		let count: i64 = client
			.query_one(&format!("SELECT COUNT(*) FROM {}", table), &[])
			.await
			.unwrap()
			.get(0);
		assert_eq!(count, 0, "{} must be empty in legacy-drain-only mode", table);
	}

	// Legacy /v2 client synced at d1 receives 1002 + node 3 in full on the first upgrade cycle.
	let delta_d2 = fs::read(format!("{}/symlinks/v2/{}.bin", cache_path, d1)).unwrap();
	rgs_immediate.update_network_graph_no_std(&delta_d2, Some(d_off)).unwrap();
	let ro_imm = client_immediate.read_only();
	let ch1002_imm = ro_imm.channel(1002).expect("legacy upgrade must announce previously pruned 1002");
	assert_eq!(ch1002_imm.one_to_two.as_ref().unwrap().fees.base_msat, 20);
	assert_eq!(ch1002_imm.two_to_one.as_ref().unwrap().fees.base_msat, 21);
	let n3_imm = ro_imm.node(&test_node_id(3)).unwrap().announcement_info.as_ref().unwrap();
	assert_eq!(n3_imm.features(), &feat3);
	assert_eq!(n3_imm.addresses(), &[addr3.clone()]);

	// T=0 full snapshot is not spuriously marked forced_reentry: header timestamp reflects
	// the latest seen DB row (<= t_seed < d_off) rather than jumping to d_off.
	let full_v2_bytes = fs::read(format!("{}/symlinks/v2/0.bin", cache_path)).unwrap();
	assert!(
		wire_header_timestamp(&full_v2_bytes) < d_off as u32,
		"T=0 full snapshot must not be marked forced_reentry (header ts {} >= d_off {})",
		wire_header_timestamp(&full_v2_bytes),
		d_off
	);
	let fresh_t0_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let fresh_t0_rgs = RapidGossipSync::new(&fresh_t0_graph, logger.clone());
	fresh_t0_rgs
		.update_network_graph_no_std(&full_v2_bytes, Some(d_off))
		.unwrap();
	assert_eq!(fresh_t0_graph.read_only().channels().len(), 2);

	// Step daily through days 1..=42: Cycle 2 does not reset drain; fresh /v2 clients get incremental deltas.
	for day in 1..=42u64 {
		let cur = d_off + day * SLOT_1D;
		if day % 10 == 0 {
			let keepalive_ts = (cur - 600) as u32;
			refresh_channel_keepalive(&network_graph, logger.clone(), 1001, keepalive_ts, 10, 11).await;
			refresh_channel_keepalive(&network_graph, logger.clone(), 1002, keepalive_ts, 20, 21).await;
		}
		let rep = snap_off
			.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(60), cur)
			.await;
		assert!(rep.db_matches_published, "mismatch on drain day {}", day);
		assert!(!rep.force_restamp_all, "unexpected restamp on drain day {}", day);
		assert!(!rep.stats.pruning_enabled);
		assert!(!rep.stats.dual_endpoints);
		assert!(rep.stats.drain_active, "must remain draining on day {}", day);
		assert_eq!(rep.stats.legacy_v2_drain_at, Some(d_off as i64), "drain anchor must not reset on day {}", day);

		if day == 2 {
			// T_scope = d_off + 1d > legacy_v2_drain_at (d_off): fresh /v2 client gets 0 forced announcements.
			logger.assert_log_contains(
				"rapid_gossip_sync_server::snapshot",
				&format!(
					"Persisting {}-second snapshot: snapshot__calculated-at:{}__range:{}-scope__previous-sync:{}.lngossip (0 messages, 0 announcements, 0 updates (0 full, 0 incremental))",
					SLOT_1D, cur, SLOT_1D, d_off + SLOT_1D
				),
				1,
			);
		}
		if day == 22 {
			// d1 is 23 days old -> maps to 32-day coarsened bucket; 1002 must still arrive in full.
			let symlink_path = format!("{}/symlinks/v2/{}.bin", cache_path, d1);
			let target = fs::read_link(&symlink_path).unwrap();
			assert!(target.to_string_lossy().contains(&format!("range:{}-scope", 32 * SLOT_1D)));
			let delta_32d = fs::read(&symlink_path).unwrap();
			rgs_day22.update_network_graph_no_std(&delta_32d, Some(cur)).unwrap();
			let ro22 = client_day22.read_only();
			let ch1002 = ro22.channel(1002).expect("32d bucket on drain day 22 must announce 1002");
			assert_eq!(ch1002.one_to_two.as_ref().unwrap().fees.base_msat, 20);
			assert_eq!(ch1002.two_to_one.as_ref().unwrap().fees.base_msat, 21);
			let n3 = ro22.node(&test_node_id(3)).unwrap().announcement_info.as_ref().unwrap();
			assert_eq!(n3.features(), &feat3);
			assert_eq!(n3.addresses(), &[addr3.clone()]);
		}
	}

	// Day 43 (> 42-day drain_horizon): drain completes and clears pruning state cleanly.
	let d_complete = d_off + 43 * SLOT_1D;
	let rep_done = snap_off
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(60), d_complete)
		.await;
	assert!(rep_done.db_matches_published);
	assert!(!rep_done.force_restamp_all);
	assert!(!rep_done.stats.pruning_enabled);
	assert!(!rep_done.stats.drain_active);
	assert!(!rep_done.stats.dual_endpoints);
	assert_eq!(rep_done.stats.legacy_v2_drain_at, None);
	assert!(crate::pruning_store::read_pruning_meta(&client).await.is_none());

	// Day 44: unpruned branch; even a backward clock step afterward must NOT re-arm legacy drain.
	let rep_unpruned = snap_off
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(60), d_complete + SLOT_1D)
		.await;
	assert!(!rep_unpruned.stats.drain_active);
	assert_eq!(rep_unpruned.stats.legacy_v2_drain_at, None);

	let rep_back = snap_off
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(60), d_complete - 2 * SLOT_1D)
		.await;
	assert!(!rep_back.stats.drain_active);
	assert_eq!(rep_back.stats.legacy_v2_drain_at, None);
	assert!(crate::pruning_store::read_pruning_meta(&client).await.is_none());

	clean_test_db().await;
}

#[tokio::test]
async fn test_legacy_v1_upgrade_drain_42_days_pruning_on_and_forward_jump() {
	let schema_sanitizer = SchemaSanitizer::new();
	let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
	let logger = Arc::new(TestLogger::new());
	let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

	let d0 = TEST_BASE_TS;
	let d1 = d0 + SLOT_1D;
	let d_upg = d0 + 2 * SLOT_1D;
	let t_seed = (d0 - 600) as u32;
	let t_old_seen = (d0 - 10 * SLOT_1D) as u32;
	seed_channel_with_updates(&network_graph, logger.clone(), 1701, 1, 2, 3_000_000, t_seed, t_seed, 10, 11).await;
	seed_channel_with_updates(&network_graph, logger.clone(), 1702, 3, 4, 1_000_000, t_seed, t_old_seen, 20, 21).await;
	let feat3 = NodeFeatures::from_be_bytes(vec![0x73]);
	let addr3 = SocketAddress::TcpIpV4 { addr: [192, 0, 2, 73], port: 9735 };
	seed_node_announcement(&network_graph, logger.clone(), 3, t_seed, t_old_seen, feat3.clone(), vec![addr3.clone()]).await;

	let cache_path = cache_sanitizer.cache_path();
	let scopes = [SLOT_1D, 2 * SLOT_1D, 4 * SLOT_1D, 8 * SLOT_1D, 16 * SLOT_1D, 32 * SLOT_1D, u64::MAX];
	let client = crate::connect_to_db().await;

	seed_legacy_v1_pruning_state(
		&client,
		&cache_path,
		d1,
		d1,
		654_321,
		&[1701],
		&[(test_node_id(1), None), (test_node_id(2), None)],
	)
	.await;

	let mut on_config = crate::pruning::PruningConfig {
		max_channels: Some(1),
		..crate::pruning::PruningConfig::unbounded()
	};
	on_config.pinned_nodes.insert(test_node_id(1));
	let snap_on = Snapshotter::with_pruning(network_graph.clone(), logger.clone(), on_config);

	// Upgrade cycle with pruning ON: dual mode active AND legacy /v2 drain active.
	let rep_upg = snap_on
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(60), d_upg)
		.await;
	assert!(rep_upg.stats.pruning_enabled);
	assert!(rep_upg.stats.dual_endpoints);
	assert!(rep_upg.stats.drain_active);
	assert_eq!(rep_upg.stats.legacy_v2_drain_at, Some(d_upg as i64));

	// Legacy /v2 client receives 1702; /v2/pruned/0.bin stays bounded to 1701 only.
	let legacy_v2_client = NetworkGraph::new(Network::Bitcoin, logger.clone());
	RapidGossipSync::new(&legacy_v2_client, logger.clone())
		.update_network_graph_no_std(&fs::read(format!("{}/symlinks/v2/{}.bin", cache_path, d1)).unwrap(), Some(d_upg))
		.unwrap();
	assert!(legacy_v2_client.read_only().channel(1702).is_some());

	let pruned_client = NetworkGraph::new(Network::Bitcoin, logger.clone());
	RapidGossipSync::new(&pruned_client, logger.clone())
		.update_network_graph_no_std(&fs::read(format!("{}/symlinks/v2/pruned/0.bin", cache_path)).unwrap(), Some(d_upg))
		.unwrap();
	assert_eq!(pruned_client.read_only().channels().len(), 1);
	assert!(pruned_client.read_only().channel(1701).is_some());
	assert!(pruned_client.read_only().channel(1702).is_none());

	// Step daily through days 1..=42: Cycle 2 does not reset drain, fresh /v2 client gets incremental delta.
	for day in 1..=42u64 {
		let cur = d_upg + day * SLOT_1D;
		if day % 10 == 0 {
			let keepalive_ts = (cur - 600) as u32;
			refresh_channel_keepalive(&network_graph, logger.clone(), 1701, keepalive_ts, 10, 11).await;
			refresh_channel_keepalive(&network_graph, logger.clone(), 1702, keepalive_ts, 20, 21).await;
		}
		let rep = snap_on
			.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(60), cur)
			.await;
		assert!(rep.db_matches_published, "mismatch on day {}", day);
		assert!(!rep.force_restamp_all, "unexpected restamp on day {}", day);
		assert!(rep.stats.dual_endpoints);
		assert!(rep.stats.drain_active);
		assert_eq!(rep.stats.legacy_v2_drain_at, Some(d_upg as i64));

		if day == 2 {
			logger.assert_log_contains(
				"rapid_gossip_sync_server::snapshot",
				&format!(
					"Persisting {}-second snapshot: snapshot__calculated-at:{}__range:{}-scope__previous-sync:{}.lngossip (0 messages, 0 announcements, 0 updates (0 full, 0 incremental))",
					SLOT_1D, cur, SLOT_1D, d_upg + SLOT_1D
				),
				1,
			);
		}
	}

	// Day 43: legacy drain expires cleanly while dual mode stays active.
	let d43 = d_upg + 43 * SLOT_1D;
	let rep_d43 = snap_on
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(60), d43)
		.await;
	assert!(rep_d43.stats.pruning_enabled);
	assert!(rep_d43.stats.dual_endpoints);
	assert!(!rep_d43.stats.drain_active);
	assert_eq!(rep_d43.stats.legacy_v2_drain_at, None);
	assert_eq!(
		crate::pruning_store::read_pruning_meta(&client).await.unwrap().legacy_v2_drain_at,
		None
	);

	// A later backward_step after expiry must NOT re-arm legacy_v2_drain_at.
	let rep_back_after_expiry = snap_on
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(60), d43 - 2 * SLOT_1D)
		.await;
	assert!(rep_back_after_expiry.backward_step);
	assert!(!rep_back_after_expiry.stats.drain_active);
	assert_eq!(rep_back_after_expiry.stats.legacy_v2_drain_at, None);

	// Separately verify 1-cycle +50d forward jump + back-step while legacy drain IS active retains it.
	client
		.execute(
			"UPDATE rgs_pruning_meta SET legacy_v2_drain_at = $1, last_reference_timestamp = $1, max_published_reference = $1 WHERE id = 1",
			&[&(d43 as i64)],
		)
		.await
		.unwrap();
	let d_jump = d43 + 50 * SLOT_1D;
	let rep_jump = snap_on
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(60), d_jump)
		.await;
	assert!(rep_jump.forward_gap);
	assert!(rep_jump.stats.drain_active);
	assert_eq!(rep_jump.stats.legacy_v2_drain_at, Some(d43 as i64));

	let rep_back_after_jump = snap_on
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(60), d43 + SLOT_1D)
		.await;
	assert!(rep_back_after_jump.backward_step);
	assert!(rep_back_after_jump.stats.drain_active);
	assert_eq!(rep_back_after_jump.stats.legacy_v2_drain_at, Some(d_jump as i64));

	clean_test_db().await;
}

#[tokio::test]
async fn test_pure_dual_on_off_on_retires_pruned_immediately_and_reenters_on_reenable() {
	let schema_sanitizer = SchemaSanitizer::new();
	let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
	let logger = Arc::new(TestLogger::new());
	let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

	let r0 = TEST_BASE_TS;
	let t0 = (r0 - 600) as u32;
	seed_channel_with_updates(&network_graph, logger.clone(), 1801, 1, 2, 3_000_000, t0, t0, 10, 11).await;
	seed_channel_with_updates(&network_graph, logger.clone(), 1802, 3, 4, 1_000_000, t0, t0, 20, 21).await;

	let cache_path = cache_sanitizer.cache_path();
	let scopes = [SLOT_3H, 2 * SLOT_3H, 4 * SLOT_3H, 8 * SLOT_3H, u64::MAX];
	let client = crate::connect_to_db().await;

	let on_cfg_1 = crate::pruning::PruningConfig {
		max_channels: Some(1),
		..crate::pruning::PruningConfig::unbounded()
	};
	let snap_on_1 = Snapshotter::with_pruning(network_graph.clone(), logger.clone(), on_cfg_1);
	let rep_r0 = snap_on_1
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(20), r0)
		.await;
	assert!(rep_r0.stats.dual_endpoints);
	assert_eq!(rep_r0.stats.legacy_v2_drain_at, None);

	let r1 = r0 + SLOT_3H;
	let rep_r1 = snap_on_1
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(20), r1)
		.await;
	assert!(!rep_r1.force_restamp_all);

	// Client on /v2/pruned syncs at r1 (sees only 1801, misses 1802).
	let pruned_client = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let rgs_pruned = RapidGossipSync::new(&pruned_client, logger.clone());
	rgs_pruned
		.update_network_graph_no_std(&fs::read(format!("{}/symlinks/v2/pruned/0.bin", cache_path)).unwrap(), Some(r1))
		.unwrap();
	assert!(pruned_client.read_only().channel(1801).is_some());
	assert!(pruned_client.read_only().channel(1802).is_none());

	// Toggle OFF after a forward_gap (+2 slots): must retire /v2/pruned and clear DB immediately.
	let r_off = r1 + 2 * SLOT_3H;
	let snap_off = Snapshotter::new(network_graph.clone(), logger.clone());
	let rep_off = snap_off
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(20), r_off)
		.await;
	assert!(rep_off.forward_gap);
	assert!(!rep_off.stats.pruning_enabled);
	assert!(!rep_off.stats.drain_active);
	assert!(!rep_off.stats.dual_endpoints);
	assert_eq!(rep_off.stats.legacy_v2_drain_at, None);
	assert_eq!(rep_off.stats.max_published_reference, r_off as i64);
	assert!(!std::path::Path::new(&format!("{}/symlinks/v2/pruned", cache_path)).exists());
	assert!(!std::path::Path::new(&format!("{}/snapshots/v2/pruned", cache_path)).exists());
	assert!(crate::pruning_store::read_pruning_meta(&client).await.is_none());
	for table in ["rgs_pruned_channels", "rgs_pruned_nodes", "rgs_pruning_events"] {
		let count: i64 = client
			.query_one(&format!("SELECT COUNT(*) FROM {}", table), &[])
			.await
			.unwrap()
			.get(0);
		assert_eq!(count, 0, "{} must be truncated on pure dual toggle-off", table);
	}

	// Re-enable pruning with max_channels=2 (1802 now selected) -> bootstraps with 0 churn
	// and delivers 1802 in full to clients that stayed on /v2/pruned/.
	let r_re_on = r_off + SLOT_3H;
	let on_cfg_2 = crate::pruning::PruningConfig {
		max_channels: Some(2),
		..crate::pruning::PruningConfig::unbounded()
	};
	let snap_on_2 = Snapshotter::with_pruning(network_graph.clone(), logger.clone(), on_cfg_2);
	let rep_on = snap_on_2
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(20), r_re_on)
		.await;
	assert!(rep_on.stats.pruning_enabled);
	assert!(rep_on.stats.dual_endpoints);
	assert!(!rep_on.stats.drain_active);
	assert_eq!(rep_on.stats.entered_channels, 0);
	assert_eq!(rep_on.stats.entered_channels_7d, 0);

	let delta_pruned = fs::read(format!("{}/symlinks/v2/pruned/{}.bin", cache_path, r1)).unwrap();
	rgs_pruned.update_network_graph_no_std(&delta_pruned, Some(r_re_on)).unwrap();
	let ro_pruned = pruned_client.read_only();
	let ch1802 = ro_pruned
		.channel(1802)
		.expect("re-enabled /v2/pruned must deliver full re-entry for 1802");
	assert_eq!(ch1802.one_to_two.as_ref().unwrap().fees.base_msat, 20);
	assert_eq!(ch1802.two_to_one.as_ref().unwrap().fees.base_msat, 21);

	clean_test_db().await;
}

#[tokio::test]
async fn test_pruned_endpoint_tracks_stale_and_returning_channel() {
	let schema_sanitizer = SchemaSanitizer::new();
	let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
	let logger = Arc::new(TestLogger::new());
	let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

	let d0 = TEST_BASE_TS;
	let t0 = (d0 - 600) as u32;
	// Seed 1102 with 12.5-day-old updates so it expires via LDK stale removal on Day 2.
	let t_1102_stale = (d0 - 12 * SLOT_1D - 43_200) as u32;
	seed_channel_with_updates(&network_graph, logger.clone(), 1101, 1, 2, 3_000_000, t0, t0, 10, 11).await;
	seed_channel_with_updates(
		&network_graph,
		logger.clone(),
		1102,
		3,
		4,
		1_000_000,
		t_1102_stale,
		t_1102_stale,
		20,
		21,
	)
	.await;

	let cache_path = cache_sanitizer.cache_path();
	let scopes = [SLOT_1D, 2 * SLOT_1D, 4 * SLOT_1D, 8 * SLOT_1D, u64::MAX];
	let on_config = crate::pruning::PruningConfig {
		max_channels: Some(2),
		..crate::pruning::PruningConfig::unbounded()
	};
	let snap_on = Snapshotter::with_pruning(network_graph.clone(), logger.clone(), on_config);

	snap_on
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(20), d0)
		.await;
	let d1 = d0 + SLOT_1D;
	snap_on
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(20), d1)
		.await;

	// 1102 crosses LDK's 14-day stale limit on Day 2 and drops out.
	let d2 = d0 + 2 * SLOT_1D;
	let rep_d2 = snap_on
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(20), d2)
		.await;
	assert!(!rep_d2.force_restamp_all);
	assert_eq!(rep_d2.stats.kept_channels, 1);

	let client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let rgs = RapidGossipSync::new(&client_graph, logger.clone());
	let full_d2 = fs::read(format!("{}/symlinks/v2/pruned/0.bin", cache_path)).unwrap();
	rgs.update_network_graph_no_std(&full_d2, Some(d2)).unwrap();
	assert!(client_graph.read_only().channel(1102).is_none());

	let d3 = d0 + 3 * SLOT_1D;
	snap_on
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(20), d3)
		.await;

	// 1102 returns on Day 4 with announcement seen still predating d2: v2/pruned re-announces it.
	let d4 = d0 + 4 * SLOT_1D;
	let t4 = (d4 - 600) as u32;
	{
		let (mut persister, receiver) = GossipPersister::new(logger.clone()).await;
		let ann = generate_channel_announcement_between_nodes(1102, &test_secret_key(3), &test_secret_key(4));
		let u0 = generate_update(1102, false, t4, 40, 1_000, 100_000_000, 20, 100);
		let u1 = generate_update(1102, true, t4, 40, 1_000, 100_000_000, 21, 200);
		if network_graph.read_only().channel(1102).is_none() {
			network_graph.update_channel_from_announcement_no_lookup(&ann).unwrap();
		}
		network_graph.update_channel_unsigned(&u0.contents).unwrap();
		network_graph.update_channel_unsigned(&u1.contents).unwrap();
		receiver.send(GossipMessage::ChannelUpdate(u0, Some(t4))).await.unwrap();
		receiver.send(GossipMessage::ChannelUpdate(u1, Some(t4))).await.unwrap();
		drop(receiver);
		persister.persist_gossip().await;
		tokio::task::spawn_blocking(move || drop(persister)).await.unwrap();
	}
	let rep_d4 = snap_on
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(20), d4)
		.await;
	assert!(!rep_d4.force_restamp_all);
	assert_eq!(rep_d4.stats.kept_channels, 2);

	let delta_pruned = fs::read(format!("{}/symlinks/v2/pruned/{}.bin", cache_path, d2)).unwrap();
	rgs.update_network_graph_no_std(&delta_pruned, Some(d4)).unwrap();
	let ro_d4 = client_graph.read_only();
	let ch1102 = ro_d4
		.channel(1102)
		.expect("returning channel 1102 must be re-announced on v2/pruned");
	assert_eq!(ch1102.one_to_two.as_ref().unwrap().fees.base_msat, 20);
	assert_eq!(ch1102.two_to_one.as_ref().unwrap().fees.base_msat, 21);

	clean_test_db().await;
}

#[tokio::test]
async fn test_legacy_v1_pitr_before_enable_while_off_starts_legacy_drain() {
	let schema_sanitizer = SchemaSanitizer::new();
	let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
	let logger = Arc::new(TestLogger::new());
	let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

	let r1 = TEST_BASE_TS;
	let t1 = (r1 - 600) as u32;
	seed_channel_with_updates(&network_graph, logger.clone(), 1201, 1, 2, 3_000_000, t1, t1, 10, 11).await;
	seed_channel_with_updates(&network_graph, logger.clone(), 1202, 3, 4, 1_000_000, t1, t1, 20, 21).await;

	let cache_path = cache_sanitizer.cache_path();
	let scopes = [SLOT_3H, 2 * SLOT_3H, u64::MAX];

	// Simulate PITR to before pruning existed while disk still holds a 22-field legacy v1 snapshot_stats.json.
	write_legacy_v1_stats_files(&cache_path, r1, r1, 999_999, 1, 2);

	let client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let rgs = RapidGossipSync::new(&client_graph, logger.clone());
	{
		let ann1 = generate_channel_announcement_between_nodes(1201, &test_secret_key(1), &test_secret_key(2));
		let u0 = generate_update(1201, false, t1, 40, 1_000, 100_000_000, 10, 100);
		let u1 = generate_update(1201, true, t1, 40, 1_000, 100_000_000, 11, 200);
		client_graph.update_channel_from_announcement_no_lookup(&ann1).unwrap();
		client_graph.update_channel_unsigned(&u0.contents).unwrap();
		client_graph.update_channel_unsigned(&u1.contents).unwrap();
	}

	let r2 = r1 + SLOT_3H;
	let snap_off = Snapshotter::new(network_graph.clone(), logger.clone());
	let rep_pitr_off = snap_off
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), r2)
		.await;
	assert!(rep_pitr_off.force_restamp_all);
	assert!(!rep_pitr_off.stats.pruning_enabled);
	assert!(!rep_pitr_off.stats.dual_endpoints);
	assert!(rep_pitr_off.stats.drain_active);
	assert_eq!(rep_pitr_off.stats.legacy_v2_drain_at, Some(r2 as i64));
	assert!(!std::path::Path::new(&format!("{}/symlinks/v2/pruned", cache_path)).exists());

	let client = crate::connect_to_db().await;
	assert_eq!(
		crate::pruning_store::read_pruning_meta(&client).await.unwrap().legacy_v2_drain_at,
		Some(r2 as i64)
	);

	let delta_r2 = fs::read(format!("{}/symlinks/v2/{}.bin", cache_path, r1)).unwrap();
	rgs.update_network_graph_no_std(&delta_r2, Some(r2)).unwrap();
	let ro = client_graph.read_only();
	let ch1202 = ro.channel(1202).expect("PITR legacy drain must re-announce previously excluded 1202");
	assert_eq!(ch1202.one_to_two.as_ref().unwrap().fees.base_msat, 20);
	assert_eq!(ch1202.two_to_one.as_ref().unwrap().fees.base_msat, 21);

	// Re-enabling pruning mid-legacy-drain (!meta.pruning_active bootstrap) must preserve
	// legacy_v2_drain_at, record zero churn, and stamp all pruned channels for delta re-entry.
	let r3 = r2 + SLOT_3H;
	let re_on_cfg = crate::pruning::PruningConfig {
		max_channels: Some(2),
		..crate::pruning::PruningConfig::unbounded()
	};
	let snap_re_on = Snapshotter::with_pruning(network_graph.clone(), logger.clone(), re_on_cfg);
	let rep_re_on = snap_re_on
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), r3)
		.await;
	assert!(rep_re_on.db_matches_published);
	assert!(!rep_re_on.force_restamp_all);
	assert!(rep_re_on.stats.pruning_enabled);
	assert!(rep_re_on.stats.dual_endpoints);
	assert!(rep_re_on.stats.drain_active);
	assert_eq!(rep_re_on.stats.legacy_v2_drain_at, Some(r2 as i64));
	assert_eq!(rep_re_on.stats.entered_channels, 0);
	assert_eq!(rep_re_on.stats.entered_channels_7d, 0);
	assert_eq!(
		crate::pruning_store::read_pruning_meta(&client).await.unwrap().legacy_v2_drain_at,
		Some(r2 as i64)
	);
	let pruned_delta_r3 = fs::read(format!("{}/symlinks/v2/pruned/{}.bin", cache_path, r2)).unwrap();
	let pruned_client = NetworkGraph::new(Network::Bitcoin, logger.clone());
	RapidGossipSync::new(&pruned_client, logger.clone())
		.update_network_graph_no_std(&pruned_delta_r3, Some(r3))
		.unwrap();
	assert_eq!(pruned_client.read_only().channels().len(), 2);

	clean_test_db().await;
}

#[tokio::test]
async fn test_snapshotter_recovers_interrupted_swap_before_reading_published_stats() {
	let schema_sanitizer = SchemaSanitizer::new();
	let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
	let logger = Arc::new(TestLogger::new());
	let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

	let r1 = TEST_BASE_TS;
	let r2 = r1 + SLOT_3H;
	let t1 = (r1 - 600) as u32;
	seed_channel_with_updates(&network_graph, logger.clone(), 1901, 1, 2, 2_000_000, t1, t1, 10, 11).await;

	let config = crate::pruning::PruningConfig {
		max_channels: Some(2),
		..crate::pruning::PruningConfig::unbounded()
	};
	let snapshotter = Snapshotter::with_pruning(network_graph.clone(), logger.clone(), config);
	let cache_path = cache_sanitizer.cache_path();
	let scopes = [SLOT_3H, u64::MAX];

	let rep1 = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), r1)
		.await;
	assert!(rep1.force_restamp_all);

	// Simulate Crash Point 3 from cycle 1 (snapshots already finalized, symlinks still at symlinks_pending):
	// generate_snapshots_at must roll forward symlinks_pending BEFORE read_published_stats so db_matches_published stays true!
	fs::rename(
		format!("{}/symlinks", cache_path),
		format!("{}/symlinks_pending", cache_path),
	)
	.unwrap();

	let rep2 = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), r2)
		.await;
	assert!(rep2.db_matches_published, "recover_interrupted_swap must run before read_published_stats");
	assert!(!rep2.force_restamp_all);

	clean_test_db().await;
}

#[tokio::test]
async fn test_pruning_churn_7d_aggregation_same_slot_expiry_and_backstep() {
	let schema_sanitizer = SchemaSanitizer::new();
	let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
	let logger = Arc::new(TestLogger::new());
	let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

	let d0 = TEST_BASE_TS;
	let t0 = (d0 - 600) as u32;
	seed_channel_with_updates(&network_graph, logger.clone(), 1301, 1, 2, 1_000_000, t0, t0, 10, 11).await;

	let config = crate::pruning::PruningConfig {
		max_channels: Some(1),
		..crate::pruning::PruningConfig::unbounded()
	};
	let snapshotter = Snapshotter::with_pruning(network_graph.clone(), logger.clone(), config);
	let cache_path = cache_sanitizer.cache_path();
	let scopes = [SLOT_1D, 2 * SLOT_1D, u64::MAX];
	let client = crate::connect_to_db().await;

	// Bootstrap records zero churn and inserts zero event rows.
	let rep_d0 = snapshotter
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(20), d0)
		.await;
	assert_eq!(rep_d0.stats.entered_channels, 0);
	assert_eq!(rep_d0.stats.entered_channels_7d, 0);
	let event_count: i64 = client
		.query_one("SELECT COUNT(*) FROM rgs_pruning_events", &[])
		.await
		.unwrap()
		.get(0);
	assert_eq!(event_count, 0);

	// Day 1: 1302 displaces 1301 (+1 entered, +1 evicted).
	let d1 = d0 + SLOT_1D;
	seed_channel_with_updates(&network_graph, logger.clone(), 1302, 3, 4, 2_000_000, t0, t0, 20, 21).await;
	let rep_d1 = snapshotter
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(20), d1)
		.await;
	assert!(!rep_d1.force_restamp_all);
	assert_eq!(rep_d1.stats.entered_channels, 1);
	assert_eq!(rep_d1.stats.evicted_channels, 1);
	assert_eq!(rep_d1.stats.entered_channels_7d, 1);
	assert_eq!(rep_d1.stats.evicted_channels_7d, 1);

	// Same-slot restart at d1 + 60: 1303 displaces 1302 -> 7d sum accumulates to 2.
	seed_channel_with_updates(&network_graph, logger.clone(), 1303, 5, 6, 4_000_000, t0, t0, 30, 31).await;
	let rep_d1_restart = snapshotter
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(20), d1 + 60)
		.await;
	assert!(!rep_d1_restart.force_restamp_all);
	assert_eq!(rep_d1_restart.stats.entered_channels, 1);
	assert_eq!(rep_d1_restart.stats.evicted_channels, 1);
	assert_eq!(rep_d1_restart.stats.entered_channels_7d, 2);
	assert_eq!(rep_d1_restart.stats.evicted_channels_7d, 2);

	// Days 2..=8 (1..=7 days after d1): d1 events stay in the 7-day window.
	for day in 2..=8u64 {
		let cur = d0 + day * SLOT_1D;
		let rep = snapshotter
			.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(20), cur)
			.await;
		assert!(!rep.force_restamp_all);
		assert_eq!(rep.stats.entered_channels_7d, 2, "day {} must retain d1 churn", day);
		assert_eq!(rep.stats.evicted_channels_7d, 2, "day {} must retain d1 churn", day);
	}

	// Day 9 (8 days after d1): d1 events expire (< R - 7d).
	let d9 = d0 + 9 * SLOT_1D;
	let rep_d9 = snapshotter
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(20), d9)
		.await;
	assert!(!rep_d9.force_restamp_all);
	assert_eq!(rep_d9.stats.entered_channels_7d, 0);
	assert_eq!(rep_d9.stats.evicted_channels_7d, 0);

	// Day 10: record new churn (1304 displaces 1303), then step clock back to Day 9:
	// future Day 10 rows (> R) must be pruned and excluded from 7d totals.
	let d10 = d0 + 10 * SLOT_1D;
	let t10 = (d10 - 600) as u32;
	refresh_channel_keepalive(&network_graph, logger.clone(), 1303, t10, 30, 31).await;
	seed_channel_with_updates(&network_graph, logger.clone(), 1304, 7, 8, 8_000_000, t10, t10, 40, 41).await;
	let rep_d10 = snapshotter
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(20), d10)
		.await;
	assert!(!rep_d10.force_restamp_all);
	assert_eq!(rep_d10.stats.entered_channels_7d, 1);

	let rep_back = snapshotter
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(20), d9)
		.await;
	assert!(rep_back.backward_step);
	assert_eq!(rep_back.stats.entered_channels, 0);
	assert_eq!(rep_back.stats.entered_channels_7d, 0);
	let future_rows: i64 = client
		.query_one("SELECT COUNT(*) FROM rgs_pruning_events WHERE reference_timestamp > $1", &[&(d9 as i64)])
		.await
		.unwrap()
		.get(0);
	assert_eq!(future_rows, 0);

	clean_test_db().await;
}

#[tokio::test]
async fn test_pruning_summary_and_warning_logs() {
	let schema_sanitizer = SchemaSanitizer::new();
	let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
	let logger = Arc::new(TestLogger::new());

	// Startup WARN when pinned_nodes is set while pruning is inactive.
	let mut inactive_pinned = crate::pruning::PruningConfig::unbounded();
	inactive_pinned.pinned_nodes.insert(test_node_id(99));
	let _processor = crate::RapidSyncProcessor::with_config(
		logger.clone(),
		inactive_pinned,
		snapshot_config::SnapshotConfig::default(),
	);
	logger.assert_log_contains(
		"rapid_gossip_sync_server",
		"RAPID_GOSSIP_SYNC_SERVER_PRUNE_PINNED_NODES specifies 1 node(s), but snapshot pruning is inactive",
		1,
	);

	let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));
	let r1 = TEST_BASE_TS;
	let t1 = (r1 - 600) as u32;
	seed_channel_with_updates(&network_graph, logger.clone(), 1401, 1, 2, 3_000_000, t1, t1, 10, 11).await;
	seed_channel_with_updates(&network_graph, logger.clone(), 1402, 1, 3, 2_000_000, t1, t1, 20, 21).await;

	let cache_path = cache_sanitizer.cache_path();
	let scopes = [SLOT_3H, u64::MAX];

	// 1. Empty pinned_nodes while evicting channels -> empty-pin WARN + summary log.
	let empty_pin_cfg = crate::pruning::PruningConfig {
		max_channels: Some(1),
		..crate::pruning::PruningConfig::unbounded()
	};
	Snapshotter::with_pruning(network_graph.clone(), logger.clone(), empty_pin_cfg)
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), r1)
		.await;
	logger.assert_log_contains(
		"rapid_gossip_sync_server::snapshot",
		&format!(
			"Snapshot summary at {}: pruning=true drain=false channels=1/2 (cap=1) nodes=2/3 (cap=none) pinned_nodes=0 pinned_channels=0 entered_channels=0 (7d=0) evicted_channels=0 (7d=0) entered_nodes=0 (7d=0) evicted_nodes=0 (7d=0)",
			r1
		),
		1,
	);
	logger.assert_log_contains(
		"rapid_gossip_sync_server::snapshot",
		"Pruning evicted 1 of 2 candidate channels with zero pinned nodes configured",
		1,
	);

	// 2. Pinned node with zero matching channels -> zero-pin-coverage WARN.
	let mut zero_cov_cfg = crate::pruning::PruningConfig {
		max_channels: Some(1),
		..crate::pruning::PruningConfig::unbounded()
	};
	zero_cov_cfg.pinned_nodes.insert(test_node_id(77));
	Snapshotter::with_pruning(network_graph.clone(), logger.clone(), zero_cov_cfg)
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), r1 + SLOT_3H)
		.await;
	logger.assert_log_contains(
		"rapid_gossip_sync_server::snapshot",
		"Configured 1 pinned node(s) matched zero public bidirectional channels",
		1,
	);

	// 3. Partial unmatched pin (1 matched, 1 unmatched) -> partial unmatched-pin WARN.
	let mut partial_unmatched_cfg = crate::pruning::PruningConfig {
		max_channels: Some(2),
		..crate::pruning::PruningConfig::unbounded()
	};
	partial_unmatched_cfg.pinned_nodes.insert(test_node_id(1));
	partial_unmatched_cfg.pinned_nodes.insert(test_node_id(77));
	Snapshotter::with_pruning(network_graph.clone(), logger.clone(), partial_unmatched_cfg)
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), r1 + 2 * SLOT_3H)
		.await;
	logger.assert_log_contains(
		"rapid_gossip_sync_server::snapshot",
		"1 of 2 configured pinned node(s) matched zero public bidirectional channels",
		1,
	);

	// 4. Stage 1 max_nodes=2 drops one pinned counterparty of node 1 -> Stage 1 truncation WARN.
	let mut stage1_trunc_cfg = crate::pruning::PruningConfig {
		max_nodes: Some(2),
		..crate::pruning::PruningConfig::unbounded()
	};
	stage1_trunc_cfg.pinned_nodes.insert(test_node_id(1));
	Snapshotter::with_pruning(network_graph.clone(), logger.clone(), stage1_trunc_cfg)
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), r1 + 3 * SLOT_3H)
		.await;
	logger.assert_log_contains(
		"rapid_gossip_sync_server::snapshot",
		"Stage 1 node cap (max_nodes=2) dropped 1 of 2 matched pinned channel(s) (1 induced)",
		1,
	);

	// 5. Pinned node 1 has 2 induced pinned channels with max_channels = 1 -> cap-overflow WARN.
	let mut overflow_cfg = crate::pruning::PruningConfig {
		max_channels: Some(1),
		..crate::pruning::PruningConfig::unbounded()
	};
	overflow_cfg.pinned_nodes.insert(test_node_id(1));
	Snapshotter::with_pruning(network_graph.clone(), logger.clone(), overflow_cfg)
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), r1 + 4 * SLOT_3H)
		.await;
	logger.assert_log_contains(
		"rapid_gossip_sync_server::snapshot",
		"Induced pinned channels (2) exceed max_channels (1); truncated to 1 to enforce hard cap",
		1,
	);

	clean_test_db().await;
}

#[tokio::test]
async fn test_hourly_upgrade_from_3h_clean_and_forward_gap_reentry() {
	let schema_sanitizer = SchemaSanitizer::new();
	let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
	let logger = Arc::new(TestLogger::new());
	let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

	let r0 = TEST_BASE_TS;
	let r1 = r0 + SLOT_1H;
	let r2 = r0 + 2 * SLOT_1H;
	let r3 = r0 + 3 * SLOT_1H;
	let r4 = r0 + 4 * SLOT_1H;
	let t_seed = (r0 - 600) as u32;
	seed_channel_with_updates(&network_graph, logger.clone(), 1501, 1, 2, 5_000_000, t_seed, t_seed, 10, 11).await;
	seed_channel_with_updates(&network_graph, logger.clone(), 1502, 3, 4, 1_000_000, t_seed, t_seed, 20, 21).await;

	let pruning_cfg = crate::pruning::PruningConfig {
		max_channels: Some(1),
		..crate::pruning::PruningConfig::unbounded()
	};
	let snapshotter = Snapshotter::with_pruning(network_graph.clone(), logger.clone(), pruning_cfg.clone());
	let scopes_3h = [SLOT_3H, 2 * SLOT_3H, u64::MAX];
	let scopes_1h = [SLOT_1H, 2 * SLOT_1H, 4 * SLOT_1H, u64::MAX];

	// Subcase A: upgrading 3h (00:00) -> 1h (01:00) is clean with zero forward gap.
	let cache_a = format!("{}/clean", cache_sanitizer.cache_path());
	let rep_0 = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes_3h, &cache_a, Some(10), r0)
		.await;
	assert_eq!(rep_0.reference_timestamp, r0 as u32);
	let rep_1 = snapshotter
		.generate_snapshots_at(SLOT_1H, SLOT_1H, &scopes_1h, &cache_a, Some(10), r1)
		.await;
	assert_eq!(rep_1.reference_timestamp, r1 as u32);
	assert!(!rep_1.forward_gap);
	assert!(!rep_1.backward_step);
	assert!(!rep_1.force_restamp_all);

	clean_test_db().await;

	// Subcase B: upgrading 3h (00:00) -> 1h (02:00) triggers forward_gap restamp and 2-cycle re-entry.
	let network_graph_b = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));
	let snapshotter_b =
		Snapshotter::with_pruning(network_graph_b.clone(), logger.clone(), pruning_cfg);
	seed_channel_with_updates(&network_graph_b, logger.clone(), 1501, 1, 2, 5_000_000, t_seed, t_seed, 10, 11).await;
	seed_channel_with_updates(&network_graph_b, logger.clone(), 1502, 3, 4, 1_000_000, t_seed, t_seed, 20, 21).await;
	let cache_b = format!("{}/gap", cache_sanitizer.cache_path());
	snapshotter_b
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes_3h, &cache_b, Some(10), r0)
		.await;
	let rep_gap = snapshotter_b
		.generate_snapshots_at(SLOT_1H, SLOT_1H, &scopes_1h, &cache_b, Some(10), r2)
		.await;
	assert!(rep_gap.forward_gap);
	assert!(!rep_gap.backward_step);
	assert!(rep_gap.force_restamp_all);
	assert_eq!(rep_gap.stats.entered_channels, 0);

	// Client synced at 00:00 gets full pruned re-entry at 02:00.
	let pruned_from_00 = fs::read(format!("{}/symlinks/v2/pruned/{}.bin", cache_b, r0)).unwrap();
	let summary_00 = v2_wire_summary(&pruned_from_00);
	assert_eq!(summary_00.announcement_count, 1);

	// Next hourly cycle (03:00): channel_entered_at (02:00) >= last_sync (02:00) forces one more re-entry.
	let rep_3 = snapshotter_b
		.generate_snapshots_at(SLOT_1H, SLOT_1H, &scopes_1h, &cache_b, Some(10), r3)
		.await;
	assert!(!rep_3.forward_gap);
	assert!(!rep_3.force_restamp_all);
	let pruned_from_02 = fs::read(format!("{}/symlinks/v2/pruned/{}.bin", cache_b, r2)).unwrap();
	let summary_02 = v2_wire_summary(&pruned_from_02);
	assert_eq!(summary_02.announcement_count, 1);

	// Cycle 04:00: client synced at 03:00 gets an empty incremental delta.
	let rep_4 = snapshotter_b
		.generate_snapshots_at(SLOT_1H, SLOT_1H, &scopes_1h, &cache_b, Some(10), r4)
		.await;
	assert!(!rep_4.forward_gap);
	assert!(!rep_4.force_restamp_all);
	let pruned_from_03 = fs::read(format!("{}/symlinks/v2/pruned/{}.bin", cache_b, r3)).unwrap();
	let summary_03 = v2_wire_summary(&pruned_from_03);
	assert_eq!(summary_03.announcement_count, 0);
	assert_eq!(summary_03.update_count, 0);

	clean_test_db().await;
}

#[tokio::test]
async fn test_mid_slot_switch_1h_to_3h_backward_step_and_symlink_recovery() {
	let schema_sanitizer = SchemaSanitizer::new();
	let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
	let logger = Arc::new(TestLogger::new());
	let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

	let r0 = TEST_BASE_TS;
	let r1 = r0 + SLOT_1H;
	let r3 = r0 + SLOT_3H;
	let t_seed = (r0 - 600) as u32;
	seed_channel_with_updates(&network_graph, logger.clone(), 1601, 1, 2, 5_000_000, t_seed, t_seed, 10, 11).await;

	let cache_path = cache_sanitizer.cache_path();
	let client = crate::connect_to_db().await;
	seed_legacy_v1_pruning_state(
		&client,
		&cache_path,
		r0,
		r0,
		77_777,
		&[1601],
		&[(test_node_id(1), None), (test_node_id(2), None)],
	)
	.await;

	let pruning_cfg = crate::pruning::PruningConfig {
		max_channels: Some(1),
		..crate::pruning::PruningConfig::unbounded()
	};
	let snapshotter = Snapshotter::with_pruning(network_graph.clone(), logger.clone(), pruning_cfg);
	let scopes_1h = [SLOT_1H, 2 * SLOT_1H, 4 * SLOT_1H, u64::MAX];
	let scopes_3h = [SLOT_3H, 2 * SLOT_3H, u64::MAX];

	// Publish at 01:00 on the hourly grid; legacy drain anchors at 01:00.
	let rep_01 = snapshotter
		.generate_snapshots_at(SLOT_1H, SLOT_1H, &scopes_1h, &cache_path, Some(10), r1)
		.await;
	assert_eq!(rep_01.reference_timestamp, r1 as u32);
	assert_eq!(rep_01.stats.legacy_v2_drain_at, Some(r1 as i64));

	// Switch to 3h interval at 01:30 while keeping 1h granularity -> R = 00:00 (backward step).
	let rep_back = snapshotter
		.generate_snapshots_at(SLOT_1H, SLOT_3H, &scopes_3h, &cache_path, Some(10), r1 + 1_800)
		.await;
	assert_eq!(rep_back.reference_timestamp, r0 as u32);
	assert!(rep_back.backward_step);
	assert!(rep_back.force_restamp_all);
	assert_eq!(rep_back.max_published_reference, r1 as i64);
	assert_eq!(rep_back.stats.legacy_v2_drain_at, Some(r1 as i64));
	assert!(!std::path::Path::new(&format!("{}/symlinks/v2/{}.bin", cache_path, r1)).exists());

	// At 03:00 on the 3h grid with 1h granularity, 01:00.bin reappears pointing to the 10800s scope.
	let rep_03 = snapshotter
		.generate_snapshots_at(SLOT_1H, SLOT_3H, &scopes_3h, &cache_path, Some(10), r3)
		.await;
	assert_eq!(rep_03.reference_timestamp, r3 as u32);
	let link_01 = fs::read_link(format!("{}/symlinks/v2/{}.bin", cache_path, r1))
		.unwrap()
		.to_string_lossy()
		.into_owned();
	assert!(
		link_01.ends_with(&format!(
			"snapshot__calculated-at:{}__range:10800-scope__previous-sync:{}.lngossip",
			r3, r0
		)),
		"unexpected 01:00.bin link target: {}",
		link_01
	);

	clean_test_db().await;
}

#[tokio::test]
async fn test_day_5k_reminder_window_at_hourly_interval() {
	let schema_sanitizer = SchemaSanitizer::new();
	let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
	let logger = Arc::new(TestLogger::new());
	let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

	let day_5k = TEST_BASE_TS + 86_400; // day index 20_455, divisible by 5
	assert_eq!((day_5k / 86_400) % 5, 0);
	let stale_ts = (day_5k - 7 * 86_400) as u32;
	seed_channel_with_updates(&network_graph, logger.clone(), 1701, 1, 2, 2_000_000, stale_ts, stale_ts, 10, 11).await;

	let snapshotter = Snapshotter::new(network_graph.clone(), logger.clone());
	let cache_path = cache_sanitizer.cache_path();
	let scopes = [SLOT_1H, u64::MAX];

	for hour in 0..=3u64 {
		let ts = day_5k + hour * SLOT_1H;
		snapshotter
			.generate_snapshots_at(SLOT_1H, SLOT_1H, &scopes, &cache_path, Some(10), ts)
			.await;
		let blob = fs::read(format!("{}/symlinks/v2/{}.bin", cache_path, ts - SLOT_1H)).unwrap();
		let summary = v2_wire_summary(&blob);
		if hour < 3 {
			assert_eq!(summary.update_count, 2, "expected reminders at {:02}:00 UTC", hour);
		} else {
			assert_eq!(summary.announcement_count, 0, "unexpected announcement at {:02}:00 UTC", hour);
			assert_eq!(summary.update_count, 0, "unexpected reminder at {:02}:00 UTC", hour);
		}
	}

	clean_test_db().await;
}

fn count_bin_symlinks(dir: &str) -> usize {
	fs::read_dir(dir)
		.unwrap()
		.flatten()
		.filter(|entry| entry.path().extension().and_then(|e| e.to_str()) == Some("bin"))
		.count()
}

fn read_dir_files_sorted(dir: &str) -> Vec<(String, Vec<u8>)> {
	let mut entries: Vec<(String, Vec<u8>)> = fs::read_dir(dir)
		.unwrap()
		.flatten()
		.filter(|entry| entry.path().is_file())
		.map(|entry| {
			let name = entry.file_name().to_string_lossy().into_owned();
			let bytes = fs::read(entry.path()).unwrap();
			(name, bytes)
		})
		.collect();
	entries.sort_by(|a, b| a.0.cmp(&b.0));
	entries
}

fn test_scopes_for(interval: u64) -> Vec<u64> {
	let mut scopes = Vec::new();
	let mut scope = interval;
	loop {
		scopes.push(scope);
		if scope >= config::MAX_SNAPSHOT_SCOPE as u64 {
			scopes.push(u64::MAX);
			break;
		}
		scope = scope.saturating_mul(2);
	}
	scopes
}

#[tokio::test]
async fn test_bounded_symlinks_exact_counts_and_boundaries() {
	let schema_sanitizer = SchemaSanitizer::new();
	let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
	let logger = Arc::new(TestLogger::new());
	let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

	let r0 = TEST_BASE_TS;
	let t_seed = (r0 - 600) as u32;
	seed_channel_with_updates(&network_graph, logger.clone(), 1801, 1, 2, 2_000_000, t_seed, t_seed, 10, 11).await;

	let cases = [
		("1h_1h", SLOT_1H, SLOT_1H, 514usize, 512 * SLOT_1H, 513 * SLOT_1H),
		("3h_1h", SLOT_3H, SLOT_1H, 770usize, 768 * SLOT_1H, 769 * SLOT_1H),
		("3h_3h", SLOT_3H, SLOT_3H, 258usize, 256 * SLOT_3H, 257 * SLOT_3H),
	];

	for (label, interval, granularity, expected_links, max_finite_scope, past_scope) in cases {
		let snap_cfg = snapshot_config::SnapshotConfig {
			snapshot_interval: interval as u32,
			symlink_granularity_interval: granularity as u32,
			enable_v1: false,
			bound_symlinks_to_scope: true,
		};
		let snapshotter = Snapshotter::with_config(
			network_graph.clone(),
			logger.clone(),
			crate::pruning::PruningConfig::unbounded(),
			snap_cfg,
		);
		let cache_path = format!("{}/{}", cache_sanitizer.cache_path(), label);
		let scopes = test_scopes_for(interval);
		snapshotter
			.generate_snapshots_at(granularity, interval, &scopes, &cache_path, None, r0)
			.await;

		let v2_sym_dir = format!("{}/symlinks/v2", cache_path);
		assert_eq!(count_bin_symlinks(&v2_sym_dir), expected_links, "case {}", label);
		assert_eq!(count_bin_symlinks(&format!("{}/symlinks", cache_path)), 0, "case {}", label);
		assert_eq!(
			read_dir_files_sorted(&format!("{}/snapshots", cache_path)).len(),
			0,
			"case {}",
			label
		);

		let full_blob = fs::read(format!("{}/0.bin", v2_sym_dir)).unwrap();
		assert_eq!(v2_wire_summary(&full_blob).announcement_count, 1, "case {}", label);

		let dummy_blob = fs::read(format!("{}/{}.bin", v2_sym_dir, r0)).unwrap();
		assert_eq!(dummy_blob.len(), 53, "case {}", label);
		assert_eq!(wire_header_timestamp(&dummy_blob), r0 as u32, "case {}", label);

		let boundary_link = format!("{}/{}.bin", v2_sym_dir, r0 - max_finite_scope);
		let target = fs::read_link(&boundary_link).unwrap().to_string_lossy().into_owned();
		assert!(
			target.contains(&format!("__range:{}-scope__", max_finite_scope)),
			"case {} unexpected boundary target: {}",
			label,
			target
		);
		assert!(
			!std::path::Path::new(&format!("{}/{}.bin", v2_sym_dir, r0 - past_scope)).exists(),
			"case {} should omit link past max_finite_scope",
			label
		);
	}

	clean_test_db().await;
}

#[tokio::test]
async fn test_disable_v1_byte_identical_v2_and_cleans_legacy_v1_on_swap() {
	let schema_sanitizer = SchemaSanitizer::new();
	let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
	let logger = Arc::new(TestLogger::new());
	let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

	let r0 = TEST_BASE_TS;
	let t_seed = (r0 - 600) as u32;
	// Use identical update fields across directions so upstream's HashMap mode tie-breaking stays deterministic.
	for (scid, a, b, cap) in [(1901u64, 1u64, 2u64, 5_000_000u64), (1902, 3, 4, 1_000_000)] {
		let (mut persister, receiver) = GossipPersister::new(logger.clone()).await;
		let ann = generate_channel_announcement_between_nodes(scid, &test_secret_key(a), &test_secret_key(b));
		let u0 = generate_update(scid, false, t_seed, 40, 1_000, 100_000_000, 10, 100);
		let u1 = generate_update(scid, true, t_seed, 40, 1_000, 100_000_000, 10, 100);
		network_graph.update_channel_from_announcement_no_lookup(&ann).unwrap();
		network_graph.update_channel_unsigned(&u0.contents).unwrap();
		network_graph.update_channel_unsigned(&u1.contents).unwrap();
		receiver.send(GossipMessage::ChannelAnnouncement(ann, cap, Some(t_seed))).await.unwrap();
		receiver.send(GossipMessage::ChannelUpdate(u0, Some(t_seed))).await.unwrap();
		receiver.send(GossipMessage::ChannelUpdate(u1, Some(t_seed))).await.unwrap();
		drop(receiver);
		persister.persist_gossip().await;
		tokio::task::spawn_blocking(move || drop(persister)).await.unwrap();
	}

	let pruning_cfg = crate::pruning::PruningConfig {
		max_channels: Some(1),
		..crate::pruning::PruningConfig::unbounded()
	};
	let scopes = test_scopes_for(SLOT_1H);
	let cache_path = cache_sanitizer.cache_path();

	let cfg_with_v1 = snapshot_config::SnapshotConfig {
		snapshot_interval: SLOT_1H as u32,
		symlink_granularity_interval: SLOT_1H as u32,
		enable_v1: true,
		bound_symlinks_to_scope: true,
	};
	Snapshotter::with_config(network_graph.clone(), logger.clone(), pruning_cfg.clone(), cfg_with_v1)
		.generate_snapshots_at(SLOT_1H, SLOT_1H, &scopes, &cache_path, None, r0)
		.await;
	assert_eq!(count_bin_symlinks(&format!("{}/symlinks", cache_path)), 514);
	assert!(!read_dir_files_sorted(&format!("{}/snapshots", cache_path)).is_empty());
	let v2_with_v1 = read_dir_files_sorted(&format!("{}/snapshots/v2", cache_path));
	let pruned_with_v1 = read_dir_files_sorted(&format!("{}/snapshots/v2/pruned", cache_path));

	let cfg_without_v1 = snapshot_config::SnapshotConfig {
		enable_v1: false,
		..cfg_with_v1
	};
	Snapshotter::with_config(network_graph.clone(), logger.clone(), pruning_cfg, cfg_without_v1)
		.generate_snapshots_at(SLOT_1H, SLOT_1H, &scopes, &cache_path, None, r0)
		.await;

	assert_eq!(count_bin_symlinks(&format!("{}/symlinks", cache_path)), 0);
	assert!(read_dir_files_sorted(&format!("{}/snapshots", cache_path)).is_empty());
	assert_eq!(count_bin_symlinks(&format!("{}/symlinks/v2", cache_path)), 514);
	assert_eq!(count_bin_symlinks(&format!("{}/symlinks/v2/pruned", cache_path)), 514);
	assert!(std::path::Path::new(&format!("{}/symlinks/update_time.txt", cache_path)).exists());
	assert!(std::path::Path::new(&format!("{}/symlinks/snapshot_stats.json", cache_path)).exists());

	assert_eq!(read_dir_files_sorted(&format!("{}/snapshots/v2", cache_path)), v2_with_v1);
	assert_eq!(
		read_dir_files_sorted(&format!("{}/snapshots/v2/pruned", cache_path)),
		pruned_with_v1
	);

	clean_test_db().await;
}

mod utxo_spentness_e2e {
	use super::*;
	use std::collections::HashMap;
	use std::sync::Mutex;

	use bitcoin::blockdata::block::{Header, Version};
	use bitcoin::consensus::Encodable;
	use bitcoin::locktime::absolute::LockTime;
	use bitcoin::transaction::Version as TxVersion;
	use bitcoin::{
		Amount, Block, BlockHash, CompactTarget, OutPoint, ScriptBuf, Sequence, Transaction, TxIn,
		TxMerkleNode, TxOut, Txid, Witness,
	};
	use tokio::io::{AsyncReadExt, AsyncWriteExt};
	use tokio::net::{TcpListener, TcpStream};

	use crate::pruning_store::SnapshotStats;
	use crate::utxo_check::{CheckedMeta, UtxoCheckConfig, UtxoRecord};
	use crate::utxo_http::RestEndpoint;
	use crate::utxo_store::{self, UTXO_CHECK_STATS_FILENAME};

	fn make_scid(height: u32, tx_index: u32, vout: u32) -> u64 {
		(u64::from(height) << 40) | (u64::from(tx_index) << 16) | u64::from(vout)
	}

	fn make_tx(seed: u8) -> Transaction {
		Transaction {
			version: TxVersion::TWO,
			lock_time: LockTime::ZERO,
			input: vec![TxIn {
				previous_output: OutPoint {
					txid: Txid::from_byte_array([seed; 32]),
					vout: 0,
				},
				script_sig: ScriptBuf::new(),
				sequence: Sequence::MAX,
				witness: Witness::new(),
			}],
			output: vec![TxOut {
				value: Amount::from_sat(100_000),
				script_pubkey: ScriptBuf::new(),
			}],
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

	fn display_hex_from_internal(mut bytes: [u8; 32]) -> String {
		bytes.reverse();
		bytes.to_lower_hex_string()
	}

	fn chaininfo_body(blocks: u32, tip_internal: [u8; 32]) -> Vec<u8> {
		format!(
			"{{\"blocks\":{},\"bestblockhash\":\"{}\"}}",
			blocks,
			display_hex_from_internal(tip_internal)
		)
		.into_bytes()
	}

	fn mainnet_genesis() -> [u8; 32] {
		ChainHash::using_genesis_block(Network::Bitcoin).to_bytes()
	}

	async fn read_request_path(stream: &mut TcpStream) -> Option<String> {
		let mut buf = Vec::new();
		let mut scratch = [0u8; 2048];
		loop {
			if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
				let head = String::from_utf8(buf[..pos].to_vec()).unwrap();
				let first_line = head.lines().next().unwrap();
				return Some(first_line.split_whitespace().nth(1).unwrap().to_string());
			}
			let n = stream.read(&mut scratch).await.unwrap();
			if n == 0 {
				return None;
			}
			buf.extend_from_slice(&scratch[..n]);
		}
	}

	async fn write_response(stream: &mut TcpStream, status: &str, body: &[u8]) {
		let header = format!("HTTP/1.1 {}\r\nContent-Length: {}\r\n\r\n", status, body.len());
		let _ = stream.write_all(header.as_bytes()).await;
		let _ = stream.write_all(body).await;
		let _ = stream.flush().await;
	}

	struct MockRestState {
		genesis: [u8; 32],
		height: u32,
		tip: [u8; 32],
		blocks: HashMap<u32, (BlockHash, Vec<u8>)>,
		unspent_by_txid: HashMap<String, bool>,
		getutxos_status: Option<&'static str>,
		requests: Vec<String>,
	}

	async fn spawn_stateful_mock(state: Arc<Mutex<MockRestState>>) -> RestEndpoint {
		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let addr = listener.local_addr().unwrap();
		let endpoint = RestEndpoint::new(addr.ip().to_string(), addr.port(), "/rest/").unwrap();
		tokio::spawn(async move {
			while let Ok((mut stream, _)) = listener.accept().await {
				let st = Arc::clone(&state);
				tokio::spawn(async move {
					while let Some(path) = read_request_path(&mut stream).await {
						let (status, body) = {
							let mut guard = st.lock().unwrap();
							guard.requests.push(path.clone());
							if path == "/rest/blockhashbyheight/0.bin" {
								("200 OK", guard.genesis.to_vec())
							} else if path == "/rest/chaininfo.json" {
								("200 OK", chaininfo_body(guard.height, guard.tip))
							} else if let Some(rest) = path.strip_prefix("/rest/blockhashbyheight/") {
								let h: u32 = rest.trim_end_matches(".bin").parse().unwrap();
								match guard.blocks.get(&h) {
									Some((hash, _)) => ("200 OK", hash.to_byte_array().to_vec()),
									None => ("404 Not Found", b"Block height out of range".to_vec()),
								}
							} else if let Some(rest) = path.strip_prefix("/rest/block/") {
								let hash_hex = rest.trim_end_matches(".bin");
								match guard.blocks.values().find(|(hash, _)| hash.to_string() == hash_hex) {
									Some((_, raw)) => ("200 OK", raw.clone()),
									None => ("404 Not Found", b"missing block".to_vec()),
								}
							} else if let Some(rest) = path.strip_prefix("/rest/getutxos/") {
								if let Some(err_status) = guard.getutxos_status {
									(err_status, b"unavailable".to_vec())
								} else {
									let bits: Vec<bool> = rest
										.trim_end_matches(".bin")
										.split('/')
										.map(|op| {
											let txid_hex = op.split('-').next().unwrap();
											*guard.unspent_by_txid.get(txid_hex).unwrap_or(&false)
										})
										.collect();
									("200 OK", encode_getutxos(guard.height as i32, guard.tip, &bits))
								}
							} else {
								panic!("unexpected mock path {}", path);
							}
						};
						write_response(&mut stream, status, &body).await;
					}
				});
			}
		});
		endpoint
	}

	fn load_graph_from_blob(logger: Arc<TestLogger>, blob: &[u8], now: u64) -> NetworkGraph<Arc<TestLogger>> {
		let g = NetworkGraph::new(Network::Bitcoin, logger.clone());
		RapidGossipSync::new(&g, logger).update_network_graph_no_std(blob, Some(now)).unwrap();
		g
	}

	#[tokio::test]
	async fn test_utxo_grace_exclusion_prefilter_stats_and_unfiltered_v2() {
		let schema_sanitizer = SchemaSanitizer::new();
		let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
		let logger = Arc::new(TestLogger::new());
		let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

		let scid_big = make_scid(100, 0, 0);
		let scid_small = make_scid(100, 1, 0);
		let tx_big = make_tx(1);
		let tx_small = make_tx(2);
		let blk100 = make_block(100, vec![tx_big.clone(), tx_small.clone()]);
		let mut blocks = HashMap::new();
		blocks.insert(100, (blk100.block_hash(), encode_block(&blk100)));
		let mut unspent = HashMap::new();
		unspent.insert(tx_big.compute_txid().to_string(), false);
		unspent.insert(tx_small.compute_txid().to_string(), true);

		let mock_state = Arc::new(Mutex::new(MockRestState {
			genesis: mainnet_genesis(),
			height: 150,
			tip: [0x11; 32],
			blocks,
			unspent_by_txid: unspent,
			getutxos_status: None,
			requests: Vec::new(),
		}));
		let endpoint = spawn_stateful_mock(Arc::clone(&mock_state)).await;

		let r1 = TEST_BASE_TS;
		let t_seed = (r1 - 600) as u32;
		seed_channel_with_updates(&network_graph, logger.clone(), scid_big, 1, 2, 5_000_000, t_seed, t_seed, 10, 11).await;
		seed_channel_with_updates(&network_graph, logger.clone(), scid_small, 3, 4, 1_000_000, t_seed, t_seed, 20, 21).await;

		let pruning_cfg = crate::pruning::PruningConfig {
			max_channels: Some(1),
			..crate::pruning::PruningConfig::unbounded()
		};
		let utxo_cfg = UtxoCheckConfig {
			enabled: true,
			exclusion_delay_blocks: 72,
			..UtxoCheckConfig::default()
		};
		let snap = Snapshotter::with_utxo_check_endpoint(
			network_graph.clone(),
			logger.clone(),
			pruning_cfg,
			snapshot_config::SnapshotConfig::default(),
			utxo_cfg,
			endpoint,
		);
		let cache = cache_sanitizer.cache_path();
		let scopes = [SLOT_3H, u64::MAX];

		// Cycle 1 (height 150): big enters Absent grace and stays eligible.
		let rep1 = snap.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache, Some(10), r1).await;
		let g1 = load_graph_from_blob(logger.clone(), &fs::read(format!("{}/symlinks/v2/pruned/0.bin", cache)).unwrap(), r1);
		assert!(g1.read_only().channel(scid_big).is_some());
		assert!(g1.read_only().channel(scid_small).is_none());
		assert_eq!(rep1.utxo_check_stats.unwrap().utxo_absent_grace_channels, 1);
		assert_eq!(rep1.utxo_check_stats.unwrap().utxo_excluded_channels, 0);

		// Snapshot stats stay exact 24 fields with no utxo_ keys.
		let raw_snap_stats = fs::read_to_string(format!("{}/symlinks/snapshot_stats.json", cache)).unwrap();
		assert!(!raw_snap_stats.contains("utxo_"));
		let parsed_snap_stats = SnapshotStats::from_json(&raw_snap_stats).unwrap();
		let snap_json_obj: serde_json::Map<String, serde_json::Value> =
			serde_json::from_str(&raw_snap_stats).unwrap();
		assert_eq!(snap_json_obj.len(), 24);
		assert_eq!(parsed_snap_stats.candidate_channels, 2);

		// Cycle 2 (height 221, 71 blocks absent): big stays eligible.
		{
			let mut guard = mock_state.lock().unwrap();
			guard.height = 221;
			guard.tip = [0x22; 32];
		}
		let rep2 = snap.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache, Some(10), r1 + SLOT_3H).await;
		let g2 = load_graph_from_blob(logger.clone(), &fs::read(format!("{}/symlinks/v2/pruned/0.bin", cache)).unwrap(), r1 + SLOT_3H);
		assert!(g2.read_only().channel(scid_big).is_some());
		assert_eq!(rep2.utxo_check_stats.unwrap().utxo_absent_grace_channels, 1);
		assert_eq!(rep2.utxo_check_stats.unwrap().utxo_excluded_channels, 0);

		// Cycle 3 (height 222, 72 blocks absent): txid refresh promotes big to Excluded; small enters pruned; /v2 stays unfiltered.
		{
			let mut guard = mock_state.lock().unwrap();
			guard.height = 222;
			guard.tip = [0x33; 32];
		}
		let rep3 = snap.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache, Some(10), r1 + 2 * SLOT_3H).await;
		let g3_pruned = load_graph_from_blob(logger.clone(), &fs::read(format!("{}/symlinks/v2/pruned/0.bin", cache)).unwrap(), r1 + 2 * SLOT_3H);
		assert!(g3_pruned.read_only().channel(scid_big).is_none());
		assert!(g3_pruned.read_only().channel(scid_small).is_some());

		let g3_full = load_graph_from_blob(logger.clone(), &fs::read(format!("{}/symlinks/v2/0.bin", cache)).unwrap(), r1 + 2 * SLOT_3H);
		assert!(g3_full.read_only().channel(scid_big).is_some());
		assert!(g3_full.read_only().channel(scid_small).is_some());

		assert_eq!(rep3.stats.candidate_channels, 2);
		assert_eq!(rep3.stats.kept_channels, 1);
		let ustats3 = utxo_store::read_utxo_check_stats(&format!("{}/symlinks", cache)).unwrap().unwrap();
		assert_eq!(ustats3.utxo_excluded_channels, 1);
		assert_eq!(ustats3.utxo_absent_grace_channels, 0);
		assert_eq!(ustats3.utxo_txid_refresh_blocks, 1);
		// Cycle 3 had 1 eligible candidate and kept 1, so only cycles 1 and 2 logged "Pruning evicted".
		logger.assert_log_contains("rapid_gossip_sync_server::snapshot", "Pruning evicted", 2);

		clean_test_db().await;
	}

	#[tokio::test]
	async fn test_utxo_pinned_channel_grace_and_excluded_annotation() {
		let schema_sanitizer = SchemaSanitizer::new();
		let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
		let logger = Arc::new(TestLogger::new());
		let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

		let scid_pinned = make_scid(100, 0, 0);
		let scid_other = make_scid(100, 1, 0);
		let tx_pinned = make_tx(10);
		let tx_other = make_tx(11);
		let blk100 = make_block(100, vec![tx_pinned.clone(), tx_other.clone()]);
		let mut blocks = HashMap::new();
		blocks.insert(100, (blk100.block_hash(), encode_block(&blk100)));
		let mut unspent = HashMap::new();
		unspent.insert(tx_pinned.compute_txid().to_string(), false);
		unspent.insert(tx_other.compute_txid().to_string(), true);

		let mock_state = Arc::new(Mutex::new(MockRestState {
			genesis: mainnet_genesis(),
			height: 150,
			tip: [0x11; 32],
			blocks,
			unspent_by_txid: unspent,
			getutxos_status: None,
			requests: Vec::new(),
		}));
		let endpoint = spawn_stateful_mock(Arc::clone(&mock_state)).await;

		let r1 = TEST_BASE_TS;
		let t_seed = (r1 - 600) as u32;
		seed_channel_with_updates(&network_graph, logger.clone(), scid_pinned, 1, 2, 500_000, t_seed, t_seed, 10, 11).await;
		seed_channel_with_updates(&network_graph, logger.clone(), scid_other, 3, 4, 5_000_000, t_seed, t_seed, 20, 21).await;

		let mut pruning_cfg = crate::pruning::PruningConfig {
			max_channels: Some(1),
			..crate::pruning::PruningConfig::unbounded()
		};
		pruning_cfg.pinned_nodes.insert(test_node_id(1));
		let utxo_cfg = UtxoCheckConfig { enabled: true, ..UtxoCheckConfig::default() };
		let snap = Snapshotter::with_utxo_check_endpoint(
			network_graph.clone(),
			logger.clone(),
			pruning_cfg,
			snapshot_config::SnapshotConfig::default(),
			utxo_cfg,
			endpoint,
		);
		let cache = cache_sanitizer.cache_path();
		let scopes = [SLOT_3H, u64::MAX];

		// Height 150 -> 221: pinned channel stays alive in v2/pruned throughout 0..71 grace.
		snap.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache, Some(10), r1).await;
		{
			let mut guard = mock_state.lock().unwrap();
			guard.height = 221;
			guard.tip = [0x22; 32];
		}
		snap.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache, Some(10), r1 + SLOT_3H).await;
		let g_grace = load_graph_from_blob(logger.clone(), &fs::read(format!("{}/symlinks/v2/pruned/0.bin", cache)).unwrap(), r1 + SLOT_3H);
		assert!(g_grace.read_only().channel(scid_pinned).is_some());
		logger.assert_log_contains("rapid_gossip_sync_server::snapshot", "matched zero public bidirectional channels", 0);

		// Height 222: pinned channel excluded and unmatched-pin log annotated.
		{
			let mut guard = mock_state.lock().unwrap();
			guard.height = 222;
			guard.tip = [0x33; 32];
		}
		snap.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache, Some(10), r1 + 2 * SLOT_3H).await;
		logger.assert_log_contains(
			"rapid_gossip_sync_server::snapshot",
			"Configured 1 pinned node(s) matched zero public bidirectional channels (1 pinned channel(s) excluded by UTXO spentness check)",
			1,
		);

		clean_test_db().await;
	}

	#[tokio::test]
	async fn test_utxo_outage_cached_grace_stale_height_and_down_port() {
		let schema_sanitizer = SchemaSanitizer::new();
		let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
		let logger = Arc::new(TestLogger::new());
		let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

		let scid_absent = make_scid(100, 0, 0);
		let scid_excluded = make_scid(100, 1, 0);
		let scid_unverified = make_scid(100, 2, 0);
		let r1 = TEST_BASE_TS;
		let t_seed = (r1 - 600) as u32;
		seed_channel_with_updates(&network_graph, logger.clone(), scid_absent, 1, 2, 3_000_000, t_seed, t_seed, 10, 11).await;
		seed_channel_with_updates(&network_graph, logger.clone(), scid_excluded, 3, 4, 5_000_000, t_seed, t_seed, 20, 21).await;
		seed_channel_with_updates(&network_graph, logger.clone(), scid_unverified, 5, 6, 1_000_000, t_seed, t_seed, 30, 31).await;

		let client = crate::connect_to_db().await;
		utxo_store::ensure_utxo_state_table(&client).await;
		let stale_meta = CheckedMeta {
			last_checked_at: r1 - 100,
			last_checked_height: 150,
			last_checked_tip_hash: [0x01; 32],
		};
		utxo_store::upsert_utxo_records(
			&client,
			&[
				(
					scid_absent,
					UtxoRecord::Absent {
						txid: Txid::from_byte_array([1; 32]),
						first_absent_height: 100,
						last_refresh_attempt_at: None,
						meta: stale_meta,
					},
				),
				(
					scid_excluded,
					UtxoRecord::Excluded {
						txid: Txid::from_byte_array([2; 32]),
						first_absent_height: 100,
						meta: CheckedMeta {
							last_checked_at: r1 - 100,
							last_checked_height: 180,
							last_checked_tip_hash: [0x01; 32],
						},
					},
				),
			],
		)
		.await;

		// Tip jumps to 500 while /rest/getutxos/ returns 503: stale Absent must NOT cross 72.
		let mock_state = Arc::new(Mutex::new(MockRestState {
			genesis: mainnet_genesis(),
			height: 500,
			tip: [0x55; 32],
			blocks: HashMap::new(),
			unspent_by_txid: HashMap::new(),
			getutxos_status: Some("503 Service Unavailable"),
			requests: Vec::new(),
		}));
		let endpoint = spawn_stateful_mock(Arc::clone(&mock_state)).await;
		let pruning_cfg = crate::pruning::PruningConfig {
			max_channels: Some(2),
			..crate::pruning::PruningConfig::unbounded()
		};
		let utxo_cfg = UtxoCheckConfig { enabled: true, ..UtxoCheckConfig::default() };
		let cache = cache_sanitizer.cache_path();
		let scopes = [SLOT_3H, u64::MAX];

		let rep1 = Snapshotter::with_utxo_check_endpoint(
			network_graph.clone(),
			logger.clone(),
			pruning_cfg.clone(),
			snapshot_config::SnapshotConfig::default(),
			utxo_cfg,
			endpoint,
		)
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache, Some(10), r1)
		.await;
		assert!(rep1.utxo_check_stats.unwrap().utxo_check_degraded);
		let g1 = load_graph_from_blob(logger.clone(), &fs::read(format!("{}/symlinks/v2/pruned/0.bin", cache)).unwrap(), r1);
		assert!(g1.read_only().channel(scid_absent).is_some());
		assert!(g1.read_only().channel(scid_excluded).is_none());
		assert!(g1.read_only().channel(scid_unverified).is_some());

		// Closed port (bitcoind down) preserves cached Excluded and keeps Absent/unverified eligible.
		let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let closed_port = closed_listener.local_addr().unwrap().port();
		drop(closed_listener);
		let dead_ep = RestEndpoint::new("127.0.0.1", closed_port, "/rest/").unwrap();
		let rep2 = Snapshotter::with_utxo_check_endpoint(
			network_graph.clone(),
			logger.clone(),
			pruning_cfg,
			snapshot_config::SnapshotConfig::default(),
			utxo_cfg,
			dead_ep,
		)
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache, Some(10), r1 + SLOT_3H)
		.await;
		let ustats2 = rep2.utxo_check_stats.unwrap();
		assert!(ustats2.utxo_check_degraded);
		assert_eq!(ustats2.utxo_excluded_channels, 1);
		assert_eq!(ustats2.utxo_absent_grace_channels, 1);
		assert_eq!(ustats2.utxo_needs_backfill_channels, 1);
		let g2 = load_graph_from_blob(logger.clone(), &fs::read(format!("{}/symlinks/v2/pruned/0.bin", cache)).unwrap(), r1 + SLOT_3H);
		assert!(g2.read_only().channel(scid_absent).is_some());
		assert!(g2.read_only().channel(scid_excluded).is_none());
		assert!(g2.read_only().channel(scid_unverified).is_some());

		clean_test_db().await;
	}

	#[tokio::test]
	async fn test_utxo_wrong_genesis_and_mass_spend_breaker() {
		let schema_sanitizer = SchemaSanitizer::new();
		let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
		let logger = Arc::new(TestLogger::new());
		let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

		let r1 = TEST_BASE_TS;
		let t_seed = (r1 - 600) as u32;
		let client = crate::connect_to_db().await;
		utxo_store::ensure_utxo_state_table(&client).await;
		let mut seed_records = Vec::new();
		for i in 1..=12u32 {
			let scid = make_scid(100, i, 0);
			seed_channel_with_updates(
				&network_graph,
				logger.clone(),
				scid,
				u64::from(i * 2),
				u64::from(i * 2 + 1),
				1_000_000,
				t_seed,
				t_seed,
				10,
				11,
			)
			.await;
			seed_records.push((scid, UtxoRecord::Unchecked { txid: Txid::from_byte_array([i as u8; 32]) }));
		}
		utxo_store::upsert_utxo_records(&client, &seed_records).await;

		let mock_state = Arc::new(Mutex::new(MockRestState {
			genesis: ChainHash::using_genesis_block(Network::Regtest).to_bytes(),
			height: 200,
			tip: [0x77; 32],
			blocks: HashMap::new(),
			unspent_by_txid: HashMap::new(),
			getutxos_status: None,
			requests: Vec::new(),
		}));
		let endpoint = spawn_stateful_mock(Arc::clone(&mock_state)).await;
		let pruning_cfg = crate::pruning::PruningConfig {
			max_channels: Some(20),
			..crate::pruning::PruningConfig::unbounded()
		};
		let utxo_cfg = UtxoCheckConfig { enabled: true, ..UtxoCheckConfig::default() };
		let snap = Snapshotter::with_utxo_check_endpoint(
			network_graph.clone(),
			logger.clone(),
			pruning_cfg,
			snapshot_config::SnapshotConfig::default(),
			utxo_cfg,
			endpoint,
		);
		let cache = cache_sanitizer.cache_path();
		let scopes = [SLOT_3H, u64::MAX];

		// Wrong genesis aborts before chaininfo or getutxos.
		let rep_wrong = snap.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache, Some(10), r1).await;
		assert!(rep_wrong.utxo_check_stats.unwrap().utxo_check_degraded);
		assert_eq!(mock_state.lock().unwrap().requests, vec!["/rest/blockhashbyheight/0.bin".to_string()]);

		// Valid genesis with 12/12 newly absent trips mass-spend breaker.
		mock_state.lock().unwrap().genesis = mainnet_genesis();
		mock_state.lock().unwrap().requests.clear();
		let rep_breaker = snap.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache, Some(10), r1 + SLOT_3H).await;
		let ustats = rep_breaker.utxo_check_stats.unwrap();
		assert!(ustats.utxo_check_degraded);
		assert!(ustats.utxo_mass_spend_breaker_tripped);
		assert_eq!(ustats.utxo_breaker_observed_absent, 12);
		assert_eq!(rep_breaker.stats.kept_channels, 12);
		assert!(!mock_state.lock().unwrap().requests.iter().any(|p| p.contains("/rest/block/")));

		clean_test_db().await;
	}

	#[tokio::test]
	async fn test_utxo_excluded_to_unspent_reorg_recovery_reenters_pruned_delta() {
		let schema_sanitizer = SchemaSanitizer::new();
		let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
		let logger = Arc::new(TestLogger::new());
		let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

		let scid_big = make_scid(100, 0, 0);
		let scid_small = make_scid(100, 1, 0);
		let tx_big = make_tx(21);
		let tx_small = make_tx(22);
		let mut unspent = HashMap::new();
		unspent.insert(tx_big.compute_txid().to_string(), false);
		unspent.insert(tx_small.compute_txid().to_string(), true);

		let r1 = TEST_BASE_TS;
		let r2 = r1 + SLOT_3H;
		let t_seed = (r1 - 600) as u32;
		seed_channel_with_updates(&network_graph, logger.clone(), scid_big, 1, 2, 5_000_000, t_seed, t_seed, 10, 11).await;
		seed_channel_with_updates(&network_graph, logger.clone(), scid_small, 3, 4, 1_000_000, t_seed, t_seed, 20, 21).await;

		let client = crate::connect_to_db().await;
		utxo_store::ensure_utxo_state_table(&client).await;
		utxo_store::upsert_utxo_records(
			&client,
			&[
				(
					scid_big,
					UtxoRecord::Excluded {
						txid: tx_big.compute_txid(),
						first_absent_height: 150,
						meta: CheckedMeta {
							last_checked_at: r1 - 10_000,
							last_checked_height: 222,
							last_checked_tip_hash: [0x01; 32],
						},
					},
				),
				(
					scid_small,
					UtxoRecord::Unspent {
						txid: tx_small.compute_txid(),
						meta: CheckedMeta {
							last_checked_at: r1 - 10_000,
							last_checked_height: 222,
							last_checked_tip_hash: [0x01; 32],
						},
					},
				),
			],
		)
		.await;

		let mock_state = Arc::new(Mutex::new(MockRestState {
			genesis: mainnet_genesis(),
			height: 223,
			tip: [0x11; 32],
			blocks: HashMap::new(),
			unspent_by_txid: unspent,
			getutxos_status: None,
			requests: Vec::new(),
		}));
		let endpoint = spawn_stateful_mock(Arc::clone(&mock_state)).await;
		let pruning_cfg = crate::pruning::PruningConfig {
			max_channels: Some(1),
			..crate::pruning::PruningConfig::unbounded()
		};
		let utxo_cfg = UtxoCheckConfig {
			enabled: true,
			recheck_secs: 0,
			..UtxoCheckConfig::default()
		};
		let snap = Snapshotter::with_utxo_check_endpoint(
			network_graph.clone(),
			logger.clone(),
			pruning_cfg,
			snapshot_config::SnapshotConfig::default(),
			utxo_cfg,
			endpoint,
		);
		let cache = cache_sanitizer.cache_path();
		let scopes = [SLOT_3H, u64::MAX];

		// Cycle 1: scid_big stays Excluded, so client synced from v2/pruned/0.bin has only scid_small.
		snap.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache, Some(10), r1).await;
		let client_graph = load_graph_from_blob(
			logger.clone(),
			&fs::read(format!("{}/symlinks/v2/pruned/0.bin", cache)).unwrap(),
			r1,
		);
		assert!(client_graph.read_only().channel(scid_big).is_none());
		assert!(client_graph.read_only().channel(scid_small).is_some());

		// Cycle 2: reorg makes scid_big unspent again; delta v2/pruned/{r1}.bin re-enters scid_big.
		{
			let mut guard = mock_state.lock().unwrap();
			guard.height = 224;
			guard.tip = [0x22; 32];
			guard.unspent_by_txid.insert(tx_big.compute_txid().to_string(), true);
		}
		let rep2 = snap.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache, Some(10), r2).await;
		assert_eq!(rep2.utxo_check_stats.unwrap().utxo_excluded_channels, 0);
		let delta_bytes = fs::read(format!("{}/symlinks/v2/pruned/{}.bin", cache, r1)).unwrap();
		RapidGossipSync::new(&client_graph, logger.clone())
			.update_network_graph_no_std(&delta_bytes, Some(r2))
			.unwrap();
		assert!(client_graph.read_only().channel(scid_big).is_some());

		clean_test_db().await;
	}

	#[tokio::test]
	async fn test_utxo_disabled_and_drain_only_skip_sweep_and_table() {
		let schema_sanitizer = SchemaSanitizer::new();
		let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
		let logger = Arc::new(TestLogger::new());
		let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

		let r1 = TEST_BASE_TS;
		let t_seed = (r1 - 600) as u32;
		seed_channel_with_updates(&network_graph, logger.clone(), make_scid(100, 0, 0), 1, 2, 2_000_000, t_seed, t_seed, 10, 11).await;

		let mock_state = Arc::new(Mutex::new(MockRestState {
			genesis: mainnet_genesis(),
			height: 200,
			tip: [0x99; 32],
			blocks: HashMap::new(),
			unspent_by_txid: HashMap::new(),
			getutxos_status: None,
			requests: Vec::new(),
		}));
		let endpoint = spawn_stateful_mock(Arc::clone(&mock_state)).await;
		let cache = cache_sanitizer.cache_path();
		let scopes = [SLOT_3H, u64::MAX];

		// 1. Dual-endpoint with check_utxo_spentness=false creates no table and writes no utxo_check_stats.json.
		let rep_off = Snapshotter::with_utxo_check_endpoint(
			network_graph.clone(),
			logger.clone(),
			crate::pruning::PruningConfig { max_channels: Some(1), ..crate::pruning::PruningConfig::unbounded() },
			snapshot_config::SnapshotConfig::default(),
			UtxoCheckConfig::default(),
			endpoint.clone(),
		)
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache, Some(10), r1)
		.await;
		assert!(rep_off.utxo_check_stats.is_none());
		let client = crate::connect_to_db().await;
		assert!(!utxo_store::utxo_state_table_exists(&client).await);
		assert!(!std::path::Path::new(&format!("{}/symlinks/{}", cache, UTXO_CHECK_STATS_FILENAME)).exists());
		assert!(mock_state.lock().unwrap().requests.is_empty());

		// 2. Drain-only cycle with check_utxo_spentness=true still skips sweep and table creation.
		client
			.execute(
				"UPDATE rgs_pruning_meta SET pruning_active = false, legacy_v2_drain_at = $1 WHERE id = 1",
				&[&(r1 as i64)],
			)
			.await
			.unwrap();
		let rep_drain = Snapshotter::with_utxo_check_endpoint(
			network_graph.clone(),
			logger.clone(),
			crate::pruning::PruningConfig::unbounded(),
			snapshot_config::SnapshotConfig::default(),
			UtxoCheckConfig { enabled: true, ..UtxoCheckConfig::default() },
			endpoint,
		)
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache, Some(10), r1 + SLOT_3H)
		.await;
		assert!(rep_drain.stats.drain_active);
		assert!(!rep_drain.stats.dual_endpoints);
		assert!(rep_drain.utxo_check_stats.is_none());
		assert!(!utxo_store::utxo_state_table_exists(&client).await);
		assert!(!std::path::Path::new(&format!("{}/symlinks/{}", cache, UTXO_CHECK_STATS_FILENAME)).exists());
		assert!(mock_state.lock().unwrap().requests.is_empty());

		clean_test_db().await;
	}
}
