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
use crate::{calculate_delta, config, serialize_delta, serialize_empty_blob};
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
		let serialization = serialize_empty_blob(current_time() as u64, serialization_version);

		let client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
		let rgs = RapidGossipSync::new(&client_graph, logger.clone());
		rgs.update_network_graph(&serialization).unwrap();
	}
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
	let serialization = serialize_delta(&delta, 1, logger.clone());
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
	assert_eq!(update_result % config::snapshot_generation_interval(), 0);
	assert!(update_result < timestamp);

	let timestamp_delta = timestamp - update_result;
	println!("timestamp delta: {}", timestamp_delta);
	assert!(timestamp_delta < config::snapshot_generation_interval());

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
	let serialization = serialize_delta(&delta, 2, logger.clone());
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
	let serialization = serialize_delta(&delta, 1, logger.clone());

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
	let serialization = serialize_delta(&delta, 1, logger.clone());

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
	let serialization = serialize_delta(&delta, 1, logger.clone());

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
		let serialization = serialize_delta(&delta, 1, logger.clone());
		logger.assert_log_contains("rapid_gossip_sync_server", "announcement channel count: 1", 1);

		let channel_count = network_graph.read_only().channels().len();

		assert_eq!(channel_count, 1);
		assert_eq!(serialization.message_count, 3);
		assert_eq!(serialization.channel_announcement_count, 1);
		assert_eq!(serialization.update_count, 2);

		let rgs = RapidGossipSync::new(&client_graph, logger.clone());
		let update_result = rgs.update_network_graph(&serialization.data).unwrap();
		// the update result must be a multiple of our snapshot granularity
		assert_eq!(update_result % config::snapshot_generation_interval(), 0);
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
		let serialization = serialize_delta(&delta, 1, logger.clone());
		logger.assert_log_contains("rapid_gossip_sync_server", "announcement channel count: 1", 1);

		let channel_count = network_graph.read_only().channels().len();

		assert_eq!(channel_count, 1);
		assert_eq!(serialization.message_count, 3);
		assert_eq!(serialization.channel_announcement_count, 1);
		assert_eq!(serialization.update_count, 2);

		let rgs = RapidGossipSync::new(&client_graph, logger.clone());
		let update_result = rgs.update_network_graph(&serialization.data).unwrap();
		// the update result must be a multiple of our snapshot granularity
		assert_eq!(update_result % config::snapshot_generation_interval(), 0);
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
		let serialization = serialize_delta(&delta, 1, logger.clone());
		logger.assert_log_contains("rapid_gossip_sync_server", "announcement channel count: 1", 1);

		let channel_count = network_graph.read_only().channels().len();

		assert_eq!(channel_count, 1);
		assert_eq!(serialization.message_count, 3);
		assert_eq!(serialization.channel_announcement_count, 1);
		assert_eq!(serialization.update_count, 2);

		let rgs = RapidGossipSync::new(&client_graph, logger.clone());
		let update_result = rgs.update_network_graph(&serialization.data).unwrap();
		// the update result must be a multiple of our snapshot granularity
		assert_eq!(update_result % config::snapshot_generation_interval(), 0);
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
				receiver.send(GossipMessage::ChannelUpdate(update, Some(1695909301 + 2 * config::SYMLINK_GRANULARITY_INTERVAL + timestamp_offset))).await.unwrap();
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
		let serialization = serialize_delta(&delta, 1, logger.clone());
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
		assert_eq!(update_result % config::snapshot_generation_interval(), 0);
		assert!(update_result < timestamp);

		let timestamp_delta = timestamp - update_result;
		println!("timestamp delta: {}", timestamp_delta);
		assert!(timestamp_delta < config::snapshot_generation_interval());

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
		let serialization = serialize_delta(&delta, 1, logger.clone());
		logger.assert_log_contains("rapid_gossip_sync_server", "announcement channel count: 2", 1);

		let channel_count = network_graph.read_only().channels().len();

		assert_eq!(channel_count, 2);
		assert_eq!(serialization.message_count, 6);
		assert_eq!(serialization.channel_announcement_count, 2);
		assert_eq!(serialization.update_count, 4);

		let rgs = RapidGossipSync::new(&client_graph, logger.clone());
		let update_result = rgs.update_network_graph(&serialization.data).unwrap();
		// the update result must be a multiple of our snapshot granularity
		assert_eq!(update_result % config::snapshot_generation_interval(), 0);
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
		snapshotter.generate_snapshots(20, 5, &[5, u64::MAX], &cache_path, Some(10)).await;

		let symlinked_data = fs::read(&symlink_path).unwrap();
		let client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());

		let rgs = RapidGossipSync::new(&client_graph, logger.clone());
		let update_result = rgs.update_network_graph(&symlinked_data).unwrap();
		// the update result must be a multiple of our snapshot granularity
		assert_eq!(update_result % config::snapshot_generation_interval(), 0);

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
		assert_eq!(applied % config::snapshot_generation_interval(), 0);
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
		snapshotter.generate_snapshots(20, 5, &[5, u64::MAX], &cache_path, Some(10)).await;

		let symlinked_data = fs::read(&symlink_path).unwrap();
		let client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());

		let rgs = RapidGossipSync::new(&client_graph, logger.clone());
		let update_result = rgs.update_network_graph(&symlinked_data).unwrap();
		// the update result must be a multiple of our snapshot granularity
		assert_eq!(update_result % config::snapshot_generation_interval(), 0);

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
const SLOT_3H: u64 = config::SYMLINK_GRANULARITY_INTERVAL as u64;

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
	use lightning::util::ser::Readable;
	assert!(blob.len() >= 45, "v2 RGS blob shorter than header: {}", blob.len());
	assert_eq!(&blob[0..4], &[76, 68, 75, 2]);
	let mut cursor = bitcoin::io::Cursor::new(&blob[40..]);
	let default_feature_count = u8::read(&mut cursor).unwrap();
	for _ in 0..default_feature_count {
		let _ = NodeFeatures::read(&mut cursor).unwrap();
	}
	u32::read(&mut cursor).unwrap()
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
	assert_eq!(report1.stats.kept_channels, 2);
	assert_eq!(report1.stats.kept_nodes, 3);
	assert_eq!(report1.stats.entered_channels, 0);

	let r2 = r1 + SLOT_3H;
	let report2 = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), r2)
		.await;
	assert!(report2.db_matches_published);
	assert!(!report2.force_restamp_all);

	let client_logger = Arc::new(TestLogger::with_id("client_caps".to_string()));
	let client_graph = NetworkGraph::new(Network::Bitcoin, client_logger.clone());
	let rgs = RapidGossipSync::new(&client_graph, client_logger.clone());
	let full_v2 = fs::read(format!("{}/symlinks/v2/0.bin", cache_path)).unwrap();
	assert_eq!(v2_wire_node_id_count(&full_v2), 3);
	let synced_ts = rgs.update_network_graph_no_std(&full_v2, Some(r2)).unwrap();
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
			"snapshot__calculated-at:{}__range:{}-scope__previous-sync:{}.lngossip (1 messages, 0 announcements, 1 updates (0 full, 1 incremental))",
			r3, SLOT_3H, r2
		),
		1,
	);

	let delta_v2 = fs::read(format!("{}/symlinks/v2/{}.bin", cache_path, r2)).unwrap();
	assert_eq!(v2_wire_node_id_count(&delta_v2), 0);
	rgs.update_network_graph_no_std(&delta_v2, Some(r3)).unwrap();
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

	let client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let rgs = RapidGossipSync::new(&client_graph, logger.clone());
	let full_v2 = fs::read(format!("{}/symlinks/v2/0.bin", cache_path)).unwrap();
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

	let delta_v2 = fs::read(format!("{}/symlinks/v2/{}.bin", cache_path, r1)).unwrap();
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
	let full_v2 = fs::read(format!("{}/symlinks/v2/0.bin", cache_path)).unwrap();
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
			"snapshot__calculated-at:{}__range:{}-scope__previous-sync:{}.lngossip (0 messages, 0 announcements, 0 updates (0 full, 0 incremental))",
			r3, SLOT_3H, r2
		),
		1,
	);

	let delta_v2 = fs::read(format!("{}/symlinks/v2/{}.bin", cache_path, r2)).unwrap();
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

	let client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let rgs = RapidGossipSync::new(&client_graph, logger.clone());
	let full_at_m9 = fs::read(format!("{}/symlinks/v2/0.bin", cache_path)).unwrap();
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
	let bucket_symlink = format!("{}/symlinks/v2/{}.bin", cache_path, r_m9);
	let target = fs::read_link(&bucket_symlink).unwrap();
	assert!(
		target.to_string_lossy().contains(&format!("range:{}-scope", 4 * SLOT_3H)),
		"expected 12h bucket, got {:?}",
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
	let full_v2 = fs::read(format!("{}/symlinks/v2/0.bin", cache_path)).unwrap();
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

	let delta_v2 = fs::read(format!("{}/symlinks/v2/{}.bin", cache_path, r1)).unwrap();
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

	// Client syncs at 18:00: sees 701 and 702, misses 703; wire header clamped to 18:00.
	let client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let rgs = RapidGossipSync::new(&client_graph, logger.clone());
	let full_18 = fs::read(format!("{}/symlinks/v2/0.bin", cache_path)).unwrap();
	assert_eq!(wire_header_timestamp(&full_18), r_18 as u32);
	rgs.update_network_graph_no_std(&full_18, Some(r_18)).unwrap();
	assert!(client_graph.read_only().channel(703).is_none());

	// Clock steps backward 9h to 09:00; 702 drops out so 703 re-enters with stamp_ts = 18:00.
	network_graph.channel_failed_permanent(702);
	let rep_09 = snapshotter
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(20), r_09)
		.await;
	assert!(rep_09.backward_step);
	assert!(rep_09.force_restamp_all);
	assert_eq!(rep_09.max_published_reference, r_18 as i64);

	let full_09 = fs::read(format!("{}/symlinks/v2/0.bin", cache_path)).unwrap();
	let delta_09 = fs::read(format!("{}/symlinks/v2/{}.bin", cache_path, r_09 - SLOT_3H)).unwrap();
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
	let delta_from_18 = fs::read(format!("{}/symlinks/v2/{}.bin", cache_path, r_18)).unwrap();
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

	let fresh_client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let fresh_rgs = RapidGossipSync::new(&fresh_client_graph, logger.clone());
	let full_v2 = fs::read(format!("{}/symlinks/v2/0.bin", cache_path)).unwrap();
	fresh_rgs.update_network_graph_no_std(&full_v2, Some(now)).unwrap();
	let fresh_ro = fresh_client_graph.read_only();
	let n1_info = fresh_ro
		.node(&test_node_id(1))
		.unwrap()
		.announcement_info
		.as_ref()
		.expect("T=0 full sync must preserve v2 node details even when node_announcements table lacks the row");
	assert_eq!(n1_info.features(), &feat1);
	assert_eq!(n1_info.addresses(), &[addr1]);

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
		let delta_v2 = fs::read(format!("{}/symlinks/v2/{}.bin", cache_path, prev_slot_c)).unwrap();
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
		let delta_v2 = fs::read(format!("{}/symlinks/v2/{}.bin", cache_path, prev_slot_d)).unwrap();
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
		let delta_v2 = fs::read(format!("{}/symlinks/v2/{}.bin", cache_path, prev_slot_e)).unwrap();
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
			"snapshot__calculated-at:{}__range:{}-scope__previous-sync:{}.lngossip (2 messages, 0 announcements, 2 updates (0 full, 2 incremental))",
			day5_midnight,
			SLOT_3H,
			day5_midnight - SLOT_3H
		),
		1,
	);
	let reminder_v2 = fs::read(format!("{}/symlinks/v2/{}.bin", cache_path, day5_midnight - SLOT_3H)).unwrap();
	rgs.update_network_graph_no_std(&reminder_v2, Some(day5_midnight)).unwrap();
	let ro = client_graph.read_only();
	let ch = ro.channel(901).unwrap();
	assert!(ch.one_to_two.as_ref().unwrap().enabled);
	assert!(!ch.two_to_one.as_ref().unwrap().enabled);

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

#[tokio::test]
async fn test_pruning_toggle_off_drain_42_days_and_truncation() {
	let schema_sanitizer = SchemaSanitizer::new();
	let cache_sanitizer = CacheSanitizer::new(&schema_sanitizer);
	let logger = Arc::new(TestLogger::new());
	let network_graph = Arc::new(NetworkGraph::new(Network::Bitcoin, logger.clone()));

	let d0 = TEST_BASE_TS;
	let t_seed = (d0 - 600) as u32;
	// Seed 1002 and node 3 with DB seen = d0 - 10d (< T_scope = d0 - 8d on drain day 22)
	// while keeping update_ts fresh at t_seed so LDK does not expire 1002 before day 10 keepalives.
	let t_old_seen = (d0 - 10 * SLOT_1D) as u32;
	seed_channel_with_updates(&network_graph, logger.clone(), 1001, 1, 2, 3_000_000, t_seed, t_seed, 10, 11).await;
	seed_channel_with_updates(&network_graph, logger.clone(), 1002, 3, 4, 1_000_000, t_seed, t_old_seen, 20, 21).await;
	let feat3 = NodeFeatures::from_be_bytes(vec![0x42]);
	let addr3 = SocketAddress::TcpIpV4 { addr: [192, 0, 2, 42], port: 9735 };
	seed_node_announcement(&network_graph, logger.clone(), 3, t_seed, t_old_seen, feat3.clone(), vec![addr3.clone()]).await;

	let cache_path = cache_sanitizer.cache_path();
	let scopes = [SLOT_1D, 2 * SLOT_1D, 4 * SLOT_1D, 8 * SLOT_1D, 16 * SLOT_1D, 32 * SLOT_1D, u64::MAX];

	let mut on_config = crate::pruning::PruningConfig {
		max_channels: Some(1),
		..crate::pruning::PruningConfig::unbounded()
	};
	on_config.pinned_nodes.insert(test_node_id(1));
	let snap_on = Snapshotter::with_pruning(network_graph.clone(), logger.clone(), on_config);
	let rep_d0 = snap_on
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(60), d0)
		.await;
	assert!(rep_d0.force_restamp_all);
	assert!(rep_d0.stats.pruning_enabled);
	assert!(!rep_d0.stats.drain_active);
	assert_eq!(rep_d0.stats.pinned_channels, 1);

	let d1 = d0 + SLOT_1D;
	let rep_d1 = snap_on
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(60), d1)
		.await;
	assert!(!rep_d1.force_restamp_all);

	let client_immediate = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let rgs_immediate = RapidGossipSync::new(&client_immediate, logger.clone());
	let client_day22 = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let rgs_day22 = RapidGossipSync::new(&client_day22, logger.clone());
	let full_d1 = fs::read(format!("{}/symlinks/v2/0.bin", cache_path)).unwrap();
	rgs_immediate.update_network_graph_no_std(&full_d1, Some(d1)).unwrap();
	rgs_day22.update_network_graph_no_std(&full_d1, Some(d1)).unwrap();
	assert!(client_immediate.read_only().channel(1002).is_none());

	let mut off_config = crate::pruning::PruningConfig::unbounded();
	off_config.pinned_nodes.insert(test_node_id(1));
	let snap_off = Snapshotter::with_pruning(network_graph.clone(), logger.clone(), off_config);
	let d_off = d0 + 2 * SLOT_1D;
	let rep_off0 = snap_off
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(60), d_off)
		.await;
	assert!(rep_off0.db_matches_published);
	assert!(!rep_off0.force_restamp_all);
	assert!(!rep_off0.stats.pruning_enabled);
	assert!(rep_off0.stats.drain_active);
	assert_eq!(rep_off0.stats.pinned_nodes_count, 1);
	assert_eq!(rep_off0.stats.pinned_channels, 1);

	let delta_d2 = fs::read(format!("{}/symlinks/v2/{}.bin", cache_path, d1)).unwrap();
	rgs_immediate.update_network_graph_no_std(&delta_d2, Some(d_off)).unwrap();
	let ro_imm = client_immediate.read_only();
	let ch1002_imm = ro_imm.channel(1002).expect("first OFF cycle must announce previously pruned 1002");
	assert_eq!(ch1002_imm.one_to_two.as_ref().unwrap().fees.base_msat, 20);
	assert_eq!(ch1002_imm.two_to_one.as_ref().unwrap().fees.base_msat, 21);

	let client = crate::connect_to_db().await;

	// Step daily through days 1..=42 after toggle-off, refreshing identical-fee keepalives every 10 days
	// so LDK's 14-day stale-channel removal does not drop live channels.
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
		assert!(rep.stats.drain_active, "must remain draining on day {}", day);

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

	// Day 43 (> 42-day drain_horizon): drain completes and truncates pruning state atomically.
	let d_complete = d_off + 43 * SLOT_1D;
	let rep_done = snap_off
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(60), d_complete)
		.await;
	assert!(rep_done.db_matches_published);
	assert!(!rep_done.force_restamp_all);
	assert!(!rep_done.stats.pruning_enabled);
	assert!(!rep_done.stats.drain_active);

	assert!(crate::pruning_store::read_pruning_meta(&client).await.is_none());
	for table in ["rgs_pruned_channels", "rgs_pruned_nodes", "rgs_pruning_events"] {
		let count: i64 = client
			.query_one(&format!("SELECT COUNT(*) FROM {}", table), &[])
			.await
			.unwrap()
			.get(0);
		assert_eq!(count, 0, "{} must be truncated on drain completion", table);
	}

	// Day 44: returns cleanly to the unpruned branch.
	let rep_unpruned = snap_off
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(60), d_complete + SLOT_1D)
		.await;
	assert!(!rep_unpruned.force_restamp_all);
	assert!(!rep_unpruned.stats.pruning_enabled);
	assert!(!rep_unpruned.stats.drain_active);
	assert!(crate::pruning_store::read_pruning_meta(&client).await.is_none());

	clean_test_db().await;
}

#[tokio::test]
async fn test_pruning_on_off_on_off_resets_disabled_at_and_tracks_returning_channel() {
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
	let scopes = [SLOT_1D, 2 * SLOT_1D, 4 * SLOT_1D, 8 * SLOT_1D, 16 * SLOT_1D, 32 * SLOT_1D, u64::MAX];

	let on_config = crate::pruning::PruningConfig {
		max_channels: Some(1),
		..crate::pruning::PruningConfig::unbounded()
	};
	let snap_on = Snapshotter::with_pruning(network_graph.clone(), logger.clone(), on_config);
	let snap_off = Snapshotter::new(network_graph.clone(), logger.clone());
	let client = crate::connect_to_db().await;

	snap_on
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(60), d0)
		.await;

	let d1 = d0 + SLOT_1D;
	let rep_d1 = snap_off
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(60), d1)
		.await;
	assert!(!rep_d1.force_restamp_all);
	assert!(rep_d1.stats.drain_active);
	assert_eq!(rep_d1.stats.kept_channels, 2);
	assert_eq!(
		crate::pruning_store::read_pruning_meta(&client).await.unwrap().disabled_at,
		Some(d1 as i64)
	);

	// 1102 crosses LDK's 14-day stale limit on Day 2 and drops out during drain.
	let d2 = d0 + 2 * SLOT_1D;
	let rep_d2 = snap_off
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(60), d2)
		.await;
	assert!(!rep_d2.force_restamp_all);
	assert_eq!(rep_d2.stats.kept_channels, 1);
	let client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let rgs = RapidGossipSync::new(&client_graph, logger.clone());
	let full_d2 = fs::read(format!("{}/symlinks/v2/0.bin", cache_path)).unwrap();
	rgs.update_network_graph_no_std(&full_d2, Some(d2)).unwrap();
	assert!(client_graph.read_only().channel(1102).is_none());

	let d3 = d0 + 3 * SLOT_1D;
	let rep_d3 = snap_off
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(60), d3)
		.await;
	assert!(!rep_d3.force_restamp_all);

	// 1102 returns with announcement seen still predating d2 so only drain re-entry emits it.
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
	let rep_d4 = snap_off
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(60), d4)
		.await;
	assert!(!rep_d4.force_restamp_all);
	assert!(rep_d4.stats.drain_active);
	assert_eq!(rep_d4.stats.kept_channels, 2);

	let delta_d4 = fs::read(format!("{}/symlinks/v2/{}.bin", cache_path, d2)).unwrap();
	rgs.update_network_graph_no_std(&delta_d4, Some(d4)).unwrap();
	let ro_d4 = client_graph.read_only();
	let ch1102 = ro_d4.channel(1102).expect("returning channel 1102 must be re-announced during drain");
	assert_eq!(ch1102.one_to_two.as_ref().unwrap().fees.base_msat, 20);
	assert_eq!(ch1102.two_to_one.as_ref().unwrap().fees.base_msat, 21);

	let d5 = d0 + 5 * SLOT_1D;
	let rep_d5 = snap_on
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(60), d5)
		.await;
	assert!(!rep_d5.force_restamp_all);
	assert!(rep_d5.stats.pruning_enabled);
	assert!(!rep_d5.stats.drain_active);
	assert_eq!(crate::pruning_store::read_pruning_meta(&client).await.unwrap().disabled_at, None);

	for day in 6..=39u64 {
		let cur = d0 + day * SLOT_1D;
		if day % 10 == 0 {
			let keepalive_ts = (cur - 600) as u32;
			refresh_channel_keepalive(&network_graph, logger.clone(), 1101, keepalive_ts, 10, 11).await;
			refresh_channel_keepalive(&network_graph, logger.clone(), 1102, keepalive_ts, 20, 21).await;
		}
		let rep = snap_on
			.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(60), cur)
			.await;
		assert!(!rep.force_restamp_all, "unexpected restamp on ON day {}", day);
	}

	// Second OFF starts a fresh 42-day drain from d40 instead of expiring at d1 + 43d.
	let d40 = d0 + 40 * SLOT_1D;
	let rep_d40 = snap_off
		.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(60), d40)
		.await;
	assert!(!rep_d40.force_restamp_all);
	assert!(rep_d40.stats.drain_active);
	assert_eq!(
		crate::pruning_store::read_pruning_meta(&client).await.unwrap().disabled_at,
		Some(d40 as i64)
	);

	// Step past d1 + 43d (Days 41..=45): must stay draining because disabled_at was reset to d40.
	for day in 41..=45u64 {
		let cur = d0 + day * SLOT_1D;
		let rep = snap_off
			.generate_snapshots_at(SLOT_1D, SLOT_1D, &scopes, &cache_path, Some(60), cur)
			.await;
		assert!(!rep.force_restamp_all);
		assert!(rep.stats.drain_active, "second OFF must stay draining on day {}", day);
		assert_eq!(
			crate::pruning_store::read_pruning_meta(&client).await.unwrap().disabled_at,
			Some(d40 as i64)
		);
	}

	clean_test_db().await;
}

#[tokio::test]
async fn test_pruning_pitr_before_enable_while_off_starts_drain() {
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
	let on_config = crate::pruning::PruningConfig {
		max_channels: Some(1),
		..crate::pruning::PruningConfig::unbounded()
	};
	let snap_on = Snapshotter::with_pruning(network_graph.clone(), logger.clone(), on_config);
	snap_on
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), r1)
		.await;

	let client_graph = NetworkGraph::new(Network::Bitcoin, logger.clone());
	let rgs = RapidGossipSync::new(&client_graph, logger.clone());
	let full_r1 = fs::read(format!("{}/symlinks/v2/0.bin", cache_path)).unwrap();
	rgs.update_network_graph_no_std(&full_r1, Some(r1)).unwrap();
	assert!(client_graph.read_only().channel(1202).is_none());

	// Simulate PITR to before pruning existed while disk snapshot_stats.json still shows pruning_enabled=true.
	let client = crate::connect_to_db().await;
	client
		.batch_execute("DROP TABLE rgs_pruning_meta, rgs_pruned_channels, rgs_pruned_nodes, rgs_pruning_events;")
		.await
		.unwrap();

	let r2 = r1 + SLOT_3H;
	let snap_off = Snapshotter::new(network_graph.clone(), logger.clone());
	let rep_pitr_off = snap_off
		.generate_snapshots_at(SLOT_3H, SLOT_3H, &scopes, &cache_path, Some(10), r2)
		.await;
	assert!(rep_pitr_off.force_restamp_all);
	assert!(!rep_pitr_off.stats.pruning_enabled);
	assert!(rep_pitr_off.stats.drain_active);
	assert_eq!(
		crate::pruning_store::read_pruning_meta(&client).await.unwrap().disabled_at,
		Some(r2 as i64)
	);

	let delta_r2 = fs::read(format!("{}/symlinks/v2/{}.bin", cache_path, r1)).unwrap();
	rgs.update_network_graph_no_std(&delta_r2, Some(r2)).unwrap();
	let ro = client_graph.read_only();
	let ch1202 = ro.channel(1202).expect("PITR drain must re-announce previously excluded 1202");
	assert_eq!(ch1202.one_to_two.as_ref().unwrap().fees.base_msat, 20);
	assert_eq!(ch1202.two_to_one.as_ref().unwrap().fees.base_msat, 21);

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
	let _processor = crate::RapidSyncProcessor::with_pruning(logger.clone(), inactive_pinned);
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
