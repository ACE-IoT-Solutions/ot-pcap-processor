//! Passive BACnet/IP, BACnet MS/TP and Modbus/TCP analysis from PCAP and PCAPNG streams.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{self, Cursor, Read};
use std::net::{IpAddr, SocketAddr};
use web_time::{Duration, SystemTime, UNIX_EPOCH};

use bacnet_npdu::Npdu;
use bacnet_services::who_is::IAmRequest;
use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use pcap_file::{
    DataLink,
    pcap::PcapParser,
    pcapng::{
        Block, PcapNgParser,
        blocks::interface_description::{InterfaceDescriptionBlock, InterfaceDescriptionOption},
    },
};
use rustmod_core::{
    encoding::Reader as ModbusReader,
    frame::tcp::decode_frame,
    pdu::{DecodedRequest, Response},
};

#[cfg(feature = "anonymize")]
pub mod anonymize;
mod capture;
pub use capture::CaptureSkipReason;

pub mod bvlc;
pub use bvlc::{
    BvlcBdtEntry, BvlcDetails, BvlcFdtEntry, BvlcFunction, BvlcMessage, BvlcNpduInfo,
    BvlcObservation, BvlcStats,
};
pub mod corona_compat;
pub mod mstp;
pub mod observations;
pub use mstp::{
    CaptureObservation, MstpBusId, MstpBusStats, MstpDecodeError, MstpFrameError, MstpFrameType,
    MstpInvalidFrame, MstpObservation, MstpStationStats, MstpTokenRotation,
};
pub use observations::{
    BacnetAddress, BacnetMessageKind, BacnetObjectReference, BacnetObservation,
    BacnetPropertyReference, BacnetRequestDetails, BacnetSegmentation, BacnetService,
    BacnetServiceClass, BacnetWhoIsRange, CaptureFrameContext,
};

/// A discovered BACnet device announced by I-Am.
#[derive(Debug, Clone)]
pub struct BacnetDevice {
    pub instance: u32,
    pub vendor_id: u16,
    pub address: String,
    pub network: Option<u16>,
}

/// Counts for a single observed source address and protocol.
#[derive(Debug, Default, Clone)]
pub struct SourceStats {
    pub packets: u64,
    pub broadcasts: u64,
    pub routed: u64,
    pub forwarded: u64,
    pub messages: BTreeMap<String, u64>,
}

/// A logical endpoint in the observed protocol topology.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopologyNode {
    pub kind: String,
    pub address: String,
}

/// One first-seen or hourly communication observation for an unordered device pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommunicationEvent {
    pub protocol: String,
    pub device_a: String,
    pub device_b: String,
    pub time_unix_nano: u128,
}

/// Each directed device edge retains counts for every decoded message type.
#[derive(Debug, Default, Clone)]
pub struct EdgeStats {
    pub messages: BTreeMap<String, u64>,
}

/// Messages observed at one protocol-scoped device node.
#[derive(Debug, Default, Clone)]
pub struct NodeStats {
    pub sent: u64,
    pub received: u64,
    pub sent_messages: BTreeMap<String, u64>,
    pub received_messages: BTreeMap<String, u64>,
}

impl NodeStats {
    fn record_sent(&mut self, message: &str) {
        self.sent += 1;
        *self.sent_messages.entry(message.to_owned()).or_default() += 1;
    }

    fn record_received(&mut self, message: &str) {
        self.received += 1;
        *self
            .received_messages
            .entry(message.to_owned())
            .or_default() += 1;
    }
}

const PAIR_LOG_INTERVAL: Duration = Duration::from_secs(60 * 60);
const PCAPNG_MAGIC: [u8; 4] = [0x0a, 0x0d, 0x0d, 0x0a];

struct CaptureInterface {
    link: DataLink,
    snaplen: u32,
    timestamp_resolution: u8,
    timestamp_offset: i64,
}

impl CaptureInterface {
    fn from_description(description: &InterfaceDescriptionBlock<'_>) -> Self {
        let mut interface = Self {
            link: description.linktype,
            snaplen: description.snaplen,
            timestamp_resolution: 6,
            timestamp_offset: 0,
        };
        for option in &description.options {
            match option {
                InterfaceDescriptionOption::IfTsResol(value) => {
                    interface.timestamp_resolution = *value;
                }
                InterfaceDescriptionOption::IfTsOffset(value) => {
                    interface.timestamp_offset = *value as i64;
                }
                _ => {}
            }
        }
        interface
    }

    fn timestamp(&self, raw_ticks: u64) -> io::Result<Duration> {
        let denominator = if self.timestamp_resolution & 0x80 == 0 {
            10_u128.checked_pow(self.timestamp_resolution as u32)
        } else {
            1_u128.checked_shl((self.timestamp_resolution & 0x7f) as u32)
        };
        let nanoseconds = denominator.map_or(0, |units_per_second| {
            u128::from(raw_ticks) * 1_000_000_000 / units_per_second
        });
        let seconds = nanoseconds / 1_000_000_000;
        let seconds =
            i128::try_from(seconds).unwrap_or(i128::MAX) + i128::from(self.timestamp_offset);
        let seconds = u64::try_from(seconds).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "PCAPNG timestamp is outside the Unix epoch range",
            )
        })?;
        Ok(Duration::new(seconds, (nanoseconds % 1_000_000_000) as u32))
    }
}

/// Aggregated passive observations. All counters describe captured traffic.
#[derive(Debug)]
pub struct Analyzer {
    pub total_packets: u64,
    pub decoded_packets: u64,
    pub malformed_packets: u64,
    /// Capture records or wholly malformed frames skipped while reading captures.
    pub skipped_frames: u64,
    pub skipped_frame_reasons: BTreeMap<CaptureSkipReason, u64>,
    /// A corrupted record length prevented locating later frames safely.
    pub capture_stopped_early: bool,
    pub bacnet_packets: u64,
    /// BVLC envelope counters keyed by (wire type, function), separate from APDU counts.
    pub bvlc_stats: BTreeMap<(u8, u8), BvlcStats>,
    pub modbus_messages: u64,
    /// Physical MS/TP link counters, scoped to capture, section and interface.
    pub mstp_buses: BTreeMap<MstpBusId, MstpBusStats>,
    mstp_tokens: BTreeMap<MstpBusId, mstp::TokenTracker>,
    capture_sequence: u64,
    pub sources: BTreeMap<(String, String), SourceStats>,
    pub edges: BTreeMap<(String, String, String), u64>,
    pub edge_stats: BTreeMap<(String, String, String), EdgeStats>,
    pub node_stats: BTreeMap<String, NodeStats>,
    pub topology_nodes: BTreeMap<String, TopologyNode>,
    pub gateway_units: BTreeSet<(String, String)>,
    pub devices: BTreeMap<u32, BacnetDevice>,
    pub modbus_units: BTreeSet<(String, u8)>,
    pub bacnet_ports: BTreeSet<u16>,
    pub modbus_ports: BTreeSet<u16>,
    /// Optional accumulator for the earlier Python collector's BACnet metrics.
    pub corona_compat: Option<corona_compat::LegacyMetrics>,
    flows: HashMap<(IpAddr, u16, IpAddr, u16), TcpFlow>,
    pair_last_logged: HashMap<(String, String, String), Duration>,
    pending_events: Vec<CommunicationEvent>,
    observation_time: Duration,
    last_pair_prune: Duration,
}

impl Default for Analyzer {
    fn default() -> Self {
        Self::with_ports([47808], [502])
    }
}

#[derive(Debug, Default)]
struct TcpFlow {
    next_seq: Option<u32>,
    pending: Vec<u8>,
}

#[derive(Default)]
struct TrafficFlags {
    broadcast: bool,
    broadcast_peer: Option<String>,
    routed: bool,
    forwarded: bool,
}

impl Analyzer {
    /// Create an analyzer for the given BACnet/UDP and Modbus/TCP ports.
    pub fn with_ports(
        bacnet_ports: impl IntoIterator<Item = u16>,
        modbus_ports: impl IntoIterator<Item = u16>,
    ) -> Self {
        Self {
            total_packets: 0,
            decoded_packets: 0,
            malformed_packets: 0,
            skipped_frames: 0,
            skipped_frame_reasons: BTreeMap::new(),
            capture_stopped_early: false,
            bacnet_packets: 0,
            bvlc_stats: BTreeMap::new(),
            modbus_messages: 0,
            mstp_buses: BTreeMap::new(),
            mstp_tokens: BTreeMap::new(),
            capture_sequence: 0,
            sources: BTreeMap::new(),
            edges: BTreeMap::new(),
            edge_stats: BTreeMap::new(),
            node_stats: BTreeMap::new(),
            topology_nodes: BTreeMap::new(),
            gateway_units: BTreeSet::new(),
            devices: BTreeMap::new(),
            modbus_units: BTreeSet::new(),
            bacnet_ports: bacnet_ports.into_iter().collect(),
            modbus_ports: modbus_ports.into_iter().collect(),
            corona_compat: None,
            flows: HashMap::new(),
            pair_last_logged: HashMap::new(),
            pending_events: Vec::new(),
            observation_time: Duration::ZERO,
            last_pair_prune: Duration::ZERO,
        }
    }

    /// Decode one complete captured frame using the file's link type.
    pub fn ingest_frame(&mut self, link: DataLink, frame: &[u8]) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        self.ingest_frame_at(link, frame, now);
    }

    /// Decode a frame at its capture timestamp, used for accurate offline logs.
    pub fn ingest_frame_at(&mut self, link: DataLink, frame: &[u8], timestamp: Duration) {
        self.ingest_frame_at_with_observation(link, frame, timestamp);
    }

    /// Decode a frame, update aggregate counters, and return its BACnet observation, if any.
    /// No observation queue is retained. Returns BACnet/IP observations only; use
    /// `ingest_frame_at_with_link_observation` for MS/TP link and payload observations.
    pub fn ingest_frame_at_with_observation(
        &mut self,
        link: DataLink,
        frame: &[u8],
        timestamp: Duration,
    ) -> Option<BacnetObservation> {
        match self.ingest_frame_at_with_link_observation(link, frame, timestamp) {
            Some(CaptureObservation::BacnetIp(observation)) => Some(observation),
            _ => None,
        }
    }

    /// Decode a frame and return a BACnet/IP or MS/TP observation while updating counters.
    /// Directly ingested MS/TP frames share the all-zero bus ID. Use separate analyzers
    /// for independent live serial streams; capture readers scope buses automatically.
    pub fn ingest_frame_at_with_link_observation(
        &mut self,
        link: DataLink,
        frame: &[u8],
        timestamp: Duration,
    ) -> Option<CaptureObservation> {
        self.ingest_frame_on_bus(
            link,
            frame,
            timestamp,
            Some(timestamp),
            MstpBusId::default(),
        )
    }

    fn ingest_frame_on_bus(
        &mut self,
        link: DataLink,
        frame: &[u8],
        timestamp: Duration,
        capture_timestamp: Option<Duration>,
        bus: MstpBusId,
    ) -> Option<CaptureObservation> {
        self.observation_time = timestamp;
        self.total_packets += 1;
        if link == DataLink::BACNET_MS_TP {
            return Some(self.decode_mstp(bus, frame, capture_timestamp));
        }
        let parsed = match link {
            DataLink::ETHERNET => SlicedPacket::from_ethernet(frame),
            DataLink::RAW | DataLink::IPV4 | DataLink::IPV6 => SlicedPacket::from_ip(frame),
            DataLink::LINUX_SLL if frame.len() >= 16 => SlicedPacket::from_ether_type(
                u16::from_be_bytes([frame[14], frame[15]]).into(),
                &frame[16..],
            ),
            DataLink::LINUX_SLL2 if frame.len() >= 20 => SlicedPacket::from_ether_type(
                u16::from_be_bytes([frame[0], frame[1]]).into(),
                &frame[20..],
            ),
            DataLink::NULL | DataLink::LOOP if frame.len() >= 4 => {
                SlicedPacket::from_ip(&frame[4..])
            }
            _ => return None,
        };
        let Ok(packet) = parsed else {
            self.malformed_packets += 1;
            return None;
        };
        let net = packet.net?;
        let (src, dst) = match net {
            NetSlice::Ipv4(ip) => (
                IpAddr::from(ip.header().source()),
                IpAddr::from(ip.header().destination()),
            ),
            NetSlice::Ipv6(ip) => (
                IpAddr::from(ip.header().source()),
                IpAddr::from(ip.header().destination()),
            ),
            _ => return None,
        };
        match packet.transport {
            Some(TransportSlice::Udp(udp))
                if self.bacnet_ports.contains(&udp.source_port())
                    || self.bacnet_ports.contains(&udp.destination_port()) =>
            {
                if udp.source_port() == 47808
                    && let Some(compat) = &mut self.corona_compat
                {
                    compat.ingest(src, dst, udp.payload());
                }
                return self
                    .decode_bacnet_endpoints(
                        SocketAddr::new(src, udp.source_port()),
                        SocketAddr::new(dst, udp.destination_port()),
                        udp.payload(),
                    )
                    .map(|mut observation| {
                        observation.timestamp = capture_timestamp;
                        observation.context = CaptureFrameContext {
                            capture: bus.capture,
                            section: bus.section,
                            interface: bus.interface,
                            link_type: link.into(),
                        };
                        CaptureObservation::BacnetIp(observation)
                    });
            }
            Some(TransportSlice::Tcp(tcp))
                if self.modbus_ports.contains(&tcp.source_port())
                    || self.modbus_ports.contains(&tcp.destination_port()) =>
            {
                self.decode_modbus_tcp(
                    (src, tcp.source_port(), dst, tcp.destination_port()),
                    tcp.sequence_number(),
                    tcp.syn(),
                    tcp.payload(),
                );
            }
            _ => {}
        }
        None
    }

    fn observe(
        &mut self,
        protocol: &str,
        source: String,
        destination: String,
        message: String,
        flags: TrafficFlags,
    ) {
        self.decoded_packets += 1;
        if protocol == "bacnet" {
            for address in [&source, &destination] {
                self.register_bacnet_node(address);
            }
            if let Some(peer) = &flags.broadcast_peer {
                self.register_bacnet_node(peer);
            }
        }
        if protocol == "mstp" {
            for address in [&source, &destination] {
                self.topology_nodes
                    .entry(format!("mstp/{address}"))
                    .or_insert_with(|| TopologyNode {
                        kind: if is_broadcast_endpoint(address) {
                            "bacnet_broadcast"
                        } else {
                            "bacnet_mstp_station"
                        }
                        .to_owned(),
                        address: address.to_owned(),
                    });
            }
        }
        self.record_pair_event(protocol, &source, &destination);
        let stats = self
            .sources
            .entry((protocol.to_owned(), source.clone()))
            .or_default();
        stats.packets += 1;
        stats.broadcasts += u64::from(flags.broadcast);
        stats.routed += u64::from(flags.routed);
        stats.forwarded += u64::from(flags.forwarded);
        *stats.messages.entry(message.clone()).or_default() += 1;
        self.node_stats
            .entry(format!("{protocol}/{source}"))
            .or_default()
            .record_sent(&message);
        if !is_broadcast_endpoint(&destination) {
            self.node_stats
                .entry(format!("{protocol}/{destination}"))
                .or_default()
                .record_received(&message);
        }
        self.record_edge(protocol, &source, &destination, &message);
        if let Some(peer) = flags.broadcast_peer
            && peer != destination
        {
            self.record_pair_event(protocol, &source, &peer);
            self.record_edge(protocol, &source, &peer, &message);
        }
    }

    fn register_bacnet_node(&mut self, address: &str) {
        let kind = if is_broadcast_endpoint(address) {
            "bacnet_broadcast"
        } else if address.starts_with("mstp@") {
            "bacnet_mstp_station"
        } else if address.parse::<IpAddr>().is_ok() {
            "bacnet_ip_device"
        } else {
            "bacnet_routed_device"
        };
        self.topology_nodes
            .entry(format!("bacnet/{address}"))
            .or_insert_with(|| TopologyNode {
                kind: kind.to_owned(),
                address: address.to_owned(),
            });
    }

    fn record_pair_event(&mut self, protocol: &str, source: &str, destination: &str) {
        if source == destination {
            return;
        }
        if self.observation_time.saturating_sub(self.last_pair_prune) >= PAIR_LOG_INTERVAL {
            self.pair_last_logged
                .retain(|_, last| self.observation_time.saturating_sub(*last) < PAIR_LOG_INTERVAL);
            self.last_pair_prune = self.observation_time;
        }
        let (a, b) = if source <= destination {
            (source.to_owned(), destination.to_owned())
        } else {
            (destination.to_owned(), source.to_owned())
        };
        let key = (protocol.to_owned(), a.clone(), b.clone());
        let should_log = self
            .pair_last_logged
            .get(&key)
            .is_none_or(|last| self.observation_time.saturating_sub(*last) >= PAIR_LOG_INTERVAL);
        if should_log {
            self.pair_last_logged.insert(key, self.observation_time);
            self.pending_events.push(CommunicationEvent {
                protocol: protocol.to_owned(),
                device_a: a,
                device_b: b,
                time_unix_nano: self.observation_time.as_nanos(),
            });
        }
    }

    fn record_edge(&mut self, protocol: &str, source: &str, destination: &str, message: &str) {
        *self
            .edge_stats
            .entry((
                protocol.to_owned(),
                source.to_owned(),
                destination.to_owned(),
            ))
            .or_default()
            .messages
            .entry(message.to_owned())
            .or_default() += 1;
        *self
            .edges
            .entry((
                protocol.to_owned(),
                source.to_owned(),
                destination.to_owned(),
            ))
            .or_default() += 1;
    }

    /// Events awaiting an OTLP log export. Call `acknowledge_events` after a successful send.
    pub fn pending_events(&self) -> &[CommunicationEvent] {
        &self.pending_events
    }

    /// Remove events only after the receiver accepts them.
    pub fn acknowledge_events(&mut self, count: usize) {
        self.pending_events
            .drain(..count.min(self.pending_events.len()));
    }

    #[cfg(test)]
    fn decode_bacnet(&mut self, source: IpAddr, destination: IpAddr, payload: &[u8]) {
        self.decode_bacnet_endpoints(
            SocketAddr::new(source, 47808),
            SocketAddr::new(destination, 47808),
            payload,
        );
    }

    fn decode_bacnet_endpoints(
        &mut self,
        outer_source: SocketAddr,
        outer_destination: SocketAddr,
        payload: &[u8],
    ) -> Option<BacnetObservation> {
        let mut decoded = bvlc::decode(payload);
        let mut observation = BacnetObservation {
            timestamp: Some(self.observation_time),
            packet_index: self.total_packets,
            context: CaptureFrameContext {
                capture: 0,
                section: 0,
                interface: 0,
                link_type: 0,
            },
            source: BacnetAddress::ip(outer_source),
            destination: BacnetAddress::ip(outer_destination),
            outer_source,
            outer_destination,
            message_kind: decoded
                .observation
                .function
                .as_ref()
                .map_or(BacnetMessageKind::MalformedBvll, |f| {
                    BacnetMessageKind::Bvll { function: f.code }
                }),
            service: None,
            invoke_id: None,
            segmentation: Default::default(),
            request_details: BacnetRequestDetails::NotApplicable,
            who_is_range: None,
            bvlc: None,
        };
        if let (Some(kind), Some(function)) = (
            decoded.observation.bvlc_type,
            decoded.observation.function.as_ref(),
        ) {
            let stats = self.bvlc_stats.entry((kind, function.code)).or_default();
            stats.packets += 1;
            stats.bytes += payload.len() as u64;
            stats.malformed += u64::from(matches!(
                decoded.observation.details,
                BvlcDetails::Malformed { .. }
            ));
            stats.unsupported += u64::from(matches!(
                decoded.observation.details,
                BvlcDetails::Unsupported { .. }
            ));
        }
        if !matches!(decoded.observation.details, BvlcDetails::Decoded(_)) {
            if matches!(decoded.observation.details, BvlcDetails::Malformed { .. }) {
                self.malformed_packets += 1;
                observation.message_kind = BacnetMessageKind::MalformedBvll;
            }
            observation.bvlc = Some(decoded.observation);
            return Some(observation);
        }
        self.bacnet_packets += 1;
        if let Some(source) = decoded.observation.source_vmac {
            observation.source = BacnetAddress::Station {
                network: None,
                mac: source.to_vec(),
            };
        } else if let Some(origin) = decoded.origin {
            observation.source = BacnetAddress::ip(origin);
        }
        let destination = if let Some(destination) = decoded.observation.destination_vmac {
            observation.destination = BacnetAddress::Station {
                network: None,
                mac: destination.to_vec(),
            };
            format!("bip6:{}", hex_mac(&destination))
        } else {
            outer_destination.ip().to_string()
        };
        let origin = decoded.observation.source_vmac.map_or_else(
            || decoded.origin.unwrap_or(outer_source).ip().to_string(),
            |vmac| format!("bip6:{}", hex_mac(&vmac)),
        );
        let broadcast = decoded.broadcast
            || (decoded.observation.destination_vmac.is_none()
                && (outer_destination.ip().is_multicast()
                    || outer_destination.ip() == IpAddr::V4(std::net::Ipv4Addr::BROADCAST)));
        if broadcast {
            observation.destination = BacnetAddress::LocalBroadcast;
        }
        let Some(npdu_bytes) = decoded.npdu else {
            self.observe(
                "bacnet",
                origin,
                destination.clone(),
                decoded.observation.counter_name(),
                TrafficFlags {
                    broadcast,
                    forwarded: decoded.forwarded,
                    broadcast_peer: broadcast.then(|| format!("broadcast@{destination}")),
                    ..Default::default()
                },
            );
            observation.bvlc = Some(decoded.observation);
            return Some(observation);
        };
        let npdu = match Npdu::decode(npdu_bytes) {
            Ok(npdu) => npdu,
            Err(error) => {
                self.malformed_packets += 1;
                if let (Some(kind), Some(function)) = (
                    decoded.observation.bvlc_type,
                    decoded.observation.function.as_ref(),
                ) {
                    self.bvlc_stats
                        .entry((kind, function.code))
                        .or_default()
                        .npdu_errors += 1;
                }
                decoded.observation.npdu_error = Some(error.to_string());
                observation.bvlc = Some(decoded.observation);
                return Some(observation);
            }
        };
        if let Some(info) = &mut decoded.observation.npdu {
            info.header_length = Some(npdu_bytes.len() - npdu.payload.len());
            info.payload_length = Some(npdu.payload.len());
        }
        observation.bvlc = Some(decoded.observation);
        Some(self.decode_npdu(
            npdu,
            observation,
            origin,
            destination,
            broadcast,
            decoded.forwarded,
        ))
    }

    fn decode_npdu<E>(
        &mut self,
        npdu: Npdu<'_>,
        mut observation: BacnetObservation<E>,
        origin: String,
        destination: String,
        broadcast: bool,
        forwarded: bool,
    ) -> BacnetObservation<E> {
        if let Some(address) = npdu.source {
            observation.source = BacnetAddress::routed(address);
        }
        if let Some(address) = npdu.destination {
            observation.destination = BacnetAddress::routed(address);
        } else if broadcast {
            observation.destination = BacnetAddress::LocalBroadcast;
        }
        let routed = npdu.source.is_some() || npdu.destination.is_some();
        let source_name = npdu.source.map_or(origin.clone(), |addr| {
            format!("{}:{}", addr.network, hex_mac(addr.mac))
        });
        let npdu_broadcast = npdu.destination.and_then(|addr| {
            addr.mac
                .is_empty()
                .then(|| format!("{}:broadcast", addr.network))
        });
        let broadcast_peer =
            npdu_broadcast.or_else(|| broadcast.then(|| format!("broadcast@{destination}")));
        let destination_name = npdu.destination.map_or_else(
            || {
                broadcast_peer
                    .clone()
                    .unwrap_or_else(|| destination.to_string())
            },
            |addr| {
                if addr.mac.is_empty() {
                    format!("{}:broadcast", addr.network)
                } else {
                    format!("{}:{}", addr.network, hex_mac(addr.mac))
                }
            },
        );
        let broadcast = broadcast || npdu.destination.is_some_and(|addr| addr.mac.is_empty());
        let (message, parameters) = if let Some(kind) = npdu.message_type {
            observation.message_kind = BacnetMessageKind::NetworkMessage {
                message_type: kind.to_raw(),
                vendor_id: npdu.vendor_id,
            };
            (format!("network_{kind:?}"), &[][..])
        } else {
            let decoded = observations::DecodedMessage::decode(npdu.payload);
            observation.message_kind = decoded.kind;
            observation.service = decoded.service;
            observation.invoke_id = decoded.invoke_id;
            observation.segmentation = decoded.segmentation;
            observation.request_details = decoded.details;
            observation.who_is_range = decoded.who_is_range;
            (decoded.legacy_name, decoded.parameters)
        };
        if message == "i_am"
            && let Ok(iam) = IAmRequest::decode(parameters)
        {
            self.devices.insert(
                iam.object_identifier.instance_number(),
                BacnetDevice {
                    instance: iam.object_identifier.instance_number(),
                    vendor_id: iam.vendor_id,
                    address: source_name.clone(),
                    network: npdu.source.map(|addr| addr.network),
                },
            );
        }
        self.observe(
            "bacnet",
            source_name,
            destination_name,
            message,
            TrafficFlags {
                broadcast,
                broadcast_peer,
                routed,
                forwarded,
            },
        );
        observation
    }

    fn decode_modbus_tcp(
        &mut self,
        key: (IpAddr, u16, IpAddr, u16),
        seq: u32,
        syn: bool,
        payload: &[u8],
    ) {
        if payload.is_empty() {
            return;
        }
        let (src, _source_port, dst, destination_port) = key;
        let request = self.modbus_ports.contains(&destination_port);
        if !self.flows.contains_key(&key) && self.flows.len() >= 10_000 {
            self.flows.clear();
        }
        let flow = self.flows.entry(key).or_default();
        if syn {
            flow.pending.clear();
            flow.next_seq = None;
        }
        let new_data = if let Some(next) = flow.next_seq {
            if seq == next {
                payload
            } else if seq < next {
                payload
                    .get(next.wrapping_sub(seq) as usize..)
                    .unwrap_or_default()
            } else {
                flow.pending.clear();
                payload
            }
        } else {
            payload
        };
        let end = seq.wrapping_add(payload.len() as u32);
        if flow.next_seq.is_none_or(|next| end > next) {
            flow.next_seq = Some(end);
        }
        flow.pending.extend_from_slice(new_data);
        if flow.pending.len() > 64 * 1024 {
            flow.pending.clear();
            self.malformed_packets += 1;
            return;
        }
        let mut completed = Vec::new();
        loop {
            if flow.pending.len() < 7 {
                break;
            }
            let length = u16::from_be_bytes([flow.pending[4], flow.pending[5]]) as usize;
            if flow.pending[2] != 0 || flow.pending[3] != 0 || !(2..=254).contains(&length) {
                flow.pending.clear();
                self.malformed_packets += 1;
                break;
            }
            let full_length = 6 + length;
            if flow.pending.len() < full_length {
                break;
            }
            completed.push(flow.pending.drain(..full_length).collect::<Vec<_>>());
        }
        for bytes in completed {
            let mut reader = ModbusReader::new(&bytes);
            match decode_frame(&mut reader) {
                Ok((header, pdu)) if !pdu.is_empty() => {
                    let mut pdu_reader = ModbusReader::new(pdu);
                    let parsed = if request {
                        DecodedRequest::decode(&mut pdu_reader).map(|_| ())
                    } else {
                        Response::decode(&mut pdu_reader).map(|_| ())
                    };
                    if parsed.is_err() || !pdu_reader.is_empty() {
                        self.malformed_packets += 1;
                        continue;
                    }
                    let function = pdu[0] & 0x7f;
                    let exception = pdu[0] & 0x80 != 0;
                    let client = if request {
                        src.to_string()
                    } else {
                        dst.to_string()
                    };
                    let server = if request {
                        dst.to_string()
                    } else {
                        src.to_string()
                    };
                    let unit = header.unit_id.as_u8();
                    self.modbus_units.insert((server.clone(), unit));
                    self.topology_nodes
                        .entry(format!("modbus/{client}"))
                        .or_insert_with(|| TopologyNode {
                            kind: "modbus_tcp_client".into(),
                            address: client.clone(),
                        });
                    let server_kind = if (1..=247).contains(&unit)
                        || self.gateway_units.iter().any(|(known, _)| known == &server)
                    {
                        "modbus_tcp_gateway"
                    } else {
                        "modbus_tcp_server"
                    };
                    self.topology_nodes.insert(
                        format!("modbus/{server}"),
                        TopologyNode {
                            kind: server_kind.into(),
                            address: server.clone(),
                        },
                    );
                    let target = if (1..=247).contains(&unit) {
                        let id = format!("{server}/unit/{unit}");
                        self.topology_nodes
                            .entry(format!("modbus/{id}"))
                            .or_insert_with(|| TopologyNode {
                                kind: "modbus_rtu_unit".into(),
                                address: id.clone(),
                            });
                        self.gateway_units.insert((server.clone(), id.clone()));
                        id
                    } else {
                        server
                    };
                    let (source, destination) = if request {
                        (client, target)
                    } else {
                        (target, client)
                    };
                    let message = format!(
                        "function_{function}_{}",
                        if exception {
                            "exception"
                        } else if request {
                            "request"
                        } else {
                            "response"
                        }
                    );
                    if (1..=247).contains(&unit) {
                        let gateway = if request { dst } else { src };
                        let stats = self
                            .node_stats
                            .entry(format!("modbus/{gateway}"))
                            .or_default();
                        if request {
                            stats.record_received(&message);
                        } else {
                            stats.record_sent(&message);
                        }
                    }
                    self.modbus_messages += 1;
                    self.observe(
                        "modbus",
                        source,
                        destination,
                        message,
                        TrafficFlags::default(),
                    );
                }
                _ => self.malformed_packets += 1,
            }
        }
    }

    /// A Graphviz DOT map of observed conversations and announced BACnet devices.
    pub fn graph_dot(&self) -> String {
        let mut result = String::from("digraph ot_network {\n  rankdir=LR;\n");
        for (node, info) in &self.topology_nodes {
            let devices: Vec<String> = self
                .devices
                .values()
                .filter(|d| d.address == info.address && node.starts_with("bacnet/"))
                .map(|d| format!("BACnet device {} (vendor {})", d.instance, d.vendor_id))
                .collect();
            let label = if devices.is_empty() {
                format!("{}\n{}", info.address, info.kind)
            } else {
                format!("{}\n{}\n{}", info.address, info.kind, devices.join(", "))
            };
            result.push_str(&format!(
                "  \"{}\" [label=\"{}\"];\n",
                dot_escape(node),
                dot_escape(&label)
            ));
        }
        for (gateway, unit) in &self.gateway_units {
            result.push_str(&format!(
                "  \"{}\" -> \"{}\" [style=dashed,label=\"routes to\"];\n",
                dot_escape(&format!("modbus/{gateway}")),
                dot_escape(&format!("modbus/{unit}"))
            ));
        }
        for ((protocol, src, dst), count) in &self.edges {
            result.push_str(&format!(
                "  \"{}\" -> \"{}\" [label=\"{}: {}\"];\n",
                dot_escape(&format!("{protocol}/{src}")),
                dot_escape(&format!("{protocol}/{dst}")),
                protocol,
                count
            ));
        }
        result.push_str("}\n");
        result
    }

    /// Serialize the observed Corona topology and per-edge message counts as Turtle.
    pub fn corona_turtle(&self) -> String {
        let mut out = String::from(
            "@prefix net: <http://www.example.org/network-ontology#> .\n@prefix bacnet: <https://data.ashrae.org/bacnet/> .\n@prefix ex: <http://example.org/ot-pcap-processor/> .\n@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n\n",
        );
        for (id, node) in &self.topology_nodes {
            let class = match node.kind.as_str() {
                "bacnet_ip_device" => "bacnet:Device, net:BacnetDevice",
                "bacnet_routed_device" => "bacnet:Device, net:BacnetRoutedDevice",
                "bacnet_mstp_station" => "bacnet:Device, net:BacnetDevice",
                "bacnet_broadcast" => "net:BroadcastAddress",
                "modbus_tcp_client" => "net:ModbusTcpClient",
                "modbus_tcp_server" => "net:ModbusTcpServer",
                "modbus_tcp_gateway" => "net:ModbusTcpGateway",
                "modbus_rtu_unit" => "net:ModbusRtuUnit",
                _ => "net:Node",
            };
            let uri = turtle_uri("node", id);
            let status = if node.kind == "bacnet_broadcast" {
                ""
            } else {
                " ; net:HWStatus \"UNKNOWN\""
            };
            out.push_str(&format!(
                "{uri} a {class} ; net:address \"{}\" ; rdfs:label \"{}\"{status} .\n",
                turtle_escape(&node.address),
                turtle_escape(&node.address)
            ));
        }
        for device in self.devices.values() {
            let uri = turtle_uri("node", &format!("bacnet/{}", device.address));
            out.push_str(&format!("{uri} bacnet:object-identifier \"device,{}\" ; bacnet:vendor-identifier \"{}\" .\n",
                device.instance, device.vendor_id));
        }
        for (id, stats) in &self.node_stats {
            let node_uri = turtle_uri("node", id);
            out.push_str(&format!(
                "{node_uri} net:sentMessageCount {} ; net:receivedMessageCount {} .\n",
                stats.sent, stats.received
            ));
            for (direction, messages) in [
                ("sent", &stats.sent_messages),
                ("received", &stats.received_messages),
            ] {
                for (message, count) in messages {
                    let observation =
                        turtle_uri("node-observation", &format!("{id}/{direction}/{message}"));
                    out.push_str(&format!("{node_uri} net:hasNodeMessageObservation {observation} .\n{observation} a net:MessageObservation ; net:direction \"{direction}\" ; net:messageType \"{}\" ; net:count {count} .\n",
                        turtle_escape(message)));
                }
            }
        }
        for (gateway, unit) in &self.gateway_units {
            out.push_str(&format!(
                "{} net:routesTo {} .\n",
                turtle_uri("node", &format!("modbus/{gateway}")),
                turtle_uri("node", &format!("modbus/{unit}"))
            ));
        }
        for ((protocol, source, destination), stats) in &self.edge_stats {
            let edge_id = format!("{protocol}/{source}/{destination}");
            let edge_uri = turtle_uri("edge", &edge_id);
            let total: u64 = stats.messages.values().sum();
            out.push_str(&format!("{edge_uri} a net:CommunicationEdge ; net:sourceDevice {} ; net:destinationDevice {} ; net:protocol \"{protocol}\" ; net:messageCount {total} .\n",
                turtle_uri("node", &format!("{protocol}/{source}")),
                turtle_uri("node", &format!("{protocol}/{destination}"))));
            for (message, count) in &stats.messages {
                let observation = turtle_uri("observation", &format!("{edge_id}/{message}"));
                out.push_str(&format!("{edge_uri} net:hasMessageObservation {observation} .\n{observation} a net:MessageObservation ; net:messageType \"{}\" ; net:count {count} .\n",
                    turtle_escape(message)));
            }
        }
        out
    }

    /// Read a PCAP or PCAPNG stream until EOF, skipping malformed or truncated packets.
    /// Counts and reasons are exposed in `skipped_frames` and `skipped_frame_reasons`.
    /// An unrecoverable record length preserves preceding results and sets
    /// `capture_stopped_early`; file-header and underlying I/O errors still propagate.
    pub fn read_capture<R: Read>(&mut self, reader: R) -> io::Result<()> {
        self.read_capture_with(reader, |_| Ok(()))
    }

    /// Read a capture stream and invoke `on_packet` after each frame.
    /// The format is detected from the first four bytes without buffering to EOF.
    pub fn read_capture_with<R: Read>(
        &mut self,
        reader: R,
        mut on_packet: impl FnMut(&mut Self) -> io::Result<()>,
    ) -> io::Result<()> {
        self.read_capture_impl(reader, |analyzer, _| on_packet(analyzer))
    }

    /// Stream decoded BACnet/IP PDUs while continuing to update aggregate counters.
    /// Use `read_capture_link_observations` to receive MS/TP frames and their BACnet payloads.
    /// The callback runs before the next frame is read; its error stops ingestion.
    /// No packet/request history is retained. Existing aggregate maps and pending
    /// communication events still accumulate; callbacks may acknowledge exported events.
    ///
    /// Count one request per referenced object, even if the object has several properties
    /// or appears more than once in the request:
    ///
    /// ```no_run
    /// use std::{collections::{BTreeMap, BTreeSet}, fs::File};
    /// use ot_pcap_processor::{Analyzer, BacnetRequestDetails};
    ///
    /// let mut analyzer = Analyzer::default();
    /// let mut requests_per_object = BTreeMap::new();
    /// analyzer.read_capture_observations(File::open("capture.pcapng")?, |state, observation| {
    ///     if observation.is_complete_request()
    ///         && let BacnetRequestDetails::Decoded(objects) = observation.request_details
    ///     {
    ///         let unique_objects: BTreeSet<_> = objects.into_iter()
    ///             .map(|object| (object.object_type, object.instance)).collect();
    ///         for (object_type, instance) in unique_objects {
    ///             let key = (observation.destination.clone(), object_type, instance);
    ///             *requests_per_object.entry(key).or_insert(0_u64) += 1;
    ///         }
    ///     }
    ///     // This consumer does not export the legacy communication events.
    ///     state.acknowledge_events(state.pending_events().len());
    ///     Ok(())
    /// })?;
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn read_capture_observations<R: Read>(
        &mut self,
        reader: R,
        mut on_observation: impl FnMut(&mut Self, BacnetObservation) -> io::Result<()>,
    ) -> io::Result<()> {
        self.read_capture_impl(reader, |analyzer, observation| {
            if let Some(CaptureObservation::BacnetIp(observation)) = observation {
                on_observation(analyzer, observation)?;
            }
            Ok(())
        })
    }

    /// Stream BACnet/IP PDUs and MS/TP link frames (including token/control frames
    /// and decode failures). MS/TP data observations carry typed BACnet payloads.
    /// The callback runs after counters update and before reading the next packet.
    ///
    /// ```no_run
    /// use std::fs::File;
    /// use ot_pcap_processor::{Analyzer, CaptureObservation};
    ///
    /// let mut analyzer = Analyzer::default();
    /// analyzer.read_capture_link_observations(File::open("serial.pcapng")?, |state, event| {
    ///     match event {
    ///         CaptureObservation::Mstp(frame) => {
    ///             if let Some(rotation) = frame.token_rotation {
    ///                 println!("Bus {}: {} passes in {:?}", frame.bus,
    ///                     rotation.token_passes, rotation.elapsed);
    ///             }
    ///             if let Some(payload) = frame.bacnet
    ///                 && payload.is_complete_request()
    ///             {
    ///                 // Aggregate payload.request_details without decoding packet bytes.
    ///                 println!("Request from MAC {}: {:?}", frame.source, payload.service);
    ///             }
    ///         }
    ///         CaptureObservation::InvalidMstp(frame) => eprintln!("{:?}", frame.error),
    ///         CaptureObservation::BacnetIp(_) => {}
    ///     }
    ///     // This consumer does not export the legacy communication events.
    ///     state.acknowledge_events(state.pending_events().len());
    ///     Ok(())
    /// })?;
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn read_capture_link_observations<R: Read>(
        &mut self,
        reader: R,
        mut on_observation: impl FnMut(&mut Self, CaptureObservation) -> io::Result<()>,
    ) -> io::Result<()> {
        self.read_capture_impl(reader, |analyzer, observation| {
            if let Some(observation) = observation {
                on_observation(analyzer, observation)?;
            }
            Ok(())
        })
    }

    fn record_skipped_frame(&mut self, reason: CaptureSkipReason, record_not_ingested: bool) {
        self.skipped_frames += 1;
        *self.skipped_frame_reasons.entry(reason).or_default() += 1;
        if record_not_ingested {
            self.total_packets += 1;
            self.malformed_packets += 1;
        }
        // A missing packet might be a token. Never infer a rotation across a skipped record.
        for (bus, tracker) in &mut self.mstp_tokens {
            if tracker.reset() {
                self.mstp_buses
                    .entry(*bus)
                    .or_default()
                    .token_discontinuities += 1;
            }
        }
    }

    fn ingest_capture_frame(
        &mut self,
        link: DataLink,
        frame: &[u8],
        timestamp: Duration,
        capture_timestamp: Option<Duration>,
        bus: MstpBusId,
    ) -> Option<CaptureObservation> {
        let malformed = self.malformed_packets;
        let decoded = self.decoded_packets;
        let observation = self.ingest_frame_on_bus(link, frame, timestamp, capture_timestamp, bus);
        if self.malformed_packets > malformed && self.decoded_packets == decoded {
            self.record_skipped_frame(CaptureSkipReason::MalformedFrame, false);
        }
        observation
    }

    fn read_capture_impl<R: Read>(
        &mut self,
        mut reader: R,
        mut on_packet: impl FnMut(&mut Self, Option<CaptureObservation>) -> io::Result<()>,
    ) -> io::Result<()> {
        self.capture_sequence += 1;
        let mut bus = MstpBusId {
            capture: self.capture_sequence,
            section: 0,
            interface: 0,
        };
        let mut magic = [0_u8; 4];
        reader.read_exact(&mut magic)?;
        let reader = Cursor::new(magic).chain(reader);
        let mut records = capture::RecordReader::new(reader);
        if magic == PCAPNG_MAGIC {
            let Some(capture::CaptureRecord::Bytes(header)) =
                records.next_pcapng(pcap_file::Endianness::Big)?
            else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid or truncated PCAPNG section header",
                ));
            };
            let (_, mut pcapng) = PcapNgParser::new(&header).map_err(io::Error::other)?;
            let mut interfaces = Vec::<CaptureInterface>::new();
            let mut last_timestamp = None;
            while let Some(record) = records.next_pcapng(pcapng.section().endianness)? {
                let bytes = match record {
                    capture::CaptureRecord::Bytes(bytes) => bytes,
                    capture::CaptureRecord::Skipped(reason) => {
                        self.capture_stopped_early |= records.stopped_at_invalid_boundary();
                        self.record_skipped_frame(reason, true);
                        on_packet(self, None)?;
                        continue;
                    }
                };
                let block = match pcapng.next_block(&bytes) {
                    Ok((_, block)) => block,
                    Err(error) => {
                        // Metadata determines how later packets are interpreted; a broken
                        // section/interface header remains a file error rather than guessing.
                        let kind = &bytes[..4];
                        let packet = match pcapng.section().endianness {
                            pcap_file::Endianness::Little => {
                                matches!(u32::from_le_bytes(kind.try_into().unwrap()), 2 | 3 | 6)
                            }
                            pcap_file::Endianness::Big => {
                                matches!(u32::from_be_bytes(kind.try_into().unwrap()), 2 | 3 | 6)
                            }
                        };
                        if !packet {
                            return Err(io::Error::other(error));
                        }
                        self.record_skipped_frame(CaptureSkipReason::InvalidRecord, true);
                        on_packet(self, None)?;
                        continue;
                    }
                };
                match block {
                    Block::SectionHeader(_) => {
                        bus.section += 1;
                        interfaces.clear();
                        last_timestamp = None;
                    }
                    Block::InterfaceDescription(description) => {
                        interfaces.push(CaptureInterface::from_description(&description));
                    }
                    Block::EnhancedPacket(packet) => {
                        let Some(interface) = interfaces.get(packet.interface_id as usize) else {
                            self.record_skipped_frame(CaptureSkipReason::UnknownInterface, true);
                            on_packet(self, None)?;
                            continue;
                        };
                        if packet.data.len() != packet.original_len as usize {
                            self.record_skipped_frame(
                                if packet.data.len() < packet.original_len as usize {
                                    CaptureSkipReason::TruncatedPacket
                                } else {
                                    CaptureSkipReason::InvalidRecord
                                },
                                true,
                            );
                            on_packet(self, None)?;
                            continue;
                        }
                        let raw_ticks = packet.timestamp.as_nanos() as u64;
                        let Ok(timestamp) = interface.timestamp(raw_ticks) else {
                            self.record_skipped_frame(CaptureSkipReason::InvalidTimestamp, true);
                            on_packet(self, None)?;
                            continue;
                        };
                        bus.interface = packet.interface_id;
                        let observation = self.ingest_capture_frame(
                            interface.link,
                            &packet.data,
                            timestamp,
                            Some(timestamp),
                            bus,
                        );
                        last_timestamp = Some(timestamp);
                        on_packet(self, observation)?;
                    }
                    Block::Packet(packet) => {
                        let Some(interface) = interfaces.get(usize::from(packet.interface_id))
                        else {
                            self.record_skipped_frame(CaptureSkipReason::UnknownInterface, true);
                            on_packet(self, None)?;
                            continue;
                        };
                        if packet.data.len() != packet.original_len as usize {
                            self.record_skipped_frame(
                                if packet.data.len() < packet.original_len as usize {
                                    CaptureSkipReason::TruncatedPacket
                                } else {
                                    CaptureSkipReason::InvalidRecord
                                },
                                true,
                            );
                            on_packet(self, None)?;
                            continue;
                        }
                        let Ok(timestamp) = interface.timestamp(packet.timestamp) else {
                            self.record_skipped_frame(CaptureSkipReason::InvalidTimestamp, true);
                            on_packet(self, None)?;
                            continue;
                        };
                        bus.interface = u32::from(packet.interface_id);
                        let observation = self.ingest_capture_frame(
                            interface.link,
                            &packet.data,
                            timestamp,
                            Some(timestamp),
                            bus,
                        );
                        last_timestamp = Some(timestamp);
                        on_packet(self, observation)?;
                    }
                    Block::SimplePacket(packet) => {
                        let Some(interface) = interfaces.first() else {
                            self.record_skipped_frame(CaptureSkipReason::UnknownInterface, true);
                            on_packet(self, None)?;
                            continue;
                        };
                        let expected = if interface.snaplen == 0 {
                            packet.original_len
                        } else {
                            packet.original_len.min(interface.snaplen)
                        } as usize;
                        if packet.data.len() < expected || expected < packet.original_len as usize {
                            self.record_skipped_frame(CaptureSkipReason::TruncatedPacket, true);
                            on_packet(self, None)?;
                            continue;
                        }
                        let timestamp = last_timestamp.unwrap_or_else(|| {
                            SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap_or_default()
                        });
                        bus.interface = 0;
                        let observation = self.ingest_capture_frame(
                            interface.link,
                            &packet.data[..expected],
                            timestamp,
                            None,
                            bus,
                        );
                        on_packet(self, observation)?;
                    }
                    _ => {}
                }
            }
        } else {
            let header = records.header(24)?;
            let (_, pcap) = PcapParser::new(&header).map_err(io::Error::other)?;
            let link = pcap.header().datalink;
            while let Some(record) = records.next_pcap(pcap.header().endianness)? {
                let bytes = match record {
                    capture::CaptureRecord::Bytes(bytes) => bytes,
                    capture::CaptureRecord::Skipped(reason) => {
                        self.capture_stopped_early |= records.stopped_at_invalid_boundary();
                        self.record_skipped_frame(reason, true);
                        on_packet(self, None)?;
                        continue;
                    }
                };
                let packet = match pcap.next_packet(&bytes) {
                    Ok((_, packet)) => packet,
                    Err(_) => {
                        self.record_skipped_frame(CaptureSkipReason::InvalidRecord, true);
                        on_packet(self, None)?;
                        continue;
                    }
                };
                if packet.data.len() < packet.orig_len as usize {
                    self.record_skipped_frame(CaptureSkipReason::TruncatedPacket, true);
                    on_packet(self, None)?;
                    continue;
                }
                let observation = self.ingest_capture_frame(
                    link,
                    &packet.data,
                    packet.timestamp,
                    Some(packet.timestamp),
                    bus,
                );
                on_packet(self, observation)?;
            }
        }
        Ok(())
    }

    /// Legacy alias for `read_capture`.
    pub fn read_pcap<R: Read>(&mut self, reader: R) -> io::Result<()> {
        self.read_capture(reader)
    }

    /// Legacy alias for `read_capture_with`.
    pub fn read_pcap_with<R: Read>(
        &mut self,
        reader: R,
        on_packet: impl FnMut(&mut Self) -> io::Result<()>,
    ) -> io::Result<()> {
        self.read_capture_with(reader, on_packet)
    }
}

fn hex_mac(mac: &[u8]) -> String {
    mac.iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn is_broadcast_endpoint(address: &str) -> bool {
    address.starts_with("broadcast@") || address.ends_with(":broadcast")
}

fn dot_escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn turtle_escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn turtle_uri(kind: &str, id: &str) -> String {
    let encoded = id
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("ex:{kind}-{encoded}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_file::pcapng::blocks::{
        enhanced_packet::EnhancedPacketBlock, interface_description::InterfaceDescriptionBlock,
        simple_packet::SimplePacketBlock,
    };
    use pcap_file::pcapng::{PcapNgBlock, PcapNgWriter};
    use std::borrow::Cow;
    use std::io::Write;
    use std::net::Ipv4Addr;

    #[test]
    fn corona_compat_counts_legacy_layers_and_excludes_modbus() {
        let mut analyzer = Analyzer::with_ports([47808], [502]);
        analyzer.corona_compat = Some(corona_compat::LegacyMetrics::default());
        analyzer
            .read_capture(include_bytes!("../docs/examples/mixed-traffic.pcap").as_slice())
            .unwrap();
        let compat = analyzer.corona_compat.as_ref().unwrap();
        let source = &compat.addresses["10.0.0.1"];
        assert_eq!(source.total_packets, 3);
        assert_eq!(source.message_types["BACnet/IP"], 1);
        assert_eq!(source.message_types["OriginalBroadcastNPDU"], 1);
        assert_eq!(source.message_types["WhoIsRequest"], 1);
        assert_eq!(compat.addresses.len(), 1);
        assert_eq!(
            compat.turtle(None),
            include_str!("../docs/examples/corona-compat.ttl")
        );
    }

    fn bacnet_ip_frame(destination: [u8; 4]) -> Vec<u8> {
        let payload = [0x81, 0x0a, 0, 8, 1, 0, 0x10, 8];
        let mut frame = vec![0_u8; 20 + 8 + payload.len()];
        let frame_len = frame.len() as u16;
        frame[0] = 0x45;
        frame[2..4].copy_from_slice(&frame_len.to_be_bytes());
        frame[8] = 64;
        frame[9] = 17;
        frame[12..16].copy_from_slice(&[10, 0, 0, 1]);
        frame[16..20].copy_from_slice(&destination);
        frame[20..22].copy_from_slice(&47808_u16.to_be_bytes());
        frame[22..24].copy_from_slice(&47808_u16.to_be_bytes());
        frame[24..26].copy_from_slice(&(16_u16).to_be_bytes());
        frame[28..].copy_from_slice(&payload);
        frame
    }

    fn enhanced(interface_id: u32, raw_ticks: u64, data: &[u8]) -> Block<'_> {
        EnhancedPacketBlock {
            interface_id,
            timestamp: Duration::from_nanos(raw_ticks),
            original_len: data.len() as u32,
            data: Cow::Borrowed(data),
            options: vec![],
        }
        .into_block()
    }

    #[test]
    fn pcapng_mixed_interfaces_timestamp_options_and_simple_packets() {
        let raw = bacnet_ip_frame([10, 0, 0, 2]);
        let mut ethernet = vec![0_u8; 14];
        ethernet[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
        ethernet.extend_from_slice(&bacnet_ip_frame([10, 0, 0, 3]));
        let mut writer = PcapNgWriter::new(Vec::new()).unwrap();
        writer
            .write_block(&InterfaceDescriptionBlock::new(DataLink::RAW, 65_535).into_block())
            .unwrap();
        let mut second = InterfaceDescriptionBlock::new(DataLink::ETHERNET, 65_535);
        second
            .options
            .push(InterfaceDescriptionOption::IfTsResol(0x80 | 10));
        second
            .options
            .push(InterfaceDescriptionOption::IfTsOffset(10));
        writer.write_block(&second.into_block()).unwrap();
        writer.write_block(&enhanced(0, 10_000_000, &raw)).unwrap();
        writer
            .write_block(&enhanced(1, 5 * 1024, &ethernet))
            .unwrap();
        writer
            .write_block(
                &SimplePacketBlock {
                    original_len: raw.len() as u32,
                    data: Cow::Borrowed(&raw),
                }
                .into_block(),
            )
            .unwrap();
        let mut analyzer = Analyzer::default();
        let mut timestamps = Vec::new();
        analyzer
            .read_capture_with(writer.into_inner().as_slice(), |state| {
                timestamps.push(state.observation_time);
                Ok(())
            })
            .unwrap();
        assert_eq!(analyzer.total_packets, 3);
        assert_eq!(analyzer.decoded_packets, 3);
        assert_eq!(
            timestamps,
            vec![
                Duration::from_secs(10),
                Duration::from_secs(15),
                Duration::from_secs(15)
            ]
        );
        assert_eq!(analyzer.pending_events().len(), 2);
        assert_eq!(analyzer.pending_events()[1].time_unix_nano, 15_000_000_000);
    }

    #[test]
    fn pcapng_signed_timestamp_offset() {
        let mut description = InterfaceDescriptionBlock::new(DataLink::RAW, 65_535);
        description
            .options
            .push(InterfaceDescriptionOption::IfTsOffset((-5_i64) as u64));
        let interface = CaptureInterface::from_description(&description);
        assert_eq!(
            interface.timestamp(10_000_000).unwrap(),
            Duration::from_secs(5)
        );
    }

    #[test]
    fn pcapng_skips_unknown_interface() {
        let raw = bacnet_ip_frame([10, 0, 0, 2]);
        let mut writer =
            PcapNgWriter::with_endianness(Vec::new(), pcap_file::Endianness::Little).unwrap();
        writer
            .write_block(&InterfaceDescriptionBlock::new(DataLink::RAW, 65_535).into_block())
            .unwrap();
        let packet_offset = writer.get_ref().len();
        writer.write_block(&enhanced(0, 1_000_000, &raw)).unwrap();
        let mut data = writer.into_inner();
        data[packet_offset + 8..packet_offset + 12].copy_from_slice(&7_u32.to_le_bytes());
        let mut analyzer = Analyzer::default();
        analyzer.read_capture(data.as_slice()).unwrap();
        assert_eq!(analyzer.skipped_frames, 1);
        assert_eq!(
            analyzer.skipped_frame_reasons[&CaptureSkipReason::UnknownInterface],
            1
        );
    }

    #[test]
    fn pcapng_multiple_sections_reset_interface_ids() {
        let raw = bacnet_ip_frame([10, 0, 0, 2]);
        let mut ethernet = vec![0_u8; 14];
        ethernet[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
        ethernet.extend_from_slice(&raw);
        let mut first = PcapNgWriter::new(Vec::new()).unwrap();
        first
            .write_block(&InterfaceDescriptionBlock::new(DataLink::RAW, 65_535).into_block())
            .unwrap();
        first.write_block(&enhanced(0, 1_000_000, &raw)).unwrap();
        let mut second = PcapNgWriter::new(Vec::new()).unwrap();
        second
            .write_block(&InterfaceDescriptionBlock::new(DataLink::ETHERNET, 65_535).into_block())
            .unwrap();
        second
            .write_block(&enhanced(0, 2_000_000, &ethernet))
            .unwrap();
        let bytes = [first.into_inner(), second.into_inner()].concat();
        let mut analyzer = Analyzer::default();
        analyzer.read_capture(bytes.as_slice()).unwrap();
        assert_eq!(analyzer.decoded_packets, 2);
        assert_eq!(analyzer.observation_time, Duration::from_secs(2));
    }

    #[test]
    fn classic_pcap_still_auto_detects() {
        let raw = bacnet_ip_frame([10, 0, 0, 2]);
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0xa1b2c3d4_u32.to_le_bytes());
        bytes.extend_from_slice(&2_u16.to_le_bytes());
        bytes.extend_from_slice(&4_u16.to_le_bytes());
        bytes.extend_from_slice(&[0_u8; 8]);
        bytes.extend_from_slice(&65_535_u32.to_le_bytes());
        bytes.extend_from_slice(&101_u32.to_le_bytes());
        bytes.extend_from_slice(&3_u32.to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&raw);
        let mut analyzer = Analyzer::default();
        analyzer.read_capture(bytes.as_slice()).unwrap();
        assert_eq!(analyzer.decoded_packets, 1);
        assert_eq!(analyzer.observation_time, Duration::from_secs(3));
    }

    #[test]
    fn cooked_v2_and_loopback_link_types_decode() {
        let raw = bacnet_ip_frame([10, 0, 0, 2]);
        let mut cooked = vec![0_u8; 20];
        cooked[..2].copy_from_slice(&0x0800_u16.to_be_bytes());
        cooked.extend_from_slice(&raw);
        let mut loopback = vec![0_u8; 4];
        loopback.extend_from_slice(&raw);
        let mut analyzer = Analyzer::default();
        analyzer.ingest_frame_at(DataLink::LINUX_SLL2, &cooked, Duration::from_secs(1));
        analyzer.ingest_frame_at(DataLink::NULL, &loopback, Duration::from_secs(2));
        assert_eq!(analyzer.decoded_packets, 2);
    }

    #[cfg(unix)]
    #[test]
    fn pcapng_stream_emits_before_eof() {
        use std::os::unix::net::UnixStream;
        use std::sync::mpsc;

        let raw = bacnet_ip_frame([10, 0, 0, 2]);
        let mut writer = PcapNgWriter::new(Vec::new()).unwrap();
        writer
            .write_block(&InterfaceDescriptionBlock::new(DataLink::RAW, 65_535).into_block())
            .unwrap();
        writer.write_block(&enhanced(0, 1_000_000, &raw)).unwrap();
        let first_end = writer.get_ref().len();
        writer.write_block(&enhanced(0, 2_000_000, &raw)).unwrap();
        let bytes = writer.into_inner();
        let (mut producer, consumer) = UnixStream::pair().unwrap();
        consumer
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let (seen_tx, seen_rx) = mpsc::channel();
        let producer_thread = std::thread::spawn(move || {
            producer.write_all(&bytes[..first_end]).unwrap();
            seen_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            producer.write_all(&bytes[first_end..]).unwrap();
        });
        let mut analyzer = Analyzer::default();
        let mut count = 0;
        analyzer
            .read_capture_with(consumer, |_| {
                count += 1;
                if count == 1 {
                    seen_tx.send(()).unwrap();
                }
                Ok(())
            })
            .unwrap();
        producer_thread.join().unwrap();
        assert_eq!(count, 2);
        assert_eq!(analyzer.decoded_packets, 2);
    }

    #[test]
    fn bacnet_whois_and_graph() {
        let mut analyzer = Analyzer::default();
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 255));
        analyzer.decode_bacnet(src, dst, &[0x81, 0x0b, 0, 8, 1, 0, 0x10, 8]);
        assert_eq!(analyzer.bacnet_packets, 1);
        assert_eq!(
            analyzer
                .sources
                .get(&(String::from("bacnet"), src.to_string()))
                .unwrap()
                .messages["who_is"],
            1
        );
        assert!(analyzer.graph_dot().contains("10.0.0.1"));
    }

    #[test]
    fn modbus_split_coalesced_and_retransmitted() {
        let mut analyzer = Analyzer::default();
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let frame = [0, 1, 0, 0, 0, 6, 7, 3, 0, 0, 0, 2];
        let flow = (src, 40000, dst, 502);
        analyzer.decode_modbus_tcp(flow, 100, false, &frame[..5]);
        assert_eq!(analyzer.modbus_messages, 0);
        analyzer.decode_modbus_tcp(flow, 105, false, &frame[5..]);
        assert_eq!(analyzer.modbus_messages, 1);
        analyzer.decode_modbus_tcp(flow, 100, false, &frame);
        assert_eq!(analyzer.modbus_messages, 1);
        let both = [frame, frame].concat();
        analyzer.decode_modbus_tcp(flow, 112, false, &both);
        assert_eq!(analyzer.modbus_messages, 3);
        assert!(analyzer.modbus_units.contains(&(dst.to_string(), 7)));
    }

    #[test]
    fn modbus_gateway_pair_and_hourly_log_with_directional_counts() {
        let mut analyzer = Analyzer::default();
        let client = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let gateway = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let request = [0, 1, 0, 0, 0, 6, 7, 3, 0, 0, 0, 2];
        let response = [0, 1, 0, 0, 0, 5, 7, 3, 2, 0, 2];
        analyzer.observation_time = Duration::from_secs(100);
        analyzer.decode_modbus_tcp((client, 40000, gateway, 502), 10, false, &request);
        assert_eq!(analyzer.pending_events().len(), 1);
        assert_eq!(analyzer.pending_events()[0].device_b, "10.0.0.2/unit/7");
        assert_eq!(
            analyzer.topology_nodes["modbus/10.0.0.2"].kind,
            "modbus_tcp_gateway"
        );
        assert!(analyzer.graph_dot().contains("routes to"));
        analyzer.decode_modbus_tcp((gateway, 502, client, 40000), 20, false, &response);
        assert_eq!(analyzer.pending_events().len(), 1);
        analyzer.observation_time = Duration::from_secs(3_699);
        analyzer.decode_modbus_tcp((client, 40000, gateway, 502), 22, false, &request);
        assert_eq!(analyzer.pending_events().len(), 1);
        analyzer.observation_time = Duration::from_secs(3_700);
        analyzer.decode_modbus_tcp((client, 40000, gateway, 502), 34, false, &request);
        assert_eq!(analyzer.pending_events().len(), 2);
        assert_eq!(
            analyzer.edge_stats[&("modbus".into(), "10.0.0.1".into(), "10.0.0.2/unit/7".into())]
                .messages["function_3_request"],
            3
        );
        assert_eq!(
            analyzer.edge_stats[&("modbus".into(), "10.0.0.2/unit/7".into(), "10.0.0.1".into())]
                .messages["function_3_response"],
            1
        );
        let client_stats = &analyzer.node_stats["modbus/10.0.0.1"];
        assert_eq!((client_stats.sent, client_stats.received), (3, 1));
        assert_eq!(client_stats.sent_messages["function_3_request"], 3);
        let unit_stats = &analyzer.node_stats["modbus/10.0.0.2/unit/7"];
        assert_eq!((unit_stats.sent, unit_stats.received), (1, 3));
        assert_eq!(unit_stats.received_messages["function_3_request"], 3);
        let gateway_stats = &analyzer.node_stats["modbus/10.0.0.2"];
        assert_eq!((gateway_stats.sent, gateway_stats.received), (1, 3));
        analyzer.acknowledge_events(1);
        assert_eq!(analyzer.pending_events().len(), 1);
    }

    #[test]
    fn bacnet_broadcast_pair_uses_same_hourly_cache_as_unicast() {
        let mut analyzer = Analyzer::default();
        let a = IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1));
        let b = IpAddr::V4(Ipv4Addr::new(10, 1, 1, 2));
        let broadcast_address = IpAddr::V4(Ipv4Addr::new(10, 1, 1, 255));
        let npdu = [0x81, 0x0a, 0, 8, 1, 0, 0x10, 8];
        analyzer.decode_bacnet(a, b, &npdu);
        analyzer.decode_bacnet(b, a, &npdu);
        assert_eq!(analyzer.pending_events().len(), 1);
        let broadcast = [0x81, 0x0b, 0, 8, 1, 0, 0x10, 8];
        analyzer.observation_time = Duration::from_secs(100);
        analyzer.decode_bacnet(a, broadcast_address, &broadcast);
        assert_eq!(analyzer.pending_events().len(), 2);
        assert_eq!(
            analyzer.pending_events()[1].device_b,
            "broadcast@10.1.1.255"
        );
        analyzer.observation_time = Duration::from_secs(3_699);
        analyzer.decode_bacnet(a, broadcast_address, &broadcast);
        assert_eq!(analyzer.pending_events().len(), 2);
        analyzer.observation_time = Duration::from_secs(3_700);
        analyzer.decode_bacnet(a, broadcast_address, &broadcast);
        assert_eq!(analyzer.pending_events().len(), 3);
        assert_eq!(analyzer.node_stats["bacnet/10.1.1.1"].sent, 4);
        assert_eq!(analyzer.node_stats["bacnet/10.1.1.1"].received, 1);
        assert_eq!(analyzer.node_stats["bacnet/10.1.1.2"].received, 1);
        assert!(
            !analyzer
                .node_stats
                .contains_key("bacnet/broadcast@10.1.1.255")
        );
        assert_eq!(
            analyzer.edge_stats[&(
                "bacnet".into(),
                "10.1.1.1".into(),
                "broadcast@10.1.1.255".into(),
            )]
                .messages["who_is"],
            3
        );
        assert!(analyzer.corona_turtle().contains("net:BroadcastAddress"));
    }

    #[test]
    fn routed_broadcast_keeps_device_target_and_broadcast_edge() {
        let mut analyzer = Analyzer::default();
        let source = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let wire_broadcast = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 255));
        let packet = [0x81, 0x0b, 0, 13, 1, 0x20, 0, 5, 1, 0x42, 0xff, 0x10, 8];
        analyzer.decode_bacnet(source, wire_broadcast, &packet);
        assert_eq!(analyzer.decoded_packets, 1);
        assert!(
            analyzer
                .edges
                .contains_key(&("bacnet".into(), "10.0.0.1".into(), "5:42".into()))
        );
        assert!(analyzer.edges.contains_key(&(
            "bacnet".into(),
            "10.0.0.1".into(),
            "broadcast@10.0.0.255".into()
        )));
        assert_eq!(analyzer.pending_events().len(), 2);
        assert_eq!(analyzer.node_stats["bacnet/5:42"].received, 1);
        assert!(
            !analyzer
                .node_stats
                .contains_key("bacnet/broadcast@10.0.0.255")
        );
    }

    #[test]
    fn bacnet_global_broadcast_is_a_pair_endpoint() {
        let mut analyzer = Analyzer::default();
        let source = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let destination = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let packet = [0x81, 0x0a, 0, 12, 1, 0x20, 0xff, 0xff, 0, 0xff, 0x10, 8];
        analyzer.decode_bacnet(source, destination, &packet);
        assert_eq!(analyzer.decoded_packets, 1);
        assert!(analyzer.edges.contains_key(&(
            "bacnet".into(),
            "10.0.0.1".into(),
            "65535:broadcast".into()
        )));
        assert_eq!(analyzer.pending_events().len(), 1);
    }

    #[test]
    fn direct_modbus_server_and_corona_export() {
        let mut analyzer = Analyzer::default();
        let client = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let server = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        let request = [0, 1, 0, 0, 0, 6, 255, 3, 0, 0, 0, 2];
        analyzer.decode_modbus_tcp((client, 40000, server, 502), 10, false, &request);
        assert!(analyzer.gateway_units.is_empty());
        assert_eq!(
            analyzer.topology_nodes["modbus/192.0.2.2"].kind,
            "modbus_tcp_server"
        );
        assert_eq!(analyzer.node_stats["modbus/192.0.2.2"].received, 1);
        let ttl = analyzer.corona_turtle();
        assert!(ttl.contains("net:ModbusTcpServer"));
        assert!(ttl.contains("net:CommunicationEdge"));
        assert!(ttl.contains("net:messageType \"function_3_request\""));
        assert!(ttl.contains("net:count 1"));
        assert!(ttl.contains("net:receivedMessageCount 1"));
        assert!(ttl.contains("net:direction \"received\""));
    }
}

#[cfg(feature = "python")]
mod python;

/// Shared command-line entry point used by the executable and Python console script.
#[cfg(feature = "cli")]
pub mod cli;
