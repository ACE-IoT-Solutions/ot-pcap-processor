//! MS/TP link observations and bounded token-chain analysis.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use crate::BacnetObservation;
pub use bacnet_mstp_codec::FrameError as MstpFrameError;

/// Identifies a serial bus within one Analyzer. Capture indices start at one;
/// section/interface indices start at zero. All-zero identifies direct frame ingestion.
#[derive(serde::Serialize, Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MstpBusId {
    pub capture: u64,
    pub section: u64,
    pub interface: u32,
}

impl std::fmt::Display for MstpBusId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.capture, self.section, self.interface)
    }
}

/// Link frame types, including unknown/reserved and vendor-proprietary codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MstpFrameType {
    Token,
    PollForMaster,
    ReplyToPollForMaster,
    TestRequest,
    TestResponse,
    DataExpectingReply,
    DataNotExpectingReply,
    ReplyPostponed,
    ExtendedDataExpectingReply,
    ExtendedDataNotExpectingReply,
    Reserved(u8),
    Proprietary(u8),
}

impl MstpFrameType {
    pub const fn from_raw(code: u8) -> Self {
        match code {
            0 => Self::Token,
            1 => Self::PollForMaster,
            2 => Self::ReplyToPollForMaster,
            3 => Self::TestRequest,
            4 => Self::TestResponse,
            5 => Self::DataExpectingReply,
            6 => Self::DataNotExpectingReply,
            7 => Self::ReplyPostponed,
            32 => Self::ExtendedDataExpectingReply,
            33 => Self::ExtendedDataNotExpectingReply,
            128..=255 => Self::Proprietary(code),
            _ => Self::Reserved(code),
        }
    }

    pub const fn to_raw(self) -> u8 {
        match self {
            Self::Token => 0,
            Self::PollForMaster => 1,
            Self::ReplyToPollForMaster => 2,
            Self::TestRequest => 3,
            Self::TestResponse => 4,
            Self::DataExpectingReply => 5,
            Self::DataNotExpectingReply => 6,
            Self::ReplyPostponed => 7,
            Self::ExtendedDataExpectingReply => 32,
            Self::ExtendedDataNotExpectingReply => 33,
            Self::Reserved(code) | Self::Proprietary(code) => code,
        }
    }

    pub const fn carries_npdu(self) -> bool {
        matches!(
            self,
            Self::DataExpectingReply
                | Self::DataNotExpectingReply
                | Self::ExtendedDataExpectingReply
                | Self::ExtendedDataNotExpectingReply
        )
    }

    pub fn name(self) -> String {
        let name = match self {
            Self::Token => "token",
            Self::PollForMaster => "poll_for_master",
            Self::ReplyToPollForMaster => "reply_to_poll_for_master",
            Self::TestRequest => "test_request",
            Self::TestResponse => "test_response",
            Self::DataExpectingReply => "data_expecting_reply",
            Self::DataNotExpectingReply => "data_not_expecting_reply",
            Self::ReplyPostponed => "reply_postponed",
            Self::ExtendedDataExpectingReply => "extended_data_expecting_reply",
            Self::ExtendedDataNotExpectingReply => "extended_data_not_expecting_reply",
            Self::Reserved(code) => return format!("reserved_{code}"),
            Self::Proprietary(code) => return format!("proprietary_{code}"),
        };
        name.to_owned()
    }
}

/// A complete, contiguous observed token chain returning to its starting MAC.
/// This describes captured token passes, not proof of receipt or ring health.
#[derive(serde::Serialize, Debug, Clone, PartialEq, Eq)]
pub struct MstpTokenRotation {
    pub anchor: u8,
    pub token_passes: u16,
    pub first_packet_index: u64,
    pub last_packet_index: u64,
    /// Time from the first pass to the returning pass. Missing or decreasing
    /// timestamps produce `None`; this excludes the anchor's subsequent hold time.
    pub elapsed: Option<Duration>,
}

/// One CRC-validated link frame. Control frames never masquerade as APDU requests.
#[derive(serde::Serialize, Debug, Clone, PartialEq, Eq)]
pub struct MstpObservation {
    pub timestamp: Option<Duration>,
    pub packet_index: u64,
    pub bus: MstpBusId,
    pub frame_type: MstpFrameType,
    pub source: u8,
    pub destination: u8,
    pub wire_data_length: u16,
    /// Decoded data (COBS removed on extended frames). Not retained by the Analyzer.
    pub data: Vec<u8>,
    pub vendor_id: Option<u16>,
    /// Present only on data frames with a decodable NPDU; the outer endpoints are MS/TP MACs.
    pub bacnet: Option<BacnetObservation<u8>>,
    /// A valid link frame may still carry a malformed NPDU.
    pub npdu_error: Option<String>,
    pub token_rotation: Option<MstpTokenRotation>,
}

/// A link decode failure. No addresses from an unverified header are trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MstpDecodeError {
    Frame(MstpFrameError),
    TrailingBytes { consumed: usize, captured: usize },
    UnexpectedControlData,
    InvalidTokenAddress,
    MissingVendorId,
}

#[derive(serde::Serialize, Debug, Clone, PartialEq, Eq)]
pub struct MstpInvalidFrame {
    pub timestamp: Option<Duration>,
    pub packet_index: u64,
    pub bus: MstpBusId,
    pub error: MstpDecodeError,
}

/// Streaming observations across the supported BACnet capture link types.
#[derive(serde::Serialize, Debug, Clone, PartialEq, Eq)]
#[serde(tag = "kind", content = "observation", rename_all = "snake_case")]
pub enum CaptureObservation {
    BacnetIp(BacnetObservation),
    Mstp(MstpObservation),
    InvalidMstp(MstpInvalidFrame),
}

/// Aggregate physical station activity. Counts describe captured frames, including repeats.
#[derive(serde::Serialize, Debug, Default, Clone)]
pub struct MstpStationStats {
    pub sent: u64,
    pub received: u64,
    pub tokens_sent: u64,
    pub tokens_received: u64,
}

/// Bus-scoped link counters, kept separately from BACnet application messages.
#[derive(serde::Serialize, Debug, Default, Clone)]
pub struct MstpBusStats {
    pub frames: u64,
    pub invalid_frames: u64,
    pub unsupported_frames: u64,
    pub data_frames: u64,
    pub frame_types: BTreeMap<MstpFrameType, u64>,
    pub stations: BTreeMap<u8, MstpStationStats>,
    pub token_passes: u64,
    pub token_rotations: u64,
    pub token_discontinuities: u64,
    pub repeated_token_passes: u64,
    pub min_rotation_time: Option<Duration>,
    pub max_rotation_time: Option<Duration>,
}

#[derive(Debug)]
struct TokenChain {
    anchor: u8,
    visited: BTreeSet<u8>,
    first_packet_index: u64,
    first_timestamp: Option<Duration>,
    last_timestamp: Option<Duration>,
}

/// At most one chain and 128 visited masters per bus; never stores the token history.
#[derive(Debug, Default)]
pub(crate) struct TokenTracker {
    chain: Option<TokenChain>,
    last_pass: Option<(u8, u8)>,
}

impl TokenTracker {
    pub fn reset(&mut self) -> bool {
        let interrupted = self.chain.take().is_some();
        self.last_pass = None;
        interrupted
    }

    pub fn observe(
        &mut self,
        observation: &MstpObservation,
        stats: &mut MstpBusStats,
    ) -> Option<MstpTokenRotation> {
        let source = observation.source;
        let destination = observation.destination;
        stats.token_passes += 1;
        if self.last_pass == Some((source, destination)) {
            stats.repeated_token_passes += 1;
        }
        if self
            .last_pass
            .is_some_and(|(_, previous_destination)| previous_destination != source)
            || self
                .chain
                .as_ref()
                .is_some_and(|chain| chain.visited.contains(&source))
        {
            stats.token_discontinuities += 1;
            self.chain = None;
        }
        self.last_pass = Some((source, destination));
        let chain = self.chain.get_or_insert_with(|| TokenChain {
            anchor: source,
            visited: BTreeSet::new(),
            first_packet_index: observation.packet_index,
            first_timestamp: observation.timestamp,
            last_timestamp: observation.timestamp,
        });
        if observation
            .timestamp
            .zip(chain.last_timestamp)
            .is_none_or(|(now, previous)| now < previous)
        {
            chain.first_timestamp = None;
        }
        chain.last_timestamp = observation.timestamp;
        chain.visited.insert(source);
        if destination != chain.anchor {
            return None;
        }
        let rotation = MstpTokenRotation {
            anchor: chain.anchor,
            token_passes: chain.visited.len() as u16,
            first_packet_index: chain.first_packet_index,
            last_packet_index: observation.packet_index,
            elapsed: observation
                .timestamp
                .zip(chain.first_timestamp)
                .and_then(|(end, start)| end.checked_sub(start)),
        };
        stats.token_rotations += 1;
        if let Some(elapsed) = rotation.elapsed {
            stats.min_rotation_time = Some(
                stats
                    .min_rotation_time
                    .map_or(elapsed, |min| min.min(elapsed)),
            );
            stats.max_rotation_time = Some(
                stats
                    .max_rotation_time
                    .map_or(elapsed, |max| max.max(elapsed)),
            );
        }
        self.chain = None;
        Some(rotation)
    }
}

impl crate::Analyzer {
    pub(crate) fn decode_mstp(
        &mut self,
        bus: MstpBusId,
        wire: &[u8],
        timestamp: Option<Duration>,
    ) -> CaptureObservation {
        use bacnet_mstp_codec::{FrameError, decode_frame, decode_frame_in_place};
        // Standard frames are borrowed. Only extended COBS frames need writable storage.
        let mut extended = Vec::new();
        let result = match decode_frame(wire) {
            Err(FrameError::ExtendedFrame { .. }) => {
                extended.extend_from_slice(wire);
                decode_frame_in_place(&mut extended)
            }
            result => result,
        };
        let (frame, consumed) = match result {
            Ok(frame) => frame,
            Err(error) => return self.reject_mstp(bus, timestamp, MstpDecodeError::Frame(error)),
        };
        // Clause 9 permits one optional 0xFF pad octet after the frame.
        if consumed != wire.len() && wire.get(consumed..) != Some(&[0xff][..]) {
            return self.reject_mstp(
                bus,
                timestamp,
                MstpDecodeError::TrailingBytes {
                    consumed,
                    captured: wire.len(),
                },
            );
        }
        let header = frame.header;
        let kind = MstpFrameType::from_raw(header.frame_type.to_raw());
        if !header.frame_type.allows_data() && !frame.data.is_empty() {
            return self.reject_mstp(bus, timestamp, MstpDecodeError::UnexpectedControlData);
        }
        if kind == MstpFrameType::Token
            && (header.source > 127
                || header.destination > 127
                || header.source == header.destination)
        {
            return self.reject_mstp(bus, timestamp, MstpDecodeError::InvalidTokenAddress);
        }
        if header.frame_type.is_proprietary() && frame.data.len() < 2 {
            return self.reject_mstp(bus, timestamp, MstpDecodeError::MissingVendorId);
        }
        let mut observation = MstpObservation {
            timestamp,
            packet_index: self.total_packets,
            bus,
            frame_type: kind,
            source: header.source,
            destination: header.destination,
            wire_data_length: u16::from_be_bytes([wire[5], wire[6]]),
            data: frame.data.to_vec(),
            vendor_id: header
                .frame_type
                .is_proprietary()
                .then(|| u16::from_be_bytes([frame.data[0], frame.data[1]])),
            bacnet: None,
            npdu_error: None,
            token_rotation: None,
        };
        let stats = self.mstp_buses.entry(bus).or_default();
        stats.frames += 1;
        *stats.frame_types.entry(kind).or_default() += 1;
        stats.stations.entry(header.source).or_default().sent += 1;
        if header.destination != 255 {
            stats
                .stations
                .entry(header.destination)
                .or_default()
                .received += 1;
        }
        if kind == MstpFrameType::Token {
            stats.stations.entry(header.source).or_default().tokens_sent += 1;
            stats
                .stations
                .entry(header.destination)
                .or_default()
                .tokens_received += 1;
            observation.token_rotation = self
                .mstp_tokens
                .entry(bus)
                .or_default()
                .observe(&observation, stats);
        }
        let source_name = format!("mstp@{bus}:{}", header.source);
        let broadcast = header.destination == 255;
        let destination_name = if broadcast {
            format!("broadcast@mstp@{bus}")
        } else {
            format!("mstp@{bus}:{}", header.destination)
        };
        if kind.carries_npdu() {
            stats.data_frames += 1;
            self.bacnet_packets += 1;
            match bacnet_npdu::Npdu::decode(frame.data) {
                Ok(npdu) => {
                    let payload = BacnetObservation {
                        timestamp,
                        packet_index: self.total_packets,
                        context: crate::CaptureFrameContext {
                            capture: bus.capture,
                            section: bus.section,
                            interface: bus.interface,
                            link_type: pcap_file::DataLink::BACNET_MS_TP.into(),
                        },
                        source: crate::BacnetAddress::Station {
                            network: None,
                            mac: vec![header.source],
                        },
                        destination: if broadcast {
                            crate::BacnetAddress::LocalBroadcast
                        } else {
                            crate::BacnetAddress::Station {
                                network: None,
                                mac: vec![header.destination],
                            }
                        },
                        outer_source: header.source,
                        outer_destination: header.destination,
                        message_kind: crate::BacnetMessageKind::MalformedApdu { pdu_type: None },
                        service: None,
                        invoke_id: None,
                        segmentation: crate::BacnetSegmentation::default(),
                        request_details: crate::BacnetRequestDetails::NotApplicable,
                        who_is_range: None,
                        bvlc: None,
                    };
                    observation.bacnet = Some(self.decode_npdu(
                        npdu,
                        payload,
                        source_name,
                        if broadcast {
                            format!("mstp@{bus}")
                        } else {
                            destination_name
                        },
                        broadcast,
                        false,
                    ));
                }
                Err(error) => {
                    self.malformed_packets += 1;
                    observation.npdu_error = Some(error.to_string());
                }
            }
        } else {
            self.observe(
                "mstp",
                source_name,
                destination_name,
                kind.name(),
                crate::TrafficFlags {
                    broadcast,
                    ..Default::default()
                },
            );
        }
        CaptureObservation::Mstp(observation)
    }

    fn reject_mstp(
        &mut self,
        bus: MstpBusId,
        timestamp: Option<Duration>,
        error: MstpDecodeError,
    ) -> CaptureObservation {
        let stats = self.mstp_buses.entry(bus).or_default();
        if matches!(
            error,
            MstpDecodeError::Frame(MstpFrameError::UnsupportedCobsFrame { .. })
        ) {
            stats.unsupported_frames += 1;
        } else {
            stats.invalid_frames += 1;
            self.malformed_packets += 1;
        }
        let tracker = self.mstp_tokens.entry(bus).or_default();
        if tracker.chain.is_some() {
            stats.token_discontinuities += 1;
        }
        tracker.reset();
        CaptureObservation::InvalidMstp(MstpInvalidFrame {
            timestamp,
            packet_index: self.total_packets,
            bus,
            error,
        })
    }
}

impl serde::Serialize for MstpDecodeError {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("{self:?}"))
    }
}

impl serde::Serialize for MstpFrameType {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.name())
    }
}
