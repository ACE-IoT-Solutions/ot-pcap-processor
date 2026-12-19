//! Typed BACnet observations emitted during frame and capture ingestion.

use std::net::SocketAddr;
use std::time::Duration;

use bacnet_encoding::apdu::{Apdu, decode_apdu, header::ApduHeader};
use bacnet_services::{
    read_property::ReadPropertyRequest, rpm::ReadPropertyMultipleRequest, who_is::WhoIsRequest,
    wpm::WritePropertyMultipleRequest, write_property::WritePropertyRequest,
};
use bacnet_types::{
    enums::{ConfirmedServiceChoice, UnconfirmedServiceChoice},
    primitives::ObjectIdentifier,
};

/// A logical BACnet endpoint, independent of the router/BBMD carrying it.
#[derive(serde::Serialize, Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BacnetAddress {
    /// A station's network (absent for local stations) and link-layer MAC.
    /// BACnet/IP MACs contain IP octets followed by the two big-endian UDP port octets.
    Station { network: Option<u16>, mac: Vec<u8> },
    /// A broadcast on the local BACnet network.
    LocalBroadcast,
    /// A broadcast to a specific remote BACnet network.
    RemoteBroadcast { network: u16 },
    /// A broadcast to all BACnet networks (DNET 65535).
    GlobalBroadcast,
}

impl BacnetAddress {
    pub(crate) fn ip(endpoint: SocketAddr) -> Self {
        let mut mac = match endpoint.ip() {
            std::net::IpAddr::V4(ip) => ip.octets().to_vec(),
            std::net::IpAddr::V6(ip) => ip.octets().to_vec(),
        };
        mac.extend_from_slice(&endpoint.port().to_be_bytes());
        Self::Station { network: None, mac }
    }

    pub(crate) fn routed(address: bacnet_npdu::Address<'_>) -> Self {
        if address.network == bacnet_npdu::GLOBAL_NETWORK {
            Self::GlobalBroadcast
        } else if address.mac.is_empty() {
            Self::RemoteBroadcast {
                network: address.network,
            }
        } else {
            Self::Station {
                network: Some(address.network),
                mac: address.mac.to_vec(),
            }
        }
    }
}

/// PDU classification. Only the first two variants represent requests.
#[derive(serde::Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BacnetMessageKind {
    ConfirmedRequest,
    UnconfirmedRequest,
    SimpleAck,
    ComplexAck,
    SegmentAck,
    Error,
    Reject,
    Abort,
    NetworkMessage {
        message_type: u8,
        vendor_id: Option<u16>,
    },
    Bvll {
        function: u8,
    },
    /// The APDU header could not be decoded; details contain the error.
    MalformedBvll,
    MalformedApdu {
        pdu_type: Option<u8>,
    },
}

/// Wire service code and readable name. Unknown codes retain their numeric value.
#[derive(serde::Serialize, Debug, Clone, PartialEq, Eq)]
pub struct BacnetService {
    pub choice: u8,
    /// Lowercase standard service name, or `unknown_confirmed_N` / `unknown_unconfirmed_N`.
    pub name: String,
}

/// Confirmed and unconfirmed choices use separate wire-number spaces.
pub use bacnet_types::enums::ServiceClass as BacnetServiceClass;

impl BacnetService {
    /// Look up a service without decoding a packet. Uses the upstream BACnet 2024
    /// registry, including historical choices, and preserves unknown numeric codes.
    ///
    /// ```
    /// use ot_pcap_processor::{BacnetService, BacnetServiceClass};
    /// assert_eq!(BacnetService::lookup(BacnetServiceClass::Confirmed, 6).name, "atomic_read_file");
    /// assert_eq!(BacnetService::lookup(BacnetServiceClass::Unconfirmed, 2).name, "unconfirmed_cov_notification");
    /// ```
    pub fn lookup(class: BacnetServiceClass, choice: u8) -> Self {
        Self {
            choice,
            name: class
                .name(choice)
                .map(str::to_ascii_lowercase)
                .unwrap_or_else(|| {
                    let class = match class {
                        BacnetServiceClass::Confirmed => "confirmed",
                        BacnetServiceClass::Unconfirmed => "unconfirmed",
                    };
                    format!("unknown_{class}_{choice}")
                }),
        }
    }

    fn confirmed(choice: ConfirmedServiceChoice) -> Self {
        Self::lookup(BacnetServiceClass::Confirmed, choice.to_raw())
    }

    fn unconfirmed(choice: UnconfirmedServiceChoice) -> Self {
        Self::lookup(BacnetServiceClass::Unconfirmed, choice.to_raw())
    }
}

/// APDU segmentation fields. Reassembly is currently unsupported.
/// Every segment, including a final segment, is an incomplete observation.
#[derive(serde::Serialize, Debug, Default, Clone, PartialEq, Eq)]
pub struct BacnetSegmentation {
    pub segmented: bool,
    pub more_follows: bool,
    pub sequence_number: Option<u8>,
    pub proposed_window_size: Option<u8>,
    /// Present only for confirmed requests.
    pub segmented_response_accepted: Option<bool>,
}

/// One property reference; zero is a valid array index (the array length).
#[derive(serde::Serialize, Debug, Clone, PartialEq, Eq)]
pub struct BacnetPropertyReference {
    pub property_identifier: u32,
    pub array_index: Option<u32>,
}

/// One object specification in a request, with every property reference in wire order.
/// An object may appear in more than one specification in the same request.
#[derive(serde::Serialize, Debug, Clone, PartialEq, Eq)]
pub struct BacnetObjectReference {
    pub object_type: u32,
    pub instance: u32,
    pub properties: Vec<BacnetPropertyReference>,
}

impl BacnetObjectReference {
    fn new(object: ObjectIdentifier, properties: Vec<BacnetPropertyReference>) -> Self {
        Self {
            object_type: object.object_type().to_raw(),
            instance: object.instance_number(),
            properties,
        }
    }
}

/// Outcome of request detail decoding. Malformed requests never expose partial references.
#[derive(serde::Serialize, Debug, Clone, PartialEq, Eq)]
#[serde(tag = "status", content = "data", rename_all = "snake_case")]
pub enum BacnetRequestDetails {
    /// Not a request (response, acknowledgment, BVLL or network message).
    NotApplicable,
    /// A request for a service whose object/property details are not decoded.
    Unsupported,
    /// A segmented request. No reference decoding is attempted without reassembly.
    Incomplete,
    /// Invalid APDU header or invalid parameters for a supported service.
    Malformed { error: String },
    /// All references in one request, grouped by object specification.
    Decoded(Vec<BacnetObjectReference>),
}

/// Instance-selection scope of a successfully decoded Who-Is request.
/// This is independent of local, remote, or global broadcast addressing.
#[derive(serde::Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BacnetWhoIsRange {
    /// Both optional instance limits were absent.
    Unbounded,
    /// Inclusive wire limits. Preserve unusual upper limits accepted by the codec.
    Bounded { low_limit: u32, high_limit: u32 },
}

/// Capture-local identity, including the original link type. All-zero capture,
/// section and interface indexes identify direct frame ingestion.
#[derive(serde::Serialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureFrameContext {
    pub capture: u64,
    pub section: u64,
    pub interface: u32,
    pub link_type: u32,
}

/// One captured BACnet PDU. Observations are not transaction-deduplicated.
#[derive(serde::Serialize, Debug, Clone, PartialEq, Eq)]
pub struct BacnetObservation<Endpoint = SocketAddr> {
    /// Capture time since the Unix epoch; absent for untimestamped PCAPNG Simple Packet Blocks.
    pub timestamp: Option<Duration>,
    /// One-based frame index over this Analyzer's lifetime, including non-BACnet frames.
    pub packet_index: u64,
    pub context: CaptureFrameContext,
    pub source: BacnetAddress,
    pub destination: BacnetAddress,
    /// Captured link endpoints, retaining the router or BBMD's identity.
    /// The default endpoint is an IP/UDP socket; MS/TP payload observations use `u8` MACs.
    pub outer_source: Endpoint,
    pub outer_destination: Endpoint,
    pub message_kind: BacnetMessageKind,
    pub service: Option<BacnetService>,
    pub invoke_id: Option<u8>,
    pub segmentation: BacnetSegmentation,
    pub request_details: BacnetRequestDetails,
    /// Present for valid Who-Is parameters, including explicitly unbounded queries.
    /// None for other services or malformed Who-Is; inspect request_details for errors.
    pub who_is_range: Option<BacnetWhoIsRange>,
    /// The outer BVLC envelope for IP traffic; absent on native MS/TP.
    pub bvlc: Option<crate::BvlcObservation>,
}

impl<Endpoint> BacnetObservation<Endpoint> {
    /// True for a request with a complete, valid APDU header and no segmentation.
    /// Supported service parameters may still be malformed; inspect `request_details`.
    /// Fragments (including final fragments), responses and malformed headers return false.
    pub fn is_complete_request(&self) -> bool {
        matches!(
            self.message_kind,
            BacnetMessageKind::ConfirmedRequest | BacnetMessageKind::UnconfirmedRequest
        ) && !self.segmentation.segmented
    }
}

/// Decode once for both the observation and the legacy aggregate message name.
pub(crate) struct DecodedMessage<'a> {
    pub kind: BacnetMessageKind,
    pub service: Option<BacnetService>,
    pub invoke_id: Option<u8>,
    pub segmentation: BacnetSegmentation,
    pub details: BacnetRequestDetails,
    pub who_is_range: Option<BacnetWhoIsRange>,
    pub legacy_name: String,
    pub parameters: &'a [u8],
}

impl<'a> DecodedMessage<'a> {
    pub fn decode(payload: &'a [u8]) -> Self {
        let mut decoded = Self {
            kind: BacnetMessageKind::MalformedApdu {
                pdu_type: payload.first().map(|b| b >> 4),
            },
            service: None,
            invoke_id: None,
            segmentation: BacnetSegmentation::default(),
            details: BacnetRequestDetails::NotApplicable,
            who_is_range: None,
            legacy_name: format!("apdu_{}", payload.first().map_or(255, |b| b >> 4)),
            parameters: &[],
        };
        match ApduHeader::decode(payload) {
            Ok((header, parameters)) => {
                decoded.parameters = parameters;
                match header {
                    ApduHeader::ConfirmedRequest(request) => {
                        decoded.kind = BacnetMessageKind::ConfirmedRequest;
                        decoded.service = Some(BacnetService::confirmed(request.service_choice));
                        decoded.invoke_id = Some(request.invoke_id);
                        decoded.segmentation.segmented_response_accepted =
                            Some(request.segmented_response_accepted);
                        decoded.details =
                            decode_references(request.service_choice.to_raw(), parameters);
                    }
                    ApduHeader::UnconfirmedRequest(service) => {
                        decoded.kind = BacnetMessageKind::UnconfirmedRequest;
                        decoded.service = Some(BacnetService::unconfirmed(service));
                        decoded.details = BacnetRequestDetails::Unsupported;
                        if service.to_raw() == 8 {
                            match WhoIsRequest::decode(parameters) {
                                Ok(request) => {
                                    decoded.who_is_range = Some(match request.range {
                                        Some(range) => BacnetWhoIsRange::Bounded {
                                            low_limit: range.low(),
                                            high_limit: range.high(),
                                        },
                                        None => BacnetWhoIsRange::Unbounded,
                                    })
                                }
                                Err(error) => {
                                    decoded.details = BacnetRequestDetails::Malformed {
                                        error: error.to_string(),
                                    }
                                }
                            }
                        }
                    }
                    ApduHeader::ComplexAck {
                        invoke_id,
                        service_choice,
                    }
                    | ApduHeader::Error {
                        invoke_id,
                        service_choice,
                    } => {
                        let error = matches!(header, ApduHeader::Error { .. });
                        decoded.kind = if error {
                            BacnetMessageKind::Error
                        } else {
                            BacnetMessageKind::ComplexAck
                        };
                        decoded.service = Some(BacnetService::confirmed(service_choice));
                        decoded.invoke_id = Some(invoke_id);
                    }
                    ApduHeader::Reject { invoke_id, .. } | ApduHeader::Abort { invoke_id, .. } => {
                        decoded.kind = if matches!(header, ApduHeader::Reject { .. }) {
                            BacnetMessageKind::Reject
                        } else {
                            BacnetMessageKind::Abort
                        };
                        decoded.invoke_id = Some(invoke_id);
                        decoded.legacy_name = format!("{header:?}");
                    }
                    _ => {}
                }
            }
            Err(error) => {
                // The borrowed header profile refuses segmented PDUs and the two ACK-only
                // types. Use the full codec for those, preserving service identity in aggregate counters.
                let fallback = payload.first().is_some_and(|b| {
                    matches!(b >> 4, 2 | 4) || (matches!(b >> 4, 0 | 3) && b & 8 != 0)
                });
                if !fallback {
                    decoded.details = BacnetRequestDetails::Malformed {
                        error: error.to_string(),
                    };
                    return decoded;
                }
                match decode_apdu(payload.to_vec().into()) {
                    Ok(Apdu::ConfirmedRequest(request)) => {
                        decoded.kind = BacnetMessageKind::ConfirmedRequest;
                        decoded.service = Some(BacnetService::confirmed(request.service_choice));
                        decoded.invoke_id = Some(request.invoke_id);
                        decoded.segmentation = BacnetSegmentation {
                            segmented: request.segmented,
                            more_follows: request.more_follows,
                            sequence_number: request.sequence_number,
                            proposed_window_size: request.proposed_window_size,
                            segmented_response_accepted: Some(request.segmented_response_accepted),
                        };
                        decoded.details = BacnetRequestDetails::Incomplete;
                    }
                    Ok(Apdu::ComplexAck(ack)) => {
                        decoded.kind = BacnetMessageKind::ComplexAck;
                        decoded.service = Some(BacnetService::confirmed(ack.service_choice));
                        decoded.invoke_id = Some(ack.invoke_id);
                        decoded.segmentation = BacnetSegmentation {
                            segmented: ack.segmented,
                            more_follows: ack.more_follows,
                            sequence_number: ack.sequence_number,
                            proposed_window_size: ack.proposed_window_size,
                            segmented_response_accepted: None,
                        };
                    }
                    Ok(Apdu::SimpleAck(ack)) => {
                        decoded.kind = BacnetMessageKind::SimpleAck;
                        decoded.service = Some(BacnetService::confirmed(ack.service_choice));
                        decoded.invoke_id = Some(ack.invoke_id);
                    }
                    Ok(Apdu::SegmentAck(ack)) => {
                        decoded.kind = BacnetMessageKind::SegmentAck;
                        decoded.invoke_id = Some(ack.invoke_id);
                    }
                    Err(error) => {
                        decoded.details = BacnetRequestDetails::Malformed {
                            error: error.to_string(),
                        }
                    }
                    _ => {}
                }
            }
        }
        // Reuse the decoded service identity for every service-bearing PDU,
        // including ACKs and fragments handled by the full-codec fallback.
        if let Some(service) = &decoded.service {
            let suffix = match decoded.kind {
                BacnetMessageKind::ConfirmedRequest => Some("request"),
                BacnetMessageKind::SimpleAck | BacnetMessageKind::ComplexAck => Some("response"),
                BacnetMessageKind::Error => Some("error"),
                _ => None,
            };
            decoded.legacy_name = suffix.map_or_else(
                || service.name.clone(),
                |suffix| {
                    let fragment = if decoded.segmentation.segmented {
                        "_fragment"
                    } else {
                        ""
                    };
                    format!("{}_{suffix}{fragment}", service.name)
                },
            );
        }
        decoded
    }
}

fn decode_references(service: u8, parameters: &[u8]) -> BacnetRequestDetails {
    let result = match service {
        12 => ReadPropertyRequest::decode(parameters).map(|r| {
            vec![BacnetObjectReference::new(
                r.object_identifier,
                vec![BacnetPropertyReference {
                    property_identifier: r.property_identifier.to_raw(),
                    array_index: r.property_array_index,
                }],
            )]
        }),
        15 => WritePropertyRequest::decode(parameters).map(|r| {
            vec![BacnetObjectReference::new(
                r.object_identifier,
                vec![BacnetPropertyReference {
                    property_identifier: r.property_identifier.to_raw(),
                    array_index: r.property_array_index,
                }],
            )]
        }),
        14 => ReadPropertyMultipleRequest::decode(parameters).map(|r| {
            r.list_of_read_access_specs
                .into_iter()
                .map(|spec| {
                    BacnetObjectReference::new(
                        spec.object_identifier,
                        spec.list_of_property_references
                            .into_iter()
                            .map(|p| BacnetPropertyReference {
                                property_identifier: p.property_identifier.to_raw(),
                                array_index: p.property_array_index,
                            })
                            .collect(),
                    )
                })
                .collect()
        }),
        16 => WritePropertyMultipleRequest::decode(parameters).map(|r| {
            r.list_of_write_access_specs
                .into_iter()
                .map(|spec| {
                    BacnetObjectReference::new(
                        spec.object_identifier,
                        spec.list_of_properties
                            .into_iter()
                            .map(|p| BacnetPropertyReference {
                                property_identifier: p.property_identifier.to_raw(),
                                array_index: p.property_array_index,
                            })
                            .collect(),
                    )
                })
                .collect()
        }),
        _ => return BacnetRequestDetails::Unsupported,
    };
    match result {
        Ok(references) => BacnetRequestDetails::Decoded(references),
        Err(error) => BacnetRequestDetails::Malformed {
            error: error.to_string(),
        },
    }
}
