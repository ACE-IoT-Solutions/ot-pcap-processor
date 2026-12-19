//! Owned BVLC metadata for passive capture consumers (Annexes J and U).
use bacnet_bip_codec::ipv6::{Bvlc6Function as Function6, Bvlc6ResultCode, Bvll6, Bvll6Frame};
use bacnet_bip_codec::{BvlcFunction as Function4, BvlcResultCode, Bvll, BvllFrame};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

pub const BVLC_IPV4: u8 = 0x81;
pub const BVLC_IPV6: u8 = 0x82;

/// Function codes have different meanings in IPv4 and IPv6 BVLC.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BvlcFunction {
    pub code: u8,
    pub name: String,
    pub defined: bool,
}
impl BvlcFunction {
    pub fn lookup(bvlc_type: u8, code: u8) -> Self {
        let name = match bvlc_type {
            BVLC_IPV4 => Function4::from_raw(code).name(),
            BVLC_IPV6 => Function6::from_raw(code).name(),
            _ => None,
        };
        Self {
            code,
            defined: name.is_some(),
            name: name
                .map(str::to_ascii_lowercase)
                .unwrap_or_else(|| format!("unknown_bvlc_{bvlc_type:02x}_{code}")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BvlcBdtEntry {
    pub address: SocketAddrV4,
    pub mask: Ipv4Addr,
}
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BvlcFdtEntry {
    pub address: SocketAddrV4,
    pub ttl: u16,
    pub remaining: u16,
}

/// All defined control and NPDU-carrying functions. IPv6 VMAC fields are in
/// the envelope; forwarded addresses and target VMACs stay in their message.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BvlcMessage {
    Result {
        code: u16,
        name: String,
    },
    WriteBroadcastDistributionTable {
        entries: Vec<BvlcBdtEntry>,
    },
    ReadBroadcastDistributionTable,
    ReadBroadcastDistributionTableAck {
        entries: Vec<BvlcBdtEntry>,
    },
    ForwardedNpdu {
        original_address: SocketAddr,
        npdu_length: usize,
    },
    RegisterForeignDevice {
        ttl: u16,
    },
    ReadForeignDeviceTable,
    ReadForeignDeviceTableAck {
        entries: Vec<BvlcFdtEntry>,
    },
    DeleteForeignDeviceTableEntry {
        address: SocketAddr,
    },
    DistributeBroadcastToNetwork {
        npdu_length: usize,
    },
    OriginalUnicastNpdu {
        npdu_length: usize,
    },
    OriginalBroadcastNpdu {
        npdu_length: usize,
    },
    AddressResolution {
        target_vmac: [u8; 3],
    },
    ForwardedAddressResolution {
        target_vmac: [u8; 3],
        original_address: SocketAddr,
    },
    AddressResolutionAck,
    VirtualAddressResolution,
    VirtualAddressResolutionAck,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "status", content = "data", rename_all = "snake_case")]
pub enum BvlcDetails {
    Decoded(BvlcMessage),
    /// Header is valid, but the type or function is unknown/reserved/deleted.
    Unsupported {
        payload: Vec<u8>,
    },
    /// Invalid framing or invalid shape for a defined function. No partial table.
    Malformed {
        error: String,
    },
}

/// Lengths are available without a downstream second decode of the NPDU.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BvlcNpduInfo {
    pub length: usize,
    pub header_length: Option<usize>,
    pub payload_length: Option<usize>,
}

/// Retained alongside APDU/NPDU observations, never overwritten by inner decoding.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BvlcObservation {
    pub bvlc_type: Option<u8>,
    pub function: Option<BvlcFunction>,
    pub declared_length: Option<u16>,
    pub captured_length: usize,
    pub source_vmac: Option<[u8; 3]>,
    pub destination_vmac: Option<[u8; 3]>,
    pub details: BvlcDetails,
    /// BVLC can be valid even when its enclosed NPDU cannot be decoded.
    pub npdu_error: Option<String>,
    pub npdu: Option<BvlcNpduInfo>,
}
impl BvlcObservation {
    /// Validate a datagram and decode its envelope without parsing its NPDU.
    pub fn decode(datagram: &[u8]) -> Self {
        decode(datagram).observation
    }

    pub fn counter_name(&self) -> String {
        let family = match self.bvlc_type {
            Some(BVLC_IPV4) => "ipv4".to_owned(),
            Some(BVLC_IPV6) => "ipv6".to_owned(),
            Some(code) => format!("type_{code:02x}"),
            None => "unknown_type".to_owned(),
        };
        let name = self
            .function
            .as_ref()
            .map_or("unknown_function", |f| f.name.as_str());
        let name = name.strip_prefix("bvlc_").unwrap_or(name);
        format!("bvlc_{family}_{name}")
    }
}

/// Captured envelopes, independent of application counters. One datagram is one
/// packet here, including malformed or unsupported envelopes with a known header.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BvlcStats {
    pub packets: u64,
    pub bytes: u64,
    pub malformed: u64,
    pub unsupported: u64,
    pub npdu_errors: u64,
}

pub(crate) struct DecodedBvlc<'a> {
    pub observation: BvlcObservation,
    pub npdu: Option<&'a [u8]>,
    pub broadcast: bool,
    pub forwarded: bool,
    pub origin: Option<SocketAddr>,
}

fn result_name(code: u16, v6: bool) -> String {
    let name = if v6 {
        Bvlc6ResultCode::from_raw(code).name()
    } else {
        BvlcResultCode::from_raw(code).name()
    };
    name.map(str::to_ascii_lowercase)
        .unwrap_or_else(|| format!("unknown_result_{code}"))
}

pub(crate) fn decode(bytes: &[u8]) -> DecodedBvlc<'_> {
    let bvlc_type = bytes.first().copied();
    let function = bytes
        .get(1)
        .map(|&f| BvlcFunction::lookup(bvlc_type.unwrap_or(0), f));
    let declared_length = bytes.get(2..4).map(|b| u16::from_be_bytes([b[0], b[1]]));
    let mut decoded = DecodedBvlc {
        observation: BvlcObservation {
            bvlc_type,
            function,
            declared_length,
            captured_length: bytes.len(),
            source_vmac: None,
            destination_vmac: None,
            npdu_error: None,
            npdu: None,
            details: BvlcDetails::Malformed {
                error: "truncated BVLC header".to_owned(),
            },
        },
        npdu: None,
        broadcast: false,
        forwarded: false,
        origin: None,
    };
    let Some(length) = declared_length else {
        return decoded;
    };
    if usize::from(length) != bytes.len() {
        decoded.observation.details = BvlcDetails::Malformed {
            error: format!(
                "BVLC length {length} differs from datagram length {}",
                bytes.len()
            ),
        };
        return decoded;
    }
    let decoded_message = match bvlc_type {
        Some(BVLC_IPV4) => decode4(bytes, &mut decoded),
        Some(BVLC_IPV6) => decode6(bytes, &mut decoded),
        _ => {
            decoded.observation.details = BvlcDetails::Unsupported {
                payload: bytes[4..].to_vec(),
            };
            return decoded;
        }
    };
    decoded.observation.npdu = decoded.npdu.map(|npdu| BvlcNpduInfo {
        length: npdu.len(),
        header_length: None,
        payload_length: None,
    });
    decoded.observation.details = match decoded_message {
        Ok(Some(message)) => BvlcDetails::Decoded(message),
        Ok(None) => BvlcDetails::Unsupported {
            payload: bytes[4..].to_vec(),
        },
        Err(error) => BvlcDetails::Malformed { error },
    };
    decoded
}

fn decode4<'a>(
    bytes: &'a [u8],
    decoded: &mut DecodedBvlc<'a>,
) -> Result<Option<BvlcMessage>, String> {
    let frame = BvllFrame::decode(bytes).map_err(|e| e.to_string())?;
    if !frame.function.is_defined() {
        return Ok(None);
    }
    let message = frame.message().map_err(|e| e.to_string())?;
    decoded.npdu = message.npdu();
    decoded.origin = message.origin().map(SocketAddr::V4);
    decoded.forwarded = matches!(message, Bvll::ForwardedNpdu { .. });
    decoded.broadcast = matches!(
        message,
        Bvll::ForwardedNpdu { .. }
            | Bvll::OriginalBroadcastNpdu(_)
            | Bvll::DistributeBroadcastToNetwork(_)
    );
    Ok(Some(match message {
        Bvll::BvlcResult(code) => BvlcMessage::Result {
            code: code.to_raw(),
            name: result_name(code.to_raw(), false),
        },
        Bvll::WriteBroadcastDistributionTable(entries) => {
            BvlcMessage::WriteBroadcastDistributionTable {
                entries: entries
                    .iter()
                    .map(|e| BvlcBdtEntry {
                        address: e.address,
                        mask: e.mask,
                    })
                    .collect(),
            }
        }
        Bvll::ReadBroadcastDistributionTable => BvlcMessage::ReadBroadcastDistributionTable,
        Bvll::ReadBroadcastDistributionTableAck(entries) => {
            BvlcMessage::ReadBroadcastDistributionTableAck {
                entries: entries
                    .iter()
                    .map(|e| BvlcBdtEntry {
                        address: e.address,
                        mask: e.mask,
                    })
                    .collect(),
            }
        }
        Bvll::ForwardedNpdu { origin, npdu } => BvlcMessage::ForwardedNpdu {
            original_address: origin.into(),
            npdu_length: npdu.len(),
        },
        Bvll::RegisterForeignDevice { ttl } => BvlcMessage::RegisterForeignDevice { ttl },
        Bvll::ReadForeignDeviceTable => BvlcMessage::ReadForeignDeviceTable,
        Bvll::ReadForeignDeviceTableAck(entries) => BvlcMessage::ReadForeignDeviceTableAck {
            entries: entries
                .iter()
                .map(|e| BvlcFdtEntry {
                    address: e.address,
                    ttl: e.ttl,
                    remaining: e.remaining,
                })
                .collect(),
        },
        Bvll::DeleteForeignDeviceTableEntry(address) => {
            BvlcMessage::DeleteForeignDeviceTableEntry {
                address: address.into(),
            }
        }
        Bvll::DistributeBroadcastToNetwork(npdu) => BvlcMessage::DistributeBroadcastToNetwork {
            npdu_length: npdu.len(),
        },
        Bvll::OriginalUnicastNpdu(npdu) => BvlcMessage::OriginalUnicastNpdu {
            npdu_length: npdu.len(),
        },
        Bvll::OriginalBroadcastNpdu(npdu) => BvlcMessage::OriginalBroadcastNpdu {
            npdu_length: npdu.len(),
        },
    }))
}
fn decode6<'a>(
    bytes: &'a [u8],
    decoded: &mut DecodedBvlc<'a>,
) -> Result<Option<BvlcMessage>, String> {
    let frame = Bvll6Frame::decode(bytes).map_err(|e| e.to_string())?;
    if !frame.function.is_defined() {
        return Ok(None);
    }
    let message = frame.message().map_err(|e| e.to_string())?;
    decoded.observation.source_vmac = Some(message.source_vmac().octets());
    decoded.observation.destination_vmac = message.destination_vmac().map(|m| m.octets());
    decoded.npdu = message.npdu();
    decoded.origin = message
        .origin()
        .map(|a| SocketAddr::V6(SocketAddrV6::from(a)));
    decoded.forwarded = matches!(
        message,
        Bvll6::ForwardedNpdu { .. } | Bvll6::ForwardedAddressResolution { .. }
    );
    decoded.broadcast = matches!(
        message,
        Bvll6::ForwardedNpdu { .. }
            | Bvll6::OriginalBroadcastNpdu { .. }
            | Bvll6::DistributeBroadcastToNetwork { .. }
    );
    Ok(Some(match message {
        Bvll6::BvlcResult { code, .. } => BvlcMessage::Result {
            code: code.to_raw(),
            name: result_name(code.to_raw(), true),
        },
        Bvll6::OriginalUnicastNpdu { npdu, .. } => BvlcMessage::OriginalUnicastNpdu {
            npdu_length: npdu.len(),
        },
        Bvll6::OriginalBroadcastNpdu { npdu, .. } => BvlcMessage::OriginalBroadcastNpdu {
            npdu_length: npdu.len(),
        },
        Bvll6::AddressResolution { target, .. } => BvlcMessage::AddressResolution {
            target_vmac: target.octets(),
        },
        Bvll6::ForwardedAddressResolution {
            target,
            original_address,
            ..
        } => BvlcMessage::ForwardedAddressResolution {
            target_vmac: target.octets(),
            original_address: SocketAddr::V6(original_address.into()),
        },
        Bvll6::AddressResolutionAck { .. } => BvlcMessage::AddressResolutionAck,
        Bvll6::VirtualAddressResolution { .. } => BvlcMessage::VirtualAddressResolution,
        Bvll6::VirtualAddressResolutionAck { .. } => BvlcMessage::VirtualAddressResolutionAck,
        Bvll6::ForwardedNpdu {
            original_address,
            npdu,
            ..
        } => BvlcMessage::ForwardedNpdu {
            original_address: SocketAddr::V6(original_address.into()),
            npdu_length: npdu.len(),
        },
        Bvll6::RegisterForeignDevice { ttl, .. } => BvlcMessage::RegisterForeignDevice { ttl },
        Bvll6::DeleteForeignDeviceTableEntry { entry, .. } => {
            BvlcMessage::DeleteForeignDeviceTableEntry {
                address: SocketAddr::V6(entry.into()),
            }
        }
        Bvll6::DistributeBroadcastToNetwork { npdu, .. } => {
            BvlcMessage::DistributeBroadcastToNetwork {
                npdu_length: npdu.len(),
            }
        }
    }))
}
