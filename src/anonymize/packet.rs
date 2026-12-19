use super::{AnonymizationMap, invalid};
use bacnet_encoding::tags::{TagClass, decode_tag};
use pcap_file::DataLink;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

#[derive(Default, Debug, Clone)]
pub struct AnonymizeOptions {
    /// Original BACnet network number of native MS/TP traffic, when known.
    pub mstp_network: Option<u16>,
    /// Original local BACnet/IPv6 network, for shared native/routed VMAC assignments.
    pub bip6_network: Option<u16>,
    pub bacnet_ports: Vec<u16>,
}

fn need(bytes: &[u8], size: usize) -> io::Result<()> {
    if bytes.len() < size {
        Err(invalid("truncated packet"))
    } else {
        Ok(())
    }
}
fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes(bytes[offset..offset + 2].try_into().unwrap())
}

/// Locate the network packet without decoding transport payloads.
fn location(link: DataLink, bytes: &[u8]) -> io::Result<(usize, u16)> {
    match link {
        DataLink::ETHERNET => {
            need(bytes, 14)?;
            let mut offset = 14;
            let mut kind = u16_at(bytes, 12);
            while matches!(kind, 0x8100 | 0x88a8 | 0x9100) {
                need(bytes, offset + 4)?;
                kind = u16_at(bytes, offset + 2);
                offset += 4;
            }
            Ok((offset, kind))
        }
        DataLink::RAW | DataLink::IPV4 | DataLink::IPV6 => {
            need(bytes, 1)?;
            Ok((0, if bytes[0] >> 4 == 4 { 0x0800 } else { 0x86dd }))
        }
        DataLink::NULL | DataLink::LOOP => {
            need(bytes, 5)?;
            Ok((4, if bytes[4] >> 4 == 4 { 0x0800 } else { 0x86dd }))
        }
        DataLink::LINUX_SLL => {
            need(bytes, 16)?;
            Ok((16, u16_at(bytes, 14)))
        }
        DataLink::LINUX_SLL2 => {
            need(bytes, 20)?;
            Ok((20, u16_at(bytes, 0)))
        }
        _ => Err(invalid("unsupported capture link type")),
    }
}

pub(crate) fn infer(map: &mut AnonymizationMap, link: DataLink, frame: &[u8]) -> io::Result<()> {
    let Ok((offset, kind)) = location(link, frame) else {
        return Ok(());
    };
    if kind != 0x0800 || frame.len() < offset + 20 {
        return Ok(());
    }
    let ip = &frame[offset..];
    let header = (ip[0] & 15) as usize * 4;
    if ip[0] >> 4 != 4 || header < 20 || ip.len() < header + 8 || ip[9] != 17 {
        return Ok(());
    }
    let udp = &ip[header..];
    if let Ok(
        bacnet_bip_codec::Bvll::WriteBroadcastDistributionTable(entries)
        | bacnet_bip_codec::Bvll::ReadBroadcastDistributionTableAck(entries),
    ) = bacnet_bip_codec::decode(&udp[8..])
    {
        for entry in entries.iter() {
            map.infer_ipv4_mask(*entry.address.ip(), entry.mask)?;
        }
    }
    let ethernet_broadcast = link == DataLink::ETHERNET && frame[..6] == [255; 6];
    let bacnet_broadcast = udp.len() >= 10 && udp[8..10] == [0x81, 0x0b];
    if ethernet_broadcast || bacnet_broadcast {
        map.infer_broadcast(
            Ipv4Addr::from(<[u8; 4]>::try_from(&ip[12..16]).unwrap()),
            Ipv4Addr::from(<[u8; 4]>::try_from(&ip[16..20]).unwrap()),
        )?;
    }
    Ok(())
}

pub(crate) fn rewrite(
    map: &mut AnonymizationMap,
    options: &AnonymizeOptions,
    link: DataLink,
    frame: &[u8],
) -> io::Result<Vec<u8>> {
    if link == DataLink::BACNET_MS_TP {
        let mut buffer = frame.to_vec();
        let (decoded, consumed) =
            bacnet_mstp_codec::decode_frame_in_place(&mut buffer).map_err(invalid)?;
        if consumed != frame.len() && frame.get(consumed..) != Some(&[255][..]) {
            return Err(invalid("invalid MS/TP trailer"));
        }
        let header = decoded.header;
        let mut data = decoded.data.to_vec();
        if matches!(header.frame_type.to_raw(), 5 | 6 | 32 | 33) {
            npdu(map, &mut data)?;
        }
        let source = map.map_routed(options.mstp_network, &[header.source])?[0];
        let destination = map.map_routed(options.mstp_network, &[header.destination])?[0];
        let mut output = vec![0; bacnet_mstp_codec::MAX_COBS_FRAME_LENGTH + 1];
        let size = bacnet_mstp_codec::Frame::new(header.frame_type, destination, source, &data)
            .encode_into(&mut output)
            .map_err(invalid)?;
        output.truncate(size);
        if consumed < frame.len() {
            output.push(255)
        }
        return Ok(output);
    }
    let (offset, kind) = location(link, frame)?;
    let mut output = frame.to_vec();
    if link == DataLink::ETHERNET {
        output[..6].copy_from_slice(&map.map_mac(&frame[..6])?);
        output[6..12].copy_from_slice(&map.map_mac(&frame[6..12])?);
    }
    if link == DataLink::LINUX_SLL || link == DataLink::LINUX_SLL2 {
        let (address, length) = if link == DataLink::LINUX_SLL {
            (6, u16_at(frame, 4) as usize)
        } else {
            (12, frame[11] as usize)
        };
        if length > 8 {
            return Err(invalid("invalid cooked link address length"));
        }
        output[address..address + 8].fill(0);
        if length == 6 {
            output[address..address + 6]
                .copy_from_slice(&map.map_mac(&frame[address..address + 6])?);
        } else if length != 0 {
            return Err(invalid("unsupported cooked link address"));
        }
    }
    match kind {
        0x0800 => ipv4(map, options, &mut output[offset..])?,
        0x86dd => ipv6(map, options, &mut output[offset..])?,
        0x0806 => arp(map, &mut output[offset..])?,
        0..=1500 if output.get(offset..offset + 3) == Some(&[0x82, 0x82, 3][..]) => {
            if kind < 3 {
                return Err(invalid("invalid BACnet Ethernet length"));
            }
            need(&output, offset + kind as usize)?;
            npdu(map, &mut output[offset + 3..offset + kind as usize])?;
            output[offset + kind as usize..].fill(0);
        }
        _ => return Err(invalid("unsupported network packet type")),
    }
    if link == DataLink::ETHERNET
        && kind == 0x86dd
        && frame[..2] == [0x33, 0x33]
        && output[offset + 24] == 255
    {
        let last: [u8; 4] = output[offset + 36..offset + 40].try_into().unwrap();
        output[..6].copy_from_slice(&[0x33, 0x33, last[0], last[1], last[2], last[3]]);
    }
    Ok(output)
}

fn patch_ip(map: &mut AnonymizationMap, bytes: &mut [u8]) -> io::Result<()> {
    let ip = match bytes.len() {
        4 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&*bytes).unwrap())),
        16 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&*bytes).unwrap())),
        _ => return Err(invalid("invalid IP width")),
    };
    match map.map_ip(ip)? {
        IpAddr::V4(ip) => bytes.copy_from_slice(&ip.octets()),
        IpAddr::V6(ip) => bytes.copy_from_slice(&ip.octets()),
    };
    Ok(())
}
fn arp(map: &mut AnonymizationMap, bytes: &mut [u8]) -> io::Result<()> {
    need(bytes, 28)?;
    if bytes[..6] != [0, 1, 8, 0, 6, 4] {
        return Err(invalid("unsupported ARP format"));
    }
    let source = map.map_mac(&bytes[8..14])?;
    let dest = map.map_mac(&bytes[18..24])?;
    bytes[8..14].copy_from_slice(&source);
    bytes[18..24].copy_from_slice(&dest);
    patch_ip(map, &mut bytes[14..18])?;
    patch_ip(map, &mut bytes[24..28])
}
fn ipv4(
    map: &mut AnonymizationMap,
    options: &AnonymizeOptions,
    bytes: &mut [u8],
) -> io::Result<()> {
    need(bytes, 20)?;
    let header = (bytes[0] & 15) as usize * 4;
    let total = u16_at(bytes, 2) as usize;
    if bytes[0] >> 4 != 4 || header < 20 || total < header {
        return Err(invalid("invalid IPv4 header"));
    }
    need(bytes, total)?;
    if u16_at(bytes, 6) & 0x3fff != 0 {
        return Err(invalid("fragmented IP packets require reassembly"));
    }
    // Source routing and other IPv4 options may contain additional addresses.
    if header != 20 {
        return Err(invalid("IPv4 options are not supported for anonymization"));
    }
    patch_ip(map, &mut bytes[12..16])?;
    patch_ip(map, &mut bytes[16..20])?;
    let protocol = bytes[9];
    let mut pseudo = bytes[12..20].to_vec();
    pseudo.extend_from_slice(&[0, protocol]);
    pseudo.extend_from_slice(&((total - header) as u16).to_be_bytes());
    transport(
        map,
        options,
        protocol,
        &mut bytes[header..total],
        &pseudo,
        false,
    )?;
    bytes[10..12].fill(0);
    let sum = checksum(&bytes[..header]);
    bytes[10..12].copy_from_slice(&sum.to_be_bytes());
    bytes[total..].fill(0); // Ethernet padding is not protocol data and may contain stale bytes.
    Ok(())
}
fn ipv6(
    map: &mut AnonymizationMap,
    options: &AnonymizeOptions,
    bytes: &mut [u8],
) -> io::Result<()> {
    need(bytes, 40)?;
    if bytes[0] >> 4 != 6 {
        return Err(invalid("invalid IPv6 header"));
    }
    let length = u16_at(bytes, 4) as usize;
    need(bytes, 40 + length)?;
    patch_ip(map, &mut bytes[8..24])?;
    patch_ip(map, &mut bytes[24..40])?;
    let protocol = bytes[6];
    // A multicast Neighbor Solicitation's group contains the target's low 24 bits.
    // Derive it from the translated target, together with its Ethernet multicast MAC.
    if protocol == 58 && length >= 24 && bytes[40] == 135 && bytes[24] == 255 {
        let mut target = bytes[48..64].to_vec();
        patch_ip(map, &mut target)?;
        bytes[24..40].copy_from_slice(&[
            255, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 255, target[13], target[14], target[15],
        ]);
    }
    let mut pseudo = bytes[8..40].to_vec();
    pseudo.extend_from_slice(&(length as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, protocol]);
    transport(
        map,
        options,
        protocol,
        &mut bytes[40..40 + length],
        &pseudo,
        true,
    )?;
    bytes[40 + length..].fill(0);
    Ok(())
}
fn transport(
    map: &mut AnonymizationMap,
    options: &AnonymizeOptions,
    protocol: u8,
    bytes: &mut [u8],
    pseudo: &[u8],
    v6: bool,
) -> io::Result<()> {
    let checksum_offset = match protocol {
        17 => {
            need(bytes, 8)?;
            if u16_at(bytes, 4) as usize != bytes.len() {
                return Err(invalid("invalid UDP length"));
            }
            let port = u16_at(bytes, 0);
            let target = u16_at(bytes, 2);
            if port == 47808
                || target == 47808
                || options.bacnet_ports.contains(&port)
                || options.bacnet_ports.contains(&target)
                || (bytes.get(8) == Some(&0x81) && bacnet_bip_codec::decode(&bytes[8..]).is_ok())
                || (bytes.get(8) == Some(&0x82)
                    && bacnet_bip_codec::ipv6::decode(&bytes[8..]).is_ok())
            {
                bvll(map, options, &mut bytes[8..])?;
            }
            6
        }
        6 => {
            need(bytes, 20)?;
            let header = (bytes[12] >> 4) as usize * 4;
            if header < 20 || header > bytes.len() {
                return Err(invalid("invalid TCP header"));
            }
            16
        }
        1 if !v6 => {
            need(bytes, 8)?;
            if !matches!(bytes[0], 0 | 8) {
                return Err(invalid(
                    "ICMP error payloads are not supported for anonymization",
                ));
            }
            2
        }
        58 if v6 => {
            need(bytes, 8)?;
            match bytes[0] {
                128 | 129 => {}
                135 | 136 => {
                    need(bytes, 24)?;
                    patch_ip(map, &mut bytes[8..24])?;
                    nd_options(map, &mut bytes[24..])?;
                }
                _ => return Err(invalid("unsupported ICMPv6 message")),
            }
            2
        }
        _ => {
            return Err(invalid(
                "unsupported IP transport or IPv6 extension/fragment header",
            ));
        }
    };
    bytes[checksum_offset..checksum_offset + 2].fill(0);
    let sum = if protocol == 1 {
        checksum(bytes)
    } else {
        checksum(&[pseudo, bytes].concat())
    };
    bytes[checksum_offset..checksum_offset + 2].copy_from_slice(
        &(if sum == 0 && protocol == 17 {
            65535
        } else {
            sum
        })
        .to_be_bytes(),
    );
    Ok(())
}
fn nd_options(map: &mut AnonymizationMap, mut bytes: &mut [u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        need(bytes, 2)?;
        let size = bytes[1] as usize * 8;
        if size == 0 {
            return Err(invalid("invalid neighbor discovery option"));
        }
        need(bytes, size)?;
        if matches!(bytes[0], 1 | 2) {
            if size != 8 {
                return Err(invalid("invalid neighbor MAC option"));
            }
            let mac = map.map_mac(&bytes[2..8])?;
            bytes[2..8].copy_from_slice(&mac);
        }
        bytes = &mut bytes[size..];
    }
    Ok(())
}
pub(crate) fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0_u64;
    for pair in bytes.chunks(2) {
        sum += u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]) as u64;
    }
    while sum >> 16 != 0 {
        sum = (sum & 65535) + (sum >> 16)
    }
    !(sum as u16)
}

fn bvll(
    map: &mut AnonymizationMap,
    options: &AnonymizeOptions,
    bytes: &mut [u8],
) -> io::Result<()> {
    if bytes.first() == Some(&0x82) {
        return bvll6(map, options, bytes);
    }
    bacnet_bip_codec::decode(bytes).map_err(invalid)?;
    match bytes[1] {
        4 => {
            patch_ip(map, &mut bytes[4..8])?;
            npdu(map, &mut bytes[10..])
        }
        9..=11 => npdu(map, &mut bytes[4..]),
        1 | 3 | 7 => {
            for entry in bytes[4..].as_chunks_mut::<10>().0 {
                patch_ip(map, &mut entry[..4])?;
            }
            Ok(())
        }
        8 => patch_ip(map, &mut bytes[4..8]),
        0 | 2 | 5 | 6 => Ok(()),
        _ => Err(invalid("unsupported BVLL function")),
    }
}
fn bvll6(
    map: &mut AnonymizationMap,
    options: &AnonymizeOptions,
    bytes: &mut [u8],
) -> io::Result<()> {
    bacnet_bip_codec::ipv6::decode(bytes).map_err(invalid)?;
    let source = map.map_routed(options.bip6_network, &bytes[4..7])?;
    bytes[4..7].copy_from_slice(&source);
    match bytes[1] {
        0 | 6 | 9 => Ok(()),
        1 | 3 | 5 | 7 => {
            let target = map.map_routed(options.bip6_network, &bytes[7..10])?;
            bytes[7..10].copy_from_slice(&target);
            if bytes[1] == 1 {
                npdu(map, &mut bytes[10..])
            } else {
                Ok(())
            }
        }
        2 | 12 => npdu(map, &mut bytes[7..]),
        4 => {
            let target = map.map_routed(options.bip6_network, &bytes[7..10])?;
            bytes[7..10].copy_from_slice(&target);
            patch_ip(map, &mut bytes[10..26])
        }
        8 => {
            patch_ip(map, &mut bytes[7..23])?;
            npdu(map, &mut bytes[25..])
        }
        10 => patch_ip(map, &mut bytes[7..23]),
        _ => Err(invalid("unsupported IPv6 BVLC function")),
    }
}

fn network_number(map: &mut AnonymizationMap, bytes: &mut [u8]) -> io::Result<()> {
    need(bytes, 2)?;
    let value = map.map_network(u16_at(bytes, 0))?;
    bytes[..2].copy_from_slice(&value.to_be_bytes());
    Ok(())
}

fn npdu(map: &mut AnonymizationMap, bytes: &mut [u8]) -> io::Result<()> {
    let decoded = bacnet_npdu::Npdu::decode(bytes).map_err(invalid)?;
    let payload_offset = decoded.payload_offset;
    let message = decoded.message_type.map(|t| t.to_raw());
    let control = bytes[1];
    let mut offset = 2;
    for flag in [0x20, 0x08] {
        if control & flag != 0 {
            let network = u16_at(bytes, offset);
            let length = bytes[offset + 2] as usize;
            let mac = map.map_routed(Some(network), &bytes[offset + 3..offset + 3 + length])?;
            network_number(map, &mut bytes[offset..offset + 2])?;
            bytes[offset + 3..offset + 3 + length].copy_from_slice(&mac);
            offset += 3 + length;
        }
    }
    let payload = &mut bytes[payload_offset..];
    if let Some(message) = message {
        match message {
            0 if payload.is_empty() => {}
            0 | 2 | 8 | 9 | 0x13 => network_number(map, payload)?,
            1 | 4 | 5 => {
                if !payload.len().is_multiple_of(2) {
                    return Err(invalid("invalid router network list"));
                }
                for net in payload.as_chunks_mut::<2>().0 {
                    network_number(map, net)?;
                }
            }
            3 => {
                need(payload, 3)?;
                network_number(map, &mut payload[1..])?;
            }
            6 | 7 => {
                need(payload, 1)?;
                let count = payload[0];
                let mut offset = 1;
                for _ in 0..count {
                    need(payload, offset + 4)?;
                    let length = payload[offset + 3] as usize;
                    need(payload, offset + 4 + length)?;
                    network_number(map, &mut payload[offset..offset + 2])?;
                    offset += 4 + length;
                }
            }
            0x12 => {}
            _ => return Err(invalid("unsupported BACnet network message")),
        }
        return Ok(());
    }
    apdu(map, payload)
}
fn apdu(map: &mut AnonymizationMap, bytes: &mut [u8]) -> io::Result<()> {
    if !map.anonymize_device_ids {
        return Ok(());
    }
    need(bytes, 1)?;
    let kind = bytes[0] >> 4;
    if matches!(kind, 0 | 3) && bytes[0] & 8 != 0 {
        return Err(invalid("segmented BACnet payload requires reassembly"));
    }
    let (header, service) = match kind {
        0 => {
            need(bytes, 4)?;
            (4, bytes[3])
        }
        1 => {
            need(bytes, 2)?;
            (2, bytes[1])
        }
        3 | 5 => {
            need(bytes, 3)?;
            (3, bytes[2])
        }
        2 | 4 | 6 | 7 => return Ok(()),
        _ => return Err(invalid("invalid BACnet APDU")),
    };
    let parameters = &mut bytes[header..];
    if kind == 1 && service == 8 && !parameters.is_empty() {
        return Err(invalid(
            "bounded Who-Is device ranges cannot preserve arbitrary randomized device IDs",
        ));
    }
    let mut offset = 0;
    let mut depth = 0_u32;
    while offset < parameters.len() {
        let (tag, end) = decode_tag(parameters, offset).map_err(invalid)?;
        if tag.is_opening {
            depth += 1;
            offset = end;
            continue;
        }
        if tag.is_closing {
            depth = depth
                .checked_sub(1)
                .ok_or_else(|| invalid("unbalanced BACnet tags"))?;
            offset = end;
            continue;
        }
        let length = if tag.class == TagClass::Application && tag.number == 1 {
            0
        } else {
            tag.length as usize
        };
        need(parameters, end + length)?;
        let application_object = tag.class == TagClass::Application && tag.number == 12;
        let context_object = tag.class == TagClass::Context
            && depth == 0
            && ((kind == 0 || kind == 3)
                && matches!(service, 8 | 9 | 11 | 12 | 14 | 15 | 16 | 26 | 29)
                && tag.number == 0
                || matches!((kind, service), (0, 1 | 2) | (1, 2 | 3))
                    && matches!(tag.number, 1 | 2)
                || kind == 0 && matches!(service, 5 | 28) && tag.number == 1
                || kind == 1 && service == 7 && tag.number == 2);
        if (application_object || context_object) && length == 4 {
            let object = u32::from_be_bytes(parameters[end..end + 4].try_into().unwrap());
            if object >> 22 == 8 {
                let mapped = (8 << 22) | map.map_device(object & 0x3f_ffff)?;
                parameters[end..end + 4].copy_from_slice(&mapped.to_be_bytes());
            }
        }
        offset = end + length;
    }
    if depth != 0 {
        return Err(invalid("unbalanced BACnet tags"));
    }
    Ok(())
}
