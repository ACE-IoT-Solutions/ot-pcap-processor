#![cfg(feature = "filesystem")]

use ot_pcap_processor::{
    Analyzer,
    anonymize::{AnonymizationMap, AnonymizeOptions, anonymize_capture},
};
use pcap_file::{
    DataLink, Endianness,
    pcap::{PcapHeader, PcapPacket, PcapReader, PcapWriter},
    pcapng::{
        Block, PcapNgBlock, PcapNgReader, PcapNgWriter,
        blocks::{
            enhanced_packet::{EnhancedPacketBlock, EnhancedPacketOption},
            interface_description::{InterfaceDescriptionBlock, InterfaceDescriptionOption},
            section_header::{SectionHeaderBlock, SectionHeaderOption},
            simple_packet::SimplePacketBlock,
        },
    },
};
use std::{
    borrow::Cow,
    collections::BTreeSet,
    io::Cursor,
    net::{IpAddr, Ipv4Addr},
    path::Path,
    time::Duration,
};

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0_u32;
    for pair in bytes.chunks(2) {
        sum += ((pair[0] as u32) << 8) + *pair.get(1).unwrap_or(&0) as u32;
        sum = (sum & 0xffff) + (sum >> 16);
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16)
    }
    !(sum as u16)
}
fn ethernet(kind: u16, payload: &[u8], broadcast: bool) -> Vec<u8> {
    let mut bytes = if broadcast {
        vec![255; 6]
    } else {
        vec![0, 0x11, 0x22, 0x33, 0x44, 0x55]
    };
    bytes.extend_from_slice(&[0, 0x11, 0x22, 0x33, 0x44, 0x66]);
    bytes.extend_from_slice(&kind.to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}
fn udp(source: [u8; 4], destination: [u8; 4], payload: &[u8], broadcast: bool) -> Vec<u8> {
    let mut ip = vec![0; 28];
    let size = 28 + payload.len();
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(size as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&source);
    ip[16..20].copy_from_slice(&destination);
    ip[20..22].copy_from_slice(&47809u16.to_be_bytes());
    ip[22..24].copy_from_slice(&47808u16.to_be_bytes());
    ip[24..26].copy_from_slice(&((payload.len() + 8) as u16).to_be_bytes());
    let sum = checksum(&ip[..20]);
    ip[10..12].copy_from_slice(&sum.to_be_bytes());
    ip.extend_from_slice(payload);
    ethernet(0x0800, &ip, broadcast)
}
fn bvll(function: u8, data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x81, function];
    bytes.extend_from_slice(&((data.len() + 4) as u16).to_be_bytes());
    bytes.extend_from_slice(data);
    bytes
}
fn whois(source: [u8; 4], destination: [u8; 4], broadcast: bool) -> Vec<u8> {
    udp(
        source,
        destination,
        &bvll(if broadcast { 11 } else { 10 }, &[1, 0, 0x10, 8]),
        broadcast,
    )
}
fn pcap(link: DataLink, frames: &[Vec<u8>]) -> Vec<u8> {
    let mut writer = PcapWriter::with_header(
        Vec::new(),
        PcapHeader {
            datalink: link,
            ..Default::default()
        },
    )
    .unwrap();
    for (i, bytes) in frames.iter().enumerate() {
        writer
            .write_packet(&PcapPacket::new(
                Duration::new(i as u64, 123000),
                bytes.len() as u32,
                bytes,
            ))
            .unwrap();
    }
    writer.into_writer()
}
fn packets(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut reader = PcapReader::new(bytes).unwrap();
    let mut packets = vec![];
    while let Some(packet) = reader.next_packet() {
        packets.push(packet.unwrap().data.into_owned());
    }
    packets
}
fn anonymous(
    input: &[u8],
    map: &mut AnonymizationMap,
) -> (Vec<u8>, ot_pcap_processor::anonymize::AnonymizationReport) {
    let mut out = vec![];
    let report = anonymize_capture(
        Cursor::new(input),
        &mut out,
        map,
        &AnonymizeOptions::default(),
    )
    .unwrap();
    (out, report)
}
fn validate_v4(bytes: &[u8]) {
    let ip = &bytes[14..];
    assert_eq!(checksum(&ip[..20]), 0);
    let transport = &ip[20..u16::from_be_bytes([ip[2], ip[3]]) as usize];
    let mut pseudo = ip[12..20].to_vec();
    pseudo.extend_from_slice(&[0, ip[9]]);
    pseudo.extend_from_slice(&(transport.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(transport);
    assert_eq!(checksum(&pseudo), 0, "transport checksum mismatch");
}
#[cfg(feature = "cli")]
fn ip_at(bytes: &[u8], offset: usize) -> IpAddr {
    Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[offset..offset + 4]).unwrap()).into()
}

#[test]
fn broadcast_scan_precedes_assignment_and_saved_map_extends_the_same_network() {
    let input = pcap(
        DataLink::ETHERNET,
        &[
            whois([192, 168, 1, 10], [192, 168, 2, 20], false),
            whois([192, 168, 7, 30], [192, 168, 255, 255], true),
        ],
    );
    let mut map = AnonymizationMap::default();
    let (output, report) = anonymous(&input, &mut map);
    assert_eq!(
        (
            report.frames_read,
            report.frames_written,
            report.frames_skipped
        ),
        (2, 2, 0)
    );
    assert!(map.inferred_subnets.contains("192.168.0.0/16"));
    assert_eq!(map.subnets.len(), 1);
    let first = packets(&output);
    for packet in &first {
        validate_v4(packet);
    }
    assert_eq!(first[0][26..28], first[0][30..32]); // Both hosts share the anonymous /16.
    assert_eq!(first[1][32..34], [255, 255]);
    assert_eq!(first[1][..6], [255; 6]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("map.json");
    map.save(&path).unwrap();
    let old_ips = map.ip_addresses.clone();
    let old_subnets = map.subnets.clone();
    let mut loaded = AnonymizationMap::load(&path).unwrap();
    let second = pcap(
        DataLink::ETHERNET,
        &[
            whois([192, 168, 1, 10], [192, 168, 99, 88], false),
            whois([172, 20, 1, 1], [172, 20, 1, 2], false),
        ],
    );
    let (output, report) = anonymous(&second, &mut loaded);
    assert_eq!(report.frames_written, 2);
    let second = packets(&output);
    assert_eq!(first[0][26..30], second[0][26..30]);
    assert_eq!(first[0][26..28], second[0][30..32]);
    assert_ne!(second[0][26..28], second[1][26..28]);
    for (original, anonymous) in old_ips {
        assert_eq!(loaded.ip_addresses[&original], anonymous);
    }
    for (original, anonymous) in old_subnets {
        assert_eq!(loaded.subnets[&original], anonymous);
    }
    loaded.save(&path).unwrap();
    let mut loaded = AnonymizationMap::load(&path).unwrap();
    assert_eq!(anonymous(&input, &mut loaded).0, output_for(&input, &map));
}
fn output_for(input: &[u8], map: &AnonymizationMap) -> Vec<u8> {
    anonymous(input, &mut map.clone()).0
}

#[test]
fn non_octet_broadcasts_and_explicit_networks_are_respected() {
    for (src, dst, cidr) in [
        ([192, 168, 0, 20], [192, 168, 1, 255], "192.168.0.0/23"),
        ([192, 168, 1, 20], [192, 168, 1, 127], "192.168.1.0/25"),
    ] {
        let input = pcap(DataLink::ETHERNET, &[whois(src, dst, true)]);
        let mut map = AnonymizationMap::default();
        anonymous(&input, &mut map);
        assert!(map.inferred_subnets.contains(cidr));
    }
    let mut map = AnonymizationMap::default();
    map.add_subnet("192.168.0.0/16").unwrap();
    anonymous(
        &pcap(
            DataLink::ETHERNET,
            &[whois([192, 168, 1, 2], [192, 168, 1, 255], true)],
        ),
        &mut map,
    );
    assert!(map.subnets.contains_key("192.168.0.0/16"));
    assert!(map.inferred_subnets.is_empty());
    assert!(map.add_subnet("192.168.1.0/24").is_err());
}

#[test]
fn ip_mapping_preserves_special_addresses_and_has_no_collisions_in_small_pools() {
    let mut map = AnonymizationMap::default();
    map.add_subnet("192.0.2.0/30").unwrap();
    let values: (Vec<_>, Vec<_>) = (0..4)
        .map(|i| {
            let source: IpAddr = Ipv4Addr::new(192, 0, 2, i).into();
            (source, map.map_ip(source).unwrap())
        })
        .unzip();
    assert_eq!(values.1.iter().collect::<BTreeSet<_>>().len(), 4);
    assert_eq!(
        u32::from(match values.1[0] {
            IpAddr::V4(v) => v,
            _ => unreachable!(),
        }) & 3,
        0
    );
    assert_eq!(
        u32::from(match values.1[3] {
            IpAddr::V4(v) => v,
            _ => unreachable!(),
        }) & 3,
        3
    );
    for (source, target) in values.0.iter().zip(values.1) {
        assert_eq!(map.map_ip(*source).unwrap(), target);
    }
    for address in ["0.0.0.0", "255.255.255.255", "224.0.0.1", "::", "ff02::1"] {
        let ip = address.parse().unwrap();
        assert_eq!(map.map_ip(ip).unwrap(), ip);
    }
    for cidr in ["198.51.100.1/32", "2001:db8::1/128"] {
        let mut map = AnonymizationMap::default();
        map.add_subnet(cidr).unwrap();
        let ip = cidr.split('/').next().unwrap().parse().unwrap();
        assert_ne!(map.map_ip(ip).unwrap(), ip);
        map.validate().unwrap();
    }
}

#[test]
fn independent_maps_allocate_random_subnets() {
    let mut targets = BTreeSet::new();
    for _ in 0..4 {
        let mut map = AnonymizationMap::default();
        map.map_ip("192.0.2.1".parse().unwrap()).unwrap();
        targets.insert(map.subnets.values().next().unwrap().clone());
    }
    assert!(targets.len() > 1);
}

#[test]
fn bvll_origin_routed_bip_endpoints_and_network_numbers_match_outer_addresses() {
    let npdu = [
        1, 0x28, 0, 200, 6, 192, 168, 1, 2, 0xba, 0xc0, 0, 100, 6, 192, 168, 1, 3, 0xba, 0xc1, 255,
        0x10, 8,
    ];
    let forwarded = [&[192, 168, 1, 3, 0xba, 0xc1][..], &npdu].concat();
    let frame = udp(
        [192, 168, 1, 1],
        [192, 168, 1, 2],
        &bvll(4, &forwarded),
        false,
    );
    let mut map = AnonymizationMap::default();
    let (output, report) = anonymous(&pcap(DataLink::ETHERNET, &[frame]), &mut map);
    assert_eq!(report.frames_written, 1);
    let frame = &packets(&output)[0];
    validate_v4(frame);
    let payload = &frame[42..];
    assert_eq!(
        &payload[4..8],
        &map.ip_addresses["192.168.1.3"]
            .parse::<Ipv4Addr>()
            .unwrap()
            .octets()
    );
    let npdu = bacnet_npdu::Npdu::decode(&payload[10..]).unwrap();
    let source = npdu.source.unwrap();
    let dest = npdu.destination.unwrap();
    assert_eq!(source.network, map.bacnet_networks[&100]);
    assert_eq!(dest.network, map.bacnet_networks[&200]);
    assert_eq!(&source.mac[..4], &payload[4..8]);
    assert_eq!(&dest.mac[..4], &frame[30..34]);
    assert_eq!(&source.mac[4..], &[0xba, 0xc1]);
}

#[test]
fn arp_mac_and_ip_translations_agree_with_udp_headers() {
    let mut arp = vec![0, 1, 8, 0, 6, 4, 0, 1];
    arp.extend_from_slice(&[0, 0x11, 0x22, 0x33, 0x44, 0x66]);
    arp.extend_from_slice(&[192, 0, 2, 1]);
    arp.extend_from_slice(&[0; 6]);
    arp.extend_from_slice(&[192, 0, 2, 2]);
    let frames = [
        ethernet(0x0806, &arp, true),
        whois([192, 0, 2, 1], [192, 0, 2, 2], false),
    ];
    let mut map = AnonymizationMap::default();
    let (output, _) = anonymous(&pcap(DataLink::ETHERNET, &frames), &mut map);
    let output = packets(&output);
    assert_eq!(&output[0][22..28], &output[1][6..12]);
    assert_eq!(&output[0][28..32], &output[1][26..30]);
    assert_eq!(&output[0][38..42], &output[1][30..34]);
    assert_eq!(&output[0][32..38], &[0; 6]);
    validate_v4(&output[1]);
}

#[test]
fn existing_modbus_tcp_and_bacnet_udp_remain_decodable_with_valid_checksums() {
    let input = include_bytes!("../docs/examples/mixed-traffic.pcap");
    let mut map = AnonymizationMap::default();
    let (output, report) = anonymous(input, &mut map);
    assert_eq!(report.frames_skipped, 0);
    for frame in packets(&output) {
        validate_v4(&frame);
    }
    let mut analyzer = Analyzer::default();
    analyzer.read_capture(output.as_slice()).unwrap();
    assert_eq!(analyzer.malformed_packets, 0);
    assert_eq!(analyzer.modbus_messages, 1);
    assert_eq!(analyzer.bacnet_packets, 1);
}

#[test]
fn ipv6_hosts_share_a_persistent_ula_subnet_and_udp_checksum_is_updated() {
    let mut ip = vec![0; 48];
    ip[0] = 0x60;
    ip[4..6].copy_from_slice(&8u16.to_be_bytes());
    ip[6] = 17;
    ip[7] = 64;
    ip[8..24].copy_from_slice(
        &"2001:db8:abcd::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    ip[24..40].copy_from_slice(
        &"2001:db8:abcd::2"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    ip[40..42].copy_from_slice(&1234u16.to_be_bytes());
    ip[42..44].copy_from_slice(&4321u16.to_be_bytes());
    ip[44..46].copy_from_slice(&8u16.to_be_bytes());
    let mut map = AnonymizationMap::default();
    let (output, _) = anonymous(
        &pcap(DataLink::ETHERNET, &[ethernet(0x86dd, &ip, false)]),
        &mut map,
    );
    let frames = packets(&output);
    let ip = &frames[0][14..];
    assert_eq!(ip[8], 0xfd);
    assert_eq!(ip[8..16], ip[24..32]);
    let mut pseudo = ip[8..40].to_vec();
    pseudo.extend_from_slice(&8u32.to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 17]);
    pseudo.extend_from_slice(&ip[40..]);
    assert_eq!(checksum(&pseudo), 0);
    map.validate().unwrap();
}

#[test]
fn ipv6_neighbor_solicitation_updates_target_multicast_group_mac_and_checksum() {
    let mut ip = vec![0; 72];
    ip[0] = 0x60;
    ip[4..6].copy_from_slice(&32u16.to_be_bytes());
    ip[6] = 58;
    ip[7] = 255;
    ip[8..24].copy_from_slice(
        &"2001:db8:1::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    ip[24..40].copy_from_slice(
        &"ff02::1:ff00:2"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    ip[40] = 135;
    ip[48..64].copy_from_slice(
        &"2001:db8:1::2"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    ip[64..66].copy_from_slice(&[1, 1]);
    ip[66..72].copy_from_slice(&[0, 0x11, 0x22, 0x33, 0x44, 0x66]);
    let mut frame = ethernet(0x86dd, &ip, false);
    frame[..6].copy_from_slice(&[0x33, 0x33, 255, 0, 0, 2]);
    let mut map = AnonymizationMap::default();
    let (output, report) = anonymous(&pcap(DataLink::ETHERNET, &[frame]), &mut map);
    assert_eq!(report.frames_written, 1);
    let frames = packets(&output);
    let frame = &frames[0];
    let ip = &frame[14..];
    assert_eq!(&ip[37..40], &ip[61..64]);
    assert_eq!(&frame[2..6], &ip[36..40]);
    assert_eq!(&frame[6..12], &ip[66..72]);
    let mut pseudo = ip[8..40].to_vec();
    pseudo.extend_from_slice(&32u32.to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 58]);
    pseudo.extend_from_slice(&ip[40..]);
    assert_eq!(checksum(&pseudo), 0);
}

fn mstp(source: u8, dest: u8, data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 2053];
    let len = bacnet_mstp_codec::Frame::new(
        if data.is_empty() {
            bacnet_mstp_codec::FrameType::TOKEN
        } else {
            bacnet_mstp_codec::FrameType::BACNET_DATA_NOT_EXPECTING_REPLY
        },
        dest,
        source,
        data,
    )
    .encode_into(&mut bytes)
    .unwrap();
    bytes.truncate(len);
    bytes
}

#[test]
fn all_master_macs_can_be_added_across_captures_without_collisions_or_crc_failures() {
    let mut map = AnonymizationMap::default();
    let first: Vec<_> = (0..64)
        .map(|source| mstp(source, (source + 1) % 128, &[]))
        .collect();
    let (output, report) = anonymous(&pcap(DataLink::BACNET_MS_TP, &first), &mut map);
    assert_eq!(report.frames_written, 64);
    let old_first = packets(&output)[0].clone();
    let mut map: AnonymizationMap =
        serde_json::from_slice(&serde_json::to_vec(&map).unwrap()).unwrap();
    let mut second: Vec<_> = (64..128)
        .map(|source| mstp(source, (source + 1) % 128, &[]))
        .collect();
    second.push(first[0].clone());
    let (output, report) = anonymous(&pcap(DataLink::BACNET_MS_TP, &second), &mut map);
    assert_eq!(report.frames_written, 65);
    let output = packets(&output);
    assert_eq!(output.last().unwrap(), &old_first);
    let mut masters = BTreeSet::new();
    for value in map.routed_macs.values() {
        let mac = u8::from_str_radix(value, 16).unwrap();
        assert!(mac < 128);
        masters.insert(mac);
    }
    assert_eq!(masters.len(), 128);
    for bytes in output {
        bacnet_mstp_codec::decode_frame(&bytes).unwrap();
    }
    map.validate().unwrap();
}

#[test]
fn optional_device_ids_are_persistent_and_update_announcements_and_property_references() {
    let iam = [
        1, 0, 0x10, 0, 0xc4, 2, 0, 0, 100, 0x22, 5, 0xc4, 0x91, 3, 0x21, 15,
    ];
    let read = [1, 0, 0, 5, 42, 12, 0x0c, 2, 0, 0, 100, 0x19, 85];
    let frames = [mstp(4, 255, &iam), mstp(1, 4, &read)];
    let input = pcap(DataLink::BACNET_MS_TP, &frames);
    let mut map = AnonymizationMap {
        anonymize_device_ids: true,
        ..Default::default()
    };
    let (output, report) = anonymous(&input, &mut map);
    assert_eq!(report.frames_written, 2);
    let instance = map.bacnet_devices[&100];
    assert_ne!(instance, 100);
    let mut analyzer = Analyzer::default();
    analyzer.read_capture(output.as_slice()).unwrap();
    assert!(analyzer.devices.contains_key(&instance));
    let frames = packets(&output);
    let (read, _) = bacnet_mstp_codec::decode_frame(&frames[1]).unwrap();
    assert_eq!(
        u32::from_be_bytes(read.data[7..11].try_into().unwrap()) & 0x3f_ffff,
        instance
    );
    assert_eq!(output_for(&input, &map), output);
}

#[test]
fn native_and_routed_serial_macs_share_assignments_when_network_is_known() {
    let mut map = AnonymizationMap::default();
    let mut output = vec![];
    let options = AnonymizeOptions {
        mstp_network: Some(123),
        ..Default::default()
    };
    anonymize_capture(
        Cursor::new(pcap(DataLink::BACNET_MS_TP, &[mstp(5, 6, &[])])),
        &mut output,
        &mut map,
        &options,
    )
    .unwrap();
    let frames = packets(&output);
    let (native, _) = bacnet_mstp_codec::decode_frame(&frames[0]).unwrap();
    let npdu = [1, 0x28, 0, 123, 1, 6, 0, 123, 1, 5, 255, 0x10, 8];
    let (output, _) = anonymous(
        &pcap(
            DataLink::ETHERNET,
            &[udp([192, 0, 2, 1], [192, 0, 2, 2], &bvll(10, &npdu), false)],
        ),
        &mut map,
    );
    let frames = packets(&output);
    let npdu = bacnet_npdu::Npdu::decode(&frames[0][46..]).unwrap();
    assert_eq!(npdu.source.unwrap().mac, &[native.header.source]);
    assert_eq!(npdu.destination.unwrap().mac, &[native.header.destination]);
    assert_eq!(npdu.source.unwrap().network, map.bacnet_networks[&123]);
}

#[test]
fn default_address_only_mode_preserves_bounded_whois_and_does_not_leak_unmodified_fragments() {
    let mut map = AnonymizationMap::default();
    let whois = mstp(1, 255, &[1, 0, 0x10, 8, 0x09, 10, 0x19, 20]);
    let (_, report) = anonymous(
        &pcap(DataLink::BACNET_MS_TP, std::slice::from_ref(&whois)),
        &mut map,
    );
    assert_eq!(report.frames_written, 1);
    map.anonymize_device_ids = true;
    let (_, report) = anonymous(&pcap(DataLink::BACNET_MS_TP, &[whois]), &mut map);
    assert_eq!(report.frames_skipped, 1);
    let mut fragmented = whois_frame();
    fragmented[20] = 0x20;
    let (_, report) = anonymous(&pcap(DataLink::ETHERNET, &[fragmented]), &mut map);
    assert_eq!(report.frames_written, 0);
    assert_eq!(report.frames_skipped, 1);
}
fn whois_frame() -> Vec<u8> {
    whois([192, 0, 2, 1], [192, 0, 2, 255], true)
}

#[test]
fn pcapng_metadata_is_removed_and_timestamps_and_sections_are_preserved() {
    for endian in [Endianness::Little, Endianness::Big] {
        let section = SectionHeaderBlock {
            endianness: endian,
            options: vec![SectionHeaderOption::Comment(Cow::Borrowed("secret-host"))],
            ..Default::default()
        };
        let mut writer = PcapNgWriter::with_section_header(Vec::new(), section).unwrap();
        let mut interface = InterfaceDescriptionBlock::new(DataLink::ETHERNET, 65535);
        interface.options = vec![
            InterfaceDescriptionOption::IfName(Cow::Borrowed("secret-host")),
            InterfaceDescriptionOption::IfTsResol(9),
            InterfaceDescriptionOption::IfTsOffset(5),
        ];
        writer.write_block(&interface.into_block()).unwrap();
        let frame = whois_frame();
        writer
            .write_block(
                &EnhancedPacketBlock {
                    interface_id: 0,
                    timestamp: Duration::from_nanos(123456789),
                    original_len: frame.len() as u32,
                    data: Cow::Borrowed(&frame),
                    options: vec![EnhancedPacketOption::Comment(Cow::Borrowed("secret-host"))],
                }
                .into_block(),
            )
            .unwrap();
        let mut map = AnonymizationMap::default();
        let (output, report) = anonymous(&writer.into_inner(), &mut map);
        assert_eq!(report.frames_written, 1);
        assert!(!output.windows(11).any(|w| w == b"secret-host"));
        let mut reader = PcapNgReader::new(output.as_slice()).unwrap();
        assert_eq!(reader.section().endianness, endian);
        let mut seen = 0;
        while let Some(block) = reader.next_block() {
            match block.unwrap() {
                Block::InterfaceDescription(interface) => {
                    assert_eq!(interface.options.len(), 2);
                }
                Block::EnhancedPacket(packet) => {
                    seen += 1;
                    assert_eq!(packet.timestamp, Duration::from_nanos(123456789));
                    assert!(packet.options.is_empty());
                    validate_v4(&packet.data);
                }
                _ => {}
            }
        }
        assert_eq!(seen, 1);
    }
    let mut writer = PcapNgWriter::new(Vec::new()).unwrap();
    writer
        .write_block(&InterfaceDescriptionBlock::new(DataLink::BACNET_MS_TP, 65535).into_block())
        .unwrap();
    let frame = mstp(1, 2, &[]);
    writer
        .write_block(
            &SimplePacketBlock {
                original_len: frame.len() as u32,
                data: Cow::Borrowed(&frame),
            }
            .into_block(),
        )
        .unwrap();
    let (output, _) = anonymous(&writer.into_inner(), &mut AnonymizationMap::default());
    let mut reader = PcapNgReader::new(output.as_slice()).unwrap();
    let mut simple = 0;
    while let Some(block) = reader.next_block() {
        if matches!(block.unwrap(), Block::SimplePacket(_)) {
            simple += 1;
        }
    }
    assert_eq!(simple, 1);
}

#[cfg(feature = "cli")]
fn run_cli(input: &Path, output: &Path, map: Option<&Path>, cache: &Path) -> std::process::Output {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_ot-pcap-processor"));
    command
        .arg("anonymize")
        .arg(input)
        .arg("--output")
        .arg(output)
        .env("XDG_CACHE_HOME", cache);
    if let Some(map) = map {
        command.arg("--map").arg(map);
    }
    command.output().unwrap()
}
#[test]
#[cfg(feature = "cli")]
fn cli_cache_and_explicit_map_reuse_across_files_preserve_sources_and_file_permissions() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let a = root.join("a.pcap");
    let b = root.join("b.pcap");
    let original = pcap(
        DataLink::ETHERNET,
        &[whois([192, 168, 1, 1], [192, 168, 255, 255], true)],
    );
    std::fs::write(&a, &original).unwrap();
    std::fs::write(
        &b,
        pcap(
            DataLink::ETHERNET,
            &[whois([192, 168, 1, 1], [192, 168, 5, 5], false)],
        ),
    )
    .unwrap();
    for explicit in [false, true] {
        let cache = root.join(if explicit { "explicit" } else { "cached" });
        let map = cache.join("ot-pcap-processor/anonymization-map.json");
        let first = root.join(format!("first-{explicit}.pcap"));
        let second = root.join(format!("second-{explicit}.pcap"));
        let result = run_cli(&a, &first, explicit.then_some(map.as_path()), &cache);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let before = AnonymizationMap::load(&map).unwrap();
        let result = run_cli(&b, &second, explicit.then_some(map.as_path()), &cache);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let after = AnonymizationMap::load(&map).unwrap();
        assert_eq!(
            before.ip_addresses["192.168.1.1"],
            after.ip_addresses["192.168.1.1"]
        );
        assert_eq!(before.subnets, after.subnets);
        assert_eq!(
            ip_at(&packets(&std::fs::read(&first).unwrap())[0], 26),
            ip_at(&packets(&std::fs::read(&second).unwrap())[0], 26)
        );
        let retry = run_cli(&a, &first, Some(&map), &cache);
        assert!(!retry.status.success());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&map).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
    assert_eq!(std::fs::read(a).unwrap(), original);
}

#[test]
#[cfg(feature = "cli")]
fn invalid_maps_policy_changes_and_concurrent_updates_fail_without_publishing_output() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let input = root.join("in.pcap");
    std::fs::write(&input, pcap(DataLink::ETHERNET, &[whois_frame()])).unwrap();
    let output = root.join("out.pcap");
    let map = root.join("map.json");
    std::fs::write(&map, b"not-json").unwrap();
    assert!(!run_cli(&input, &output, Some(&map), root).status.success());
    assert!(!output.exists());
    AnonymizationMap::default().save(&map).unwrap();
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join("map.json.lock"))
        .unwrap();
    lock.lock().unwrap();
    assert!(!run_cli(&input, &output, Some(&map), root).status.success());
    assert!(!output.exists());
    drop(lock);
    assert!(run_cli(&input, &output, Some(&map), root).status.success());
    let changed = std::process::Command::new(env!("CARGO_BIN_EXE_ot-pcap-processor"))
        .arg("anonymize")
        .arg(&input)
        .arg("-o")
        .arg(root.join("bad.pcap"))
        .arg("--map")
        .arg(&map)
        .arg("--subnet")
        .arg("192.0.0.0/16")
        .output()
        .unwrap();
    assert!(!changed.status.success());
    assert!(!root.join("bad.pcap").exists());
}

#[test]
fn map_validation_rejects_collisions_and_out_of_subnet_addresses() {
    let mut map = AnonymizationMap::default();
    map.map_ip("192.0.2.1".parse().unwrap()).unwrap();
    map.map_ip("192.0.2.2".parse().unwrap()).unwrap();
    let mut bad = map.clone();
    bad.ip_addresses
        .insert("192.0.2.2".into(), bad.ip_addresses["192.0.2.1"].clone());
    assert!(bad.validate().is_err());
    let mut bad = map;
    bad.ip_addresses
        .insert("192.0.2.2".into(), "203.0.113.1".into());
    assert!(bad.validate().is_err());
}

#[test]
#[ignore = "requires the user's local MS/TP capture"]
fn local_mstp_capture_can_be_anonymized_with_all_frames_and_token_rotations_retained() {
    let input =
        std::fs::File::open(Path::new(env!("CARGO_MANIFEST_DIR")).join("LCP-3-1-COM0.pcapng"))
            .unwrap();
    let mut output = vec![];
    let mut map = AnonymizationMap::default();
    let report =
        anonymize_capture(input, &mut output, &mut map, &AnonymizeOptions::default()).unwrap();
    assert_eq!(
        (
            report.frames_read,
            report.frames_written,
            report.frames_skipped
        ),
        (22905, 22905, 0)
    );
    let mut analyzer = Analyzer::default();
    analyzer.read_capture(output.as_slice()).unwrap();
    assert_eq!(analyzer.malformed_packets, 0);
    assert_eq!(analyzer.decoded_packets, 22905);
    let bus = analyzer.mstp_buses.values().next().unwrap();
    assert_eq!(bus.token_passes, 11930);
    assert_eq!(bus.token_rotations, 283);
    assert_eq!(analyzer.devices.len(), 3);
    map.validate().unwrap();
}
