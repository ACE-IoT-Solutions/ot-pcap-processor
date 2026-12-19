use ot_pcap_processor::{
    Analyzer, BacnetAddress, BacnetMessageKind, BvlcDetails, BvlcFunction, BvlcMessage,
    BvlcObservation,
};
use pcap_file::{
    DataLink,
    pcap::{PcapHeader, PcapPacket, PcapWriter},
    pcapng::{
        PcapNgBlock, PcapNgWriter,
        blocks::{
            enhanced_packet::EnhancedPacketBlock, interface_description::InterfaceDescriptionBlock,
        },
    },
};
use std::{
    io::Cursor,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

const NPDU: &[u8] = &[1, 0, 0x10, 8];
const VMAC: &[u8] = &[1, 2, 3];
const TARGET: &[u8] = &[4, 5, 6];
fn original6() -> Vec<u8> {
    [
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 3)
            .octets()
            .to_vec(),
        vec![0xba, 0xc1],
    ]
    .concat()
}
fn wire(kind: u8, function: u8, payload: &[u8]) -> Vec<u8> {
    [
        vec![kind, function],
        ((payload.len() + 4) as u16).to_be_bytes().to_vec(),
        payload.to_vec(),
    ]
    .concat()
}
fn cases4() -> Vec<(u8, &'static str, Vec<u8>)> {
    vec![
        (0, "bvlc_result", vec![0xbe, 0xef]),
        (
            1,
            "write_broadcast_distribution_table",
            vec![192, 0, 2, 1, 0xba, 0xc1, 255, 255, 0, 0],
        ),
        (2, "read_broadcast_distribution_table", vec![]),
        (
            3,
            "read_broadcast_distribution_table_ack",
            vec![192, 0, 2, 2, 0xba, 0xc2, 255, 255, 255, 0],
        ),
        (
            4,
            "forwarded_npdu",
            [vec![192, 0, 2, 3, 0xba, 0xc3], NPDU.to_vec()].concat(),
        ),
        (5, "register_foreign_device", vec![0, 0]),
        (6, "read_foreign_device_table", vec![]),
        (
            7,
            "read_foreign_device_table_ack",
            vec![192, 0, 2, 4, 0xba, 0xc4, 0, 60, 0, 40],
        ),
        (
            8,
            "delete_foreign_device_table_entry",
            vec![192, 0, 2, 5, 0xba, 0xc5],
        ),
        (9, "distribute_broadcast_to_network", NPDU.to_vec()),
        (10, "original_unicast_npdu", NPDU.to_vec()),
        (11, "original_broadcast_npdu", NPDU.to_vec()),
    ]
}
fn cases6() -> Vec<(u8, &'static str, Vec<u8>)> {
    vec![
        (0, "bvlc_result", [VMAC, &[0xbe, 0xef]].concat()),
        (1, "original_unicast_npdu", [VMAC, TARGET, NPDU].concat()),
        (2, "original_broadcast_npdu", [VMAC, NPDU].concat()),
        (3, "address_resolution", [VMAC, TARGET].concat()),
        (
            4,
            "forwarded_address_resolution",
            [VMAC, TARGET, &original6()].concat(),
        ),
        (5, "address_resolution_ack", [VMAC, TARGET].concat()),
        (6, "virtual_address_resolution", VMAC.to_vec()),
        (7, "virtual_address_resolution_ack", [VMAC, TARGET].concat()),
        (8, "forwarded_npdu", [VMAC, &original6(), NPDU].concat()),
        (9, "register_foreign_device", [VMAC, &[0, 120]].concat()),
        (
            10,
            "delete_foreign_device_table_entry",
            [VMAC, &original6()].concat(),
        ),
        (12, "distribute_broadcast_to_network", [VMAC, NPDU].concat()),
    ]
}
fn udp(payload: &[u8], v6: bool, port: u16) -> Vec<u8> {
    let mut header = if v6 {
        let mut h = vec![0; 40];
        h[0] = 0x60;
        h[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        h[6] = 17;
        h[7] = 64;
        h[8..24].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
        h[24..40].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).octets());
        h
    } else {
        let mut h = vec![0; 20];
        h[0] = 0x45;
        h[2..4].copy_from_slice(&((28 + payload.len()) as u16).to_be_bytes());
        h[8] = 64;
        h[9] = 17;
        h[12..20].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        h
    };
    header.extend_from_slice(&port.to_be_bytes());
    header.extend_from_slice(&port.to_be_bytes());
    header.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    header.extend_from_slice(&[0, 0]);
    header.extend_from_slice(payload);
    header
}
fn pcap(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut w = PcapWriter::with_header(
        Vec::new(),
        PcapHeader {
            datalink: DataLink::RAW,
            ..Default::default()
        },
    )
    .unwrap();
    for (i, f) in frames.iter().enumerate() {
        w.write_packet(&PcapPacket::new(
            Duration::new(7 + i as u64, 123_000),
            f.len() as u32,
            f,
        ))
        .unwrap();
    }
    w.into_writer()
}
fn pcapng(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut w = PcapNgWriter::new(Vec::new()).unwrap();
    let mut interface = InterfaceDescriptionBlock::new(DataLink::RAW, 65535);
    interface.options.push(
        pcap_file::pcapng::blocks::interface_description::InterfaceDescriptionOption::IfTsResol(9),
    );
    w.write_block(&interface.into_block()).unwrap();
    for (i, f) in frames.iter().enumerate() {
        w.write_block(
            &EnhancedPacketBlock {
                interface_id: 0,
                timestamp: Duration::new(7 + i as u64, 123_000),
                original_len: f.len() as u32,
                data: f.as_slice().into(),
                options: vec![],
            }
            .into_block(),
        )
        .unwrap();
    }
    w.into_inner()
}
#[test]
fn all_annex_j_and_u_functions_survive_both_capture_containers_without_double_counting() {
    let cases = cases4()
        .into_iter()
        .map(|c| (0x81, c))
        .chain(cases6().into_iter().map(|c| (0x82, c)))
        .collect::<Vec<_>>();
    let frames = cases
        .iter()
        .map(|(kind, (code, _, body))| udp(&wire(*kind, *code, body), *kind == 0x82, 48888))
        .collect::<Vec<_>>();
    for capture in [pcap(&frames), pcapng(&frames)] {
        let mut a = Analyzer::with_ports([48888], [502]);
        let mut seen = 0;
        a.read_capture_observations(Cursor::new(capture), |state, o| {
            let (kind, (code, name, _)) = &cases[seen];
            let envelope = o.bvlc.as_ref().unwrap();
            assert_eq!(envelope.bvlc_type, Some(*kind));
            assert_eq!(envelope.function.as_ref().unwrap().name, *name);
            assert_eq!(envelope.function.as_ref().unwrap().code, *code);
            assert!(matches!(envelope.details, BvlcDetails::Decoded(_)));
            assert!(envelope.npdu_error.is_none());
            assert_eq!(o.packet_index, (seen + 1) as u64);
            assert_eq!(o.timestamp, Some(Duration::new(7 + seen as u64, 123_000)));
            assert_eq!(o.outer_source.port(), 48888);
            assert_eq!(o.outer_destination.port(), 48888);
            if let Some(info) = &envelope.npdu {
                assert_eq!(
                    (info.length, info.header_length, info.payload_length),
                    (4, Some(2), Some(2))
                );
                assert_eq!(o.service.as_ref().unwrap().name, "who_is");
                assert!(o.is_complete_request());
            } else {
                assert_eq!(o.message_kind, BacnetMessageKind::Bvll { function: *code });
                assert!(o.service.is_none());
                assert!(!o.is_complete_request());
            }
            state.acknowledge_events(state.pending_events().len());
            seen += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, 24);
        assert_eq!(a.total_packets, 24);
        assert_eq!(a.decoded_packets, 24);
        assert_eq!(a.bacnet_packets, 24);
        assert_eq!(a.malformed_packets, 0);
        assert_eq!(a.bvlc_stats.values().map(|s| s.packets).sum::<u64>(), 24);
        assert_eq!(
            a.sources
                .values()
                .map(|s| s.messages.get("who_is").copied().unwrap_or(0))
                .sum::<u64>(),
            8
        );
    }
}
#[test]
fn control_fields_keep_addresses_ports_masks_ttls_and_unknown_results() {
    for (kind, cases) in [(0x81, cases4()), (0x82, cases6())] {
        for (code, _, body) in cases {
            let e = BvlcObservation::decode(&wire(kind, code, &body));
            let BvlcDetails::Decoded(message) = e.details else {
                panic!("missing fields")
            };
            match message {
                BvlcMessage::Result { code, name } => {
                    assert_eq!(code, 0xbeef);
                    assert_eq!(name, "unknown_result_48879");
                }
                BvlcMessage::WriteBroadcastDistributionTable { entries } => {
                    assert_eq!(entries[0].address, "192.0.2.1:47809".parse().unwrap());
                    assert_eq!(entries[0].mask, Ipv4Addr::new(255, 255, 0, 0));
                }
                BvlcMessage::ReadBroadcastDistributionTableAck { entries } => {
                    assert_eq!(entries[0].address.port(), 47810)
                }
                BvlcMessage::ReadForeignDeviceTableAck { entries } => {
                    assert_eq!((entries[0].ttl, entries[0].remaining), (60, 40));
                    assert_eq!(entries[0].address.port(), 47812);
                }
                BvlcMessage::RegisterForeignDevice { ttl } => {
                    assert_eq!(ttl, if kind == 0x81 { 0 } else { 120 })
                }
                BvlcMessage::ForwardedAddressResolution {
                    target_vmac,
                    original_address,
                } => {
                    assert_eq!(target_vmac, TARGET);
                    assert_eq!(original_address.to_string(), "[2001:db8::3]:47809");
                }
                BvlcMessage::DeleteForeignDeviceTableEntry { address } => {
                    assert_eq!(address.port(), if kind == 0x81 { 47813 } else { 47809 })
                }
                _ => (),
            }
            if kind == 0x82 {
                assert_eq!(e.source_vmac, Some([1, 2, 3]));
            }
        }
    }
    for code in [1, 3, 7] {
        assert!(matches!(
            BvlcObservation::decode(&wire(0x81, code, &[])).details,
            BvlcDetails::Decoded(_)
        ));
    }
}
#[test]
fn function_spaces_and_all_unknown_codes_are_explicit() {
    for kind in [0x81, 0x82] {
        let cases = if kind == 0x81 { cases4() } else { cases6() };
        for code in 0..=255 {
            let info = BvlcFunction::lookup(kind, code);
            if let Some((_, name, _)) = cases.iter().find(|(c, _, _)| *c == code) {
                assert!(info.defined);
                assert_eq!(info.name, *name);
            } else {
                assert!(!info.defined);
                let e = BvlcObservation::decode(&wire(kind, code, &[1, 2, 3]));
                assert!(matches!(e.details,BvlcDetails::Unsupported {payload} if payload==[1,2,3]));
            }
        }
    }
    assert_ne!(
        BvlcFunction::lookup(0x81, 1).name,
        BvlcFunction::lookup(0x82, 1).name
    );
    let e = BvlcObservation::decode(&wire(0x99, 1, &[8, 9]));
    assert!(matches!(e.details, BvlcDetails::Unsupported { .. }));
}
#[test]
fn corrupt_headers_and_tables_do_not_expose_partial_fields_and_ingestion_continues() {
    let mut bad = wire(0x81, 1, &[0; 11]);
    let mut wrong_length = wire(0x82, 9, &[1, 2, 3, 0, 120]);
    wrong_length[3] += 1;
    for data in [
        vec![],
        vec![0x81],
        vec![0x82, 9, 0],
        wrong_length,
        bad.clone(),
    ] {
        assert!(matches!(
            BvlcObservation::decode(&data).details,
            BvlcDetails::Malformed { .. }
        ));
    }
    bad.extend_from_slice(&[0; 9]);
    bad[3] = 24;
    assert!(
        matches!(BvlcObservation::decode(&bad).details,BvlcDetails::Decoded(BvlcMessage::WriteBroadcastDistributionTable {entries}) if entries.len()==2)
    );
    let frames = [
        udp(&wire(0x81, 7, &[0; 11]), false, 47808),
        udp(&wire(0x81, 2, &[]), false, 47808),
    ];
    let mut a = Analyzer::default();
    let mut kinds = vec![];
    a.read_capture_observations(Cursor::new(pcap(&frames)), |_, o| {
        kinds.push(o.message_kind);
        Ok(())
    })
    .unwrap();
    assert_eq!(
        kinds,
        [
            BacnetMessageKind::MalformedBvll,
            BacnetMessageKind::Bvll { function: 2 }
        ]
    );
    assert_eq!(a.skipped_frames, 1);
    assert_eq!(a.decoded_packets, 1);
    assert_eq!(a.bvlc_stats[&(0x81, 7)].malformed, 1);
}
#[test]
fn valid_envelope_survives_invalid_npdu_and_forwarded_origin_stays_separate() {
    let mut a = Analyzer::default();
    let o = a
        .ingest_frame_at_with_observation(
            DataLink::RAW,
            &udp(
                &wire(0x82, 8, &[VMAC, &original6(), &[0]].concat()),
                true,
                47808,
            ),
            Duration::ZERO,
        )
        .unwrap();
    assert!(matches!(
        o.bvlc.as_ref().unwrap().details,
        BvlcDetails::Decoded(BvlcMessage::ForwardedNpdu { .. })
    ));
    assert!(o.bvlc.as_ref().unwrap().npdu_error.is_some());
    assert!(!o.is_complete_request());
    assert_eq!(a.bvlc_stats[&(0x82, 8)].npdu_errors, 1);
    let o = a
        .ingest_frame_at_with_observation(
            DataLink::RAW,
            &udp(
                &wire(0x82, 8, &[VMAC, &original6(), NPDU].concat()),
                true,
                47808,
            ),
            Duration::ZERO,
        )
        .unwrap();
    assert_eq!(
        o.source,
        BacnetAddress::Station {
            network: None,
            mac: VMAC.to_vec()
        }
    );
    assert_eq!(
        o.outer_source.ip(),
        IpAddr::V6("2001:db8::1".parse().unwrap())
    );
    assert_eq!(o.destination, BacnetAddress::LocalBroadcast);
    let BvlcDetails::Decoded(BvlcMessage::ForwardedNpdu {
        original_address, ..
    }) = o.bvlc.unwrap().details
    else {
        panic!()
    };
    assert_eq!(original_address.to_string(), "[2001:db8::3]:47809");
    let routed = [1, 8, 0, 42, 1, 7, 0x10, 8];
    let o = a
        .ingest_frame_at_with_observation(
            DataLink::RAW,
            &udp(
                &wire(0x82, 8, &[VMAC, &original6(), &routed].concat()),
                true,
                47808,
            ),
            Duration::ZERO,
        )
        .unwrap();
    assert_eq!(
        o.source,
        BacnetAddress::Station {
            network: Some(42),
            mac: vec![7]
        }
    );
    assert_eq!(o.bvlc.unwrap().source_vmac, Some([1, 2, 3]));
}

#[cfg(feature = "anonymize")]
#[test]
fn all_defined_functions_anonymize_without_leaking_embedded_addresses_or_vmacs() {
    use ot_pcap_processor::anonymize::{AnonymizationMap, AnonymizeOptions, anonymize_capture};
    let cases = cases4()
        .into_iter()
        .map(|c| (0x81, c))
        .chain(cases6().into_iter().map(|c| (0x82, c)))
        .collect::<Vec<_>>();
    let frames = cases
        .iter()
        .map(|(kind, (code, _, body))| udp(&wire(*kind, *code, body), *kind == 0x82, 47808))
        .collect::<Vec<_>>();
    let mut map = AnonymizationMap::default();
    let mut output = vec![];
    let report = anonymize_capture(
        Cursor::new(pcap(&frames)),
        &mut output,
        &mut map,
        &AnonymizeOptions::default(),
    )
    .unwrap();
    assert_eq!(report.frames_written, 24);
    assert_eq!(report.frames_skipped, 0);
    let mut analyzer = Analyzer::default();
    let mut seen = 0;
    analyzer
        .read_capture_observations(Cursor::new(output.clone()), |_, o| {
            let (kind, (code, _, body)) = &cases[seen];
            let metadata = o.bvlc.unwrap();
            assert!(matches!(metadata.details, BvlcDetails::Decoded(_)));
            assert_eq!(metadata.function.as_ref().unwrap().code, *code);
            if *kind == 0x82 {
                assert_ne!(metadata.source_vmac, Some([1, 2, 3]));
            }
            match metadata.details {
                BvlcDetails::Decoded(
                    BvlcMessage::ForwardedNpdu {
                        original_address, ..
                    }
                    | BvlcMessage::ForwardedAddressResolution {
                        original_address, ..
                    }
                    | BvlcMessage::DeleteForeignDeviceTableEntry {
                        address: original_address,
                    },
                ) => {
                    assert!(!original_address.ip().to_string().starts_with("2001:db8:"));
                    assert!(!original_address.ip().to_string().starts_with("192.0.2."));
                    assert_eq!(
                        original_address.port(),
                        if *kind == 0x82 {
                            47809
                        } else {
                            u16::from_be_bytes([body[4], body[5]])
                        }
                    );
                }
                BvlcDetails::Decoded(
                    BvlcMessage::WriteBroadcastDistributionTable { entries }
                    | BvlcMessage::ReadBroadcastDistributionTableAck { entries },
                ) => {
                    assert_ne!(entries[0].address.ip().octets()[..3], [192, 0, 2]);
                    assert_eq!(
                        entries[0].mask,
                        Ipv4Addr::new(body[6], body[7], body[8], body[9])
                    );
                }
                BvlcDetails::Decoded(BvlcMessage::ReadForeignDeviceTableAck { entries }) => {
                    assert_ne!(*entries[0].address.ip(), Ipv4Addr::new(192, 0, 2, 4));
                    assert_eq!((entries[0].ttl, entries[0].remaining), (60, 40));
                }
                _ => (),
            }
            seen += 1;
            Ok(())
        })
        .unwrap();
    assert_eq!(seen, 24);
    // A saved/reloaded map produces identical rewrites, including embedded fields.
    let mut restored: AnonymizationMap =
        serde_json::from_str(&serde_json::to_string(&map).unwrap()).unwrap();
    let mut repeat = vec![];
    anonymize_capture(
        Cursor::new(pcap(&frames)),
        &mut repeat,
        &mut restored,
        &AnonymizeOptions::default(),
    )
    .unwrap();
    assert_eq!(repeat, output);
    assert!(map.inferred_subnets.contains("192.0.0.0/16"));
}

#[cfg(feature = "anonymize")]
#[test]
fn unknown_bvlc_payloads_are_skipped_during_anonymization() {
    use ot_pcap_processor::anonymize::{AnonymizationMap, AnonymizeOptions, anonymize_capture};
    let frames = [
        udp(&wire(0x82, 11, &[1, 2, 3, 4, 5]), true, 47808),
        udp(&wire(0x81, 12, &[192, 0, 2, 4]), false, 47808),
    ];
    let mut output = vec![];
    let report = anonymize_capture(
        Cursor::new(pcap(&frames)),
        &mut output,
        &mut AnonymizationMap::default(),
        &AnonymizeOptions::default(),
    )
    .unwrap();
    assert_eq!(report.frames_skipped, 2);
    assert_eq!(report.frames_written, 0);
}

#[cfg(feature = "anonymize")]
#[test]
fn configured_ipv6_network_shares_vmac_mapping_with_routed_references() {
    use ot_pcap_processor::anonymize::{AnonymizationMap, AnonymizeOptions, anonymize_capture};
    // The same VMAC is directly on B/IPv6 and is named in an NPDU source on network 42.
    let routed = [1, 8, 0, 42, 3, 1, 2, 3, 0x10, 8];
    let frames = [
        udp(&wire(0x82, 2, &[VMAC, NPDU].concat()), true, 47808),
        udp(&wire(0x82, 2, &[VMAC, &routed].concat()), true, 47808),
    ];
    let mut output = vec![];
    let options = AnonymizeOptions {
        bip6_network: Some(42),
        ..Default::default()
    };
    anonymize_capture(
        Cursor::new(pcap(&frames)),
        &mut output,
        &mut AnonymizationMap::default(),
        &options,
    )
    .unwrap();
    let mut analyzer = Analyzer::default();
    let mut macs = vec![];
    analyzer
        .read_capture_observations(Cursor::new(output), |_, o| {
            let BacnetAddress::Station { mac, .. } = o.source else {
                panic!()
            };
            macs.push(mac);
            Ok(())
        })
        .unwrap();
    assert_eq!(macs[0], macs[1]);
    assert_ne!(macs[0], VMAC);
}

#[test]
fn management_tables_preserve_every_entry_and_still_count_as_one_packet() {
    let bdt = [192, 0, 2, 1, 0xba, 0xc1, 255, 255, 0, 0];
    let bdt2 = [192, 0, 2, 2, 0xba, 0xc2, 255, 255, 255, 255];
    for code in [1, 3] {
        let body = [&bdt[..], &bdt2, &bdt].concat();
        let meta = BvlcObservation::decode(&wire(0x81, code, &body));
        let entries = match meta.details {
            BvlcDetails::Decoded(
                BvlcMessage::WriteBroadcastDistributionTable { entries }
                | BvlcMessage::ReadBroadcastDistributionTableAck { entries },
            ) => entries,
            _ => panic!(),
        };
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0], entries[2]);
        assert_eq!(entries[1].address.port(), 47810);
        let mut a = Analyzer::default();
        a.ingest_frame_at_with_observation(
            DataLink::RAW,
            &udp(&wire(0x81, code, &body), false, 47808),
            Duration::ZERO,
        )
        .unwrap();
        assert_eq!(a.decoded_packets, 1);
        assert_eq!(a.bvlc_stats[&(0x81, code)].packets, 1);
    }
    let fdt = [192, 0, 2, 1, 0xba, 0xc1, 0, 60, 0, 35];
    let fdt2 = [192, 0, 2, 2, 0xba, 0xc2, 0, 0, 0, 0];
    let meta = BvlcObservation::decode(&wire(0x81, 7, &[&fdt[..], &fdt2, &fdt].concat()));
    let BvlcDetails::Decoded(BvlcMessage::ReadForeignDeviceTableAck { entries }) = meta.details
    else {
        panic!()
    };
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0], entries[2]);
    assert_eq!((entries[1].ttl, entries[1].remaining), (0, 0));
}

#[cfg(feature = "anonymize")]
#[test]
fn rewritten_bvlc_udp_checksums_cover_all_changed_control_fields() {
    fn sum(bytes: &[u8]) -> u16 {
        let mut sum = 0u32;
        for pair in bytes.chunks(2) {
            sum += u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]) as u32;
        }
        while sum >> 16 != 0 {
            sum = (sum & 65535) + (sum >> 16);
        }
        !(sum as u16)
    }
    use ot_pcap_processor::anonymize::{AnonymizationMap, AnonymizeOptions, anonymize_capture};
    let frames = cases4()
        .into_iter()
        .map(|(code, _, body)| udp(&wire(0x81, code, &body), false, 47808))
        .chain(
            cases6()
                .into_iter()
                .map(|(code, _, body)| udp(&wire(0x82, code, &body), true, 47808)),
        )
        .collect::<Vec<_>>();
    let mut output = vec![];
    anonymize_capture(
        Cursor::new(pcap(&frames)),
        &mut output,
        &mut AnonymizationMap::default(),
        &AnonymizeOptions::default(),
    )
    .unwrap();
    let mut reader = pcap_file::pcap::PcapReader::new(Cursor::new(output)).unwrap();
    let mut count = 0;
    while let Some(packet) = reader.next_packet() {
        let packet = packet.unwrap();
        let bytes = packet.data;
        let pseudo = if bytes[0] >> 4 == 4 {
            assert_eq!(sum(&bytes[..20]), 0);
            [
                bytes[12..20].to_vec(),
                vec![0, 17],
                ((bytes.len() - 20) as u16).to_be_bytes().to_vec(),
                bytes[20..].to_vec(),
            ]
            .concat()
        } else {
            assert_ne!(&bytes[46..48], &[0, 0]);
            [
                bytes[8..40].to_vec(),
                ((bytes.len() - 40) as u32).to_be_bytes().to_vec(),
                vec![0, 0, 0, 17],
                bytes[40..].to_vec(),
            ]
            .concat()
        };
        assert_eq!(sum(&pseudo), 0);
        count += 1;
    }
    assert_eq!(count, 24);
}

#[cfg(feature = "anonymize")]
#[test]
fn device_derived_ipv6_vmac_tracks_optional_device_id_rewriting() {
    use ot_pcap_processor::anonymize::{AnonymizationMap, AnonymizeOptions, anonymize_capture};
    let iam = [
        1, 0, 0x10, 0, 0xc4, 2, 0, 0, 7, 0x22, 1, 0xe0, 0x91, 3, 0x21, 7,
    ];
    let frame = udp(
        &wire(0x82, 2, &[&[0, 0, 7][..], &iam].concat()),
        true,
        47808,
    );
    let mut map = AnonymizationMap {
        anonymize_device_ids: true,
        ..Default::default()
    };
    let mut output = vec![];
    anonymize_capture(
        Cursor::new(pcap(&[frame])),
        &mut output,
        &mut map,
        &AnonymizeOptions::default(),
    )
    .unwrap();
    let mut a = Analyzer::default();
    let mut vmac = None;
    a.read_capture_observations(Cursor::new(output), |_, o| {
        vmac = o.bvlc.unwrap().source_vmac;
        Ok(())
    })
    .unwrap();
    let vmac = vmac.unwrap();
    let instance = u32::from_be_bytes([0, vmac[0], vmac[1], vmac[2]]);
    assert_ne!(instance, 7);
    assert!(a.devices.contains_key(&instance));
    assert_eq!(map.bacnet_devices[&7], instance);
}

#[test]
fn context_preserves_capture_section_interface_and_link_type() {
    let frame = udp(&wire(0x81, 2, &[]), false, 47808);
    let mut first = PcapNgWriter::new(Vec::new()).unwrap();
    for link in [DataLink::ETHERNET, DataLink::RAW] {
        first
            .write_block(&InterfaceDescriptionBlock::new(link, 65535).into_block())
            .unwrap();
    }
    first
        .write_block(
            &EnhancedPacketBlock {
                interface_id: 1,
                timestamp: Duration::from_secs(1),
                original_len: frame.len() as u32,
                data: frame.as_slice().into(),
                options: vec![],
            }
            .into_block(),
        )
        .unwrap();
    let input = [first.into_inner(), pcapng(std::slice::from_ref(&frame))].concat();
    let mut analyzer = Analyzer::default();
    let mut contexts = vec![];
    analyzer
        .read_capture_observations(input.as_slice(), |_, o| {
            contexts.push(o.context);
            Ok(())
        })
        .unwrap();
    analyzer
        .read_capture_observations(pcap(std::slice::from_ref(&frame)).as_slice(), |_, o| {
            contexts.push(o.context);
            Ok(())
        })
        .unwrap();
    let direct = analyzer
        .ingest_frame_at_with_observation(DataLink::RAW, &frame, Duration::ZERO)
        .unwrap();
    contexts.push(direct.context);
    assert_eq!(
        contexts
            .iter()
            .map(|c| (c.capture, c.section, c.interface, c.link_type))
            .collect::<Vec<_>>(),
        vec![
            (1, 0, 1, 101),
            (1, 1, 0, 101),
            (2, 0, 0, 101),
            (0, 0, 0, 101)
        ]
    );
}

#[cfg(feature = "anonymize")]
#[test]
fn bdt_masks_keep_non_octet_prefixes_and_ignore_non_subnet_masks() {
    use ot_pcap_processor::anonymize::{AnonymizationMap, AnonymizeOptions, anonymize_capture};
    let rows = [
        [192, 0, 2, 130, 0xba, 0xc0, 255, 255, 255, 128],
        [198, 51, 100, 2, 0xba, 0xc0, 255, 0, 255, 0],
        [203, 0, 113, 2, 0xba, 0xc0, 255, 255, 255, 255],
        [172, 16, 0, 2, 0xba, 0xc0, 240, 0, 0, 0],
    ]
    .concat();
    let frame = udp(&wire(0x81, 3, &rows), false, 47808);
    let mut map = AnonymizationMap::default();
    anonymize_capture(
        Cursor::new(pcap(&[frame])),
        Vec::new(),
        &mut map,
        &AnonymizeOptions::default(),
    )
    .unwrap();
    assert_eq!(
        map.inferred_subnets.iter().cloned().collect::<Vec<_>>(),
        vec!["192.0.2.128/25"]
    );
    assert!(map.subnets["192.0.2.128/25"].ends_with("/25"));
}
