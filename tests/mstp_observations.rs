use std::{borrow::Cow, io, time::Duration};

use bacnet_mstp_codec::{Frame, FrameType, crc::crc8};
use ot_pcap_processor::{
    Analyzer, BacnetAddress, BacnetMessageKind, BacnetRequestDetails, CaptureObservation,
    MstpBusId, MstpDecodeError, MstpFrameError, MstpFrameType, MstpObservation,
};
use pcap_file::{
    DataLink,
    pcap::{PcapHeader, PcapPacket, PcapWriter},
    pcapng::{
        PcapNgBlock, PcapNgWriter,
        blocks::{
            enhanced_packet::EnhancedPacketBlock, interface_description::InterfaceDescriptionBlock,
            simple_packet::SimplePacketBlock,
        },
    },
};

fn wire(kind: u8, source: u8, destination: u8, data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 2053];
    let length = Frame::new(FrameType::from_raw(kind), destination, source, data)
        .encode_into(&mut bytes)
        .unwrap();
    bytes.truncate(length);
    bytes
}

fn token(source: u8, destination: u8) -> Vec<u8> {
    wire(0, source, destination, &[])
}

fn ingest(analyzer: &mut Analyzer, frame: &[u8], seconds: u64) -> CaptureObservation {
    analyzer
        .ingest_frame_at_with_link_observation(
            DataLink::BACNET_MS_TP,
            frame,
            Duration::from_secs(seconds),
        )
        .unwrap()
}

fn mstp(observation: CaptureObservation) -> MstpObservation {
    let CaptureObservation::Mstp(frame) = observation else {
        panic!("expected a validated MS/TP frame: {observation:?}")
    };
    frame
}

fn pcap(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut writer = PcapWriter::with_header(
        Vec::new(),
        PcapHeader {
            datalink: DataLink::BACNET_MS_TP,
            ..Default::default()
        },
    )
    .unwrap();
    for (index, frame) in frames.iter().enumerate() {
        writer
            .write_packet(&PcapPacket::new(
                Duration::from_secs(index as u64),
                frame.len() as u32,
                frame,
            ))
            .unwrap();
    }
    writer.into_writer()
}

fn enhanced(interface_id: u32, seconds: u64, frame: &[u8]) -> pcap_file::pcapng::Block<'_> {
    EnhancedPacketBlock {
        interface_id,
        timestamp: Duration::from_nanos(seconds * 1_000_000),
        original_len: frame.len() as u32,
        data: Cow::Borrowed(frame),
        options: vec![],
    }
    .into_block()
}

fn pcapng(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut writer = PcapNgWriter::new(Vec::new()).unwrap();
    writer
        .write_block(&InterfaceDescriptionBlock::new(DataLink::BACNET_MS_TP, 65535).into_block())
        .unwrap();
    for (index, frame) in frames.iter().enumerate() {
        writer
            .write_block(&enhanced(0, index as u64, frame))
            .unwrap();
    }
    writer.into_inner()
}

#[test]
fn known_token_wire_frame_is_not_an_application_request() {
    let mut analyzer = Analyzer::default();
    // Independently captured MS/TP Token: source 46, destination 47, valid CRC 0xBB.
    let frame = mstp(ingest(
        &mut analyzer,
        &[0x55, 0xff, 0, 47, 46, 0, 0, 0xbb],
        7,
    ));
    assert_eq!(frame.frame_type, MstpFrameType::Token);
    assert_eq!((frame.source, frame.destination), (46, 47));
    assert_eq!(frame.timestamp, Some(Duration::from_secs(7)));
    assert_eq!(frame.packet_index, 1);
    assert_eq!(frame.bus, MstpBusId::default());
    assert!(frame.bacnet.is_none());
    assert!(frame.token_rotation.is_none());
    assert_eq!(analyzer.bacnet_packets, 0);
    assert_eq!(analyzer.decoded_packets, 1);
    let stats = &analyzer.mstp_buses[&MstpBusId::default()];
    assert_eq!(stats.token_passes, 1);
    assert_eq!(stats.stations[&46].tokens_sent, 1);
    assert_eq!(stats.stations[&47].tokens_received, 1);
}

#[test]
fn controls_reserved_and_proprietary_frames_preserve_type_and_data() {
    let mut analyzer = Analyzer::default();
    for (code, kind, data) in [
        (1, MstpFrameType::PollForMaster, vec![]),
        (2, MstpFrameType::ReplyToPollForMaster, vec![]),
        (3, MstpFrameType::TestRequest, vec![1, 2, 3]),
        (4, MstpFrameType::TestResponse, vec![1, 2, 3]),
        (7, MstpFrameType::ReplyPostponed, vec![]),
        (9, MstpFrameType::Reserved(9), vec![0x10, 8]),
        (128, MstpFrameType::Proprietary(128), vec![0x12, 0x34, 1, 2]),
    ] {
        let frame = mstp(ingest(&mut analyzer, &wire(code, 1, 2, &data), 1));
        assert_eq!(frame.frame_type, kind);
        assert_eq!(kind.to_raw(), code);
        assert_eq!(frame.data, data);
        assert_eq!(frame.vendor_id, (code == 128).then_some(0x1234));
        assert!(frame.bacnet.is_none());
        assert!(frame.npdu_error.is_none());
    }
    assert_eq!(analyzer.decoded_packets, 7);
    assert_eq!(analyzer.bacnet_packets, 0);
}

#[test]
fn data_frames_share_request_reference_decoding_and_preserve_router_macs() {
    let mut analyzer = Analyzer::default();
    let mut npdu = vec![1, 0x28, 4, 76, 6, 127, 0, 0, 1, 0xb4, 0xc2, 0, 7, 1, 4, 255];
    // ReadProperty, invoke 42, analog-input 3001, present-value.
    npdu.extend_from_slice(&[0, 1, 42, 12, 0x0c, 0, 0, 0x0b, 0xb9, 0x19, 85]);
    let frame = mstp(ingest(&mut analyzer, &wire(5, 58, 0, &npdu), 9));
    let payload = frame.bacnet.unwrap();
    assert!(payload.bvlc.is_none());
    assert_eq!(payload.context.capture, frame.bus.capture);
    assert_eq!(payload.context.section, frame.bus.section);
    assert_eq!(payload.context.interface, frame.bus.interface);
    assert_eq!(payload.context.link_type, u32::from(DataLink::BACNET_MS_TP));
    assert_eq!(payload.message_kind, BacnetMessageKind::ConfirmedRequest);
    assert_eq!(payload.service.as_ref().unwrap().choice, 12);
    assert_eq!(payload.invoke_id, Some(42));
    assert!(payload.is_complete_request());
    assert_eq!((payload.outer_source, payload.outer_destination), (58, 0));
    assert_eq!(
        payload.source,
        BacnetAddress::Station {
            network: Some(7),
            mac: vec![4]
        }
    );
    assert_eq!(
        payload.destination,
        BacnetAddress::Station {
            network: Some(1100),
            mac: vec![127, 0, 0, 1, 0xb4, 0xc2]
        }
    );
    let BacnetRequestDetails::Decoded(objects) = payload.request_details else {
        panic!("missing property reference")
    };
    assert_eq!((objects[0].object_type, objects[0].instance), (0, 3001));
    assert_eq!(objects[0].properties[0].property_identifier, 85);
    assert_eq!(payload.timestamp, frame.timestamp);
    assert_eq!(payload.packet_index, frame.packet_index);
    assert_eq!(analyzer.bacnet_packets, 1);
    assert_eq!(analyzer.decoded_packets, 1);
}

#[test]
fn local_broadcast_discovers_iam_without_inventing_ip_endpoints() {
    let mut analyzer = Analyzer::default();
    let npdu = [
        1, 0, 0x10, 0, 0xc4, 2, 0, 0, 100, 0x22, 5, 0xc4, 0x91, 3, 0x21, 15,
    ];
    let frame = mstp(ingest(&mut analyzer, &wire(6, 4, 255, &npdu), 10));
    let payload = frame.bacnet.unwrap();
    assert_eq!(
        payload.source,
        BacnetAddress::Station {
            network: None,
            mac: vec![4]
        }
    );
    assert_eq!(payload.destination, BacnetAddress::LocalBroadcast);
    assert_eq!((payload.outer_source, payload.outer_destination), (4, 255));
    assert_eq!(analyzer.devices[&100].address, "mstp@0.0.0:4");
    assert_eq!(analyzer.devices[&100].vendor_id, 15);
    assert!(analyzer.edges.contains_key(&(
        "bacnet".into(),
        "mstp@0.0.0:4".into(),
        "broadcast@mstp@0.0.0".into()
    )));
    assert!(analyzer.corona_turtle().contains("net:BacnetDevice"));
    assert!(
        !analyzer.mstp_buses[&MstpBusId::default()]
            .stations
            .contains_key(&255)
    );
}

#[test]
fn extended_frames_are_cobs_decoded_and_crc32_checked() {
    for code in [32, 33] {
        let mut analyzer = Analyzer::default();
        let mut npdu = vec![1, 0, 0x10, 200];
        npdu.extend_from_slice(&[0; 600]);
        let bytes = wire(code, 1, 2, &npdu);
        let frame = mstp(ingest(&mut analyzer, &bytes, 1));
        assert_eq!(frame.frame_type.to_raw(), code);
        assert_eq!(frame.data, npdu);
        assert!(frame.bacnet.unwrap().is_complete_request());
        let mut corrupt = bytes;
        let end = corrupt.len() - 2;
        corrupt[end] ^= 1;
        let CaptureObservation::InvalidMstp(error) = ingest(&mut analyzer, &corrupt, 2) else {
            panic!("bad extended CRC accepted")
        };
        assert!(matches!(
            error.error,
            MstpDecodeError::Frame(MstpFrameError::DataCrcMismatch { .. })
        ));
        assert_eq!(analyzer.malformed_packets, 1);
    }
}

#[test]
fn crc_length_and_semantic_failures_are_visible_and_break_token_chains() {
    let mut bad_header = token(1, 2);
    bad_header[7] ^= 1;
    let mut bad_data = wire(6, 1, 2, &[1, 0, 0x10, 8]);
    let end = bad_data.len() - 1;
    bad_data[end] ^= 1;
    let mut control_with_data = wire(6, 1, 2, &[1]);
    control_with_data[2] = 0;
    control_with_data[7] = crc8(&control_with_data[2..7]);
    let mut trailing = token(1, 2);
    trailing.extend_from_slice(&[0, 0]);
    let mut missing_vendor = wire(6, 1, 2, &[1]);
    missing_vendor[2] = 128;
    missing_vendor[7] = crc8(&missing_vendor[2..7]);
    for invalid in [
        vec![0x55],
        bad_header,
        bad_data,
        control_with_data,
        trailing,
        token(1, 255),
        token(1, 1),
        token(128, 1),
        missing_vendor,
    ] {
        let mut analyzer = Analyzer::default();
        ingest(&mut analyzer, &token(1, 2), 0);
        let CaptureObservation::InvalidMstp(error) = ingest(&mut analyzer, &invalid, 1) else {
            panic!("accepted bad frame")
        };
        assert_eq!(error.packet_index, 2);
        ingest(&mut analyzer, &token(2, 1), 2);
        let stats = &analyzer.mstp_buses[&MstpBusId::default()];
        assert_eq!(stats.invalid_frames, 1);
        assert_eq!(stats.token_rotations, 0);
        assert_eq!(stats.token_discontinuities, 1);
        assert_eq!(analyzer.malformed_packets, 1);
        assert_eq!(analyzer.decoded_packets, 2);
    }
}

#[test]
fn unsupported_cobs_types_are_distinct_from_malformed_frames() {
    let mut analyzer = Analyzer::default();
    let mut unsupported = vec![0x55, 0xff, 34, 2, 1, 0, 5, 0];
    unsupported[7] = crc8(&unsupported[2..7]);
    let CaptureObservation::InvalidMstp(error) = ingest(&mut analyzer, &unsupported, 1) else {
        panic!("unsupported frame accepted")
    };
    assert!(matches!(
        error.error,
        MstpDecodeError::Frame(MstpFrameError::UnsupportedCobsFrame { raw_type: 34 })
    ));
    let stats = &analyzer.mstp_buses[&MstpBusId::default()];
    assert_eq!(stats.unsupported_frames, 1);
    assert_eq!(stats.invalid_frames, 0);
    assert_eq!(analyzer.malformed_packets, 0);
}

#[test]
fn optional_ff_padding_is_accepted_but_not_a_second_frame() {
    let mut analyzer = Analyzer::default();
    let mut padded = token(1, 2);
    padded.push(0xff);
    assert_eq!(mstp(ingest(&mut analyzer, &padded, 0)).source, 1);
    let two_frames = [token(1, 2), token(2, 1)].concat();
    let CaptureObservation::InvalidMstp(error) = ingest(&mut analyzer, &two_frames, 1) else {
        panic!("multiple frames silently accepted")
    };
    assert!(matches!(error.error, MstpDecodeError::TrailingBytes { .. }));
}

#[test]
fn complete_rotation_ignores_interleaved_data_and_polls() {
    let mut analyzer = Analyzer::default();
    ingest(&mut analyzer, &token(1, 2), 0);
    ingest(&mut analyzer, &wire(6, 2, 255, &[1, 0, 0x10, 8]), 1);
    ingest(&mut analyzer, &token(2, 3), 2);
    ingest(&mut analyzer, &wire(1, 3, 4, &[]), 3);
    let rotation = mstp(ingest(&mut analyzer, &token(3, 1), 4))
        .token_rotation
        .unwrap();
    assert_eq!(rotation.anchor, 1);
    assert_eq!(rotation.token_passes, 3);
    assert_eq!(
        (rotation.first_packet_index, rotation.last_packet_index),
        (1, 5)
    );
    assert_eq!(rotation.elapsed, Some(Duration::from_secs(4)));
    let stats = &analyzer.mstp_buses[&MstpBusId::default()];
    assert_eq!(stats.token_rotations, 1);
    assert_eq!(stats.token_passes, 3);
    assert_eq!(stats.min_rotation_time, rotation.elapsed);
    assert_eq!(stats.max_rotation_time, rotation.elapsed);
    assert_eq!(analyzer.bacnet_packets, 1);
    assert_eq!(analyzer.decoded_packets, 5);
}

#[test]
fn repeated_tokens_and_chain_discontinuities_remain_visible() {
    let mut analyzer = Analyzer::default();
    let mut rotations = Vec::new();
    for (i, (source, destination)) in [(1, 2), (1, 2), (2, 3), (3, 1), (8, 9), (9, 8)]
        .into_iter()
        .enumerate()
    {
        let frame = mstp(ingest(&mut analyzer, &token(source, destination), i as u64));
        if let Some(rotation) = frame.token_rotation {
            rotations.push(rotation);
        }
    }
    assert_eq!(rotations.len(), 2);
    assert_eq!(rotations[0].first_packet_index, 2);
    assert_eq!(rotations[1].anchor, 8);
    let stats = &analyzer.mstp_buses[&MstpBusId::default()];
    assert_eq!(stats.token_passes, 6);
    assert_eq!(stats.repeated_token_passes, 1);
    assert_eq!(stats.token_discontinuities, 2);
}

#[test]
fn untimestamped_and_decreasing_times_do_not_produce_rotation_durations() {
    let frames = [token(1, 2), token(2, 1)];
    let mut writer = PcapNgWriter::new(Vec::new()).unwrap();
    writer
        .write_block(&InterfaceDescriptionBlock::new(DataLink::BACNET_MS_TP, 65535).into_block())
        .unwrap();
    for frame in &frames {
        writer
            .write_block(
                &SimplePacketBlock {
                    original_len: frame.len() as u32,
                    data: Cow::Borrowed(frame),
                }
                .into_block(),
            )
            .unwrap();
    }
    let mut analyzer = Analyzer::default();
    let mut seen = 0;
    analyzer
        .read_capture_link_observations(writer.into_inner().as_slice(), |_, event| {
            let frame = mstp(event);
            assert_eq!(frame.timestamp, None);
            if let Some(rotation) = frame.token_rotation {
                assert_eq!(rotation.elapsed, None);
            }
            seen += 1;
            Ok(())
        })
        .unwrap();
    assert_eq!(seen, 2);
    assert_eq!(
        analyzer.mstp_buses.values().next().unwrap().token_rotations,
        1
    );
    let mut analyzer = Analyzer::default();
    ingest(&mut analyzer, &frames[0], 5);
    let rotation = mstp(ingest(&mut analyzer, &frames[1], 4))
        .token_rotation
        .unwrap();
    assert_eq!(rotation.elapsed, None);
    assert_eq!(
        analyzer.mstp_buses[&MstpBusId::default()].min_rotation_time,
        None
    );
}

#[test]
fn interfaces_sections_and_independent_reads_cannot_form_a_cross_bus_rotation() {
    let mut writer = PcapNgWriter::new(Vec::new()).unwrap();
    for _ in 0..2 {
        writer
            .write_block(
                &InterfaceDescriptionBlock::new(DataLink::BACNET_MS_TP, 65535).into_block(),
            )
            .unwrap();
    }
    writer.write_block(&enhanced(0, 0, &token(1, 2))).unwrap();
    writer.write_block(&enhanced(1, 1, &token(2, 1))).unwrap();
    writer.write_block(&enhanced(0, 2, &token(2, 1))).unwrap();
    writer.write_block(&enhanced(1, 3, &token(1, 2))).unwrap();
    let mut analyzer = Analyzer::default();
    analyzer
        .read_capture(writer.into_inner().as_slice())
        .unwrap();
    assert_eq!(analyzer.mstp_buses.len(), 2);
    assert!(analyzer.mstp_buses.values().all(|s| s.token_rotations == 1));
    let sections = [pcapng(&[token(1, 2)]), pcapng(&[token(2, 1)])].concat();
    let mut analyzer = Analyzer::default();
    analyzer.read_capture(sections.as_slice()).unwrap();
    assert_eq!(analyzer.mstp_buses.len(), 2);
    assert!(analyzer.mstp_buses.values().all(|s| s.token_rotations == 0));
    analyzer
        .read_capture(pcap(&[token(1, 2)]).as_slice())
        .unwrap();
    analyzer
        .read_capture(pcap(&[token(2, 1)]).as_slice())
        .unwrap();
    assert_eq!(analyzer.mstp_buses.len(), 4);
    assert!(analyzer.mstp_buses.values().all(|s| s.token_rotations == 0));
    assert!(analyzer.topology_nodes.contains_key("mstp/mstp@1.0.0:1"));
    assert!(analyzer.topology_nodes.contains_key("mstp/mstp@1.1.0:1"));
}

#[test]
fn malformed_npdu_is_distinct_from_a_bad_link_frame() {
    let mut analyzer = Analyzer::default();
    let frame = mstp(ingest(&mut analyzer, &wire(5, 1, 2, &[0xff]), 1));
    assert!(frame.bacnet.is_none());
    assert!(frame.npdu_error.is_some());
    assert_eq!(analyzer.malformed_packets, 1);
    let stats = &analyzer.mstp_buses[&MstpBusId::default()];
    assert_eq!(stats.frames, 1);
    assert_eq!(stats.data_frames, 1);
    assert_eq!(stats.invalid_frames, 0);
}

#[test]
fn streaming_counters_timestamps_callback_errors_and_legacy_callback_compatibility() {
    let frames = [token(1, 2), wire(6, 2, 255, &[1, 0, 0x10, 8]), token(2, 1)];
    for capture in [pcap(&frames), pcapng(&frames)] {
        let mut analyzer = Analyzer::default();
        let mut seen = 0;
        analyzer
            .read_capture_link_observations(capture.as_slice(), |state, event| {
                let frame = mstp(event);
                assert_eq!(frame.packet_index, seen + 1);
                assert_eq!(frame.timestamp, Some(Duration::from_secs(seen)));
                assert_eq!(state.total_packets, frame.packet_index);
                assert_eq!(state.mstp_buses[&frame.bus].frames, frame.packet_index);
                state.acknowledge_events(state.pending_events().len());
                seen += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(seen, 3);
        assert!(analyzer.pending_events().is_empty());
        let mut analyzer = Analyzer::default();
        let error = analyzer
            .read_capture_link_observations(capture.as_slice(), |_, _| {
                Err(io::Error::other("stop"))
            })
            .unwrap_err();
        assert_eq!(error.to_string(), "stop");
        assert_eq!(analyzer.total_packets, 1);
        let mut analyzer = Analyzer::default();
        analyzer
            .read_capture_observations(capture.as_slice(), |_, _| {
                panic!("serial frame passed to a legacy IP callback")
            })
            .unwrap();
        assert_eq!(analyzer.total_packets, 3);
        assert_eq!(analyzer.bacnet_packets, 1);
    }
}

#[cfg(unix)]
#[test]
fn serial_observations_arrive_before_eof() {
    use std::{io::Write, os::unix::net::UnixStream, sync::mpsc};
    for capture in [pcap(&[token(1, 2)]), pcapng(&[token(1, 2)])] {
        let (mut producer, consumer) = UnixStream::pair().unwrap();
        consumer
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let (seen_tx, seen_rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            producer.write_all(&capture).unwrap();
            seen_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        });
        Analyzer::default()
            .read_capture_link_observations(consumer, |_, _| {
                seen_tx.send(()).unwrap();
                Ok(())
            })
            .unwrap();
        thread.join().unwrap();
    }
}

#[test]
#[ignore = "requires the user's local LCP-3-1-COM0.pcapng capture"]
fn local_capture_matches_wireshark_frame_counts() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("LCP-3-1-COM0.pcapng");
    let mut analyzer = Analyzer::default();
    let mut seen = 0;
    let mut requests = 0;
    analyzer
        .read_capture_link_observations(
            std::io::BufReader::new(std::fs::File::open(path).unwrap()),
            |state, event| {
                let frame = mstp(event);
                if let Some(payload) = frame.bacnet {
                    requests += u64::from(payload.is_complete_request());
                }
                state.acknowledge_events(state.pending_events().len());
                seen += 1;
                Ok(())
            },
        )
        .unwrap();
    let stats = analyzer.mstp_buses.values().next().unwrap();
    assert_eq!(seen, 22905);
    assert_eq!(analyzer.decoded_packets, 22905);
    assert_eq!(analyzer.malformed_packets, 0);
    assert_eq!(stats.invalid_frames, 0);
    assert_eq!(stats.unsupported_frames, 0);
    assert_eq!(stats.token_passes, 11930);
    assert_eq!(stats.data_frames, 7886);
    for (code, count) in [
        (0, 11930),
        (1, 249),
        (2, 2),
        (5, 3818),
        (6, 4068),
        (7, 2838),
    ] {
        assert_eq!(stats.frame_types[&MstpFrameType::from_raw(code)], count);
    }
    // Independently counted with tshark's bacapp.type field.
    assert_eq!(requests, 2870 + 860 + 88 + 43 + 318);
    assert_eq!(analyzer.devices.len(), 3);
}

#[test]
fn serial_who_is_uses_the_shared_instance_range_decoder() {
    let mut analyzer = Analyzer::default();
    let observation = mstp(ingest(
        &mut analyzer,
        &wire(6, 1, 255, &[1, 0, 0x10, 8, 0x09, 10, 0x19, 20]),
        1,
    ));
    assert_eq!(
        observation.bacnet.unwrap().who_is_range,
        Some(ot_pcap_processor::BacnetWhoIsRange::Bounded {
            low_limit: 10,
            high_limit: 20
        })
    );
}

#[test]
fn serial_service_names_match_observations_and_aggregate_counters() {
    for (apdu, service_name, counter_name) in [
        (
            vec![0, 5, 42, 6],
            "atomic_read_file",
            "atomic_read_file_request",
        ),
        (
            vec![0x20, 42, 6],
            "atomic_read_file",
            "atomic_read_file_response",
        ),
        (
            vec![0x10, 2],
            "unconfirmed_cov_notification",
            "unconfirmed_cov_notification",
        ),
        (vec![0, 5, 42, 34], "auth_request", "auth_request_request"),
    ] {
        let mut analyzer = Analyzer::default();
        let npdu = [vec![1, 0], apdu].concat();
        let observation = mstp(ingest(&mut analyzer, &wire(6, 1, 2, &npdu), 1));
        assert_eq!(
            observation.bacnet.unwrap().service.unwrap().name,
            service_name
        );
        assert_eq!(
            analyzer
                .sources
                .values()
                .next()
                .unwrap()
                .messages
                .get(counter_name),
            Some(&1)
        );
    }
}
