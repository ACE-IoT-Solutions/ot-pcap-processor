use std::{borrow::Cow, collections::BTreeSet, io, time::Duration};

use ot_pcap_processor::{
    Analyzer, BacnetAddress, BacnetMessageKind, BacnetObservation, BacnetRequestDetails,
};
use pcap_file::{
    DataLink,
    pcap::{PcapHeader, PcapPacket, PcapWriter},
    pcapng::{
        PcapNgBlock, PcapNgWriter,
        blocks::{
            enhanced_packet::EnhancedPacketBlock,
            interface_description::{InterfaceDescriptionBlock, InterfaceDescriptionOption},
            simple_packet::SimplePacketBlock,
        },
    },
};

fn udp(payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0; 28];
    frame[0] = 0x45;
    frame[2..4].copy_from_slice(&((28 + payload.len()) as u16).to_be_bytes());
    frame[8] = 64;
    frame[9] = 17;
    frame[12..16].copy_from_slice(&[10, 0, 0, 1]);
    frame[16..20].copy_from_slice(&[10, 0, 0, 2]);
    frame[20..22].copy_from_slice(&49152_u16.to_be_bytes());
    frame[22..24].copy_from_slice(&47808_u16.to_be_bytes());
    frame[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn bvll(function: u8, data: &[u8]) -> Vec<u8> {
    let mut payload = vec![0x81, function];
    payload.extend_from_slice(&((data.len() + 4) as u16).to_be_bytes());
    payload.extend_from_slice(data);
    udp(&payload)
}

fn frame(apdu: &[u8]) -> Vec<u8> {
    bvll(0x0a, &[&[1, 0], apdu].concat())
}

fn confirmed(service: u8, parameters: &[u8]) -> Vec<u8> {
    frame(&[&[0x02, 0x05, 42, service], parameters].concat())
}

fn object(kind: u32, instance: u32) -> Vec<u8> {
    let mut bytes = vec![0x0c];
    bytes.extend_from_slice(&((kind << 22) | instance).to_be_bytes());
    bytes
}

fn single_parameters(write: bool) -> Vec<u8> {
    let mut parameters = object(512, 4_194_302);
    // Proprietary property 512, explicitly indexed at zero.
    parameters.extend_from_slice(&[0x1a, 2, 0, 0x29, 0]);
    if write {
        parameters.extend_from_slice(&[0x3e, 0x44, 0x3f, 0x80, 0, 0, 0x3f, 0x49, 8]);
    }
    parameters
}

fn multiple_parameters(write: bool) -> Vec<u8> {
    let mut parameters = Vec::new();
    // Include the same object twice, with two properties in each specification.
    for (kind, instance) in [(2, 100), (8, 200), (2, 100)] {
        parameters.extend_from_slice(&object(kind, instance));
        parameters.push(0x1e);
        for property in [85, 111] {
            parameters.extend_from_slice(&[0x09, property, 0x19, 3]);
            if write {
                parameters.extend_from_slice(&[0x2e, 0x44, 0x3f, 0x80, 0, 0, 0x2f, 0x39, 8]);
            }
        }
        parameters.push(0x1f);
    }
    parameters
}

fn observe(frame: &[u8]) -> BacnetObservation {
    Analyzer::default()
        .ingest_frame_at_with_observation(DataLink::RAW, frame, Duration::from_secs(7))
        .unwrap()
}

fn pcap(frames: &[Vec<u8>]) -> Vec<u8> {
    let header = PcapHeader {
        datalink: DataLink::RAW,
        ..Default::default()
    };
    let mut writer = PcapWriter::with_header(Vec::new(), header).unwrap();
    for (i, frame) in frames.iter().enumerate() {
        writer
            .write_packet(&PcapPacket::new(
                Duration::from_micros(1_000_001 + i as u64),
                frame.len() as u32,
                frame,
            ))
            .unwrap();
    }
    writer.into_writer()
}

fn pcapng(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut writer = PcapNgWriter::new(Vec::new()).unwrap();
    let mut interface = InterfaceDescriptionBlock::new(DataLink::RAW, 65_535);
    interface
        .options
        .push(InterfaceDescriptionOption::IfTsResol(9));
    interface
        .options
        .push(InterfaceDescriptionOption::IfTsOffset(5));
    writer.write_block(&interface.into_block()).unwrap();
    for (i, frame) in frames.iter().enumerate() {
        writer
            .write_block(
                &EnhancedPacketBlock {
                    interface_id: 0,
                    timestamp: Duration::from_nanos(1_000_001 + i as u64),
                    original_len: frame.len() as u32,
                    data: Cow::Borrowed(frame),
                    options: vec![],
                }
                .into_block(),
            )
            .unwrap();
    }
    writer.into_inner()
}

#[test]
fn logical_endpoints_keep_ports_and_routed_addresses_override_forwarded_origin() {
    let local = observe(&frame(&[0x10, 8]));
    assert_eq!(
        local.source,
        BacnetAddress::Station {
            network: None,
            mac: vec![10, 0, 0, 1, 0xc0, 0]
        }
    );
    assert_eq!(
        local.destination,
        BacnetAddress::Station {
            network: None,
            mac: vec![10, 0, 0, 2, 0xba, 0xc0]
        }
    );
    assert_eq!(local.outer_source, "10.0.0.1:49152".parse().unwrap());
    assert_eq!(local.outer_destination, "10.0.0.2:47808".parse().unwrap());
    let forwarded = observe(&bvll(4, &[192, 0, 2, 10, 0xba, 0xc1, 1, 0, 0x10, 8]));
    assert_eq!(
        forwarded.source,
        BacnetAddress::Station {
            network: None,
            mac: vec![192, 0, 2, 10, 0xba, 0xc1]
        }
    );
    assert_eq!(forwarded.outer_source, local.outer_source);
    assert_eq!(forwarded.destination, BacnetAddress::LocalBroadcast);

    let routed_npdu = [1, 0x28, 0, 5, 1, 0x42, 0, 7, 2, 0x12, 0x34, 0xff, 0x10, 8];
    for packet in [
        bvll(0x0a, &routed_npdu),
        bvll(
            4,
            &[&[192, 0, 2, 10, 0xba, 0xc1], &routed_npdu[..]].concat(),
        ),
    ] {
        let routed = observe(&packet);
        assert_eq!(
            routed.source,
            BacnetAddress::Station {
                network: Some(7),
                mac: vec![0x12, 0x34]
            }
        );
        assert_eq!(
            routed.destination,
            BacnetAddress::Station {
                network: Some(5),
                mac: vec![0x42]
            }
        );
        assert_eq!(routed.outer_source, local.outer_source);
    }
}

#[test]
fn broadcasts_have_explicit_scope() {
    assert_eq!(
        observe(&bvll(0x0b, &[1, 0, 0x10, 8])).destination,
        BacnetAddress::LocalBroadcast
    );
    assert_eq!(
        observe(&bvll(0x0a, &[1, 0x20, 0, 5, 0, 0xff, 0x10, 8])).destination,
        BacnetAddress::RemoteBroadcast { network: 5 }
    );
    assert_eq!(
        observe(&bvll(0x0a, &[1, 0x20, 0xff, 0xff, 0, 0xff, 0x10, 8])).destination,
        BacnetAddress::GlobalBroadcast
    );
}

#[test]
fn single_property_requests_include_proprietary_object_property_and_zero_index() {
    for (choice, name) in [(12, "read_property"), (15, "write_property")] {
        let observation = observe(&confirmed(choice, &single_parameters(choice == 15)));
        assert!(observation.is_complete_request());
        assert_eq!(
            observation.message_kind,
            BacnetMessageKind::ConfirmedRequest
        );
        assert_eq!(observation.invoke_id, Some(42));
        assert_eq!(
            observation.segmentation.segmented_response_accepted,
            Some(true)
        );
        let service = observation.service.unwrap();
        assert_eq!((service.choice, service.name.as_str()), (choice, name));
        let BacnetRequestDetails::Decoded(objects) = observation.request_details else {
            panic!("missing references")
        };
        assert_eq!(objects.len(), 1);
        assert_eq!(
            (objects[0].object_type, objects[0].instance),
            (512, 4_194_302)
        );
        assert_eq!(objects[0].properties[0].property_identifier, 512);
        assert_eq!(objects[0].properties[0].array_index, Some(0));
    }
    let parameters = [&object(0, 1)[..], &[0x19, 85]].concat();
    let observation = observe(&confirmed(12, &parameters));
    let BacnetRequestDetails::Decoded(objects) = observation.request_details else {
        panic!("missing references")
    };
    assert_eq!(objects[0].properties[0].array_index, None);
}

#[test]
fn multiple_property_requests_preserve_request_boundaries_and_all_references() {
    for service in [14, 16] {
        let capture = pcap(&[confirmed(service, &multiple_parameters(service == 16))]);
        let mut analyzer = Analyzer::default();
        let mut requests = 0;
        let mut object_requests = 0;
        analyzer
            .read_capture_observations(capture.as_slice(), |state, observation| {
                assert!(observation.is_complete_request());
                requests += 1;
                let BacnetRequestDetails::Decoded(objects) = observation.request_details else {
                    panic!("missing references")
                };
                assert_eq!(objects.len(), 3);
                assert_eq!(
                    objects
                        .iter()
                        .map(|o| (o.object_type, o.instance))
                        .collect::<Vec<_>>(),
                    vec![(2, 100), (8, 200), (2, 100)]
                );
                for object in &objects {
                    assert_eq!(
                        object
                            .properties
                            .iter()
                            .map(|p| (p.property_identifier, p.array_index))
                            .collect::<Vec<_>>(),
                        vec![(85, Some(3)), (111, Some(3))]
                    );
                }
                object_requests += objects
                    .iter()
                    .map(|o| (o.object_type, o.instance))
                    .collect::<BTreeSet<_>>()
                    .len();
                assert_eq!(state.bacnet_packets, 1);
                Ok(())
            })
            .unwrap();
        assert_eq!((requests, object_requests), (1, 2));
        assert_eq!(analyzer.decoded_packets, 1);
    }
}

#[test]
fn supported_malformed_parameters_do_not_leak_partial_references() {
    for service in [12, 14, 15, 16] {
        let valid = if matches!(service, 14 | 16) {
            multiple_parameters(service == 16)
        } else {
            single_parameters(service == 15)
        };
        for length in [1, valid.len() - 1] {
            let observation = observe(&confirmed(service, &valid[..length]));
            assert!(observation.is_complete_request());
            assert!(
                matches!(
                    observation.request_details,
                    BacnetRequestDetails::Malformed { .. }
                ),
                "service {service}, length {length}"
            );
        }
    }
}

#[test]
fn known_unknown_and_private_services_keep_names_and_request_classification() {
    for (packet, kind, choice, name, invoke) in [
        (
            confirmed(18, &[]),
            BacnetMessageKind::ConfirmedRequest,
            18,
            "confirmed_private_transfer",
            Some(42),
        ),
        (
            confirmed(200, &[]),
            BacnetMessageKind::ConfirmedRequest,
            200,
            "unknown_confirmed_200",
            Some(42),
        ),
        (
            frame(&[0x10, 8]),
            BacnetMessageKind::UnconfirmedRequest,
            8,
            "who_is",
            None,
        ),
        (
            frame(&[0x10, 4]),
            BacnetMessageKind::UnconfirmedRequest,
            4,
            "unconfirmed_private_transfer",
            None,
        ),
        (
            frame(&[0x10, 200]),
            BacnetMessageKind::UnconfirmedRequest,
            200,
            "unknown_unconfirmed_200",
            None,
        ),
    ] {
        let observation = observe(&packet);
        assert!(observation.is_complete_request());
        assert_eq!(observation.message_kind, kind);
        assert_eq!(observation.invoke_id, invoke);
        assert_eq!(
            observation.request_details,
            BacnetRequestDetails::Unsupported
        );
        let service = observation.service.unwrap();
        assert_eq!((service.choice, service.name.as_str()), (choice, name));
    }
}

#[test]
fn responses_and_control_messages_cannot_be_counted_as_requests() {
    for (apdu, kind, service) in [
        (vec![0x20, 42, 15], BacnetMessageKind::SimpleAck, Some(15)),
        (vec![0x30, 42, 12], BacnetMessageKind::ComplexAck, Some(12)),
        (vec![0x40, 42, 0, 1], BacnetMessageKind::SegmentAck, None),
        (
            vec![0x50, 42, 12, 0x91, 2, 0x91, 32],
            BacnetMessageKind::Error,
            Some(12),
        ),
        (vec![0x60, 42, 0], BacnetMessageKind::Reject, None),
        (vec![0x71, 42, 0], BacnetMessageKind::Abort, None),
    ] {
        let observation = observe(&frame(&apdu));
        assert!(!observation.is_complete_request());
        assert_eq!(observation.message_kind, kind);
        assert_eq!(observation.invoke_id, Some(42));
        assert_eq!(observation.service.as_ref().map(|s| s.choice), service);
        assert_eq!(
            observation.request_details,
            BacnetRequestDetails::NotApplicable
        );
    }
    let network = observe(&bvll(0x0a, &[1, 0x80, 0x80, 0x12, 0x34]));
    assert_eq!(
        network.message_kind,
        BacnetMessageKind::NetworkMessage {
            message_type: 0x80,
            vendor_id: Some(0x1234)
        }
    );
    assert!(!network.is_complete_request());
    let bvll = observe(&bvll(0, &[0, 0]));
    assert_eq!(bvll.message_kind, BacnetMessageKind::Bvll { function: 0 });
    assert!(!bvll.is_complete_request());
}

#[test]
fn fragments_including_final_segment_are_explicitly_incomplete_and_not_deduplicated() {
    let mut frames = vec![];
    for (first, sequence) in [(0x0e, 0), (0x0e, 0), (0x0a, 1)] {
        // Deliberately provide a full set of references in each fragment: they must
        // never be treated as complete service parameters without reassembly.
        frames.push(frame(
            &[
                &[first, 5, 42, sequence, 2, 12],
                &single_parameters(false)[..],
            ]
            .concat(),
        ));
    }
    let mut analyzer = Analyzer::default();
    let mut seen = 0;
    analyzer
        .read_capture_observations(pcapng(&frames).as_slice(), |_, observation| {
            assert_eq!(
                observation.message_kind,
                BacnetMessageKind::ConfirmedRequest
            );
            assert_eq!(observation.invoke_id, Some(42));
            assert_eq!(observation.service.as_ref().unwrap().choice, 12);
            assert!(!observation.is_complete_request());
            assert!(observation.segmentation.segmented);
            assert_eq!(observation.segmentation.more_follows, seen < 2);
            assert_eq!(
                observation.segmentation.sequence_number,
                Some(if seen < 2 { 0 } else { 1 })
            );
            assert_eq!(observation.segmentation.proposed_window_size, Some(2));
            assert_eq!(
                observation.request_details,
                BacnetRequestDetails::Incomplete
            );
            seen += 1;
            Ok(())
        })
        .unwrap();
    assert_eq!(seen, 3);
    assert_eq!(analyzer.bacnet_packets, 3);
    let response = observe(&frame(&[0x38, 42, 1, 2, 12]));
    assert_eq!(response.message_kind, BacnetMessageKind::ComplexAck);
    assert!(response.segmentation.segmented);
    assert!(!response.is_complete_request());
}

#[test]
fn truncated_headers_and_unknown_apdu_types_are_not_complete_requests() {
    for apdu in [
        vec![],
        vec![0],
        vec![0x10],
        vec![0, 5, 42],
        vec![0x08, 5, 42, 0, 2],
        vec![0x20, 42],
        vec![0xf0],
    ] {
        let observation = observe(&frame(&apdu));
        assert!(matches!(
            observation.message_kind,
            BacnetMessageKind::MalformedApdu { .. }
        ));
        assert!(matches!(
            observation.request_details,
            BacnetRequestDetails::Malformed { .. }
        ));
        assert!(!observation.is_complete_request());
    }
}

#[test]
fn streaming_pcap_and_pcapng_keep_packet_indices_timestamps_counters_and_repeats() {
    let request = confirmed(12, &single_parameters(false));
    let frames = [udp(&[0x81]), request.clone(), request];
    for (capture, first_time, step) in [
        (
            pcap(&frames),
            Duration::from_micros(1_000_002),
            Duration::from_micros(1),
        ),
        (
            pcapng(&frames),
            Duration::from_secs(5) + Duration::from_nanos(1_000_002),
            Duration::from_nanos(1),
        ),
    ] {
        let mut analyzer = Analyzer::default();
        let mut seen = 0;
        analyzer
            .read_capture_observations(capture.as_slice(), |state, observation| {
                if observation.message_kind == BacnetMessageKind::MalformedBvll {
                    assert_eq!(observation.packet_index, 1);
                    assert!(matches!(
                        observation.bvlc.as_ref().unwrap().details,
                        ot_pcap_processor::BvlcDetails::Malformed { .. }
                    ));
                    return Ok(());
                }
                assert_eq!(observation.packet_index, 2 + seen);
                assert_eq!(observation.timestamp, Some(first_time + step * seen as u32));
                assert!(observation.is_complete_request());
                assert_eq!(state.total_packets, observation.packet_index);
                assert_eq!(state.bacnet_packets, seen + 1);
                // Consumers can drain the pre-existing OTLP event queue as they stream.
                state.acknowledge_events(state.pending_events().len());
                seen += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(seen, 2);
        assert_eq!(analyzer.total_packets, 3);
        assert_eq!(analyzer.malformed_packets, 1);
        assert_eq!(analyzer.decoded_packets, 2);
        assert!(analyzer.pending_events().is_empty());
        assert_eq!(
            analyzer.sources[&("bacnet".into(), "10.0.0.1".into())].messages["read_property_request"],
            2
        );
    }
}

#[test]
fn untimestamped_simple_packets_are_not_assigned_an_invented_capture_time() {
    let frame = frame(&[0x10, 8]);
    let mut writer = PcapNgWriter::new(Vec::new()).unwrap();
    writer
        .write_block(&InterfaceDescriptionBlock::new(DataLink::RAW, 65_535).into_block())
        .unwrap();
    writer
        .write_block(
            &SimplePacketBlock {
                original_len: frame.len() as u32,
                data: Cow::Borrowed(&frame),
            }
            .into_block(),
        )
        .unwrap();
    let mut seen = false;
    Analyzer::default()
        .read_capture_observations(writer.into_inner().as_slice(), |_, observation| {
            assert_eq!(observation.timestamp, None);
            assert_eq!(observation.packet_index, 1);
            seen = true;
            Ok(())
        })
        .unwrap();
    assert!(seen);
}

#[test]
fn callback_errors_stop_before_the_next_frame() {
    let packet = frame(&[0x10, 8]);
    let frames = [packet.clone(), packet];
    for capture in [pcap(&frames), pcapng(&frames)] {
        let mut analyzer = Analyzer::default();
        let error = analyzer
            .read_capture_observations(capture.as_slice(), |_, _| Err(io::Error::other("stop")))
            .unwrap_err();
        assert_eq!(error.to_string(), "stop");
        assert_eq!(analyzer.total_packets, 1);
    }
}

#[cfg(unix)]
#[test]
fn observation_callback_runs_before_capture_eof() {
    use std::{io::Write, os::unix::net::UnixStream, sync::mpsc};
    for capture in [pcap(&[frame(&[0x10, 8])]), pcapng(&[frame(&[0x10, 8])])] {
        let (mut producer, consumer) = UnixStream::pair().unwrap();
        consumer
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let (seen_tx, seen_rx) = mpsc::channel();
        let producer_thread = std::thread::spawn(move || {
            producer.write_all(&capture).unwrap();
            // Do not close the stream until the observation has been delivered.
            seen_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        });
        Analyzer::default()
            .read_capture_observations(consumer, |_, _| {
                seen_tx.send(()).unwrap();
                Ok(())
            })
            .unwrap();
        producer_thread.join().unwrap();
    }
}

#[test]
fn who_is_ranges_are_independent_of_broadcast_scope_and_preserve_zero_limits() {
    use ot_pcap_processor::BacnetWhoIsRange;
    for (parameters, expected) in [
        (vec![], BacnetWhoIsRange::Unbounded),
        (
            vec![0x09, 0, 0x19, 0],
            BacnetWhoIsRange::Bounded {
                low_limit: 0,
                high_limit: 0,
            },
        ),
        (
            vec![0x09, 100, 0x19, 200],
            BacnetWhoIsRange::Bounded {
                low_limit: 100,
                high_limit: 200,
            },
        ),
        (
            vec![0x09, 0, 0x1c, 255, 255, 255, 255],
            BacnetWhoIsRange::Bounded {
                low_limit: 0,
                high_limit: u32::MAX,
            },
        ),
    ] {
        let apdu = [vec![0x10, 8], parameters.clone()].concat();
        let unicast = observe(&frame(&apdu));
        assert_eq!(unicast.who_is_range, Some(expected));
        let global = observe(&bvll(
            0x0a,
            &[&[1, 0x20, 255, 255, 0, 255][..], &apdu].concat(),
        ));
        assert_eq!(global.destination, BacnetAddress::GlobalBroadcast);
        assert_eq!(global.who_is_range, Some(expected));
        let forwarded = observe(&bvll(
            0x04,
            &[&[192, 0, 2, 1, 0xba, 0xc0, 1, 0][..], &apdu].concat(),
        ));
        assert_eq!(forwarded.who_is_range, Some(expected));
    }
    for parameters in [
        vec![0x09, 1],
        vec![0x19, 2],
        vec![0x09, 2, 0x19, 1],
        vec![0x09, 1, 0x19, 2, 0],
    ] {
        let malformed = observe(&frame(&[vec![0x10, 8], parameters].concat()));
        assert_eq!(malformed.who_is_range, None);
        assert!(matches!(
            malformed.request_details,
            BacnetRequestDetails::Malformed { .. }
        ));
    }
    assert_eq!(
        observe(&confirmed(12, &single_parameters(false))).who_is_range,
        None
    );
}

// Wire assignments are independent of the implementation registry. BACnet 2024
// current services plus historical services retained for older captures.
const CONFIRMED_NAMES: [&str; 35] = [
    "acknowledge_alarm",
    "confirmed_cov_notification",
    "confirmed_event_notification",
    "get_alarm_summary",
    "get_enrollment_summary",
    "subscribe_cov",
    "atomic_read_file",
    "atomic_write_file",
    "add_list_element",
    "remove_list_element",
    "create_object",
    "delete_object",
    "read_property",
    "read_property_conditional",
    "read_property_multiple",
    "write_property",
    "write_property_multiple",
    "device_communication_control",
    "confirmed_private_transfer",
    "confirmed_text_message",
    "reinitialize_device",
    "vt_open",
    "vt_close",
    "vt_data",
    "authenticate",
    "request_key",
    "read_range",
    "life_safety_operation",
    "subscribe_cov_property",
    "get_event_information",
    "subscribe_cov_property_multiple",
    "confirmed_cov_notification_multiple",
    "confirmed_audit_notification",
    "audit_log_query",
    "auth_request",
];
const UNCONFIRMED_NAMES: [&str; 15] = [
    "i_am",
    "i_have",
    "unconfirmed_cov_notification",
    "unconfirmed_event_notification",
    "unconfirmed_private_transfer",
    "unconfirmed_text_message",
    "time_synchronization",
    "who_has",
    "who_is",
    "utc_time_synchronization",
    "write_group",
    "unconfirmed_cov_notification_multiple",
    "unconfirmed_audit_notification",
    "who_am_i",
    "you_are",
];

#[test]
fn service_registry_covers_every_wire_choice_and_matches_aggregate_counters() {
    use ot_pcap_processor::{BacnetService, BacnetServiceClass};
    for class in [
        BacnetServiceClass::Confirmed,
        BacnetServiceClass::Unconfirmed,
    ] {
        let (names, prefix) = match class {
            BacnetServiceClass::Confirmed => (&CONFIRMED_NAMES[..], "confirmed"),
            BacnetServiceClass::Unconfirmed => (&UNCONFIRMED_NAMES[..], "unconfirmed"),
        };
        for choice in 0..=u8::MAX {
            let name = names
                .get(usize::from(choice))
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("unknown_{prefix}_{choice}"));
            let lookup = BacnetService::lookup(class, choice);
            assert_eq!(lookup.choice, choice);
            assert_eq!(lookup.name, name);
            let packet = match class {
                BacnetServiceClass::Confirmed => confirmed(choice, &[]),
                BacnetServiceClass::Unconfirmed => frame(&[0x10, choice]),
            };
            let mut analyzer = Analyzer::default();
            let observation = analyzer
                .ingest_frame_at_with_observation(DataLink::RAW, &packet, Duration::from_secs(7))
                .unwrap();
            assert_eq!(observation.service, Some(lookup));
            let counter = if class == BacnetServiceClass::Confirmed {
                format!("{name}_request")
            } else {
                name
            };
            assert_eq!(
                analyzer
                    .sources
                    .values()
                    .next()
                    .unwrap()
                    .messages
                    .get(&counter),
                Some(&1),
                "{class:?} choice {choice}"
            );
        }
    }
}

#[test]
fn all_confirmed_acknowledgment_and_error_services_share_the_registry() {
    use ot_pcap_processor::{BacnetService, BacnetServiceClass};
    for choice in 0..=u8::MAX {
        let expected = BacnetService::lookup(BacnetServiceClass::Confirmed, choice);
        for (pdu, suffix) in [(0x20, "response"), (0x30, "response"), (0x50, "error")] {
            let mut analyzer = Analyzer::default();
            let observation = analyzer
                .ingest_frame_at_with_observation(
                    DataLink::RAW,
                    &frame(&[pdu, 42, choice]),
                    Duration::from_secs(7),
                )
                .unwrap();
            assert_eq!(
                observation.service,
                Some(expected.clone()),
                "PDU {pdu}, choice {choice}"
            );
            let counter = format!("{}_{suffix}", expected.name);
            assert_eq!(
                analyzer
                    .sources
                    .values()
                    .next()
                    .unwrap()
                    .messages
                    .get(&counter),
                Some(&1),
                "PDU {pdu}, choice {choice}"
            );
        }
    }
}

#[test]
fn segmented_requests_and_responses_retain_named_aggregate_counters() {
    for (apdu, counter) in [
        (
            vec![0x08, 5, 42, 0, 1, 6],
            "atomic_read_file_request_fragment",
        ),
        (
            vec![0x38, 42, 0, 1, 6],
            "atomic_read_file_response_fragment",
        ),
    ] {
        let mut analyzer = Analyzer::default();
        let observation = analyzer
            .ingest_frame_at_with_observation(DataLink::RAW, &frame(&apdu), Duration::from_secs(7))
            .unwrap();
        assert!(observation.segmentation.segmented);
        assert!(!observation.is_complete_request());
        assert_eq!(observation.service.unwrap().name, "atomic_read_file");
        assert_eq!(
            analyzer
                .sources
                .values()
                .next()
                .unwrap()
                .messages
                .get(counter),
            Some(&1)
        );
    }
}
