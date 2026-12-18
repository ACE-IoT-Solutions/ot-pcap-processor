use bacnet_mstp_codec::{Frame, FrameType};
use ot_pcap_processor::{Analyzer, CaptureObservation, CaptureSkipReason};
use pcap_file::{
    DataLink, Endianness,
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
use std::{
    borrow::Cow,
    io::{self, Read},
    time::Duration,
};

fn token(source: u8, destination: u8) -> Vec<u8> {
    let mut bytes = vec![0; 8];
    Frame::new(FrameType::TOKEN, destination, source, &[])
        .encode_into(&mut bytes)
        .unwrap();
    bytes
}

fn put(bytes: &mut [u8], value: u32, endian: Endianness) {
    bytes.copy_from_slice(&match endian {
        Endianness::Big => value.to_be_bytes(),
        Endianness::Little => value.to_le_bytes(),
    });
}

fn pcap(endian: Endianness) -> (Vec<u8>, Vec<usize>) {
    let mut writer = PcapWriter::with_header(
        Vec::new(),
        PcapHeader {
            datalink: DataLink::BACNET_MS_TP,
            endianness: endian,
            ..Default::default()
        },
    )
    .unwrap();
    let mut offsets = vec![];
    for (index, pair) in [(1, 2), (2, 3), (3, 1)].into_iter().enumerate() {
        let frame = token(pair.0, pair.1);
        offsets.push(24 + index * 24);
        writer
            .write_packet(&PcapPacket::new(
                Duration::from_secs(index as u64 + 1),
                8,
                &frame,
            ))
            .unwrap();
    }
    (writer.into_writer(), offsets)
}

fn enhanced(seconds: u64, data: &[u8]) -> pcap_file::pcapng::Block<'_> {
    EnhancedPacketBlock {
        interface_id: 0,
        timestamp: Duration::from_nanos(seconds * 1_000_000),
        original_len: data.len() as u32,
        data: Cow::Borrowed(data),
        options: vec![],
    }
    .into_block()
}

fn pcapng(endian: Endianness) -> (Vec<u8>, Vec<usize>) {
    let mut writer = PcapNgWriter::with_endianness(Vec::new(), endian).unwrap();
    writer
        .write_block(&InterfaceDescriptionBlock::new(DataLink::BACNET_MS_TP, 65535).into_block())
        .unwrap();
    let mut offsets = vec![];
    for (index, pair) in [(1, 2), (2, 3), (3, 1)].into_iter().enumerate() {
        offsets.push(writer.get_ref().len());
        writer
            .write_block(&enhanced(index as u64 + 1, &token(pair.0, pair.1)))
            .unwrap();
    }
    (writer.into_inner(), offsets)
}

fn assert_recovers(bytes: &[u8], reason: CaptureSkipReason) {
    let mut analyzer = Analyzer::default();
    let mut indices = Vec::new();
    let mut callbacks = 0;
    analyzer
        .read_capture_with(bytes, |state| {
            callbacks += 1;
            assert_eq!(state.total_packets, callbacks);
            Ok(())
        })
        .unwrap();
    assert_eq!(callbacks, 3);
    assert_eq!(analyzer.total_packets, 3);
    assert_eq!(analyzer.skipped_frames, 1);
    assert_eq!(analyzer.skipped_frame_reasons[&reason], 1);
    assert_eq!(analyzer.decoded_packets, 2);
    assert_eq!(analyzer.malformed_packets, 1);
    assert_eq!(
        analyzer.mstp_buses.values().next().unwrap().token_rotations,
        0
    );
    Analyzer::default()
        .read_capture_link_observations(bytes, |_, event| {
            if let CaptureObservation::Mstp(frame) = event {
                indices.push(frame.packet_index);
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(indices, vec![1, 3]);
}

#[test]
fn invalid_pcap_record_and_timestamp_skip_without_stalling_in_both_byte_orders() {
    for endian in [Endianness::Big, Endianness::Little] {
        for field in [4, 12] {
            let (mut bytes, offsets) = pcap(endian);
            // Invalid microsecond timestamp or original_len smaller than captured_len.
            put(
                &mut bytes[offsets[1] + field..offsets[1] + field + 4],
                if field == 4 { 1_000_000 } else { 1 },
                endian,
            );
            assert_recovers(&bytes, CaptureSkipReason::InvalidRecord);
        }
    }
}

#[test]
fn invalid_pcapng_body_trailer_and_interface_skip_to_next_packet() {
    for endian in [Endianness::Big, Endianness::Little] {
        for (field, value, reason) in [
            (20, 500, CaptureSkipReason::InvalidRecord),
            (8, 99, CaptureSkipReason::UnknownInterface),
            (24, 1, CaptureSkipReason::InvalidRecord),
        ] {
            let (mut bytes, offsets) = pcapng(endian);
            put(
                &mut bytes[offsets[1] + field..offsets[1] + field + 4],
                value,
                endian,
            );
            assert_recovers(&bytes, reason);
        }
        let (mut bytes, offsets) = pcapng(endian);
        put(&mut bytes[offsets[2] - 4..offsets[2]], 0, endian);
        assert_recovers(&bytes, CaptureSkipReason::InvalidRecord);
    }
}

#[test]
fn snapshot_truncated_packets_are_counted_and_later_records_are_processed() {
    for endian in [Endianness::Big, Endianness::Little] {
        let (mut bytes, offsets) = pcap(endian);
        put(&mut bytes[offsets[1] + 12..offsets[1] + 16], 9, endian);
        assert_recovers(&bytes, CaptureSkipReason::TruncatedPacket);
        let (mut bytes, offsets) = pcapng(endian);
        put(&mut bytes[offsets[1] + 24..offsets[1] + 28], 9, endian);
        assert_recovers(&bytes, CaptureSkipReason::TruncatedPacket);
    }
}

#[test]
fn truncated_final_record_header_or_body_preserves_previous_results() {
    for make in [pcap, pcapng] {
        for endian in [Endianness::Big, Endianness::Little] {
            let (bytes, offsets) = make(endian);
            for end in [offsets[2] + 2, bytes.len() - 3] {
                let mut analyzer = Analyzer::default();
                analyzer.read_capture(&bytes[..end]).unwrap();
                assert_eq!(analyzer.decoded_packets, 2);
                assert_eq!(analyzer.total_packets, 3);
                assert_eq!(analyzer.skipped_frames, 1);
                assert_eq!(
                    analyzer.skipped_frame_reasons[&CaptureSkipReason::TruncatedRecord],
                    1
                );
            }
        }
    }
}

#[test]
fn invalid_block_boundary_preserves_results_without_guessing_a_new_boundary() {
    let (mut bytes, offsets) = pcapng(Endianness::Little);
    put(
        &mut bytes[offsets[1] + 4..offsets[1] + 8],
        1,
        Endianness::Little,
    );
    let mut analyzer = Analyzer::default();
    analyzer.read_capture(bytes.as_slice()).unwrap();
    assert_eq!(analyzer.decoded_packets, 1);
    assert_eq!(analyzer.skipped_frames, 1);
    assert!(analyzer.capture_stopped_early);
    assert_eq!(
        analyzer.skipped_frame_reasons[&CaptureSkipReason::InvalidRecord],
        1
    );
}

#[test]
fn bad_packet_data_is_also_reported_as_skipped() {
    let (mut bytes, offsets) = pcap(Endianness::Little);
    bytes[offsets[1] + 16 + 7] ^= 1;
    assert_recovers(&bytes, CaptureSkipReason::MalformedFrame);
}

#[test]
fn simple_packet_truncation_skips_to_following_enhanced_packet() {
    let mut writer = PcapNgWriter::with_endianness(Vec::new(), Endianness::Little).unwrap();
    writer
        .write_block(&InterfaceDescriptionBlock::new(DataLink::BACNET_MS_TP, 65535).into_block())
        .unwrap();
    writer.write_block(&enhanced(1, &token(1, 2))).unwrap();
    writer
        .write_block(
            &SimplePacketBlock {
                original_len: 9,
                data: Cow::Owned(token(2, 3)),
            }
            .into_block(),
        )
        .unwrap();
    writer.write_block(&enhanced(3, &token(3, 1))).unwrap();
    assert_recovers(&writer.into_inner(), CaptureSkipReason::TruncatedPacket);
}

#[test]
fn invalid_timestamp_is_skipped_without_losing_interface_metadata() {
    let mut writer = PcapNgWriter::new(Vec::new()).unwrap();
    let mut interface = InterfaceDescriptionBlock::new(DataLink::BACNET_MS_TP, 65535);
    interface
        .options
        .push(InterfaceDescriptionOption::IfTsOffset((-10_i64) as u64));
    writer.write_block(&interface.into_block()).unwrap();
    writer.write_block(&enhanced(1, &token(1, 2))).unwrap();
    writer.write_block(&enhanced(20, &token(2, 1))).unwrap();
    let mut analyzer = Analyzer::default();
    analyzer
        .read_capture(writer.into_inner().as_slice())
        .unwrap();
    assert_eq!(analyzer.decoded_packets, 1);
    assert_eq!(analyzer.skipped_frames, 1);
    assert_eq!(
        analyzer.skipped_frame_reasons[&CaptureSkipReason::InvalidTimestamp],
        1
    );
}

#[test]
fn oversized_record_is_drained_with_bounded_storage_and_processing_continues() {
    let (bytes, offsets) = pcap(Endianness::Little);
    let mut capture = bytes[..offsets[1]].to_vec();
    let mut record = bytes[offsets[1]..offsets[1] + 16].to_vec();
    put(&mut record[8..12], 8_000_001, Endianness::Little);
    put(&mut record[12..16], 8_000_001, Endianness::Little);
    capture.extend(record);
    capture.resize(capture.len() + 8_000_001, 0);
    capture.extend_from_slice(&bytes[offsets[2]..]);
    assert_recovers(&capture, CaptureSkipReason::OversizedRecord);
}

#[test]
fn callback_failures_and_real_io_errors_remain_errors() {
    for make in [pcap, pcapng] {
        let (mut bytes, offsets) = make(Endianness::Little);
        // Deliver one good packet, then fail the underlying stream rather than EOF.
        struct FailedStream(io::Cursor<Vec<u8>>);
        impl Read for FailedStream {
            fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
                if self.0.position() == self.0.get_ref().len() as u64 {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "input failure",
                    ));
                }
                self.0.read(bytes)
            }
        }
        let mut analyzer = Analyzer::default();
        let error = analyzer
            .read_capture(FailedStream(io::Cursor::new(bytes[..offsets[1]].to_vec())))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(analyzer.decoded_packets, 1);
        assert_eq!(analyzer.skipped_frames, 0);
        bytes.truncate(bytes.len() - 1);
        let error = Analyzer::default()
            .read_capture_with(bytes.as_slice(), |state| {
                if state.skipped_frames != 0 {
                    Err(io::Error::other("callback failure"))
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
        assert_eq!(error.to_string(), "callback failure");
    }
}

#[test]
fn invalid_file_headers_remain_errors() {
    for bytes in [vec![], vec![0; 32], vec![0x0a, 0x0d, 0x0d, 0x0a]] {
        let mut analyzer = Analyzer::default();
        assert!(analyzer.read_capture(bytes.as_slice()).is_err());
        assert_eq!(analyzer.skipped_frames, 0);
    }
}

#[test]
fn pcapng_section_byte_order_changes_still_decode_normally() {
    for (first, second) in [
        (Endianness::Big, Endianness::Little),
        (Endianness::Little, Endianness::Big),
    ] {
        let bytes = [pcapng(first).0, pcapng(second).0].concat();
        let mut analyzer = Analyzer::default();
        analyzer.read_capture(bytes.as_slice()).unwrap();
        assert_eq!(analyzer.decoded_packets, 6);
        assert_eq!(analyzer.skipped_frames, 0);
        assert!(!analyzer.capture_stopped_early);
    }
}

#[test]
#[cfg(feature = "cli")]
fn cli_returns_success_summary_warning_and_exports_with_a_truncated_tail() {
    let (mut bytes, _) = pcapng(Endianness::Little);
    bytes.truncate(bytes.len() - 1);
    let directory = tempfile::tempdir().unwrap();
    let capture = directory.path().join("truncated.pcapng");
    let graph = directory.path().join("network.dot");
    let turtle = directory.path().join("network.ttl");
    std::fs::write(&capture, bytes).unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_ot-pcap-processor"))
        .arg("file")
        .arg(capture)
        .arg("--graph")
        .arg(&graph)
        .arg("--corona")
        .arg(&turtle)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary = String::from_utf8(output.stdout).unwrap();
    assert!(summary.contains("Decoded messages: 2"));
    assert!(summary.contains("Warning: skipped 1"));
    assert!(summary.contains("truncated capture record: 1"));
    assert!(
        std::fs::read_to_string(graph)
            .unwrap()
            .contains("digraph ot_network")
    );
    assert!(
        std::fs::read_to_string(turtle)
            .unwrap()
            .contains("net:CommunicationEdge")
    );
}
