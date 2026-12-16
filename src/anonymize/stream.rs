use super::{AnonymizationMap, AnonymizationReport, AnonymizeOptions, invalid, packet};
use crate::capture::{CaptureRecord, RecordReader};
use pcap_file::{
    DataLink, Endianness,
    pcap::{PcapHeader, PcapPacket, PcapParser, PcapWriter},
    pcapng::{
        Block, PcapNgBlock, PcapNgParser, PcapNgWriter,
        blocks::{
            enhanced_packet::EnhancedPacketBlock,
            interface_description::{InterfaceDescriptionBlock, InterfaceDescriptionOption},
            section_header::SectionHeaderBlock,
            simple_packet::SimplePacketBlock,
        },
    },
};
use std::{
    borrow::Cow,
    io::{self, Read, Write},
};

enum Event<'a> {
    Pcap(PcapHeader),
    Section(Endianness),
    Interface(InterfaceDescriptionBlock<'static>),
    Packet {
        link: DataLink,
        interface: u32,
        timestamp: Option<std::time::Duration>,
        data: &'a [u8],
    },
    Skip(String),
    UnrecoverableBoundary,
}

fn walk<R: Read>(
    mut reader: R,
    mut visit: impl FnMut(Event<'_>) -> io::Result<()>,
) -> io::Result<()> {
    let mut magic = [0; 4];
    reader.read_exact(&mut magic)?;
    let mut records = RecordReader::new(io::Cursor::new(magic).chain(reader));
    if magic == [10, 13, 13, 10] {
        let Some(CaptureRecord::Bytes(header)) = records.next_pcapng(Endianness::Big)? else {
            return Err(invalid("invalid PCAPNG header"));
        };
        let (_, mut parser) = PcapNgParser::new(&header).map_err(invalid)?;
        visit(Event::Section(parser.section().endianness))?;
        let mut interfaces = Vec::<InterfaceDescriptionBlock<'static>>::new();
        while let Some(record) = records.next_pcapng(parser.section().endianness)? {
            let bytes = match record {
                CaptureRecord::Bytes(bytes) => bytes,
                CaptureRecord::Skipped(reason) => {
                    visit(Event::Skip(reason.to_string()))?;
                    continue;
                }
            };
            let block = match parser.next_block(&bytes) {
                Ok((_, block)) => block,
                Err(error) => {
                    let kind = match parser.section().endianness {
                        Endianness::Little => u32::from_le_bytes(bytes[..4].try_into().unwrap()),
                        Endianness::Big => u32::from_be_bytes(bytes[..4].try_into().unwrap()),
                    };
                    if matches!(kind, 1 | 0x0a0d0d0a) {
                        return Err(invalid(error));
                    }
                    if matches!(kind, 2 | 3 | 6) {
                        visit(Event::Skip("invalid PCAPNG block".into()))?;
                    }
                    continue;
                }
            };
            match block {
                Block::SectionHeader(header) => {
                    interfaces.clear();
                    visit(Event::Section(header.endianness))?;
                }
                Block::InterfaceDescription(interface) => {
                    interfaces.push(interface.clone().into_owned());
                    visit(Event::Interface(interface.into_owned()))?;
                }
                Block::EnhancedPacket(packet) => {
                    let Some(interface) = interfaces.get(packet.interface_id as usize) else {
                        visit(Event::Skip("unknown capture interface".into()))?;
                        continue;
                    };
                    if packet.data.len() != packet.original_len as usize {
                        visit(Event::Skip("truncated/invalid captured packet".into()))?;
                        continue;
                    }
                    visit(Event::Packet {
                        link: interface.linktype,
                        interface: packet.interface_id,
                        timestamp: Some(packet.timestamp),
                        data: &packet.data,
                    })?;
                }
                Block::Packet(packet) => {
                    let Some(interface) = interfaces.get(packet.interface_id as usize) else {
                        visit(Event::Skip("unknown capture interface".into()))?;
                        continue;
                    };
                    if packet.data.len() != packet.original_len as usize {
                        visit(Event::Skip("truncated/invalid captured packet".into()))?;
                        continue;
                    }
                    visit(Event::Packet {
                        link: interface.linktype,
                        interface: packet.interface_id as u32,
                        timestamp: Some(std::time::Duration::from_nanos(packet.timestamp)),
                        data: &packet.data,
                    })?;
                }
                Block::SimplePacket(packet) => {
                    let Some(interface) = interfaces.first() else {
                        visit(Event::Skip("missing capture interface".into()))?;
                        continue;
                    };
                    if packet.data.len() < packet.original_len as usize
                        || (interface.snaplen != 0 && packet.original_len > interface.snaplen)
                    {
                        visit(Event::Skip("truncated captured packet".into()))?;
                        continue;
                    }
                    visit(Event::Packet {
                        link: interface.linktype,
                        interface: 0,
                        timestamp: None,
                        data: &packet.data[..packet.original_len as usize],
                    })?;
                }
                // Name-resolution records, secrets, comments and other metadata are not copied.
                _ => {}
            }
        }
        if records.stopped_at_invalid_boundary() {
            visit(Event::UnrecoverableBoundary)?;
        }
    } else {
        let header = records.header(24)?;
        let (_, parser) = PcapParser::new(&header).map_err(invalid)?;
        let header = parser.header();
        visit(Event::Pcap(header))?;
        while let Some(record) = records.next_pcap(header.endianness)? {
            let bytes = match record {
                CaptureRecord::Bytes(bytes) => bytes,
                CaptureRecord::Skipped(reason) => {
                    visit(Event::Skip(reason.to_string()))?;
                    continue;
                }
            };
            let packet = match parser.next_packet(&bytes) {
                Ok((_, packet)) => packet,
                Err(_) => {
                    visit(Event::Skip("invalid PCAP record".into()))?;
                    continue;
                }
            };
            if packet.data.len() != packet.orig_len as usize {
                visit(Event::Skip("truncated captured packet".into()))?;
                continue;
            }
            visit(Event::Packet {
                link: header.datalink,
                interface: 0,
                timestamp: Some(packet.timestamp),
                data: &packet.data,
            })?;
        }
    }
    Ok(())
}

pub(crate) fn discover<R: Read>(reader: R, map: &mut AnonymizationMap) -> io::Result<()> {
    walk(reader, |event| {
        if let Event::Packet { link, data, .. } = event {
            packet::infer(map, link, data)?;
        }
        Ok(())
    })
}

enum Writer<W: Write> {
    Pcap(PcapWriter<W>),
    Ng(PcapNgWriter<W>),
}

pub(crate) fn transform<R: Read, W: Write>(
    reader: R,
    writer: W,
    map: &mut AnonymizationMap,
    options: &AnonymizeOptions,
) -> io::Result<AnonymizationReport> {
    let mut output = Some(writer);
    let mut writer = None;
    let mut report = AnonymizationReport::default();
    walk(reader, |event| {
        match event {
            Event::Pcap(mut header) => {
                header.snaplen = header.snaplen.max(65535);
                writer = Some(Writer::Pcap(
                    PcapWriter::with_header(output.take().unwrap(), header).map_err(invalid)?,
                ));
            }
            Event::Section(endian) => {
                if let Some(Writer::Ng(writer)) = &mut writer {
                    writer
                        .write_block(
                            &SectionHeaderBlock {
                                endianness: endian,
                                ..Default::default()
                            }
                            .into_block(),
                        )
                        .map_err(invalid)?;
                } else {
                    writer = Some(Writer::Ng(
                        PcapNgWriter::with_endianness(output.take().unwrap(), endian)
                            .map_err(invalid)?,
                    ));
                }
            }
            Event::Interface(mut interface) => {
                interface.options.retain(|option| {
                    matches!(
                        option,
                        InterfaceDescriptionOption::IfTsResol(_)
                            | InterfaceDescriptionOption::IfTsOffset(_)
                    )
                });
                // Leave room for an extended frame whose COBS representation grows slightly.
                interface.snaplen = interface.snaplen.max(65535);
                if let Some(Writer::Ng(writer)) = &mut writer {
                    writer
                        .write_block(&interface.into_block())
                        .map_err(invalid)?;
                }
            }
            Event::Skip(reason) => {
                report.frames_read += 1;
                report.frames_skipped += 1;
                *report.skip_reasons.entry(reason).or_default() += 1;
            }
            Event::UnrecoverableBoundary => report.stopped_early = true,
            Event::Packet {
                link,
                interface,
                timestamp,
                data,
            } => {
                report.frames_read += 1;
                let bytes = match packet::rewrite(map, options, link, data) {
                    Ok(bytes) => bytes,
                    Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                        report.frames_skipped += 1;
                        *report.skip_reasons.entry(error.to_string()).or_default() += 1;
                        return Ok(());
                    }
                    Err(error) => return Err(error),
                };
                match writer.as_mut().expect("capture header before packets") {
                    Writer::Pcap(writer) => {
                        writer
                            .write_packet(&PcapPacket::new(
                                timestamp.unwrap(),
                                bytes.len() as u32,
                                &bytes,
                            ))
                            .map_err(invalid)?;
                    }
                    Writer::Ng(writer) => {
                        let block = if let Some(timestamp) = timestamp {
                            EnhancedPacketBlock {
                                interface_id: interface,
                                timestamp,
                                original_len: bytes.len() as u32,
                                data: Cow::Borrowed(&bytes),
                                options: vec![],
                            }
                            .into_block()
                        } else {
                            SimplePacketBlock {
                                original_len: bytes.len() as u32,
                                data: Cow::Borrowed(&bytes),
                            }
                            .into_block()
                        };
                        writer.write_block(&block).map_err(invalid)?;
                    }
                }
                report.frames_written += 1;
            }
        }
        Ok(())
    })?;
    Ok(report)
}
