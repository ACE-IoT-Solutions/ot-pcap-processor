//! Record framing independent of packet validation, so a bad packet cannot stall the parser.

use pcap_file::Endianness;
use std::io::{self, Read};

/// Why a capture frame was skipped. Counts are aggregated rather than retaining packet history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CaptureSkipReason {
    InvalidRecord,
    MalformedFrame,
    TruncatedRecord,
    OversizedRecord,
    TruncatedPacket,
    InvalidTimestamp,
    UnknownInterface,
}

impl std::fmt::Display for CaptureSkipReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::MalformedFrame => "malformed packet data",
            Self::InvalidRecord => "invalid capture record",
            Self::TruncatedRecord => "truncated capture record",
            Self::OversizedRecord => "oversized capture record",
            Self::TruncatedPacket => "truncated captured packet",
            Self::InvalidTimestamp => "invalid timestamp",
            Self::UnknownInterface => "unknown capture interface",
        })
    }
}

pub(crate) enum CaptureRecord {
    Bytes(Vec<u8>),
    Skipped(CaptureSkipReason),
}

// Matches the previous reader's 8 MB buffer limit, without allocating from untrusted lengths.
const MAX_RECORD: usize = 8_000_000;

pub(crate) struct RecordReader<R> {
    reader: io::BufReader<R>,
    ended: bool,
    invalid_boundary: bool,
}

impl<R: Read> RecordReader<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader: io::BufReader::new(reader),
            ended: false,
            invalid_boundary: false,
        }
    }

    pub fn stopped_at_invalid_boundary(&self) -> bool {
        self.invalid_boundary
    }

    pub fn header(&mut self, length: usize) -> io::Result<Vec<u8>> {
        let mut bytes = vec![0; length];
        self.reader.read_exact(&mut bytes)?;
        Ok(bytes)
    }

    pub fn next_pcap(&mut self, endian: Endianness) -> io::Result<Option<CaptureRecord>> {
        self.next(16, |prefix| {
            Some(16_u64 + u64::from(u32_at(prefix, 8, endian)))
        })
    }

    pub fn next_pcapng(&mut self, endian: Endianness) -> io::Result<Option<CaptureRecord>> {
        self.next(12, |prefix| {
            let endian = if prefix[..4] == [0x0a, 0x0d, 0x0d, 0x0a] {
                match prefix[8..12] {
                    [0x1a, 0x2b, 0x3c, 0x4d] => Endianness::Big,
                    [0x4d, 0x3c, 0x2b, 0x1a] => Endianness::Little,
                    _ => return None,
                }
            } else {
                endian
            };
            let length = u32_at(prefix, 4, endian);
            (length >= 12 && length.is_multiple_of(4)).then_some(u64::from(length))
        })
    }

    fn next(
        &mut self,
        prefix_len: usize,
        length: impl FnOnce(&[u8]) -> Option<u64>,
    ) -> io::Result<Option<CaptureRecord>> {
        if self.ended {
            return Ok(None);
        }
        let mut bytes = vec![0; prefix_len];
        let read = read_up_to(&mut self.reader, &mut bytes)?;
        if read == 0 {
            self.ended = true;
            return Ok(None);
        }
        if read != prefix_len {
            self.ended = true;
            return Ok(Some(CaptureRecord::Skipped(
                CaptureSkipReason::TruncatedRecord,
            )));
        }
        let Some(length) = length(&bytes) else {
            // There is no trustworthy next boundary. Preserve preceding results, without
            // guessing that arbitrary packet payload bytes are another capture record.
            self.ended = true;
            self.invalid_boundary = true;
            return Ok(Some(CaptureRecord::Skipped(
                CaptureSkipReason::InvalidRecord,
            )));
        };
        if length > MAX_RECORD as u64 {
            let remaining = length - prefix_len as u64;
            let drained = io::copy(&mut self.reader.by_ref().take(remaining), &mut io::sink())?;
            self.ended = drained != remaining;
            return Ok(Some(CaptureRecord::Skipped(if self.ended {
                CaptureSkipReason::TruncatedRecord
            } else {
                CaptureSkipReason::OversizedRecord
            })));
        }
        bytes.resize(length as usize, 0);
        if read_up_to(&mut self.reader, &mut bytes[prefix_len..])? != bytes.len() - prefix_len {
            self.ended = true;
            return Ok(Some(CaptureRecord::Skipped(
                CaptureSkipReason::TruncatedRecord,
            )));
        }
        Ok(Some(CaptureRecord::Bytes(bytes)))
    }
}

fn read_up_to(reader: &mut impl Read, mut bytes: &mut [u8]) -> io::Result<usize> {
    let length = bytes.len();
    while !bytes.is_empty() {
        match reader.read(bytes) {
            Ok(0) => break,
            Ok(read) => bytes = &mut bytes[read..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(length - bytes.len())
}

fn u32_at(bytes: &[u8], offset: usize, endian: Endianness) -> u32 {
    let value = bytes[offset..offset + 4].try_into().unwrap();
    match endian {
        Endianness::Big => u32::from_be_bytes(value),
        Endianness::Little => u32::from_le_bytes(value),
    }
}
