//! Persistent, subnet-aware address anonymization of PCAP and PCAPNG captures.
//! Application strings/property values remain application data, rather than being scrubbed.

use std::{
    collections::BTreeMap,
    io::{self, Read, Seek, Write},
};
#[cfg(feature = "filesystem")]
mod files;
#[cfg(feature = "filesystem")]
pub use files::{AnonymizeFileOptions, anonymize_file};
mod mapping;
mod packet;
mod stream;
pub use mapping::AnonymizationMap;
pub use packet::AnonymizeOptions;

pub(crate) fn invalid(message: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

#[derive(serde::Serialize, Debug, Default, Clone)]
pub struct AnonymizationReport {
    pub frames_read: u64,
    pub frames_written: u64,
    pub frames_skipped: u64,
    pub stopped_early: bool,
    pub skip_reasons: BTreeMap<String, u64>,
}

/// Discover broadcast subnet evidence, then rewrite the capture using a reusable map.
/// The input must be seekable; packet memory is bounded by capture record size.
/// Unsupported, malformed and fragmented IP packets are omitted and counted.
/// Segmented BACnet payloads are omitted only when Device ID rewriting
/// is enabled. Timestamps and supported link/protocol semantics are retained.
///
/// Requires the `filesystem` feature.
///
/// ```no_run
/// # #![cfg(feature = "filesystem")]
/// use std::{fs::File, io::BufReader, path::Path};
/// use ot_pcap_processor::anonymize::{anonymize_capture, AnonymizationMap, AnonymizeOptions};
/// let path = Path::new("site-map.json");
/// let mut map = if path.exists() { AnonymizationMap::load(path)? }
///     else { AnonymizationMap::default() };
/// let input = BufReader::new(File::open("input.pcapng")?);
/// let output = File::create_new("anonymous.pcapng")?;
/// let report = anonymize_capture(input, output, &mut map, &AnonymizeOptions::default())?;
/// map.save(path)?;
/// println!("{} frames anonymized; {} skipped", report.frames_written, report.frames_skipped);
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn anonymize_capture<R: Read + Seek, W: Write>(
    mut reader: R,
    writer: W,
    map: &mut AnonymizationMap,
    options: &AnonymizeOptions,
) -> io::Result<AnonymizationReport> {
    map.validate()?;
    if options.mstp_network.is_some_and(|n| n == 0 || n == 65535) {
        return Err(invalid("MS/TP network must be 1–65534"));
    }
    if options.bip6_network.is_some_and(|n| n == 0 || n == 65535) {
        return Err(invalid("BACnet/IPv6 network must be 1–65534"));
    }
    let start = reader.stream_position()?;
    stream::discover(&mut reader, map)?;
    reader.seek(io::SeekFrom::Start(start))?;
    let report = stream::transform(reader, writer, map, options)?;
    map.validate()?;
    Ok(report)
}
