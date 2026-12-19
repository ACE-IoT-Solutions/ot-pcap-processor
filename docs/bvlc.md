# BVLC observations and downstream integration

Version 0.9.0 exposes the BVLC envelope alongside each BACnet/IP observation. It uses the ACE 0.19.3 codec's BACnet 2024 function registry: 12 IPv4 functions (type `0x81`, codes 0–11) and 12 IPv6 functions (type `0x82`, codes 0–10 and 12). Function codes must be interpreted together with the BVLC type.

## Coverage

| Family | Decoded functions |
| --- | --- |
| IPv4 | Result; Write BDT; Read BDT and ACK; Forwarded-NPDU; Register-Foreign-Device; Read FDT and ACK; Delete-FDT-Entry; Distribute-Broadcast-To-Network; Original-Unicast-NPDU; Original-Broadcast-NPDU |
| IPv6 | Result; Original-Unicast-NPDU; Original-Broadcast-NPDU; Address-Resolution; Forwarded-Address-Resolution; Address-Resolution-ACK; Virtual-Address-Resolution; Virtual-Address-Resolution-ACK; Forwarded-NPDU; Register-Foreign-Device; Delete-FDT-Entry; Distribute-Broadcast-To-Network |

`BvlcMessage` exposes result code and name, every BDT/FDT row in wire order (including duplicates), IPv4 masks, UDP ports, registration TTL, FDT TTL and remaining lifetime, forwarded original sockets, and address-resolution targets. IPv6 source and destination VMACs are on `BvlcObservation`. Empty tables and a zero registration TTL are preserved. Undefined result codes retain their numeric value and an `unknown_result_N` name.

BACnet/SC (Annex AB) is outside this UDP-envelope API. It uses a separate BVLC format over TLS-secured WebSockets, as described by the [BACnet Committee](https://bacnet.org/news/bacnet-sc-published-at-long-last/); this processor does not ingest BACnet/SC connections.

This is passive capture analysis. A captured registration, table write, or result does not prove the remote BBMD accepted it, that a table is current, or that a packet was received. Applications can correlate observations to maintain their own table or registration views.

## Rust streaming

```rust,no_run
use std::fs::File;
use ot_pcap_processor::{Analyzer, BvlcDetails, BvlcMessage};

let mut analyzer = Analyzer::default();
analyzer.read_capture_observations(File::open("capture.pcapng")?, |state, observation| {
    if let Some(envelope) = &observation.bvlc {
        match &envelope.details {
            BvlcDetails::Decoded(BvlcMessage::ReadForeignDeviceTableAck { entries }) => {
                for entry in entries {
                    println!("{} TTL={} remaining={}", entry.address, entry.ttl, entry.remaining);
                }
            }
            BvlcDetails::Malformed { error } => eprintln!("{error}"),
            BvlcDetails::Unsupported { payload } => {
                // Preserve or inspect unknown bytes under your application's policy.
                println!("Unsupported function: {} bytes", payload.len());
            }
            _ => {}
        }
    }
    state.acknowledge_events(state.pending_events().len());
    Ok(())
})?;
# Ok::<(), std::io::Error>(())
```

Both PCAP and PCAPNG work through the existing streaming APIs. `Analyzer::with_ports` configures custom BACnet UDP ports. `read_capture_link_observations` also includes native MS/TP; its nested BACnet observations have `bvlc: None`.

Control messages have `BacnetMessageKind::Bvll`, no application service, and `is_complete_request() == false`. NPDU-carrying messages retain `bvlc` while their usual network-message or APDU fields are decoded. Do not filter for application requests before collecting BVLC management traffic. Repeated captured messages remain separate observations; segmented application traffic retains the existing fragment metadata and is not reassembled.

`BvlcObservation::decode(&datagram)` decodes a standalone envelope. `BvlcFunction::lookup(bvlc_type, code)` returns numeric code, readable snake_case name, and `defined`. Known envelopes keep NPDU length without copying NPDU bytes. Capture analysis also fills NPDU header and payload lengths after successful NPDU decoding; the standalone envelope decoder leaves these inner lengths unset.

## Identity and capture context

`outer_source` and `outer_destination` retain the captured IP address and UDP port. IPv4 Forwarded-NPDU uses its embedded original sender as the logical source when no NPDU source is present. IPv6 uses three-byte VMAC logical addresses; the forwarded IPv6 original socket remains in the envelope. NPDU SNET/SADR and DNET/DADR take precedence for routed logical addresses. Local and global broadcasts remain explicit `BacnetAddress` variants.

Each BACnet observation includes `context` with `capture`, `section`, `interface`, and numeric PCAP `link_type`. Capture reads are numbered from one within an Analyzer; sections and interfaces start at zero. Direct frame ingestion uses zero for capture, section, and interface. The one-based `packet_index` spans the Analyzer's lifetime, including skipped and non-BACnet frames. `timestamp` remains absent for untimestamped Simple Packet Blocks. Downstream code can group links and report packet positions without parsing capture containers again.

## Failure and counting semantics

- `Decoded` means the BVLC envelope is valid. An invalid enclosed NPDU leaves these fields intact and sets `npdu_error`; it contributes to skipped-frame warnings and `npdu_errors`.
- `Malformed` identifies a truncated header, mismatched datagram length, or invalid layout for a defined function. Capture callbacks receive `MalformedBvll` with available header fields and an error; no partial table is returned. Processing continues at the next capture record.
- `Unsupported` preserves a valid header and raw BVLC body for unknown types or unknown, reserved, or deleted functions. These are observable but are not counted as decoded BACnet messages. Historical IPv4 function 12 and IPv6 function 11 are unsupported.

`Analyzer::bvlc_stats` is keyed by `(bvlc_type, function)` and counts datagrams, BVLC bytes including the header, malformed envelopes, unsupported envelopes, and NPDU errors. A header too short to contain a function has no per-function entry, but still increments the overall malformed count. These counters are independent of application service counters: an NPDU contributes one service/network message, and a control envelope contributes one named `bvlc_ipv4_*` or `bvlc_ipv6_*` message. There is no extra application count for an envelope.

The CLI displays per-function counts. OTLP exports `bacnet_bvlc_packets_total`, `bacnet_bvlc_bytes_total`, `bacnet_bvlc_malformed_total`, `bacnet_bvlc_unsupported_total`, and `bacnet_bvlc_npdu_errors_total`, with type, function number, and name attributes. Python `summary()["bvlc_functions"]` exposes equivalent records.

Callbacks retain no packet history. Table entries and unknown bodies are owned for the current datagram. Aggregate maps and pending communication export events still consume memory; acknowledge events when they are exported or discarded.

## Python and Wasm

```python
from ot_pcap_processor import Analyzer, bvlc_function_name, decode_bvlc

assert bvlc_function_name(0x81, 6) == "read_foreign_device_table"
assert decode_bvlc(bytes.fromhex("810000060000"))["details"]["status"] == "decoded"

def consume(event):
    if event["kind"] == "bacnet_ip":
        envelope = event["observation"]["bvlc"]
        print(envelope["function"], envelope["details"])

analyzer = Analyzer()
analyzer.read_capture("capture.pcapng", on_observation=consume)
```

Python returns the serialized Rust model: `details` has `status` (`decoded`, `unsupported`, or `malformed`) and `data`; decoded data has a `kind` discriminator. Addresses serialize as socket strings, VMACs and unknown bodies as integer arrays. Standalone `decode_bvlc` reports malformed wire data in its result. Names distinguish the two function namespaces.

The same Rust types and streaming methods are available with default features disabled for Wasm adapters. No separate BVLC implementation is required in JavaScript. The repository's Wasm smoke adapter demonstrates name lookup, standalone envelope decoding, and streaming metadata.

## Anonymization

All 24 defined layouts are handled. Embedded BDT/FDT and forwarded addresses share the outer IP map; VMACs and address-resolution targets use the routed-MAC map. Ports, masks, TTLs, result codes, lengths, timestamps, and table ordering are preserved. Checksums are regenerated. Contiguous IPv4 BDT masks from /8 through /31 contribute exact-prefix subnet evidence before address assignment, subject to established map assignments and explicit CIDRs.

Use `--bip6-network N` (Python: `bip6_network=N`) on each capture when the IPv6 BACnet network number is known. This associates local VMACs with matching routed three-byte MACs. Without it, local VMACs share the map's `local` namespace; use separate maps for unrelated sites. Existing map files continue to load and their assignments remain unchanged.

Three-byte routed MACs are treated as IPv6 VMACs, retaining their top two addressing bits. With optional Device-ID rewriting enabled, new device-derived VMAC assignments also use the translated Device instance. Previously cached assignments remain authoritative; use a fresh map if earlier independent assignments conflict with this relationship. Default address-only anonymization leaves Device identifiers and application values unchanged, as before.

Unknown/deleted layouts and malformed frames are skipped by the anonymizer, with a reason count. Unsupported application parameter rewriting and segmentation continue to follow the existing anonymization policy. BVLC support does not extend anonymization to arbitrary property values or proprietary payload formats.

## Migrating from 0.8

Consumers using Rust struct literals must add `bvlc` and `context` to `BacnetObservation`; exhaustive matches must handle `BacnetMessageKind::MalformedBvll`. Struct literals for anonymization options also need the new `bip6_network` field (or a default update). Capture callbacks can now receive malformed BVLC observations. Check `details`, `npdu_error`, and `is_complete_request()` for the layer of interest.

Control-message aggregate labels change from `bvll_N` to named `bvlc_ipv4_*` / `bvlc_ipv6_*` labels. Application service labels remain unchanged. Use the envelope's type and numeric function for stable machine classification. IPv6 application traffic now uses VMAC logical endpoints rather than treating the outer IPv6 address as the device identity. The new per-function counters include control, data, malformed, and unsupported envelopes without inflating application request counts.
