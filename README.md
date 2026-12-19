# OT PCAP Processor

OT PCAP Processor is a Rust command-line collector for passive BACnet/IP, BACnet MS/TP, and Modbus/TCP traffic. It reads saved PCAP and PCAPNG captures, live capture streams from `tcpdump`, `tshark`, or `dumpcap`, a local interface, or an active-mode `rpcapd` connection. It reports discovered devices and conversations, writes Graphviz and Corona RDF network maps, and exports metrics and communication logs over OTLP/HTTP.

For complete, reproducible examples of the terminal summary, DOT graph, Corona Turtle, OTLP metrics, OTLP logs, and Alloy output, see the [output guide](docs/outputs.md).

The Python distribution provides native Python bindings and the `ot-pcap-processor` executable. Rust applications can use the `ot_pcap_processor::Analyzer` library.

Python 3.9 through 3.15 are checked in CI on Linux and macOS.

```python
from ot_pcap_processor import analyze_capture, anonymize_capture

summary = analyze_capture("capture.pcapng")
print(summary["total_packets"], summary["skipped_frames"])

anonymize_capture("first.pcap", "first-anonymous.pcap", map_path="site-map.json")
anonymize_capture("second.pcap", "second-anonymous.pcap", map_path="site-map.json")
```

See [the Python API guide](docs/python.md) for streaming observations, map management, and graph exports.

## BVLC control and data traffic

IPv4 and IPv6 BVLC observations expose all 24 defined functions, including BBMD tables, foreign-device registration, result codes, forwarded senders, and VMAC resolution. The envelope stays available alongside decoded application traffic. Rust, Python, and Wasm consumers share the same API; see the [BVLC integration and migration guide](docs/bvlc.md).

## Install

Install the published release from PyPI:

```sh
uv tool install ot-pcap-processor
# or inside a Python virtual environment:
python -m pip install ot-pcap-processor
```

To install this checkout, use `uv tool install .` or `python -m pip install .` in a virtual environment. Building from a source distribution requires Rust 1.96.1 or newer. Prebuilt wheels do not require Rust. For Rust development, run `cargo build --release --locked`.

## Anonymize captures with a reusable map

```sh
# Create a random address/subnet map while writing the first anonymized capture.
ot-pcap-processor anonymize first.pcap -o first-anon.pcap --map site-map.json

# Reuse and extend the same map. Previously seen nodes keep their anonymous addresses;
# newly seen hosts join the already assigned anonymous subnet.
ot-pcap-processor anonymize second.pcapng -o second-anon.pcapng --map site-map.json

# An explicit CIDR overrides inferred subnet evidence, and is saved in the map.
ot-pcap-processor anonymize first.pcap -o first-anon.pcap \
  --map another-site.json --subnet 192.168.0.0/16

# Omitting --map uses a persistent cache shared by subsequent invocations.
ot-pcap-processor anonymize capture.pcapng -o capture-anon.pcapng
```

The command scans directed-broadcast evidence before assigning addresses, so a broadcast late in a capture can establish the subnet for earlier packets. It recognizes common `/24`, `/16`, and `/8` broadcasts and infers non-octet prefixes when the sender and broadcast address provide that evidence. Broadcast addresses do not uniquely specify every subnet mask: use repeatable `--subnet CIDR` arguments for known networks. Without evidence, defaults are IPv4 `/24` and IPv6 `/64`; `--ipv4-prefix` and `--ipv6-prefix` configure new maps. These rules and inferred networks persist alongside original-to-anonymous subnet and host translations. Existing assignments take precedence over later inference, and incompatible changes to an established map's rules are rejected.

IPv4 anonymous subnets are randomly allocated within `10.0.0.0/8`; very broad `/8`–`/11` networks use synthetic unicast space because multiple such networks cannot fit into a private `/8`. IPv6 targets use `fd00::/8`. Subnet allocations and individual host assignments avoid collisions, retain prefix lengths, and preserve network/broadcast addresses and well-known multicast/unspecified addresses. Ethernet/ARP MACs, IPv4/IPv6 headers, supported BACnet/IP BVLL tables and original senders, NPDU addresses and network-number messages, and native MS/TP addresses are translated consistently. IP, TCP/UDP/ICMP checksums and MS/TP CRCs are regenerated. PCAP/PCAPNG format, timestamps, sections and interfaces are retained; capture comments, interface names, name-resolution records, secrets and other nonessential metadata are removed.

`--map-output` is an alias for `--map`: both read an existing JSON map if present and atomically save the extended map to that path. The default cache is `$XDG_CACHE_HOME/ot-pcap-processor/anonymization-map.json`, or `~/.cache/ot-pcap-processor/anonymization-map.json` when XDG is unset. The CLI locks the map during a run, writes it with private file permissions, and refuses to overwrite an existing output capture. The map contains original identities and is a separate artifact from the capture intended for sharing. Use a different map file for an independent anonymization domain.

For native MS/TP captures with a known network number, supply `--mstp-network N` on each capture to associate the local serial MACs with that BACnet network, including matching routed NPDU addresses seen in other captures. Without it, native serial captures share the map's `local` MAC namespace. Master and slave address ranges and token/broadcast semantics are retained. Six-byte routed NPDU MACs are treated as BACnet/IP endpoints by default; use `--bacnet-ethernet-network N` for networks carrying six-byte Ethernet MACs instead. These interpretation choices persist in the map.

By default, BACnet object identifiers, application strings and property values are retained. On a new map, `--device-ids` additionally randomizes standard Device object identifiers in announcements and supported object/property references; this policy persists for subsequent runs. With that policy enabled, bounded Who-Is requests and segmented BACnet payloads are skipped because their semantics require additional range translation or reassembly. IP fragments, IPv4 options, IPv6 extension headers, unsupported link/transport formats and malformed/truncated records are omitted with a counted warning instead of copying original frames. This is address/identifier anonymization, not arbitrary application-payload redaction. Inputs are uncompressed, seekable PCAP or PCAPNG files; output format follows the input format.

Rust callers can use `anonymize::anonymize_capture` with `AnonymizationMap::load`/`save` and inspect `AnonymizationReport` for written/skipped counts and reasons. The map stores unique identities and network assignments; packet processing retains one bounded capture record at a time.

Service names are available without a capture through `BacnetService::lookup(BacnetServiceClass::Confirmed, 6)` in Rust and `service_name(6, confirmed=True)` in Python. Observations and aggregate counters share the same BACnet 2024 registry, including historical names. See [service-name coverage and migration](docs/service-names.md).

## WebAssembly and portable Rust

Wasm adapters can depend on the published crate with `default-features = false`; CLI/networking dependencies are optional. See [the Wasm guide](docs/wasm.md) for feature selection, in-memory anonymization, and Who-Is instance bounds. Native CLI and Python builds keep their existing defaults.

## Rust streaming API

Rust consumers can call `Analyzer::read_capture_observations(reader, |analyzer, observation| { ...; Ok(()) })` to stream typed BACnet/IP `BacnetObservation` values from PCAP or PCAPNG while the existing aggregate counters continue updating. `ingest_frame_at_with_observation` provides the same observation for an individual captured frame. The callback runs before the next frame is read and can stop ingestion by returning an error; observations are not queued or transaction-deduplicated.

Each observation separates logical BACnet source/destination addresses from the outer IP/UDP endpoints. Routed addresses retain NPDU network numbers and MAC bytes; local BACnet/IP MACs include the UDP port. Forwarded-NPDU observations use the embedded original sender unless an NPDU source overrides it. Local, remote-network, and global broadcasts have distinct address variants. Observations carry a one-based packet index across the analyzer's lifetime and a capture timestamp, which is `None` for untimestamped PCAPNG Simple Packet Blocks.

`message_kind`, `service`, and `invoke_id` distinguish confirmed/unconfirmed requests from acknowledgments, responses, errors, and network messages. Service choices retain numeric codes and readable names, including unknown choices. `request_details` decodes ReadProperty, WriteProperty, ReadPropertyMultiple, and WritePropertyMultiple into object specifications containing their property identifiers and optional array indices. A multiple-property request produces one observation; deduplicate `(object_type, instance)` **within that observation** when counting requests per object. Unsupported services, malformed parameters, and successfully decoded references have distinct outcomes.

Segmentation reassembly is currently unsupported. Every segmented request, including its final fragment, exposes segmentation metadata and `BacnetRequestDetails::Incomplete`, with no potentially misleading property references. Use `observation.is_complete_request()` before counting complete requests, and inspect `request_details` separately for malformed supported-service parameters. Repeated requests and repeated fragments remain visible. The library API documentation includes an aggregation example. Existing aggregate maps and the OTLP communication event queue retain their prior behavior; consumers can export and acknowledge events, or acknowledge unused events, from the callback.

## BACnet MS/TP

Native MS/TP PCAP and PCAPNG captures (`LINKTYPE_BACNET_MS_TP`, 165) use the same file and streaming commands as IP captures. The decoder validates header and data CRCs, handles extended COBS/CRC-32K data frames, and distinguishes Token, Poll For Master, Reply To Poll For Master, Test Request/Response, Reply Postponed, reserved, and proprietary frame types. BACnet data frames reuse the NPDU/APDU and property-reference decoders. The CLI summary includes frame-type counts, token passes, complete observed rotations, chain discontinuities, repeated token passes, and rotation timing. OTLP includes bus-scoped `mstp_*` counters.

Rust consumers use `Analyzer::read_capture_link_observations` (or `ingest_frame_at_with_link_observation`) to receive `CaptureObservation::BacnetIp`, `::Mstp`, and `::InvalidMstp` events. An `MstpObservation` retains the physical one-byte source/destination MACs, decoded frame data, a proprietary vendor ID when present, and an optional `bacnet` payload. That payload is a `BacnetObservation<u8>`: it has the same logical addresses, service classification, request references, and segmentation behavior as the IP API, with serial MACs as its outer endpoints. The existing IP-only observation API keeps its socket endpoint types and callback behavior.

`Analyzer::mstp_buses` separates link counters from application messages. Bus IDs identify the capture read, PCAPNG section, and interface; station addresses on different buses do not share token state. Direct frame ingestion uses the all-zero bus ID; use separate analyzers for independent live serial streams. Valid data frames contribute one BACnet message, while control frames contribute one `mstp` message. A valid link frame containing a malformed NPDU exposes `npdu_error`; invalid link frames and unsupported COBS types have separate counters and typed error events.

A complete observed rotation requires a contiguous chain of distinct token senders returning to its starting MAC. Missing or repeated token passes and invalid link frames break the chain. Polling and data frames do not break it. Timing runs from the first token pass to the returning pass, excludes the anchor's next hold time, and is absent for missing or decreasing timestamps. Captured passes are not proof of receipt or a healthy configured ring, and incomplete chains are not counted as complete rotations. Token state retains at most 128 visited masters per bus, rather than a token history.

Root-level `.pcap`/`.pcapng` captures, JSON translation maps, and JSON map locks are excluded from published source packages. Tests synthesize their own frames; the optional local-capture comparison can be run with `cargo test --test mstp_observations local_capture_matches_wireshark_frame_counts -- --ignored`.

## Process a capture

```sh
# Print a summary and save a network map.
ot-pcap-processor file capture.pcapng --graph network.dot --corona network.ttl

# Convert the DOT map to SVG if Graphviz is installed.
dot -Tsvg network.dot -o network.svg

# Send metrics to an OTLP/HTTP receiver as well.
ot-pcap-processor file capture.pcap --otlp-endpoint http://127.0.0.1:4318

# Produce BACnet metrics in the earlier Python collector's RDF model.
ot-pcap-processor file capture.pcap --corona-compat legacy-metrics.ttl
```

The graphs show observed traffic, with edge counts and BACnet device IDs learned from I-Am messages. The Turtle file uses the [Corona network standard](https://github.com/ACE-IoT-Solutions/corona-network-standard) `net:CommunicationEdge` and `net:MessageObservation` terms to retain per-message counts. Neither output infers physical cabling or switch topology.

Modbus/TCP clients and servers are separate nodes. A significant Unit ID (1–247) creates a logical downstream unit and a gateway routing link; Unit ID 0 or 255 uses the TCP server node directly. A passive Unit ID observation suggests a gateway but does not prove the downstream wire is RTU. The [Modbus/TCP implementation guide](https://modbus.org/docs/Modbus_Messaging_Implementation_Guide_V1_0b.pdf) describes these Unit ID conventions. BACnet routed addresses and announced device instances also appear in the topology.

### Damaged or truncated captures

Malformed packet records, snapshot-truncated packets, invalid timestamps, unknown PCAPNG interface references, and wholly undecodable frames are skipped. Processing resumes at the next trustworthy record boundary, and the CLI summary prints a warning with the skipped-frame total and a reason breakdown. Graph/RDF and OTLP exports still contain the successfully processed traffic. Library callers can inspect `Analyzer::skipped_frames` and `skipped_frame_reasons`; OTLP exposes `ot_skipped_frames_total` and `ot_skipped_frames_by_reason_total` when frames were skipped.

A truncated final record is counted once and preserves the earlier results. If a corrupted length makes the next boundary unknowable, the reader preserves preceding results and sets `capture_stopped_early`; the summary warns that the number of remaining frames is unknown. Invalid file headers, invalid section/interface metadata, real input I/O errors, and callback errors remain errors. Skipped records break pending MS/TP token chains so a missing token cannot produce a misleading complete rotation. The per-packet callback runs for skipped records with updated counters; observation callbacks also expose malformed BVLC envelopes and MS/TP link error events when their metadata can be recovered.

### Validate Corona RDF

The exported Turtle is checked in CI with the merged upstream `corona-network-tool validate` command and its packaged network ontology and SHACL shapes. The CI fixture contains a BACnet broadcast and a Modbus/TCP request addressed to a downstream Unit ID. A second check, `scripts/validate_corona_topology.py`, rejects undefined `net:` terms that SHACL may not flag. To validate your own capture with the upstream tool:

```sh
git clone https://github.com/ACE-IoT-Solutions/corona-network-standard.git
(cd corona-network-standard && uv sync --python 3.11 --no-dev)
ot-pcap-processor file capture.pcapng --corona network.ttl
(cd corona-network-standard && uv run --no-sync --python 3.11 corona-network-tool validate "$(pwd)/../network.ttl")
```

Validation confirms that the RDF meets the upstream network shapes. It does not verify that passively inferred device identities or network links match the physical installation.

With `--otlp-endpoint`, the collector sends cumulative metrics to `/v1/metrics` and communication-pair log records to `/v1/logs`. Each unordered pair of protocol endpoints produces a log on first observation and again on the next observation at least one hour later. The interval uses capture timestamps, including for saved PCAP and RPCAP. Active BACnet broadcast traffic uses the same cadence for a device-to-broadcast pair, with a logical broadcast endpoint such as `broadcast@10.0.0.255` or `65535:broadcast`. Routed packets with a logical device destination retain that device edge and also count their on-wire broadcast edge. Each directed edge counts every decoded message type in `ot_edge_messages_total` with `protocol`, `source_device`, `destination_device`, and `message` attributes. Each device node has `ot_node_sent_messages_total`, `ot_node_received_messages_total`, and `ot_node_messages_total` split by direction and message type. Gateway node counters describe the Modbus/TCP messages received from clients and sent back to them; downstream unit counters describe the logical Unit ID endpoint. The Turtle output retains these node counts as well as edge counts. `ot_topology_node_info` and `ot_gateway_unit_info` expose node types and routing links. The log body is `ot.communication.observed`, with `protocol`, `device_a`, and `device_b` attributes. Configure the OTLP receiver for both metrics and logs.

## Read a live PCAP or PCAPNG stream

```sh
tcpdump -i eth0 -U -s 0 -w - 'udp port 47808 or tcp port 502' \
  | ot-pcap-processor pipe

# TShark and Wireshark's dumpcap write PCAPNG by default.
tshark -i eth0 -f 'udp port 47808 or tcp port 502' -F pcapng -w - \
  | ot-pcap-processor pipe

dumpcap -i eth0 -f 'udp port 47808 or tcp port 502' -w - \
  | ot-pcap-processor pipe

# Export cumulative metrics after 30 seconds of packet activity and at EOF.
tcpdump -i eth0 -U -s 0 -w - 'udp port 47808 or tcp port 502' \
  | ot-pcap-processor pipe --otlp-endpoint http://127.0.0.1:4318
```

Without an OTLP endpoint, `pipe` prints a summary when the input ends. The endpoint can be a base URL or a URL ending in `/v1/metrics`. Every mode accepts comma-separated `--bacnet-ports` and `--modbus-ports` options; defaults are UDP 47808 and TCP 502. The file and pipe modes detect PCAP versus PCAPNG from the stream header, so no format flag or file extension is required. Pipe mode processes complete packets as they arrive, without waiting for EOF.

## Run as a local capture daemon

```sh
ot-pcap-processor daemon --interface eth0 \
  --otlp-endpoint http://127.0.0.1:4318
```

The process stays in the foreground for a service manager. It launches `tcpdump` with a filter matching the configured protocol ports. The host needs `tcpdump` and permission to capture. Local and pipe modes send periodic metrics when packets arrive; remote RPCAP mode also sends on its timer when idle. A systemd unit (`systemd/ot-pcap-processor.service`) and a Podman Compose example (`deploy/compose.local.yaml`) are included in the source distribution.

## Receive remote captures from rpcapd

Run the collector in active RPCAP mode:

```sh
ot-pcap-processor daemon \
  --rpcap-listen 0.0.0.0:2003 \
  --rpcap-data-port 2004 \
  --rpcap-interface eth0 \
  --rpcap-allow-peer 192.0.2.10 \
  --otlp-endpoint http://127.0.0.1:4318
```

Here `eth0` names an interface **on the remote rpcapd host**, and `192.0.2.10` is that host's source IP as seen by the collector. Configure the remote `rpcapd` in active mode to connect to the collector on TCP 2003; the collector also needs TCP 2004 reachable for the packet data connection. For a null-auth test on an isolated network, the remote command is typically:

```sh
rpcapd -a collector.example.com,2003 -v -n
```

The listener accepts one capture session at a time, reconnecting after a session ends. It requests a remote capture filter compiled by `tcpdump`; if `tcpdump` is unavailable, it still filters locally but the remote host sends all captured frames. RPCAP authentication can use `--rpcap-user USER` with `RPCAP_PASSWORD` set in the environment. Standard RPCAP control and packet channels are not encrypted; use a private network or a protected tunnel for remote deployments. `--rpcap-allow-peer` is required when listening on a non-loopback address.

## Podman deployment

The `Containerfile` includes the processor and `tcpdump`. Both examples include Grafana Alloy, which receives the processor's OTLP/HTTP metrics and logs on port 4318. The sample [`deploy/config.alloy`](deploy/config.alloy) prints metric summaries and detailed communication logs to the Alloy container logs so you can confirm ingestion. Edit its `output` block to route them to your chosen Alloy exporters. The example enables Alloy's experimental level for its debug exporters. The Alloy UI is available on `http://127.0.0.1:12345`; ports 4318 and 12345 bind to host loopback only. No Prometheus backend or format conversion is required for these examples.

**Remote capture:**

```sh
cp deploy/rpcap.env.example deploy/rpcap.env
# Edit RPCAP_PEER_IP and RPCAP_INTERFACE.
podman compose --env-file deploy/rpcap.env -f deploy/compose.rpcap.yaml up --build -d
```

Inspect received metrics and communication events with `podman compose -f deploy/compose.rpcap.yaml logs alloy`.

Expose TCP 2003 and 2004 to the remote `rpcapd` host. This mode runs without capture capabilities in the container.

**Local capture on Linux:**

```sh
cp deploy/local.env.example deploy/local.env
# Edit CAPTURE_INTERFACE.
sudo podman compose --env-file deploy/local.env -f deploy/compose.local.yaml up --build -d
```

Inspect received metrics and communication events with `sudo podman compose -f deploy/compose.local.yaml logs alloy`.

The local example uses host networking and grants `NET_RAW` and `NET_ADMIN` for `tcpdump`. It is intended for a rootful Linux Podman host. `podman compose` requires an installed Compose provider.

## Metrics and decoder scope

OTLP exports include per-node sent and received counts, per-source and per-edge decoded message counts, BACnet broadcast/routed/forwarded counts, BACnet service counters, Modbus request/response/exception counters, topology nodes and gateway links, discovered BACnet device and Modbus unit gauges, and malformed input counts. Counters describe what this process has observed; they reset when it restarts. The topology and per-source BACnet counters draw on the earlier Corona PCAP processor and packet-capture agent designs.

- Input is uncompressed PCAP or PCAPNG. PCAPNG Enhanced, Simple, and legacy Packet Blocks are supported, including multiple interfaces and sections. Per-interface timestamp resolution and offset are applied to Enhanced and legacy Packet Blocks. Simple Packet Blocks have no timestamp; they use the preceding packet's timestamp in that section, or the current clock if there is none. Ethernet, raw IPv4/IPv6, Linux cooked v1/v2, and BSD loopback link types are supported.
- BACnet decoding uses the published ACE `rusty-bacnet` 0.19.3 crates (`ace-bacnet-*`), selected together with Cargo aliases that preserve the `bacnet_*` library imports. See [service-name integration](docs/service-names.md).
- Modbus/TCP MBAP and PDU decoding use `rustmod-core`. The TCP assembler handles in-order segments, overlap, retransmission, and multiple ADUs in one segment. Out-of-order gaps reset the pending flow instead of reordering traffic.
- BACnet segmented APDUs are classified but not reassembled. BACnet/SC, directly captured MS/TP, and BACnet/IPv6 BVLL are outside this version.

CI builds and functionally tests installable wheels and an sdist, then uploads a combined artifact with checksums. A separate release workflow is prepared for PyPI Trusted Publishing. Build retrieval, publisher setup, and release steps are in [`docs/releasing.md`](docs/releasing.md) in the source distribution.

## Performance comparison

On an Apple Mac16,8 with 48 GiB RAM (macOS 26.6.2), a BACnet PCAP of 6,680 packet records was repeated ten times to 66,800 records (5.79 MB). Both collectors read the capture and wrote the earlier Python collector's BACnet metric RDF model, with no OTLP receiver. After one warmup, five alternating runs gave these median wall times:

| Collector | Median time | Output size |
| --- | ---: | ---: |
| This Rust collector, release build with `--corona-compat` | 0.097 s | 6,084 bytes |
| Earlier Python `corona-pcap-processor` at `ebfae89` | 5.760 s | 6,755 bytes |

The Rust CLI was **59.6× faster in this end-to-end run**. The generated Turtle files have different ordering, but both parse to the same 111 RDF triples, with zero missing or extra triples. The Python decoder yielded 66,360 of the 66,800 repeated packet records; the Rust compatibility accumulator reproduces the resulting BACnet metrics. The benchmark checks RDF equality before and after timing, so a semantic mismatch fails the run. These figures compare full CLI paths on this capture, not isolated parser throughput.

To reproduce with a checkout of the earlier Python collector and its `uv` environment:

```sh
git clone https://github.com/ACE-IoT-Solutions/corona-pcap-processor.git ../corona-pcap-processor
(cd ../corona-pcap-processor && git checkout ebfae89 && uv sync --frozen --python 3.11)
cargo build --release --locked
python3 scripts/benchmark_corona.py ../corona-pcap-processor/sample-pcap.pcap \
  --python-repo ../corona-pcap-processor --repeat 10 --runs 5 --warmups 1
```
