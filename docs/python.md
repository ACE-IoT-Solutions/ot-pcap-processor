# Python API

Install with `python -m pip install ot-pcap-processor`. Linux x86_64 and macOS arm64 wheels support CPython 3.9–3.15 using the stable ABI; other platforms require a source build with Rust 1.96.1 or newer. Wheels include the `ot-pcap-processor` console command. There are no Python runtime dependencies.

## Service names

```python
from ot_pcap_processor import service_name

assert service_name(6, confirmed=True) == "atomic_read_file"
assert service_name(2, confirmed=False) == "unconfirmed_cov_notification"
assert service_name(34, confirmed=True) == "auth_request"
```

The lookup requires no capture and shares the registry used by observations and counters. Unknown choices return `unknown_confirmed_N` or `unknown_unconfirmed_N`. Choice values must fit in a byte. See [service-name coverage](service-names.md) for the BACnet 2024 baseline, historical choices, and renamed aggregate counters.

## BVLC metadata

`bvlc_function_name(bvlc_type, function)` names IPv4 and IPv6 functions; `decode_bvlc(data)` returns a standalone envelope dictionary. Streaming BACnet/IP events include `observation["bvlc"]` and capture/interface `context`. Control traffic is observable without an application service. See the [BVLC guide](bvlc.md) for fields, failure handling, counters, and migration.

## Analysis

```python
from ot_pcap_processor import Analyzer, analyze_capture

summary = analyze_capture("capture.pcapng")
print(summary["total_packets"], summary["skipped_frames"])

analyzer = Analyzer(bacnet_ports=[47808], modbus_ports=[502])
analyzer.read_capture("capture.pcap")
analyzer.read_capture_bytes(open("second.pcapng", "rb").read())
summary = analyzer.summary()
open("network.dot", "w").write(analyzer.graph_dot())
open("network.ttl", "w").write(analyzer.corona_turtle())
```

An analyzer accumulates counters across reads. `summary()` returns a dictionary with `total_packets`, `decoded_packets`, `malformed_packets`, `skipped_frames`, `skip_reasons`, `capture_stopped_early`, `bacnet_packets`, `modbus_messages`, `sources`, `devices`, `edges`, and `mstp_buses`. Source records include per-message counts. MS/TP statistics include token passes, rotations, discontinuities, and per-station activity. Recoverable bad records are skipped; invalid file headers and actual I/O failures raise exceptions. An unrecoverable record boundary sets `capture_stopped_early` because the remaining packet count is unknown.

The analyzer retains aggregate state, rather than packets. Communication export events are discarded by default; use `Analyzer(retain_events=True)` to collect them through `pending_events()`, then `acknowledge_events(count)` after exporting. Event timestamps use decimal strings in `time_unix_nano` to preserve their full range.

## Streaming BACnet observations

```python
from collections import Counter
from ot_pcap_processor import Analyzer

requests = Counter()

def observe(event):
    observation = event["observation"]
    if event["kind"] == "mstp":
        observation = observation["bacnet"]
    elif event["kind"] != "bacnet_ip":
        return
    if observation is None or not observation["is_complete_request"]:
        return
    details = observation["request_details"]
    if details["status"] == "decoded":
        # One request can mention an object repeatedly or contain many properties.
        objects = {(ref["object_type"], ref["instance"]) for ref in details["data"]}
        requests.update(objects)

analyzer = Analyzer()
analyzer.read_capture("capture.pcapng", on_observation=observe)
print(requests)
```

Callbacks run synchronously during ingestion and receive dictionaries. They can aggregate results without retaining observations. `analyze_capture(..., on_observation=observe)` and `read_capture_bytes(..., on_observation=observe)` also support callbacks. Exceptions from callbacks propagate unchanged and stop processing before the next frame; prior counters remain available. A callback must not call methods on the same analyzer while ingestion holds its mutable borrow. Native capture processing releases the GIL and reacquires it for callbacks.

Each event has a `kind` (`bacnet_ip`, `mstp`, or `invalid_mstp`) and an `observation`. All include a one-based `packet_index`, a `timestamp` dictionary with exact `secs` and `nanos`, and an integer `timestamp_ns`. Missing PCAPNG timestamps are `None`. Indices count all frames over the analyzer's lifetime, including skipped and non-BACnet frames.

BACnet observations include:

- Logical `source` and `destination`: `{"kind": "station", "network": number_or_none, "mac": [byte, ...]}`, or a `kind` of `local_broadcast`, `remote_broadcast` (with `network`), or `global_broadcast`. BACnet/IP MAC bytes preserve the UDP port in the last two bytes.
- Separate `outer_source` and `outer_destination`: IP socket strings including the port, or integer MS/TP MACs for nested MS/TP BACnet observations.
- `message_kind`, a dictionary with a `kind` such as `confirmed_request`, `unconfirmed_request`, `simple_ack`, or `network_message`. Network and BVLL kinds preserve their numeric fields.
- `service`: `{"choice": integer, "name": string}` or `None`; unknown choices retain their numeric code and an `unknown_confirmed_N` or `unknown_unconfirmed_N` name. Confirmed requests include `invoke_id`.
- `who_is_range`: `{"kind": "unbounded"}` or `{"kind": "bounded", "low_limit": integer, "high_limit": integer}` for valid Who-Is requests. Other services and malformed Who-Is parameters yield `None`; malformed parameters also set the detail status to `malformed`. Instance selection is independent of the logical broadcast destination.
- `segmentation`: segmented/more-follows flags, sequence number, proposed window size, and segmented-response acceptance. Reassembly is unsupported; every fragment has `is_complete_request=False`, including final fragments. Repeated captures remain separate observations.
- `request_details`: `{"status": "decoded", "data": [...]}` for ReadProperty, WriteProperty, ReadPropertyMultiple, and WritePropertyMultiple. Each object specification has `object_type`, `instance`, and `properties`, whose elements contain `property_identifier` and optional `array_index`. Other statuses are `unsupported`, `incomplete`, `not_applicable`, or `malformed` (with `data.error`). No partial references are returned on malformed parameters. `is_complete_request` reflects the APDU header and segmentation; callers should also inspect detail status.

MS/TP observations additionally include `bus` (`capture`, `section`, `interface`), `frame_type_code`, `frame_type_name`, source/destination MACs, decoded `data` bytes as a list, optional nested `bacnet`, `npdu_error`, and `token_rotation`. Rotations include packet boundaries, token-pass count, and optional `elapsed` duration. Invalid frames expose their decode error without trusting corrupt source/destination fields. Duration fields use `{secs, nanos}` throughout.

## Persistent anonymization

```python
from ot_pcap_processor import AnonymizationMap, anonymize_capture

report = anonymize_capture(
    "first.pcapng", "first-anonymous.pcapng",
    map_path="site-map.json", subnets=["10.20.0.0/16"],
)
anonymize_capture("second.pcap", "second-anonymous.pcap", map_path="site-map.json")
print(report["frames_written"], report["frames_skipped"], report["map_path"])

mapping = AnonymizationMap.load("site-map.json")
print(mapping.map_ip("10.20.1.50"))
mapping.save("site-map.json")
```

`anonymize_capture` uses the same locked persistent map and atomic output handling as the CLI. Without `map_path`, it uses `$XDG_CACHE_HOME/ot-pcap-processor/anonymization-map.json` or `$HOME/.cache/ot-pcap-processor/anonymization-map.json`. Existing output files are rejected. Maps and output captures are created with private permissions. Broadcast evidence can infer subnets; new hosts on established networks receive addresses in the same anonymous subnet.

Options are `subnets`, `ipv4_prefix`, `ipv6_prefix`, `mstp_network`, `bip6_network`, `device_ids`, `ethernet_networks`, and `bacnet_ports`; their policies match the CLI. Reports contain `frames_read`, `frames_written`, `frames_skipped`, `skip_reasons`, `stopped_early`, and the resolved `map_path`.

For standalone address translation, construct `AnonymizationMap(subnets=[...], ipv4_prefix=24, ipv6_prefix=64, device_ids=False)`. Methods include `add_subnet`, `map_ip`, `to_dict`, `to_json`, `from_json`, `load`, and `save`. File anonymization reloads the map from disk rather than using an in-memory map object. Map objects are snapshots; use `anonymize_capture` for locked concurrent file operations.

Maps contain original identities; keep them separate from shared captures. Application strings and property values are not scrubbed. Unsupported or incomplete frames can be omitted and are counted in the report. Invalid settings/maps raise `ValueError`; filesystem failures raise `OSError` subclasses.
