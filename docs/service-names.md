# BACnet service-name coverage

This integration uses ACE rusty-bacnet v0.19.3's service registry, checked against ASHRAE 135-2024 Clauses 21.2/21.3 and the upstream documented errata. It covers the 29 current confirmed services, 15 unconfirmed services, and six historical confirmed choices retained for older captures. Historical choices are ReadPropertyConditional (13), VT-Open/Close/Data (21–23), Authenticate (24), and RequestKey (25). AuthRequest is confirmed choice 34.

Naming a service does not imply full payload decoding, reassembly, or device support. Existing object/property-reference and Who-Is detail decoding retain their documented scope.

## Published dependency packages

The ACE [v0.19.3 release](https://github.com/ACE-IoT-Solutions/rusty-bacnet/releases/tag/v0.19.3) publishes the Rust packages as `ace-bacnet-*` on crates.io. This crate selects all six decoding packages at exactly 0.19.3 using Cargo aliases, for example:

```toml
bacnet-types = { package = "ace-bacnet-types", version = "=0.19.3" }
```

The `bacnet_*` Rust imports stay unchanged. These are registry dependencies; no Git pins, local source checkout, or downstream manifest patches are required. Consumers that also directly depend on BACnet types should select the ACE packages consistently to avoid mixing type identities from separate packages.

## Public lookup without a packet

```rust
use ot_pcap_processor::{BacnetService, BacnetServiceClass};

let service = BacnetService::lookup(BacnetServiceClass::Confirmed, 6);
assert_eq!(service.choice, 6);
assert_eq!(service.name, "atomic_read_file");
assert_eq!(BacnetService::lookup(BacnetServiceClass::Unconfirmed, 2).name,
           "unconfirmed_cov_notification");
```

`BacnetServiceClass` re-exports upstream `ServiceClass`. Its allocation-free `name(choice)` lookup returns the upstream uppercase name or `None`; `BacnetService::lookup` returns the same lowercase snake-case names as observations and includes an explicit fallback for every unknown choice.

Python exposes `service_name(choice, confirmed=True/False)`. A Wasm adapter can wrap the Rust lookup to suit its JavaScript API. The calculator should preserve `observation.service.name` alongside the numeric choice, then format it for display; it no longer needs a partial service-number lookup table.

## Aggregate counter migration

Every service-bearing request, acknowledgment, error, and segment uses the observation's decoded service identity for counters. Confirmed requests use `_request`, acknowledgments use `_response`, and errors use `_error`. Unconfirmed counters use the service name directly.

Examples:

| Previous counter | New counter |
| --- | --- |
| `service_6_request` | `atomic_read_file_request` |
| `service_6_response` | `atomic_read_file_response` |
| `apdu_2` for AtomicReadFile Simple ACK | `atomic_read_file_response` |
| `unconfirmed_3` | `unconfirmed_event_notification` |
| `service_34_request` | `auth_request_request` |
| `service_200_request` | `unknown_confirmed_200_request` |
| `unconfirmed_200` | `unknown_unconfirmed_200` |

Existing correctly named counters, including `read_property_request`, `read_property_response`, `who_is`, `i_am`, and `unconfirmed_cov_notification`, retain their names. Segmented requests and responses use explicit `_request_fragment` and `_response_fragment` counters, so they do not inflate complete-request or complete-response buckets. They remain incomplete observations and captured PDUs; naming them does not reassemble or deduplicate transactions. Segment ACKs, Rejects, and Aborts do not carry a service choice, so no service identity is invented for them.

The legacy Corona compatibility accumulator deliberately preserves its earlier collector behavior. It is separate from the current Analyzer aggregate counters.

Tests independently enumerate all 50 current/historical service names, then exercise every possible choice byte for both request classes and all confirmed acknowledgment/error classes. They compare public lookups, streamed observations, and aggregate keys; unknown codes retain their numeric identity. Native, MS/TP, Python, and Wasm checks cover the screenshot's missing labels and the added historical/AuthRequest names.
