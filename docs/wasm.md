# Portable Rust library and WebAssembly

The published crate can be used directly by a Wasm adapter. Disable the default CLI features:

```toml
[dependencies]
ot-pcap-processor = { version = "0.9", default-features = false }
```

This exposes `Analyzer`, streaming BACnet/IP and MS/TP observations, PCAP/PCAPNG ingestion, Modbus decoding, and graph/RDF exports without CLI networking or filesystem dependencies. Feed capture bytes through `std::io::Cursor`:

```rust
use std::io::Cursor;
use ot_pcap_processor::Analyzer;

let mut analyzer = Analyzer::with_ports(vec![47808], vec![502]);
analyzer.read_capture_link_observations(Cursor::new(capture_bytes), |state, observation| {
    // Translate the observation into your application's types here.
    // Discard communication export events if they aren't needed.
    state.acknowledge_events(state.pending_events().len());
    Ok(())
})?;
```

Build your adapter with `wasm-pack build --target web`. Its `Cargo.toml` and ordinary crates.io dependency replace downstream archive extraction and manifest rewriting. The processor supplies the Rust decoding API; the adapter chooses its JavaScript exports and application data model. This crate does not replace the calculator's application-specific adapter.

The `wasm32-unknown-unknown` library uses a JavaScript clock through `web-time` for APIs that need wall time. Explicit capture timestamps remain unchanged; untimestamped PCAPNG observations retain `None`. Node.js, browsers, and Web Workers with standard JavaScript clock APIs are supported. These Wasm builds use wasm-bindgen, rather than a standalone WASI runtime.

## Optional in-memory anonymization

```toml
[dependencies]
ot-pcap-processor = { version = "0.9", default-features = false, features = ["anonymize", "wasm-js"] }
```

Call `anonymize::anonymize_capture` with a `Cursor` input and `Vec<u8>` output. Keep an `AnonymizationMap` in memory or serialize it with serde/serde_json for persistence in your application's storage. `wasm-js` enables getrandom's JavaScript crypto backend when anonymization is enabled. A working Web Crypto API is required. The map format and subnet inference are shared with native builds.

## Feature selection

| Feature | Behavior |
| --- | --- |
| Default (`cli`) | Existing native executable, CLI networking, filesystem map persistence, and anonymization |
| No default features | Portable capture analysis and observations |
| `anonymize` | In-memory capture anonymization and serializable maps |
| `wasm-js` | JavaScript entropy backend for optional anonymization |
| `filesystem` | Native map load/save and locked atomic file anonymization; enables `anonymize` |
| `python` / `python-extension` | Native Python bindings; enables CLI dependencies |

Native `cargo install ot-pcap-processor` continues to build the executable. Python wheels retain their CLI and bindings. For Wasm, disable defaults; the native CLI and Python extension are not Wasm targets.

## Who-Is bounds and broadcast scope

`BacnetObservation::who_is_range` is available for BACnet/IP and nested MS/TP BACnet observations:

```rust
use ot_pcap_processor::BacnetWhoIsRange;

match observation.who_is_range {
    Some(BacnetWhoIsRange::Unbounded) => { /* no instance limits on the wire */ }
    Some(BacnetWhoIsRange::Bounded { low_limit, high_limit }) => {
        /* inclusive wire limits, including valid zero limits */
    }
    None => { /* another service, or malformed Who-Is parameters */ }
}
```

A global broadcast destination does not imply an unbounded query. Use these bounds for instance-selection policy, and the logical destination for broadcast-routing scope. Malformed Who-Is requests expose `BacnetRequestDetails::Malformed` and no range; no partial bounds are returned. The underlying codec accepts and preserves unusual upper limits above the standard maximum instance, so callers can apply their own policy without losing captured values.

The field serializes as `{"kind":"unbounded"}`, `{"kind":"bounded","low_limit":10,"high_limit":20}`, or null. It is also included in Python streaming observations. This observation field addition is released in 0.7.0.

## Verification

CI cross-compiles the portable crate, runs its native library tests with defaults disabled, and executes a wasm-pack adapter in Node. Runtime checks cover BACnet/IP, Modbus, MS/TP, corrupt frames, custom ports, empty captures, untimestamped PCAPNG, Who-Is metadata, and in-memory anonymization with JavaScript randomness.

From a repository checkout:

```sh
rustup target add wasm32-unknown-unknown
cargo check --locked --no-default-features --lib --target wasm32-unknown-unknown
wasm-pack build tests/wasm --target nodejs --out-dir ../../target/wasm-smoke --no-pack --no-opt --locked
node scripts/test_wasm.mjs
```

## BVLC envelopes

The portable API includes typed IPv4/IPv6 BVLC metadata, function lookup, standalone envelope decoding, and capture/interface context. Control messages and malformed or unsupported envelopes remain observable. See the [BVLC integration and migration guide](bvlc.md); the Node smoke test exercises all 24 defined functions.
