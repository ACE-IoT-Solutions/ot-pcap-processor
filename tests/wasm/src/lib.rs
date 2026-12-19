use ot_pcap_processor::{
    Analyzer,
    anonymize::{AnonymizationMap, AnonymizeOptions, anonymize_capture},
};
use serde_json::json;
use std::io::Cursor;
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn analyze(bytes: &[u8]) -> Result<String, JsValue> {
    analyze_with_ports(bytes, &[47808])
}

#[wasm_bindgen]
pub fn analyze_with_ports(bytes: &[u8], bacnet_ports: &[u16]) -> Result<String, JsValue> {
    let mut analyzer = Analyzer::with_ports(bacnet_ports.to_vec(), vec![502]);
    let mut events = Vec::new();
    analyzer
        .read_capture_link_observations(Cursor::new(bytes), |state, event| {
            events.push(serde_json::to_value(event).unwrap());
            state.acknowledge_events(state.pending_events().len());
            Ok(())
        })
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(json!({"total": analyzer.total_packets, "decoded": analyzer.decoded_packets, "skipped": analyzer.skipped_frames, "events":events, "graph":analyzer.graph_dot(), "rdf":analyzer.corona_turtle()}).to_string())
}

#[wasm_bindgen]
pub fn roundtrip_anonymization(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    let mut output = Vec::new();
    let mut map = AnonymizationMap::default();
    anonymize_capture(
        Cursor::new(bytes),
        &mut output,
        &mut map,
        &AnonymizeOptions::default(),
    )
    .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let saved = serde_json::to_string(&map).unwrap();
    let restored: AnonymizationMap = serde_json::from_str(&saved).unwrap();
    restored
        .validate()
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(output)
}

#[wasm_bindgen]
pub fn untimestamped_ingestion() -> bool {
    // Native std::SystemTime::now panics on wasm32-unknown-unknown.
    let mut analyzer = Analyzer::default();
    analyzer.ingest_frame(
        pcap_file::DataLink::BACNET_MS_TP,
        &[0x55, 0xff, 0, 47, 46, 0, 0, 0xbb],
    );
    analyzer.decoded_packets == 1
}

#[wasm_bindgen]
pub fn service_name(confirmed: bool, choice: u8) -> String {
    let class = if confirmed {
        ot_pcap_processor::BacnetServiceClass::Confirmed
    } else {
        ot_pcap_processor::BacnetServiceClass::Unconfirmed
    };
    ot_pcap_processor::BacnetService::lookup(class, choice).name
}

#[wasm_bindgen]
pub fn bvlc_function_name(kind: u8, code: u8) -> String {
    ot_pcap_processor::BvlcFunction::lookup(kind, code).name
}
#[wasm_bindgen]
pub fn decode_bvlc(bytes: &[u8]) -> String {
    serde_json::to_string(&ot_pcap_processor::BvlcObservation::decode(bytes)).unwrap()
}
