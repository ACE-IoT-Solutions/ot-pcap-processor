// Exercise the installed Wasm module, rather than relying on a cross-compile alone.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const wasm = require('../target/wasm-smoke/processor_wasm_smoke.js');
const sample = readFileSync(new URL('../docs/examples/mixed-traffic.pcap', import.meta.url));
const summary = JSON.parse(wasm.analyze(sample));
assert.equal(summary.total, 2);
assert.equal(summary.decoded, 2);
assert.equal(summary.events[0].kind, 'bacnet_ip');
assert.match(summary.graph, /digraph/);
assert.match(summary.rdf, /@prefix/);
assert.throws(() => wasm.analyze(new Uint8Array([1, 2, 3])));
assert.equal(JSON.parse(wasm.analyze(Buffer.concat([sample, Buffer.from([0, 1])]))).skipped, 1);
const serial = Buffer.alloc(48);
serial.set([0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0]);
serial.writeUInt32LE(65535, 16);
serial.writeUInt32LE(165, 20);
serial.writeUInt32LE(7, 24);
serial.writeUInt32LE(8, 32);
serial.writeUInt32LE(8, 36);
serial.set([0x55, 0xff, 0, 47, 46, 0, 0, 0xbb], 40);
assert.equal(JSON.parse(wasm.analyze(serial)).events[0].kind, 'mstp');
serial[47] ^= 1;
assert.equal(JSON.parse(wasm.analyze(serial)).events[0].kind, 'invalid_mstp');
assert.equal(wasm.untimestamped_ingestion(), true);
const anonymous = wasm.roundtrip_anonymization(sample);
assert.equal(JSON.parse(wasm.analyze(anonymous)).decoded, 2);
assert.notDeepEqual(Buffer.from(anonymous), sample);
console.log('Wasm runtime checks passed: BACnet/IP, Modbus, MS/TP, skips, clocks, and anonymization.');

assert.deepEqual(summary.events[0].observation.who_is_range, {kind: 'unbounded'});
const custom = Buffer.from(sample);
custom.writeUInt16BE(48888, 40 + 34);
custom.writeUInt16BE(48888, 40 + 36);
assert.equal(JSON.parse(wasm.analyze(custom)).events.length, 0);
assert.equal(JSON.parse(wasm.analyze_with_ports(custom, new Uint16Array([48888]))).events.length, 1);
assert.equal(JSON.parse(wasm.analyze(sample.subarray(0, 24))).total, 0);
function block(kind, body) {
  const result = Buffer.alloc(12 + body.length);
  result.writeUInt32LE(kind, 0); result.writeUInt32LE(result.length, 4);
  body.copy(result, 8); result.writeUInt32LE(result.length, result.length - 4);
  return result;
}
const section = Buffer.from('4d3c2b1a01000000ffffffffffffffff', 'hex');
const iface = Buffer.from('a5000000ffff0000', 'hex');
const simple = Buffer.alloc(12); simple.writeUInt32LE(8, 0);
simple.set([0x55, 0xff, 0, 47, 46, 0, 0, 0xbb], 4);
const untimed = JSON.parse(wasm.analyze(Buffer.concat([block(0x0a0d0d0a, section), block(1, iface), block(3, simple)])));
assert.equal(untimed.events[0].observation.timestamp, null);
assert.equal(untimed.events[0].kind, 'mstp');
console.log('Wasm custom-port, Who-Is, empty capture, and untimestamped PCAPNG checks passed.');
// A globally routed Who-Is can still select only instances 10 through 20.
function globalWhoIs(parameters) {
  const npdu = Buffer.from([1, 0x20, 255, 255, 0, 255, 0x10, 8, ...parameters]);
  const frame = Buffer.alloc(32 + npdu.length);
  frame[0] = 0x45; frame[8] = 64; frame[9] = 17;
  frame.writeUInt16BE(frame.length, 2);
  frame.set([10, 0, 0, 1, 10, 0, 0, 255], 12);
  frame.writeUInt16BE(47808, 20); frame.writeUInt16BE(47808, 22);
  frame.writeUInt16BE(frame.length - 20, 24);
  frame.set([0x81, 0x0b], 28); frame.writeUInt16BE(frame.length - 28, 30);
  npdu.copy(frame, 32);
  const result = Buffer.alloc(40 + frame.length);
  sample.subarray(0, 24).copy(result); result.writeUInt32LE(101, 20);
  result.writeUInt32LE(7, 24); result.writeUInt32LE(frame.length, 32);
  result.writeUInt32LE(frame.length, 36); frame.copy(result, 40);
  return JSON.parse(wasm.analyze(result)).events[0].observation;
}
const bounded = globalWhoIs([0x09, 10, 0x19, 20]);
assert.equal(bounded.destination.kind, 'global_broadcast');
assert.deepEqual(bounded.who_is_range, {kind: 'bounded', low_limit: 10, high_limit: 20});
assert.deepEqual(globalWhoIs([]).who_is_range, {kind: 'unbounded'});
const malformed = globalWhoIs([0x09, 10]);
assert.equal(malformed.who_is_range, null);
assert.equal(malformed.request_details.status, 'malformed');
console.log('Wasm Who-Is limits remain independent of global broadcast scope.');

for (const [confirmed, choice, name] of [
  [true,6,'atomic_read_file'], [false,2,'unconfirmed_cov_notification'],
  [true,13,'read_property_conditional'], [true,24,'authenticate'],
  [true,25,'request_key'], [true,34,'auth_request'],
  [true,255,'unknown_confirmed_255'], [false,255,'unknown_unconfirmed_255'],
]) assert.equal(wasm.service_name(confirmed, choice), name);
console.log('Wasm service registry includes BACnet 2024 and historical names.');

assert.equal(wasm.bvlc_function_name(0x81,1), 'write_broadcast_distribution_table');
assert.equal(wasm.bvlc_function_name(0x82,1), 'original_unicast_npdu');
const vmac = [1,2,3], target = [4,5,6], npdu = [1,0,0x10,8];
const original6 = [0x20,1,0x0d,0xb8,...Array(11).fill(0),3,0xba,0xc1];
const bdt = [192,0,2,1,0xba,0xc1,255,255,0,0], fdt = [192,0,2,2,0xba,0xc2,0,60,0,40];
const bv4 = [[0,[0xbe,0xef]],[1,bdt],[2,[]],[3,bdt],[4,[192,0,2,3,0xba,0xc3,...npdu]],[5,[0,120]],[6,[]],[7,fdt],[8,[192,0,2,4,0xba,0xc4]],[9,npdu],[10,npdu],[11,npdu]];
const bv6 = [[0,[...vmac,0xbe,0xef]],[1,[...vmac,...target,...npdu]],[2,[...vmac,...npdu]],[3,[...vmac,...target]],[4,[...vmac,...target,...original6]],[5,[...vmac,...target]],[6,vmac],[7,[...vmac,...target]],[8,[...vmac,...original6,...npdu]],[9,[...vmac,0,120]],[10,[...vmac,...original6]],[12,[...vmac,...npdu]]];
function bvlcWire(kind, code, body) { const length=body.length+4; return new Uint8Array([kind,code,length>>8,length&255,...body]); }
for(const [kind, cases] of [[0x81,bv4],[0x82,bv6]]) for(const [code,body] of cases) {
  const metadata=JSON.parse(wasm.decode_bvlc(bvlcWire(kind,code,body)));
  assert.equal(metadata.details.status,'decoded'); assert.equal(metadata.function.code,code);
  assert.equal(metadata.function.name,wasm.bvlc_function_name(kind,code));
}
assert.equal(JSON.parse(wasm.decode_bvlc(new Uint8Array([0x82]))).details.status,'malformed');
assert.equal(JSON.parse(wasm.decode_bvlc(bvlcWire(0x82,11,[1,2,3]))).details.status,'unsupported');
assert.equal(JSON.parse(wasm.decode_bvlc(bvlcWire(0x81,0,[0xbe,0xef]))).details.data.code,0xbeef);
console.log('Wasm BVLC checks passed for all 24 defined IPv4/IPv6 functions and malformed/unknown cases.');
