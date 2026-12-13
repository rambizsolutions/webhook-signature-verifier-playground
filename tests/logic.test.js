'use strict';

var assert = require('assert');
var L = require('../assets/logic.js');

var checks = 0;
function ok(name, fn) {
  fn();
  checks++;
  console.log('ok - ' + name);
}

ok('bytesToHex converts', function () {
  assert.strictEqual(L.bytesToHex(new Uint8Array([0, 15, 16, 255])), '000f10ff');
});

ok('hexToBytes round-trips', function () {
  var b = L.hexToBytes('deadbeef');
  assert.deepStrictEqual(Array.from(b), [0xde, 0xad, 0xbe, 0xef]);
});

ok('hexToBytes rejects odd length', function () {
  assert.throws(function () { L.hexToBytes('abc'); }, /even/);
});

ok('hexToBytes rejects non-hex', function () {
  assert.throws(function () { L.hexToBytes('zz'); }, /non-hex/);
});

ok('base64 round-trips', function () {
  var bytes = new Uint8Array([1, 2, 3, 250, 251]);
  var b64 = L.bytesToBase64(bytes);
  var back = L.base64ToBytes(b64);
  assert.deepStrictEqual(Array.from(back), Array.from(bytes));
});

ok('parseSignatureHeader handles plain value', function () {
  var p = L.parseSignatureHeader('  abc123  ');
  assert.strictEqual(p.kind, 'plain');
  assert.strictEqual(p.value, 'abc123');
  assert.strictEqual(p.timestamp, null);
  assert.deepStrictEqual(p.signatures, ['abc123']);
});

ok('parseSignatureHeader handles stripe format', function () {
  var p = L.parseSignatureHeader('t=1700000000,v1=abc123');
  assert.strictEqual(p.kind, 'stripe');
  assert.strictEqual(p.timestamp, 1700000000);
  assert.deepStrictEqual(p.signatures, ['abc123']);
});

ok('parseSignatureHeader handles multiple v1', function () {
  var p = L.parseSignatureHeader('t=1700000000,v1=aaa,v1=bbb');
  assert.deepStrictEqual(p.signatures, ['aaa', 'bbb']);
});

ok('parseSignatureHeader rejects empty', function () {
  assert.throws(function () { L.parseSignatureHeader('   '); }, /empty/);
});

ok('parseSignatureHeader rejects stripe without t', function () {
  assert.throws(function () { L.parseSignatureHeader('v1=abc'); }, /missing t/);
});

ok('parseSignatureHeader rejects stripe without v1', function () {
  assert.throws(function () { L.parseSignatureHeader('t=1700000000'); }, /missing v1/);
});

ok('buildSignedPayload for stripe', function () {
  var bytes = L.buildSignedPayload('stripe', 1700000000, '{"a":1}');
  var str = Buffer.from(bytes).toString('utf8');
  assert.strictEqual(str, '1700000000.{"a":1}');
});

ok('buildSignedPayload for plain', function () {
  var bytes = L.buildSignedPayload('hmac-sha256-hex', null, 'hello');
  assert.strictEqual(Buffer.from(bytes).toString('utf8'), 'hello');
});

ok('buildSignedPayload stripe without timestamp throws', function () {
  assert.throws(function () { L.buildSignedPayload('stripe', null, 'x'); }, /timestamp/);
});

ok('diffHex marks matching bytes', function () {
  var d = L.diffHex('00ff', '00ff');
  assert.strictEqual(d.length, 2);
  assert.strictEqual(d[0].same, true);
  assert.strictEqual(d[1].same, true);
});

ok('diffHex marks differing bytes', function () {
  var d = L.diffHex('00ff', '00fe');
  assert.strictEqual(d[0].same, true);
  assert.strictEqual(d[1].same, false);
  assert.strictEqual(d[1].expected, 0xff);
  assert.strictEqual(d[1].actual, 0xfe);
});

ok('diffHex handles length mismatch', function () {
  var d = L.diffHex('00ff', '00');
  assert.strictEqual(d.length, 2);
  assert.strictEqual(d[1].actual, null);
  assert.strictEqual(d[1].same, false);
});

ok('safeEqual true for equal strings', function () {
  assert.strictEqual(L.safeEqual('abc', 'abc'), true);
});

ok('safeEqual false for different strings', function () {
  assert.strictEqual(L.safeEqual('abc', 'abd'), false);
});

ok('safeEqual false for different lengths', function () {
  assert.strictEqual(L.safeEqual('abc', 'abcd'), false);
});

ok('checkTolerance within window', function () {
  var r = L.checkTolerance(1000, 1100, 300);
  assert.strictEqual(r.ok, true);
  assert.strictEqual(r.ageSeconds, 100);
});

ok('checkTolerance outside window', function () {
  var r = L.checkTolerance(1000, 2000, 300);
  assert.strictEqual(r.ok, false);
  assert.strictEqual(r.ageSeconds, 1000);
});

ok('checkTolerance rejects negative tolerance', function () {
  assert.throws(function () { L.checkTolerance(1000, 1000, -1); }, /non-negative/);
});

console.log('ok - ' + checks + ' checks passed');
