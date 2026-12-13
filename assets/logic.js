/* Pure signature logic. No DOM, no WebCrypto here — only byte/string helpers
   and header parsing. WebCrypto calls live in app.js. */
(function (root) {
  'use strict';

  function bytesToHex(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i++) {
      var b = bytes[i] & 0xff;
      out += (b < 16 ? '0' : '') + b.toString(16);
    }
    return out;
  }

  function hexToBytes(hex) {
    if (typeof hex !== 'string') throw new Error('hex must be a string');
    if (hex.length % 2 !== 0) throw new Error('hex length must be even');
    if (!/^[0-9a-fA-F]*$/.test(hex)) throw new Error('hex contains non-hex characters');
    var out = new Uint8Array(hex.length / 2);
    for (var i = 0; i < out.length; i++) {
      out[i] = parseInt(hex.substr(i * 2, 2), 16);
    }
    return out;
  }

  function bytesToBase64(bytes) {
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i] & 0xff);
    if (typeof btoa === 'function') return btoa(bin);
    if (typeof Buffer !== 'undefined') return Buffer.from(bytes).toString('base64');
    throw new Error('no base64 encoder available');
  }

  function base64ToBytes(b64) {
    if (typeof atob === 'function') {
      var bin = atob(b64);
      var out = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out;
    }
    if (typeof Buffer !== 'undefined') return new Uint8Array(Buffer.from(b64, 'base64'));
    throw new Error('no base64 decoder available');
  }

  function utf8Bytes(str) {
    if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(str);
    if (typeof Buffer !== 'undefined') return new Uint8Array(Buffer.from(str, 'utf8'));
    throw new Error('no utf8 encoder available');
  }

  /* Parse a signature header. Returns:
     { kind: 'plain' | 'stripe', value, timestamp, signatures: [..] }
     - plain: value is the whole trimmed header
     - stripe: t=<unix>, v1=<hex>[,v1=<hex>...] */
  function parseSignatureHeader(header) {
    if (typeof header !== 'string') throw new Error('header must be a string');
    var trimmed = header.trim();
    if (trimmed === '') throw new Error('header is empty');

    var parts = trimmed.split(',');
    var hasStripe = false;
    var timestamp = null;
    var signatures = [];
    for (var i = 0; i < parts.length; i++) {
      var p = parts[i].trim();
      var eq = p.indexOf('=');
      if (eq === -1) continue;
      var k = p.slice(0, eq).trim();
      var v = p.slice(eq + 1).trim();
      if (k === 't') {
        hasStripe = true;
        if (!/^\d+$/.test(v)) throw new Error('stripe timestamp is not an integer');
        timestamp = parseInt(v, 10);
      } else if (k === 'v1') {
        hasStripe = true;
        signatures.push(v);
      }
    }

    if (hasStripe) {
      if (timestamp === null) throw new Error('stripe header missing t=');
      if (signatures.length === 0) throw new Error('stripe header missing v1=');
      return { kind: 'stripe', value: trimmed, timestamp: timestamp, signatures: signatures };
    }
    return { kind: 'plain', value: trimmed, timestamp: null, signatures: [trimmed] };
  }

  /* Build the exact bytes that get signed. */
  function buildSignedPayload(algo, timestamp, body) {
    if (algo === 'stripe') {
      if (typeof timestamp !== 'number' || !isFinite(timestamp)) {
        throw new Error('stripe scheme requires a numeric timestamp');
      }
      return utf8Bytes(String(timestamp) + '.' + body);
    }
    return utf8Bytes(body);
  }

  /* Byte-level diff between two hex strings. Returns array of
     { index, expected, actual, same } for each byte position. */
  function diffHex(expectedHex, actualHex) {
    var e = hexToBytes(expectedHex);
    var a = hexToBytes(actualHex);
    var len = Math.max(e.length, a.length);
    var out = [];
    for (var i = 0; i < len; i++) {
      var eb = i < e.length ? e[i] : null;
      var ab = i < a.length ? a[i] : null;
      out.push({
        index: i,
        expected: eb === null ? null : eb,
        actual: ab === null ? null : ab,
        same: eb !== null && ab !== null && eb === ab
      });
    }
    return out;
  }

  /* Constant-time-ish string compare (best effort in JS). */
  function safeEqual(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string') return false;
    if (a.length !== b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    return diff === 0;
  }

  /* Tolerance check for timestamped schemes. Returns
     { ok, ageSeconds, tolerance } */
  function checkTolerance(timestamp, nowSeconds, toleranceSeconds) {
    if (typeof timestamp !== 'number' || !isFinite(timestamp)) {
      throw new Error('timestamp must be a number');
    }
    if (typeof nowSeconds !== 'number' || !isFinite(nowSeconds)) {
      throw new Error('nowSeconds must be a number');
    }
    if (typeof toleranceSeconds !== 'number' || !isFinite(toleranceSeconds) || toleranceSeconds < 0) {
      throw new Error('toleranceSeconds must be a non-negative number');
    }
    var age = nowSeconds - timestamp;
    return { ok: Math.abs(age) <= toleranceSeconds, ageSeconds: age, tolerance: toleranceSeconds };
  }

  var api = {
    bytesToHex: bytesToHex,
    hexToBytes: hexToBytes,
    bytesToBase64: bytesToBase64,
    base64ToBytes: base64ToBytes,
    utf8Bytes: utf8Bytes,
    parseSignatureHeader: parseSignatureHeader,
    buildSignedPayload: buildSignedPayload,
    diffHex: diffHex,
    safeEqual: safeEqual,
    checkTolerance: checkTolerance
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
  if (typeof window !== 'undefined') {
    window.SignatureLogic = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this);
