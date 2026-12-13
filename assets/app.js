/* UI glue. All arithmetic lives in logic.js; this file only wires DOM to it
   and calls WebCrypto for HMAC. */
(function () {
  'use strict';

  var L = window.SignatureLogic;

  function $(id) { return document.getElementById(id); }

  function hexToBytes(hex) { return L.hexToBytes(hex); }

  async function hmac(algo, keyBytes, msgBytes) {
    var key = await crypto.subtle.importKey(
      'raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
    );
    var sig = await crypto.subtle.sign('HMAC', key, msgBytes);
    return new Uint8Array(sig);
  }

  function renderDiff(expectedHex, actualHex) {
    var el = $('diff');
    el.innerHTML = '';
    var rows;
    try {
      rows = L.diffHex(expectedHex, actualHex);
    } catch (e) {
      el.textContent = 'Cannot diff: ' + e.message;
      return;
    }
    var expLabel = document.createElement('div');
    expLabel.className = 'label';
    expLabel.textContent = 'expected (recomputed) vs received';
    el.appendChild(expLabel);
    var sameCount = 0;
    for (var i = 0; i < rows.length; i++) {
      var r = rows[i];
      var line = document.createElement('div');
      line.className = 'line ' + (r.same ? 'same' : 'diff');
      var e = r.expected === null ? '--' : ('0' + r.expected.toString(16)).slice(-2);
      var a = r.actual === null ? '--' : ('0' + r.actual.toString(16)).slice(-2);
      line.textContent = 'byte ' + r.index + ': expected ' + e + '  received ' + a;
      el.appendChild(line);
      if (r.same) sameCount++;
    }
    var summary = document.createElement('div');
    summary.className = 'meta';
    summary.textContent = sameCount + ' of ' + rows.length + ' bytes match';
    el.appendChild(summary);
  }

  async function verify() {
    var body = $('body').value;
    var header = $('sigHeader').value;
    var secret = $('secret').value;
    var algo = $('algo').value;
    var tolerance = parseInt($('tolerance').value, 10);
    if (!isFinite(tolerance) || tolerance < 0) tolerance = 0;

    var panel = $('resultPanel');
    var verdict = $('verdict');
    var meta = $('meta');
    panel.hidden = false;
    verdict.className = 'verdict';
    verdict.textContent = '';
    meta.innerHTML = '';
    $('diff').innerHTML = '';

    var parsed;
    try {
      parsed = L.parseSignatureHeader(header);
    } catch (e) {
      verdict.className = 'verdict bad';
      verdict.textContent = 'Header parse error: ' + e.message;
      return;
    }

    var timestamp = parsed.timestamp;
    var signedBytes;
    try {
      signedBytes = L.buildSignedPayload(algo, timestamp, body);
    } catch (e) {
      verdict.className = 'verdict bad';
      verdict.textContent = 'Cannot build signed payload: ' + e.message;
      return;
    }

    var keyBytes = L.utf8Bytes(secret);
    var sigBytes;
    try {
      sigBytes = await hmac(algo, keyBytes, signedBytes);
    } catch (e) {
      verdict.className = 'verdict bad';
      verdict.textContent = 'WebCrypto error: ' + e.message;
      return;
    }

    var expectedHex = L.bytesToHex(sigBytes);
    var expectedB64 = L.bytesToBase64(sigBytes);

    var received = parsed.signatures;
    var matched = false;
    var matchedValue = null;
    for (var i = 0; i < received.length; i++) {
      var candidate = received[i];
      if (algo === 'hmac-sha256-base64') {
        if (L.safeEqual(candidate, expectedB64)) { matched = true; matchedValue = candidate; break; }
      } else {
        if (L.safeEqual(candidate.toLowerCase(), expectedHex)) { matched = true; matchedValue = candidate; break; }
      }
    }

    var metaLines = [];
    metaLines.push('scheme: ' + parsed.kind);
    metaLines.push('expected (hex): ' + expectedHex);
    if (algo === 'hmac-sha256-base64') metaLines.push('expected (base64): ' + expectedB64);
    if (parsed.kind === 'stripe') {
      metaLines.push('received timestamp: ' + timestamp);
      var now = Math.floor(Date.now() / 1000);
      var tol = L.checkTolerance(timestamp, now, tolerance);
      metaLines.push('age: ' + tol.ageSeconds + 's (tolerance ' + tol.tolerance + 's) -> ' + (tol.ok ? 'within tolerance' : 'OUTSIDE tolerance'));
      if (!tol.ok) {
        verdict.className = 'verdict warn';
        verdict.textContent = matched ? 'Signature matches, but timestamp is outside tolerance.' : 'Signature does not match, and timestamp is outside tolerance.';
      }
    }

    if (verdict.textContent === '') {
      if (matched) {
        verdict.className = 'verdict ok';
        verdict.textContent = 'Signature matches.';
      } else {
        verdict.className = 'verdict bad';
        verdict.textContent = 'Signature does NOT match.';
      }
    }

    for (var m = 0; m < metaLines.length; m++) {
      var d = document.createElement('div');
      d.textContent = metaLines[m];
      meta.appendChild(d);
    }

    var actualHex = null;
    if (algo === 'hmac-sha256-base64') {
      try { actualHex = L.bytesToHex(L.base64ToBytes(received[0])); } catch (e) { actualHex = null; }
    } else {
      actualHex = received[0];
    }
    if (actualHex) {
      renderDiff(expectedHex, actualHex);
    } else {
      $('diff').textContent = 'Cannot diff: received signature is not valid for this algorithm.';
    }
  }

  async function generate() {
    var body = $('body').value;
    var secret = $('secret').value;
    var algo = $('algo').value;
    var panel = $('genPanel');
    var out = $('genOut');
    panel.hidden = false;
    out.textContent = '';

    var timestamp = Math.floor(Date.now() / 1000);
    var signedBytes;
    try {
      signedBytes = L.buildSignedPayload(algo, timestamp, body);
    } catch (e) {
      out.textContent = 'Error: ' + e.message;
      return;
    }
    var keyBytes = L.utf8Bytes(secret);
    var sigBytes;
    try {
      sigBytes = await hmac(algo, keyBytes, signedBytes);
    } catch (e) {
      out.textContent = 'WebCrypto error: ' + e.message;
      return;
    }
    var hex = L.bytesToHex(sigBytes);
    var b64 = L.bytesToBase64(sigBytes);
    var lines = [];
    lines.push('algorithm: ' + algo);
    lines.push('timestamp: ' + timestamp);
    lines.push('signed payload: ' + (algo === 'stripe' ? timestamp + '.' + body : body));
    lines.push('');
    if (algo === 'hmac-sha256-base64') {
      lines.push('signature (base64): ' + b64);
      lines.push('signature (hex):    ' + hex);
    } else if (algo === 'stripe') {
      lines.push('header: t=' + timestamp + ',v1=' + hex);
    } else {
      lines.push('signature (hex): ' + hex);
    }
    out.textContent = lines.join('\n');
  }

  document.addEventListener('DOMContentLoaded', function () {
    $('verifyBtn').addEventListener('click', function () { verify().catch(function (e) { alert('Error: ' + e.message); }); });
    $('generateBtn').addEventListener('click', function () { generate().catch(function (e) { alert('Error: ' + e.message); }); });
  });
})();
