/* Canadian Shield - crypto core (no DOM access, testable in Node 20+)
 *
 * Format v4:
 *   header (38 bytes): "REAP" | ver=4 | flags | iterations u32 | salt(16) | baseIv(12)
 *     flags bit0 = keyfile was used
 *   then records: [len u32][AES-GCM ciphertext+tag]
 *     record 0   = metadata (u16 name length + name bytes), last=0
 *     record 1.. = data chunks; the final record has last=1
 *   Every record's AAD = header || index u32 || last byte
 *   Every record's IV  = baseIv with its last 4 bytes XOR index
 *   => no IV reuse, no reorder, no truncation, no appended records.
 *
 * Format v3 (legacy) is still readable.
 */
(function (root) {
  'use strict';

  var C = root.crypto || (typeof require === 'function' ? require('crypto').webcrypto : null);
  var ENC = new TextEncoder();

  var MAGIC = [0x52, 0x45, 0x41, 0x50];
  var V3 = 3, V4 = 4;
  var ITER = 600000, MIN_ITER = 100000, MAX_ITER = 5000000;
  var HDR3 = 37, AAD3 = 25, HDR4 = 38;
  var CHUNK = 1024 * 1024;                 // encrypt in 1 MiB chunks
  var MAX_REC = 16 * 1024 * 1024 + 16;     // largest record accepted on decrypt
  var MAX_NAME = 1000;
  var FLAG_KEYFILE = 1;
  var BAD = 'File is truncated, corrupted or not a Canadian Shield file.';

  function CSError(m) { this.name = 'CSError'; this.message = m; }
  CSError.prototype = Object.create(Error.prototype);
  CSError.prototype.constructor = CSError;

  function rand(n) { return C.getRandomValues(new Uint8Array(n)); }

  async function deriveKey(pw, kfHash, salt, iter) {
    var raw = ENC.encode(pw.normalize('NFC'));
    var base = raw;
    if (kfHash) {
      base = new Uint8Array(raw.length + kfHash.length);
      base.set(raw, 0);
      base.set(kfHash, raw.length);
    }
    var km = await C.subtle.importKey('raw', base, 'PBKDF2', false, ['deriveKey']);
    return C.subtle.deriveKey(
      { name: 'PBKDF2', salt: salt, iterations: iter, hash: 'SHA-256' },
      km, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }

  function ivFor(base, idx) {
    var iv = new Uint8Array(base);
    var dv = new DataView(iv.buffer);
    dv.setUint32(8, (dv.getUint32(8) ^ idx) >>> 0);
    return iv;
  }

  function aad4(h, idx, last) {
    var a = new Uint8Array(HDR4 + 5);
    a.set(h, 0);
    new DataView(a.buffer).setUint32(HDR4, idx);
    a[HDR4 + 4] = last ? 1 : 0;
    return a;
  }

  function truncateUtf8(s, max) {
    var out = '', n = 0;
    for (var ch of s) {
      var l = ENC.encode(ch).length;
      if (n + l > max) break;
      out += ch; n += l;
    }
    return out;
  }

  async function sealRecord(key, h, baseIv, idx, last, data) {
    var ct = await C.subtle.encrypt(
      { name: 'AES-GCM', iv: ivFor(baseIv, idx), additionalData: aad4(h, idx, last) }, key, data);
    var rec = new Uint8Array(4 + ct.byteLength);
    new DataView(rec.buffer).setUint32(0, ct.byteLength);
    rec.set(new Uint8Array(ct), 4);
    return rec;
  }

  /* src: Blob. sink: {write(Uint8Array)}. kfHash: Uint8Array|null */
  async function encryptBlob(src, name, pw, kfHash, sink, onProgress) {
    var salt = rand(16), iv = rand(12);
    var h = new Uint8Array(HDR4);
    h.set(MAGIC, 0); h[4] = V4; h[5] = kfHash ? FLAG_KEYFILE : 0;
    new DataView(h.buffer).setUint32(6, ITER);
    h.set(salt, 10); h.set(iv, 26);

    var key = await deriveKey(pw, kfHash, salt, ITER);
    await sink.write(h);

    var nb = ENC.encode(truncateUtf8(name || '', MAX_NAME));
    var meta = new Uint8Array(2 + nb.length);
    new DataView(meta.buffer).setUint16(0, nb.length);
    meta.set(nb, 2);
    await sink.write(await sealRecord(key, h, iv, 0, false, meta));

    var total = src.size, off = 0, idx = 1;
    do {   // always emits at least one (possibly empty) final record
      var end = Math.min(off + CHUNK, total);
      var buf = await src.slice(off, end).arrayBuffer();
      await sink.write(await sealRecord(key, h, iv, idx, end >= total, buf));
      off = end; idx++;
      if (onProgress) onProgress(total ? Math.round(off / total * 100) : 100);
    } while (off < total);
  }

  async function readRecord(src, cursor) {
    var lb = await src.slice(cursor, cursor + 4).arrayBuffer();
    if (lb.byteLength < 4) throw new CSError(BAD);
    var len = new DataView(lb).getUint32(0);
    if (len < 16 || len > MAX_REC) throw new CSError(BAD);
    var end = cursor + 4 + len;
    if (end > src.size) throw new CSError(BAD);
    return { data: await src.slice(cursor + 4, end).arrayBuffer(), next: end };
  }

  function parseMeta(m) {
    if (m.length < 2) throw new CSError(BAD);
    var n = new DataView(m.buffer, m.byteOffset, m.byteLength).getUint16(0);
    if (2 + n > m.length) throw new CSError(BAD);
    return new TextDecoder().decode(m.subarray(2, 2 + n));
  }

  async function decryptV4(src, pw, kfHash, makeSink, onProgress) {
    var size = src.size;
    if (size < HDR4 + 4 + 16 + 4 + 16) throw new CSError(BAD);
    var h = new Uint8Array(await src.slice(0, HDR4).arrayBuffer());
    var flags = h[5];
    var iter = new DataView(h.buffer).getUint32(6);
    if (iter < MIN_ITER || iter > MAX_ITER) throw new CSError('Invalid iteration count in header.');

    var needsKf = (flags & FLAG_KEYFILE) !== 0;
    if (needsKf && !kfHash) throw new CSError('This file was encrypted with a keyfile. Select the same keyfile and try again.');
    if (!needsKf && kfHash) throw new CSError('This file was encrypted without a keyfile. Clear the keyfile field and try again.');

    var salt = h.slice(10, 26), iv = h.slice(26, 38);
    var key = await deriveKey(pw, kfHash, salt, iter);

    var r = await readRecord(src, HDR4);
    var m = new Uint8Array(await C.subtle.decrypt(
      { name: 'AES-GCM', iv: ivFor(iv, 0), additionalData: aad4(h, 0, false) }, key, r.data));
    var name = parseMeta(m);

    var cursor = r.next;
    if (cursor >= size) throw new CSError(BAD);   // data records are mandatory

    var sink = await makeSink(name);
    try {
      var idx = 1;
      while (cursor < size) {
        var rec = await readRecord(src, cursor);
        var last = rec.next === size;
        var pt = await C.subtle.decrypt(
          { name: 'AES-GCM', iv: ivFor(iv, idx), additionalData: aad4(h, idx, last) }, key, rec.data);
        await sink.write(new Uint8Array(pt));
        cursor = rec.next; idx++;
        if (onProgress) onProgress(Math.round(cursor / size * 100));
      }
    } catch (e) {
      try { await sink.abort(); } catch (_) { /* ignore */ }
      throw e;
    }
    return { name: name, legacy: false };
  }

  /* Legacy v3: kept so old files stay readable. No truncation protection. */
  async function decryptV3(src, pw, kfHash, makeSink, onProgress) {
    var size = src.size;
    if (size < HDR3 + 4 + 16) throw new CSError(BAD);
    var h = new Uint8Array(await src.slice(0, HDR3).arrayBuffer());
    var iter = new DataView(h.buffer).getUint32(5);
    if (iter < MIN_ITER || iter > MAX_ITER) throw new CSError('Invalid iteration count in header.');
    var salt = h.slice(9, 25), iv = h.slice(25, 37), aad = h.slice(0, AAD3);
    var key = await deriveKey(pw, kfHash, salt, iter);

    var r = await readRecord(src, HDR3);
    var m = new Uint8Array(await C.subtle.decrypt(
      { name: 'AES-GCM', iv: iv, additionalData: aad }, key, r.data));
    var name = parseMeta(m);

    var sink = await makeSink(name);
    try {
      var cursor = r.next, idx = 0;
      while (cursor < size) {
        var rec = await readRecord(src, cursor);
        var civ = new Uint8Array(iv); civ[0] ^= (idx & 0xFF);
        var pt = await C.subtle.decrypt({ name: 'AES-GCM', iv: civ, additionalData: aad }, key, rec.data);
        await sink.write(new Uint8Array(pt));
        cursor = rec.next; idx++;
        if (onProgress) onProgress(Math.round(cursor / size * 100));
      }
    } catch (e) {
      try { await sink.abort(); } catch (_) { /* ignore */ }
      throw e;
    }
    return { name: name, legacy: true };
  }

  /* makeSink(name) -> Promise<{write, finish, abort}>, called only after the password checked out */
  async function decryptBlob(src, pw, kfHash, makeSink, onProgress) {
    var head = new Uint8Array(await src.slice(0, 5).arrayBuffer());
    if (head.length < 5 || !MAGIC.every(function (b, i) { return head[i] === b; }))
      throw new CSError('Not a Canadian Shield file (bad header).');
    if (head[4] === V4) return decryptV4(src, pw, kfHash, makeSink, onProgress);
    if (head[4] === V3) return decryptV3(src, pw, kfHash, makeSink, onProgress);
    throw new CSError('Unsupported file version ' + head[4] + '.');
  }

  function b64(bytes) {
    var s = '';
    for (var i = 0; i < bytes.length; i += 8192) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 8192));
    return btoa(s);
  }
  function unb64(t) {
    try {
      var bin = atob(t.replace(/\s+/g, ''));
      var out = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out;
    } catch (e) { throw new CSError('Input is not valid base64 ciphertext.'); }
  }

  function safeName(n) {
    var s = (n || '').replace(/[\\\/:*?"<>|\u0000-\u001f]/g, '_').replace(/^[.\s]+/, '').replace(/[.\s]+$/, '');
    return truncateUtf8(s, 200);
  }

  /* Conservative strength estimate in bits */
  var COMMON = ['password', 'passw0rd', 'qwerty', 'letmein', 'welcome', 'admin', 'iloveyou', 'monkey',
    'dragon', 'football', 'baseball', 'master', 'login', 'princess', 'sunshine', 'shadow', 'abc123',
    '123456', '111111', '000000', 'secret', 'canada', 'hockey'];
  function bits(pw) {
    if (!pw) return 0;
    var words = pw.trim().split(/[\s\-_.]+/).filter(Boolean);
    if (words.length >= 4 && words.every(function (w) { return /^[A-Za-z]{3,}$/.test(w); }))
      return Math.min(words.length * 12, Math.round(pw.length * 4));   // assumes random words
    var pool = 0;
    if (/[a-z]/.test(pw)) pool += 26;
    if (/[A-Z]/.test(pw)) pool += 26;
    if (/[0-9]/.test(pw)) pool += 10;
    if (/[\x20-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e]/.test(pw)) pool += 33;
    if (/[^\x00-\x7f]/.test(pw)) pool += 64;
    if (!pool) return 0;
    var chars = Array.from(pw), len = chars.length, uniq = new Set(chars).size;
    var eff = uniq + 0.25 * (len - uniq);
    for (var i = 0; i < len - 2; i++) {
      var a = chars[i].codePointAt(0), b = chars[i + 1].codePointAt(0), c = chars[i + 2].codePointAt(0);
      if (b - a === c - b && Math.abs(b - a) === 1) eff -= 1;
    }
    var lower = pw.toLowerCase();
    COMMON.forEach(function (w) { if (lower.indexOf(w) !== -1) eff -= w.length * 0.8; });
    var b2 = Math.max(eff, 0) * Math.log2(pool);
    var m = /^([A-Z]?[a-z]{2,})([0-9!@#$%^&*()_+\-=.?]{1,4})$/.exec(pw);   // Word + digits/symbol
    if (m) b2 = Math.min(b2, 20 + m[2].length * 3.3);
    return Math.round(Math.max(b2, 0));
  }

  var api = {
    CSError: CSError, ITER: ITER, CHUNK: CHUNK, HDR4: HDR4,
    deriveKey: deriveKey, ivFor: ivFor, encryptBlob: encryptBlob, decryptBlob: decryptBlob,
    b64: b64, unb64: unb64, safeName: safeName, truncateUtf8: truncateUtf8, bits: bits
  };
  root.CSCore = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis);
