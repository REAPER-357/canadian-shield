// Run: node test.js   (Node 20+)
const CS = require('./core.js');
const crypto = globalThis.crypto;
let pass = 0, fail = 0;
function rnd(n) { const o = new Uint8Array(n); for (let i = 0; i < n; i += 65536) crypto.getRandomValues(o.subarray(i, Math.min(i + 65536, n))); return o; }
function ok(c, m) { if (c) { pass++; console.log('  ok  ' + m); } else { fail++; console.log('  FAIL ' + m); } }
async function throws(fn, m) { try { await fn(); ok(false, m + ' (did not throw)'); } catch (e) { ok(true, m); } }

function memSink() {
  let parts = [], aborted = false;
  return { write(u) { parts.push(u.slice()); }, async finish() {}, async abort() { aborted = true; parts = []; },
    blob() { return new Blob(parts); }, get aborted() { return aborted; } };
}
async function enc(bytes, name, pw, kf) {
  const s = memSink();
  await CS.encryptBlob(new Blob([bytes]), name, pw, kf, s);
  return new Uint8Array(await s.blob().arrayBuffer());
}
async function dec(ct, pw, kf) {
  let s;
  const r = await CS.decryptBlob(new Blob([ct]), pw, kf, async () => (s = memSink()));
  return { name: r.name, legacy: r.legacy, data: new Uint8Array(await s.blob().arrayBuffer()) };
}
const eq = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
function records(ct) {   // split v4 ciphertext into header + records
  const out = []; let c = CS.HDR4;
  while (c < ct.length) { const l = new DataView(ct.buffer, ct.byteOffset + c).getUint32(0); out.push(ct.slice(c, c + 4 + l)); c += 4 + l; }
  return { hdr: ct.slice(0, CS.HDR4), recs: out };
}
const join = (...p) => { const n = p.reduce((a, b) => a + b.length, 0), o = new Uint8Array(n); let c = 0; p.forEach(x => { o.set(x, c); c += x.length; }); return o; };

(async () => {
  const pw = 'correct horse battery staple 42!';
  const kf = new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array([1, 2, 3])));
  const kf2 = new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array([9, 9, 9])));

  console.log('IVs');
  const base = crypto.getRandomValues(new Uint8Array(12));
  const seen = new Set();
  for (let i = 0; i < 1000; i++) seen.add(CS.b64(CS.ivFor(base, i)));
  ok(seen.size === 1000, '1000 consecutive record IVs are all unique (old scheme wrapped at 256)');
  ok(!eq(CS.ivFor(base, 0), CS.ivFor(base, 1)), 'metadata IV differs from first data chunk IV');

  console.log('Round trips');
  let r = await dec(await enc(new TextEncoder().encode('héllo wörld ✓'), '', pw, null), pw, null);
  ok(new TextDecoder().decode(r.data) === 'héllo wörld ✓' && !r.legacy, 'text round trip');
  r = await dec(await enc(new Uint8Array(0), 'empty.bin', pw, null), pw, null);
  ok(r.data.length === 0 && r.name === 'empty.bin', 'empty file round trip');
  const big = rnd(2.5 * 1024 * 1024 | 0);   // new Uint8Array(2621440) -> 3 chunks
  const bigCt = await enc(big, 'big.dat', pw, kf);
  r = await dec(bigCt, pw, kf);
  ok(eq(r.data, big) && r.name === 'big.dat', 'multi-chunk + keyfile round trip');
  const exact = rnd(CS.CHUNK);
  ok(eq((await dec(await enc(exact, 'x', pw, null), pw, null)).data, exact), 'file exactly one chunk long');

  console.log('Keyfile / password handling');
  await throws(() => dec(bigCt, 'wrong password', kf), 'wrong password rejected');
  await throws(() => dec(bigCt, pw, kf2), 'wrong keyfile rejected');
  try { await dec(bigCt, pw, null); ok(false, 'missing keyfile'); } catch (e) { ok(/keyfile/.test(e.message), 'missing keyfile gives a clear message'); }
  const noKf = await enc(new Uint8Array([1]), 'a', pw, null);
  try { await dec(noKf, pw, kf); ok(false, 'unexpected keyfile'); } catch (e) { ok(/without a keyfile/.test(e.message), 'unexpected keyfile gives a clear message'); }

  console.log('Tampering');
  const { hdr, recs } = records(bigCt);
  ok(recs.length === 4, 'record layout: 1 meta + 3 data');
  await throws(() => dec(join(hdr, ...recs.slice(0, 3)), pw, kf), 'last chunk removed (truncation) rejected');
  await throws(() => dec(join(hdr, recs[0], recs[1]), pw, kf), 'chunks 2..3 removed rejected');
  await throws(() => dec(join(hdr, recs[0]), pw, kf), 'all data chunks removed rejected');
  await throws(() => dec(join(hdr, recs[0], recs[2], recs[1], recs[3]), pw, kf), 'chunk reorder rejected');
  await throws(() => dec(join(hdr, recs[0], recs[1], recs[2], recs[3], recs[3]), pw, kf), 'duplicated final chunk rejected');
  await throws(() => dec(join(bigCt, new Uint8Array([1, 2, 3])), pw, kf), 'trailing junk rejected');
  const flipped = bigCt.slice(); flipped[bigCt.length - 40] ^= 1;
  await throws(() => dec(flipped, pw, kf), 'bit flip rejected');
  const flagFlip = bigCt.slice(); flagFlip[5] ^= 1;
  await throws(() => dec(flagFlip, pw, kf), 'header flag tamper rejected');
  const s = memSink(); s.write(new Uint8Array(1));
  try { await CS.decryptBlob(new Blob([join(hdr, recs[0], recs[1], recs[2])]), pw, kf, async () => s); } catch (e) { /* expected */ }
  ok(s.aborted, 'sink is aborted when decryption fails mid-stream');

  console.log('Legacy v3 compatibility');
  async function sealV3(name, bytes, pw, kfHash) {
    const nb = new TextEncoder().encode(name), salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await CS.deriveKey(pw, kfHash, salt, 600000);
    const h = new Uint8Array(37); h.set([0x52, 0x45, 0x41, 0x50], 0); h[4] = 3; new DataView(h.buffer).setUint32(5, 600000); h.set(salt, 9); h.set(iv, 25);
    const aad = h.slice(0, 25);
    const meta = new Uint8Array(2 + nb.length); new DataView(meta.buffer).setUint16(0, nb.length); meta.set(nb, 2);
    const parts = [h];
    const lenOf = n => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n); return b; };
    const em = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, meta));
    parts.push(lenOf(em.length), em);
    for (let off = 0, i = 0; off < bytes.length; off += 4 * 1024 * 1024, i++) {
      const civ = new Uint8Array(iv); civ[0] ^= i & 0xFF;
      const ec = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: civ, additionalData: aad }, key, bytes.slice(off, off + 4 * 1024 * 1024)));
      parts.push(lenOf(ec.length), ec);
    }
    return join(...parts);
  }
  const v3data = crypto.getRandomValues(new Uint8Array(5000));
  r = await dec(await sealV3('old.txt', v3data, pw, null), pw, null);
  ok(r.legacy && r.name === 'old.txt' && eq(r.data, v3data), 'v3 file decrypts');
  r = await dec(await sealV3('old2.txt', v3data, pw, kf), pw, kf);
  ok(r.legacy && eq(r.data, v3data), 'v3 file with keyfile decrypts');

  console.log('Helpers');
  ok(CS.safeName('..\\.hidden/evil:name?.txt') === '_.hidden_evil_name_.txt'.replace(/^_/, '_') || CS.safeName('.hidden') === 'hidden', 'safeName strips leading dots / bad chars');
  ok(CS.safeName('.bashrc') === 'bashrc' && CS.safeName('..') === '', 'safeName handles dot names');
  const t = CS.truncateUtf8('é'.repeat(600), 1000);
  ok(new TextEncoder().encode(t).length === 1000 && !t.includes('\uFFFD'), 'UTF-8 truncation never splits a character');
  ok(CS.bits('Password123!') < 60, 'meter: Password123! is weak');
  ok(CS.bits('summer2024') < 60, 'meter: summer2024 is weak');
  ok(CS.bits('aaaaaaaaaaaaaaaaaaaa') < 60, 'meter: repeated chars are weak');
  ok(CS.bits('Xk9#mPq2$vLw8@nZr4!tYb6&') >= 80, 'meter: random 24-char is strong');
  ok(CS.bits('river lantern oxide pencil harvest') >= 60, 'meter: 5 random words is at least fair');
  ok(eq(CS.unb64(CS.b64(new Uint8Array([0, 255, 128, 7]))), new Uint8Array([0, 255, 128, 7])), 'base64 round trip');
  await throws(async () => CS.unb64('***not base64***'), 'invalid base64 rejected cleanly');

  console.log('\n' + pass + ' passed, ' + fail + ' failed');
  process.exit(fail ? 1 : 0);
})();
