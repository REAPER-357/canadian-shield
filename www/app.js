/* Canadian Shield - UI + Capacitor integration. Crypto lives in core.js. */
(function () {
  'use strict';

  var CS = window.CSCore;
  var $ = function (id) { return document.getElementById(id); };
  var ENC = new TextEncoder();

  var LOCK_MS = 60000;                       // wipe fields after 60 s in the background
  var TMP = 'cs-tmp';                        // temp folder in the app cache (native)
  var MAX_KEYFILE = 64 * 1024 * 1024;
  var DEC_FAIL = 'Decryption failed: incorrect password, wrong keyfile, or corrupted data.';

  /* ---------- Capacitor helpers (all optional; web falls back gracefully) ---------- */
  var cap = window.Capacitor;
  function isNative() { try { return !!(cap && cap.isNativePlatform && cap.isNativePlatform()); } catch (e) { return false; } }
  function plug(n) { try { return (cap && cap.Plugins && cap.Plugins[n]) || null; } catch (e) { return null; } }
  function hex(u) { return Array.prototype.map.call(u, function (b) { return ('0' + b.toString(16)).slice(-2); }).join(''); }

  /* ---------- small UI helpers ---------- */
  function status(id, msg, cls) { var s = $(id); s.className = 'status ' + (cls || ''); s.textContent = msg; }
  function tick() { return new Promise(function (r) { setTimeout(r, 20); }); }
  var working = false;
  function setBusy(on) {
    working = on;
    document.querySelectorAll('.row button, .clear-btn').forEach(function (b) { b.disabled = on; });
  }
  function fail(id, prefix, e) {
    var m;
    if (e instanceof CS.CSError) m = e.message;
    else if (prefix === 'dec') m = DEC_FAIL;
    else m = 'Encryption failed: ' + ((e && e.message) || e);
    status(id, m, 'error');
  }

  /* ---------- password strength ---------- */
  function showStrength(inputId, hintId) {
    var pw = $(inputId).value, h = $(hintId);
    if (!pw) { h.textContent = ''; h.className = 'hint'; return; }
    var b = CS.bits(pw), c = b < 60 ? 'weak' : b < 80 ? 'fair' : 'strong';
    var label = { weak: 'Weak', fair: 'Fair', strong: 'Strong' }[c];
    h.className = 'hint ' + c;
    h.textContent = label + ': roughly ' + b + ' bits (estimate). ' +
      (c === 'strong' ? '' : 'Use the generator, or 5+ random words.');
  }
  function weakOk(pw) {
    return CS.bits(pw) >= 60 || confirm('This password looks weak and could be brute-forced. Encrypt anyway?');
  }

  /* ---------- keyfile ---------- */
  async function getKeyfileHash() {
    var f = $('global-keyfile').files && $('global-keyfile').files[0];
    if (!f) return null;
    if (f.size === 0) throw new CS.CSError('The selected keyfile is empty.');
    if (f.size > MAX_KEYFILE) throw new CS.CSError('Keyfile is too large (max 64 MB).');
    var buf;
    try { buf = await f.arrayBuffer(); }
    catch (e) { throw new CS.CSError('Could not read the keyfile. Select it again.'); }   // never silently drop it
    return new Uint8Array(await crypto.subtle.digest('SHA-256', buf));
  }

  /* ---------- output sinks ---------- */
  function save(blob, name) {
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url; a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 10000);
  }

  function memSink() {
    var parts = [];
    return {
      write: function (u) { parts.push(u); },
      finish: async function () { return ''; },
      abort: async function () { parts = []; },
      blob: function () { return new Blob(parts); }
    };
  }

  async function cleanupTemp() {
    var fs = plug('Filesystem');
    if (!(isNative() && fs)) return;
    try { await fs.rmdir({ path: TMP, directory: 'CACHE', recursive: true }); } catch (e) { /* nothing to delete */ }
  }

  async function fileSink(name) {
    var fs = plug('Filesystem');
    if (isNative() && fs) {
      var dir = TMP + '/' + hex(crypto.getRandomValues(new Uint8Array(6)));
      var path = dir + '/' + name, started = false;
      return {
        write: async function (u) {
          if (!u.length) return;
          var data = CS.b64(u);
          if (!started) { await fs.writeFile({ path: path, data: data, directory: 'CACHE', recursive: true }); started = true; }
          else await fs.appendFile({ path: path, data: data, directory: 'CACHE' });
        },
        finish: async function () {
          if (!started) await fs.writeFile({ path: path, data: '', directory: 'CACHE', recursive: true });
          var r = await fs.getUri({ path: path, directory: 'CACHE' });
          var sh = plug('Share');
          if (!sh) throw new CS.CSError('Share plugin missing: install @capacitor/share and run "npx cap sync".');
          try { await sh.share({ title: name, url: r.uri, dialogTitle: 'Save or send ' + name }); }
          catch (e) { if (!/cancel/i.test(String((e && e.message) || e))) throw e; }
          return 'Use the share sheet to save "' + name + '".';
        },
        abort: async function () { try { await fs.rmdir({ path: dir, directory: 'CACHE', recursive: true }); } catch (e) { /* ignore */ } }
      };
    }
    var parts = [];
    return {
      write: function (u) { parts.push(u); },
      finish: async function () { save(new Blob(parts, { type: 'application/octet-stream' }), name); return 'Downloaded "' + name + '".'; },
      abort: async function () { parts = []; }
    };
  }

  /* ---------- text ---------- */
  async function encryptText() {
    var pw = $('text-password').value, cf = $('text-confirm').value, plain = $('text-input').value;
    if (!pw || !plain) return status('text-status', 'Provide both password and text.', 'error');
    if (pw !== cf) return status('text-status', 'Passwords do not match. Re-type the confirmation.', 'error');
    if (!weakOk(pw)) return;
    setBusy(true);
    try {
      var kf = await getKeyfileHash();
      status('text-status', 'Encrypting text...'); await tick();
      var plainBytes = ENC.encode(plain);
      var out = memSink();
      await CS.encryptBlob(new Blob([plainBytes]), '', pw, kf, out);
      var ctBlob = out.blob();

      status('text-status', 'Verifying before replacing your text...'); await tick();
      var back;
      await CS.decryptBlob(ctBlob, pw, kf, async function () { back = memSink(); return back; });
      var got = new Uint8Array(await back.blob().arrayBuffer());
      var same = got.length === plainBytes.length && got.every(function (v, i) { return v === plainBytes[i]; });
      if (!same) throw new CS.CSError('Verification failed. Your text was NOT replaced.');

      $('text-input').value = CS.b64(new Uint8Array(await ctBlob.arrayBuffer()));
      status('text-status', 'Encryption successful. Ciphertext generated and verified.', 'success');
    } catch (e) { fail('text-status', 'enc', e); }
    finally { setBusy(false); }
  }

  async function decryptText() {
    var pw = $('text-password').value, c = $('text-input').value;
    if (!pw || !c) return status('text-status', 'Provide password and ciphertext.', 'error');
    setBusy(true);
    try {
      var kf = await getKeyfileHash();
      status('text-status', 'Decrypting text...'); await tick();
      var bytes = CS.unb64(c);
      var sink;
      var info = await CS.decryptBlob(new Blob([bytes]), pw, kf, async function () { sink = memSink(); return sink; });
      var buf = await sink.blob().arrayBuffer();
      $('text-input').value = new TextDecoder('utf-8', { fatal: true }).decode(buf);
      status('text-status', 'Decryption successful.' +
        (info.legacy ? ' (Old format: encrypt again to get the newer integrity protections.)' : ''), 'success');
    } catch (e) { fail('text-status', 'dec', e); }
    finally { setBusy(false); }
  }

  /* ---------- files ---------- */
  async function encryptFile() {
    var pw = $('file-password').value, cf = $('file-confirm').value, f = $('file-input').files[0];
    if (!pw || !f) return status('file-status', 'Provide a password and select a file.', 'error');
    if (pw !== cf) return status('file-status', 'Passwords do not match. Re-type the confirmation.', 'error');
    if (!weakOk(pw)) return;
    setBusy(true);
    var sink = null;
    try {
      var kf = await getKeyfileHash();
      await cleanupTemp();
      status('file-status', 'Encrypting (0%)...'); await tick();
      sink = await fileSink((CS.safeName(f.name) || 'file') + '.enc');
      await CS.encryptBlob(f, f.name, pw, kf, sink, function (p) { status('file-status', 'Encrypting (' + p + '%)...'); });
      var msg = await sink.finish(); sink = null;
      status('file-status', 'File encrypted. ' + msg, 'success');
    } catch (e) {
      if (sink) { try { await sink.abort(); } catch (_) { /* ignore */ } }
      fail('file-status', 'enc', e);
    } finally { setBusy(false); }
  }

  async function decryptFile() {
    var pw = $('file-password').value, f = $('file-input').files[0];
    if (!pw || !f) return status('file-status', 'Provide a password and select an .enc file.', 'error');
    setBusy(true);
    var sink = null;
    try {
      var kf = await getKeyfileHash();
      await cleanupTemp();
      status('file-status', 'Decrypting (0%)...'); await tick();
      var info = await CS.decryptBlob(f, pw, kf, async function (name) {
        var n = CS.safeName(name) || CS.safeName(f.name.replace(/\.enc$/i, '')) || 'decrypted';
        sink = await fileSink(n);
        return sink;
      }, function (p) { status('file-status', 'Decrypting (' + p + '%)...'); });
      var msg = await sink.finish(); sink = null;
      status('file-status', 'File decrypted and verified. ' + msg +
        (info.legacy ? ' (Old format: re-encrypt it to get the newer integrity protections.)' : ''), 'success');
    } catch (e) {
      if (sink) { try { await sink.abort(); } catch (_) { /* ignore */ } }
      fail('file-status', 'dec', e);
    } finally { setBusy(false); }
  }

  /* ---------- generator ---------- */
  function rnd(n) {
    var lim = Math.floor(4294967296 / n) * n, a = new Uint32Array(1);
    do { crypto.getRandomValues(a); } while (a[0] >= lim);
    return a[0] % n;
  }

  function generate() {
    var len = Math.min(64, Math.max(16, parseInt($('opt-length').value, 10) || 25));
    $('opt-length').value = len;
    var sets = ['abcdefghijklmnopqrstuvwxyz', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'];
    if ($('opt-numbers').checked) sets.push('0123456789');
    if ($('opt-symbols').checked) sets.push('!@#$%^&*()_+-=[]{}|;:,.<>?');
    var all = sets.join(''), pw, i;
    do {   // make sure every enabled character class is present
      pw = '';
      for (i = 0; i < len; i++) pw += all[rnd(all.length)];
    } while (!sets.every(function (s) { return pw.split('').some(function (c) { return s.indexOf(c) !== -1; }); }));

    ['gen-output', 'text-password', 'text-confirm', 'file-password', 'file-confirm'].forEach(function (id) { $(id).value = pw; });
    showStrength('text-password', 'text-strength'); showStrength('file-password', 'file-strength');
    if ($('opt-copy').checked) copy(pw);
  }

  function copied() {
    var b = document.querySelector('.gen-btn');
    b.textContent = 'Copied!'; b.classList.add('copied');
    setTimeout(function () { b.textContent = 'Generate'; b.classList.remove('copied'); }, 2000);
  }
  function legacyCopy(t) {
    try {
      var ta = document.createElement('textarea');
      ta.value = t; ta.setAttribute('readonly', ''); ta.className = 'offscreen';
      document.body.appendChild(ta); ta.select();
      var ok = document.execCommand('copy'); ta.remove();
      if (ok) copied();
    } catch (e) { /* copy unavailable */ }
  }
  function copy(t) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(t).then(copied, function () { legacyCopy(t); });
    } else { legacyCopy(t); }
  }

  /* ---------- clear / lock ---------- */
  var lockTimer = null;
  function clearApp() {
    ['gen-output', 'text-password', 'text-confirm', 'file-password', 'file-confirm', 'text-input', 'file-input', 'global-keyfile']
      .forEach(function (id) { $(id).value = ''; });
    ['text-password', 'text-confirm', 'file-password', 'file-confirm'].forEach(function (id) { $(id).type = 'password'; });
    document.querySelectorAll('.toggle-btn').forEach(function (b) { b.textContent = 'Show'; });
    status('text-status', ''); status('file-status', '');
    showStrength('text-password', 'text-strength'); showStrength('file-password', 'file-strength');
    cleanupTemp();
  }
  function lockNow() {
    if (working) { lockTimer = setTimeout(lockNow, 5000); return; }   // never wipe mid-operation
    lockTimer = null; clearApp();
  }
  function onPause() { clearTimeout(lockTimer); lockTimer = setTimeout(lockNow, LOCK_MS); }
  function onResume() { clearTimeout(lockTimer); lockTimer = null; }

  /* ---------- tabs ---------- */
  function switchTab(tab) {
    document.querySelectorAll('.section').forEach(function (s) { s.classList.remove('active'); });
    document.querySelectorAll('.tab-btn').forEach(function (b) {
      var on = b.dataset.tab === tab;
      b.classList.toggle('active', on);
      b.setAttribute('aria-selected', on ? 'true' : 'false');
      b.tabIndex = on ? 0 : -1;
    });
    $(tab + '-section').classList.add('active');
  }

  var actions = {
    tab: function (el) { switchTab(el.dataset.tab); },
    toggle: function (el) {
      var ids = el.dataset.target.split(' ');
      var show = $(ids[0]).type === 'password';
      ids.forEach(function (id) { $(id).type = show ? 'text' : 'password'; });
      el.textContent = show ? 'Hide' : 'Show';
    },
    clear: clearApp, gen: generate,
    'enc-text': encryptText, 'dec-text': decryptText,
    'enc-file': encryptFile, 'dec-file': decryptFile
  };

  document.addEventListener('click', function (e) {
    var el = e.target.closest('[data-act]');
    if (el && actions[el.dataset.act]) actions[el.dataset.act](el);
  });
  $('tablist').addEventListener('keydown', function (e) {
    if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
    var cur = $('tab-text').getAttribute('aria-selected') === 'true' ? 'text' : 'file';
    var next = cur === 'text' ? 'file' : 'text';
    switchTab(next); $('tab-' + next).focus();
  });
  $('text-password').addEventListener('input', function () { showStrength('text-password', 'text-strength'); });
  $('file-password').addEventListener('input', function () { showStrength('file-password', 'file-strength'); });

  /* ---------- init ---------- */
  (function init() {
    if (isNative()) {
      var ps = plug('PrivacyScreen');   // hides content in recents and blocks screenshots
      if (ps && ps.enable) { try { Promise.resolve(ps.enable()).catch(function () {}); } catch (e) { /* ignore */ } }
      var app = plug('App');
      if (app && app.addListener) {
        try { app.addListener('appStateChange', function (s) { if (s && s.isActive) onResume(); else onPause(); }); }
        catch (e) { /* ignore */ }
      }
    } else if (/; wv\)/.test(navigator.userAgent) && !cap) {
      var warn = 'Warning: Android WebView detected but the Capacitor bridge is missing. If the CSP blocks it, add \'unsafe-inline\' to script-src in index.html.';
      status('text-status', warn, 'error'); status('file-status', warn, 'error');
    }
    cleanupTemp();
  })();
})();
