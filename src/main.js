import { generateIdentity, unlockIdentity, verifyCertificate } from './core/identity.js';
import {
  CONTAINER_SIZES,
  MIN_IMAGE_RATIO,
  OVERHEAD,
  SIGNATURE_OVERHEAD,
  capacityFor,
  imageFitsContainer,
  embedContainer,
  extractContainer,
  sampleAnchors,
} from './core/container.js';
import { listVault, saveToVault, removeFromVault, getVaultItem } from './core/vault.js';
import { groupHex, te } from './core/encoding.js';

const $ = (id) => document.getElementById(id);
const state = {
  identity: null,
  mode: 'write',
  image: null, // { name, width, height, data: Uint8ClampedArray, flattened, bitmap }
  size: null,
  pending: null, // freshly generated { certificate, privateKey }
  unlockTarget: null,
};

// ------------------------------------------------------------------ helpers
const fmtBytes = (n) => (n >= 1048576 ? `${(n / 1048576).toFixed(2)} MB` : n >= 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n} B`);
const fmtInt = (n) => n.toLocaleString('en-US');
const countWords = (t) => (t.trim() ? t.trim().split(/\s+/).length : 0);
const esc = (s) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

function log(msg, cls = '') {
  const el = document.createElement('div');
  el.className = 'ln';
  const t = new Date().toTimeString().slice(0, 8);
  el.innerHTML = `<span class="t">${t}</span><span class="${cls}">${esc(String(msg))}</span>`;
  $('term-log').append(el);
  $('term-log').scrollTop = $('term-log').scrollHeight;
}

function download(name, data, type = 'application/json') {
  const blob = data instanceof Blob ? data : new Blob([data], { type });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 4000);
}

const slug = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'certificate';

async function busy(text, fn) {
  $('busy-text').textContent = text;
  $('busy').classList.remove('hidden');
  await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
  try {
    return await fn();
  } finally {
    $('busy').classList.add('hidden');
  }
}

async function readJsonFile(file) {
  try {
    return JSON.parse(await file.text());
  } catch {
    throw new Error(`${file.name} is not valid JSON.`);
  }
}

// ------------------------------------------------------------------ certificate dock
function renderCert() {
  const card = $('cert-card');
  const id = state.identity;
  $('btn-unload').classList.toggle('hidden', !id);
  if (!id) {
    card.className = 'cert-card empty';
    card.innerHTML = '<p class="muted">No certificate loaded. Generate one first — nothing can be written or read without it.</p>';
  } else {
    const b = id.certificate.certificate;
    const expired = Date.now() > Date.parse(b.notAfter);
    const fp = groupHex(id.fingerprint);
    card.className = 'cert-card';
    card.innerHTML = `
      <div class="cert-top"><span class="cert-name">${esc(b.subject.commonName)}</span>
        <span class="badge ${expired ? 'warn' : ''}">${expired ? 'Expired' : 'Unlocked'}</span></div>
      <div class="cert-org">${esc(b.subject.organization || 'Personal certificate')}</div>
      <div class="fp" title="SHA3-256 certificate fingerprint"><b>${fp.slice(0, 19)}</b>${fp.slice(19)}</div>
      <div class="cert-dates">
        <div><span>Issued</span>${new Date(b.notBefore).toLocaleDateString()}</div>
        <div><span>Expires</span>${new Date(b.notAfter).toLocaleDateString()}</div>
      </div>`;
  }
  renderVault();
  updateUI();
}

function renderVault() {
  const items = listVault();
  $('vault-count').textContent = items.length;
  const ul = $('vault-list');
  ul.innerHTML = '';
  if (!items.length) {
    ul.innerHTML = '<li class="empty-li">The vault is empty.</li>';
    return;
  }
  for (const it of items) {
    const li = document.createElement('li');
    if (state.identity?.fingerprint === it.fingerprint) li.classList.add('active');
    li.innerHTML = `<div class="v-info"><div class="v-name">${esc(it.name)}</div><div class="v-fp">${it.fingerprint.slice(0, 16)}…</div></div>`;
    const mk = (label, title, fn, cls = '') => {
      const b = document.createElement('button');
      b.className = `icon-btn ${cls}`;
      b.textContent = label;
      b.title = title;
      b.setAttribute('aria-label', `${title} ${it.name}`);
      b.onclick = fn;
      li.append(b);
    };
    mk('⏻', 'Unlock', () => openUnlock(it.fingerprint));
    mk('⤓', 'Export key files', () => {
      download(`${slug(it.name)}.ftqcert.json`, JSON.stringify(it.certificate, null, 2));
      download(`${slug(it.name)}.ftqkey.json`, JSON.stringify(it.privateKey, null, 2));
      log(`exported ${it.name} certificate + sealed private key`, 'ok');
    });
    mk('✕', 'Delete from vault', () => {
      if (!confirm(`Delete "${it.name}" from the vault? Make sure you have a backup of the private key.`)) return;
      removeFromVault(it.fingerprint);
      log(`removed ${it.name} from vault`, 'warn');
      renderVault();
    }, 'danger');
    ul.append(li);
  }
}

function setIdentity(identity) {
  state.identity = identity;
  if (identity) {
    log(`certificate loaded: ${identity.name} [${identity.fingerprint.slice(0, 16)}…]`, 'ok');
    log('ML-KEM-768 + ML-DSA-65 keys derived; pixel anchor key ready', 'acc');
    $('app').classList.remove('dock-visible');
  }
  renderCert();
}

// generate dialog
$('btn-generate').onclick = () => {
  $('form-generate').reset();
  $('gen-vault').checked = true;
  $('gen-error').textContent = '';
  $('form-generate').classList.remove('hidden');
  $('gen-done').classList.add('hidden');
  $('dlg-generate').showModal();
};
$('form-generate').addEventListener('submit', async (e) => {
  if (e.submitter?.value === 'cancel') return;
  e.preventDefault();
  const pass = $('gen-pass').value;
  if (pass !== $('gen-pass2').value) return ($('gen-error').textContent = 'Passphrases do not match.');
  try {
    const res = await busy('Generating post-quantum key pairs…', () =>
      generateIdentity({ commonName: $('gen-name').value, organization: $('gen-org').value, passphrase: pass }),
    );
    state.pending = res;
    if ($('gen-vault').checked) saveToVault(res.certificate, res.privateKey);
    log(`generated certificate for ${res.identity.name}`, 'ok');
    setIdentity(res.identity);
    $('gen-fp').textContent = `Fingerprint (SHA3-256)\n${groupHex(res.certificate.fingerprint)}`;
    $('gen-saved').checked = false;
    $('gen-close').disabled = true;
    $('form-generate').classList.add('hidden');
    $('gen-done').classList.remove('hidden');
  } catch (err) {
    $('gen-error').textContent = err.message;
  }
});
$('dl-key').onclick = () => {
  const { privateKey, identity } = state.pending;
  download(`${slug(identity.name)}.ftqkey.json`, JSON.stringify(privateKey, null, 2));
  log('private key file downloaded — store it somewhere safe', 'warn');
};
$('dl-cert').onclick = () => {
  const { certificate, identity } = state.pending;
  download(`${slug(identity.name)}.ftqcert.json`, JSON.stringify(certificate, null, 2));
};
$('gen-saved').onchange = (e) => ($('gen-close').disabled = !e.target.checked);
$('gen-close').onclick = () => {
  state.pending = null;
  $('dlg-generate').close();
};
$('dlg-generate').addEventListener('cancel', (e) => {
  if (!$('gen-done').classList.contains('hidden') && !$('gen-saved').checked) e.preventDefault();
});

// load-from-files dialog
$('btn-load-files').onclick = () => {
  $('form-load').reset();
  $('load-error').textContent = '';
  $('dlg-load').showModal();
};
$('form-load').addEventListener('submit', async (e) => {
  if (e.submitter?.value === 'cancel') return;
  e.preventDefault();
  try {
    const cert = await readJsonFile($('load-cert').files[0]);
    const key = await readJsonFile($('load-key').files[0]);
    const v = verifyCertificate(cert);
    const id = await busy('Unsealing private key (scrypt)…', () => unlockIdentity(cert, key, $('load-pass').value));
    if (v.expired) log('warning: this certificate has expired', 'warn');
    if ($('load-vault').checked) saveToVault(cert, key);
    setIdentity(id);
    $('dlg-load').close();
  } catch (err) {
    $('load-error').textContent = err.message;
  }
});

// vault unlock dialog
function openUnlock(fp) {
  const it = getVaultItem(fp);
  if (!it) return;
  state.unlockTarget = it;
  $('form-unlock').reset();
  $('unlock-error').textContent = '';
  $('unlock-name').textContent = it.name;
  $('dlg-unlock').showModal();
}
$('form-unlock').addEventListener('submit', async (e) => {
  if (e.submitter?.value === 'cancel') return;
  e.preventDefault();
  const it = state.unlockTarget;
  try {
    const id = await busy('Unsealing private key (scrypt)…', () => unlockIdentity(it.certificate, it.privateKey, $('unlock-pass').value));
    setIdentity(id);
    $('dlg-unlock').close();
  } catch (err) {
    $('unlock-error').textContent = err.message;
  }
});

$('btn-unload').onclick = () => {
  state.identity = null;
  log('certificate unloaded; keys wiped from memory', 'warn');
  renderCert();
};

// mobile dock
const toggleDock = (open) => $('app').classList.toggle('dock-visible', open);
$('dock-open').onclick = () => toggleDock(true);
$('dock-close').onclick = () => toggleDock(false);
$('scrim').onclick = () => toggleDock(false);

// ------------------------------------------------------------------ image
async function loadImage(file) {
  if (!file || !file.type.startsWith('image/')) return log('that file is not an image', 'err');
  try {
    await busy('Decoding image…', async () => {
      const bitmap = await createImageBitmap(file, { colorSpaceConversion: 'none', premultiplyAlpha: 'none' });
      const { width, height } = bitmap;
      const canvas = document.createElement('canvas');
      canvas.width = width;
      canvas.height = height;
      const ctx = canvas.getContext('2d', { willReadFrequently: true });
      ctx.drawImage(bitmap, 0, 0);
      const data = ctx.getImageData(0, 0, width, height).data;
      // Flatten transparency onto white: the container needs opaque pixels for lossless PNG round-trips.
      let flattened = false;
      for (let i = 3; i < data.length; i += 4) {
        const a = data[i];
        if (a === 255) continue;
        flattened = true;
        const f = a / 255;
        data[i - 3] = Math.round(data[i - 3] * f + 255 * (1 - f));
        data[i - 2] = Math.round(data[i - 2] * f + 255 * (1 - f));
        data[i - 1] = Math.round(data[i - 1] * f + 255 * (1 - f));
        data[i] = 255;
      }
      state.image = { name: file.name, type: file.type, size: file.size, width, height, data, flattened, bitmap };
    });
  } catch (err) {
    return log(`could not decode image: ${err.message}`, 'err');
  }
  const img = state.image;
  drawPreview();
  const maxFit = [...CONTAINER_SIZES].reverse().find((s) => imageFitsContainer(img.width, img.height, s));
  const notes = [];
  if (img.flattened) notes.push('Transparent areas were flattened onto white.');
  if (state.mode === 'write' && img.type === 'image/jpeg') notes.push('JPEG input is fine — the output is always saved as lossless PNG.');
  $('image-meta').innerHTML = `
    <div><span>File</span><b title="${esc(img.name)}">${esc(img.name.length > 22 ? img.name.slice(0, 20) + '…' : img.name)}</b></div>
    <div><span>Resolution</span><b>${img.width} × ${img.height}</b></div>
    <div><span>Pixels</span><b>${(img.width * img.height / 1e6).toFixed(2)} MP</b></div>
    <div><span>Largest container</span><b>${maxFit ? `${maxFit} × ${maxFit}` : 'none'}</b></div>
    ${notes.map((n) => `<p class="note">${esc(n)}</p>`).join('')}
    <p class="change">Click to choose a different image.</p>`;
  $('dz-empty').classList.add('hidden');
  $('dz-loaded').classList.remove('hidden');
  log(`image loaded: ${img.name} (${img.width}x${img.height})`, 'ok');
  if (state.mode === 'write') {
    if (!maxFit) log(`image too small: the smallest container (64) needs ${64 * MIN_IMAGE_RATIO}x${64 * MIN_IMAGE_RATIO} px`, 'err');
    if (state.size && !imageFitsContainer(img.width, img.height, state.size)) {
      log(`${state.size}x${state.size} no longer fits this image — size cleared`, 'warn');
      state.size = null;
    }
    if (!state.size && maxFit) {
      state.size = CONTAINER_SIZES.find((s) => imageFitsContainer(img.width, img.height, s));
      log(`container size auto-selected: ${state.size}x${state.size}`, 'acc');
    }
  }
  $('result').classList.add('hidden');
  $('readout').classList.add('hidden');
  renderSizes();
  updateUI();
}

function drawPreview() {
  const { bitmap, width, height } = state.image;
  const c = $('preview-canvas');
  const scale = Math.min(1, 520 / Math.max(width, height));
  c.width = Math.round(width * scale);
  c.height = Math.round(height * scale);
  c.getContext('2d').drawImage(bitmap, 0, 0, c.width, c.height);
}

$('file-image').onchange = (e) => {
  loadImage(e.target.files[0]);
  e.target.value = '';
};
const dz = $('dropzone');
dz.addEventListener('dragover', (e) => {
  e.preventDefault();
  dz.classList.add('drag');
});
dz.addEventListener('dragleave', () => dz.classList.remove('drag'));
dz.addEventListener('drop', (e) => {
  e.preventDefault();
  dz.classList.remove('drag');
  loadImage(e.dataTransfer.files[0]);
});

// ------------------------------------------------------------------ sizes
function renderSizes() {
  const grid = $('size-grid');
  grid.innerHTML = '';
  const signed = $('opt-sign').checked;
  for (const s of CONTAINER_SIZES) {
    const cap = capacityFor(s, signed);
    const fits = !state.image || imageFitsContainer(state.image.width, state.image.height, s);
    const tooSmallForSig = signed && cap.payloadBytes === 0;
    const b = document.createElement('button');
    b.className = 'size-card' + (state.size === s ? ' selected' : '');
    b.id = `size-${s}`;
    b.setAttribute('role', 'radio');
    b.setAttribute('aria-checked', state.size === s);
    b.disabled = !fits || state.mode === 'read';
    const n = Math.min(Math.log2(s) - 4, 4); // 2..4 cells per side
    const cell = (18 - (n - 1)) / n;
    const glyph = `<span class="glyph" style="grid-template-columns:repeat(${n},${cell}px);gap:1px">${`<i style="width:${cell}px;height:${cell}px"></i>`.repeat(n * n)}</span>`;
    b.innerHTML = `
      <span class="sz">${glyph}${s} × ${s}</span>
      <span class="cap"><b>${fmtBytes(cap.payloadBytes)}</b> text<br/>≈ <b>${fmtInt(cap.words)}</b> words</span>
      <span class="req ${fits ? '' : 'lock'}">${fits ? `needs ≥ ${cap.minImageSide}px` : `locked · needs ${cap.minImageSide}px`}${tooSmallForSig ? ' · too small to sign' : ''}</span>`;
    b.onclick = () => {
      state.size = s;
      log(`container size set: ${s}x${s} — ${fmtInt(cap.anchors)} anchors, ${fmtBytes(cap.payloadBytes)} for text`);
      renderSizes();
      updateUI();
    };
    grid.append(b);
  }
}

// ------------------------------------------------------------------ write / read
function currentLimits() {
  if (!state.size) return null;
  return capacityFor(state.size, $('opt-sign').checked);
}

function updateMeter() {
  const text = $('plaintext').value;
  const bytes = te.encode(text).length;
  const words = countWords(text);
  const cap = currentLimits();
  const limB = cap?.payloadBytes ?? 0;
  const limW = cap?.words ?? 0;
  const pct = limB ? Math.min(100, (bytes / limB) * 100) : bytes ? 100 : 0;
  const fill = $('meter-fill');
  fill.style.width = pct + '%';
  fill.className = 'meter-fill' + (bytes > limB ? ' over' : pct > 85 ? ' near' : '');
  $('meter-words').textContent = `${fmtInt(words)} / ≈${fmtInt(limW)} words`;
  $('meter-bytes').textContent = `${fmtInt(bytes)} / ${fmtInt(limB)} bytes`;
  $('meter-bytes').className = bytes > limB ? 'over' : '';
  $('meter-words').className = words > limW && limW ? 'over' : '';
  return { bytes, limB };
}

function updateUI() {
  const { bytes, limB } = updateMeter();
  const img = state.image;
  const fits = img && state.size && imageFitsContainer(img.width, img.height, state.size);
  $('btn-write').disabled = !(state.identity && fits && bytes > 0 && bytes <= limB && $('opt-initiate').checked);
  $('btn-read').disabled = !(state.identity && img);
  $('term-title').textContent = `ftq — ${state.identity ? state.identity.name : 'no certificate'}${state.size && state.mode === 'write' ? ` · ${state.size}²` : ''}`;
}

$('plaintext').addEventListener('input', updateUI);
$('opt-initiate').addEventListener('change', (e) => {
  if (e.target.checked) log('initiate ✓ armed — ready to write', 'acc');
  updateUI();
});
$('opt-sign').addEventListener('change', () => {
  renderSizes();
  updateUI();
});

async function doWrite() {
  const why = writeBlocker();
  if (why) return log(why, 'err');
  const img = state.image;
  const size = state.size;
  const sign = $('opt-sign').checked;
  log(`> write --size ${size} ${sign ? '--sign ' : ''}(${fmtInt(te.encode($('plaintext').value).length)} bytes)`, 'cmd');
  try {
    const { stats, blob, pixels } = await busy(`Writing ${size}×${size} container…`, async () => {
      const pixels = new Uint8ClampedArray(img.data);
      const t0 = performance.now();
      const stats = embedContainer({ pixels, width: img.width, height: img.height, size, identity: state.identity, plaintext: $('plaintext').value, sign });
      stats.ms = Math.round(performance.now() - t0);
      const canvas = document.createElement('canvas');
      canvas.width = img.width;
      canvas.height = img.height;
      canvas.getContext('2d').putImageData(new ImageData(pixels, img.width, img.height), 0, 0);
      const blob = await new Promise((r) => canvas.toBlob(r, 'image/png'));
      return { stats, blob, pixels };
    });
    log(`ML-KEM-768 encapsulated · XChaCha20-Poly1305 sealed${sign ? ' · ML-DSA-65 signed' : ''}`, 'acc');
    log(`scattered ${fmtInt(stats.anchors)} anchors across ${fmtInt(img.width * img.height)} px · payload ${stats.fillPercent.toFixed(1)}% of container, rest random filler`);
    log(`${fmtInt(stats.changedSamples)} channel values nudged by ±1 · ${stats.ms} ms`);
    log(`container written ✓ — download the PNG below`, 'ok');
    const base = img.name.replace(/\.[^.]+$/, '');
    const a = $('btn-download');
    if (a.href) URL.revokeObjectURL(a.href);
    a.href = URL.createObjectURL(blob);
    a.download = `${base}-ftq.png`;
    $('result-meta').textContent = `${size} × ${size} container · ${fmtBytes(stats.messageBytes)} of text · ${fmtBytes(blob.size)} PNG${sign ? ' · signed' : ''}`;
    drawAnchorMap(size, pixels);
    $('result').classList.remove('hidden');
    $('opt-initiate').checked = false;
    updateUI();
  } catch (err) {
    log(`write failed: ${err.message}`, 'err');
  }
}

function writeBlocker() {
  if (!state.identity) return 'no certificate loaded — generate or unlock one in the sidebar';
  if (!state.image) return 'no image — upload a photo in step 01';
  if (!state.size) return 'no container size selected';
  if (!imageFitsContainer(state.image.width, state.image.height, state.size)) return `image too small for ${state.size}x${state.size} (3x rule)`;
  const { bytes, limB } = updateMeter();
  if (!bytes) return 'plaintext is empty — paste your text first';
  if (bytes > limB) return `plaintext exceeds container limit (${bytes} > ${limB} bytes) — choose a larger container`;
  if (!$('opt-initiate').checked) return 'tick "Initiate ✓" to confirm the write';
  return null;
}

function drawAnchorMap(size, pixels) {
  const img = state.image;
  const c = $('anchor-canvas');
  const scale = Math.min(1, 560 / Math.max(img.width, img.height));
  c.width = Math.round(img.width * scale);
  c.height = Math.round(img.height * scale);
  const ctx = c.getContext('2d');
  ctx.drawImage(img.bitmap, 0, 0, c.width, c.height);
  ctx.fillStyle = 'rgba(10,8,7,0.72)';
  ctx.fillRect(0, 0, c.width, c.height);
  ctx.fillStyle = 'hsl(9 85% 60%)';
  const pts = sampleAnchors({ width: img.width, height: img.height, size, identity: state.identity, max: 12000 });
  for (const p of pts) ctx.fillRect(Math.floor((p % img.width) * scale), Math.floor(Math.floor(p / img.width) * scale), 1, 1);
}

async function doRead() {
  if (!state.identity) return log('no certificate loaded — the private key is needed to locate anchors', 'err');
  if (!state.image) return log('no image — upload a container PNG in step 01', 'err');
  const img = state.image;
  log(`> read ${img.name}`, 'cmd');
  try {
    const res = await busy('Probing container sizes…', async () => extractContainer({ pixels: img.data, width: img.width, height: img.height, identity: state.identity }));
    if (!res) {
      log('no container found for this certificate (wrong key, wrong image, or image was recompressed)', 'err');
      $('readout').classList.add('hidden');
      return;
    }
    log(`container detected: ${res.size}x${res.size} · ${fmtBytes(res.messageBytes)} · authenticated ✓`, 'ok');
    if (res.signed) log(res.signatureValid ? 'ML-DSA-65 signature valid ✓' : 'ML-DSA-65 signature INVALID', res.signatureValid ? 'ok' : 'err');
    $('readout-meta').textContent = `${res.size} × ${res.size} · ${fmtInt(countWords(res.text))} words${res.signed ? (res.signatureValid ? ' · signature valid' : ' · signature INVALID') : ''}`;
    $('readout-text').textContent = res.text;
    $('readout').classList.remove('hidden');
  } catch (err) {
    log(err.message, 'err');
  }
}

$('btn-write').onclick = doWrite;
$('btn-read').onclick = doRead;
$('btn-copy').onclick = async () => {
  await navigator.clipboard.writeText($('readout-text').textContent);
  log('plaintext copied to clipboard', 'ok');
};

// ------------------------------------------------------------------ mode
function setMode(mode) {
  state.mode = mode;
  $('mode-write').classList.toggle('active', mode === 'write');
  $('mode-read').classList.toggle('active', mode === 'read');
  $('mode-write').setAttribute('aria-selected', mode === 'write');
  $('mode-read').setAttribute('aria-selected', mode === 'read');
  $('write-ui').classList.toggle('hidden', mode !== 'write');
  $('read-ui').classList.toggle('hidden', mode !== 'read');
  $('step-size').classList.toggle('hidden', mode === 'read');
  $('result').classList.add('hidden');
  $('image-hint').textContent = mode === 'write' ? 'Upload the photo that will host the hidden container.' : 'Upload a container PNG produced by this app.';
  $('terminal-hint').innerHTML = mode === 'write' ? 'Paste plain text, tick <em>Initiate</em>, then write it into the container.' : 'Open a container with your loaded certificate.';
  log(`mode: ${mode}`, 'acc');
  renderSizes();
  updateUI();
}
$('mode-write').onclick = () => setMode('write');
$('mode-read').onclick = () => setMode('read');

// ------------------------------------------------------------------ terminal commands
const commands = {
  help() {
    [
      'help              this list',
      'status            certificate, image and container state',
      'sizes             capacity table for every container size',
      'size <n>          select container (64 128 256 512 1024 2048)',
      'write             write the plain text into the container',
      'read              read a container from the loaded image',
      'mode write|read   switch mode',
      'vault             list storage vault entries',
      'clear             clear this log',
    ].forEach((l) => log(l));
  },
  status() {
    log(`certificate : ${state.identity ? `${state.identity.name} ${state.identity.fingerprint.slice(0, 16)}…` : 'none'}`);
    log(`image       : ${state.image ? `${state.image.name} ${state.image.width}x${state.image.height}` : 'none'}`);
    log(`container   : ${state.size ? `${state.size}x${state.size}` : 'none'} · mode ${state.mode}`);
    const c = currentLimits();
    if (c) log(`limit       : ${fmtInt(c.payloadBytes)} bytes ≈ ${fmtInt(c.words)} words`);
  },
  sizes() {
    log('size        anchors     text bytes   ≈words    signed   min image');
    for (const s of CONTAINER_SIZES) {
      const c = capacityFor(s), cs = capacityFor(s, true);
      log(`${`${s}x${s}`.padEnd(11)} ${fmtInt(c.anchors).padStart(9)}  ${fmtInt(c.payloadBytes).padStart(11)}  ${fmtInt(c.words).padStart(8)}  ${fmtInt(cs.payloadBytes).padStart(8)}   ${s * 3}px`);
    }
    log(`overhead: ${OVERHEAD} B (ML-KEM ciphertext, nonce, tag, header) · +${SIGNATURE_OVERHEAD} B when signed`);
  },
  size(arg) {
    const s = parseInt(arg, 10);
    if (!CONTAINER_SIZES.includes(s)) return log(`usage: size <${CONTAINER_SIZES.join('|')}>`, 'err');
    if (state.image && !imageFitsContainer(state.image.width, state.image.height, s)) return log(`image too small for ${s}x${s} — needs ${s * 3}px per side`, 'err');
    document.getElementById(`size-${s}`)?.click();
  },
  write: doWrite,
  read: doRead,
  mode(arg) {
    if (arg !== 'write' && arg !== 'read') return log('usage: mode write|read', 'err');
    setMode(arg);
  },
  vault() {
    const v = listVault();
    if (!v.length) return log('vault is empty');
    v.forEach((i) => log(`${i.name.padEnd(20)} ${i.fingerprint.slice(0, 24)}…`));
  },
  clear() {
    $('term-log').innerHTML = '';
  },
};

$('term-cmd').addEventListener('submit', (e) => {
  e.preventDefault();
  const raw = $('term-input').value.trim();
  $('term-input').value = '';
  if (!raw) return;
  const [cmd, ...args] = raw.split(/\s+/);
  if (cmd !== 'clear') log(`ftq> ${raw}`, 'cmd');
  const fn = commands[cmd.toLowerCase()];
  fn ? fn(...args) : log(`unknown command: ${cmd} (try help)`, 'err');
});
$('term-clear').onclick = commands.clear;

// ------------------------------------------------------------------ boot
log('Flying Tomato pixel container shell · type help', 'acc');
log('step 1: generate or unlock a quantum-resistant certificate in the sidebar');
if (!listVault().length) log('no certificates in the vault yet — click "Generate certificate"', 'warn');
renderCert();
renderSizes();
