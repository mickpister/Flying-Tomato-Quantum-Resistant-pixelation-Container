// Round-trip tests for the crypto + container core (run: npm test).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateIdentity, unlockIdentity, verifyCertificate } from '../src/core/identity.js';
import { embedContainer, extractContainer, capacityFor, CONTAINER_SIZES } from '../src/core/container.js';

function noiseImage(w, h) {
  const px = new Uint8ClampedArray(w * h * 4);
  for (let i = 0; i < px.length; i += 4) {
    px[i] = (i * 7) & 255;
    px[i + 1] = (i * 13) & 255;
    px[i + 2] = (i * 31) & 255;
    px[i + 3] = 255;
  }
  return px;
}

const gen = await generateIdentity({ commonName: 'Test', passphrase: 'correct horse battery' });

test('certificate verifies and key unlocks', async () => {
  assert.equal(verifyCertificate(gen.certificate).fingerprint, gen.certificate.fingerprint);
  const id = await unlockIdentity(gen.certificate, gen.privateKey, 'correct horse battery');
  assert.equal(id.fingerprint, gen.certificate.fingerprint);
  await assert.rejects(unlockIdentity(gen.certificate, gen.privateKey, 'wrong passphrase'));
});

test('tampered certificate is rejected', () => {
  const bad = structuredClone(gen.certificate);
  bad.certificate.subject.commonName = 'Mallory';
  assert.throws(() => verifyCertificate(bad));
});

test('capacity table', () => {
  for (const s of CONTAINER_SIZES) console.log(s, capacityFor(s), capacityFor(s, true).payloadBytes);
  assert.equal(capacityFor(64).bytes, 1536);
});

for (const [size, sign] of [[64, false], [128, true], [256, false]]) {
  test(`embed/extract ${size} signed=${sign}`, async () => {
    const w = size * 3 + 5, h = size * 3 + 11;
    const px = noiseImage(w, h);
    const orig = px.slice();
    const text = 'Hello quantum world ✓ '.repeat(Math.floor(capacityFor(size, sign).payloadBytes / 30));
    const t0 = Date.now();
    const stats = embedContainer({ pixels: px, width: w, height: h, size, identity: gen.identity, plaintext: text, sign });
    let maxDiff = 0;
    for (let i = 0; i < px.length; i++) maxDiff = Math.max(maxDiff, Math.abs(px[i] - orig[i]));
    assert.ok(maxDiff <= 1);
    const out = extractContainer({ pixels: px, width: w, height: h, identity: gen.identity });
    console.log(size, stats, Date.now() - t0, 'ms');
    assert.equal(out.text, text);
    assert.equal(out.size, size);
    if (sign) assert.equal(out.signatureValid, true);

    // A different identity must not find anything.
    const other = await generateIdentity({ commonName: 'Other', passphrase: 'another passphrase' });
    assert.equal(extractContainer({ pixels: px, width: w, height: h, identity: other.identity }), null);
  });
}

test('3x rule enforced', () => {
  assert.throws(() =>
    embedContainer({ pixels: noiseImage(300, 300), width: 300, height: 300, size: 128, identity: gen.identity, plaintext: 'x' }),
  );
});

test('2048 container performance', () => {
  const w = 6144, h = 6144;
  const px = noiseImage(w, h);
  let t0 = Date.now();
  embedContainer({ pixels: px, width: w, height: h, size: 2048, identity: gen.identity, plaintext: 'big', sign: true });
  console.log('embed 2048:', Date.now() - t0, 'ms');
  t0 = Date.now();
  assert.equal(extractContainer({ pixels: px, width: w, height: h, identity: gen.identity }).text, 'big');
  console.log('extract 2048:', Date.now() - t0, 'ms');
});
