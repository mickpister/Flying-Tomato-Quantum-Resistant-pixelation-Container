// Pixel container engine.
//
// A "container" of size N is a virtual N x N grid of pixels. Its cells are NOT a
// visible square in the photo: every cell is mapped to a unique pixel of the
// carrier image through a secret, deterministic permutation (a keyed Feistel
// network with cycle-walking) whose key is derived from your private key, the
// container size and the image dimensions. Those mapped pixels are the
// "anchors". Without the private key nobody can tell which pixels belong to
// the container, in what order they are read, or even which size was used.
//
// Each anchor stores 3 bits (least-significant bit of R, G and B) using
// LSB-matching (+/-1), so the visual change is at most 1/255 per channel.
//
// Stream layout written into the container (bit-serial, MSB first):
//   header (9 bytes, XOR-masked with a key-derived mask)
//     magic "FTQ1" | flags (bit0 = ML-DSA signed) | body length (u32 BE)
//   body
//     ML-KEM-768 ciphertext (1088) | nonce (24) | XChaCha20-Poly1305 ct (+16 tag)
//     [ML-DSA-65 signature (3309) if signed]
//   filler: the remaining container capacity is filled with random bits, so the
//   whole container is statistically uniform (no "end of message" boundary).

import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { te, td, concat, u32be, readU32be, fromB64 } from './encoding.js';

export const CONTAINER_SIZES = [64, 128, 256, 512, 1024, 2048];
export const MIN_IMAGE_RATIO = 3; // carrier must be >= 3x the container on each side
export const BITS_PER_ANCHOR = 3;

const MAGIC = te.encode('FTQ1');
const HEADER_LEN = 9;
const KEM_CT_LEN = 1088;
const NONCE_LEN = 24;
const TAG_LEN = 16;
const SIG_LEN = 3309;
const FLAG_SIGNED = 1;
const SIG_CTX = te.encode('FTQ-CONTAINER-v1');
export const OVERHEAD = HEADER_LEN + KEM_CT_LEN + NONCE_LEN + TAG_LEN; // 1137 bytes
export const SIGNATURE_OVERHEAD = SIG_LEN;
export const AVG_BYTES_PER_WORD = 6; // ~5 letters + 1 space for English text

export function secureRandom(len) {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i += 65536) crypto.getRandomValues(out.subarray(i, Math.min(len, i + 65536)));
  return out;
}

/** Capacity information for a container size. */
export function capacityFor(size, signed = false) {
  const anchors = size * size;
  const bits = anchors * BITS_PER_ANCHOR;
  const bytes = Math.floor(bits / 8);
  const payloadBytes = Math.max(0, bytes - OVERHEAD - (signed ? SIG_LEN : 0));
  return {
    size,
    anchors,
    bits,
    bytes,
    payloadBytes,
    words: Math.floor(payloadBytes / AVG_BYTES_PER_WORD),
    minImageSide: size * MIN_IMAGE_RATIO,
  };
}

export function imageFitsContainer(width, height, size) {
  return Math.min(width, height) >= size * MIN_IMAGE_RATIO;
}

// ---------------------------------------------------------------- permutation

/**
 * Keyed pseudo-random permutation of [0, n) - a balanced Feistel network on
 * the next even power of two, restricted to n by cycle-walking. Uses O(1)
 * memory, so a 2048x2048 container over a 50 MP photo needs no index tables.
 */
export class AnchorPermutation {
  constructor(key, n) {
    if (n < 2) throw new Error('Image too small');
    let bits = Math.ceil(Math.log2(n));
    if (bits % 2) bits++;
    if (bits > 32) throw new Error('Image too large (max 4 gigapixels).');
    this.n = n;
    this.half = bits / 2;
    this.mask = this.half === 16 ? 0xffff : (1 << this.half) - 1;
    this.rounds = 8;
    const dv = new DataView(key.buffer, key.byteOffset, key.byteLength);
    this.rk = new Uint32Array(this.rounds * 2);
    for (let i = 0; i < this.rk.length; i++) this.rk[i] = dv.getUint32((i * 4) % (key.byteLength - 3));
  }

  #f(x, k1, k2) {
    let h = (x ^ k1) >>> 0;
    h = Math.imul(h ^ (h >>> 16), 0x85ebca6b);
    h = Math.imul(h ^ (h >>> 13), 0xc2b2ae35);
    h = (h ^ (h >>> 16) ^ k2) >>> 0;
    h = Math.imul(h ^ (h >>> 15), 0x2c1b3c6d);
    return (h ^ (h >>> 12)) >>> 0;
  }

  #enc(x) {
    const { half, mask, rk } = this;
    let L = Math.floor(x / (mask + 1));
    let R = x & mask;
    for (let r = 0; r < this.rounds; r++) {
      const t = (L ^ this.#f(R, rk[2 * r], rk[2 * r + 1])) & mask;
      L = R;
      R = t;
    }
    return L * (mask + 1) + R; // avoid 32-bit sign issues
  }

  map(i) {
    let x = i;
    do x = this.#enc(x);
    while (x >= this.n);
    return x;
  }
}

function containerKeys(identity, size, width, height) {
  const okm = hkdf(
    sha3_256,
    identity.anchorKey,
    te.encode('FTQ-container-v1'),
    te.encode(`size=${size};image=${width}x${height}`),
    64 + HEADER_LEN,
  );
  return { permKey: okm.subarray(0, 64), headerMask: okm.subarray(64, 64 + HEADER_LEN) };
}

// ---------------------------------------------------------------- bit I/O

class AnchorWriter {
  constructor(pixels, perm) {
    this.px = pixels;
    this.perm = perm;
    this.bit = 0;
    this.rnd = secureRandom(4096);
    this.rndPos = 0;
    this.changed = 0;
    this.lastAnchor = -1;
    this.lastPos = 0;
  }
  #coin() {
    if (this.rndPos >= this.rnd.length) {
      this.rnd = secureRandom(4096);
      this.rndPos = 0;
    }
    return this.rnd[this.rndPos++] & 1;
  }
  writeBytes(bytes) {
    for (let i = 0; i < bytes.length; i++) {
      const b = bytes[i];
      for (let k = 7; k >= 0; k--) this.writeBit((b >> k) & 1);
    }
  }
  writeBit(v) {
    const anchor = (this.bit / BITS_PER_ANCHOR) | 0;
    const ch = this.bit % BITS_PER_ANCHOR;
    if (anchor !== this.lastAnchor) {
      this.lastAnchor = anchor;
      this.lastPos = this.perm.map(anchor) * 4;
    }
    const idx = this.lastPos + ch;
    const p = this.px[idx];
    if ((p & 1) !== v) {
      // LSB matching: move +/-1 at random (respecting bounds) - less detectable than LSB replacement
      let np = this.#coin() ? p + 1 : p - 1;
      if (np < 0) np = 1;
      else if (np > 255) np = 254;
      this.px[idx] = np;
      this.changed++;
    }
    this.bit++;
  }
}

class AnchorReader {
  constructor(pixels, perm) {
    this.px = pixels;
    this.perm = perm;
    this.bit = 0;
    this.lastAnchor = -1;
    this.lastPos = 0;
  }
  readBytes(len) {
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      let b = 0;
      for (let k = 0; k < 8; k++) {
        const anchor = (this.bit / BITS_PER_ANCHOR) | 0;
        const ch = this.bit % BITS_PER_ANCHOR;
        if (anchor !== this.lastAnchor) {
          this.lastAnchor = anchor;
          this.lastPos = this.perm.map(anchor) * 4;
        }
        b = (b << 1) | (this.px[this.lastPos + ch] & 1);
        this.bit++;
      }
      out[i] = b;
    }
    return out;
  }
}

const xor = (a, m) => a.map((v, i) => v ^ m[i]);

// ---------------------------------------------------------------- public API

/**
 * Write plaintext into a hidden container inside RGBA pixel data (in place).
 * Pixels must be fully opaque (alpha 255) so PNG export is lossless.
 */
export function embedContainer({ pixels, width, height, size, identity, plaintext, sign = false }) {
  if (!CONTAINER_SIZES.includes(size)) throw new Error(`Unsupported container size ${size}`);
  if (!imageFitsContainer(width, height, size)) {
    throw new Error(
      `Image is ${width}x${height}. A ${size}x${size} container needs at least ` +
        `${size * MIN_IMAGE_RATIO}x${size * MIN_IMAGE_RATIO} pixels (3x rule).`,
    );
  }
  const cap = capacityFor(size, sign);
  const message = te.encode(plaintext);
  if (message.length === 0) throw new Error('Nothing to write - the plaintext is empty.');
  if (message.length > cap.payloadBytes) {
    throw new Error(`Plaintext is ${message.length} bytes but this container holds ${cap.payloadBytes} bytes.`);
  }

  // 1. Post-quantum key encapsulation to the certificate's own ML-KEM key.
  const { cipherText: kemCt, sharedSecret } = ml_kem768.encapsulate(identity.kem.publicKey);
  const nonce = secureRandom(NONCE_LEN);
  const aeadKey = hkdf(sha3_256, sharedSecret, nonce, te.encode('FTQ-aead-v1'), 32);

  const bodyLen = KEM_CT_LEN + NONCE_LEN + message.length + TAG_LEN + (sign ? SIG_LEN : 0);
  const header = concat(MAGIC, new Uint8Array([sign ? FLAG_SIGNED : 0]), u32be(bodyLen));
  const aad = concat(header, te.encode(identity.fingerprint), u32be(size));
  const ct = xchacha20poly1305(aeadKey, nonce, aad).encrypt(message);
  let body = concat(kemCt, nonce, ct);
  if (sign) {
    const sig = ml_dsa65.sign(sha3_256(concat(header, body)), identity.dsa.secretKey, { context: SIG_CTX });
    body = concat(body, sig);
  }

  // 2. Scatter into anchors.
  const { permKey, headerMask } = containerKeys(identity, size, width, height);
  const perm = new AnchorPermutation(permKey, width * height);
  const w = new AnchorWriter(pixels, perm);
  w.writeBytes(xor(header, headerMask));
  w.writeBytes(body);
  const usedBits = w.bit;
  const fillerBytes = Math.floor((cap.bits - w.bit) / 8);
  w.writeBytes(secureRandom(fillerBytes));
  while (w.bit < cap.bits) w.writeBit(secureRandom(1)[0] & 1);

  return {
    size,
    messageBytes: message.length,
    usedBits,
    capacityBits: cap.bits,
    anchors: cap.anchors,
    changedSamples: w.changed,
    signed: sign,
    fillPercent: (usedBits / cap.bits) * 100,
  };
}

/** Probe a single container size; returns null if no container is present. */
function probe(pixels, width, height, size, identity) {
  if (size * size > width * height) return null;
  const { permKey, headerMask } = containerKeys(identity, size, width, height);
  const perm = new AnchorPermutation(permKey, width * height);
  const r = new AnchorReader(pixels, perm);
  const header = xor(r.readBytes(HEADER_LEN), headerMask);
  for (let i = 0; i < 4; i++) if (header[i] !== MAGIC[i]) return null;
  const flags = header[4];
  const bodyLen = readU32be(header, 5);
  const cap = capacityFor(size);
  if (bodyLen > cap.bytes - HEADER_LEN || bodyLen < KEM_CT_LEN + NONCE_LEN + TAG_LEN) return null;
  return { header, flags, bodyLen, reader: r };
}

/**
 * Auto-detect and open a container. Tries every size; the container keys are
 * bound to the private key, so a wrong key simply finds nothing.
 */
export function extractContainer({ pixels, width, height, identity, sizes = CONTAINER_SIZES }) {
  for (const size of sizes) {
    const found = probe(pixels, width, height, size, identity);
    if (!found) continue;
    const { header, flags, bodyLen, reader } = found;
    const body = reader.readBytes(bodyLen);
    const signed = (flags & FLAG_SIGNED) !== 0;
    const sigStart = signed ? bodyLen - SIG_LEN : bodyLen;

    let signatureValid = null;
    if (signed) {
      const sig = body.subarray(sigStart);
      const pk = fromB64(identity.certificate.certificate.publicKeys.signature);
      signatureValid = ml_dsa65.verify(sig, sha3_256(concat(header, body.subarray(0, sigStart))), pk, {
        context: SIG_CTX,
      });
    }
    const kemCt = body.subarray(0, KEM_CT_LEN);
    const nonce = body.subarray(KEM_CT_LEN, KEM_CT_LEN + NONCE_LEN);
    const ct = body.subarray(KEM_CT_LEN + NONCE_LEN, sigStart);
    const sharedSecret = ml_kem768.decapsulate(kemCt, identity.kem.secretKey);
    const aeadKey = hkdf(sha3_256, sharedSecret, nonce, te.encode('FTQ-aead-v1'), 32);
    const aad = concat(header, te.encode(identity.fingerprint), u32be(size));
    let message;
    try {
      message = xchacha20poly1305(aeadKey, nonce, aad).decrypt(ct);
    } catch {
      throw new Error(`Container ${size}x${size} found but failed authentication - the image was altered.`);
    }
    return { size, text: td.decode(message), messageBytes: message.length, signed, signatureValid };
  }
  return null;
}

/** Sample anchor positions (for the fingerprint visualisation). */
export function sampleAnchors({ width, height, size, identity, max = 30000 }) {
  const { permKey } = containerKeys(identity, size, width, height);
  const perm = new AnchorPermutation(permKey, width * height);
  const total = size * size;
  const step = Math.max(1, Math.floor(total / max));
  const out = [];
  for (let i = 0; i < total; i += step) out.push(perm.map(i));
  return out;
}
