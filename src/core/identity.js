// Quantum-resistant security certificate + private key handling.
//
// Algorithms (NIST post-quantum standards, August 2024):
//   * ML-KEM-768  (FIPS 203) - key encapsulation, protects the container key
//   * ML-DSA-65   (FIPS 204) - digital signatures (certificate + containers)
//   * SHA3-256    (FIPS 202) - fingerprints and HKDF
//   * XChaCha20-Poly1305     - symmetric authenticated encryption (256-bit key)
//   * scrypt                 - passphrase hardening of the private key file
//
// The private key is a 96-byte master seed. Both PQ key pairs and the secret
// "pixel anchor" key are derived deterministically from it, so the private key
// file stays tiny and can be backed up anywhere.

import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { scryptAsync } from '@noble/hashes/scrypt.js';
import { bytesToHex, randomBytes } from '@noble/hashes/utils.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { te, toB64, fromB64, equalBytes } from './encoding.js';

export const CERT_FORMAT = 'FTQ-PQC-CERTIFICATE';
export const KEY_FORMAT = 'FTQ-PQC-PRIVATE-KEY';
export const ALGORITHMS = Object.freeze({
  kem: 'ML-KEM-768 (FIPS 203)',
  signature: 'ML-DSA-65 (FIPS 204)',
  hash: 'SHA3-256 (FIPS 202)',
  aead: 'XChaCha20-Poly1305',
  keyProtection: 'scrypt + XChaCha20-Poly1305',
  pixelAnchors: 'HKDF-SHA3-256 keyed Feistel permutation',
});

const CERT_SIG_CTX = te.encode('FTQ-CERT-v1');
const SCRYPT = { N: 2 ** 16, r: 8, p: 1, dkLen: 32 };
const MASTER_SEED_LEN = 96; // 64 (ML-KEM d||z) + 32 (ML-DSA xi)

function deriveKeys(masterSeed) {
  const kem = ml_kem768.keygen(masterSeed.subarray(0, 64));
  const dsa = ml_dsa65.keygen(masterSeed.subarray(64, 96));
  const anchorKey = hkdf(sha3_256, masterSeed, te.encode('FTQ-anchor-salt-v1'), te.encode('pixel-anchor-key'), 32);
  return { kem, dsa, anchorKey };
}

function canonicalCertBytes(body) {
  return te.encode(JSON.stringify(body));
}

export function certFingerprint(body) {
  return bytesToHex(sha3_256(canonicalCertBytes(body)));
}

/**
 * Generate a new certificate + encrypted private key file.
 * @returns {{certificate: object, privateKey: object, identity: object}}
 */
export async function generateIdentity({ commonName, organization = '', passphrase, validityDays = 730 }) {
  if (!commonName?.trim()) throw new Error('A certificate name is required.');
  if (!passphrase || passphrase.length < 8) throw new Error('Passphrase must be at least 8 characters.');

  const masterSeed = randomBytes(MASTER_SEED_LEN);
  const keys = deriveKeys(masterSeed);
  const now = new Date();
  const body = {
    format: CERT_FORMAT,
    version: 1,
    serial: bytesToHex(randomBytes(16)),
    subject: { commonName: commonName.trim(), organization: organization.trim() },
    notBefore: now.toISOString(),
    notAfter: new Date(now.getTime() + validityDays * 864e5).toISOString(),
    algorithms: { ...ALGORITHMS },
    publicKeys: {
      kem: toB64(keys.kem.publicKey),
      signature: toB64(keys.dsa.publicKey),
    },
  };
  const fingerprint = certFingerprint(body);
  const selfSignature = toB64(ml_dsa65.sign(canonicalCertBytes(body), keys.dsa.secretKey, { context: CERT_SIG_CTX }));
  const certificate = { certificate: body, fingerprint, selfSignature };
  const privateKey = await sealPrivateKey(masterSeed, fingerprint, passphrase);
  return { certificate, privateKey, identity: buildIdentity(certificate, masterSeed) };
}

async function sealPrivateKey(masterSeed, fingerprint, passphrase) {
  const salt = randomBytes(32);
  const nonce = randomBytes(24);
  const kek = await scryptAsync(te.encode(passphrase.normalize('NFKC')), salt, SCRYPT);
  const ct = xchacha20poly1305(kek, nonce, te.encode(fingerprint)).encrypt(masterSeed);
  return {
    format: KEY_FORMAT,
    version: 1,
    fingerprint,
    kdf: { name: 'scrypt', N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p, salt: toB64(salt) },
    cipher: 'XChaCha20-Poly1305',
    nonce: toB64(nonce),
    ciphertext: toB64(ct),
    warning: 'Keep this file secret. Anyone with this file AND the passphrase can open your containers.',
  };
}

/** Verify a certificate's structure, fingerprint and ML-DSA self-signature. */
export function verifyCertificate(cert) {
  if (!cert || cert.certificate?.format !== CERT_FORMAT) throw new Error('Not a Flying Tomato PQC certificate.');
  const body = cert.certificate;
  const fp = certFingerprint(body);
  if (fp !== cert.fingerprint) throw new Error('Certificate fingerprint mismatch (file was modified).');
  const sigPk = fromB64(body.publicKeys.signature);
  const ok = ml_dsa65.verify(fromB64(cert.selfSignature), canonicalCertBytes(body), sigPk, { context: CERT_SIG_CTX });
  if (!ok) throw new Error('Certificate self-signature is invalid.');
  const expired = Date.now() > Date.parse(body.notAfter);
  return { fingerprint: fp, expired };
}

/** Decrypt a private key file with its passphrase and bind it to the certificate. */
export async function unlockIdentity(certificate, privateKey, passphrase) {
  verifyCertificate(certificate);
  if (privateKey?.format !== KEY_FORMAT) throw new Error('Not a Flying Tomato private key file.');
  if (privateKey.fingerprint !== certificate.fingerprint) {
    throw new Error('This private key does not belong to the selected certificate.');
  }
  const { N, r, p, salt } = privateKey.kdf;
  const kek = await scryptAsync(te.encode(passphrase.normalize('NFKC')), fromB64(salt), { N, r, p, dkLen: 32 });
  let masterSeed;
  try {
    masterSeed = xchacha20poly1305(kek, fromB64(privateKey.nonce), te.encode(privateKey.fingerprint)).decrypt(
      fromB64(privateKey.ciphertext),
    );
  } catch {
    throw new Error('Wrong passphrase (or corrupted private key file).');
  }
  return buildIdentity(certificate, masterSeed);
}

function buildIdentity(certificate, masterSeed) {
  const keys = deriveKeys(masterSeed);
  const body = certificate.certificate;
  if (
    !equalBytes(keys.kem.publicKey, fromB64(body.publicKeys.kem)) ||
    !equalBytes(keys.dsa.publicKey, fromB64(body.publicKeys.signature))
  ) {
    throw new Error('Private key does not match certificate public keys.');
  }
  return {
    certificate,
    fingerprint: certificate.fingerprint,
    name: body.subject.commonName,
    kem: keys.kem,
    dsa: keys.dsa,
    anchorKey: keys.anchorKey,
  };
}
