<p align="center"><img src="public/icon-512.png" width="220" alt="The Flying Tomato — Pixel Encryption" /></p>

# Flying Tomato — Quantum-Resistant Pixel Container

Hide encrypted plain text inside an ordinary photo. A post-quantum security
certificate decides **which pixels** form the hidden container and **how** the
data is encrypted, so the image looks unchanged and only the private-key holder
can find or open what's inside.

Everything runs in the browser. No image, text or key leaves the device.

## Workflow

1. **Generate your security certificate** (sidebar → *Generate certificate*).
   You get two files:
   - `name.ftqcert.json`: the public certificate (self-signed with ML-DSA-65)
   - `name.ftqkey.json`: the private key, sealed with your passphrase. **Store it somewhere safe.**
   The pair can also be kept in the in-browser **storage vault**.
2. **Load the certificate.** It stays visible in the sidebar (a slide-over pop-up on small screens).
3. **Upload a photo from a folder** (PNG / JPEG / WebP).
4. **Pick a container size**: 64², 128², 256², 512², 1024² or 2048².
5. **Terminal**: paste your plain text, watch the word/byte density meter, tick
   **Initiate ✓**, then click **Write to container**. Download the resulting PNG.
6. **Read**: switch to *Read*, load the certificate and the container PNG. The
   container size is detected automatically.

## Container sizes and capacity

Each container cell stores 3 bits (the least-significant bit of R, G, B).
Fixed overhead is 1,137 bytes (ML-KEM ciphertext, nonce, tag, header). Signing
adds another 3,309 bytes.

| Container | Anchor pixels | Text capacity | ≈ Words | Signed capacity | Minimum photo |
|---|---|---|---|---|---|
| 64 × 64 | 4,096 | 399 B | 66 | — | 192 × 192 |
| 128 × 128 | 16,384 | 4.9 KB | 834 | 1.7 KB | 384 × 384 |
| 256 × 256 | 65,536 | 23 KB | 3,906 | 19.7 KB | 768 × 768 |
| 512 × 512 | 262,144 | 95 KB | 16,194 | 92 KB | 1536 × 1536 |
| 1024 × 1024 | 1,048,576 | 383 KB | 65,346 | 380 KB | 3072 × 3072 |
| 2048 × 2048 | 4,194,304 | 1.5 MB | 261,954 | 1.5 MB | 6144 × 6144 |

**Bigger container, bigger fingerprint.** A larger container holds more, but it
also changes more pixels. That gives steganalysis tools more statistical
evidence that extra data is stored in the photo. Use the smallest size that
fits your text.

**The 3× rule.** The photo has to be at least three times the container size
on each side. Container pixels then make up at most one in nine pixels, so the
changes stay mixed into normal image noise. The app locks sizes your photo
can't support.

## How it works

```
private key (96-byte seed)
 ├─ ML-KEM-768 key pair   (FIPS 203)
 ├─ ML-DSA-65 key pair    (FIPS 204)
 └─ pixel-anchor key      (HKDF-SHA3-256)
        │
        └─ HKDF(size, image dimensions) → Feistel permutation key + header mask
                 container cell i  ──►  unique image pixel P(i)   ("anchors")
```

- **Anchors.** A keyed Feistel network with cycle-walking maps every container
  cell to a unique pixel anywhere in the photo, in O(1) memory. Without the
  private key you can't tell which pixels belong to the container, what order
  they're read in, or which size was used.
- **Encryption.** Each write encapsulates a fresh ML-KEM-768 shared secret to
  the certificate's own public key. HKDF-SHA3-256 turns it into an
  XChaCha20-Poly1305 key. The header, fingerprint and size are bound as
  associated data.
- **Signature (optional).** ML-DSA-65 signs the container so the reader can
  verify who wrote it.
- **Embedding.** Bits are written with LSB *matching*: a channel moves by ±1
  only when its LSB differs. Leftover capacity is filled with random bits, so
  the whole container looks statistically uniform.
- **Private key file.** The 96-byte seed is encrypted with scrypt (N=2¹⁶, r=8)
  and XChaCha20-Poly1305.

Libraries: [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum),
[`@noble/hashes`](https://github.com/paulmillr/noble-hashes),
[`@noble/ciphers`](https://github.com/paulmillr/noble-ciphers) (audited, pure JS).

## Limits and honest caveats

- The container only survives **lossless** storage. Re-saving as JPEG,
  resizing, cropping, screenshots and most social networks will destroy it.
- Containers are encrypted *to yourself* (the loaded certificate). Anyone you
  share with needs the same private key file and passphrase.
- The cryptography is post-quantum. The hiding layer (LSB steganography) is
  hard to detect at small sizes, but don't treat it as undetectable,
  especially for large containers.
- This hasn't had an independent security audit.

## Development

```bash
npm install
npm run dev      # start the app (Vite)
npm test         # crypto + container round-trip tests (Node)
npm run build    # production bundle in dist/
```

`samples/tomatoes-1024.jpg` is a demo carrier image (supports up to a 256² container).
