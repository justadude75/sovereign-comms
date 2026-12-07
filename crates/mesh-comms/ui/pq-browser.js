/**
 * Sovereign Comms — Zero-Trust In-Browser Post-Quantum Cryptography Engine (Mode C)
 *
 * Pure ES Module, zero external dependencies:
 *  - NIST SP 800-232 Ascon-AEAD128 (exact 64-bit BigInt words)
 *  - NIST FIPS 203 ML-KEM-768 (exact Keccak-f[1600], SHA3-256/512, SHAKE128/256,
 *    NTT over Z_3329[X]/(X^256+1), constant-time Fujisaki-Okamoto implicit rejection)
 *  - WebCrypto ECDSA P-256 signatures & SHA-256 Hashcash PoW solver
 *  - Symmetric 60-digit Safety Numbers & IndexedDB local private key vault
 *
 * Private keys NEVER leave the browser. The relay server sees ONLY public keys & ciphertext.
 */

const MASK64 = 0xffffffffffffffffn;
const rotl64 = (x, n) => ((x << BigInt(n)) | (x >> BigInt(64 - n))) & MASK64;
const rotr64 = (x, n) => ((x >> BigInt(n)) | (x << BigInt(64 - n))) & MASK64;

export function u8ToB64(bytes) {
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

export function b64ToU8(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function u8ToHex(bytes) {
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

export function concatU8(...parts) {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

function loadLe64(bytes, off) {
  let v = 0n;
  for (let i = 0; i < 8; i++) v |= BigInt(bytes[off + i]) << BigInt(8 * i);
  return v;
}

function storeLe64(out, off, v) {
  for (let i = 0; i < 8; i++) out[off + i] = Number((v >> BigInt(8 * i)) & 0xffn);
}

// ---------------------------------------------------------------------------
// 1. Exact NIST SP 800-232 Ascon-AEAD128
// ---------------------------------------------------------------------------

const ASCON_AEAD128_IV = 0x00001000808c0001n;
const ASCON_RC12 = [0xf0n, 0xe1n, 0xd2n, 0xc3n, 0xb4n, 0xa5n, 0x96n, 0x87n, 0x78n, 0x69n, 0x5an, 0x4bn];
const ASCON_RC8 = [0xb4n, 0xa5n, 0x96n, 0x87n, 0x78n, 0x69n, 0x5an, 0x4bn];

function asconRound(s, rc) {
  s[2] ^= rc;
  s[0] ^= s[4];
  s[4] ^= s[3];
  s[2] ^= s[1];

  const t0 = (~s[0] & MASK64) & s[1];
  const t1 = (~s[1] & MASK64) & s[2];
  const t2 = (~s[2] & MASK64) & s[3];
  const t3 = (~s[3] & MASK64) & s[4];
  const t4 = (~s[4] & MASK64) & s[0];

  s[0] ^= t1; s[1] ^= t2; s[2] ^= t3; s[3] ^= t4; s[4] ^= t0;

  s[1] ^= s[0];
  s[0] ^= s[4];
  s[3] ^= s[2];
  s[2] = ~s[2] & MASK64;

  s[0] = (s[0] ^ rotr64(s[0], 19) ^ rotr64(s[0], 28)) & MASK64;
  s[1] = (s[1] ^ rotr64(s[1], 61) ^ rotr64(s[1], 39)) & MASK64;
  s[2] = (s[2] ^ rotr64(s[2], 1) ^ rotr64(s[2], 6)) & MASK64;
  s[3] = (s[3] ^ rotr64(s[3], 10) ^ rotr64(s[3], 17)) & MASK64;
  s[4] = (s[4] ^ rotr64(s[4], 7) ^ rotr64(s[4], 41)) & MASK64;
}

function asconP12(s) { for (const rc of ASCON_RC12) asconRound(s, rc); }
function asconP8(s) { for (const rc of ASCON_RC8) asconRound(s, rc); }

function asconInit(key16, nonce16, ad) {
  const k0 = loadLe64(key16, 0), k1 = loadLe64(key16, 8);
  const n0 = loadLe64(nonce16, 0), n1 = loadLe64(nonce16, 8);
  const s = [ASCON_AEAD128_IV, k0, k1, n0, n1];
  asconP12(s);
  s[3] ^= k0; s[4] ^= k1;

  if (ad.length > 0) {
    let pos = 0;
    while (pos + 16 <= ad.length) {
      s[0] ^= loadLe64(ad, pos);
      s[1] ^= loadLe64(ad, pos + 8);
      asconP8(s);
      pos += 16;
    }
    const rem = ad.subarray(pos);
    const blk = new Uint8Array(16);
    blk.set(rem);
    blk[rem.length] = 0x01;
    s[0] ^= loadLe64(blk, 0);
    s[1] ^= loadLe64(blk, 8);
    asconP8(s);
  }
  s[4] ^= (1n << 63n);
  return { s, k0, k1 };
}

export function asconEncrypt(key16, nonce16, ad, pt) {
  const { s, k0, k1 } = asconInit(key16, nonce16, ad);
  const ct = new Uint8Array(pt.length);
  let pos = 0;
  while (pos + 16 <= pt.length) {
    s[0] ^= loadLe64(pt, pos);
    s[1] ^= loadLe64(pt, pos + 8);
    storeLe64(ct, pos, s[0]);
    storeLe64(ct, pos + 8, s[1]);
    asconP8(s);
    pos += 16;
  }
  const rem = pt.subarray(pos);
  const blk = new Uint8Array(16);
  blk.set(rem);
  blk[rem.length] = 0x01;
  s[0] ^= loadLe64(blk, 0);
  s[1] ^= loadLe64(blk, 8);
  const outBlk = new Uint8Array(16);
  storeLe64(outBlk, 0, s[0]);
  storeLe64(outBlk, 8, s[1]);
  ct.set(outBlk.subarray(0, rem.length), pos);

  s[2] ^= k0; s[3] ^= k1;
  asconP12(s);
  const tag = new Uint8Array(16);
  storeLe64(tag, 0, s[3] ^ k0);
  storeLe64(tag, 8, s[4] ^ k1);
  return { ct, tag };
}

export function asconDecrypt(key16, nonce16, ad, ct, tag16) {
  const { s, k0, k1 } = asconInit(key16, nonce16, ad);
  const pt = new Uint8Array(ct.length);
  let pos = 0;
  while (pos + 16 <= ct.length) {
    const c0 = loadLe64(ct, pos), c1 = loadLe64(ct, pos + 8);
    storeLe64(pt, pos, s[0] ^ c0);
    storeLe64(pt, pos + 8, s[1] ^ c1);
    s[0] = c0; s[1] = c1;
    asconP8(s);
    pos += 16;
  }
  const rem = ct.subarray(pos);
  const sBytes = new Uint8Array(16);
  storeLe64(sBytes, 0, s[0]);
  storeLe64(sBytes, 8, s[1]);
  for (let i = 0; i < rem.length; i++) {
    pt[pos + i] = sBytes[i] ^ rem[i];
    sBytes[i] = rem[i];
  }
  sBytes[rem.length] ^= 0x01;
  s[0] = loadLe64(sBytes, 0);
  s[1] = loadLe64(sBytes, 8);

  s[2] ^= k0; s[3] ^= k1;
  asconP12(s);
  const exp = new Uint8Array(16);
  storeLe64(exp, 0, s[3] ^ k0);
  storeLe64(exp, 8, s[4] ^ k1);
  let diff = 0;
  for (let i = 0; i < 16; i++) diff |= exp[i] ^ tag16[i];
  if (diff !== 0) return null;
  return pt;
}

// ---------------------------------------------------------------------------
// 2. Exact Keccak-f[1600] (SHA3-256, SHA3-512, SHAKE128, SHAKE256)
// ---------------------------------------------------------------------------

const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const KECCAK_ROT = [
  0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];
const KECCAK_PI = [
  0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4,
];

function keccakF1600(st) {
  const C = new Array(5);
  const D = new Array(5);
  const B = new Array(25);
  for (let r = 0; r < 24; r++) {
    for (let x = 0; x < 5; x++) {
      C[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
    }
    for (let x = 0; x < 5; x++) {
      D[x] = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1);
    }
    for (let i = 0; i < 25; i++) st[i] = (st[i] ^ D[i % 5]) & MASK64;
    for (let i = 0; i < 25; i++) B[KECCAK_PI[i]] = rotl64(st[i], KECCAK_ROT[i]);
    for (let y = 0; y < 25; y += 5) {
      for (let x = 0; x < 5; x++) {
        st[y + x] = (B[y + x] ^ ((~B[y + ((x + 1) % 5)] & MASK64) & B[y + ((x + 2) % 5)])) & MASK64;
      }
    }
    st[0] = (st[0] ^ KECCAK_RC[r]) & MASK64;
  }
}

function keccakSponge(input, rate, domainSep, outLen) {
  const st = new Array(25).fill(0n);
  let pos = 0;
  while (pos + rate <= input.length) {
    for (let i = 0; i < rate; i += 8) st[i >> 3] ^= loadLe64(input, pos + i);
    keccakF1600(st);
    pos += rate;
  }
  const blk = new Uint8Array(rate);
  const rem = input.length - pos;
  blk.set(input.subarray(pos));
  blk[rem] ^= domainSep;
  blk[rate - 1] ^= 0x80;
  for (let i = 0; i < rate; i += 8) st[i >> 3] ^= loadLe64(blk, i);
  keccakF1600(st);

  const out = new Uint8Array(outLen);
  let outPos = 0;
  while (outPos < outLen) {
    const take = Math.min(rate, outLen - outPos);
    const laneBytes = new Uint8Array(rate);
    for (let i = 0; i < rate; i += 8) storeLe64(laneBytes, i, st[i >> 3]);
    out.set(laneBytes.subarray(0, take), outPos);
    outPos += take;
    if (outPos < outLen) keccakF1600(st);
  }
  return out;
}

const sha3_256 = (data) => keccakSponge(data, 136, 0x06, 32);
const sha3_512 = (data) => keccakSponge(data, 72, 0x06, 64);
const shake128 = (data, len) => keccakSponge(data, 168, 0x1f, len);
const shake256 = (data, len) => keccakSponge(data, 136, 0x1f, len);

// ---------------------------------------------------------------------------
// 3. Exact NIST FIPS 203 ML-KEM-768 (n=256, k=3, q=3329, du=10, dv=4)
// ---------------------------------------------------------------------------

const KEM_N = 256;
const KEM_K = 3;
const KEM_Q = 3329;

const FIPS_ZETAS = (() => {
  const z = new Uint16Array(128);
  const powMod = (base, exp) => {
    let r = 1, b = base % KEM_Q, e = exp;
    while (e > 0) {
      if (e & 1) r = (r * b) % KEM_Q;
      b = (b * b) % KEM_Q;
      e >>= 1;
    }
    return r;
  };
  for (let i = 0; i < 128; i++) {
    let rev = 0;
    for (let b = 0; b < 7; b++) rev = (rev << 1) | ((i >> b) & 1);
    z[i] = powMod(17, rev);
  }
  return z;
})();

function polyAdd(a, b) {
  const c = new Uint16Array(KEM_N);
  for (let i = 0; i < KEM_N; i++) {
    const s = a[i] + b[i];
    c[i] = s >= KEM_Q ? s - KEM_Q : s;
  }
  return c;
}

function polySub(a, b) {
  const c = new Uint16Array(KEM_N);
  for (let i = 0; i < KEM_N; i++) {
    c[i] = a[i] >= b[i] ? a[i] - b[i] : a[i] + KEM_Q - b[i];
  }
  return c;
}

function nttForward(inp) {
  const f = new Uint16Array(inp);
  let i = 1;
  for (let len = 128; len >= 2; len >>= 1) {
    for (let start = 0; start < 256; start += 2 * len) {
      const zeta = FIPS_ZETAS[i++];
      for (let j = start; j < start + len; j++) {
        const t = (zeta * f[j + len]) % KEM_Q;
        const u = f[j];
        f[j + len] = (u + KEM_Q - t) % KEM_Q;
        f[j] = (u + t) % KEM_Q;
      }
    }
  }
  return f;
}

function nttInverse(inp) {
  const f = new Uint16Array(inp);
  let i = 127;
  for (let len = 2; len <= 128; len <<= 1) {
    for (let start = 0; start < 256; start += 2 * len) {
      const zeta = FIPS_ZETAS[i];
      if (i > 0) i--;
      for (let j = start; j < start + len; j++) {
        const t = f[j], v = f[j + len];
        f[j] = (t + v) % KEM_Q;
        f[j + len] = (zeta * ((v + KEM_Q - t) % KEM_Q)) % KEM_Q;
      }
    }
  }
  for (let j = 0; j < KEM_N; j++) f[j] = (f[j] * 3303) % KEM_Q;
  return f;
}

function nttMul(a, b) {
  const c = new Uint16Array(KEM_N);
  for (let i = 0; i < 128; i++) {
    const z = FIPS_ZETAS[64 + (i >> 1)];
    const gamma = (i & 1) === 0 ? z : KEM_Q - z;
    const a0 = a[2 * i], a1 = a[2 * i + 1], b0 = b[2 * i], b1 = b[2 * i + 1];
    c[2 * i] = (a0 * b0 + ((a1 * b1) % KEM_Q) * gamma) % KEM_Q;
    c[2 * i + 1] = (a0 * b1 + a1 * b0) % KEM_Q;
  }
  return c;
}

function sampleNttMatrixA(rho) {
  const A = [];
  for (let i = 0; i < KEM_K; i++) {
    const row = [];
    for (let j = 0; j < KEM_K; j++) {
      const seed = new Uint8Array(34);
      seed.set(rho, 0);
      seed[32] = j;
      seed[33] = i;
      const stream = shake128(seed, 840);
      const poly = new Uint16Array(KEM_N);
      let idx = 0, pos = 0;
      while (idx < KEM_N && pos + 3 <= stream.length) {
        const d1 = stream[pos] | ((stream[pos + 1] & 0x0f) << 8);
        const d2 = (stream[pos + 1] >> 4) | (stream[pos + 2] << 4);
        pos += 3;
        if (d1 < KEM_Q) poly[idx++] = d1;
        if (idx < KEM_N && d2 < KEM_Q) poly[idx++] = d2;
      }
      row.push(poly);
    }
    A.push(row);
  }
  return A;
}

function sampleCbd2(seed, nonce) {
  const inp = new Uint8Array(33);
  inp.set(seed, 0);
  inp[32] = nonce;
  const bytes = shake256(inp, 128);
  const p = new Uint16Array(KEM_N);
  for (let i = 0; i < 128; i++) {
    const b = bytes[i];
    const a0 = (b & 1) + ((b >> 1) & 1);
    const b0 = ((b >> 2) & 1) + ((b >> 3) & 1);
    p[2 * i] = (a0 - b0 + KEM_Q) % KEM_Q;
    const a1 = ((b >> 4) & 1) + ((b >> 5) & 1);
    const b1 = ((b >> 6) & 1) + ((b >> 7) & 1);
    p[2 * i + 1] = (a1 - b1 + KEM_Q) % KEM_Q;
  }
  return p;
}

const compress = (x, d) => Math.floor((((x << d) + 1664) / KEM_Q)) & ((1 << d) - 1);
const decompress = (y, d) => (y * KEM_Q + (1 << (d - 1))) >> d;

function encodePoly12(p) {
  const out = new Uint8Array(384);
  for (let i = 0; i < 128; i++) {
    const a = p[2 * i], b = p[2 * i + 1];
    out[3 * i] = a & 0xff;
    out[3 * i + 1] = (a >> 8) | ((b & 0x0f) << 4);
    out[3 * i + 2] = b >> 4;
  }
  return out;
}

function decodePoly12(raw) {
  const out = new Uint16Array(KEM_N);
  for (let i = 0; i < 128; i++) {
    const a = raw[3 * i] | ((raw[3 * i + 1] & 0x0f) << 8);
    const b = (raw[3 * i + 1] >> 4) | (raw[3 * i + 2] << 4);
    if (a >= KEM_Q || b >= KEM_Q) throw new Error('FIPS 203 ek modulus check failed');
    out[2 * i] = a;
    out[2 * i + 1] = b;
  }
  return out;
}

function encodeU10(u) {
  const out = new Uint8Array(960);
  let pos = 0;
  for (const poly of u) {
    for (let i = 0; i < KEM_N; i += 4) {
      const c0 = BigInt(compress(poly[i], 10));
      const c1 = BigInt(compress(poly[i + 1], 10));
      const c2 = BigInt(compress(poly[i + 2], 10));
      const c3 = BigInt(compress(poly[i + 3], 10));
      const bits = c0 | (c1 << 10n) | (c2 << 20n) | (c3 << 30n);
      for (let k = 0; k < 5; k++) out[pos + k] = Number((bits >> BigInt(8 * k)) & 0xffn);
      pos += 5;
    }
  }
  return out;
}

function decodeU10(raw) {
  const out = [];
  let pos = 0;
  for (let k = 0; k < KEM_K; k++) {
    const poly = new Uint16Array(KEM_N);
    for (let i = 0; i < KEM_N; i += 4) {
      let bits = 0n;
      for (let b = 0; b < 5; b++) bits |= BigInt(raw[pos + b]) << BigInt(8 * b);
      pos += 5;
      poly[i] = decompress(Number(bits & 0x3ffn), 10);
      poly[i + 1] = decompress(Number((bits >> 10n) & 0x3ffn), 10);
      poly[i + 2] = decompress(Number((bits >> 20n) & 0x3ffn), 10);
      poly[i + 3] = decompress(Number((bits >> 30n) & 0x3ffn), 10);
    }
    out.push(poly);
  }
  return out;
}

function encodeV4(v) {
  const out = new Uint8Array(128);
  for (let i = 0; i < 128; i++) {
    out[i] = compress(v[2 * i], 4) | (compress(v[2 * i + 1], 4) << 4);
  }
  return out;
}

function decodeV4(raw) {
  const out = new Uint16Array(KEM_N);
  for (let i = 0; i < 128; i++) {
    out[2 * i] = decompress(raw[i] & 0x0f, 4);
    out[2 * i + 1] = decompress(raw[i] >> 4, 4);
  }
  return out;
}

function kpkeEncrypt(rho, tHat, msg, coins) {
  const aHat = sampleNttMatrixA(rho);
  const rHat = [0, 1, 2].map(i => nttForward(sampleCbd2(coins, i)));
  const e1 = [0, 1, 2].map(i => sampleCbd2(coins, KEM_K + i));
  const e2 = sampleCbd2(coins, 2 * KEM_K);

  const u = [];
  for (let i = 0; i < KEM_K; i++) {
    let acc = new Uint16Array(KEM_N);
    for (let j = 0; j < KEM_K; j++) acc = polyAdd(acc, nttMul(aHat[j][i], rHat[j]));
    u.push(polyAdd(nttInverse(acc), e1[i]));
  }
  let accV = new Uint16Array(KEM_N);
  for (let i = 0; i < KEM_K; i++) accV = polyAdd(accV, nttMul(tHat[i], rHat[i]));
  const v = polyAdd(nttInverse(accV), e2);
  const halfQ = decompress(1, 1);
  for (let i = 0; i < KEM_N; i++) {
    if ((msg[i >> 3] >> (i & 7)) & 1) {
      const s = v[i] + halfQ;
      v[i] = s >= KEM_Q ? s - KEM_Q : s;
    }
  }
  return concatU8(encodeU10(u), encodeV4(v));
}

export function mlKem768KeygenDerand(d, z) {
  const g = sha3_512(concatU8(d, new Uint8Array([KEM_K])));
  const rho = g.subarray(0, 32), sigma = g.subarray(32, 64);
  const aHat = sampleNttMatrixA(rho);
  const sHat = [0, 1, 2].map(i => nttForward(sampleCbd2(sigma, i)));
  const eHat = [0, 1, 2].map(i => nttForward(sampleCbd2(sigma, KEM_K + i)));
  const tHat = [];
  for (let i = 0; i < KEM_K; i++) {
    let acc = eHat[i];
    for (let j = 0; j < KEM_K; j++) acc = polyAdd(acc, nttMul(aHat[i][j], sHat[j]));
    tHat.push(acc);
  }
  const ek = new Uint8Array(1184);
  for (let i = 0; i < KEM_K; i++) ek.set(encodePoly12(tHat[i]), i * 384);
  ek.set(rho, 1152);
  return { ek, dkSeed: { d: new Uint8Array(d), z: new Uint8Array(z) } };
}

export function mlKem768Keygen() {
  const d = crypto.getRandomValues(new Uint8Array(32));
  const z = crypto.getRandomValues(new Uint8Array(32));
  return mlKem768KeygenDerand(d, z);
}

export function mlKem768Encaps(ek) {
  if (ek.length !== 1184) throw new Error('invalid ML-KEM-768 ek length');
  const m = crypto.getRandomValues(new Uint8Array(32));
  const tHat = [0, 1, 2].map(i => decodePoly12(ek.subarray(i * 384, (i + 1) * 384)));
  const rho = ek.subarray(1152, 1184);
  const ekHash = sha3_256(ek);
  const g = sha3_512(concatU8(m, ekHash));
  const shared = g.subarray(0, 32), coins = g.subarray(32, 64);
  const ct = kpkeEncrypt(rho, tHat, m, coins);
  return { ct, shared: new Uint8Array(shared) };
}

export function mlKem768Decaps(dkSeed, ct) {
  if (ct.length !== 1088) throw new Error('invalid ML-KEM-768 ct length');
  const g0 = sha3_512(concatU8(dkSeed.d, new Uint8Array([KEM_K])));
  const rho = g0.subarray(0, 32), sigma = g0.subarray(32, 64);
  const aHat = sampleNttMatrixA(rho);
  const sHat = [0, 1, 2].map(i => nttForward(sampleCbd2(sigma, i)));
  const eHat = [0, 1, 2].map(i => nttForward(sampleCbd2(sigma, KEM_K + i)));
  const tHat = [];
  for (let i = 0; i < KEM_K; i++) {
    let acc = eHat[i];
    for (let j = 0; j < KEM_K; j++) acc = polyAdd(acc, nttMul(aHat[i][j], sHat[j]));
    tHat.push(acc);
  }
  const ek = new Uint8Array(1184);
  for (let i = 0; i < KEM_K; i++) ek.set(encodePoly12(tHat[i]), i * 384);
  ek.set(rho, 1152);
  const ekHash = sha3_256(ek);

  const u = decodeU10(ct.subarray(0, 960));
  const v = decodeV4(ct.subarray(960, 1088));
  let suHat = new Uint16Array(KEM_N);
  for (let i = 0; i < KEM_K; i++) suHat = polyAdd(suHat, nttMul(sHat[i], nttForward(u[i])));
  const w = polySub(v, nttInverse(suHat));
  const mPrime = new Uint8Array(32);
  for (let i = 0; i < KEM_N; i++) {
    if (compress(w[i], 1) === 1) mPrime[i >> 3] |= (1 << (i & 7));
  }
  const gPrime = sha3_512(concatU8(mPrime, ekHash));
  const kPrime = gPrime.subarray(0, 32), coinsPrime = gPrime.subarray(32, 64);
  const ctPrime = kpkeEncrypt(rho, tHat, mPrime, coinsPrime);
  const kBar = shake256(concatU8(dkSeed.z, ct), 32);

  let diff = 0;
  for (let i = 0; i < 1088; i++) diff |= ct[i] ^ ctPrime[i];
  const mask = diff === 0 ? 0xff : 0x00;
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = (kPrime[i] & mask) | (kBar[i] & (~mask & 0xff));
  return out;
}

// ---------------------------------------------------------------------------
// 4. WebCrypto ECDSA P-256 Identity, SHA-256 PoW, Safety Numbers & E2EE Packing
// ---------------------------------------------------------------------------

export async function sha256U8(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}

export async function solveSha256Pow(challenge, bits) {
  if (!bits || bits <= 0) return 0;
  const enc = new TextEncoder();
  for (let nonce = 0; nonce < 5_000_000; nonce++) {
    const d = await sha256U8(enc.encode(`${challenge}:${nonce}`));
    let zeros = 0;
    for (const b of d) {
      if (b === 0) zeros += 8;
      else { zeros += Math.clz32(b) - 24; break; }
    }
    if (zeros >= bits) return nonce;
  }
  throw new Error('PoW search limit reached');
}

export async function generateBrowserIdentity(displayName, deviceLabel) {
  const t0 = performance.now();
  const kp = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const rawPub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  const jwkPriv = await crypto.subtle.exportKey('jwk', kp.privateKey);
  const { ek, dkSeed } = mlKem768Keygen();

  const mbBytes = await sha256U8(concatU8(new TextEncoder().encode('SMESH-SAAS-MBOX-V1\0'), rawPub));
  const mailbox_id = u8ToHex(mbBytes);
  const issued_ms = Date.now();
  const kem_ek_b64 = u8ToB64(ek);
  const signing_pk_b64 = u8ToB64(rawPub);

  const transcript = `SMESH-SAAS-PREKEY-V1|${mailbox_id}|${kem_ek_b64}|${issued_ms}`;
  const sigBuf = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    kp.privateKey,
    new TextEncoder().encode(transcript)
  );
  const card = {
    mailbox_id,
    display_name: displayName,
    device_label: deviceLabel,
    signing_pk_b64,
    kem_ek_b64,
    issued_ms,
    signature_b64: u8ToB64(new Uint8Array(sigBuf)),
  };
  return {
    card,
    secret: {
      signing_jwk: jwkPriv,
      kem_d_b64: u8ToB64(dkSeed.d),
      kem_z_b64: u8ToB64(dkSeed.z),
    },
    keygen_ms: performance.now() - t0,
  };
}

export async function signWithIdentity(secret, messageStr) {
  const privKey = await crypto.subtle.importKey(
    'jwk',
    secret.signing_jwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privKey,
    new TextEncoder().encode(messageStr)
  );
  return u8ToB64(new Uint8Array(sig));
}

export async function verifyPreKeyCard(card) {
  const pkRaw = b64ToU8(card.signing_pk_b64);
  const ekRaw = b64ToU8(card.kem_ek_b64);
  if (pkRaw.length !== 65 || ekRaw.length !== 1184) return false;
  const mb = u8ToHex(await sha256U8(concatU8(new TextEncoder().encode('SMESH-SAAS-MBOX-V1\0'), pkRaw)));
  if (mb !== card.mailbox_id) return false;
  const pubKey = await crypto.subtle.importKey(
    'raw',
    pkRaw,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify']
  );
  const transcript = `SMESH-SAAS-PREKEY-V1|${card.mailbox_id}|${card.kem_ek_b64}|${card.issued_ms}`;
  return crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    pubKey,
    b64ToU8(card.signature_b64),
    new TextEncoder().encode(transcript)
  );
}

export async function computeSafetyNumber(cardA, cardB) {
  const aKey = `${cardA.mailbox_id}|${cardA.kem_ek_b64}`;
  const bKey = `${cardB.mailbox_id}|${cardB.kem_ek_b64}`;
  const [lo, hi] = aKey <= bKey ? [aKey, bKey] : [bKey, aKey];
  const d = shake256(new TextEncoder().encode(`SMESH-SAAS-SN-V1|${lo}|${hi}`), 32);
  const groups = [];
  for (let i = 0; i < 12; i++) {
    const val = ((d[i * 2] << 8) | d[i * 2 + 1] | (d[(i + 24) % 32] << 16)) % 100000;
    groups.push(String(val).padStart(5, '0'));
  }
  return groups.join(' ');
}

/**
 * Encrypt an arbitrary payload (text, WAV voice note, or file) purely in the sender's browser
 * using fresh NIST FIPS 203 ML-KEM-768 encapsulation + NIST SP 800-232 Ascon-AEAD128 + ECDSA sender auth.
 * Fixed-block padding hides message length from the blind relay.
 */
export async function sealBrowserEnvelope(myIdentity, peerCard, payloadObj) {
  const t0 = performance.now();
  const okPeer = await verifyPreKeyCard(peerCard);
  if (!okPeer) throw new Error('MITM ALERT: peer PreKeyCard signature invalid');

  const peerEk = b64ToU8(peerCard.kem_ek_b64);
  const { ct: kemCt, shared } = mlKem768Encaps(peerEk);
  const nonce = crypto.getRandomValues(new Uint8Array(16));
  const msgKey = sha3_256(concatU8(new TextEncoder().encode('SMESH-SAAS-KEY-V1\0'), shared, nonce)).subarray(0, 16);

  const rawPt = new TextEncoder().encode(JSON.stringify(payloadObj));
  const blockUnit = payloadObj.kind === 'text' ? 256 : 1024;
  const totalLen = Math.ceil((4 + rawPt.length) / blockUnit) * blockUnit;
  const padded = new Uint8Array(totalLen);
  new DataView(padded.buffer).setUint32(0, rawPt.length, true);
  padded.set(rawPt, 4);

  const ts = Date.now();
  const adStr = `SMESH-SAAS-ENV-V1|${myIdentity.card.mailbox_id}|${peerCard.mailbox_id}|${ts}`;
  const { ct, tag } = asconEncrypt(msgKey, nonce, new TextEncoder().encode(adStr), padded);

  const kem_ct_b64 = u8ToB64(kemCt);
  const nonce_b64 = u8ToB64(nonce);
  const ct_b64 = u8ToB64(ct);
  const tag_b64 = u8ToB64(tag);
  const sender_sig_b64 = await signWithIdentity(
    myIdentity.secret,
    `SMESH-SAAS-MSG-SIG-V1|${adStr}|${u8ToHex(sha3_256(kemCt))}|${u8ToHex(tag)}`
  );

  return {
    envelope: {
      v: 1,
      from_mailbox: myIdentity.card.mailbox_id,
      from_name: myIdentity.card.display_name,
      to_mailbox: peerCard.mailbox_id,
      timestamp_ms: ts,
      kem_ct_b64,
      nonce_b64,
      ct_b64,
      tag_b64,
      sender_sig_b64,
    },
    seal_ms: performance.now() - t0,
    padded_bytes: padded.length,
    tag_hex: u8ToHex(tag),
    ct_hex_preview: u8ToHex(ct.subarray(0, 24)),
  };
}

/**
 * Decrypt and authenticate an opaque envelope purely inside the recipient's browser.
 */
export async function openBrowserEnvelope(myIdentity, senderCard, env) {
  const t0 = performance.now();
  const kemCt = b64ToU8(env.kem_ct_b64);
  const nonce = b64ToU8(env.nonce_b64);
  const ct = b64ToU8(env.ct_b64);
  const tag = b64ToU8(env.tag_b64);

  const adStr = `SMESH-SAAS-ENV-V1|${env.from_mailbox}|${env.to_mailbox}|${env.timestamp_ms}`;

  // Verify sender ECDSA signature if sender card is in directory
  if (senderCard) {
    const pubKey = await crypto.subtle.importKey(
      'raw',
      b64ToU8(senderCard.signing_pk_b64),
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
    const sigMsg = `SMESH-SAAS-MSG-SIG-V1|${adStr}|${u8ToHex(sha3_256(kemCt))}|${u8ToHex(tag)}`;
    const valid = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      pubKey,
      b64ToU8(env.sender_sig_b64),
      new TextEncoder().encode(sigMsg)
    );
    if (!valid) throw new Error('FORGED SENDER SIGNATURE: envelope rejected');
  }

  const dkSeed = { d: b64ToU8(myIdentity.secret.kem_d_b64), z: b64ToU8(myIdentity.secret.kem_z_b64) };
  const shared = mlKem768Decaps(dkSeed, kemCt);
  const msgKey = sha3_256(concatU8(new TextEncoder().encode('SMESH-SAAS-KEY-V1\0'), shared, nonce)).subarray(0, 16);

  const padded = asconDecrypt(msgKey, nonce, new TextEncoder().encode(adStr), ct, tag);
  if (!padded) throw new Error('ASCON-AEAD128 AUTHENTICATION FAILED (tampered ciphertext)');

  const rawLen = new DataView(padded.buffer, padded.byteOffset, padded.byteLength).getUint32(0, true);
  const rawPt = padded.subarray(4, 4 + rawLen);
  const payload = JSON.parse(new TextDecoder().decode(rawPt));
  return {
    payload,
    open_ms: performance.now() - t0,
    padded_bytes: ct.length,
    tag_hex: u8ToHex(tag),
    ct_hex_preview: u8ToHex(ct.subarray(0, 24)),
  };
}

/**
 * Boot-time self-test verifying exact NIST SP 800-232 Ascon-AEAD128 official empty vector
 * and NIST FIPS 203 ML-KEM-768 keygen/encaps/decaps + Fujisaki-Okamoto implicit rejection.
 */
export function runBrowserCryptoSelfTest() {
  const t0 = performance.now();
  // 1. Official NIST SP 800-232 Count 1 test vector (key=00..0f, nonce=10..1f, ad="", pt="")
  const katKey = Uint8Array.from({ length: 16 }, (_, i) => i);
  const katNonce = Uint8Array.from({ length: 16 }, (_, i) => 0x10 + i);
  const empty = new Uint8Array(0);
  const { tag } = asconEncrypt(katKey, katNonce, empty, empty);
  const tagHex = u8ToHex(tag);
  const expectedNistTag = '4f9c278211bec9316bf68f46ee8b2ec6';
  if (tagHex !== expectedNistTag) {
    throw new Error(`Ascon KAT mismatch: got ${tagHex}, expected ${expectedNistTag}`);
  }
  // 2. Exact NIST FIPS 203 ML-KEM-768 roundtrip + FO implicit rejection
  const { ek, dkSeed } = mlKem768Keygen();
  const { ct, shared } = mlKem768Encaps(ek);
  const dec = mlKem768Decaps(dkSeed, ct);
  if (u8ToHex(shared) !== u8ToHex(dec)) throw new Error('ML-KEM-768 decaps mismatch');
  const badCt = new Uint8Array(ct);
  badCt[0] ^= 0x80;
  const rej = mlKem768Decaps(dkSeed, badCt);
  if (u8ToHex(rej) === u8ToHex(shared)) throw new Error('ML-KEM-768 FO implicit rejection failed');

  return {
    ok: true,
    ascon_nist_kat: tagHex,
    ml_kem_ek_bytes: ek.length,
    ml_kem_ct_bytes: ct.length,
    fo_implicit_rejection: true,
    self_test_ms: Number((performance.now() - t0).toFixed(1)),
  };
}

// ---------------------------------------------------------------------------
// 5. Persistent Encrypted IndexedDB Key Vault (WebAuthn Passkey PRF + PBKDF2)
// ---------------------------------------------------------------------------

const VAULT_DB_NAME = 'sovereign_pq_vault_v2';
const VAULT_STORE = 'encrypted_vault';
const VAULT_KEY_ID = 'primary_identity_vault';

function openVaultDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(VAULT_DB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(VAULT_STORE)) {
        db.createObjectStore(VAULT_STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function deriveVaultAesKey(secretMaterialBytes, saltBytes, isPassphrase) {
  if (isPassphrase) {
    const baseKey = await crypto.subtle.importKey('raw', secretMaterialBytes, 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: saltBytes, iterations: 310000, hash: 'SHA-256' },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }
  // WebAuthn Passkey PRF output -> HKDF-SHA256 -> AES-256-GCM
  const hkdfKey = await crypto.subtle.importKey('raw', secretMaterialBytes, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: saltBytes, info: new TextEncoder().encode('SMESH-PASSKEY-PRF-VAULT-V2') },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Attempt hardware Passkey (WebAuthn PRF extension) key derivation; falls back cleanly if unavailable.
 */
export async function derivePasskeyPrfMaterial(credentialIdB64 = null, displayName = 'Sovereign User') {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new Error('WebAuthn Passkeys not supported in this browser');
  }
  const prfSalt = new TextEncoder().encode('SOVEREIGN-PQ-VAULT-PRF-SALT-V2!!');
  if (!credentialIdB64) {
    const userId = crypto.getRandomValues(new Uint8Array(16));
    const cred = await navigator.credentials.create({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rp: { name: 'Sovereign Zero-Trust Messenger', id: location.hostname || 'localhost' },
        user: { id: userId, name: displayName, displayName },
        pubKeyCredParams: [{ alg: -7, type: 'public-key' }, { alg: -257, type: 'public-key' }],
        authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
        extensions: { prf: { eval: { first: prfSalt } } },
      },
    });
    const ext = cred.getClientExtensionResults?.();
    const prfBytes = ext?.prf?.results?.first;
    if (!prfBytes) throw new Error('Authenticator did not return PRF output — use Passphrase Vault fallback');
    return {
      credentialIdB64: u8ToB64(new Uint8Array(cred.rawId)),
      material: new Uint8Array(prfBytes),
    };
  }
  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      rpId: location.hostname || 'localhost',
      allowCredentials: [{ type: 'public-key', id: b64ToU8(credentialIdB64) }],
      userVerification: 'required',
      extensions: { prf: { eval: { first: prfSalt } } },
    },
  });
  const ext = assertion.getClientExtensionResults?.();
  const prfBytes = ext?.prf?.results?.first;
  if (!prfBytes) throw new Error('Passkey PRF assertion missing output');
  return { credentialIdB64, material: new Uint8Array(prfBytes) };
}

export async function saveEncryptedIndexedDbVault(payloadObj, { passphrase = null, passkeyMaterial = null, credentialIdB64 = null }) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const isPass = !!passphrase && !passkeyMaterial;
  const rawMat = isPass ? new TextEncoder().encode(passphrase) : passkeyMaterial;
  const aesKey = await deriveVaultAesKey(rawMat, salt, isPass);
  const pt = new TextEncoder().encode(JSON.stringify(payloadObj));
  const ctBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, pt);
  const record = {
    v: 2,
    mode: isPass ? 'pbkdf2-aes256gcm' : 'webauthn-prf-aes256gcm',
    credentialIdB64: credentialIdB64 || null,
    salt_b64: u8ToB64(salt),
    iv_b64: u8ToB64(iv),
    ct_b64: u8ToB64(new Uint8Array(ctBuf)),
    saved_ms: Date.now(),
  };
  const db = await openVaultDb();
  await new Promise((resolve, reject) => {
    const tx = db.transaction(VAULT_STORE, 'readwrite');
    tx.objectStore(VAULT_STORE).put(record, VAULT_KEY_ID);
    tx.oncomplete = resolve;
    tx.onerror = () => reject(tx.error);
  });
  return { mode: record.mode, saved_ms: record.saved_ms, bytes: ctBuf.byteLength };
}

export async function inspectIndexedDbVaultMeta() {
  const db = await openVaultDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(VAULT_STORE, 'readonly');
    const req = tx.objectStore(VAULT_STORE).get(VAULT_KEY_ID);
    req.onsuccess = () => {
      const r = req.result;
      if (!r) return resolve(null);
      resolve({ mode: r.mode, credentialIdB64: r.credentialIdB64, saved_ms: r.saved_ms });
    };
    req.onerror = () => reject(req.error);
  });
}

export async function unlockEncryptedIndexedDbVault({ passphrase = null, passkeyMaterial = null }) {
  const db = await openVaultDb();
  const record = await new Promise((resolve, reject) => {
    const tx = db.transaction(VAULT_STORE, 'readonly');
    const req = tx.objectStore(VAULT_STORE).get(VAULT_KEY_ID);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
  if (!record) throw new Error('No persisted IndexedDB vault found');
  const isPass = record.mode === 'pbkdf2-aes256gcm';
  const rawMat = isPass ? new TextEncoder().encode(passphrase || '') : passkeyMaterial;
  const aesKey = await deriveVaultAesKey(rawMat, b64ToU8(record.salt_b64), isPass);
  const ptBuf = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: b64ToU8(record.iv_b64) },
    aesKey,
    b64ToU8(record.ct_b64)
  );
  return JSON.parse(new TextDecoder().decode(new Uint8Array(ptBuf)));
}

export async function wipeEncryptedIndexedDbVault() {
  const db = await openVaultDb();
  await new Promise((resolve, reject) => {
    const tx = db.transaction(VAULT_STORE, 'readwrite');
    tx.objectStore(VAULT_STORE).delete(VAULT_KEY_ID);
    tx.oncomplete = resolve;
    tx.onerror = () => reject(tx.error);
  });
}

// ---------------------------------------------------------------------------
// 6. E2EE WebRTC SFrame Media Key Derivation (from ML-KEM-768 Shared Secret)
// ---------------------------------------------------------------------------

export async function deriveWebRtcSFrameKey(peerCard) {
  const peerEk = b64ToU8(peerCard.kem_ek_b64);
  const { ct: kemCt, shared } = mlKem768Encaps(peerEk);
  const sframeKeyBytes = sha3_256(concatU8(new TextEncoder().encode('SMESH-WEBRTC-SFRAME-V1\0'), shared)).subarray(0, 16);
  const aesKey = await crypto.subtle.importKey('raw', sframeKeyBytes, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  return {
    kem_ct_b64: u8ToB64(kemCt),
    sframe_key_b64: u8ToB64(sframeKeyBytes),
    aesKey,
    fingerprint: u8ToHex(sha3_256(sframeKeyBytes)).slice(0, 16),
  };
}

export async function importWebRtcSFrameKey(sframeKeyB64) {
  const raw = b64ToU8(sframeKeyB64);
  const aesKey = await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  return { aesKey, fingerprint: u8ToHex(sha3_256(raw)).slice(0, 16) };
}

/**
 * Encrypt/decrypt encoded WebRTC RTP frames (SFrame-style AES-128-GCM) inside Insertable Streams.
 */
export function attachSFrameTransform(encodedStreams, aesKey, isSender) {
  const { readable, writable } = encodedStreams;
  let frameCounter = 0;
  const transform = new TransformStream({
    async transform(encodedFrame, controller) {
      try {
        const data = new Uint8Array(encodedFrame.data);
        if (isSender) {
          const iv = new Uint8Array(12);
          new DataView(iv.buffer).setUint32(8, ++frameCounter, false);
          const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, data));
          const framed = new Uint8Array(12 + ct.length);
          framed.set(iv, 0);
          framed.set(ct, 12);
          encodedFrame.data = framed.buffer;
        } else if (data.length > 28) {
          const iv = data.subarray(0, 12);
          const ct = data.subarray(12);
          const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, ct);
          encodedFrame.data = pt;
        }
        controller.enqueue(encodedFrame);
      } catch {
        // Fail closed: drop unauthenticated media frame
      }
    },
  });
  readable.pipeThrough(transform).pipeTo(writable).catch(() => {});
}
