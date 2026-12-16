/* =====================================================================
 *  ecc.js — Elliptic Curve Cryptography murni JavaScript (BigInt)
 *  MeowBid ECC · Final Project Kriptografi
 *
 *  Isi:
 *   1. Aritmetika modular        : mod, modInv
 *   2. Kurva eliptik GF(p)       : y^2 = x^3 + ax + b (mod p)
 *   3. Operasi titik             : add, double, negate, scalarMult (kP)
 *   4. Kurva                     : TOY11 & TOY5 (contoh slide), secp256k1
 *   5. SHA-256 (sinkron)
 *   6. Keygen, ECDH, ECDSA
 *   7. Kunci sesi + AES-GCM      (AES dari WebCrypto — boleh pakai library)
 *
 *  Titik di infinity (O) direpresentasikan sebagai null.
 *  Jalan di browser (window.ECC) dan Node 18+ (require('./ecc.js')).
 * ===================================================================== */
(function (root) {
  "use strict";

  /* ---------- 1. ARITMETIKA MODULAR ---------- */

  const mod = (a, m) => ((a % m) + m) % m;

  /** Invers modular via Extended Euclidean Algorithm. */
  function modInv(a, m) {
    let [r0, r1] = [mod(a, m), m];
    let [s0, s1] = [1n, 0n];
    while (r1 !== 0n) {
      const q = r0 / r1;
      [r0, r1] = [r1, r0 - q * r1];
      [s0, s1] = [s1, s0 - q * s1];
    }
    if (r0 !== 1n) throw new Error("Tidak punya invers modulo " + m);
    return mod(s0, m);
  }

  /* ---------- 2. KURVA ---------- */

  /**
   * Definisi kurva y^2 = x^3 + ax + b (mod p)
   *  G : titik basis (base point, di slide disebut B)
   *  n : orde titik basis (nG = O)
   */
  function makeCurve({ name, p, a, b, Gx, Gy, n }) {
    if (mod(4n * a ** 3n + 27n * b ** 2n, p) === 0n)
      throw new Error("Kurva singular: 4a^3 + 27b^2 = 0 (mod p)");
    const c = { name, p, a, b, n, G: { x: Gx, y: Gy } };
    c.bits = p.toString(2).length;
    return c;
  }

  const CURVES = {
    // Contoh slide ECC Part 2 hal. 23–31: y^2 = x^3 + x + 6 mod 11, grup 13 elemen
    TOY11: makeCurve({ name: "TOY11", p: 11n, a: 1n, b: 6n, Gx: 2n, Gy: 7n, n: 13n }),
    // Contoh slide ECDH hal. 39: y^2 = x^3 + 2x + 1 mod 5, basis B(0,1)
    TOY5: makeCurve({ name: "TOY5", p: 5n, a: 2n, b: 1n, Gx: 0n, Gy: 1n, n: 7n }),
    // Kurva standar (SEC 2) — dipakai Bitcoin, keamanan ±128-bit
    secp256k1: makeCurve({
      name: "secp256k1",
      p: 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn,
      a: 0n,
      b: 7n,
      Gx: 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
      Gy: 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n,
      n: 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n,
    }),
  };

  /* ---------- 3. OPERASI TITIK ---------- */

  const isInf = (P) => P === null;
  const eq = (P, Q) => (isInf(P) || isInf(Q) ? P === Q : P.x === Q.x && P.y === Q.y);

  /** Cek apakah P terletak di kurva. */
  function isOnCurve(c, P) {
    if (isInf(P)) return true;
    return mod(P.y * P.y - (P.x ** 3n + c.a * P.x + c.b), c.p) === 0n;
  }

  /** -P = (x, -y mod p) */
  const negate = (c, P) => (isInf(P) ? null : { x: P.x, y: mod(-P.y, c.p) });

  /**
   * Penggandaan titik: 2P
   *  m  = (3xp^2 + a) / (2yp) mod p
   *  xr = m^2 - 2xp mod p
   *  yr = m(xp - xr) - yp mod p
   *  Jika yp = 0 maka 2P = O
   */
  function pointDouble(c, P) {
    if (isInf(P) || P.y === 0n) return null;
    const m = mod((3n * P.x * P.x + c.a) * modInv(2n * P.y, c.p), c.p);
    const xr = mod(m * m - 2n * P.x, c.p);
    const yr = mod(m * (P.x - xr) - P.y, c.p);
    return { x: xr, y: yr };
  }

  /**
   * Penjumlahan titik: P + Q
   *  m  = (yp - yq) / (xp - xq) mod p
   *  xr = m^2 - xp - xq mod p
   *  yr = m(xp - xr) - yp mod p
   */
  function pointAdd(c, P, Q) {
    if (isInf(P)) return Q;
    if (isInf(Q)) return P;
    if (P.x === Q.x) {
      if (mod(P.y + Q.y, c.p) === 0n) return null; // P + (-P) = O
      return pointDouble(c, P);                      // P + P = 2P
    }
    const m = mod((P.y - Q.y) * modInv(P.x - Q.x, c.p), c.p);
    const xr = mod(m * m - P.x - Q.x, c.p);
    const yr = mod(m * (P.x - xr) - P.y, c.p);
    return { x: xr, y: yr };
  }

  /**
   * Perkalian titik kP dengan double-and-add (scan bit kiri ke kanan).
   * Contoh slide: 23P = 2(2(2(2P) + P) + P) + P
   * Jika trace diisi array, tiap langkah dicatat (untuk Lab ECC).
   */
  function scalarMult(c, k, P, trace) {
    k = mod(k, c.n);
    if (k === 0n || isInf(P)) return null;
    let R = null;
    for (const bit of k.toString(2)) {
      if (R !== null) {                 // 2·O = O, jadi double di bit pertama dilewati
        R = pointDouble(c, R);
        if (trace) trace.push({ op: "double", bit, R });
      }
      if (bit === "1") {
        R = pointAdd(c, R, P);
        if (trace) trace.push({ op: "add", bit, R });
      }
    }
    return R;
  }

  /**
   * ECDLP brute force: cari d dengan d·P = Q lewat P, 2P, 3P, ... (maks maxSteps).
   * Butuh hingga 2^b penjumlahan titik untuk kunci b-bit.
   */
  function bruteForceDL(c, P, Q, maxSteps) {
    let R = P;
    for (let d = 1n; d <= maxSteps; d++) {
      if (eq(R, Q)) return d;
      R = pointAdd(c, R, P);
    }
    return null;
  }

  /**
   * ECDLP Baby-step Giant-step (Shanks): d = i·m + j, m = ceil(sqrt(N)), d < N.
   * Baby step : simpan j·P untuk j = 0..m-1
   * Giant step: Q - i·(mP) untuk i = 0..m, cari yang ada di tabel
   * Butuh ±2·sqrt(N) operasi titik (jauh lebih cepat dari brute force, tapi makan memori).
   */
  function bsgsDL(c, P, Q, N) {
    let m = BigInt(Math.ceil(Math.sqrt(Number(N))));
    while (m * m < N) m++;
    const key = (R) => (isInf(R) ? "O" : R.x.toString(16) + "," + R.y.toString(16));
    const table = new Map();
    let R = null;
    for (let j = 0n; j < m; j++) {
      if (!table.has(key(R))) table.set(key(R), j);
      R = pointAdd(c, R, P);
    }
    const step = negate(c, R);          // R sekarang = m·P, step = -mP
    let T = Q;
    for (let i = 0n; i <= m; i++) {
      const j = table.get(key(T));
      if (j !== undefined) return i * m + j;
      T = pointAdd(c, T, step);
    }
    return null;
  }

  /** Daftar semua titik kurva (hanya untuk kurva kecil — Lab ECC). */
  function listPoints(c) {
    if (c.p > 5000n) throw new Error("Kurva terlalu besar untuk didaftar");
    const pts = [];
    for (let x = 0n; x < c.p; x++)
      for (let y = 0n; y < c.p; y++)
        if (isOnCurve(c, { x, y })) pts.push({ x, y });
    return pts;
  }

  /* ---------- 4. KONVERSI ---------- */

  const hex = (x, bytes) => x.toString(16).padStart(bytes * 2, "0");
  const byteLen = (c) => Math.ceil(c.bits / 8);
  const bytesToBig = (u8) => u8.reduce((a, b) => (a << 8n) | BigInt(b), 0n);
  function bigToBytes(x, len) {
    const out = new Uint8Array(len);
    for (let i = len - 1; i >= 0; i--) { out[i] = Number(x & 0xffn); x >>= 8n; }
    return out;
  }

  /** Titik → string hex tak-terkompresi "04 || x || y" (format SEC1) */
  const pointToHex = (c, P) => "04" + hex(P.x, byteLen(c)) + hex(P.y, byteLen(c));
  function hexToPoint(c, h) {
    const L = byteLen(c) * 2;
    if (h.length !== 2 + 2 * L || !h.startsWith("04")) throw new Error("Format titik salah");
    const P = { x: BigInt("0x" + h.slice(2, 2 + L)), y: BigInt("0x" + h.slice(2 + L)) };
    if (!isOnCurve(c, P)) throw new Error("Titik tidak ada di kurva"); // cegah invalid-curve attack
    return P;
  }

  /* ---------- 5. SHA-256 (sinkron, FIPS 180-4) ---------- */

  const K256 = new Uint32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);

  /** SHA-256 dari string atau Uint8Array → Uint8Array(32) */
  function sha256(data) {
    const msg = typeof data === "string" ? new TextEncoder().encode(data) : data;
    const len = msg.length, total = ((len + 9 + 63) >> 6) << 6;
    const buf = new Uint8Array(total);
    buf.set(msg); buf[len] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(total - 8, Math.floor(len / 0x20000000));
    dv.setUint32(total - 4, (len << 3) >>> 0);
    const h = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
    const w = new Uint32Array(64);
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));
    for (let off = 0; off < total; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + 4 * i);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(w[i-15], 7) ^ rotr(w[i-15], 18) ^ (w[i-15] >>> 3);
        const s1 = rotr(w[i-2], 17) ^ rotr(w[i-2], 19) ^ (w[i-2] >>> 10);
        w[i] = (w[i-16] + s0 + w[i-7] + s1) >>> 0;
      }
      let [a, b, c, d, e, f, g, hh] = h;
      for (let i = 0; i < 64; i++) {
        const t1 = (hh + (rotr(e,6) ^ rotr(e,11) ^ rotr(e,25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i]) >>> 0;
        const t2 = ((rotr(a,2) ^ rotr(a,13) ^ rotr(a,22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
        hh = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }
    const out = new Uint8Array(32);
    for (let i = 0; i < 8; i++) new DataView(out.buffer).setUint32(4 * i, h[i]);
    return out;
  }
  const sha256Hex = (d) => Array.from(sha256(d), (b) => b.toString(16).padStart(2, "0")).join("");

  /* ---------- 6. KEYGEN, ECDH, ECDSA ---------- */

  /** Skalar acak kriptografis di [1, n-1] (rejection sampling). */
  function randScalar(c) {
    const nb = byteLen(c) + 8;
    for (;;) {
      const u8 = new Uint8Array(nb);
      crypto.getRandomValues(u8);
      const k = bytesToBig(u8) % c.n;
      if (k !== 0n) return k;
    }
  }

  /** Kunci privat d ∈ [1, n-1], kunci publik Q = d·G */
  function genKey(c = CURVES.secp256k1) {
    const d = randScalar(c);
    return { d, Q: scalarMult(c, d, c.G) };
  }

  /** ECDH: K = d_saya · Q_lawan  (Alice: a(bB), Bob: b(aB) → sama) */
  function ecdh(c, d, Qother) {
    if (!isOnCurve(c, Qother)) throw new Error("Kunci publik lawan tidak valid");
    const K = scalarMult(c, d, Qother);
    if (isInf(K)) throw new Error("Shared secret = O (tidak valid)");
    return K;
  }

  /** KDF: kunci sesi 32 byte = SHA-256(x(K) || info) */
  function deriveKey(c, K, info = "MeowBid-ECDH-v1") {
    const x = bigToBytes(K.x, byteLen(c));
    const i = new TextEncoder().encode(info);
    const buf = new Uint8Array(x.length + i.length); buf.set(x); buf.set(i, x.length);
    return sha256(buf);
  }

  /** Hash pesan → integer z (dipotong ke panjang bit n) */
  function hashToInt(c, msg) {
    let z = bytesToBig(sha256(msg));
    const nBits = c.n.toString(2).length;
    if (256 > nBits) z >>= BigInt(256 - nBits);
    return z;
  }

  /**
   * ECDSA sign
   *  1. z = hash(m)
   *  2. k acak di [1, n-1], R = kG, r = x(R) mod n   (r ≠ 0)
   *  3. s = k^-1 (z + r·d) mod n                       (s ≠ 0)
   * Parameter `kFixed` HANYA untuk demo serangan nonce reuse.
   */
  function sign(c, d, msg, kFixed) {
    const z = hashToInt(c, msg);
    for (;;) {
      const k = kFixed !== undefined ? kFixed : randScalar(c);
      const R = scalarMult(c, k, c.G);
      const r = mod(R.x, c.n);
      if (r === 0n) { if (kFixed !== undefined) throw new Error("r = 0"); continue; }
      const s = mod(modInv(k, c.n) * (z + r * d), c.n);
      if (s === 0n) { if (kFixed !== undefined) throw new Error("s = 0"); continue; }
      return { r, s };
    }
  }

  /**
   * ECDSA verify
   *  w = s^-1, u1 = z·w, u2 = r·w (mod n)
   *  X = u1·G + u2·Q, valid jika x(X) mod n == r
   */
  function verify(c, Q, msg, sig) {
    const { r, s } = sig;
    if (r <= 0n || r >= c.n || s <= 0n || s >= c.n) return false;
    if (!isOnCurve(c, Q) || isInf(Q)) return false;
    const z = hashToInt(c, msg);
    const w = modInv(s, c.n);
    const X = pointAdd(c, scalarMult(c, mod(z * w, c.n), c.G), scalarMult(c, mod(r * w, c.n), Q));
    return !isInf(X) && mod(X.x, c.n) === r;
  }

  const sigToHex = (c, sig) => hex(sig.r, byteLen(c)) + hex(sig.s, byteLen(c));
  function hexToSig(c, h) {
    const L = byteLen(c) * 2;
    return { r: BigInt("0x" + h.slice(0, L)), s: BigInt("0x" + h.slice(L, 2 * L)) };
  }

  /* ---------- 7. AES-GCM (WebCrypto, async) ---------- */

  const b64 = (u8) => (typeof btoa !== "undefined" ? btoa(String.fromCharCode(...u8)) : Buffer.from(u8).toString("base64"));
  const unb64 = (s) => (typeof atob !== "undefined" ? Uint8Array.from(atob(s), (ch) => ch.charCodeAt(0)) : new Uint8Array(Buffer.from(s, "base64")));

  async function aesEncrypt(key32, plaintext) {
    const k = await crypto.subtle.importKey("raw", key32, "AES-GCM", false, ["encrypt"]);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, k, new TextEncoder().encode(plaintext));
    return { iv: b64(iv), ct: b64(new Uint8Array(ct)) };
  }

  /** Gagal (throw) jika ciphertext diubah atau kunci salah — tag GCM. */
  async function aesDecrypt(key32, { iv, ct }) {
    const k = await crypto.subtle.importKey("raw", key32, "AES-GCM", false, ["decrypt"]);
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(iv) }, k, unb64(ct));
    return new TextDecoder().decode(pt);
  }

  /* ---------- EXPORT ---------- */

  const ECC = {
    mod, modInv, CURVES, makeCurve,
    isOnCurve, negate, pointAdd, pointDouble, scalarMult, listPoints, eq,
    bruteForceDL, bsgsDL,
    pointToHex, hexToPoint, bigToBytes, bytesToBig,
    sha256, sha256Hex,
    randScalar, genKey, ecdh, deriveKey, sign, verify, sigToHex, hexToSig, hashToInt,
    aesEncrypt, aesDecrypt,
  };
  if (typeof module !== "undefined" && module.exports) module.exports = ECC;
  else root.ECC = ECC;
})(typeof window !== "undefined" ? window : globalThis);
