/* test_ecc.js — jalankan: node test_ecc.js
 * Validasi ecc.js terhadap (1) contoh di slide, (2) nilai standar secp256k1,
 * (3) library crypto bawaan Node sebagai pembanding. */
const ECC = require("./ecc.js");
const nodeCrypto = require("crypto");
const { CURVES, pointAdd, pointDouble, scalarMult, listPoints } = ECC;

let pass = 0, fail = 0;
function check(name, cond) {
  if (cond) { pass++; console.log("  ✔", name); }
  else { fail++; console.log("  ✘", name); }
}
const P = (x, y) => ({ x: BigInt(x), y: BigInt(y) });
const same = (A, B) => ECC.eq(A, B);

(async () => {
  console.log("\n[1] Contoh slide — y^2 = x^3 + x + 6 mod 11");
  const c11 = CURVES.TOY11;
  check("P(2,4) + Q(5,9) = R(8,8)", same(pointAdd(c11, P(2, 4), P(5, 9)), P(8, 8)));
  check("2P(2,4) = R(5,9)", same(pointDouble(c11, P(2, 4)), P(5, 9)));
  const pts = listPoints(c11);
  check("Jumlah titik = 12 (+ O = 13 elemen)", pts.length === 12);
  check("13·G = O (orde grup 13)", scalarMult(c11, 13n, c11.G) === null);

  console.log("\n[2] Contoh slide ECDH — y^2 = x^3 + 2x + 1 mod 5, B(0,1)");
  const c5 = CURVES.TOY5;
  const PA = scalarMult(c5, 2n, c5.G), PB = scalarMult(c5, 3n, c5.G);
  check("Alice a=2 → PA = (1,3)", same(PA, P(1, 3)));
  check("Bob   b=3 → PB = (3,3)", same(PB, P(3, 3)));
  const KA = ECC.ecdh(c5, 2n, PB), KB = ECC.ecdh(c5, 3n, PA);
  check("KA = KB = (0,4)", same(KA, P(0, 4)) && same(KB, P(0, 4)));

  console.log("\n[3] secp256k1 — nilai standar");
  const k1 = CURVES.secp256k1;
  check("G ada di kurva", ECC.isOnCurve(k1, k1.G));
  const twoG = scalarMult(k1, 2n, k1.G);
  check("2G sesuai nilai referensi",
    twoG.x === 0xc6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5n &&
    twoG.y === 0x1ae168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52an);
  check("n·G = O", scalarMult(k1, k1.n, k1.G) === null);

  console.log("\n[4] SHA-256 vs crypto Node");
  for (const s of ["", "abc", "MeowBid", "x".repeat(55), "y".repeat(64), "z".repeat(1000)])
    check(`sha256("${s.slice(0, 10)}${s.length > 10 ? "…" : ""}") len=${s.length}`,
      ECC.sha256Hex(s) === nodeCrypto.createHash("sha256").update(s).digest("hex"));

  console.log("\n[5] ECDH vs crypto Node (secp256k1)");
  const me = ECC.genKey(k1);
  const node = nodeCrypto.createECDH("secp256k1"); node.generateKeys();
  const nodePub = ECC.hexToPoint(k1, node.getPublicKey("hex"));
  const ours = ECC.ecdh(k1, me.d, nodePub);
  const theirs = node.computeSecret(Buffer.from(ECC.pointToHex(k1, me.Q), "hex")).toString("hex");
  check("Shared secret x(K) sama", ours.x.toString(16).padStart(64, "0") === theirs);

  console.log("\n[6] ECDSA vs crypto Node");
  const jwk = (key, withD) => ({
    kty: "EC", crv: "secp256k1",
    x: Buffer.from(ECC.bigToBytes(key.Q.x, 32)).toString("base64url"),
    y: Buffer.from(ECC.bigToBytes(key.Q.y, 32)).toString("base64url"),
    ...(withD ? { d: Buffer.from(ECC.bigToBytes(key.d, 32)).toString("base64url") } : {}),
  });
  const msg = "L123|Budi|850000|Bayar tunai";
  const sig = ECC.sign(k1, me.d, msg);
  check("sign ecc.js → verify ecc.js", ECC.verify(k1, me.Q, msg, sig));
  const pubObj = nodeCrypto.createPublicKey({ key: jwk(me), format: "jwk" });
  check("sign ecc.js → verify crypto Node",
    nodeCrypto.verify("sha256", Buffer.from(msg), { key: pubObj, dsaEncoding: "ieee-p1363" },
      Buffer.from(ECC.sigToHex(k1, sig), "hex")));
  const privObj = nodeCrypto.createPrivateKey({ key: jwk(me, true), format: "jwk" });
  const nsig = nodeCrypto.sign("sha256", Buffer.from(msg), { key: privObj, dsaEncoding: "ieee-p1363" });
  check("sign crypto Node → verify ecc.js", ECC.verify(k1, me.Q, msg, ECC.hexToSig(k1, nsig.toString("hex"))));
  check("Pesan diubah (850000→150000) → verify GAGAL", !ECC.verify(k1, me.Q, msg.replace("850000", "150000"), sig));
  const other = ECC.genKey(k1);
  check("Kunci publik orang lain → verify GAGAL", !ECC.verify(k1, other.Q, msg, sig));

  console.log("\n[7] Kunci sesi + AES-GCM");
  const alice = ECC.genKey(k1), bob = ECC.genKey(k1);
  const kA = ECC.deriveKey(k1, ECC.ecdh(k1, alice.d, bob.Q));
  const kB = ECC.deriveKey(k1, ECC.ecdh(k1, bob.d, alice.Q));
  check("Kunci sesi Alice = Bob", Buffer.from(kA).equals(Buffer.from(kB)));
  const box = await ECC.aesEncrypt(kA, '{"amount":850000}');
  check("Dekripsi berhasil", (await ECC.aesDecrypt(kB, box)) === '{"amount":850000}');
  const bad = { ...box, ct: Buffer.from(Buffer.from(box.ct, "base64").map((b, i) => (i === 0 ? b ^ 1 : b))).toString("base64") };
  let tamperCaught = false;
  try { await ECC.aesDecrypt(kB, bad); } catch { tamperCaught = true; }
  check("Ciphertext diubah 1 bit → dekripsi DITOLAK", tamperCaught);

  console.log("\n[8] Serangan nonce reuse ECDSA (bahan analisis)");
  const victim = ECC.genKey(k1), k = ECC.randScalar(k1);
  const m1 = "L1|Siti|1200000|", m2 = "L1|Siti|1300000|";
  const s1 = ECC.sign(k1, victim.d, m1, k), s2 = ECC.sign(k1, victim.d, m2, k);
  const z1 = ECC.hashToInt(k1, m1), z2 = ECC.hashToInt(k1, m2), n = k1.n;
  const kRec = ECC.mod((z1 - z2) * ECC.modInv(s1.s - s2.s, n), n);
  const dRec = ECC.mod((s1.s * kRec - z1) * ECC.modInv(s1.r, n), n);
  check("r sama di kedua signature (tanda nonce reuse)", s1.r === s2.r);
  check("Private key korban berhasil dipulihkan", dRec === victim.d);

  console.log("\n[9] ECDLP: brute force vs baby-step giant-step");
  check("TOY11: brute force temukan d=7 dari Q=7G", ECC.bruteForceDL(c11, c11.G, scalarMult(c11, 7n, c11.G), 13n) === 7n);
  check("TOY11: BSGS temukan d=11 dari Q=11G", ECC.bsgsDL(c11, c11.G, scalarMult(c11, 11n, c11.G), 13n) === 11n);
  const dSmall = (1n << 13n) | (ECC.randScalar(k1) & ((1n << 13n) - 1n));   // kunci 14-bit
  const Qsmall = scalarMult(k1, dSmall, k1.G);
  check("secp256k1 kunci 14-bit: brute force berhasil", ECC.bruteForceDL(k1, k1.G, Qsmall, 1n << 14n) === dSmall);
  check("secp256k1 kunci 14-bit: BSGS berhasil", ECC.bsgsDL(k1, k1.G, Qsmall, 1n << 14n) === dSmall);
  check("Kunci 256-bit penuh tidak bisa dicari (batas 2^12 langkah)", ECC.bruteForceDL(k1, k1.G, me.Q, 1n << 12n) === null);

  console.log("\n[10] Double-and-add: hasil sama dengan penjumlahan berulang");
  let acc = null;
  for (let i = 1n; i <= 13n; i++) {
    acc = pointAdd(c11, acc, c11.G);
    if (!same(scalarMult(c11, i, c11.G), acc)) { check(`kG = G+...+G untuk k=${i}`, false); break; }
    if (i === 13n) check("kG = G+G+...+G untuk k = 1..13 (TOY11)", true);
  }

  console.log(`\nHasil: ${pass} lulus, ${fail} gagal\n`);
  process.exit(fail ? 1 : 0);
})();
