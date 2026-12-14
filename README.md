# MeowBid ECC

Sistem lelang sealed-bid berbasis Elliptic Curve Cryptography (secp256k1).

| Nama                       | NRP        |
| -------------------------- | ---------- |
| Revalina Erica Permatasari | 5027241007 |
| ...                        | ...        |

## Skema
- **ECDSA**: tanda tangan bid oleh peserta + sertifikat kunci lelang oleh Otoritas MeowBid
- **ECDH**: K = e·Q_lelang (bidder) = d_lelang·Q_e (server) → kunci AES = SHA-256(K.x)
- **AES-GCM** (WebCrypto) untuk enkripsi isi bid

## Menjalankan
- App: buka `index.html` di browser (file `ecc.js` harus satu folder)
- Tes modul ECC: `node test_ecc.js` (Node 18+)

## Demo MITM (tab "Jaringan MITM")
1. Mallory aktif + verifikasi sertifikat mati → bid terbaca Mallory (lihat Log Mallory)
2. + "Mallory ubah nominal" → bid ditolak saat buka segel (tanda tangan ECDSA tidak valid)
3. Verifikasi sertifikat nyala → bidder menolak kunci palsu, bid tidak dikirim
