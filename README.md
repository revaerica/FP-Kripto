# MeowBid ECC

Aplikasi lelang tertutup (sealed-bid) berbasis Elliptic Curve Cryptography. Setiap bid ditandatangani pesertanya dengan ECDSA, lalu disegel dengan ECDH dan AES-GCM, sehingga nominalnya baru bisa dibaca penyelenggara setelah lelang ditutup. Semua operasi kurva eliptik, ECDH, ECDSA, dan SHA-256 ditulis sendiri dalam JavaScript (BigInt). AES-GCM memakai WebCrypto bawaan browser.

## Anggota

| Nama                       | NRP        |
| -------------------------- | ---------- |
| Revalina Erica Permatasari | 5027241007 |
| Nisrina Bilqis             | 5027241054 |
| Putri Joselina Silitonga   | 5027241116 |

## Cara menjalankan

- Aplikasi: buka `index.html` di browser (Chrome, Edge, atau Firefox terbaru). Tidak perlu server.
- Pengujian modul: `node test_ecc.js` (Node 18+). Hasil yang diharapkan: 33 lulus, 0 gagal.

## Skema kriptografi

| Kebutuhan | Mekanisme |
| --- | --- |
| Kurva | secp256k1, y² = x³ + 7 (mod p), keamanan setara 128-bit |
| Kerahasiaan bid | ECDH efemeral: K = e·Q_lelang, kunci sesi = SHA-256(K.x ‖ info), enkripsi AES-256-GCM |
| Keaslian dan keutuhan bid | ECDSA peserta atas `id lelang|nama|nominal|catatan|nonce|waktu` |
| Keaslian kunci lelang | Sertifikat: Otoritas MeowBid menandatangani Q_lelang dengan ECDSA. Kunci publik Otoritas tertanam di aplikasi. |
| Anti-replay | Nonce acak 128-bit dan timestamp ikut ditandatangani. Server menolak paket identik dan nonce ganda, dan urutan bid memakai waktu yang ditandatangani. |
| Segel | Hanya pemegang d_lelang yang bisa menghitung K = d_lelang·Q_e |

## Alur pengiriman bid

```mermaid
sequenceDiagram
    participant B as Bidder
    participant N as Jaringan (Mallory)
    participant S as Server Lelang
    B->>S: Minta kunci publik lelang
    S-->>B: Q_lelang + sertifikat ECDSA Otoritas
    Note over B: Verifikasi sertifikat dengan kunci publik Otoritas
    Note over B: sig = ECDSA(d_peserta, lelang|nama|nominal|catatan|nonce|waktu)
    Note over B: e acak, K = e·Q_lelang, kunci AES = SHA-256(K.x || info)
    B->>N: {Q_e, iv, AES-GCM(nominal, catatan, nonce, waktu, sig)}
    N->>S: Paket diteruskan
    Note over S: Disimpan tersegel sampai lelang ditutup
    Note over S: Buka segel: K = d_lelang·Q_e, dekripsi, verifikasi ECDSA, cek nonce dan waktu, pilih bid tertinggi
```

## Isi tiap tab

| Tab | Fungsi |
| --- | --- |
| Buat Lelang | Membangkitkan kunci ECC lelang dan sertifikat Otoritas, menampilkan parameter secp256k1 |
| Peserta & Bid | Mendaftarkan peserta (kunci ECC masing-masing) dan mengirim bid tersegel, lengkap dengan alur tiga kolom |
| Jaringan MITM | Simulasi Mallory: penukaran kunci, pengubahan nominal, rekaman paket, dan replay, beserta tombol pertahanannya |
| Papan Bid | Selama lelang berjalan, yang terlihat hanya ciphertext |
| Buka Segel | Dekripsi semua bid, verifikasi tanda tangan, dan penentuan pemenang |
| Lab ECC | Kurva contoh slide y² = x³ + x + 6 (mod 11): tabel titik dan kP double-and-add langkah demi langkah |
| Benchmark | RSA-3072 dibandingkan ECC 256-bit: waktu keygen, sign, verify, serta ukuran kunci dan signature |
| Nonce Reuse | Memulihkan kunci privat dari dua signature yang memakai nonce k sama |
| Brute Force | Menebak kunci privat 8 sampai 20 bit dengan brute force dan baby-step giant-step, grafik waktu, serta ekstrapolasi ke 256 bit |

## Skenario serangan

| Serangan | Tanpa pertahanan | Dengan pertahanan |
| --- | --- | --- |
| MITM penukaran kunci | Mallory membaca semua bid | Sertifikat gagal diverifikasi, bid tidak dikirim |
| MITM ubah nominal | Nominal berubah | Tanda tangan ECDSA tidak valid, bid ditolak saat dibuka |
| Pemalsuan bid | Tanda tangan memakai kunci orang lain | Verifikasi ECDSA gagal |
| Replay paket lama | Bid lama menimpa bid baru peserta | Paket identik dan nonce ganda ditolak |
| Nonce reuse ECDSA | Kunci privat bocor | Nonce selalu acak dan baru di setiap tanda tangan |
| Brute force ECDLP | Kunci 16-bit ketemu dalam hitungan detik | Kunci 256-bit diperkirakan butuh sekitar 10^64 tahun |

## Keterbatasan

- Server, peserta, dan Mallory disimulasikan di satu halaman, dan semua kunci privat disimpan di localStorage tanpa enkripsi.
- Perkalian skalar double-and-add tidak constant-time, sehingga rentan serangan timing jika dipakai di sistem nyata.
- Nonce ECDSA diambil acak dari `crypto.getRandomValues`, belum deterministik sesuai RFC 6979.
- RSA di benchmark adalah RSA tanpa padding dan tanpa CRT, jadi hanya membandingkan operasi intinya.
- Timestamp berasal dari jam perangkat peserta. Server hanya memeriksa apakah waktunya ada di dalam periode lelang.

## Struktur file

| File | Isi |
| --- | --- |
| `ecc.js` | Aritmetika modular, operasi titik, SHA-256, ECDH, ECDSA, AES-GCM, brute force dan BSGS ECDLP |
| `test_ecc.js` | 33 pengujian: contoh slide, nilai standar secp256k1, pembanding `crypto` Node, serangan nonce reuse, ECDLP |
| `index.html` | Antarmuka MeowBid |