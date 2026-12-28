# Spesifikasi kepercayaan provider HNYDAQD: Bagian 2 dari 2

**Revisi 3 (2026-12-28).** Bagian 2 memuat operasional, rencana implementasi, risiko, kompatibilitas, keputusan terbuka, riwayat revisi, dan status, yaitu bagian 9 sampai 14. Keputusan dan spesifikasi normatif ada di `PROVIDER_TRUST_SPEC_PART1.md` (bagian 1 sampai 8).

**Status.** Dokumen ini bukan izin otomatis untuk tahap implementasi apa pun.

**Awal Bagian 2.** Melanjutkan bagian 8 di `PROVIDER_TRUST_SPEC_PART1.md`.

---

## 9. Dependensi operasional dan risiko residual

**9.1 Kontrol egress eksternal: UNVERIFIED.**
- Tidak ada bukti bahwa host aplikasi dibatasi egress-nya di luar proses.
- Tanpa kontrol ini, status PRIVATE hanya berlaku selama proses tidak dikuasai.
- HNYDAQD tidak boleh mengklaim perlindungan terhadap host yang dikuasai sampai kontrol ini diverifikasi.

**9.2 Register independensi approver. PENGHAMBAT OPERASIONAL.**
Pemilik register belum ditetapkan. Sampai semua butir berikut jelas, status provider tetap EXTERNAL (D5):
1. Pemilik register: nama orang atau jabatan.
2. Verifikator identitas dan independensi approver: nama orang atau jabatan, dan prosedur verifikasinya.
3. Siapa yang boleh menambah, menonaktifkan, atau mengubah entri.
4. Cara perubahan register diaudit (lewat protokol 7).
5. Apa yang terjadi saat bukti independensi kedaluwarsa: entri menjadi tidak aktif, approver tidak memenuhi syarat, dan status VERIFIED yang bergantung padanya menjadi EXTERNAL saat dibaca.

Setiap entri memuat: `approver_id`, referensi bukti independensi (misalnya catatan proses kepatuhan), tanggal verifikasi, masa berlaku bukti, dan nama verifikator.

Sistem hanya mencocokkan entri. Sistem tidak membuktikan independensi. Satu administrator yang membuat dua akun tidak lolos, dan register harus mencatat asal akun.

**9.3 Batas kolusi.** Dua approver yang berkolusi bisa menyetujui perubahan palsu. Software tidak bisa mencegahnya. Risiko ini merupakan risiko residual yang harus diterima secara tertulis oleh pemilik sebelum sistem digunakan dalam produksi.

**9.4 Tata kelola register kunci publik (USULAN, belum disetujui).**
- Pihak: pemilik register (9.2), minimal dua custodian register, dan approver. Custodian tidak boleh merangkap administrator aplikasi, dan tidak boleh menjadi approver untuk perubahan yang sama.
- Bootstrap: dibuat lewat upacara yang didokumentasikan dan disaksikan. Hash register awal dicatat di sink.
- Tambah kunci: pemilik register mengajukan, dua custodian menyetujui, perubahan dicatat di sink (protokol 7). Kunci baru berlaku setelah masa tunggu (usulan: nilai ditetapkan kemudian).
- Rotasi: kunci baru ditambahkan lebih dulu, lalu kunci lama dicabut setelah periode tumpang tindih.
- Cabut kunci: satu custodian boleh mencabut segera. Pencabutan hanya mengurangi kepercayaan, jadi satu pihak cukup. Pencabutan tetap dicatat.
- Aplikasi membaca register lewat snapshot. Hash setiap snapshot dicatat di sink.
- Batas: register berada di basis data yang bisa diakses administrator. Integritasnya bergantung pada hash di sink dan prosedur custodian. Ini risiko residual.

**9.5 Pemilihan sink.** Keputusan operator. Tidak ada vendor yang dipilih di dokumen ini.

**9.6 Ketersediaan.** Perubahan provider gagal saat sink tidak tersedia. Ini biaya dari audit fail-closed.

**9.7 Kehilangan rahasia non-personal.** Hash atau anchor yang bergantung pada rahasia itu tidak bisa diverifikasi. Status terkait menjadi EXTERNAL.

**9.8 Administrator basis data.** Bisa mengubah tabel lokal dan baris COMMIT lokal. Receipt dan COMMIT di sink eksternal mengurangi risiko ini, tidak menghapusnya.

**9.9 Kebijakan provider yang tidak dinyatakan.** Sistem tidak bisa melihat praktik logging atau retensi provider yang berbeda dari deklarasi.

**9.10 Kredensial approver dibagi.** Jika kredensial approver dibagi, independensi gagal. Sistem hanya bisa mendeteksi duplikat credential, bukan perangkat.

**9.11 Sumber waktu server.** Jika sumber waktu tidak tepercaya, aturan 6.10 gagal. Konfigurasi sinkronisasi waktu belum diverifikasi (UNVERIFIED).

**9.12 Ketahanan bukti COMMIT jika sink kehilangan data. OPEN RISK / OPEN DECISION.** Status: belum diterapkan dan belum diuji.
- Receipt bertanda tangan membuktikan bahwa sink pernah mengakui COMMIT. Receipt itu tidak membuktikan bahwa catatan eksternal masih tersedia.
- Receipt lokal tidak otomatis membuktikan bahwa catatan eksternal tetap tersedia atau dapat dipulihkan.
- Backup, replikasi, retensi, prosedur pemulihan, dan verifikasi receipt harus ditetapkan dan diuji sebelum produksi.
- Belum ada keputusan final apakah receipt lokal yang valid tetap cukup untuk mempertahankan status PRIVATE jika catatan eksternal hilang permanen. Keputusan itu harus eksplisit dan disetujui pemilik.
- Sampai keputusan itu disetujui, ketahanan bukti eksternal tidak boleh diklaim terjamin.

---

## 10. Urutan implementasi bertahap

Setiap tahap berhenti dan melapor sebelum tahap berikutnya. Setiap tahap yang menyentuh kode membutuhkan izin Stage 1 terpisah. Regression test harus gagal tanpa perbaikan. Tes tidak boleh dilemahkan, dan tidak boleh memakai `skip` atau `xfail` untuk lolos.

| Tahap | Tujuan | Jenis tes | Gerbang izin |
|---|---|---|---|
| A | Fingerprint kanonik dan validasi endpoint (fungsi murni) | Unit | Stage 1 |
| B | Status efektif fail-closed (fungsi murni) | Unit, tabel keputusan | Stage 1 |
| C | Challenge dan verifikasi tanda tangan Ed25519 (verifikasi, kunci publik) | Unit | Stage 1 |
| D | Penutupan challenge dua pengesah, atomik (dengan snapshot register) | Unit, plus integrasi dengan basis data uji | Stage 1 |
| E | Protokol dua fase dengan COMMIT eksternal dan sink palsu | Integrasi, injeksi kegagalan | Stage 1 |
| F | Migrasi: config_version, challenge, tanda tangan, register kunci, register independensi, intent dan receipt audit | Migrasi, uji naik dan turun di basis data uji | Persetujuan migrasi terpisah. Baca `backend/AGENTS.md` dulu. |
| G | Jalur tulis `LLMProvider`: validasi 4.2, row lock, config_version, intent, commit, COMMIT | Integrasi, termasuk tes konkurensi | Stage 1 |
| H | Jalur baca: status efektif, snapshot per permintaan (5.5) | Integrasi | Stage 1, plus rencana rollout |
| I | Operasional: register, upacara kunci, latihan pemulihan, verifikasi egress, sumber waktu | Non-kode | Keputusan pemilik |

### Tahap A: fingerprint dan validasi endpoint
- Kriteria penerimaan:
  - Input yang sama selalu menghasilkan hash yang sama.
  - Perubahan satu field mengubah hash.
  - Userinfo ditolak.
  - Query ditolak.
  - Fragment ditolak.
  - Path disimpan persis seperti tertulis.
  - Tag `fp-v2` ada di payload.
  - `provider_kind` masuk payload, dan perubahannya mengubah hash.
  - `provider_kind` di luar daftar ditolak. Nama kelas kepercayaan ditolak.
  - Trailing slash menghasilkan hash berbeda.
  - Salt hilang, salah tipe, atau salah panjang ditolak. Penghitungan tidak membuat salt.
  - Vektor regresi `fp-v2` dihitung tangan dan cocok dengan implementasi.
- Tes: unit, termasuk vektor uji tetap.
- Kode yang mungkin disentuh: modul baru di bawah `backend/hnydaqd/providers/`. Nama dan lokasi perlu konfirmasi.

### Tahap B: status efektif
- Kriteria penerimaan:
  - Hanya kedelapan syarat 5.1 yang menghasilkan PRIVATE.
  - Setiap syarat yang gagal menghasilkan EXTERNAL.
  - COMMIT_PENDING_EXTERNAL menghasilkan EXTERNAL.
  - `config_version` yang berbeda menghasilkan EXTERNAL.
  - Nama `ollama` tanpa bukti menghasilkan EXTERNAL.
  - `HNYDAQD_PRIVATE_LLM_PROVIDERS` tidak menghasilkan PRIVATE.
  - String biasa tidak diterima sebagai enum status atau commit.
  - Bool non-bool menghasilkan EXTERNAL.
  - `now` dan `expires_at` yang salah tipe menghasilkan EXTERNAL tanpa exception.
  - Datetime naive menghasilkan EXTERNAL.
  - Versi fingerprint `fp-v1` ditolak sebagai tidak dikenal.
  - Hasil dinyatakan sebagai `trust_class`.
- Tes: tabel keputusan lengkap. Regression: jika satu syarat dihapus, tes harus gagal.

### Tahap C: challenge dan tanda tangan
- Kriteria penerimaan:
  - Setiap syarat 6.6 diuji.
  - Tanda tangan yang diubah ditolak.
  - Tag domain salah ditolak.
  - Challenge kedaluwarsa, berdasarkan waktu server, ditolak.
  - Kunci yang dicabut ditolak.
  - Waktu perangkat yang salah tidak memengaruhi hasil.
- Tes: unit dengan kunci uji yang dibuat saat tes. Kunci uji tidak disimpan di repositori.

### Tahap D: penutupan challenge dua pengesah
- Kriteria penerimaan:
  - Tepat dua tanda tangan valid menutup challenge menjadi CLOSED_VERIFIED.
  - Satu tanda tangan menghasilkan ONE_SIGNED, bukan status VERIFIED.
  - Tanda tangan ketiga ditolak.
  - Tanda tangan kedua dari approver yang sama ditolak.
  - Tanda tangan kedua dari kunci yang sama ditolak.
  - Replay tanda tangan yang sama ditolak tanpa perubahan state.
  - Pemohon sebagai approver ditolak.
  - Dua pengiriman bersamaan: tepat satu yang menutup challenge.
  - Nonce tidak habis setelah tanda tangan pertama.
  - Independensi tidak tercatat menghasilkan EXTERNAL.
- Tes: unit dan integrasi dengan basis data uji. Tes konkurensi memakai dua koneksi.

### Tahap E: protokol dua fase
- Kriteria penerimaan:
  - Sink gagal sebelum INTENT: tidak ada perubahan lokal.
  - Receipt INTENT hilang: retry idempoten, receipt sama.
  - Komit lokal gagal: ABORT ditulis.
  - COMMIT gagal setelah komit lokal: status tetap COMMIT_PENDING_EXTERNAL dan EXTERNAL.
  - Proses mati di setiap titik: rekonsiliasi menutup kasus yatim.
  - Tidak ada status PRIVATE tanpa COMMIT yang diakui.
  - Read-back hanya untuk `record_id` milik aplikasi.
- Tes: integrasi dengan sink palsu. Injeksi kegagalan di setiap langkah.

### Tahap F: migrasi
- Membutuhkan persetujuan migrasi terpisah.
- Tabel yang dibutuhkan: `provider_verification` (dengan config_version), `approval_challenge` (dengan nonce dan state), `approval_signature` (dengan constraint unik), `approver_key` (dengan valid_from, valid_to, revoked_at), `register_entry`, `audit_intent` (dengan receipt).
- Kriteria penerimaan: migrasi naik dan turun berhasil di basis data uji. Tidak ada perubahan data yang ada selain tabel dan kolom baru. Constraint CHECK sesuai state.
- Tes: migrasi di basis data uji. Tidak dijalankan di produksi.

### Tahap G: jalur tulis
- Kriteria penerimaan:
  - Setiap penulis `api_base`, model, atau tipe provider lewat guard. Daftar penulis disusun dengan pencarian statis, dan kelengkapannya diverifikasi.
  - Endpoint dengan userinfo, query, atau fragment ditolak.
  - Perubahan tanpa persetujuan menghasilkan EXTERNAL.
  - Sink gagal: perubahan ditolak.
  - Dua perubahan bersamaan: row lock memastikan satu yang berlaku, yang lain gagal karena config_version tidak cocok.
  - Perubahan langsung di basis data: lapis 2 menghasilkan EXTERNAL.
- Tes: integrasi, termasuk tes konkurensi.

### Tahap H: jalur baca
- Kriteria penerimaan:
  - Semua pemanggil di 5.4 memakai status efektif. Daftar lengkap diverifikasi.
  - Satu permintaan memakai satu snapshot provider (5.5).
  - Provider lokal default EXTERNAL.
  - Rollout: saat cutover, semua provider EXTERNAL sampai diverifikasi.
- Tes: integrasi untuk retrieval, guard file chat, dan indexing.

### Tahap I: operasional (bukan kode)
- Pemilik register, verifikator, custodian, upacara kunci, latihan pemulihan, verifikasi egress, dan sumber waktu server.
- Tidak boleh dianggap selesai hanya karena kode selesai.

---

## 11. Kompatibilitas

- Semua provider menjadi EXTERNAL saat cutover sampai ada verifikasi. Ini perubahan perilaku besar.
- Setelah cutover (Tahap H), provider lokal (`ollama`, `lm_studio`) menjadi EXTERNAL sampai ada bukti. Ini perilaku target, belum diverifikasi dalam runtime.
- Setelah cutover (Tahap H), `HNYDAQD_PRIVATE_LLM_PROVIDERS` tidak lagi menjadi dasar pemberian status PRIVATE. Ini perilaku target, belum diverifikasi dalam runtime.
- Validasi 4.2 menolak endpoint dengan userinfo, query, atau fragment. Konfigurasi yang sekarang memakainya harus diubah.
- Perubahan `api_base` memerlukan challenge dua pihak dan sink tersedia.

---

## 12. Keputusan yang masih terbuka

1. Pemilik register independensi dan verifikatornya (9.2). Ini penghambat operasional.
2. Tata kelola register kunci publik (9.4): apakah usulan disetujui, dan nilai masa tunggu.
3. Pemilihan sink (9.5).
4. Bentuk alat penandatangan approver (6.11): produk, perangkat, atau modul pengaman.
5. Lokasi field `declared_*` dan `config_version`: tabel baru atau kolom di `LLMProvider` (4.5).
6. Nilai TTL challenge (usulan 15 menit).
7. Masa berlaku status verifikasi (usulan 30 hari, batas maksimum).
8. Pilihan pencabutan kunci: segera gagal-tertutup (6.8, usulan) atau sejak `revoked_at`.
9. Jadwal latihan pemulihan (8.3).
10. Verifikasi kontrol egress eksternal (9.1).
11. Verifikasi sumber waktu server (9.11).
12. Ketahanan bukti COMMIT jika sink kehilangan data, dan apakah receipt lokal yang valid cukup untuk PRIVATE (9.12). Belum diputuskan.

Keputusan 2-dari-3 lingkup (D3) sudah disetujui dan tidak lagi terbuka.

---

## 13. Riwayat revisi 2 (2026-12-28)

Perubahan terhadap revisi 1, sesuai pemeriksaan:

| Poin pemeriksaan | Perubahan | Bagian |
|---|---|---|
| 1. Lingkup 2-dari-3 | Disetujui sebagai D3. Kunci approver tidak boleh dibagi. | 1, 8.2 |
| 2. Satu challenge, dua persetujuan, atomik | Ditambah state challenge, penutupan atomik, constraint unik, nonce per challenge, dan tes replay. | 6.2, 6.4, 6.5, 6.7 |
| 3. INTENT, COMMIT, atau ABORT | Ditambah COMMIT eksternal. Status COMMIT_PENDING_EXTERNAL dihitung EXTERNAL. | 5.1, 7.3, 7.4 |
| 4. Sink append-only dan read-back terbatas | Receipt bertanda tangan. Read-back hanya untuk record milik aplikasi. | 7.1 |
| 5. Query dan fragment | Ditolak di validasi, tidak dihapus diam-diam. Allowlist kosong. | 4.2, 4.4 |
| 6. Waktu server | Semua keputusan waktu memakai waktu server. Waktu perangkat tidak dipakai. | 6.10, 9.11 |
| 7. Tampilan alat penandatangan | Daftar field yang ditampilkan, cek ulang fingerprint, konfirmasi eksplisit. | 6.11 |
| 8. Tata kelola register kunci | Bootstrap, tambah, rotasi, cabut, dan batas. Berstatus usulan. | 9.4 |
| 9. Race condition | Row lock, config_version, snapshot per permintaan, tes konkurensi. | 5.5, 6.5, 7.3, tahap G |
| 10. Register independensi | Pemilik, verifikator, perubahan, audit, dan kedaluwarsa wajib. Ditandai penghambat operasional. | 9.2 |

---

## 13A. Riwayat revisi 3 (koreksi Stage 1A/1B, 2026-12-28)

Perubahan terhadap revisi 2, sesuai keputusan pemilik:

| Perubahan | Bagian |
|---|---|
| `provider_type` diganti `provider_kind` (identitas) dan `trust_class` (kepercayaan) | 4.1, 4.1a, 5.1, 6.11, 7.2 |
| Versi fingerprint menjadi `fp-v2`. `fp-v1` tidak kompatibel. | 4.1, 4.3, tahap A |
| Lifecycle salt, dan batas bahwa penyimpanan belum ada (Stage F) | 4.2 |
| Aturan trailing slash | 4.2 |
| Validasi tipe runtime, fail-closed | 5.1 |
| Kriteria penerimaan A dan B diperbarui | 10 |

**Tambahan dokumentasi (2026-12-28).** Perubahan ini hanya dokumentasi. Tidak ada fitur yang diterapkan atau diuji karenanya.

| Perubahan | Bagian |
|---|---|
| Ditambahkan risiko terbuka tentang ketahanan bukti COMMIT jika sink kehilangan data (OPEN RISK / OPEN DECISION) | 9.12 |
| Ditambahkan keputusan terbuka yang merujuk ke risiko tersebut | 12, butir 12 |
| Koreksi baris proses mati setelah komit lokal dan sebelum COMMIT(R) | Part 1, 7.4 |

---

## 14. Status

- Desain disetujui: D1–D8 (bagian 1). Tidak ada perubahan pada keputusan ini.
- Spesifikasi revisi 2: lengkap sebagai desain. Belum final sampai keputusan 12 diselesaikan.
- Spesifikasi revisi 3: menyelaraskan koreksi Stage 1A/1B. Stage 1A/1B menunggu review ulang. Stage C belum diizinkan.
- Implementasi: belum diizinkan. Stage 1 belum diizinkan.
- Migrasi: belum diizinkan.
- Commit dan push: belum diizinkan.
