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
- Rotasi: kunci baru ditambahkan lebih dulu, lalu kunci lama dicabut setelah periode tumpang tindih. Waktu berlaku pencabutan kunci lama mengikuti butir 8 (OPEN).
- Cabut kunci: satu custodian boleh mengajukan pencabutan. Pencabutan hanya mengurangi kepercayaan, jadi satu pihak cukup. Waktu berlaku pencabutan mengikuti butir 8 (OPEN). Pencabutan tetap dicatat.
- Aplikasi membaca register lewat snapshot. Hash setiap snapshot dicatat di sink.
- Batas: register berada di basis data yang bisa diakses administrator. Integritasnya bergantung pada hash di sink dan prosedur custodian. Ini risiko residual.

**9.5 Pemilihan sink.** Keputusan operator. Tidak ada vendor yang dipilih di dokumen ini.

**9.6 Ketersediaan.** Perubahan provider gagal saat sink tidak tersedia. Ini biaya dari audit fail-closed.

**9.7 Kehilangan rahasia non-personal.** Hash atau anchor yang bergantung pada rahasia itu tidak bisa diverifikasi. Status terkait menjadi EXTERNAL.

**9.8 Administrator basis data.** Bisa mengubah tabel lokal dan baris COMMIT lokal. Receipt dan COMMIT di sink eksternal mengurangi risiko ini, tidak menghapusnya.

**9.9 Kebijakan provider yang tidak dinyatakan.** Sistem tidak bisa melihat praktik logging atau retensi provider yang berbeda dari deklarasi.

**9.10 Kredensial approver dibagi.** Jika kredensial approver dibagi, independensi gagal. Sistem hanya bisa mendeteksi duplikat credential, bukan perangkat.

**9.11 Sumber waktu server.** Jika sumber waktu tidak tepercaya, aturan 6.10 gagal. Konfigurasi sinkronisasi waktu belum diverifikasi (UNVERIFIED). Toleransi skew nol berarti selisih jam antarnode dapat menolak challenge yang sah. Ini risiko ketersediaan yang diterima sebagai konsekuensi aturan tanpa toleransi.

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
  - Perilaku trailing slash mengikuti butir 14 (OPEN). Tes tidak memilih kebijakan. Tes yang ada hanya memeriksa determinisme dan format hash.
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
  - Pengujian pencabutan kunci mengikuti kebijakan yang disetujui pada 12 butir 8. Kasus yang harus diuji: `revoked_at` terisi dan sudah lewat; `revoked_at` terisi di masa depan; `revoked_at` diubah ke waktu lampau. Hasil yang diharapkan belum ditetapkan, sehingga kasus ini belum dinyatakan lulus.
  - Waktu perangkat yang salah tidak memengaruhi hasil.
  - Payload V2 dengan `requester_id` berbeda dari record challenge ditolak.
  - Challenge yang belum berlaku (`now < issued_at`) ditolak dengan `challenge_not_yet_valid`.
  - Challenge yang kedaluwarsa (`now >= expires_at`) ditolak dengan `challenge_expired`.
  - Status verifikasi dengan `issued_at > now` menghasilkan EXTERNAL, bukan penolakan.
  - Perubahan `issued_at`, `expires_at`, atau `requester_id` pada record setelah insert terdeteksi dan tanda tangan ditolak. Mekanisme pengujian bergantung pada 6.12.
  - OPEN: tes konkurensi. Hasil pengujian konkurensi harus konsisten dengan aturan masing-masing, yang dirinci di bawah. Pengujian ini tidak menetapkan aturan baru.
    - Perubahan konfigurasi selama verifikasi: pengujian mengikuti persyaratan konsistensi transaksi di 6.5. Mekanisme ini belum ditetapkan.
    - Pencabutan kunci selama verifikasi: pengujian mengikuti kebijakan yang kelak disetujui pada 12 butir 8. Kebijakan itu belum diputuskan.
    - Tidak ada hasil pengujian yang boleh mengasumsikan salah satu opsi pencabutan sebelum keputusan dibuat.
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
7. Masa berlaku status verifikasi: disetujui sebagai arah desain, maksimum 30 hari (5.2). Diimplementasikan secara terisolasi di Stage C (commit `0c02205`, diuji di `test_provider_effective_status.py`). Belum diintegrasikan ke produksi. Provenance `issued_at` dari server belum terbukti (UNVERIFIED).
8. OPEN DECISION: pilihan pencabutan kunci belum diputuskan. Opsi (i) segera gagal-tertutup (usulan, 6.8): kunci dengan pencabutan tercatat ditolak saat itu juga. Opsi (ii) berlaku sejak `revoked_at`: kunci tetap berlaku sampai waktu pemeriksaan mencapai `revoked_at`. Keputusan ini memengaruhi 6.6, 6.8, 6.10, dan 8.4. Spesifikasi tidak dianggap konsisten sampai diputuskan. Perilaku implementasi isolasi Stage C saat ini: setiap `revoked_at` terisi ditolak pada jalur tanda tangan (`key_revoked`), termasuk `revoked_at` di masa depan. Ini perilaku implementasi, bukan kebijakan yang disetujui. Butir ini tetap OPEN.
   Pembahasan OPEN, perubahan `revoked_at` ke waktu lampau. Belum ada keputusan:
   - Waktu pencatatan (saat perubahan disimpan) dan waktu berlaku (waktu yang dipakai untuk keputusan) belum dibedakan dalam spesifikasi. Keduanya tidak boleh diasumsikan sama.
   - Apakah perubahan ke waktu lampau berlaku retroaktif, yaitu mengubah keputusan untuk waktu sebelum perubahan dicatat, belum ditetapkan.
   - Dampak pada tanda tangan yang sebelumnya diterima belum ditetapkan. Tanda tangan itu tetap tercatat di audit. Apakah tanda tangan itu tetap menjadi dasar status belum diputuskan.
   - Dampak pada status provider belum ditetapkan. Belum diputuskan apakah status langsung menjadi EXTERNAL, atau hanya berlaku untuk pemeriksaan sesudah perubahan dicatat.
   - Pencatatan audit untuk perubahan itu, termasuk nilai lama, nilai baru, dan waktu pencatatan, belum ditetapkan (protokol 7). Pencatatan ini harus dibedakan dari tindakan pencabutan retroaktif.
   Sampai diputuskan, tidak ada aturan di dokumen ini yang menjawab pertanyaan di atas.
9. Jadwal latihan pemulihan (8.3).
10. Verifikasi kontrol egress eksternal (9.1).
11. Verifikasi sumber waktu server (9.11).
12. Ketahanan bukti COMMIT jika sink kehilangan data, dan apakah receipt lokal yang valid cukup untuk PRIVATE (9.12). Belum diputuskan.
13. Verifikasi identitas sebelum implementasi: tipe dan constraint unik `User.id`; constraint unik `(oauth_name, account_id)`; sumber `account_id` untuk setiap provider OAuth; cara token sesi diverifikasi secara kriptografis. Identitas internal (`User.id` dari sesi server) disetujui sebagai arah desain, belum terverifikasi.
14. OPEN DECISION: trailing slash pada `api_base`. Perilaku isolasi Stage C (commit `0c02205`): path diterima persis seperti tertulis, sehingga `.../v1` dan `.../v1/` menghasilkan fingerprint berbeda (Part 1 §4.2). Jalur penulisan Onyx menghapus trailing slash sebelum menyimpan (`.strip().rstrip("/")`, misalnya `backend/onyx/server/manage/llm/api.py`). Nilai yang tersimpan di Onyx dapat berbeda dari input mentah yang dipakai fingerprint HNYDAQD. Pilihan (a) mempertahankan trailing slash, atau (b) menormalisasi sebelum fingerprint dan penyimpanan, belum dipilih. Perlu verifikasi semua jalur penulisan `api_base` sebelum integrasi produksi (Tahap G).
15. actor_id dalam audit sink: tunda. Identitas persetujuan (`User.id`), identitas audit, identitas sesi, dan provenance harus dipisahkan sebelum keputusan ini. Lihat `SECURITY_DECISIONS.md`. Belum diputuskan.
16. OPEN DESIGN REQUIREMENT: integritas record challenge (6.12), termasuk siapa yang boleh menulis, immutability per kolom (`requester_id`, `issued_at`, `expires_at`, `challenge_nonce`, `fingerprint_hash`; `state` dikecualikan), mekanisme penegakannya, dan audit perubahan. Belum ditetapkan dan belum diverifikasi.
17. OPEN DESIGN REQUIREMENT: konsistensi transaksi antara record challenge, konfigurasi provider dan `config_version`, fingerprint konfigurasi, dan register kunci beserta validitas dan status pencabutannya (6.5). Mekanisme lock, isolation level, urutan lock, dan koordinasi transaksi belum ditetapkan. Cakupannya mencakup perubahan setelah pembacaan dan sebelum commit, termasuk pencabutan kunci. Kegagalan konsistensi menghasilkan penolakan tertutup.
18. OPEN DESIGN REQUIREMENT: mekanisme transisi ke EXPIRED (6.5). Belum ada scheduler atau background worker yang disetujui.
19. OPEN DESIGN REQUIREMENT: batas waktu challenge hingga commit (6.5). Empat waktu dibedakan: penerimaan, pemeriksaan (`now`), verifikasi, dan commit. Dasar validitas adalah `now` pada langkah 2, bukan waktu penerimaan. Pilihan (a) pemeriksaan saat verifikasi saja, (b) pemeriksaan ulang sebelum commit, dan (c) batas durasi transaksi perlu dianalisis. Belum diputuskan. Durasi transaksi belum diukur. Pencabutan kunci yang terjadi sebelum commit tunduk pada butir 8 dan butir 17.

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

**Tambahan dokumentasi kedua (2026-12-28, keputusan 1–4).** Perubahan ini hanya dokumentasi. Kode Stage C tidak diubah. Kode masih memakai tag V1 dan belum memuat `requester_id`. Perubahan kode memerlukan persetujuan terpisah.

| Perubahan | Bagian |
|---|---|
| Status Stage C dikoreksi sesuai persetujuan terbatas | 14 |
| `requester_id` masuk payload V2 dengan verifikasi terhadap record challenge | 6.2, 6.3, 6.6, 6.11, 10 (Tahap C) |
| Toleransi skew nol; `issued_at` di masa depan ditolak (aturan ini disempurnakan oleh tambahan dokumentasi ketiga; untuk status verifikasi tetap EXTERNAL, untuk challenge ditolak) | 5.2, 6.10, 9.11, 10 (Tahap C) |
| `actor_id` di audit sink tetap terbuka | 12, butir 15 |

**Tambahan dokumentasi ketiga (2026-12-28, pemisahan hasil waktu dan integritas challenge).** Perubahan ini hanya dokumentasi. Kode Stage C tidak diubah.

| Perubahan | Bagian |
|---|---|
| Verification snapshot dengan `issued_at > now` menghasilkan EXTERNAL; challenge yang belum berlaku atau kedaluwarsa ditolak | 5.2, 6.5, 6.6, 6.10, 10 (Tahap C) |
| `issued_at`, `expires_at`, dan `requester_id` tetap di record challenge tepercaya, tidak masuk payload V2 | 6.2, 6.3, 6.11 |
| Integritas record challenge sebagai OPEN DESIGN REQUIREMENT | 6.12, 12 butir 16 |
| Batas waktu yang ditampilkan ke approver tidak ditandatangani | 6.11 |
| Klarifikasi batas implementasi di luar Stage C | 14 |

**Tambahan dokumentasi keempat (2026-12-28, koreksi transaksi dan immutability).** Perubahan ini hanya dokumentasi. Tidak ada mekanisme yang dinyatakan terjamin. Semua butir yang berubah tetap OPEN. Riwayat di atas tidak dihapus.

| Perubahan | Bagian |
|---|---|
| Baris `issued_at` pada tambahan kedua ditandai sebagai disempurnakan oleh tambahan ketiga | 13A (tambahan kedua) |
| Immutability per kolom; `state` dikecualikan; mekanisme tetap OPEN | 6.12, 12 butir 16 |
| Konsistensi transaksi antara challenge, konfigurasi, register kunci sebagai OPEN DESIGN REQUIREMENT | 6.5, 12 butir 17 |
| Lock hanya pada baris challenge; `LLMProvider` dan register kunci tidak terkunci | 6.5 |
| Transisi EXPIRED sebagai OPEN DESIGN REQUIREMENT | 6.5, 12 butir 18 |
| `now` diambil dari sumber server setelah lock challenge diperoleh | 6.5 langkah 2, 6.10 |
| Pembanding pada 6.6 dinyatakan sumbernya | 6.6 |
| Klaim keaslian di 6.11 diganti menjadi bergantung pada 6.12 (OPEN) | 6.11 |
| Tes konkurensi ditandai OPEN | 10 (Tahap C) |

**Tambahan dokumentasi kelima (2026-12-28, koreksi pembacaan transaksi dan batas waktu hingga commit).** Perubahan ini hanya dokumentasi. Tidak ada mekanisme yang dinyatakan terjamin. Butir 16–19 tetap OPEN dan belum diterapkan.

| Perubahan | Bagian |
|---|---|
| Pembacaan konfigurasi dalam transaksi dinyatakan belum menjamin konsistensi terhadap perubahan bersamaan | 6.5 langkah 3 |
| Cakupan konsistensi mencakup perubahan setelah pembacaan dan sebelum commit | 6.5, 12 butir 17 |
| Batas waktu challenge hingga commit sebagai OPEN DESIGN REQUIREMENT; penerimaan, verifikasi, dan commit dibedakan | 6.5, 12 butir 19 |
| Tidak ada butir 16–19 yang dinyatakan diterapkan atau dijamin | 6.5, 6.12, 12 |

**Tambahan dokumentasi keenam (2026-12-28, selaraskan istilah waktu).** Perubahan ini hanya dokumentasi. Tidak ada mekanisme atau kebijakan baru. Butir 16–19 tetap OPEN.

| Perubahan | Bagian |
|---|---|
| Empat istilah waktu didefinisikan: penerimaan, pemeriksaan (`now`), verifikasi, dan commit | 6.5, 12 butir 19 |
| Validitas challenge dan kunci dinyatakan pada waktu pemeriksaan (`now`), bukan waktu penerimaan | 6.6, 6.10 |
| Waktu pemeriksaan dan validitas kunci disebut di 6.10 | 6.10 |
| Validitas kunci dan `revoked_at` masuk cakupan konsistensi transaksi sebagai OPEN | 6.5, 12 butir 17 |

**Tambahan dokumentasi ketujuh (2026-12-28, kebijakan pencabutan dinyatakan OPEN).** Perubahan ini hanya dokumentasi. Tidak ada kebijakan pencabutan yang dipilih. Butir 8 tetap OPEN.

| Perubahan | Bagian |
|---|---|
| Kalimat yang menetapkan kebijakan pencabutan diganti dengan dua opsi OPEN | 6.6, 6.8, 6.10 |
| `revoked_at` tidak lagi dinyatakan kosong, dan tidak lagi dievaluasi secara implisit pada waktu pemeriksaan | 6.5, 6.6, 6.10 |
| `now` pada §5.1 ditandai sebagai waktu evaluasi status, berbeda dari waktu pemeriksaan challenge | 5.1 |
| Pencabutan sebelum commit tercakup di butir 17 dan 19 | 6.5, 12 butir 17, 19 |

**Tambahan dokumentasi kedelapan (2026-12-28, pengujian pencabutan dan retroaktivitas dibahas sebagai OPEN).** Perubahan ini hanya dokumentasi. Tidak ada kebijakan pencabutan yang dipilih. Butir 8 tetap OPEN.

| Perubahan | Bagian |
|---|---|
| Kriteria pengujian "kunci yang dicabut ditolak" diganti dengan pengujian yang mengikuti butir 8; hasil yang diharapkan belum ditetapkan | 10 (Tahap C) |
| Pembahasan OPEN tentang perubahan `revoked_at` ke waktu lampau ditambahkan: retroaktivitas, tanda tangan sebelumnya, status provider, dan audit | 12 butir 8 |
| Waktu pencatatan dan waktu berlaku pencabutan dibedakan sebagai hal yang belum diputuskan | 5.1, 8.4, 12 butir 8 |
| Kalimat yang sebelumnya menyiratkan kebijakan (§5.1 butir 8, §8.4, rotasi, dan cabut kunci) diubah menjadi merujuk ke butir 8 | 5.1, 8.4, 9 (rotasi dan cabut kunci) |

**Tambahan dokumentasi kesembilan (2026-12-28, koreksi konsistensi rilis).** Perubahan ini hanya dokumentasi. Tidak ada kode, tes, atau kebijakan yang diubah. Semua butir OPEN tetap OPEN. Riwayat di atas tidak dihapus.

| Perubahan | Bagian |
|---|---|
| Perilaku implementasi pencabutan dicatat sebagai perilaku isolasi, bukan kebijakan (`key_revoked` untuk `revoked_at` terisi, termasuk masa depan) | 5.1 butir 8, 6.8, 12 butir 8 |
| Trailing slash: kebijakan OPEN; kalimat "sengaja konservatif" dan "tidak ada normalisasi path" dihapus sebagai keputusan; perbedaan dengan Onyx dicatat | 4.2, 12 butir 14, 10 (Tahap A) |
| Masa berlaku 30 hari dan `issued_at > now`: diimplementasikan secara terisolasi, belum di produksi; provenance server belum terbukti | 5.2, 6.10, 12 butir 7 |
| Status Stage C: commit `0c02205`; kalimat "belum di-commit" dihapus | 6.3, 14 |
| V1 sebagai implementasi isolasi, V2 sebagai desain; `requester_id` tidak ada di implementasi | 6.3 |
| Daftar reason code isolasi Stage C ditambahkan sesuai nama di kode | 6.12 (setelah) |
| Pesan commit dan push: commit lokal dicatat; push belum dilakukan | 14 |

---

## 14. Status

- Desain disetujui: D1–D8 (bagian 1). Tidak ada perubahan pada keputusan ini.
- Spesifikasi revisi 2: lengkap sebagai desain. Belum final sampai keputusan 12 diselesaikan.
- Spesifikasi revisi 3: menyelaraskan koreksi Stage 1A/1B. Stage 1A/1B menunggu review ulang.
- Stage C: diizinkan terbatas pada modul terisolasi, tesnya, dan dokumentasi dalam rangkaian yang sama. Tidak mencakup integrasi produksi, migrasi, Stage D–I, merge, atau klaim PRIVATE. Kode Stage C terisolasi ada di commit `0c02205`. Itu bukan integrasi produksi.
- Implementasi di luar Stage C: belum diizinkan. Stage 1 belum diizinkan.
- Migrasi: belum diizinkan.
- Commit lokal: `0c02205` (Stage C terisolasi). Commit dokumentasi koreksi dibuat terpisah. Tidak ada commit yang mengubah riwayat sebelumnya.
- Push ke remote: belum dilakukan. Menunggu pemeriksaan rilis dan persetujuan eksplisit.
