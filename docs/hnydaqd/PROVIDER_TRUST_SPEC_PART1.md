# Spesifikasi kepercayaan provider HNYDAQD: Bagian 1 dari 2

**Revisi 3 (2026-12-28).** Bagian 1 memuat keputusan, ruang lingkup, istilah, dan spesifikasi teknis normatif, yaitu bagian 1 sampai 8. Bagian 2 (`PROVIDER_TRUST_SPEC_PART2.md`) memuat operasional, rencana implementasi, risiko, dan status, yaitu bagian 9 sampai 14. Nomor bagian tidak berubah.

**Status.** Dokumen ini bukan izin otomatis untuk tahap implementasi apa pun. Setiap tahap memerlukan izin tertulis tersendiri.

**Metadata revisi 2 (dipertahankan):**
Status dokumen: SPESIFIKASI DESAIN (revisi 2 setelah pemeriksaan 2026-12-28). Bukan izin implementasi.
Tanggal: 2026-12-28.
Internal architecture and security evidence are maintained separately and are not included in this public repository.

Batas yang berlaku:
- Tidak ada kode, migrasi, role, tabel, konfigurasi, workflow, atau tes yang dibuat dari dokumen ini.
- Tidak ada Stage 1 sebelum persetujuan tertulis.
- Tidak ada commit atau push.
- `backend/hnydaqd/audit/anchor.py` tidak diubah.
- Kontrol egress eksternal belum boleh diklaim tersedia (UNVERIFIED).

---

## 1. Keputusan yang disetujui (desain)

| No | Keputusan | Isi |
|---|---|---|
| D1 | Mode bukti approval | O3: tanda tangan digital approver. Aplikasi hanya menyimpan kunci publik. Kunci privat approver tidak pernah berada di aplikasi. |
| D2 | Fungsi pembagian kunci | Untuk pemulihan saja. Bukan untuk otorisasi penggunaan sehari-hari. |
| D3 | Skema pemulihan | 2-dari-3 sebagai rancangan awal. Lingkup: hanya rahasia non-personal (lihat 8.2). Kunci privat approver tidak boleh dibagi. |
| D4 | Peran PROVIDER_APPROVER | Identitas bernama, MFA, pemohon bukan pengesah, dua pengesah harus identitas independen yang diverifikasi lewat proses di luar aplikasi. |
| D5 | Independensi tidak terbukti | Provider tetap EXTERNAL. |
| D6 | Audit provider | Sinkron dan fail-closed untuk perubahan provider yang memerlukan bukti audit eksternal. |
| D7 | SD-011 | Teks disesuaikan (Provider Configuration Audit Exception). |
| D8 | Kontrol egress eksternal | Belum diklaim tersedia. Harus diverifikasi sebelum klaim perlindungan terhadap host yang dikuasai. |

Keputusan yang tetap berlaku dari sebelumnya:
- Provider tanpa bukti memadai adalah EXTERNAL. Nama provider tidak pernah membuktikan PRIVATE.
- Riwayat HUMAN lama tidak dihapus dan tidak diubah massal. Tanpa bukti independen: UNKNOWN secara logis dan RAW_SECRET untuk egress.
- `ChatSession.user_id` hanya untuk autentikasi, otorisasi, dan kepemilikan sesi.
- `actor_id` hanya sementara dalam request. Tidak disimpan permanen di data incognito.
- SD-011 Opsi A tetap berlaku untuk permintaan biasa. Pengecualian hanya untuk operasi yang disebut di SD-011.

---

## 2. Ruang lingkup

**Termasuk:** fingerprint konfigurasi, status efektif, masa berlaku, challenge dan persetujuan dua pengesah, verifikasi tanda tangan, register kunci publik, audit sinkron dua fase, dan sink eksternal.

**Tidak termasuk:** kontrol egress jaringan (dependensi operasional, lihat 9.1); pemilihan vendor sink, secret manager, atau layanan lain (keputusan operator); klasifikasi dokumen atau sesi; pembersihan riwayat HUMAN; klaim tamper-proof untuk tabel lokal maupun hash chain lokal.

---

## 3. Istilah

- **Fingerprint:** hash atas konfigurasi provider yang relevan (lihat 4).
- **Config version:** nomor versi konfigurasi provider. Naik setiap ada perubahan yang masuk fingerprint.
- **Challenge:** permintaan persetujuan yang dikeluarkan server untuk satu fingerprint dan satu config version (lihat 6).
- **Status efektif:** status yang dihitung saat dibaca, bukan hanya status tersimpan (lihat 5).
- **Intent, COMMIT, ABORT:** catatan audit ke sink dalam protokol dua fase (lihat 7).
- **Sink:** penyimpanan audit eksternal, append-only, di luar kendali administrator basis data aplikasi.

---

## 4. Spesifikasi A: fingerprint dan normalisasi endpoint

**4.1 Field yang masuk fingerprint (fp-v2):**
- `provider_id`
- `config_version`
- `provider_kind` (identitas teknis provider, lihat 4.1a; bukan kelas kepercayaan dan bukan nama tampilan)
- `endpoint_digest` (lihat 4.2)
- `endpoint_salt` (acak, 16 byte, per provider)
- `model_name`
- `network_profile_id` (profil jaringan yang dideklarasikan operator)
- `declared_logging_policy`
- `declared_storage_policy`
- `declared_retention`
- `private_list_member` (boolean, hanya input deklarasi, tidak memberi PRIVATE)

**4.1a Sumber dan validasi `provider_kind`.**
- `provider_kind` adalah identitas teknis, misalnya `ollama`, `openai`, atau `lm_studio`.
- Nilainya harus ada di daftar `PROVIDER_KINDS` di `fingerprint.py`. Daftar itu selaras dengan `LlmProviderNames` di `backend/onyx/llm/constants.py`, yang menjadi sumber `LLMProvider.provider` (CODE-VERIFIED: `models.py`).
- Tes drift membandingkan daftar kode dengan sumber Onyx. Tes itu membaca berkas sebagai teks, tanpa mengimpor Onyx.
- Nilai kelas kepercayaan (`EXTERNAL`, `ENTERPRISE_SAFE`, `PRIVATE`) ditolak sebagai `provider_kind`, tanpa membedakan huruf besar atau kecil.
- Jenis provider tidak pernah memberi status PRIVATE. Provider bernama `ollama` tetap EXTERNAL tanpa bukti verifikasi.
- `ProviderType` hanya dipakai untuk kelas kepercayaan (nilai `trust_class`), tidak untuk identitas provider.

**4.2 Validasi dan normalisasi endpoint. Tidak ada penghapusan diam-diam.**
- Tolak `api_base` yang memuat userinfo.
- Tolak `api_base` yang memuat query string.
- Tolak `api_base` yang memuat fragment.
- Jika ditolak, perubahan tidak disimpan. Ini aturan validasi di jalur tulis.
- Normalisasi yang diizinkan: skema dan host dalam huruf kecil, port eksplisit, path persis seperti tertulis.
- Hash: SHA-256 atas `endpoint_salt || endpoint_normalized`.
- Allowlist query kosong. Jika kelak ada parameter yang diizinkan, parameter itu harus dideklarasikan, masuk fingerprint secara eksplisit, dan memerlukan revisi serialisasi (fp-v2) dengan keputusan baru.

**Path dan trailing slash. OPEN (Part 2 §12 butir 14).** Perilaku yang teramati pada isolasi Stage C (commit `0c02205`, `normalize_endpoint` di `providers/fingerprint.py`): path diterima persis seperti tertulis. `https://h.example/v1` dan `https://h.example/v1/` menghasilkan fingerprint berbeda. Ini perilaku implementasi isolasi, bukan kebijakan yang disetujui. Kebijakan trailing slash belum diputuskan.

Perbedaan yang sudah teramati terhadap Onyx: jalur penulisan `api_base` di Onyx menghapus spasi dan trailing slash sebelum menyimpan (`.strip().rstrip("/")`, misalnya `backend/onyx/server/manage/llm/api.py`). Dengan demikian nilai yang tersimpan di Onyx dapat berbeda dari input mentah yang dipakai untuk fingerprint HNYDAQD. Penghapusan diam-diam itu bertentangan dengan judul 4.2. Ketidaksesuaian ini belum diselesaikan. Onyx tidak diubah pada tahap ini, dan penyelarasan menjadi syarat sebelum integrasi produksi (Tahap G).

**Lifecycle salt.**
- Satu salt acak 16 byte dibuat sekali per provider, saat provider dibuat.
- Salt disimpan secara persisten dan dipakai ulang untuk setiap penghitungan fingerprint provider itu.
- Penghitungan fingerprint (`compute_fingerprint`) tidak pernah membuat salt baru. Pemanggil wajib memberikan salt.
- Salt hilang, salah tipe, atau salah panjang menghasilkan penolakan (`ConfigRejected`). Status efektif yang bergantung padanya menjadi EXTERNAL.
- **Penyimpanan salt belum diimplementasikan.** Itu tanggung jawab Stage F. Sampai Stage F, lifecycle di atas hanya kontrak, bukan perilaku yang sudah dibuktikan.
- Tes deterministik membuktikan bahwa salt yang sama menghasilkan fingerprint yang sama. Tes itu tidak membuktikan bahwa aplikasi memakai salt yang sama setelah restart, perubahan konfigurasi, atau pemulihan basis data.

**Batas salt.** Salt hanya mencegah perhitungan awal. Pembaca basis data yang punya daftar tebakan tetap bisa memverifikasi tebakan. Endpoint bukan rahasia, dan batas ini diterima. Token atau kredensial tidak boleh berada di endpoint. Penolakan userinfo dan query di 4.2 menegakkan hal ini.

**4.3 Serialisasi.** JSON kanonik. Kunci diurutkan. Tanpa spasi. UTF-8. Diawali tag `fp-v2`. Hash fingerprint: SHA-256. Fingerprint `fp-v1` tidak kompatibel dengan `fp-v2` dan tidak boleh dibandingkan dengannya. Tidak ada mekanisme migrasi fingerprint tersimpan, karena belum ada penyimpanan (Stage F).

**4.4 Aturan.** Perubahan satu field saja menghasilkan fingerprint baru dan config version baru. Versi serialisasi berubah hanya dengan keputusan baru.

**4.5 Dependensi data.** Field `declared_*`, `network_profile_id`, dan `config_version` belum ada di basis data (CODE-VERIFIED: `LLMProvider` punya `api_base`, tidak punya field ini). Penyimpanannya perlu migrasi (tahap F). `provider_kind` juga belum punya kolom terpisah. `LLMProvider.provider` sudah ada (CODE-VERIFIED: `models.py`) dan menjadi sumber nilai `provider_kind` setelah validasi 4.1a.

**4.6 Kode terkait (CODE-VERIFIED):**
- `backend/onyx/db/models.py`: `api_base`.
- `backend/onyx/db/llm.py`: penulisan `api_base`. Daftar penulis lain belum lengkap (UNVERIFIED).
- `backend/hnydaqd/providers/onyx.py`: klasifikasi berdasarkan nama.

---

## 5. Spesifikasi B: status efektif (fail-closed)

**5.1 Aturan.** Status efektif PRIVATE hanya jika semua ini benar, dihitung saat dibaca. `now` pada bagian ini adalah waktu evaluasi status verifikasi, yang diambil saat status dibaca. Ini berbeda dari waktu pemeriksaan challenge (`now` di 6.5 langkah 2). Keduanya tidak saling menggantikan:
1. Status tersimpan = VERIFIED.
2. Waktu evaluasi status (`now`, lihat di atas) `< expires_at`.
3. Fingerprint tersimpan = fingerprint dari konfigurasi saat ini (dihitung ulang dari baris yang dibaca).
4. `config_version` tersimpan = `config_version` saat ini.
5. `endpoint_salt` tersedia dengan panjang 16 byte, dan versi serialisasi `fp-v2` dikenal.
6. Dua persetujuan tertutup (CLOSED_VERIFIED) tersimpan, dan lolos aturan 6.5.
7. Status COMMITTED_EXTERNAL: COMMIT eksternal telah diakui sink untuk perubahan yang melahirkan status ini (lihat 7.3).
8. Status pencabutan kunci yang menandatangani persetujuan tersebut dinilai menurut kebijakan pencabutan yang masih OPEN (lihat 6.6 dan Part 2 §12 butir 8). Dokumen ini belum menetapkan apakah `revoked_at` yang terisi menolak segera atau hanya berlaku sejak waktu tersebut. Perilaku implementasi isolasi Stage C saat ini: `approval_signature.py` menolak setiap tanda tangan dengan `revoked_at` terisi (reason `key_revoked`), termasuk `revoked_at` di masa depan. Ini perilaku implementasi, bukan kebijakan yang disetujui. Butir ini tetap OPEN (lihat 6.8).

**Validasi tipe runtime (fail-closed).** Setiap input dicek tipenya saat runtime, tidak hanya lewat anotasi:
- Status dan status commit harus anggota enum asli. String dengan nilai yang sama tidak diterima.
- `challenge_closed`, `register_entry_active`, dan `key_revoked` harus `bool` asli. Nilai truthy atau falsy lain (`"yes"`, `1`, `""`, `None`) menghasilkan EXTERNAL.
- `now` dan `expires_at` harus `datetime` dengan zona waktu. Datetime naive ditolak. Tipe salah menghasilkan EXTERNAL tanpa exception.
- `approvers` harus tuple berisi tepat dua `ApproverEvidence`.
- `config_version` harus `int` asli, bukan `bool`.
- `issued_at` harus dibuat oleh server dan disimpan bersama status verifikasi. Pemanggil tidak boleh mengirimkannya. `now` harus berasal dari waktu server, bukan dari argumen pemanggil yang dipercaya begitu saja. Kedua nilai harus timezone-aware dan dalam UTC.
- Hasil dinyatakan sebagai `trust_class` (`ProviderType`: EXTERNAL, ENTERPRISE_SAFE, atau PRIVATE). Pemanggil tidak dapat menyatakan PRIVATE. Nilai PRIVATE hanya dihasilkan jika kedelapan syarat di atas terpenuhi.

Jika salah satu gagal, status efektif EXTERNAL. Tidak ada kondisi yang menghasilkan PRIVATE dari nama, dari `HNYDAQD_PRIVATE_LLM_PROVIDERS`, atau dari status tanpa fingerprint yang cocok.

**5.2 Batas masa berlaku.** `expires_at` maksimum `issued_at + 30 hari`. `issued_at` dibuat oleh server (lihat 6.10). Disetujui sebagai arah desain. Diimplementasikan secara terisolasi di Stage C (commit `0c02205`; `MAX_VERIFICATION_VALIDITY` dan `issued_at` di `providers/effective_status.py`; diuji di `tests/test_provider_effective_status.py`). Belum diintegrasikan ke produksi. Provenance `issued_at` dari server belum terbukti (UNVERIFIED): pada fungsi isolasi, `issued_at` adalah input pemanggil. Untuk status verifikasi: format rusak, waktu tidak valid, atau `issued_at > now` menghasilkan EXTERNAL. Untuk challenge, aturan waktu tidak menghasilkan EXTERNAL, karena challenge tidak memiliki kelas kepercayaan. Challenge yang belum berlaku (`now < issued_at`) dan challenge yang kedaluwarsa (`now >= expires_at`) menyebabkan tanda tangan ditolak (lihat 6.6). Tidak ada toleransi skew untuk memperpanjang masa berlaku.

**5.3 Pembatalan konsisten, dua lapis:**
- Lapis 1: saat `LLMProvider` diubah, dalam transaksi yang sama dengan intent audit (lihat 7.3), `config_version` naik dan status verifikasi lama menjadi REVERIFY_REQUIRED.
- Lapis 2: saat dibaca, fingerprint dihitung ulang dan dibandingkan. Ini menangkap perubahan langsung di basis data yang tidak lewat lapis 1.

**5.4 Pemanggil yang harus memakai status efektif (CODE-VERIFIED):**
- `backend/hnydaqd/providers/router.py`: ceiling per kelas provider.
- `backend/hnydaqd/policy/retrieval.py`: `provider_ceiling`.
- `backend/hnydaqd/policy/user_files.py`: guard file chat.
- `backend/hnydaqd/policy/indexing.py`.
- Daftar ini mungkin tidak lengkap (UNVERIFIED).

**5.5 Snapshot per permintaan.** Status efektif dihitung sekali per permintaan. Objek provider yang sudah dihitung dipakai untuk keputusan klasifikasi dan untuk pemanggilan provider di permintaan yang sama. Kode tidak boleh membaca ulang konfigurasi di tengah permintaan. Pendekatan ini dimaksudkan untuk mengurangi celah antara pemeriksaan dan penggunaan (time-of-check/time-of-use) dalam satu permintaan.

**5.6 Dampak yang sudah diketahui:**
- Perilaku target setelah integrasi jalur baca (Tahap H), belum aktif dan belum diverifikasi dalam runtime: `ollama`, `ollama_chat`, dan `lm_studio` turun ke EXTERNAL sampai ada bukti.
- Perilaku target setelah integrasi jalur baca (Tahap H), belum aktif dan belum diverifikasi dalam runtime: `HNYDAQD_PRIVATE_LLM_PROVIDERS` tidak lagi menjadi dasar pemberian status PRIVATE.
- Saat ini, menurut kode produksi, ketiga jenis provider lokal itu masih dinilai PRIVATE oleh klasifikasi berbasis nama (CODE-VERIFIED, `providers/onyx.py`).

---

## 6. Spesifikasi C: challenge, persetujuan, dan tanda tangan

**6.1 Algoritma.** Ed25519 dengan library `cryptography`. Dependensi ini sudah dideklarasikan di `backend/requirements/default.txt` (CODE-VERIFIED). Tidak ada kriptografi buatan sendiri.

**6.2 Challenge (dikeluarkan server).** Field:
- `challenge_id`
- `provider_id`, `config_version`, `fingerprint_hash`
- `requester_id` (`User.id` dari sesi server; tidak berubah setelah challenge dibuat)
- `issued_at` dan `expires_at` (waktu server)
- `challenge_nonce` (32 byte acak, dibuat server)
- `state`: OPEN, ONE_SIGNED, CLOSED_VERIFIED, EXPIRED, SUPERSEDED

TTL challenge: usulan 15 menit. Nilai final belum ditetapkan.

`issued_at`, `expires_at`, dan `requester_id` dibaca dari record challenge tepercaya. Ketiganya tidak boleh diubah setelah record dibuat. Jaminan integritas ditetapkan di 6.12 dan belum terbukti.

**6.3 Payload yang ditandatangani (V2).** Serialisasi kanonik dengan tag domain `HNYDAQD-PROVIDER-APPROVAL-V2` dan field:
- `challenge_id`, `challenge_nonce`
- `requester_id` (`User.id` dari record challenge)
- `fingerprint_hash`, `provider_id`, `config_version`
- `approver_id`, `key_id`

`issued_at` dan `expires_at` tidak termasuk payload V2. Keduanya dibaca dari record challenge tepercaya yang sama dengan `requester_id`, dan integritasnya bergantung pada kontrol di 6.12. Penambahan keduanya ke payload hanya dipertimbangkan jika jaminan 6.12 tidak cukup.

Status: V2 adalah desain yang disetujui, belum diimplementasikan. Implementasi isolasi yang ada di commit `0c02205` memakai V1: tag `HNYDAQD-PROVIDER-APPROVAL-V1` dan tanpa `requester_id` (golden vector di `tests/test_provider_approval_signature.py`). Kode V1 tidak boleh disebut sebagai V2. Perubahan kode ke V2 memerlukan persetujuan terpisah.

Payload tidak berisi waktu dari perangkat approver. Tag domain dirancang untuk mencegah penggunaan ulang tanda tangan dalam konteks yang berbeda, dengan asumsi verifier memvalidasi tag tersebut.

**6.4 Nonce berlaku per challenge, bukan per tanda tangan.** Nonce tidak habis setelah tanda tangan pertama. Nonce habis hanya saat challenge menjadi CLOSED_VERIFIED, EXPIRED, atau SUPERSEDED. Dengan begitu, approver kedua bisa menandatangani challenge yang sama.

**6.5 Penutupan challenge: tepat dua persetujuan, atomik.** Setiap pengiriman tanda tangan dijalankan dalam satu transaksi:
1. Kunci baris challenge (`SELECT ... FOR UPDATE`).
2. Periksa state: hanya OPEN atau ONE_SIGNED yang menerima tanda tangan. `now` diambil dari sumber waktu server tepercaya setelah lock challenge diperoleh. Periksa bahwa `now` berada dalam `[issued_at, expires_at)`. Di luar rentang itu, tanda tangan ditolak dengan alasan `challenge_not_yet_valid` atau `challenge_expired`. Keputusan ini tidak mengubah state challenge.
3. Periksa `config_version` dan `fingerprint_hash` sama dengan kondisi provider saat ini. Nilai ini dibaca dalam transaksi yang sama. Pembacaan tersebut belum menjamin konsistensi terhadap perubahan bersamaan: pada isolasi READ COMMITTED PostgreSQL, pernyataan berikutnya dapat melihat perubahan yang sudah di-commit transaksi lain (UNVERIFIED untuk sistem ini). Jaminan konsistensi tunduk pada OPEN DESIGN REQUIREMENT konsistensi transaksi di 6.5. Jika konsistensi tidak dapat dibuktikan, verifikasi gagal tertutup.
4. Verifikasi tanda tangan dan semua syarat 6.6.
5. Simpan baris tanda tangan. Constraint unik `(challenge_id, approver_id)` dan `(challenge_id, key_id)` menolak duplikat.
6. Jika ini tanda tangan valid pertama: state menjadi ONE_SIGNED.
7. Jika ini tanda tangan valid kedua dan berbeda approver serta kunci: state menjadi CLOSED_VERIFIED dalam transaksi yang sama.
8. Tanda tangan ketiga, atau tanda tangan setelah CLOSED_VERIFIED, ditolak.
9. Replay tanda tangan yang sama ditolak oleh constraint unik. Tidak ada perubahan state.

Dua pengiriman yang bersamaan: row lock membuat hanya satu yang menutup challenge. Pengiriman kedua menunggu, lalu melihat state CLOSED_VERIFIED dan ditolak. Lock ini hanya berlaku pada baris challenge. Ia tidak mengunci `LLMProvider` atau register kunci.

**OPEN DESIGN REQUIREMENT: konsistensi transaksi.** Mekanisme lock, isolation level, urutan lock, dan koordinasi transaksi belum ditetapkan sebagai solusi final. Persyaratan yang wajib dipenuhi sebelum integrasi produksi:
- Record challenge, konfigurasi provider beserta `config_version`, fingerprint konfigurasi, dan register kunci beserta status pencabutannya harus konsisten terhadap satu kondisi yang dapat dibuktikan.
- Perubahan konfigurasi setelah pembacaan dan sebelum commit: challenge menjadi SUPERSEDED (6.8). Tanda tangan yang sedang diverifikasi tidak boleh diterima berdasarkan konfigurasi lama.
- Pencabutan kunci setelah pembacaan dan sebelum commit: akibatnya mengikuti kebijakan pencabutan yang masih OPEN (Part 2 §12 butir 8). Persyaratan konsistensi transaksi di atas tidak memilih kebijakan itu.
- Batas waktu challenge hingga commit tunduk pada OPEN DESIGN REQUIREMENT batas waktu challenge di bawah ini.
- Validitas kunci (`valid_from`, `valid_to`) dievaluasi pada `now` langkah 2. Status pencabutan (`revoked_at`) dibaca pada waktu yang sama, dengan aturan yang mengikuti kebijakan pencabutan yang masih OPEN (Part 2 §12 butir 8). Pencabutan yang terjadi setelah pemeriksaan dan sebelum commit tercakup oleh persyaratan konsistensi, tetapi akibatnya mengikuti butir 8 dan butir 19. Tidak ada jaminan bahwa pencabutan tersebut terdeteksi sebelum commit.
- Mekanisme lock, isolation level, urutan lock, dan koordinasi transaksi harus ditetapkan dan diuji.
- Jika konsistensi tidak dapat dibuktikan, verifikasi gagal tertutup.

Status: OPEN. Persyaratan ini bukan jaminan keamanan yang sudah diterapkan.

**OPEN DESIGN REQUIREMENT: batas waktu challenge hingga commit.** Dokumen ini membedakan empat waktu. Istilah berikut dipakai konsisten di 6.5, 6.6, dan 6.10:
- Waktu penerimaan: saat server menerima permintaan tanda tangan. Waktu ini bukan dasar validitas.
- Waktu pemeriksaan (`now`): nilai yang diambil dari sumber waktu server tepercaya setelah lock challenge diperoleh (langkah 2). Nilai ini menjadi dasar validitas challenge dan kunci di 6.6.
- Waktu verifikasi: interval langkah 2 sampai 4. Nilai `now` tidak diperbarui selama interval ini.
- Waktu commit: saat transaksi menyimpan baris tanda tangan dan state.

Pemeriksaan `now` pada langkah 2 hanya menjamin bahwa challenge berlaku pada waktu verifikasi. Challenge dapat kedaluwarsa setelah langkah 2 dan sebelum commit, misalnya jika langkah 3 sampai 5 berjalan lama. Durasi antara langkah 2 dan commit belum diukur (UNVERIFIED). Mengambil `now` setelah lock tidak menyelesaikan persoalan ini. Langkah itu hanya menghindari waktu yang terlalu lama sebelum lock. Aplikasi juga belum tentu mengetahui waktu commit sebelum commit selesai (UNVERIFIED).

Belum ada aturan yang menetapkan apakah batas kedaluwarsa harus diperiksa ulang sebelum commit, atau apakah transaksi harus dibatalkan jika challenge kedaluwarsa sebelum commit. Pilihan yang perlu dianalisis, belum dipilih: (a) pemeriksaan waktu hanya saat verifikasi; (b) pemeriksaan ulang tepat sebelum commit; (c) batas durasi transaksi. Sampai diputuskan, persyaratan ini tidak boleh dianggap terpenuhi.

Status: OPEN. Dokumen ini tidak menetapkan kebijakan baru untuk waktu commit.

**OPEN DESIGN REQUIREMENT: transisi ke EXPIRED.** Mekanisme yang mengubah state challenge menjadi EXPIRED belum ditentukan. Dokumen ini tidak menetapkan scheduler atau background worker. Selama mekanisme itu belum disetujui, challenge yang kedaluwarsa tetap ditolak oleh pemeriksaan waktu di langkah 2, tanpa perubahan state.

**6.6 Syarat setiap tanda tangan (semua wajib):**
- Tag domain benar.
- `challenge_nonce` dan `challenge_id` dari payload cocok dengan record challenge yang berstatus OPEN atau ONE_SIGNED. Sumber pembanding: nilai yang ditandatangani dibandingkan dengan nilai pada record challenge.
- `fingerprint_hash` dan `config_version` dari payload sama dengan nilai pada record challenge, dan sama dengan nilai konfigurasi provider saat verifikasi. Sumber konfigurasi saat verifikasi dibaca sesuai OPEN DESIGN REQUIREMENT konsistensi transaksi di 6.5.
- Waktu pemeriksaan (`now`, langkah 2 di 6.5) berada dalam `[issued_at, expires_at)` dari record challenge tepercaya (lihat 6.2 dan 6.12). Waktu penerimaan tidak dipakai sebagai dasar.
- `key_id` aktif pada waktu pemeriksaan (`now`, langkah 2 di 6.5): `valid_from <= now < valid_to`. Status pencabutan (`revoked_at`) dibaca pada waktu yang sama, dengan aturan yang mengikuti kebijakan pencabutan OPEN di Part 2 §12 butir 8. Dokumen ini belum menetapkan apakah `revoked_at` yang terisi menolak segera atau hanya berlaku sejak waktu tersebut. Pembacaan register kunci ini tunduk pada OPEN DESIGN REQUIREMENT konsistensi transaksi dan batas waktu hingga commit di 6.5.
- `approver_id` terikat ke `key_id` tersebut di register kunci.
- Tanda tangan Ed25519 valid terhadap payload.
- `requester_id` dalam payload sama dengan `requester_id` pada record challenge. Perbandingan memakai `User.id`, bukan email.
- `approver_id` punya entri register independensi yang aktif (lihat 9.2).
- Identitas internal approver (`User.id` dari sesi server) bukan identitas internal requester. Perbandingan memakai identitas internal yang stabil, bukan email atau nama tampilan. Identitas diambil dari sesi server, tidak dari body API. Ini arah desain yang disetujui, belum diimplementasikan.
- Identitas internal approver bukan orang yang mengubah konfigurasi (`config_changer_id`), dengan aturan perbandingan yang sama.

**6.7 Aturan pasangan persetujuan.**
- Dua tanda tangan dari `approver_id` berbeda.
- Dua tanda tangan dari `key_id` berbeda.
- Kedua `approver_id` punya entri register aktif dan berbeda.
- Jika salah satu gagal, challenge tidak menutup. Status provider tetap PENDING atau EXTERNAL.

**6.8 Pembatalan:**
- Perubahan `config_version` atau fingerprint membuat semua challenge untuk versi lama SUPERSEDED. Semua tanda tangan pada challenge itu tidak berlaku.
- Pencabutan kunci yang menandatangani challenge CLOSED_VERIFIED. Status: OPEN, belum diputuskan (Part 2 §12 butir 8). Dua opsi dicatat tanpa dipilih:
  - (i) Segera gagal-tertutup (usulan): status provider yang bergantung pada kunci itu menjadi EXTERNAL saat dibaca, sejak pencabutan tercatat. Alasan usulan: kepercayaan pada kunci itu tidak lagi bisa dibuktikan.
  - (ii) Berlaku sejak `revoked_at`: status tetap berlaku sampai waktu pemeriksaan mencapai `revoked_at`.
  - Perilaku implementasi isolasi Stage C saat ini, bukan kebijakan yang disetujui: `approval_signature.py` menolak setiap tanda tangan dengan `revoked_at` terisi (reason `key_revoked`), termasuk `revoked_at` di masa depan. Untuk jalur ini perilakunya sama dengan opsi (i). `effective_status.py` hanya menerima `key_revoked` sebagai boolean dari pemanggil dan tidak menghitung waktu. Tes yang ada (`test_revoked_key_is_rejected`) hanya menguji `revoked_at` di masa lalu. Tes itu tidak memilih opsi, dan kasus masa depan belum diuji. Butir ini tetap OPEN.
- Pencabutan dicatat di audit (protokol 7).

**6.9 Register kunci publik.** Field: `approver_id`, `key_id`, kunci publik, `valid_from`, `valid_to`, `revoked_at`, referensi register independensi. Aplikasi hanya membaca. Tata kelola perubahan ada di 9.4.

**6.10 Waktu tepercaya.** Semua waktu yang menentukan keputusan adalah waktu server:
- `issued_at` dan `expires_at` challenge.
- Waktu pemeriksaan (`now`) yang diambil setelah lock challenge (6.5 langkah 2). Waktu penerimaan dan waktu commit tidak menjadi dasar validitas kecuali diputuskan di OPEN DESIGN REQUIREMENT batas waktu hingga commit (6.5).
- Validitas kunci (`valid_from`, `valid_to`) dievaluasi pada waktu pemeriksaan yang sama (6.5 langkah 2). Cara `revoked_at` dibandingkan dengan waktu tersebut mengikuti kebijakan pencabutan yang masih OPEN (Part 2 §12 butir 8).
- Waktu yang dipakai untuk `expires_at` status verifikasi.

Waktu perangkat approver tidak dipakai untuk keputusan apa pun. Sumber waktu server harus tepercaya. Konfigurasi sinkronisasi waktu belum diverifikasi (UNVERIFIED). Waktu UTC dari sumber server tepercaya. Toleransi skew nol. Pada fungsi isolasi Stage C, `issued_at` dan `now` diterima sebagai input pemanggil. Provenance dari server belum terbukti (UNVERIFIED) dan belum diuji di produksi. Untuk status verifikasi, `issued_at > now` menghasilkan EXTERNAL. Untuk challenge, `issued_at > now` berarti challenge belum berlaku dan tanda tangan ditolak. Sinkronisasi jam antarnode adalah syarat operasional (9.11). Waktu pemeriksaan (`now`) diambil dari sumber waktu server tepercaya setelah lock challenge diperoleh (6.5 langkah 2), bukan dari permintaan API.

**6.11 Alat penandatangan.** Berjalan di luar aplikasi. Kontraknya:
- Menerima payload challenge.
- Mengurai payload dan menampilkan ke approver: `provider_id`, `provider_kind`, endpoint ternormalisasi (host, port, path; tanpa userinfo, karena query dan userinfo sudah ditolak di 4.2), `model_name`, `network_profile_id`, `declared_logging_policy`, `declared_storage_policy`, `declared_retention`, `fingerprint_hash`, `requester_id` (dibaca dari record challenge yang sama dengan `challenge_id` yang ditandatangani), `key_id`, dan batas waktu challenge (`issued_at` dan `expires_at`, dibaca dari record challenge tepercaya berdasarkan `challenge_id`). Batas waktu ditampilkan, tetapi tidak ditandatangani. Approver hanya dapat memeriksa nilai ini, bukan membuktikan bahwa nilai itu asli. Jaminan keasliannya bergantung pada persyaratan 6.12 yang masih OPEN.
- Menghitung ulang fingerprint dari field yang ditampilkan. Jika hasilnya tidak sama dengan `fingerprint_hash` dalam payload, alat menolak menandatangani.
- Meminta konfirmasi eksplisit dari approver.
- Menandatangani hanya setelah konfirmasi. Kunci privat tidak keluar dari perangkat atau modul pengaman.

Batas: tampilan hanya membantu approver memeriksa konfigurasi yang dideklarasikan. Tampilan tidak membuktikan perilaku provider yang sebenarnya. Rantai pasok alat ini juga harus dikendalikan (UNVERIFIED).

**6.12 Integritas record challenge. OPEN DESIGN REQUIREMENT.** Verifier wajib membaca `requester_id`, `issued_at`, dan `expires_at` dari record challenge yang sama, dalam transaksi yang mengunci baris (6.5 langkah 1). Locking hanya melindungi selama transaksi. Ia tidak menjamin immutability setelah transaksi selesai. Syarat yang harus ditetapkan sebelum implementasi:
- Hanya proses server yang berwenang yang boleh menulis record, dengan peran basis data terbatas.
- `requester_id`, `issued_at`, `expires_at`, `challenge_nonce`, dan `fingerprint_hash` harus immutable setelah challenge dibuat.
- Kolom `state` dikecualikan, karena memiliki transisi yang sah (ONE_SIGNED, CLOSED_VERIFIED, SUPERSEDED, dan EXPIRED; lihat 6.5 dan 6.8).
- Mekanisme penegakan immutability (constraint, trigger, atau tidak adanya jalur UPDATE untuk kolom tersebut) belum ditetapkan dan belum terbukti (UNVERIFIED).
- Status: OPEN DESIGN REQUIREMENT. Ini bukan jaminan keamanan yang sudah diterapkan.
- Perubahan record, jika ada, dicatat di audit.
- Sumber waktu untuk `issued_at` adalah server (6.10).
Jika salah satu syarat tidak dapat dibuktikan, record tidak dianggap tepercaya dan tanda tangan ditolak.

**Daftar reason code isolasi Stage C (commit `0c02205`).** Nama di bawah ini sama dengan string di kode. Ini kontrak isolasi, bukan API produksi. Kode yang tidak tercantum di sini tidak ada di kode.

Verifikasi tanda tangan (`providers/approval_signature.py`, `verify_approval` dan helper-nya):
- Tipe dan format: `payload_type_invalid`, `signature_format_invalid`, `challenge_type_invalid`, `key_type_invalid`, `context_type_invalid`, `time_invalid`, `domain_tag_invalid`, `fingerprint_format_invalid`, `public_key_invalid`, `signature_invalid`.
- Challenge: `challenge_state_not_open`, `challenge_id_mismatch`, `nonce_mismatch`, `provider_id_mismatch`, `fingerprint_mismatch`, `config_version_mismatch`, `challenge_expired`, `challenge_not_yet_valid`.
- Kunci dan approver: `key_id_mismatch`, `approver_binding_mismatch`, `key_not_active`, `key_revoked`, `approver_is_requester`, `approver_is_config_changer`, `independence_entry_inactive`.
- Helper terpisah: `validate_nonce` mengembalikan `nonce_type_invalid` atau `nonce_length_invalid`. `validate_challenge_window` mengembalikan `time_invalid`, `challenge_window_empty`, atau `ttl_exceeds_limit`.

Status efektif (`providers/effective_status.py`, `evaluate_effective_status`):
- Input dan waktu: `status_missing`, `status_type_invalid`, `snapshot_type_invalid`, `clock_type_invalid`, `clock_not_timezone_aware`, `clock_timezone_error`, `current_config_invalid`, `expiry_type_invalid`, `expiry_not_timezone_aware`, `expiry_timezone_error`, `expired`, `issued_at_type_invalid`, `issued_at_not_timezone_aware`, `issued_at_timezone_error`, `issued_at_in_future`, `validity_window_empty`, `validity_exceeds_limit`.
- Status dan versi: `status_not_verified`, `unknown_fingerprint_version`, `fingerprint_type_invalid`, `fingerprint_mismatch`, `config_version_type_invalid`, `config_version_mismatch`, `commit_type_invalid`, `commit_not_committed_external`.
- Bukti persetujuan: `approval_missing`, `approval_type_invalid`, `challenge_not_closed`, `bool_field_invalid`, `approval_fingerprint_mismatch`, `approval_config_version_mismatch`, `approver_count_not_two`, `approvers_not_distinct`, `keys_not_distinct`, `identity_missing`, `register_entry_inactive`, `key_revoked`, `approver_is_requester_or_changer`.

Catatan: `fingerprint_mismatch` dan `key_revoked` muncul di dua modul dengan arti yang sama. `key_revoked` di status efektif bergantung pada boolean dari pemanggil. Pada `verify_approval`, setiap reason menolak tanda tangan. Pada `evaluate_effective_status`, setiap reason membuat status EXTERNAL. Tidak ada reason yang menghasilkan PRIVATE.

---

## 7. Spesifikasi D: audit provider sinkron (dua fase, dengan COMMIT eksternal)

**7.1 Kontrak sink.** Sink harus:
- Append-only. UPDATE dan DELETE ditolak oleh sink, bukan oleh aplikasi.
- Memberi nomor urut `sink_seq` untuk setiap append.
- Idempoten terhadap `record_id`: append ulang dengan `record_id` sama mengembalikan receipt yang sama.
- Mengembalikan receipt bertanda tangan (`record_id`, `sink_seq`, hash catatan, waktu sink) yang disimpan aplikasi.
- Memberi read-back terbatas: kredensial aplikasi hanya bisa membaca receipt untuk `record_id` yang ditulisnya sendiri. Tidak ada daftar, ekspor, atau pembacaan massal lewat kredensial aplikasi.
- Memakai kredensial terpisah untuk aplikasi, yang hanya bisa append dan membaca receipt sendiri.

Vendor atau produk sink belum dipilih (9.5).

**7.2 Isi catatan.** `record_id`, `phase` (INTENT, COMMIT, ABORT), `challenge_id` (jika ada), `provider_id`, `provider_kind`, `trust_class_before` dan `after`, `config_version_before` dan `after`, `endpoint_digest_before` dan `after`, `fingerprint_before` dan `after`, `status_before` dan `after`, `operator_id` (terautentikasi, bernama), `timestamp` (waktu server), `change_kind`, dan `sink_seq`.

Tidak boleh ada: URL, kredensial, isi prompt, isi dokumen, atau nilai kunci.

**7.3 Protokol dua fase dengan COMMIT eksternal:**
1. Tulis INTENT(R) ke sink. Tunggu receipt dengan `sink_seq` N. Tanpa receipt, berhenti. Tidak ada perubahan lokal.
2. Dalam satu transaksi lokal: kunci baris `LLMProvider`, periksa `config_version` sama dengan yang diusulkan, terapkan perubahan, naikkan `config_version`, tandai status lokal COMMIT_PENDING_EXTERNAL dengan referensi R. Komit.
3. Tulis COMMIT(R) ke sink. Tunggu receipt. Setelah receipt diterima, tandai status lokal COMMITTED_EXTERNAL.
4. Jika langkah 2 gagal: tulis ABORT(R) ke sink.

Hanya COMMITTED_EXTERNAL yang bisa menjadi dasar VERIFIED dan PRIVATE. COMMIT_PENDING_EXTERNAL dihitung sebagai EXTERNAL (lihat 5.1 butir 7).

Urutan ini memilih risiko yang bisa direkonsiliasi. "Intent tanpa commit lokal" dibersihkan lewat ABORT atau rekonsiliasi. "Commit lokal tanpa COMMIT eksternal" tidak pernah menjadi PRIVATE.

**7.4 Kegagalan dan perilaku.**

| Kejadian | Perilaku |
|---|---|
| Sink tidak bisa dijangkau sebelum INTENT | Perubahan ditolak. Tidak ada perubahan lokal. |
| Sink timeout setelah menerima INTENT | Perubahan ditolak. Retry INTENT dengan `record_id` sama (idempoten). |
| Receipt INTENT hilang | Retry dengan `record_id` sama. Sink mengembalikan receipt yang sama. |
| Komit lokal gagal setelah INTENT | ABORT(R) ditulis. Jika ABORT gagal, rekonsiliasi menandai INTENT yatim. |
| Komit lokal berhasil, COMMIT(R) gagal | Status COMMIT_PENDING_EXTERNAL, dihitung EXTERNAL. Retry COMMIT(R) idempoten. Rekonsiliasi jika retry gagal. |
| Proses mati setelah INTENT, sebelum komit lokal | Rekonsiliasi: INTENT tanpa komit lokal menjadi ABORT. |
| Proses mati setelah komit lokal, sebelum COMMIT(R) | Perubahan lokal sudah committed. Status tetap COMMIT_PENDING_EXTERNAL, dihitung EXTERNAL. Rekonsiliasi mendeteksi kondisi ini. COMMIT(R) dicoba ulang dengan `record_id` yang sama. Jangan menulis ABORT untuk perubahan lokal yang sudah committed. Provider tetap EXTERNAL sampai receipt COMMIT diverifikasi. |
| Sink hilang setelah COMMIT(R) diterima | Bukti tetap ada di receipt. Tidak ada tindakan khusus selain pemulihan sink. |

**7.5 Rekonsiliasi.** Pekerjaan berkala. Membandingkan INTENT dan COMMIT di sink dengan state di basis data. Rekonsiliasi tidak memperbaiki data otomatis. Ia melaporkan ketidakcocokan dan memicu tindakan manusia. Frekuensi dan pemilik proses belum ditetapkan (9.2, 9.5).

**7.6 Batas atomisitas.** Transaksi lokal atomik. Bukti eksternal tidak atomik dengan transaksi lokal. Keduanya dibedakan. Jendela kegagalan ada di 7.4.

**7.7 Tabel lokal dan hash chain lokal.** Bukan tamper-proof. Keduanya hanya lapisan tambahan. Bukti utama adalah receipt dan COMMIT di sink eksternal, serta anchor di luar host (SD-012).

**7.8 Outbox.** Tidak dipakai untuk audit provider. Outbox ditulis di basis data yang sama, sehingga administrator basis data bisa menghapusnya sebelum dikirim. Outbox hanya dipertimbangkan untuk audit biasa yang asinkron.

**7.9 Ketergantungan operasional.** Ketersediaan perubahan provider bergantung pada sink (9.6).

---

## 8. Spesifikasi E: HMAC, signature, dan pemulihan kunci

**8.1 Endpoint.** Di O3 tidak ada kunci rahasia runtime untuk endpoint. Hash endpoint memakai salt per provider (4.2). Ini menggantikan usulan HMAC runtime sebelumnya.

**8.2 Lingkup pemulihan 2-dari-3 (DISETUJUI, D3).**
- Kunci privat approver tidak boleh dibagi 2-dari-3. Pembagian membuat dua pemegang bisa menandatangani sebagai satu approver, dan itu merusak identitas bernama.
- Kunci privat approver dipulihkan dengan menerbitkan kunci baru dan mencabut kunci lama (8.4).
- 2-dari-3 hanya untuk rahasia non-personal yang memang butuh pemulihan. Kandidat rahasia non-personal untuk pemulihan ditentukan melalui keputusan operasional terpisah.
- Skema pemulihan tidak boleh dipakai untuk menggantikan dua identitas approver yang independen.

**8.3 Prosedur pemulihan 2-dari-3 (untuk rahasia non-personal).**
- Tiga bagian disimpan di tiga lokasi terpisah, dengan tiga pemegang yang independen menurut 9.2.
- Setiap bagian punya komitmen untuk verifikasi.
- Pemulihan memerlukan dua bagian valid. Pemulihan dicatat di sink (lewat protokol 7).
- Kehilangan satu bagian: bagian baru diterbitkan, bagian lama dinyatakan tidak berlaku, dan dicatat.
- Latihan pemulihan dilakukan di lingkungan terpisah. Jadwal belum ditetapkan.

**8.4 Rotasi dan pencabutan kunci approver.**
- Kunci baru dibuat dengan `key_id` baru, didaftarkan lewat 9.4.
- Kunci lama dicatat sebagai dicabut dengan `revoked_at`. Waktu pencatatan dan waktu berlaku pencabutan belum dibedakan dalam spesifikasi. Dampaknya mengikuti 6.8 dan Part 2 §12 butir 8 (OPEN).
- Tanda tangan historis tetap tercatat. Apakah tanda tangan itu tetap menjadi dasar status efektif setelah pencabutan belum diputuskan (Part 2 §12 butir 8).

**8.5 Yang tidak boleh dilakukan:**
- Menyimpan kunci privat approver di aplikasi, repositori, atau basis data.
- Menyebut tanda tangan sebagai bukti bahwa approver adalah manusia yang berbeda.

**8.6 Batas yang tidak bisa diselesaikan O3.** Jika aplikasi dikuasai, penyerang bisa mengalihkan `api_base` ke endpoint lain yang sudah disetujui dan mengirim data ke sana. Tanda tangan approver tidak mencegah ini. Perlindungan egress di luar host diperlukan (9.1).

---

**Akhir Bagian 1.** Bagian 9 sampai 14 ada di `PROVIDER_TRUST_SPEC_PART2.md`.
