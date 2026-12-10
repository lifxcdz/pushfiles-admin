# PushFiles Admin (web 2)

Panel admin terpisah untuk website PushFiles (web 1). Kedua website memakai **satu database Upstash Redis yang sama**.

## Pasang
1. Buat project Vercel baru dari folder ini (project kedua, bukan project web 1).
2. Isi Environment Variables seperti di `.env.example`. `UPSTASH_REDIS_REST_URL` dan `UPSTASH_REDIS_REST_TOKEN` harus **sama** dengan yang ada di web 1.
3. Deploy web 1 versi terbaru (zip web 1) supaya web 1 membaca pengaturan dari admin.
4. Buka alamat web 2, login dengan email + password, lalu masukkan kode 6 digit dari email.

## Fitur
- Dashboard: statistik harian (upload, file, login), total, rating.
- Pengguna: cari, blokir/buka blokir, sembunyikan profil publik.
- Kontrol situs: mode perawatan, pengumuman, batas upload per jam.
- Penilaian: lihat dan hapus rating.
- Aktivitas pengguna dan log tindakan admin.

## Keamanan
- Login: password + kode email (jika SMTP dan ADMIN_EMAILS diisi). Dibatasi 8 percobaan per 15 menit per IP.
- Cookie sesi terenkripsi AES-256-GCM, HttpOnly, SameSite=Strict, berlaku 12 jam.
- Semua aksi tulis wajib header khusus dan origin yang sama.
- Panel ini tidak pernah membaca token GitHub pengguna.
- Gunakan URL yang tidak mudah ditebak dan jangan bagikan password admin.
