# malscan-serverhosting

Pemindai malware/webshell untuk server hosting **cPanel** dan situs **WordPress**, dalam satu skrip Bash.
Dibuat dari pengalaman razia webshell & SEO-spam (judol) di server hosting nyata, 2025–2026.

**Default hanya-baca**: tanpa `--karantina`, tidak ada berkas yang diubah atau dipindah.

## Daftar isi

- [Fitur](#fitur)
- [Kebutuhan](#kebutuhan)
- [Pemasangan](#pemasangan)
- [Pemakaian](#pemakaian)
- [Contoh hasil](#contoh-hasil)
- [Cara kerja](#cara-kerja)
- [Alur kerja yang disarankan](#alur-kerja-yang-disarankan)
- [Contoh cron](#contoh-cron)
- [Pengawas judol (otomatis)](#pengawas-judol-otomatis)
- [Tips & masalah umum](#tips--masalah-umum)
- [Peringatan](#peringatan)

## Fitur

- Pindai berkas PHP (`.php`, `.phtml`, `.phar`, `.inc`, `.ico`, `.suspected`, …) dengan tanda tangan webshell/backdoor yang dikenal (FilesMan, b374k, IndoXploit, ALFA, WSO, `eval(base64_decode(...))`, `eval($_POST...)`, dll).
- Deteksi PHP di dalam `.ico`, PHP di `wp-content/uploads`, berkas PHP 0 byte, `.htaccess` yang disebar, `.htaccess` yang menjalankan `.txt`/`.jpg` sebagai PHP, webshell yang disimpan sebagai `.txt`, `auto_prepend_file` mencurigakan (termasuk yang tujuannya hilang atau kosong), dan `robots.txt` dengan sitemap domain asing.
- Deteksi backdoor di `wp-content/mu-plugins` (kode di sini selalu jalan), folder plugin bernama hash (termasuk yang berawalan pendek, misalnya `bd-22a208fa4899`), dan PHP bernama acak di folder aset/gambar.
- Deteksi plugin palsu yang menyamarkan kodenya (nama hook dan `ABSPATH` dipecah jadi potongan string) dan kode yang **menyembunyikan akun peretas** dari daftar user, REST API, sitemap, dan halaman author (misalnya disisipkan ke `akismet.php`).
- Deteksi halaman judol titipan (`.htaccess` yang mengarah ke PHP tersembunyi), kode PHP yang disimpan sebagai `wp-*.gz`, alat phishing, dan webshell yang disamarkan sebagai berkas inti WordPress.
- Cek akses cPanel yang tertinggal (khusus `-u`/`-a`): akun FTP `defaultftp…`, token API, dan berkas yang ditulis bot lewat cPanel. **Hanya laporan.**
- **Ransomware**: skrip PHP yang mengenkripsi berkas (enkripsi + menjelajah folder + menghapus/mengganti nama + teks tebusan), berkas yang sudah terenkripsi (`.locked`, `.encrypted`, `.crypt`, dan sejenisnya; 20 berkas atau lebih ditandai `MANUAL`), dan catatan tebusan (`HOW_TO_DECRYPT.txt`, `_readme.txt`, …).
- Kurangi salah deteksi: log CodeIgniter yang mencatat serangan, aplikasi berbayar yang disandikan (Sendy, SISTEMIT, lisensi tema Garuda), dan `public/index.php` Laravel yang dikunci lisensi diturunkan ke SEDANG (tetap dilaporkan, tidak dikarantina; isi Laravel tetap perlu dibaca).
- Kurangi salah deteksi: log CodeIgniter, aturan plugin keamanan, dan `eval(...)` yang cuma disebut di komentar tidak lagi ditandai TINGGI.
- `--db`: cek database WordPress (pos judol yang dipilah otomatis jadi JUDOL / berita / bukan judi, rincian per pos di `judol.tsv`, admin baru 30 hari terakhir, opsi/pos berisi script mencurigakan, opsi berisi PHP base64, script sisipan di artikel dan setelan, snippet WPCode mencurigakan, application password). **Hanya laporan.** Jumlah situs yang berhasil dan gagal dicek selalu ditampilkan.
  Sejak v1.6.0 juga:
  - snippet aktif plugin **Code Snippets** yang menyisipkan link tersembunyi atau membuka REST untuk mengubah situs dari jauh (misalnya "MORD … REST Bridge");
  - link titipan tersembunyi (`content-slot-N`, geser ke luar layar, `z-index:-9999; opacity:0`) di item menu, isi pos/halaman, opsi, dan **data Elementor** (`_elementor_data`);
  - backdoor **WPSM Bridge** (plugin `antyspam-wp*` dengan kode terpecah di `parts/part-NNN.txt`, opsi `wpsm_service_*` yang memasang plugin kembali);
  - **akun peretas**: nama khas peretas, akun tanpa peran yang masih punya application password, dan daftar akun tanpa peran (akun yang hanya diturunkan perannya tetap bisa login);
  - sisa kategori/tag judi, pendaftaran user yang terbuka (MANUAL kalau peran default-nya administrator/editor), dan application password beserta pemiliknya.
- Sejak v1.7.1: application password tanaman peretas (nama khas seperti `auto-bootstrap`, `sentinel`, `content-sync`, `PBN Automation`) dilaporkan MANUAL `db-app-password-peretas`; akun peretas berulang (`jonggo`, `content_operator`) masuk daftar akun peretas; `sisca`/`kaysan` hanya dilaporkan bila berperan administrator (sejak v1.9.1, karena nama ini juga dipakai penulis asli). Application password tetap bisa dipakai lewat REST walau password akun sudah diganti, jadi buang application password + `session_tokens`-nya.
- Sejak v1.8.0: **integritas inti WordPress**. Berkas di `wp-admin/`, `wp-includes/` dan `wp-*.php` di root dibandingkan dengan checksum resmi `api.wordpress.org` sesuai versi dan bahasa situs (di-cache di `<dir>/cache/`). Berkas inti yang diubah → MANUAL `inti-wp-diubah` (ganti dengan berkas asli, jangan dihapus); PHP asing di folder inti yang berisi kode berbahaya atau salinan `wp-config` → MANUAL `inti-wp-berkas-asing-berbahaya`; PHP asing lain → SEDANG; PHP asing 0 byte diringkas per situs (INFO). Mengikuti `--since` (yang dicek hanya berkas yang berubah), jadi pindai penuh berkala tetap disarankan.
- Sejak v1.8.1: berkas yang tidak cocok dengan versi situs dicocokkan lagi dengan **semua versi resmi WordPress** (4.0 ke atas; indeks md5 di-cache permanen di `<dir>/cache/`, pindai pertama mengunduh sekitar 800 daftar checksum). Berkas resmi versi lain di jalur yang sama (upgrade tidak tuntas), sisa versi lama yang tidak terhapus saat upgrade, dan salinan berkas resmi di folder yang salah tidak lagi dilaporkan satu per satu: cukup satu INFO per situs (`inti-wp-versi-campur`, `inti-wp-sisa-versi-lama`, `inti-wp-salinan-salah-tempat`) dengan daftar berkasnya. Yang tetap MANUAL/SEDANG hanya berkas yang tidak cocok dengan versi resmi mana pun.
- Sejak v1.8.0: plugin yang dikenal dipasang peretas, banyak plugin file manager sekaligus dalam satu situs, dan pos uji coba khas peretas (judul `0x` + 8 hex, `test` + angka) di database.
- Sejak v1.8.0: **pengecualian salah deteksi berbasis hash**: `--kecualikan <berkas>...` mencatat sha256 berkas ke `/etc/malscan-serverhosting.abaikan`. Yang dilewati hanya berkas dengan isi persis sama; begitu isinya berubah, berkas dipindai lagi. Jumlah yang dilewati tetap tercatat di ringkasan (INFO `dikecualikan`).
- `--server` (sejak v1.7.0): cek tingkat server, **hanya laporan**, bisa dijalankan sendiri tanpa target akun:
  - program yang jalan dari `/tmp`, `/dev/shm` atau berkas yang sudah dihapus, miner kripto/backdoor dikenal (nama persis, jadi thread kernel `kdevtmpfs` tidak ikut), proses akun non-PHP yang lama memakan CPU tinggi;
  - cron akun yang menarik lalu menjalankan skrip (`curl|sh`, `base64 -d`, `python -c`, `/dev/tcp`, berkas di `/tmp`). Cron aplikasi yang hanya memanggil URL tidak dilaporkan;
  - kunci SSH akun yang berubah 14 hari terakhir;
  - email: antrean Exim besar, akun yang mengirim banyak email non-cron (spam/form kontak), kotak surat yang dipakai kirim massal (password bocor), dan output cron yang membanjiri email;
  - koneksi keluar dari proses akun ke port tak biasa (port pool miner = MANUAL).
- Sejak v1.6.1: backdoor **hacklink panel287** (plugin palsu berisi kelas `WP_System_Cache_<hex>` dengan URL panel disandikan base64), aturan bawaan Imunify (`wp-content/imunify-security/rules.php`) tidak lagi dianggap webshell, dan ringkasan/email mencantumkan lokasi folder hasil dan karantina di server.
- `--karantina`: pindahkan temuan **TINGGI** ke folder karantina beserta manifest (sha256, mode, pemilik). Berkas inti (`wp-config.php`, `index.php`, `functions.php`, `.htaccess`, `wp-admin/`, `wp-includes/`) **tidak pernah dipindah**, cuma ditandai `MANUAL`.
- Pengaman otomatis: kalau homepage domain berubah dari 2xx/3xx jadi 5xx setelah karantina, berkas dari docroot itu langsung dikembalikan (khusus cPanel).
- `--pulihkan`: kembalikan semua berkas dari satu karantina.
- Jalan dengan `nice`/`ionice`, jadi aman untuk server produksi.

## Kebutuhan

- Linux, Bash ≥ 4, GNU coreutils/findutils/grep (dengan `-P`), `curl`
- Dijalankan sebagai **root**
- Opsional: `python3` + akses ke `api.wordpress.org` (cek integritas inti WordPress), cPanel (untuk `-u`/`-a`, pemetaan docroot), klien `mariadb`/`mysql` (untuk `--db`, memakai kredensial root dari `~/.my.cnf`), `mail` (untuk `--mail`)

## Pemasangan

```bash
curl -fsSL -o /usr/local/sbin/malscan-serverhosting https://raw.githubusercontent.com/fahry2708/malscan-serverhosting/main/malscan-serverhosting.sh
chmod 700 /usr/local/sbin/malscan-serverhosting
malscan-serverhosting --version
```

Atau lewat git:

```bash
git clone https://github.com/fahry2708/malscan-serverhosting.git
install -m 700 malscan-serverhosting/malscan-serverhosting.sh /usr/local/sbin/malscan-serverhosting
```

## Pemakaian

```bash
malscan-serverhosting -u userA -u userB          # pindai akun cPanel tertentu
malscan-serverhosting -a --since 2026-01-01      # semua akun, hanya berkas yang berubah sejak tanggal itu
malscan-serverhosting -p /var/www/html --db      # direktori bebas + cek database WordPress
malscan-serverhosting -u userA --karantina       # pindai lalu karantina temuan TINGGI
malscan-serverhosting --pulihkan /root/malscan-serverhosting/karantina/20260101-120000/manifest.tsv
malscan-serverhosting -a --mail admin@example.com
```

| Opsi | Keterangan |
|---|---|
| `-u <user>` | akun cPanel (bisa berulang) |
| `-a` | semua akun cPanel |
| `-p <dir>` | direktori bebas (bisa berulang, tidak butuh cPanel) |
| `--since YYYY-MM-DD` | hanya berkas yang berubah sejak tanggal ini, menurut mtime **atau** ctime (tanggal yang dipalsukan dengan `touch` tetap ketahuan) |
| `--db` | cek database WordPress (hanya laporan) |
| `--db-saja` | hanya cek database, berkas tidak dipindai (cepat) |
| `--karantina` | pindahkan temuan TINGGI ke karantina |
| `--mail <alamat>` | kirim ringkasan via email |
| `--tanpa-mail` | jangan kirim email walau alamat default diatur |
| `--dir <dir>` | direktori kerja (default `$MALSCAN_DIR` atau `/root/malscan-serverhosting`) |
| `--pulihkan <manifest.tsv>` | kembalikan berkas dari karantina |
| `--kecualikan <berkas>...` | catat hash berkas salah deteksi ke `/etc/malscan-serverhosting.abaikan` |

Supaya setiap scan otomatis mengirim ringkasan, isi `/etc/malscan-serverhosting.conf` dengan satu baris `MAILTO=nama@contoh.com`.

## Struktur hasil

```
/root/malscan-serverhosting/
├── scan/<waktu>/        laporan.tsv, ringkasan.txt, log.txt, target.lst, berkas-php.lst, php-0byte.lst, kode-goto.lst
└── karantina/<waktu>/   manifest.tsv + berkas karantina (mode 000, struktur jalur asli)
```

Tingkat temuan:

- **TINGGI**: tanda tangan webshell/backdoor yang hampir pasti; boleh dikarantina
- **SEDANG**: mencurigakan, perlu dicek manual
- **MANUAL**: TINGGI tapi di berkas inti; bersihkan isinya, jangan dihapus
- **INFO**: jejak/sampah

## Contoh hasil

```
== malscan-serverhosting 20261215-212036 | target: /home/userA | since=semua | karantina=1 | db=0
-- berkas diperiksa: 4
DIKARANTINA: /home/userA/public_html/favicon_abc.ico
DIKARANTINA: /home/userA/public_html/shell.php
malscan-serverhosting 20261215-212036 — /home/userA
TINGGI: 3 | SEDANG: 2 | MANUAL: 1 | INFO: 1 | dikarantina: 2

TINGGI  webshell               /home/userA/public_html/shell.php
        eval(base64_decode(
TINGGI  webshell               /home/userA/public_html/wp-includes/index.php
        @$_POST["a"]($_
SEDANG  mencurigakan           /home/userA/public_html/wp-content/uploads/2026/x.php
        create_function(
TINGGI  php-dalam-ico          /home/userA/public_html/favicon_abc.ico
        <?php echo 1;
SEDANG  php-di-uploads         /home/userA/public_html/wp-content/uploads/2026/x.php
        30 byte 2026-12-15 21:20:36
MANUAL  terlindung             /home/userA/public_html/wp-includes/index.php
        TINGGI tapi berkas inti/terlindung — bersihkan isinya, jangan dihapus

INFO    php-0-byte             /home/userA — 1 berkas (sisa malware yang dinetralkan pemindai)

laporan: /root/malscan-serverhosting/scan/20261215-212036/laporan.tsv
karantina: /root/malscan-serverhosting/karantina/20261215-212036  (pulihkan: ... --pulihkan .../manifest.tsv)
```

`laporan.tsv` berformat `tingkat<TAB>kategori<TAB>berkas<TAB>cuplikan`, jadi mudah diolah lagi:

```bash
awk -F'\t' '$1=="TINGGI"{print $3}' /root/malscan-serverhosting/scan/*/laporan.tsv | sort -u
```

## Cara kerja

1. **Kumpulkan target.** Folder home akun cPanel (`-u`/`-a`) atau folder bebas (`-p`). Folder yang tidak relevan dilewati: `mail/`, `logs/`, `ssl/` di tingkat home akun, `.trash/`, `.cagefs/`, `node_modules/`, backup Softaculous/WordPress, dan sejenisnya.
2. **Pindai berkas.** `find` mencari berkas PHP dan yang sejenis (maks 5 MB), lalu `grep` mencocokkan dua kelompok pola: **TINGGI** (webshell/backdoor pasti) dan **SEDANG** (obfuscation, `create_function`, `preg_replace /e`, kata kunci judol, dll).
3. **Cek tambahan.** PHP di dalam `.ico`, PHP di `uploads/`, PHP 0 byte, `.htaccess` identik yang disebar massal, `auto_prepend_file` di `.user.ini`/`php.ini`/`.htaccess` (Wordfence, AIOS, dan Really Simple Security diabaikan kalau nama dan isinya cocok), dan `robots.txt` yang memasang sitemap domain milik orang lain.
4. **Database (`--db`).** Membaca `DB_NAME` dan `$table_prefix` dari `wp-config.php`, lalu menjalankan query hanya-baca.
5. **Karantina (`--karantina`).** Hanya temuan TINGGI yang bukan berkas inti. Status HTTP homepage dicek sebelum dan sesudah (lewat `127.0.0.1`). Kalau situs jadi error 5xx, berkas dari docroot itu langsung dikembalikan dan ditandai MANUAL.

## Alur kerja yang disarankan

1. Pindai dulu tanpa karantina: `malscan-serverhosting -u userA --db`
2. Baca `ringkasan.txt`, cek temuan TINGGI/SEDANG satu per satu.
3. Kalau temuan TINGGI memang benar, jalankan lagi dengan `--karantina`.
4. Bersihkan manual berkas yang ditandai **MANUAL** (ganti core WordPress, edit `wp-config.php`/`functions.php`).
5. Ganti password akun/WordPress/database, update plugin & tema, hapus admin asing. Cabut juga token API dan akun FTP yang tidak dikenal, karena keduanya tetap aktif walau password sudah diganti.
   - Akun WordPress asing harus **dihapus**, bukan hanya diturunkan perannya: password-nya tetap berlaku dan bisa dipakai login lagi (misalnya untuk membuat application password).
   - Ganti *salt* di `wp-config.php` (`wp config shuffle-salts`) supaya semua sesi login yang dicuri ikut keluar, dan hapus application password yang tidak dikenal.
   - Cek juga isi database, bukan hanya berkas: snippet plugin Code Snippets/WPCode, item menu, widget, dan opsi bisa berisi link titipan walau semua berkas sudah bersih.
   - Link yang disisipkan ke halaman Elementor tidak cukup dibersihkan dari teks pos: bandingkan `_elementor_data` dengan revisi sebelum disisipi, buang hanya elemen buatan peretas, lalu kosongkan cache CSS Elementor.
6. Pasang cron harian dengan `--since` supaya infeksi ulang cepat ketahuan.

## Contoh cron

```cron
# pindai berkas yang berubah 2 hari terakhir, tiap malam, kirim ringkasan
30 2 * * * /usr/local/sbin/malscan-serverhosting -a --since "$(date -d '2 days ago' +\%F)" --db --server --mail admin@example.com >/dev/null 2>&1

# hanya cek tingkat server (cepat), tiap jam
15 * * * * /usr/local/sbin/malscan-serverhosting --server --tanpa-mail >/dev/null 2>&1
```

## Pengawas judol (otomatis)

`malscan-serverhosting` hanya **melaporkan** pos judol di database. Folder [`pengawas-judol/`](pengawas-judol/) berisi pengawas terpisah yang **bertindak sendiri**, khusus untuk akun cPanel yang pernah kena judol:

- **Pelaku**: akun yang pernah disuspend dengan alasan berisi `judi`, `judol`, `razia` atau `gambling` (dibaca dari `/var/cpanel/accounting.log`). Pos judol baru dihapus (dengan backup), lalu akunnya disuspend ulang. Halaman depan situs yang seluruhnya judi juga memicu suspend ulang.
- **Korban**: akun yang pernah dibersihkan dari judol titipan peretas (path `/home/<user>/` muncul di berkas jejak, lihat `JEJAK`). Pos judol baru hanya dihapus, akunnya tidak disuspend.
- Tambahan manual di `/etc/pengawas-judol.tambahan` (baris `user pelaku` atau `user korban`). Pos yang sudah dicek dan bukan judol bisa dikecualikan di `/etc/pengawas-judol.abaikan` (baris `namadb:ID`).

Pos dinilai judol bila judulnya promosi judi tanpa kata berita (razia, polisi, korban, dll.), berisi minimal 2 link ke domain judi luar, atau isinya penuh istilah promosi judi. **Halaman (page) yang hanya disisipi link tidak dihapus**, cukup dilaporkan untuk dibersihkan manual. Hanya pos yang berubah sejak pemeriksaan terakhir yang dicek (status di `/var/lib/pengawas-judol/status.json`), kecuali dengan `--semua`.

Pemasangan:

```bash
mkdir -p /opt/pengawas-judol
cp pengawas-judol/pengawas-judol.py pengawas-judol/hapus-pos.py /opt/pengawas-judol/
cp pengawas-judol/pengawas-judol.conf.contoh /etc/pengawas-judol.conf   # opsional, ubah PESAN_SUSPEND
python3 -I /opt/pengawas-judol/pengawas-judol.py --uji --semua           # uji dulu, tanpa perubahan
cp pengawas-judol/pengawas-judol.cron /etc/cron.d/pengawas-judol          # tiap 3 jam
```

Opsi: `--uji` (tanpa perubahan), `--semua` (semua pos), `--termasuk-suspend` (cek juga akun yang sedang disuspend), `--akun u1,u2`. Log di `/var/log/pengawas-judol.log`, backup pos yang dihapus di `/var/lib/pengawas-judol/backup/<tanggal>/<db>.sql.gz` (pulihkan dengan `zcat berkas | mariadb <db>`). Laporan dikirim ke `MAILTO` bila ada tindakan.

`hapus-pos.py` juga bisa dipakai sendiri: masukan lewat stdin `wp-config.php<TAB>ID<TAB>judul`, bawaan `DRY=1` (hanya uji); `DRY=0 OUT=/folder/backup` untuk benar-benar menghapus. Pos hanya dihapus bila judulnya masih sama.

## Tips & masalah umum

- **`Permission denied` saat menjalankan dari `/tmp`.** `/tmp` sering di-mount `noexec`. Jalankan dengan `bash malscan-serverhosting.sh ...` atau pasang di `/usr/local/sbin`.
- **Server tanpa cPanel** (aaPanel, CyberPanel, VPS biasa): pakai `-p /var/www` atau `-p /home`. Pengecekan khusus cPanel otomatis dilewati.
- **DirectAdmin**: situs ada di `/home/<user>/domains/<domain>/public_html`, lebih dalam dari jangkauan cek database. Untuk `--db`, beri `-p /home/<user>/domains` per user.
- **Server sibuk**: pakai `--since` supaya hanya berkas yang baru berubah yang dipindai.
- **Ubah lokasi laporan**: `--dir /backup/malscan` atau `export MALSCAN_DIR=/backup/malscan`.
- **Menambah tanda tangan sendiri**: edit variabel `SIG_TINGGI` / `SIG_SEDANG` (regex `grep -E`) di bagian atas skrip.

## Peringatan

- `--since` tidak akan menemukan infeksi yang lebih lama dari tanggalnya. Jalankan **scan penuh** minimal sekali sebelum mengandalkan cron harian.
- Ransomware yang memakai ekstensi acak (misalnya `.a8f3k`) tidak dikenali dari nama berkasnya; yang tetap terdeteksi adalah skripnya dan catatan tebusannya. Backup di luar server tetap pertahanan utama.
- PHP yang disisipkan di dalam gambar (`.jpg`, `.png`, dll) tidak dipindai isinya; yang dideteksi adalah `.htaccess` yang membuatnya bisa dijalankan.
- Tanda tangan berbasis pola bisa menghasilkan **false positive** (terutama tingkat SEDANG). Selalu periksa laporan sebelum menghapus apa pun.
- Karantina **memindahkan** berkas. Simpan manifest untuk pemulihan.
- Gunakan hanya di server yang Anda kelola atau yang Anda punya izin untuk memeriksanya.

## Kontribusi

Temu webshell atau pola spam baru? Silakan buka *issue* atau *pull request* berisi pola regex dan contoh cuplikan (tanpa data pribadi pelanggan).

## Lisensi

MIT. Lihat [LICENSE](LICENSE).
- Sejak v2.0.0: halaman judi statis (HTML/PHP/txt di luar database WordPress) selalu dicek di semua situs. Halaman depan situs yang seluruhnya judi dilaporkan MANUAL `situs-judol` plus ringkasan `akun-situs-judol` (saran: suspend akun); halaman/daftar kata judi titipan di situs lain dilaporkan TINGGI `halaman-judol` (boleh dikarantina). Akun yang sudah disuspend dilewati, daftar kata dalam kode (filter/pemindai keamanan) tidak dihitung.
