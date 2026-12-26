#!/bin/bash
# malscan-serverhosting.sh — pemindai malware akun cPanel / WordPress. Default HANYA-BACA.
# https://github.com/fahry2708/malscan-serverhosting  —  lisensi MIT
#
# Pemakaian:
#   malscan-serverhosting.sh -u <user> [-u <user2>...]   pindai akun cPanel tertentu
#   malscan-serverhosting.sh -a                          pindai semua akun cPanel
#   malscan-serverhosting.sh -p <direktori>              pindai direktori bebas (tanpa cPanel juga bisa)
# Opsi:
#   --since YYYY-MM-DD   hanya berkas yang berubah sejak tanggal ini (mtime ATAU ctime)
#   --db                 ikut cek database WordPress (hanya laporan)
#   --db-saja            hanya cek database, berkas tidak dipindai (cepat)
#   --server             ikut cek tingkat server: proses asing/miner, cron yang menarik skrip,
#                        kunci SSH akun baru, kirim email massal, koneksi keluar ke port aneh
#   --karantina          pindahkan temuan TINGGI ke karantina (kecuali berkas terlindung)
#   --mail <alamat>      kirim ringkasan via email (butuh perintah `mail`)
#   --tanpa-mail         jangan kirim email walau alamat default diatur di /etc/malscan-serverhosting.conf
#   --dir <direktori>    direktori kerja laporan & karantina (default: $MALSCAN_DIR atau /root/malscan-serverhosting)
#   --pulihkan <manifest.tsv>   kembalikan semua berkas dari satu karantina
#   --kecualikan <berkas>...    catat sha256 berkas ke /etc/malscan-serverhosting.abaikan (salah deteksi);
#                        berkas yang isinya berubah otomatis dipindai lagi
#   -h, --help | -V, --version
#
# Tingkat: TINGGI = tanda tangan webshell/backdoor pasti, atau halaman judi titipan (boleh dikarantina)
#          SEDANG = mencurigakan, cek manual    INFO = jejak/sampah
# Berkas terlindung (wp-config.php, index.php, functions.php, .htaccess, core wp-admin/wp-includes)
# TIDAK pernah dipindah — ditandai MANUAL karena harus dibersihkan, bukan dibuang.
# Berkas inti WordPress dibandingkan dengan checksum resmi api.wordpress.org (butuh python3 + internet).
set -o pipefail
VERSION=2.1.0
usage() { sed -n '2,/^set -o/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; }
die() { echo "malscan-serverhosting: $*" >&2; exit 1; }
need() { [ -n "$2" ] && [ "${2#-}" = "$2" ] || die "opsi $1 butuh nilai"; }

BASE=${MALSCAN_DIR:-/root/malscan-serverhosting}
USERS=(); PATHS=(); ALL=0; SINCE=""; DODB=0; DOSERVER=0; DBONLY=0; KARANTINA=0; MAILTO=""; RESTORE=""
# alamat default: satu baris MAILTO=nama@contoh.com (dibaca sebagai teks, tidak dieksekusi)
CONF=/etc/malscan-serverhosting.conf
# pengecualian: satu baris per berkas "<sha256> <jalur> [# catatan]"; hanya hash yang dipakai
ABAIKAN_F=/etc/malscan-serverhosting.abaikan
declare -A ABAIKAN
[ -f "$ABAIKAN_F" ] && while read -r h _; do [[ "$h" =~ ^[0-9a-f]{64}$ ]] && ABAIKAN["$h"]=1; done < "$ABAIKAN_F"
KECUALI=()
[ -f "$CONF" ] && MAILTO=$(sed -nE 's/^MAILTO=["'"'"']?([A-Za-z0-9._%+][A-Za-z0-9._%+-]*@[A-Za-z0-9.-]+)["'"'"']?[[:space:]]*$/\1/p' "$CONF" | head -1)

while [ $# -gt 0 ]; do
  case "$1" in
    -u) need "$1" "$2"; USERS+=("$2"); shift 2;;
    -a) ALL=1; shift;;
    -p) need "$1" "$2"; [ -d "$2" ] || die "direktori tidak ada: $2"; PATHS+=("$(readlink -f "$2")"); shift 2;;
    --since) need "$1" "$2"; date -d "$2" >/dev/null 2>&1 || die "tanggal tidak valid: $2"; SINCE="$2"; shift 2;;
    --db) DODB=1; shift;;
    --db-saja) DODB=1; DBONLY=1; shift;;
    --server) DOSERVER=1; shift;;
    --karantina) KARANTINA=1; shift;;
    --mail) need "$1" "$2"; MAILTO="$2"; shift 2;;
    --tanpa-mail) MAILTO=""; shift;;
    --dir) need "$1" "$2"; BASE="$2"; shift 2;;
    --pulihkan) need "$1" "$2"; RESTORE="$2"; shift 2;;
    --kecualikan) need "$1" "$2"; shift; while [ $# -gt 0 ] && [ "${1#-}" = "$1" ]; do KECUALI+=("$1"); shift; done;;
    -h|--help) usage; exit 0;;
    -V|--version) echo "malscan-serverhosting $VERSION"; exit 0;;
    *) usage; die "opsi tak dikenal: $1";;
  esac
done

[ "$(id -u)" -eq 0 ] || die "harus dijalankan sebagai root"
# systemd/cron bisa jalan tanpa HOME, akibatnya ~/.my.cnf tidak terbaca dan cek database gagal
[ -n "$HOME" ] || { HOME=$(getent passwd 0 | cut -d: -f6); export HOME=${HOME:-/root}; }
TS=$(date +%Y%m%d-%H%M%S)
OUTDIR=$BASE/scan/$TS
QDIR=$BASE/karantina/$TS

# ---------- pengecualian (salah deteksi) ----------
if [ ${#KECUALI[@]} -gt 0 ]; then
  for f in "${KECUALI[@]}"; do
    [ -f "$f" ] || { echo "bukan berkas: $f"; continue; }
    h=$(sha256sum -- "$f" | cut -d' ' -f1)
    [ -n "${ABAIKAN[$h]}" ] && { echo "sudah dikecualikan: $f"; continue; }
    printf '%s %s # %s\n' "$h" "$(readlink -f -- "$f" | tr -d '\n')" "$(date +%F)" >> "$ABAIKAN_F"; ABAIKAN["$h"]=1
    echo "dikecualikan: $f"
  done
  chmod 600 "$ABAIKAN_F" 2>/dev/null; exit 0
fi

# ---------- pemulihan ----------
if [ -n "$RESTORE" ]; then
  [ -f "$RESTORE" ] || { echo "manifest tidak ada: $RESTORE"; exit 1; }
  n=0
  while IFS=$'\t' read -r sha mode own orig qpath; do
    [ "$sha" = sha256 ] && continue
    [ -f "$qpath" ] || { echo "hilang di karantina: $qpath"; continue; }
    [ -e "$orig" ] && { echo "LEWATI (sudah ada berkas di jalur asli): $orig"; continue; }
    mkdir -p "$(dirname "$orig")"; mv -- "$qpath" "$orig"; chmod "$mode" "$orig"; chown "$own" "$orig"; n=$((n+1))
    echo "dipulihkan: $orig"
  done < "$RESTORE"
  echo "total dipulihkan: $n"; exit 0
fi

[ ${#USERS[@]} -eq 0 ] && [ $ALL -eq 0 ] && [ ${#PATHS[@]} -eq 0 ] && [ $DOSERVER -eq 0 ] && { usage; exit 1; }
[ -n "$MAILTO" ] && ! command -v mail >/dev/null && die "--mail butuh perintah 'mail' (mailx/s-nail)"
CPANEL=0; [ -d /var/cpanel/users ] && CPANEL=1
[ $ALL -eq 1 ] && [ $CPANEL -eq 0 ] && die "-a hanya untuk server cPanel (/var/cpanel/users tidak ada); pakai -p"
mkdir -p "$OUTDIR"; REP=$OUTDIR/laporan.tsv; printf 'tingkat\tkategori\tberkas\tcuplikan\n' > "$REP"
LOG=$OUTDIR/log.txt; exec > >(tee -a "$LOG") 2>&1

# ---------- target ----------
if [ $ALL -eq 1 ]; then
  while read -r u; do USERS+=("$u"); done < <(ls /var/cpanel/users/ | grep -vE '^(root|system|nobody)$')
fi
for u in "${USERS[@]}"; do
  h=$(getent passwd "$u" | cut -d: -f6); [ -d "$h" ] && PATHS+=("$h") || echo "user tidak ditemukan: $u"
done
[ ${#PATHS[@]} -eq 0 ] && [ $DOSERVER -eq 0 ] && { echo "tidak ada target"; exit 1; }
printf '%s\n' "${PATHS[@]}" > "$OUTDIR/target.lst"
TARGET="${PATHS[*]}"; [ ${#PATHS[@]} -eq 0 ] && TARGET="server saja"; [ ${#PATHS[@]} -gt 5 ] && TARGET="${#PATHS[@]} direktori (daftar: $OUTDIR/target.lst)"
echo "== malscan-serverhosting $TS | target: $TARGET | since=${SINCE:-semua} | karantina=$KARANTINA | db=$DODB"

FINDOPT=(); [ -n "$SINCE" ] && FINDOPT=(\( -newermt "$SINCE" -o -newerct "$SINCE" \))   # ctime: tanggal berkas bisa dipalsukan dengan touch
# mail/ssl/logs hanya dilewati di tingkat home akun, bukan folder bernama sama di dalam situs
PRUNE='(^/home[^/]*/[^/]+/(mail|ssl|logs)/|/\.trash/|/\.cagefs/|/\.cpanel/|/softaculous_backups/|/wordpress-backups/|/\.razor/|/\.spamassassin/|/node_modules/|/wp-content/upgrade/|/vendor/composer/)'

# ---------- tanda tangan ----------
# TINGGI: hampir pasti webshell/backdoor (dari razia 2025–2026)
SIG_TINGGI='\$Silence\[[0-9]\]|_WP_PWSA|GSOCKET_PORT=|GS_OWNER=|GS_HOST=[0-9]|planted shell|HERMES_WPR_OK|IST_TXT_URL|FilesM[Aa]n([^A-Za-z]|$)|\$_1337 ?= ?array_merge\(\$_(POST|GET)|b374k|IndoXploit|alfa(shell|_team|-team|_data)|ALFA_DATA|Mini Shell|\bWSO [0-9]|Starship Control System|wp2shell|Shell Cloak|WLCMS-OWN|csc_recovery_package|EASYPOST_ENDPOINT_CONFIG|WPSE_REDIRECTOR|Feed cache warm helper|MPG-AGED-PREPEND|mpg_should_show_seo_content|eval\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s*\(|eval\(\s*\$_(POST|GET|REQUEST|COOKIE|SERVER)|assert\(\s*\$_(POST|GET|REQUEST|COOKIE)|@?\$_(POST|GET|REQUEST|COOKIE)\[[^]]{1,40}\]\s*\(\s*\$_|pack\("H\*", ?\$_REQUEST|extract\(\$_GET\);\$d=false|error_reporting\(0\); +\$[a-z]+ = "[a-z]+"; if \(isset\(\$_POST\[|\$_COOKIE\[[^]]{1,40}\]\)\s*\)\s*\{\s*\$[a-z_]+\s*=\s*base64_decode|(shell_exec|system|passthru|popen|proc_open)\(\s*\$_(POST|GET|REQUEST|COOKIE)|zerodayforums|ph03n1x69|Strip, trim, kses, special wp_nonces for string saves|strrev\(.46esab.\)|PHP代码安全加载器|eval\(\s*.\?>.\s*\.\s*\$decrypted|MU Guardian Plugin|mu_protector_restore_file|Site Compatibility: Input does not meet|\$_GET\[.compat.\] !== .verify.|get_option\(.wpseo_he. ?\. ?.lper|\$msg = .Exists: . \. \$name|isset\(\$_GET\[.to.\]\).{0,120}isset\(\$_GET\[.bcc.\]\)|\\x67\\x7[Aa]\\x69\\x6[Ee]\\x66\\x6[Cc].*eval\(|copy\(\$_FILES\[.file.\]\[.tmp_name.\], ?\$path\../.\.\$_FILES|=> ?.64. ?\. ?.6973706c61795f6572726'
# Keluarga dari razia Desember 2026: webshell di folder inti WordPress, pintu masuk admin, alat phishing, pemuat tersamar
SIG_TINGGI+='|Complete File Manager with All Features|define\(.SAVE_DIR., ?__DIR__\)|// Shell Nyx|WSOX Styled|str_rot13\(.(qrpbqr|onfr64_qrpbqr|riny|flfgrz|furyy_rkrp|fgernz_trg_pbagragf).\)|.PXO_69:|BOOTSTRAP_FAIL_wp_load|HelpSitePro|Hardened Client Script|TEKNOCORE_GUARDIAN|ZEDD CLEANER|ADMIN CONFIGURATION EDITOR \(AMAN\)|incmain_[A-Za-z0-9]{7}|// Tanda Build: [0-9A-F]{12}|\$factory ?= ?\[([0-9]{1,3}, ?){20}|\* Remote Post Creator|LOADER - ACCESS THIS VIA BROWSER|File Desk .{1,4} Konfigurasi|wp_set_auth_cookie\(\$g\[0\]->ID|if\(\$f\["l"\]==1\)|\$_SESSION\["(\\x[0-9a-f]{2}){16}|Plugin Name: (Kicau Mania|SEO Manage$|Master Guardian)|GUARDIAN_GITHUB_TOKEN|GWATCH_PLUGIN_FILE'
# Plugin palsu yang menyamarkan kode (nama hook dan ABSPATH dipecah jadi potongan string), dan kode yang menyembunyikan akun peretas
# dari daftar user, REST API, sitemap, dan halaman author (ditemukan disisipkan ke akismet.php)
SIG_TINGGI+='|add_(action|filter)\(\s*"[^"]{1,3}"\s*\.\s*"[^"]{1,3}"\s*\.\s*"|defined\(\s*["'"'"']ABSP["'"'"']\s*\.\s*["'"'"']ATH["'"'"']|#user-[0-9]+ ?\{ ?display: ?none|wp_extra_bot_heartbeat|#\^/wp/v2/users/[0-9]+|query_where \.= \$wpdb->prepare\( ?. AND ID <> %d'
# backdoor hacklink (panel287): URL panel disimpan base64 di kelas palsu WP_System_Cache_<hex>
SIG_TINGGI+='|panel287\.com|cGFuZWwyODcuY29t|aGFja2xpbms|class WP_System_Cache_[0-9a-f]{6}'
# Backdoor WPSM Bridge (plugin antyspam-wp*): kode dipecah ke parts/part-NNN.txt lalu dijalankan lewat eval, memasang diri ulang dari opsi database
SIG_TINGGI+='|WPSM_Bridge_Plugin|wpsm_service_(connection|audit|guard)|WPSM_GUARD_OFF|wpsm-guard-off\.flag'
# Ransomware PHP: teks tebusan atau nama alat yang jelas
SIG_TINGGI+='|[Rr]ansomware [Bb]y [A-Za-z0-9]|RANSOMWARE BY [A-Z0-9]'
# pemuat gzdecode tersamar (nama fungsi dirangkai chr()) yang membaca muatan gzip dari berkas .html/.rar; webshell berkedok header PNG; pengelola berkas "bypass 403"; include compress.zlib://*.gz
SIG_TINGGI+='|chr\(103\)\.chr\(122\)\.chr\(100\)\.chr\(101\)|strstr\(file_get_contents\([^)]{1,80}\), ?"\\x1f\\x8b"\)|PROFESSIONAL SAFE FAKE PNG HEADER|FILE MANAGER - BYPASS 403|compress\.zlib://. ?\. ?.[A-Za-z0-9_-]{1,20}\.gz'
# SEDANG: perlu dilihat manusia
SIG_SEDANG='\$_(GET|POST|REQUEST|COOKIE)\[.k.\] ?[!=]==? ?(.[^=;)]{4,40}.\)|\$[A-Za-z_]+\))|array\( ?.(shell_exec|system|exec|passthru). ?, ?.(shell_exec|system|exec|passthru). ?,|array_column\(\$_FILES|function_exists\(.(system|passthru|shell_exec).\)\)\s*\{?\s*(echo )?(system|passthru|shell_exec)\(\$|goto [A-Za-z0-9]{5};|create_function\(|preg_replace\(\s*["'"'"']/[^/]*/e["'"'"']|move_uploaded_file\(\$_FILES\[[^]]+\]\[.tmp_name.\], ?\$_FILES|base64_decode\(\s*\$_(POST|GET|REQUEST|COOKIE)|str_rot13\(base64|\\x65\\x76\\x61\\x6c|slot gacor|situs (judi|slot|togel)|\bmaxwin\b|kinroyal|file_put_contents\([^;]{0,80}\$_(POST|GET|REQUEST)'
SIG_SEDANG+='|openssl_encrypt\(|mcrypt_encrypt\(|[Yy]our (personal )?files (have been|are|were) (encrypted|locked)|YOUR (PERSONAL )?FILES (HAVE BEEN|ARE|WERE) (ENCRYPTED|LOCKED)|[Ff]ile anda telah (di)?enkripsi'
SIG_SEDANG+='|<\?php goto [A-Za-z0-9_]{5,20};|PHP Encode v[0-9.]+ by zeura|CURLOPT_URL ?=> ?.https?://[^"'"'"' ]+\.html?.|=> ?.https?://[^"'"'"' ]+/[a-z0-9.-]+\.(com|net|org|id)-[a-z0-9-]+\.html'
# Berkas sah yang memakai base64_decode($_GET/...) — hanya pola itu yang diabaikan, pola lain tetap dilaporkan
ALLOW_B64='/wp-content/plugins/(jetpack|wordfence|official-facebook-pixel|wp-statistics|wp-super-cache|newsletter)/|/storage/framework/maintenance\.php$'
# Pustaka lama yang wajar memakai create_function / preg_replace /e — hanya kedua pola itu yang diabaikan
ALLOW_LIB='/(phpseclib|_?tcpdf[^/]*|dompdf|mpdf|adodb[^/]*|smarty|geshi|Mysqldump|simplepie)/'
# Plugin keamanan yang menyebut nama eksploit di aturannya — diturunkan ke SEDANG, tidak dikarantina
ALLOW_WP2SHELL='(/wp-content/plugins/(hide-my-wp|compromise-scanner-for-wp2shell|page-optimization)/|/wp-content/imunify-security/rules\.php$)'
# Log CodeIgniter: hanya aman kalau baris pertamanya menghentikan eksekusi (defined BASEPATH)
LOG_CI='/logs?/log-[0-9]{4}-[0-9]{2}-[0-9]{2}\.php$'
# Isi mu-plugins yang tidak wajar (kode di sini selalu jalan dan tidak terlihat di daftar plugin biasa)
SIG_MU='shell_exec|passthru|proc_open|wp_create_user|wp_insert_user|wp_set_auth_cookie|raw\.githubusercontent\.com|base64_decode\(|file_put_contents\(|eval\('
ALLOW_MU='endurance-page-cache|sso(-loader)?|elementor-safe-mode|wp-stack-cache|health-check-troubleshooting-mode|burst_rest_api_optimizer|pgopt-[a-z-]+|really-simple-ssl[a-z-]*'
# Ransomware PHP: enkripsi + menjelajah folder + menghapus/mengganti nama + kata tebusan, semuanya dalam satu berkas
SIG_RW_JELAJAH='RecursiveDirectoryIterator|RecursiveIteratorIterator|scandir\(|glob\(|opendir\('
SIG_RW_UBAH='unlink\(|rename\(|file_put_contents\('
SIG_RW_TEBUS='[Rr]ansom|RANSOM|[Bb]itcoin|BITCOIN|\bBTC\b|[Tt]ebusan|(been|were) encrypted|(BEEN|WERE) ENCRYPTED|telah dienkripsi|\.(locked|encrypted|crypted)["'"'"']'
# Plugin backup/keamanan yang sah memakai enkripsi + menjelajah folder — tidak dicek ransomware
ALLOW_RW='/wp-content/plugins/(updraftplus|duplicator[^/]*|backwpup|backuply[^/]*|all-in-one-wp-migration[^/]*|wp-staging[^/]*|jetpack|woocommerce[^/]*|wordfence|sucuri-scanner|ithemes-security[^/]*|better-wp-security|wp-file-manager[^/]*|blogvault[^/]*|malcare[^/]*|wpvivid[^/]*|backup-backup|solid-security[^/]*|really-simple-ssl[^/]*)/|/vendor/|/apps/(encryption|files_encryption)/'
# Ekstensi berkas hasil enkripsi ransomware dan nama catatan tebusan
# .lock dan .enc sengaja tidak dimasukkan: terlalu banyak dipakai berkas sah (composer.lock, yarn.lock, backup terenkripsi)
RW_EXT='locked|encrypted|crypted|crypt|crypz|cerber|wncry|wncryt|payransom|ransom|ecc|ezz|zzz|pays|lockbit|indosec'
RW_NOTE='/[^/]*(decrypt|ransom|recover[_-]?(your[_-]?)?files|restore[_-]?(my[_-]?)?files|how[_-]?to[_-]?(decrypt|recover|restore)|read[_-]?me[_-]?(now|first|to[_-]?(decrypt|restore|unlock))[^/]*|(^|/)_readme|!+read|tebusan)[^/]*\.(txt|html?|hta)$'
# Parameter rahasia ?k=... yang digabung dengan salah satu ini = pintu belakang
SIG_AKSI='(shell_exec|system|passthru|popen|proc_open)\(|.(shell_exec|passthru).,|DB_PASSWORD'
# Folder di uploads yang wajar berisi PHP (data plugin keamanan/backup/builder)
ALLOW_UPLOADS='redux|aios|wp-staging|wpforms|elementor|woocommerce_uploads|wc-logs|wpcode|ithemes-security|wp-file-manager-pro|sucuri|pb_backupbuddy'
PROTECT='(^|/)(wp-config\.php|index\.php|wp-load\.php|wp-settings\.php|wp-blog-header\.php|functions\.php|\.htaccess|\.user\.ini|php\.ini)$|/wp-admin/|/wp-includes/'

# Aplikasi berbayar yang memang disandikan atau dikunci lisensi: diturunkan ke SEDANG (tetap dilaporkan, tidak dikarantina)
SIG_KOMERSIAL='Sendy\.co \| Copyright .{0,4}[0-9]{4} - All rights reserved\. Checksum: [0-9a-f]{32}|\$SISTEMIT_COM_ENC = "|pack\(.H\*., .736861706776626120746e6568716e6775727a725f'
add() {
  local l=$1 k=$2
  # berkas di daftar pengecualian (hash sama persis) tidak dilaporkan, hanya dihitung
  if [ ${#ABAIKAN[@]} -gt 0 ] && [ "$l" != INFO ] && [ -f "$3" ] && [ -n "${ABAIKAN[$(sha256sum -- "$3" 2>/dev/null | cut -d' ' -f1)]}" ]; then
    printf '%s\t%s\n' "$k" "$3" >> "$OUTDIR/diabaikan.lst"; return 0
  fi
  if [[ $l == TINGGI && -f "$3" ]]; then
    # log CodeIgniter (logs/log-YYYY-MM-DD.php) berisi teks serangan yang tercatat, tapi tidak bisa dijalankan
    if [[ "$3" =~ /logs?/log-[0-9]{4}-[0-9]{2}-[0-9]{2}\.php$ ]] && head -c 120 "$3" | grep -q "defined('BASEPATH')"; then l=SEDANG; k=log-berisi-serangan
    elif head -c 300 "$3" | grep -qaE "$SIG_KOMERSIAL"; then l=SEDANG; k=enkripsi-komersial
    elif [[ "$3" == */public/index.php ]] && grep -qaE 'eval\(str_rot13\(gzinflate\(str_rot13\(base64_decode' "$3" && grep -qa 'LARAVEL_START' "$3" && [ "$(stat -c %s "$3")" -lt 40000 ]; then l=SEDANG; k=index-laravel-tersandi; fi
  fi
  printf '%s\t%s\t%s\t%s\n' "$l" "$k" "$3" "$(printf '%s' "$4" | tr '\t\n' '  ' | cut -c1-160)" >> "$REP"; }

# ---------- 1. telusuri berkas (sekali jalan per target) ----------
LIST=$OUTDIR/berkas-php.lst; TXT=$OUTDIR/.txt.lst; CUR=$OUTDIR/.kini.lst; INTI=$OUTDIR/.inti.lst; : > "$LIST"; : > "$TXT"; : > "$INTI"

# nilai auto_prepend/append yang aktif (komentar diabaikan)
prepend_values() {
  grep -aiE '^[^;#]*auto_(prepend|append)_file' "$1" | tr -d '\r' \
    | sed -E "s/.*auto_(prepend|append)_file[\"']?[[:space:]]*=?[[:space:]]*//I; s/[\"']//g; s/[[:space:]]*;.*//; s/[[:space:]]+\$//" \
    | grep -viE '^(none|off|disabled)?$' | sort -u
}
# prepend plugin keamanan yang sah: nama DAN isi harus cocok
prepend_sah() {
  case "${1##*/}" in
    wordfence-waf.php) grep -qai 'wordfence' "$1";;
    aios-bootstrap.php) grep -qai 'all-in-one-wp-security' "$1";;
    advanced-headers.php) grep -qai 'Really Simple' "$1";;
    *) return 1;;
  esac
}
# apakah host ini milik akun (termasuk subdomain dari domainnya), atau sesuai nama folder situsnya?
host_sendiri() {
  local h=$1 own=$2 f=$3
  case "$h" in example.com|cdn.attracta.com|localhost) return 0;; esac
  while [[ "$h" == *.* ]]; do
    grep -qxF "$h: $own" /etc/userdomains && return 0
    [[ "$f" == *"/$h/"* ]] && return 0
    h=${h#*.}
  done
  return 1
}

# istilah judi untuk halaman statis: dihitung per istilah berbeda (spasi diabaikan), halaman judi bila >=3 istilah dan >=5 kemunculan
JUDOL_KATA='slot ?(gacor|online|resmi|thailand|terpercaya|deposit|dana|pulsa|demo|88|777|303|zeus)|situs ?(slot|toto|judi|togel)|daftar ?slot|akun ?(pro|demo|vip) ?slot|agen ?(slot|togel|judi|bola|casino)|bandar ?(slot|togel|bola|judi|qq|casino)|gacor|maxwin|max ?win|scatter ?hitam|togel|toto|toto ?(macau|4d|sgp|hk|slot)|bo ?togel|prediksi ?(togel|hk|sgp|sdy|macau)|keluaran ?(hk|sgp|sdy|macau)|live ?draw|judi ?(online|bola|slot|kartu)|judi|sbobet|mix ?parlay|parlay|casino ?online|live ?casino|rtp ?(live|slot)|rtp|pola ?(gacor|slot)|bocoran ?(slot|admin|rtp)|pragmatic ?play|gates ?of ?olympus|mahjong ?ways|starlight ?princess|sweet ?bonanza|deposit ?(dana|pulsa|ovo|gopay)|tanpa ?potongan|bonus ?new ?member|link ?alternatif|anti ?rungkad|jp ?paus|slot'
# lokasi yang tidak dicek untuk halaman judi: inti WP, cache halaman, statistik web, cadangan
JUDOL_LEWAT='/wp-(admin|includes)/|/wp-content/(cache|litespeed|et-cache|wflogs|updraft|ai1wm-backups|backups?-[a-z]+)/|/(cache|\.cache)/|/storage/framework/|/vendor/|/\.git/|/(webalizer|awstats|analog|stats)/|^/home[^/]*/[^/]+/tmp/|/error_log$|/readme\.txt$|/license\.txt$|/uploads/sucuri/|/SecureLinkFixer/|/security-reports?/|/(hasil_scan|scan_results|results)[_0-9-]*/'
# docroot → nama domain (cPanel: /etc/userdatadomains, DirectAdmin: /home/<user>/domains/<domain>/public_html)
declare -A JUDOL_DR
if [ -f /etc/userdatadomains ]; then
  while IFS= read -r line; do d=${line%%:*}; r=$(awk -F'==' '{print $5}' <<< "${line#*: }"); [ -n "$r" ] && [ -z "${JUDOL_DR[$r]}" ] && JUDOL_DR["$r"]=$d; done < /etc/userdatadomains
fi
# akun yang sudah disuspend dilewati (sudah ditindak)
declare -A JUDOL_SUSP
for x in /var/cpanel/suspended/*; do [ -f "$x" ] && JUDOL_SUSP["${x##*/}"]=1; done
for x in /usr/local/directadmin/data/users/*/user.conf; do grep -qx 'suspended=yes' "$x" 2>/dev/null && { y=${x%/user.conf}; JUDOL_SUSP["${y##*/}"]=1; }; done
for r in /home*/*/domains/*/public_html; do [ -d "$r" ] && { d=${r%/public_html}; JUDOL_DR["$r"]=${d##*/}; }; done
for r in /home*/*/public_html; do [ -d "$r" ] && [ -z "${JUDOL_DR[$r]}" ] && JUDOL_DR["$r"]="(situs utama $(stat -c %U "$r"))"; done

for P in "${PATHS[@]}"; do
  [ $DBONLY -eq 1 ] && break
  nice -n19 ionice -c3 find "$P" -xdev -type f \( -name '*.php' -o -name '*.phtml' -o -name '*.php[0-9]' -o -name '*.phar' -o -name '*.inc' -o -name '*.ico' \
    -o -name '*.pht' -o -name 'wp-*.gz' -o -name '*.suspected' -o -name '*.txt' -o -name .htaccess -o -name .user.ini -o -name php.ini \
    -o -iregex ".*\.\($(printf '%s' "$RW_EXT" | sed 's/|/\\|/g')\)" -o -iname '*decrypt*' -o -iname '*ransom*' -o -iname '*recover*' -o -iname '*restore*' -o -iname '*readme*' -o -iname '*how*to*' -o -iname '!*' -o -iname '*tebusan*' \) \
    -size -2G "${FINDOPT[@]}" -printf '%s\t%p\n' 2>/dev/null | grep -vE "$(printf '%s' "$PRUNE" | sed 's/\^/\\t/')" > "$CUR"
  awk -F'\t' '$1>0 && $2 ~ /\.(php|phtml|pht|php[0-9]|phar|inc|ico|suspected)$/{print $2}' "$CUR" >> "$LIST"
  awk -F'\t' '$1>0 && $1<524288 && $2 ~ /\.txt$/{print $2}' "$CUR" >> "$TXT"
  # kandidat berkas inti WordPress (dibandingkan dengan checksum resmi di langkah 2b)
  awk -F'\t' '$2 ~ /\/wp-(admin|includes)\/.*\.(php|phtml|pht)$/ || $2 ~ /\/(wp-[a-z-]+|xmlrpc|index)\.php$/{print $2}' "$CUR" | grep -v '/wp-content/' >> "$INTI"

  # plugin yang dikenal dipasang peretas, dan banyak file manager sekaligus dalam satu situs (selalu dicek, tidak mengikuti --since)
  find "$P" -mindepth 1 -maxdepth 5 -type d -path '*/wp-content/plugins' 2>/dev/null | grep -vE "$PRUNE" | while IFS= read -r pd; do
    ls -1 "$pd" 2>/dev/null | grep -xiE 'ioxi|zeddnin|kicau-mania|wp-compat|plugin-premium|master-guardian|seo-manage' | while IFS= read -r x; do
      add SEDANG plugin-dikenal-peretas "$pd/$x" "nama plugin yang pernah dipasang peretas, cek isinya"; done
    # konektor "penempatan link" yang dikendalikan dari luar (pola plugin bbc: placements + watchdog yang memasang ulang dirinya)
    for x in "$pd"/*/watchdog-stub.php; do
      [ -f "$x" ] && ls "$(dirname "$x")"/includes/class-*-placements.php >/dev/null 2>&1 && add MANUAL plugin-penempatan-link "$(dirname "$x")" "plugin penyisip link judi/spam yang dikendalikan dari luar; karantina foldernya + mu-plugin watchdog-nya, hapus opsi <nama>_* di database"; done
    wc=${pd%/plugins}
    for x in "$wc"/mu-plugins/*.php; do
      [ -f "$x" ] && grep -qaE 'class_exists\(.[A-Za-z]+_Watchdog.\)|reinstalls the signed plugin package|keeps [A-Za-z]+ active \(activating it' "$x" && add MANUAL mu-watchdog "$x" "mu-plugin yang memasang/mengaktifkan ulang plugin penyisip; karantina bersama pluginnya"; done
    # cloaking SEO di functions.php tema: isi berbeda khusus untuk bot Google (diapit penanda /* <md5> */)
    for x in "$wc"/themes/*/functions.php; do
      [ -f "$x" ] && grep -qa 'ipranges/goog\.txt' "$x" && grep -qaE 'wp_custom_filters|get_option\(md5\(sha1\(\$_SERVER\[.HTTP_HOST.\]\)\)\)' "$x" \
        && add MANUAL tema-cloaking-seo "$x" "$(grep -aoE -m1 '/\* [0-9a-f]{32} \*/' "$x") blok sisipan di antara dua penanda itu; buang bloknya, hapus opsi wp_custom_filters/wp_custom_range/md5(sha1(host)) di database"; done
    fm=$(ls -1 "$pd" 2>/dev/null | grep -iE 'file-?manager|filester|wpide|fileorganizer|file-?browser|wp-file' | tr '\n' ' ')
    [ "$(wc -w <<< "$fm")" -ge 3 ] && add SEDANG banyak-file-manager "$pd" "$fm(peretas sering memasang beberapa file manager sekaligus)"
  done

  # ransomware: berkas yang sudah terenkripsi (dihitung per ekstensi) dan catatan tebusan
  awk -F'\t' '{print $2}' "$CUR" | grep -aiE "\.($RW_EXT)$" | grep -viE '(/vendor/|/node_modules/|/\.git/|composer\.lock$|package-lock|yarn\.lock|\.(js|css|php)\.(enc|lock)$)' \
    | awk '{n=split($0,a,"."); e=tolower(a[n]); c[e]++; if(!(e in x)) x[e]=$0} END{for(e in c) print c[e]"\t."e"\t"x[e]}' | while IFS=$'\t' read -r n e x; do
      if [ "$n" -ge 20 ]; then add MANUAL ransomware-berkas-terenkripsi "$P" "$n berkas $e, contoh: $x"
      else add SEDANG berkas-ekstensi-enkripsi "$P" "$n berkas $e, contoh: $x"; fi; done
  awk -F'\t' '$1>0 && $1<262144{print $2}' "$CUR" | grep -aiE "$RW_NOTE" | while IFS= read -r f; do
    grep -qaiE '(files|data|berkas|file anda).{0,60}(encrypt|enkripsi|locked|dikunci)' "$f" && grep -qaiE 'bitcoin|\bbtc\b|monero|\bxmr\b|ransom|tebus|decryptor|telegram|tox ?(chat|id)|\.onion' "$f" && add MANUAL catatan-tebusan "$f" "$(head -c 120 "$f" | tr -s '\n\t\r ' ' ')"; done

  # PHP di uploads
  awk -F'\t' '$2 ~ /\/wp-content\/uploads\/.*\.(php|phtml|phar)$/{print $2}' "$CUR" | grep -vE "/uploads/($ALLOW_UPLOADS)/|/index\.php$" \
    | while IFS= read -r f; do add SEDANG php-di-uploads "$f" "$(stat -c '%s byte %y' "$f" | cut -c1-40)"; done

  # plugin bernama hash (bisa dengan awalan pendek, misalnya bd-22a208fa4899) dan PHP bernama acak di folder aset (pola unggahan massal)
  awk -F'\t' '$1>0 && $2 ~ /\.php$/{print $2}' "$CUR" | grep -aoE '^.*/wp-content/plugins/([a-z]{1,4}-)?[0-9a-f]{12,40}/' | sort -u \
    | while IFS= read -r f; do add SEDANG plugin-nama-acak "$f" "nama folder plugin berupa hash, biasanya unggahan peretas"; done
  # plugin yang kodenya dipecah ke banyak potongan teks (pola WPSM Bridge), dan pemuat ulangnya
  awk -F'\t' '{print $2}' "$CUR" | grep -aoE '^.*/wp-content/plugins/[^/]+/parts/part-[0-9]{3}\.txt$' | sed 's#/parts/part-[0-9]*\.txt$#/#' | sort | uniq -c \
    | while read -r n f; do [ "$n" -ge 3 ] && add MANUAL plugin-kode-terpecah "$f" "$n potongan kode di parts/ (pola backdoor WPSM Bridge); hapus foldernya dan opsi wpsm_service_* di database"; done
  awk -F'\t' '$2 ~ /\/wpmaintenance-cache\.php$/{print $2}' "$CUR" | while IFS= read -r f; do add MANUAL pemuat-wpsm "$f" "nama pemuat ulang backdoor WPSM Bridge, periksa isinya"; done
  awk -F'\t' '$1>0 && $2 ~ /\.php$/{print $2}' "$CUR" | grep -aE '/(assets|images?|img|css|js|fonts|media)/[0-9a-f]{10,16}(index)?\.php$' \
    | while IFS= read -r f; do add SEDANG php-nama-acak "$f" "$(stat -c '%s byte %y' "$f" | cut -c1-40)"; done

  # PHP di folder aset inti WordPress atau folder tersembunyi di dalamnya: aslinya tidak pernah ada PHP di situ
  awk -F'\t' '$1>0 && $2 ~ /\.(php|phtml|pht)$/{print $2}' "$CUR" \
    | grep -E '/wp-admin/(images|css|js)/|/wp-includes/(images|css|fonts|certificates)/|/wp-(admin|includes)/([^/]+/)*\.[^/]+/|/wp-includes/js/[^/]+/[0-9]{4,}/' \
    | grep -vE '/wp-includes/(fonts/class-wp-font-[a-z-]+|css/dist/[a-z/.-]+)\.php$' \
    | while IFS= read -r f; do add SEDANG php-di-folder-inti "$f" "$(stat -c '%s byte %y' "$f" | cut -c1-40)"; done

  # mu-plugins dengan fungsi berbahaya
  awk -F'\t' '$1>0 && $2 ~ /\/wp-content\/mu-plugins\/[^\/]*\.php$/{print $2}' "$CUR" | grep -vE "/($ALLOW_MU)\.php$" | while IFS= read -r f; do
    m=$(grep -aoE "$SIG_MU" "$f" | sort -u | tr '\n' ' '); [ -n "$m" ] && add SEDANG mu-plugin "$f" "$m"; done

  # PHP 0 byte
  n0=$(awk -F'\t' '$1==0 && $2 ~ /\.php$/ && $2 !~ /\/index\.php$/{print $2}' "$CUR" | tee -a "$OUTDIR/php-0byte.lst" | wc -l)
  [ "$n0" -gt 0 ] && add INFO php-0-byte "$P" "$n0 berkas (bisa sisa malware yang dinetralkan, bisa memang kosong) → $OUTDIR/php-0byte.lst"

  # .htaccess identik yang disebar
  nh=$(awk -F'\t' '$1==200 && $2 ~ /\/\.htaccess$/{print $2}' "$CUR" | tr '\n' '\0' | xargs -0 -r md5sum 2>/dev/null | grep -c '^8c7693fb77f00074bc42c9120a47d07c')
  [ "$nh" -gt 20 ] && add INFO htaccess-sebaran "$P" "$nh .htaccess rewrite WP identik disebar (jejak peretas)"

  # .htaccess yang membuat berkas non-PHP dijalankan sebagai PHP
  awk -F'\t' '$2 ~ /\/\.htaccess$/{print $2}' "$CUR" | tr '\n' '\0' \
    | xargs -0 -r grep -laiE '^\s*Add(Handler|Type)\s+\S*php\S*\s.*\.?\b(txt|jpe?g|gif|png|ico|css|xml|html?)\b' 2>/dev/null \
    | while IFS= read -r f; do add SEDANG htaccess-handler-php "$f" "$(grep -aiE -m1 '^\s*Add(Handler|Type)\s+\S*php' "$f")"; done

  # .htaccess yang mengarahkan alamat halaman ke PHP tersembunyi (nama diawali titik) = halaman judol titipan
  awk -F'\t' '$2 ~ /\/\.htaccess$/{print $2}' "$CUR" | tr '\n' '\0' \
    | xargs -0 -r grep -laE '^\s*RewriteRule\s+\S+\s+/?([^ ]*/)?\.[A-Za-z0-9_-]+\.php\b' 2>/dev/null \
    | while IFS= read -r f; do add MANUAL htaccess-php-tersembunyi "$f" "$(grep -aE -m1 '^\s*RewriteRule\s+\S+\s+/?([^ ]*/)?\.[A-Za-z0-9_-]+\.php\b' "$f")"; done

  # arsip wp-*.gz yang isinya kode PHP (bukan pustaka WordPress seperti wp-tinymce.js.gz)
  awk -F'\t' '$1>0 && $2 ~ /\/wp-[^\/]*\.gz$/{print $2}' "$CUR" | while IFS= read -r f; do
    zcat -- "$f" 2>/dev/null | head -c 200 | grep -qa '^<?php' && add TINGGI php-dalam-gz "$f" "kode PHP disimpan sebagai arsip"; done

  # auto_prepend/append: satu temuan per berkas tujuan
  awk -F'\t' '$2 ~ /\/(\.htaccess|\.user\.ini|php\.ini)$/{print $2}' "$CUR" | tr '\n' '\0' \
    | xargs -0 -r grep -laiE 'auto_(prepend|append)_file' 2>/dev/null | while IFS= read -r f; do
      prepend_values "$f" | while IFS= read -r v; do
        case "$v" in /*) t=$v;; *) t=$(dirname "$f")/$v;; esac
        printf '%s\t%s\n' "$t" "$f"; done; done \
    | sort | awk -F'\t' '$1!=t{if(t!="")print t"\t"f"\t"n; t=$1; f=$2; n=0} {n++} END{if(t!="")print t"\t"f"\t"n}' \
    | while IFS=$'\t' read -r t f n; do
        if [ ! -e "$t" ]; then add SEDANG auto-prepend "$f" "tujuan TIDAK ADA, situs bisa error: $t ($n konfigurasi)"
        elif [ ! -s "$t" ]; then add INFO auto-prepend-kosong "$f" "tujuan 0 byte, kemungkinan sisa infeksi: $t ($n konfigurasi)"
        elif grep -qaE "$SIG_TINGGI" "$t"; then add MANUAL auto-prepend-webshell "$f" "memuat webshell $t ($n konfigurasi) — hapus baris prepend dulu, baru berkasnya"
        elif prepend_sah "$t"; then :
        elif head -c 400 "$t" | grep -qa 'ionCube'; then add SEDANG auto-prepend "$f" "terenkripsi ionCube, isi tidak bisa dicek: $t ($n konfigurasi)"
        else add SEDANG auto-prepend "$f" "$t ($n konfigurasi)"; fi; done

  # robots.txt dengan sitemap domain asing (butuh cPanel; selalu dicek, tidak mengikuti --since)
  [ -f /etc/userdomains ] && find "$P" -xdev -maxdepth 3 -name robots.txt 2>/dev/null | grep -vE "$PRUNE" | while IFS= read -r f; do
    own=$(stat -c %U "$f")
    grep -aiE '^\s*Sitemap:' "$f" | grep -aoiE 'https?://[^/[:space:]]+' | tr 'A-Z' 'a-z' | sed -E 's#^https?://(www\.)?##; s/:[0-9]+$//' | sort -u \
      | while IFS= read -r h; do host_sendiri "$h" "$own" "$f" || add SEDANG robots-sitemap-asing "$f" "$h"; done; done

  # halaman judi statis (HTML/PHP/txt di luar database): selalu dicek semua, tidak mengikuti --since.
  # PHP plugin/tema hanya yang berubah (ikut --since) supaya cepat; inti wp-admin/wp-includes dicek lewat checksum.
  { nice -n19 ionice -c3 find "$P" -xdev -type f \( -iname '*.htm' -o -iname '*.html' -o -iname '*.shtml' -o -iname '*.xhtml' -o -iname '*.php' -o -iname '*.txt' -o -iname '*.asp' -o -iname '*.aspx' \) -size -8M 2>/dev/null \
      | grep -vE "$PRUNE" | grep -vE "$JUDOL_LEWAT" | grep -vE '/wp-content/(plugins|themes|mu-plugins)/'
    awk -F'\t' '$1>0 && $2 ~ /\/wp-content\/(plugins|themes|mu-plugins)\/.*\.(php|html?)$/{print $2}' "$CUR" | grep -vE "$JUDOL_LEWAT"; } | sort -u \
    | tr '\n' '\0' | LC_ALL=C nice -n19 xargs -0 -r -P2 -n300 grep -laiwE -e "$JUDOL_KATA" -- 2>/dev/null | while IFS= read -r f; do
      o=$(stat -c %U "$f" 2>/dev/null); [ -n "${JUDOL_SUSP[$o]}" ] && continue
      t=$(LC_ALL=C grep -oaiwE -e "$JUDOL_KATA" -- "$f" 2>/dev/null | tr 'A-Z' 'a-z' | tr -d ' ' | sort | uniq -c | sort -rn)
      nk=$(wc -l <<< "$t"); nt=$(awk '{s+=$1} END{print s+0}' <<< "$t")
      [ "$nk" -ge 3 ] && [ "$nt" -ge 5 ] || continue
      # daftar kata judi di dalam kode (filter komentar/pemindai keamanan): istilah dalam tanda kutip → bukan halaman judi
      [ "$(LC_ALL=C grep -oaiE "['\"](slot|togel|gacor|judi|sbobet|casino|kasino|maxwin|toto|parlay|scatter)['\"]" -- "$f" | wc -l)" -ge 2 ] && continue
      ist=$(awk '{printf "%s%s(%d)", (NR>1?",":""), $2, $1}' <<< "$t" | cut -c1-90)
      jd=$(LC_ALL=C grep -oaiE -m1 '<title[^>]*>[^<]{0,80}' -- "$f" | sed 's/<title[^>]*>//' | tr -s ' \t\r' ' ')
      dr=${f%/*}; b=${f##*/}
      if [ -n "${JUDOL_DR[$dr]}" ] && [[ "$b" =~ ^(index|default|home|main)\.[A-Za-z]+$ ]]; then
        printf '%s\t%s\n' "$o" "${JUDOL_DR[$dr]}" >> "$OUTDIR/.situs-judol.lst"
        add MANUAL situs-judol "$f" "halaman depan ${JUDOL_DR[$dr]} = situs judi (akun $o): $nk istilah $ist | ${jd:-tanpa judul}; suspend akunnya"
      else
        add TINGGI halaman-judol "$f" "$nk istilah judi $ist | ${jd:-tanpa judul}"
      fi
    done
done
if [ -s "$OUTDIR/.situs-judol.lst" ]; then
  sort -u "$OUTDIR/.situs-judol.lst" | awk -F'\t' '{n[$1]++; d[$1]=d[$1]" "$2} END{for(u in n) print u"\t"n[u]"\t"d[u]}' | while IFS=$'\t' read -r u n d; do
    add MANUAL akun-situs-judol "$u" "$n situs judi di akun ini:$(cut -c1-140 <<< "$d") → suspend akun"; done
  rm -f "$OUTDIR/.situs-judol.lst"
fi
[ $DBONLY -eq 1 ] && echo "-- hanya database, berkas tidak dipindai" || echo "-- berkas diperiksa: $(wc -l < "$LIST") PHP, $(wc -l < "$TXT") txt"

# ---------- 2. tanda tangan ----------
# keluaran grep -Z: <berkas>\0<cuplikan>\n, aman untuk nama berkas yang mengandung ':'
# LC_ALL=C: jauh lebih cepat untuk pola panjang, dan berkas non-UTF-8 tetap terbaca
# tiap proses paralel menulis ke berkas sendiri supaya keluarannya tidak tercampur
cocok() {
  local d; d=$(mktemp -d "$OUTDIR/.cocok.XXXXXX") || return 1
  tr '\n' '\0' < "$2" | LC_ALL=C nice -n19 xargs -0 -r -P2 -n400 sh -c 'p=$1; o=$(mktemp "$2/XXXXXXXX") || exit 1; shift 2; grep -HZoaE -m1 -e "$p" -- "$@" > "$o" 2>/dev/null; :' _ "$1" "$d"
  find "$d" -type f -exec cat {} +; rm -rf "$d"
}
declare -A LIHAT; LOGN=0
while IFS= read -r -d '' f && IFS= read -r m; do
  [ -n "${LIHAT[$f]}" ] && continue
  LIHAT["$f"]=1
  # berkas yang menyebut >=3 nama webshell berbeda biasanya detektor keamanan → cek manual, jangan dikarantina
  if [[ "$m" =~ ^(FilesM|b374k|IndoXploit|alfa|WSO|Mini) ]] \
     && [ "$(grep -aoiE 'filesman|b374k|indoxploit|c99|r57|\bwso\b|alfashell|weevely' "$f" | tr 'A-Z' 'a-z' | sort -u | wc -l)" -ge 3 ] \
     && ! grep -qaE '(eval|assert|system|passthru|shell_exec|popen|proc_open)\(\s*@?\$' "$f"; then
    add SEDANG daftar-nama-webshell "$f" "menyebut beberapa nama webshell, mungkin detektor keamanan"; continue
  fi
  if [[ "$f" =~ $LOG_CI ]] && head -n1 "$f" | grep -qaE "^<\?php +defined\(.BASEPATH.\) +OR +exit"; then
    LOGN=$((LOGN+1)); continue
  fi
  [[ "$m" == wp2shell && "$f" =~ $ALLOW_WP2SHELL ]] && { add SEDANG aturan-keamanan "$f" "$m — kemungkinan aturan plugin keamanan"; continue; }
  # eval(...) yang hanya disebut di komentar atau teks, bukan kode yang jalan
  if [[ "$m" =~ ^eval\( ]] && ! grep -aE 'eval\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s*\(' "$f" | grep -vE '^\s*(//|\*|#)[^?]*$' | grep -qvE 'base64_decode\(\s*(\)|\.\.\.)' \
     && ! grep -aE "$SIG_TINGGI" "$f" | grep -qvE 'eval\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)'; then
    add SEDANG eval-di-komentar "$f" "$m"; continue
  fi
  add TINGGI webshell "$f" "$m"
done < <(cocok "$SIG_TINGGI" "$LIST")
[ $LOGN -gt 0 ] && add INFO log-aplikasi "-" "$LOGN log CodeIgniter mencatat percobaan serangan (bukan webshell)"
while IFS= read -r -d '' f && IFS= read -r m; do
  [ -n "${LIHAT[$f]}" ] && continue
  [[ "$m" == base64_decode* && "$f" =~ $ALLOW_B64 ]] && continue
  [[ "$m" == create_function* || "$m" == preg_replace* ]] && [[ "${f,,}" =~ ${ALLOW_LIB,,} ]] && continue
  # ransomware PHP: semua ciri harus ada; kalau tidak, enkripsi biasa (bukan temuan)
  if [[ "$m" == openssl_encrypt* || "$m" == mcrypt_encrypt* ]]; then
    LIHAT["$f"]=1
    [[ "$f" =~ $ALLOW_RW ]] && continue
    grep -qaE "$SIG_RW_JELAJAH" "$f" && grep -qaE "$SIG_RW_UBAH" "$f" && grep -qaE "$SIG_RW_TEBUS" "$f" \
      && add TINGGI ransomware-php "$f" "enkripsi + jelajah folder + hapus/ganti nama + $(grep -aoE -m1 "$SIG_RW_TEBUS" "$f" | head -1)"
    continue
  fi
  # pintu belakang berkunci: parameter rahasia + eksekusi perintah atau baca password database
  [[ "$m" =~ ^\$_[A-Z]+\[.k.\] && "$m" != *'$this->'* ]] && grep -qaE "$SIG_AKSI" "$f" && { LIHAT["$f"]=1; add TINGGI pintu-belakang-berkunci "$f" "$m"; continue; }
  # kode teracak "goto": dikumpulkan, dilaporkan per folder
  [[ "$m" == goto* ]] && { LIHAT["$f"]=1; echo "$f" >> "$OUTDIR/kode-goto.lst"; continue; }
  LIHAT["$f"]=1; add SEDANG mencurigakan "$f" "$m"
done < <(cocok "$SIG_SEDANG" "$LIST")
[ -s "$OUTDIR/kode-goto.lst" ] && while read -r n d; do
  add SEDANG kode-teracak-goto "$d" "$n berkas di folder ini → $OUTDIR/kode-goto.lst"
done < <(sed 's#/[^/]*$##' "$OUTDIR/kode-goto.lst" | sort | uniq -c)
# .ico berisi PHP = backdoor klasik
while IFS= read -r f; do
  [ -z "${LIHAT[$f]}" ] && grep -qa '<?php' "$f" && add TINGGI php-dalam-ico "$f" "$(head -c 80 "$f" | tr -d '\0')"
done < <(grep -E '\.ico$' "$LIST")
# webshell disimpan sebagai .txt (dijalankan lewat include, prepend, atau handler)
while IFS= read -r -d '' f && IFS= read -r m; do
  [ -n "${LIHAT[$f]}" ] && continue
  LIHAT["$f"]=1; grep -qaE '<\?(php|=)' "$f" && add SEDANG webshell-dalam-txt "$f" "$m"
done < <(cocok "$SIG_TINGGI" "$TXT")
rm -f "$CUR" "$TXT"

# ---------- 2b. integritas inti WordPress (checksum resmi api.wordpress.org) ----------
if [ $DBONLY -eq 0 ] && [ -s "$INTI" ]; then
  if command -v python3 >/dev/null 2>&1; then
    mkdir -p "$BASE/cache"
    cat > "$OUTDIR/.inti.py" <<'PYINTI'
import sys, os, re, json, hashlib, urllib.request
cache, outdir = sys.argv[1], sys.argv[2]
roots = {}
for f in sys.stdin.read().split("\n"):
    if not f: continue
    m = re.match(r"^(.*?)/wp-(admin|includes)/", f)
    if m: r = m.group(1)
    else:
        r, b = os.path.split(f)
        if not re.match(r"^(wp-[a-z-]+|xmlrpc|index)\.php$", b): continue
    if os.path.isfile(r + "/wp-includes/version.php"): roots.setdefault(r, []).append(f)
def ambil(v, loc):
    c = f"{cache}/checksum-{v}-{loc}.json"
    if os.path.isfile(c):
        try: return json.load(open(c))
        except Exception: pass
    for _ in range(2):
        try:
            d = json.load(urllib.request.urlopen(f"https://api.wordpress.org/core/checksums/1.0/?version={v}&locale={loc}", timeout=25)).get("checksums")
            if isinstance(d, dict) and d.get("wp-includes/version.php"):
                json.dump(d, open(c, "w")); return d
            return None
        except Exception: pass
    return None
# Indeks md5 SEMUA versi WordPress (4.0+, en_US): berkas yang identik dengan berkas resmi versi lain
# adalah sisa upgrade / versi campur, bukan malware. Versi lama tidak pernah berubah, jadi cache disimpan permanen.
def semua_versi():
    sc = f"{cache}/stable-check.json"
    try:
        if not os.path.isfile(sc) or os.path.getmtime(sc) < __import__("time").time() - 86400:
            d = urllib.request.urlopen("https://api.wordpress.org/core/stable-check/1.0/", timeout=25).read()
            json.loads(d); open(sc, "wb").write(d)
        vers = [v for v in json.load(open(sc)) if re.match(r"^([4-9]|\d\d)\.", v)]
    except Exception:
        return None, None
    per_jalur, semua = {}, set()
    for v in vers:
        c = f"{cache}/md5-{v}-en_US.json"; d = None
        if os.path.isfile(c):
            try: d = json.load(open(c))
            except Exception: d = None
        if d is None:
            try:
                raw = urllib.request.urlopen(f"https://api.wordpress.org/core/checksums/1.0/?version={v}&locale=en_US", timeout=25).read()
                d = json.loads(raw); open(c, "wb").write(raw)
            except Exception: continue
        d = d.get("checksums") or {}
        if isinstance(d, dict) and v in d: d = d[v]
        if not isinstance(d, dict): continue
        for p, h in d.items():
            per_jalur.setdefault(p, set()).add(h); semua.add(h)
    return per_jalur, semua
IDX, IDX_SEMUA = semua_versi()
def md5(f):
    try: return hashlib.md5(open(f, "rb").read()).hexdigest()
    except OSError: return None
nlst = [0]
def daftar(nama, isi):
    nlst[0] += 1; lst = f"{outdir}/{nama}-{nlst[0]}.lst"; open(lst, "w").write("\n".join(isi) + "\n"); return lst
BAHAYA = re.compile(rb"eval\s*\(|assert\s*\(|base64_decode|gzinflate|gzuncompress|str_rot13|\$_(POST|GET|REQUEST|COOKIE|FILES)|file_put_contents|move_uploaded_file|shell_exec|passthru|proc_open|DB_PASSWORD|wp_set_auth_cookie|create_function|\\x[0-9a-fA-F]{2}\\x[0-9a-fA-F]{2}")
gagal = []
for r, fs in sorted(roots.items()):
    try: t = open(r + "/wp-includes/version.php", errors="replace").read()
    except OSError: continue
    v = re.search(r"\$wp_version\s*=\s*'([0-9][0-9a-zA-Z.-]*)'", t); loc = re.search(r"\$wp_local_package\s*=\s*'([A-Za-z_]+)'", t)
    if not v: gagal.append(r); continue
    cs = (ambil(v.group(1), loc.group(1)) if loc else None) or ambil(v.group(1), "en_US")
    if not cs: gagal.append(f"{r} ({v.group(1)})"); continue
    beda, asing, campur, lama, salah = [], [], [], [], []
    for f in sorted(set(fs)):
        rel = f[len(r) + 1:]
        if rel in cs:
            h = md5(f)
            if h is None or h == cs[rel]: continue
            if IDX and h in IDX.get(rel, ()): campur.append(f)      # berkas resmi versi lain di jalur yang sama
            else: beda.append(f)
        elif rel not in ("wp-config.php",) and not rel.startswith("wp-content/"):
            h = md5(f) if IDX else None
            if h and h in IDX.get(rel, ()): lama.append(f)          # sisa versi lama yang tidak terhapus saat upgrade
            elif h and h in IDX_SEMUA: salah.append(f)              # salinan berkas resmi di jalur lain
            else: asing.append(f)
    if campur:
        print(f"INFO\tinti-wp-versi-campur\t{r}\t{len(campur)} berkas inti = WordPress resmi versi lain (upgrade tidak tuntas) → {daftar('inti-versi-campur', campur)}")
    if lama:
        print(f"INFO\tinti-wp-sisa-versi-lama\t{r}\t{len(lama)} berkas resmi WordPress versi lama tertinggal → {daftar('inti-sisa-lama', lama)}")
    if salah:
        print(f"INFO\tinti-wp-salinan-salah-tempat\t{r}\t{len(salah)} salinan berkas resmi WordPress di jalur lain (unggahan salah folder) → {daftar('inti-salah-tempat', salah)}")
    if len(beda) > 20:
        print(f"MANUAL\tinti-wp-diubah\t{r}\t{len(beda)} berkas inti WordPress {v.group(1)} diubah (tidak cocok versi resmi mana pun) → {daftar('inti-diubah', beda)}")
    else:
        for f in beda: print(f"MANUAL\tinti-wp-diubah\t{f}\tberbeda dari semua versi resmi WordPress; ganti dengan berkas asli {v.group(1)} (jangan dihapus)")
    kosong = []
    for f in asing:
        try:
            if os.path.getsize(f) == 0: kosong.append(f); continue
            isi = open(f, "rb").read(300000)
        except OSError: continue
        m = BAHAYA.search(isi)
        if m: print(f"MANUAL\tinti-wp-berkas-asing-berbahaya\t{f}\tPHP asing di folder inti WordPress {v.group(1)} berisi {m.group(0).decode(errors='replace')[:30]}; hampir pasti backdoor/salinan wp-config")
        else: print(f"SEDANG\tinti-wp-berkas-asing\t{f}\tbukan bagian WordPress {v.group(1)} resmi ({os.path.getsize(f)} byte)")
    if kosong:
        lst = f"{outdir}/inti-asing-0byte.lst"; open(lst, "a").write("\n".join(kosong) + "\n")
        print(f"INFO\tinti-wp-asing-0-byte\t{r}\t{len(kosong)} PHP 0 byte bernama asing di folder inti (sisa webshell yang dinetralkan) → {lst}")
if gagal:
    open(f"{outdir}/inti-tidak-dicek.lst", "w").write("\n".join(gagal) + "\n")
    print(f"INFO\tinti-wp-tidak-dicek\t-\t{len(gagal)} situs: checksum resmi tidak terambil → {outdir}/inti-tidak-dicek.lst")
if IDX is None:
    print(f"INFO\tinti-wp-indeks-versi\t-\tindeks semua versi WordPress tidak terambil; sisa versi lama bisa ikut tertandai")
print(f"INFO\tinti-wp-dicek\t-\t{len(roots)} situs WordPress, {sum(len(set(x)) for x in roots.values())} berkas inti dibandingkan")
PYINTI
    while IFS=$'\t' read -r l k f m; do add "$l" "$k" "$f" "$m"; done < <(sort -u "$INTI" | nice -n19 ionice -c3 python3 -I "$OUTDIR/.inti.py" "$BASE/cache" "$OUTDIR")
    rm -f "$OUTDIR/.inti.py"
  else
    add INFO inti-wp-tidak-dicek "-" "python3 tidak ada, integritas inti WordPress tidak dicek"
  fi
fi
rm -f "$INTI"

# ---------- akses cPanel yang tertinggal (hanya laporan) ----------
# password baru tidak mematikan token API dan akun FTP tambahan, jadi keduanya dilaporkan terpisah
if [ $CPANEL -eq 1 ] && [ ${#USERS[@]} -gt 0 ] && [ $DBONLY -eq 0 ]; then
  BOT=$(grep -aE '/cpsess[0-9]+//execute/Fileman/(save_file_content|upload_files)[^"]*" 200 ' /usr/local/cpanel/logs/access_log 2>/dev/null | awk '{print $3}' | sort | uniq -c)
  for u in "${USERS[@]}"; do
    x=$(grep -aoE '^defaultftp[0-9]+@[^:]+' "/etc/proftpd/$u" 2>/dev/null | tr '\n' ' ')
    [ -n "$x" ] && add SEDANG ftp-nama-otomatis "$u" "akun FTP $x— pastikan pemilik yang membuat"
    t=/var/cpanel/authn/api_tokens_v2/cpanel/$u.json
    [ -s "$t" ] && x=$(grep -aoE '"name" ?: ?"[^"]+"' "$t" | sed -E 's/.*: ?"([^"]*)"/\1/' | tr '\n' ' ') && [ -n "$x" ] && add INFO token-api-cpanel "$u" "token: $x— pastikan milik pemilik akun"
    n=$(awk -v u="$u" '$2==u{print $1}' <<< "$BOT")
    [ -n "$n" ] && add MANUAL cpanel-ditulis-bot "$u" "$n berkas ditulis lewat cPanel dengan pola bot, password cPanel kemungkinan bocor"
  done
fi

# ---------- 3. database WordPress (hanya laporan) ----------
MYSQL=$(command -v mariadb || command -v mysql)
[ $DODB -eq 1 ] && [ -z "$MYSQL" ] && { echo "-- --db dilewati: klien mariadb/mysql tidak ditemukan"; DODB=0; }
if [ $DODB -eq 1 ] && ! e=$("$MYSQL" -N -B -e 'select 1' 2>&1 >/dev/null); then
  echo "!! CEK DATABASE GAGAL, tidak ada database yang diperiksa: $e"
  add MANUAL db-gagal "-" "tidak bisa masuk database: $e"; DODB=0
fi
if [ $DODB -eq 1 ]; then
  # pola regexp SQL: <script>; | xdav_tracker | ['\x61\x74\x6f\x62'] (atob tersamar) | fromCharCode((1+2) | "script"/"https" dalam kode angka | domain pemuat
  SIG_DB='<script>;|<script>function xdav_tracker|x61.{1,2}x74.{1,2}x6f.{1,2}x62|fromCharCode[(][(][0-9]+[+][0-9]|fromCharCode[(]115,99,114,105,112,116[)]|fromCharCode[(]104,116,116,112,115,58|interseq[.]at/|latoem[.]biz/|renotad[.]com/|collectfasttracks[.]com|startservicefounds[.]com'
  DBOK=$OUTDIR/db-diperiksa.lst; DBERR=$OUTDIR/db-gagal.lst; : > "$DBOK"; : > "$DBERR"
  # pos berbau judi dipilah: JUDOL (spam/promosi, hapus), BERITA (berita/edukasi), BUKAN (salah tangkap, mis. Bandar Lampung); rincian per pos di judol.tsv
  JUDOLPY=""; command -v python3 >/dev/null && { JUDOLPY=$OUTDIR/.judol.py; cat > "$JUDOLPY" <<'PYJUDOL'
import re, sys, subprocess, base64, collections
# klasifikasi pos berbau judi: JUDOL (spam/promosi), BERITA (berita/edukasi), BUKAN (salah tangkap)
FP = re.compile(r"bandar (lampung|seri|udara|baru|jaya|sakti)|bandara|syahbandar|pelabuhan|\btotok\w*|\btoto (invitation|wolff|santoso|suwarto)|\bresti toto|death'?s roulette|\bto·|\bban·dar|kbbi|(biar|bikin|lebih|agar|supaya|makin) gacor|(burung|kenari|ciblek|murai|kicau|lovebird|perkutut)\b[^.]{0,60}gacor|(kendaraan|mesin|motor|mobil|ponsel|hp|laptop|performa)\b[^.]{0,40}gacor", re.I)
CORE = re.compile(r"\b(judi|judol|perjudian|slots?|casino\w*|kasino\w*|kasyn\w*|cassino|togel|toto(4d|macau)?|poker\w*|betting|bets?|bovada|gambl\w*|blackjack|roulette|baccarat|sportsbook|bookmaker|taruhan|jackpot|apuestas|joker123|bandarq|sbobet|pragmatic\w*|olxtoto|cuan128|bola88|poker88|we88|mostbet|most bet|domino ?qq|qq\w*|spin|rtp|penjudi|berjudi|pkv|shio|syair|togog|pokies|bettors?|wager\w*|sportsbetting|jogo|gacor|maxwin|freebet|domino\w*|slot\d+|link alternatif|bonus deposit|tanpa deposit|deposit (via|pulsa)|kronors?|spel\w*|wildz|conquestador)\b", re.I)
INDO = re.compile(r"\b(yang|dan|di|ke|dari|untuk|dengan|ini|itu|cara|apa|kenapa|mengapa|bisa|sudah|tidak|tempat|harga|jasa)\b", re.I)
ENG = re.compile(r"\b(the|and|of|with|you|are|is|on-line|online|games?|machines?|people|which|that)\b", re.I)
PROMO = re.compile(r"\b(situs|agen|bandar(q| togel| judi)|terbaik|terpercaya|resmi|cara (main|bermain|daftar|menang)|panduan|tips|trik|strategi|rekomendasi|menguntungkan|menyenangkan|sensasi|nikmati|keuntungan|bermain|main|daftar|login|link|gacor|maxwin|bonus|deposit|room|turnamen|duit|uang asli|original|rahasia|menang|kemenangan|populer|tersedia|game|permainan|olahraga)\b", re.I)
NEWS = re.compile(r"\b(polisi|polres|polda|polsek|kapolres|kapolda|ditangkap|tangkap|tersangka|diamankan|razia|satgas|berantas|memerangi|perangi|bahaya|dampak|korban|kecanduan|ketagihan|komdigi|kominfo|blokir|diblokir|haram|mui|ojk|ppatk|pengadilan|vonis|divonis|sidang|pidana|uu|ite|hukum|curi|mencuri|gelapkan|hancurkan|geram|pelajar|siswa|warga|pria|wanita|emak|ibu|ayah|suami|istri|bunuh|cerai|utang|pinjol|hati-hati|waspada|dikenakan|diretas|berkedok|terselubung|candu|bui|mitos|fakta|grebek|mafia|cegah|pencegahan|sosialisasi|edukasi|imbau|larang|jauhi|rehabilitasi|ungkap|bongkar|gerebek|digerebek|asn|pns|tni|pejabat|kades|bupati|presiden|menteri|dpr|dprd|polri|kejari|kejaksaan|pemerintah|pemkab|pemprov|provinsi|kabupaten|dikuasai|berubah jadi|marak|merajalela|ancaman|diam-diam|diam - diam|bos|pelarian|mafia|beroperasi|kasus|diduga|tolak|menolak|dicoret|bansos|terlibat|istana|menkominfo|aiptu|bripka|brigadir|ipda|iptu|akp|kompol)\b", re.I)
STRONG = re.compile(r"\b(polisi|polres|polda|polsek|kapolres|kapolda|bareskrim|ditangkap|tersangka|diamankan|satgas|kominfo|komdigi|pengadilan|vonis|divonis|pidana|bupati|menteri|presiden|mui|ojk|ppatk|warga|pelajar|emak|pria|wanita|uu ite|curi|gelapkan|gerebek|digerebek|memerangi|berantas)\b", re.I)
TIPS = re.compile(r"\b(cara|tips|trik|rumus|kode|syair|prediksi|panduan|mengenal|pelajari|bonanza)\b", re.I)
MEREK = re.compile(r"\b(cuan128|olxtoto|joker123|bandarq|bola88|poker88|pragmatic4d|we88|mostbet|sbobet)\b", re.I)
JUDIDOM = re.compile(r"(slot|toto|gacor|bet|casino|kasino|togel|judi|poker|maxwin|spin|rtp|4d|303|777|88|qq|domino|sbo)", re.I)

def klas(title, teks, doms):
    t = FP.sub(" ", title + " " + teks); ti = FP.sub(" ", title)
    ct, ca = CORE.search(ti), CORE.search(t)
    if "·" in teks[:80]: return "BUKAN", "kamus"
    if not ca: return "BUKAN", "kata pemicu salah tangkap"
    jd = [d for d in doms if JUDIDOM.search(d)]
    if jd and not STRONG.search(t): return "JUDOL", "link ke situs judi " + jd[0]
    if ct and NEWS.search(title) and not jd: return "BERITA", "judul berita"
    # bahasa asing: kata Inggris harus jauh lebih banyak dari kata Indonesia di seluruh isi ("judi online" di berita Indonesia bukan tanda asing)
    ne, ni = len(ENG.findall(teks)), len(INDO.findall(teks))
    if (ct and not INDO.search(title) and not STRONG.search(t) and len(INDO.findall(teks[:400])) < 4) or (ne >= 3 and ni * 3 < ne and not INDO.search(title + " " + teks[:120])):
        return "JUDOL", "artikel judi bahasa asing"
    if ct and TIPS.search(title) and not STRONG.search(t): return "JUDOL", "tips/cara main judi"
    if NEWS.search(t) and not re.search(r"\b(situs|agen|daftar|login|gacor|maxwin|bonus|deposit)\b", ti, re.I): return "BERITA", "berita/edukasi"
    if ct and PROMO.search(title): return "JUDOL", "judul promosi judi"
    if MEREK.search(t): return "JUDOL", "merek situs judi"
    return "CEK", "tidak jelas"

def situs(pos):
    # pos: list [id, title, teks, label, alasan]; situs yang mayoritas judol: sisa CEK/BERITA lemah ikut judol
    c = collections.Counter(p[3] for p in pos)
    if c["JUDOL"] >= 5 and c["JUDOL"] >= 3 * c["BERITA"]:
        for p in pos:
            if p[3] == "CEK" or (p[3] == "BERITA" and not STRONG.search(FP.sub(" ", p[1] + " " + p[2]))):
                p[3], p[4] = "JUDOL", "situs mayoritas judol"
    return pos

if __name__ == "__main__":
    # mode malscan: judol.py <mariadb> <db> <prefix> <berkas-daftar>; cetak "JUDOL BERITA BUKAN CEK id,id,..."
    MY, DB, PF, OUT = sys.argv[1:5]
    RX = r"(slot|gacor|toto|judi|casino|kasino|togel|maxwin|poker|zeus|olympus|blackjack|roulette|baccarat|sportsbook|betting|taruhan|bandar)"
    RXC = r"(slot gacor|situs toto|togel online|maxwin|judi online|link alternatif|rtp live|bonus new member|casino online|online casino)"
    sql = f"""select ID,replace(to_base64(left(post_title,200)),char(10),''),replace(to_base64(left(post_content,20000)),char(10),''),
      (select option_value from `{PF}options` where option_name='home') from `{PF}posts`
      where post_type in ('post','page') and post_status in ('publish','future','draft','private')
      and (lower(post_title) rlike '{RX}' or lower(post_content) rlike '{RXC}') limit 20000"""
    r = subprocess.run([MY, "-N", "-B", "--raw", f"--database={DB}", "-e", sql], capture_output=True, text=True, timeout=300)
    pos = []
    for l in r.stdout.splitlines():
        f = l.split("\t")
        if len(f) < 4: continue
        try: title = base64.b64decode(f[1]).decode("utf-8", "replace"); body = base64.b64decode(f[2]).decode("utf-8", "replace")
        except Exception: continue
        host = re.sub(r"^https?://(www\.)?", "", f[3]).split("/")[0].lower()
        doms = sorted({d.lower().removeprefix("www.") for d in re.findall(r"href=[\"']https?://([A-Za-z0-9.-]+)", body)} - {host})
        teks = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", body)).strip()
        k, a = klas(title, teks, doms); pos.append([f[0], title, teks[:3000], k, a])
    situs(pos)
    c = collections.Counter(p[3] for p in pos)
    if pos:
        with open(OUT, "a") as o:
            for p in pos:
                if p[3] != "BUKAN": o.write("\t".join([DB, p[0], p[3], p[4], p[1].replace("\t", " ").replace("\n", " ")[:120]]) + "\n")
    print(c["JUDOL"], c["BERITA"], c["BUKAN"], c["CEK"], ",".join(p[0] for p in pos if p[3] == "JUDOL")[:300] or "-")
PYJUDOL
  }
  for P in "${PATHS[@]}"; do
    find "$P" -mindepth 1 -maxdepth 4 -name wp-config.php -not -path '*/wp-content/*' 2>/dev/null | grep -vE "$PRUNE" | while read -r W; do
      DB=$(grep -oP "define\(\s*['\"]DB_NAME['\"]\s*,\s*['\"]\K[^'\"]+" "$W" | head -1)
      PF=$(grep -oP "\\\$table_prefix\s*=\s*['\"]\K[^'\"]+" "$W" | head -1)
      [ -z "$DB" ] || [ -z "$PF" ] && continue
      # isi wp-config.php dikuasai pemilik akun, sedangkan query jalan sebagai root: tolak karakter di luar nama yang wajar
      [[ "$DB" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*$ && "$PF" =~ ^[A-Za-z0-9_-]+$ ]] || { printf '%s\t%s\n' "$W" "nama database/prefix tidak wajar" >> "$DBERR"; continue; }
      q(){ timeout 60 "$MYSQL" -N -B --database="$DB" -e "$1" 2>>"$OUTDIR/.db.err" </dev/null; }
      : > "$OUTDIR/.db.err"
      j=$(q "select count(*) from \`${PF}posts\` where post_type in ('post','page') and post_status in ('publish','future','draft','private') and (lower(post_title) rlike '(slot|gacor|toto|judi|casino|kasino|togel|maxwin|poker|zeus|olympus|blackjack|roulette|baccarat|sportsbook|betting|taruhan|bandar|freebet|domino)' or lower(post_content) rlike '(slot gacor|situs toto|togel online|maxwin|judi online|link alternatif|rtp live|bonus new member|casino online|online casino)')")
      if [ "${j:-0}" -gt 0 ] && [ -n "$JUDOLPY" ]; then
        read -r jj jb jn jc jid < <(timeout 300 nice -n19 python3 -I "$JUDOLPY" "$MYSQL" "$DB" "$PF" "$OUTDIR/judol.tsv" 2>/dev/null)
        if [ "${jj:-0}" -gt 3 ]; then add SEDANG db-situs-judol "$W" "$DB: $jj pos JUDOL (ID $jid), berita $jb, bukan judi $jn; situs spam judol atau banyak sisipan → hapus pos JUDOL, rincian judol.tsv"
        elif [ "${jj:-0}" -gt 0 ]; then add SEDANG db-pos-judol "$W" "$DB: $jj pos JUDOL sisipan (ID $jid), berita $jb; hapus posnya saja dan cari akun yang menyisipkan"
        elif [ "${jc:-0}" -gt 0 ]; then add INFO db-pos-judi-cek "$W" "$DB: $jc pos berbau judi belum jelas (berita $jb), lihat judol.tsv"; fi
      elif [ "${j:-0}" -gt 0 ]; then add SEDANG db-pos-judol "$W" "$DB: $j pos berbau judi (python3 tidak ada, belum dipilah)"; fi
      a=$(q "select group_concat(u.user_login,'(',date(u.user_registered),')') from \`${PF}users\` u join \`${PF}usermeta\` m on m.user_id=u.ID and m.meta_key='${PF}capabilities' and m.meta_value like '%administrator%' where u.user_registered > now() - interval 30 day")
      [ -n "$a" ] && [ "$a" != NULL ] && add SEDANG db-admin-baru "$W" "$DB: $a"
      # pos uji coba peretas (judul acak hex atau test+angka) — tanda akun admin sudah dipakai orang lain
      tu=$(q "select group_concat(concat(ID,':',left(post_title,20))) from \`${PF}posts\` where post_type in ('post','page') and post_status<>'trash' and (post_title regexp '^0x[0-9a-f]{8}\$' or post_title regexp '^test[0-9]{4,}\$' or post_title regexp '^(test123123|asdasd|tes tes)\$')")
      [ -n "$tu" ] && [ "$tu" != NULL ] && add SEDANG db-pos-uji-peretas "$W" "$DB: pos uji coba khas peretas: $tu; cek siapa pembuatnya"
      o=$(q "select group_concat(option_name) from \`${PF}options\` where option_name not like '%transient%' and option_value regexp 'eval\\\\(|base64_decode\\\\(|<script[^>]+src=[^>]*(\\\\.cam|\\\\.xyz|\\\\.top|\\\\.icu|\\\\.click)/|String\\\\.fromCharCode\\\\(|content-slot-[0-9]+|z-index: ?-9999; ?opacity: ?0|left: ?-[0-9]{4,}px;?.{1,2}><p>|kinroyal'")
      [ -n "$o" ] && [ "$o" != NULL ] && add SEDANG db-opsi-mencurigakan "$W" "$DB: $o"
      # opsi milik plugin penyisip link dan cloaking SEO tema
      cl=$(q "select group_concat(option_name) from \`${PF}options\` where option_name in ('wp_custom_filters','wp_custom_range','bbc_placements','bbc_watchdog','bbc_commands') or (option_name regexp '^[a-z]+_placements\$' and option_value like '%position:absolute%left:-%')")
      [ -n "$cl" ] && [ "$cl" != NULL ] && add MANUAL db-opsi-cloaking "$W" "$DB: $cl (data plugin penyisip link / cloaking SEO)"
      # administrator tanpa email: pola admin siluman (tanggal daftar sering dimundurkan, jadi tidak tertangkap cek admin baru)
      ae=$(q "select group_concat(u.user_login) from \`${PF}users\` u join \`${PF}usermeta\` m on m.user_id=u.ID and m.meta_key='${PF}capabilities' and m.meta_value like '%administrator%' where u.user_email=''")
      [ -n "$ae" ] && [ "$ae" != NULL ] && add SEDANG db-admin-tanpa-email "$W" "$DB: $ae (admin tanpa email, sering admin siluman peretas: web_option, devauth, cmsuser, ...)"
      b=$(q "select group_concat(option_name) from \`${PF}options\` where option_value like 'PD9waH%'")
      [ -n "$b" ] && [ "$b" != NULL ] && add SEDANG db-opsi-php "$W" "$DB: opsi berisi PHP base64: $b"
      # script sisipan yang sudah pasti jahat (pemuat kode dari luar/blockchain, artikel palsu "crack/torrent")
      x=$(q "select concat(count(*),' artikel, ',coalesce(sum(post_status='publish'),0),' tayang, terakhir diubah ',max(post_modified)) from \`${PF}posts\` where post_type<>'revision' and post_content regexp '$SIG_DB' having count(*)>0")
      [ -n "$x" ] && add MANUAL db-script-sisipan "$W" "$DB: $x"
      y=$(q "select group_concat(option_name) from \`${PF}options\` where option_name not like '%transient%' and option_value regexp '$SIG_DB'")
      [ -n "$y" ] && [ "$y" != NULL ] && add MANUAL db-opsi-sisipan "$W" "$DB: $y"
      p=$(q "select count(*) from \`${PF}posts\` where post_type<>'revision' and post_content regexp '<script[^>]*src=[^>]*(\\\\.cam|\\\\.xyz|\\\\.top|\\\\.icu|\\\\.click)/|eval\\\\(|String\\\\.fromCharCode\\\\(|atob\\\\('")
      [ "${p:-0}" -gt 0 ] && add SEDANG db-script-di-pos "$W" "$DB: $p pos"
      w=$(q "select group_concat(ID) from \`${PF}posts\` where post_type='wpcode' and post_status='publish' and post_content regexp 'sc_attempt|_pwsa|_WP_PWSA|wp_set_auth_cookie|wp_create_user|wp_insert_user|shell_exec|passthru|base64_decode'")
      [ -n "$w" ] && [ "$w" != NULL ] && add SEDANG db-wpcode "$W" "$DB: snippet WPCode aktif mencurigakan, ID $w"
      # application password tetap bisa dipakai login lewat REST walau password user sudah diganti
      ap=$(q "select group_concat(u.user_login) from \`${PF}usermeta\` m join \`${PF}users\` u on u.ID=m.user_id where m.meta_key='_application_passwords' and length(m.meta_value)>10")
      [ -n "$ap" ] && [ "$ap" != NULL ] && add INFO db-app-password "$W" "$DB: application password milik: $ap (cek pemiliknya)"
      # application password tanaman peretas: nama khas jaringan PBN/backlink (dari razia Desember 2026)
      apx=$(q "select group_concat(u.user_login) from \`${PF}usermeta\` m join \`${PF}users\` u on u.ID=m.user_id where m.meta_key='_application_passwords' and m.meta_value regexp '\"name\";s:[0-9]+:\"(auto-bootstrap|sentinel|probe-test|content-sync|Website System Key|PBN Automation|WP Admin Bot|auto-job-|AutoPoster-|WP Cron [0-9a-f]{4})'")
      [ -n "$apx" ] && [ "$apx" != NULL ] && add MANUAL db-app-password-peretas "$W" "$DB: application password tanaman peretas milik: $apx; buang application password + session_tokens akun itu, hapus akunnya bila akun peretas, blokir IP last_ip"
      # Code Snippets: snippet aktif yang menyisipkan link tersembunyi atau membuka REST untuk mengubah situs dari jauh
      if [ "$(q "select count(*) from information_schema.tables where table_schema=database() and table_name='${PF}snippets'")" = 1 ]; then
        cs=$(q "select group_concat(concat(id,':',left(name,40)) separator '; ') from \`${PF}snippets\` where active=1 and (name regexp 'REST Bridge|^MORD ' or code regexp 'left: ?-[0-9]{3,}px|wp_set_auth_cookie|wp_create_user|wp_insert_user|shell_exec|passthru')")
        [ -n "$cs" ] && [ "$cs" != NULL ] && add MANUAL db-code-snippets "$W" "$DB: snippet aktif berbahaya (plugin Code Snippets) $cs"
        cw=$(q "select group_concat(id) from \`${PF}snippets\` where active=1 and code regexp 'base64_decode|register_rest_route|safe_style_css|eval *[(]' and not (name regexp 'REST Bridge|^MORD ' or code regexp 'left: ?-[0-9]{3,}px|wp_set_auth_cookie|wp_create_user|wp_insert_user|shell_exec|passthru')")
        [ -n "$cw" ] && [ "$cw" != NULL ] && add SEDANG db-code-snippets "$W" "$DB: snippet aktif perlu dicek (plugin Code Snippets), ID $cw"
      fi
      # item menu yang judulnya berisi link atau blok tersembunyi (link kasino di menu)
      mn=$(q "select group_concat(ID) from \`${PF}posts\` where post_type='nav_menu_item' and post_title regexp '<a |position: ?absolute|display: ?none|left: ?-[0-9]{3,}px'")
      [ -n "$mn" ] && [ "$mn" != NULL ] && add MANUAL db-menu-sisipan "$W" "$DB: item menu berisi link/blok tersembunyi, ID $mn"
      # blok link titipan (geser jauh ke luar layar atau dibuat transparan), di isi pos dan di data Elementor
      LT='content-slot-[0-9]+|z-index: ?-9999; ?opacity: ?0|left: ?-[0-9]{4,}px;?.{1,2}><p>'
      hl=$(q "select group_concat(ID) from \`${PF}posts\` where post_type not in ('revision','nav_menu_item') and post_status in ('publish','private','future','draft') and post_content regexp '$LT'")
      [ -n "$hl" ] && [ "$hl" != NULL ] && add MANUAL db-link-tersembunyi "$W" "$DB: pos/halaman berisi link titipan tersembunyi, ID $hl"
      he=$(q "select group_concat(distinct p.ID) from \`${PF}postmeta\` m join \`${PF}posts\` p on p.ID=m.post_id where p.post_type<>'revision' and m.meta_key='_elementor_data' and m.meta_value regexp '$LT'")
      [ -n "$he" ] && [ "$he" != NULL ] && add MANUAL db-elementor-sisipan "$W" "$DB: data Elementor berisi link titipan tersembunyi, ID $he (bandingkan dengan revisi sebelum disisipi)"
      # bekas spam: kategori/tag judi dan forex (tetap ada walau posnya sudah dihapus)
      kt=$(q "select count(*) from \`${PF}terms\` t join \`${PF}term_taxonomy\` x on x.term_id=t.term_id where x.taxonomy in ('category','post_tag') and concat(t.name,' ',t.slug) regexp '(^|[^a-z])(casino|kasino|casin|betting|bookmaker|sportsbook|scommesse|poker|jackpots?|freespins|superbet|unibet|wazamba|fonbet|1xbet|x3bet|slot gacor|togel|sbobet)([^a-z]|\$)'")
      [ "${kt:-0}" -ge 5 ] && add SEDANG db-kategori-judol "$W" "$DB: $kt kategori/tag judi (bekas pos spam)"
      # pendaftaran user terbuka; berbahaya kalau peran default-nya bukan pelanggan
      rg=$(q "select concat(coalesce(max(if(option_name='users_can_register',option_value,null)),''),':',coalesce(max(if(option_name='default_role',option_value,null)),'')) from \`${PF}options\` where option_name in ('users_can_register','default_role')")
      case "$rg" in
        1:subscriber|1:customer|1:) add INFO db-registrasi-terbuka "$W" "$DB: pendaftaran user terbuka (peran default ${rg#1:}); tutup kalau tidak dipakai";;
        1:administrator|1:editor|1:shop_manager) add MANUAL db-registrasi-berbahaya "$W" "$DB: pendaftaran user terbuka dengan peran default ${rg#1:}";;
        1:*) add SEDANG db-registrasi-terbuka "$W" "$DB: pendaftaran user terbuka dengan peran default ${rg#1:}; pastikan memang disengaja";;
      esac
      # nama akun yang dipakai peretas (dari razia Desember 2026), apa pun perannya
      # nama acak (admin_ + 8 hex, atau admin_ + angka-huruf acak 10), nama tiruan, atau email palsu (domain situs + .com, @www., @wordpress.org)
      ph=$(q "select group_concat(user_login) from \`${PF}users\` where binary user_login regexp '^(admin_[0-9a-f]{8}|admin_[0-9][0-9a-z]{9}|adminbockup|admlnlx|backupsystems|administrator1|heker[a-z0-9]*|hacker[a-z0-9]*|jonggo|content_operator)\$' or binary user_login regexp '^(sisca|kaysan)\$' and ID in (select user_id from \`${PF}usermeta\` where meta_key='${PF}capabilities' and meta_value like '%administrator%') or user_email regexp '@www\\.|\\.(co|sch|ac|or|go|my|web|biz|ponpes|desa)\\.id\\.com\$|@wordpress\\.org\$'")
      [ -n "$ph" ] && [ "$ph" != NULL ] && add MANUAL db-user-peretas "$W" "$DB: akun khas peretas (nama acak/tiruan atau email palsu): $ph; hapus akunnya (bukan cuma turunkan peran), ganti salt"
      # akun tanpa peran yang masih punya application password: masih bisa masuk lewat REST
      pa=$(q "select group_concat(u.user_login) from \`${PF}users\` u join \`${PF}usermeta\` a on a.user_id=u.ID and a.meta_key='_application_passwords' and length(a.meta_value)>10 left join \`${PF}usermeta\` m on m.user_id=u.ID and m.meta_key='${PF}capabilities' where m.meta_value is null or m.meta_value in ('','a:0:{}')")
      [ -n "$pa" ] && [ "$pa" != NULL ] && add MANUAL db-user-tanpa-peran-aktif "$W" "$DB: akun tanpa peran tapi punya application password: $pa; buang application password + sesinya (akun lama bisa milik pengguna asli yang dibajak)"
      # opsi backdoor WPSM Bridge (memasang plugin antyspam-wp* kembali)
      ws=$(q "select group_concat(option_name) from \`${PF}options\` where option_name like 'wpsm\\_service\\_%'")
      [ -n "$ws" ] && [ "$ws" != NULL ] && add MANUAL db-wpsm-backdoor "$W" "$DB: opsi backdoor WPSM Bridge: $ws; hapus opsinya dan plugin antyspam-wp*"
      # akun tanpa peran: bisa jadi akun peretas yang hanya diturunkan perannya, padahal password-nya masih berlaku
      nr=$(q "select concat(count(*),' akun: ',left(group_concat(u.user_login),120)) from \`${PF}users\` u left join \`${PF}usermeta\` m on m.user_id=u.ID and m.meta_key='${PF}capabilities' where m.meta_value is null or m.meta_value in ('','a:0:{}') having count(*)>0")
      [ -n "$nr" ] && add INFO db-user-tanpa-peran "$W" "$DB: $nr (hapus kalau bukan milik pemilik situs)"
      if [ -s "$OUTDIR/.db.err" ]; then printf '%s\t%s\n' "$W" "$(head -1 "$OUTDIR/.db.err" | cut -c1-200)" >> "$DBERR"; else echo "$W" >> "$DBOK"; fi
    done
  done
  rm -f "$OUTDIR/.db.err" "$OUTDIR/.judol.py"
  echo "-- database diperiksa: $(wc -l < "$DBOK") situs, gagal: $(wc -l < "$DBERR")"
  [ -s "$DBERR" ] && add INFO db-tidak-terbaca "-" "$(wc -l < "$DBERR") situs → $DBERR"
fi

# ---------- 3b. tanda penyalahgunaan di tingkat server (--server, hanya laporan) ----------
if [ $DOSERVER -eq 1 ]; then
  echo "-- cek tingkat server (proses, cron, kunci SSH, email, koneksi keluar)"
  # akun sistem/layanan yang tidak dianggap akun hosting
  SYSU='^(root|mysql|nobody|dovecot|dovenull|mailnull|mail|named|cpanel[a-z0-9_-]*|redis|postgres|mongod|dbus|polkitd|chrony|systemd-[a-z-]+|rpc|rpcuser|nscd|sshd|exim|apache|nginx|lsadm|litespeed|diradmin|clamav|_?imunify[a-z0-9_-]*|cagefs|memcached|jetbackup|jetapps|saslauth|tss|unbound|ntp|avahi|sssd|uuidd|munin|zabbix|netdata|prometheus|node_exporter|elasticsearch|opensearch|rabbitmq|solr|tomcat|wp-toolkit|sw-cp-server|cpguard|_cpguard)$'
  WEBPHP='(lsphp|php-fpm|php-cgi|/php[0-9.]*$|/php$|httpd|litespeed|lshttpd|nginx)'
  # 1a. program yang jalan dari folder sementara atau sudah dihapus
  for p in /proc/[0-9]*; do
    e=$(readlink "$p/exe" 2>/dev/null) || continue
    case "$e" in /tmp/*|/var/tmp/*|/dev/shm/*|*" (deleted)") ;; *) continue ;; esac
    u=$(stat -c %U "$p" 2>/dev/null); [[ "$u" =~ $SYSU ]] && continue
    [[ "$e" =~ $WEBPHP || "$e" == /memfd:* ]] && continue
    add MANUAL proses-asing "$e" "user $u pid ${p#/proc/}: $(tr '\0' ' ' < "$p/cmdline" 2>/dev/null | cut -c1-120)"
  done
  # 1b. miner kripto / backdoor dikenal (nama persis supaya thread kernel kdevtmpfs tidak ikut)
  ps -eo user:32=,pid=,comm=,args= 2>/dev/null | awk -v me=$$ '
    $3 == "awk" || $3 == "grep" || $2 == me || $0 ~ /malscan-serverhosting/ {next}
    $3 ~ /^(xmrig|xmr-stak|kdevtmpfsi|kinsing|minerd|cpuminer|nbminer|t-rex|lolminer|srbminer|gs-netcat|gs-dbus|sysupdate|networkservice)$/ ||
    tolower($0) ~ /stratum\+(tcp|ssl)|--donate-level|moneroocean|c3pool|supportxmr|hashvault|nanopool|herominers|2miner|nicehash/ {print}' |
  while read -r u pid comm args; do add MANUAL miner-backdoor "pid $pid" "user $u: $comm $(printf '%s' "$args" | cut -c1-120)"; done
  # 1c. proses user (bukan web/PHP) yang lama memakan CPU tinggi
  ps -eo user:32=,pid=,pcpu=,etimes=,comm=,args= --sort=-pcpu 2>/dev/null | awk '$3>=80 && $4>=600' | head -20 |
  while read -r u pid cpu et comm args; do
    [[ "$u" =~ $SYSU || "$comm" =~ ^(lsphp|php-fpm|php-cgi|php|httpd|litespeed|lshttpd|nginx)$ ]] && continue
    add SEDANG proses-cpu-tinggi "pid $pid" "user $u, CPU ${cpu}% selama $((et/60)) menit: $comm $(printf '%s' "$args" | cut -c1-100)"
  done
  # 2. cron akun yang menarik lalu menjalankan skrip dari luar
  for f in /var/spool/cron/* /var/spool/cron/crontabs/*; do
    [ -f "$f" ] || continue; u=${f##*/}; [[ "$u" =~ $SYSU ]] && continue
    grep -nvE '^\s*(#|$|[A-Z_]+=)' "$f" 2>/dev/null |
      grep -E '(curl|wget|fetch)[^|;]*\|\s*(ba|da|z|k)?sh|base64 +(-d|--decode)|python[0-9.]* +-c|perl +-e|/dev/tcp/|(^|[ ;])(/tmp|/var/tmp|/dev/shm)/|nohup .*(/tmp|/dev/shm)|chmod +\+?x +/' |
      while IFS= read -r l; do add MANUAL cron-tarik-skrip "$f" "user $u baris ${l%%:*}: ${l#*:}"; done
  done
  # 3. kunci SSH akun yang berubah 14 hari terakhir
  for f in /home*/*/.ssh/authorized_keys /home*/*/.ssh/authorized_keys2; do
    [ -f "$f" ] || continue; u=$(stat -c %U "$f"); [[ "$u" =~ $SYSU ]] && continue
    [ -n "$(find "$f" -newermt '-14 days' 2>/dev/null)" ] || continue
    add SEDANG kunci-ssh-baru "$f" "user $u, diubah $(stat -c %y "$f" | cut -c1-16), kunci: $(awk 'NF{print ($3==""?"(tanpa label)":$3)}' "$f" | paste -sd, | cut -c1-100)"
  done
  # 4. email: antrean, pengirim lokal non-cron, kotak surat untuk kirim massal, banjir output cron
  ELOG=; for x in /var/log/exim_mainlog /var/log/exim/mainlog; do [ -f "$x" ] && { ELOG=$x; break; }; done
  if command -v exim >/dev/null 2>&1; then
    n=$(exim -bpc 2>/dev/null || echo 0); [ "${n:-0}" -ge 500 ] && add SEDANG email-antrean "-" "antrean exim $n pesan (cek: exim -bp | exiqsumm)"
  fi
  if [ -n "$ELOG" ]; then
    D1=$(date -d '-1 day' '+%F %T')
    awk -v d="$D1" '($1" "$2)>=d && / <= /' "$ELOG" > "$OUTDIR/email-24jam.txt" 2>/dev/null
    grep -oE 'U=[^ ]+ P=local' "$OUTDIR/email-24jam.txt" | awk '{print substr($1,3)}' | sort | uniq -c | sort -rn | awk '$1>=200' |
    while read -r n u; do
      [[ "$u" =~ $SYSU ]] && continue
      c=$(grep -E "U=$u P=local" "$OUTDIR/email-24jam.txt" | grep -c 'T="Cron <')
      if [ $((n - c)) -ge 300 ]; then add SEDANG email-kirim-massal "$u" "$((n - c)) email dari skrip akun dalam 24 jam (bukan output cron) — cek spam/form kontak"
      elif [ "$c" -ge 1000 ]; then add INFO email-output-cron "$u" "$c email output cron dalam 24 jam — tambahkan >/dev/null 2>&1 di cron atau kosongkan MAILTO"; fi
    done
    grep -oE 'A=dovecot_[a-z]+:[^ ]+' "$OUTDIR/email-24jam.txt" | cut -d: -f2 | sort | uniq -c | sort -rn | awk '$1>=500' |
    while read -r n a; do add SEDANG email-akun-massal "$a" "$n email dikirim lewat login SMTP dalam 24 jam — password bocor? cek IP pengirim"; done
    rm -f "$OUTDIR/email-24jam.txt"
  fi
  # 5. koneksi keluar dari proses akun ke port tak biasa
  if command -v ss >/dev/null 2>&1; then
    ss -Htnp state established 2>/dev/null | while read -r _ _ loc peer procs; do
      lp=${loc##*:}; rp=${peer##*:}; ra=${peer%:*}; ra=${ra#[}; ra=${ra%]}
      [ "$lp" -ge 32768 ] 2>/dev/null || continue
      case "$ra" in 127.*|::1|::ffff:127.*) continue ;; esac
      case " $rp " in *" 80 "*|*" 443 "*|*" 25 "*|*" 465 "*|*" 587 "*|*" 993 "*|*" 995 "*|*" 110 "*|*" 143 "*|*" 53 "*|*" 3306 "*|*" 5432 "*|*" 6379 "*|*" 27017 "*|*" 22 "*|*" 21 "*|*" 853 "*|*" 8443 "*|*" 2083 "*|*" 2087 "*) continue ;; esac
      pid=$(printf '%s' "$procs" | grep -oE 'pid=[0-9]+' | head -1 | cut -d= -f2); [ -n "$pid" ] || continue
      u=$(stat -c %U "/proc/$pid" 2>/dev/null) || continue; [[ "$u" =~ $SYSU ]] && continue
      cmd=$(printf '%s' "$procs" | grep -oE '"[^"]+"' | head -1 | tr -d '"')
      case " $rp " in *" 3333 "*|*" 4444 "*|*" 5555 "*|*" 7777 "*|*" 9999 "*|*" 14433 "*|*" 14444 "*|*" 45700 "*|*" 10128 "*|*" 20128 "*|*" 1111 "*) lv=MANUAL; k=koneksi-port-miner ;; *) lv=SEDANG; k=koneksi-keluar-asing ;; esac
      printf '%s\t%s\t%s\t%s\n' "$lv" "$k" "$u" "$cmd pid $pid → $peer"
    done | sort -u -t$'\t' -k3,3 -k4,4 | head -30 | while IFS=$'\t' read -r lv k u m; do add "$lv" "$k" "$u" "$m"; done
  fi
fi

# ---------- 4. karantina ----------
QN=0
if [ $KARANTINA -eq 1 ]; then
  mkdir -p "$QDIR"; MAN=$QDIR/manifest.tsv; printf 'sha256\tmode\tpemilik\tjalur_asli\tjalur_karantina\n' > "$MAN"
  mapfile -t CAND < <(awk -F'\t' '$1=="TINGGI"{print $3}' "$REP" | sort -u)
  declare -A DR_HOST DR_BEFORE FILE_DR
  while IFS= read -r line; do
    dom=${line%%:*}; dr=$(echo "${line#*: }" | awk -F'==' '{print $5}'); [ -n "$dr" ] && [ -z "${DR_HOST[$dr]}" ] && DR_HOST["$dr"]=$dom
  done < <([ -f /etc/userdatadomains ] && grep -E '==main==|==addon==|==sub==' /etc/userdatadomains)
  drof(){ local f=$1 best="" d; for d in "${!DR_HOST[@]}"; do case "$f" in "$d"/*) [ ${#d} -gt ${#best} ] && best=$d;; esac; done; echo "$best"; }
  code(){ curl -sk -o /dev/null -m 30 -w '%{http_code}' -A 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36 malscan-serverhosting' --resolve "$1:443:127.0.0.1" "https://$1/?malscan=$RANDOM"; }
  for f in "${CAND[@]}"; do
    if echo "$f" | grep -qE "$PROTECT"; then add MANUAL terlindung "$f" "TINGGI tapi berkas inti/terlindung — bersihkan isinya, jangan dihapus"; continue; fi
    d=$(drof "$f"); FILE_DR["$f"]=$d
    [ -n "$d" ] && [ -z "${DR_BEFORE[$d]}" ] && DR_BEFORE["$d"]=$(code "${DR_HOST[$d]}")
  done
  for f in "${!FILE_DR[@]}"; do
    [ -f "$f" ] || continue
    q="$QDIR$f"; mkdir -p "$(dirname "$q")"
    printf '%s\t%s\t%s\t%s\t%s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$(stat -c %a "$f")" "$(stat -c %U:%G "$f")" "$f" "$q" >> "$MAN"
    mv -- "$f" "$q" && chmod 000 "$q" && QN=$((QN+1)) && echo "DIKARANTINA: $f"
  done
  # pengaman: homepage berubah jadi 5xx → kembalikan berkas docroot itu
  for d in "${!DR_BEFORE[@]}"; do
    b=${DR_BEFORE[$d]}; a=$(code "${DR_HOST[$d]}")
    echo "-- cek ${DR_HOST[$d]}: sebelum=$b sesudah=$a"
    if [[ "$b" =~ ^[23] ]] && [[ "$a" =~ ^5 ]]; then
      echo "!! ${DR_HOST[$d]} jadi $a — memulihkan berkas karantina docroot ini"
      while IFS=$'\t' read -r sha mode own orig qp; do
        mv -- "$qp" "$orig"; chmod "$mode" "$orig"; chown "$own" "$orig"; QN=$((QN-1)); echo "   dipulihkan $orig"
        add MANUAL dipulihkan-otomatis "$orig" "karantina bikin ${DR_HOST[$d]} $a — perlu dibersihkan manual"
      done < <(awk -F'\t' -v d="$d/" 'NR>1 && index($4,d)==1' "$MAN")
    fi
  done
fi

# ---------- ringkasan ----------
[ -s "$OUTDIR/diabaikan.lst" ] && add INFO dikecualikan "-" "$(sort -u "$OUTDIR/diabaikan.lst" | wc -l) temuan dilewati karena hash-nya ada di $ABAIKAN_F → $OUTDIR/diabaikan.lst"
SUM=$OUTDIR/ringkasan.txt
{
  echo "malscan-serverhosting $TS — $TARGET"
  echo "TINGGI: $(awk -F'\t' '$1=="TINGGI"' "$REP" | wc -l) | SEDANG: $(awk -F'\t' '$1=="SEDANG"' "$REP" | wc -l) | MANUAL: $(awk -F'\t' '$1=="MANUAL"' "$REP" | wc -l) | INFO: $(awk -F'\t' '$1=="INFO"' "$REP" | wc -l) | dikarantina: $QN"
  echo; for t in TINGGI MANUAL SEDANG; do awk -F'\t' -v t="$t" '$1==t{printf "%-7s %-22s %s\n        %s\n",$1,$2,$3,$4}' "$REP"; done | head -400
  echo; awk -F'\t' '$1=="INFO"{printf "INFO    %-22s %s — %s\n",$2,$3,$4}' "$REP"
  echo; echo "== lokasi di server $(hostname -f 2>/dev/null || hostname)"
  echo "folder hasil  : $OUTDIR"
  echo "laporan       : $REP"
  echo "karantina     : $BASE/karantina/  (tiap folder punya manifest)"
  echo "semua hasil   : ls -1t $BASE/scan/"
  [ $KARANTINA -eq 1 ] && echo "karantina: $QDIR  (pulihkan: $0 --pulihkan $QDIR/manifest.tsv)"
} > "$SUM"
cat "$SUM"
[ -n "$MAILTO" ] && LC_ALL=C.UTF-8 mail -s "[malscan-serverhosting] $(hostname -s) $TS — $(sed -n 2p "$SUM")" "$MAILTO" < "$SUM"
# di bawah systemd, proses kirim MTA ikut dimatikan begitu skrip selesai: beri waktu dulu
[ -n "$MAILTO" ] && [ -n "$INVOCATION_ID" ] && sleep 30
exit 0
