#!/bin/bash
# malscan-serverhosting.sh — pemindai malware akun cPanel / WordPress. Default HANYA-BACA.
# https://github.com/fahry2708/malscan-serverhosting  —  lisensi MIT
#
# Pemakaian:
#   malscan-serverhosting.sh -u <user> [-u <user2>...]   pindai akun cPanel tertentu
#   malscan-serverhosting.sh -a                          pindai semua akun cPanel
#   malscan-serverhosting.sh -p <direktori>              pindai direktori bebas (tanpa cPanel juga bisa)
# Opsi:
#   --since YYYY-MM-DD   hanya berkas yang berubah sejak tanggal ini
#   --db                 ikut cek database WordPress (hanya laporan)
#   --karantina          pindahkan temuan TINGGI ke karantina (kecuali berkas terlindung)
#   --mail <alamat>      kirim ringkasan via email (butuh perintah `mail`)
#   --dir <direktori>    direktori kerja laporan & karantina (default: $MALSCAN_DIR atau /root/malscan-serverhosting)
#   --pulihkan <manifest.tsv>   kembalikan semua berkas dari satu karantina
#   -h, --help | -V, --version
#
# Tingkat: TINGGI = tanda tangan webshell/backdoor pasti (boleh dikarantina)
#          SEDANG = mencurigakan, cek manual    INFO = jejak/sampah
# Berkas terlindung (wp-config.php, index.php, functions.php, .htaccess, core wp-admin/wp-includes)
# TIDAK pernah dipindah — ditandai MANUAL karena harus dibersihkan, bukan dibuang.
set -o pipefail
VERSION=1.0.0
usage() { sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; }
die() { echo "malscan-serverhosting: $*" >&2; exit 1; }
need() { [ -n "$2" ] && [ "${2#-}" = "$2" ] || die "opsi $1 butuh nilai"; }

BASE=${MALSCAN_DIR:-/root/malscan-serverhosting}
USERS=(); PATHS=(); ALL=0; SINCE=""; DODB=0; KARANTINA=0; MAILTO=""; RESTORE=""

while [ $# -gt 0 ]; do
  case "$1" in
    -u) need "$1" "$2"; USERS+=("$2"); shift 2;;
    -a) ALL=1; shift;;
    -p) need "$1" "$2"; [ -d "$2" ] || die "direktori tidak ada: $2"; PATHS+=("$(readlink -f "$2")"); shift 2;;
    --since) need "$1" "$2"; date -d "$2" >/dev/null 2>&1 || die "tanggal tidak valid: $2"; SINCE="$2"; shift 2;;
    --db) DODB=1; shift;;
    --karantina) KARANTINA=1; shift;;
    --mail) need "$1" "$2"; MAILTO="$2"; shift 2;;
    --dir) need "$1" "$2"; BASE="$2"; shift 2;;
    --pulihkan) need "$1" "$2"; RESTORE="$2"; shift 2;;
    -h|--help) usage; exit 0;;
    -V|--version) echo "malscan-serverhosting $VERSION"; exit 0;;
    *) usage; die "opsi tak dikenal: $1";;
  esac
done

[ "$(id -u)" -eq 0 ] || die "harus dijalankan sebagai root"
TS=$(date +%Y%m%d-%H%M%S)
OUTDIR=$BASE/scan/$TS
QDIR=$BASE/karantina/$TS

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

[ ${#USERS[@]} -eq 0 ] && [ $ALL -eq 0 ] && [ ${#PATHS[@]} -eq 0 ] && { usage; exit 1; }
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
[ ${#PATHS[@]} -eq 0 ] && { echo "tidak ada target"; exit 1; }
echo "== malscan-serverhosting $TS | target: ${PATHS[*]} | since=${SINCE:-semua} | karantina=$KARANTINA | db=$DODB"

FINDOPT=(); [ -n "$SINCE" ] && FINDOPT=(-newermt "$SINCE")
PRUNE='(/\.trash/|/\.cagefs/|/mail/|/\.cpanel/|/softaculous_backups/|/wordpress-backups/|/\.razor/|/\.spamassassin/|/ssl/|/logs/|/node_modules/|/wp-content/upgrade/|/vendor/composer/)'

# ---------- tanda tangan ----------
# TINGGI: hampir pasti webshell/backdoor (dari razia 2025–2026)
SIG_TINGGI='FilesMan|b374k|IndoXploit|alfa(shell|_team|-team|_data)|ALFA_DATA|Mini Shell|WSO [0-9]|Starship Control System|wp2shell|Shell Cloak|WLCMS-OWN|csc_recovery_package|EASYPOST_ENDPOINT_CONFIG|WPSE_REDIRECTOR|Feed cache warm helper|MPG-AGED-PREPEND|mpg_should_show_seo_content|eval\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s*\(|eval\(\s*\$_(POST|GET|REQUEST|COOKIE|SERVER)|assert\(\s*\$_(POST|GET|REQUEST|COOKIE)|@?\$_(POST|GET|REQUEST|COOKIE)\[[^]]{1,40}\]\s*\(\s*\$_|pack\("H\*", ?\$_REQUEST|extract\(\$_GET\);\$d=false|error_reporting\(0\); +\$[a-z]+ = "[a-z]+"; if \(isset\(\$_POST\[|\$_COOKIE\[[^]]{1,40}\]\)\s*\)\s*\{\s*\$[a-z_]+\s*=\s*base64_decode|(shell_exec|system|passthru|popen|proc_open)\(\s*\$_(POST|GET|REQUEST|COOKIE)'
# SEDANG: perlu dilihat manusia
SIG_SEDANG='goto [A-Za-z0-9]{5};|create_function\(|preg_replace\(\s*["'"'"']/[^/]*/e["'"'"']|move_uploaded_file\(\$_FILES\[[^]]+\]\[.tmp_name.\], ?\$_FILES|base64_decode\(\s*\$_(POST|GET|REQUEST|COOKIE)|str_rot13\(base64|\\x65\\x76\\x61\\x6c|slot gacor|situs (judi|slot|togel)|maxwin|kinroyal|file_put_contents\([^;]{0,80}\$_(POST|GET|REQUEST)'
PROTECT='(^|/)(wp-config\.php|index\.php|wp-load\.php|wp-settings\.php|wp-blog-header\.php|functions\.php|\.htaccess|\.user\.ini|php\.ini)$|/wp-admin/|/wp-includes/'

add() { printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$(printf '%s' "$4" | tr '\t\n' '  ' | cut -c1-160)" >> "$REP"; }

# ---------- 1. pindai berkas PHP ----------
LIST=$OUTDIR/berkas-php.lst; : > "$LIST"
for P in "${PATHS[@]}"; do
  nice -n19 ionice -c3 find "$P" -xdev -type f \( -name '*.php' -o -name '*.phtml' -o -name '*.php[0-9]' -o -name '*.phar' -o -name '*.inc' -o -name '*.ico' -o -name '*.suspected' \) \
    -size +0 -size -5M "${FINDOPT[@]}" -print 2>/dev/null | grep -vE "$PRUNE" >> "$LIST"
done
echo "-- berkas diperiksa: $(wc -l < "$LIST")"
tr '\n' '\0' < "$LIST" | nice -n19 xargs -0 -r -P2 -n400 grep -HoaE -m1 "$SIG_TINGGI" 2>/dev/null | while IFS= read -r l; do
  f=${l%%:*}; add TINGGI webshell "$f" "${l#*:}"; done
tr '\n' '\0' < "$LIST" | nice -n19 xargs -0 -r -P2 -n400 grep -HoaE -m1 "$SIG_SEDANG" 2>/dev/null | while IFS= read -r l; do
  f=${l%%:*}; awk -F'\t' -v f="$f" '$3==f{x=1} END{exit !x}' "$REP" || add SEDANG mencurigakan "$f" "${l#*:}"; done
# .ico berisi PHP = backdoor klasik
grep -E '\.ico$' "$LIST" | while read -r f; do grep -qa '<?php' "$f" && add TINGGI php-dalam-ico "$f" "$(head -c 80 "$f")"; done

# ---------- 2. PHP di uploads, berkas 0 byte, .htaccess sebaran, prepend, robots ----------
for P in "${PATHS[@]}"; do
  find "$P" -xdev -path '*/wp-content/uploads/*' -type f \( -name '*.php' -o -name '*.phtml' -o -name '*.phar' \) "${FINDOPT[@]}" 2>/dev/null \
    | grep -vE "$PRUNE|/uploads/(redux|aios|wp-staging|wpforms|elementor|woocommerce_uploads|wc-logs|wpcode|ithemes-security|wp-file-manager-pro)/|/index\.php$" \
    | while read -r f; do add SEDANG php-di-uploads "$f" "$(stat -c '%s byte %y' "$f" | cut -c1-40)"; done
  n0=$(find "$P" -xdev -name '*.php' -size 0 2>/dev/null | grep -vE "$PRUNE|/index\.php$" | tee -a "$OUTDIR/php-0byte.lst" | wc -l)
  [ "$n0" -gt 0 ] && add INFO php-0-byte "$P" "$n0 berkas (sisa malware yang dinetralkan pemindai) → $OUTDIR/php-0byte.lst"
  nh=$(find "$P" -xdev -name .htaccess -size 200c -exec md5sum {} + 2>/dev/null | awk '$1=="8c7693fb77f00074bc42c9120a47d07c"' | wc -l)
  [ "$nh" -gt 20 ] && add INFO htaccess-sebaran "$P" "$nh .htaccess rewrite WP identik disebar (jejak peretas)"
  grep -rlaE --include='.user.ini' --include='php.ini' --include='.htaccess' 'auto_(prepend|append)_file' "$P" 2>/dev/null \
    | grep -vE "$PRUNE" | while read -r f; do v=$(grep -aoE 'auto_(prepend|append)_file\S*\s*=?\s*\S+' "$f" | head -1); case "$v" in *wordfence-waf*|*Wordfence*) ;; *) add SEDANG auto-prepend "$f" "$v";; esac; done
  find "$P" -xdev -maxdepth 3 -name robots.txt 2>/dev/null | while read -r f; do
    grep -aiE '^\s*Sitemap:' "$f" | grep -aoiE 'https?://[^/ ]+' | while read -r s; do
      own=$(stat -c %U "$f"); h=${s#*://}; h=${h#www.}
      [ -f /etc/userdomains ] || continue
      grep -qE "^${h//./\\.}: ${own}\$" /etc/userdomains || add SEDANG robots-sitemap-asing "$f" "$s"; done; done
done

# ---------- 3. database WordPress (hanya laporan) ----------
MYSQL=$(command -v mariadb || command -v mysql)
[ $DODB -eq 1 ] && [ -z "$MYSQL" ] && { echo "-- --db dilewati: klien mariadb/mysql tidak ditemukan"; DODB=0; }
if [ $DODB -eq 1 ]; then
  for P in "${PATHS[@]}"; do
    find "$P" -mindepth 1 -maxdepth 4 -name wp-config.php -not -path '*/wp-content/*' 2>/dev/null | grep -vE "$PRUNE" | while read -r W; do
      DB=$(grep -oP "define\(\s*['\"]DB_NAME['\"]\s*,\s*['\"]\K[^'\"]+" "$W" | head -1)
      PF=$(grep -oP "\\\$table_prefix\s*=\s*['\"]\K[^'\"]+" "$W" | head -1)
      [ -z "$DB" ] || [ -z "$PF" ] && continue
      q(){ timeout 60 "$MYSQL" -N -B "$DB" -e "$1" 2>/dev/null; }
      j=$(q "select count(*) from \`${PF}posts\` where post_status='publish' and (post_title regexp '[[:<:]](casino|kasino|togel|gacor|maxwin|sbobet)[[:>:]]' or post_content regexp 'slot gacor|situs (judi|slot|togel)|maxwin|sbobet')")
      [ "${j:-0}" -gt 0 ] && add SEDANG db-pos-judol "$W" "$DB: $j pos"
      a=$(q "select group_concat(u.user_login,'(',date(u.user_registered),')') from \`${PF}users\` u join \`${PF}usermeta\` m on m.user_id=u.ID and m.meta_key='${PF}capabilities' and m.meta_value like '%administrator%' where u.user_registered > now() - interval 30 day")
      [ -n "$a" ] && [ "$a" != NULL ] && add SEDANG db-admin-baru "$W" "$DB: $a"
      o=$(q "select group_concat(option_name) from \`${PF}options\` where option_name not like '%transient%' and option_value regexp 'eval\\\\(|base64_decode\\\\(|<script[^>]+src=[^>]*(\\\\.cam|\\\\.xyz|\\\\.top|\\\\.icu|\\\\.click)/|String\\\\.fromCharCode\\\\(|kinroyal'")
      [ -n "$o" ] && [ "$o" != NULL ] && add SEDANG db-opsi-mencurigakan "$W" "$DB: $o"
      p=$(q "select count(*) from \`${PF}posts\` where post_type<>'revision' and post_content regexp '<script[^>]*src=[^>]*(\\\\.cam|\\\\.xyz|\\\\.top|\\\\.icu|\\\\.click)/|eval\\\\(|String\\\\.fromCharCode\\\\(|atob\\\\('")
      [ "${p:-0}" -gt 0 ] && add SEDANG db-script-di-pos "$W" "$DB: $p pos"
      ap=$(q "select count(*) from \`${PF}usermeta\` where meta_key='_application_passwords' and length(meta_value)>10")
      [ "${ap:-0}" -gt 0 ] && add INFO db-app-password "$W" "$DB: $ap user punya application password (cek pemiliknya)"
    done
  done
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
SUM=$OUTDIR/ringkasan.txt
{
  echo "malscan-serverhosting $TS — ${PATHS[*]}"
  echo "TINGGI: $(awk -F'\t' '$1=="TINGGI"' "$REP" | wc -l) | SEDANG: $(awk -F'\t' '$1=="SEDANG"' "$REP" | wc -l) | MANUAL: $(awk -F'\t' '$1=="MANUAL"' "$REP" | wc -l) | INFO: $(awk -F'\t' '$1=="INFO"' "$REP" | wc -l) | dikarantina: $QN"
  echo; awk -F'\t' 'NR>1 && $1!="INFO"{printf "%-7s %-22s %s\n        %s\n",$1,$2,$3,$4}' "$REP" | head -200
  echo; awk -F'\t' '$1=="INFO"{printf "INFO    %-22s %s — %s\n",$2,$3,$4}' "$REP"
  echo; echo "laporan: $REP"
  [ $KARANTINA -eq 1 ] && echo "karantina: $QDIR  (pulihkan: $0 --pulihkan $QDIR/manifest.tsv)"
} > "$SUM"
cat "$SUM"
[ -n "$MAILTO" ] && mail -s "[malscan-serverhosting] $(hostname -s) $TS — $(sed -n 2p "$SUM")" "$MAILTO" < "$SUM"
exit 0
