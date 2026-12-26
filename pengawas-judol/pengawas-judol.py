#!/usr/bin/python3 -I
# pengawas-judol: awasi akun cPanel yang pernah kena judol.
#  - pelaku (pernah disuspend karena judol): pos judol baru -> hapus (backup) + suspend ulang;
#    halaman depan situs judi -> suspend ulang.
#  - korban (pernah disisipi judol oleh peretas): pos judol baru -> hapus (backup) saja.
# Opsi: --uji (tanpa perubahan)  --semua (semua pos, abaikan status terakhir)
#       --termasuk-suspend (cek juga akun yang sedang disuspend)  --akun u1,u2
# Setelan opsional: /etc/pengawas-judol.conf (lihat pengawas-judol.conf.contoh)
import os, re, sys, glob, json, time, subprocess, collections

def baca_conf(path="/etc/pengawas-judol.conf"):
    c = {}
    try:
        for l in open(path, errors="replace"):
            m = re.match(r"\s*([A-Z_]+)\s*=\s*(.*?)\s*$", l)
            if m and not l.lstrip().startswith("#"): c[m.group(1)] = m.group(2).strip("\"'")
    except OSError: pass
    return c
CONF = baca_conf()
PESAN_SUSPEND = CONF.get("PESAN_SUSPEND", "Akun disuspend otomatis: postingan/situs judi online (judol) ditemukan lagi di website pada akun hosting ini. Hubungi support hosting.")
# berkas jejak pembersihan lama: akun yang path /home/<user>/ muncul di sini dianggap korban
JEJAK = CONF.get("JEJAK", "/root/judol-hapus-*/log.tsv /root/malscan-serverhosting/karantina/*judol*/manifest.tsv").split()

DIR = "/var/lib/pengawas-judol"; os.makedirs(DIR, mode=0o700, exist_ok=True)
STATE = f"{DIR}/status.json"; LOG = "/var/log/pengawas-judol.log"
HAPUS = CONF.get("HAPUS", os.path.join(os.path.dirname(os.path.abspath(__file__)), "hapus-pos.py"))
TAMBAHAN = "/etc/pengawas-judol.tambahan"   # baris: user pelaku|korban
ABAIKAN = "/etc/pengawas-judol.abaikan"     # baris: namadb:ID (pos yang sudah dicek, bukan judol)
ARGS = set(a for a in sys.argv[1:] if a.startswith("--") and "=" not in a)
UJI = "--uji" in ARGS; SEMUA = "--semua" in ARGS; TERMASUK_SUSPEND = "--termasuk-suspend" in ARGS
AKUN_ONLY = set()
for i, a in enumerate(sys.argv):
    if a == "--akun" and i + 1 < len(sys.argv): AKUN_ONLY = set(sys.argv[i + 1].split(","))
MY = "mariadb" if subprocess.run(["sh", "-c", "command -v mariadb"], capture_output=True).returncode == 0 else "mysql"
SEKARANG = time.time()

# --- klasifikasi ---------------------------------------------------------------
PROMO = re.compile(r"(slot\s*(gacor|online|88|777|resmi|terpercaya|maxwin|demo|deposit|pulsa|dana|thailand|server|terbaru|hari ini)"
    r"|situs\s*(slot|judi|toto|togel|poker|casino|kasino|bola|taruhan)|agen\s*(slot|judi|togel|poker|casino|sbobet|bola|domino|taruhan)"
    r"|bandar\s*(togel|judi|bola|q\b|ceme|slot|darat)|judi\s*(online|bola|slot|kartu|poker|casino|daring)|\btogel"
    r"|\btoto\s*(4d|macau|slot|sgp|hk|online|togel)|\d+\s*toto\b|\btoto\d+|maxwin|rtp\s*(live|slot|gacor|tertinggi)|\bscatter"
    r"|sbobet|mix\s*parlay|\bparlay\b|poker\s*online|domino\s*(qq|99)|bandarq|dominoqq|\bcasino|\bkasino|\bjackpot|deposit\s*pulsa"
    r"|adu\s*ayam\s*online|sabung\s*ayam|mahjong\s*ways|gates\s*of\s*olympus|pragmatic\s*play|\bpg\s*soft|link\s*alternatif"
    r"|deneme\s*bonusu|free\s*spins?|no\s*deposit\s*bonus|taruhan\s*(online|bola))", re.I)
BERITA = re.compile(r"(razia|polisi|polres|polda|polsek|polri|kapolres|kapolda|bareskrim|ditangkap|tangkap|diamankan|ringkus|berantas"
    r"|pemberantasan|bahaya|dampak|hindari|menghindari|jauhi|tolak|lawan|stop\s*judi|dicoret|ojk|satgas|kominfo|komdigi|pidana"
    r"|tersangka|korban|edukasi|sosialisasi|waspada|blokir|pinjol|bansos|kecanduan|haram|mui|ulama|bupati|wali\s*kota|walikota"
    r"|gubernur|\bdpr|\btni\b|kodim|korem|kejaksaan|kejari|jaksa|hakim|sidang|vonis|ditahan|penjara|camat|lurah|menteri|presiden"
    r"|pemerintah|pemkot|pemkab|pemprov|ppatk|rekening|bank\s|penipuan|kriminal|bnn|narkoba|kasus|terjerat|terlibat\s*judi|\bwna\b|visa|imigrasi|kedaulatan|alarm|ancam|terancam|generasi|negara|revenue|regulat|lawmaker|legislat|court|ilegal|illegal|arrest|police|grebek|gerebek|merajalela|diduga|\bduga|tewas|gantung\s*diri|bunuh\s*diri|diciduk|ciduk|pencuri|omset|sabhara|reskrim|forex|trading|mitos|penjelasan|benarkah)", re.I)
TOILET = re.compile(r"toto\s*(flush|kloset|closet|shower|kran|keran|toilet)|toilet\s*toto|slot\s*(memori|ram|kartu|sim|pci|waktu)", re.I)
LINK_JUDI = re.compile(r"(slot|casino|kasino|togel|toto|poker|judi|gacor|sbobet|maxwin|pokie|jackpot|bet\d|\dbet|bet88|spin|parlay|qq)", re.I)
HREF = re.compile(r"href\s*=\s*[\"']?https?://([^/\"'\s>]+)", re.I)
KUAT = re.compile(r"(slot\s*gacor|maxwin|togel|rtp\s*(live|slot)|deposit\s*pulsa|situs\s*slot|agen\s*slot|bandar\s*togel|link\s*alternatif|scatter|sbobet|bandarq|dominoqq|mahjong\s*ways)", re.I)

def nilai(judul, isi, domain_sendiri):
    """kembalikan alasan (str) bila pos judol, None bila bukan"""
    j = judul or ""
    if TOILET.search(j): return None
    if PROMO.search(j) and not BERITA.search(j): return "judul promosi judi"
    dom = {re.sub(r"^www\.", "", d.lower()) for d in HREF.findall(isi or "")}
    luar = [d for d in dom if LINK_JUDI.search(d) and not any(d.endswith(s) for s in domain_sendiri)]
    if len(luar) >= 2: return "sisipan link judi: " + ",".join(sorted(luar)[:4])
    if not BERITA.search(j):
        teks = re.sub(r"<[^>]+>", " ", isi or "")
        kuat = {m.group(0).lower().replace(" ", "") for m in KUAT.finditer(teks)}
        if len(kuat) >= 3 and len(PROMO.findall(teks)) >= 8: return "isi promosi judi: " + ",".join(sorted(kuat)[:5])
    return None

# --- util -----------------------------------------------------------------------
def log(m):
    s = time.strftime("%F %T ") + m; print(s)
    with open(LOG, "a") as f: f.write(s + "\n")

def q(db, sql):
    r = subprocess.run([MY, "-N", "-B", "--raw", "--default-character-set=utf8mb4", f"--database={db}", "-e", sql], capture_output=True, text=True, errors="replace")
    if r.returncode: raise RuntimeError(r.stderr.strip()[:200])
    return r.stdout

def akun_ada(u): return os.path.exists(f"/var/cpanel/users/{u}")
def tersuspend(u): return os.path.exists(f"/var/cpanel/suspended/{u}")

def daftar_akun():
    pelaku, korban = set(), set()
    try:
        for l in open("/var/cpanel/accounting.log", errors="replace"):
            p = l.rstrip("\n").split(":")
            if len(p) > 8 and p[3] == "SUSPEND" and re.search(r"judi|judol|razia|gambling", ":".join(p[8:]), re.I): pelaku.add(p[6])
    except OSError: pass
    for f in [x for pola in JEJAK for x in glob.glob(pola)]:
        for l in open(f, errors="replace"):
            m = re.search(r"/home\d*/([a-z0-9_]+)/", l)
            if m: korban.add(m.group(1))
    if os.path.exists(TAMBAHAN):
        for l in open(TAMBAHAN):
            p = l.split()
            if len(p) >= 2 and not p[0].startswith("#"): (pelaku if p[1] == "pelaku" else korban).add(p[0])
    korban -= pelaku
    return {u for u in pelaku if akun_ada(u)}, {u for u in korban if akun_ada(u)}

def domain_akun(u):
    d, akar = set(), set()
    try:
        for l in open("/etc/userdatadomains", errors="replace"):
            dom, rest = l.split(":", 1); f = rest.strip().split("==")
            if f[0] == u: d.add(dom.strip().lower()); akar.add(f[4]) if len(f) > 4 else None
    except OSError: pass
    return d, akar

def situs_wp(u):
    out = {}
    r = subprocess.run(["find", f"/home/{u}", "-maxdepth", "4", "-name", "wp-config.php", "-not", "-path", "*/.trash/*"], capture_output=True, text=True)
    for cfg in r.stdout.split():
        try: t = open(cfg, errors="replace").read()
        except OSError: continue
        m1 = re.search(r"DB_NAME['\"]\s*,\s*['\"]([^'\"]+)", t); m2 = re.search(r"\$table_prefix\s*=\s*['\"]([^'\"]+)", t)
        if m1 and m2 and re.fullmatch(r"[A-Za-z0-9_.-]+", m1.group(1)) and re.fullmatch(r"[A-Za-z0-9_]+", m2.group(1)):
            out.setdefault((m1.group(1), m2.group(1)), cfg)
    return out

def halaman_depan_judi(akar):
    hasil = []
    for a in akar:
        for f in glob.glob(f"{a}/index.htm*") + glob.glob(f"{a}/index.php") + glob.glob(f"{a}/default.htm*"):
            try: t = open(f, errors="replace").read(3_000_000)
            except OSError: continue
            kuat = {m.group(0).lower().replace(" ", "") for m in KUAT.finditer(t)}
            if len(kuat) >= 3 and len(PROMO.findall(t)) >= 10: hasil.append(f"{f} ({','.join(sorted(kuat)[:4])})")
    return hasil

def suspend(u, alasan):
    if UJI: log(f"  [uji] akan suspend {u}"); return True
    r = subprocess.run(["whmapi1", "suspendacct", f"user={u}", f"reason={alasan}"], capture_output=True, text=True)
    ok = "result: 1" in r.stdout; log(f"  suspend {u}: {'OK' if ok else 'GAGAL ' + r.stdout[-200:]}"); return ok

# --- utama ------------------------------------------------------------------------
def main():
    st = {}
    if os.path.exists(STATE):
        try: st = json.load(open(STATE))
        except ValueError: st = {}
    pelaku, korban = daftar_akun()
    abaikan = set()
    if os.path.exists(ABAIKAN): abaikan = {l.split("#")[0].strip() for l in open(ABAIKAN)} - {""}
    if AKUN_ONLY: pelaku &= AKUN_ONLY; korban &= AKUN_ONLY
    log(f"mulai{' (uji)' if UJI else ''}{' (semua pos)' if SEMUA else ''}: {len(pelaku)} akun pelaku, {len(korban)} akun korban")
    laporan = []
    for u in sorted(pelaku | korban):
        peran = "pelaku" if u in pelaku else "korban"
        if tersuspend(u) and not TERMASUK_SUSPEND: continue
        doms, akar = domain_akun(u)
        temuan, manual = [], []
        for (db, pf), cfg in situs_wp(u).items():
            kunci = f"{db}:{pf}"; sejak = st.get(kunci, SEKARANG - 3 * 86400)
            batas = "" if SEMUA else f" and post_modified_gmt >= from_unixtime({int(sejak) - 3600})"
            try:
                out = q(db, f"select ID, post_type, replace(replace(post_title,'\\t',' '),'\\n',' '), replace(replace(replace(post_content,'\\t',' '),'\\n',' '),'\\r',' ') "
                            f"from `{pf}posts` where post_type in ('post','page') and post_status in ('publish','future','draft','pending','private'){batas}")
            except RuntimeError as e:
                log(f"  {u} {db}: gagal baca ({str(e).splitlines()[0][:120]})"); continue
            for l in out.splitlines():
                p = l.split("\t", 3)
                if len(p) < 4 or not p[0].isdigit() or f"{db}:{p[0]}" in abaikan: continue
                a = nilai(p[2], p[3], doms)
                if not a: continue
                # halaman (page) yang hanya disisipi link: jangan dihapus, laporkan untuk dibersihkan manual
                if p[1] == "page" and a.startswith("sisipan link"): manual.append((cfg, int(p[0]), p[2][:120], a)); continue
                temuan.append((cfg, int(p[0]), p[2][:120], a))
            if not UJI and not SEMUA: st[kunci] = SEKARANG
        depan = halaman_depan_judi(akar) if peran == "pelaku" else []
        for cfg, pid, j, a in manual: log(f"  {u} PERIKSA MANUAL halaman {cfg.replace('/home/', '').replace('/wp-config.php', '')} #{pid} \"{j}\" [{a}]")
        if manual: laporan.append(f"{u} ({peran}): PERIKSA MANUAL, halaman disisipi link judi (tidak dihapus otomatis)\n" + "\n".join(
            f"   - {c.replace('/home/', '').replace('/wp-config.php', '')} #{i} {j} [{a}]" for c, i, j, a in manual))
        if not temuan and not depan: continue
        log(f"{u} ({peran}{', SEDANG SUSPEND' if tersuspend(u) else ''}): {len(temuan)} pos judol, {len(depan)} halaman depan judi")
        for cfg, pid, j, a in temuan: log(f"  pos {cfg.replace('/home/', '').replace('/wp-config.php', '')} #{pid} \"{j}\" [{a}]")
        for d in depan: log(f"  halaman depan: {d}")
        tindakan = []
        if temuan:
            if UJI: tindakan.append(f"[uji] akan hapus {len(temuan)} pos")
            else:
                inp = "".join(f"{c}\t{i}\t{j}\n" for c, i, j, a in temuan)
                r = subprocess.run(["python3", "-I", HAPUS], input=inp, capture_output=True, text=True,
                                   env={**os.environ, "DRY": "0", "OUT": f"{DIR}/backup/{time.strftime('%Y%m%d')}"})
                log("  " + (r.stdout.strip().splitlines() or ["?"])[-1] + (" ERR " + r.stderr[-200:] if r.returncode else ""))
                tindakan.append(f"hapus {len(temuan)} pos (backup {DIR}/backup/{time.strftime('%Y%m%d')})")
        if peran == "pelaku" and not tersuspend(u):
            if suspend(u, f"{PESAN_SUSPEND} ({time.strftime('%Y-%m-%d')})"):
                tindakan.append("akun disuspend ulang")
        laporan.append(f"{u} ({peran}): " + "; ".join(tindakan) + "\n" + "\n".join(
            f"   - {c.replace('/home/', '').replace('/wp-config.php', '')} #{i} {j} [{a}]" for c, i, j, a in temuan) +
            ("\n" + "\n".join(f"   - halaman depan {d}" for d in depan) if depan else ""))
    if not UJI and not SEMUA: json.dump(st, open(STATE, "w"))
    log(f"selesai: {len(laporan)} akun ada tindakan")
    if laporan and not UJI:
        mailto = CONF.get("MAILTO", "")
        if not mailto:
          try:
            m = re.search(r"^MAILTO=[\"']?([^\"'\s]+@[^\"'\s]+)", open("/etc/malscan-serverhosting.conf").read(), re.M); mailto = m.group(1) if m else ""
          except OSError: pass
        if mailto:
            host = os.uname().nodename.split(".")[0]
            subprocess.run(["mail", "-s", f"[pengawas-judol] {host}: tindakan pada {len(laporan)} akun", mailto], input="\n\n".join(laporan), text=True)

if __name__ == "__main__":
    import fcntl
    kunci = open("/run/pengawas-judol.lock", "w")
    try: fcntl.flock(kunci, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError: sys.exit(0)
    main()
