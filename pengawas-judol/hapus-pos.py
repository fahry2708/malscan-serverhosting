#!/usr/bin/python3 -I
# stdin: wp-config.php \t post_id \t judul (120 huruf pertama); DRY=1 (bawaan) hanya uji
# backup per database: OUT/<db>.sql.gz (INSERT IGNORE, tanpa DROP); restore: zcat berkas | mariadb <db>
import sys, os, re, time, subprocess, collections, gzip
DRY = os.environ.get("DRY", "1") == "1"
OUT = os.environ.get("OUT", time.strftime("/root/judol-hapus-%Y%m%d")); os.makedirs(OUT, mode=0o700, exist_ok=True)
MY = "mariadb" if subprocess.run(["sh", "-c", "command -v mariadb"], capture_output=True).returncode == 0 else "mysql"
def q(db, sql):
    r = subprocess.run([MY, "-N", "-B", "--raw", "--default-character-set=utf8mb4", f"--database={db}", "-e", sql], capture_output=True, text=True)
    if r.returncode: raise RuntimeError(r.stderr.strip()[:200])
    return [l.split("\t") for l in r.stdout.splitlines()]
norm = lambda s: re.sub(r"\s+", " ", s).strip()[:40]
tugas = collections.defaultdict(list)
for l in sys.stdin:
    f = l.rstrip("\n").split("\t")
    if len(f) >= 3 and f[1].isdigit(): tugas[f[0]].append((int(f[1]), f[2]))
tot = collections.Counter()
for cfg, items in sorted(tugas.items()):
    try: t = open(cfg, errors="replace").read()
    except OSError: print(f"LEWAT {cfg}: wp-config tidak ada"); tot["situs_hilang"] += len(items); continue
    db = re.search(r"DB_NAME['\"]\s*,\s*['\"]([^'\"]+)", t).group(1); p = re.search(r"\$table_prefix\s*=\s*['\"]([^'\"]+)", t).group(1)
    assert re.fullmatch(r"[A-Za-z0-9_.-]+", db) and re.fullmatch(r"[A-Za-z0-9_]+", p)
    ada = {}
    for i in range(0, len(items), 2000):
        idl = ",".join(str(x[0]) for x in items[i:i+2000])
        for r in q(db, f"select ID,replace(replace(left(post_title,120),'\\t',' '),'\\n',' ') from `{p}posts` where ID in ({idl}) and post_type in ('post','page')"):
            ada[int(r[0])] = r[1] if len(r) > 1 else ""
    ids = []
    for pid, judul in items:
        if pid not in ada: tot["sudah_tidak_ada"] += 1; continue
        if norm(ada[pid]) != norm(judul): print(f"  BEDA JUDUL {db} #{pid}: '{norm(ada[pid])}' vs '{norm(judul)}'"); tot["judul_beda"] += 1; continue
        ids.append(pid)
    if not ids: continue
    idl = ",".join(map(str, ids))
    rev = [x[0] for x in q(db, f"select ID from `{p}posts` where post_parent in ({idl}) and post_type in ('revision','auto-draft')")]
    allp = idl + ("," + ",".join(rev) if rev else "")
    print(f"{'UJI' if DRY else 'HAPUS'} {db} ({cfg}): {len(ids)} pos (+{len(rev)} revisi)")
    tot["pos"] += len(ids); tot["revisi"] += len(rev); tot["situs"] += 1
    if DRY: continue
    f = f"{OUT}/{db}.sql.gz"
    if os.path.exists(f): f = f"{OUT}/{db}-{os.getpid()}.sql.gz"
    wf = f"{OUT}/.where"; open(wf, "w").write(allp)
    dump = []
    for tbl, w in ((f"{p}posts", f"ID in ({allp})"), (f"{p}postmeta", f"post_id in ({allp})"),
                   (f"{p}term_relationships", f"object_id in ({allp})"), (f"{p}comments", f"comment_post_ID in ({allp})"),
                   (f"{p}commentmeta", f"comment_id in (select comment_ID from {p}comments where comment_post_ID in ({allp}))")):
        r = subprocess.run(["mysqldump", "--default-character-set=utf8mb4", "--no-create-info", "--skip-triggers", "--insert-ignore", "--skip-add-locks", "--compact", "--single-transaction", f"--where={w}", db, tbl], capture_output=True)
        if r.returncode: raise SystemExit(f"DUMP GAGAL {db} {tbl}: {r.stderr[:200]}")
        dump.append(f"-- {db}.{tbl}\n".encode() + r.stdout)
    with gzip.open(f, "wb") as g: g.write(f"-- restore: zcat {os.path.basename(f)} | mariadb {db}\n".encode() + b"\n".join(dump))
    os.chmod(f, 0o600)
    if os.path.getsize(f) < 200 or b"INSERT" not in gzip.open(f).read(): raise SystemExit(f"backup tidak berisi data {f}, berhenti")
    q(db, f"delete from `{p}commentmeta` where comment_id in (select comment_ID from `{p}comments` where comment_post_ID in ({allp}))")
    q(db, f"delete from `{p}comments` where comment_post_ID in ({allp})")
    q(db, f"delete from `{p}term_relationships` where object_id in ({allp})")
    q(db, f"delete from `{p}postmeta` where post_id in ({allp})")
    q(db, f"delete from `{p}posts` where ID in ({allp})")
    q(db, f"update `{p}term_taxonomy` tt set count=(select count(*) from `{p}term_relationships` tr join `{p}posts` x on x.ID=tr.object_id and x.post_status='publish' where tr.term_taxonomy_id=tt.term_taxonomy_id) where taxonomy in ('category','post_tag')")
    with open(f"{OUT}/log.tsv", "a") as lg: lg.write(f"{cfg}\t{db}\t{p}\t{len(ids)}\t{allp}\n")
print("TOTAL", dict(tot))
