import email, glob, hashlib, io, json, os, random, re, sqlite3, struct, subprocess, zipfile, zlib
from email import policy
import pytest
from fixtures import *
from beekeeper.wasp_salvage import Wasp, salvage, main

def put(p, b): open(p, 'wb').write(b); return str(p)
def mails(d): return [email.message_from_bytes(open(f, 'rb').read(), policy=policy.default) for f in glob.glob(str(d) + '/**/*.eml', recursive=True)]

@pytest.fixture(scope='session')
def pst(): return make_pst(2400)

def test_pst_fixture_is_read_by_libpst(tmp_path, pst):      # independent reader: is our reading of the format right?
    f = put(tmp_path / 'a.pst', pst[0]); o = tmp_path / 'o'; o.mkdir()
    r = subprocess.run(['readpst', '-e', '-j', '0', '-o', str(o), f], capture_output=True, text=True, timeout=100); print(r.stdout[-600:], r.stderr[-600:])
    got = glob.glob(str(o) + '/**/*.eml', recursive=True); assert len(got) == len(pst[1])

def check(d, truth, need):
    seen = set(); wrong = 0; att = 0
    for m in mails(d):
        s = m['Subject']; b, a, f = truth[s]
        if m['X-Salvage-Status'] != 'complete': continue
        ok = m.get_body(('plain',)).get_content().rstrip('\n') == b and [(x.get_filename(), hashlib.sha256(x.get_payload(decode=True)).digest()) for x in m.iter_attachments()] == [(n, hashlib.sha256(x).digest()) for n, x in a]
        wrong += not ok; att += len(a); seen.add(s)
    print('complete', len(seen), 'of', len(truth), 'attachments', att); assert wrong == 0; assert len(seen) >= need * len(truth)

@pytest.mark.parametrize('crypt', [0, 1])
def test_pst(tmp_path, crypt, pst):
    d, t = pst if crypt else make_pst(1200, 2, 0); assert len(d) > 5 * MIB
    f = put(tmp_path / 'box.pst.wasp', wasp(d)[0]); h = hashlib.sha256(open(f, 'rb').read()).digest()
    r = salvage(Wasp(f), str(tmp_path / 'o')); print(json.dumps(r, ensure_ascii=False)); check(tmp_path / 'o', t, .85)
    assert r['source_unchanged'] and hashlib.sha256(open(f, 'rb').read()).digest() == h
    w = Wasp(f); u = open(tmp_path / 'o/box.pst/untouched.bin', 'rb').read(); assert u[w.lo:w.hi] == d[w.lo:w.hi] and not any(u[:w.lo]) and len(u) == len(d)

def test_pst_with_random_damage_never_reports_wrong_content(tmp_path, pst):
    d = bytearray(pst[0]); r = random.Random(3)
    for _ in range(300): i = r.randrange(MIB, len(d) - MIB); d[i] ^= 0xff
    f = put(tmp_path / 'box.pst.wasp', wasp(bytes(d))[0]); x = salvage(Wasp(f), str(tmp_path / 'o')); print(x); check(tmp_path / 'o', pst[1], .5)

def test_stopped_run_without_footer(tmp_path, pst):
    e = wasp(pst[0])[0][:len(pst[0])]; f = put(tmp_path / 'box.pst', e)
    with pytest.raises(ValueError): Wasp(f)
    salvage(Wasp(f, True), str(tmp_path / 'o')); check(tmp_path / 'o', pst[1], .85)

def test_zip(tmp_path):
    r = random.Random(4); src = {f'd{i % 9}/קובץ{i}.dat': (r.randbytes(60000) if i % 2 else b'text %d ' % i * 20000) for i in range(300)}; b = io.BytesIO()
    with zipfile.ZipFile(b, 'w') as z:
        for i, (k, v) in enumerate(src.items()): z.writestr(k, v, zipfile.ZIP_STORED if i % 3 == 0 else zipfile.ZIP_DEFLATED)
    f = put(tmp_path / 'a.zip.wasp', wasp(b.getvalue())[0]); x = salvage(Wasp(f), str(tmp_path / 'o')); print(x)
    with zipfile.ZipFile(tmp_path / 'o/a.zip/members.zip') as z:
        assert z.testzip() is None and len(z.namelist()) > 150
        for k in z.namelist(): assert z.read(k) == src[k]

@pytest.mark.parametrize('ps', [1024, 4096, 8192, 32768])
def test_sqlite(tmp_path, ps):
    p = tmp_path / 'a.db'; c = sqlite3.connect(p); c.execute(f'pragma page_size={ps}'); c.execute('create table t(id integer primary key,a text,b real,c blob)'); r = random.Random(5); src = {i: (f'שורה {i} ' * r.randint(1, 30), i / 7, r.randbytes(9000 if i % 100 == 0 else 50)) for i in range(1, 30001)}
    c.executemany('insert into t values(?,?,?,?)', [(k, *v) for k, v in src.items()]); c.commit(); c.close()
    f = put(tmp_path / 'a.db.wasp', wasp(open(p, 'rb').read())[0]); x = salvage(Wasp(f), str(tmp_path / 'o')); print(x); n = 0; import base64
    for l in open(tmp_path / 'o/a.db/table.rows.jsonl'):
        j = json.loads(l); a, b, v = src[j['rowid']]; assert j['values'][1:3] == [a, b] and base64.b64decode(j['values'][3]['b64']) == v; n += 1
    assert x['recovered']['sqlite']['page_size'] == ps; assert n > 20000

def test_rejects(tmp_path):
    e = wasp(bytes(6 * MIB))[0]
    for i, b in enumerate([b'', b'x' * 700, e[:-1], e[:-592], e[1:], e[:-560] + b'\xff' * 8 + e[-552:]]):
        with pytest.raises(ValueError): Wasp(put(tmp_path / str(i), b))
    f = put(tmp_path / 'a.wasp', e)
    with pytest.raises(SystemExit): main_args(['salvage', f, '--out', str(tmp_path)])
    salvage(Wasp(f), str(tmp_path / 'o'))
    with pytest.raises(ValueError): salvage(Wasp(f), str(tmp_path / 'o'))
def main_args(a):
    import sys; o = sys.argv; sys.argv = ['x'] + a
    try: main()
    finally: sys.argv = o

def test_ansi_pst(tmp_path):
    d, t = make_pst(1500, 7, 1, True); f = put(tmp_path / 'a.pst', d); o = tmp_path / 'r'; o.mkdir()
    subprocess.run(['readpst', '-e', '-j', '0', '-o', str(o), f], capture_output=True, timeout=60); assert len(glob.glob(str(o) + '/**/*.eml', recursive=True)) == len(t)
    x = salvage(Wasp(put(tmp_path / 'b.pst.wasp', wasp(d)[0])), str(tmp_path / 'o')); print(x); assert x['recovered']['pst']['format'] == 'ANSI'; check(tmp_path / 'o', t, .85)

def test_rtf_published_example():
    from beekeeper.wasp_salvage import rtf
    assert rtf(RTF) == b'{\\rtf1\\ansi\\ansicpg1252\\pard hello world}\r\n'

def test_attached_mail_rtf_and_big_attachment(tmp_path):
    d, big = make_odd_pst(); x = salvage(Wasp(put(tmp_path / 'b.pst.wasp', wasp(d)[0])), str(tmp_path / 'o')); print(x); m = {e['Subject']: e for e in mails(tmp_path / 'o')}
    assert len(mails(tmp_path / 'o')) == len(m) and not any(k.startswith('inner') and 'complete' == v['X-Salvage-Status'] for k, v in m.items()); full = 0
    for i in range(20):
        e = m[f'outer {i}']
        if e['X-Salvage-Status'] != 'complete': continue
        full += 1; a = next(e.iter_attachments()).get_content(); assert e['From'] == 'Dana <dana@example.com>' and a['Subject'] == f'inner {i}' and a.get_body(('plain',)).get_content().strip() == (f'inside {i} ' * 900).strip()
        if m[f'rtf {i}']['X-Salvage-Status'] == 'complete': assert b'hello world' in next(m[f'rtf {i}'].iter_attachments()).get_payload(decode=True)
    assert full >= 10; g = [open(f, 'rb').read() for f in glob.glob(str(tmp_path / 'o') + '/**/_loose_attachments/*huge.bin', recursive=True)]
    g += [a.get_payload(decode=True) for a in m['huge'].iter_attachments()]; assert g == [big]

@pytest.mark.parametrize('packed', [0, 1])
def test_pdf(tmp_path, packed):
    import pymupdf as fitz; r = random.Random(8); d = fitz.open(); txt = []
    for i in range(400):
        p = d.new_page(); s = f'page {i} ' + ' '.join(str(r.random()) for _ in range(20)); txt.append(s); p.insert_textbox((40, 40, 550, 300), s, fontsize=9)
        pm = fitz.Pixmap(fitz.csRGB, 80, 80, r.randbytes(19200), 0); p.insert_image((40, 400, 200, 560), pixmap=pm)
    b = d.tobytes(deflate=True, use_objstms=packed); assert len(b) > 5 * MIB
    x = salvage(Wasp(put(tmp_path / 'a.pdf.wasp', wasp(b)[0])), str(tmp_path / 'o')); print(x); found = list((tmp_path / 'o/a.pdf').glob('*.pdf')); assert len(found) == 1; q = fitz.open(found[0]); ok = 0
    for p in q:
        g = ' '.join(p.get_text().split())
        if g: ok += 1; assert g in txt
    print('pages', len(q), 'with text', ok); assert len(q) > 100 and (packed or ok > 100)

def test_hostile_input(tmp_path, pst):
    d = bytearray(pst[0]); r = random.Random(11)                        # damage with checksums repaired: parser must not crash or hang
    from beekeeper.wasp_salvage import Pst
    p = Pst(bytes(d), MIB, len(d) - MIB)
    for b, (ib, c) in r.sample(sorted(p.blocks.items()), 1500):
        for _ in range(3): d[ib + r.randrange(min(c, 64))] = r.randrange(256)
        n = (c + 79) // 64 * 64; struct.pack_into('<I', d, ib + n - 12, crc(bytes(d[ib:ib + c])))
    x = salvage(Wasp(put(tmp_path / '..%2f..x.pst.wasp', wasp(bytes(d))[0])), str(tmp_path / 'o')); print(x); assert 'error' not in x['recovered']['pst']
    base = os.path.realpath(tmp_path / 'o'); assert all(os.path.realpath(f).startswith(base) for f in glob.glob(str(tmp_path) + '/**/*.eml', recursive=True))

@pytest.mark.parametrize('done', [1, 2, 3])
def test_stopped_small(tmp_path, done):
    """A file under 5 MiB whose run was killed after some blocks: no end record, everything behind them must come back."""
    p = str(tmp_path / 's.db'); c = sqlite3.connect(p); c.execute('create table t(id integer primary key, v text)')
    c.executemany('insert into t values(?,?)', [(i, 'row %08d ' % i + 'abcdefgh ' * 20) for i in range(22000)]); c.commit(); c.close()
    d = open(p, 'rb').read(); assert 4 << 20 < len(d) < 5 << 20; n = done << 20; b = random.Random(done).randbytes(n) + d[n:]
    w = Wasp(put(tmp_path / 'a.db', b), True); assert w.guess == done and w.lo == n and w.hi == len(d)
    x = salvage(w, str(tmp_path / 'o')); print(x); rows = [json.loads(l) for l in open(tmp_path / 'o/a.db/table.rows.jsonl')]
    assert all(r['values'][1] == 'row %08d ' % r['rowid'] + 'abcdefgh ' * 20 for r in rows) and len(rows) > .9 * 22000 * (len(d) - n) / len(d)
    assert open(tmp_path / 'o/a.db/untouched.bin', 'rb').read()[n:] == d[n:]

def test_stopped_all_random(tmp_path):
    d = random.Random(5).randbytes(3 << 20); w = Wasp(put(tmp_path / 'a.dat', d), True); assert w.guess is None and w.lo == 1 << 20 and w.hi == len(d)
