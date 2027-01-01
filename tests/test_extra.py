import gzip, io, json, os, random, shutil, sqlite3, subprocess, tarfile, zipfile, zlib
import pytest
from fixtures import *
from beekeeper.wasp_salvage import Wasp, salvage
MB = 1 << 20
def put(p, b): open(p, 'wb').write(b); return str(p)
def go(tmp, name, d): return salvage(Wasp(put(tmp / (name + '.wasp'), wasp(d)[0])), str(tmp / 'o')), tmp / 'o' / name
def words(n, seed=1):
    r = random.Random(seed); w = [''.join(r.choices('abcdefghijklmnopqrstuvwxyz', k=r.randint(3, 9))) for _ in range(5000)]
    return '\n'.join(f'{i} ' + ' '.join(r.choices(w, k=9)) for i in range(n)).encode()
def honest(o, d, need):
    """every byte that is not marked '?' must be right"""
    s = d[-len(o):] if d.endswith(o[-1000:]) else None
    if s is None: j = next(j for j in range(100, len(o), 20) if b'?' not in o[-j:60 - j]); k = d.find(o[-j:60 - j]); assert k > 0; e = k + j; s = d[e - len(o):e]
    assert all(a == b or a == 63 for a, b in zip(o, s)); known = len(o) - o.count(b'?'); assert known > need * len(d), known / len(d)
def tree(p):
    r = random.Random(3); p.mkdir(); t = {}
    for i in range(60): b = r.randbytes(r.randint(1000, 300000)); (p / f'f{i}.bin').write_bytes(b); t[f'f{i}.bin'] = b
    return t
def ext4(tmp, mb=64):
    t = tree(tmp / 'src'); f = tmp / 'fs.img'; subprocess.run(['mke2fs', '-q', '-t', 'ext4', '-d', str(tmp / 'src'), str(f), f'{mb}M'], check=True, capture_output=True, timeout=60); return f.read_bytes(), t
def volume_ok(img, fs): b = open(img, 'rb').read()[MB:MB + len(fs)]; assert b == fs      # the whole file system, byte for byte

@pytest.mark.parametrize('name', ['server-flat.vmdk', 'data.vhd'])
def test_flat_disk_every_file(tmp_path, name):
    fs, t = ext4(tmp_path); x, o = go(tmp_path, name, bytes(446) + random.Random(1).randbytes(MB - 446) + fs + bytes(2 * MB)); print(x)
    v = x['recovered']['disk']['volumes']; assert [(a['offset'], a['type'], a['lost_bytes']) for a in v] == [(MB, 'ext', 0)]; volume_ok(o / 'disk.img', fs)
    g = open(o / 'disk.img', 'rb').read(); h = g[512:1024]; assert h[:8] == b'EFI PART' and zlib.crc32(h[:16] + bytes(4) + h[20:92]) == struct.unpack_from('<I', h, 16)[0] and g[-512:-504] == b'EFI PART'

def test_disk_table_is_accepted_by_macos(tmp_path):
    if not shutil.which('hdiutil'): pytest.skip('macOS only')
    fs, _ = ext4(tmp_path); x, o = go(tmp_path, 'a.img', bytes(MB) + fs + bytes(2 * MB)); r = subprocess.run(['hdiutil', 'imageinfo', str(o / 'disk.img')], capture_output=True, text=True, timeout=60); print(r.stdout[-1500:], r.stderr); assert 'GUID' in r.stdout and 'recovered ext' in r.stdout

def test_vhdx_whole_disk(tmp_path):
    if not shutil.which('qemu-img'): pytest.skip('qemu-img missing')
    fs, t = ext4(tmp_path); d = bytes(MB) + fs + bytes(40 * MB); put(tmp_path / 'r.img', d); q = lambda *a: subprocess.run(['qemu-img', *map(str, a)], capture_output=True, text=True, timeout=60)
    assert not q('convert', '-O', 'vhdx', '-o', 'subformat=dynamic', tmp_path / 'r.img', tmp_path / 's.vhdx').returncode
    x, o = go(tmp_path, 's.vhdx', (tmp_path / 's.vhdx').read_bytes()); print(x); r = q('convert', '-f', 'vhdx', '-O', 'raw', o / 'disk.vhdx', tmp_path / 'b.img'); assert not r.returncode, r.stderr
    b = (tmp_path / 'b.img').read_bytes(); n = sum(b[i:i + MB] != d[i:i + MB] for i in range(0, len(d), MB)); print('MiB that differ', n); assert len(b) == len(d) and n <= 1; volume_ok(tmp_path / 'b.img', fs)

def test_ntfs_boot_record_from_its_copy(tmp_path):
    n = 24 * MB // 512; b = bytearray(random.Random(2).randbytes(24 * MB)); bs = bytearray(512); bs[3:11] = b'NTFS    '; struct.pack_into('<H', bs, 11, 512); struct.pack_into('<Q', bs, 40, n - 1); bs[510:] = b'\x55\xaa'; b[:512] = b[-512:] = bs
    x, o = go(tmp_path, 'old.img', bytes(63 * 512) + bytes(b) + bytes(2 * MB)); v = x['recovered']['disk']['volumes'][0]; assert v['offset'] == 63 * 512 and v['type'] == 'NTFS' and 'copy' in v['note'] and v['lost_bytes'] == MB - 63 * 512
    assert open(o / 'disk.img', 'rb').read()[63 * 512:64 * 512] == bs

def test_one_big_file_in_a_zip(tmp_path):
    d = words(260000); z = io.BytesIO(); f = zipfile.ZipFile(z, 'w', zipfile.ZIP_DEFLATED); f.writestr('dump.sql', d); f.close()
    x, o = go(tmp_path, 'backup.zip', z.getvalue()); print(x); honest((o / 'members_first_member_tail.bin').read_bytes(), d, .6)

@pytest.mark.parametrize('level', [1, 9])
def test_gzip(tmp_path, level):
    d = words(260000, level); g = gzip.compress(d, level); x, o = go(tmp_path, 'dump.sql.gz', g); print(x, len(g)); honest((o / 'content.bin').read_bytes(), d, .6)

@pytest.mark.parametrize('ext', ['tar', 'tgz'])
def test_tar(tmp_path, ext):
    r = random.Random(4); b = io.BytesIO(); t = tarfile.open(fileobj=b, mode='w' if ext == 'tar' else 'w:gz'); w = {}
    for i in range(120): d = words(1200, i) + r.randbytes(60000); w[f'd{i}/x.txt'] = d; n = tarfile.TarInfo(f'd{i}/x.txt'); n.size = len(d); t.addfile(n, io.BytesIO(d))
    t.close(); x, o = go(tmp_path, 'a.' + ext, b.getvalue()); print(x); p = o / ('files' if ext == 'tar' else 'content_files'); got = {f'{q.parent.name}/{q.name}': q.read_bytes() for q in p.rglob('*.txt')}; assert ext == 'tar' or len(got) == x['recovered']['gzip']['tar']['files']; print(len(got)); assert len(got) > 70 and all(w[k] == v for k, v in got.items())

def test_word_text(tmp_path):
    r = random.Random(6); lines = words(90000, 6).decode().split('\n'); z = io.BytesIO(); f = zipfile.ZipFile(z, 'w', zipfile.ZIP_DEFLATED)
    f.writestr('word/document.xml', '<w:document>' + ''.join(f'<w:p><w:r><w:t>{l}</w:t></w:r></w:p>' for l in lines) + '</w:document>')
    for i in range(5): f.writestr(f'word/media/i{i}.png', r.randbytes(400000))
    f.close(); x, o = go(tmp_path, 'r.docx', z.getvalue()); print(x, len(z.getvalue())); t = open(o / 'members_text.txt', encoding='utf-8').read()
    got = set(t.splitlines()) & set(lines); print('whole lines', len(got)); assert len(got) > 40000 and x['recovered']['zip']['members'] >= 2

@pytest.mark.parametrize('enc', ['utf-8', 'utf-16-le'])
def test_text(tmp_path, enc):
    d = words(200000).decode().encode(enc); x, o = go(tmp_path, 'a.log', d); g = (o / 'text.log').read_bytes(); g = g[2:] if enc != 'utf-8' else g; assert g in d and len(g) > len(d) - 2 * MB - 4000; assert all(l.split(' ')[0].isdigit() for l in g.decode(enc).splitlines())

def test_sqlite_tables(tmp_path):
    p = str(tmp_path / 's.db'); c = sqlite3.connect(p); c.execute('create table a(id integer primary key,v text)'); c.execute('create table b(x int,y text,z blob)')
    for i in range(0, 60000, 1000): c.executemany('insert into a values(?,?)', [(j, f'a{j} ' + 'k' * 90) for j in range(i, i + 1000)]); c.executemany('insert into b values(?,?,?)', [(j, f'b{j}', bytes([j % 256]) * 40) for j in range(i, i + 1000)])
    c.commit(); c.close(); x, o = go(tmp_path, 's.db', open(p, 'rb').read()); print(x); q = sqlite3.connect(o / 'table.recovered.db'); na = nb = 0
    for t, in q.execute("select name from sqlite_master where type='table'").fetchall():
        for _, i, *v in q.execute(f'select * from "{t}"'):
            if len(v) == 2: assert v == [None, f'a{i} ' + 'k' * 90]; na += 1
            else: assert v == [i - 1, f'b{i - 1}', bytes([(i - 1) % 256]) * 40]; nb += 1
    print(na, nb); assert na + nb > 90000 * .8

def test_packed_pdf_text(tmp_path):
    import pymupdf as fitz; r = random.Random(8); d = fitz.open(); w = {}
    for i in range(400): p = d.new_page(); s = f'page {i} ' + ' '.join(str(r.random()) for _ in range(20)); w[i] = s.split(); p.insert_textbox((40, 40, 550, 300), s, fontsize=9); p.insert_image((40, 400, 200, 560), pixmap=fitz.Pixmap(fitz.csRGB, 80, 80, r.randbytes(19200), 0))
    x, o = go(tmp_path, 'a.pdf', d.tobytes(deflate=True, use_objstms=1)); print(x); n = 0
    found = list(o.glob('*.pdf')); assert len(found) == 1
    for p in fitz.open(found[0]):
        t = p.get_text().split()
        if t[:1] == ['page']: assert t == w[int(t[1])]; n += 1
    print('text pages', n); assert n > 280
