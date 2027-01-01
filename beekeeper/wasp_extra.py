"""Extra recovery for Beekeeper: disk images, deflate streams that lost their start, tar, text, Office text."""
import mmap, os, re, struct, uuid, zlib
import numpy as np
MIB = 1 << 20

# ---------- deflate without a beginning ----------
def shifted(b, s):
    """the bit stream of b, starting s bits in, as bytes"""
    if not s: return bytes(b)
    a = np.frombuffer(b, np.uint8); return ((a[:-1] >> s) | (a[1:] << (8 - s))).astype(np.uint8).tobytes()

def candidates(b):
    """bit offsets in b where a dynamic deflate block could start: right type bits and a complete code-length code"""
    a = np.frombuffer(b, np.uint8).astype(np.uint64)
    if len(a) < 24: return []
    n = len(a) - 16; w = sum(a[i:n + i] << np.uint64(8 * i) for i in range(8)); w2 = sum(a[i + 8:n + i + 8] << np.uint64(8 * i) for i in range(8)); out = []
    for s in range(8):
        v = w >> np.uint64(s) if not s else (w >> np.uint64(s)) | (w2 << np.uint64(64 - s)); v2 = w2 >> np.uint64(s)
        f = lambda p, k: (v >> np.uint64(p)) & np.uint64((1 << k) - 1)
        ok = np.flatnonzero((f(0, 3) == 4) & (f(3, 5) <= 29) & (f(8, 5) <= 29))
        if not len(ok): continue
        x, y = v[ok], v2[ok]; hc = ((x >> np.uint64(13)) & np.uint64(15)).astype(int) + 4; kr = np.zeros(len(ok), int)
        for i in range(19):
            p = 17 + 3 * i
            l = (x >> np.uint64(p)) & np.uint64(7) if p <= 61 else (y >> np.uint64(p - 64)) & np.uint64(7) if p >= 64 else ((x >> np.uint64(p)) | (y << np.uint64(64 - p))) & np.uint64(7)
            l = l.astype(int); kr += np.where((i < hc) & (l > 0), 128 >> l, 0)
        out += [(int(o) * 8 + s) for o in ok[kr == 128]]
    return sorted(out)

def resync(m, lo, hi, window=4 * MIB, need=200000):
    """first bit position from which the stream decodes for `need` bytes or to its end"""
    for base in range(lo, min(hi, lo + window), MIB):
        b = m[base:min(hi, base + MIB + 32)]
        for c in candidates(b):
            p, s = base + c // 8, c % 8; d = zlib.decompressobj(-15, zdict=bytes(32768)); got = 0; q = p
            try:
                while got < need and not d.eof and q < hi:
                    k = m[q:min(hi, q + 65537)]; got += len(d.decompress(shifted(k, s) if s else k[:65536])); q += 65536
            except zlib.error: continue
            if got >= need or d.eof and got > 1000: return p, s
    return None

def inflate_tail(m, lo, hi, dst, limit):
    """decodes twice with different made-up history: bytes that differ came from the lost part and are written as '?'"""
    r = resync(m, lo, hi)
    if not r: return None, b''
    p, s = r; A = zlib.decompressobj(-15, zdict=bytes(32768)); B = zlib.decompressobj(-15, zdict=b'\1' * 32768); q = p; n = bad = 0; last = 0; err = False; dirty = bytearray()      # dirty: one flag for each 512 bytes that hold an unknown byte
    with open(dst, 'xb') as o:
        try:
            while not A.eof and q < hi and n < limit:
                k = m[q:min(hi, q + MIB + 1)]; k = shifted(k, s) if s else k[:MIB]; q += MIB
                x, y = np.frombuffer(A.decompress(k), np.uint8), np.frombuffer(B.decompress(k), np.uint8); d = x != y
                if d.any(): x = x.copy(); x[d] = 63; bad += int(d.sum()); w = np.flatnonzero(d) + n; last = int(w[-1]); u = np.unique(w >> 9); dirty.extend(bytes(max(0, int(u[-1]) + 1 - len(dirty)))); np.frombuffer(dirty, np.uint8)[u] = 1
                o.write(x.tobytes()); n += len(x)
        except zlib.error: err = True
    r = dict(bytes=n, unknown_bytes=bad, unknown_pct=round(100 * bad / max(1, n), 2), reached_end=A.eof, stopped_on_error=err); return r, dirty

# ---------- tar ----------
def do_tar(m, lo, hi, out, clean, dirty=b''):
    n = cut = inc = 0; pos = lo; base = None
    while (i := m.find(b'ustar', pos, hi)) >= 0:
        h = i - 257; pos = i + 5
        if h < lo: continue
        b = m[h:h + 512]
        try:
            if len(b) < 512 or int(b[148:156].split(b'\0')[0].strip() or b'x', 8) != sum(b[:148]) + 256 + sum(b[156:]): continue
            z = int.from_bytes(b[125:136], 'big') if b[124] & 128 else int(b[124:136].strip(b' \0') or b'0', 8)
        except ValueError: continue
        if b[156:157] not in (b'0', b'\0'): continue
        if h + 512 + z > hi: cut += 1; continue
        name = (b[345:500].split(b'\0')[0] + b'/' if b[257:263] == b'ustar\0' and b[345] else b'') + b[:100].split(b'\0')[0]
        if any(dirty[h >> 9:(h + 512 + z >> 9) + 1]): name += b'.incomplete'; inc += 1
        p = [clean(x) for x in name.decode('utf-8', 'replace').split('/') if x not in ('', '.', '..')] or ['x']; f = os.path.join(out, *p); k = 0
        while os.path.exists(f): k += 1; f = os.path.join(out, *p) + f'.{k}'
        try: os.makedirs(os.path.dirname(f), exist_ok=True)
        except (FileExistsError, NotADirectoryError): f = os.path.join(out, f'{h:012x}'); os.makedirs(out, exist_ok=True)
        with open(f, 'xb') as o:
            for a in range(h + 512, h + 512 + z, 8 * MIB): o.write(m[a:min(h + 512 + z, a + 8 * MIB)])
        n += 1; pos = h + 512 + z
    return dict(files=n - inc, incomplete_files=inc, cut_or_bad=cut) if n else None

# ---------- text ----------
TEXT = {'.txt', '.csv', '.tsv', '.log', '.sql', '.xml', '.json', '.html', '.htm', '.eml', '.mbox', '.md', '.ldif', '.rtf', '.ics', '.vcf'}
def do_text(m, lo, hi, out, ext):
    s = m[lo:min(hi, lo + 65536)]; wide = len(s) > 1000 and max(s[::2].count(0), s[1::2].count(0)) > len(s) * .3
    if ext not in TEXT and (wide or s.count(0) or sum(c < 32 and c not in (9, 10, 13, 12, 27) for c in s) > len(s) // 200): return None
    if wide:
        le = s[1::2].count(0) > s[::2].count(0); nl = b'\n\0' if le else b'\0\n'; a = m.find(nl, lo, hi)
        while a >= 0 and (a - lo) % 2: a = m.find(nl, a + 1, hi)
        b = m.rfind(nl, lo, hi)
        while b >= 0 and (b - lo) % 2: b = m.rfind(nl, lo, b + 1)
        a, b = a + 2 if a >= 0 else lo, b + 2 if b >= 0 else hi; bom = b'\xff\xfe' if le else b'\xfe\xff'
    else: a, b, bom = m.find(b'\n', lo, hi) + 1 or lo, m.rfind(b'\n', lo, hi) + 1 or hi, b''
    if b <= a: a, b = lo, hi
    with open(out, 'xb') as o:
        o.write(bom)
        for p in range(a, b, 8 * MIB): o.write(m[p:min(b, p + 8 * MIB)])
    return dict(bytes=b - a, starts_at=a)

# ---------- Office text ----------
def xml_text(b, tail=False):
    b = re.sub(rb'</(w:p|a:p|row|si)>', b'\n', b); b = re.sub(rb'<(w:tab|w:br)\b[^>]*>|</c>', b'\t', b)
    x = re.sub(rb'<[^>]*>', b'', re.sub(rb'^[^<]*>', b'', b, count=1) if not tail and not b.lstrip().startswith(b'<') else b).decode('utf-8', 'replace')
    for k, v in (('&lt;', '<'), ('&gt;', '>'), ('&quot;', '"'), ('&apos;', "'"), ('&amp;', '&')): x = x.replace(k, v)
    return x.strip()

# ---------- disk images ----------
DISK = {'.vmdk', '.vhd', '.vhdx', '.img', '.raw', '.dd', '.avhdx', '.bin', '.iso'}
def filesystems(m, lo, hi, size):
    """(start, length, kind, note) of volumes whose boot record or superblock survived"""
    f = []
    def add(a, l, k, note=''):
        if a >= 0 and l >= 65536 and a + l <= size + MIB and not any(x[0] == a or x[0] < a < x[0] + x[1] for x in f): f.append((a, min(l, size - a) // 512 * 512, k, note))
    def boot(b):
        if b[510:512] != b'\x55\xaa': return None
        bps = struct.unpack_from('<H', b, 11)[0]
        if b[3:11] == b'NTFS    ' and bps in (512, 1024, 2048, 4096): return 'NTFS', (struct.unpack_from('<Q', b, 40)[0] + 1) * bps
        if b[3:11] == b'EXFAT   ' and 9 <= b[108] <= 12: return 'exFAT', struct.unpack_from('<Q', b, 72)[0] << b[108]
        if b[82:90] == b'FAT32   ' and bps in (512, 1024, 2048, 4096): return 'FAT32', struct.unpack_from('<I', b, 32)[0] * bps
    a = -(-lo // MIB) * MIB
    while a + 4096 <= hi:
        inside = next((x for x in f if x[0] <= a < x[0] + x[1]), None)
        if inside: a = max(a + MIB, -(-(inside[0] + inside[1]) // MIB) * MIB); continue
        b = m[a:a + 4096]; r = boot(b)
        if r: add(a, r[1], r[0])
        elif b[1080:1082] == b'\x53\xef' and struct.unpack_from('<I', b, 1024 + 24)[0] <= 6 and not struct.unpack_from('<H', b, 1024 + 90)[0]:
            n = struct.unpack_from('<I', b, 1028)[0]
            if struct.unpack_from('<I', b, 1024 + 96)[0] & 0x80: n |= struct.unpack_from('<I', b, 1024 + 0x150)[0] << 32
            add(a, n << 10 + struct.unpack_from('<I', b, 1024 + 24)[0], 'ext')
        elif b[:4] == b'XFSB': add(a, struct.unpack_from('>I', b, 4)[0] * struct.unpack_from('>Q', b, 8)[0], 'XFS')
        elif b[512:520] == b'LABELONE' and b'LVM2 001' in b[512:600]: add(a, struct.unpack_from('<Q', b, 512 + struct.unpack_from('<I', b, 532)[0] + 32)[0], 'LVM')
        a += MIB
    if not any(x[0] <= MIB for x in f):                       # volume that began inside the lost part: NTFS keeps a boot record copy in its last sector
        p = lo
        while (i := m.find(b'NTFS    ', p, hi)) >= 0:
            p = i + 8; o = i - 3
            if o % 512 or o < lo: continue
            r = boot(m[o:o + 512]); s = o + 512 - r[1] if r else -1
            if 0 <= s < lo: add(s, r[1], 'NTFS', 'boot record restored from its copy, first part of the volume is lost'); break
    return sorted(f)

def crc32c(b, T=[]):
    if not T:
        for i in range(256):
            for _ in range(8): i = i >> 1 ^ (0x82f63b78 if i & 1 else 0)
            T.append(i)
    c = 0xffffffff
    for x in b: c = c >> 8 ^ T[(c ^ x) & 255]
    return c ^ 0xffffffff

GPT = {'NTFS': 'EBD0A0A2-B9E5-4433-87C0-68B6B72699C7', 'exFAT': 'EBD0A0A2-B9E5-4433-87C0-68B6B72699C7', 'FAT32': 'EBD0A0A2-B9E5-4433-87C0-68B6B72699C7',
       'ext': '0FC63DAF-8483-4772-8E79-3D69D8477DE4', 'XFS': '0FC63DAF-8483-4772-8E79-3D69D8477DE4', 'LVM': 'E6D6D379-F507-44C2-A23C-238F2A3DF928'}
def write_gpt(f, size, vols):
    """a fresh partition table at both ends; the image grows by 33 sectors so that no volume data is overwritten"""
    n = -(-size // 512) + 33; ent = b''.join(uuid.UUID(GPT[k]).bytes_le + uuid.uuid4().bytes_le + struct.pack('<QQQ', a // 512, (a + l) // 512 - 1, 0) + f'recovered {k}'.encode('utf-16-le').ljust(72, b'\0')[:72] for a, l, k, _ in vols[:128]).ljust(16384, b'\0'); g = uuid.uuid4().bytes_le
    def head(me, other, t):
        h = struct.pack('<8sIIIIQQQQ16sQIII', b'EFI PART', 0x10000, 92, 0, 0, me, other, 34, n - 34, g, t, 128, 128, zlib.crc32(ent)); return (h[:16] + struct.pack('<I', zlib.crc32(h)) + h[20:]).ljust(512, b'\0')
    f.truncate(n * 512); f.seek(0); f.write((bytes(446) + struct.pack('<B3sB3sII', 0, b'\0\2\0', 0xee, b'\xff\xff\xff', 1, min(n - 1, 0xffffffff))).ljust(510, b'\0') + b'\x55\xaa')
    f.write(head(1, n - 1, 2) + ent); f.seek((n - 33) * 512); f.write(ent + head(n - 1, 1, n - 33))

def do_vhdx(m, lo, hi, size, raw):
    """dynamic Hyper-V disk: the block map sits behind the lost first MiB, so only the small headers have to be written again"""
    md = next((a for a in range(lo, min(hi, 64 * MIB), MIB) if m[a:a + 8] == b'metadata'), None)
    if md is None: return None
    it = {}; cnt = struct.unpack_from('<H', m, md + 10)[0]
    for i in range(min(cnt, 2047)):
        e = m[md + 32 + 32 * i:md + 64 + 32 * i]; o, l = struct.unpack_from('<II', e, 16); it[str(uuid.UUID(bytes_le=e[:16])).upper()] = m[md + o:md + o + min(l, 64)]
    try:
        bs = struct.unpack_from('<I', it['CAA16737-FA36-4D43-B3B6-33F0AA44E76B'])[0]; vs = struct.unpack('<Q', it['2FA54224-CD1B-4876-B211-5DBED83BF4B8'][:8])[0]; ls = struct.unpack('<I', it['8141BF1D-A96F-4709-BA47-F233A8FAAB5F'][:4])[0]
        ratio = (1 << 23) * ls // bs; blocks = -(-vs // bs); ent = blocks + (blocks - 1) // ratio
    except (KeyError, struct.error, ZeroDivisionError): return None
    bl = -(-ent * 8 // MIB) * MIB; best = (0, None); parts = lambda v: ((v & np.uint64(7)).astype(int), (v >> np.uint64(20)).astype(np.int64))
    for a in range(lo, min(hi - ent * 8, 256 * MIB), MIB):
        if a == md: continue
        v = np.frombuffer(m[a:a + ent * 8], '<u8'); st, of = parts(v); u = of[of > 0]
        if len(u) and not (v & np.uint64(0xffff8)).any() and len(set(u.tolist())) == len(u) and (u * MIB < size).all() and len(u) > best[0]: best = len(u), a
    bat = best[1]
    if bat is None: return None
    v = np.frombuffer(m[bat:bat + ent * 8], '<u8'); st, of = parts(v); use = [int(o) for i, o in enumerate(of) if o and st[i] >= 6 and (i + 1) % (ratio + 1)]; lost = sum(o * MIB + bs > hi for o in use)
    used = {bat, md} | {o * MIB for o in use}; log = next((a for a in range(MIB, min(hi, 256 * MIB), MIB) if m[a:a + 4] == b'loge'), None); info = dict(format='VHDX', disk_size=vs, blocks_present=len(use), blocks_cut=lost, headers='rebuilt' if raw else 'not written')
    if log is None: log = next((a for a in range(MIB, min(hi, 256 * MIB), MIB) if not any(a < x + (bl if x == bat else MIB if x == md else bs) and x < a + MIB for x in used)), None)
    if log is None: return None
    info['log'] = 'not replayed; writes that were still in the log are missing'
    if raw:
        def seal(b): b = bytearray(b); struct.pack_into('<I', b, 4, 0); struct.pack_into('<I', b, 4, crc32c(b)); return bytes(b)
        with open(raw, 'r+b') as f:
            f.write(b'vhdxfile' + 'Beekeeper'.encode('utf-16-le')); fw, dw = uuid.uuid4().bytes_le, uuid.uuid4().bytes_le
            for i, o in enumerate((65536, 131072)): f.seek(o); f.write(seal(struct.pack('<4sIQ16s16s16sHHIQ', b'head', 0, i + 1, fw, dw, bytes(16), 0, 1, MIB, log).ljust(4096, b'\0')))
            t = seal((struct.pack('<4sIII', b'regi', 0, 2, 0) + uuid.UUID('2DC27766-F623-4200-9D64-115E9BFD4A08').bytes_le + struct.pack('<QII', bat, bl, 1) + uuid.UUID('8B7CA206-4790-4B9A-B8FE-575F050F886E').bytes_le + struct.pack('<QII', md, MIB, 1)).ljust(65536, b'\0'))
            for o in (196608, 262144): f.seek(o); f.write(t)
    return info

def do_disk(m, lo, hi, size, raw):
    """raw: the copy of the untouched data, turned into a readable image in place"""
    if (x := do_vhdx(m, lo, hi, size, raw)): return x
    v = filesystems(m, lo, hi, size)
    if not v: return None
    if raw:
        with open(raw, 'r+b') as f:
            write_gpt(f, size, v)
            for a, l, k, note in v:
                if note: f.seek(a); f.write(m[a + l - 512:a + l]) if a >= 34 * 512 else None
    return dict(format='raw or flat', partition_table='rebuilt' if raw else 'not written', volumes=[dict(offset=a, bytes=l, type=k, **({'note': n} if n else {}), lost_bytes=max(0, lo - a) + max(0, a + l - hi)) for a, l, k, n in v])
