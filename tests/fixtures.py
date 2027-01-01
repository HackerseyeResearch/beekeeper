"""Test data only: invented mail in a PST written from [MS-PST], and an in-memory copy of the documented Wasp file format."""
import os, random, struct, zlib
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from beekeeper.pst_table import DECODE
ENC = bytes(DECODE.index(i) for i in range(256))
MIB = 1 << 20

def wasp(data, key=None, bn='>'):
    """bytes in, bytes out. Wrapped key field is random filler."""
    key = key or os.urandom(32); n = -(-len(data) // MIB); part = len(data) > 5 * MIB
    idx = [0, n - 1] if part else range(n); non = os.urandom(12); kid = bytes(8); o = bytearray(data); tags = b''
    for b in idx:
        aad = b'WASP' + struct.pack('<HHIQQ', 1, part, MIB, len(data), n) + kid + struct.pack(bn + 'Q', b)
        x = non[:4] + bytes(p ^ q for p, q in zip(non[4:], struct.pack('>Q', b)))
        c = ChaCha20Poly1305(key).encrypt(x, bytes(data[b * MIB:(b + 1) * MIB]), aad); o[b * MIB:(b + 1) * MIB] = c[:-16]; tags += c[-16:]
    return bytes(o) + tags + b'WASP' + bytes(12) + struct.pack('<HHIQQQ', 1, part, MIB, len(data), n, len(idx)) + non + kid + struct.pack('<I', 512) + os.urandom(512) + b'WASP' + bytes(4), key

def crc(b): return zlib.crc32(b, 0xffffffff) ^ 0xffffffff
def sig(ib, bid): x = (ib ^ bid) & 0xffffffff; return (x >> 16 ^ x) & 0xffff

class PstWriter:
    def __init__(s, crypt=1, ansi=False):
        s.ansi = ansi; s.tr = 12 if ansi else 16; s.q = 'I' if ansi else 'Q'; s.f = bytearray(0x4400); s.crypt = crypt; s.bid = 4; s.bbt = []; s.nbt = []; s.pend = []; s.pid = 1
    def block(s, d, internal=False):
        s.bid += 4; bid = s.bid | (2 if internal else 0)
        if s.crypt and not internal: d = d.translate(ENC)
        n = (len(d) + s.tr + 63) // 64 * 64
        if len(s.f) % 512 + n > 512 and n <= 512: s.f += bytes(-len(s.f) % 512)
        ib = len(s.f); s.f += d + bytes(n - s.tr - len(d)) + (struct.pack('<HHII', len(d), sig(ib, bid), bid, crc(d)) if s.ansi else struct.pack('<HHIQ', len(d), sig(ib, bid), crc(d), bid)); s.bbt.append((bid, ib, len(d))); return bid
    def data(s, d):
        c = [d[i:i + 8176] for i in range(0, len(d), 8176)] or [b'']
        if len(c) == 1: return s.block(c[0])
        b = [s.block(x) for x in c]; top = [s.block(struct.pack('<BBHI', 1, 1, len(b[i:i + 1000]), sum(map(len, c[i:i + 1000]))) + b''.join(struct.pack('<' + s.q, x) for x in b[i:i + 1000]), True) for i in range(0, len(b), 1000)]
        return top[0] if len(top) == 1 else s.block(struct.pack('<BBHI', 1, 2, len(top), len(d)) + b''.join(struct.pack('<' + s.q, x) for x in top), True)
    def pc(s, props, subs=()):
        if s.ansi: props = [(t, 0x1e if y == 0x1f else y, v) for t, y, v in props] + [(0x3ffd, 3, 1255)]
        subs = list(subs); items = [b'', b'']; recs = b''; k = 0
        for tag, ty, v in sorted(props):
            if ty in (3, 0xb): h = v
            else:
                v = v.encode('utf-16-le') if ty == 0x1f else v.encode('cp1255') if ty == 0x1e else struct.pack('<Q', v) if ty == 0x40 else v
                if len(v) > 1500: k += 1; h = 0x8000 + k * 32 + 0x1f; subs.append((h, s.data(v), 0))
                elif not v: h = 0
                else: items.append(v); h = len(items) << 5
            recs += struct.pack('<HHI', tag, ty, h)
        items[0] = struct.pack('<BBBBI', 0xb5, 2, 6, 0, 2 << 5); items[1] = recs
        b = bytearray(12); off = []
        for i in items: off.append(len(b)); b += i
        off.append(len(b)); b += bytes(len(b) % 2); pm = len(b)
        b[:12] = struct.pack('<HBBI4s', pm, 0xec, 0xbc, 1 << 5, bytes(4)); b += struct.pack('<HH', len(items), 0) + b''.join(struct.pack('<H', o) for o in off)
        assert len(b) <= 8176
        sb = 0
        if subs: sb = s.block(struct.pack('<BBH', 2, 0, len(subs)) + bytes(0 if s.ansi else 4) + b''.join(struct.pack('<3' + s.q, *x) for x in sorted(subs)), True)
        return s.data(bytes(b)), sb
    def node(s, nid, props, parent, subs=()):
        d, b = s.pc(props, subs); s.nbt.append((nid, d, b, parent)); s.pend.append(s.nbt[-1])
        if len(s.pend) == 15: s.leaf()
    def page(s, body, pt):
        s.f += bytes(-len(s.f) % 512); ib = len(s.f); s.pid += 4; s.f += body + (struct.pack('<BBHII', pt, pt, sig(ib, s.pid), s.pid, crc(body)) if s.ansi else struct.pack('<BBHIQ', pt, pt, sig(ib, s.pid), crc(body), s.pid)); return s.pid, ib
    def leafpage(s, ent, sz, pt, lvl): return s.page(b''.join(ent).ljust(496, b'\0') + struct.pack('<BBBB', len(ent), 496 // sz, sz, lvl) if s.ansi else b''.join(ent).ljust(488, b'\0') + struct.pack('<BBBBI', len(ent), 488 // sz, sz, lvl, 0), pt)
    leaves = None
    def leaf(s):
        s.leaves = s.leaves or []
        if s.pend: s.leaves.append((s.pend[0][0], *s.leafpage([struct.pack('<IIII', n, d, b, p) if s.ansi else struct.pack('<QQQII', n, d, b, p, 0) for n, d, b, p in s.pend], 16 if s.ansi else 32, 0x81, 0))); s.pend = []
    def tree(s, lv, pt):
        l = 0
        while len(lv) > 1:
            l += 1; lv = [(lv[i][0], *s.leafpage([struct.pack('<3' + s.q, *x) for x in lv[i:i + 20]], 12 if s.ansi else 24, pt, l)) for i in range(0, len(lv), 20)]
        return lv[0]
    def finish(s):
        s.leaf(); b = sorted(s.bbt)
        n = s.tree(sorted(s.leaves), 0x81)
        t = s.tree([(b[i][0], *s.leafpage([struct.pack('<IIHH', x, y, z, 2) if s.ansi else struct.pack('<QQHHI', x, y, z, 2, 0) for x, y, z in b[i:i + 20]], 12 if s.ansi else 24, 0x80, 0)) for i in range(0, len(b), 20)], 0x80)
        if s.ansi:
            h = bytearray(512); h[:4] = b'!BDN'; h[8:10] = b'SM'; struct.pack_into('<HHBB', h, 10, 15, 19, 1, 1); struct.pack_into('<I', h, 168, len(s.f))
            struct.pack_into('<IIII', h, 184, n[1], n[2], t[1], t[2]); h[204:460] = b'\xff' * 256; h[460] = 0x80; h[461] = s.crypt; struct.pack_into('<I', h, 4, crc(bytes(h[8:479]))); s.f[:512] = h; return bytes(s.f)
        h = bytearray(564); h[:4] = b'!BDN'; h[8:10] = b'SM'; struct.pack_into('<HHBB', h, 10, 23, 19, 1, 1)
        struct.pack_into('<Q', h, 184, len(s.f)); struct.pack_into('<QQQQ', h, 216, n[1], n[2], t[1], t[2]); h[248] = 2; h[256:512] = b'\xff' * 256; h[512] = 0x80; h[513] = s.crypt
        struct.pack_into('<I', h, 4, crc(bytes(h[8:479]))); struct.pack_into('<I', h, 524, crc(bytes(h[8:524]))); s.f[:564] = h; return bytes(s.f)

def make_pst(n, seed=1, crypt=1, ansi=False):
    r = random.Random(seed); w = PstWriter(crypt, ansi); uid = bytes(range(16)); truth = {}
    w.node(0x21, [(0x3001, 0x1f, 'Test store'), (0x35e0, 0x102, bytes(4) + uid + struct.pack('<I', 0x8022)), (0x0ff9, 0x102, uid)], 0)
    w.node(0x122, [(0x3001, 0x1f, 'root'), (0x3602, 3, 0), (0x360a, 0xb, 1)], 0x122)
    w.node(0x8022, [(0x3001, 0x1f, 'Top'), (0x3602, 3, 0), (0x360a, 0xb, 1)], 0x122)
    fold = [(0x8042, 'תיבת דואר'), (0x8062, 'Sent Items'), (0x8082, 'פרויקטים')]
    for a, b in fold: w.node(a, [(0x3001, 0x1f, b), (0x3602, 3, 1), (0x360a, 0xb, 0)], 0x8022)
    words = 'שלום חוזה פגישה invoice draft patent meeting תודה בברכה update review'.split()
    for i in range(n):
        nid = 0x200004 + i * 32; body = f'mail {i} ' + ' '.join(r.choice(words) for _ in range(r.choice([20, 200, 3000, 12000 if i % 40 == 0 else 60])))
        att = []
        if i % 5 == 0: att = [(f'קובץ_{i}.bin', r.randbytes(r.choice([900, 30000, 120000])))]
        if i % 700 == 699: att = [(f'big_{i}.bin', r.randbytes(9_000_000))]
        subs = []
        for k, (nm, d) in enumerate(att): subs.append((0x8005 + k * 32, *w.pc([(0x3704, 0x1f, nm), (0x3707, 0x1f, nm), (0x3701, 0x102, d), (0x3705, 3, 1), (0x0e20, 3, len(d))])))
        f = fold[i % 3]; subj = f'נושא {i} test'
        w.node(nid, [(0x1a, 0x1f, 'IPM.Note'), (0x37, 0x1f, subj), (0x0c1a, 0x1f, f'Sender {i}'), (0x0e04, 0x1f, 'Dana Test'), (0x0e06, 0x40, 133_000_000_000_000_000 + i * 10**10), (0x0e07, 3, 1), (0x1000, 0x1f, body)], f[0], subs)
        truth[subj] = (body, att, f[1])
    return w.finish(), truth

RTF = bytes.fromhex('2d0000002b0000004c5a4675f1c5c7a703000a007263706731323542320af32068656c090020627705b06c647d0a800fa0')   # [MS-OXRTFCP] example
def make_odd_pst():
    """attached mail, RTF-only body, sender address, multi-level data tree"""
    w = PstWriter(); truth = {}; w.node(0x8022, [(0x3001, 0x1f, 'Top')], 0x122)
    base = lambda t, b: [(0x1a, 0x1f, 'IPM.Note'), (0x37, 0x1f, t), (0x0c1a, 0x1f, 'Dana'), (0x5d01, 0x1f, 'dana@example.com'), (0x0e06, 0x40, 133_000_000_000_000_000), (0x1000, 0x1f, b)]
    w.node(0x200004, base('pad', 'x'), 0x8022, [(0x8005, *w.pc([(0x3707, 0x1f, 'pad'), (0x3701, 0x102, bytes(1 << 20))]))])
    for i in range(20):
        inner = w.pc(base(f'inner {i}', f'inside {i} ' * 900)); att = w.pc([(0x3705, 3, 5), (0x3701, 0xd, struct.pack('<II', 0x8024, 1))], [(0x8024, *inner)])
        w.node(0x300004 + i * 32, base(f'outer {i}', 'see attached'), 0x8022, [(0x8005, *att)])
        w.node(0x400004 + i * 32, [p for p in base(f'rtf {i}', '') if p[0] != 0x1000] + [(0x1009, 0x102, RTF)], 0x8022)
    big = random.Random(9).randbytes(17_000_000)
    w.node(0x500004, base('huge', 'x'), 0x8022, [(0x8005, *w.pc([(0x3707, 0x1f, 'huge.bin'), (0x3701, 0x102, big)]))])
    w.node(0x600004, base('tail', 'x'), 0x8022, [(0x8005, *w.pc([(0x3707, 0x1f, 'pad'), (0x3701, 0x102, bytes(2 << 20))]))])
    return w.finish(), big
