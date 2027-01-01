#!/usr/bin/env python3
"""Beekeeper: partial recovery of data that Wasp ransomware left unencrypted. By HackersEye DFIR.
Beekeeper does not decrypt files. It reads the source only and writes to a separate folder.
Work on copies and keep the original encrypted files.

  inspect FILE...                 show the end record and how much is untouched
  salvage FILE... --out DIR       cut out the untouched part and recover PST, ZIP/Office, SQLite, PDF, images
"""
import argparse, base64, hashlib, json, mmap, os, re, sqlite3, struct, sys, zipfile, zlib
from email.message import EmailMessage
from datetime import datetime, timedelta, timezone
import numpy as np
from .pst_table import DECODE
from .wasp_extra import DISK, TEXT, do_disk, do_tar, do_text, inflate_tail, xml_text

FOOT, MIB, LIMIT = 592, 1 << 20, 5 << 20
MAXOBJ = 1 << 30            # largest single recovered object, guards against hostile input

# ---------- container ----------
def looks_random(b):
    """Even byte distribution (chi-square). Encrypted data always passes, well-packed data sometimes does."""
    if len(b) < 4096: return True
    e = len(b) / 256; return float(((np.bincount(np.frombuffer(b, np.uint8), minlength=256) - e) ** 2 / e).sum()) < 400

class Wasp:
    def __init__(s, path, no_footer=False):
        s.path, s.fh = path, open(path, 'rb')
        s.phys = os.fstat(s.fh.fileno()).st_size
        s.footer = not no_footer
        if no_footer:                       # stopped run: name and size unchanged, no key anywhere
            s.size, s.chunk, s.mode = s.phys, MIB, int(s.phys > LIMIT)
            s.blocks = -(-s.size // s.chunk)
        else:
            if s.phys < FOOT: raise ValueError('too small for an end record')
            s.fh.seek(-FOOT, 2); f = s.fh.read(FOOT)
            if f[:16] != b'WASP' + bytes(12) or f[0x248:] != b'WASP' + bytes(4): raise ValueError('no Wasp end record')
            ver, s.mode, s.chunk, s.size, s.blocks, s.enc = struct.unpack_from('<HHIQQQ', f, 0x10)
            if ver != 1 or s.mode not in (0, 1): raise ValueError('unknown version or mode')
            if not 4096 <= s.chunk <= 1 << 26: raise ValueError('bad block size')
            if s.blocks != -(-s.size // s.chunk): raise ValueError('block count does not fit the size')
            if s.enc != (min(2, s.blocks) if s.mode else s.blocks): raise ValueError('encrypted block count does not fit the mode')
            if s.phys != s.size + 16 * s.enc + FOOT: raise ValueError('file length does not fit the end record (cut or changed file)')
        last = (s.blocks - 1) * s.chunk
        s.lo, s.hi = (s.chunk, last) if s.mode == 1 and last > s.chunk else (0, 0)
        s.guess = None
        if no_footer and s.size: s._stopped(last)
    def _stopped(s, last):
        """The run was killed, so any number of leading blocks may be encrypted, and nothing records how many.
        lo..hi: everything after the blocks that look encrypted. Types with their own checksums search the whole file."""
        m = s.map(); k = 0
        def hit(b):
            d = m[b * s.chunk:min(s.size, (b + 1) * s.chunk)]; return looks_random(d[:65536]) or looks_random(d[-65536:])
        while k < s.blocks and hit(k): k += 1
        s.guess = k if k < s.blocks else None                 # None: the whole file looks random, the border cannot be seen
        s.lo = min(s.size, max(1, k if s.guess is not None else 1) * s.chunk)
        s.hi = last if s.mode == 1 and hit(s.blocks - 1) else s.size
        if s.hi <= s.lo: s.lo = s.hi = 0
    def info(s):
        if not s.footer:
            return dict(file=os.path.basename(s.path), mode='stopped run', original_size=s.size, end_record=False,
                        blocks_that_look_encrypted=s.guess if s.guess is not None else 'cannot tell, the whole file looks random', kept_bytes=s.hi - s.lo)
        return dict(file=os.path.basename(s.path), mode='partial' if s.mode else 'full', original_size=s.size,
                    untouched_bytes=s.hi - s.lo, untouched_pct=round(100 * (s.hi - s.lo) / max(1, s.size), 2), end_record=s.footer)
    def map(s): return mmap.mmap(s.fh.fileno(), 0, access=mmap.ACCESS_READ)

# ---------- PST (Unicode and ANSI, 512-byte pages) ----------
def crc(b): return zlib.crc32(b, 0xffffffff) ^ 0xffffffff
def sig(ib, bid): x = (ib ^ bid) & 0xffffffff; return (x >> 16 ^ x) & 0xffff

class Pst:
    """Works without the header and without the tree roots: every block and page carries its own checksum."""
    def __init__(s, m, lo, hi, ansi=False):
        s.m, s.blocks, s.nodes, s.pages, s.ansi = m, {}, {}, 0, ansi
        s.crypt = None; s.inner = set(); s.att = set(); s.tr = 12 if ansi else 16; s.w = 4 if ansi else 8; s.f = 'I' if ansi else 'Q'; s._scan(lo, hi)
    def _scan(s, lo, hi):
        lo = -(-lo // 64) * 64; step = 64 << 20; pages = []
        for a in range(lo, hi - 63, step):
            e = min(hi, a + step); n = (e - a) // 64
            v = np.frombuffer(s.m, dtype='<u4', count=n * 16, offset=a).reshape(n, 16)[:, 13 if s.ansi else 12:]
            cb = v[:, 0] & 0xffff; sg = v[:, 0] >> 16; vb, vc = (v[:, 1], v[:, 2]) if s.ansi else (v[:, 2], v[:, 1])
            end = a + (np.arange(n, dtype=np.int64) + 1) * 64
            ib = end - ((cb.astype(np.int64) + s.tr + 63) // 64) * 64
            x = (ib.astype(np.uint64) & np.uint64(0xffffffff)).astype(np.uint32) ^ vb
            ok = (cb > 0) & (cb <= 8192 - s.tr) & (ib >= lo) & (((x >> 16 ^ x) & 0xffff) == sg)
            for i in np.flatnonzero(ok):
                b, c = int(ib[i]), int(cb[i])
                if crc(s.m[b:b + c]) == int(vc[i]): s.blocks[int(vb[i]) | (0 if s.ansi else int(v[i, 3]) << 32)] = (b, c)
            pt = v[:, 0] & 0xffff
            for i in np.flatnonzero((pt == 0x8181) & (end % 512 == 0)):
                p = int(end[i]) - 512
                if p < lo: continue
                bid = int(vb[i]) | (0 if s.ansi else int(v[i, 3]) << 32)
                d = s.m[p:p + 512 - s.tr]
                if crc(d) == int(vc[i]) and sig(p, bid) == int(sg[i]) and d[499 if s.ansi else 491] == 0: pages.append((bid, d))
            del v, vb, vc
        for bid, d in sorted(pages, key=lambda t: t[0]):      # newest page wins
            s.pages += 1
            for i in range(min(d[496], 31) if s.ansi else min(d[488], 15)):
                nid, bd, bs, par = struct.unpack_from('<IIII' if s.ansi else '<QQQI', d, i * 4 * s.w); s.nodes[nid & 0xffffffff] = (bd, bs, par)
    def raw(s, bid):
        r = s.blocks.get(bid & ~1) or s.blocks.get(bid | 1)
        if not r: raise KeyError('block lost')
        return s.m[r[0]:r[0] + r[1]]
    def leaves(s, bid, depth=0):
        if not bid & 2: return [s.dec(s.raw(bid))]
        d = s.raw(bid)
        if d[0] != 1 or depth > 2: raise ValueError('bad data tree')
        out = []
        want = struct.unpack_from('<I', d, 4)[0]; have = 0
        if want > MAXOBJ: raise ValueError('object too large')
        for i in range(struct.unpack_from('<H', d, 2)[0]):
            x = s.leaves(struct.unpack_from('<' + s.f, d, 8 + s.w * i)[0], depth + 1); have += sum(map(len, x)); out += x
            if have > want: break
        if have != want: raise ValueError('data tree length')
        return out
    def dec(s, d):
        if s.crypt is None:                                    # header is lost, so learn the coding from the data
            p = d.translate(DECODE)
            if len(d) > 12 and p[2] == 0xec and p[3] in (0xbc, 0x7c): s.crypt = 1
            elif len(d) > 12 and d[2] == 0xec and d[3] in (0xbc, 0x7c): s.crypt = 0
            else: return d
        return d.translate(DECODE) if s.crypt else d
    def subs(s, bid, depth=0):
        if not bid: return {}
        d = s.raw(bid); out = {}; o = 4 if s.ansi else 8
        if d[0] != 2 or depth > 1: raise ValueError('bad subnode block')
        for i in range(struct.unpack_from('<H', d, 2)[0]):
            if d[1] == 0:
                n, a, b = struct.unpack_from('<3' + s.f, d, o + 3 * s.w * i); out[n & 0xffffffff] = (a, b)
            elif d[1] != 1: raise ValueError('bad subnode block')
            else: out.update(s.subs(struct.unpack_from('<' + s.f, d, o + 2 * s.w * i + s.w)[0], depth + 1))
        return out
    def props(s, leaves, subs):
        """returns ({tag: (type, value)}, [lost tags])"""
        def heap(h):
            if not h: return b''
            blk = leaves[h >> 16]; pm = struct.unpack_from('<H', blk, 0)[0]; i = (h >> 5) & 0x7ff
            if not 1 <= i <= struct.unpack_from('<H', blk, pm)[0]: raise ValueError('bad heap id')
            a, b = struct.unpack_from('<HH', blk, pm + 4 + 2 * (i - 1)); return blk[a:b]
        h = leaves[0]
        if h[2] != 0xec or h[3] != 0xbc: raise ValueError('not a property heap')
        t = heap(struct.unpack_from('<I', h, 4)[0])
        if t[0] != 0xb5 or t[1] != 2 or t[2] != 6: raise ValueError('bad property tree')
        def rec(hid, lvl):
            if lvl > 4: raise ValueError('property tree too deep')
            d = heap(hid)
            if lvl == 0: return [d[i:i + 8] for i in range(0, len(d) - 7, 8)]
            return [r for i in range(0, len(d) - 5, 6) for r in rec(struct.unpack_from('<I', d, i + 2)[0], lvl - 1)]
        out, lost, narrow = {}, [], {}
        for r in rec(struct.unpack_from('<I', t, 4)[0], t[3]):
            tag, ty, v = struct.unpack('<HHI', r)
            if ty in (2, 3, 4, 0xa, 0xb): out[tag] = (ty, v); continue
            try:
                if v & 0x1f: a, _ = subs[v]; b = b''.join(s.leaves(a)) if a else b''
                else: b = heap(v)
            except (KeyError, ValueError, IndexError, struct.error): lost.append(tag); continue
            if ty == 0x1f: b = b.decode('utf-16-le', 'replace')
            elif ty == 0x1e: narrow[tag] = b
            elif ty in (0x40, 0x14) and len(b) == 8: b = struct.unpack('<Q', b)[0]
            out[tag] = (ty, b)
        cp = out.get(0x3ffd, out.get(0x3fde, (3, 1252)))[1]
        for tag, b in narrow.items(): out[tag] = (0x1e, text(b, cp))
        return out, lost

def text(b, cp):
    for c in ({65001: 'utf-8', 1200: 'utf-16-le', 28598: 'iso8859-8', 38598: 'iso8859-8', 28591: 'latin-1', 20127: 'ascii', 50220: 'iso2022_jp', 51949: 'euc_kr'}.get(cp, f'cp{cp}'), 'utf-8', 'cp1252'):
        try: return b.decode(c)
        except (LookupError, UnicodeDecodeError): pass
    return b.decode('latin-1')

RTF0 = (rb'{\rtf1\ansi\mac\deff0\deftab720{\fonttbl;}{\f0\fnil \froman \fswiss \fmodern \fscript \fdecor MS Sans SerifSymbolArialTimes New RomanCourier'
        rb'{\colortbl\red0\green0\blue0' b'\r\n' rb'\par \pard\plain\f0\fs20\b\i\u\tab\tx')
def rtf(d):
    """[MS-OXRTFCP]"""
    n, raw, mg, c = struct.unpack_from('<IIII', d)
    if mg == 0x414c454d: return d[16:16 + raw]
    if mg != 0x75465a4c or crc(d[16:n + 4]) != c: raise ValueError('bad RTF')
    w = bytearray(RTF0.ljust(4096, b'\0')); p = len(RTF0); o = bytearray(); i = 16
    while i < n + 4:
        fl = d[i]; i += 1
        for k in range(8):
            if fl >> k & 1:
                t = d[i] << 8 | d[i + 1]; i += 2; q = t >> 4
                if q == p: return bytes(o)
                for j in range((t & 15) + 2): x = w[(q + j) & 4095]; o.append(x); w[p] = x; p = p + 1 & 4095
            else:
                if i >= n + 4: return bytes(o)
                x = d[i]; i += 1; o.append(x); w[p] = x; p = p + 1 & 4095
    return bytes(o)

def clean(n): return (re.sub(r'[\x00-\x1f/\\:*?"<>|]+', '_', str(n)).strip(' .') or 'x')[:120]
def hdr(v): return re.sub(r'[\r\n\x00]+', ' ', str(v)).strip()

def pst_folder(p, nid, cache):
    seen, parts = set(), []
    while nid and nid not in seen and nid not in (0x122, 0x21):
        seen.add(nid)
        if nid not in cache:
            try: cache[nid] = str(p.props(p.leaves(p.nodes[nid][0]), {})[0][0x3001][1])
            except Exception: cache[nid] = 'folder_%x' % nid
        parts.append(cache[nid]); nid = p.nodes.get(nid, (0, 0, 0))[2]
    return '/'.join(reversed(parts))

def rtf_safe(b, bad):
    try: return rtf(b)
    except (ValueError, IndexError, struct.error): bad.append('RTF body damaged, kept as stored'); return b

def pst_message(p, leaves, sub, folder, note, depth=0):
    pr, lost = p.props(leaves, sub); g = lambda t, d='': pr[t][1] if t in pr else d
    m = EmailMessage(); subj = g(0x37)
    if subj[:1] == '\x01': subj = subj[2:]
    m['Subject'] = hdr(subj); a = g(0x5d01) or (g(0x0c1f) if '@' in str(g(0x0c1f)) else ''); m['From'] = hdr(g(0x0c1a) or a) + (f' <{hdr(a)}>' if a and a != g(0x0c1a) else ''); m['To'] = hdr(g(0x0e04))
    if g(0x0e03): m['Cc'] = hdr(g(0x0e03))
    t = g(0x0e06, 0) or g(0x39, 0)
    if t: 
        try: m['Date'] = (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=t // 10)).strftime('%a, %d %b %Y %H:%M:%S +0000')
        except OverflowError: pass
    if g(0x1035): m['X-Original-Message-ID'] = hdr(g(0x1035))
    m['X-Salvage-Folder'] = hdr(folder)
    body, html = g(0x1000), g(0x1013, b'')
    m.set_content(body or '')
    if html: m.add_alternative(html.decode('utf-8', 'replace') if isinstance(html, bytes) else html, subtype='html')
    bad = [f'property {x:04x}' for x in lost if x in (0x37, 0x1000, 0x1013, 0x1009, 0x0e04)]
    if 0x1009 in pr and not body and not html: m.add_attachment(rtf_safe(pr[0x1009][1], bad), maintype='application', subtype='rtf', filename='body.rtf')
    n = 0
    for nid, (a, b) in sub.items():
        if nid & 0x1f != 5: continue
        p.att.add(a & ~1)
        try:
            qs = p.subs(b); q, ql = p.props(p.leaves(a), qs); name = q.get(0x3707, q.get(0x3704, (0, 'attachment')))[1]
            if q.get(0x3701, (0,))[0] == 0xd and q.get(0x3705, (0, 0))[1] == 5:
                if depth > 8: raise ValueError
                x, y = qs[struct.unpack_from('<I', q[0x3701][1])[0]]; p.inner.add(x & ~1)
                e, ok, _ = pst_message(p, p.leaves(x), p.subs(y), folder, [], depth + 1); m.add_attachment(e); n += 1
                if not ok: bad.append('attached mail is partial')
                continue
            if 0x3701 not in q or not isinstance(q[0x3701][1], bytes): raise ValueError
            m.add_attachment(q[0x3701][1], maintype='application', subtype='octet-stream', filename=clean(name)); n += 1
        except Exception: bad.append('attachment lost')
    bad += note
    m['X-Salvage-Status'] = 'complete' if not bad else 'partial: ' + '; '.join(bad)
    return m, not bad, n

def do_pst(m, lo, hi, out):
    p = Pst(m, lo, hi)
    if len(p.blocks) < 8:
        q = Pst(m, lo, hi, True)
        if len(q.blocks) > len(p.blocks): p = q
    if not p.nodes and not p.blocks: return None
    for bid, (b, c) in p.blocks.items():                       # settle the coding first
        if p.crypt is None and not bid & 2: p.dec(m[b:b + c])
    r = dict(format='ANSI' if p.ansi else 'Unicode', blocks=len(p.blocks), node_pages=p.pages, nodes=len(p.nodes), messages=0, complete=0, partial=0, without_folder=0, attachments=0, message_nodes_unreadable=0, loose_attachments=0,
             coding={0: 'none', 1: 'permute', None: 'unknown (cyclic is not supported)'}[p.crypt])
    os.makedirs(out); cache, used = {}, set()
    def save(leaves, sub, folder, note, tag):
        e, ok, n = pst_message(p, leaves, sub, folder, note)
        d = os.path.join(out, *[clean(x) for x in folder.split('/') if x] or ['_'])
        os.makedirs(d, exist_ok=True); open(os.path.join(d, tag + '.eml'), 'xb').write(e.as_bytes())
        r['messages'] += 1; r['complete' if ok else 'partial'] += 1; r['attachments'] += n
    for nid, (bd, bs, par) in sorted(p.nodes.items()):
        used.add(bd & ~1)
        if nid & 0x1f != 4: continue
        note = []
        try: sub = p.subs(bs)
        except Exception: sub = {}; note = ['list of parts lost']
        try: save(p.leaves(bd), sub, pst_folder(p, par, cache), note, '%08x' % nid)
        except Exception: r['message_nodes_unreadable'] += 1
    for bid, (b, c) in p.blocks.items():                       # messages whose index page was lost
        if bid & 2 or bid & ~1 in used or bid & ~1 in p.inner: continue
        try:
            pr, _ = p.props([p.dec(m[b:b + c])], {})
            if 0x1a in pr and str(pr[0x1a][1]).startswith('IPM.') and (0x0e06 in pr or 0x39 in pr):
                save([p.dec(m[b:b + c])], {}, '_no_index', ['index entry lost, may be an old or deleted copy'], 'b%x' % bid); r['without_folder'] += 1
        except Exception: pass
    for bid, (b, c) in p.blocks.items():                       # attachments whose mail lost its index entry
        if not bid & 2 or m[b:b + 2] != b'\x02\x00': continue
        try: ent = p.subs(bid)
        except Exception: continue
        for nid, (a, u) in ent.items():
            if nid & 0x1f != 5 or a & ~1 in p.att: continue
            p.att.add(a & ~1)
            try:
                q, _ = p.props(p.leaves(a), p.subs(u)); d = q[0x3701][1]
                if not isinstance(d, bytes) or q[0x3701][0] != 0x102: continue
                os.makedirs(f'{out}/_loose_attachments', exist_ok=True)
                open(f"{out}/_loose_attachments/{a:x}_{clean(q.get(0x3707, q.get(0x3704, (0, 'attachment')))[1])}", 'xb').write(d); r['loose_attachments'] += 1
            except Exception: pass
    return r

# ---------- ZIP / Office ----------
def do_zip(m, lo, hi, out, office=False):
    r = dict(members=0, cut_or_bad=0); z = None; pos = lo; names = set(); first = None; txt = []
    def part(name, data):
        os.makedirs(out + '_partial', exist_ok=True); f = os.path.join(out + '_partial', clean(name.split('/')[-1])); k = 0
        while os.path.exists(f + (f'.{k}' if k else '')): k += 1
        open(f + (f'.{k}' if k else ''), 'xb').write(data); r['partial_members'] = r.get('partial_members', 0) + 1
        if name.endswith('.xml'): txt.append(f'== {name} (partial)\n' + xml_text(data))
    while (i := m.find(b'PK\x03\x04', pos, hi)) >= 0:
        pos = i + 4
        if i + 30 > hi: break
        ver, fl, me, _, _, cr, cs, us, nl, xl = struct.unpack_from('<HHHHHIIIHH', m, i + 4)
        if ver & 0xff > 63 or me not in (0, 8) or fl & 1 or not nl or i + 30 + nl + xl > hi: continue
        nb = m[i + 30:i + 30 + nl]; name = nb.decode('utf-8' if fl & 0x800 else 'cp437', 'replace'); a = i + 30 + nl + xl
        if name.endswith('/'): continue
        if us == 0xffffffff or cs == 0xffffffff:
            x = m[i + 30 + nl:a]; k = 0
            while k + 4 <= len(x):
                t, l = struct.unpack_from('<HH', x, k)
                if t == 1 and l >= 16: us, cs = struct.unpack_from('<QQ', x, k + 4)
                k += 4 + l
        desc = fl & 8
        if me == 0:
            if desc and not cs or a + cs > hi or cs > MAXOBJ:
                r['cut_or_bad'] += 1
                if not desc and hi < a + cs <= hi + 2 * MIB + FOOT and hi - a > 1024 and hi - a <= MAXOBJ: part(name, m[a:hi]); first = first or i; pos = hi
                continue
            data, e = m[a:a + cs], a + cs
        else:
            d = zlib.decompressobj(-15); parts = []; q = a; got = 0
            try:
                while not d.eof and q < hi:
                    c = m[q:min(hi, q + MIB)]; x = d.decompress(c, MAXOBJ - got + 1); parts.append(x); got += len(x); q += len(c)
                    if got > MAXOBJ: raise zlib.error('too large')
            except zlib.error: r['cut_or_bad'] += 1; continue
            if not d.eof:
                r['cut_or_bad'] += 1
                if got > 1024: part(name, b''.join(parts)); first = first or i; pos = hi
                continue
            data, e = b''.join(parts), q - len(d.unused_data)
        if desc:
            if e + 16 > hi: r['cut_or_bad'] += 1; continue
            k = e + 4 if m[e:e + 4] == b'PK\x07\x08' else e; cr = struct.unpack_from('<I', m, k)[0]
        if zlib.crc32(data) != cr: r['cut_or_bad'] += 1; continue
        pos = e; first = first or i
        z = z or zipfile.ZipFile(out + '.zip', 'x', zipfile.ZIP_DEFLATED)
        n = '/'.join(clean(x) for x in name.split('/') if x not in ('', '.', '..')) or 'x'; k = 1; u = n
        while u in names: u = f'{n}.{k}'; k += 1
        names.add(u); z.writestr(u, data); r['members'] += 1
        if re.search(r'(word/(document|footnotes|header\d*|comments)|ppt/(slides|notesSlides)/[^/]+|xl/(worksheets/[^/]+|sharedStrings))\.xml$', name): txt.append(f'== {name}\n' + xml_text(data))
    if z: z.close()
    if lo and (first or hi) - lo > 4096:                       # the member that began in the lost part
        f = out + '_first_member_tail.bin'
        if (x := inflate_tail(m, lo, first or hi, f, 1 << 40)[0]):
            r['first_member_tail'] = x
            with open(f, 'rb') as h: t = h.read(64 * MIB)
            if office: txt.insert(0, '== first member, beginning lost, "?" marks unknown bytes\n' + re.sub(r'\s*\n\s*', '\n', xml_text(re.sub(rb'\?{4,}', b'\n', t), True)))
        elif os.path.exists(f): os.unlink(f)
    if txt: open(out + '_text.txt', 'x', encoding='utf-8').write('\n\n'.join(txt)); r['text_parts'] = len(txt)
    return r if r['members'] or r.get('partial_members') or 'first_member_tail' in r else None

def do_gz(m, lo, hi, out):
    x, dirty = inflate_tail(m, lo, hi, out + '.bin', 1 << 40)
    if not x: return None
    with open(out + '.bin', 'rb') as f:
        if x['bytes'] and (t := do_tar(mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ), 0, x['bytes'], out + '_files', clean, dirty)): x['tar'] = t
    return x

# ---------- SQLite ----------
def varint(d, i):
    v = 0
    for k in range(8):
        v = v << 7 | d[i] & 127; i += 1
        if d[i - 1] < 128: return v, i
    return v << 8 | d[i], i + 1
def do_sqlite(m, lo, hi, out, size):
    def page(o, ps, strict=False):
        d = m[o:o + ps]; n, cs = struct.unpack_from('>HH', d, 3); rows = []; top = 0
        if d[0] != 13 or not n or 8 + 2 * n > (cs or 65536) or d[7] > 60: return None
        for c in struct.unpack_from('>%dH' % n, d, 8):
            try:
                if c < (cs or 65536): return None
                pl, i = varint(d, c); rid, i = varint(d, i); u = ps; mx = u - 35; mn = (u - 12) * 32 // 255 - 23
                if pl <= mx: b = d[i:i + pl]; top = max(top, i + pl)
                else:
                    k = mn + (pl - mn) % (u - 4); k = k if k <= mx else mn; b = d[i:i + k]; top = max(top, i + k + 4); nx = struct.unpack_from('>I', d, i + k)[0]
                    while len(b) < pl:
                        q = (nx - 1) * ps
                        if nx < 1 or q < lo or q + ps > hi: return rows, 1
                        nx = struct.unpack_from('>I', m, q)[0]; b += m[q + 4:q + 4 + min(u - 4, pl - len(b))]
                if len(b) != pl: return None
                hl, j = varint(b, 0); ty = []
                while j < hl: t, j = varint(b, j); ty.append(t)
                if j != hl: return None
                vals = []; j = hl
                for t in ty:
                    if t in (10, 11): return None
                    l = [0, 1, 2, 3, 4, 6, 8, 8, 0, 0][t] if t < 10 else (t - 12) // 2; x = b[j:j + l]; j += l
                    vals.append(None if t == 0 else int.from_bytes(x, 'big', signed=True) if t < 7 else struct.unpack('>d', x)[0] if t == 7 else t - 8 if t < 10
                                else x.decode('utf-8') if t & 1 else {'b64': base64.b64encode(x).decode()})
                if j != pl: return None
                rows.append((rid, vals))
            except (IndexError, struct.error, UnicodeDecodeError): return None
        if strict and top != ps: return None      # cells are packed against the end of a real page
        return rows, 0
    best = 0, 0, 0
    for ps in (512, 1024, 2048, 4096, 8192, 16384, 32768):
        if size % ps: continue
        tot = (hi - lo) // ps; st = max(1, tot // 400); hit = sum(page(o, ps, True) is not None for o in range(-(-lo // ps) * ps, hi - ps + 1, ps * st))
        best = max(best, (hit * st * ps, hit, ps))
    if best[1] < 5: return None
    ps = best[2]; r = dict(page_size=ps, pages=0, rows=0); up = {}
    for o in range(-(-lo // ps) * ps, hi - ps + 1, ps):        # inner pages say which leaves belong to one table
        if m[o] == 5 and m[o + 7] <= 60:
            d = m[o:o + ps]; n = struct.unpack_from('>H', d, 3)[0]
            if 0 < n and 12 + 2 * n <= ps:
                for k in [struct.unpack_from('>I', d, 8)[0]] + [struct.unpack_from('>I', d, c)[0] for c in struct.unpack_from('>%dH' % n, d, 12) if c + 4 <= ps]: up[k] = o // ps + 1
    db = sqlite3.connect(out + '.recovered.db'); db.execute('pragma journal_mode=off'); db.execute('pragma synchronous=off'); made = {}
    def root(p):
        k = 0
        while p in up and k < 20: p = up[p]; k += 1
        return p if k else None
    def store(p, rows):
        q = root(p)
        for w in {len(v) for _, v in rows}:
            if not 0 < w < 1990: continue
            t = f'table_{q}_{w}cols' if q else f'unassigned_{w}cols'
            if t not in made: db.execute(f'create table "{t}"(_page, _rowid, ' + ','.join(f'c{i + 1}' for i in range(w)) + ')'); made[t] = 0
            z = [(p, i, *(base64.b64decode(x['b64']) if isinstance(x, dict) else x for x in v)) for i, v in rows if len(v) == w]
            if w < 900: db.executemany(f'insert into "{t}" values({",".join("?" * (w + 2))})', z); made[t] += len(z)
    with open(out + '.rows.jsonl', 'x') as f:
        for o in range(-(-lo // ps) * ps, hi - ps + 1, ps):
            if m[o] == 13 and (g := page(o, ps)):
                r['pages'] += 1; store(o // ps + 1, g[0])
                for rid, v in g[0]: r['rows'] += 1; f.write(json.dumps(dict(page=o // ps + 1, rowid=rid, values=v), ensure_ascii=False) + '\n')
    db.commit(); db.close(); r['tables'] = made
    return r

# ---------- PDF ----------
OBJ = re.compile(rb'(?<![0-9])(\d{1,8}) (\d{1,5}) obj\b')
def do_pdf(m, lo, hi, out):
    """collects whole objects, lifts packed ones, and writes a new file with a fresh page tree"""
    objs, pages, cut = {}, [], 0; pos = lo
    while (g := OBJ.search(m, pos, hi)):
        n, a = int(g[1]), g.end(); pos = a; e = m.find(b'endobj', a, hi); st = re.compile(rb'stream\r?\n').search(m, a, min(hi, a + 65536) if e < 0 else e)
        if e < 0 and not st: cut += 1; continue
        if st:
            h = m[a:st.start()]; l = re.search(rb'/Length\s+(\d+)(?!\s+\d+\s+R)', h); q = st.end() + int(l[1]) if l else -1
            if not (l and q < hi and re.match(rb'\s*endstream', m[q:q + 32])): q = m.find(b'endstream', st.end(), hi)
            if q < 0: cut += 1; continue
            e = m.find(b'endobj', q, hi)
            if e < 0: cut += 1; continue
            if b'/ObjStm' in h:
                try:
                    d = zlib.decompressobj().decompress(m[st.end():q], MAXOBJ) if b'FlateDecode' in h else m[st.end():q]
                    k, f = (int(re.search(rb'/%s\s+(\d+)' % x, h)[1]) for x in (b'N', b'First')); t = [int(x) for x in d[:f].split()[:2 * k]]
                    for i in range(0, len(t), 2): objs[t[i]] = d[f + t[i + 1]:f + t[i + 3] if i + 3 < len(t) else len(d)].strip()
                except (zlib.error, ValueError, TypeError, IndexError): cut += 1
                pos = e; continue
            if b'/XRef' in h: pos = e; continue
        objs[n] = m[a:e].strip(); pos = e
    top = max(objs, default=0) + 1; have = set(objs)
    for n, b in objs.items():
        if re.search(rb'/Type\s*/Page(?![a-zA-Z])', b[:20000]): pages.append(n)
    img = loose = unread = 0; big = b'\n'.join(b for n, b in objs.items() if b'stream' not in b[:2000]); held = {int(x) for x in re.findall(rb'(\d+)\s+\d+\s+R', big)}; new = {}
    for n, b in list(objs.items()):                            # drawing instructions that no surviving page points to
        i = b[:4000].find(b'stream')
        if i < 0 or n in held or re.search(rb'/(Type|Subtype|Length1|N|Width|FunctionType|ShadingType)\b', b[:i]): continue
        j = i + 6 + (2 if b[i + 6:i + 8] == b'\r\n' else 1)
        try: c = zlib.decompressobj().decompress(b[j:], 64 * MIB) if b'FlateDecode' in b[:i] else b[j:]
        except zlib.error: continue
        fonts = set(re.findall(rb'/([^\s/<>\[\]()]+)\s+-?[\d.]+\s+Tf', c))
        if not fonts or b'BT' not in c: continue
        t = b''.join(re.findall(rb'\(((?:\\.|[^\\()])*)\)', c)); hx = b''.join(re.findall(rb'<([0-9A-Fa-f\s]+)>\s*(?:Tj|\])|<([0-9A-Fa-f]+)>(?=[^>]*\]\s*TJ)', c) and [x for y in re.findall(rb'<([0-9A-Fa-f\s]+)>\s*(?:Tj|\])|<([0-9A-Fa-f]+)>(?=[^>]*\]\s*TJ)', c) for x in y])
        try: t += bytes.fromhex(re.sub(rb'\s', b'', hx).decode())
        except ValueError: pass
        if len(t) < 3 or sum(32 <= x < 127 for x in t) < .9 * len(t): unread += 1; continue      # letters are coded by a font table that is lost: do not guess
        new[top] = b'<</Type/Page/Parent 0 0 R/MediaBox[0 0 595 842]/Resources<</Font<<' + b''.join(b'/%s<</Type/Font/Subtype/Type1/BaseFont/Helvetica/Encoding/WinAnsiEncoding>>' % x for x in sorted(fonts)) + b'>>>>/Contents %d 0 R>>' % n
        pages.append(top); top += 1; loose += 1
    objs.update(new); textpages = len(pages)
    if len(pages) == loose:                                              # the page list is lost: show each picture on its own page
        for n, b in list(objs.items()):
            h = b[:2000].split(b'stream')[0]
            if re.search(rb'/Subtype\s*/Image', h) and (z := [re.search(rb'/%s\s+(\d+)' % k, h) for k in (b'Width', b'Height')]) and all(z):
                a, c = (int(v[1]) for v in z); d = b'q %d 0 0 %d 0 0 cm /I Do Q' % (a, c)
                objs[top] = b'<</Length %d>>stream\n' % len(d) + d + b'\nendstream'
                objs[top + 1] = b'<</Type/Page/Parent 0 0 R/MediaBox[0 0 %d %d]/Resources<</XObject<</I %d 0 R>>>>/Contents %d 0 R>>' % (a, c, n, top); pages.append(top + 1); top += 2; img += 1
        have = set(objs)
    if not pages: return None
    miss = 0; pageset = set(pages)
    with open(out + '.pdf', 'xb') as f:
        f.write(b'%PDF-1.7\n'); x = {}
        for n, b in objs.items():
            if n in pageset:
                b = re.sub(rb'/Parent\s+\d+\s+\d+\s+R', b'/Parent %d 0 R' % top, b)
                miss += any(int(v) not in have and int(v) != top for v in re.findall(rb'(\d+)\s+\d+\s+R', re.sub(rb'/(StructParents|Annots|B)\b[^/]*', b'', b)))
            x[n] = f.tell(); f.write(b'%d 0 obj\n' % n + b + b'\nendobj\n')
        x[top] = f.tell(); f.write(b'%d 0 obj\n<</Type/Pages/MediaBox[0 0 595 842]/Count %d/Kids[' % (top, len(pages)) + b' '.join(b'%d 0 R' % n for n in pages) + b']>>\nendobj\n')
        x[top + 1] = f.tell(); f.write(b'%d 0 obj\n<</Type/Catalog/Pages %d 0 R>>\nendobj\n' % (top + 1, top)); s = f.tell(); f.write(b'xref\n0 1\n0000000000 65535 f \n')
        for n in sorted(x): f.write(b'%d 1\n%010d 00000 n \n' % (n, x[n]))
        f.write(b'trailer\n<</Size %d/Root %d 0 R>>\nstartxref\n%d\n%%%%EOF\n' % (top + 2, top + 1, s))
    return dict(pages=len(pages) - img - loose, loose_text_pages=loose, loose_text_not_readable=unread, picture_pages=img, pages_missing_a_part=miss, objects=len(objs), cut_or_bad=cut)

# ---------- images ----------
def do_img(m, lo, hi, out):
    n = 0; pos = lo
    while (i := m.find(b'\x89PNG\r\n\x1a\n', pos, hi)) >= 0:
        k = i + 8; ok = False; pos = k
        while k + 12 <= hi:
            l = struct.unpack_from('>I', m, k)[0]
            if k + 12 + l > hi or zlib.crc32(m[k + 4:k + 8 + l]) != struct.unpack_from('>I', m, k + 8 + l)[0]: break
            t = m[k + 4:k + 8]; k += 12 + l
            if t == b'IEND': ok = True; break
        if ok: os.makedirs(out, exist_ok=True); open(f'{out}/{i:012x}.png', 'xb').write(m[i:k]); n += 1; pos = k
    pos = lo
    while (i := m.find(b'\xff\xd8\xff', pos, hi)) >= 0:
        pos = i + 3; k = i + 2; ok = False
        while k + 4 <= hi and m[k] == 0xff and 0xc0 <= m[k + 1] <= 0xfe:
            t = m[k + 1]; k += 2 + struct.unpack_from('>H', m, k + 2)[0]
            if t == 0xda:
                while (k := m.find(b'\xff', k, hi)) >= 0 and k + 1 < hi and (m[k + 1] == 0 or 0xd0 <= m[k + 1] <= 0xd7): k += 2
                if k < 0: break
                if m[k + 1] == 0xd9: k += 2; ok = True; break
        if ok and k - i > 1024: os.makedirs(out, exist_ok=True); open(f'{out}/{i:012x}.jpg', 'xb').write(m[i:k]); n += 1; pos = k
    return dict(images=n) if n else None

def salvage(w, out, keep_raw=True):
    base = clean(re.sub(r'\.wasp$', '', os.path.basename(w.path))); os.makedirs(out, exist_ok=True); dst = os.path.join(out, base)
    if os.path.exists(dst): raise ValueError('output already exists: ' + dst)
    rep = w.info()
    if w.hi <= w.lo: rep['result'] = 'nothing to recover without the key'; return rep
    os.makedirs(dst); m = w.map(); st = os.stat(w.path)
    if keep_raw:                                               # same offsets as the original, lost parts are zero
        with open(f'{dst}/untouched.bin', 'xb') as o:
            for p in range(w.lo, w.hi, 8 * MIB): o.seek(p); o.write(m[p:min(w.hi, p + 8 * MIB)])
            o.truncate(w.size)
    ext = os.path.splitext(base)[1].lower(); r = {}; a, b = (w.lo, w.hi) if w.footer else (0, w.size)   # a, b: for types that carry checksums
    jobs = dict(pst=lambda: do_pst(m, a, b, f'{dst}/mail'), sqlite=lambda: do_sqlite(m, w.lo, w.hi, f'{dst}/table', w.size),
                zip=lambda: do_zip(m, a, b, f'{dst}/members'), images=lambda: do_img(m, w.lo, w.hi, f'{dst}/images'))
    raw = f'{dst}/untouched.bin' if keep_raw else None
    if ext == '.pst': jobs = dict(pst=jobs['pst'])
    elif w.footer and w.mode == 1 and (ext in DISK or not ext or re.fullmatch(r'\.\d+', ext)) and (d := do_disk(m, w.lo, w.hi, w.size, raw)):
        jobs = dict(disk=lambda: d)
        if raw: os.rename(raw, f'{dst}/' + ('disk.vhdx' if d['format'] == 'VHDX' else 'disk.img'))
    elif ext in ('.gz', '.tgz'): jobs = dict(gzip=lambda: do_gz(m, w.lo, w.hi, f'{dst}/content'))
    elif ext == '.tar': jobs = dict(tar=lambda: do_tar(m, w.lo, w.hi, f'{dst}/files', clean))
    elif ext in TEXT: jobs = dict(text=lambda: do_text(m, w.lo, w.hi, f'{dst}/text{ext}', ext))
    elif ext == '.pdf': jobs = dict(pdf=lambda: do_pdf(m, w.lo, w.hi, f'{dst}/pages'), images=jobs['images'])
    elif ext in ('.zip', '.docx', '.xlsx', '.pptx', '.docm', '.xlsm', '.pptm', '.odt', '.ods', '.odp', '.jar'): jobs = dict(zip=lambda: do_zip(m, a, b, f'{dst}/members', ext not in ('.zip', '.jar')))
    for k, f in jobs.items():
        try: x = f()
        except Exception as e: x = dict(error=repr(e))
        if x: r[k] = x
    if not r and len(jobs) > 1 and (x := do_text(m, w.lo, w.hi, f'{dst}/text{ext or ".txt"}', ext)): r['text'] = x
    now = os.stat(w.path); rep['source_unchanged'] = (st.st_size, st.st_mtime_ns) == (now.st_size, now.st_mtime_ns)
    rep['recovered'] = r or 'untouched part cut out, no known file type inside'
    json.dump(rep, open(f'{dst}/report.json', 'x'), indent=1, ensure_ascii=False); return rep

def main():
    a = argparse.ArgumentParser(prog="beekeeper", description=__doc__, epilog="https://hackerseye.com/", formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument('cmd', choices=['inspect', 'salvage']); a.add_argument('files', nargs='+'); a.add_argument('--out', help='output folder for recovered data (required for salvage)')
    a.add_argument('--no-footer', action='store_true', help='file from an interrupted run, with no Wasp end record'); a.add_argument('--no-raw', action='store_true', help='do not write untouched.bin or rebuilt disk images')
    o = a.parse_args(); bad = 0
    if o.cmd != 'inspect':
        if not o.out: a.error('--out is required')
        if any(os.path.realpath(o.out) == os.path.realpath(os.path.dirname(f) or '.') for f in o.files): a.error('--out must not be the source folder')
    for f in o.files:
        try:
            w = Wasp(f, o.no_footer)
            if o.cmd == 'inspect': r = w.info()
            else: r = salvage(w, o.out, not o.no_raw)
        except (ValueError, OSError) as e: r = dict(file=f, error=str(e)); bad = 1
        print(json.dumps(r, ensure_ascii=False))
    sys.exit(bad)
if __name__ == '__main__': main()
