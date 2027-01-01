#!/usr/bin/env python3
"""appdiff: read-only comparison of two builds of a macOS app.

  appdiff.py diff OLD.app NEW.app [--out DIR] [--no-dns]
  appdiff.py survey A.app B.app ... [--out DIR]
  appdiff.py evidence REPORT.json --profile DIR [--logs DIR]

It reads files. It never launches, signs, or writes to an app. Anything under an
Applications folder is cloned first and the clone is read. Nothing here captures traffic.
Python 3.9+, standard library only.
"""
import argparse, collections, concurrent.futures as cf, hashlib, json, math, mmap, os
import plistlib, re, shutil, sqlite3, struct, subprocess, sys, tempfile, time, traceback, urllib.parse

# ---------------------------------------------------------------- redaction
# Every byte of output goes through redact(): see emit() and dump().
_ID = r'(?:session|sess|acct|account|org|organization|user|usr|conv|conversation|chat|cse|msg|proj|req|agent|art|local|device)'
_RED = [(re.compile(a), b) for a, b in [
    (r'[A-Za-z0-9._%+-]+(?:@|%40)(?!\dx\.)[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+', '[email]'),
    (r'(?i)(?<![0-9a-f])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![0-9a-f])', '[uuid]'),
    (r'\beyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+)*', '[key]'),
    (r'\bsk-[a-z]{2,6}-[-_A-Za-z0-9]+', '[key]'),
    (r'\b(?:sk|pk|ghp|gho|xox[abp]|AKIA|AIza)[-_A-Za-z0-9]{16,}', '[key]'),
    (r'(?i)(\b' + _ID + r'[_-]?(?:id|key|token|uuid)\b["\']?\s*(?:[:=]|%3D)\s*["\']?)[^\s"\'&,;}\])]{4,}', r'\1[id]'),
    (r'\b' + _ID + r'[_-](?:(?=[A-Za-z]*\d)[A-Za-z0-9]{10,}|[A-Za-z0-9]{14,})\b', '[id]'),
    (r'\b[0-7][0-9A-HJKMNP-TV-Z]{25}\b', '[id]'),
    (r'(?i)((?:/|%2F)(?:Users|home)(?:/|%2F))(?!\[)(?:(?!%2F)[^/\s"\'&?])+', r'\1[user]'),
    (r'/var/folders/[^\s"\']+', '/var/folders/[tmp]'),
    (r'(?i)(\b(?:title|chat_?name|conversation_?name)["\']?\s*[:=]\s*)(?!\[title\])(?:"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|[^\s"\'&,;}][^&,;}\n]*)', r'\1[title]'),
    (r'(?i)\b(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{32,}\b', '[hex]'),
]]
_ME = os.path.basename(os.path.expanduser('~'))
if len(_ME) >= 4: _RED.append((re.compile(re.escape(_ME), re.I), '[user]'))
def redact(s):
    for rx, to in _RED: s = rx.sub(to, s)
    return s
def redact_obj(o):
    if isinstance(o, str): return redact(o)
    if isinstance(o, dict): return {redact(str(k)): redact_obj(v) for k, v in o.items()}
    if isinstance(o, (list, tuple, set)): return [redact_obj(v) for v in o]
    return o
def emit(s='', file=None): print(redact(s), file=file or sys.stdout)
def dump(path, obj):
    """Text is redacted whole. JSON is redacted value by value, so it always stays valid."""
    with open(path, 'w') as f: f.write(redact(obj) if isinstance(obj, str) else json.dumps(redact_obj(obj), indent=1))
def crash(t, v, tb): emit(''.join(traceback.format_exception(t, v, tb)), sys.stderr)
class Parser(argparse.ArgumentParser):
    def _print_message(self, message, file=None): emit(message.rstrip('\n'), file or sys.stderr)

# ---------------------------------------------------------------- file inventory
MAGIC = [(b'\x89PNG', 'png'), (b'\xff\xd8\xff', 'jpeg'), (b'GIF8', 'gif'), (b'RIFF', 'riff'), (b'wOF2', 'woff2'),
         (b'wOFF', 'woff'), (b'PK\x03\x04', 'zip'), (b'\x1f\x8b', 'gzip'), (b'BZh', 'bzip2'), (b'\xfd7zXZ', 'xz'),
         (b'\x28\xb5\x2f\xfd', 'zstd'), (b'ID3', 'mp3'), (b'\xff\xfb', 'mp3'), (b'OggS', 'ogg'), (b'%PDF', 'pdf'),
         (b'\0asm', 'wasm'), (b'\xca\xfe\xba\xbe', 'macho'), (b'\xcf\xfa\xed\xfe', 'macho'), (b'BOMStore', 'car'),
         (b'icns', 'icns'), (b'bplist', 'bplist'), (b'\x7fELF', 'elf'), (b'SQLite', 'sqlite')]
COMPRESSED = {'png', 'jpeg', 'gif', 'riff', 'woff2', 'woff', 'zip', 'gzip', 'bzip2', 'xz', 'zstd', 'mp3', 'ogg', 'pdf', 'car', 'icns', 'mp4'}
def magic(b):
    if b[4:8] == b'ftyp': return 'mp4'
    return next((n for m, n in MAGIC if b.startswith(m)), '')

def randomness(b):
    """(entropy bits/byte, looks_random). Random bytes have a flat histogram: both the
    small-sample-corrected entropy and the chi-square statistic must agree."""
    n = len(b)
    if n < 1024: return 0.0, False
    c = collections.Counter(b)
    h = -sum(v / n * math.log2(v / n) for v in c.values())
    chi = sum((c.get(i, 0) - n / 256) ** 2 for i in range(256)) / (n / 256)
    return round(h, 3), h > 8 - 255 / (2 * n * math.log(2)) - 0.03 and chi < 400

def sample(buf, lo, size):
    """Whole file up to 256 KB, else four 64 KB windows; skips a 64-byte header."""
    if size <= 262144: return bytes(buf[lo + min(64, size // 8):lo + size])
    step = (size - 65536) // 4
    return b''.join(bytes(buf[lo + 64 + i * step:lo + 64 + i * step + 65536]) for i in range(4))

def asar_members(path):
    with open(path, 'rb') as f:
        head = f.read(16)
        if len(head) < 16: return
        _, hsize, _, jsize = struct.unpack('<4I', head)
        tree = json.loads(f.read(jsize))
    base = 8 + hsize
    def walk(node, pre):
        for k, v in node.get('files', {}).items():
            p = pre + '/' + k
            if 'files' in v: yield from walk(v, p)
            elif 'link' not in v and not v.get('unpacked'): yield p, base + int(v['offset']), int(v['size'])
    yield from walk(tree, '')

# Bundlers put a fresh 8-character hash in file names on each build: 'name-DrlX3uQX.js',
# 'index.chunk-nrabrcbm.js'. A plain word ('app-settings.js') must not be taken for one, so a
# hash needs a digit, a capital after a small letter, or two capitals among small letters; all-lowercase counts only after 'chunk-'.
_HASHED = re.compile(r'(?:(?<=[-._])(?=[A-Za-z_-]*\d|[A-Za-z0-9_-]*[a-z0-9][A-Z]|(?=[A-Z_-]*[a-z])[A-Za-z_-]*[A-Z][A-Za-z_-]*[A-Z])|(?<=chunk-))[A-Za-z0-9_-]{8}(?=\.[a-z0-9.]+$)')
_HEXNAME = re.compile(r'(?<![A-Za-z0-9])(?=[a-f]*\d)c?[0-9a-f]{8,}(?![A-Za-z0-9])')
def stable(p):
    d, _, n = p.rpartition('/')
    return d + '/' + _HEXNAME.sub('#', _HASHED.sub('#', n))

# ---------------------------------------------------------------- content scan
HOST = re.compile(rb'://([A-Za-z0-9*][A-Za-z0-9*._-]{2,252})')
GOODHOST = re.compile(r'^(?:(?:\*\.)?(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9])?\.)+[a-z]{2,18}|(?:\d{1,3}\.){3}\d{1,3})$')
_GONE = rb'(?:removed|retired|discontinued|turned off|shut down)'
# One pattern per fixed opening: each runs at memchr speed, one big alternation is ~100x slower.
DEPR = [re.compile(x) for x in (
    rb'eprecat(?:ed|ion|ing)', rb'unset(?:ting|ted) ', rb'unset (?:on|date)\b', rb'be sunset\b', rb'been sunset\b', rb'being sunset\b', rb'is sunset\b', rb'was sunset\b',
    rb'nd of life', rb'nd-of-life', rb'nd of-life', rb'nd-of life', rb'no longer (?:supported|available|maintained|work)',
    rb'will be ' + _GONE, rb'been ' + _GONE, rb'is being ' + _GONE, rb'etires (?:on|in)\b', rb'etired (?:on|in)\b', rb'etiring (?:on|in)\b')]
TEXTLIKE = re.compile(r'\.(md|txt|map|d\.ts|csv)$|/(LICENSES?|NOTICES?|README|CHANGELOG)[^/]*$')
def origin(p):
    if TEXTLIKE.search(p): return 'docs'
    if '/node_modules/' in p or 'Electron Framework' in p: return 'library'
    return 'app'

def snippet(buf, s, e, lo, hi):
    """The sentence around a hit, cut at quotes, control bytes or non-text."""
    a, b = max(lo, s - 160), min(hi, e + 200)
    w = bytes(buf[a:b]).decode('latin1')
    l, r = s - a, e - a
    stop = '"`\n\r\t\0<>{}'
    while l > 0 and w[l - 1] not in stop and 31 < ord(w[l - 1]) < 256: l -= 1
    while r < len(w) and w[r] not in stop and 31 < ord(w[r]): r += 1
    # keep only the sentence with the hit, so a shifted window is not a new message
    l += max([m.end() for m in re.finditer(r'(?:[.!?]|\\n)\s*(?=[A-Z\\-])', w[l:s - a])], default=0)
    m = re.search(r'[.!?](?=\s|\\|$)', w[e - a:r])
    if m: r = e - a + m.end()
    # clipped by the window, not by the text: drop the partial word
    if l == 0 and a > lo and ' ' in w[:s - a]: l = w.find(' ') + 1
    if r == len(w) and b < hi and ' ' in w[e - a:]: r = w.rfind(' ')
    return ' '.join(w[l:r].split())

def scan_unit(args):
    """Scan [lo,hi) members of one real file. Returns (file rows, hosts, deprecations)."""
    path, members = args
    rows, hosts, dep = [], {}, {}
    with open(path, 'rb') as f:
        if os.fstat(f.fileno()).st_size == 0: return [(m[0], 0, '', '', 0, False) for m in members], hosts, dep
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        view = memoryview(mm)
        for name, lo, size in members:
            hi = lo + size
            kind = magic(bytes(view[lo:lo + 16]))
            h, rnd = randomness(sample(view, lo, size))
            rows.append((name, size, hashlib.sha256(view[lo:hi]).hexdigest(), kind, h, rnd and kind not in COMPRESSED))
            if kind in COMPRESSED: continue
            org = origin(name)
            for m in HOST.finditer(mm, lo, hi):
                x = m.group(1).decode().lower().rstrip('.-')
                if GOODHOST.match(x): hosts.setdefault(x, {}).setdefault(org, name)
            if org == 'app':
                for m in (m for rx in DEPR for m in rx.finditer(mm, lo, hi)):
                    t = snippet(mm, m.start(), m.end(), lo, hi)
                    # prose only: several words, few code characters
                    if t.count(' ') >= 4 and t.count('_') < 4 and sum(t.count(c) for c in '();=[]$|&\\') <= len(t) / 40: dep.setdefault(t[:320], name)
        view.release()
    return rows, hosts, dep

def bare_hosts(args):
    """Hosts written without '://', for the app's own domains only."""
    path, members, domains = args
    rx = re.compile(rb'\.(?:' + b'|'.join(re.escape(d.encode()) for d in domains) + rb')(?![A-Za-z0-9.-]*[A-Za-z0-9])')
    lab, out = re.compile(rb'[A-Za-z0-9-][A-Za-z0-9.-]*$'), {}
    with open(path, 'rb') as f:
        if not os.fstat(f.fileno()).st_size: return out
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        for name, lo, size in members:
            for m in rx.finditer(mm, lo, lo + size):
                l = lab.search(mm[max(lo, m.start() - 80):m.start()])
                x = ((l.group().decode() if l else '') + m.group().decode()).lower()
                if GOODHOST.match(x): out.setdefault(x, {}).setdefault(origin(name), name)
    return out

# ---------------------------------------------------------------- bundle facts
def run(cmd, timeout=30):
    """(exit code, stdout, stderr). -1 means it could not run or timed out."""
    try: r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout); return r.returncode, r.stdout, r.stderr
    except (OSError, subprocess.TimeoutExpired) as e: return -1, b'', type(e).__name__.encode()

def macho_facts(a):
    path, rel = a; bad = []
    rc, raw, err = run(['/usr/bin/codesign', '-d', '--entitlements', '-', '--xml', path])
    if rc: bad.append('permissions unknown for %s: %s' % (rel, 'not signed' if b'not signed' in err else 'codesign failed'))
    try: ent = plistlib.loads(raw) if raw.strip() else {}
    except Exception: ent = {}; bad.append('permissions unknown for %s: unreadable entitlements' % rel)
    rc, out, _ = run(['/usr/bin/otool', '-m', '-L', path])  # -m: 'Helper (GPU)' is a file name, not archive(member)
    if rc: bad.append('linked libraries unknown for %s: otool failed' % rel)
    libs = {re.sub(r'.*/([^/]+)\.framework/.*', r'\1', l.split(b' (')[0].decode().strip()) for l in out.splitlines() if l.startswith(b'\t/System/Library/')}
    return rel, {k: v for k, v in ent.items() if v not in (False, [], '')}, libs, bad

def brand_tokens(info, app):
    """'com.acme.widget' + Widget.app -> {'acme','widget'}: what a first-party domain would contain."""
    skip = {'com', 'org', 'net', 'app', 'desktop', 'mac', 'macos', 'helper', 'inc', 'www', 'electron', 'client', 'google', 'apple', 'the', 'for', 'pro', 'dev', 'beta'}
    names = [info.get('CFBundleIdentifier', '').split('.')[1:2], re.findall(r'[A-Za-z]+', info.get('CFBundleName', '') + ' ' + os.path.basename(app)[:-4])]
    return {t.lower() for l in names for t in l if len(t) >= 3 and t.lower() not in skip}

def regdom(h):
    p = h.lstrip('*.').split('.')
    two = len(p) > 2 and ((len(p[-1]) == 2 and p[-2] in ('co', 'com', 'org', 'net', 'gov', 'edu', 'ac', 'or', 'ne')) or p[-2:] == ['github', 'io'])
    return '.'.join(p[-3:] if two else p[-2:])
def is_brand(dom, toks):  # short names must be a whole word, or 'zed' would match 'organized.com'
    l = dom.split('.')[0]
    return any(t in l if len(t) >= 5 else t in l.split('-') for t in toks)

def working_copy(app, tmp):
    app = os.path.realpath(app.rstrip('/'))
    if not os.path.isfile(app + '/Contents/Info.plist'): sys.exit('not an app bundle: ' + redact(app))
    if '/Applications/' not in app + '/': return app
    dst = os.path.join(tempfile.mkdtemp(dir=tmp), os.path.basename(app))
    subprocess.run(['/bin/cp', '-Rc', app, dst], check=True)
    return dst

def scan(app, pool, tmp):
    t0, app = time.time(), working_copy(app, tmp)
    with open(app + '/Contents/Info.plist', 'rb') as f: info = plistlib.load(f)
    units, machos, perms, pkgs, notes, links = [], [], {}, {}, [], {}
    def grant(k, rel): perms.setdefault(k, set()).add(rel)
    def package(raw):
        try: j = json.loads(raw); pkgs[j['name']] = str(j.get('version', ''))
        except Exception: pass  # test fixtures and partial package.json files are common
    for d, ds, fs in os.walk(app, onerror=lambda e: notes.append('folder not readable: ' + os.path.relpath(e.filename, app))):
        for x in ds + fs:
            q = os.path.join(d, x)
            if os.path.islink(q): links[os.path.relpath(q, app)] = os.readlink(q)
        ds[:] = [x for x in ds if not os.path.islink(os.path.join(d, x))]
        for n in fs:
            p = os.path.join(d, n)
            if os.path.islink(p): continue
            rel, size = os.path.relpath(p, app), os.path.getsize(p)
            if not os.access(p, os.R_OK): notes.append('file not readable: ' + rel); continue
            units.append((p, [(rel, 0, size)]) if not n.endswith('.asar') else (p, []))
            if n.endswith('.asar'):
                try:
                    mem = [(rel + m, o, s) for m, o, s in asar_members(p)]
                    if any(o + s > size for _, o, s in mem): raise ValueError('truncated')
                    if not mem: raise ValueError('empty')
                except Exception as e: notes.append('could not open archive %s: %s' % (rel, e)); mem = [(rel, 0, size)]
                units.pop()
                size_cap, cur, tot = 24 << 20, [], 0
                for m in mem:
                    cur.append(m); tot += m[2]
                    if tot > size_cap: units.append((p, cur)); cur, tot = [], 0
                if cur: units.append((p, cur))
                with open(p, 'rb') as f:
                    for m, o, s in mem:
                        if m.endswith('/package.json') and '/node_modules/' in m:
                            f.seek(o); package(f.read(s))
            if n == 'package.json' and '/node_modules/' in rel:
                with open(p, 'rb') as f: package(f.read())
            if n == 'Info.plist':
                try:
                    with open(p, 'rb') as f: pl = plistlib.load(f)
                except Exception: pl = {}; notes.append('permission prompts unknown, unreadable ' + rel)
                for k, v in pl.items():
                    if k.endswith('UsageDescription'): grant('prompt:' + k, rel)
            with open(p, 'rb') as f: head = f.read(4)
            if magic(head) == 'macho': machos.append((p, rel))
            if '.framework/' in rel or n.endswith('.dylib'):
                fw = re.search(r'([^/]+)\.framework/', rel)
                pkgs.setdefault('native:' + (fw.group(1) if fw else n), '')
    units.sort(key=lambda u: -sum(m[2] for m in u[1]))
    files, hosts, dep = {}, {}, {}
    def add(h):
        for k, v in h.items():
            for o, n in v.items(): hosts.setdefault(k, {}).setdefault(o, n)
    for rows, h, d in pool.map(scan_unit, units, chunksize=4):
        for r in rows: files[r[0]] = r[1:]
        add(h); dep.update({k: v for k, v in d.items() if k not in dep})
    toks = brand_tokens(info, app)
    # common endings too, so an own domain that is never written as a URL is still found
    own = sorted({regdom(h) for h in hosts if is_brand(regdom(h), toks)} | {t + e for t in toks for e in ('.com', '.ai', '.app', '.dev', '.io', '.net', '.org', '.co')})
    if own:
        for h in pool.map(bare_hosts, [(p, m, own) for p, m in units], chunksize=4): add(h)
    libs = {}
    with cf.ThreadPoolExecutor(6) as tp:
        for rel, ent, ls, bad in tp.map(macho_facts, machos):
            notes += bad
            for k, v in ent.items():
                for x in (v if isinstance(v, list) else [v]):
                    grant('entitlement:' + k + ('' if x is True else '=' + str(x)), rel)
            for l in ls: libs.setdefault(l, rel)
    return dict(name=os.path.basename(app), version=info.get('CFBundleShortVersionString', '?'), bundle=info.get('CFBundleIdentifier', ''),
                archs=run(['/usr/bin/lipo', '-archs', app + '/Contents/MacOS/' + info.get('CFBundleExecutable', '')])[1].decode().strip(),
                files=files, hosts=hosts, dep=dep, links=links, perms={k: sorted(v) for k, v in perms.items()}, pkgs=pkgs, libs=libs, brand=sorted(toks), own=own, notes=notes, secs=round(time.time() - t0, 1))

# ---------------------------------------------------------------- DNS
# Infrastructure that fronts anyone's site: a CNAME here says who hosts, not who processes.
HOSTING = {'cloudflare.net': 'Cloudflare', 'cloudflare.com': 'Cloudflare', 'cloudfront.net': 'AWS CloudFront', 'amazonaws.com': 'AWS', 'awsglobalaccelerator.com': 'AWS',
           'fastly.net': 'Fastly', 'fastlylb.net': 'Fastly', 'akamai.net': 'Akamai', 'akamaiedge.net': 'Akamai', 'edgekey.net': 'Akamai', 'edgesuite.net': 'Akamai',
           'googlehosted.com': 'Google', 'google.com': 'Google', 'googleusercontent.com': 'Google', 'azureedge.net': 'Azure', 'azurefd.net': 'Azure', 'trafficmanager.net': 'Azure',
           'windows.net': 'Azure', 'vercel-dns.com': 'Vercel', 'vercel.app': 'Vercel', 'netlify.app': 'Netlify', 'herokudns.com': 'Heroku', 'github.io': 'GitHub Pages'}
def lookup(host):
    rc, out, _ = run(['/usr/bin/dig', '+noall', '+answer', '+comments', '+time=3', '+tries=2', host, 'A'], 15); out = out.decode()
    st = re.search(r'status: (\w+)', out)
    chain = [l.split()[4].rstrip('.').lower() for l in out.splitlines() if re.search(r'\sIN\s+CNAME\s', l)]
    return dict(status=st.group(1) if st and not rc else 'NO ANSWER', cname=chain, addr=bool(re.search(r'\sIN\s+A\s', out)))
def dns_check(hosts, toks):
    res = {h: dict(verdict='wildcard, cannot be looked up', cname=[]) for h in hosts if '*' in h}
    hosts = sorted(h for h in hosts if '*' not in h)
    with cf.ThreadPoolExecutor(16) as tp:
        for h, r in zip(hosts, tp.map(lookup, hosts)):
            outside = [c for c in r['cname'] if not is_brand(regdom(c), toks)]
            host = [HOSTING[regdom(c)] for c in outside if regdom(c) in HOSTING]
            other = sorted({regdom(c) for c in outside if regdom(c) not in HOSTING})
            r['verdict'] = ('OUTSIDE DOMAIN: ' + ', '.join(other)) if other else ('hosting: ' + host[0]) if host else \
                'first-party CNAME' if r['cname'] else 'LOOKUP FAILED (%s)' % r['status'] if r['status'] not in ('NOERROR', 'NXDOMAIN') else 'no CNAME (address only)' if r['addr'] else 'does not resolve (%s)' % r['status']
            res[h] = r
    return res

# ---------------------------------------------------------------- vendors
VENDORS = {  # registrable domain -> (vendor, what it does)
    'sentry.io': ('Sentry', 'crash/error reports'), 'segment.io': ('Segment', 'analytics'), 'segment.com': ('Segment', 'analytics'), 'datadoghq.com': ('Datadog', 'monitoring'),
    'browser-intake-datadoghq.com': ('Datadog', 'monitoring'), 'mixpanel.com': ('Mixpanel', 'analytics'), 'amplitude.com': ('Amplitude', 'analytics'), 'posthog.com': ('PostHog', 'analytics'),
    'statsig.com': ('Statsig', 'experiments'), 'statsigapi.net': ('Statsig', 'experiments'), 'growthbook.io': ('GrowthBook', 'experiments'), 'launchdarkly.com': ('LaunchDarkly', 'experiments'),
    'fullstory.com': ('FullStory', 'session replay'), 'hotjar.com': ('Hotjar', 'session replay'), 'intercom.io': ('Intercom', 'support chat'), 'stripe.com': ('Stripe', 'payments'),
    'google-analytics.com': ('Google Analytics', 'analytics'), 'googletagmanager.com': ('Google Tag Manager', 'tags'), 'doubleclick.net': ('Google Ads', 'ads'), 'facebook.net': ('Meta', 'ads'),
    'arkoselabs.com': ('Arkose Labs', 'anti-fraud'), 'hcaptcha.com': ('hCaptcha', 'anti-bot'), 'recaptcha.net': ('reCAPTCHA', 'anti-bot'), 'sift.com': ('Sift', 'anti-fraud'),
    'siftscience.com': ('Sift', 'anti-fraud'), 'fpjs.io': ('Fingerprint', 'device ID'), 'datadome.co': ('DataDome', 'anti-bot'), 'withpersona.com': ('Persona', 'identity checks'),
    'bugsnag.com': ('Bugsnag', 'crash reports'), 'appsflyer.com': ('AppsFlyer', 'attribution'), 'branch.io': ('Branch', 'attribution'), 'adjust.com': ('Adjust', 'attribution'),
    'livekit.cloud': ('LiveKit', 'realtime audio'), 'honeycomb.io': ('Honeycomb', 'monitoring'), 'braze.com': ('Braze', 'messaging'), 'iterable.com': ('Iterable', 'messaging')}
def vendors(s):
    v = {}
    for h, w in s['hosts'].items():
        r = regdom(h)
        if r in VENDORS and ('app' in w): v.setdefault('%s (%s)' % VENDORS[r], h)
    return v

# ---------------------------------------------------------------- diff
def diff(a, b, dns):
    fa, fb = a['files'], b['files']
    sa, sb = collections.defaultdict(list), collections.defaultdict(list)
    for p in fa: sa[stable(p)].append(p)
    for p in fb: sb[stable(p)].append(p)
    ha, hb = {v[1] for v in fa.values()}, {v[1] for v in fb.values()}
    def unmatched(x, y, fx, hy):
        """Files with no counterpart. Same bytes elsewhere is a move. Where a build-hashed name
        group grew, its extra members are counted, since which one is 'the' new one is unknowable."""
        out, grew = [], {}
        for k, ps in x.items():
            left = [p for p in ps if fx[p][1] not in hy]
            if k not in y: out += left
            elif len(ps) > len(y[k]) and left: grew[k] = len(ps) - len(y[k])
        return sorted(out), dict(sorted(grew.items()))
    (new, grew), (gone, shrank) = unmatched(sb, sa, fb, ha), unmatched(sa, sb, fa, hb)
    row = lambda p, f: dict(path=p, size=f[p][0], kind=f[p][2], entropy=f[p][3], opaque=f[p][4])
    r = dict(tool='appdiff', old={k: a[k] for k in ('name', 'version', 'bundle', 'archs', 'notes')}, new={k: b[k] for k in ('name', 'version', 'bundle', 'archs', 'notes')})
    r['files'] = dict(new=[row(p, fb) for p in new], removed=[row(p, fa) for p in gone], groups_grew=grew, groups_shrank=shrank,
                      changed=sum(1 for k in sb if k in sa and {fb[p][1] for p in sb[k]} != {fa[p][1] for p in sa[k]}), old_total=len(fa), new_total=len(fb))
    r['symlinks'] = dict(new={k: v for k, v in sorted(b['links'].items()) if a['links'].get(k) != v}, removed={k: v for k, v in sorted(a['links'].items()) if k not in b['links']})
    def opaque(x, sx, fy, sy, hy):  # in x, and no opaque file of that name or those bytes in y
        out = {'alone': [], 'changed': [], 'was_plain': []}
        for p in sorted(x):
            if not x[p][4] or x[p][1] in hy: continue
            twins = sy.get(stable(p), [])
            n_x, n_y = sum(x[q][4] for q in sx[stable(p)]), sum(fy[q][4] for q in twins)
            out['alone' if not twins or n_x > n_y > 0 else 'was_plain' if not n_y else 'changed'].append(row(p, x))
        return out
    on, og = opaque(fb, sb, fa, sa, ha), opaque(fa, sa, fb, sb, hb)
    r['opaque'] = dict(new=on['alone'], removed=og['alone'], changed=on['changed'], became_opaque=on['was_plain'], became_plain=og['was_plain'])
    toks = set(a['brand']) | set(b['brand'])
    H = lambda x, y: [dict(host=h, seen_in=sorted(x['hosts'][h]), example=next(iter(x['hosts'][h].values()))) for h in sorted(set(x['hosts']) - set(y['hosts']))]
    r['hosts'] = dict(new=H(b, a), removed=H(a, b))
    fp = {h for s in (a, b) for h in s['hosts'] if is_brand(regdom(h), toks)}
    res = dns_check(fp, toks) if dns else {}
    r['first_party_dns'] = [dict(host=h, old=h in a['hosts'], new=h in b['hosts'], example=next(iter((b['hosts'].get(h) or a['hosts'][h]).values())), **res.get(h, dict(verdict='not checked', cname=[])))
                            for h in sorted(fp)]
    D = lambda k: dict(new={x: b[k][x] for x in sorted(set(b[k]) - set(a[k]))}, removed={x: a[k][x] for x in sorted(set(a[k]) - set(b[k]))})
    r['permissions'], r['system_frameworks'], r['packages'] = D('perms'), D('libs'), D('pkgs')
    wider = lambda x, y: {k: w for k in sorted(set(x['perms']) & set(y['perms'])) for w in [sorted(set(x['perms'][k]) - set(y['perms'][k]))] if w}
    r['permissions'].update(new_holders=wider(b, a), removed_holders=wider(a, b))
    va, vb = vendors(a), vendors(b)
    r['vendors'] = dict(behind_first_party_names=[dict(host=d['host'], domain=d['verdict'].split(': ')[1], old=d['old'], new=d['new']) for d in r['first_party_dns'] if d['verdict'].startswith('OUTSIDE')], new={k: vb[k] for k in vb if k not in va}, removed={k: va[k] for k in va if k not in vb}, both=sorted(set(va) & set(vb)))
    norm = lambda t: re.sub(r'\W+', ' ', t).lower()
    da, db = {norm(t) for t in a['dep']}, {norm(t) for t in b['dep']}
    r['deprecations'] = dict(new=[dict(text=t, where=w) for t, w in b['dep'].items() if norm(t) not in da], removed=[dict(text=t, where=w) for t, w in a['dep'].items() if norm(t) not in db])
    # What a reader should look at first. 'claim' never goes past what a static scan shows.
    fl = []
    for side, k, where in (('new', 'added', 'new build only'), ('became_opaque', 'replaced a readable file', 'new build only'), ('removed', 'removed', 'old build only')):
        for x in r['opaque'][side]: fl.append(dict(what='opaque file ' + k, subject=x['path'], builds=where, detail='%d bytes, entropy %.3f, no known format' % (x['size'], x['entropy'])))
    for d in r['first_party_dns']:
        if d['verdict'].startswith('OUTSIDE'):
            where = 'both builds' if d['old'] and d['new'] else 'new build only' if d['new'] else 'old build only'
            fl.append(dict(what='first-party name served by an outside domain', subject=d['host'], builds=where, detail='%s; in %s' % (d['verdict'], where)))
    for f in fl: f['claims'] = dict(present='YES: found in the bundle', ran='NOT SHOWN by a static scan', sent='NOT SHOWN by a static scan')
    r['flags'] = fl
    return r

# ---------------------------------------------------------------- report
def short(p): return p.replace('Contents/Resources/', '').replace('Contents/', '')
def report(r):
    o = []; w = o.append
    w('# %s %s -> %s' % (r['new']['name'], r['old']['version'], r['new']['version'])); w('')
    if r['old']['archs'] != r['new']['archs']: w('WARNING: architectures differ (%s vs %s); file and library differences may be false.' % (r['old']['archs'], r['new']['archs'])); w('')
    fails = [d['host'] for d in r['first_party_dns'] if d['verdict'].startswith('LOOKUP FAILED')]
    warn = ['%s build: %s' % (k, n) for k in ('old', 'new') for n in r[k]['notes']] + (['%d DNS lookups failed, so those names are unchecked: %s' % (len(fails), ', '.join(fails[:10]))] if fails else [])
    for n in warn[:25]: w('WARNING: ' + n)
    if len(warn) > 25: w('WARNING: %d more, see "notes" in report.json' % (len(warn) - 25))
    w('')
    w('## Look at first'); w('')
    for f in r['flags']: w('- **%s**: `%s`. %s.\n  - present: %s / ran: %s / sent: %s' % (f['what'], short(f['subject']), f['detail'], *(f['claims'][k] for k in ('present', 'ran', 'sent'))))
    if not r['flags']: w('Nothing flagged.')
    def lst(title, items, fmt, cap=40):
        w(''); w('### %s (%d)' % (title, len(items)))
        for x in items[:cap]: w('- ' + fmt(x))
        if len(items) > cap: w('- ... %d more in report.json' % (len(items) - cap))
    F = lambda x: '`%s` %d bytes%s' % (short(x['path']), x['size'], ', OPAQUE' if x['opaque'] else '')
    w(''); w('## Files'); w('%d files before, %d after, %d changed. Build-hash suffixes are ignored when matching names.' % (r['files']['old_total'], r['files']['new_total'], r['files']['changed']))
    for s in ('new', 'removed'):
        # page chunks churn on every build: count them, list the rest
        ch = [x for x in r['files'][s] if stable(x['path']) != x['path']]; rest = [x for x in r['files'][s] if stable(x['path']) == x['path']]
        lst('%s files, excluding %d build-hashed chunks' % (s.capitalize(), len(ch)), sorted(rest, key=lambda x: (not x['opaque'], -x['size'])), F, 30)
    for s, t in (('groups_grew', 'more'), ('groups_shrank', 'fewer')):
        g = r['files'][s]
        if g: w(''); w('%d %s files under build-hashed names that exist in both builds: %s' % (sum(g.values()), t, ', '.join('`%s` %d' % (short(k), v) for k, v in sorted(g.items(), key=lambda x: -x[1])[:8])))
    for s in ('new', 'removed'):
        if r['symlinks'][s]: lst(s.capitalize() + ' symlinks', sorted(r['symlinks'][s].items()), lambda x: '`%s` -> `%s`' % x, 15)
    w(''); w('## Encrypted or high-entropy files'); w('Flat byte histogram and no known format. That means encrypted, or compressed without a header; the scan cannot tell which.')
    for s in ('new', 'removed', 'changed', 'became_opaque', 'became_plain'): lst(s.replace('_', ' ').capitalize(), r['opaque'][s], lambda x: F(x) + ', entropy %.3f' % x['entropy'])
    w(''); w('## Network domains')
    ap = lambda s: [x for x in r['hosts'][s] if 'app' in x['seen_in']]
    G = lambda x: '`%s` in `%s`' % (x['host'], short(x['example']))
    lst('New, in app code', ap('new'), G, 60); lst('Removed, from app code', ap('removed'), G, 30)
    w(''); w('%d more new hosts appear only in docs or libraries (report.json).' % (len(r['hosts']['new']) - len(ap('new'))))
    w(''); w('## DNS of first-party-looking names'); w('Resolved when this report ran, not when the builds shipped. Every name found in either build is checked, including unchanged ones.')
    c = collections.Counter(re.sub(r'\(.*', '', d['verdict'].split(':')[0]).strip() for d in r['first_party_dns'])
    w(''); w(', '.join('%s: %d' % k for k in c.most_common()) or 'none found')
    lst('CNAME leaves the company', [d for d in r['first_party_dns'] if d['verdict'].startswith('OUTSIDE')], lambda d: '`%s` -> %s (old build: %s, new build: %s), e.g. `%s`' % (
        d['host'], ' -> '.join('`%s`' % c for c in d['cname']), d['old'], d['new'], short(d['example'])))
    lst('On a hosting provider, not flagged', [d for d in r['first_party_dns'] if d['verdict'].startswith('hosting')], lambda d: '`%s`: %s' % (d['host'], d['verdict']))
    lst('New first-party names', [d for d in r['first_party_dns'] if d['new'] and not d['old']], lambda d: '`%s`: %s' % (d['host'], d['verdict']))
    w(''); w('## macOS permissions'); K = lambda d: [(k, v) for k, v in d.items()]
    P = lambda x: '`%s` (%s)' % (x[0], ', '.join(short(c) for c in x[1][:3]) + (' and %d more' % (len(x[1]) - 3) if len(x[1]) > 3 else ''))
    for t, k in (('New', 'new'), ('Removed', 'removed'), ('Already in the app, now also held by', 'new_holders'), ('Still in the app, no longer held by', 'removed_holders')): lst(t, K(r['permissions'][k]), P)
    lst('Newly linked system frameworks', K(r['system_frameworks']['new']), lambda x: '`%s` by `%s`' % (x[0], short(x[1]))); lst('No longer linked', K(r['system_frameworks']['removed']), lambda x: '`%s` by `%s`' % (x[0], short(x[1])))
    w(''); w('## Third-party vendors')
    lst('New services', K(r['vendors']['new']), lambda x: '%s, via `%s`' % x); lst('Removed services', K(r['vendors']['removed']), lambda x: '%s, via `%s`' % x)
    w('In both: ' + (', '.join(r['vendors']['both']) or 'none'))
    lst('Outside domains behind first-party names', r['vendors']['behind_first_party_names'], lambda x: '`%s` behind `%s` (old build: %s, new build: %s)' % (x['domain'], x['host'], x['old'], x['new']))
    lst('New bundled packages', K(r['packages']['new']), lambda x: '`%s` %s' % x); lst('Removed bundled packages', K(r['packages']['removed']), lambda x: '`%s` %s' % x)
    w(''); w('## Deprecation text')
    for s in ('new', 'removed'): lst(s.capitalize(), r['deprecations'][s], lambda x: '"%s" (`%s`)' % (x['text'], short(x['where'])), 25)
    return '\n'.join(o) + '\n'

# ---------------------------------------------------------------- survey: same checks, several apps
def survey(snaps, dns):
    rows = []
    for s in snaps:
        t = set(s['brand']); res = dns_check({h for h in s['hosts'] if is_brand(regdom(h), t)}, t) if dns else {}
        rows.append(dict(app=s['name'], version=s['version'], files=len(s['files']), opaque=[p for p, f in sorted(s['files'].items()) if f[4]], first_party_checked=len(res),
                         outside={h: r['verdict'] for h, r in res.items() if r['verdict'].startswith('OUTSIDE')}, vendors=sorted(vendors(s)), permissions=sorted(s['perms']), notes=s['notes']))
    return dict(tool='appdiff-survey', dns=dns, apps=rows)
def survey_report(r):
    o = ['# Same checks, %d apps' % len(r['apps']), '', 'A finding is unusual only relative to the apps listed here.' if len(r['apps']) > 1 else 'One app scanned: nothing here supports calling it the only one.', '',
         '| App | Version | Files | Opaque files | First-party names checked | CNAME leaves company | Known vendors | Permissions |', '|---|---|---|---|---|---|---|---|']
    for a in r['apps']: o.append('| %s | %s | %d | %d | %s | %d | %d | %d |' % (a['app'], a['version'], a['files'], len(a['opaque']), a['first_party_checked'] if r['dns'] else 'not run', len(a['outside']), len(a['vendors']), len(a['permissions'])))
    for a in r['apps']:
        o += ['', '## ' + a['app']] + ['- WARNING: ' + n for n in a['notes']] + ['- outside: `%s` %s' % x for x in a['outside'].items()] + ['- opaque: `%s`' % short(p) for p in a['opaque'][:15]] + ['- vendors: ' + (', '.join(a['vendors']) or 'none known')]
    return '\n'.join(o) + '\n'

# ---------------------------------------------------------------- evidence from files already on disk
def cache_keys(d):
    """Request URL of each Chromium simple-cache entry. Reads the key, not the body."""
    for e in os.scandir(d):
        if not e.name.endswith('_0'): continue
        try:
            with open(e.path, 'rb') as f:
                h = f.read(24)
                if len(h) < 24 or struct.unpack('<Q', h[:8])[0] != 0xfcfb6d1ba7725c30: continue
                k = f.read(min(struct.unpack('<I', h[12:16])[0], 65536)).decode('latin1')
            yield k.split(' ')[-1], e.stat().st_mtime
        except OSError: continue

def field_kind(v):
    """What sort of thing a request field holds. The value itself is never kept."""
    if re.search(r'[^@\s]+@[^@\s]+\.\w', v): return 'email'
    if re.search(r'(?i)[0-9a-f]{8}-[0-9a-f]{4}-', v) and not re.match(r'https?:|/', v) or re.fullmatch(r'(?i)[0-9a-f]{24,}', v): return 'identifier or hash'
    if re.match(r'https?://|/', v): return 'page address'
    return 'text' if re.search(r'[A-Za-z]{2,} \S', v) else ''
def fields(url):
    return [(k if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.-]{0,24}', k) else '[odd name]', field_kind(v)) for k, v in urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query, keep_blank_values=True)]

def evidence(rep, profile, logs):
    subj = [f['subject'] for f in rep['flags']]
    where = {os.path.basename(f['subject']).rsplit('.', 1)[0] if not GOODHOST.match(f['subject']) else f['subject']: f.get('builds', 'the bundle') for f in rep['flags']}
    hosts = sorted({s for s in subj if GOODHOST.match(s)}); names = sorted({os.path.basename(s).rsplit('.', 1)[0] for s in subj if not GOODHOST.match(s)})
    got, total = {h: [] for h in hosts}, 0
    for root, ds, _ in os.walk(profile):
        if os.path.basename(root) == 'Cache_Data':
            for url, t in cache_keys(root):
                total += 1
                m = re.search(r'://([^/:?#]+)(/[^/?#]*)?', url)
                if m and m.group(1).lower() in got: got[m.group(1).lower()].append((redact(m.group(2) or '/')[:40], t, fields(url)))
    cookies, nps = collections.Counter(), ''
    with tempfile.TemporaryDirectory() as tmp:
        for c in ('Cookies', 'Network/Cookies'):
            if os.path.exists(os.path.join(profile, c)):
                shutil.copy(os.path.join(profile, c), tmp + '/c')  # host names and counts only, never values
                try: cookies.update(h.lstrip('.') for (h,) in sqlite3.connect(tmp + '/c').execute('select host_key from cookies'))
                except sqlite3.Error: pass
    for c in ('Network Persistent State', 'Network/Network Persistent State'):
        if os.path.exists(os.path.join(profile, c)): nps += open(os.path.join(profile, c), errors='replace').read()
    day = lambda t: time.strftime('%Y-%m-%d', time.localtime(t)); out = []
    for h in hosts:
        g = got[h]; paths = collections.Counter(x[0] for x in g); ts = [x[1] for x in g]; most = max((len(x[2]) for x in g), default=0)
        kinds = collections.defaultdict(set)
        for x in g:
            for k, v in x[2]:
                if v: kinds[v].add(k)
        listed = re.search(r'(?<![A-Za-z0-9.-])' + re.escape(h) + r'(?![A-Za-z0-9.-])', nps)
        ran = 'LIKELY: something built requests with up to %d fields each. Whether that was bundled code or a web page shown in the app is not shown' % most if most else \
              'NOT SHOWN: ' + ('a request was made, but a web page shown in the app could have made it, not the bundled code' if g or listed else 'no local record')
        sent = ('REQUEST SENT: %d cached responses from this host, %s to %s (top path: %s). ' % (len(g), day(min(ts)), day(max(ts)), paths.most_common(1)[0][0]) + (
                'DATA IN THE ADDRESS: %d of them carried fields, up to %d each. %s. Values are not shown here. Anything sent in a request body needs a traffic capture' % (
                    sum(bool(x[2]) for x in g), most, '; '.join('%s in `%s`' % (k.capitalize(), '`, `'.join(sorted(v))) for k, v in sorted(kinds.items())) or 'None look like identifiers, addresses or text') if most else
                'No data in the address. The host still saw an IP address and request headers')) if g else \
               'CONNECTION LIKELY, CONTENT NOT SHOWN: the network state file lists this host' if listed else 'NOT SHOWN: no record in %d cache entries. The cache keeps only some requests' % total
        out.append(dict(subject=h, present='YES: in ' + where[h], ran=ran, sent=sent + '.', cookies_stored=cookies[h]))
    lg = []
    if logs and os.path.isdir(logs): lg = [os.path.join(logs, n) for n in os.listdir(logs) if os.path.isfile(os.path.join(logs, n))]
    for n in names:
        rx = re.compile('[-_ ]?'.join(map(re.escape, re.split(r'[-_ ]+', n))).encode(), re.I); c = 0
        for p in lg:
            with open(p, 'rb') as f: c += sum(1 for l in f if rx.search(l))
        out.append(dict(subject=n, present='YES: in ' + where[n], ran='POSSIBLE: %d log lines mention the name; read them before concluding' % c if c else 'NOT SHOWN: no mention in %d log files. Silence is not proof it never ran' % len(lg),
                        sent='NOT SHOWN. Needs a traffic capture, which this tool does not do.'))
    return dict(tool='appdiff-evidence', cache_entries=total, log_files=len(lg), findings=out)
def evidence_report(r):
    o = ['# Present, ran, sent', '', 'From files already on this Mac: %d cache entries, %d log files.' % (r['cache_entries'], r['log_files'])]
    for f in r['findings']: o += ['', '## `%s`' % f['subject'], '- code present: ' + f['present'], '- code ran: ' + f['ran'], '- data sent: ' + f['sent']] + (['- cookies stored for host: %d' % f['cookies_stored']] if 'cookies_stored' in f else [])
    return '\n'.join(o) + '\n'

def main(argv=None):
    sys.excepthook = crash; ap = Parser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); sub = ap.add_subparsers(dest='cmd', required=True)
    for c in ('diff', 'survey', 'evidence'):
        p = sub.add_parser(c); p.add_argument('--out', default='.')
        if c == 'evidence': p.add_argument('report'); p.add_argument('--profile', required=True); p.add_argument('--logs')
        else:
            p.add_argument('apps', nargs=2 if c == 'diff' else '+'); p.add_argument('--no-dns', action='store_true'); p.add_argument('--jobs', type=int, default=4)
            p.add_argument('--tmp', help='where clones go (default: system temp)')
    a = ap.parse_args(argv)
    for d in filter(None, (a.out, getattr(a, 'tmp', None))):
        if any(x.lower().endswith('.app') for x in os.path.realpath(d).split('/')): ap.error('refusing to write inside an app bundle: ' + d)
    os.makedirs(a.out, exist_ok=True)
    if a.cmd == 'evidence':
        with open(a.report) as f: rep = json.load(f)
        r = evidence(rep, a.profile, a.logs); text, name = evidence_report(r), 'evidence'
    else:
        with tempfile.TemporaryDirectory(dir=a.tmp) as tmp, cf.ProcessPoolExecutor(a.jobs) as pool:
            s = [scan(x, pool, tmp) for x in a.apps]
        for x in s: emit('scanned %s %s: %d files in %ss' % (x['name'], x['version'], len(x['files']), x['secs']), sys.stderr)
        r = diff(s[0], s[1], not a.no_dns) if a.cmd == 'diff' else survey(s, not a.no_dns)
        text, name = (report(r), 'report') if a.cmd == 'diff' else (survey_report(r), 'survey')
    dump(os.path.join(a.out, name + '.md'), text); dump(os.path.join(a.out, name + '.json'), r)
    emit(text)
if __name__ == '__main__': main()
