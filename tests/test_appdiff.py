import hashlib, json, os, plistlib, struct, sys, tempfile, unittest, random, io, contextlib
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import appdiff as A

def asar(files):
    tree, blob = {'files': {}}, b''
    for p, d in files.items():
        node = tree
        *dirs, n = p.split('/')
        for x in dirs: node = node['files'].setdefault(x, {'files': {}})
        node['files'][n] = {'offset': str(len(blob)), 'size': len(d)}; blob += d
    j = json.dumps(tree).encode(); pad = -len(j) % 4
    return struct.pack('<4I', 4, 8 + len(j) + pad, 4 + len(j) + pad, len(j)) + j + b'\0' * pad + blob

def app(root, name, files, info=None):
    c = os.path.join(root, name, 'Widget.app', 'Contents'); os.makedirs(c + '/Resources')
    plistlib.dump(dict(CFBundleIdentifier='com.acme.widget', CFBundleName='Widget', CFBundleShortVersionString=name, **(info or {})), open(c + '/Info.plist', 'wb'))
    open(c + '/Resources/app.asar', 'wb').write(asar(files)); return os.path.dirname(c)

def tree_hash(d):
    return sorted((os.path.relpath(os.path.join(r, f), d), hashlib.sha256(open(os.path.join(r, f), 'rb').read()).hexdigest(), os.stat(os.path.join(r, f)).st_mtime_ns) for r, _, fs in os.walk(d) for f in fs)

RND = random.Random(7); NOISE = bytes(RND.getrandbits(8) for _ in range(60000))
JS = b'fetch("https://api.acme.com/v1");x="https://img.acme.com/a.png";' + b'var a=1;' * 400
DNS = {'img.acme.com': ['edge.trackerco.net'], 'www.acme.com': ['acme.com.cdn.cloudflare.net']}

class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.TemporaryDirectory(); r = cls.d.name
        cls.real = A.lookup; A.lookup = lambda h: dict(status='NOERROR', cname=DNS.get(h, []), addr=True)
        cls.old = app(r, '1.0', {'main.js': JS, 'gone.txt': b'x' * 50, 'chunk-AbC12xYz.js': b'same-ish 1' * 9})
        cls.new = app(r, '2.0', {'main.js': JS + b'y="https://collect.newvendor.io/x";z="https://www.acme.com";w="The export button will be removed on March 3.";', 'res/blob.dat': NOISE,
                                 'chunk-QrS34tUv.js': b'same-ish 2' * 9, 'pic.png': b'\x89PNG' + NOISE}, {'NSCameraUsageDescription': 'Scan a code'})
        cls.before = tree_hash(r); out = os.path.join(r, 'out'); cls.buf = io.StringIO()
        with contextlib.redirect_stdout(cls.buf), contextlib.redirect_stderr(io.StringIO()): A.main(['diff', cls.old, cls.new, '--out', out, '--jobs', '2'])
        cls.r = json.load(open(out + '/report.json')); cls.after = [x for x in tree_hash(r) if not x[0].startswith('out')]
    @classmethod
    def tearDownClass(cls): A.lookup = cls.real; cls.d.cleanup()
    def names(self, l): return [os.path.basename(x['path']) for x in l]
    def test_files(self):
        self.assertEqual(sorted(self.names(self.r['files']['new'])), ['blob.dat', 'pic.png']); self.assertEqual(self.names(self.r['files']['removed']), ['gone.txt'])
    def test_opaque_only_headerless_noise(self): self.assertEqual(self.names(self.r['opaque']['new']), ['blob.dat'])
    def test_text_and_short_data_not_opaque(self):
        self.assertFalse(A.randomness(JS)[1]); self.assertFalse(A.randomness(NOISE[:500])[1]); self.assertTrue(A.randomness(NOISE[:4096])[1])
    def test_hosts(self): self.assertEqual([x['host'] for x in self.r['hosts']['new']], ['collect.newvendor.io', 'www.acme.com'])
    def test_cname_flag_even_when_unchanged(self):
        f = [x['subject'] for x in self.r['flags'] if 'first-party' in x['what']]; self.assertEqual(f, ['img.acme.com'])
        d = {x['host']: x for x in self.r['first_party_dns']}; self.assertTrue(d['img.acme.com']['old']); self.assertEqual(d['www.acme.com']['verdict'], 'hosting: Cloudflare')
    def test_permission(self): self.assertIn('prompt:NSCameraUsageDescription', self.r['permissions']['new'])
    def test_deprecation(self): self.assertEqual([x['text'] for x in self.r['deprecations']['new']], ['The export button will be removed on March 3.'])
    def test_claims_stay_separate(self):
        for f in self.r['flags']: self.assertTrue(f['claims']['present'].startswith('YES')); self.assertTrue(f['claims']['ran'].startswith('NOT SHOWN') and f['claims']['sent'].startswith('NOT SHOWN'))
    def test_inputs_untouched(self): self.assertEqual(self.before, self.after)
    def test_no_target_names_in_source(self):
        s = open(A.__file__).read().lower()
        for t in ('umber', 'finch', 's-cdn', 'hexagon', 'anthropic', 'claude'): self.assertNotIn(t, s)

class Redaction(unittest.TestCase):
    def test_all_kinds(self):
        bad = ['jo.doe@example.com', 'jo%40example.com', '123e4567-e89b-12d3-a456-426614174000', 'session_01AbCdEfGhIjKlMnOp', 'org-9AbCdEfGhIjKl', 'sk-ant-REDACTED', '/Users/jodoe/x', 'f' * 20 + '0123456789abcdef']
        for b in bad: self.assertNotIn(b, A.redact('a "%s" b' % b), b)
        self.assertNotIn('My divorce', A.redact('{"title": "My divorce", "x": 1}')); self.assertNotIn('jodoe', A.redact('/Users/jodoe/x'))
    def test_dict_keys(self): self.assertNotIn('a@b.co', json.dumps(A.redact_obj({'a@b.co': ['a@b.co']})))
    def test_ordinary_text_survives(self):
        for s in ('img.acme.com', 'app.asar/resources/blob.dat', 'com.apple.security.device.camera'): self.assertEqual(A.redact(s), s)

class Evidence(unittest.TestCase):
    def test_fetched_from_is_not_mentioned_in(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(d + '/Cache/Cache_Data')
            def entry(n, key, body): open(d + '/Cache/Cache_Data/%s_0' % n, 'wb').write(struct.pack('<QIIII', 0xfcfb6d1ba7725c30, 5, len(key), 0, 0) + key + body)
            entry('a', b'1/0/_dk_https://acme.com https://acme.com https://img.acme.com/p/secretid?u=jo', b''); entry('b', b'1/0/https://acme.com/', b'https://cdn.acme.com/x')
            rep = dict(flags=[dict(subject='img.acme.com'), dict(subject='cdn.acme.com'), dict(subject='r/big-blob.dat')])
            open(d + '/Network Persistent State', 'w').write('{"server":"https://s-cdn.acme.com:443"}')  # must not count for cdn.acme.com
            os.makedirs(d + '/logs'); open(d + '/logs/m.log', 'w').write('loading bigBlob ok\n')
            r = {f['subject']: f for f in A.evidence(rep, d, d + '/logs')['findings']}
            self.assertIn(' 1 cached responses', r['img.acme.com']['sent']); self.assertTrue(r['img.acme.com']['ran'].startswith('LIKELY')); self.assertTrue(r['cdn.acme.com']['sent'].startswith('NOT SHOWN')); self.assertTrue(r['big-blob']['ran'].startswith('POSSIBLE: 1'))
            self.assertNotIn('secretid', json.dumps(r)); self.assertTrue(all(not f['sent'].startswith('YES') for f in r.values()))
    def test_data_in_the_address_is_named_not_shown(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(d + '/Cache_Data'); u = '123e4567-e89b-12d3-a456-426614174000'
            for i, q in enumerate(('?t=My+divorce+plan&u=https%3A%2F%2Facme.com%2Fchat%2F' + u + '&ui=' + u + '&w=1440&m=jo%40acme.com', '')):
                k = ('1/0/https://img.acme.com/a.gif' + q).encode(); open(d + '/Cache_Data/%d_0' % i, 'wb').write(struct.pack('<QIIII', 0xfcfb6d1ba7725c30, 5, len(k), 0, 0) + k)
            r = A.evidence(dict(flags=[dict(subject='img.acme.com')]), d, None); s = r['findings'][0]['sent']
            for x in ('2 cached responses', '1 of them carried fields, up to 5 each', 'Text in `t`', 'Page address in `u`', 'Identifier or hash in `ui`', 'Email in `m`'): self.assertIn(x, s)
            for x in ('divorce', u[:8], 'jo@', '1440'): self.assertNotIn(x, json.dumps(r) + A.evidence_report(r))
class Regressions(unittest.TestCase):
    def compare(self, old, new, tweak=None, lookup=None):
        with tempfile.TemporaryDirectory() as r:
            a, b = app(r, '1.0', old), app(r, '2.0', new)
            if tweak: tweak(a, b)
            real, A.lookup = A.lookup, lookup or (lambda h: dict(status='NOERROR', cname=DNS.get(h, []), addr=True))
            try:
                with contextlib.redirect_stdout(io.StringIO()) as o, contextlib.redirect_stderr(io.StringIO()): A.main(['diff', a, b, '--out', r + '/out', '--jobs', '2'])
            finally: A.lookup = real
            with open(r + '/out/report.json') as f: return json.load(f), o.getvalue()
    def test_plain_words_are_not_hashes(self):
        r, _ = self.compare({'app-settings.js': b'1' * 9, 'model-settings.bin': NOISE[:9000]}, {'app-settings.js': b'1' * 9, 'model-settings.bin': NOISE[:9000], 'app-payments.js': b'2' * 9, 'model-keystore.bin': NOISE[9000:20000]})
        self.assertEqual([os.path.basename(x['path']) for x in r['files']['new']], ['app-payments.js', 'model-keystore.bin'])
        self.assertEqual([os.path.basename(x['path']) for x in r['opaque']['new']], ['model-keystore.bin'])
        for h in ('a-CVvHK3Aj.js', 'index.chunk-nracrcbm.js', 'b-lnqqgl7f.js', 'W-DBAPmcru.js'): self.assertIn('#', A.stable('x/' + h), h)
    def test_growing_hash_group_is_reported(self):
        r, t = self.compare({'c-AbC12xYz.js': b'1' * 9}, {'c-AbC12xYz.js': b'1' * 9, 'c-QrS34tUv.js': b'2' * 9}); self.assertEqual(sum(r['files']['groups_grew'].values()), 1); self.assertIn('1 more files under build-hashed names', t)
    def test_moved_opaque_file_is_not_new(self):
        r, _ = self.compare({'a/blob.dat': NOISE}, {'b/blob.dat': NOISE}); self.assertEqual(r['flags'], [])
    def test_opaque_that_became_text(self):
        r, _ = self.compare({'blob.dat': NOISE}, {'blob.dat': b'hello ' * 900}); self.assertEqual(r['opaque']['removed'], []); self.assertEqual(len(r['opaque']['became_plain']), 1)
    def test_damage_is_reported(self):
        def tweak(a, b):
            p = b + '/Contents/Resources/app.asar'; d = open(p, 'rb').read(); open(p, 'wb').write(d[:-30])
            os.makedirs(b + '/Contents/Helpers/H.app'); open(b + '/Contents/Helpers/H.app/Info.plist', 'w').write('junk'); os.symlink('/etc', b + '/Contents/Resources/lnk')
        r, t = self.compare({'a.js': JS}, {'a.js': JS}, tweak); n = ' '.join(r['new']['notes'])
        self.assertIn('truncated', n); self.assertIn('unreadable Contents/Helpers/H.app/Info.plist', n); self.assertIn('Contents/Resources/lnk', r['symlinks']['new']); self.assertIn('WARNING: new build', t)
    def test_second_holder_of_a_permission(self):
        def tweak(a, b):
            for x, hs in ((a, 'P'), (b, 'PQ')):
                for h in hs: os.makedirs(x + '/Contents/Helpers/' + h); plistlib.dump({'NSMicrophoneUsageDescription': 'x'}, open(x + '/Contents/Helpers/%s/Info.plist' % h, 'wb'))
        r, _ = self.compare({'a.js': JS}, {'a.js': JS}, tweak); self.assertEqual(r['permissions']['new'], {}); self.assertEqual(r['permissions']['new_holders'], {'prompt:NSMicrophoneUsageDescription': ['Contents/Helpers/Q/Info.plist']})
    def test_hosts_in_html_bare_names_and_addresses(self):
        r, _ = self.compare({'a.js': JS}, {'a.js': JS, 'index.html': b'<script src="https://cdn.mixpanel.com/x">', 'notice-banner.js': b'h="http://203.0.113.9/x";k="beta.acme.io"'})
        self.assertEqual(r['vendors']['new'], {'Mixpanel (analytics)': 'cdn.mixpanel.com'}); self.assertEqual([x['host'] for x in r['hosts']['new'] if 'app' in x['seen_in']], ['203.0.113.9', 'beta.acme.io', 'cdn.mixpanel.com'])
    def test_failed_lookup_is_a_warning(self):
        r, t = self.compare({'a.js': JS}, {'a.js': JS}, lookup=lambda h: dict(status='NO ANSWER', cname=[], addr=False)); self.assertIn('2 DNS lookups failed', t)
    def test_domains(self):
        self.assertEqual([A.regdom(h) for h in ('api.acme.com.sg', 'a.b.co.uk', 'x.github.io', 'img.zed.dev')], ['acme.com.sg', 'b.co.uk', 'x.github.io', 'zed.dev'])
        self.assertTrue(A.is_brand('zed.dev', {'zed'})); self.assertFalse(A.is_brand('organized.com', {'zed'})); self.assertEqual(A.brand_tokens({'CFBundleIdentifier': 'dev.zed.Zed'}, 'Zed.app'), {'zed'})
    def test_refuses_to_write_into_an_app(self):
        with tempfile.TemporaryDirectory() as r:
            a = app(r, '1.0', {'a.js': JS}); before = tree_hash(a)
            for o in ('--out', '--tmp'):
                with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()) as e: A.main(['survey', a, o, a + '/Contents/Resources/r'])
                self.assertIn('refusing', e.getvalue())
            self.assertEqual(before, tree_hash(a))
    def test_errors_and_tracebacks_are_redacted(self):
        with contextlib.redirect_stderr(io.StringIO()) as e:
            try: raise OSError('/Users/jodoe/jo@acme.com/session_abcdefghijklmn')
            except OSError: A.crash(*sys.exc_info())
            with self.assertRaises(SystemExit): A.main(['diff', '/Users/jodoe/a.app', 'b', 'jo@acme.com'])
        for x in ('jodoe', 'jo@acme.com', 'abcdefghijklmn'): self.assertNotIn(x, e.getvalue())
    def test_more_identifier_formats(self):
        u = '123e4567-e89b-12d3-a456-426614174000'
        for bad, leak in (('local_' + u, u[:8]), ('user_' + u, u[:8]), ('session_abcdefghijklmn', 'abcdefghijklmn'), ('account_id=4815162342', '48151'), ('{"sessionKey": "zzyyxxww"}', 'zzyyxxww'), ('eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIx.abcdef', 'eyJ'),
                          ('01ARZ3NDEKTSV4RRFFQ69G5FAV', '01ARZ'), ('%2FUsers%2Fjodoe%2Fx', 'jodoe'), ("title: 'My divorce'", 'divorce'), ('title=My divorce&x=1', 'divorce')): self.assertNotIn(leak, A.redact(bad), bad)
        self.assertEqual(A.redact('img/logo@2x.png'), 'img/logo@2x.png')
    def test_json_stays_valid(self):
        with tempfile.TemporaryDirectory() as d:
            A.dump(d + '/x.json', {'text': 'the old title:', 'next': 'title', 'n': ['a@b.co']})
            with open(d + '/x.json') as f: self.assertEqual(json.load(f)['n'], ['[email]'])
    def test_cache_path_redacted_before_cut(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(d + '/Cache_Data')
            for i, p in enumerate((b'123e4567-e89b-12d3-a456-426614174000', b'jo.doe@example-company.com')):
                k = b'1/0/https://img.acme.com/' + p; open(d + '/Cache_Data/%d_0' % i, 'wb').write(struct.pack('<QIIII', 0xfcfb6d1ba7725c30, 5, len(k), 0, 0) + k)
                t = A.evidence_report(A.evidence(dict(flags=[dict(subject='img.acme.com')]), d, None)); self.assertNotIn(p[:8].decode(), t)
if __name__ == '__main__': unittest.main()
