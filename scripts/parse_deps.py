"""Parse lockfiles at pinned tags into dependency tables + CycloneDX SBOMs.

Supported: package-lock.json (lockfileVersion 2/3 via "packages", v1 via
"dependencies"), yarn.lock (classic), pnpm-lock.yaml (v6/v9 basic).

Direct vs transitive: a dep is "direct" if its package name appears in the
repo's package.json dependencies/devDependencies/peerDependencies/optionalDependencies.
(Workspaces and exotic layouts are approximated; see README limitations.)
"""
import json, os, re, sys, urllib.request
import yaml

UA = {'User-Agent': 'scorecard-research/1.0'}

def fetch(url, dest):
    if os.path.exists(dest):
        return True
    req = urllib.request.Request(url, headers=UA)
    try:
        with urllib.request.urlopen(req, timeout=120) as r, open(dest, 'wb') as f:
            f.write(r.read())
        return True
    except Exception as e:
        print('  fetch failed', url, e)
        return False

def raw(url):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode('utf-8', 'replace')

# ---------- package-lock.json ----------
def parse_package_lock(text):
    """Return list of {name, version, path, dev}."""
    d = json.loads(text)
    deps = []
    if 'packages' in d:
        for path, meta in d['packages'].items():
            if not path or 'node_modules/' not in path:
                continue
            # last node_modules segment wins for nested copies
            name = path.rsplit('node_modules/', 1)[1]
            ver = meta.get('version')
            if name and ver:
                deps.append({'name': name, 'version': ver,
                             'dev': bool(meta.get('dev'))})
        # dedupe by (name, version, path) already unique; keep nested dupes
        # collapse identical name@version keeping one entry per unique pair
        seen, out = set(), []
        for x in deps:
            k = (x['name'], x['version'])
            if k not in seen:
                seen.add(k)
                out.append(x)
        return out
    # lockfileVersion 1
    def walk(node, prefix=''):
        for name, meta in (node or {}).items():
            ver = meta.get('version')
            if ver:
                yield {'name': name, 'version': ver,
                       'dev': bool(meta.get('dev'))}
            for sub in walk(meta.get('dependencies')):
                yield sub
    return list(walk(d.get('dependencies')))

# ---------- yarn.lock (classic + berry) ----------
def _yarn_spec_name(part):
    part = part.strip().strip('"').strip("'")
    if not part:
        return None
    # yarn classic alias: alias@npm:real@range  -> real name follows npm:
    if '@npm:' in part and not part.startswith('@npm:'):
        head, tail = part.split('@npm:', 1)
        # classic: head is alias, tail starts with real name
        # berry descriptor: name@npm:range -> head IS the name
        # distinguish: berry ranges never contain '@' package names; classic
        # tail contains 'name@range' or '@scope/name@range'
        m = re.match(r'(@[^/@]+/[^@/]+|[^@/\s]+)', tail)
        tailname = m.group(1) if m else ''
        # if tail looks like a bare semver/range (no package-ish token with @),
        # head is the real name (berry); else tail's leading token is real (classic alias)
        if tailname and ('@' in tail[len(tailname):] or '/' in tailname):
            return tailname
        return head
    if part.startswith('@'):
        m = re.match(r'(@[^/@]+/[^@/]+)', part)
        return m.group(1) if m else part
    m = re.match(r'([^@/][^@]*)', part)
    return m.group(1) if m else part

def parse_yarn_lock(text):
    berry = '__metadata:' in text[:4096]
    deps = []
    cur_names, cur = [], {}
    def flush():
        nonlocal cur_names, cur
        res = cur.get('resolution', '')
        ver = cur.get('version')
        if berry:
            # canonical name comes from resolution: "name@npm:X" or "name@workspace:..."
            if 'workspace:' in res or 'link:' in res or 'portal:' in res \
                    or 'patch:' in res or not ver or ver.endswith('use.local'):
                cur_names, cur = [], {}
                return
            m = re.match(r'"?((?:@[^/]+/)?[^@\s]+)@(?:npm|virtual):', res)
            if m:
                names = [m.group(1)]
            else:
                names = cur_names
        else:
            names = cur_names
        if ver and names and names != ['__metadata']:
            for n in names:
                deps.append({'name': n, 'version': ver, 'dev': False})
        cur_names, cur = [], {}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        if not line.startswith((' ', '\t')):
            flush()
            header = line.rstrip(':').strip()
            names = []
            for part in header.split(','):
                n = _yarn_spec_name(part)
                if n:
                    names.append(n)
            cur_names = sorted(set(names))
        else:
            mv = re.match(r'\s+version\s*:?\s+"?([^"\n]+)"?', line)
            if mv:
                cur['version'] = mv.group(1).strip().strip('"')
            mr = re.match(r'\s+resolution\s*:?\s+"?([^"\n]+)"?', line)
            if mr:
                cur['resolution'] = mr.group(1).strip().strip('"')
    flush()
    seen, out = set(), []
    for x in deps:
        k = (x['name'], x['version'])
        if k not in seen:
            seen.add(k); out.append(x)
    return out

# ---------- pnpm-lock.yaml ----------
def parse_pnpm_lock(text):
    deps = []
    pkgs = {}
    for d in yaml.safe_load_all(text):
        if isinstance(d, dict):
            pkgs.update(d.get('packages') or {})
    for key, meta in pkgs.items():
        # pnpm v6+: /name@version ; pnpm v5: /name/version ; scoped variants too
        k = key.lstrip('/')
        name = ver = None
        if k.startswith('@'):
            seg = k.split('/')
            if len(seg) >= 3:
                name = seg[0] + '/' + seg[1]
                rest = seg[2]
            elif len(seg) == 2 and '@' in seg[1]:
                nm, rest = seg[1].split('@', 1)
                name = seg[0] + '/' + nm
            else:
                continue
        else:
            m = re.match(r'([^@/]+)[/@](.+)$', k)
            if not m:
                continue
            name, rest = m.groups()
        if name is None or rest is None:
            continue
        ver = rest.lstrip('@').split('(')[0].split('_')[0]
        if ver:
            deps.append({'name': name, 'version': ver,
                         'dev': bool(meta.get('dev'))})
    seen, out = set(), []
    for x in deps:
        k = (x['name'], x['version'])
        if k not in seen:
            seen.add(k); out.append(x)
    return out

def parse_package_json_deps(text):
    """Return (prod_names, dev_names) from package.json."""
    try:
        d = json.loads(text)
    except Exception:
        return set(), set()
    prod = set()
    for k in ('dependencies', 'peerDependencies', 'optionalDependencies'):
        prod.update((d.get(k) or {}).keys())
    dev = set((d.get('devDependencies') or {}).keys())
    return prod, dev

def parse_pnpm_importers(text):
    """Return (prod_names, dev_names) across all pnpm workspace importers."""
    try:
        d = yaml.safe_load(text)
    except Exception:
        return set(), set()
    prod, dev = set(), set()
    imps = (d or {}).get('importers')
    if imps:
        entries = imps.values()
    else:
        # pnpm v5 single-package layout: deps at top level
        entries = [d]
    for imp in entries:
        if not isinstance(imp, dict):
            continue
        for sect, target in (('dependencies', prod), ('optionalDependencies', prod),
                             ('devDependencies', dev)):
            target.update((imp.get(sect) or {}).keys())
    return prod, dev

def purl(name, version):
    if name.startswith('@'):
        scope, _, pkg = name.partition('/')
        return f'pkg:npm/{scope}%2F{pkg}@{version}'
    return f'pkg:npm/{name}@{version}'

def write_cyclonedx(path, components):
    doc = {
        'bomFormat': 'CycloneDX', 'specVersion': '1.5',
        'version': 1,
        'components': [{
            'type': 'library',
            'name': c['name'],
            'version': c['version'],
            'purl': purl(c['name'], c['version']),
            **({'scope': 'excluded'} if c.get('dev') else {}),
        } for c in components],
    }
    json.dump(doc, open(path, 'w'), indent=1)

def process_repo(repo_dir, out_dir, lockfile, project):
    """Parse lockfile in repo_dir; write deps json + cyclonedx sbom."""
    safe = project.replace('/', '__')
    text = None
    lpath = os.path.join(repo_dir, lockfile)
    # lockfile may live in a subdir for monorepos; check root first
    candidates = [lpath]
    if not os.path.exists(lpath):
        for root, dirs, files in os.walk(repo_dir):
            depth = root[len(repo_dir):].count(os.sep)
            if depth > 2:
                dirs[:] = []
                continue
            if lockfile in files:
                candidates.append(os.path.join(root, lockfile))
    lpath = next((c for c in candidates if os.path.exists(c)), None)
    if not lpath:
        return None, 'lockfile not found in clone'
    text = open(lpath, encoding='utf-8', errors='replace').read()

    if lockfile == 'package-lock.json':
        deps = parse_package_lock(text)
    elif lockfile == 'yarn.lock':
        deps = parse_yarn_lock(text)
    elif lockfile == 'pnpm-lock.yaml':
        deps = parse_pnpm_lock(text)
    else:
        return None, f'unsupported lockfile {lockfile}'
    if not deps:
        return None, 'lockfile parsed to 0 deps'

    # package.json at same dir for direct-dep detection; dev classification:
    # package-lock dev flag is authoritative; yarn/pnpm use devDeps names
    # (minus names that also appear as prod deps).
    pj = os.path.join(os.path.dirname(lpath), 'package.json')
    prod_names, dev_names = (set(), set())
    if os.path.exists(pj):
        prod_names, dev_names = parse_package_json_deps(
            open(pj, encoding='utf-8', errors='replace').read())
    if lockfile == 'pnpm-lock.yaml':
        ip, idv = parse_pnpm_importers(text)
        prod_names |= ip
        dev_names |= idv
    direct_names = prod_names | dev_names
    seen = set()
    out_deps = []
    for d in deps:
        k = (d['name'], d['version'])
        if k in seen:
            continue
        seen.add(k)
        d['direct'] = d['name'] in direct_names
        if lockfile == 'package-lock.json':
            d['dev'] = bool(d.get('dev'))
        else:
            d['dev'] = d['name'] in dev_names and d['name'] not in prod_names
        d['purl'] = purl(d['name'], d['version'])
        out_deps.append(d)

    os.makedirs(out_dir, exist_ok=True)
    write_cyclonedx(os.path.join(out_dir, f'{safe}.cdx.json'), out_deps)
    with open(os.path.join(out_dir, f'{safe}.deps.json'), 'w') as f:
        json.dump({'project': project, 'lockfile': lockfile,
                   'lockfile_path': os.path.relpath(lpath, repo_dir),
                   'deps': out_deps}, f)
    return out_deps, None
