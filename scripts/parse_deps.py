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

# ---------- yarn.lock (classic) ----------
def parse_yarn_lock(text):
    deps = []
    # entries: header lines ending with ':' then indented key: value pairs
    cur_names, cur = [], {}
    def flush():
        nonlocal cur_names, cur
        if cur.get('version') and cur_names:
            for n in cur_names:
                deps.append({'name': n, 'version': cur['version'],
                             'dev': False})
        cur_names, cur = [], {}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        if not line.startswith((' ', '\t')):
            # new entry header, e.g.  name@^1.0.0, name@npm:other:
            flush()
            header = line.rstrip(':')
            # extract bare package names from comma-separated specs
            names = []
            for part in header.split(','):
                part = part.strip().strip('"').strip("'")
                if not part:
                    continue
                # strip leading @scope? keep scope; cut at first @version sep
                if part.startswith('@'):
                    m = re.match(r'(@[^/@]+/[^@/]+)', part)
                    names.append(m.group(1) if m else part)
                else:
                    m = re.match(r'([^@/][^@]*)', part)
                    names.append(m.group(1) if m else part)
            cur_names = sorted(set(names))
        else:
            m = re.match(r'\s+version\s+"?([^"\n]+)"?', line)
            if m:
                cur['version'] = m.group(1).strip()
    flush()
    # dedupe name@version
    seen, out = set(), []
    for x in deps:
        k = (x['name'], x['version'])
        if k not in seen:
            seen.add(k); out.append(x)
    return out

# ---------- pnpm-lock.yaml ----------
def parse_pnpm_lock(text):
    d = yaml.safe_load(text)
    deps = []
    pkgs = (d or {}).get('packages') or {}
    for key, meta in pkgs.items():
        # key like /name@version or /@scope/name@version(peers...)
        m = re.match(r'^/?((?:@[^/]+/)?[^@/]+)@(.+)$', key)
        if not m:
            continue
        name, ver = m.group(1), m.group(2)
        ver = ver.split('(')[0]  # strip peer suffix
        deps.append({'name': name, 'version': ver, 'dev': False})
    seen, out = set(), []
    for x in deps:
        k = (x['name'], x['version'])
        if k not in seen:
            seen.add(k); out.append(x)
    return out

def parse_package_json_deps(text):
    try:
        d = json.loads(text)
    except Exception:
        return set()
    names = set()
    for k in ('dependencies', 'devDependencies', 'peerDependencies',
              'optionalDependencies'):
        names.update((d.get(k) or {}).keys())
    return names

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

    # package.json at same dir for direct-dep detection
    pj = os.path.join(os.path.dirname(lpath), 'package.json')
    direct_names = parse_package_json_deps(open(pj, encoding='utf-8', errors='replace').read()) \
        if os.path.exists(pj) else set()
    # keep first-seen order; mark direct
    seen = set()
    out_deps = []
    for d in deps:
        k = (d['name'], d['version'])
        if k in seen:
            continue
        seen.add(k)
        d['direct'] = d['name'] in direct_names
        d['purl'] = purl(d['name'], d['version'])
        out_deps.append(d)

    os.makedirs(out_dir, exist_ok=True)
    write_cyclonedx(os.path.join(out_dir, f'{safe}.cdx.json'), out_deps)
    with open(os.path.join(out_dir, f'{safe}.deps.json'), 'w') as f:
        json.dump({'project': project, 'lockfile': lockfile,
                   'lockfile_path': os.path.relpath(lpath, repo_dir),
                   'deps': out_deps}, f)
    return out_deps, None
