"""Map npm package names -> GitHub repos via the npm registry `repository`
field (abbreviated metadata), then fetch OpenSSF Scorecard results for those
repos. Parallelized; all responses cached.

Outputs:
  data/dep_repo_map.json      {npm_name: {repo, scorecard} | {repo: None}}
  data/dep_scorecards/        cached scorecard API responses per dep repo
"""
import json, os, re, sys, time, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor

SC_DIR = 'data/dep_scorecards'
REG_DIR = 'data/registry_cache'
UA = {'User-Agent': 'scorecard-research/1.0',
      'Accept': 'application/vnd.npm.install-v1+json'}

def get_json(url, headers=None, retries=3):
    req = urllib.request.Request(url, headers=headers or UA)
    for i in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            if i == retries - 1:
                return None
            time.sleep(2 * (i + 1))
        except Exception:
            if i == retries - 1:
                return None
            time.sleep(2 * (i + 1))
    return None

def github_repo_from_url(url):
    if not url or not isinstance(url, str):
        return None
    url = url.strip().replace('git+', '').replace('git://', 'https://')
    url = url.split('#')[0].split('?')[0]
    m = re.search(r'github\.com[:/]([^/]+/[^/.]+?)(?:\.git)?$', url)
    if m:
        repo = m.group(1).rstrip('/')
        return repo[:-4] if repo.endswith('.git') else repo
    m = re.search(r'github\.com/([^/]+/[^/]+)', url)
    return m.group(1).rstrip('/') if m else None

def repo_from_doc(d):
    """repository.url from the /latest manifest (small, per-version)."""
    if not d:
        return None
    repo = d.get('repository')
    if isinstance(repo, dict):
        repo = repo.get('url')
    return github_repo_from_url(repo)

def registry_repo(name):
    os.makedirs(REG_DIR, exist_ok=True)
    path = os.path.join(REG_DIR, urllib.request.quote(name, safe='') + '.json')
    if os.path.exists(path):
        return json.load(open(path))
    enc = urllib.request.quote(name, safe='@').replace('%40', '@')
    # scoped names: registry wants @scope%2fname for full doc, but /latest
    # accepts @scope/name too? use encoded slash to be safe
    enc_latest = urllib.request.quote(name, safe='')
    d = get_json(f'https://registry.npmjs.org/{enc_latest}/latest')
    repo = repo_from_doc(d)
    if repo is None:
        # fallback: abbreviated full doc -> repository of latest version
        d = get_json(f'https://registry.npmjs.org/{urllib.request.quote(name, safe="@")}',
                     headers={'User-Agent': 'scorecard-research/1.0'})
        if d:
            dv = d.get('dist-tags', {}).get('latest')
            ver = (d.get('versions') or {}).get(dv) or {}
            r = ver.get('repository')
            repo = github_repo_from_url(r.get('url') if isinstance(r, dict) else r)
    out = {'name': name, 'repo': repo}
    json.dump(out, open(path, 'w'))
    return out

def fetch_scorecard(repo):
    safe = repo.replace('/', '__')
    spath = os.path.join(SC_DIR, safe + '.json')
    if os.path.exists(spath):
        return repo, json.load(open(spath))
    d = get_json(f'https://api.scorecard.dev/projects/github.com/{repo}',
                 headers={'User-Agent': 'scorecard-research/1.0'})
    if d:
        os.makedirs(SC_DIR, exist_ok=True)
        json.dump(d, open(spath, 'w'))
    time.sleep(0.05)
    return repo, d

def main():
    projects = json.load(open('data/project_deps.json'))
    names = set()
    for p in projects:
        fn = f"sboms/{p['repo'].replace('/', '__')}.deps.json"
        if os.path.exists(fn):
            for d in json.load(open(fn))['deps']:
                names.add(d['name'])
    names = sorted(names)
    print('unique package names:', len(names), flush=True)

    out_path = 'data/dep_repo_map.json'
    mapping = json.load(open(out_path)) if os.path.exists(out_path) else {}
    todo = [n for n in names if n not in mapping]
    print('to map:', len(todo), flush=True)

    with ThreadPoolExecutor(max_workers=32) as ex:
        for i, info in enumerate(ex.map(registry_repo, todo)):
            mapping[info['name']] = {'repo': info['repo'], 'scorecard': None}
            if (i + 1) % 500 == 0:
                print('mapped', i + 1, '/', len(todo), flush=True)
                json.dump(mapping, open(out_path, 'w'))
    json.dump(mapping, open(out_path, 'w'))

    repos = sorted({v['repo'] for v in mapping.values() if v['repo']})
    print('unique dep repos:', len(repos), flush=True)
    sc_cache = {}
    done = 0
    with ThreadPoolExecutor(max_workers=10) as ex:
        for repo, d in ex.map(fetch_scorecard, repos):
            sc_cache[repo] = d
            done += 1
            if done % 300 == 0:
                print('scorecard', done, '/', len(repos), flush=True)
    for v in mapping.values():
        if v['repo']:
            v['scorecard'] = sc_cache.get(v['repo'])
    json.dump(mapping, open(out_path, 'w'))
    mapped = sum(1 for v in mapping.values() if v['repo'])
    scored = sum(1 for v in mapping.values() if v['scorecard'])
    print('done. mapped repos:', mapped, 'with scorecard:', scored)

if __name__ == '__main__':
    main()
