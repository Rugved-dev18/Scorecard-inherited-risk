"""Map npm package names -> GitHub repos via the npm registry `repository`
field, then fetch OpenSSF Scorecard results for those repos.

Outputs:
  data/dep_repo_map.json      {npm_name: {repo, scorecard_score, checks,...} | null}
  data/dep_scorecards/        cached scorecard API responses per dep repo
"""
import json, os, re, sys, time, urllib.request, urllib.error
from github_api import api, github_token

UA = {'User-Agent': 'scorecard-research/1.0'}
SC_DIR = 'data/dep_scorecards'
REG_DIR = 'data/registry_cache'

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

def registry_repo(name):
    """Return github repo for npm package name, cached."""
    os.makedirs(REG_DIR, exist_ok=True)
    safe = name.replace('/', '%2f') + '.json'
    path = os.path.join(REG_DIR, safe)
    if os.path.exists(path):
        return json.load(open(path))
    # scoped names need URL-encoding
    enc = urllib.request.quote(name, safe='@')
    d = get_json(f'https://registry.npmjs.org/{enc}')
    repo = None
    if d:
        repo = github_repo_from_url((d.get('repository') or {}).get('url', ''))
    json.dump({'name': name, 'repo': repo}, open(path, 'w'))
    time.sleep(0.05)
    return {'name': name, 'repo': repo}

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

    token = github_token()
    os.makedirs(SC_DIR, exist_ok=True)
    out_path = 'data/dep_repo_map.json'
    mapping = json.load(open(out_path)) if os.path.exists(out_path) else {}

    for i, name in enumerate(names):
        if name in mapping:
            continue
        info = registry_repo(name)
        repo = info['repo']
        entry = {'repo': repo, 'scorecard': None}
        if repo:
            safe = repo.replace('/', '__')
            spath = os.path.join(SC_DIR, safe + '.json')
            if os.path.exists(spath):
                d = json.load(open(spath))
            else:
                code_data = api(f'https://api.scorecard.dev/projects/github.com/{repo}', None)
                # note: api() adds github accept header; scorecard ignores it
                d = code_data
                if d:
                    json.dump(d, open(spath, 'w'))
                time.sleep(0.1)
            entry['scorecard'] = d
        mapping[name] = entry
        if (i + 1) % 100 == 0:
            mapped = sum(1 for v in mapping.values() if v['repo'])
            scored = sum(1 for v in mapping.values() if v['scorecard'])
            print(f'{i+1}/{len(names)} mapped={mapped} scored={scored}', flush=True)
            json.dump(mapping, open(out_path, 'w'))
    json.dump(mapping, open(out_path, 'w'))
    mapped = sum(1 for v in mapping.values() if v['repo'])
    scored = sum(1 for v in mapping.values() if v['scorecard'])
    print('done. mapped repos:', mapped, 'with scorecard:', scored)

if __name__ == '__main__':
    main()
