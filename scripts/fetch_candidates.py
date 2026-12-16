"""Fetch candidate npm packages from the npm registry search API and map them
to GitHub repositories."""
import json, os, re, urllib.request, urllib.parse, time, sys

OUT = 'data/candidates_raw.json'

def get(url, retries=3):
    req = urllib.request.Request(url, headers={'User-Agent': 'scorecard-research/1.0'})
    for i in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.load(r)
        except Exception:
            if i == retries - 1:
                raise
            time.sleep(2 * (i + 1))

def github_repo(url):
    if not url:
        return None
    m = re.search(r'github\.com[:/]([^/]+/[^/.]+?)(?:\.git)?$', url.replace('git+', ''))
    if m:
        repo = m.group(1).rstrip('/')
        return repo[:-4] if repo.endswith('.git') else repo
    m = re.search(r'github\.com/([^/]+/[^/]+)', url)
    return m.group(1).rstrip('/') if m else None

def main():
    max_pages = int(sys.argv[1]) if len(sys.argv) > 1 else 8
    stars = sys.argv[2] if len(sys.argv) > 2 else '>1000'
    start_page = int(sys.argv[3]) if len(sys.argv) > 3 else 0
    repos = {}
    if os.path.exists(OUT):
        for x in json.load(open(OUT)):
            repos[x['repo'].lower()] = x
    pkgs = []
    for page in range(start_page, start_page + max_pages):
        q = urllib.parse.quote(f'stars:{stars}')
        d = get(f'https://registry.npmjs.org/-/v1/search?text={q}&size=250&from={page*250}')
        objs = d['objects']
        pkgs += [o['package'] for o in objs]
        print('page', page, 'got', len(objs), flush=True)
        if len(objs) < 250:
            break
        time.sleep(0.3)

    new = 0
    for p in pkgs:
        repo = github_repo(p.get('links', {}).get('repository') or '')
        if repo:
            key = repo.lower()
            if key not in repos:
                new += 1
            repos.setdefault(key, {'repo': repo, 'pkgs': []})['pkgs'].append(p['name'])
    json.dump(list(repos.values()), open(OUT, 'w'), indent=1)
    print('packages:', len(pkgs), 'new repos:', new, 'total repos:', len(repos))

if __name__ == '__main__':
    main()
