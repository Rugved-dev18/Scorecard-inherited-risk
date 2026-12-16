"""Select 30 repos stratified by Scorecard aggregate score (>=8, 5-8, <5).
For each scored candidate repo: check GitHub metadata, latest release tag,
and presence of package-lock.json / yarn.lock / pnpm-lock.yaml at that tag.
Caches GitHub API responses under data/github_cache/."""
import json, os, sys, time
from github_api import github_token, api

CACHE = 'data/github_cache'
LOCKFILES = ['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml']

def cached(key, fn):
    os.makedirs(CACHE, exist_ok=True)
    path = os.path.join(CACHE, key.replace('/', '__') + '.json')
    if os.path.exists(path):
        return json.load(open(path))
    d = fn()
    if d is not None:
        json.dump(d, open(path, 'w'))
    time.sleep(0.1)
    return d

def main():
    token = github_token()
    res = json.load(open('data/scorecard_results.json'))
    scored = [r for r in res if r['scorecard']]

    def band(s):
        return 'hi' if s >= 8 else 'mid' if s >= 5 else 'lo'

    # order: process hi/mid fully, lo until enough candidates found
    order = {'hi': [], 'mid': [], 'lo': []}
    for r in scored:
        order[band(r['scorecard']['score'])].append(r)
    # within band, prefer more stars later; for now keep scorecard order
    # process lo band but cap at first N repos to save API calls
    lo_cap = int(sys.argv[1]) if len(sys.argv) > 1 else 200
    process = order['hi'] + order['mid'] + order['lo'][:lo_cap]
    print('processing', len(process), 'repos', flush=True)

    out = []
    for i, r in enumerate(process):
        repo = r['repo']
        info = cached('repo_' + repo, lambda: api(f'https://api.github.com/repos/{repo}', token))
        if not info:
            continue
        rel = cached('rel_' + repo, lambda: api(f'https://api.github.com/repos/{repo}/releases/latest', token))
        tag = rel['tag_name'] if rel else None
        lockfile = None
        if tag:
            for lf in LOCKFILES:
                f = cached(f'lf_{repo}_{lf}_{tag}',
                           lambda lf=lf: api(
                               f'https://api.github.com/repos/{repo}/contents/{lf}?ref={tag}', token))
                if isinstance(f, dict) and f.get('type') == 'file':
                    lockfile = lf
                    break
        out.append({'repo': repo, 'pkgs': r['pkgs'],
                    'scorecard': r['scorecard'], 'band': band(r['scorecard']['score']),
                    'stars': info.get('stargazers_count'),
                    'default_branch': info.get('default_branch'),
                    'tag': tag, 'lockfile': lockfile})
        if (i + 1) % 50 == 0:
            print(i + 1, 'done', flush=True)
    json.dump(out, open('data/repo_candidates.json', 'w'), indent=1)

    for b in ('hi', 'mid', 'lo'):
        ok = [x for x in out if x['band'] == b and x['tag'] and x['lockfile']]
        print(b, 'eligible:', len(ok), 'of', len([x for x in out if x['band'] == b]))

if __name__ == '__main__':
    main()
