"""Clone selected repos at their pinned tag and parse lockfiles into deps +
CycloneDX SBOMs. Reads data/selected_repos.json (output of select step).
"""
import json, os, subprocess, sys
from parse_deps import process_repo, fetch

def main():
    sel = json.load(open('data/selected_repos.json'))
    run_date = sys.argv[1] if len(sys.argv) > 1 else 'unknown'
    os.makedirs('repos', exist_ok=True)
    os.makedirs('sboms', exist_ok=True)
    results = []
    for r in sel:
        repo, tag = r['repo'], r['tag']
        safe = repo.replace('/', '__')
        dest = f'repos/{safe}'
        ok = True
        if not os.path.exists(os.path.join(dest, '.git')):
            p = subprocess.run(
                ['git', '-c', 'core.longpaths=true', 'clone', '--depth', '1',
                 '--branch', tag, f'https://github.com/{repo}.git', dest],
                capture_output=True, text=True, timeout=900)
            if p.returncode != 0:
                print('clone failed', repo, tag, p.stderr[-200:])
                ok = False
        elif not os.path.exists(os.path.join(dest, r['lockfile'])):
            # previous clone may have failed checkout (long paths) - repair
            subprocess.run(['git', '-C', dest, '-c', 'core.longpaths=true',
                            'checkout', '-f', 'HEAD'],
                           capture_output=True, text=True, timeout=600)
        sha = None
        if ok:
            sha = subprocess.run(['git', '-C', dest, 'rev-parse', 'HEAD'],
                                 capture_output=True, text=True).stdout.strip()
        try:
            deps, err = (None, 'clone failed') if not ok else \
                process_repo(dest, 'sboms', r['lockfile'], repo)
        except Exception as e:
            deps, err = None, f'parse error: {e}'
        results.append({'repo': repo, 'tag': tag, 'sha': sha,
                        'lockfile': r['lockfile'], 'scorecard': r['scorecard'],
                        'pkgs': r.get('pkgs'), 'run_date': run_date,
                        'n_deps': len(deps) if deps else 0,
                        'error': err})
        print(repo, tag, sha[:8] if sha else '-',
              f'{len(deps)} deps' if deps else f'ERR {err}', flush=True)
    json.dump(results, open('data/project_deps.json', 'w'), indent=1)
    print('done:', sum(1 for x in results if x['n_deps']), '/', len(results))

if __name__ == '__main__':
    main()
