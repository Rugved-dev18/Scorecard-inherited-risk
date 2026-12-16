"""Shared helpers: GitHub token from git credential manager, authenticated API."""
import json, subprocess, urllib.request, urllib.error, time

def github_token():
    p = subprocess.run(
        ['git', 'credential', 'fill'],
        input='protocol=https\nhost=github.com\n\n',
        capture_output=True, text=True)
    for line in p.stdout.splitlines():
        if line.startswith('password='):
            return line.split('=', 1)[1]
    return None

def api(url, token=None, retries=3, raw=False):
    headers = {'User-Agent': 'scorecard-research/1.0',
               'Accept': 'application/vnd.github+json'}
    if token:
        headers['Authorization'] = f'Bearer {token}'
    for i in range(retries):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=30) as r:
                data = r.read()
                return data if raw else json.loads(data)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            if e.code in (403, 429) and i < retries - 1:
                wait = int(e.headers.get('Retry-After', 30))
                time.sleep(min(wait, 120))
                continue
            if i == retries - 1:
                return None
        except Exception:
            if i == retries - 1:
                return None
            time.sleep(2 * (i + 1))
    return None

def repo_file_exists(owner_repo, path, token, ref=None):
    """Return True/False/None if file exists at ref (default branch if None)."""
    url = f'https://api.github.com/repos/{owner_repo}/contents/{path}'
    if ref:
        url += f'?ref={ref}'
    d = api(url, token)
    if d is None:
        # distinguish 404 (absent) from error: try directory listing fallback
        return None
    return isinstance(d, dict) and d.get('type') == 'file' or isinstance(d, list)
