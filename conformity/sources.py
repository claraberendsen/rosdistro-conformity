"""rosdistro distributions, their repositories' current commits, and checkouts."""
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit('conformity needs PyYAML: apt install python3-yaml (or pip install pyyaml)')

DEFAULT_INDEX = 'https://raw.githubusercontent.com/ros/rosdistro/master'
# git ls-remote errors not worth retrying
PERMANENT = ('not found', 'could not read Username', 'does not appear to be a git repository',
             'Authentication failed')
# What a rosdistro entry may hold. Its values become git arguments and folder names, so
# nothing may start with a dash (a git option) or leave its folder (../). file:// is for
# local indexes and tests; the daily workflow only lets git use https.
NAME = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]*')
URL = re.compile(r'(https|file)://\S+')
VERSION = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_./+-]*')
DEFAULT_CORE = 'https://raw.githubusercontent.com/ros2/ros2/{distro}/ros2.repos'


def read(location):
    """Text of a local file or a URL."""
    if Path(location).expanduser().is_file():
        return Path(location).expanduser().read_text()
    with urllib.request.urlopen(location, timeout=60) as r:
        return r.read().decode()


def index_file(index, path):
    if Path(index).expanduser().is_dir():
        return (Path(index).expanduser() / path).read_text()
    return read(f'{index.rstrip("/")}/{path}')


def load_distribution(index, distro):
    return yaml.safe_load(index_file(index, f'{distro}/distribution.yaml'))


def active_distros(index):
    """ROS 2 distributions that aren't end-of-life (rolling and prereleases included)."""
    distributions = yaml.safe_load(index_file(index, 'index-v4.yaml'))['distributions']
    return sorted(name for name, d in distributions.items()
                  if NAME.fullmatch(name) and d.get('distribution_type') == 'ros2'
                  and d.get('distribution_status') != 'end-of-life')


def _norm_url(url):
    url = url.lower().rstrip('/')
    return url[:-4] if url.endswith('.git') else url


def core_repositories(location, dist):
    """Names of the distribution's repositories listed in a vcs .repos file (by URL)."""
    try:
        listed = yaml.safe_load(read(location)).get('repositories', {})
    except Exception as e:  # network or format problem: no core marking, but say so
        print(f'  could not read core repositories from {location}: {e}', file=sys.stderr)
        return None
    by_url = {_norm_url(r['source']['url']): name
              for name, r in dist.get('repositories', {}).items() if r.get('source')}
    return {by_url[u] for u in (_norm_url(e.get('url', '')) for e in listed.values())
            if u in by_url}


def invalid(name, src):
    """Why a git source entry can't be used safely, or None."""
    if not NAME.fullmatch(name):
        return 'invalid repository name'
    if not URL.fullmatch(str(src.get('url'))):
        return 'invalid source url (only https is supported)'
    if src.get('version') is not None and not VERSION.fullmatch(str(src['version'])):
        return 'invalid source version'
    return None


def sources(dist):
    """{name: {url, version}} for git sources; {name: reason} for the rest."""
    picked, skipped = {}, {}
    for name, repo in sorted(dist.get('repositories', {}).items()):
        src = repo.get('source')
        if not src:
            skipped[name] = 'no source entry'
        elif src.get('type') != 'git':
            skipped[name] = f'source type {src.get("type")}'
        elif invalid(name, src):
            skipped[name] = invalid(name, src)
        else:
            picked[name] = {'url': src['url'], 'version': src.get('version')}
    return picked, skipped


def git(*args, cwd=None, timeout=600):
    try:
        return subprocess.run(['git', *args], cwd=cwd, capture_output=True, text=True,
                              timeout=timeout,
                              env={**os.environ, 'GIT_TERMINAL_PROMPT': '0',
                                   'GIT_ASKPASS': 'true', 'SSH_ASKPASS': 'true'})
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(args, 1, '', f'git {args[0]}: timed out')


def _error(res, fallback):
    lines = [line for line in res.stderr.strip().splitlines() if line.strip()]
    return lines[-1] if lines else fallback


def remote_head(url, version):
    """(commit, None) for the branch or tag, or (None, error). No clone needed."""
    refs = [f'refs/heads/{version}', f'refs/tags/{version}'] if version else ['HEAD']
    for attempt in range(3):  # many parallel requests: GitHub drops a few, retry those
        res = git('ls-remote', '--', url, *refs, timeout=120)
        if res.returncode == 0 or any(m in res.stderr for m in PERMANENT):
            break
        time.sleep(2 + 4 * attempt)
    if res.returncode != 0:
        return None, _error(res, 'git ls-remote failed')
    found = {}
    for line in res.stdout.splitlines():
        sha, _, ref = line.partition('\t')
        found[ref] = sha
    for ref in refs:
        if ref in found:
            # an annotated tag: its peeled entry (^{}) names the commit
            return found.get(ref + '^{}', found[ref]), None
    return None, f'no branch or tag {version!r}'


def local_head(path):
    res = git('rev-parse', 'HEAD', cwd=path)
    return res.stdout.strip() if res.returncode == 0 else None


def checkout(path, url, version, commit=None):
    """Shallow checkout of url@version at path. Returns (commit, None) or (None, error).

    Reuses an existing clone of the same URL (fetching only the new commit); anything else
    at path is replaced.
    """
    path = Path(path)
    if (path / '.git').is_dir():
        if commit and local_head(path) == commit:
            return commit, None
        same = git('remote', 'get-url', 'origin', cwd=path).stdout.strip()
        if _norm_url(same) == _norm_url(url):
            res = git('fetch', '--quiet', '--depth', '1', '--no-tags', '--', 'origin',
                      version or 'HEAD', cwd=path)
            if res.returncode == 0:
                res = git('checkout', '--quiet', '--force', 'FETCH_HEAD', cwd=path)
                if res.returncode == 0:
                    return local_head(path), None
    if path.exists():
        shutil.rmtree(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    args = ['clone', '--quiet', '--depth', '1', '--no-tags']
    if version:
        args += ['--branch', version]
    res = git(*args, '--', url, str(path))
    if res.returncode != 0:
        shutil.rmtree(path, ignore_errors=True)
        return None, _error(res, 'git clone failed')
    return local_head(path), None
