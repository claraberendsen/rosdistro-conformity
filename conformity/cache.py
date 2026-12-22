"""Read Format 3 ``rosdistro`` extended caches for completely offline conformity runs.

A Format 3 extended cache built with the ``manifest_facts`` and ``code_dependencies``
``rosdistro.resource_scanners`` plugins installed carries every fact ``conformity``
needs (distribution metadata, repository commits, failure records, package manifests
with original line numbers, ``include/`` layouts, and static CMake/C++ references), so
evaluating a distribution requires neither git checkouts nor network access.
"""
import gzip
import json
from pathlib import Path

REQUIRED_RESOURCES = ('manifest_facts', 'include_layout', 'code_references')


def load_cache(path):
    """Load and validate a local Format 3 rosdistro extended cache (.json or .json.gz)."""
    path = Path(path).expanduser()
    if not path.is_file():
        raise FileNotFoundError(f'rosdistro cache not found: {path}')
    raw = path.read_bytes()
    if path.suffix == '.gz' or raw[:2] == b'\x1f\x8b':
        raw = gzip.decompress(raw)
    try:
        data = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, ValueError) as e:
        raise ValueError(f'unreadable rosdistro cache {path}: {e}') from None
    if not isinstance(data, dict) or data.get('type') != 'cache':
        raise ValueError(f'{path} is not a rosdistro cache file')
    version = data.get('version')
    if version != 3:
        raise ValueError(
            f'{path} uses rosdistro cache format version {version!r}; '
            'conformity requires a Format 3 extended cache'
        )
    if not isinstance(data.get('repositories'), dict):
        raise ValueError(f'{path} has no "repositories" mapping')
    return data


def resolve_cache_path(cache_spec, distro):
    """Resolve *cache_spec* (file path, directory, or ``{distro}`` template) for *distro*."""
    spec_str = str(cache_spec)
    if '{distro}' in spec_str:
        candidate = Path(spec_str.format(distro=distro)).expanduser()
        if candidate.is_file():
            return candidate
        raise FileNotFoundError(f'rosdistro cache for {distro!r} not found: {candidate}')

    p = Path(spec_str).expanduser()
    if p.is_dir():
        for suffix in ('-extended-cache.json.gz', '-extended-cache.json'):
            candidate = p / f'{distro}{suffix}'
            if candidate.is_file():
                return candidate
        raise FileNotFoundError(
            f'no {distro}-extended-cache.json[.gz] found in {p}'
        )
    if p.is_file():
        return p
    raise FileNotFoundError(f'rosdistro cache not found: {p}')


def discover_distros(cache_spec):
    """Discover distribution names from a local cache file or directory (offline)."""
    spec_str = str(cache_spec)
    if '{distro}' in spec_str:
        raise ValueError(
            'distribution names must be specified when --cache uses a {distro} template'
        )
    p = Path(spec_str).expanduser()
    if p.is_file():
        data = load_cache(p)
        name = data.get('name')
        if not name:
            raise ValueError(f'{p} has no distribution "name"')
        return [name]
    if not p.is_dir():
        raise FileNotFoundError(f'rosdistro cache not found: {p}')

    by_distro = {}
    for pattern in ('*-extended-cache.json.gz', '*-extended-cache.json'):
        for candidate in sorted(p.glob(pattern)):
            try:
                data = load_cache(candidate)
            except (OSError, ValueError):
                continue
            name = data.get('name')
            if name and name not in by_distro:
                by_distro[name] = data

    active = [
        name for name, data in sorted(by_distro.items())
        if data.get('distribution_type') in (None, 'ros2')
        and data.get('distribution_status') != 'end-of-life'
    ]
    return active


def check_required_resources(data, path=None):
    """Verify the cache was built with the conformity resource scanner plugins enabled."""
    cfg = data.get('config') if isinstance(data.get('config'), dict) else {}
    src_res = cfg.get('source_package_resources') if isinstance(cfg.get('source_package_resources'), dict) else {}
    missing = [
        res for res in REQUIRED_RESOURCES
        if not (isinstance(src_res.get(res), dict) and src_res[res].get('enabled'))
    ]
    if missing:
        where = f' ({path})' if path else ''
        raise RuntimeError(
            f'rosdistro cache{where} is missing required conformity resources: '
            f'{", ".join(missing)}. Install rosdistro-conformity so its '
            'rosdistro.resource_scanners plugins are registered and rebuild the '
            'extended cache with rosdistro_build_cache --extended.'
        )


def distribution_from_cache(data):
    """Build a distribution.yaml-shaped dict from a Format 3 cache's repository entries."""
    repos = {}
    for repo_name, entry in (data.get('repositories') or {}).items():
        if isinstance(entry, dict) and isinstance(entry.get('distribution'), dict):
            repos[repo_name] = entry['distribution']
    return {'repositories': repos}


def condition_env(data, distro):
    """REP 149 condition environment derived from cache metadata (defaults to ROS 2 / Python 3)."""
    dist_type = data.get('distribution_type')
    ros_version = '1' if dist_type == 'ros1' else '2'
    py_ver = data.get('python_version')
    py_str = str(py_ver) if py_ver and not isinstance(py_ver, bool) else '3'
    return {
        'ROS_VERSION': ros_version,
        'ROS_DISTRO': distro,
        'ROS_PYTHON_VERSION': py_str,
    }


def extract_repo_from_cache(repo_name, repo_entry):
    """Convert one Format 3 cache repository entry into ``(commit, extracted, error)``.

    The returned ``extracted`` dict matches ``extract.extract_repo()``:
    ``{"packages": {name: {...}}, "problems": [...]}``.
    """
    meta = repo_entry.get('metadata')
    failure = repo_entry.get('source_failure')
    if not isinstance(meta, dict):
        if isinstance(failure, dict):
            return None, None, failure.get('error') or 'source fetch failed in rosdistro cache'
        return None, None, 'not present in rosdistro cache'

    commit = meta.get('ref')
    packages, problems = {}, []
    raw_pkgs = repo_entry.get('packages') or {}
    for pkg_name, pkg_entry in sorted(raw_pkgs.items()):
        if not isinstance(pkg_entry, dict):
            continue
        src = pkg_entry.get('source')
        if not isinstance(src, dict):
            continue
        pkg_path = (src.get('package_path') or '').replace('\\', '/').strip('/')
        rel_dir = f'{repo_name}/{pkg_path}' if pkg_path else repo_name

        raw_manifest = src.get('manifest_facts')
        if not isinstance(raw_manifest, dict):
            problems.append(f'{rel_dir}/package.xml skipped: missing manifest_facts in cache')
            continue
        manifest = dict(raw_manifest)
        manifest['folder'] = manifest.get('folder') or repo_name

        raw_include = src.get('include_layout')
        include = raw_include if isinstance(raw_include, dict) else {}

        raw_code = src.get('code_references')
        if isinstance(raw_code, dict):
            compiles = bool(raw_code.get('compiles', False))
            interface = bool(raw_code.get('interface', False))
            refs = [
                [via, target, f'{rel_dir}/{where}', kind]
                for via, target, where, kind in (raw_code.get('refs') or [])
            ]
        else:
            compiles = False
            interface = bool(
                src.get('msg_files') or src.get('srv_files') or src.get('action_files')
            )
            refs = []

        packages[pkg_name] = {
            'path': rel_dir,
            'manifest': manifest,
            'include': include,
            'interface': interface,
            'compiles': compiles,
            'refs': refs,
        }

    return commit, {'packages': packages, 'problems': problems}, None
