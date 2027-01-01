"""One incremental run over a distribution, with state/<distro>/ as the cache.

  1. Ask every repository for the commit of its branch (git ls-remote: no clone).
  2. Check out and read only repositories whose commit, URL, branch or extractor changed.
     Everyone else's packages and references come from their state file.
  3. Attribute references to packages over the whole distribution (cheap, cached data).
  4. Evaluate the policy only for packages whose fingerprint changed: their own evidence
     or anything in their declared dependency closure. Others keep their findings.
  5. Write the state files whose content changed, plus distro.json with the run's changes.

state/<distro>/repos/<repo>.json   one per repository: source, commit, packages,
                                   references, findings per package (with fingerprint)
state/<distro>/distro.json         last run and the history of changes
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from . import attribute, cache as cache_mod, conditions, extract, findings as naming, sources

ROOT = Path(__file__).resolve().parent.parent
POLICY_DIRS = [ROOT / 'policy', ROOT / 'conventions']
HISTORY = 200  # runs with changes kept in distro.json


def now():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')


def log(*args):
    print(*args, file=sys.stderr, flush=True)


# ---- state files ---------------------------------------------------------------------

def dumps(obj, level=0):
    """JSON with one line per leaf list (a reference, a finding): small, readable diffs."""
    pad, inner = ' ' * level, ' ' * (level + 1)
    if isinstance(obj, dict) and obj:
        items = [f'{inner}{json.dumps(k)}: {dumps(v, level + 1)}' for k, v in sorted(obj.items())]
        return '{\n' + ',\n'.join(items) + f'\n{pad}}}'
    if isinstance(obj, list) and not _leaf(obj):
        return '[\n' + ',\n'.join(inner + dumps(x, level + 1) for x in obj) + f'\n{pad}]'
    return json.dumps(obj, separators=(', ', ': '))


def _scalar(x):
    return not isinstance(x, (dict, list))


def _leaf(x):
    """A scalar, or a list of scalars and lists of scalars: written on one line."""
    return _scalar(x) or (isinstance(x, list) and all(
        _scalar(y) or (isinstance(y, list) and all(_scalar(z) for z in y)) for y in x))


def write_if_changed(path, obj):
    text = dumps(obj) + '\n'
    if path.is_file() and path.read_text() == text:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix('.tmp')
    tmp.write_text(text)
    tmp.replace(path)
    return True


def load_states(state_dir):
    states = {}
    for f in sorted((state_dir / 'repos').glob('*.json')):
        try:
            states[f.stem] = json.loads(f.read_text())
        except ValueError as e:
            log(f'  {f}: unreadable, reading the repository again ({e})')
    return states


def _without(state, key):
    return json.dumps({k: v for k, v in state.items() if k != key}, sort_keys=True)


def _pairs(state):
    """{"deny": {"pkg -> dep", ...}, "warn": {...}}: what a change log entry compares."""
    out = {'deny': set(), 'warn': set()}
    for pkg, f in state.get('findings', {}).items():
        for sev in out:
            out[sev] |= {naming.key(pkg, *_upgrade(sev, x)[:2]) for x in f[sev]}
    return out


def _upgrade(sev, x):
    """A finding stored before findings named their rule (extractor version 1)."""
    if sev == 'deny' and len(x) == 4:
        return ['dependency-cycle' if x[2].startswith('cycle:') else 'undeclared-dependency', *x]
    if sev == 'warn' and len(x) == 5:
        return ['transitive-only', *x]
    return x


# ---- policy ---------------------------------------------------------------------------

def policy_salt():
    """Changes when the policy, the conventions or the attribution rules change."""
    h = hashlib.sha256()
    for d in POLICY_DIRS:
        for f in sorted(d.rglob('*')):
            if f.is_file() and not f.name.endswith('_test.rego'):
                h.update(f.name.encode() + f.read_bytes())
    for module in ('attribute.py', 'conditions.py'):
        h.update((ROOT / 'conformity' / module).read_bytes())
    return h.hexdigest()[:16]


QUERY = '{"deny": data.ros.conformity.deny, "warn": data.ros.conformity.warn}'


def evaluate(packages, evidence, check, graph):
    """Run the conformity policy for the packages in check (and the evidence given).

    Returns {pkg: {"deny": [...], "warn": [...]}}. A dependency-cycle finding gets the
    cycle as its via: "cycle: a -> b -> a".
    """
    payload = {
        'workspace': {'packages': {n: {'path': i['path'], 'build_type': i['build_type'],
                                       'groups': i['groups'], 'deps': i['deps'],
                                       'group_depends': i.get('group_depends', []),
                                       'manifest': i.get('manifest'),
                                       'compiles': i.get('compiles', False),
                                       'underlay': False}
                                   for n, i in packages.items()}},
        'evidence': evidence,
        'evaluate': sorted(check),
    }
    with tempfile.TemporaryDirectory() as tmp:
        inp = Path(tmp) / 'input.json'
        inp.write_text(json.dumps(payload))
        cmd = ['opa', 'eval', '--format', 'json', '-i', str(inp)]
        for d in POLICY_DIRS:
            cmd += ['-d', str(d)]
        res = subprocess.run(cmd + [QUERY], capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f'opa eval failed: {res.stderr.strip() or res.stdout.strip()}')
    value = json.loads(res.stdout)['result'][0]['expressions'][0]['value']
    out = {}
    for v in value['deny']:
        via = v['via']
        if v['rule'] == 'dependency-cycle':
            edges = {'build': graph.fwd, 'test': graph.declared}.get(v['kind'], graph.all)
            via = 'cycle: ' + ' → '.join([v['pkg']] + (graph.path(v['dep'], v['pkg'], edges) or [v['dep'], '…']))
        out.setdefault(v['pkg'], {'deny': [], 'warn': []})['deny'].append(
            [v['rule'], v['dep'], v['kind'], via, v['where']])
    for v in value['warn']:
        out.setdefault(v['pkg'], {'deny': [], 'warn': []})['warn'].append(
            [v['rule'], v['dep'], v['kind'], v['via'], v['evidence'], v['through']])
    for f in out.values():
        f['deny'].sort()
        f['warn'].sort()
    return out


# ---- the run -------------------------------------------------------------------------

def _extract(args):
    path, name = args
    try:
        return extract.extract_repo(path, name)
    except Exception as e:  # never let one odd repository stop the run
        return {'packages': {}, 'problems': [f'extraction failed: {e!r}'], 'failed': True}


def run(distro, *, index, state_root, sources_dir, offline=False, only=None, jobs=16,
        discard=False, force=False, core_repos=None, cache=None):
    started, t0 = now(), time.monotonic()
    state_dir = Path(state_root) / distro
    src_root = Path(str(sources_dir).format(distro=distro))
    log(f'== {distro}')

    cache_path = None
    cache_data = None
    if cache is not None:
        cache_path = cache_mod.resolve_cache_path(cache, distro)
        cache_data = cache_mod.load_cache(cache_path)
        cache_distro = cache_data.get('name')
        if cache_distro and cache_distro != distro:
            raise ValueError(f'cache {cache_path} is for {cache_distro!r}, not {distro!r}')
        cache_mod.check_required_resources(cache_data, cache_path)
        dist = cache_mod.distribution_from_cache(cache_data)
        env = cache_mod.condition_env(cache_data, distro)
        core_location = core_repos.format(distro=distro) if core_repos else None
        core = sources.core_repositories(core_location, dist) if core_location else None
    else:
        dist = sources.load_distribution(index, distro)
        env = conditions.ros2_env(distro)
        if offline and not core_repos:
            core_location = None
            core = None
        else:
            core_location = (core_repos or sources.DEFAULT_CORE).format(distro=distro)
            core = sources.core_repositories(core_location, dist)

    picked, skipped = sources.sources(dist)
    if only:
        if 'core' in only:
            if core is None:
                raise SystemExit(
                    '--repos core requires --core-repos when running offline or with --cache'
                )
            only = (set(only) - {'core'}) | core
        missing = set(only) - set(picked) - set(skipped)
        if missing:
            raise SystemExit(f'not in {distro}/distribution.yaml: {", ".join(sorted(missing))}')
    check = {n: s for n, s in picked.items() if not only or n in only}

    states = load_states(state_dir)
    old = {n: json.dumps(s, sort_keys=True) for n, s in states.items()}

    # 1 & 2. current commit and extracted packages/references
    extracted = {}
    if cache_data is not None:
        log(f'  reading {len(check)} repositories from rosdistro cache ({cache_path})')
        failed, todo = {}, []
        cached_repos = cache_data.get('repositories') or {}
        for name in check:
            src, state = check[name], states.get(name)
            repo_entry = cached_repos.get(name)
            if not isinstance(repo_entry, dict):
                failed[name] = 'not present in rosdistro cache'
                continue
            commit, result, error = cache_mod.extract_repo_from_cache(name, repo_entry)
            if error:
                failed[name] = error
                continue
            if force or not state or state.get('commit') != commit \
                    or state.get('url') != src['url'] or state.get('version') != src['version'] \
                    or state.get('extractor') != extract.VERSION:
                todo.append((name, commit, result))
        log(f'  {len(todo)} changed, {len(check) - len(todo) - len(failed)} unchanged, '
            f'{len(failed)} unreachable')
        extracted = {name: (commit, result) for name, commit, result in todo}
    else:
        # 1. current commit of every repository to check
        log(f'  asking {len(check)} repositories for their commit'
            + (' (offline: local clones)' if offline else ''))
        if offline:
            heads = {n: ((sources.local_head(src_root / n), None) if (src_root / n / '.git').is_dir()
                         else (None, f'no clone in {src_root}')) for n in check}
        else:
            with ThreadPoolExecutor(max_workers=jobs * 2) as pool:
                heads = dict(zip(check, pool.map(lambda n: sources.remote_head(
                    check[n]['url'], check[n]['version']), check)))

        failed, todo = {}, []
        for name, (commit, error) in heads.items():
            src, state = check[name], states.get(name)
            if error:
                failed[name] = error
                continue
            if force or not state or state.get('commit') != commit \
                    or state.get('url') != src['url'] or state.get('version') != src['version'] \
                    or state.get('extractor') != extract.VERSION:
                todo.append((name, commit))
        log(f'  {len(todo)} changed, {len(check) - len(todo) - len(failed)} unchanged, '
            f'{len(failed)} unreachable')

        # 2. check out and read the changed ones
        if todo:
            def fetch(item):
                name, commit = item
                if offline:
                    return name, commit, None
                got, error = sources.checkout(src_root / name, check[name]['url'],
                                              check[name]['version'], commit)
                return name, got, error

            with ThreadPoolExecutor(max_workers=jobs) as pool:
                fetched = list(pool.map(fetch, todo))
            ready = []
            for name, commit, error in fetched:
                if error:
                    failed[name] = error
                else:
                    ready.append((name, commit))
            log(f'  reading {len(ready)} repositories')
            with ProcessPoolExecutor(max_workers=os.cpu_count()) as pool:
                results = pool.map(_extract, [(src_root / n, n) for n, _ in ready], chunksize=4)
                for (name, commit), result in zip(ready, results):
                    if result.pop('failed', False):
                        failed[name] = result['problems'][0]
                        continue
                    extracted[name] = (commit, result)
            if discard:
                for name, _ in todo:
                    shutil.rmtree(src_root / name, ignore_errors=True)

    for name, (commit, result) in extracted.items():
        src = check[name]
        states[name] = {
            'repo': name, 'url': src['url'], 'version': src['version'], 'commit': commit,
            'extractor': extract.VERSION, 'packages': result['packages'],
            'problems': result['problems'],
            'findings': states.get(name, {}).get('findings', {}),
        }
    for name, error in failed.items():
        if name in states:  # keep the last good data, say it's stale
            states[name]['error'] = error
    for name in check:
        if name in states and name not in failed:
            states[name].pop('error', None)
    removed = [] if only else sorted(n for n in states if n not in picked)
    for name in removed:
        del states[name]
    for name, state in states.items():
        state['core'] = core is not None and name in core

    # 3. evidence over the whole distribution
    packages, dup_problems = attribute.merge_packages(states, env)
    owners = attribute.include_owners(packages)
    graph = attribute.Graph(packages)
    salt = policy_salt()
    evidence = {n: attribute.evidence_of(n, info, owners) for n, info in packages.items()}
    prints = {n: attribute.fingerprint(n, evidence[n], graph, salt) for n in packages}

    # 4. evaluate only what changed
    repo_of = {n: info['path'].split('/')[0] for n, info in packages.items()}
    stale = {n for n in packages
             if states[repo_of[n]].get('findings', {}).get(n, {}).get('fingerprint') != prints[n]}
    log(f'  evaluating {len(stale)} of {len(packages)} packages')
    results = evaluate(packages, [e for n in stale for e in evidence[n]], stale, graph) if stale else {}
    for name, state in states.items():
        findings = {}
        for pkg in state.get('packages', {}):
            if repo_of.get(pkg) != name:
                continue  # a duplicate name: another repository's package won
            if pkg in stale:
                r = results.get(pkg, {'deny': [], 'warn': []})
                findings[pkg] = {
                    'fingerprint': prints[pkg], 'deny': r['deny'], 'warn': r['warn'],
                    'unresolved': any(e['confidence'] == 'unresolved' for e in evidence[pkg]),
                }
            else:
                findings[pkg] = state['findings'][pkg]
        state['findings'] = findings
        state['deny'] = sum(len(f['deny']) for f in findings.values())
        state['warn'] = sum(len(f['warn']) for f in findings.values())

    # 5. write what changed. A file whose only change is a fingerprint (a dependency's
    # manifest changed, its findings didn't) is rewritten but isn't listed as a change.
    changes = []
    for name, state in sorted(states.items()):
        before = json.loads(old[name]) if name in old else {}
        if _without(before, 'updated') == _without(state, 'updated'):
            continue
        a, b = _pairs(before), _pairs(state)
        if before and before.get('commit') == state.get('commit') and a == b \
                and before.get('error') == state.get('error'):
            state['updated'] = before.get('updated', started)
        else:
            state['updated'] = started
            changes.append({
                'repo': name,
                'commit': [before.get('commit'), state.get('commit')],
                'deny': [before.get('deny'), state['deny']],
                'warn': [before.get('warn'), state['warn']],
                **{k: sorted(v) for k, v in (('deny_added', b['deny'] - a['deny']),
                                             ('deny_fixed', a['deny'] - b['deny']),
                                             ('warn_added', b['warn'] - a['warn']),
                                             ('warn_fixed', a['warn'] - b['warn'])) if v},
                **({'error': state['error']} if state.get('error') else {}),
            })
        write_if_changed(state_dir / 'repos' / f'{name}.json', state)
    for name in removed:
        (state_dir / 'repos' / f'{name}.json').unlink(missing_ok=True)
        before = json.loads(old[name])
        changes.append({'repo': name, 'removed': True, 'commit': [before.get('commit'), None],
                        'deny': [before.get('deny'), None], 'warn': [before.get('warn'), None]})

    distro_file = state_dir / 'distro.json'
    info = json.loads(distro_file.read_text()) if distro_file.is_file() else {}
    deny = sum(s['deny'] for s in states.values())
    warn = sum(s['warn'] for s in states.values())
    last = {
        'started': started, 'finished': now(), 'seconds': round(time.monotonic() - t0, 1),
        'offline': offline or cache_data is not None, 'checked': len(check), 'read': len(extracted),
        'evaluated': len(stale), 'packages': len(packages), 'deny': deny, 'warn': warn,
        'changed': len(changes), 'unreachable': failed,
    }
    history = info.get('history', [])
    if changes:
        history = ([{'time': started, 'deny': deny, 'warn': warn, 'changes': changes}]
                   + history)[:HISTORY]
    info = {
        'distro': distro, 'index': str(cache_path) if cache_path is not None else index,
        'core_source': core_location,
        'core': sorted(core) if core is not None else None,
        'skipped': skipped, 'problems': dup_problems,
        'last_run': last, 'history': history,
    }
    if cache_path is not None:
        info['cache'] = str(cache_path)
    write_if_changed(distro_file, info)
    log(f'  {len(changes)} repositories changed; deny {deny}, warn {warn}; '
        f'{last["seconds"]} s')
    for name, error in sorted(failed.items()):
        log(f'  unreachable: {name}: {error}')
    return last
