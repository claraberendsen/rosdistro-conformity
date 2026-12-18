"""Build the static website from state/: works on GitHub Pages and opened as a local file.

  <out>/index.html            every distribution: cards, chart, repository x distribution
                              matrix, recent changes
  <out>/<distro>/index.html   one distribution: findings, fixes, repositories, graph, changes
  <out>/<distro>/data.json    the same data, for scripts
  <out>/.nojekyll

Each page carries its data inline, so it needs no server and no network.
"""
import json
from pathlib import Path

from . import attribute, conditions, findings as naming

ROOT = Path(__file__).resolve().parent.parent
SITE = ROOT / 'site'


def baseline_keys():
    f = ROOT / 'baseline' / 'data.json'
    return set(json.loads(f.read_text()).get('ros', {}).get('baseline', [])) if f.is_file() else set()


def link(repos, where):
    """GitHub link to the line at the scanned commit, or the plain location."""
    file, _, line = where.rpartition(':')
    repo = file.split('/')[0]
    r = repos.get(repo) or {}
    url = r.get('url') or ''
    if not url.startswith('https://github.com/') or not r.get('commit'):
        return where
    base = url[:-4] if url.endswith('.git') else url
    return f'{base}/blob/{r["commit"]}/{file[len(repo) + 1:]}#L{line}'


def distro_data(state_dir, baseline):
    info = json.loads((state_dir / 'distro.json').read_text())
    states = {f.stem: json.loads(f.read_text()) for f in sorted((state_dir / 'repos').glob('*.json'))}
    packages, _ = attribute.merge_packages(states, conditions.ros2_env(info['distro']))
    graph = attribute.Graph(packages)
    pkg_repo = {n: i['path'].split('/')[0] for n, i in packages.items()}

    # Compact findings: [severity, pkg, subject, kind, via, where, evidence, new, through, rule]
    findings, repos, fixes, rules = [], {}, {}, {}
    for name, s in states.items():
        pkgs = [p for p in s.get('packages', {}) if pkg_repo.get(p) == name]
        nonconforming, fresh = [], 0
        for pkg in pkgs:
            f = s.get('findings', {}).get(pkg) or {'deny': [], 'warn': [], 'unresolved': False}
            for rule, dep, kind, via, where in f['deny']:
                new = naming.baseline_key(pkg, rule, dep) not in baseline
                fresh += new
                findings.append(['deny', pkg, dep, kind, via, where, None, new, None, rule])
            for rule, dep, kind, via, evidence, through in f['warn']:
                findings.append(['warn', pkg, dep, kind, via, evidence[0], evidence, False, through or None, rule])
            if f['unresolved'] or f['deny']:
                nonconforming.append(pkg)
        repos[name] = {
            'packages': len(pkgs), 'deny': s.get('deny', 0), 'warn': s.get('warn', 0),
            'new_violations': fresh, 'untrusted': sorted(nonconforming),
            'url': s.get('url'), 'version': s.get('version'), 'commit': s.get('commit'),
            'core': bool(s.get('core')), 'updated': s.get('updated'), 'error': s.get('error'),
        }
    for f in findings:
        r = rules.setdefault(f[9], {'deny': 0, 'warn': 0, 'packages': set()})
        r[f[0]] += 1
        r['packages'].add(f[1])
    rules = {k: {'deny': v['deny'], 'warn': v['warn'], 'packages': len(v['packages'])} for k, v in rules.items()}
    for name, s in states.items():
        out = {}
        for pkg, f in s.get('findings', {}).items():
            # Fixes: lines to add for undeclared dependencies (other rules are fixed by editing)
            undeclared = [x for x in f['deny'] if x[0] == 'undeclared-dependency']
            if not undeclared:
                continue
            deps = {}
            for _, dep, kind, via, where in undeclared:
                # used from library code anywhere -> <depend>; only from tests -> <test_depend>
                deps[dep] = 'depend' if kind != 'test' or deps.get(dep) == 'depend' else 'test_depend'
            out[pkg] = {
                'manifest': f'{packages[pkg]["path"]}/package.xml',
                'add': sorted(f'<{t}>{d}</{t}>' for d, t in deps.items()),
                'evidence': sorted(f'{d} -> {via}: {link(repos, w)}' for _, d, _, via, w in undeclared),
            }
        if out:
            fixes[name] = out

    with_pkgs = [r for r, i in repos.items() if i['packages']]
    core = [r for r in with_pkgs if repos[r]['core']]
    total = len(packages)
    untrusted = sum(len(repos[r]['untrusted']) for r in with_pkgs)
    deny = [f for f in findings if f[0] == 'deny']
    warn = [f for f in findings if f[0] == 'warn']
    ranked = sorted((r for r in with_pkgs if repos[r]['deny']),
                    key=lambda r: (-repos[r]['deny'], -repos[r]['warn'], r))
    summary = {
        'distro': info['distro'],
        'repositories': len(with_pkgs),
        'repositories_clean': sum(1 for r in with_pkgs if not repos[r]['deny']),
        'packages': total, 'deny': len(deny), 'warn': len(warn),
        'new_violations': sum(1 for f in deny if f[7]),
        'untrusted': untrusted,
        'trusted_ratio': (total - untrusted) / max(total, 1),
        'core': {
            'repositories': len(core),
            'repositories_clean': sum(1 for r in core if not repos[r]['deny']),
            'deny': sum(repos[r]['deny'] for r in core),
            'warn': sum(repos[r]['warn'] for r in core),
        },
        'most_violations': [{'repo': r, 'deny': repos[r]['deny'], 'warn': repos[r]['warn']}
                            for r in ranked[:10]],
    }
    run = {'last_run': info.get('last_run'), 'history': info.get('history', [])[:50],
           'skipped': info.get('skipped', {})}
    return {
        'summary': summary, 'repos': repos, 'pkg_repo': pkg_repo, 'fixes': fixes,
        'graph': {n: {'b': graph.fwd[n], 't': [d for d in graph.direct_test(n) if d not in graph.fwd[n]]}
                  for n in packages},
        'findings': findings,
        'pairs': len({(f[1], f[2]) for f in deny if f[9] == 'undeclared-dependency'}),
        'deny_packages': len({f[1] for f in deny}),
        'warn_packages': len({f[1] for f in warn}),
        'rules': rules,
        'run': run,
    }


def embed(template, data):
    blob = json.dumps(data, separators=(',', ':')).replace('</', '<\\/')
    return (SITE / template).read_text().replace('/*DATA*/null', blob)


def build(state_root, out, distros=None):
    state_root, out = Path(state_root), Path(out)
    found = sorted(d.name for d in state_root.iterdir() if (d / 'distro.json').is_file()) \
        if state_root.is_dir() else []
    distros = distros or found
    out.mkdir(parents=True, exist_ok=True)
    (out / '.nojekyll').write_text('')
    baseline = baseline_keys()
    results, runs = {}, {}
    for d in distros:
        if d not in found:
            results[d] = None
            continue
        data = distro_data(state_root / d, baseline)
        (out / d).mkdir(exist_ok=True)
        (out / d / 'index.html').write_text(embed('distro.html', data))
        (out / d / 'data.json').write_text(json.dumps(data, separators=(',', ':')))
        results[d] = {'summary': data['summary'], 'repos': data['repos']}
        runs[d] = data['run']
    (out / 'index.html').write_text(embed('index.html', {
        'distros': distros, 'results': results, 'runs': runs}))
    return distros
