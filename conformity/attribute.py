"""Turn every repository's raw references into evidence, for the whole distribution.

Which package an include points at depends on every package of the distribution (who
ships include/<prefix>/), so this runs over all repositories each time. It is cheap: it
reads cached data only, never the sources.

fingerprint() hashes everything the policy looks at for one package. Findings stored with
the same fingerprint are still valid; only packages whose fingerprint changed are
evaluated again.
"""
import hashlib
import json
from collections import deque

from . import conditions


# package.xml tag -> colcon dependency categories (mirrors colcon-ros)
CATEGORIES = {
    'build_depend': ['build'],
    'buildtool_depend': ['build'],
    'build_export_depend': ['run'],
    'buildtool_export_depend': ['run'],
    'exec_depend': ['run'],
    'run_depend': ['run'],
    'test_depend': ['test'],
    'depend': ['build', 'run'],
}


def effective(info, env):
    """What applies in this distribution: tags whose condition is false are left out.

    Adds deps {build, run, test}, groups, group_depends and build_type to info.
    """
    m = info['manifest']
    deps = {'build': set(), 'run': set(), 'test': set()}
    for tag, name, condition, _, _ in m['deps']:
        if name and tag in CATEGORIES and conditions.active(condition, env):
            for cat in CATEGORIES[tag]:
                deps[cat].add(name)
    build_types = [b for b, c, _ in m['build_type'] if b and conditions.active(c, env)]
    return {
        **info,
        'deps': {k: sorted(v) for k, v in deps.items()},
        'groups': sorted({g for g, c, _ in m['member_of_group'] if g and conditions.active(c, env)}),
        'group_depends': sorted({g for g, c, _ in m['group_depend'] if g and conditions.active(c, env)}),
        # REP 149: if several are active the last one is used
        'build_type': build_types[-1] if build_types else 'ament_cmake',
    }


def merge_packages(repos, env=None):
    """{name: info} over all repositories, with what applies under env (default: ROS 2,
    no distribution); a duplicate name keeps the first by path."""
    env = env or conditions.ros2_env('')
    packages, problems = {}, []
    entries = sorted(((info['path'].split('/'), name, info)
                      for state in repos.values()
                      for name, info in state.get('packages', {}).items()),
                     key=lambda e: e[0])
    for parts, name, info in entries:
        if name in packages:
            problems.append(f'duplicate package {name}: {info["path"]} ignored, '
                            f'using {packages[name]["path"]}')
            continue
        packages[name] = effective(info, env) if 'manifest' in info else info
    return packages, problems


def _norm(text):
    """RobotRaconteurCompanion and robotraconteur_companion compare equal."""
    return text.lower().replace('_', '').replace('-', '')


def include_owners(packages):
    """Map include path prefixes to the package that provides them.

    Keys are 1- or 2-component tuples, matched longest first:
      include/<own name>/          -> (<own name>,)
      msg/ srv/ action/            -> (<own name>,) too: an interface package generates
                                      include/<own name>/ at build time (sensor_msgs). Only
                                      these: a metapackage (moveit) doesn't own moveit/
      include/<other package>/     -> a copy of that package's headers: not a claim, but if
                                      the package ships include/<its name>/ as well and isn't
                                      an interface package, the prefix is ambiguous (depthai
                                      and depthai_v3 both ship include/depthai/)
      include/<namespace>/<sub>/   -> (<namespace>, <sub>), e.g. include/moveit/task_constructor
      include/<namespace>/*.h      -> (<namespace>,)
    A prefix claimed by more than one package is "ambiguous", and so is a namespace that
    doesn't match the package name (include/common/ in vitis_common): such names are
    likely shared with system libraries.
    """
    claims, copies = {}, set()
    for name, info in packages.items():
        for top, layout in info.get('include', {}).items():
            if top != name and top in packages:
                copies.add(top)
                continue
            if top == name:
                claims.setdefault((top,), set()).add((name, True))
                continue
            own_namespace = _norm(name).startswith(_norm(top))
            for entry in layout['dirs']:
                claims.setdefault((top, entry), set()).add((name, own_namespace))
            if layout['files']:
                claims.setdefault((top,), set()).add((name, own_namespace))
    owners = {}
    for key, claimants in claims.items():
        (owner, own_namespace), *others = sorted(claimants)
        owners[key] = (owner, 'high' if own_namespace and not others else 'ambiguous')
    for name, info in packages.items():
        if info.get('interface'):
            owners[(name,)] = (name, 'high')
        elif (name,) in owners and name in copies:
            owners[(name,)] = (name, 'ambiguous')
    return owners


def evidence_of(name, info, owners):
    """The package's references that point at a known package, as policy evidence."""
    evidence = []
    for via, target, where, kind in info.get('refs', []):
        if via == 'find_package':
            evidence.append({'pkg': name, 'dep': target, 'kind': kind, 'via': via,
                             'where': where,
                             'confidence': 'unresolved' if '${' in target else 'high'})
            continue
        parts = tuple(target.split('/'))
        owner = owners.get(parts[:2]) or owners.get(parts[:1])
        if owner is None:  # not provided by a known package
            continue
        dep, confidence = owner
        evidence.append({
            'pkg': name, 'dep': dep, 'kind': kind, 'via': via, 'where': where,
            # a *_vendor package ships headers a system library also provides
            'confidence': 'ambiguous' if dep.endswith('_vendor') else confidence,
        })
    return evidence


class Graph:
    """The declared graph, as the policy sees it (data.ros.conformity.fwd / direct)."""

    def __init__(self, packages):
        self.packages = packages
        self.fwd = {n: sorted({d for c in ('build', 'run') for d in info['deps'][c]
                               if d in packages})
                    for n, info in packages.items()}
        members = {}
        for n, info in packages.items():
            for g in info.get('groups', []):
                members.setdefault(g, set()).add(n)
        # every dependency tag, plus group dependencies: REP 149 wants the graph acyclic
        # "even when considering group dependencies"
        self.all = {n: sorted({d for c in ('build', 'run', 'test') for d in info['deps'][c]
                               if d in packages}
                              | {m for g in info.get('group_depends', []) for m in members.get(g, ())})
                    for n, info in packages.items()}
        self.declared = {n: self.direct_test(n) for n in packages}
        self._reach = {}
        self._cycles = None

    def direct_test(self, n):
        """What n declares itself (build, run and test): what test code may use."""
        info = self.packages[n]
        return sorted({d for c in ('build', 'run', 'test') for d in info['deps'][c]
                       if d in self.packages})

    def cycle_of(self, n):
        """The packages n shares a cycle with (all dependency tags), [] if none.

        The policy's cycle findings for n depend only on this and n's own dependencies,
        so the fingerprint carries it instead of the whole graph.
        """
        if self._cycles is None:
            self._cycles = {}
            for component in strongly_connected(self.all):
                if len(component) > 1 or component[0] in self.all[component[0]]:
                    for m in component:
                        self._cycles[m] = component
        return self._cycles.get(n, [])

    def path(self, src, dst, edges):
        """Shortest path src -> ... -> dst along edges ({n: [deps]}), or None."""
        if src == dst:
            return [src]
        prev, todo = {src: None}, deque([src])
        while todo:
            n = todo.popleft()
            for d in edges[n]:
                if d in prev:
                    continue
                prev[d] = n
                if d == dst:
                    out = [d]
                    while prev[out[-1]] is not None:
                        out.append(prev[out[-1]])
                    return out[::-1]
                todo.append(d)
        return None

    def reach(self, n):
        """Packages reachable from n along build/run edges, n included."""
        if n not in self._reach:
            seen, todo = {n}, deque([n])
            while todo:
                for d in self.fwd[todo.popleft()]:
                    if d not in seen:
                        seen.add(d)
                        todo.append(d)
            self._reach[n] = frozenset(seen)
        return self._reach[n]

    def closure(self, n):
        """Every package the policy may look at for n: n and all it reaches."""
        nodes = {n}
        for d in self.direct_test(n):
            nodes |= self.reach(d)
        return nodes


def fingerprint(name, evidence, graph, salt):
    """Hash of the policy's input for one package: equal hash, equal findings."""
    nodes = sorted(graph.closure(name))
    key = {
        'salt': salt,
        'pkg': name,
        'direct_test': graph.direct_test(name),
        'subgraph': [[n, graph.fwd[n]] for n in nodes],
        'evidence': sorted([e['dep'], e['kind'], e['via'], e['where'], e['confidence']]
                           for e in evidence),
        # a dependency that becomes (or stops being) a distribution package changes findings
        'known': sorted({e['dep'] for e in evidence if e['dep'] in graph.packages}),
        # REP 149 acyclic check: the cycle n is part of, over every dependency tag
        'all': graph.all[name],
        'cycle': graph.cycle_of(name),
        # REP 149 manifest rules
        'manifest': graph.packages[name].get('manifest'),
        'compiles': graph.packages[name].get('compiles'),
        'effective': [graph.packages[name].get(k) for k in ('groups', 'group_depends', 'build_type')],
    }
    return hashlib.sha256(json.dumps(key, separators=(',', ':'), sort_keys=True).encode()).hexdigest()[:20]


def strongly_connected(edges):
    """Strongly connected components (iterative Tarjan), each a sorted list."""
    index, low, on_stack, stack, out = {}, {}, set(), [], []
    counter = 0
    for root in sorted(edges):
        if root in index:
            continue
        work = [(root, iter(edges[root]))]
        index[root] = low[root] = counter
        counter += 1
        stack.append(root)
        on_stack.add(root)
        while work:
            n, children = work[-1]
            for d in children:
                if d not in index:
                    index[d] = low[d] = counter
                    counter += 1
                    stack.append(d)
                    on_stack.add(d)
                    work.append((d, iter(edges[d])))
                    break
                if d in on_stack:
                    low[n] = min(low[n], index[d])
            else:
                work.pop()
                if work:
                    low[work[-1][0]] = min(low[work[-1][0]], low[n])
                if low[n] == index[n]:
                    component = []
                    while True:
                        m = stack.pop()
                        on_stack.discard(m)
                        component.append(m)
                        if m == n:
                            break
                    out.append(sorted(component))
    return out
