"""package.xml conformity for rosdistro distributions, incremental.

  python3 -m conformity run [distro ...]      check distributions (default: all active ROS 2)
  python3 -m conformity site [--out _site]    build the static website from state/
  python3 -m conformity active                list active ROS 2 distributions
  python3 -m conformity check [distro ...]    exit 1 if a deny finding isn't in the baseline
"""
import argparse
import json
import sys
from pathlib import Path

from . import cache as cache_mod, findings as naming, pipeline, site, sources

ROOT = Path(__file__).resolve().parent.parent


def main(argv=None):
    parser = argparse.ArgumentParser(prog='python3 -m conformity', description=__doc__.splitlines()[0],
                                     formatter_class=argparse.RawDescriptionHelpFormatter,
                                     epilog=__doc__.split('\n', 2)[2])
    parser.add_argument('--index', default=sources.DEFAULT_INDEX,
                        help='local ros/rosdistro clone or raw URL (default: GitHub master)')
    parser.add_argument('--state', default=str(ROOT / 'state'), help='state folder (default: state/)')
    sub = parser.add_subparsers(dest='command', required=True)

    p = sub.add_parser('run', help='check distributions, reading only what changed')
    p.add_argument('distros', nargs='*', help='default: every active ROS 2 distribution')
    p.add_argument('--cache', metavar='PATH',
                   help='Format 3 rosdistro extended cache file, directory, or {distro} template '
                        '(runs completely offline without git checkouts or network access)')
    p.add_argument('--sources', default=str(ROOT / 'ws' / '{distro}'),
                   help='where clones live; {distro} is replaced (default: ws/{distro})')
    p.add_argument('--discard-sources', action='store_true',
                   help='delete each clone once read (CI: keeps the disk small)')
    p.add_argument('--offline', action='store_true',
                   help="no network: use the clones in --sources as they are")
    p.add_argument('--repos', help="comma-separated repository names, or 'core': check only these")
    p.add_argument('--core-repos', metavar='REPOS_FILE',
                   help='vcs .repos file, URL, or {distro} template listing the core repositories '
                        '(default: ros2/ros2 ros2.repos on the distro branch)')
    p.add_argument('--force', action='store_true', help='read every repository again')
    p.add_argument('--jobs', type=int, default=16, help='parallel git operations (default: 16)')

    p = sub.add_parser('site', help='build the static website')
    p.add_argument('distros', nargs='*', help='default: every distribution in state/')
    p.add_argument('--out', default=str(ROOT / '_site'), help='output folder (default: _site/)')

    p = sub.add_parser('active', help='list active ROS 2 distributions')
    p.add_argument('--cache', metavar='PATH',
                   help='discover active ROS 2 distributions from local Format 3 rosdistro cache(s)')
    p.add_argument('--json', action='store_true')

    p = sub.add_parser('check', help='fail on deny findings not in the baseline')
    p.add_argument('distros', nargs='*', help='default: every distribution in state/')

    args = parser.parse_args(argv)
    state = Path(args.state)

    if args.command == 'active':
        names = cache_mod.discover_distros(args.cache) if args.cache else sources.active_distros(args.index)
        print(json.dumps(names) if args.json else '\n'.join(names))
        return 0

    if args.command == 'run':
        if args.cache:
            distros = args.distros or cache_mod.discover_distros(args.cache)
        else:
            distros = args.distros or sources.active_distros(args.index)
        only = set(args.repos.split(',')) if args.repos else None
        status = 0
        for d in distros:
            try:
                pipeline.run(d, index=args.index, state_root=state, sources_dir=args.sources,
                             offline=args.offline, only=only, jobs=args.jobs,
                             discard=args.discard_sources, force=args.force,
                             core_repos=args.core_repos, cache=args.cache)
            except Exception as e:  # one broken distribution doesn't stop the others
                print(f'conformity: {d} failed: {e}', file=sys.stderr)
                status = 1
        return status

    if args.command == 'site':
        distros = site.build(state, args.out, args.distros)
        print(f'wrote {args.out}/index.html ({", ".join(distros) or "no distributions"})')
        return 0

    if args.command == 'check':
        baseline = site.baseline_keys()
        distros = args.distros or sorted(d.name for d in state.iterdir() if (d / 'distro.json').is_file())
        new = 0
        for d in distros:
            for f in sorted((state / d / 'repos').glob('*.json')):
                for pkg, fs in json.loads(f.read_text()).get('findings', {}).items():
                    for rule, dep, kind, via, where in fs['deny']:
                        if naming.baseline_key(pkg, rule, dep) not in baseline:
                            new += 1
                            print(f'{d}: {where}: {rule}: {pkg}: {dep} ({via})')
        print(f'{new} deny findings not in the baseline', file=sys.stderr)
        return 1 if new else 0


if __name__ == '__main__':
    sys.exit(main())
