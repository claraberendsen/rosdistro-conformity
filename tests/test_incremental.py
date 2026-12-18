"""The cache: a run reads only repositories that moved and evaluates only affected packages.

Builds four local git repositories and a one-distribution rosdistro index, then runs the
pipeline several times. Needs git and opa on PATH.

Usage: python3 -m unittest discover tests
"""
import json
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

from conformity import pipeline

MANIFEST = """<?xml version="1.0"?>
<package format="3">
  <name>{name}</name><version>0.0.0</version><description>x</description>
  <maintainer email="x@example.com">x</maintainer><license>Apache-2.0</license>
  {deps}
</package>
"""


def git(cwd, *args):
    subprocess.run(['git', '-c', 'user.name=t', '-c', 'user.email=t@example.com', *args],
                   cwd=cwd, check=True, capture_output=True)


@unittest.skipUnless(shutil.which('opa') and shutil.which('git'), 'needs opa and git')
class IncrementalTest(unittest.TestCase):

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.upstream = self.tmp / 'upstream'
        # lib <- mid <- app: app includes lib's header but only declares mid (a warn)
        self.repo('lib', 'lib', '', {'include/lib/lib.hpp': '#pragma once\n'})
        self.repo('mid', 'mid', '<depend>lib</depend>', {})
        self.repo('app', 'app', '<depend>mid</depend>', {'src/app.cpp': '#include <lib/lib.hpp>\n'})
        self.repo('other', 'other', '', {'src/other.cpp': '#include <vector>\n'})
        index = self.tmp / 'index' / 'testdistro'
        index.mkdir(parents=True)
        (index / 'distribution.yaml').write_text(json.dumps({'repositories': {
            name: {'source': {'type': 'git', 'url': (self.upstream / name).as_uri(), 'version': 'main'}}
            for name in ('lib', 'mid', 'app', 'other')}}))
        self.core = self.tmp / 'core.repos'
        self.core.write_text(json.dumps({'repositories': {
            'lib': {'type': 'git', 'url': (self.upstream / 'lib').as_uri()}}}))
        self.state = self.tmp / 'state'

    def tearDown(self):
        self._tmp.cleanup()

    def repo(self, repo, pkg, deps, files):
        d = self.upstream / repo
        (d / pkg).mkdir(parents=True)
        (d / pkg / 'package.xml').write_text(MANIFEST.format(name=pkg, deps=deps))
        for path, text in files.items():
            (d / pkg / path).parent.mkdir(parents=True, exist_ok=True)
            (d / pkg / path).write_text(textwrap.dedent(text))
        git(d, 'init', '-q', '-b', 'main')
        git(d, 'add', '-A')
        git(d, 'commit', '-q', '-m', 'init')

    def change_manifest(self, repo, pkg, deps):
        d = self.upstream / repo
        (d / pkg / 'package.xml').write_text(MANIFEST.format(name=pkg, deps=deps))
        git(d, 'commit', '-q', '-am', 'deps')

    def run_pipeline(self):
        return pipeline.run('testdistro', index=str(self.tmp / 'index'), state_root=self.state,
                            sources_dir=self.tmp / 'ws' / '{distro}', jobs=2,
                            core_repos=str(self.core))

    def repo_state(self, repo):
        return json.loads((self.state / 'testdistro' / 'repos' / f'{repo}.json').read_text())

    def last_changes(self):
        info = json.loads((self.state / 'testdistro' / 'distro.json').read_text())
        return {c['repo']: c for c in info['history'][0]['changes']}

    def test_runs_read_and_evaluate_only_what_changed(self):
        first = self.run_pipeline()
        self.assertEqual((first['read'], first['evaluated']), (4, 4))
        self.assertEqual(self.repo_state('app')['findings']['app']['warn'][0][:3], ['transitive-only', 'lib', 'build'])
        # the manifests conform to REP 149: no other finding
        self.assertEqual(sum(self.repo_state(r)['deny'] for r in ('lib', 'mid', 'app', 'other')), 0)
        self.assertTrue(self.repo_state('lib')['core'])
        self.assertFalse(self.repo_state('app')['core'])

        # nothing moved: nothing read, nothing evaluated, no file rewritten
        files = {f: f.stat().st_mtime_ns for f in (self.state / 'testdistro' / 'repos').iterdir()}
        second = self.run_pipeline()
        self.assertEqual((second['read'], second['evaluated'], second['changed']), (0, 0, 0))
        self.assertEqual(files, {f: f.stat().st_mtime_ns for f in files})

        # mid stops depending on lib: only mid is read, but app (which reaches lib
        # through mid) is evaluated again too; app's warn becomes a deny
        self.change_manifest('mid', 'mid', '')
        third = self.run_pipeline()
        self.assertEqual((third['read'], third['evaluated']), (1, 2))
        changes = self.last_changes()
        self.assertEqual(set(changes), {'mid', 'app'})
        self.assertEqual(changes['app']['deny_added'], ['app -> lib'])
        self.assertEqual(changes['app']['warn_fixed'], ['app -> lib'])
        self.assertEqual(changes['app']['commit'][0], changes['app']['commit'][1])  # same commit

        # app declares lib: only app is read and evaluated, the deny is fixed
        self.change_manifest('app', 'app', '<depend>mid</depend><depend>lib</depend>')
        fourth = self.run_pipeline()
        self.assertEqual((fourth['read'], fourth['evaluated']), (1, 1))
        self.assertEqual(self.last_changes()['app']['deny_fixed'], ['app -> lib'])
        self.assertEqual(self.repo_state('app')['deny'], 0)

    def test_dependency_cycle_is_found_and_cleared(self):
        self.run_pipeline()
        # lib starts depending on app: lib -> app -> mid -> lib (REP 149: must be acyclic)
        self.change_manifest('lib', 'lib', '<depend>app</depend>')
        run = self.run_pipeline()
        self.assertEqual(run['read'], 1)  # only lib's repository; mid and app come from the cache
        cycles = {pkg: f for repo in ('lib', 'mid', 'app')
                  for pkg, fs in self.repo_state(repo)['findings'].items()
                  for f in fs['deny'] if f[0] == 'dependency-cycle'}
        self.assertEqual(set(cycles), {'lib', 'mid', 'app'})
        self.assertEqual(cycles['lib'][1:3], ['app', 'build'])
        self.assertEqual(cycles['lib'][3], 'cycle: lib → app → mid → lib')
        self.assertEqual(cycles['lib'][4], 'lib/lib/package.xml:1')
        self.assertFalse(any(f[0] == 'dependency-cycle'
                             for f in self.repo_state('other')['findings']['other']['deny']))
        # lib drops the dependency again: the cycle findings go away
        self.change_manifest('lib', 'lib', '')
        self.run_pipeline()
        self.assertFalse(any(f[0] == 'dependency-cycle' for repo in ('lib', 'mid', 'app')
                             for fs in self.repo_state(repo)['findings'].values()
                             for f in fs['deny']))

    def test_manifest_rule_finding_and_fix_are_logged(self):
        self.run_pipeline()
        d = self.upstream / 'other'
        (d / 'other' / 'package.xml').write_text(
            MANIFEST.format(name='other', deps='').replace('<version>0.0.0</version>', '<version>1.0</version>'))
        git(d, 'commit', '-q', '-am', 'bad version')
        run = self.run_pipeline()
        self.assertEqual((run['read'], run['evaluated']), (1, 1))
        deny = self.repo_state('other')['findings']['other']['deny']
        self.assertEqual(deny, [['version-format', '1.0', 'manifest', '<version>', 'other/other/package.xml:3']])
        self.assertEqual(self.last_changes()['other']['deny_added'], ['other: version-format 1.0'])

    def test_conditional_dependency_for_ros1_does_not_count(self):
        # app declares lib only for ROS 1: in a ROS 2 distribution its use of lib is
        # still transitive-only (through mid), not declared
        self.change_manifest('app', 'app', '<depend>mid</depend><depend condition="$ROS_VERSION == 1">lib</depend>')
        self.run_pipeline()
        warn = self.repo_state('app')['findings']['app']['warn']
        self.assertEqual([w[:2] for w in warn], [['transitive-only', 'lib']])

    def test_unreachable_repository_keeps_its_last_results(self):
        self.run_pipeline()
        shutil.rmtree(self.upstream / 'app')
        run = self.run_pipeline()
        self.assertIn('app', run['unreachable'])
        state = self.repo_state('app')
        self.assertIn('error', state)
        self.assertEqual(len(state['findings']['app']['warn']), 1)

    def test_repository_removed_from_the_distribution_is_dropped(self):
        self.run_pipeline()
        dist = self.tmp / 'index' / 'testdistro' / 'distribution.yaml'
        data = json.loads(dist.read_text())
        del data['repositories']['other']
        dist.write_text(json.dumps(data))
        self.run_pipeline()
        self.assertFalse((self.state / 'testdistro' / 'repos' / 'other.json').exists())
        self.assertTrue(self.last_changes()['other']['removed'])


if __name__ == '__main__':
    unittest.main()
