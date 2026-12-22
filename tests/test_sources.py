"""rosdistro entries are untrusted: they must not become git options or paths outside ws/."""
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from conformity import sources

URL = 'https://github.com/ros2/demos.git'


def entry(url=URL, version='main'):
    return {'source': {'type': 'git', 'url': url, 'version': version}}


class EntriesTest(unittest.TestCase):

    def split(self, name, repo):
        return sources.sources({'repositories': {name: repo}})

    def test_usual_entries_are_picked(self):
        for name, version in (('demos', 'main'), ('robotiq-ros', 'release/1.x'), ('a.b_c', '1.0.0+1'),
                              ('demos', None)):
            picked, skipped = self.split(name, entry(version=version))
            self.assertEqual((list(picked), skipped), ([name], {}))

    def test_names_that_are_paths_are_skipped(self):
        for name in ('..', '.', '../../x', 'a/b', '/tmp/x', '-x', '', 'a\n'):
            self.assertEqual(self.split(name, entry()), ({}, {name: 'invalid repository name'}))

    def test_urls_that_are_options_or_other_transports_are_skipped(self):
        for url in ('--upload-pack=touch x;false', 'ext::sh -c x', '/etc', 'ssh://-oProxyCommand=x/y',
                    'http://example.com/x', URL + ' x', None):
            picked, skipped = self.split('demos', entry(url=url))
            self.assertEqual(picked, {}, url)
            self.assertIn('invalid source url', skipped['demos'])

    def test_versions_that_are_options_are_skipped(self):
        for version in ('--upload-pack=x', '-b', '', 'a b'):
            self.assertEqual(self.split('demos', entry(version=version)),
                             ({}, {'demos': 'invalid source version'}))

    def test_distribution_names_that_are_paths_are_left_out(self):
        with tempfile.TemporaryDirectory() as tmp:
            ros2 = {'distribution_type': 'ros2', 'distribution_status': 'active'}
            (Path(tmp) / 'index-v4.yaml').write_text(json.dumps({'distributions': {'jazzy': ros2, '../x': ros2}}))
            self.assertEqual(sources.active_distros(tmp), ['jazzy'])


@unittest.skipUnless(shutil.which('git'), 'needs git')
class GitArgumentsTest(unittest.TestCase):
    """The second line of defence: git itself is told where its options end."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.marker = self.tmp / 'ran'
        self.option = f'--upload-pack=touch {self.marker};false'

    def test_a_url_is_never_an_option(self):
        with mock.patch('time.sleep'):  # don't wait between retries
            commit, error = sources.remote_head(self.option, 'main')
        self.assertIsNone(commit)
        self.assertTrue(error)
        commit, error = sources.checkout(self.tmp / 'ws' / 'x', self.option, 'main')
        self.assertIsNone(commit)
        self.assertTrue(error)
        self.assertFalse(self.marker.exists())

    def test_a_version_is_never_an_option_when_fetching(self):
        upstream, clone = self.tmp / 'upstream', self.tmp / 'ws' / 'x'
        upstream.mkdir()
        for args in (['init', '-q', '-b', 'main'], ['commit', '-q', '--allow-empty', '-m', 'x']):
            subprocess.run(['git', '-c', 'user.name=t', '-c', 'user.email=t@example.com', *args],
                           cwd=upstream, check=True, capture_output=True)
        url = upstream.as_uri()
        commit, error = sources.checkout(clone, url, 'main')
        self.assertIsNone(error)
        self.assertEqual(sources.checkout(clone, url, 'main'), (commit, None))  # reuses the clone
        sources.checkout(clone, url, self.option)
        self.assertFalse(self.marker.exists())


if __name__ == '__main__':
    unittest.main()
