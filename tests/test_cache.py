#!/usr/bin/env python3
"""Tests for the rosdistro resource scanner plugins and offline cache-backed conformity mode.

Usage: python3 -m unittest discover -v tests
"""
import gzip
import json
import pkgutil
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest.mock import patch

from conformity import cache as cache_mod, extract, pipeline, site
from conformity.__main__ import main as cli_main

try:
    import rosdistro
    from rosdistro import (
        CacheConfig,
        CachedManifestProvider,
        CachedSourceManifestProvider,
        DistributionCache,
        ResourceRegistry,
        get_resource_registry,
        use_resource_registry,
    )
    from rosdistro.distribution_cache_generator import generate_distribution_caches
    from rosdistro.manifest_provider.engine import ManifestProvider, ManifestSession, fetch_source_cache
    from rosdistro.source_repository_specification import SourceRepositorySpecification
    from conformity.rosdistro_scanners import CodeDependencyScanner, ManifestFactsScanner
    HAS_ROSDISTRO_EXTENDED = True
except ImportError:
    HAS_ROSDISTRO_EXTENDED = False

try:
    from jsonschema import Draft202012Validator
    HAS_JSONSCHEMA = True
except ImportError:
    HAS_JSONSCHEMA = False


MANIFEST = """<?xml version="1.0"?>
<package format="3">
  <name>{name}</name>
  <version>0.0.0</version>
  <description>x</description>
  <maintainer email="x@example.com">x</maintainer>
  <license>Apache-2.0</license>
  {deps}
</package>
"""


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text))


def git(cwd, *args):
    subprocess.run(
        ['git', '-c', 'user.name=t', '-c', 'user.email=t@example.com', *args],
        cwd=cwd,
        check=True,
        capture_output=True,
    )


if HAS_ROSDISTRO_EXTENDED:
    class _MemorySession(ManifestSession):
        def __init__(self, files, ref='a' * 40, prefetched_log=None):
            self._files = dict(files)
            self.ref = ref
            self._prefetched_log = prefetched_log

        def list_files(self):
            return list(self._files.keys())

        def prefetch_files(self, paths):
            if self._prefetched_log is not None:
                self._prefetched_log.append(list(paths))

        def read_file(self, path):
            norm = path.replace('\\', '/').strip('/')
            val = self._files.get(norm)
            if isinstance(val, bytes):
                raise UnicodeDecodeError('utf-8', val, 0, 1, 'binary file')
            return val


    class _MemoryProvider(ManifestProvider):
        name = 'memory'

        def __init__(self, files, ref='a' * 40):
            self._files = dict(files)
            self._ref = ref
            self.prefetched = []

        def accepts(self, repo):
            return True

        def open(self, query):
            return _MemorySession(self._files, ref=self._ref, prefetched_log=self.prefetched)


def _registry_with_conformity_scanners():
    base = get_resource_registry()
    scanners = list(base.scanners)
    if base.get_package_resource('manifest_facts') is None:
        scanners.append(ManifestFactsScanner())
    if base.get_package_resource('code_references') is None:
        scanners.append(CodeDependencyScanner())
    return ResourceRegistry(scanners)


@unittest.skipUnless(HAS_ROSDISTRO_EXTENDED, 'needs extended rosdistro branch')
class ScannerParityTest(unittest.TestCase):
    """Tree-based rosdistro scanners must match extract.extract_repo() identically."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.registry = _registry_with_conformity_scanners()

    def tearDown(self):
        self._tmp.cleanup()

    def _populate_files(self, repo_dir, files):
        for rel, content in files.items():
            p = repo_dir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                p.write_bytes(content)
            else:
                p.write_text(textwrap.dedent(content))

    def _run_both(self, files, repo_name='my_repo'):
        repo_dir = self.tmp / repo_name
        repo_dir.mkdir(exist_ok=True)
        self._populate_files(repo_dir, files)
        disk_extracted = extract.extract_repo(repo_dir, repo_name)

        mem_files = {
            k: (v if isinstance(v, bytes) else textwrap.dedent(v))
            for k, v in files.items()
        }
        provider = _MemoryProvider(mem_files, ref='1' * 40)
        dist_data = {
            'type': 'distribution',
            'version': 2,
            'repositories': {
                repo_name: {
                    'source': {
                        'type': 'git',
                        'url': f'https://example.com/{repo_name}.git',
                        'version': 'main',
                    }
                }
            },
        }
        with use_resource_registry(self.registry):
            cfg = CacheConfig({
                'source_package_resources': {
                    'package.xml': True,
                    'manifest_facts': True,
                    'include_layout': True,
                    'code_references': True,
                }
            })
            dist_cache = DistributionCache(
                'rolling',
                distribution_file_data=dist_data,
                config=cfg,
                distribution_type='ros2',
                distribution_status='rolling',
                python_version=3,
            )
            repo_spec = dist_cache.distribution_file.repositories[repo_name].source_repository
            CachedSourceManifestProvider(dist_cache, [provider])(repo_spec)
            v3 = dist_cache.get_data(version=3)

        if HAS_JSONSCHEMA:
            base_schema = json.loads(
                pkgutil.get_data('rosdistro', 'rosdistro_cache_3.schema.json').decode('utf-8')
            )
            Draft202012Validator(base_schema).validate(v3)
            composed_schema = self.registry.build_json_schema(base_schema)
            Draft202012Validator.check_schema(composed_schema)
            Draft202012Validator(composed_schema).validate(v3)

        commit, cached_extracted, error = cache_mod.extract_repo_from_cache(
            repo_name, v3['repositories'][repo_name]
        )
        self.assertIsNone(error)
        self.assertEqual(commit, '1' * 40)
        return disk_extracted, cached_extracted, provider, v3

    def test_multi_package_repo_exact_parity_and_prefetch(self):
        files = {
            'REPO_LICENSE': 'Apache 2.0\n',
            'app_pkg/package.xml': """\
                <?xml version="1.0"?>
                <package format="3">
                  <name>app_pkg</name>
                  <version compatibility="1.0.0">1.2.3</version>
                  <description>App package</description>
                  <maintainer email="alice@example.com">Alice</maintainer>
                  <license file="LICENSE">Apache-2.0</license>
                  <license file="../REPO_LICENSE">BSD-3-Clause</license>
                  <license file="MISSING">MIT</license>
                  <url type="docs">https://example.com</url>
                  <build_depend version_gte="1.0" version_lt="2.0">rclcpp</build_depend>
                  <exec_depend condition="($ROS_VERSION == 2">rclpy</exec_depend>
                  <group_depend>rosidl_interface_packages</group_depend>
                  <member_of_group condition="$ROS_VERSION == 2">my_group</member_of_group>
                  <export>
                    <build_type>ament_cmake</build_type>
                    <architecture_independent/>
                  </export>
                </package>
            """,
            'app_pkg/LICENSE': 'Apache 2.0\n',
            'app_pkg/CMakeLists.txt': """\
                cmake_minimum_required(VERSION 3.8)
                project(app_pkg)
                # find_package(commented_out REQUIRED)
                find_package(rclcpp REQUIRED)
                add_library(app_lib src/app.cpp)
                if(BUILD_TESTING)
                  find_package(ament_cmake_gtest REQUIRED)
                  add_executable(test_app test/test_app.cpp)
                endif()
            """,
            'app_pkg/include/app_pkg/public.hpp': """\
                #pragma once
                #include <rclcpp/rclcpp.hpp>
                #include <app_pkg/detail/internal.hpp>
            """,
            'app_pkg/include/app_pkg/detail/internal.hpp': '#pragma once\n',
            'app_pkg/include/custom_ns/sub/helper.hpp': '#pragma once\n',
            'app_pkg/src/local.hpp': '#pragma once\n',
            'app_pkg/src/app.cpp': """\
                #include "local.hpp"
                #include "app_pkg/public.hpp"
                #include <rcl/rcl.h>
            """,
            'app_pkg/test/test_app.cpp': """\
                #include <gtest/gtest.h>
                #include <std_msgs/msg/string.hpp>
            """,
            # Vendored code must be excluded from refs and prefetch
            'app_pkg/third_party/vendored.cpp': '#include <vendored/secret.hpp>\n',
            # Nested package must be excluded from parent's owned files
            'app_pkg/nested/package.xml': MANIFEST.format(name='nested_pkg', deps=''),
            'app_pkg/nested/src/nested.cpp': '#include <nested_dep/foo.hpp>\n',
            # Test-only interface package
            'test_msgs_pkg/package.xml': MANIFEST.format(name='test_msgs_pkg', deps='<test_depend>lib</test_depend>'),
            'test_msgs_pkg/msg/Sample.msg': 'int32 x\n',
            'test_msgs_pkg/CMakeLists.txt': """\
                project(test_msgs_pkg)
                find_package(lib REQUIRED)
                if(BUILD_TESTING)
                  add_executable(t test/t.cpp)
                endif()
            """,
            'test_msgs_pkg/include/test_msgs_pkg/h.hpp': '#include <lib/lib.hpp>\n',
        }

        disk, cached, provider, v3 = self._run_both(files)
        self.assertEqual(disk['packages'], cached['packages'])
        self.assertEqual(disk['problems'], [])
        self.assertEqual(cached['problems'], [])

        # Privacy: email address must NOT appear in manifest_facts
        mf = v3['repositories']['my_repo']['packages']['app_pkg']['source']['manifest_facts']
        self.assertNotIn('alice@example.com', json.dumps(mf))
        self.assertEqual(mf['maintainer'], [['Alice', True, 6]])
        self.assertEqual(
            mf['license'],
            [
                ['Apache-2.0', 'LICENSE', True, 7],
                ['BSD-3-Clause', '../REPO_LICENSE', True, 8],
                ['MIT', 'MISSING', False, 9],
            ],
        )

        # Prefetch must batch CMakeLists.txt + non-vendored C/C++ files only
        self.assertEqual(len(provider.prefetched), 1)
        prefetched = set(provider.prefetched[0])
        self.assertIn('app_pkg/CMakeLists.txt', prefetched)
        self.assertIn('app_pkg/src/app.cpp', prefetched)
        self.assertIn('test_msgs_pkg/include/test_msgs_pkg/h.hpp', prefetched)
        self.assertNotIn('app_pkg/third_party/vendored.cpp', prefetched)
        self.assertNotIn('app_pkg/nested/src/nested.cpp', prefetched)

    def test_root_level_package_parity(self):
        files = {
            'package.xml': MANIFEST.format(name='root_pkg', deps=''),
            'CMakeLists.txt': 'find_package(rclcpp REQUIRED)\n',
            'include/root_pkg/api.hpp': '#include <rcl/node.h>\n',
            'src/main.cpp': '#include <root_pkg/api.hpp>\n#include <rcutils/logging.h>\n',
        }
        disk, cached, _, v3 = self._run_both(files, repo_name='root_repo')
        self.assertEqual(disk['packages'], cached['packages'])
        # Stored manifest_facts keeps folder=None for repo-name independence
        mf = v3['repositories']['root_repo']['packages']['root_pkg']['source']['manifest_facts']
        self.assertIsNone(mf['folder'])
        # Resolved package manifest uses repo_name as folder (matching extract_repo)
        self.assertEqual(cached['packages']['root_pkg']['manifest']['folder'], 'root_repo')

    def test_binary_cpp_file_does_not_abort_scan(self):
        files = {
            'pkg/package.xml': MANIFEST.format(name='pkg', deps=''),
            'pkg/src/good.cpp': '#include <rclcpp/rclcpp.hpp>\n',
            'pkg/src/binary.h': b'\xff\xfe\x00\x01\x80',
        }
        mem_files = {
            k: (v if isinstance(v, bytes) else textwrap.dedent(v))
            for k, v in files.items()
        }
        provider = _MemoryProvider(mem_files)
        repo_spec = SourceRepositorySpecification(
            'my_repo', {'type': 'git', 'url': 'https://example.com/my_repo.git', 'version': 'main'}
        )
        with use_resource_registry(self.registry):
            rc = fetch_source_cache(
                provider, repo_spec,
                filepaths=('manifest_facts', 'include_layout', 'code_references'),
                metadata=(),
            )
        refs = rc['pkg']['code_references']['refs']
        self.assertEqual(refs, [['include', 'rclcpp/rclcpp.hpp', 'src/good.cpp:1', 'build']])

    def test_tree_only_resources_prefetch_zero_extra_files(self):
        files = {
            'pkg/package.xml': MANIFEST.format(name='pkg', deps=''),
            'pkg/include/pkg/a.hpp': '#include <rclcpp/rclcpp.hpp>\n',
            'pkg/src/a.cpp': '#include <rcl/rcl.h>\n',
        }
        provider = _MemoryProvider(files)
        repo_spec = SourceRepositorySpecification(
            'my_repo', {'type': 'git', 'url': 'https://example.com/my_repo.git', 'version': 'main'}
        )
        with use_resource_registry(self.registry):
            rc = fetch_source_cache(
                provider, repo_spec,
                filepaths=('manifest_facts', 'include_layout'),
                metadata=(),
            )
        self.assertEqual(provider.prefetched, [])
        self.assertEqual(rc['pkg']['include_layout'], {'pkg': {'dirs': [], 'files': True}})
        self.assertEqual(rc['pkg']['manifest_facts']['name'], [['pkg', 3]])


@unittest.skipUnless(
    HAS_ROSDISTRO_EXTENDED and shutil.which('opa') and shutil.which('git'),
    'needs extended rosdistro, opa, and git',
)
class CachePipelineTest(unittest.TestCase):
    """End-to-end offline conformity pipeline using a real generated Format 3 rosdistro cache."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.upstream = self.tmp / 'upstream'
        # lib <- mid <- app: app includes lib's header but only declares mid (a warn)
        self.repo('lib', 'lib', '', {'include/lib/lib.hpp': '#pragma once\n'})
        self.repo('mid', 'mid', '<depend>lib</depend>', {})
        self.repo('app', 'app', '<depend>mid</depend>', {'src/app.cpp': '#include <lib/lib.hpp>\n'})
        self.repo('other', 'other', '', {'src/other.cpp': '#include <vector>\n'})

        self.index_dir = self.tmp / 'index'
        (self.index_dir / 'testdistro').mkdir(parents=True)
        self._write_distribution(['lib', 'mid', 'app', 'other'])
        (self.index_dir / 'index-v4.yaml').write_text(json.dumps({
            'type': 'index',
            'version': 4,
            'distributions': {
                'testdistro': {
                    'distribution': ['testdistro/distribution.yaml'],
                    'distribution_type': 'ros2',
                    'distribution_status': 'active',
                    'python_version': 3,
                }
            },
        }))

        self.core = self.tmp / 'core.repos'
        self.core.write_text(json.dumps({'repositories': {
            'lib': {'type': 'git', 'url': (self.upstream / 'lib').as_uri()}}}))
        self.cache_dir = self.tmp / 'caches'
        self.state_cache = self.tmp / 'state_cache'
        self.state_git = self.tmp / 'state_git'
        self.registry = _registry_with_conformity_scanners()

    def tearDown(self):
        self._tmp.cleanup()

    def _write_distribution(self, repo_names):
        (self.index_dir / 'testdistro' / 'distribution.yaml').write_text(json.dumps({
            'type': 'distribution',
            'version': 2,
            'repositories': {
                name: {
                    'source': {
                        'type': 'git',
                        'url': (self.upstream / name).as_uri(),
                        'version': 'main',
                    }
                }
                for name in repo_names
            },
        }))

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

    def build_local_cache(self, preclean=False):
        with use_resource_registry(self.registry):
            cfg = CacheConfig({
                'source_package_resources': {
                    'package.xml': True,
                    'manifest_facts': True,
                    'include_layout': True,
                    'code_references': True,
                },
                'min_update_delta': 0,
                'rosdep': False,
            })
            generate_distribution_caches(
                str(self.index_dir / 'index-v4.yaml'),
                dist_names=['testdistro'],
                preclean=preclean,
                ignore_remote=True,
                config=cfg,
                output_dir=str(self.cache_dir),
                max_workers=2,
            )
        return self.cache_dir / 'testdistro-extended-cache.json.gz'

    def run_from_cache(self, cache_path, core_repos=None):
        """Run conformity strictly offline: forbid urlopen and git invocations."""
        def _no_network(*args, **kwargs):
            raise AssertionError(f'Network call forbidden in cache mode: {args} {kwargs}')

        def _no_git(*args, **kwargs):
            raise AssertionError(f'Git command forbidden in cache mode: {args} {kwargs}')

        with patch('urllib.request.urlopen', side_effect=_no_network), \
                patch('conformity.sources.git', side_effect=_no_git):
            return pipeline.run(
                'testdistro',
                index='https://forbidden.invalid/rosdistro',
                state_root=self.state_cache,
                sources_dir=self.tmp / 'unused_ws' / '{distro}',
                core_repos=core_repos,
                cache=str(cache_path),
            )

    def repo_state(self, state_root, repo):
        return json.loads((state_root / 'testdistro' / 'repos' / f'{repo}.json').read_text())

    def last_changes(self, state_root):
        info = json.loads((state_root / 'testdistro' / 'distro.json').read_text())
        return {c['repo']: c for c in info['history'][0]['changes']}

    def test_parity_with_git_checkout_and_strict_offline_execution(self):
        cache_path = self.build_local_cache(preclean=True)

        # Run both pipelines: full git checkout vs offline cache
        pipeline.run(
            'testdistro',
            index=str(self.index_dir),
            state_root=self.state_git,
            sources_dir=self.tmp / 'ws' / '{distro}',
            jobs=2,
            core_repos=str(self.core),
        )
        run_info = self.run_from_cache(cache_path, core_repos=str(self.core))
        self.assertEqual((run_info['read'], run_info['evaluated']), (4, 4))
        self.assertTrue(run_info['offline'])
        self.assertEqual(run_info['unreachable'], {})

        for name in ('lib', 'mid', 'app', 'other'):
            s_git = self.repo_state(self.state_git, name)
            s_cache = self.repo_state(self.state_cache, name)
            self.assertEqual(
                {k: v for k, v in s_git.items() if k != 'updated'},
                {k: v for k, v in s_cache.items() if k != 'updated'},
                f'State mismatch for repo {name}',
            )

        # Static site builds cleanly from cache-generated state
        out_site = self.tmp / '_site'
        distros = site.build(self.state_cache, out_site)
        self.assertEqual(distros, ['testdistro'])
        self.assertTrue((out_site / 'testdistro' / 'index.html').is_file())

    def test_incremental_updates_cycles_failures_and_removals(self):
        cache_path = self.build_local_cache(preclean=True)
        first = self.run_from_cache(cache_path)
        self.assertEqual((first['read'], first['evaluated']), (4, 4))
        self.assertFalse(self.repo_state(self.state_cache, 'lib')['core'])  # no core_repos, no network!

        # 1. Re-running on unchanged cache reads and evaluates nothing, rewrites no files
        files = {f: f.stat().st_mtime_ns for f in (self.state_cache / 'testdistro' / 'repos').iterdir()}
        second = self.run_from_cache(cache_path)
        self.assertEqual((second['read'], second['evaluated'], second['changed']), (0, 0, 0))
        self.assertEqual(files, {f: f.stat().st_mtime_ns for f in files})

        # 2. mid drops lib: cache rebuild updates mid only; conformity re-evaluates mid & app
        self.change_manifest('mid', 'mid', '')
        cache_path = self.build_local_cache(preclean=False)
        third = self.run_from_cache(cache_path)
        self.assertEqual((third['read'], third['evaluated']), (1, 2))
        changes = self.last_changes(self.state_cache)
        self.assertEqual(set(changes), {'mid', 'app'})
        self.assertEqual(changes['app']['deny_added'], ['app -> lib'])
        self.assertEqual(changes['app']['warn_fixed'], ['app -> lib'])

        # 3. Restore mid -> lib, then introduce cycle lib -> app -> mid -> lib
        self.change_manifest('mid', 'mid', '<depend>lib</depend>')
        self.change_manifest('lib', 'lib', '<depend>app</depend>')
        cache_path = self.build_local_cache(preclean=False)
        fourth = self.run_from_cache(cache_path)
        self.assertEqual(fourth['read'], 2)
        cycles = {
            pkg: f
            for repo in ('lib', 'mid', 'app')
            for pkg, fs in self.repo_state(self.state_cache, repo)['findings'].items()
            for f in fs['deny'] if f[0] == 'dependency-cycle'
        }
        self.assertEqual(set(cycles), {'lib', 'mid', 'app'})

        # 4. Unreachable repo recorded as source_failure in cache keeps last results with error
        self.change_manifest('lib', 'lib', '')
        shutil.rmtree(self.upstream / 'app')
        cache_path = self.build_local_cache(preclean=True)
        fifth = self.run_from_cache(cache_path)
        self.assertIn('app', fifth['unreachable'])
        app_state = self.repo_state(self.state_cache, 'app')
        self.assertIn('error', app_state)
        self.assertIn('app', app_state['packages'])

        # 5. Repository dropped from distribution in cache is removed from state
        self._write_distribution(['lib', 'mid'])
        cache_path = self.build_local_cache(preclean=True)
        self.run_from_cache(cache_path)
        self.assertFalse((self.state_cache / 'testdistro' / 'repos' / 'other.json').exists())
        self.assertTrue(self.last_changes(self.state_cache)['other']['removed'])

    def test_cli_offline_active_and_run_discovery(self):
        cache_path = self.build_local_cache(preclean=True)

        def _no_network(*args, **kwargs):
            raise AssertionError(f'Network call forbidden: {args} {kwargs}')

        with patch('urllib.request.urlopen', side_effect=_no_network):
            # Discover distros from cache directory
            self.assertEqual(cache_mod.discover_distros(self.cache_dir), ['testdistro'])
            self.assertEqual(cache_mod.discover_distros(cache_path), ['testdistro'])

            # CLI: run without distro name, passing single cache file
            rc = cli_main([
                '--state', str(self.state_cache),
                'run', '--cache', str(cache_path),
            ])
            self.assertEqual(rc, 0)
            self.assertTrue((self.state_cache / 'testdistro' / 'distro.json').is_file())

            # CLI: active from cache dir
            rc = cli_main(['active', '--cache', str(self.cache_dir)])
            self.assertEqual(rc, 0)

    def test_rejects_cache_missing_conformity_resources(self):
        # Build a cache with only package.xml (no conformity scanner resources)
        with use_resource_registry(self.registry):
            cfg = CacheConfig({
                'source_package_resources': {'package.xml': True},
                'rosdep': False,
            })
            generate_distribution_caches(
                str(self.index_dir / 'index-v4.yaml'),
                dist_names=['testdistro'],
                preclean=True,
                ignore_remote=True,
                config=cfg,
                output_dir=str(self.cache_dir),
                max_workers=1,
            )
        cache_path = self.cache_dir / 'testdistro-extended-cache.json.gz'
        with self.assertRaises(RuntimeError) as ctx:
            self.run_from_cache(cache_path)
        self.assertIn('manifest_facts', str(ctx.exception))
        self.assertIn('include_layout', str(ctx.exception))
        self.assertIn('code_references', str(ctx.exception))

    def test_rejects_mismatched_distro_and_format2_cache(self):
        cache_path = self.build_local_cache(preclean=True)
        with self.assertRaises(ValueError):
            pipeline.run(
                'other_distro',
                index='',
                state_root=self.state_cache,
                sources_dir=self.tmp / 'unused',
                cache=str(cache_path),
            )
        v2_path = self.tmp / 'v2-cache.json.gz'
        v2_path.write_bytes(gzip.compress(json.dumps({
            'type': 'cache', 'version': 2, 'name': 'testdistro',
        }).encode('utf-8')))
        with self.assertRaises(ValueError):
            cache_mod.load_cache(v2_path)


if __name__ == '__main__':
    unittest.main()
