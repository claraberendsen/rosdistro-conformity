#!/usr/bin/env python3
"""Tests for the rosdistro resource scanner plugins and offline cache-backed conformity mode.

Usage: python3 -m unittest discover -v tests
"""
import gzip
import io
import json
import os
import pkgutil
import shutil
import subprocess
import tarfile
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

from jsonschema import Draft202012Validator
from rosdistro import (
    CacheConfig,
    CachedSourceManifestProvider,
    DistributionCache,
    ResourceRegistry,
    get_resource_registry,
    reset_resource_registry,
    use_resource_registry,
)
from rosdistro.cli.rosdistro_build_cache import main as rosdistro_build_cache_main
from rosdistro.distribution_cache_generator import generate_distribution_caches
from rosdistro.manifest_provider.engine import ManifestProvider, ManifestSession, fetch_source_cache
from rosdistro.manifest_provider.github import github_source_manifest_provider
from rosdistro.source_repository_specification import SourceRepositorySpecification

from conformity import cache as cache_mod, pipeline, site
from conformity.__main__ import main as cli_main
from conformity.rosdistro_scanners import CodeDependencyScanner, ManifestFactsScanner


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


class ScannerTest(unittest.TestCase):
    """Tree-based rosdistro scanners populate valid Format 3 extended cache resources."""

    def setUp(self):
        self.registry = _registry_with_conformity_scanners()

    def _run_scanner(self, files, repo_name='my_repo'):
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
        return cached_extracted, provider, v3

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

        cached, provider, v3 = self._run_scanner(files)
        self.assertEqual(cached['problems'], [])
        self.assertEqual(sorted(cached['packages']), ['app_pkg', 'test_msgs_pkg'])
        app = cached['packages']['app_pkg']
        self.assertEqual(app['path'], 'my_repo/app_pkg')
        self.assertTrue(app['compiles'])
        self.assertFalse(app['interface'])
        self.assertEqual(
            app['include'],
            {
                'app_pkg': {'dirs': ['detail'], 'files': True},
                'custom_ns': {'dirs': ['sub'], 'files': False},
            },
        )
        self.assertEqual(
            app['refs'],
            [
                ['find_package', 'rclcpp', 'my_repo/app_pkg/CMakeLists.txt:4', 'build'],
                ['find_package', 'ament_cmake_gtest', 'my_repo/app_pkg/CMakeLists.txt:7', 'test'],
                ['include', 'rclcpp/rclcpp.hpp', 'my_repo/app_pkg/include/app_pkg/public.hpp:2', 'build'],
                ['include', 'rcl/rcl.h', 'my_repo/app_pkg/src/app.cpp:3', 'build'],
                ['include', 'gtest/gtest.h', 'my_repo/app_pkg/test/test_app.cpp:1', 'test'],
                ['include', 'std_msgs/msg/string.hpp', 'my_repo/app_pkg/test/test_app.cpp:2', 'test'],
            ],
        )
        tpkg = cached['packages']['test_msgs_pkg']
        self.assertTrue(tpkg['interface'])
        self.assertFalse(tpkg['compiles'])
        self.assertEqual(
            tpkg['refs'],
            [
                ['find_package', 'lib', 'my_repo/test_msgs_pkg/CMakeLists.txt:2', 'test'],
                ['include', 'lib/lib.hpp', 'my_repo/test_msgs_pkg/include/test_msgs_pkg/h.hpp:1', 'test'],
            ],
        )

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
        cached, _, v3 = self._run_scanner(files, repo_name='root_repo')
        pkg = cached['packages']['root_pkg']
        self.assertEqual(pkg['path'], 'root_repo')
        self.assertTrue(pkg['compiles'])
        self.assertEqual(
            pkg['refs'],
            [
                ['find_package', 'rclcpp', 'root_repo/CMakeLists.txt:1', 'build'],
                ['include', 'rcl/node.h', 'root_repo/include/root_pkg/api.hpp:1', 'build'],
                ['include', 'rcutils/logging.h', 'root_repo/src/main.cpp:2', 'build'],
            ],
        )
        # Stored manifest_facts keeps folder=None for repo-name independence
        mf = v3['repositories']['root_repo']['packages']['root_pkg']['source']['manifest_facts']
        self.assertIsNone(mf['folder'])
        # Resolved package manifest uses repo_name as folder
        self.assertEqual(pkg['manifest']['folder'], 'root_repo')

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

    def test_github_tarball_prefetch_with_conformity_scanners(self):
        sha = 'e' * 40
        cpp_files = {f'pkg_a/src/f{i:02d}.cpp': f'#include <dep_{i:02d}/h.hpp>\n' for i in range(28)}
        tar_files = {
            'pkg_a/package.xml': MANIFEST.format(name='pkg_a', deps=''),
            'pkg_a/CMakeLists.txt': 'find_package(rclcpp REQUIRED)\n',
            'shared.hpp': '#include <linked_dep/api.hpp>\n',
            'pkg_a/src/bin.h': b'\xff\xfe\x00\x01',
            **cpp_files,
        }
        symlinks = {
            'pkg_a/hop.hpp': '../shared.hpp',
            'pkg_a/src/in_link.hpp': '../hop.hpp',
            'pkg_a/src/out_link.hpp': '../../../../etc/passwd',
        }
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode='w:gz') as tf:
            for path, content in tar_files.items():
                raw = content if isinstance(content, bytes) else content.encode('utf-8')
                ti = tarfile.TarInfo(name=f'my_repo-{sha}/{path}')
                ti.size = len(raw)
                tf.addfile(ti, io.BytesIO(raw))
            for link_path, target in symlinks.items():
                ti = tarfile.TarInfo(name=f'my_repo-{sha}/{link_path}')
                ti.type = tarfile.SYMTYPE
                ti.linkname = target
                tf.addfile(ti)
        tar_bytes = buf.getvalue()

        tree_paths = list(tar_files) + list(symlinks)
        raw_files = {k: (v if isinstance(v, str) else '') for k, v in tar_files.items()}
        raw_files['pkg_a/src/in_link.hpp'] = '#include <raw_fallback/unused.hpp>\n'
        raw_files['pkg_a/src/out_link.hpp'] = '#include <leaked/passwd.hpp>\n'

        class _MockResp(io.BytesIO):
            def __init__(self, payload, headers=None):
                super().__init__(payload)
                self.headers = headers or {}
                self.status = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                self.close()
                return False

        requested = []

        def fake_urlopen(req, timeout=None):
            url = req.get_full_url() if hasattr(req, 'get_full_url') else str(req)
            requested.append(url)
            if url == 'https://api.github.com/repos/org/my_repo/commits/main':
                return _MockResp(sha.encode('utf-8'))
            if url == f'https://api.github.com/repos/org/my_repo/git/trees/{sha}?recursive=1':
                tree = [{'path': p, 'type': 'blob'} for p in tree_paths]
                return _MockResp(json.dumps({'tree': tree, 'truncated': False}).encode('utf-8'))
            if url == f'https://codeload.github.com/org/my_repo/tar.gz/{sha}':
                return _MockResp(tar_bytes, headers={'Content-Length': str(len(tar_bytes))})
            raw_prefix = f'https://raw.githubusercontent.com/org/my_repo/{sha}/'
            if url.startswith(raw_prefix):
                rel = url[len(raw_prefix):]
                if rel in raw_files:
                    return _MockResp(raw_files[rel].encode('utf-8'))
            raise HTTPError(url, 404, 'Not Found', {}, io.BytesIO(b''))

        spec = SourceRepositorySpecification(
            'my_repo', {'type': 'git', 'url': 'https://github.com/org/my_repo.git', 'version': 'main'}
        )
        env = {'GITHUB_TOKEN': '', 'ROSDISTRO_GITHUB_TARBALL': '1', 'ROSDISTRO_GITHUB_TARBALL_THRESHOLD': '5'}
        with use_resource_registry(self.registry), \
                patch.dict(os.environ, env), \
                patch('rosdistro.manifest_provider.github.urlopen', side_effect=fake_urlopen):
            rc = github_source_manifest_provider(
                spec,
                filepaths=('manifest_facts', 'include_layout', 'code_references'),
                metadata=(),
            )

        self.assertEqual(requested.count(f'https://codeload.github.com/org/my_repo/tar.gz/{sha}'), 1)
        raw_prefix = f'https://raw.githubusercontent.com/org/my_repo/{sha}/'
        self.assertEqual([u[len(raw_prefix):] for u in requested if u.startswith(raw_prefix)], ['pkg_a/package.xml'])
        targets = {r[1] for r in rc['pkg_a']['code_references']['refs']}
        self.assertIn('rclcpp', targets)
        self.assertIn('dep_00/h.hpp', targets)
        self.assertIn('dep_27/h.hpp', targets)
        self.assertIn('linked_dep/api.hpp', targets)
        self.assertNotIn('leaked/passwd.hpp', targets)
        self.assertNotIn('raw_fallback/unused.hpp', targets)


@unittest.skipUnless(shutil.which('opa') and shutil.which('git'), 'needs opa and git')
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
        """Run conformity strictly offline: forbid urlopen invocations."""
        def _no_network(*args, **kwargs):
            raise AssertionError(f'Network call forbidden in cache mode: {args} {kwargs}')

        with patch('urllib.request.urlopen', side_effect=_no_network), \
                patch('rosdistro.loader.urlopen', side_effect=_no_network):
            return pipeline.run(
                'testdistro',
                cache=str(cache_path),
                state_root=self.state_cache,
                core_repos=core_repos,
            )

    def repo_state(self, state_root, repo):
        return json.loads((state_root / 'testdistro' / 'repos' / f'{repo}.json').read_text())

    def last_changes(self, state_root):
        info = json.loads((state_root / 'testdistro' / 'distro.json').read_text())
        return {c['repo']: c for c in info['history'][0]['changes']}

    def test_strict_offline_execution_and_site_build(self):
        cache_path = self.build_local_cache(preclean=True)
        run_info = self.run_from_cache(cache_path, core_repos=str(self.core))
        self.assertEqual((run_info['read'], run_info['evaluated']), (4, 4))
        self.assertTrue(run_info['offline'])
        self.assertEqual(run_info['unreachable'], {})
        self.assertEqual(
            self.repo_state(self.state_cache, 'app')['findings']['app']['warn'][0][:3],
            ['transitive-only', 'lib', 'build'],
        )
        self.assertEqual(
            sum(self.repo_state(self.state_cache, r)['deny'] for r in ('lib', 'mid', 'app', 'other')),
            0,
        )
        self.assertTrue(self.repo_state(self.state_cache, 'lib')['core'])
        self.assertFalse(self.repo_state(self.state_cache, 'app')['core'])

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

            # CLI: run without distro name, passing single cache file and {distro} core-repos template
            core_dir = self.tmp / 'core_tpl'
            core_dir.mkdir()
            shutil.copy2(self.core, core_dir / 'testdistro.repos')
            rc = cli_main([
                '--state', str(self.state_cache),
                'run', '--cache', str(cache_path),
                '--core-repos', str(core_dir / '{distro}.repos'),
            ])
            self.assertEqual(rc, 0)
            self.assertTrue((self.state_cache / 'testdistro' / 'distro.json').is_file())
            self.assertTrue(self.repo_state(self.state_cache, 'lib')['core'])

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
                cache=str(cache_path),
                state_root=self.state_cache,
            )
        v2_path = self.tmp / 'v2-cache.json.gz'
        v2_path.write_bytes(gzip.compress(json.dumps({
            'type': 'cache', 'version': 2, 'name': 'testdistro',
        }).encode('utf-8')))
        with self.assertRaises(ValueError):
            cache_mod.load_cache(v2_path)

    def test_repos_core_without_core_repos_in_cache_mode_fails(self):
        cache_path = self.build_local_cache(preclean=True)
        with self.assertRaises(SystemExit) as ctx:
            pipeline.run(
                'testdistro',
                cache=str(cache_path),
                state_root=self.state_cache,
                only={'core'},
            )
        self.assertIn('--core-repos', str(ctx.exception))

    def test_manifest_rule_finding_and_fix_are_logged(self):
        cache_path = self.build_local_cache(preclean=True)
        self.run_from_cache(cache_path)
        d = self.upstream / 'other'
        bad_xml = MANIFEST.format(name='other', deps='').replace(
            '<license>Apache-2.0</license>', '<license file="MISSING">Apache-2.0</license>'
        )
        (d / 'other' / 'package.xml').write_text(bad_xml)
        git(d, 'commit', '-q', '-am', 'missing license file')
        cache_path = self.build_local_cache(preclean=False)
        run = self.run_from_cache(cache_path)
        self.assertEqual((run['read'], run['evaluated']), (1, 1))
        deny = self.repo_state(self.state_cache, 'other')['findings']['other']['deny']
        self.assertEqual(deny, [['license-file', 'MISSING', 'manifest', 'file not found', 'other/other/package.xml:7']])
        self.assertEqual(self.last_changes(self.state_cache)['other']['deny_added'], ['other: license-file MISSING'])

    def test_conditional_dependency_for_ros1_does_not_count(self):
        self.change_manifest('app', 'app', '<depend>mid</depend><depend condition="$ROS_VERSION == 1">lib</depend>')
        cache_path = self.build_local_cache(preclean=True)
        self.run_from_cache(cache_path)
        warn = self.repo_state(self.state_cache, 'app')['findings']['app']['warn']
        self.assertEqual([w[:2] for w in warn], [['transitive-only', 'lib']])

    def test_git_provider_symlink_containment(self):
        secret = self.tmp / 'secret.hpp'
        secret.write_text('#include <leaked_secret/top_secret.hpp>\n')
        d = self.upstream / 'symrepo'
        (d / 'sympkg' / 'src').mkdir(parents=True)
        (d / 'sympkg' / 'include' / 'sympkg').mkdir(parents=True)
        (d / 'sympkg' / 'include' / 'sympkg' / 'api.hpp').write_text('#pragma once\n')
        (d / 'sympkg' / 'package.xml').write_text(MANIFEST.format(name='sympkg', deps=''))
        (d / 'sympkg' / 'src' / 'main.cpp').write_text('#include <rclcpp/rclcpp.hpp>\n')
        (d / 'shared.hpp').write_text('#include <std_msgs/msg/string.hpp>\n')
        (d / 'sympkg' / 'src' / 'in_repo_link.hpp').symlink_to('../../shared.hpp')
        (d / 'sympkg' / 'src' / 'escaped_link.hpp').symlink_to(secret)
        (d / 'sympkg' / 'CATKIN_IGNORE').symlink_to(secret)
        git(d, 'init', '-q', '-b', 'main')
        (d / 'sympkg' / 'src' / 'git_cfg_link.hpp').symlink_to('../../.git/config')
        git(d, 'add', '-A')
        git(d, 'commit', '-q', '-m', 'init')

        self._write_distribution(['symrepo'])
        cache_path = self.build_local_cache(preclean=True)
        data = cache_mod.load_cache(cache_path)
        _, cached_ext, err = cache_mod.extract_repo_from_cache('symrepo', data['repositories']['symrepo'])
        self.assertIsNone(err)
        self.assertEqual(
            cached_ext['packages']['sympkg']['refs'],
            [
                ['include', 'std_msgs/msg/string.hpp', 'symrepo/sympkg/src/in_repo_link.hpp:1', 'build'],
                ['include', 'rclcpp/rclcpp.hpp', 'symrepo/sympkg/src/main.cpp:1', 'build'],
            ],
        )
        self.assertNotIn('leaked_secret', json.dumps(cached_ext))

    def test_cli_extended_preset_auto_discovery_and_backfill(self):
        reset_resource_registry()
        discovered = {s.name for s in get_resource_registry().scanners}
        if not {'manifest_facts', 'code_dependencies'} <= discovered:
            self.skipTest('rosdistro-conformity entry points not installed in this environment')

        # 1. Pure CLI `rosdistro_build_cache --extended` discovers and enables plugins automatically
        cli_out = self.tmp / 'cli_out'
        cli_out.mkdir()
        orig_cwd = os.getcwd()
        try:
            os.chdir(cli_out)
            rc = rosdistro_build_cache_main([
                '--extended', '--preclean', '--ignore-remote',
                str(self.index_dir / 'index-v4.yaml'), 'testdistro',
            ])
        finally:
            os.chdir(orig_cwd)
        self.assertIn(rc, (0, None))
        cache_gz = cli_out / 'testdistro-extended-cache.json.gz'
        self.assertTrue(cache_gz.is_file())
        cache_mod.check_required_resources(cache_mod.load_cache(cache_gz), cache_gz)
        run_info = self.run_from_cache(cache_gz)
        self.assertEqual((run_info['read'], run_info['evaluated']), (4, 4))

        # 2. Incremental backfill from a plain extended cache built without conformity plugins
        plain_out = self.tmp / 'plain_out'
        plain_out.mkdir()
        builtins_only = ResourceRegistry([
            s for s in get_resource_registry().scanners
            if s.name not in ('manifest_facts', 'code_dependencies')
        ])
        with use_resource_registry(builtins_only):
            generate_distribution_caches(
                str(self.index_dir / 'index-v4.yaml'),
                dist_names=['testdistro'],
                preclean=True,
                ignore_remote=True,
                config='extended',
                output_dir=str(plain_out),
                max_workers=1,
            )
        plain_gz = plain_out / 'testdistro-extended-cache.json.gz'
        with self.assertRaises(RuntimeError):
            cache_mod.check_required_resources(cache_mod.load_cache(plain_gz), plain_gz)

        try:
            os.chdir(plain_out)
            rc = rosdistro_build_cache_main([
                '--extended', '--ignore-remote', '--min-update-delta', '86400',
                str(self.index_dir / 'index-v4.yaml'), 'testdistro',
            ])
        finally:
            os.chdir(orig_cwd)
        self.assertIn(rc, (0, None))
        cache_mod.check_required_resources(cache_mod.load_cache(plain_gz), plain_gz)


if __name__ == '__main__':
    unittest.main()
