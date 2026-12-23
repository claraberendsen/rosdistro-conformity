#!/usr/bin/env python3
"""Extraction, condition, and attribution tests backed by pure parsers and rosdistro scanners.

Usage: python3 -m unittest discover tests
"""
import textwrap
import unittest

from rosdistro import (
    CacheConfig,
    CachedSourceManifestProvider,
    DistributionCache,
    ResourceRegistry,
    get_resource_registry,
    use_resource_registry,
)
from rosdistro.manifest_provider.engine import ManifestProvider, ManifestSession

from conformity import attribute, cache as cache_mod, conditions, extract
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


class _MemorySession(ManifestSession):
    def __init__(self, files):
        self._files = dict(files)
        self.ref = '1' * 40

    def list_files(self):
        return list(self._files)

    def read_file(self, path):
        return self._files.get(path.replace('\\', '/').strip('/'))


class _MemoryProvider(ManifestProvider):
    name = 'memory'

    def __init__(self, files):
        self._files = dict(files)

    def accepts(self, repo):
        return True

    def open(self, query):
        return _MemorySession(self._files)


def _scan_repo(files, repo_name='repo'):
    base = get_resource_registry()
    scanners = list(base.scanners)
    if base.get_package_resource('manifest_facts') is None:
        scanners.append(ManifestFactsScanner())
    if base.get_package_resource('code_references') is None:
        scanners.append(CodeDependencyScanner())
    dist_data = {
        'type': 'distribution',
        'version': 2,
        'repositories': {
            repo_name: {'source': {'type': 'git', 'url': f'https://example.com/{repo_name}.git', 'version': 'main'}}
        },
    }
    with use_resource_registry(ResourceRegistry(scanners)):
        cfg = CacheConfig({
            'source_package_resources': {
                'package.xml': True,
                'manifest_facts': True,
                'include_layout': True,
                'code_references': True,
            }
        })
        dc = DistributionCache('rolling', distribution_file_data=dist_data, config=cfg)
        repo_spec = dc.distribution_file.repositories[repo_name].source_repository
        CachedSourceManifestProvider(dc, [_MemoryProvider(files)])(repo_spec)
        v3 = dc.get_data(version=3)
    _, extracted, err = cache_mod.extract_repo_from_cache(repo_name, v3['repositories'][repo_name])
    assert err is None, err
    return extracted


class ExtractTest(unittest.TestCase):

    def setUp(self):
        # lib provides include/lib/, used by the packages under test
        self.files = {
            'lib/package.xml': MANIFEST.format(name='lib', deps=''),
            'lib/include/lib/lib.hpp': '#pragma once\n',
        }

    def write(self, rel, text):
        self.files[rel] = textwrap.dedent(text)

    def package(self, name, cmake, deps='<test_depend>lib</test_depend>'):
        self.write(f'{name}/package.xml', MANIFEST.format(name=name, deps=deps))
        self.write(f'{name}/CMakeLists.txt', cmake)
        self.write(f'{name}/include/{name}/helper.hpp', '#include <lib/lib.hpp>\n')

    def scan(self):
        packages = _scan_repo(self.files, 'repo')['packages']
        owners = attribute.include_owners(packages)
        return [e for n, info in sorted(packages.items())
                for e in attribute.evidence_of(n, info, owners)]

    def evidence(self, pkg):
        return [e for e in self.scan() if e['pkg'] == pkg and e['dep'] == 'lib']

    def test_package_that_only_builds_tests_is_test_code(self):
        self.package('qos_tests', """
            cmake_minimum_required(VERSION 3.8)
            project(qos_tests)
            if(BUILD_TESTING)
              find_package(lib REQUIRED)
              include_directories(include)
              add_library(support test/support.cpp)
              add_executable(test_qos test/test_qos.cpp)
            endif()
        """)
        kinds = {(e['via'], e['kind']) for e in self.evidence('qos_tests')}
        self.assertEqual(kinds, {('find_package', 'test'), ('include', 'test')})

    def test_find_package_outside_test_block_in_test_only_package_is_test(self):
        self.package('qos_tests', """
            project(qos_tests)
            find_package(lib REQUIRED)
            if(BUILD_TESTING)
              add_executable(test_qos test/test_qos.cpp)
            endif()
        """)
        kinds = {(e['via'], e['kind']) for e in self.evidence('qos_tests')}
        self.assertEqual(kinds, {('find_package', 'test'), ('include', 'test')})

    def test_package_with_a_library_outside_tests_is_build_code(self):
        self.package('mixed', """
            project(mixed)
            find_package(lib REQUIRED)
            add_library(mixed src/mixed.cpp)
            if(BUILD_TESTING)
              add_executable(test_mixed test/test_mixed.cpp)
            endif()
        """)
        kinds = {(e['via'], e['kind']) for e in self.evidence('mixed')}
        self.assertEqual(kinds, {('find_package', 'build'), ('include', 'build')})

    def test_package_without_targets_is_build_code(self):
        # e.g. a header-only package: no add_library, so nothing says it's test-only
        self.package('header_only', """
            project(header_only)
            find_package(lib REQUIRED)
            install(DIRECTORY include/ DESTINATION include)
        """)
        kinds = {e['kind'] for e in self.evidence('header_only')}
        self.assertEqual(kinds, {'build'})

    def test_generated_headers_belong_to_the_package_named_like_them(self):
        self.write('msgs/package.xml', MANIFEST.format(name='msgs', deps=''))
        self.write('msgs/msg/Thing.msg', 'int32 x\n')
        self.write('copier/package.xml', MANIFEST.format(name='copier', deps=''))
        self.write('copier/include/msgs/msg/thing.hpp', '#pragma once\n')
        self.write('msgs/include/msgs/helpers.hpp', '#pragma once\n')
        self.write('user/package.xml', MANIFEST.format(name='user', deps=''))
        self.write('user/src/user.cpp', '#include <msgs/msg/thing.hpp>\n')
        deps = {(e['dep'], e['confidence']) for e in self.scan() if e['pkg'] == 'user'}
        self.assertEqual(deps, {('msgs', 'high')})

    def test_prefix_shipped_by_namesake_and_another_package_is_ambiguous(self):
        for name in ('depthai', 'depthai_v3'):
            self.write(f'{name}/package.xml', MANIFEST.format(name=name, deps=''))
            self.write(f'{name}/include/depthai/device.hpp', '#pragma once\n')
        self.write('driver/package.xml', MANIFEST.format(name='driver', deps=''))
        self.write('driver/src/driver.cpp', '#include <depthai/device.hpp>\n')
        deps = {(e['dep'], e['confidence']) for e in self.scan() if e['pkg'] == 'driver'}
        self.assertEqual(deps, {('depthai', 'ambiguous')})

    def test_metapackage_does_not_own_its_name_as_prefix(self):
        self.write('moveit/package.xml', MANIFEST.format(name='moveit', deps=''))
        self.write('moveit_core/package.xml', MANIFEST.format(name='moveit_core', deps=''))
        self.write('moveit_core/robot_model/include/moveit/robot_model/model.hpp', '#pragma once\n')
        self.write('user/package.xml', MANIFEST.format(name='user', deps=''))
        self.write('user/src/user.cpp', '#include <moveit/robot_model/model.hpp>\n')
        self.assertEqual([e for e in self.scan() if e['pkg'] == 'user'], [])


class ManifestTest(unittest.TestCase):
    """The REP 149 facts the extractor records for the policy."""

    def manifest(self, text, files=()):
        xml = textwrap.dedent(text)
        file_set = set(files)
        name, info = extract.parse_manifest_xml(xml, folder='folder', license_exists=file_set.__contains__)
        cpp_paths = extract.cpp_source_paths(files)
        info['compiles'] = extract.has_cpp_sources(cpp_paths)
        return {name: info}

    def test_facts_with_line_numbers(self):
        packages = self.manifest("""\
            <?xml version="1.0"?>
            <package format="3">
              <name>pkg</name>
              <version compatibility="1.0.0">1.2.3</version>
              <description>x</description>
              <maintainer email="a@example.com">A</maintainer>
              <license file="LICENSE">Apache-2.0</license>
              <license file="MISSING">MIT</license>
              <url type="docs">https://example.com</url>
              <build_depend version_gte="1.1" version_lt="2.0">genmsg</build_depend>
              <exec_depend condition="($ROS_VERSION == 2">rclpy</exec_depend>
              <group_depend>rosidl_interface_packages</group_depend>
              <foo/>
              <export>
                <build_type>ament_cmake</build_type>
                <architecture_independent/>
              </export>
            </package>
        """, files=['LICENSE', 'src/x.cpp'])
        info = packages['pkg']
        m = info['manifest']
        self.assertEqual((m['root'], m['format'], m['line'], m['folder']), ('package', '3', 2, 'folder'))
        self.assertEqual(m['children']['foo'], 13)
        self.assertEqual(m['version'], [['1.2.3', '1.0.0', 4]])
        self.assertEqual(m['maintainer'], [['A', True, 6]])
        self.assertEqual(m['license'], [['Apache-2.0', 'LICENSE', True, 7], ['MIT', 'MISSING', False, 8]])
        self.assertEqual(m['url'], [['docs', 9]])
        self.assertEqual(m['deps'][0], ['build_depend', 'genmsg', None, {'version_gte': '1.1', 'version_lt': '2.0'}, 10])
        self.assertEqual(len(m['bad_conditions']), 1)
        tag, expr, msg, line = m['bad_conditions'][0]
        self.assertEqual((tag, expr, line), ('exec_depend', '($ROS_VERSION == 2', 11))
        self.assertIn('failed to parse', msg)
        self.assertEqual(m['group_depend'], [['rosidl_interface_packages', None, 12]])
        self.assertEqual(m['build_type'], [['ament_cmake', None, 15]])
        self.assertEqual(m['architecture_independent'], 16)
        self.assertTrue(info['compiles'])

    def test_conditions_decide_what_applies(self):
        packages = self.manifest("""\
            <package format="3">
              <name>pkg</name>
              <depend condition="$ROS_VERSION == 1">roscpp</depend>
              <depend condition="$ROS_VERSION == 2">rclcpp</depend>
              <test_depend condition="$ROS_DISTRO == humble">old_test</test_depend>
              <member_of_group condition="$ROS_VERSION == 2">plugins</member_of_group>
              <export>
                <build_type condition="$ROS_VERSION == 1">catkin</build_type>
                <build_type condition="$ROS_VERSION == 2">ament_cmake</build_type>
              </export>
            </package>
        """)
        merged, _ = attribute.merge_packages({'repo': {'packages': {k: {**v, 'path': f'repo/{k}'} for k, v in packages.items()}}}, conditions.ros2_env('rolling'))
        pkg = merged['pkg']
        self.assertEqual(pkg['deps'], {'build': ['rclcpp'], 'run': ['rclcpp'], 'test': []})
        self.assertEqual(pkg['groups'], ['plugins'])
        self.assertEqual(pkg['build_type'], 'ament_cmake')
        humble, _ = attribute.merge_packages({'repo': {'packages': {k: {**v, 'path': f'repo/{k}'} for k, v in packages.items()}}}, conditions.ros2_env('humble'))
        self.assertEqual(humble['pkg']['deps']['test'], ['old_test'])

    def test_conditions_reject_invalid_syntax_and_default_active(self):
        for bad in ('', 'foo', '$A == 1 == 1', '($ROS_VERSION == 2'):
            self.assertIsNotNone(conditions.error(bad))
            self.assertTrue(conditions.active(bad, {'ROS_VERSION': '2'}))

    def test_maintainer_email_is_kept_only_as_valid_or_not(self):
        packages = self.manifest(MANIFEST.format(name='pkg', deps='').replace(
            '<maintainer email="x@example.com">x</maintainer>',
            '<maintainer email="x@example.com">A</maintainer>'
            '<maintainer email="not an email">B</maintainer>'
            '<maintainer>C</maintainer>'))
        self.assertEqual([m[:2] for m in packages['pkg']['manifest']['maintainer']],
                         [['A', True], ['B', False], ['C', False]])
        self.assertNotIn('example.com', repr(packages))

    def test_unparseable_manifest_raises_manifest_error(self):
        with self.assertRaises(extract.ManifestError) as ctx:
            extract.parse_manifest_xml('<package><name>pkg</name>', folder='folder')
        self.assertIn('invalid XML', str(ctx.exception))


if __name__ == '__main__':
    unittest.main()
