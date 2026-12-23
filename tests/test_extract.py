#!/usr/bin/env python3
"""Extraction + attribution on small temporary repositories (ported from the quickstart).

Usage: python3 -m unittest discover tests
"""
import tempfile
import textwrap
import unittest
from pathlib import Path

from conformity import attribute, conditions, extract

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


class ExtractTest(unittest.TestCase):

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.src = Path(self._tmp.name)
        # lib provides include/lib/, used by the packages under test
        write(self.src / 'lib/package.xml', MANIFEST.format(name='lib', deps=''))
        write(self.src / 'lib/include/lib/lib.hpp', '#pragma once\n')

    def tearDown(self):
        self._tmp.cleanup()

    def package(self, name, cmake, deps='<test_depend>lib</test_depend>'):
        write(self.src / name / 'package.xml', MANIFEST.format(name=name, deps=deps))
        write(self.src / name / 'CMakeLists.txt', cmake)
        write(self.src / name / 'include' / name / 'helper.hpp', '#include <lib/lib.hpp>\n')

    def scan(self):
        """Evidence for the whole folder, as if it were one repository named 'repo'."""
        packages = extract.extract_repo(self.src, 'repo')['packages']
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
        # msgs has no include/ in its source (headers are generated at build time), and
        # another package ships a copy of them: includes still mean msgs
        write(self.src / 'msgs/package.xml', MANIFEST.format(name='msgs', deps=''))
        write(self.src / 'msgs/msg/Thing.msg', 'int32 x\n')
        write(self.src / 'copier/package.xml', MANIFEST.format(name='copier', deps=''))
        write(self.src / 'copier/include/msgs/msg/thing.hpp', '#pragma once\n')
        write(self.src / 'msgs/include/msgs/helpers.hpp', '#pragma once\n')  # some hand-written too
        write(self.src / 'user/package.xml', MANIFEST.format(name='user', deps=''))
        write(self.src / 'user/src/user.cpp', '#include <msgs/msg/thing.hpp>\n')
        deps = {(e['dep'], e['confidence']) for e in self.scan() if e['pkg'] == 'user'}
        self.assertEqual(deps, {('msgs', 'high')})

    def test_prefix_shipped_by_namesake_and_another_package_is_ambiguous(self):
        # depthai and depthai_v3 both ship include/depthai/
        for name in ('depthai', 'depthai_v3'):
            write(self.src / name / 'package.xml', MANIFEST.format(name=name, deps=''))
            write(self.src / name / 'include/depthai/device.hpp', '#pragma once\n')
        write(self.src / 'driver/package.xml', MANIFEST.format(name='driver', deps=''))
        write(self.src / 'driver/src/driver.cpp', '#include <depthai/device.hpp>\n')
        deps = {(e['dep'], e['confidence']) for e in self.scan() if e['pkg'] == 'driver'}
        self.assertEqual(deps, {('depthai', 'ambiguous')})

    def test_metapackage_does_not_own_its_name_as_prefix(self):
        # moveit (no include/, no msg/) vs. moveit_core keeping moveit/ in a nested include/
        write(self.src / 'moveit/package.xml', MANIFEST.format(name='moveit', deps=''))
        write(self.src / 'moveit_core/package.xml', MANIFEST.format(name='moveit_core', deps=''))
        write(self.src / 'moveit_core/robot_model/include/moveit/robot_model/model.hpp', '#pragma once\n')
        write(self.src / 'user/package.xml', MANIFEST.format(name='user', deps=''))
        write(self.src / 'user/src/user.cpp', '#include <moveit/robot_model/model.hpp>\n')
        self.assertEqual([e for e in self.scan() if e['pkg'] == 'user'], [])


class ManifestTest(unittest.TestCase):
    """The REP 149 facts the extractor records for the policy."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.src = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def manifest(self, text, files=()):
        write(self.src / 'folder' / 'package.xml', text)
        for f in files:
            write(self.src / 'folder' / f, 'x\n')
        result = extract.extract_repo(self.src, 'repo')
        return result['packages'], result['problems']

    def test_facts_with_line_numbers(self):
        packages, _ = self.manifest("""\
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
        packages, _ = self.manifest("""\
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
        merged, _ = attribute.merge_packages({'repo': {'packages': packages}}, conditions.ros2_env('rolling'))
        pkg = merged['pkg']
        self.assertEqual(pkg['deps'], {'build': ['rclcpp'], 'run': ['rclcpp'], 'test': []})
        self.assertEqual(pkg['groups'], ['plugins'])
        self.assertEqual(pkg['build_type'], 'ament_cmake')
        humble, _ = attribute.merge_packages({'repo': {'packages': packages}}, conditions.ros2_env('humble'))
        self.assertEqual(humble['pkg']['deps']['test'], ['old_test'])

    def test_conditions_reject_invalid_syntax_and_default_active(self):
        for bad in ('', 'foo', '$A == 1 == 1', '($ROS_VERSION == 2'):
            self.assertIsNotNone(conditions.error(bad))
            self.assertTrue(conditions.active(bad, {'ROS_VERSION': '2'}))

    def test_maintainer_email_is_kept_only_as_valid_or_not(self):
        packages, _ = self.manifest(MANIFEST.format(name='pkg', deps='').replace(
            '<maintainer email="x@example.com">x</maintainer>',
            '<maintainer email="x@example.com">A</maintainer>'
            '<maintainer email="not an email">B</maintainer>'
            '<maintainer>C</maintainer>'))
        self.assertEqual([m[:2] for m in packages['pkg']['manifest']['maintainer']],
                         [['A', True], ['B', False], ['C', False]])
        self.assertNotIn('example.com', repr(packages))

    def test_unparseable_manifest_is_a_problem_not_a_package(self):
        packages, problems = self.manifest('<package><name>pkg</name>')
        self.assertEqual(packages, {})
        self.assertIn('invalid XML', problems[0])



class SymlinkTest(unittest.TestCase):
    """A cloned repository is untrusted: nothing outside it is read, listed or probed."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name)
        self.repo = base / 'repo'
        # Outside the repository, like the checkout's .git/config with its token
        self.secret = base / 'outside'
        write(self.secret / 'config', '#include <leaked/token.hpp>\nfind_package(leaked_token)\n')
        write(self.secret / 'leaked_dir/x.h', '')
        write(self.secret / 'pkg/package.xml', MANIFEST.format(name='leaked_pkg', deps=''))
        write(self.secret / 'pkg/src/a.cpp', '#include <leaked/token.hpp>\n')

    def tearDown(self):
        self._tmp.cleanup()

    def link(self, rel, target):
        path = self.repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.symlink_to(target)

    def test_symlinks_out_of_the_repository_are_not_followed(self):
        write(self.repo / 'pkg/package.xml', MANIFEST.format(name='pkg', deps='').replace(
            '<license>Apache-2.0</license>',
            '<license file="LICENSE">Apache-2.0</license>'))
        write(self.repo / 'pkg/src/ok.cpp', '#include <inside/fine.hpp>\n')
        self.link('pkg/LICENSE', self.secret / 'config')                # license file
        self.link('pkg/CMakeLists.txt', self.secret / 'config')         # CMake
        self.link('pkg/src/evil.cpp', self.secret / 'config')           # a source file
        self.link('pkg/include', self.secret)                           # include/ layout
        self.link('elsewhere', self.secret / 'pkg')                     # a package dir
        self.link('bad/package.xml', self.secret / 'pkg/package.xml')   # a manifest
        result = extract.extract_repo(self.repo, 'repo')
        self.assertEqual(sorted(result['packages']), ['pkg'])
        pkg = result['packages']['pkg']
        self.assertEqual(pkg['refs'], [['include', 'inside/fine.hpp', 'repo/pkg/src/ok.cpp:1', 'build']])
        self.assertEqual(pkg['include'], {})
        self.assertFalse(pkg['manifest']['license'][0][2])
        self.assertEqual(len(result['problems']), 1)
        self.assertIn('symlink out of the repository', result['problems'][0])
        self.assertNotIn('leaked', repr(result))

    def test_symlinks_inside_the_repository_still_work(self):
        write(self.repo / 'pkg/package.xml', MANIFEST.format(name='pkg', deps='').replace(
            '<license>Apache-2.0</license>',
            '<license file="LICENSE">Apache-2.0</license>'))
        write(self.repo / 'LICENSE.txt', 'x\n')
        write(self.repo / 'shared/a.cpp', '#include <dep/dep.hpp>\n')
        self.link('pkg/LICENSE', self.repo / 'LICENSE.txt')
        self.link('pkg/src/a.cpp', self.repo / 'shared/a.cpp')
        pkg = extract.extract_repo(self.repo, 'repo')['packages']['pkg']
        self.assertTrue(pkg['manifest']['license'][0][2])
        self.assertEqual([r[1] for r in pkg['refs']], ['dep/dep.hpp'])


if __name__ == '__main__':
    unittest.main()
