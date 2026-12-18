package ros.rep149_test

import rego.v1

import data.ros.conformity

# A conforming format 3 manifest, in the extractor's shape
good := {
	"root": "package", "format": "3", "line": 2, "folder": "pkg",
	"children": {"name": 3, "version": 4, "description": 5, "maintainer": 6, "license": 7, "url": 8, "depend": 9, "export": 12},
	"name": [["pkg", 3]],
	"version": [["1.2.3", null, 4]],
	"description": [[true, 5]],
	"maintainer": [["Someone", "someone@example.com", 6]],
	"license": [["Apache-2.0", null, false, 7]],
	"url": [["website", 8]],
	"deps": [
		["depend", "rclcpp", null, {}, 9],
		["build_depend", "genmsg", null, {"version_gte": "1.1", "version_lt": "2.0"}, 10],
		["exec_depend", "rclpy", "$ROS_VERSION == 2", {}, 11],
	],
	"group_depend": [], "member_of_group": [],
	"build_type": [["ament_cmake", null, 13]],
	"metapackage": null, "architecture_independent": null,
	"bad_conditions": [],
}

inp(m) := inp_compiles(m, false)

inp_compiles(m, compiles) := {"workspace": {"packages": {"pkg": {
	"path": "repo/pkg", "manifest": m, "compiles": compiles,
	"deps": {"build": [], "run": [], "test": []},
}}}, "evidence": []}

# [rule, severity, subject] of every manifest finding
found(i) := {[v.rule, "deny", v.dep] | some v in conformity.deny with input as i; v.kind == "manifest"} | {[v.rule, "warn", v.dep] | some v in conformity.warn with input as i; v.kind == "manifest"}

test_conforming_manifest_has_no_findings if {
	found(inp(good)) == set()
}

test_format_2_warns if {
	found(inp(object.union(good, {"format": "2"}))) == {["manifest-format", "warn", "format=\"2\""]}
}

test_missing_format_is_format_1 if {
	found(inp(object.union(good, {"format": null}))) == {["manifest-format", "warn", "format=\"1\""]}
}

test_unknown_format_is_denied if {
	found(inp(object.union(good, {"format": "4"}))) == {["manifest-format", "deny", "format=\"4\""]}
}

test_unknown_tag_is_denied if {
	m := object.union(good, {"children": object.union(good.children, {"run_depend": 14, "foo": 15})})
	found(inp(m)) == {["unknown-tag", "deny", "<run_depend>"], ["unknown-tag", "deny", "<foo>"]}
}

test_run_depend_in_format_1_is_only_the_format_warning if {
	m := object.union(good, {"format": "1", "children": object.union(good.children, {"run_depend": 14})})
	found(inp(m)) == {["manifest-format", "warn", "format=\"1\""]}
}

test_missing_required_tags_are_denied if {
	m := object.union(good, {"license": [], "maintainer": []})
	found(inp(m)) == {["missing-tag", "deny", "<license>"], ["missing-tag", "deny", "<maintainer>"]}
}

test_empty_description_is_denied if {
	found(inp(object.union(good, {"description": [[false, 5]]}))) == {["missing-tag", "deny", "<description>"]}
}

test_two_versions_are_denied if {
	m := object.union(good, {"version": [["1.2.3", null, 4], ["1.2.4", null, 14]]})
	found(inp(m)) == {["duplicate-tag", "deny", "<version>"]}
	some v in conformity.deny with input as inp(m)
	v.where == "repo/pkg/package.xml:14"
}

test_name_with_invalid_characters_is_denied if {
	m := object.union(good, {"name": [["my.pkg", 3]], "folder": "my.pkg"})
	found(inp(m)) == {["name-format", "deny", "my.pkg"]}
}

test_name_with_capitals_warns if {
	m := object.union(good, {"name": [["MyPkg", 3]], "folder": "MyPkg"})
	found(inp(m)) == {["name-format", "warn", "MyPkg"]}
}

test_name_with_dash_is_accepted if {
	m := object.union(good, {"name": [["my-pkg", 3]], "folder": "my-pkg"})
	found(inp(m)) == set()
}

test_name_different_from_folder_warns if {
	found(inp(object.union(good, {"folder": "pkg_ros2"}))) == {["name-folder", "warn", "pkg_ros2"]}
}

test_version_format if {
	found(inp(object.union(good, {"version": [["1.2", null, 4]]}))) == {["version-format", "deny", "1.2"]}
	found(inp(object.union(good, {"version": [["1.2.3-rc1", null, 4]]}))) == {["version-format", "deny", "1.2.3-rc1"]}
	found(inp(object.union(good, {"version": [["1.2.3", "1.2", 4]]}))) == {["version-format", "deny", "1.2"]}
}

test_maintainer_without_email_is_denied if {
	m := object.union(good, {"maintainer": [["Someone", null, 6], ["Other", "not-an-email", 7]]})
	found(inp(m)) == {["maintainer-email", "deny", "Someone"], ["maintainer-email", "deny", "Other"]}
}

test_license_file_must_exist if {
	found(inp(object.union(good, {"license": [["MIT", "LICENSE", false, 7]]}))) == {["license-file", "deny", "LICENSE"]}
	found(inp(object.union(good, {"license": [["MIT", "LICENSE", true, 7]]}))) == set()
}

test_several_licenses_in_one_tag_warns if {
	found(inp(object.union(good, {"license": [["Apache-2.0 OR MIT", null, false, 7]]}))) == {["license-separate", "warn", "Apache-2.0 OR MIT"]}
}

test_unknown_url_type_warns if {
	found(inp(object.union(good, {"url": [["docs", 8]]}))) == {["url-type", "warn", "docs"]}
}

test_depend_combined_with_equivalent_tag_is_denied if {
	m := object.union(good, {"deps": array.concat(good.deps, [["exec_depend", "rclcpp", null, {}, 14]])})
	found(inp(m)) == {["depend-combined", "deny", "rclcpp"]}
}

test_depend_and_test_depend_may_combine if {
	m := object.union(good, {"deps": array.concat(good.deps, [["test_depend", "rclcpp", null, {}, 14]])})
	found(inp(m)) == set()
}

test_depend_under_different_conditions_may_combine if {
	m := object.union(good, {"deps": array.concat(good.deps, [["exec_depend", "rclcpp", "$ROS_VERSION == 1", {}, 14]])})
	found(inp(m)) == set()
}

test_dependency_version_attributes if {
	bad := object.union(good, {"deps": [["build_depend", "x", null, {"version_gte": "one"}, 9]]})
	found(inp(bad)) == {["dependency-version", "deny", "x"]}
	three := object.union(good, {"deps": [["build_depend", "x", null, {"version_gte": "1", "version_lt": "2", "version_eq": "1.5"}, 9]]})
	found(inp(three)) == {["dependency-version", "deny", "x"]}
}

test_invalid_condition_is_denied if {
	m := object.union(good, {"bad_conditions": [["exec_depend", "($ROS_VERSION == 2", "unbalanced parenthesis", 11]]})
	found(inp(m)) == {["condition-syntax", "deny", "($ROS_VERSION == 2"]}
}

test_group_name_warns if {
	found(inp(object.union(good, {"group_depend": [["RMW Implementations", null, 14]]}))) == {["group-name", "warn", "RMW Implementations"]}
	found(inp(object.union(good, {"group_depend": [["rosidl_interface_packages", null, 14]]}))) == set()
}

test_several_unconditional_build_types_warn if {
	m := object.union(good, {"build_type": [["ament_cmake", null, 13], ["catkin", null, 14]]})
	found(inp(m)) == {["build-type", "warn", "ament_cmake, catkin"]}
	conditional := object.union(good, {"build_type": [["catkin", "$ROS_VERSION == 1", 13], ["ament_cmake", "$ROS_VERSION == 2", 14]]})
	found(inp(conditional)) == set()
}

test_architecture_independent_package_that_compiles_warns if {
	m := object.union(good, {"architecture_independent": 13})
	found(inp_compiles(m, true)) == {["architecture-independent", "warn", "<architecture_independent/>"]}
	found(inp_compiles(m, false)) == set()
}

test_metapackage_only_exec_depend if {
	meta := object.union(good, {"metapackage": 13, "deps": [
		["buildtool_depend", "ament_cmake", null, {}, 9],
		["exec_depend", "a", null, {}, 10],
	]})
	found(inp(meta)) == set()
	bad := object.union(meta, {"deps": array.concat(meta.deps, [
		["test_depend", "gtest", null, {}, 11],
		["buildtool_depend", "catkin", null, {}, 12],
	])})
	found(inp(bad)) == {["metapackage", "deny", "gtest"], ["metapackage", "deny", "ament_cmake, catkin"]}
}

test_group_dependency_closes_a_cycle if {
	# a group_depends on "plugins"; b is a member and depends on a
	pk := {
		"a": {"path": "r/a", "deps": {"build": [], "run": [], "test": []}, "group_depends": ["plugins"]},
		"b": {"path": "r/b", "deps": {"build": ["a"], "run": [], "test": []}, "groups": ["plugins"]},
	}
	cycles := {[v.pkg, v.dep, v.kind] | some v in conformity.deny with input as {"workspace": {"packages": pk}, "evidence": []}; v.rule == "dependency-cycle"}
	cycles == {["a", "b", "group"], ["b", "a", "group"]}
}
