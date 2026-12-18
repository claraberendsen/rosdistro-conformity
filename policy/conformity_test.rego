package ros.conformity_test

import rego.v1

import data.ros.conformity

# a -> b declared; c uses b without declaring anything; d gets b through a's export
packages := {
	"b": {"deps": {"build": [], "run": [], "test": []}},
	"a": {"deps": {"build": ["b"], "run": ["b"], "test": []}},
	"c": {"deps": {"build": [], "run": [], "test": []}},
	"d": {"deps": {"build": ["a"], "run": ["a"], "test": []}},
}

ev(pkg, dep) := {"pkg": pkg, "dep": dep, "kind": "build", "via": "include", "where": "x.cpp:1", "confidence": "high"}

test_undeclared_dependency_is_denied if {
	result := conformity.deny with input as {"workspace": {"packages": packages}, "evidence": [ev("c", "b")]}
	count(result) == 1
	some v in result
	v.pkg == "c"
	v.dep == "b"
}

test_declared_dependency_passes if {
	inp := {"workspace": {"packages": packages}, "evidence": [ev("a", "b")]}
	count(conformity.deny) == 0 with input as inp
	count(conformity.warn) == 0 with input as inp
}

test_transitive_only_warns_but_does_not_deny if {
	inp := {"workspace": {"packages": packages}, "evidence": [ev("d", "b")]}
	count(conformity.deny) == 0 with input as inp
	count(conformity.warn) == 1 with input as inp
}

test_non_workspace_dependency_is_ignored if {
	inp := {"workspace": {"packages": packages}, "evidence": [ev("c", "rclcpp")]}
	count(conformity.deny) == 0 with input as inp
}

test_unresolved_evidence_marks_untrusted if {
	e := object.union(ev("a", "${PLUGIN}"), {"confidence": "unresolved"})
	inp := {"workspace": {"packages": packages}, "evidence": [e]}
	conformity.untrusted == {"a"} with input as inp
}

test_dependency_through_underlay_is_declared if {
	pk := object.union(packages, {
		"rcl": {"underlay": true, "deps": {"build": [], "run": [], "test": []}},
		"rclcpp": {"underlay": true, "deps": {"build": ["rcl"], "run": ["rcl"], "test": []}},
		"e": {"deps": {"build": ["rclcpp"], "run": ["rclcpp"], "test": []}},
	})
	inp := {"workspace": {"packages": pk}, "evidence": [ev("e", "rclcpp"), ev("c", "rclcpp")]}
	count(conformity.deny) == 1 with input as inp
	count(conformity.warn) == 0 with input as inp
}

test_baseline_suppresses_known_violation if {
	inp := {"workspace": {"packages": packages}, "evidence": [ev("c", "b")]}
	count(conformity.deny) == 1 with input as inp
	count(conformity.new_violations) == 0 with input as inp with data.ros.baseline as ["c->b"]
}

# t uses b only from its tests and declares it as test_depend
test_test_use_satisfied_by_test_depend if {
	pk := object.union(packages, {"t": {"deps": {"build": [], "run": [], "test": ["b"]}}})
	e := object.union(ev("t", "b"), {"kind": "test"})
	count(conformity.deny) == 0 with input as {"workspace": {"packages": pk}, "evidence": [e]}
	count(conformity.warn) == 0 with input as {"workspace": {"packages": pk}, "evidence": [e]}
}

test_build_use_not_satisfied_by_test_depend if {
	pk := object.union(packages, {"t": {"deps": {"build": [], "run": [], "test": ["b"]}}})
	count(conformity.deny) == 1 with input as {"workspace": {"packages": pk}, "evidence": [ev("t", "b")]}
}

test_ambiguous_evidence_is_ignored if {
	e := object.union(ev("c", "b"), {"confidence": "ambiguous"})
	inp := {"workspace": {"packages": packages}, "evidence": [e]}
	count(conformity.deny) == 0 with input as inp
	conformity.untrusted == set() with input as inp
}

# d gets b through a; once a is an aggregator (its exports are its interface), that's fine
test_convention_suppresses_transitive_warning if {
	inp := {"workspace": {"packages": packages}, "evidence": [ev("d", "b")]}
	count(conformity.warn) == 1 with input as inp
	count(conformity.warn) == 0 with input as inp with data.ros.conventions.aggregators as ["a"]
}

# Several lines using the same transitive dependency are one warning
test_transitive_uses_grouped_per_dependency if {
	e2 := object.union(ev("d", "b"), {"where": "y.cpp:7"})
	inp := {"workspace": {"packages": packages}, "evidence": [ev("d", "b"), e2]}
	count(conformity.warn) == 1 with input as inp
	some v in conformity.warn with input as inp
	v.evidence == ["x.cpp:1", "y.cpp:7"]
	v.through == ["a"]
	v.where == "x.cpp:1"
}

# ---- REP 149: the dependency graph must be acyclic

pkg(build, test) := {"path": "r/p", "deps": {"build": build, "run": [], "test": test}}

test_no_cycle_in_a_tree if {
	inp := {"workspace": {"packages": packages}, "evidence": []}
	count([v | some v in conformity.deny; v.rule == "dependency-cycle"]) == 0 with input as inp
}

test_build_cycle_is_denied_for_every_package_in_it if {
	pk := {"x": pkg(["y"], []), "y": pkg(["z"], []), "z": pkg(["x"], []), "w": pkg(["x"], [])}
	found := {[v.pkg, v.dep, v.kind] | some v in conformity.deny; v.rule == "dependency-cycle"} with input as {"workspace": {"packages": pk}, "evidence": []}
	found == {["x", "y", "build"], ["y", "z", "build"], ["z", "x", "build"]}
}

test_cycle_closed_by_test_depend_is_test_kind if {
	pk := {"x": pkg(["y"], []), "y": pkg([], ["x"])}
	found := {[v.pkg, v.dep, v.kind] | some v in conformity.deny; v.rule == "dependency-cycle"} with input as {"workspace": {"packages": pk}, "evidence": []}
	found == {["x", "y", "test"], ["y", "x", "test"]}
}

test_package_depending_on_itself_is_a_cycle if {
	pk := {"x": pkg(["x"], [])}
	found := {[v.pkg, v.dep] | some v in conformity.deny; v.rule == "dependency-cycle"} with input as {"workspace": {"packages": pk}, "evidence": []}
	found == {["x", "x"]}
}

test_cycle_marks_package_untrusted if {
	pk := {"x": pkg(["y"], []), "y": pkg(["x"], [])}
	conformity.untrusted == {"x", "y"} with input as {"workspace": {"packages": pk}, "evidence": []}
}

test_incremental_run_checks_only_the_packages_given if {
	pk := {"x": pkg(["y"], []), "y": pkg(["x"], [])}
	found := {v.pkg | some v in conformity.deny; v.rule == "dependency-cycle"} with input as {"workspace": {"packages": pk}, "evidence": [], "evaluate": ["y"]}
	found == {"y"}
}
