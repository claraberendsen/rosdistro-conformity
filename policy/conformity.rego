package ros.conformity

import rego.v1

pkgs := input.workspace.packages

# Declared graph: build + run edges between workspace packages only.
fwd[n] := {d |
	some c in ["build", "run"]
	some d in info.deps[c]
	pkgs[d]
} if some n, info in pkgs

# Workspace packages n declares directly for a use of this kind. Test code may also use
# what test_depend declares; build and run code may not.
direct(n, "test") := {d |
	some c in ["build", "run", "test"]
	some d in pkgs[n].deps[c]
	pkgs[d]
}

direct(n, kind) := fwd[n] if kind != "test"

# Everything those direct dependencies make available, following build and run exports.
declared_closure(n, kind) := graph.reachable(fwd, direct(n, kind)) - {n}

# Evidence that points at another workspace package and names it with certainty
# ("unresolved" and "ambiguous" evidence can't support a deny or a warn).
ws_evidence contains e if {
	some e in input.evidence
	e.confidence == "high"
	pkgs[e.dep]
	e.dep != e.pkg
}

# Aggregators: packages whose exports are their interface, e.g. ament_cmake (exports
# ament_cmake_python, ament_cmake_test, ...) or ament_lint_common (exports the linters).
# Using something an aggregator you declare exports is not "transitive-only".
# Supplied as data: {"ros": {"conventions": {"aggregators": [...]}}}
default aggregators := []

aggregators := data.ros.conventions.aggregators

# Correctness: nothing in the declared graph connects the package to what it uses,
# so build selection can skip it when the dependency changes.
deny contains v if {
	some e in ws_evidence
	not e.dep in declared_closure(e.pkg, e.kind)
	v := {
		"rule": "undeclared-dependency",
		"pkg": e.pkg,
		"dep": e.dep,
		"where": e.where,
		"kind": e.kind,
		"via": e.via,
		"msg": sprintf("%s uses %s (%s via %s) but package.xml has no path to it: selection can miss %s",
			[e.pkg, e.dep, e.where, e.via, e.pkg]),
	}
}

# Fragility: reachable only through another package's export. Selection is still
# correct, but the build breaks if that package stops exporting it.
# One warning per package and dependency, with every line that uses it as evidence.
transitive_use contains e if {
	some e in ws_evidence
	e.dep in declared_closure(e.pkg, e.kind)
	not e.dep in direct(e.pkg, e.kind)
	not declared_via_convention(e)
}

transitive_uses_of[pkg] := [e | some e in transitive_use; e.pkg == pkg] if {
	some pkg in {e.pkg | some e in transitive_use}
}

warn contains v if {
	some pkg, uses in transitive_uses_of
	some dep in {e.dep | some e in uses}
	pair := [e | some e in uses; e.dep == dep]
	kind := warn_kind(pair)
	evidence := sort([e.where | some e in pair])
	# The declared dependencies that bring dep in
	through := sort([d | some d in direct(pkg, kind); dep in graph.reachable(fwd, {d})])
	v := {
		"rule": "transitive-only",
		"pkg": pkg,
		"dep": dep,
		"where": evidence[0],
		"evidence": evidence,
		"through": through,
		"kind": kind,
		"via": concat(", ", sort({e.via | some e in pair})),
		"msg": sprintf("%s uses %s (%s%s) but only gets it through %s: declare it directly",
			[pkg, dep, evidence[0], more(count(evidence)), concat(", ", through)]),
	}
}

# Library code needs <depend>; only test code using it means <test_depend> is enough
warn_kind(pair) := "build" if {
	some e in pair
	e.kind != "test"
} else := "test"

more(1) := ""

more(n) := sprintf(" and %d more", [n - 1]) if n > 1

declared_via_convention(e) if {
	some a in aggregators
	a in direct(e.pkg, e.kind)
	e.dep in graph.reachable(fwd, {a})
}

# REP 149: "The dependency graph must be acyclic. No package may directly or indirectly
# depend on itself." Every dependency tag counts, and group dependencies too. Kind: a
# cycle through build and run edges breaks the build order ("build"); one that needs a
# test_depend to close is "test"; one that needs a group dependency is "group" (it only
# exists when the group's members are built from source in one workspace).
declared_deps[n] := {d |
	some c in ["build", "run", "test"]
	some d in info.deps[c]
	pkgs[d]
} if some n, info in pkgs

all_deps[n] := {d |
	some c in ["build", "run", "test"]
	some d in info.deps[c]
	pkgs[d]
} | {m |
	# "The dependency graph must be acyclic even when considering group dependencies."
	some g in object.get(info, "group_depends", [])
	some m, other in pkgs
	g in object.get(other, "groups", [])
} if some n, info in pkgs

# Packages checked for cycles: input.evaluate when given (an incremental run passes the
# packages whose input changed), otherwise every workspace package.
cycle_checked contains n if {
	some n in input.evaluate
	pkgs[n]
}

cycle_checked contains n if {
	not input.evaluate
	some n in workspace_pkgs
}

in_cycle contains n if {
	some n in cycle_checked
	n in graph.reachable(all_deps, all_deps[n])
}

# One finding per package and dependency that leads back to it
deny contains v if {
	some n in in_cycle
	some d in all_deps[n]
	n in graph.reachable(all_deps, {d})
	kind := cycle_kind(n, d)
	v := {
		"rule": "dependency-cycle",
		"pkg": n,
		"dep": d,
		"where": sprintf("%s/package.xml:1", [pkgs[n].path]),
		"kind": kind,
		"via": "package.xml",
		"msg": sprintf("%s depends on %s, which depends back on %s: REP 149 requires an acyclic dependency graph",
			[n, d, n]),
	}
}

cycle_kind(n, d) := "build" if {
	d in fwd[n]
	n in graph.reachable(fwd, {d})
} else := "test" if {
	d in declared_deps[n]
	n in graph.reachable(declared_deps, {d})
} else := "group"

# Packages whose real dependencies can't be fully known: selection must always build them.
untrusted contains e.pkg if {
	some e in input.evidence
	e.confidence == "unresolved"
}

untrusted contains v.pkg if some v in deny

# Ratchet: the PR gate fails only on violations not already in the baseline.
default baseline := []

baseline := data.ros.baseline

new_violations contains v if {
	some v in deny
	not sprintf("%s->%s", [v.pkg, v.dep]) in baseline
}

# Packages being checked (underlay packages only provide dependencies).
workspace_pkgs := {n | some n, info in pkgs; not info.underlay}

summary := {
	"packages": count(workspace_pkgs),
	"deny": count(deny),
	"warn": count(warn),
	"new_violations": count(new_violations),
	"untrusted": untrusted,
	"trusted_ratio": (count(workspace_pkgs) - count(untrusted)) / max([count(workspace_pkgs), 1]),
}
