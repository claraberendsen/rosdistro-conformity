package ros.conformity

# REP 149 (package manifest format 3): the requirements on package.xml itself.
# https://ros.org/reps/rep-0149.html
#
# Facts come from the extractor (input.workspace.packages[n].manifest, with line numbers);
# every rule here quotes the REP. "must" / "required" / "not permitted" -> deny,
# "should" / "not recommended" / "with a validation warning" -> warn.
# The acyclic rule is in conformity.rego (dependency-cycle).

import rego.v1

# Packages checked: the same scope as the cycle rule (input.evaluate when given)
manifest_checked contains n if {
	some n in cycle_checked
	pkgs[n].manifest
}

loc(n, line) := sprintf("%s/package.xml:%d", [pkgs[n].path, line])

finding(rule, n, subject, line, detail, msg) := {
	"rule": rule,
	"pkg": n,
	"dep": subject,
	"where": loc(n, line),
	"evidence": [loc(n, line)],
	"through": [],
	"kind": "manifest",
	"via": detail,
	"msg": sprintf("%s: %s", [n, msg]),
}

# ---- <package format="3">

# "For this interface, you *must* specify format="3"." Format 2 (REP 140) and format 1
# (REP 127, assumed when the attribute is missing) are older specifications: warn.
warn contains finding("manifest-format", n, sprintf("format=%q", [f]), m.line, "older format",
	sprintf("package.xml uses format %s; REP 149 requires format=\"3\"", [f])) if {
	some n in manifest_checked
	m := pkgs[n].manifest
	f := format_of(m)
	f in {"1", "2"}
}

deny contains finding("manifest-format", n, sprintf("format=%q", [f]), m.line, "unknown format",
	sprintf("format=%q is not a package.xml format; REP 149 requires format=\"3\"", [f])) if {
	some n in manifest_checked
	m := pkgs[n].manifest
	f := format_of(m)
	not f in {"1", "2", "3"}
}

format_of(m) := m.format if m.format != null

else := "1"

# ---- tags allowed under <package>

# "No other tags are permitted directly under the <package> element."
allowed_tags := {
	"name", "version", "description", "maintainer", "license", "url", "author",
	"build_depend", "build_export_depend", "buildtool_depend", "buildtool_export_depend",
	"exec_depend", "depend", "doc_depend", "test_depend", "conflict", "replace",
	"group_depend", "member_of_group", "export",
}

deny contains finding("unknown-tag", n, sprintf("<%s>", [tag]), line, "not a REP 149 tag",
	sprintf("<%s> is not permitted directly under <package>", [tag])) if {
	some n in manifest_checked
	m := pkgs[n].manifest
	some tag, line in m.children
	not tag in allowed_tags
	not format1_run_depend(m, tag)
}

# format 1 manifests use <run_depend>; reported through manifest-format instead
format1_run_depend(m, "run_depend") if format_of(m) == "1"

# ---- required tags

# "Required Tags": name, version, description, maintainer (at least one), license (at least one)
required_tags := ["version", "description", "maintainer", "license"]

deny contains finding("missing-tag", n, sprintf("<%s>", [tag]), m.line, "required",
	sprintf("package.xml has no <%s>, a required tag", [tag])) if {
	some n in manifest_checked
	m := pkgs[n].manifest
	some tag in required_tags
	count(m[tag]) == 0
}

deny contains finding("missing-tag", n, "<description>", d[1], "empty",
	"<description> is empty") if {
	some n in manifest_checked
	some d in pkgs[n].manifest.description
	d[0] == false
}

# name, version and description aren't "(multiple)" tags
deny contains finding("duplicate-tag", n, sprintf("<%s>", [tag]), m[tag][1][count(m[tag][1]) - 1], "single tag",
	sprintf("package.xml has %d <%s> tags; only one is allowed", [count(m[tag]), tag])) if {
	some n in manifest_checked
	m := pkgs[n].manifest
	some tag in ["name", "version", "description"]
	count(m[tag]) > 1
}

# ---- <name>

# "The package name must start with a letter and contain only lowercase alphabetic,
# numeric or underscore characters." Exemptions: dashes may be permitted; capital letters
# "may also be accepted in the package name, with a validation warning".
deny contains finding("name-format", n, name, line, "invalid characters",
	sprintf("name %q must start with a letter and contain only lowercase letters, digits and underscores", [name])) if {
	some n in manifest_checked
	[name, line] := pkgs[n].manifest.name[0]
	not regex.match(`^[A-Za-z][A-Za-z0-9_-]*$`, name)
}

warn contains finding("name-format", n, name, line, "capital letters",
	sprintf("name %q has capital letters: accepted for legacy packages, with a warning", [name])) if {
	some n in manifest_checked
	[name, line] := pkgs[n].manifest.name[0]
	regex.match(`^[A-Za-z][A-Za-z0-9_-]*$`, name)
	regex.match(`[A-Z]`, name)
}

# "It may differ from the folder name into which it is checked out, but that is *not* recommended."
warn contains finding("name-folder", n, m.folder, line, "folder name",
	sprintf("package %q is in a folder named %q: REP 149 recommends they match", [name, m.folder])) if {
	some n in manifest_checked
	m := pkgs[n].manifest
	[name, line] := m.name[0]
	m.folder != name
}

# ---- <version>

# "The version number of the package in the format MAJOR.MINOR.PATCH where each part is
# numeric only." The compatibility attribute has the same format.
deny contains finding("version-format", n, v[0], v[2], "<version>",
	sprintf("version %q is not MAJOR.MINOR.PATCH (numbers only)", [v[0]])) if {
	some n in manifest_checked
	some v in pkgs[n].manifest.version
	not semver(v[0])
}

deny contains finding("version-format", n, v[1], v[2], "compatibility attribute",
	sprintf("compatibility=%q is not MAJOR.MINOR.PATCH (numbers only)", [v[1]])) if {
	some n in manifest_checked
	some v in pkgs[n].manifest.version
	v[1] != null
	not semver(v[1])
}

semver(s) if regex.match(`^[0-9]+\.[0-9]+\.[0-9]+$`, s)

# ---- <maintainer>, <license>, <url>

# maintainer: email="name@domain.tld" *(required)*
# The extractor checks the address (name@domain) and passes only the result, true or
# false, so the published state holds no email addresses.
deny contains finding("maintainer-email", n, mt[0], mt[2], "no email",
	sprintf("maintainer %q has no valid email attribute (required)", [mt[0]])) if {
	some n in manifest_checked
	some mt in pkgs[n].manifest.maintainer
	mt[1] != true
}

# license file="FILE": "A path relative to the package.xml file containing the full license text."
deny contains finding("license-file", n, lic[1], lic[3], "file not found",
	sprintf("<license file=%q>: no such file next to package.xml", [lic[1]])) if {
	some n in manifest_checked
	some lic in pkgs[n].manifest.license
	lic[1] != null
	lic[2] == false
}

# "For multiple licenses multiple separate tags must be used." Detected from separators,
# so a warning: "GPLv2 or later" also matches.
warn contains finding("license-separate", n, lic[0], lic[3], "several licenses in one tag",
	sprintf("<license>%s</license> looks like several licenses: use one tag per license", [lic[0]])) if {
	some n in manifest_checked
	some lic in pkgs[n].manifest.license
	regex.match(`(?i)( and | or |,|;)`, lic[0])
}

# url type: "The type should be one of the following identifiers: website (default),
# bugtracker or repository."
warn contains finding("url-type", n, u[0], u[1], "unknown type",
	sprintf("<url type=%q>: should be website, bugtracker or repository", [u[0]])) if {
	some n in manifest_checked
	some u in pkgs[n].manifest.url
	u[0] != null
	not u[0] in {"website", "bugtracker", "repository"}
}

# ---- dependency tags

# "The <depend> tag cannot be used in combination with any of the three equivalent tags
# for the same package or key name." (Tags under different conditions don't combine.)
deny contains finding("depend-combined", n, name, d[4], sprintf("<depend> + <%s>", [d[0]]),
	sprintf("%s is declared with <depend> and <%s>: <depend> already implies it", [name, d[0]])) if {
	some n in manifest_checked
	deps := pkgs[n].manifest.deps
	some d in deps
	d[0] in {"build_depend", "build_export_depend", "exec_depend"}
	name := d[1]
	some e in deps
	e[0] == "depend"
	e[1] == name
	e[2] == d[2]
}

# "Two of these attributes can be used together to describe a version range"; values are versions
deny contains finding("dependency-version", n, d[1], d[4], sprintf("%s=%q", [attr, value]),
	sprintf("<%s %s=%q>%s: not a version number", [d[0], attr, value, d[1]])) if {
	some n in manifest_checked
	some d in pkgs[n].manifest.deps
	some attr, value in d[3]
	not regex.match(`^[0-9]+(\.[0-9]+)*$`, value)
}

deny contains finding("dependency-version", n, d[1], d[4], sprintf("%d version attributes", [count(d[3])]),
	sprintf("<%s>%s has %d version attributes: at most two (a range)", [d[0], d[1], count(d[3])])) if {
	some n in manifest_checked
	some d in pkgs[n].manifest.deps
	count(d[3]) > 2
}

# condition="..." must follow the REP 149 expression syntax (checked by the extractor)
deny contains finding("condition-syntax", n, c[1], c[3], sprintf("<%s>: %s", [c[0], c[2]]),
	sprintf("condition=%q on <%s> is not a valid REP 149 condition: %s", [c[1], c[0], c[2]])) if {
	some n in manifest_checked
	some c in pkgs[n].manifest.bad_conditions
}

# ---- groups

# group_depend: "The group name should follow the same rules as the <name> tag."
warn contains finding("group-name", n, g[0], g[2], "<group_depend>",
	sprintf("group %q should follow the package name rules", [g[0]])) if {
	some n in manifest_checked
	some g in pkgs[n].manifest.group_depend
	not regex.match(`^[a-z][a-z0-9_]*$`, g[0])
}

# ---- <export>

# build_type: "Only one build type should be active after conditions are evaluated."
warn contains finding("build-type", n, concat(", ", types), bt[0][2], "several build types",
	sprintf("%d unconditional <build_type> tags (%s): only one should be active", [count(bt), concat(", ", types)])) if {
	some n in manifest_checked
	bt := [b | some b in pkgs[n].manifest.build_type; b[1] == null]
	count(bt) > 1
	types := [b[0] | some b in bt]
}

# architecture_independent: "It is not appropriate for any package which compiles C or C++ code."
warn contains finding("architecture-independent", n, "<architecture_independent/>", m.architecture_independent,
	"compiles C/C++", "<architecture_independent/> but the package has C/C++ sources") if {
	some n in manifest_checked
	m := pkgs[n].manifest
	m.architecture_independent != null
	pkgs[n].compiles
}

# metapackage: "Metapackages only provide execution-time dependencies… Additional
# buildtool, build or test dependencies are not permitted." (Its single buildtool_depend
# is catkin in ROS 1; any one is accepted here, e.g. ament_cmake in ROS 2.)
deny contains finding("metapackage", n, d[1], d[4], sprintf("<%s>", [d[0]]),
	sprintf("metapackage with <%s>%s</%s>: only <exec_depend> is permitted", [d[0], d[1], d[0]])) if {
	some n in manifest_checked
	m := pkgs[n].manifest
	m.metapackage != null
	some d in m.deps
	d[0] in {"build_depend", "depend", "test_depend"}
}

deny contains finding("metapackage", n, concat(", ", tools), m.metapackage, "several buildtool_depend",
	sprintf("metapackage with %d <buildtool_depend> tags (%s): only one is permitted", [count(tools), concat(", ", tools)])) if {
	some n in manifest_checked
	m := pkgs[n].manifest
	m.metapackage != null
	tools := [d[1] | some d in m.deps; d[0] == "buildtool_depend"]
	count(tools) > 1
}
