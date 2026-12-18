"""How findings are named: in the change log, in the baseline, on the site."""

# Rules about dependencies between packages: the subject is another package
DEPENDENCY_RULES = {'undeclared-dependency', 'transitive-only', 'dependency-cycle'}


def key(pkg, rule, subject):
    """Change log entry: "app -> lib" for dependency rules, "app: version-format 1.2" else."""
    return f'{pkg} -> {subject}' if rule in DEPENDENCY_RULES else f'{pkg}: {rule} {subject}'


def baseline_key(pkg, rule, subject):
    """baseline/data.json entry: "pkg->dep" (as in v1) or "pkg:rule:subject"."""
    return f'{pkg}->{subject}' if rule in DEPENDENCY_RULES else f'{pkg}:{rule}:{subject}'
