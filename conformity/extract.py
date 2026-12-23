"""Read one repository: its packages and the raw references its code makes.

Everything here depends only on the repository's own files, so the result can be cached
against the repository's commit. Deciding which package a reference points at needs the
whole distribution and happens later (attribute.py).

Per package:
  path        "<repo>/<dir>", the package directory
  manifest    what REP 149 rules look at in package.xml, with line numbers: tags directly
              under <package>, name, version, maintainers, licenses, urls, every dependency
              tag with its condition and version attributes, groups, <export> contents,
              invalid conditions. Dependencies, groups and the build type that apply to a
              distribution are worked out later (attribute.effective), since conditions
              depend on the distribution.
  compiles    true if it has C or C++ sources (not just headers)
  include     {top: {"dirs": [...], "files": bool}}  what include/<top>/ holds, for ownership
  interface   true if it has msg/, srv/ or action/ (rosidl generates include/<name>/)
  refs        [via, target, where, kind]:
                ["find_package", "rclcpp", "<repo>/<dir>/CMakeLists.txt:12", "build"]
                ["include", "rclcpp/rclcpp.hpp", "<repo>/<dir>/src/x.cpp:3", "test"]
              includes of the package's own headers and code in vendored directories or
              nested packages are left out.
"""
import posixpath
import re
import sys
from pathlib import Path
from xml.parsers import expat

from . import conditions

# Bump when the output changes: every repository is read again on the next run
VERSION = 3

# package.xml tag -> colcon dependency categories (mirrors colcon-ros)
CATEGORIES = {
    'build_depend': ['build'],
    'buildtool_depend': ['build'],
    'build_export_depend': ['run'],
    'buildtool_export_depend': ['run'],
    'exec_depend': ['run'],
    'test_depend': ['test'],
    'depend': ['build', 'run'],
}
SKIP_DIRS = {'build', 'install', 'log', '.git'}
CPP_SUFFIXES = {'.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.hxx'}
SOURCE_SUFFIXES = {'.c', '.cc', '.cpp', '.cxx'}
# REP 149 dependency tags (format 1's run_depend too, to report it precisely)
DEPENDENCY_TAGS = ('build_depend', 'build_export_depend', 'buildtool_depend',
                   'buildtool_export_depend', 'exec_depend', 'depend', 'doc_depend',
                   'test_depend', 'conflict', 'replace', 'run_depend')
VERSION_ATTRS = ('version_lt', 'version_lte', 'version_eq', 'version_gte', 'version_gt')
FIND_PACKAGE = re.compile(r'find_package\s*\(\s*([^\s)]+)', re.IGNORECASE)
CMAKE_IF = re.compile(r'^\s*if\s*\((.*)', re.IGNORECASE)
CMAKE_ENDIF = re.compile(r'^\s*endif\s*\(', re.IGNORECASE)
CMAKE_TARGET = re.compile(r'^\s*(add_library|add_executable)\s*\(', re.IGNORECASE | re.MULTILINE)
TEST_DIRS = {'test', 'tests', 'testing'}
INTERFACE_DIRS = ('msg', 'srv', 'action')
TEST_FLAGS = ('BUILD_TESTING', 'CATKIN_ENABLE_TESTING')  # if(...) around test-only code
# Copies of other projects' code inside a package: not the package's own use
VENDORED_DIRS = {'third_party', 'third-party', 'thirdparty', '3rdparty', 'external', 'extern'}
# REP 149 maintainer email="name@domain.tld". Only whether it's valid is kept: the
# state is published, and it shouldn't become a list of every maintainer's address.
EMAIL = re.compile(r'[^@\t\n\f\r ]+@[^@\t\n\f\r ]+')
INCLUDE = re.compile(r'^\s*#\s*include\s*[<"]([^>"]+/[^>"]+)[>"]', re.MULTILINE)


def inside(path, root):
    """Whether path, symlinks followed, stays under root (an already resolved directory).

    A cloned repository is untrusted: a symlink in it may point anywhere on the machine
    (for example at the checkout's .git/config, which can hold a token). Nothing outside
    the repository is read or tested for existence.
    """
    try:
        Path(path).resolve().relative_to(root)
        return True
    except (ValueError, OSError, RuntimeError):  # outside, unreadable, symlink loop
        return False


def valid_email(email):
    """Whether a maintainer's email attribute is present and name@domain."""
    return email is not None and EMAIL.fullmatch(email) is not None


def find_packages(root):
    """Yield package directories in name order (colcon stops descending at a package).

    Directories that are symlinks leading out of root are not entered.
    """
    root = Path(root)
    real = root.resolve()
    stack = [root]
    while stack:
        d = stack.pop()
        if (d / 'COLCON_IGNORE').exists():
            continue
        if (d / 'package.xml').is_file():
            yield d
            continue
        stack.extend(sorted(
            (c for c in d.iterdir() if c.is_dir() and c.name not in SKIP_DIRS
             and (not c.is_symlink() or inside(c, real))),
            reverse=True))


class ManifestError(ValueError):
    pass


class Node:
    __slots__ = ('tag', 'attrs', 'text', 'line', 'children')

    def __init__(self, tag, attrs, line):
        self.tag, self.attrs, self.line, self.text, self.children = tag, attrs, line, '', []

    def find(self, tag):
        return [c for c in self.children if c.tag == tag]


def read_xml_string(xml_data):
    """The element tree of an XML string or bytes payload, with line numbers."""
    parser = expat.ParserCreate()
    stack, root = [], []

    def start(tag, attrs):
        node = Node(tag, attrs, parser.CurrentLineNumber)
        (stack[-1].children if stack else root).append(node)
        stack.append(node)

    def end(tag):
        node = stack.pop()
        node.text = node.text.strip()

    def text(data):
        if stack:
            stack[-1].text += data

    parser.StartElementHandler, parser.EndElementHandler = start, end
    parser.CharacterDataHandler = text
    try:
        parser.Parse(xml_data, True)
    except expat.ExpatError as e:
        raise ManifestError(f'invalid XML: {e}') from None
    if not root:
        raise ManifestError('invalid XML: empty document')
    return root[0]


def read_xml(path):
    """The element tree of an XML file, with line numbers (ElementTree has none)."""
    return read_xml_string(Path(path).read_bytes())


def parse_manifest_xml(xml_data, folder, license_exists=None):
    """(name, info) with the REP 149 facts of a package.xml payload.

    *folder* is the package directory's basename (or None if unknown/repo-root).
    *license_exists*, if provided, is called with each non-empty ``file`` attribute on
    ``<license>`` and returns whether that license file exists inside the repository.
    """
    root = read_xml_string(xml_data)
    names = root.find('name') if root.tag == 'package' else []
    if not names or not names[0].text:
        raise ManifestError('no <name>')
    bad_conditions = []

    def cond(node):
        c = node.attrs.get('condition')
        if c is not None:
            err = conditions.error(c)
            if err:
                bad_conditions.append([node.tag, node.attrs['condition'], err, node.line])
        return c

    def has_license_file(lic):
        lic_file = lic.attrs.get('file')
        return bool(lic_file) and bool(license_exists and license_exists(lic_file))

    export = (root.find('export') or [None])[0]
    exports = export.children if export is not None else []
    manifest = {
        'root': root.tag,
        'format': root.attrs.get('format'),
        'line': root.line,
        'folder': folder,
        'children': {t: l for t, l in reversed([(c.tag, c.line) for c in root.children])},
        'name': [[n.text, n.line] for n in names],
        'version': [[v.text, v.attrs.get('compatibility'), v.line] for v in root.find('version')],
        'description': [[bool(d.text or d.children), d.line] for d in root.find('description')],
        'maintainer': [[m.text, valid_email(m.attrs.get('email')), m.line]
                       for m in root.find('maintainer')],
        'license': [[lic.text, lic.attrs.get('file'), has_license_file(lic), lic.line]
                    for lic in root.find('license')],
        'url': [[u.attrs.get('type'), u.line] for u in root.find('url')],
        'deps': [[c.tag, c.text, cond(c), {k: v for k, v in c.attrs.items() if k in VERSION_ATTRS}, c.line]
                 for c in root.children if c.tag in DEPENDENCY_TAGS],
        'group_depend': [[g.text, cond(g), g.line] for g in root.find('group_depend')],
        'member_of_group': [[g.text, cond(g), g.line] for g in root.find('member_of_group')],
        'build_type': [[b.text, cond(b), b.line] for b in exports if b.tag == 'build_type'],
        'metapackage': next((e.line for e in exports if e.tag == 'metapackage'), None),
        'architecture_independent': next((e.line for e in exports if e.tag == 'architecture_independent'), None),
    }
    manifest['bad_conditions'] = bad_conditions
    return names[0].text, {'manifest': manifest}


def parse_manifest(pkg_dir, repo_root=None):
    """(name, info) with the REP 149 facts of <pkg_dir>/package.xml.

    Files are only read under repo_root (default: pkg_dir), symlinks followed.
    """
    pkg_dir = Path(pkg_dir)
    real = Path(repo_root or pkg_dir).resolve()
    if not inside(pkg_dir / 'package.xml', real):
        raise ManifestError('package.xml is a symlink out of the repository')
    return parse_manifest_xml(
        (pkg_dir / 'package.xml').read_bytes(),
        folder=pkg_dir.name,
        license_exists=lambda f: inside(pkg_dir / f, real) and (pkg_dir / f).is_file(),
    )


def strip_cmake_comments(text):
    return '\n'.join(line.split('#', 1)[0] for line in text.splitlines())


def test_lines(text):
    """Line numbers (1-based) inside an if(...BUILD_TESTING...) block (or catkin's flag)."""
    lines, stack = set(), []
    for number, line in enumerate(text.splitlines(), 1):
        m = CMAKE_IF.match(line)
        if m:
            stack.append(any(flag in m.group(1) for flag in TEST_FLAGS))
        elif CMAKE_ENDIF.match(line) and stack:
            stack.pop()
        if any(stack):
            lines.add(number)
    return lines


def only_builds_tests(text, testing):
    """True if the CMake code has targets and every one is inside a test block.

    Such a package (e.g. test_quality_of_service) builds nothing but tests, so all of
    its code, include/ headers too, is test code and may rely on test_depend.
    """
    lines = [text.count('\n', 0, m.start(1)) + 1 for m in CMAKE_TARGET.finditer(text)]
    return bool(lines) and all(line in testing for line in lines)


def parse_cmake_references(cmake_text, rel_prefix=''):
    """(refs, test_only) extracted from a package's CMakeLists.txt contents."""
    text = strip_cmake_comments(cmake_text)
    testing = test_lines(text)
    test_only = only_builds_tests(text, testing)
    where_file = f'{rel_prefix}/CMakeLists.txt' if rel_prefix else 'CMakeLists.txt'
    refs = []
    for m in FIND_PACKAGE.finditer(text):
        line = text.count('\n', 0, m.start()) + 1
        refs.append(['find_package', m.group(1), f'{where_file}:{line}',
                     'test' if test_only or line in testing else 'build'])
    return refs, test_only


def include_layout_from_paths(rel_paths):
    """{top: {"dirs": [...], "files": bool}} from package-relative POSIX file paths."""
    tops = {}
    for raw in rel_paths:
        rel = raw.replace('\\', '/').strip('/')
        if not rel.startswith('include/'):
            continue
        parts = rel.split('/')
        if len(parts) == 3:
            entry = tops.setdefault(parts[1], {'dirs': set(), 'files': False})
            entry['files'] = True
        elif len(parts) >= 4:
            entry = tops.setdefault(parts[1], {'dirs': set(), 'files': False})
            entry['dirs'].add(parts[2])
    return {
        top: {'dirs': sorted(entry['dirs']), 'files': entry['files']}
        for top, entry in sorted(tops.items())
    }


def has_interface_dir_from_paths(rel_paths):
    """True if any package-relative POSIX path lives under msg/, srv/, or action/."""
    prefixes = tuple(f'{d}/' for d in INTERFACE_DIRS)
    return any(raw.replace('\\', '/').strip('/').startswith(prefixes) for raw in rel_paths)


def cpp_source_paths(owned_files):
    """Sorted non-vendored package-relative C/C++ file paths from a package's owned files."""
    out = []
    for raw in owned_files:
        rel = raw.replace('\\', '/').strip('/')
        if not rel:
            continue
        _, ext = posixpath.splitext(rel)
        if ext not in CPP_SUFFIXES:
            continue
        parts = rel.split('/')
        if set(parts[:-1]) & VENDORED_DIRS:
            continue
        out.append(rel)
    return sorted(set(out), key=lambda p: tuple(p.split('/')))


def has_cpp_sources(cpp_paths):
    """True if any path in *cpp_paths* is a compiled C/C++ source file (not just headers)."""
    return any(posixpath.splitext(p)[1] in SOURCE_SUFFIXES for p in cpp_paths)


def local_include_roots_from_paths(pkg_all_rel_paths):
    """Package-relative roots ('' and every '**/include' dir) for own-header filtering."""
    roots = {''}
    for raw in pkg_all_rel_paths:
        rel = raw.replace('\\', '/').strip('/')
        parts = rel.split('/')
        for idx, part in enumerate(parts[:-1]):
            if part == 'include':
                roots.add('/'.join(parts[:idx + 1]))
    return sorted(roots)


def _resolve_rel_header(root, inc_path):
    if inc_path.startswith('/'):
        return None
    joined = f'{root}/{inc_path}' if root else inc_path
    norm = posixpath.normpath(joined)
    if norm == '..' or norm.startswith('../'):
        return None
    return norm


def extract_cpp_includes(rel_path, text, pkg_all_rel_set, local_roots,
                         test_only=False, rel_prefix=''):
    """External #include references from one package-relative C/C++ file."""
    parts = rel_path.split('/')
    src_parent = '/'.join(parts[:-1])
    kind = 'test' if test_only or (set(parts[:-1]) & TEST_DIRS) else 'build'
    where_file = f'{rel_prefix}/{rel_path}' if rel_prefix else rel_path
    roots = [src_parent] + list(local_roots)
    refs = []
    for m in INCLUDE.finditer(text):
        inc_path = m.group(1)
        if any(_resolve_rel_header(root, inc_path) in pkg_all_rel_set for root in roots):
            continue  # the package's own header
        line = text.count('\n', 0, m.start(1)) + 1
        refs.append(['include', inc_path, f'{where_file}:{line}', kind])
    return refs


def include_layout(pkg_dir, repo_root=None):
    """{top: {"dirs": [...], "files": bool}} for each directory include/<top>/.

    Directories that are symlinks out of repo_root (default: pkg_dir) aren't listed.
    """
    real = Path(repo_root or pkg_dir).resolve()
    include = pkg_dir / 'include'
    layout = {}
    if include.is_dir() and inside(include, real):
        for top in sorted(include.iterdir()):
            if top.is_dir() and inside(top, real):
                entries = list(top.iterdir())
                layout[top.name] = {
                    'dirs': sorted(e.name for e in entries if e.is_dir()),
                    'files': any(not e.is_dir() for e in entries),
                }
    return layout


def references(pkg_dir, rel_dir, repo_root=None):
    """(refs, compiles): the package's raw references, and whether it has C/C++ sources.

    Files that are symlinks out of repo_root (default: pkg_dir) are skipped.
    """
    real = Path(repo_root or pkg_dir).resolve()
    refs, compiles = [], False
    test_only = False
    cmake = pkg_dir / 'CMakeLists.txt'
    if cmake.is_file() and inside(cmake, real):
        cmake_refs, test_only = parse_cmake_references(
            cmake.read_text(errors='replace'), rel_prefix=rel_dir)
        refs.extend(cmake_refs)
    # Headers the package ships itself: its root and every include/ directory in it
    local_roots = [pkg_dir] + [d for d in pkg_dir.rglob('include')
                               if d.is_dir() and inside(d, real)]
    nested = {m.parent for m in pkg_dir.rglob('package.xml') if m.parent != pkg_dir}
    for src in sorted(pkg_dir.rglob('*')):
        if src.suffix not in CPP_SUFFIXES or not src.is_file() or not inside(src, real):
            continue
        rel = src.relative_to(pkg_dir)
        if set(rel.parts[:-1]) & VENDORED_DIRS or any(n in src.parents for n in nested):
            continue
        compiles = compiles or src.suffix in SOURCE_SUFFIXES
        text = src.read_text(errors='replace')
        kind = 'test' if test_only or set(rel.parts[:-1]) & TEST_DIRS else 'build'
        for m in INCLUDE.finditer(text):
            path = m.group(1)
            if any((root / path).is_file() for root in [src.parent] + local_roots):
                continue  # the package's own header
            line = text.count('\n', 0, m.start(1)) + 1
            refs.append(['include', path, f'{rel_dir}/{rel.as_posix()}:{line}', kind])
    return refs, compiles


def extract_repo(repo_dir, repo_name):
    """{"packages": {name: {...}}, "problems": [...]} for one cloned repository."""
    repo_dir = Path(repo_dir)
    packages, problems = {}, []
    for pkg_dir in find_packages(repo_dir):
        rel_dir = '/'.join([repo_name, *pkg_dir.relative_to(repo_dir).parts])
        try:
            name, info = parse_manifest(pkg_dir, repo_dir)
        except (ManifestError, OSError) as e:  # bad XML or no <name>
            problems.append(f'{rel_dir}/package.xml skipped: {e}')
            continue
        if name in packages:
            problems.append(f'duplicate package {name}: {rel_dir} ignored, '
                            f'using {packages[name]["path"]}')
            continue
        info['path'] = rel_dir
        info['include'] = include_layout(pkg_dir, repo_dir)
        info['interface'] = any((pkg_dir / sub).is_dir() for sub in INTERFACE_DIRS)
        try:
            info['refs'], info['compiles'] = references(pkg_dir, rel_dir, repo_dir)
        except OSError as e:  # unreadable file, broken symlink loop, ...
            problems.append(f'{rel_dir}: {e}')
            info['refs'], info['compiles'] = [], False
        packages[name] = info
    return {'packages': packages, 'problems': problems}


if __name__ == '__main__':  # debugging aid: python -m conformity.extract <dir> <name>
    import json
    json.dump(extract_repo(sys.argv[1], sys.argv[2]), sys.stdout, indent=1)
