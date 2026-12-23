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
from xml.parsers import expat

from . import conditions

# Bump when the output changes: every repository is read again on the next run
VERSION = 3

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


def valid_email(email):
    """Whether a maintainer's email attribute is present and name@domain."""
    return email is not None and EMAIL.fullmatch(email) is not None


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
