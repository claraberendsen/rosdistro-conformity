"""Pluggable ``rosdistro`` source-tree resource scanners for REP 149 and dependency conformity.

Registered under the ``rosdistro.resource_scanners`` entry-point group so
``rosdistro_build_cache --extended`` automatically populates the three package-scope
resources needed to run ``rosdistro-conformity`` completely offline from a Format 3
extended distribution cache:

- ``manifest_facts`` (``ManifestFactsScanner``): REP 149 structural facts parsed from raw
  ``package.xml`` (preserving original line numbers and license-file existence checks,
  storing only maintainer email validity booleans). Zero extra file reads.
- ``include_layout`` (``CodeDependencyScanner``): ``include/<top>/`` directory layout for
  header-to-package ownership attribution. Zero extra file reads.
- ``code_references`` (``CodeDependencyScanner``): ``compiles`` flag, ``interface`` flag,
  and package-relative ``find_package`` / ``#include`` references from ``CMakeLists.txt``
  and non-vendored C/C++ files (batched via Wave-1 ``prefetch_files``).
"""
import posixpath

from rosdistro import logger
from rosdistro.fetch_reporter import report_instant_sub_fetch, report_sub_fetch
from rosdistro.manifest_provider import PermanentManifestError, SkipManifestProvider
from rosdistro.rate_limiter import HostRateLimitError
from rosdistro.resource_scanners import ResourceSpec, ScanPlan, SourceResourceScanner

from . import extract

_NULLABLE_STR = {'type': ['string', 'null']}

MANIFEST_FACTS_JSON_SCHEMA = {
    'type': ['object', 'null'],
    'description': (
        'REP 149 package.xml structural facts with original line numbers, '
        'license file existence checks, and privacy-preserving email validity flags'
    ),
    'properties': {
        'root': {'type': 'string'},
        'format': _NULLABLE_STR,
        'line': {'type': 'integer', 'minimum': 1},
        'folder': _NULLABLE_STR,
        'children': {
            'type': 'object',
            'additionalProperties': {'type': 'integer', 'minimum': 1},
        },
        'name': {
            'type': 'array',
            'items': {
                'type': 'array',
                'prefixItems': [{'type': 'string'}, {'type': 'integer', 'minimum': 1}],
                'minItems': 2,
                'maxItems': 2,
            },
        },
        'version': {
            'type': 'array',
            'items': {
                'type': 'array',
                'prefixItems': [
                    {'type': 'string'},
                    _NULLABLE_STR,
                    {'type': 'integer', 'minimum': 1},
                ],
                'minItems': 3,
                'maxItems': 3,
            },
        },
        'description': {
            'type': 'array',
            'items': {
                'type': 'array',
                'prefixItems': [{'type': 'boolean'}, {'type': 'integer', 'minimum': 1}],
                'minItems': 2,
                'maxItems': 2,
            },
        },
        'maintainer': {
            'type': 'array',
            'items': {
                'type': 'array',
                'prefixItems': [
                    {'type': 'string'},
                    {'type': 'boolean'},
                    {'type': 'integer', 'minimum': 1},
                ],
                'minItems': 3,
                'maxItems': 3,
            },
        },
        'license': {
            'type': 'array',
            'items': {
                'type': 'array',
                'prefixItems': [
                    {'type': 'string'},
                    _NULLABLE_STR,
                    {'type': 'boolean'},
                    {'type': 'integer', 'minimum': 1},
                ],
                'minItems': 4,
                'maxItems': 4,
            },
        },
        'url': {
            'type': 'array',
            'items': {
                'type': 'array',
                'prefixItems': [_NULLABLE_STR, {'type': 'integer', 'minimum': 1}],
                'minItems': 2,
                'maxItems': 2,
            },
        },
        'deps': {
            'type': 'array',
            'items': {
                'type': 'array',
                'prefixItems': [
                    {'type': 'string'},
                    {'type': 'string'},
                    _NULLABLE_STR,
                    {'type': 'object', 'additionalProperties': {'type': 'string'}},
                    {'type': 'integer', 'minimum': 1},
                ],
                'minItems': 5,
                'maxItems': 5,
            },
        },
        'group_depend': {
            'type': 'array',
            'items': {
                'type': 'array',
                'prefixItems': [
                    {'type': 'string'},
                    _NULLABLE_STR,
                    {'type': 'integer', 'minimum': 1},
                ],
                'minItems': 3,
                'maxItems': 3,
            },
        },
        'member_of_group': {
            'type': 'array',
            'items': {
                'type': 'array',
                'prefixItems': [
                    {'type': 'string'},
                    _NULLABLE_STR,
                    {'type': 'integer', 'minimum': 1},
                ],
                'minItems': 3,
                'maxItems': 3,
            },
        },
        'build_type': {
            'type': 'array',
            'items': {
                'type': 'array',
                'prefixItems': [
                    {'type': 'string'},
                    _NULLABLE_STR,
                    {'type': 'integer', 'minimum': 1},
                ],
                'minItems': 3,
                'maxItems': 3,
            },
        },
        'metapackage': {'type': ['integer', 'null'], 'minimum': 1},
        'architecture_independent': {'type': ['integer', 'null'], 'minimum': 1},
        'bad_conditions': {
            'type': 'array',
            'items': {
                'type': 'array',
                'prefixItems': [
                    {'type': 'string'},
                    {'type': 'string'},
                    {'type': 'string'},
                    {'type': 'integer', 'minimum': 1},
                ],
                'minItems': 4,
                'maxItems': 4,
            },
        },
    },
    'required': [
        'root', 'format', 'line', 'folder', 'children', 'name', 'version',
        'description', 'maintainer', 'license', 'url', 'deps', 'group_depend',
        'member_of_group', 'build_type', 'metapackage', 'architecture_independent',
        'bad_conditions',
    ],
    'additionalProperties': False,
}

INCLUDE_LAYOUT_JSON_SCHEMA = {
    'type': ['object', 'null'],
    'description': 'Top-level include/<prefix>/ directory layout exported by the package',
    'additionalProperties': {
        'type': 'object',
        'properties': {
            'dirs': {'type': 'array', 'items': {'type': 'string'}},
            'files': {'type': 'boolean'},
        },
        'required': ['dirs', 'files'],
        'additionalProperties': False,
    },
}

CODE_REFERENCES_JSON_SCHEMA = {
    'type': ['object', 'null'],
    'description': (
        'Static CMake find_package and C/C++ #include dependency references '
        'with compilation and interface-directory flags'
    ),
    'properties': {
        'compiles': {'type': 'boolean'},
        'interface': {'type': 'boolean'},
        'refs': {
            'type': 'array',
            'items': {
                'type': 'array',
                'prefixItems': [
                    {'type': 'string', 'enum': ['find_package', 'include']},
                    {'type': 'string'},
                    {'type': 'string'},
                    {'type': 'string', 'enum': ['build', 'test']},
                ],
                'minItems': 4,
                'maxItems': 4,
            },
        },
    },
    'required': ['compiles', 'interface', 'refs'],
    'additionalProperties': False,
}


def _license_file_in_tree(pkg_path, lic_file, blob_path_set):
    """Return True if *lic_file* resolves inside the repository tree and exists in *blob_path_set*."""
    if not lic_file:
        return False
    norm = lic_file.replace('\\', '/')
    if norm.startswith('/') or (len(norm) >= 2 and norm[1] == ':'):
        return False
    pkg_prefix = (pkg_path or '').replace('\\', '/').strip('/')
    joined = posixpath.join(pkg_prefix, norm) if pkg_prefix else norm
    resolved = posixpath.normpath(joined)
    if resolved in ('', '.', '..') or resolved.startswith('../'):
        return False
    return resolved in blob_path_set


def _package_all_rel_files(ctx):
    """Map each scanned package's ``package_path`` to all repo blobs underneath it."""
    pkg_paths = {pkg.package_path for pkg in ctx.packages}
    result = {p: [] for p in pkg_paths}
    has_root = '' in pkg_paths
    for raw in ctx.blob_paths:
        norm = raw.replace('\\', '/').strip('/')
        if not norm:
            continue
        if has_root:
            result[''].append(norm)
        slash = norm.find('/')
        while slash != -1:
            prefix = norm[:slash]
            if prefix in pkg_paths:
                result[prefix].append(norm[slash + 1:])
            slash = norm.find('/', slash + 1)
    return result


class ManifestFactsScanner(SourceResourceScanner):
    """Extract REP 149 structural facts from each package's raw ``package.xml``."""

    name = 'manifest_facts'
    resources = (
        ResourceSpec(
            name='manifest_facts',
            scope='package',
            value_kind='mapping',
            supports_max_lines=False,
            needs_tree=True,
            in_default_source=False,
            in_extended=True,
            always_present=True,
            description=(
                'REP 149 package.xml structural facts with original line numbers '
                'and license file existence checks'
            ),
            json_schema=MANIFEST_FACTS_JSON_SCHEMA,
        ),
    )

    def extract_package(self, ctx, pkg, requested_resources, state):
        if 'manifest_facts' not in requested_resources:
            return {}
        pkg_label = ctx.package_label(pkg)
        pkg_prefix = (pkg.package_path or '').replace('\\', '/').strip('/')
        folder = posixpath.basename(pkg_prefix) if pkg_prefix else None
        try:
            _, info = extract.parse_manifest_xml(
                pkg.package_xml,
                folder=folder,
                license_exists=lambda f: _license_file_in_tree(
                    pkg_prefix, f, ctx.blob_path_set
                ),
            )
        except extract.ManifestError as e:
            logger.warning(
                'Unable to extract manifest_facts for "%s" in %s: %s'
                % (pkg.name, ctx.repo.url, e)
            )
            report_instant_sub_fetch(
                '%s:manifest_facts' % ctx.label,
                pkg_label,
                ctx.provider_name,
                status='failed',
                detail=str(e),
            )
            return {}
        report_instant_sub_fetch(
            '%s:manifest_facts' % ctx.label,
            pkg_label,
            ctx.provider_name,
            status='ok',
        )
        return {'manifest_facts': info['manifest']}


class CodeDependencyScanner(SourceResourceScanner):
    """Scan package trees for ``include/`` header layouts and static code dependency refs."""

    name = 'code_dependencies'
    resources = (
        ResourceSpec(
            name='include_layout',
            scope='package',
            value_kind='mapping',
            supports_max_lines=False,
            needs_tree=True,
            in_default_source=False,
            in_extended=True,
            always_present=True,
            description='Top-level include/<prefix>/ directory layout exported by the package',
            json_schema=INCLUDE_LAYOUT_JSON_SCHEMA,
        ),
        ResourceSpec(
            name='code_references',
            scope='package',
            value_kind='mapping',
            supports_max_lines=False,
            needs_tree=True,
            in_default_source=False,
            in_extended=True,
            always_present=True,
            description=(
                'Static CMake find_package and C/C++ #include dependency references '
                'with compilation and interface-directory flags'
            ),
            json_schema=CODE_REFERENCES_JSON_SCHEMA,
        ),
    )

    def plan(self, ctx, requested_resources):
        want_layout = 'include_layout' in requested_resources
        want_refs = 'code_references' in requested_resources
        if not (want_layout or want_refs) or not ctx.packages:
            return ScanPlan()

        all_rel_by_pkg = _package_all_rel_files(ctx)
        layouts = {}
        ref_plans = {}
        prefetch_paths = []
        seen_prefetch = set()

        def _add_prefetch(pkg_dir, rel_path):
            repo_rel = ctx.repo_rel_path(pkg_dir, rel_path)
            if repo_rel not in seen_prefetch:
                seen_prefetch.add(repo_rel)
                prefetch_paths.append(repo_rel)

        for pkg in ctx.packages:
            pkg_all_rel = all_rel_by_pkg.get(pkg.package_path, ())
            if want_layout:
                layouts[pkg.package_path] = extract.include_layout_from_paths(pkg_all_rel)
            if want_refs:
                owned_set = set(pkg.owned_files)
                has_cmake = 'CMakeLists.txt' in owned_set
                if has_cmake:
                    _add_prefetch(pkg.package_path, 'CMakeLists.txt')
                cpp_paths = extract.cpp_source_paths(pkg.owned_files)
                for rel in cpp_paths:
                    _add_prefetch(pkg.package_path, rel)
                ref_plans[pkg.package_path] = {
                    'has_cmake': has_cmake,
                    'cpp_paths': tuple(cpp_paths),
                    'pkg_all_rel_set': frozenset(pkg_all_rel),
                    'local_roots': tuple(extract.local_include_roots_from_paths(pkg_all_rel)),
                    'interface': extract.has_interface_dir_from_paths(pkg_all_rel),
                    'compiles': extract.has_cpp_sources(cpp_paths),
                }

        return ScanPlan(
            prefetch_paths=tuple(prefetch_paths),
            state={'include_layout': layouts, 'ref_plans': ref_plans},
        )

    def extract_package(self, ctx, pkg, requested_resources, state):
        extracted = {}
        pkg_label = ctx.package_label(pkg)
        state = state or {}

        if 'include_layout' in requested_resources:
            layout = state.get('include_layout', {}).get(pkg.package_path, {})
            extracted['include_layout'] = layout
            report_instant_sub_fetch(
                '%s:include_layout' % ctx.label,
                pkg_label,
                ctx.provider_name,
                status='ok',
                detail='prefixes=%d' % len(layout),
            )

        if 'code_references' in requested_resources:
            rplan = state.get('ref_plans', {}).get(pkg.package_path)
            if not rplan:
                extracted['code_references'] = {
                    'compiles': False,
                    'interface': False,
                    'refs': [],
                }
                report_instant_sub_fetch(
                    '%s:code_references' % ctx.label,
                    pkg_label,
                    ctx.provider_name,
                    status='ok',
                    detail='files=0, refs=0',
                )
                return extracted

            has_cmake = rplan['has_cmake']
            cpp_paths = rplan['cpp_paths']
            total_files = (1 if has_cmake else 0) + len(cpp_paths)
            refs = []
            test_only = False

            if total_files == 0:
                extracted['code_references'] = {
                    'compiles': rplan['compiles'],
                    'interface': rplan['interface'],
                    'refs': [],
                }
                report_instant_sub_fetch(
                    '%s:code_references' % ctx.label,
                    pkg_label,
                    ctx.provider_name,
                    status='ok',
                    detail='files=0, refs=0',
                )
                return extracted

            failed_count = 0
            missing_count = 0
            with report_sub_fetch(
                '%s:code_references' % ctx.label, pkg_label, ctx.provider_name
            ) as sub_ctx:
                if has_cmake:
                    cmake_target = ctx.repo_rel_path(pkg.package_path, 'CMakeLists.txt')
                    cmake_text = self._read_text_file(ctx, cmake_target, 'CMakeLists.txt')
                    if cmake_text is _READ_FAILED:
                        failed_count += 1
                    elif cmake_text is None:
                        missing_count += 1
                    else:
                        cmake_refs, test_only = extract.parse_cmake_references(
                            cmake_text, rel_prefix=''
                        )
                        refs.extend(cmake_refs)

                pkg_all_rel_set = rplan['pkg_all_rel_set']
                local_roots = rplan['local_roots']
                for rel in cpp_paths:
                    rel_target = ctx.repo_rel_path(pkg.package_path, rel)
                    text = self._read_text_file(ctx, rel_target, 'C/C++ file')
                    if text is _READ_FAILED:
                        failed_count += 1
                        continue
                    if text is None:
                        missing_count += 1
                        continue
                    refs.extend(
                        extract.extract_cpp_includes(
                            rel,
                            text,
                            pkg_all_rel_set,
                            local_roots,
                            test_only=test_only,
                            rel_prefix='',
                        )
                    )

                detail_parts = ['files=%d' % total_files, 'refs=%d' % len(refs)]
                if missing_count:
                    detail_parts.append('missing=%d' % missing_count)
                if failed_count:
                    detail_parts.append('failed=%d' % failed_count)
                sub_ctx.detail = ', '.join(detail_parts)
                if failed_count == total_files:
                    sub_ctx.status = 'failed'
                elif missing_count == total_files:
                    sub_ctx.status = 'not_found'

            extracted['code_references'] = {
                'compiles': rplan['compiles'],
                'interface': rplan['interface'],
                'refs': refs,
            }

        return extracted

    @staticmethod
    def _read_text_file(ctx, rel_target, file_label):
        try:
            return ctx.session.read_file(rel_target)
        except (HostRateLimitError, PermanentManifestError, SkipManifestProvider):
            raise
        except UnicodeDecodeError as e:
            logger.debug(
                'Skipping non-UTF-8 %s "%s" in %s: %s'
                % (file_label, rel_target, ctx.repo.url, e)
            )
            return _READ_FAILED
        except Exception as e:
            logger.warning(
                'Unable to fetch %s "%s" from %s: %s'
                % (file_label, rel_target, ctx.repo.url, e)
            )
            return _READ_FAILED


_READ_FAILED = object()
