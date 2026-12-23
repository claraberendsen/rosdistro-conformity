# rosdistro conformity

[![tests](https://github.com/claraberendsen/rosdistro-conformity/actions/workflows/tests.yml/badge.svg)](https://github.com/claraberendsen/rosdistro-conformity/actions/workflows/tests.yml)
[![conformity](https://github.com/claraberendsen/rosdistro-conformity/actions/workflows/conformity.yml/badge.svg)](https://github.com/claraberendsen/rosdistro-conformity/actions/workflows/conformity.yml)

Checks every source repository of the active ROS 2 distributions against
[REP 149](https://ros.org/reps/rep-0149.html) and for dependencies that the code uses but
`package.xml` doesn't declare. The results are published daily as a static website:
**https://claraberendsen.github.io/rosdistro-conformity/**

A run is incremental. `state/` keeps one JSON file per repository with the commit it was
last checked at, its packages and its findings. Each run asks every repository for its
current commit (`git ls-remote`, no clone), reads only the repositories that moved, and
evaluates only the packages they affect. On rolling with nothing changed, a run takes
about 30 s. The git history of `state/` is the history of every repository's results.

## The rules

Every requirement of [REP 149](https://ros.org/reps/rep-0149.html) (package manifest
format 3) that can be checked from a repository, plus the dependency rules derived from
it. "must", "required" and "not permitted" are deny; "should", "not recommended" and
"with a validation warning" are warn. The rules are in `policy/conformity.rego`
(dependencies) and `policy/rep149.rego` (the manifest), each quoting the REP. The site's
**Rules** tab lists them with their counts.

| Rule | Severity | Checks |
|---|---|---|
| `undeclared-dependency` | deny | the code uses a package (`find_package`, `#include`) that nothing in `package.xml` connects it to, so build order and selection can miss it; test code may rely on `<test_depend>`. Derived from REP 149: `<build_depend>` declares what the package "requires at build-time" |
| `dependency-cycle` | deny | "The dependency graph must be acyclic", "even when considering group dependencies". Kind `build` (build/run edges), `test` (needs a `<test_depend>`) or `group` (needs a `<group_depend>`); `via` shows the cycle |
| `transitive-only` | warn | used, but reached only through another package's exports: declare it directly. A best practice, not a REP requirement |
| `manifest-format` | warn / deny | "you *must* specify `format="3"`": formats 1 and 2 (REP 127, REP 140) warn, anything else is denied |
| `unknown-tag` | deny | "No other tags are permitted directly under the `<package>` element" |
| `missing-tag` | deny | required tags: `<name>`, `<version>`, `<description>` (not empty), `<maintainer>`, `<license>` |
| `duplicate-tag` | deny | `<name>`, `<version>`, `<description>` appear once |
| `name-format` | deny / warn | "must start with a letter and contain only lowercase alphabetic, numeric or underscore characters"; dashes accepted (REP exemption), capitals warn ("with a validation warning") |
| `name-folder` | warn | the name "may differ from the folder name … but that is *not* recommended" |
| `version-format` | deny | `MAJOR.MINOR.PATCH`, numbers only; also the `compatibility` attribute |
| `maintainer-email` | deny | `email` is *(required)* on `<maintainer>` |
| `license-file` | deny | `<license file="…">` must name a file next to `package.xml` |
| `license-separate` | warn | "For multiple licenses multiple separate tags must be used": detected from `and`, `or`, commas, so a warning |
| `url-type` | warn | `type` "should be one of … website, bugtracker or repository" |
| `depend-combined` | deny | "`<depend>` … cannot be used in combination with any of the three equivalent tags for the same package" (tags under different conditions don't combine) |
| `dependency-version` | deny | `version_lt` … `version_gt` take a version; at most two of them (a range) |
| `condition-syntax` | deny | `condition` follows the REP 149 expression grammar |
| `group-name` | warn | a `<group_depend>` name "should follow the same rules as the `<name>` tag" |
| `build-type` | warn | "Only one build type should be active after conditions are evaluated" |
| `architecture-independent` | warn | "not appropriate for any package which compiles C or C++ code" |
| `metapackage` | deny | "Metapackages only provide execution-time dependencies … Additional buildtool, build or test dependencies are not permitted" |

A package with a deny finding, or a `find_package()` named by a CMake variable, isn't
**conforming**. `baseline/data.json` lists deny findings accepted for now (`pkg->dep`
for dependency rules, `pkg:rule:subject` for the others): they're still shown, but
`check` fails only on the others ("deny not in baseline").

**Conditions.** REP 149 says a tag whose condition is false is "considered as if it
doesn't exist". Dependencies, groups and the build type are evaluated with
`ROS_VERSION=2`, `ROS_DISTRO=<distro>` and `ROS_PYTHON_VERSION=3`, so a
`<depend condition="$ROS_VERSION == 1">` doesn't count as declared in a ROS 2
distribution. The scanner can't see which code a ROS 2 build excludes, so packages that
support ROS 1 and ROS 2 from one source (`jsk_*`, `steering_functions`) can get
undeclared-dependency findings for their ROS 1 code.

**Not checked**, because a repository can't tell:
- that a name is "unique within the ROS community"
- that every license in the source files has a `<license>` tag
- that `<export>` tags are named after the package that processes them
- the ROS 1 `catkin_metapackage()` CMake for metapackages

A `package.xml` that isn't valid XML, or has no `<name>`, can't be attributed to a
package. It's listed under the repository's `problems` instead of as a finding.

**Results (December 2026).**

| | humble | jazzy | lyrical | rolling |
|---|---|---|---|---|
| undeclared-dependency | 481 | 639 | 513 | 499 |
| dependency-cycle (all `group`) | 0 | 0 | 55 | 53 |
| transitive-only (warn) | 1,740 | 2,065 | 1,827 | 1,623 |
| manifest-format (warn: format 2) | 473 | 475 | 460 | 425 |
| name-folder (warn) | 98 | 97 | 92 | 95 |
| license-separate (warn) | 46 | 45 | 44 | 19 |
| url-type (warn) | 10 | 10 | 8 | 8 |
| architecture-independent (warn) | 1 | 1 | 1 | 1 |
| conforming packages | 91.4% | 87.3% | 86.1% | 84.3% |

No other REP 149 rule has a finding. bloom and catkin_pkg already validate
manifests on release. Lyrical's and rolling's cycles all close through
`<group_depend>`: for example, `rmw_implementation` group-depends on every RMW
implementation, and third-party ones (`rmw_int2dds_cpp`, `rmw_email_cpp`, …) depend on
messages that lead back to it. Releases ignore group dependencies, so only a from-source
build of the whole distribution meets these cycles.

## How it works

```
python3 -m conformity run
  1  git ls-remote every repository             no clone; compare with state/<d>/repos/<r>.json
  2  clone + read only repositories that moved  extract.py: package.xml deps, include/ layout,
                                                msg/srv/action, raw references (find_package,
                                                #include, file:line, build|test)
  3  attribute over the whole distribution      attribute.py, cached data only (seconds): which
                                                package owns include/<prefix>/, evidence,
                                                declared graph, fingerprint per package
  4  opa eval only changed fingerprints         policy/conformity.rego, policy/rep149.rego
  5  write files whose content changed          + state/<d>/distro.json: last run, change log
python3 -m conformity site                      _site/: overview + one page per distribution
```

**Why the cache stays correct**
- A repository's packages and references depend only on its own files, so they're
  cached against its commit.
- Which package an include points at depends on every package of the distribution, so
  that step reruns each time. It reads cached data only and takes seconds.
- A package's findings depend on its evidence, its declared dependencies and the part of
  the graph it can reach (plus the policy and the conventions). The fingerprint hashes
  exactly that. For the cycle rule it also hashes the strongly connected component the
  package is in, which is all a cycle finding depends on. When a dependency's
  `package.xml` changes, every package that reaches it gets a new fingerprint and is
  evaluated again, even if its own repository didn't change.

The cache is invalidated when you'd expect:
- the repository's commit, URL or branch changes
- `extract.VERSION` is bumped (the extractor's output changed)
- the policy, the conventions or `attribute.py` change, since they're part of every fingerprint
- you pass `--force`

## state/

```
state/<distro>/distro.json          last run (time, repositories asked / read, packages evaluated,
                                    unreachable repositories) and the last 200 runs with changes
state/<distro>/repos/<repo>.json    url, version, commit, core, updated, error (if the last run
                                    couldn't reach it), packages (deps, include layout,
                                    references), findings per package (deny, warn, fingerprint)
```

A change log entry is written only when a repository's commit or findings change. It
lists the findings added and fixed, for example:

```json
{"repo": "app", "commit": ["4590171…", "cdda909…"], "deny": [0, 1], "warn": [1, 0],
 "deny_added": ["app -> lib"], "warn_fixed": ["app -> lib"]}
```

Rewriting a file only when its content changes keeps commits small.

When a repository can't be reached (deleted branch, transient network error), its last
results are kept and marked with `error`. The site shows them as stale.

## Use it

Needs Python 3.8+, git, and [OPA](https://www.openpolicyagent.org/docs/latest/#running-opa)
on `PATH` (CI uses OPA v1.23.3). Install the Python requirements (PyYAML) with:

```sh
pip install -r requirements.txt
```

```sh
python3 -m conformity active                    # humble jazzy lyrical rolling
python3 -m conformity run                       # every active ROS 2 distribution
python3 -m conformity run rolling --repos core  # check only the ROS 2 core repositories
python3 -m conformity site                      # writes _site/; open _site/index.html
python3 -m conformity check                     # exit 1 on deny findings not in baseline/
```

Global options go before the command:

| Option | |
|---|---|
| `--index DIR\|URL` | local ros/rosdistro clone or raw URL (default: GitHub master) |
| `--state DIR` | state folder (default `state/`) |

`run` options:

| Option | |
|---|---|
| `--cache PATH` | Format 3 extended rosdistro cache file, directory, or `{distro}` template (runs completely offline without git checkouts or network access) |
| `--sources DIR` | where clones live, `{distro}` replaced (default `ws/{distro}`) |
| `--discard-sources` | delete each clone once read |
| `--offline` | no network: take the commits of the clones in `--sources` as they are |
| `--repos a,b\|core` | check only these repositories; the others keep their cached results |
| `--core-repos FILE\|URL` | `.repos` file, URL, or `{distro}` template listing the core repositories (default: ros2/ros2 `ros2.repos` on the distribution's branch; skipped when `--cache` or `--offline` is used without `--core-repos`) |
| `--force` | read every repository again |
| `--jobs N` | parallel git operations (default 16; `ls-remote` uses twice that) |

`site` and `check` take distributions as arguments (default: every distribution in
`state/`); `site --out DIR` changes the output folder. `active --cache PATH` discovers
active ROS 2 distributions from local Format 3 cache files without network access.

### Running from an extended rosdistro cache (offline)

This package registers two `rosdistro.resource_scanners` plugins (`manifest_facts` and
`code_dependencies`) for `rosdistro`'s Format 3 extended cache (`extended_cache_refactor`
branch of `ros-infrastructure/rosdistro`). Once both packages are installed in the same
environment, `rosdistro_build_cache --extended` automatically discovers the plugins and
captures `manifest_facts`, `include_layout`, and `code_references` per package:

```sh
pip install "git+https://github.com/ros-infrastructure/rosdistro.git@extended_cache_refactor" -e .
rosdistro_build_cache --extended \
  https://raw.githubusercontent.com/tfoote/rosdistro/refs/heads/master/index-v4.yaml \
  rolling
python3 -m conformity run --cache ./rolling-extended-cache.json.gz --core-repos ./ros2.repos
```

When pointing `rosdistro_build_cache` at an index with published `extended_distribution_cache`
URLs, it automatically downloads and reuses the public cache's release packages and rosdep
data, enriches source repositories locally with the conformity plugins, and merges both
local and remote caches incrementally on subsequent runs. Running with `--cache` requires
no repository checkouts and makes zero network calls (and reading an existing cache only
needs `PyYAML`, not `rosdistro`).

A run from an empty `state/` clones every repository of the distribution once (~3,200
across the active distributions). Add `--discard-sources` to keep the disk small. With a
local rosdistro clone and existing clones in `--sources`, `--offline` builds `state/`
without network access.

The pages carry their data inline, so `_site/index.html` also opens straight from disk.

## The website

- `index.html`: one card per distribution (with when it was checked), deny per
  distribution, a repository × distribution matrix (each number opens that
  distribution's report filtered to the repository), and recent changes across
  distributions with GitHub compare links.
- `<distro>/index.html`: findings, fixes (lines to add to `package.xml`), repositories
  (commit, last change, stale marker), the dependency graph of any package, the rules
  with their counts, and a **Changes** tab with every run's new commits and the findings
  they added or fixed.
- `<distro>/data.json`: the same data, for scripts.

Every view can be limited to the ROS 2 core (repositories in ros2/ros2 `ros2.repos`).

## GitHub Actions and Pages

- `.github/workflows/conformity.yml` runs daily and on demand (with optional
  distributions and `force` inputs). It:
  1. runs the check with `--discard-sources`
  2. builds `_site/`
  3. commits `state/` to `main` in a separate job (`state: N repository files changed`)
  4. deploys the site to Pages

  If one distribution fails, the others are still committed and published, and the run
  is marked failed.
- `.github/workflows/conformity-cache.yml` runs the same check and site build using the
  Format 3 extended rosdistro cache instead of cloning repositories directly (dry-run:
  read-only permissions, no `state/` commit/push and no GitHub Pages upload/deploy).
  Following `ros-infrastructure/rosdistro`'s `build_cache.yaml` pattern, its `build-cache`
  job persists local `*-extended-cache.json.gz` files in GitHub Actions cache, extends
  public caches with conformity's scanner plugins, and uploads a staged cache artifact
  consumed offline by the `check` job.
- `.github/workflows/tests.yml` runs the policy tests and the Python tests on pushes to
  `main` and on pull requests.

One-time setup:
1. Settings → Pages → Build and deployment: set Source to **GitHub Actions**.
2. If `main` gets branch protection, allow `github-actions[bot]` to push to it: the daily
   job commits `state/` directly to `main`.
3. Optional: run the **conformity** workflow by hand from the Actions tab.

## Security and privacy

The daily job reads about 3,200 third-party repositories, so it treats them as untrusted:
- Cloned repositories are read as data, never built or executed, and deleted after
  reading (`--discard-sources`).
- The extractor never follows a symlink out of a cloned repository
  (`inside()` in `conformity/extract.py`), so a link can't make it read other files on
  the machine.
- No third-party source code is committed: `state/` holds only manifest facts,
  dependency names with `file:line`, and findings.
- Maintainer emails are stored only as valid or invalid (`true`/`false`), never the
  address.

Workflow hardening:
- Actions are pinned to commit SHAs; the OPA download is checked against a sha256.
- The job that reads third-party repositories has a read-only token. It hands `state/` as
  an artifact to a separate commit job, which runs no code from this repository and
  refuses anything but `<distro>/distro.json` and `<distro>/repos/<repo>.json`.
- The token isn't persisted to `.git/config`; only the commit job's push step uses it.
- Each job gets least-privilege permissions (`contents: write` only for the commit job,
  `pages: write` and `id-token: write` only for the deploy job; tests are read-only).
- The daily job runs only in `claraberendsen/rosdistro-conformity`, not in forks.

## Tests

```sh
opa test policy                         # 46 policy tests
python3 -m unittest discover tests      # extraction, manifest facts, conditions, symlink
                                        # containment, maintainer-email privacy, incremental
                                        # pipeline, and extended rosdistro cache integration
```

`tests/test_incremental.py` builds four local git repositories and a one-distribution
rosdistro index, then checks:
- a second run reads and evaluates nothing, and rewrites no file
- when a dependency's manifest changes, the package depending on it is evaluated again
  without its repository being read, and its warn becomes a deny in the change log
- an unreachable repository keeps its last results
- a repository dropped from the distribution is removed
- a commit that breaks a REP 149 rule (`<version>1.0</version>`) produces one finding,
  logged as added
- a dependency declared only for ROS 1 doesn't count in a ROS 2 distribution
- a commit that closes a dependency cycle produces a finding for every package in it,
  although only one repository was read, and the next commit that breaks the cycle
  clears them

## Layout

```
conformity/   extract.py (one repository) · attribute.py (whole distribution, fingerprints)
              conditions.py (REP 149 condition expressions) · findings.py (naming)
              sources.py (rosdistro, ls-remote, checkout) · pipeline.py (a run) · site.py
policy/       conformity.rego: dependency rules · rep149.rego: REP 149 manifest rules · tests
conventions/  aggregators: packages whose exports count as declared (ament_cmake, ...)
baseline/     deny findings accepted for now, for `check`
site/         page templates (data inlined at build time)
state/        the cache, committed
tests/        Python tests
```

## Limits

- `git ls-remote` against ~3,200 repositories takes 25–90 s per distribution. Hosts
  occasionally drop requests, so failures are retried twice.
- A repository whose branch no longer exists (`hebi_hardware`) stays unreachable until
  rosdistro is fixed. Its last results, if any, are kept.
- Header ownership is decided from `include/` layouts, and test code from directories
  and `if(BUILD_TESTING)` blocks, so both are heuristics.

## Credits

Started from the rosdistro-conformity example in colcon-rego-ros-awareness.

## License

Apache-2.0. See [LICENSE](LICENSE).
