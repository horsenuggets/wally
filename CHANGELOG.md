# Wally Changelog

## Unreleased Changes
* Added --locked flag for the install subcommand ([#119])
* Improved lockfile formatting for better text diffs ([#214])

[#119]: https://github.com/UpliftGames/wally/pull/119
[#214]: https://github.com/UpliftGames/wally/pull/214

## `0.3.2-horse.6.4`
* Retried transient Git lock failures while fetching or resetting the shared package index,
  allowing concurrent installations to recover without deleting lock files.
* Bounded each operation to five attempts with exponential delays and clear retry warnings,
  while preserving the final error and immediately returning unrelated failures.

## `0.3.2-horse.6.3`
* Styled package-index locations and package counts with the shared CLI palette.
* Printed installation and local-mirror progress as sentences while preserving watcher
  readiness messages and the `NO_COLOR` convention.
* Normalized local index directory paths and file URLs across platforms without changing
  real paths.
* Preserved logging filters and custom logger destinations, and kept redirected output
  plain unless its consumer explicitly requests color.

## `0.3.2-horse.6.2`
* Preserved generic defaults that reference statically imported package types, including
  Fusion scope constructors, without adding runtime imports or widening public types.
* Kept reachable recursive aliases, generic bindings, and type packs scoped correctly,
  while rejecting unsupported imports without replacing a working installation.
* Shared cached parsed modules across alias lookups to avoid repeatedly copying complete
  declaration maps during installation.
* Released installation locks explicitly before closing their descriptors so concurrently
  spawned children cannot temporarily retain completed install or mirror ownership.

## `0.3.2-horse.6.1`
* Added offline `sync-local` refresh and watch support for generated local-package mirrors
  in shared, server, and development installations, without promoting generated edits
  into source or changing registry packages, aliases, manifests, or lockfiles.
* Added opt-in standard-input ownership for local mirror watchers so launchers can stop
  their own watcher without terminating unrelated processes.
* Retried transient source changes during initial and ongoing mirror refreshes, announcing
  watcher readiness only after a successful initial synchronization.

## `0.3.2-horse.6.0`
* Added versionless local dependencies with caret-prefixed workspace paths in every realm.
* Added source-aware lock metadata and install provenance for authoritative local sources.
* Made staged installs recoverable and guarded source paths against traversal and overlap.
* Forwarded named Luau types, generic defaults, and type packs through generated links.
* Scoped installed package aliases to their shared, server, or development realm and
  isolated each installed package's private dependency namespace.
* Made rollback interruption-safe by quarantining new output atomically before restoring
  originals, and recovered interrupted installs before registry preparation.
* Always included root manifests in archives, independently of package filtering rules.
* Skipped incompatible activated realms when another valid registry version can resolve.
* Fixed durable staged-file flushing on Windows and added release-platform coverage.
* Declared Rust 1.89 as the minimum compiler required by the resolved dependency graph,
  aligned the backend build image, and checked the minimum compiler in CI.
* Rejected local dependencies and versionless packages at registry publication boundaries.
* Isolated integration fixtures and preserved the pinned registry backend dependency commit
  through its current public repository URL.

## `0.3.2-horse.5.1`
* Simplified require-by-string package links to plain returns for better luau-lsp support
* Fixed insta test snapshots for yaml feature and version upgrade

## `0.3.2-horse.5.0`
* Removed .luaurc generation in installed packages

## `0.3.2-horse.4.1`
* Fixed package links to use same-index links when dependency is also in the same realm

## `0.3.2-horse.4.0`
* Dev dependencies now get their own copies of transitive dependencies in DevPackages
* Packages needed by both dev and non-dev dependencies are installed in both locations
* Added unit tests for dev dependency isolation and package link generation

## `0.3.2-horse.3.0`
* Simplified generated package links to use require-by-string only
* Removed dual-mode if/else conditionals in favor of relative paths that work in both Lune and Roblox

## `0.3.2-horse.2.0`
* Made [place] config optional for cross-realm package linking
* Added dual-mode Luau code generation for Lune and Roblox compatibility

## `0.3.2-horse.1.0`
* Added type annotations to package links for full Luau typechecking support

## `0.3.2-horse.0.3`
* Changed generated link files from .lua to .luau extension
* Fixed @packages alias for transitive dependencies by creating top-level links for all packages

## `0.3.2-horse.0.2`
* Updated package links with split behavior

## `0.3.2-horse.0.1`
* Changed package links to use require-by-string

## `0.3.2`
* Added private field to package manifest ([#9])([#76])
* Improved lockfile generation **lockfiles will change** ([#130])
* Improved package installation to download packages in parallel ([#133])
* Support for directly providing token to `wally login` ([#105][#105])
* Fixed dev dependency resolution ([#75])
* Fixed multi-realm dependency resolution ([#80])
* Fixed dev dependency link generation ([#131])
* Reclaiming of scopes is now disallowed ([#102])
* Improved manifest generation on `wally init` ([#84])
* Added S3 storage backend option ([#90])
* Frontend improvements ([#109])([#110])([#112])
* Publishing packages >2MB now bails at the cli ([#121])
* Other small misc changes related to repo upkeep

[#9]: https://github.com/UpliftGames/wally/issues/9
[#105]: https://github.com/UpliftGames/wally/issues/105
[#75]: https://github.com/UpliftGames/wally/pull/75
[#80]: https://github.com/UpliftGames/wally/pull/80
[#131]: https://github.com/UpliftGames/wally/pull/131
[#102]: https://github.com/UpliftGames/wally/pull/102
[#76]: https://github.com/UpliftGames/wally/pull/76
[#84]: https://github.com/UpliftGames/wally/pull/84
[#90]: https://github.com/UpliftGames/wally/pull/90
[#109]: https://github.com/UpliftGames/wally/pull/109
[#110]: https://github.com/UpliftGames/wally/pull/110
[#112]: https://github.com/UpliftGames/wally/pull/112
[#130]: https://github.com/UpliftGames/wally/pull/130
[#133]: https://github.com/UpliftGames/wally/pull/133
[#121]: https://github.com/UpliftGames/wally/pull/121

## `0.3.1`
* Support for dev dependencies ([#63][63])
* Clarified upgrade response for outdated cli clients
* Clarified feedback on failure to resolve package

[#63]: https://github.com/UpliftGames/wally/pull/63

## `0.3.0`
* Fixed Windows generating invalid zip archives. ([#15][#15])
* Support for registry fallback chains ([#35][#35])
* Generate cross realm package links ([#38][#38])
* Support include/exclude lists in manifest ([#44][#44])
* Backend API for package metadata and search ([#46][#46])
* Arch users can now use vendored-libgit2 btw ([#52][#52])
* Frontend can search packages and display package info ([#55][#55])
* Minimum Wally version enforcement by registry ([#57][#57])

[#15]: https://github.com/UpliftGames/wally/issues/15
[#35]: https://github.com/UpliftGames/wally/pull/35
[#38]: https://github.com/UpliftGames/wally/pull/38
[#44]: https://github.com/UpliftGames/wally/pull/44
[#46]: https://github.com/UpliftGames/wally/pull/46
[#52]: https://github.com/UpliftGames/wally/pull/52
[#55]: https://github.com/UpliftGames/wally/pull/55
[#57]: https://github.com/UpliftGames/wally/pull/57

## `0.2.1`
* First iteration of wally frontend. ([#32][#32])

[#32]: https://github.com/UpliftGames/wally/pull/32

## `0.2.0`
* Fixed package links between sibling packages. ([#17][#17])
* Fixed invalid package names being generated from `wally init`. ([#19][#19])
* Added public authentication strategy via GitHub. ([#20][#20])
* Improved readability of package name errors. ([#23][#23])
* Renames rojo projects when the name given in `default.project.json` doesn't match the name given in `wally.toml`. ([#25][#25])
* More efficient use of reqwest. ([#27][#27])
* Enforce a max length on package names. ([#28][#28])

[#17]: https://github.com/UpliftGames/wally/pull/17
[#19]: https://github.com/UpliftGames/wally/pull/19
[#20]: https://github.com/UpliftGames/wally/pull/20
[#23]: https://github.com/UpliftGames/wally/pull/23
[#25]: https://github.com/UpliftGames/wally/pull/25
[#27]: https://github.com/UpliftGames/wally/pull/27
[#28]: https://github.com/UpliftGames/wally/pull/28

## `0.1.1`
* Fixed `wally install` failing due to a "file not found" error. ([#11][#11])

[#11]: https://github.com/UpliftGames/wally/pull/11

## `0.1.0`
* Initial release
