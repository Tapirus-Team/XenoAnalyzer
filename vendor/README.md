# Native tools bundle

`xenoanalyzer-tools-win64-complete.zip` is not checked into the repository. Build it locally with
`python scripts/package_tools.py` (default output: `dist/xenoanalyzer-tools-win64-complete.zip`) from
`bin/`, the capa rule and FLIRT signature trees, and `3rdparty/tvm-recover/`, then upload it as an
asset to the GitHub Release selected by `TOOLS_BUNDLE_TAG` in `src/xenoanalyzer/install.py`.

`xa install tools` downloads that GitHub Release asset, verifies the SHA-256 pinned in
`src/xenoanalyzer/install.py`, copies `bin/` into `$XA_HOME/bin` (default `~/.xenoanalyzer/bin`), and
installs the TVM source under `$XA_HOME/3rdparty/tvm-recover`. An existing valid TVM source is reused;
`--force` replaces it.

When publishing a new bundle, upload a new asset and update `TOOLS_BUNDLE_TAG`, `TOOLS_BUNDLE_FILE`
(if renamed), and `TOOLS_BUNDLE_SHA256` in `src/xenoanalyzer/install.py`.
