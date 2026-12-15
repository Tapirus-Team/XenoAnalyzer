# Native tools bundle

`xanalyzer-tools-win64.zip` is generated from `bin/` by `scripts/package_tools.py`.
`xa install tools` downloads it from this repository, verifies the SHA-256 pinned in
`src/xanalyzer/install.py`, and copies `bin/` into `$XA_HOME/bin` (default `~/.xanalyzer/bin`).

The default URL is pinned to the commit that contains this file. Do not overwrite a
published bundle: publish a new file, commit it, then update `TOOLS_BUNDLE_COMMIT` and
`TOOLS_BUNDLE_SHA256` together. `scripts/package_tools.py` refuses to overwrite the
default path without `--force`.
