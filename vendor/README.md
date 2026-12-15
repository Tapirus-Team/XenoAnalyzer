# Native tools bundle

`xanalyzer-tools-win64.zip` is generated from `bin/` by `scripts/package_tools.py`.
`xa install tools` downloads it from this repository, verifies the SHA-256 pinned in
`src/xanalyzer/install.py`, and copies `bin/` into `$XA_HOME/bin` (default `~/.xanalyzer/bin`).

The default URL is pinned to the commit that contains this file. Do not overwrite a
published bundle: publish a new file, commit it, then update `TOOLS_BUNDLE_COMMIT` and
`TOOLS_BUNDLE_SHA256` together.

`xanalyzer-tools-win64.zip` is the legacy path served on `main` to older clients.
`scripts/package_tools.py` refuses this path unconditionally, even if the file is missing
and even with `--force`; restore it with `git checkout -- vendor/xanalyzer-tools-win64.zip`.
New bundles must use a new `--out` name such as `xanalyzer-tools-win64-2.zip`.
