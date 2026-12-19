# Releasing

The repository holds source only. Built `.exe` files go on the GitHub **Releases** page, not in git:

- binaries bloat the repository forever, even after you delete them;
- anyone can check that a release was built from a tagged commit;
- `.gitignore` already keeps `build/`, `dist/` and `*.exe` out.

## Each release has two zips

| Asset | Contents | For |
|---|---|---|
| `zipcheck-<version>-windows-x64.zip` | `zipcheck.exe`, `zipcheck-cli.exe`, `LICENSE`, `SHA256SUMS.txt` | the desktop app and command line |
| `zip-checker-chrome-<version>.zip` | `extension/`, `native-host/` (`zc_host.exe`, `zipcheck.exe`, install and uninstall scripts, `SHA256SUMS.txt`), `LICENSE` | the browser extension and its helper |

## Steps

1. Update the version in `engine/zc_core.h` (`ZC_VERSION`), `helper/zc_host.c` (`HOST_VERSION`),
   `extension/manifest.json`, `app/zc_gui.rc` and `VERSION` in the `Makefile`.
2. Run the tests: `make test` (Linux/macOS) or `build\zipcheck-tests.exe tests\dataset` (Windows). All checks must pass.
3. Build the release zips on Linux/macOS with mingw-w64:
   ```
   make release
   ```
   This writes both zips and a `SHA256SUMS.txt` into `dist/`. On Windows, run `build.bat` and make the same two zips
   by hand from `build\`, `extension\` and `helper\` (rename `helper` to `native-host` in the zip).
4. Commit, then tag: `git tag v2.2.0 && git push origin v2.2.0`.
5. On GitHub: **Releases > Draft a new release**, choose the tag, title it `zipcheck 2.2.0`, paste the notes, attach the
   two zips and `SHA256SUMS.txt`, and publish.

## Release notes template

```
Desktop app, command line and Chrome/Edge extension, all on engine 2.2.0.

Downloads
- zipcheck-2.2.0-windows-x64.zip: the desktop app (zipcheck.exe) and command line (zipcheck-cli.exe)
- zip-checker-chrome-2.2.0.zip: the extension and its local helper (run native-host\install.bat)

The exes are not code-signed, so SmartScreen may warn. Check the SHA-256 against SHA256SUMS.txt,
or build from source with build.bat / make windows.

What's new in 2.2
- Every warning shows its evidence, what it can do, and the likely kind of malware
- A signed program shipped with its own DLLs in a job-offer package is now Malicious (DLL side-loading)
- Data hidden inside a signature and programs inflated with filler are flagged
- Password stealers, ransomware commands, npm postinstall hooks, VS Code auto-run tasks, UTF-16 scripts

This is a heuristic triage tool, not an antivirus. See Limitations in the README.
```

## Code signing

The exes aren't signed, which is why SmartScreen warns. Signing needs a paid certificate (or a service such as
SignPath for open-source projects). Until then, the hashes and reproducible build steps are the way to check a
download.
