# zipcheck

**Check a download before you open it.** zipcheck looks inside zips, programs, scripts and documents on your own
Windows PC and tells you, in plain words, whether something in them is trying to trick you. It never extracts or runs
what it checks, and nothing is uploaded.

It comes in two parts that share one engine written in plain C:

- a **Windows desktop app** (plus a command-line version) for checking files and folders by hand, and
- a **Chrome / Edge extension** with a small local helper that checks every download as soon as it finishes.

![A job-offer zip with a signed program and its own DLLs, flagged as DLL side-loading](docs/screenshots/app-sideloading-lure.png)

> This is a personal project and a heuristic triage tool, not an antivirus. Read [Limitations](#limitations) before
> relying on it.

## Why I built it

A "recruiter" messaged me on LinkedIn about a remote job. After a form and a "secure transfer" page that showed a
green *verified, no threats* tick, I ended up with a zip called something like `Role_Information_Document.zip`.
Inside were:

- a program **genuinely signed by Microsoft**,
- a decoy PDF with the same name, and
- a few DLLs named like normal Windows and Visual C++ files (`msvcp140.dll`, `vcruntime140.dll`, ...).

That layout is **DLL side-loading**. You double-click what looks like the document, a real signed program starts, and
Windows loads the DLLs sitting next to it in the same folder first. The attacker's code then runs under a trusted
name while the decoy PDF opens so nothing looks wrong.

The signature is what makes it work: many tools see "signed by Microsoft" and relax. I wanted something that looks
at the whole package the way an attacker builds it, explains what it found, and runs before I open anything.

The real sample is **not** in this repository. The test data here are harmless replicas (see [Tests](#tests)).

## What it does

- **Opens zips in memory only**, through fixed-size buffers with hard limits, so zip bombs, path traversal ("Zip
  Slip"), forged headers and broken archives are safe to check.
- **Judges the package, not just each file**: a program next to its own DLLs, a program next to a same-named decoy
  document, or a program inside a "job offer" zip.
- **Looks inside Windows programs** without running them: who signed it and whether Windows trusts that publisher,
  whether it was changed after signing, what it claims to be, whether its code is packed, which risky Windows
  functions it imports, data hidden after the signature, megabytes of filler added to dodge scanners.
- **Reads scripts** (`.js`, `.vbs`, `.ps1`, `.bat`, `.hta`, Python, Node, npm `postinstall`, VS Code tasks) and flags
  what the code does: download-and-run, encoded PowerShell, `certutil`/`mshta` abuse, reverse shells, password
  stealing, shadow-copy deletion.
- **Catches disguises**: `Offer.pdf.exe`, right-to-left-override names, a `.pdf` that is really a program, macro
  documents, PDFs that launch things, shortcuts that start PowerShell.
- **Explains every warning**: the evidence (script line and line number, imported functions, bytes and offsets), what
  it could do to your PC, and the most likely kind of malware (downloader, password stealer, DLL side-loading loader,
  ...) with a confidence level.
- **Gives a verdict** (Clean / Suspicious / Malicious) and a **risk level from 1 to 5**, with simple, documented
  scoring.
- **Optional second opinion** from Microsoft Defender, in report-only mode so it never deletes anything by itself.
- Desktop app extras: folder scans, HTML/JSON case reports, history, quarantine, a Downloads-folder monitor (off
  until you turn it on), and a short guide on fake-recruiter scams.

A signed program is **not** automatically trusted. Inside a job-offer package, a genuine signature is treated as
possible cover, because that is exactly how the side-loading lure above works. The same signed program and DLLs
packaged as ordinary software stay clean.

## How it runs

```mermaid
flowchart LR
    A[Chrome / Edge<br/>download finishes] --> B[Extension<br/>background.js]
    B -- "native messaging<br/>{cmd: scan, path}" --> C[zc_host.exe<br/>local helper]
    C --> D[zipcheck engine<br/>in memory, size-capped]
    D -. "only if flagged,<br/>optional" .-> E[Microsoft Defender<br/>report only]
    D --> C
    C -- "verdict, level,<br/>evidence" --> B
    B --> F[Badge, notification<br/>and popup]
    G[Desktop app<br/>zipcheck.exe] --> D
```

- The extension never opens a downloaded file. It passes the file's path to the helper over Chrome's
  [native messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging), which is the only
  way an extension may talk to a local program.
- The helper only accepts four requests (`ping`, `scan`, `quarantine`, `open_app`), only for absolute paths to ordinary
  files, and only from this extension's ID.
- The desktop app and the command line call the same engine directly.
- Nothing leaves your PC. There are no network calls.

If the helper isn't installed, the extension still checks file **names** (double extensions, right-to-left tricks,
risky types) and says clearly that it couldn't look inside.

## Why C

- **Control over untrusted bytes.** The zip reader, DEFLATE decoder, SHA-256, CRC-32 and Windows program reader are
  all written here, so every offset is bounds-checked by code I can read, and decompression can stop at any byte.
- **No runtime and no dependencies.** The exes are static, link only Windows system libraries, run on a clean Windows
  install, and stay a few hundred KB.
- **Same engine everywhere.** The GUI, the command line, the Chrome helper and the Linux test build compile the same
  source files.

The cost is that C makes memory mistakes easy. To keep that in check, the engine runs under AddressSanitizer and UBSan
in testing and was fuzzed with about 50,000 corrupted and mutated inputs (zips, PDFs, signed and unsigned programs)
without crashes or memory errors. That lowers the risk; it doesn't prove there are no bugs.

## Screenshots

| Desktop app | Chrome extension |
|---|---|
| ![Malicious zip](docs/screenshots/app-malicious.png) | ![Popup on the side-loading lure](docs/screenshots/chrome-popup-sideloading.png) |
| ![Evidence for a fake coding test](docs/screenshots/app-evidence.png) | ![Popup list](docs/screenshots/chrome-popup.png) |
| ![Signed installer comes out clean](docs/screenshots/app-signed.png) | ![Helper not installed](docs/screenshots/chrome-popup-no-helper.png) |
| ![HTML case report](docs/screenshots/app-report-evidence.png) | ![Setup page](docs/screenshots/chrome-setup-page.png) |

Screenshots were taken under Wine on Linux, so fonts differ slightly from a real Windows 10/11 desktop.

## Install

### Download (easiest)

Go to the [Releases](../../releases) page and download:

- `zipcheck-2.2.0-windows-x64.zip` for the desktop app and command line, or
- `zip-checker-chrome-2.2.0.zip` for the Chrome / Edge extension and its helper.

Each release lists SHA-256 hashes so you can check the download.

The exes aren't code-signed, so Windows SmartScreen may say it doesn't recognise them. Click **More info**, then **Run
anyway**, or build them yourself from this source (below).

### Desktop app

Unzip and double-click `zipcheck.exe` (64-bit Windows 7 or later, no install). Open a file or folder, or drop one on
the window. The command line works the same way:

```
zipcheck-cli suspicious.zip                 check one file (any type)
zipcheck-cli --folder Extracted\            judge a folder as one package (side-loading, decoys)
zipcheck-cli file.zip --html reports\       also write an HTML case report
zipcheck-cli file.zip --json > report.json  machine-readable output
zipcheck-cli file.zip --defender            also ask Microsoft Defender
```

Exit codes: `0` clean, `1` suspicious, `2` malicious, `3` could not be analysed.

### Chrome / Edge extension

1. Unzip `zip-checker-chrome-2.2.0.zip` somewhere it can stay (Chrome loads the extension from that folder).
2. Open `native-host` and double-click `install.bat`. It installs the helper for your Windows user only (no admin
   rights) and runs a self-test. The last line should say `self-test passed`.
3. Open `chrome://extensions` (or `edge://extensions`), turn on **Developer mode**, click **Load unpacked** and pick the
   `extension` folder.
4. Click the Zip Checker icon. It should say **Helper connected**. If not, restart the browser once.

To remove it, run `native-host\uninstall.bat` and remove the extension. More detail, including the helper's message
format, is in [docs/CHROME-EXTENSION.md](docs/CHROME-EXTENSION.md).

## Build from source

You need only a C compiler. There are no libraries to install.

| Where | Command | Output |
|---|---|---|
| Linux / macOS, cross-compile for Windows (`apt install gcc-mingw-w64-x86-64` or `brew install mingw-w64`) | `make windows` | `build/zipcheck.exe`, `zipcheck-cli.exe`, `zipcheck-tests.exe`, `zc_host.exe` |
| Windows with MSYS2 / mingw-w64 | `build.bat` | the same, in `build\` |
| Windows with Visual Studio (Developer Command Prompt) | `build.bat msvc` | the same (compiles, but less tested) |
| Linux / macOS, engine and CLI only | `make native` then `make test` | `build/zipcheck-cli`, `build/zipcheck-tests` |

If you build the helper yourself, run `helper\install.bat`: it picks up `zc_host.exe` and `zipcheck.exe` from
`build\`. Then load the `extension` folder as above.

## Repository layout

```
engine/      the shared C engine: zip, DEFLATE, PE (Windows program) reader, rules, scoring, reports, Defender
app/         the Win32 desktop app (zc_gui.c) and the command line (zc_cli.c), icon, manifest
helper/      the Chrome native-messaging helper (zc_host.c) and its install / uninstall scripts
extension/   the Chrome / Edge extension (Manifest V3)
tests/       test_zipcheck.c and a synthetic, harmless test dataset
docs/        how detection works, the extension and helper, releasing, screenshots
```

## Tests

```
make test                                  Linux / macOS
build\zipcheck-tests.exe tests\dataset     Windows
```

The test program builds small archives and programs **in memory** that imitate real attacks (side-loading kits, Zip
Slip, zip bombs, droppers, fake Microsoft programs, tampered signatures, ...) and checks each verdict. `tests/dataset`
adds 21 synthetic files described in [tests/dataset/MANIFEST.md](tests/dataset/MANIFEST.md). Every "program" in it is a
header stub with zero code sections and the text `JOBGUARD SYNTHETIC TEST FILE`; Windows cannot run them. No real
malware is included anywhere in this repository.

Current result: **232 checks, 0 failed** on Linux. During development the Windows test exe was also run under Wine.

Antivirus software may still flag the test dataset or a zip of this repository, because the files are built to look
like attacks. That is expected.

How accuracy was measured (87 real software downloads, 387 everyday archives, 70 attack stand-ins) and every rule is
listed in [docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md).

## Limitations

- **It is a heuristic tool, not an antivirus.** "Clean" means none of the known tricks were found, not that a file is
  safe. A new technique, or an exploit hidden in a normal-looking PDF, can pass. Use the Defender button for a second
  opinion.
- The "likely type" is a judgement from behaviour, not a malware name. Only a Defender detection names actual malware.
- Only zip-based archives are opened. `.7z`, `.rar` and `.gz` are reported but not unpacked, and encrypted entries
  can't be read.
- Checking whether a signer is trusted needs Windows. The Linux build can tell that a file still matches its
  signature, but not whether the publisher is real.
- Programs over 64 MiB inside a zip can't have their signature checked. Packed programs hide their imports, so only
  "packed" is reported. Certificate revocation, PowerShell script signatures and `.msi` signatures aren't checked.
- Results were measured on stand-ins and real software, not on a large set of real malware.
- The Defender integration was tested against its output parser, not against a live Defender install.
- The extension is not on the Chrome Web Store; it is loaded unpacked in Developer mode.
- The Windows exes aren't code-signed.
- zipcheck flags its own exes, and any zip that contains them, as Malicious. They contain the text it searches for
  (password-store paths, backup-deletion commands), and the scanner can't tell detection rules from an attacker's
  payload. Some antivirus heuristics may react the same way.

## If you got a file like this

Recruiters never need you to run a program to read a job description. If you already opened one: disconnect from the
network, run a full scan, and change your passwords from a different device. Report the profile to the platform.

## Contributing and security

Issues and pull requests are welcome, especially false alarms on normal software (please include the download link,
not the file). To report a bug in zipcheck that could be abused, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
