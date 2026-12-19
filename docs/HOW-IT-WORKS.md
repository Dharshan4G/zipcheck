# How zipcheck works

This is the detailed reference: the desktop app's pages, how the verdict is scored, every rule, how accuracy was
measured, and what was and wasn't verified. For an overview start with the [README](../README.md).

## The app

A dark sidebar on the left has five pages. Ctrl+1 to Ctrl+5 switch between them.

![idle](screenshots/app-idle.png)

### 1. Scan

Open a file (Ctrl+O), a folder (Ctrl+Shift+O), or drop either on the window.

- Every file appears in the list **as it is being checked**, with a ✓ / ⚠ / ✖ mark. Zips inside zips open as their own branch.
- The banner card shows the result: a **level from 1 to 5**, the verdict, and the main reason in plain words.
- **Click any file** for the reasons it was flagged, its real type from its magic bytes, sizes, compression ratio,
  SHA-256 and a safe hex/text preview. The **All findings** tab lists every problem; click one to jump to the file.
- Buttons: **Quarantine**, **Delete** (asks first), **Show in folder**, **Copy SHA-256** (paste it into virustotal.com),
  **Defender scan**, and **Save report…** (`.html` for a readable case report, `.json` for machine use).
- **Recent checks** flips back to earlier results without rescanning. **Check again** (F5) rescans. Ctrl+S saves the report.

![malicious](screenshots/app-malicious.png)

A folder is judged as one package, which is how the side-loading trick from the incident described in the README looks after extraction:

![folder](screenshots/app-folder.png)

| Level | Name | What it means |
|---|---|---|
| 1 | Informational | Nothing to warn about, maybe a good sign such as a trusted signature (lower risk, not a guarantee) |
| 2 | Low | Only notes, such as "this program isn't signed" |
| 3 | Medium | Something worth a second look: hidden code, a risky script command, a damaged file |
| 4 | High | Strong signs of an attack. Do not open. |
| 5 | Confirmed antivirus detection | Microsoft Defender found a threat |

Behind the level is a verdict (CLEAN / SUSPICIOUS / MALICIOUS) with plain scoring rules:
- Each kind of problem counts once, at its worst severity: critical 100, high 40, medium 15, low 5. Info is 0.
- **Malicious:** any critical finding, or 80 points or more.
- **Suspicious:** 15 points or more **and** at least one medium finding. Low notes alone never make a file suspicious.
- **Clean:** everything else.

### 2. Monitor

Watches your Downloads folder and checks each new file once it has finished downloading. **It is off until you turn it
on**, and it only runs while the app is open. Files that were already there are left alone. Options: move malicious
files to quarantine automatically (off by default) and show a notification (on by default).

![monitor](screenshots/app-monitor.png)

### 3. History

Every check is saved to `%LOCALAPPDATA%\zipcheck\history.jsonl` (the last 5,000). Check an item again, show it in
Explorer, or clear the history.

### 4. Quarantine

Quarantined files go to `%USERPROFILE%\zip-quarantine`, renamed `.quarantined` and set to read-only, so double-clicking
them does nothing. From here you can check one again, open the folder, or delete it for good.

### 5. Stay safe

A short guide to fake recruiter scams: why recruiters never need you to run a program, double extensions, DLL
side-loading, password-protected zips, right-to-left name tricks, and what to do if you already opened something.

![stay safe](screenshots/app-safe.png)

### Case reports and Defender

**Save report…** with a `.html` name writes a self-contained page (no scripts) that you can attach to an email to IT:

![report](screenshots/app-report.png)

**Defender scan** runs Microsoft Defender's own command-line scanner (`MpCmdRun.exe -Scan -ScanType 3`) on the item,
with remediation turned off, so Defender only reports and never deletes on its own. A detection sets the level to 5.
If Defender isn't installed or is managed by another antivirus, the app says so and nothing else changes.

## How programs and scripts are judged

![signed installer](screenshots/app-signed.png)

**Windows programs and DLLs** are read (up to 64 MiB each, never run) and checked for:

| What | How it counts |
|---|---|
| Signed by a publisher Windows trusts (checked with Windows' own certificate store) | Good sign, shown in green. Packing and risky abilities are then allowed: honest software does those too |
| Not signed | Low note: you can't tell who made it. Many free tools are unsigned |
| Signed, but by a certificate Windows doesn't trust (self-made) or that expired | Low note |
| Changed after it was signed, or a forged signature | High |
| Says it's made by Microsoft, Google, Adobe, Zoom... but isn't signed by them | High |
| Calls itself a part of Windows (`svchost.exe`, `rundll32.exe`...) without Microsoft's signature | High |
| Packed or encrypted code (UPX, Themida... or code that looks random) | Medium |
| Can inject code into other programs | High (a note for DLLs) |
| Can watch the keyboard, read saved passwords, download files to disk | Medium each (a note for DLLs) |
| Unsigned **and** packed **and** has a risky ability | Critical: this combination is what malware looks like |
| Carries another program hidden at its end | Medium |
| Looks like a program but is broken (no code sections, cut short) | Medium |
| `.scr`, `.pif`, `.com`, `.cpl` program files | Medium |

The details pane shows what the program says about itself (company, product, original file name), its signature, how
many Windows functions it uses and which risky ones, how random its code looks, any data appended at its end (for
example an NSIS or Inno Setup installer payload), and whether it asks for administrator rights.

![fake program](screenshots/app-fake-program.png)

**Scripts** are judged by type and by what their code does:
- `.bat`, `.cmd`, `.ps1` on their own are Low notes; `.js`, `.vbs`, `.wsf`, `.reg` are Medium; `.vbe`, `.jse`, `.hta`,
  `.xll` are High.
- Each attacker technique found in the code (encoded PowerShell, `certutil` or `mshta` abuse, reverse shells, shadow-copy
  deletion...) adds a finding. Commands that admin scripts use too (Invoke-Expression, downloads) are Medium on their own.
- **Download and run** in the same script is critical; two or more other techniques together add a High finding.
- Downloads only from well-known official sites (Chocolatey, Microsoft, python.org, nodejs.org...) over https are a note,
  not an alarm, so official install scripts don't trip it.
- Scrambled or encoded code is Medium.
- Only files that can actually run are read this way. A `.txt` or `.xml` that *mentions* PowerShell can't run it.

**Shortcuts:** a `.lnk` that starts PowerShell, `cmd`, `mshta`, `rundll32` and the like is High. A `.url` that points to a
file share instead of a website is High.

**Signed software with its own DLLs** is not called side-loading when every DLL in the folder is properly signed. An
unsigned copy of a Microsoft DLL name (`vcruntime140.dll`, `AppvIsvSubsystems32.dll`...) is exactly how side-loading
works, so that is flagged.

## What it checks

**Attacks on the extractor:** Zip Slip (`../../`), absolute and drive paths, backslash paths, symbolic links,
duplicate names.

**Zip bombs and resource abuse:** huge compression ratios and declared sizes, too many entries, overlapping entries,
entries that inflate past their declared size, nesting deeper than 3. Hard limits: 256 MiB read per entry, 1 GiB per
scan, 64 MiB per nested zip, 5,000 files per folder.

**Disguised or dangerous content:** executables, double-click scripts, shortcuts, disk images, double extensions
(`invoice.pdf.exe`), padded extensions, right-to-left override names, content checked by magic bytes (a `.pdf` that is
really a Windows program), macro documents, RTF objects, active PDFs, dropper code patterns (encoded PowerShell,
download cradles, `certutil`/`mshta`/`rundll32` abuse, reverse shells), and password-protected entries.

**Package rules (side-loading and job-offer lures):**
- **DLL side-loading:** a program packaged next to DLLs, especially ones named like Windows or Office components.
- **Decoy pairs:** `Offer.exe` next to `Offer.pdf`.
- **Recruitment lures:** a program inside a package whose name talks about a job, role, offer or interview. High for an
  unsigned program (plus a combined-evidence finding, so it's malicious), Medium for a trusted signed one.
- **Programs named like documents**, single files that aren't what their name says, files with the
  "downloaded from the internet" mark (Mark of the Web), archives it can't open (`.7z`, `.rar`), and truncated zips.

**Malformed or tampered archives:** CRC failures, unreadable entries, local/central header mismatches, data hidden
before or after the zip, script code in the archive comment.

### Reliability work

- **No crashes or hangs on bad input.** Every scan runs on a worker thread with a cancel flag, so the window stays
  responsive. Folders are walked without following links or junctions, with depth and file-count caps. The program
  reader checks every offset before using it; a broken file only gives a "broken" answer.
- **Plain error messages.** A missing file says it may have been moved or deleted; a locked file says another program
  may be using it. Errors never show up as "clean".
- **Few false alarms on normal software.** Java `.jar`/`.apk` packages, Python wheels and JavaScript `node_modules` are
  recognised as code libraries: what their source code mentions is a note, not an alarm. Readme and license files next to
  a program don't count as decoy documents.

## Accuracy (measured, not guessed)

Two sets of files were scanned with this build, and the rules were tuned until both were right. The numbers are from
the Windows build running under Wine (so signatures are checked against a real certificate store); the Linux build
was also run on all of them.

**Normal software, 87 real downloads** (no malware): 30 Windows Python wheels (numpy, pywin32, pyinstaller, debugpy,
opencv, pyqt5...), 20 NuGet packages (WebView2, Windows App SDK, SkiaSharp...), 26 GitHub releases for Windows (Neovim,
CMake, Deno, gh, Hugo, KeePassXC, ShareX, System Informer, PowerToys installer, PortableGit, yt-dlp, rustdesk,
AutoHotkey, Windows Terminal...), plus Notepad++, Node.js, PowerShell, Git, 7-Zip, ripgrep, jq, UPX, and PowerShell's
signed program and DLL zipped as a tool.

| Result | Count |
|---|---|
| Clean | **84 of 87** |
| Suspicious, level 3 (medium) | 3: UPX (its own `upx.exe` is packed), Rufus (UPX-packed; its signer's authority isn't in Wine's store, real Windows trusts it, so it would be clean there), AutoHotkey (two of its own scripts use `WScript.Shell`) |
| Malicious | 0 |

The first run of 2.2's checks on this set flagged 15 of 86. The fixes: Windows metadata files (`.winmd`) are programs
by design; JavaScript in Node.js projects and website folders is not a double-click script; scripts, help files and
tools inside software packages are notes, not alarms; one admin-style command inside a big package is a note; job-offer
words only count near the top of a small package; macros in Visual Studio files and "AutoOpen" mentioned in web pages
aren't Office macros; keyboard hooks in large GUI programs are normal; compression up to 1000:1 is normal for data.

The older set of **387 everyday archives** (Python wheels, Java jars, docs) stays **385 clean, 0 flagged** (2 broken links).

**Attack techniques, 70 samples**, none missed (all suspicious or malicious) and the right malware type named for every
one. They're harmless stand-ins built for this test (addresses point to `example.invalid`, programs only import or carry
the tell-tale functions and text): shortcut downloaders, JScript/VBScript/HTA/batch/PowerShell droppers (also
encoded, char-code scrambled and UTF-16), ransomware batch files and programs, bash and Python reverse shells, Python and
Node droppers, macro documents, RTF and PDF launchers, ISO containers, password-protected programs, double extensions,
right-to-left names, `.scr` programs, file-share shortcuts, keyloggers, password stealers (plain and packed),
injectors, fake Microsoft programs, a tampered signed program, DLL side-loading, fake job-offer bundles, two job-offer zips built from real Microsoft-signed files plus DLLs (the case above), a malicious
npm `postinstall`, a VS Code folder-open task, a Node.js "test task" stealer, plus the 24 rule fixtures and the synthetic
dataset in `tests/dataset`. 49 come out malicious and 21 suspicious; those 21 are single strong signs (an injector, a keylogger, an RTF
object, an encrypted program) where a human should look before calling it malware.

What these numbers don't prove: real malware in the wild is more varied than stand-ins, and a brand-new technique
with no known signs can still pass. That is what the Defender button is for.

## Tests and how it was verified

```
zipcheck-tests.exe                       attack simulations plus unit tests
zipcheck-tests.exe tests\dataset         also check the synthetic dataset
```

The test program builds harmless archives in memory that imitate real attacks and checks each verdict. No real malware
is used. Results for this build:

- **200 checks pass** natively on Linux and as the Windows exe under Wine; **232** when the synthetic dataset folder is
  passed in. Also clean under AddressSanitizer and UBSan, including scans of the accuracy-test attack files.
  The newest test recreates the signed side-loading job offer (signed program + runtime DLLs + "Role_Information"
  name), plus hidden data in a signature and a program inflated with 6 MB of zeros.
  New in 2.2: evidence quoting, harm text and malware types, UTF-16 scripts, npm and VS Code auto-run, script
  stealers, Defender family names.
- 2.1 numbers: **197 checks pass** natively on Linux (with AddressSanitizer and UBSan, no leaks) and as the Windows exe under Wine.
  New in 2.1: tests build small but real-shaped Windows programs in memory (normal, injecting, packed downloader,
  fake Microsoft, fake `svchost.exe`, DLL) and scripts (download-and-run, official installer, plain batch file, notes),
  plus broken and garbage signatures.
- **Real software** (downloaded from the publishers): Notepad++ installer, Node.js, PowerShell and Git signed programs
  and DLLs; ripgrep, jq, 7-Zip and UPX unsigned. Results under Wine:

  | Download | Result |
  |---|---|
  | Notepad++ installer, Node.js `node.exe`, PowerShell `pwsh.exe` | Clean, level 1, "signed by ..., Windows trusts that publisher" |
  | Node.js zip, Git (MinGit) zip, ripgrep zip, jq, 7-Zip installer | Clean, level 2 (unsigned notes only) |
  | UPX zip | Suspicious, level 3: `upx.exe` is itself packed |
  | PowerShell zip | Suspicious, level 3: two of its own scripts download and run code (their script signatures aren't checked) |
  | Git's `git.exe` with one byte changed | Suspicious, level 4: "changed after it was signed" |
  | Self-signed test program | Clean, level 2: "signed, but not by an authority this PC trusts" |
  | Test programs: fake Microsoft `svchost.exe` / packed downloader | Malicious |

- **Fuzzing:** 20,000 corrupted zips and about 30,000 mutated inputs of every kind (zips, PDFs, signed and unsigned
  programs, folders, Defender output, reports) under AddressSanitizer and UBSan, with no crashes or memory errors.
- **False-alarm check:** 387 real, normal archives found on a Linux machine (Python wheels, Java jars, documentation
  zips, test data): **385 clean, 0 suspicious, 0 malicious**. The 2 errors were broken symlinks.
- **Attack samples:** all 16 files of the synthetic dataset and the 24 rule fixtures give the same verdicts as 2.0.
- **App:** every page, live zip/folder/clean scans, Monitor detection with auto-quarantine and notification, History
  across restarts, and Quarantine were exercised under Wine.

**Not verified:** the Defender scan against a real Defender install (Wine has none; the output parser is unit-tested),
the Visual Studio build, and the look on a real Windows 10/11 desktop (screenshots are from Wine). Signature trust was
checked with Wine's certificate store, which trusted the Microsoft, OpenJS and Notepad++ certificates but not Git's
(its certificate authority isn't in that store; real Windows trusts it).

## Source layout

| File | What it does |
|---|---|
| `engine/zc_core.c/.h` | File, folder and zip analysis, all detection rules, scoring, levels, JSON and HTML reports, quarantine and delete |
| `engine/zc_explain.c/.h` | Plain-language table: what each warning can do, and which kind of malware it points to |
| `engine/zc_pe.c/.h` | Reads Windows programs: signature (with Windows' certificate store), version info, imported functions, packing, appended data |
| `engine/zc_defender.c` | Finds and runs Microsoft Defender's scanner and reads its output |
| `engine/zc_inflate.c/.h` | Streaming DEFLATE decoder (RFC 1951) that can stop at any byte |
| `engine/zc_sha256.c/.h` | SHA-256, SHA-1 (for older signatures) and CRC-32 |
| `app/zc_gui.c` | The Win32 app: sidebar, the five pages, Downloads monitor thread, history and quarantine |
| `app/zc_cli.c` | Command-line front end |
| `tests/test_zipcheck.c` | Tests, with a minimal zip and DEFLATE writer |
| `helper/zc_host.c` | Chrome native-messaging helper: reads requests on stdin, calls the engine, replies with JSON |
| `extension/` | Manifest V3 extension: `background.js` watches downloads and talks to the helper, `popup.*` shows results, `lib/rules.js` is the name-only fallback |
| `app/zc_gui.rc`, `app/zipcheck.manifest`, `app/zipcheck.ico` | Version info, icon, modern controls, DPI awareness, long paths |
