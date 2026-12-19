# Zip Checker for Chrome and Edge

A Manifest V3 extension that checks every zip, program and other risky file **as soon as it finishes downloading**,
using the same plain-C zipcheck engine as the desktop app. The check runs on your PC: nothing is uploaded, nothing is
extracted, and the extension **never opens a downloaded file**.

## Install (Windows, about 2 minutes)

1. **Unzip** `zip-checker-chrome-2.2.0.zip` from the [Releases](../../../releases) page somewhere it can stay, for example `Documents\zip-checker-chrome`. Chrome loads the extension from that folder, so don't delete it afterwards.
2. **Install the helper.** Open `native-host` and double-click `install.bat`. It copies the helper to `%LOCALAPPDATA%\ZipChecker`, registers it for Chrome, Edge, Brave and Vivaldi for your Windows user only (no admin rights), and runs a self-test. The last line should say `self-test passed`.
   Windows SmartScreen may warn because the exe isn't code-signed: click **More info**, then **Run anyway**. Or build it yourself (see below).
3. **Load the extension.**
   - Open `chrome://extensions` (Edge: `edge://extensions`).
   - Turn on **Developer mode** (top right).
   - Click **Load unpacked** and pick the `extension` folder.
   - Pin it: click the puzzle icon in the toolbar, then the pin next to **Zip Checker**.
4. Click the Zip Checker icon. The header should say **Helper connected**. If it says *Helper not installed*, restart Chrome once (it reads the registration at startup) and look again.

The extension's ID is always `dhokdilnbbpnlfpchlhmnaeonfnbidmo` (it is fixed by the `key` in `manifest.json`), and `install.bat` allows exactly that ID. If you remove the key, Chrome gives the extension a new ID: copy it from `chrome://extensions` and run `install.bat <new-id>`.

## Using it

- Download something. When it finishes, the toolbar icon shows `…` while it is checked, then a **red** (malicious) or **amber** (suspicious) count of risky downloads you haven't looked at yet.
- Malicious and suspicious downloads raise a **notification** with **Quarantine** and **Details** buttons. Malicious ones stay on screen until you act.
- The **popup** lists recent checks with their verdict, the reasons, and the file inside the zip each reason is about. Buttons:
  - **Quarantine** moves the file to `%USERPROFILE%\zip-quarantine`, renamed `.quarantined` and read-only (the same folder the desktop app uses). The helper first re-hashes the file and refuses if it changed since it was checked.
  - **Open in Zip Checker app** starts `zipcheck.exe` with the file for the full live report, hex preview, per-file SHA-256 and HTML report. The file itself is still not opened, extracted or run.
  - **Show in folder**, **Check again**, **Copy SHA-256** (to look it up on virustotal.com), and **Delete** (click twice to confirm).
- **Check an earlier download…** at the bottom re-checks anything from Chrome's download list.
- The gear icon has the settings: check every download or only zips/programs/scripts/disk images/macro documents (risky types are always checked, whatever their size), a size limit for other files, and which verdicts notify you.

### What gets checked

Every download goes through the zipcheck engine (2.2.0):

| Download | How |
|---|---|
| Zips, zip-based files (`.zip .jar .docx .xlsx .epub …`) and anything starting with `PK` | Opened in memory with size limits: Zip Slip, zip bombs, forged headers, disguised and encrypted executables, scripts and what they do, nested zips, DLL side-loading, recruitment-lure decoys, and the rest of the checks in [HOW-IT-WORKS.md](HOW-IT-WORKS.md) |
| Everything else | Name, real type and content: right-to-left-override names, double extensions (`Offer_Letter.pdf.exe`), a `.pdf` that is really a Windows program, programs named like documents, scripts and their code, shortcuts, disk images, macro documents |

Windows programs are judged by what they are, not just because they are programs: the engine checks the **digital signature** (who signed it, whether Windows trusts that publisher, whether the file was changed after signing), what the program **claims to be** (a fake "Microsoft" or "svchost.exe" is flagged), whether it **hides its code** (packing), and what it **can do** (inject into other programs, download files, read saved passwords). A program signed by a trusted publisher shows up as a good sign. Except in a job offer: there a genuine signature is the usual cover for **DLL side-loading** (a real signed program that loads the attacker's DLL from the same folder), so the good sign is taken back and a signed program shipped with its own DLLs in a job-offer zip is **Malicious**, likely type "DLL side-loading loader / Trojan". Data hidden inside a signature and programs inflated with megabytes of filler are flagged too.

A flagged card starts with the reasoning: the verdict and how many critical, high and medium findings led to it, the most likely type of malware, how sure it is, and why. The worst findings come first and good signs go to the end.

![A signed side-loading job offer in the popup](screenshots/chrome-popup-sideloading.png)

Every warning in the popup shows **the evidence** (the exact script line, the imported functions, the bytes and where they are), and the card names the **most likely kind of malware** (downloader, password stealer, ransomware, backdoor, macro malware, DLL side-loading...) with how sure it is and why. Open a card's details to also see **what each warning can do** to your PC. When Defender recognises the file, Defender's own name replaces the guess.

On top of the engine, the helper asks **Microsoft Defender** about anything the engine flags (`MpCmdRun`, report only, so Defender doesn't delete it behind your back). A detection makes it level 5, "Confirmed antivirus detection".

Each result gets a verdict, a 1 to 5 risk level, a case ID, and where Windows says the file came from (Mark-of-the-Web). Click **Details** in the popup to see them. Each distinct problem counts once at its worst severity (critical 100, high 40, medium 15, low 5). Any critical finding or a score of 80 or more is **malicious**, and 15 or more is **suspicious**. Low notes alone (for example "this program isn't signed") never make a download suspicious. An unsigned program is level 2 (Low); a program signed by a trusted publisher is level 1.

### If the helper is missing

The extension keeps working. It checks the file **name** only (double extensions, right-to-left tricks, risky types), shows a *Not checked* or name-based verdict with a note, and offers **Set up helper**, which opens a page with the install steps and a **Test again** button. It never guesses that a zip is clean when it couldn't look inside.

## Safety notes

- The extension asks only for `downloads`, `nativeMessaging`, `notifications` and `storage`. It has no access to the web pages you visit.
- It never calls Chrome's "open download". For extra safety, clear **Open certain file types automatically** in `chrome://settings/downloads`.
- Only this extension's ID can start the helper (`allowed_origins` in the host manifest). The helper accepts four requests (`ping`, `scan`, `quarantine`, `open_app`), only for absolute paths to ordinary files, and never runs or extracts a scanned file.
- Results stay in the extension's local storage (the last 100). **Clear history** in settings removes them.

## Uninstall

Run `native-host\uninstall.bat`, then remove the extension in `chrome://extensions`. Quarantined files in `%USERPROFILE%\zip-quarantine` are kept.

## Build the helper yourself

The helper is `helper/zc_host.c` plus the shared engine in `engine/`. On Windows it links only system libraries
(`crypt32` for the signature check). From the repository root:

```
build.bat                 Windows, MSYS2 / mingw-w64 gcc in PATH
build.bat msvc            Windows, Visual Studio Developer Command Prompt
make windows              Linux/macOS, cross-compile with mingw-w64
```

Both put `zc_host.exe` and `zipcheck.exe` in `build\`. Then run `helper\install.bat`: when the exes aren't next to it,
it takes them from `..\build\`. Load the `extension` folder as in step 3 above.

In the release zip the helper folder is called `native-host` and the exes sit next to `install.bat`.

### Protocol (for testing)

Each message is a 32-bit little-endian length followed by UTF-8 JSON.

```
{"cmd":"ping"}                                   -> {"ok":true,"host_version":"2.2.0","engine_version":"2.2.0","app_available":true,"quarantine_dir":"..."}
{"cmd":"scan","path":"C:\\Users\\me\\Downloads\\a.zip"}     ("defender":false skips Defender)
   -> {"ok":true,"engine":"zip"|"file","report":{"path","name","size","sha256","entries","verdict","score","level","level_name","case_id","motw","av_threats","av_names","av_error","error","likely_type","type_confidence","type_basis","findings":[{"severity","check","message","entry","good","evidence","harm","likely_type"}],"findings_total"}}
{"cmd":"quarantine","path":"...","sha256":"<hash from the scan>"}  -> {"ok":true,"dest":"..."}
{"cmd":"open_app","path":"..."}                  -> {"ok":true}
errors                                           -> {"ok":false,"error":"..."}
```
