# Security policy

zipcheck reads hostile files by design, so bugs in it can matter. Thank you for reporting them carefully.

## What to report privately

- A file that crashes or hangs zipcheck, the helper or the extension, or makes it use unbounded memory or disk.
- Any way a checked file gets extracted, written or executed.
- A way for a web page, another extension or another program to make the helper do something (the helper should only
  answer this extension, and only for `ping`, `scan`, `quarantine` and `open_app` on ordinary files).
- A way to make a file that matches a documented rule come out **Clean** (a bypass).

## How to report

Use GitHub's **private vulnerability reporting**: open the **Security** tab of this repository and click **Report a
vulnerability**. Please don't open a public issue for these.

Include the zipcheck version (shown in the app's sidebar, or the first line of `zipcheck-cli --help`), Windows version, and the
smallest input that shows the problem. **Do not attach live malware.** A harmless file built to trigger the same
behaviour, a hash, or a link to a public analysis (for example on VirusTotal) is enough.

This is a personal project maintained in spare time. I'll try to acknowledge reports within a week, but I can't promise
a fix timeline.

## Not security issues

- False alarms on normal software, and missed detections of a technique zipcheck doesn't claim to cover. Please open a
  normal issue with a download link.
- Antivirus products flagging `tests/dataset` or a zip of this repository. Those files are harmless stand-ins built to
  look like attacks.

## Supported versions

Only the latest release gets fixes.
