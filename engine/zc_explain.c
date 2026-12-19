/* zc_explain.c - what each warning means for you, in plain words.
 *
 * One row per check: the kind of malware that usually does it, and what
 * it would do to your computer. A check that only notes something (like
 * "this is a program") has no malware kind: lots of honest files do that. */
#include "zc_explain.h"
#include <stdio.h>
#include <string.h>

typedef struct { const char *check, *type, *harm; } explain_row;

static const explain_row ROWS[] = {
    /* tricks with names */
    {"double-extension", "Trojan (disguised file)",
     "The name hides that this is a program, so you open it thinking it's a document. Opening it runs code with your rights."},
    {"padded-extension", "Trojan (disguised file)",
     "Spaces push the real extension out of sight, so a program looks like a document."},
    {"name-bidi-override", "Trojan (disguised file)",
     "Hidden characters reverse part of the name so 'exe' reads like 'pdf'. Opening it runs a program."},
    {"program-named-like-document", "Trojan (disguised file)",
     "A program named like a CV, invoice or offer letter. Opening it runs code instead of showing a document."},
    {"disguised-executable", "Trojan (disguised program)",
     "The file is really a program dressed up as something harmless. Opening it runs code that can install malware, steal files or let someone control the PC."},
    {"disguised-script", "Trojan (disguised script)",
     "A script pretending to be a normal file. Running it executes commands on your computer."},
    {"rare-program-type", "Trojan (disguised program)",
     "Old program types like .scr and .pif run code when opened, even though they look like screensavers or shortcuts."},
    {"decoy-pair", "Trojan (decoy document)",
     "A harmless document sits next to a program with a similar name, so you open the program by mistake while the document looks normal."},

    /* zip structure attacks */
    {"path-traversal", "Zip path attack (Zip Slip)",
     "When unpacked, files land outside the chosen folder, for example in Startup, so a program runs every time you log in."},
    {"absolute-path", "Zip path attack (Zip Slip)",
     "Files would be written to fixed places on the disk instead of the folder you chose, which can overwrite system or startup files."},
    {"symlink-escape", "Zip path attack (link escape)",
     "A link in the zip points outside the folder, so unpacking can overwrite your own files."},
    {"zip-bomb-ratio", "Zip bomb",
     "Unpacking it fills the disk or memory. The PC or your antivirus freezes or crashes."},
    {"zip-bomb-size", "Zip bomb",
     "Unpacking it fills the disk or memory. The PC or your antivirus freezes or crashes."},
    {"overlapping-entries", "Zip bomb",
     "Entries share the same bytes over and over, a trick to make a tiny file unpack to an enormous size."},
    {"high-compression-ratio", NULL,
     "Packs far smaller than normal files do. Harmless for text, but also how zip bombs start."},
    {"prepended-executable", "Trojan (program hidden in a zip)",
     "A program is glued in front of the zip. Double-clicking the file can start that program instead of opening the zip."},
    {"comment-script", "Script malware",
     "Script code is hidden in the zip comment, where people and many scanners never look."},
    {"encrypted-payload", "Password-protected payload",
     "Encryption blinds virus scanners. Attackers send the password separately so the program reaches you unchecked."},
    {"header-name-mismatch", NULL,
     "The zip lists different names in two places, so tools disagree about what's inside. Used to sneak files past scanners."},
    {"duplicate-name", NULL,
     "Two entries with the same name: one tool shows you the harmless one, another unpacks the other."},

    {"disk-image", "Delivery container (disk image)",
     "Files inside a disk image lose Windows' 'downloaded from the internet' warning, so programs in it open without the usual safety prompt."},
    {"size-lie", "Malformed zip (made to fool scanners)",
     "The zip lies about its sizes, so different tools see different contents. Used to hide files from scanners."},
    {"size-mismatch", "Malformed zip (made to fool scanners)",
     "The sizes recorded in the zip don't match the data, so tools disagree about what's inside."},
    {"reverse-shell", "Backdoor (reverse shell)",
     "Gives someone on the internet a live command line on your computer, with your rights."},

    /* documents */
    {"ole-macros", "Macro malware (Office downloader)",
     "If you click 'Enable content', the macro runs. Such macros usually download and install other malware."},
    {"ooxml-macros", "Macro malware (Office downloader)",
     "If you click 'Enable content', the macro runs. Such macros usually download and install other malware."},
    {"vba-project", "Macro malware (Office downloader)",
     "Contains macro code that runs inside Office when enabled."},
    {"rtf-object", "Exploit document",
     "Embedded objects in RTF files are used to attack old or unpatched Word; opening it can run code without any click."},
    {"pdf-launch", "Malicious PDF (dropper)",
     "The PDF can start a program or command on your PC when opened or clicked."},
    {"pdf-javascript", "Malicious PDF",
     "Runs code inside the PDF reader. Used for reader exploits and to send you to phishing pages."},
    {"pdf-autoaction", "Malicious PDF",
     "Does something by itself as soon as it's opened, without you clicking anything."},
    {"pdf-embedded-file", NULL,
     "Carries another file inside, which the PDF may ask you to open."},

    /* shortcuts and Windows tricks */
    {"shortcut-runs-command", "Downloader (shortcut/LNK)",
     "Double-clicking runs a hidden command, usually PowerShell or cmd that downloads and starts malware."},
    {"shortcut-to-file-share", "Credential theft (remote file trick)",
     "Opening it contacts an outside server. That can leak your Windows login hash or start a program stored there."},
    {"searchconnector-ms", "Remote file trick",
     "Opens a folder on someone else's server that looks local, used to make you run a program from there."},
    {"library-ms", "Remote file trick",
     "Opens a folder on someone else's server that looks local, used to make you run a program from there."},
    {"settingcontent-ms", "Command runner",
     "A Windows settings shortcut that can run any command when opened."},

    /* scripts */
    {"download-and-run", "Downloader / dropper",
     "Downloads a program from the internet and starts it straight away. What gets downloaded is decided later by the attacker, often ransomware or a password stealer."},
    {"obfuscated-script", "Obfuscated script (usually a downloader)",
     "The real commands are scrambled so you can't read them. Honest scripts have no reason to hide what they do."},
    {"script-indicator", "Script malware",
     "Uses a command that attackers use. Alone it can be innocent; together with other signs it usually isn't."},

    /* programs */
    {"broken-program", "Damaged or decoy program",
     "It probably won't run. Damaged programs are sometimes decoys or made to confuse scanners."},
    {"signature-tampered", "Trojanized software",
     "Someone changed a signed program after its maker signed it, typically to add malware to real software."},
    {"bad-signature", "Forged signature",
     "The signature is fake, made to look trustworthy. Real software doesn't do this."},
    {"impersonation", "Trojan (pretends to be a big company's software)",
     "Pretends to come from a well-known company so you trust and run it."},
    {"fake-system-file", "Trojan (pretends to be part of Windows)",
     "Uses the name of a Windows part so it blends in with the real ones in Task Manager."},
    {"packed", "Packed program (common in malware)",
     "Its real code stays hidden until it runs, so scanners can't see what it does."},
    {"hidden-program", "Dropper",
     "Carries a second program inside that it can write to disk and start."},
    {"process-injection", "Trojan / RAT (injects into other programs)",
     "Can put its code inside other running programs, like your browser, to hide there and read what they handle."},
    {"keyboard-watching", "Keylogger / spyware",
     "Can record the keys you press, including passwords and messages."},
    {"password-access", "Infostealer (password stealer)",
     "Can decrypt passwords, cookies and card details saved by your browsers and Windows."},
    {"steals-browser-data", "Infostealer (password stealer)",
     "Goes after the passwords, cookies and crypto wallets other programs keep on this computer, so attackers can log in as you and empty wallets."},
    {"ransomware-text", "Ransomware",
     "Encrypts your files so you can't open them, deletes Windows' backup copies, and demands payment."},
    {"install-hook", "Downloader (malicious package install script)",
     "Runs a command the moment you install the project's packages (npm install), before you've looked at any code. Fake job tests use this to install stealers."},
    {"auto-run-task", "Auto-run task (editor trick)",
     "Runs a command as soon as the folder is opened in Visual Studio Code, without any click from you."},
    {"downloads-files", "Downloader",
     "Can download more programs from the internet and save them to disk."},
    {"writable-code", NULL,
     "Code that changes itself while running. Normal in a few tools, common in packed malware."},
    {"odd-entry-point", NULL,
     "Starts from an unusual place, a typical side effect of packing or of code added to an existing program."},

    /* bundles */
    {"dll-sideloading", "DLL side-loading (malware loader)",
     "A real program next to it loads this fake DLL instead of the genuine one, so attacker code runs inside a trusted program."},
    {"system-dll-name", "DLL side-loading (malware loader)",
     "A DLL named like a Windows file. Programs next to it may load it instead of the real one."},
    {"recruitment-lure", "Fake job offer (developer-targeting trojan)",
     "'Coding test' or 'job offer' bundles with programs are a known way to infect developers and steal passwords and crypto wallets."},

    /* antivirus */
    {"antivirus-detection", "Confirmed malware",
     "Microsoft Defender recognises this as known malware."},

    /* notes: no malware kind, but say what it means */
    {"unsigned-program", NULL, "You can't confirm who made it. Fine for small free tools you trust."},
    {"untrusted-signature", NULL, "Signed, but not by a publisher Windows recognises, so the name on it proves nothing."},
    {"expired-signature", NULL, "The signature's certificate expired; the maker can't be fully confirmed."},
    {"executable", NULL, "Programs run code when opened. Only run ones you expected."},
    {"script", NULL, "Scripts run commands when opened. Only run ones you expected."},
    {"shortcut", NULL, "Shortcuts start other programs. Check what it points to."},
    {"macro-document", NULL, "Office files of this type can hold macros."},
    {"java-program", NULL, "Runs if Java is installed."},
    {"mark-of-the-web", NULL, NULL},
};

static const explain_row *find_row(const char *check) {
    if (!check) return NULL;
    for (size_t i = 0; i < sizeof ROWS / sizeof *ROWS; i++)
        if (!strcmp(ROWS[i].check, check)) return &ROWS[i];
    return NULL;
}

const char *zc_explain_type(const char *check) { const explain_row *r = find_row(check); return r ? r->type : NULL; }
const char *zc_explain_harm(const char *check) { const explain_row *r = find_row(check); return r ? r->harm : NULL; }

/* Defender names look like "Category:Platform/Family.Variant!suffix".
 * The category is the part that tells you what kind of malware it is. */
void zc_explain_av(const char *names, char *out, size_t size) {
    static const struct { const char *prefix, *words; } KINDS[] = {
        {"TrojanDownloader", "Downloader trojan"}, {"TrojanDropper", "Dropper trojan"}, {"TrojanSpy", "Spyware trojan"},
        {"TrojanClicker", "Click-fraud trojan"}, {"Trojan", "Trojan"}, {"Backdoor", "Backdoor / remote access trojan (RAT)"},
        {"Ransom", "Ransomware"}, {"PWS", "Password stealer (infostealer)"}, {"PSWTool", "Password stealing tool"},
        {"Spyware", "Spyware"}, {"Worm", "Worm"}, {"Virus", "Virus (infects other files)"}, {"Exploit", "Exploit"},
        {"HackTool", "Hacking tool"}, {"VirTool", "Malware building tool"}, {"Behavior", "Malicious behaviour"},
        {"Rogue", "Fake security software"}, {"Adware", "Adware"}, {"PUA", "Potentially unwanted app"},
        {"PUAWin32", "Potentially unwanted app"}, {"BrowserModifier", "Browser hijacker"}, {"SoftwareBundler", "Bundled unwanted software"},
        {"Dialer", "Dialer"}, {"Joke", "Joke program"}, {"Misleading", "Misleading app"}, {"MonitoringTool", "Monitoring tool"},
        {"RemoteAccess", "Remote access tool"},
    };
    out[0] = 0;
    if (!names || !names[0]) { snprintf(out, size, "Malware (Defender gave no name)"); return; }
    char first[160];
    size_t k = 0;
    while (names[k] && names[k] != ',' && k < sizeof first - 1) { first[k] = names[k]; k++; }
    first[k] = 0;
    const char *colon = strchr(first, ':');
    const char *kind = "Malware";
    size_t best = 0;
    if (colon) {
        size_t cl = (size_t)(colon - first);
        for (size_t i = 0; i < sizeof KINDS / sizeof *KINDS; i++) {
            size_t pl = strlen(KINDS[i].prefix);
            if (pl == cl && !strncmp(first, KINDS[i].prefix, pl) && pl > best) { kind = KINDS[i].words; best = pl; }
        }
    }
    snprintf(out, size, "%s (Defender: %s)", kind, first);
}
