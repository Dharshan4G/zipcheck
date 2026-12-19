/* zc_pe.h - a careful look inside Windows programs (PE files).
 *
 * Reads the structure of an .exe/.dll from memory, never runs it: who signed
 * it and whether the signature still matches the file, what its version
 * information claims, which Windows functions it uses, whether it is packed
 * or carries hidden data. Everything is bounds-checked; a broken or hostile
 * file only gives a "broken" answer. */
#ifndef ZC_PE_H
#define ZC_PE_H
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef enum {
    ZC_SIG_NONE = 0,     /* no signature at all */
    ZC_SIG_TRUSTED,      /* Windows checked it: valid, chains to a trusted publisher */
    ZC_SIG_UNTRUSTED,    /* intact, but the certificate isn't trusted (self-made, unknown issuer, not for code) */
    ZC_SIG_EXPIRED,      /* intact, but the certificate ran out and there's no timestamp */
    ZC_SIG_TAMPERED,     /* the file was changed after it was signed */
    ZC_SIG_BROKEN,       /* the signature itself is damaged or forged */
    ZC_SIG_UNVERIFIED,   /* the file matches its signature; the publisher can't be checked on this system */
    ZC_SIG_UNCHECKED     /* couldn't check (file too large here, unusual hash) */
} zc_sig_state;

/* risky capabilities, from the functions a program imports */
enum {
    ZC_CAP_INJECT    = 1 << 0,   /* writes code into other programs */
    ZC_CAP_HOLLOW    = 1 << 1,   /* swaps out another program's code */
    ZC_CAP_DOWNLOAD  = 1 << 2,   /* downloads files straight to disk */
    ZC_CAP_KEYLOG    = 1 << 3,   /* watches the keyboard */
    ZC_CAP_PASSWORDS = 1 << 4,   /* unlocks saved passwords (DPAPI) */
    ZC_CAP_LOADER    = 1 << 5,   /* imports almost nothing but LoadLibrary/GetProcAddress */
    ZC_CAP_SCREEN    = 1 << 6,   /* captures the screen */
    ZC_CAP_ADMIN     = 1 << 7,   /* its manifest asks for administrator rights */
    ZC_CAP_STEALER   = 1 << 8,   /* carries the paths of browser passwords, cookies and crypto wallets */
    ZC_CAP_RANSOM    = 1 << 9    /* carries ransomware commands or a ransom note */
};

typedef struct {
    int is_pe;                 /* MZ + PE header found */
    int broken;                /* looks like a program but isn't a loadable one */
    char broken_why[96];
    int dll, dotnet, driver, gui;
    const char *cpu;           /* "x64", "x86", "ARM64", ... */
    int nsections;
    uint32_t timestamp;

    /* signature */
    int sig_present;
    zc_sig_state sig;
    char signer[128];          /* who the certificate says signed it */
    char sig_note[160];        /* why, in words */
    char sig_hash[8];          /* "SHA-256", "SHA-1" */
    int timestamped, nested_sigs;

    /* version information (what the program says about itself) */
    char company[96], product[96], description[128], original[96], internal[96], version[48];

    /* structure */
    double code_entropy;       /* highest entropy of an executable section */
    char packer[24];           /* a known packer's section name, or "" */
    int wx_section;            /* a section that is both writable and executable */
    int ep_outside;            /* entry point outside the code */
    uint64_t overlay;          /* bytes appended after the program (not counting the signature) */
    char overlay_kind[32];     /* "NSIS installer", "Inno Setup installer", "zip", "program", "" */
    int n_import_dlls, n_imports;
    unsigned caps;
    char cap_apis[160];        /* the functions that gave the capabilities away */

    /* evidence, quoted in findings: exactly what was seen and where */
    char ev_cap[10][200];       /* per ZC_CAP_* bit: "KERNEL32.dll: VirtualAllocEx, WriteProcessMemory" */
    char ev_packer[96];        /* "section 'UPX0' (file offset 0x400)" */
    char ev_entropy[128];      /* "section '.text' at file offset 0x400 (120 KB): randomness 7.84 of 8" */
    char ev_wx[64];            /* "section '.text' is writable and executable" */
    char ev_entry[96];         /* "entry point 0x1A000 is in section '.rsrc', not in code" */
    uint64_t overlay_off;      /* where the appended data starts */
    char ev_sig[256];
    uint64_t sig_hidden;       /* bytes stored inside the signature block beyond the signature itself */
    char ev_sighidden[160];
    int padded;                /* blown up with filler (huge runs of the same byte) */
    char ev_padded[160];          /* for a changed file: the signed hash next to the file's real hash */
    int partial;               /* only part of the file was in memory */
} zc_pe_info;

/* Analyze a PE. `buf` holds the first `len` bytes of a file that is `size`
 * bytes long. If fp is not NULL it is the same file, used to read beyond
 * `buf` for the signature check of big files. */
void zc_pe_analyze(const uint8_t *buf, size_t len, uint64_t size, FILE *fp, zc_pe_info *out);

const char *zc_sig_name(zc_sig_state s);      /* "valid, trusted publisher", ... */
/* Does this text name several other programs' password stores or crypto
 * wallets (what infostealers go after)? Works on any file. ev gets the evidence. */
int zc_stealer_text(const uint8_t *b, size_t n, char *ev, size_t evsize);
/* one line per fact, for the details pane; malloc'd */
char *zc_pe_facts(const zc_pe_info *pe);
#endif
