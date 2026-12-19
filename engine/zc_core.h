/* zc_core.h - the zip checking engine.
 *
 * Reads a zip, looks at every entry and says how dangerous it looks.
 * Nothing gets written to disk or run; entries are inflated in memory
 * with hard size caps. Strings are UTF-8 everywhere. */
#ifndef ZC_CORE_H
#define ZC_CORE_H
#include <stddef.h>
#include <stdint.h>

#define ZC_VERSION "2.2.0"

/* Limits (same as the Python zipcheck) */
#define ZC_MAX_ENTRIES            10000ULL
#define ZC_MAX_TOTAL_UNCOMPRESSED (2ULL * 1024 * 1024 * 1024)
#define ZC_MAX_ENTRY_READ         (256ULL * 1024 * 1024)
#define ZC_MAX_TOTAL_READ         (1ULL * 1024 * 1024 * 1024)
#define ZC_MAX_NESTED_ARCHIVE     (64ULL * 1024 * 1024)
#define ZC_RATIO_SUSPICIOUS       100
#define ZC_RATIO_MALICIOUS        1000
#define ZC_CONTENT_SCAN_BYTES     (2ULL * 1024 * 1024)
#define ZC_MAX_PROGRAM_READ       (64ULL * 1024 * 1024)   /* programs up to this size are examined whole */
#define ZC_CHUNK                  (64ULL * 1024)
#define ZC_PREVIEW_BYTES          1024
#define ZC_DEFAULT_MAX_DEPTH      3

typedef enum { ZC_INFO = 0, ZC_LOW, ZC_MEDIUM, ZC_HIGH, ZC_CRITICAL } zc_sev;
typedef enum { ZC_CLEAN = 0, ZC_SUSPICIOUS, ZC_MALICIOUS, ZC_ERROR } zc_verdict;

typedef struct {
    zc_sev sev;
    char *check;      /* short id, e.g. "path-traversal" */
    char *message;    /* human sentence */
    char *entry;      /* "a.zip!/b.txt", "a.zip!" for a nested archive itself, NULL = whole zip */
    int good;         /* 1 = a good sign (always severity info), e.g. "signed by a trusted publisher" */
    char *evidence;   /* exactly what was seen: the script line, imported functions, bytes and offsets; or NULL */
    const char *harm; /* what it would do to the computer, in plain words; or NULL (static text, don't free) */
    const char *threat; /* the malware kind this points to, e.g. "Downloader"; or NULL (static text) */
} zc_finding;

typedef struct {
    char *name;
    char sha256[65];
} zc_entry_hash;

/* Live events, delivered from the scanning thread while the scan runs. */
enum { ZC_EV_ENTRY = 1, ZC_EV_INFO = 2, ZC_EV_FINDING = 3, ZC_EV_DONE = 4 };

typedef struct {               /* ZC_EV_ENTRY: an entry is about to be checked */
    const char *name;          /* full name incl. nesting prefix */
    const char *prefix;        /* "" at top level, else "outer.zip!/" */
    int depth, index, total;
    uint64_t size, csize;
    int is_dir, encrypted;
    const char *modified;      /* "YYYY-MM-DD HH:MM" */
    int on_disk;               /* a file in a folder (or the file itself), not an entry in a zip */
} zc_entry_event;

typedef struct {               /* ZC_EV_INFO: content of an entry was read */
    const char *name;
    const char *kind;          /* magic-byte type id, or NULL for data/text */
    const char *sha256;        /* NULL if the entry was not fully read */
    const uint8_t *head;       /* first bytes, for a safe hex preview */
    size_t head_len;
    const char *detail;        /* e.g. "x64 program, signed by Google LLC", or NULL */
    const char *facts;         /* for programs: one fact per line (signature, version info, functions...), or NULL */
} zc_info_event;

struct zc_report;
/* event: ZC_EV_*; data: zc_entry_event*, zc_info_event*, zc_finding*, or zc_report*.
 * Pointers are only valid during the call: copy what you keep. */
typedef void (*zc_listener)(void *user, int event, const void *data);

typedef struct zc_report {
    char *path;
    char sha256[65];
    uint64_t size;
    long entries;
    zc_verdict verdict;
    int score;
    zc_finding *findings; size_t nfindings, capfindings;
    zc_entry_hash *hashes; size_t nhashes, caphashes;
    char *error;
    int level;                 /* 1 informational .. 4 high, 5 = antivirus detection; 0 = not checked */
    int is_folder;             /* the scan was of a folder, judged as a whole */
    char case_id[32];          /* e.g. ZC-20261218-041503-7f3a */
    long long scanned_at;      /* unix time */
    char *motw;                /* Mark-of-the-Web, e.g. "Downloaded from the internet (https://...)" */
    int av_threats;            /* -1 = Defender not run */
    char *av_names;            /* threat names from Defender, comma separated */
    /* the most likely kind of malware, worked out from what was found. NULL when clean. */
    char *threat;              /* e.g. "Downloader / dropper", or Defender's family when it detected something */
    char *threat_confidence;   /* "Confirmed by Microsoft Defender", "High", "Medium", "Low" */
    char *threat_basis;        /* the strongest evidence behind the guess, and other behaviour seen */
    /* runtime, not part of the report */
    zc_listener listener; void *user;
    volatile int *cancel;      /* set *cancel != 0 to stop a scan early */
    void *priv;
} zc_report;

/* Scan one file. Never returns NULL except when out of memory.
 * listener may be NULL. cancel may be NULL. */
zc_report *zc_analyze_file(const char *path, int max_depth,
                           zc_listener listener, void *user, volatile int *cancel);
void zc_report_free(zc_report *r);

/* Same as zc_analyze_file, but also works on folders (every file in it is
 * checked and the folder is judged as a whole) and on files that aren't zips. */
zc_report *zc_analyze_path(const char *path, int max_depth,
                           zc_listener listener, void *user, volatile int *cancel);

/* JSON / HTML text of the report (malloc'd, caller frees). */
char *zc_report_json(const zc_report *r, int pretty);
char *zc_report_html(const zc_report *r);

/* 1..5 -> "Informational", "Low", "Medium", "High", "Confirmed antivirus detection" */
const char *zc_level_name(int level);
/* Record a Defender result on a finished report (bumps the level to 5 on a detection). */
void zc_report_set_av(zc_report *r, int threats, const char *names);

/* Microsoft Defender (MpCmdRun). parse works anywhere; scan is Windows-only.
 * Returns threats found (0 = none), or -1 if the output made no sense.
 * *names gets a malloc'd comma separated list (or NULL). */
int zc_defender_parse(const char *output, char **names);
typedef struct { int ran; int threats; char *names; char *output; char *error; } zc_av_result;
zc_av_result zc_defender_scan(const char *path, int report_only);
void zc_av_result_free(zc_av_result *r);

/* For tests only: when set, called for every Windows program found; returning 1
 * makes the engine treat it as signed by `signer` with a trusted signature.
 * (Real signatures can't be made inside a test.) Leave NULL in real use. */
extern int (*zc_test_trust)(const char *name, char *signer, size_t size);

const char *zc_sev_name(zc_sev s);          /* "critical" ... */
const char *zc_verdict_name(zc_verdict v);  /* "clean" ... */
const char *zc_kind_label(const char *kind);/* "Windows program (EXE/DLL)" ... */
void zc_human(uint64_t n, char *buf, size_t size); /* "1.5 MiB" */

/* Helpers shared with the CLI/GUI */
int zc_is_zip_file(const char *path);       /* has an end-of-central-directory record */
int zc_sniff_zip_magic(const char *path);   /* starts with PK\3\4 or PK\5\6 */
char *zc_quarantine(const char *path, const char *qdir); /* returns new path or NULL */
int zc_delete_file(const char *path);
void *zc_fopen_utf8(const char *path, const char *mode); /* FILE*, Unicode-safe on Windows */
#endif
