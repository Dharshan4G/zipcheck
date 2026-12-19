/* zc_host.c - Chrome / Edge native messaging host for zipcheck.
 *
 * The browser extension starts this program through native messaging and sends
 * one JSON request per message (a 32-bit length in native byte order, then UTF-8 JSON).
 * It answers with one JSON message in the same framing.
 *
 * Requests:
 *   {"cmd":"ping"}                                  -> version, whether the full app is installed
 *   {"cmd":"scan","path":"C:\\...\\file.zip"}        -> verdict and findings
 *   {"cmd":"quarantine","path":"...","sha256":"..."} -> moves the file to %USERPROFILE%\zip-quarantine
 *                                                      (only if it still has the hash that was scanned)
 *   {"cmd":"open_app","path":"..."}                  -> starts zipcheck.exe with the file, which shows
 *                                                      the full live report. The file itself is never opened.
 *
 * Nothing in a scanned file is ever run or extracted: zips go through the zipcheck
 * engine (in-memory, size-capped), other files are only read for their first bytes,
 * their name and their SHA-256. */
#define _CRT_SECURE_NO_WARNINGS
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "zc_core.h"
#include "zc_sha256.h"

#ifdef _WIN32
#include <windows.h>
#include <fcntl.h>
#include <io.h>
#else
#include <sys/stat.h>
#endif

#define HOST_VERSION   "2.2.0"
#define MAX_REQUEST    (1024 * 1024)   /* Chrome sends at most 4 GB, we accept 1 MB */
#define MAX_FINDINGS   200              /* keep replies far below Chrome's 1 MB limit */
#define MAX_TEXT       1000

/* ---------------------------------------------------------------- strings */
typedef struct { char *s; size_t n, cap; } sbuf;
static void sb_putn(sbuf *b, const char *s, size_t n) {
    if (b->n + n + 1 > b->cap) {
        size_t c = b->cap ? b->cap * 2 : 256;
        while (c < b->n + n + 1) c *= 2;
        char *p = (char *)realloc(b->s, c);
        if (!p) { fputs("zc_host: out of memory\n", stderr); exit(1); }
        b->s = p; b->cap = c;
    }
    memcpy(b->s + b->n, s, n); b->n += n; b->s[b->n] = 0;
}
static void sb_puts(sbuf *b, const char *s) { sb_putn(b, s, strlen(s)); }
static void sb_printf(sbuf *b, const char *fmt, ...) {
    char tmp[512];
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    if (n > 0) sb_putn(b, tmp, (size_t)n < sizeof tmp ? (size_t)n : sizeof tmp - 1);
}
/* JSON string, cut at max bytes (on a UTF-8 boundary). NULL -> null */
static void json_str(sbuf *b, const char *s, size_t max) {
    if (!s) { sb_puts(b, "null"); return; }
    size_t len = strlen(s), cut = len;
    if (len > max) { cut = max; while (cut > 0 && ((unsigned char)s[cut] & 0xC0) == 0x80) cut--; }
    sb_putn(b, "\"", 1);
    for (size_t i = 0; i < cut; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"') sb_puts(b, "\\\"");
        else if (c == '\\') sb_puts(b, "\\\\");
        else if (c == '\n') sb_puts(b, "\\n");
        else if (c == '\r') sb_puts(b, "\\r");
        else if (c == '\t') sb_puts(b, "\\t");
        else if (c < 0x20 || c == 0x7f) sb_printf(b, "\\u%04x", c);
        else sb_putn(b, (const char *)&c, 1);
    }
    if (cut < len) sb_puts(b, "\xE2\x80\xA6");   /* … */
    sb_putn(b, "\"", 1);
}

/* ---------------------------------------------------------- tiny request parser
 * Requests are flat JSON objects whose values are strings, numbers, booleans or null. */
#define MAX_KEYS 16
typedef struct { char *key[MAX_KEYS]; char *val[MAX_KEYS]; int n; } request;

static void skip_ws(const char **p) { while (**p == ' ' || **p == '\t' || **p == '\n' || **p == '\r') (*p)++; }
static int hex4(const char *p, unsigned *out) {
    unsigned v = 0;
    for (int i = 0; i < 4; i++) {
        char c = p[i]; v <<= 4;
        if (c >= '0' && c <= '9') v |= (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') v |= (unsigned)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v |= (unsigned)(c - 'A' + 10);
        else return 0;
    }
    *out = v; return 1;
}
static void put_cp(sbuf *b, unsigned cp) {
    char u[4]; size_t n;
    if (cp < 0x80) { u[0] = (char)cp; n = 1; }
    else if (cp < 0x800) { u[0] = (char)(0xC0 | cp >> 6); u[1] = (char)(0x80 | (cp & 63)); n = 2; }
    else if (cp < 0x10000) { u[0] = (char)(0xE0 | cp >> 12); u[1] = (char)(0x80 | ((cp >> 6) & 63)); u[2] = (char)(0x80 | (cp & 63)); n = 3; }
    else { u[0] = (char)(0xF0 | cp >> 18); u[1] = (char)(0x80 | ((cp >> 12) & 63)); u[2] = (char)(0x80 | ((cp >> 6) & 63)); u[3] = (char)(0x80 | (cp & 63)); n = 4; }
    sb_putn(b, u, n);
}
static char *parse_string(const char **p) {
    if (**p != '"') return NULL;
    (*p)++;
    sbuf b = {0};
    sb_puts(&b, "");
    while (**p && **p != '"') {
        unsigned char c = (unsigned char)**p;
        if (c < 0x20) { free(b.s); return NULL; }
        if (c != '\\') { sb_putn(&b, *p, 1); (*p)++; continue; }
        (*p)++;
        char e = **p; (*p)++;
        switch (e) {
        case '"': sb_puts(&b, "\""); break;
        case '\\': sb_puts(&b, "\\"); break;
        case '/': sb_puts(&b, "/"); break;
        case 'b': sb_puts(&b, "\b"); break;
        case 'f': sb_puts(&b, "\f"); break;
        case 'n': sb_puts(&b, "\n"); break;
        case 'r': sb_puts(&b, "\r"); break;
        case 't': sb_puts(&b, "\t"); break;
        case 'u': {
            unsigned cp, lo;
            if (!hex4(*p, &cp)) { free(b.s); return NULL; }
            *p += 4;
            if (cp >= 0xD800 && cp <= 0xDBFF) {
                if ((*p)[0] == '\\' && (*p)[1] == 'u' && hex4(*p + 2, &lo) && lo >= 0xDC00 && lo <= 0xDFFF) {
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00); *p += 6;
                } else cp = 0xFFFD;
            } else if (cp >= 0xDC00 && cp <= 0xDFFF) cp = 0xFFFD;
            if (cp == 0) { free(b.s); return NULL; }     /* no NULs inside paths */
            put_cp(&b, cp);
            break;
        }
        default: free(b.s); return NULL;
        }
    }
    if (**p != '"') { free(b.s); return NULL; }
    (*p)++;
    return b.s;
}
static char *parse_scalar(const char **p) {
    const char *s = *p;
    while (**p && strchr("+-.0123456789eEtruefalsn", **p)) (*p)++;
    if (*p == s) return NULL;
    size_t n = (size_t)(*p - s);
    char *v = (char *)malloc(n + 1);
    if (!v) return NULL;
    memcpy(v, s, n); v[n] = 0;
    return v;
}
static void request_free(request *r) { for (int i = 0; i < r->n; i++) { free(r->key[i]); free(r->val[i]); } r->n = 0; }
static int parse_request(const char *text, request *r) {
    const char *p = text;
    memset(r, 0, sizeof *r);
    skip_ws(&p);
    if (*p != '{') return 0;
    p++; skip_ws(&p);
    if (*p == '}') return 1;
    for (;;) {
        skip_ws(&p);
        char *k = parse_string(&p);
        if (!k) { request_free(r); return 0; }
        skip_ws(&p);
        if (*p != ':') { free(k); request_free(r); return 0; }
        p++; skip_ws(&p);
        char *v = *p == '"' ? parse_string(&p) : parse_scalar(&p);
        if (!v || r->n >= MAX_KEYS) { free(k); free(v); request_free(r); return 0; }
        r->key[r->n] = k; r->val[r->n] = v; r->n++;
        skip_ws(&p);
        if (*p == ',') { p++; continue; }
        if (*p == '}') { p++; skip_ws(&p); return *p == 0; }
        request_free(r); return 0;
    }
}
static const char *req_get(const request *r, const char *key) {
    for (int i = 0; i < r->n; i++) if (!strcmp(r->key[i], key)) return r->val[i];
    return NULL;
}

/* --------------------------------------------------------------- framing */
static char *read_message(void) {
    uint32_t len;
    if (fread(&len, 4, 1, stdin) != 1) return NULL;
    if (len == 0 || len > MAX_REQUEST) return NULL;
    char *buf = (char *)malloc(len + 1);
    if (!buf) return NULL;
    if (fread(buf, 1, len, stdin) != len) { free(buf); return NULL; }
    buf[len] = 0;
    if (strlen(buf) != len) { free(buf); return NULL; }   /* embedded NUL */
    return buf;
}
static void write_message(const char *json) {
    uint32_t len = (uint32_t)strlen(json);
    fwrite(&len, 4, 1, stdout);
    fwrite(json, 1, len, stdout);
    fflush(stdout);
}
static void reply_error(const char *cmd, const char *msg) {
    sbuf b = {0};
    sb_puts(&b, "{\"ok\":false,\"cmd\":"); json_str(&b, cmd ? cmd : "", 64);
    sb_puts(&b, ",\"error\":"); json_str(&b, msg, MAX_TEXT);
    sb_puts(&b, "}");
    write_message(b.s); free(b.s);
}

/* ------------------------------------------------------------ file helpers */
#ifdef _WIN32
static wchar_t *widen(const char *s) {
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, NULL, 0);
    if (n <= 0) return NULL;
    wchar_t *w = (wchar_t *)malloc((size_t)n * sizeof(wchar_t));
    if (w) MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n);
    return w;
}
#endif

/* 1 = an ordinary file we can read, 0 = missing / folder / device */
static int is_regular_file(const char *path) {
#ifdef _WIN32
    wchar_t *w = widen(path);
    if (!w) return 0;
    DWORD a = GetFileAttributesW(w);
    free(w);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY) && !(a & FILE_ATTRIBUTE_DEVICE);
#else
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
#endif
}
static int is_absolute(const char *p) {
#ifdef _WIN32
    return (((p[0] | 32) >= 'a' && (p[0] | 32) <= 'z') && p[1] == ':' && (p[2] == '\\' || p[2] == '/'))
        || (p[0] == '\\' && p[1] == '\\');
#else
    return p[0] == '/';
#endif
}
static const char *base_name(const char *path) {
    const char *b = path + strlen(path);
    while (b > path && b[-1] != '/' && b[-1] != '\\') b--;
    return b;
}
static int hash_file(const char *path, char out[65], uint64_t *size, uint8_t *head, size_t headcap, size_t *headlen) {
    FILE *fp = (FILE *)zc_fopen_utf8(path, "rb");
    if (!fp) return 0;
    zc_sha256 sh; zc_sha256_init(&sh);
    uint8_t *buf = (uint8_t *)malloc(1 << 20);
    if (!buf) { fclose(fp); return 0; }
    size_t n; uint64_t total = 0;
    if (headlen) *headlen = 0;
    while ((n = fread(buf, 1, 1 << 20, fp)) > 0) {
        if (head && total < headcap) {
            size_t k = headcap - (size_t)total < n ? headcap - (size_t)total : n;
            memcpy(head + total, buf, k); *headlen += k;
        }
        zc_sha256_update(&sh, buf, n);
        total += n;
    }
    int ok = !ferror(fp);
    free(buf); fclose(fp);
    zc_sha256_hex(&sh, out);
    if (size) *size = total;
    return ok;
}

/* ---------------------------------------------------------------- replies */
static void put_finding(sbuf *b, const zc_finding *f) {
    sb_puts(b, "{\"severity\":"); json_str(b, zc_sev_name(f->sev), 16);
    sb_puts(b, ",\"check\":"); json_str(b, f->check, 64);
    sb_puts(b, ",\"message\":"); json_str(b, f->message, MAX_TEXT);
    sb_puts(b, ",\"entry\":"); json_str(b, f->entry, MAX_TEXT);
    sb_printf(b, ",\"good\":%s", f->good ? "true" : "false");
    sb_puts(b, ",\"evidence\":"); json_str(b, f->evidence, MAX_TEXT);
    sb_puts(b, ",\"harm\":"); json_str(b, f->harm, MAX_TEXT);
    sb_puts(b, ",\"likely_type\":"); json_str(b, f->threat, 128);
    sb_puts(b, "}");
}

/* Every file goes through the zipcheck engine (zips are opened in memory, other
 * files are judged by name, real type and content; Windows programs by their
 * digital signature, what they claim to be and what they can do). On top of
 * that the helper asks Microsoft Defender about anything the engine flags
 * (report only: Defender does not delete it, the user decides with Quarantine). */
static void cmd_scan(const char *path, int defender) {
    if (!path || !*path) { reply_error("scan", "No file path was given"); return; }
    if (!is_absolute(path)) { reply_error("scan", "The path must be absolute"); return; }
    if (!is_regular_file(path)) { reply_error("scan", "The file was not found. It may have been moved, renamed or deleted"); return; }

    zc_report *r = zc_analyze_file(path, ZC_DEFAULT_MAX_DEPTH, NULL, NULL, NULL);
    if (!r) { reply_error("scan", "Out of memory"); return; }

    /* Defender, only for flagged files: it takes a few seconds */
    const char *av_error = NULL;
    zc_av_result av; memset(&av, 0, sizeof av); av.threats = -1;
    if (defender && (r->verdict == ZC_SUSPICIOUS || r->verdict == ZC_MALICIOUS)) {
        av = zc_defender_scan(path, 1);
        if (av.ran && av.threats >= 0) zc_report_set_av(r, av.threats, av.names);
        else av_error = av.error;
    }

    const char *verdict = zc_verdict_name(r->verdict);
    int score = r->score, level = r->level;

    sbuf b = {0};
    sb_puts(&b, "{\"ok\":true,\"cmd\":\"scan\",\"host_version\":\"" HOST_VERSION "\",\"engine_version\":\"" ZC_VERSION "\"");
    sb_printf(&b, ",\"engine\":\"%s\",\"report\":{\"path\":", zc_sniff_zip_magic(path) || zc_is_zip_file(path) ? "zip" : "file");
    json_str(&b, path, 4096);
    sb_puts(&b, ",\"name\":"); json_str(&b, base_name(path), 1024);
    sb_printf(&b, ",\"size\":%llu,\"sha256\":\"%s\",\"entries\":%ld,\"verdict\":\"%s\",\"score\":%d,\"level\":%d,\"level_name\":",
              (unsigned long long)r->size, r->sha256, r->entries, verdict, score, level);
    json_str(&b, level == 5 ? zc_level_name(5) : zc_level_name(level), 64);
    sb_puts(&b, ",\"case_id\":"); json_str(&b, r->case_id, 64);
    sb_puts(&b, ",\"motw\":"); json_str(&b, r->motw, MAX_TEXT);
    sb_printf(&b, ",\"av_threats\":%d,\"av_names\":", av.ran ? r->av_threats : -1);
    json_str(&b, av.ran ? r->av_names : NULL, MAX_TEXT);
    sb_puts(&b, ",\"av_error\":"); json_str(&b, av_error, MAX_TEXT);
    sb_puts(&b, ",\"error\":"); json_str(&b, r->error, MAX_TEXT);
    sb_puts(&b, ",\"likely_type\":"); json_str(&b, r->threat, 256);
    sb_puts(&b, ",\"type_confidence\":"); json_str(&b, r->threat_confidence, 64);
    sb_puts(&b, ",\"type_basis\":"); json_str(&b, r->threat_basis, MAX_TEXT);
    sb_puts(&b, ",\"findings\":[");
    size_t shown = 0;
    for (size_t i = 0; i < r->nfindings && shown < MAX_FINDINGS; i++) {
        if (r->findings[i].sev == ZC_INFO && !r->findings[i].good) continue;   /* plain facts: the app shows those */
        if (shown) sb_puts(&b, ",");
        put_finding(&b, &r->findings[i]);
        shown++;
    }
    sb_printf(&b, "],\"findings_total\":%llu}}", (unsigned long long)r->nfindings);
    zc_report_free(r);
    zc_av_result_free(&av);
    write_message(b.s); free(b.s);
}

static char *quarantine_dir(void) {
    const char *home = getenv("USERPROFILE");
    if (!home || !*home) home = getenv("HOME");
    if (!home || !*home) return NULL;
    size_t n = strlen(home) + 20;
    char *q = (char *)malloc(n);
#ifdef _WIN32
    if (q) snprintf(q, n, "%s\\zip-quarantine", home);
#else
    if (q) snprintf(q, n, "%s/zip-quarantine", home);
#endif
    return q;
}

static int hex_eq(const char *a, const char *b) {
    if (strlen(a) != 64 || strlen(b) != 64) return 0;
    for (int i = 0; i < 64; i++) if ((a[i] | 32) != (b[i] | 32)) return 0;
    return 1;
}

static void cmd_quarantine(const char *path, const char *want) {
    if (!path || !is_absolute(path)) { reply_error("quarantine", "The path must be absolute"); return; }
    if (!want) { reply_error("quarantine", "The scan's SHA-256 is required"); return; }
    if (!is_regular_file(path)) { reply_error("quarantine", "The file is no longer there (it was moved, renamed or deleted)"); return; }
    char sha[65];
    if (!hash_file(path, sha, NULL, NULL, 0, NULL)) { reply_error("quarantine", "The file could not be read"); return; }
    if (!hex_eq(sha, want)) { reply_error("quarantine", "The file changed since it was checked. Check it again first"); return; }
    char *q = quarantine_dir();
    if (!q) { reply_error("quarantine", "Could not find your user folder"); return; }
    char *dest = zc_quarantine(path, q);
    free(q);
    if (!dest) { reply_error("quarantine", "Could not move the file. It may be open in another program"); return; }
    sbuf b = {0};
    sb_puts(&b, "{\"ok\":true,\"cmd\":\"quarantine\",\"dest\":"); json_str(&b, dest, 4096); sb_puts(&b, "}");
    write_message(b.s); free(b.s); free(dest);
}

#ifdef _WIN32
static wchar_t *app_path(void) {          /* zipcheck.exe next to this host, or NULL */
    wchar_t self[MAX_PATH * 4];
    DWORD n = GetModuleFileNameW(NULL, self, (DWORD)(sizeof self / sizeof *self));
    if (n == 0 || n >= sizeof self / sizeof *self) return NULL;
    wchar_t *slash = wcsrchr(self, L'\\');
    if (!slash) return NULL;
    slash[1] = 0;
    size_t len = wcslen(self) + 16;
    wchar_t *app = (wchar_t *)malloc(len * sizeof(wchar_t));
    if (!app) return NULL;
    swprintf(app, len, L"%lszipcheck.exe", self);
    DWORD a = GetFileAttributesW(app);
    if (a == INVALID_FILE_ATTRIBUTES || (a & FILE_ATTRIBUTE_DIRECTORY)) { free(app); return NULL; }
    return app;
}
#endif

static int app_available(void) {
#ifdef _WIN32
    wchar_t *a = app_path();
    if (!a) return 0;
    free(a); return 1;
#else
    return 0;
#endif
}

static void cmd_open_app(const char *path) {
#ifdef _WIN32
    if (!path || !is_absolute(path)) { reply_error("open_app", "The path must be absolute"); return; }
    if (!is_regular_file(path)) { reply_error("open_app", "The file is no longer there (it was moved, renamed or deleted)"); return; }
    if (strchr(path, '"')) { reply_error("open_app", "Bad file name"); return; }
    wchar_t *app = app_path();
    if (!app) { reply_error("open_app", "zipcheck.exe was not found next to the native host. Run install.bat again"); return; }
    wchar_t *wp = widen(path);
    if (!wp) { free(app); reply_error("open_app", "Bad file name"); return; }
    size_t len = wcslen(app) + wcslen(wp) + 8;
    wchar_t *cmdline = (wchar_t *)malloc(len * sizeof(wchar_t));
    swprintf(cmdline, len, L"\"%ls\" \"%ls\"", app, wp);
    STARTUPINFOW si; PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    /* The app only reads the zip; it does not open or extract it. Break away from Chrome's job
     * object so the app stays open after this host exits. */
    BOOL ok = CreateProcessW(app, cmdline, NULL, NULL, FALSE, CREATE_BREAKAWAY_FROM_JOB | DETACHED_PROCESS, NULL, NULL, &si, &pi);
    if (!ok) ok = CreateProcessW(app, cmdline, NULL, NULL, FALSE, DETACHED_PROCESS, NULL, NULL, &si, &pi);
    free(cmdline); free(wp); free(app);
    if (!ok) { reply_error("open_app", "Could not start zipcheck.exe"); return; }
    AllowSetForegroundWindow(pi.dwProcessId);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    write_message("{\"ok\":true,\"cmd\":\"open_app\"}");
#else
    (void)path;
    reply_error("open_app", "The zipcheck app is only available on Windows");
#endif
}

static void cmd_ping(void) {
    sbuf b = {0};
    char *q = quarantine_dir();
    sb_printf(&b, "{\"ok\":true,\"cmd\":\"ping\",\"host_version\":\"%s\",\"engine_version\":\"%s\",\"app_available\":%s,\"quarantine_dir\":",
              HOST_VERSION, ZC_VERSION, app_available() ? "true" : "false");
    json_str(&b, q, 4096);
    sb_puts(&b, "}");
    write_message(b.s); free(b.s); free(q);
}

static void handle(const char *text) {
    request r;
    if (!parse_request(text, &r)) { reply_error(NULL, "Bad request"); return; }
    const char *cmd = req_get(&r, "cmd");
    if (!cmd) reply_error(NULL, "Missing cmd");
    else if (!strcmp(cmd, "ping")) cmd_ping();
    else if (!strcmp(cmd, "scan")) { const char *d = req_get(&r, "defender"); cmd_scan(req_get(&r, "path"), !d || strcmp(d, "false") != 0); }
    else if (!strcmp(cmd, "quarantine")) cmd_quarantine(req_get(&r, "path"), req_get(&r, "sha256"));
    else if (!strcmp(cmd, "open_app")) cmd_open_app(req_get(&r, "path"));
    else reply_error(cmd, "Unknown command");
    request_free(&r);
}

int main(int argc, char **argv) {
#ifdef _WIN32
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);
#endif
    if (argc > 1 && (!strcmp(argv[1], "--version") || !strcmp(argv[1], "-v"))) {
        fprintf(stderr, "zipcheck native host %s (engine %s)\n", HOST_VERSION, ZC_VERSION);
        return 0;
    }
    /* Chrome may send several messages on one connection; answer each until stdin closes. */
    char *msg;
    while ((msg = read_message()) != NULL) { handle(msg); free(msg); }
    return 0;
}
