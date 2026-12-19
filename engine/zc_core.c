/* zc_core.c - the checking engine.
 *
 * We walk the zip's central directory ourselves (no zlib, no minizip),
 * inflate each entry into a small buffer and throw the data away as soon as
 * we've looked at it. Nothing is ever written to disk or run.
 *
 * How a verdict is reached, in plain words:
 *   - Every problem found is a "finding" with a severity:
 *       critical 100, high 40, medium 15, low 5, info 0 (info = a fact or a good sign).
 *   - Each kind of problem counts once, at its worst severity, and the
 *     points are added up.
 *   - Malicious:  any critical finding, or 80 points or more.
 *     Suspicious: 15 points or more AND at least one medium finding.
 *     Clean:      everything else (low notes alone never make a file suspicious).
 *   - Having a program or script inside is a fact, not a verdict. What
 *     matters is what it is: a disguise (fake extension, decoy document,
 *     fake company name) counts a lot; a trusted digital signature counts
 *     in its favour; and only a combination of warning signs (hidden code +
 *     risky abilities, download + run) makes it malicious on its own.
 */
#ifndef _WIN32
#define _FILE_OFFSET_BITS 64
#define _POSIX_C_SOURCE 200809L
#endif
#include "zc_core.h"
#include "zc_inflate.h"
#include "zc_sha256.h"
#include "zc_pe.h"
#include "zc_explain.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#include <io.h>
#define fseek64 _fseeki64
static wchar_t *widen(const char *s);
#else
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>
#define fseek64 fseeko
#endif

/* small utilities */
static void *xmalloc(size_t n) { void *p = malloc(n ? n : 1); if (!p) { fputs("zipcheck: out of memory\n", stderr); abort(); } return p; }
static void *xrealloc(void *p, size_t n) { p = realloc(p, n ? n : 1); if (!p) { fputs("zipcheck: out of memory\n", stderr); abort(); } return p; }
static char *xstrdup(const char *s) { size_t n = strlen(s) + 1; char *d = (char *)xmalloc(n); memcpy(d, s, n); return d; }
static char *strndup_x(const char *s, size_t n) { char *d = (char *)xmalloc(n + 1); memcpy(d, s, n); d[n] = 0; return d; }

static char *strfmt(const char *fmt, ...) {
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    char *s = (char *)xmalloc((size_t)(n < 0 ? 0 : n) + 1);
    vsnprintf(s, (size_t)n + 1, fmt, ap2);
    va_end(ap2);
    return s;
}

typedef struct { char *s; size_t len, cap; } sbuf;
static void sb_putn(sbuf *b, const char *s, size_t n) {
    if (b->len + n + 1 > b->cap) { b->cap = (b->len + n + 1) * 2 + 64; b->s = (char *)xrealloc(b->s, b->cap); }
    memcpy(b->s + b->len, s, n); b->len += n; b->s[b->len] = 0;
}
static void sb_puts(sbuf *b, const char *s) { sb_putn(b, s, strlen(s)); }
static void sb_putc(sbuf *b, char c) { sb_putn(b, &c, 1); }
static void sb_printf(sbuf *b, const char *fmt, ...) {
    char tmp[512];
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    if (n >= 0 && (size_t)n < sizeof tmp) { sb_putn(b, tmp, (size_t)n); return; }
    va_start(ap, fmt);
    char *big = (char *)xmalloc((size_t)n + 1);
    vsnprintf(big, (size_t)n + 1, fmt, ap);
    va_end(ap);
    sb_putn(b, big, (size_t)n); free(big);
}
static char *sb_take(sbuf *b) { if (!b->s) return xstrdup(""); return b->s; }

static int lc(int c) { return (c >= 'A' && c <= 'Z') ? c + 32 : c; }
static int is_ws(int c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'; }
static int is_word(int c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'; }
static int is_digit(int c) { return c >= '0' && c <= '9'; }
static int is_alpha(int c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }

static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd64(const uint8_t *p) { return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32; }

void zc_human(uint64_t n, char *buf, size_t size) {
    static const char *units[] = {"B", "KiB", "MiB", "GiB", "TiB"};
    double v = (double)n;
    for (int i = 0; i < 5; i++) {
        if (v < 1024) {
            if (i == 0) snprintf(buf, size, "%.0f B", v);
            else snprintf(buf, size, "%.1f %s", v, units[i]);
            return;
        }
        v /= 1024;
    }
    snprintf(buf, size, "%.1f PiB", v);
}
static const char *hsize(uint64_t n, char buf[32]) { zc_human(n, buf, 32); return buf; }

/* "1234567.4" -> "1,234,567" (Python's {:,.0f}) */
static void commas(double v, char *out, size_t size) {
    char tmp[64];
    snprintf(tmp, sizeof tmp, "%.0f", v);
    size_t n = strlen(tmp), o = 0, start = tmp[0] == '-' ? 1 : 0;
    if (start && o < size - 1) out[o++] = '-';
    for (size_t i = start; i < n && o < size - 1; i++) {
        out[o++] = tmp[i];
        size_t left = n - i - 1;
        if (left && left % 3 == 0 && o < size - 1) out[o++] = ',';
    }
    out[o] = 0;
}

/* text: UTF-8, CP437, display names */
static const uint16_t CP437_HIGH[128] = {
    0x00C7,0x00FC,0x00E9,0x00E2,0x00E4,0x00E0,0x00E5,0x00E7,0x00EA,0x00EB,0x00E8,0x00EF,0x00EE,0x00EC,0x00C4,0x00C5,
    0x00C9,0x00E6,0x00C6,0x00F4,0x00F6,0x00F2,0x00FB,0x00F9,0x00FF,0x00D6,0x00DC,0x00A2,0x00A3,0x00A5,0x20A7,0x0192,
    0x00E1,0x00ED,0x00F3,0x00FA,0x00F1,0x00D1,0x00AA,0x00BA,0x00BF,0x2310,0x00AC,0x00BD,0x00BC,0x00A1,0x00AB,0x00BB,
    0x2591,0x2592,0x2593,0x2502,0x2524,0x2561,0x2562,0x2556,0x2555,0x2563,0x2551,0x2557,0x255D,0x255C,0x255B,0x2510,
    0x2514,0x2534,0x252C,0x251C,0x2500,0x253C,0x255E,0x255F,0x255A,0x2554,0x2569,0x2566,0x2560,0x2550,0x256C,0x2567,
    0x2568,0x2564,0x2565,0x2559,0x2558,0x2552,0x2553,0x256B,0x256A,0x2518,0x250C,0x2588,0x2584,0x258C,0x2590,0x2580,
    0x03B1,0x00DF,0x0393,0x03C0,0x03A3,0x03C3,0x00B5,0x03C4,0x03A6,0x0398,0x03A9,0x03B4,0x221E,0x03C6,0x03B5,0x2229,
    0x2261,0x00B1,0x2265,0x2264,0x2320,0x2321,0x00F7,0x2248,0x00B0,0x2219,0x00B7,0x221A,0x207F,0x00B2,0x25A0,0x00A0};

static void put_utf8(sbuf *b, uint32_t cp) {
    char t[4];
    if (cp < 0x80) { t[0] = (char)cp; sb_putn(b, t, 1); }
    else if (cp < 0x800) { t[0] = (char)(0xC0 | cp >> 6); t[1] = (char)(0x80 | (cp & 63)); sb_putn(b, t, 2); }
    else if (cp < 0x10000) { t[0] = (char)(0xE0 | cp >> 12); t[1] = (char)(0x80 | ((cp >> 6) & 63)); t[2] = (char)(0x80 | (cp & 63)); sb_putn(b, t, 3); }
    else { t[0] = (char)(0xF0 | cp >> 18); t[1] = (char)(0x80 | ((cp >> 12) & 63)); t[2] = (char)(0x80 | ((cp >> 6) & 63)); t[3] = (char)(0x80 | (cp & 63)); sb_putn(b, t, 4); }
}

/* Decode one UTF-8 sequence; returns length consumed (>=1), *cp = U+FFFD on error. */
static size_t utf8_next(const uint8_t *s, size_t n, uint32_t *cp) {
    uint8_t c = s[0];
    if (c < 0x80) { *cp = c; return 1; }
    size_t need; uint32_t v, min;
    if ((c & 0xE0) == 0xC0) { need = 1; v = c & 0x1F; min = 0x80; }
    else if ((c & 0xF0) == 0xE0) { need = 2; v = c & 0x0F; min = 0x800; }
    else if ((c & 0xF8) == 0xF0) { need = 3; v = c & 0x07; min = 0x10000; }
    else { *cp = 0xFFFD; return 1; }
    if (need >= n) { *cp = 0xFFFD; return 1; }
    for (size_t i = 1; i <= need; i++) {
        if ((s[i] & 0xC0) != 0x80) { *cp = 0xFFFD; return 1; }
        v = v << 6 | (s[i] & 0x3F);
    }
    if (v < min || v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF)) { *cp = 0xFFFD; return 1; }
    *cp = v;
    return need + 1;
}

static int utf8_valid(const uint8_t *s, size_t n) {
    for (size_t i = 0; i < n;) {
        uint32_t cp;
        size_t k = utf8_next(s + i, n - i, &cp);
        if (cp == 0xFFFD && !(k == 3 && s[i] == 0xEF && s[i+1] == 0xBF && s[i+2] == 0xBD)) return 0;
        i += k;
    }
    return 1;
}

static char *decode_utf8(const uint8_t *s, size_t n) {
    sbuf b = {0};
    for (size_t i = 0; i < n;) { uint32_t cp; i += utf8_next(s + i, n - i, &cp); put_utf8(&b, cp); }
    return sb_take(&b);
}
static char *decode_cp437(const uint8_t *s, size_t n) {
    sbuf b = {0};
    for (size_t i = 0; i < n; i++) put_utf8(&b, s[i] < 0x80 ? s[i] : CP437_HIGH[s[i] - 0x80]);
    return sb_take(&b);
}
/* Zip names: UTF-8 if flagged (bit 11) or if the bytes are valid UTF-8
 * (many tools write UTF-8 without the flag), else the legacy CP437. */
static char *decode_name(const uint8_t *s, size_t n, uint16_t flags) {
    if ((flags & 0x800) || utf8_valid(s, n)) return decode_utf8(s, n);
    return decode_cp437(s, n);
}

static const uint32_t BIDI[] = {0x202a,0x202b,0x202c,0x202d,0x202e,0x2066,0x2067,0x2068,0x2069,0x200e,0x200f};
static int is_bidi(uint32_t cp) { for (size_t i = 0; i < sizeof BIDI / sizeof *BIDI; i++) if (BIDI[i] == cp) return 1; return 0; }

/* Unicode category C* (control, format, private use), approximated. */
static int is_other_cat(uint32_t cp) {
    if (cp < 0x20 || (cp >= 0x7F && cp <= 0x9F)) return 1;
    if (cp == 0xAD || (cp >= 0x600 && cp <= 0x605) || cp == 0x61C || cp == 0x6DD || cp == 0x70F || cp == 0x180E) return 1;
    if ((cp >= 0x200B && cp <= 0x200F) || (cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2060 && cp <= 0x2064) ||
        (cp >= 0x2066 && cp <= 0x206F) || cp == 0xFEFF || (cp >= 0xFFF9 && cp <= 0xFFFB)) return 1;
    if ((cp >= 0xE000 && cp <= 0xF8FF) || cp >= 0xF0000 || cp == 0xE0001 || (cp >= 0xE0020 && cp <= 0xE007F)) return 1;
    if (cp == 0xFFFE || cp == 0xFFFF) return 1;
    return 0;
}

/* Python's display_name: unicode_escape the whole name when it holds any
 * control/format character, so the disguise is visible. */
static char *display_name(const char *name) {
    const uint8_t *s = (const uint8_t *)name;
    size_t n = strlen(name);
    int needs = 0;
    for (size_t i = 0; i < n;) { uint32_t cp; i += utf8_next(s + i, n - i, &cp); if (is_other_cat(cp)) { needs = 1; break; } }
    if (!needs) return xstrdup(name);
    sbuf b = {0};
    for (size_t i = 0; i < n;) {
        uint32_t cp; i += utf8_next(s + i, n - i, &cp);
        if (cp == '\\') sb_puts(&b, "\\\\");
        else if (cp == '\t') sb_puts(&b, "\\t");
        else if (cp == '\n') sb_puts(&b, "\\n");
        else if (cp == '\r') sb_puts(&b, "\\r");
        else if (cp >= 0x20 && cp < 0x7F) sb_putc(&b, (char)cp);
        else if (cp < 0x100) sb_printf(&b, "\\x%02x", cp);
        else if (cp < 0x10000) sb_printf(&b, "\\u%04x", cp);
        else sb_printf(&b, "\\U%08x", cp);
    }
    return sb_take(&b);
}

static size_t utf8_len(const char *s) {
    size_t n = strlen(s), c = 0;
    for (size_t i = 0; i < n;) { uint32_t cp; i += utf8_next((const uint8_t *)s + i, n - i, &cp); c++; }
    return c;
}

/* file type knowledge */
static const char *EXECUTABLE_EXT[] = {"exe","scr","com","pif","cpl","dll","sys","drv","ocx","msi","msp",
    "msc","appx","appxbundle","msix","msixbundle","gadget","application","elf","bin","run","app","dmg","pkg",
    "deb","rpm","apk","xap","ipa","jar","class",NULL};
static const char *SCRIPT_EXT[] = {"bat","cmd","ps1","psm1","psd1","ps1xml","vbs","vbe","js","jse","wsf","wsh",
    "wsc","hta","sct","applescript","scpt","command","tool","ahk","au3","reg","inf","xll","xlam","ppam","action",
    "workflow","pyw",NULL};
static const char *SOURCE_EXT[] = {"sh","bash","zsh","csh","ksh","py","pl","rb","php","lua","mjs","cjs",NULL};
static const char *NATIVE_CODE_EXT[] = {"exe","dll","pyd","so","dylib","jnilib","node","sys","drv","ocx","cpl","scr","mui","winmd",
    "efi","bin","o","a","lib","ko","elf","com","xll","msi","bundle",NULL};
static const char *SHORTCUT_EXT[] = {"lnk","url","scf","website","desktop","settingcontent-ms","library-ms",
    "searchconnector-ms","chm","iqy","slk","theme",NULL};
static const char *DISK_IMAGE_EXT[] = {"iso","img","vhd","vhdx","udf",NULL};
static const char *MACRO_OFFICE_EXT[] = {"docm","dotm","xlsm","xltm","xlsb","pptm","potm","ppsm","sldm","accde",
    "mde","mdb","accdb",NULL};
static const char *ARCHIVE_EXT[] = {"zip","jar","apk","docx","xlsx","pptx","docm","xlsm","pptm","odt","ods","odp",
    "epub","7z","rar","gz","tgz","bz2","xz","tar","cab","arj","lzh","ace","z","zipx",NULL};
static const char *DECOY_EXT[] = {"pdf","doc","docx","xls","xlsx","ppt","pptx","txt","rtf","jpg","jpeg","png","gif",
    "bmp","mp3","mp4","avi","mov","csv","html","htm","odt","zip","rar","invoice","scan",NULL};
static const char *OOXML_EXT[] = {"docx","xlsx","pptx","docm","xlsm","pptm","dotm","xltm","potm","ppsm","xlsb",
    "odt","ods","odp","epub","jar","apk",NULL};

static int in_set(const char *s, const char **set) {
    if (!s) return 0;
    for (; *set; set++) if (strcmp(s, *set) == 0) return 1;
    return 0;
}
static int dangerous(const char *e) { return in_set(e, EXECUTABLE_EXT) || in_set(e, SCRIPT_EXT) || in_set(e, SHORTCUT_EXT); }

typedef struct { const char *magic; size_t len; const char *kind; } magic_t;
static const magic_t MAGIC[] = {
    {"MZ", 2, "pe"}, {"\x7f" "ELF", 4, "elf"},
    {"\xcf\xfa\xed\xfe", 4, "macho"}, {"\xce\xfa\xed\xfe", 4, "macho"},
    {"\xfe\xed\xfa\xcf", 4, "macho"}, {"\xfe\xed\xfa\xce", 4, "macho"},
    {"\xca\xfe\xba\xbe", 4, "macho-fat/java-class"},
    {"L\x00\x00\x00\x01\x14\x02\x00", 8, "lnk"},
    {"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 8, "ole"},
    {"PK\x03\x04", 4, "zip"}, {"PK\x05\x06", 4, "zip"},
    {"Rar!\x1a\x07", 6, "rar"}, {"7z\xbc\xaf\x27\x1c", 6, "7z"},
    {"\x1f\x8b", 2, "gzip"}, {"BZh", 3, "bzip2"}, {"\xfd" "7zXZ\x00", 6, "xz"},
    {"MSCF", 4, "cab"}, {"%PDF", 4, "pdf"}, {"{\\rtf", 5, "rtf"},
    {"#!", 2, "shebang-script"},
};
static const char *sniff(const uint8_t *head, size_t n) {
    for (size_t i = 0; i < sizeof MAGIC / sizeof *MAGIC; i++)
        if (n >= MAGIC[i].len && memcmp(head, MAGIC[i].magic, MAGIC[i].len) == 0) return MAGIC[i].kind;
    return NULL;
}
static int exec_magic(const char *k) {
    return k && (!strcmp(k, "pe") || !strcmp(k, "elf") || !strcmp(k, "macho") || !strcmp(k, "macho-fat/java-class") || !strcmp(k, "lnk"));
}
static int archive_magic(const char *k) {
    static const char *A[] = {"zip","rar","7z","gzip","bzip2","xz","cab",NULL};
    return in_set(k, A);
}

const char *zc_kind_label(const char *kind) {
    static const char *map[][2] = {
        {"pe", "Windows program (EXE/DLL)"}, {"elf", "Linux program"}, {"macho", "macOS program"},
        {"macho-fat/java-class", "macOS program or Java class"}, {"lnk", "Windows shortcut (LNK)"},
        {"ole", "Legacy Office / OLE document"}, {"zip", "Zip archive"}, {"rar", "RAR archive"},
        {"7z", "7-Zip archive"}, {"gzip", "gzip archive"}, {"bzip2", "bzip2 archive"}, {"xz", "xz archive"},
        {"cab", "Windows cabinet"}, {"pdf", "PDF document"}, {"rtf", "RTF document"},
        {"shebang-script", "Script (starts with #!)"}};
    if (!kind) return "data / text";
    for (size_t i = 0; i < sizeof map / sizeof *map; i++) if (!strcmp(map[i][0], kind)) return map[i][1];
    return kind;
}

/* Extensions of the last path component, lowercased and trimmed (Python exts()). */
typedef struct { char **v; size_t n; } extlist;
static void exts_free(extlist *e) { for (size_t i = 0; i < e->n; i++) free(e->v[i]); free(e->v); e->v = NULL; e->n = 0; }
static extlist exts(const char *name) {
    extlist e = {0};
    size_t n = strlen(name);
    while (n && name[n - 1] == '/') n--;
    size_t start = n;
    while (start && name[start - 1] != '/') start--;
    const char *base = name + start;
    size_t blen = n - start;
    const char *dot = memchr(base, '.', blen);
    if (!dot) return e;
    const char *p = dot + 1, *end = base + blen;
    for (;;) {
        const char *q = p;
        while (q < end && *q != '.') q++;
        const char *a = p, *b = q;
        while (a < b && is_ws((unsigned char)*a)) a++;
        while (b > a && is_ws((unsigned char)b[-1])) b--;
        char *part = strndup_x(a, (size_t)(b - a));
        for (char *c = part; *c; c++) *c = (char)lc((unsigned char)*c);
        e.v = (char **)xrealloc(e.v, (e.n + 1) * sizeof(char *));
        e.v[e.n++] = part;
        if (q >= end) break;
        p = q + 1;
    }
    return e;
}
static const char *ext_at(const extlist *e, size_t from_end) { return e->n > from_end ? e->v[e->n - 1 - from_end] : NULL; }

/* byte pattern matching (replaces the Python regexes, no regex library) */
static int ci_at(const uint8_t *s, size_t n, size_t i, const char *needle) {
    size_t k = 0;
    for (; needle[k]; k++) {
        if (i + k >= n || lc(s[i + k]) != lc((unsigned char)needle[k])) return 0;
    }
    return 1;
}
static long ci_find(const uint8_t *s, size_t n, size_t from, const char *needle) {
    int f = lc((unsigned char)needle[0]);
    for (size_t i = from; i < n; i++) if (lc(s[i]) == f && ci_at(s, n, i, needle)) return (long)i;
    return -1;
}
static const uint8_t *mem_find(const uint8_t *s, size_t n, const char *needle, size_t k) {
    if (k == 0 || k > n) return NULL;
    for (size_t i = 0; i + k <= n; i++) if (s[i] == (uint8_t)needle[0] && memcmp(s + i, needle, k) == 0) return s + i;
    return NULL;
}
static int ci_has(const uint8_t *s, size_t n, const char *needle) { return ci_find(s, n, 0, needle) >= 0; }
static int bound_after(const uint8_t *s, size_t n, size_t i) { return i >= n || !is_word(s[i]); }
static int bound_before(const uint8_t *s, size_t i) { return i == 0 || !is_word(s[i - 1]); }

/* Case-sensitive "/Token\b" */
static int has_token_cs(const uint8_t *s, size_t n, const char *tok) {
    size_t k = strlen(tok);
    for (size_t i = 0; i + k <= n; i++)
        if (s[i] == (uint8_t)tok[0] && memcmp(s + i, tok, k) == 0 && bound_after(s, n, i + k)) return 1;
    return 0;
}

typedef int (*tail_fn)(const uint8_t *s, size_t n, size_t t);

/* token(\.exe)?\s+[^\n]{0,gap}TAIL, case-insensitive. */
static int match_cmd(const uint8_t *s, size_t n, const char *token, int gap, tail_fn tail) {
    size_t tl = strlen(token);
    for (long i = ci_find(s, n, 0, token); i >= 0; i = ci_find(s, n, (size_t)i + 1, token)) {
        size_t js[2]; int nj = 0;
        js[nj++] = (size_t)i + tl;
        if (ci_at(s, n, (size_t)i + tl, ".exe")) js[nj++] = (size_t)i + tl + 4;
        for (int v = 0; v < nj; v++) {
            size_t j = js[v];
            if (j >= n || !is_ws(s[j])) continue;
            size_t w = j;
            while (w < n && is_ws(s[w])) w++;
            size_t limit = w + (size_t)gap;
            for (size_t t = j + 1; t <= limit && t <= n; t++) {
                if (t > w && s[t - 1] == '\n') break;
                if (tail(s, n, t)) return 1;
            }
        }
    }
    return 0;
}

static int b64_after_ws(const uint8_t *s, size_t n, size_t k) {
    if (k >= n || !is_ws(s[k])) return 0;
    while (k < n && is_ws(s[k])) k++;
    size_t c = 0;
    while (k < n && (is_alpha(s[k]) || is_digit(s[k]) || s[k] == '+' || s[k] == '/' || s[k] == '=')) { c++; k++; if (c >= 20) return 1; }
    return 0;
}
static int tail_ps_enc(const uint8_t *s, size_t n, size_t t) {
    if (!ci_at(s, n, t, "-e")) return 0;
    if (ci_at(s, n, t, "-encodedcommand") && b64_after_ws(s, n, t + 15)) return 1;
    if (ci_at(s, n, t, "-enc") && b64_after_ws(s, n, t + 4)) return 1;
    return b64_after_ws(s, n, t + 2);
}
static int tail_certutil(const uint8_t *s, size_t n, size_t t) { return ci_at(s, n, t, "-decode") || ci_at(s, n, t, "-urlcache"); }
static int tail_regsvr(const uint8_t *s, size_t n, size_t t) {
    if (!ci_at(s, n, t, "/i:")) return 0;
    t += 3;
    while (t < n && is_ws(s[t])) t++;
    if (!ci_at(s, n, t, "http")) return 0;
    t += 4;
    if (t < n && lc(s[t]) == 's') { if (t + 1 < n && s[t + 1] == ':') return 1; }
    return t < n && s[t] == ':';
}
static int tail_rundll(const uint8_t *s, size_t n, size_t t) { return ci_at(s, n, t, "javascript:") || ci_at(s, n, t, "http"); }

static int pat_curl_sh(const uint8_t *s, size_t n) {
    static const char *tok[] = {"curl", "wget"};
    for (int k = 0; k < 2; k++) {
        for (long i = ci_find(s, n, 0, tok[k]); i >= 0; i = ci_find(s, n, (size_t)i + 1, tok[k])) {
            size_t j = (size_t)i + 4;
            if (j >= n || !is_ws(s[j])) continue;
            size_t w = j; while (w < n && is_ws(s[w])) w++;
            size_t p = w; while (p < n && s[p] != '\n' && s[p] != '|') p++;
            if (p >= n || s[p] != '|') continue;
            if (p == w) { if (!(w >= j + 2 && s[w - 1] != '\n')) continue; }
            else if (p - w > 200) continue;
            size_t q = p + 1; while (q < n && is_ws(s[q])) q++;
            size_t opts[3] = {q, q, q}; int no = 1;
            if (ci_at(s, n, q, "ba")) opts[no++] = q + 2;
            if (ci_at(s, n, q, "z")) opts[no++] = q + 1;
            for (int o = 0; o < no; o++)
                if (ci_at(s, n, opts[o], "sh") && bound_after(s, n, opts[o] + 2)) return 1;
        }
    }
    return 0;
}
static int pat_iex(const uint8_t *s, size_t n) {
    static const char *tok[] = {"iex", "invoke-expression"};
    for (int k = 0; k < 2; k++) {
        size_t tl = strlen(tok[k]);
        for (long i = ci_find(s, n, 0, tok[k]); i >= 0; i = ci_find(s, n, (size_t)i + 1, tok[k]))
            if (bound_before(s, (size_t)i) && bound_after(s, n, (size_t)i + tl)) return 1;
    }
    return 0;
}
static int pat_mshta(const uint8_t *s, size_t n) {
    for (long i = ci_find(s, n, 0, "mshta"); i >= 0; i = ci_find(s, n, (size_t)i + 1, "mshta"))
        if (bound_before(s, (size_t)i) && bound_after(s, n, (size_t)i + 5)) return 1;
    return 0;
}
static int pat_wsh(const uint8_t *s, size_t n) {
    if (ci_has(s, n, "wscript.shell") || ci_has(s, n, "shell.application")) return 1;
    for (long i = ci_find(s, n, 0, "createobject("); i >= 0; i = ci_find(s, n, (size_t)i + 1, "createobject(")) {
        size_t k = (size_t)i + 13;
        while (k < n && is_ws(s[k])) k++;
        if (k < n && (s[k] == '"' || s[k] == '\'') && ci_at(s, n, k + 1, "wscript")) return 1;
    }
    return 0;
}
static int pat_bitsadmin(const uint8_t *s, size_t n) {
    for (long i = ci_find(s, n, 0, "bitsadmin"); i >= 0; i = ci_find(s, n, (size_t)i + 1, "bitsadmin")) {
        size_t j = (size_t)i + 9;
        if (j >= n || !is_ws(s[j])) continue;
        while (j < n && is_ws(s[j])) j++;
        if (ci_at(s, n, j, "/transfer")) return 1;
    }
    return 0;
}
static int pat_devtcp(const uint8_t *s, size_t n) {
    for (long i = ci_find(s, n, 0, "/dev/tcp/"); i >= 0; i = ci_find(s, n, (size_t)i + 1, "/dev/tcp/"))
        if ((size_t)i + 9 < n && is_digit(s[i + 9])) return 1;
    return 0;
}
static int pat_netcat(const uint8_t *s, size_t n) {
    for (long i = ci_find(s, n, 0, "nc"); i >= 0; i = ci_find(s, n, (size_t)i + 1, "nc")) {
        if (!bound_before(s, (size_t)i)) continue;
        size_t js[2] = {(size_t)i + 2, (size_t)i + 4}; int nj = ci_at(s, n, (size_t)i + 2, "at") ? 2 : 1;
        for (int v = 0; v < nj; v++) {
            size_t j = js[v];
            if (j >= n || !is_ws(s[j])) continue;
            while (j < n && is_ws(s[j])) j++;
            if ((ci_at(s, n, j, "-e") || ci_at(s, n, j, "-c")) && j + 2 < n && is_ws(s[j + 2])) return 1;
        }
    }
    return 0;
}
static int pat_eval(const uint8_t *s, size_t n) {
    for (long i = ci_find(s, n, 0, "eval"); i >= 0; i = ci_find(s, n, (size_t)i + 1, "eval")) {
        size_t k = (size_t)i + 4;
        while (k < n && is_ws(s[k])) k++;
        if (k >= n || s[k] != '(') continue;
        k++;
        while (k < n && is_ws(s[k])) k++;
        if (ci_at(s, n, k, "atob") || ci_at(s, n, k, "unescape") || ci_at(s, n, k, "string.fromcharcode")) return 1;
    }
    return 0;
}
/* Windows Script Host downloading a file and saving it to disk */
static int pat_wsh_download(const uint8_t *s, size_t n) {
    int http = ci_has(s, n, "xmlhttp") || ci_has(s, n, "winhttp.winhttprequest") || ci_has(s, n, "serverxmlhttp");
    return http && (ci_has(s, n, "adodb.stream") || ci_has(s, n, "savetofile"));
}
/* other ways to destroy backups before encrypting: how many different ones? */
static int backup_wipes(const uint8_t *s, size_t n) {
    static const char *cmds[] = {"wmic shadowcopy delete", "bcdedit /set {default} recoveryenabled no", "wbadmin delete catalog",
        "wbadmin delete systemstatebackup", "bcdedit /set {default} bootstatuspolicy ignoreallfailures", "delete shadows", NULL};
    int k = 0;
    for (const char **c = cmds; *c; c++) k += ci_has(s, n, *c);
    return k;
}
/* an interactive shell wired to a network connection: never innocent */
static int interactive_revshell(const uint8_t *s, size_t n) {
    for (long i = ci_find(s, n, 0, "/dev/tcp/"); i >= 0; i = ci_find(s, n, (size_t)i + 1, "/dev/tcp/")) {
        size_t a = (size_t)i, e = (size_t)i;
        while (a > 0 && s[a - 1] != '\n') a--;
        while (e < n && s[e] != '\n') e++;
        if (ci_find(s + a, e - a, 0, " -i") >= 0 || ci_find(s + a, e - a, 0, "0>&1") >= 0) return 1;
    }
    return 0;
}
/* Node.js that fetches something and hands it to a shell or to eval */
static int pat_node_dlexec(const uint8_t *s, size_t n) {
    int fetch = ci_has(s, n, "http.get(") || ci_has(s, n, "https.get(") || ci_has(s, n, "axios") || ci_has(s, n, "fetch(") ||
                ci_has(s, n, "request(");
    int run = ci_has(s, n, "child_process") || ci_has(s, n, "new function(") || ci_has(s, n, "eval(");
    return fetch && run && (ci_has(s, n, "exec(") || ci_has(s, n, "execsync(") || ci_has(s, n, "spawn(") ||
                            ci_has(s, n, "eval(") || ci_has(s, n, "new function("));
}
/* Python that fetches something from the internet and runs it */
static int pat_py_dlexec(const uint8_t *s, size_t n) {
    int fetch = ci_has(s, n, "urlopen(") || ci_has(s, n, "urlretrieve(") || ci_has(s, n, "requests.get(");
    int run = ci_has(s, n, "exec(") || ci_has(s, n, "os.system(") || ci_has(s, n, "subprocess.") || ci_has(s, n, "os.startfile(");
    return fetch && run;
}
/* Python reverse shell: a network socket wired to a command shell */
static int pat_py_revshell(const uint8_t *s, size_t n) {
    return ci_has(s, n, "socket") && ci_has(s, n, "dup2(") &&
           (ci_has(s, n, "/bin/sh") || ci_has(s, n, "/bin/bash") || ci_has(s, n, "cmd.exe") || ci_has(s, n, "pty.spawn"));
}
static int pat_vss(const uint8_t *s, size_t n) {
    for (long i = ci_find(s, n, 0, "vssadmin"); i >= 0; i = ci_find(s, n, (size_t)i + 1, "vssadmin")) {
        size_t js[2] = {(size_t)i + 8, (size_t)i + 12}; int nj = ci_at(s, n, (size_t)i + 8, ".exe") ? 2 : 1;
        for (int v = 0; v < nj; v++) {
            size_t j = js[v];
            if (j >= n || !is_ws(s[j])) continue;
            while (j < n && is_ws(s[j])) j++;
            if (!ci_at(s, n, j, "delete")) continue;
            j += 6;
            if (j >= n || !is_ws(s[j])) continue;
            while (j < n && is_ws(s[j])) j++;
            if (ci_at(s, n, j, "shadows")) return 1;
        }
    }
    return 0;
}

static int pat_ps_enc(const uint8_t *s, size_t n) { return match_cmd(s, n, "powershell", 80, tail_ps_enc); }
static int pat_iwr(const uint8_t *s, size_t n) {
    return ci_has(s, n, "downloadstring") || ci_has(s, n, "downloadfile") || ci_has(s, n, "invoke-webrequest") ||
           ci_has(s, n, "net.webclient") || ci_has(s, n, "start-bitstransfer");
}
static int pat_b64(const uint8_t *s, size_t n) { return ci_has(s, n, "frombase64string"); }
static int pat_certutil(const uint8_t *s, size_t n) { return match_cmd(s, n, "certutil", 40, tail_certutil); }
static int pat_regsvr(const uint8_t *s, size_t n) { return match_cmd(s, n, "regsvr32", 60, tail_regsvr); }
static int pat_rundll(const uint8_t *s, size_t n) { return match_cmd(s, n, "rundll32", 80, tail_rundll); }
static int pat_automacro(const uint8_t *s, size_t n) {
    return ci_has(s, n, "autoopen") || ci_has(s, n, "document_open") || ci_has(s, n, "workbook_open") || ci_has(s, n, "auto_open");
}

/* Each pattern on its own: HIGH for things honest scripts practically never
 * do, MEDIUM for things admin and install scripts do too. Two or more in the
 * same file add a "combined-evidence" finding (see check_content). */
typedef struct {
    int (*fn)(const uint8_t *, size_t);
    const char *desc;
    zc_sev sev;
    const char *type;    /* the malware kind this points to */
    const char *harm;    /* what it does to the computer */
} script_pat;
static const script_pat SCRIPT_PATTERNS[] = {
    {pat_ps_enc, "PowerShell encoded (hidden) command", ZC_HIGH, "Downloader / loader",
     "Runs a PowerShell command hidden as unreadable text. Usually it downloads and starts malware."},
    {pat_iex, "PowerShell Invoke-Expression (runs text as code)", ZC_MEDIUM, "Downloader / loader",
     "Runs text as code, so it can run whatever it downloaded or decoded."},
    {pat_iwr, "script downloads from the internet", ZC_MEDIUM, "Downloader",
     "Fetches files from the internet onto your computer."},
    {pat_b64, "base64 decoding of a payload", ZC_MEDIUM, "Dropper",
     "Unpacks something hidden inside the script as encoded text, often a program."},
    {pat_wsh, "Windows Script Host shell access", ZC_MEDIUM, "Script malware",
     "Can run any command on the computer, with your rights."},
    {pat_mshta, "mshta execution", ZC_HIGH, "Downloader",
     "Runs an HTML application, often straight from the internet, outside the browser's protection."},
    {pat_certutil, "certutil used to download or decode files", ZC_HIGH, "Downloader",
     "Misuses a built-in Windows tool to download or unpack malware past security checks."},
    {pat_regsvr, "regsvr32 remote scriptlet (squiblydoo)", ZC_HIGH, "Downloader",
     "Uses a trusted Windows tool to run a script from a remote server."},
    {pat_rundll, "rundll32 running script or web content", ZC_HIGH, "Loader",
     "Runs code through a trusted Windows tool to hide it."},
    {pat_bitsadmin, "bitsadmin download", ZC_MEDIUM, "Downloader",
     "Downloads files quietly in the background."},
    {pat_curl_sh, "download piped into a shell", ZC_MEDIUM, "Downloader",
     "Downloads a script and runs it immediately, without you seeing it."},
    {pat_devtcp, "reverse shell (/dev/tcp)", ZC_HIGH, "Backdoor (reverse shell)",
     "Gives someone on the internet a command line on your computer."},
    {pat_netcat, "netcat reverse shell", ZC_HIGH, "Backdoor (reverse shell)",
     "Gives someone on the internet a command line on your computer."},
    {pat_eval, "obfuscated JavaScript eval", ZC_MEDIUM, "Obfuscated script",
     "Builds code at run time and runs it, hiding what it really does."},
    {pat_vss, "shadow copy deletion (ransomware)", ZC_HIGH, "Ransomware",
     "Deletes Windows' backup copies so files can't be restored. Ransomware does this right before encrypting your files."},
    {pat_wsh_download, "script downloads a file and saves it to disk", ZC_HIGH, "Downloader",
     "Downloads a file from the internet and writes it to your disk, usually a program it runs next."},
    {pat_node_dlexec, "Node.js downloads and runs code", ZC_MEDIUM, "Downloader",
     "Fetches something from the internet and runs it as code or as a command."},
    {pat_py_dlexec, "Python downloads and runs code", ZC_MEDIUM, "Downloader",
     "Fetches something from the internet and runs it."},
    {pat_py_revshell, "Python reverse shell", ZC_HIGH, "Backdoor (reverse shell)",
     "Gives someone on the internet a command line on your computer."},
    {pat_automacro, "Office auto-run macro", ZC_HIGH, "Macro malware",
     "Starts a macro automatically as soon as the document is opened and macros are enabled."},
};
#define NPATS (sizeof SCRIPT_PATTERNS / sizeof *SCRIPT_PATTERNS)

/* string set (dedupe findings, duplicate names) */
typedef struct { char **slot; size_t cap, n; } zset;
static uint64_t fnv(const char *s) { uint64_t h = 1469598103934665603ULL; while (*s) { h ^= (uint8_t)*s++; h *= 1099511628211ULL; } return h; }
static int zset_add(zset *st, const char *s) {           /* 1 if newly added */
    if ((st->n + 1) * 2 > st->cap) {
        size_t nc = st->cap ? st->cap * 2 : 64;
        char **ns = (char **)calloc(nc, sizeof(char *));
        if (!ns) abort();
        for (size_t i = 0; i < st->cap; i++) if (st->slot[i]) {
            size_t k = fnv(st->slot[i]) & (nc - 1);
            while (ns[k]) k = (k + 1) & (nc - 1);
            ns[k] = st->slot[i];
        }
        free(st->slot); st->slot = ns; st->cap = nc;
    }
    size_t k = fnv(s) & (st->cap - 1);
    while (st->slot[k]) { if (!strcmp(st->slot[k], s)) return 0; k = (k + 1) & (st->cap - 1); }
    st->slot[k] = xstrdup(s); st->n++;
    return 1;
}
static void zset_free(zset *st) { for (size_t i = 0; i < st->cap; i++) free(st->slot[i]); free(st->slot); memset(st, 0, sizeof *st); }

/* report */
static const int SEV_SCORE[] = {0, 5, 15, 40, 100};
const char *zc_sev_name(zc_sev s) { static const char *n[] = {"info","low","medium","high","critical"}; return (unsigned)s < 5 ? n[s] : "?"; }
const char *zc_verdict_name(zc_verdict v) { static const char *n[] = {"clean","suspicious","malicious","error"}; return (unsigned)v < 4 ? n[v] : "?"; }

typedef struct {
    zset seen;
    /* set just before a finding is added, and attached to it */
    char *pend_evidence;
    const char *pend_type, *pend_harm;
    /* what is being looked at right now */
    int library;       /* inside a code library (wheel, NuGet, node_modules, Java) */
    int node;          /* inside a Node.js project (it has a package.json) */
    int software;      /* the package also has programs or DLLs: help files there are its manual */
    int big;           /* inside a big software package (more than 50 files) */
} report_priv;

static void emit(zc_report *r, int ev, const void *data) { if (r->listener) r->listener(r->user, ev, data); }

/* Evidence for the next finding: exactly what was seen, and where. */
static void evidence(zc_report *r, const char *fmt, ...) {
    report_priv *p = (report_priv *)r->priv;
    va_list ap, ap2;
    va_start(ap, fmt); va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    free(p->pend_evidence);
    p->pend_evidence = (char *)xmalloc((size_t)n + 1);
    vsnprintf(p->pend_evidence, (size_t)n + 1, fmt, ap2);
    va_end(ap2);
}
/* The malware kind and harm for the next finding, when they depend on
 * more than the check's name (see zc_explain.c for the usual ones). */
static void threat_hint(zc_report *r, const char *type, const char *harm) {
    report_priv *p = (report_priv *)r->priv;
    p->pend_type = type; p->pend_harm = harm;
}
/* checks about a file's name: the name itself is the evidence */
static int name_check(const char *check) {
    static const char *names[] = {"double-extension","padded-extension","name-bidi-override","program-named-like-document",
        "path-traversal","absolute-path","name-control-chars","name-backslash","name-excessive","rare-program-type",NULL};
    for (const char **n = names; *n; n++) if (!strcmp(*n, check)) return 1;
    return 0;
}
/* A name as safe, readable text: invisible and direction-flipping
 * characters are shown as <U+202E> so the trick is visible. */
static char *visible_name(const char *s) {
    sbuf b = {0};
    const unsigned char *u = (const unsigned char *)s;
    for (size_t i = 0; u[i]; ) {
        uint32_t cp = u[i]; size_t len = 1;
        if (cp >= 0xf0 && u[i+1] && u[i+2] && u[i+3]) { cp = ((cp & 7) << 18) | ((u[i+1] & 63u) << 12) | ((u[i+2] & 63u) << 6) | (u[i+3] & 63u); len = 4; }
        else if (cp >= 0xe0 && u[i+1] && u[i+2]) { cp = ((cp & 15) << 12) | ((u[i+1] & 63u) << 6) | (u[i+2] & 63u); len = 3; }
        else if (cp >= 0xc0 && u[i+1]) { cp = ((cp & 31) << 6) | (u[i+1] & 63u); len = 2; }
        if (cp < 32 || cp == 127 || is_bidi(cp) || cp == 0x200b || cp == 0xfeff) sb_printf(&b, "<U+%04X>", (unsigned)cp);
        else for (size_t k = 0; k < len; k++) sb_putc(&b, (char)u[i + k]);
        i += len;
    }
    return sb_take(&b);
}

static void add_finding_ex(zc_report *r, zc_sev sev, const char *check, const char *msg, const char *entry, int good) {
    report_priv *p = (report_priv *)r->priv;
    char *ev = p->pend_evidence;
    const char *type = p->pend_type, *harm = p->pend_harm;
    p->pend_evidence = NULL; p->pend_type = p->pend_harm = NULL;   /* pending details belong to this finding only */
    char *key = strfmt("%d\x1f%s\x1f%s\x1f%s", (int)sev, check, msg, entry ? entry : "\x1e");
    int fresh = zset_add(&p->seen, key);
    free(key);
    if (!fresh) { free(ev); return; }
    if (!ev && entry && name_check(check)) {
        const char *base = strrchr(entry, '/');
        char *vis = visible_name(base && base[1] ? base + 1 : entry);
        ev = strfmt("File name: %s", vis);
        free(vis);
    }
    if (r->nfindings == r->capfindings) {
        r->capfindings = r->capfindings ? r->capfindings * 2 : 16;
        r->findings = (zc_finding *)xrealloc(r->findings, r->capfindings * sizeof(zc_finding));
    }
    zc_finding *f = &r->findings[r->nfindings++];
    f->sev = sev; f->check = xstrdup(check); f->message = xstrdup(msg); f->entry = entry ? xstrdup(entry) : NULL;
    f->good = good;
    f->evidence = ev;
    f->threat = good ? NULL : (type ? type : zc_explain_type(check));
    f->harm = good ? NULL : (harm ? harm : zc_explain_harm(check));
    /* a low note never names a malware kind: on its own it isn't one */
    if (sev < ZC_MEDIUM) f->threat = NULL;
    emit(r, ZC_EV_FINDING, f);
}
static void add_finding(zc_report *r, zc_sev sev, const char *check, const char *msg, const char *entry) {
    add_finding_ex(r, sev, check, msg, entry, 0);
}
static void add_findingf(zc_report *r, zc_sev sev, const char *check, const char *entry, const char *fmt, ...) {
    va_list ap, ap2;
    va_start(ap, fmt); va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    char *msg = (char *)xmalloc((size_t)n + 1);
    vsnprintf(msg, (size_t)n + 1, fmt, ap2);
    va_end(ap2);
    add_finding(r, sev, check, msg, entry);
    free(msg);
}
/* A good sign: shown to the user next to the warnings, never adds to the score. */
static void add_good(zc_report *r, const char *check, const char *entry, const char *fmt, ...) {
    va_list ap, ap2;
    va_start(ap, fmt); va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    char *msg = (char *)xmalloc((size_t)n + 1);
    vsnprintf(msg, (size_t)n + 1, fmt, ap2);
    va_end(ap2);
    add_finding_ex(r, ZC_INFO, check, msg, entry, 1);
    free(msg);
}

static int cmp_finding(const void *a, const void *b) {
    const zc_finding *x = (const zc_finding *)a, *y = (const zc_finding *)b;
    return (int)y->sev - (int)x->sev;
}
static int is_generic(const char *check) {
    return !strcmp(check, "executable") || !strcmp(check, "script") || !strcmp(check, "shortcut");
}
static int worst_sev(const zc_report *r) {
    int w = ZC_INFO;
    for (size_t i = 0; i < r->nfindings; i++) if ((int)r->findings[i].sev > w) w = (int)r->findings[i].sev;
    return w;
}
/* What kind of malware is this most likely to be?
 * A confirmed Defender detection wins. Otherwise the worst finding that
 * points to a malware kind decides, and how sure we are depends on how
 * strong and how many the signs are. Clean results get no kind at all. */
static int threat_rank(const char *t) {
    static const struct { const char *word; int rank; } R[] = {
        {"Ransomware", 6}, {"Infostealer", 5}, {"Keylogger", 5}, {"Backdoor", 5}, {"RAT", 5},
        {"Downloader", 4}, {"Dropper", 4}, {"Loader", 4}, {"Macro malware", 4}, {"Fake job offer", 4},
        {"Trojanized", 4}, {"Exploit", 4}, {"side-loading loader", 5}, {"side-loading", 3}, {"Trojan", 2},
    };
    for (size_t i = 0; i < sizeof R / sizeof *R; i++) if (strstr(t, R[i].word)) return R[i].rank;
    return 1;
}
static void name_threat(zc_report *r) {
    free(r->threat); free(r->threat_confidence); free(r->threat_basis);
    r->threat = r->threat_confidence = r->threat_basis = NULL;
    if (r->av_threats > 0) {
        char kind[256];
        zc_explain_av(r->av_names, kind, sizeof kind);
        r->threat = xstrdup(kind);
        r->threat_confidence = xstrdup("Confirmed by Microsoft Defender");
        r->threat_basis = strfmt("Defender recognised it as known malware: %s", r->av_names ? r->av_names : "(no name given)");
        return;
    }
    if (r->verdict != ZC_SUSPICIOUS && r->verdict != ZC_MALICIOUS) return;
    /* findings are sorted worst first. Among the serious ones, what the
     * malware does (steal, encrypt, download) says more about its kind than
     * how it's delivered (a disguised name, a zip trick). */
    const zc_finding *lead = NULL;
    int lead_rank = -1;
    zc_sev floor = ZC_HIGH;
    for (size_t i = 0; i < r->nfindings; i++)
        if (!r->findings[i].good && r->findings[i].threat) { if (r->findings[i].sev < floor) floor = r->findings[i].sev; break; }
    for (size_t i = 0; i < r->nfindings; i++) {
        const zc_finding *f = &r->findings[i];
        if (f->good || !f->threat || f->sev < floor) continue;
        int rank = threat_rank(f->threat) * 8 + (int)f->sev;
        if (rank > lead_rank) { lead = f; lead_rank = rank; }
    }
    if (!lead) return;
    int strong = 0;                          /* distinct high or critical checks */
    for (size_t i = 0; i < r->nfindings; i++) {
        if (r->findings[i].sev < ZC_HIGH || r->findings[i].good || !r->findings[i].threat) continue;
        int seen = 0;
        for (size_t j = 0; j < i; j++) if (!strcmp(r->findings[j].check, r->findings[i].check)) seen = 1;
        strong += !seen;
    }
    const char *conf = "Low";
    if (r->verdict == ZC_MALICIOUS && strong >= 2) conf = "High";
    else if (lead->sev >= ZC_HIGH) conf = "Medium";
    r->threat = xstrdup(lead->threat);
    r->threat_confidence = xstrdup(conf);
    /* the basis: the lead sign, then other kinds of behaviour seen */
    sbuf b = {0};
    sb_puts(&b, lead->message);
    if (lead->entry) { sb_puts(&b, " (in "); sb_puts(&b, lead->entry); sb_puts(&b, ")"); }
    int others = 0;
    for (size_t i = 0; i < r->nfindings && others < 3; i++) {
        const zc_finding *f = &r->findings[i];
        if (f == lead || !f->threat || f->sev < ZC_MEDIUM || !strcmp(f->threat, lead->threat)) continue;
        int dup = 0;
        for (size_t j = 0; j < i; j++) if (r->findings[j].threat && !strcmp(r->findings[j].threat, f->threat)) dup = 1;
        if (dup) continue;
        sb_puts(&b, others ? ", " : ". Also seen: ");
        sb_puts(&b, f->threat);
        others++;
    }
    r->threat_basis = sb_take(&b);
}

static void finish(zc_report *r) {
    /* score: each distinct check counts once, at its worst severity */
    int total = 0, critical = 0, generic = 0;
    for (size_t i = 0; i < r->nfindings; i++) {
        int seen = 0;
        for (size_t j = 0; j < i; j++) if (!strcmp(r->findings[j].check, r->findings[i].check)) { seen = 1; break; }
        if (seen) continue;
        int worst = 0;
        for (size_t j = i; j < r->nfindings; j++)
            if (!strcmp(r->findings[j].check, r->findings[i].check) && SEV_SCORE[r->findings[j].sev] > worst) worst = SEV_SCORE[r->findings[j].sev];
        if (is_generic(r->findings[i].check)) generic += worst; else total += worst;
        if (r->findings[i].sev == ZC_CRITICAL) critical = 1;
    }
    /* "it has a program in it" counts once, however many kinds: a download
     * full of software is suspicious, and it takes an actual trick
     * (a disguise, side-loading, a decoy...) to make it malicious. */
    total += generic > 40 ? 40 : generic;
    for (size_t i = 0; i < r->nfindings; i++) if (r->findings[i].sev == ZC_CRITICAL) critical = 1;
    r->score = total;
    if (r->error && r->nfindings == 0) r->verdict = ZC_ERROR;
    else if (critical || total >= 80) r->verdict = ZC_MALICIOUS;
    else if (total >= 15 && worst_sev(r) >= ZC_MEDIUM) r->verdict = ZC_SUSPICIOUS;   /* low notes alone never do */
    else r->verdict = ZC_CLEAN;
    /* JobGuard's 1-5 level: the worst severity decides, three different
     * medium checks together count as high, an antivirus hit is level 5. */
    {
        int worst = -1, mediums = 0;
        for (size_t i = 0; i < r->nfindings; i++) {
            if ((int)r->findings[i].sev > worst) worst = (int)r->findings[i].sev;
            if (r->findings[i].sev == ZC_MEDIUM) {
                int seen = 0;
                for (size_t j = 0; j < i; j++) if (r->findings[j].sev == ZC_MEDIUM && !strcmp(r->findings[j].check, r->findings[i].check)) seen = 1;
                mediums += !seen;
            }
        }
        if (r->verdict == ZC_ERROR) r->level = 0;
        else if (worst >= ZC_HIGH) r->level = 4;
        else if (worst == ZC_MEDIUM) r->level = mediums >= 3 ? 4 : 3;
        else if (worst == ZC_LOW) r->level = 2;
        else r->level = 1;
        if (r->av_threats > 0) r->level = 5;
    }
    /* stable sort, worst first (insertion sort keeps order of equal items) */
    for (size_t i = 1; i < r->nfindings; i++) {
        zc_finding t = r->findings[i];
        size_t j = i;
        while (j > 0 && cmp_finding(&r->findings[j - 1], &t) > 0) { r->findings[j] = r->findings[j - 1]; j--; }
        r->findings[j] = t;
    }
    name_threat(r);
}

static void add_hash(zc_report *r, const char *name, const char *hex) {
    if (r->nhashes == r->caphashes) {
        r->caphashes = r->caphashes ? r->caphashes * 2 : 16;
        r->hashes = (zc_entry_hash *)xrealloc(r->hashes, r->caphashes * sizeof(zc_entry_hash));
    }
    r->hashes[r->nhashes].name = xstrdup(name);
    memcpy(r->hashes[r->nhashes].sha256, hex, 65);
    r->nhashes++;
}

void zc_report_free(zc_report *r) {
    if (!r) return;
    for (size_t i = 0; i < r->nfindings; i++) {
        free(r->findings[i].check); free(r->findings[i].message); free(r->findings[i].entry); free(r->findings[i].evidence);
    }
    free(r->findings);
    for (size_t i = 0; i < r->nhashes; i++) free(r->hashes[i].name);
    free(r->hashes);
    if (r->priv) { zset_free(&((report_priv *)r->priv)->seen); free(((report_priv *)r->priv)->pend_evidence); free(r->priv); }
    free(r->path); free(r->error); free(r->motw); free(r->av_names);
    free(r->threat); free(r->threat_confidence); free(r->threat_basis);
    free(r);
}

/* byte sources: a file on disk or a buffer in memory */
typedef struct { FILE *fp; const uint8_t *mem; uint64_t size; } zsrc;

static size_t src_read(zsrc *s, uint64_t off, void *buf, size_t n) {
    if (off >= s->size) return 0;
    if ((uint64_t)n > s->size - off) n = (size_t)(s->size - off);
    if (s->mem) { memcpy(buf, s->mem + off, n); return n; }
    if (fseek64(s->fp, (int64_t)off, SEEK_SET) != 0) return 0;
    return fread(buf, 1, n, s->fp);
}

typedef struct { zsrc *src; uint64_t pos, end; uint8_t buf[65536]; size_t len, i; } inrd;
static int in_byte(void *u) {
    inrd *r = (inrd *)u;
    if (r->i >= r->len) {
        if (r->pos >= r->end) return -1;
        uint64_t want = r->end - r->pos;
        if (want > sizeof r->buf) want = sizeof r->buf;
        size_t got = src_read(r->src, r->pos, r->buf, (size_t)want);
        if (!got) return -1;
        r->pos += got; r->len = got; r->i = 0;
    }
    return r->buf[r->i++];
}

/* zip structure */
typedef struct {
    uint8_t *raw; size_t rawlen;   /* name bytes from the central directory */
    char *name;                    /* decoded (UTF-8) */
    char *disp;                    /* display name */
    uint16_t flags, method, made_by, dtime, ddate;
    uint32_t crc, ext_attr;
    uint64_t csize, fsize, hdr_off;
} zentry;

typedef struct {
    zentry *e; size_t n;
    uint8_t *comment; size_t comment_len;
} zarchive;

static void archive_free(zarchive *a) {
    for (size_t i = 0; i < a->n; i++) { free(a->e[i].raw); free(a->e[i].name); free(a->e[i].disp); }
    free(a->e); free(a->comment);
    memset(a, 0, sizeof *a);
}

typedef struct {
    int found;
    uint64_t location, size_cd, offset_cd, count;
    int zip64;
    uint8_t *comment; size_t comment_len;
} eocd_t;

/* Python zipfile._EndRecData + _EndRecData64. Returns 0, or -1 with err set. */
static int find_eocd(zsrc *src, eocd_t *ed, char *err, size_t errsz) {
    memset(ed, 0, sizeof *ed);
    uint64_t size = src->size;
    if (size < 22) return 0;
    uint8_t rec[22];
    uint64_t loc = 0;
    int got = 0;
    if (src_read(src, size - 22, rec, 22) == 22 && !memcmp(rec, "PK\x05\x06", 4) && rec[20] == 0 && rec[21] == 0) {
        loc = size - 22; got = 1;
    } else {
        uint64_t maxc = 65535 + 22;
        uint64_t start = size > maxc ? size - maxc : 0;
        size_t len = (size_t)(size - start);
        uint8_t *data = (uint8_t *)xmalloc(len);
        size_t rd = src_read(src, start, data, len);
        for (size_t i = rd >= 4 ? rd - 4 + 1 : 0; i-- > 0;) {
            if (!memcmp(data + i, "PK\x05\x06", 4)) {
                if (i + 22 > rd) break;                     /* corrupt */
                memcpy(rec, data + i, 22);
                loc = start + i; got = 1;
                size_t clen = rd16(rec + 20);
                size_t have = rd - (i + 22);
                if (clen > have) clen = have;
                ed->comment = (uint8_t *)xmalloc(clen + 1);
                memcpy(ed->comment, data + i + 22, clen);
                ed->comment_len = clen;
                break;
            }
        }
        free(data);
    }
    if (!got) return 0;
    ed->found = 1;
    ed->location = loc;
    ed->count = rd16(rec + 10);
    ed->size_cd = rd32(rec + 12);
    ed->offset_cd = rd32(rec + 16);
    /* zip64 locator right before the end record */
    if (loc >= 20) {
        uint8_t l[20];
        if (src_read(src, loc - 20, l, 20) == 20 && !memcmp(l, "PK\x06\x07", 4)) {
            uint32_t diskno = rd32(l + 4), disks = rd32(l + 16);
            if (diskno != 0 || disks > 1) { snprintf(err, errsz, "zipfiles that span multiple disks are not supported"); return -1; }
            uint8_t z[56];
            if (loc < 76 || src_read(src, loc - 76, z, 56) != 56 || memcmp(z, "PK\x06\x06", 4)) {
                snprintf(err, errsz, "Zip64 end of central directory record not found"); return -1;
            }
            ed->zip64 = 1;
            ed->count = rd64(z + 32);
            ed->size_cd = rd64(z + 40);
            ed->offset_cd = rd64(z + 48);
        }
    }
    return 0;
}

int zc_is_zip_file(const char *path) {
    FILE *fp = (FILE *)zc_fopen_utf8(path, "rb");
    if (!fp) return 0;
    zsrc s = {fp, NULL, 0};
    fseek64(fp, 0, SEEK_END);
#ifdef _WIN32
    s.size = (uint64_t)_ftelli64(fp);
#else
    s.size = (uint64_t)ftello(fp);
#endif
    eocd_t ed; char err[128];
    int r = find_eocd(&s, &ed, err, sizeof err);
    free(ed.comment);
    fclose(fp);
    return r == 0 ? ed.found : 1;   /* an error means the record exists but is odd: still a zip */
}

static void decode_zip64_extra(zentry *z, const uint8_t *x, size_t n) {
    size_t i = 0;
    while (i + 4 <= n) {
        uint16_t id = rd16(x + i), ln = rd16(x + i + 2);
        if (i + 4 + ln > n) return;
        if (id == 0x0001) {
            const uint8_t *p = x + i + 4; size_t left = ln;
            if (z->fsize == 0xFFFFFFFFu && left >= 8) { z->fsize = rd64(p); p += 8; left -= 8; }
            if (z->csize == 0xFFFFFFFFu && left >= 8) { z->csize = rd64(p); p += 8; left -= 8; }
            if (z->hdr_off == 0xFFFFFFFFu && left >= 8) { z->hdr_off = rd64(p); }
            return;
        }
        i += 4 + ln;
    }
}

/* Python zipfile._RealGetContents. Returns 0 ok, -1 BadZipFile (err set). */
static int parse_archive(zsrc *src, zarchive *a, char *err, size_t errsz) {
    memset(a, 0, sizeof *a);
    eocd_t ed;
    if (find_eocd(src, &ed, err, errsz) < 0) { free(ed.comment); return -1; }
    if (!ed.found) { snprintf(err, errsz, "File is not a zip file"); return -1; }
    a->comment = ed.comment; a->comment_len = ed.comment_len;
    int64_t concat = (int64_t)ed.location - (int64_t)ed.size_cd - (int64_t)ed.offset_cd;
    if (ed.zip64) concat -= 56 + 20;
    int64_t start_dir = (int64_t)ed.offset_cd + concat;
    if (start_dir < 0) { snprintf(err, errsz, "Bad offset for central directory"); return -1; }
    uint64_t avail = (uint64_t)start_dir < src->size ? src->size - (uint64_t)start_dir : 0;
    uint64_t cdlen = ed.size_cd < avail ? ed.size_cd : avail;
    uint8_t *cd = (uint8_t *)xmalloc((size_t)cdlen + 1);
    size_t got = src_read(src, (uint64_t)start_dir, cd, (size_t)cdlen);
    size_t pos = 0, cap = 0;
    while (pos < ed.size_cd) {
        if (pos + 46 > got) { snprintf(err, errsz, "Truncated central directory"); free(cd); return -1; }
        const uint8_t *c = cd + pos;
        if (memcmp(c, "PK\x01\x02", 4)) { snprintf(err, errsz, "Bad magic number for central directory"); free(cd); return -1; }
        size_t nl = rd16(c + 28), xl = rd16(c + 30), cl = rd16(c + 32);
        if (pos + 46 + nl + xl + cl > got) {
            if (pos + 46 + nl > got) { snprintf(err, errsz, "Truncated central directory"); free(cd); return -1; }
        }
        if (a->n == cap) { cap = cap ? cap * 2 : 32; a->e = (zentry *)xrealloc(a->e, cap * sizeof(zentry)); }
        zentry *z = &a->e[a->n++];
        memset(z, 0, sizeof *z);
        z->made_by = rd16(c + 4);
        z->flags = rd16(c + 8);
        z->method = rd16(c + 10);
        z->dtime = rd16(c + 12);
        z->ddate = rd16(c + 14);
        z->crc = rd32(c + 16);
        z->csize = rd32(c + 20);
        z->fsize = rd32(c + 24);
        z->ext_attr = rd32(c + 38);
        z->hdr_off = rd32(c + 42);
        z->rawlen = nl;
        z->raw = (uint8_t *)xmalloc(nl + 1);
        memcpy(z->raw, c + 46, nl);
        z->raw[nl] = 0;
        size_t xavail = pos + 46 + nl + xl <= got ? xl : (got > pos + 46 + nl ? got - (pos + 46 + nl) : 0);
        decode_zip64_extra(z, c + 46 + nl, xavail);
        z->hdr_off = (uint64_t)((int64_t)z->hdr_off + concat);
        z->name = decode_name(z->raw, nl, z->flags);
        z->disp = display_name(z->name);
        pos += 46 + nl + xl + cl;
    }
    free(cd);
    return 0;
}

/* checks */
typedef struct {
    zc_report *rep;
    uint64_t budget;
    int max_depth;
    uint8_t *sample;          /* CONTENT_SCAN_BYTES scratch */
} scanctx;

static int cancelled(scanctx *cx) { return cx->rep->cancel && *cx->rep->cancel; }

static char *replace_bs(const char *s) { char *d = xstrdup(s); for (char *c = d; *c; c++) if (*c == '\\') *c = '/'; return d; }

static int drive_path(const char *s) { return is_alpha((unsigned char)s[0]) && s[1] == ':'; }

static int has_dotdot_component(const char *norm) {
    const char *p = norm;
    for (;;) {
        const char *q = strchr(p, '/');
        size_t len = q ? (size_t)(q - p) : strlen(p);
        if (len == 2 && p[0] == '.' && p[1] == '.') return 1;
        if (!q) return 0;
        p = q + 1;
    }
}

/* library: 0 = an ordinary archive, 1 = a Python wheel, 2 = a Java package */
/* How risky is a script or shortcut type on its own (before reading it)?
 * Encoded scripts, HTML applications and Excel add-ins are almost only used
 * by attackers; batch files and PowerShell are everyday tools, so for those
 * the content decides. */
static zc_sev script_risk(const char *ext) {
    static const char *high[] = {"vbe","jse","hta","sct","wsc","xll",NULL};
    static const char *medium[] = {"js","vbs","wsf","wsh","reg","xlam","ppam",NULL};
    if (in_set(ext, high)) return ZC_HIGH;
    if (in_set(ext, medium)) return ZC_MEDIUM;
    return ZC_LOW;
}
static const char *script_kind(const char *ext) {
    if (!strcmp(ext, "vbe") || !strcmp(ext, "jse")) return "Encoded (hidden) Windows script";
    if (!strcmp(ext, "hta")) return "HTML application, runs with full access to your PC";
    if (!strcmp(ext, "xll") || !strcmp(ext, "xlam") || !strcmp(ext, "ppam")) return "Office add-in";
    if (!strcmp(ext, "reg")) return "Registry file, changes Windows settings";
    if (!strcmp(ext, "js") || !strcmp(ext, "vbs") || !strcmp(ext, "wsf") || !strcmp(ext, "wsh")) return "Windows script";
    if (!strcmp(ext, "bat") || !strcmp(ext, "cmd")) return "Batch file";
    if (!strncmp(ext, "ps", 2)) return "PowerShell script";
    return "Script file";
}
static zc_sev shortcut_risk(const char *ext) {
    static const char *high[] = {"scf","settingcontent-ms","library-ms","searchconnector-ms",NULL};
    static const char *low[] = {"url","website","theme","chm","desktop",NULL};
    if (in_set(ext, high)) return ZC_HIGH;
    if (in_set(ext, low)) return ZC_LOW;
    return ZC_MEDIUM;                                      /* lnk, iqy, slk, desktop */
}
static const char *shortcut_kind(const char *ext) {
    if (!strcmp(ext, "lnk")) return "Windows shortcut: it can start any program on your PC";
    if (!strcmp(ext, "url") || !strcmp(ext, "website")) return "Internet shortcut";
    if (!strcmp(ext, "chm")) return "Compiled help file, can run scripts";
    if (!strcmp(ext, "iqy") || !strcmp(ext, "slk")) return "Excel data link, can pull in content from the internet";
    if (!strcmp(ext, "scf") || !strcmp(ext, "library-ms") || !strcmp(ext, "searchconnector-ms"))
        return "Windows Explorer command file, can leak your Windows password hash";
    if (!strcmp(ext, "settingcontent-ms")) return "Windows settings shortcut, can run commands";
    return "Shortcut/launcher file";
}

/* Is this path inside a website or HTML help folder? JavaScript there is for
 * web pages, which run in the browser's sandbox, not as Windows scripts. */
static int web_folder(const char *path) {
    static const char *dirs[] = {"html","_static","static","assets","www","js","javascript","public","dist","vendor",NULL};
    const char *p = path;
    while (*p) {
        const char *slash = strchr(p, '/');
        if (!slash) break;                        /* the last part is the file name itself */
        char part[32];
        size_t n = (size_t)(slash - p);
        if (n < sizeof part) {
            for (size_t i = 0; i < n; i++) part[i] = (char)lc((unsigned char)p[i]);
            part[n] = 0;
            if (in_set(part, dirs)) return 1;
        }
        p = slash + 1;
    }
    return 0;
}

static void check_name(zc_report *rep, const zentry *z, const char *prefix, int library) {
    const char *raw = z->name;
    char *name = strfmt("%s%s", prefix, z->disp);
    int ctrl = 0, bidi = 0;
    size_t rl = strlen(raw);
    if (memchr(z->raw, 0, z->rawlen)) ctrl = 1;
    for (size_t i = 0; i < rl;) {
        uint32_t cp; i += utf8_next((const uint8_t *)raw + i, rl - i, &cp);
        if (cp < 32) ctrl = 1;
        if (is_bidi(cp)) bidi = 1;
    }
    if (ctrl) add_finding(rep, ZC_HIGH, "name-control-chars", "File name contains control or NUL characters", name);
    if (bidi) {
        /* show the trick: the raw characters, and how the name looks on screen
         * (U+202E turns the rest of the name around) */
        const char *base = strrchr(raw, '/');
        base = base ? base + 1 : raw;
        char *vis = visible_name(base);
        const char *rlo = strstr(base, "\xe2\x80\xae");
        if (rlo) {
            sbuf shown = {0};
            sb_printf(&shown, "%.*s", (int)(rlo - base), base);
            const char *rest = rlo + 3;
            size_t rn = strlen(rest);
            for (size_t i = rn; i > 0; ) {           /* reverse by characters, not bytes */
                size_t j = i - 1;
                while (j > 0 && ((unsigned char)rest[j] & 0xc0) == 0x80) j--;
                sb_printf(&shown, "%.*s", (int)(i - j), rest + j);
                i = j;
            }
            evidence(rep, "File name: %s\nOn screen it reads: %s", vis, shown.s ? shown.s : "");
            free(shown.s);
        } else evidence(rep, "File name: %s", vis);
        free(vis);
        add_finding(rep, ZC_CRITICAL, "name-bidi-override",
        "File name contains Unicode right-to-left/bidi override characters, used to disguise the real extension", name);
    }

    char *norm = replace_bs(raw);
    if (strchr(raw, '\\')) add_finding(rep, ZC_LOW, "name-backslash", "File name uses backslashes, which act as path separators on Windows", name);
    if (norm[0] == '/' || drive_path(norm))
        add_finding(rep, ZC_CRITICAL, "absolute-path", "Absolute path: extracting would write outside the target folder", name);
    if (has_dotdot_component(norm))
        add_finding(rep, ZC_CRITICAL, "path-traversal", "Path traversal ('..'): Zip Slip, extracting would write outside the target folder", name);
    size_t slashes = 0;
    for (const char *c = norm; *c; c++) if (*c == '/') slashes++;
    if (utf8_len(raw) > 1024 || slashes > 64) add_finding(rep, ZC_LOW, "name-excessive", "Very long path or very deep directory nesting", name);

    size_t nl = strlen(norm);
    extlist e = exts(norm);
    if (e.n == 0 || (nl && norm[nl - 1] == '/')) { exts_free(&e); free(norm); free(name); return; }
    const char *last = ext_at(&e, 0), *prev = ext_at(&e, 1);
    const char *base = strrchr(norm, '/'); base = base ? base + 1 : norm;
    if (dangerous(last)) {
        /* padding before the final ".ext": \s{3,} or [_\-\s]{8,} */
        int padded = 0;
        const char *dot = strrchr(base, '.');
        if (dot && dot[1] && !strchr(dot + 1, '.')) {
            size_t ws = 0, pad = 0;
            for (const char *c = dot; c > base && is_ws((unsigned char)c[-1]); c--) ws++;
            for (const char *c = dot; c > base && (is_ws((unsigned char)c[-1]) || c[-1] == '_' || c[-1] == '-'); c--) pad++;
            padded = ws >= 3 || pad >= 8;
        }
        if (prev && in_set(prev, DECOY_EXT))
            add_findingf(rep, ZC_CRITICAL, "double-extension", name, "Double extension '.%s.%s': an executable disguised as a document", prev, last);
        else if (padded)
            add_finding(rep, ZC_CRITICAL, "padded-extension", "Extension pushed out of view with padding characters", name);
        else if (library == 2 && !strcmp(last, "class"))
            ;   /* compiled Java inside a Java package: judged once, for the whole package */
        else if (in_set(last, EXECUTABLE_EXT))      /* a program is a fact, not a verdict: its contents are judged later */
            add_findingf(rep, ZC_INFO, "executable", name, "Program file (.%s): it runs code when opened", last);
        else if (in_set(last, SCRIPT_EXT)) {
            if (library)                            /* tests, examples and tools that come with a code library */
                add_findingf(rep, ZC_LOW, "script", name, "Script file (.%s) inside a software package", last);
            else if (!strcmp(last, "js") && ((report_priv *)rep->priv)->node)
                add_findingf(rep, ZC_LOW, "script", name, "JavaScript source of a Node.js project (it runs with 'node', not by double-clicking)");
            else if (!strcmp(last, "js") && web_folder(norm))
                add_findingf(rep, ZC_LOW, "script", name, "JavaScript for web pages (it sits in a website or help folder)");
            else
                add_findingf(rep, script_risk(last), "script", name, "%s (.%s): it runs code when double-clicked", script_kind(last), last);
        } else {
            zc_sev sev = shortcut_risk(last);
            report_priv *rp = (report_priv *)rep->priv;
            if (!strcmp(last, "chm") && !library && !rp->big && !rp->software) sev = ZC_MEDIUM;   /* a help file alone, not part of software */
            if (sev == ZC_HIGH)
                threat_hint(rep, "Remote file trick (credential theft)",
                            "Opening it makes Windows contact an outside server, which can leak your login hash or show you its programs as if they were local.");
            add_findingf(rep, sev, "shortcut", name, "%s (.%s)", shortcut_kind(last), last);
        }
    } else if (in_set(last, SOURCE_EXT)) {
        add_findingf(rep, ZC_LOW, "source-code", name, "Source code / script (.%s)", last);
    } else if (in_set(last, DISK_IMAGE_EXT)) {
        add_findingf(rep, ZC_MEDIUM, "disk-image", name, "Disk image (.%s), commonly used to bypass Mark-of-the-Web protections", last);
    } else if (in_set(last, MACRO_OFFICE_EXT)) {
        add_findingf(rep, ZC_HIGH, "macro-document", name, "Macro-enabled Office file (.%s)", last);
    }
    exts_free(&e); free(norm); free(name);
}

static void check_symlink(zc_report *rep, const zentry *z, const uint8_t *target, size_t tlen, const char *prefix) {
    uint32_t mode = z->ext_attr >> 16;
    if ((z->made_by >> 8) != 3 || (mode & 0xF000) != 0xA000) return;
    char *name = strfmt("%s%s", prefix, z->disp);
    char *t = decode_utf8(target ? target : (const uint8_t *)"", target ? tlen : 0);
    char *tn = replace_bs(t);
    if (t[0] == '/' || has_dotdot_component(tn) || drive_path(t))
        add_findingf(rep, ZC_CRITICAL, "symlink-escape", name, "Symbolic link pointing outside the archive ('%s')", t);
    else
        add_findingf(rep, ZC_MEDIUM, "symlink", name, "Symbolic link ('%s')", t);
    free(tn); free(t); free(name);
}

static int so_versioned(const extlist *e) {
    /* fullmatch so(\.\d+)* on ".".join(ext_list[-3:]) */
    size_t k = e->n < 3 ? e->n : 3;
    size_t first = e->n - k;
    if (k == 0 || strcmp(e->v[first], "so")) return 0;
    for (size_t i = first + 1; i < e->n; i++) {
        if (!e->v[i][0]) return 0;
        for (const char *c = e->v[i]; *c; c++) if (!is_digit((unsigned char)*c)) return 0;
    }
    return 1;
}

static void upper(const char *s, char *out, size_t n) { size_t i = 0; for (; s[i] && i < n - 1; i++) out[i] = (char)(s[i] >= 'a' && s[i] <= 'z' ? s[i] - 32 : s[i]); out[i] = 0; }

/* ---- evidence: quoting exactly what was found ---- */

/* Copy s[a..b) as one readable line: control bytes become spaces, other
 * non-ASCII bytes '?', so a quote can't break the report or the screen. */
static void put_clean(sbuf *b, const uint8_t *s, size_t a, size_t e) {
    int space = 0;
    for (size_t i = a; i < e; i++) {
        int c = s[i];
        if (c < 32 || c == 127) { if (!space) sb_putc(b, ' '); space = 1; continue; }
        sb_putc(b, c < 128 ? (char)c : '?');
        space = 0;
    }
}
/* "line 12: <the line>" for the bytes [from, to) of the sample. Long
 * lines (minified code) are cut down to the part that matched. */
static char *quote_at(const uint8_t *s, size_t n, size_t from, size_t to) {
    size_t a = from, e = to > n ? n : to;
    while (a > 0 && s[a - 1] != '\n') a--;
    while (e < n && s[e] != '\n' && s[e] != '\r') e++;
    size_t line = 1;
    for (size_t i = 0; i < a; i++) line += s[i] == '\n';
    while (a < from && (s[a] == ' ' || s[a] == '\t')) a++;          /* drop the indentation */
    int cut_left = 0, cut_right = 0;
    if (e - a > 220) {                                               /* keep the match and a little around it */
        size_t left = from > a + 60 ? from - 60 : a;
        size_t right = to + 60 < e ? to + 60 : e;
        if (right - left > 300) right = left + 300;
        cut_left = left > a; cut_right = right < e;
        a = left; e = right;
    }
    sbuf b = {0};
    sb_printf(&b, "line %zu: %s", line, cut_left ? "..." : "");
    put_clean(&b, s, a, e);
    if (cut_right) sb_puts(&b, "...");
    return sb_take(&b);
}
/* Where exactly does a pattern match? Find the first line it matches on,
 * then narrow that line from both ends while the pattern still matches.
 * Returns 0 if the match spans several lines. */
static int pattern_spot(int (*fn)(const uint8_t *, size_t), const uint8_t *s, size_t n, size_t *from, size_t *to) {
    for (size_t a = 0; a < n; ) {
        size_t e = a;
        while (e < n && s[e] != '\n') e++;
        if (e > a && fn(s + a, e - a)) {
            size_t lo, hi = e;
            size_t l = a, r = e;                                     /* largest start that still matches */
            while (l + 1 < r) { size_t m = l + (r - l) / 2; if (fn(s + m, hi - m)) l = m; else r = m; }
            lo = l;
            l = lo; r = hi;                                          /* smallest end that still matches */
            while (l + 1 < r) { size_t m = l + (r - l) / 2; if (fn(s + lo, m - lo)) r = m; else l = m; }
            hi = r;
            *from = lo; *to = hi;
            return 1;
        }
        a = e + 1;
    }
    return 0;
}
static char *pattern_quote(int (*fn)(const uint8_t *, size_t), const uint8_t *s, size_t n) {
    size_t a, b;
    if (pattern_spot(fn, s, n, &a, &b)) return quote_at(s, n, a, b);
    /* the pattern spans lines (a download on one, running it on another): quote
     * the lines that hold its key words, up to three */
    static const char *keys[] = {"xmlhttp","winhttp","adodb.stream","savetofile","urlopen","urlretrieve","requests.get",
        "exec(","subprocess","os.system","startfile","child_process","http.get","https.get","axios","fetch(","eval(",
        "socket","dup2(","/bin/sh","pty.spawn",NULL};
    sbuf out = {0};
    size_t last_line_start = (size_t)-1;
    int shown = 0;
    for (size_t i = 0; i < n && shown < 3; ) {
        size_t e = i;
        while (e < n && s[e] != '\n') e++;
        for (const char **k = keys; *k; k++) {
            long at = ci_find(s + i, e - i, 0, *k);
            if (at < 0 || i == last_line_start) continue;
            char *q = quote_at(s, n, i + (size_t)at, i + (size_t)at + strlen(*k));
            sb_printf(&out, "%s%s", shown ? "\n" : "", q);
            free(q);
            last_line_start = i;
            shown++;
            break;
        }
        i = e + 1;
    }
    if (!shown) return xstrdup("spread over several lines of the file");
    return sb_take(&out);
}
/* Byte offset of a text in the sample (case sensitive), or -1. */
static long find_at(const uint8_t *s, size_t n, const char *t) {
    size_t k = strlen(t);
    for (size_t i = 0; k && i + k <= n; i++) if (!memcmp(s + i, t, k)) return (long)i;
    return -1;
}
/* "4D 5A 90 00 ..." */
static void hex_bytes(const uint8_t *s, size_t n, char *out, size_t size) {
    size_t o = 0;
    out[0] = 0;
    for (size_t i = 0; i < n && o + 4 < size; i++) o += (size_t)snprintf(out + o, size - o, "%s%02X", i ? " " : "", s[i]);
}

/* What program does a .lnk shortcut start? Shortcuts store their target and
 * arguments as UTF-16 text, so we squash that to lowercase ASCII and look for
 * the programs attackers start from shortcuts. */
static const char *lnk_command(const uint8_t *s, size_t n, char *cmdline, size_t size) {
    static const char *progs[] = {"powershell","pwsh","cmd.exe","mshta","wscript","cscript","rundll32","regsvr32",
                                  "bitsadmin","certutil","curl.exe","msiexec","conhost",NULL};
    size_t m = n > 65536 ? 65536 : n;
    char *t = (char *)xmalloc(m + 1);
    size_t k = 0;
    for (size_t i = 0; i < m; i++) if (s[i]) t[k++] = (char)s[i];
    t[k] = 0;
    char *low = (char *)xmalloc(k + 1);
    for (size_t i = 0; i <= k; i++) low[i] = (char)lc((unsigned char)t[i]);
    const char *hit = NULL;
    char *at = NULL;
    for (const char **p = progs; *p && !hit; p++) if ((at = strstr(low, *p)) != NULL) hit = *p;
    cmdline[0] = 0;
    if (hit) {   /* quote the text from the program name on: the target and its arguments */
        size_t pos = (size_t)(at - low), lim = pos > 60 ? pos - 60 : 0, a = pos, o = 0;
        while (a > lim && t[a - 1] >= 32 && t[a - 1] < 127) a--;
        for (size_t d = a; d + 2 < pos; d++)            /* start at the drive letter if there is one ("C:\...") */
            if (((t[d] | 32) >= 'a' && (t[d] | 32) <= 'z') && t[d + 1] == ':' && t[d + 2] == '\\') { a = d; break; }
        for (size_t i = a; t[i] && o + 4 < size; i++) {
            unsigned char c = (unsigned char)t[i];
            if (c < 32 || c >= 127) { if (i > pos + strlen(hit)) break; continue; }
            cmdline[o++] = (char)c;
        }
        cmdline[o] = 0;
    }
    free(t); free(low);
    return hit;
}
/* Scrambled script code: lots of character-code tricks, or one huge blob of base64. */
static char *looks_obfuscated(const uint8_t *s, size_t n) {
    static const char *tricks[] = {"fromcharcode", "chr(", "chrw(", "[char]", "\\x", NULL};
    int count = 0;
    long first = -1;
    for (const char **t = tricks; *t; t++)
        for (long pos = ci_find(s, n, 0, *t); pos >= 0 && count < 1000; pos = ci_find(s, n, (size_t)pos + 1, *t)) {
            count++;
            if (first < 0 || pos < first) first = pos;
        }
    if (count >= 40) {
        char *q = quote_at(s, n, (size_t)first, (size_t)first + 40);
        char *ev = strfmt("%d character-code tricks (fromCharCode, chr(), [char], \\x..). First one: %s", count, q);
        free(q);
        return ev;
    }
    size_t run = 0;
    for (size_t i = 0; i < n; i++) {
        int c = s[i];
        if (is_alpha(c) || is_digit(c) || c == '+' || c == '/' || c == '=') {
            if (++run >= 3000) {
                size_t start = i + 1 - run, end = start;
                while (end < n && (is_alpha(s[end]) || is_digit(s[end]) || s[end] == '+' || s[end] == '/' || s[end] == '=')) end++;
                size_t line = 1;
                for (size_t j = 0; j < start; j++) line += s[j] == '\n';
                sbuf b = {0};
                sb_printf(&b, "line %zu: one unbroken block of %zu encoded characters at byte %zu: ", line, end - start, start);
                put_clean(&b, s, start, start + 48);
                sb_puts(&b, "...");
                return sb_take(&b);
            }
        } else run = 0;
    }
    return NULL;
}

/* Can this file run as code if someone opens it? Only those get the
 * "what does the code do" checks. */
static int runnable_text(const char *last, const char *kind) {
    static const char *data_only[] = {"psd1","ps1xml","inf",NULL};      /* PowerShell manifests and setup info are data */
    static const char *web[] = {"html","htm","xhtml","shtml","mht","mhtml","svg","xsl","xslt",NULL};
    if (kind && !strcmp(kind, "shebang-script")) return 1;
    if (!last[0]) return 1;                                              /* no extension: could be anything */
    if (in_set(last, data_only)) return 0;
    return in_set(last, SCRIPT_EXT) || in_set(last, SOURCE_EXT) || in_set(last, web) || !strcmp(last, "pyc");
}
/* Is the line around position `at` a download command? */
static int line_downloads(const uint8_t *s, size_t n, size_t at) {
    static const char *verbs[] = {"downloadstring","downloadfile","downloaddata","invoke-webrequest","invoke-restmethod",
                                  "iwr ","irm ","curl","wget","bitsadmin","start-bitstransfer",NULL};
    size_t a = at, b = at;
    while (a > 0 && s[a - 1] != '\n') a--;
    while (b < n && s[b] != '\n') b++;
    for (const char **v = verbs; *v; v++) if (ci_find(s + a, b - a, 0, *v) >= 0) return 1;
    return 0;
}
/* Does every web address in this script point to a well-known official
 * software site (over https)? Install scripts from those download and run
 * code too; that is worth noting, not an alarm. */
static int downloads_from_known_site(const uint8_t *s, size_t n) {
    static const char *sites[] = {"chocolatey.org","community.chocolatey.org","microsoft.com","aka.ms","dot.net",
        "python.org","nodejs.org","visualstudio.com","npmjs.org","rust-lang.org","rustup.rs","java.com",NULL};
    int urls = 0;
    for (long pos = ci_find(s, n, 0, "http"); pos >= 0; pos = ci_find(s, n, (size_t)pos + 4, "http")) {
        size_t i = (size_t)pos;
        if (ci_at(s, n, i, "https://")) i += 8;
        else if (ci_at(s, n, i, "http://")) return 0;                     /* plain http: anyone on the way can swap it */
        else continue;
        if (!line_downloads(s, n, (size_t)pos)) continue;          /* a link in a comment or a help text */
        char host[128];
        size_t k = 0;
        while (i < n && k < sizeof host - 1 && (is_alpha(s[i]) || is_digit(s[i]) || s[i] == '.' || s[i] == '-')) host[k++] = (char)lc(s[i++]);
        host[k] = 0;
        int ok = 0;
        for (const char **d = sites; *d && !ok; d++) {
            size_t hl = strlen(host), dl = strlen(*d);
            ok = hl >= dl && !strcmp(host + hl - dl, *d) && (hl == dl || host[hl - dl - 1] == '.');
        }
        if (!ok) return 0;
        urls++;
    }
    return urls > 0;
}

/* PowerShell and Windows tools often save scripts as UTF-16. Squash that
 * to plain bytes so the same checks see the same text. NULL if not UTF-16. */
static uint8_t *from_utf16(const uint8_t *s, size_t n, size_t *out_n) {
    size_t start = 0;
    if (n >= 2 && s[0] == 0xff && s[1] == 0xfe) start = 2;
    else {
        if (n < 64) return NULL;
        for (size_t i = 1; i < 64; i += 2) if (s[i]) return NULL;   /* ASCII text in UTF-16: every second byte is 0 */
        for (size_t i = 0; i < 64; i += 2) if (!s[i]) return NULL;
    }
    uint8_t *t = (uint8_t *)xmalloc((n - start) / 2 + 1);
    size_t k = 0;
    for (size_t i = start; i + 1 < n; i += 2) t[k++] = s[i + 1] ? '?' : s[i];
    *out_n = k;
    return t;
}

/* An Office macro that starts by itself AND runs commands or downloads: a macro dropper.
 * The words are read from the macro storage (names and strings survive compression). */
static void macro_dropper(zc_report *rep, const char *name, const uint8_t *s, size_t n) {
    static const char *autos[] = {"AutoOpen","Auto_Open","Document_Open","Workbook_Open","AutoExec",NULL};
    static const char *acts[] = {"Shell","WScript.Shell","PowerShell","URLDownloadToFile","XMLHTTP","cmd /c","mshta",NULL};
    const char *a = NULL, *b = NULL;
    for (const char **k = autos; *k && !a; k++) if (ci_has(s, n, *k)) a = *k;
    for (const char **k = acts; *k && !b; k++) if (ci_has(s, n, *k)) b = *k;
    if (!a || !b) return;
    evidence(rep, "Macro starts by itself ('%s') and runs commands or downloads ('%s')", a, b);
    threat_hint(rep, "Macro malware (Office downloader)",
                "As soon as macros are enabled it runs commands, usually to download and install other malware.");
    add_finding(rep, ZC_CRITICAL, "combined-evidence", "Office macro that runs by itself and starts commands or downloads", name);
}

/* Does this text run something risky: fetch from the internet, decode, or start a shell? */
static int risky_command(const uint8_t *s, size_t n) {
    static const char *words[] = {"curl","wget","powershell","iwr ","invoke-webrequest","node -e","node -r","eval(","child_process",
        "base64","http://","https://","| sh","|sh","| bash","bash -c","start-process","certutil","mshta","bitsadmin",NULL};
    for (const char **w = words; *w; w++) if (ci_has(s, n, *w)) return 1;
    return 0;
}
/* Downloaded text handed straight to a shell or interpreter */
static int pipes_to_shell(const uint8_t *s, size_t n) {
    static const char *w[] = {"| sh","|sh","| bash","|bash","| node","|node","| python","iex","invoke-expression",NULL};
    int fetch = ci_has(s, n, "curl") || ci_has(s, n, "wget") || ci_has(s, n, "http") || ci_has(s, n, "iwr");
    for (const char **k = w; *k && fetch; k++) if (ci_has(s, n, *k)) return 1;
    return 0;
}
/* Project files that run commands by themselves: npm install hooks in
 * package.json, and VS Code tasks that start when the folder is opened.
 * Fake "coding test" repositories use both to infect developers. */
static void check_autorun_config(zc_report *rep, const char *name, const uint8_t *s, size_t n) {
    const char *base = strrchr(name, '/');
    base = base ? base + 1 : name;
    if (!strcmp(base, "package.json")) {
        static const char *hooks[] = {"\"preinstall\"", "\"install\"", "\"postinstall\"", "\"prepare\"", NULL};
        for (const char **h = hooks; *h; h++) {
            long at = find_at(s, n, *h);
            if (at < 0) continue;
            size_t a = (size_t)at, e = a;
            while (e < n && s[e] != '\n') e++;
            if (!risky_command(s + a, e - a)) continue;     /* "node-gyp rebuild", "husky": normal */
            char *q = quote_at(s, n, a, e);
            evidence(rep, "%s", q);
            free(q);
            add_findingf(rep, ZC_HIGH, "install-hook", name,
                "package.json runs a risky command automatically on 'npm install' (%.*s hook)", (int)strlen(*h) - 2, *h + 1);
            if (pipes_to_shell(s + a, e - a)) {
                q = quote_at(s, n, a, e);
                evidence(rep, "%s", q);
                free(q);
                threat_hint(rep, "Downloader (malicious package install script)",
                            "The moment you run 'npm install', it downloads code from the internet and runs it.");
                add_finding(rep, ZC_CRITICAL, "download-and-run", "Install script downloads code and runs it straight away", name);
            }
            return;
        }
    }
    size_t nl = strlen(name);
    if (nl >= 18 && !strcmp(name + nl - 18, ".vscode/tasks.json") && ci_has(s, n, "folderopen")) {
        long at = ci_find(s, n, 0, "folderopen");
        char *q = quote_at(s, n, (size_t)at, (size_t)at + 10);
        int bad = risky_command(s, n);
        if (bad) {
            size_t a, b;
            char *c = pattern_spot(risky_command, s, n, &a, &b) ? quote_at(s, n, a, b) : xstrdup("");
            evidence(rep, "%s\n%s", q, c);
            free(c);
            threat_hint(rep, "Downloader (editor auto-run task)",
                        "Downloads or runs hidden code as soon as you open the folder in Visual Studio Code.");
        } else evidence(rep, "%s", q);
        free(q);
        add_finding(rep, bad ? ZC_HIGH : ZC_MEDIUM, "auto-run-task",
            bad ? "VS Code task runs a risky command as soon as the folder is opened" : "VS Code task runs by itself when the folder is opened", name);
        if (bad && pipes_to_shell(s, n)) {
            evidence(rep, "runOn: folderOpen + a command that downloads code and runs it");
            threat_hint(rep, "Downloader (editor auto-run task)", "Opening the folder in VS Code downloads code from the internet and runs it.");
            add_finding(rep, ZC_CRITICAL, "download-and-run", "Opening the folder in VS Code downloads code and runs it", name);
        }
    }
}

static const char *check_content(zc_report *rep, const char *name, const uint8_t *sample, size_t slen, const extlist *e, int library) {
    const char *kind = sniff(sample, slen < 16 ? slen : 16);
    const char *last = e->n ? e->v[e->n - 1] : "";
    char hex[64];
    hex_bytes(sample, slen < 8 ? slen : 8, hex, sizeof hex);

    if (exec_magic(kind)) {
        int native = in_set(last, NATIVE_CODE_EXT) || in_set(last, EXECUTABLE_EXT) || in_set(last, SHORTCUT_EXT) ||
                     so_versioned(e) || (e->n > 1 && !strcmp(e->v[e->n - 2], "so"));
        if (!native) {
            zc_sev sev = (!last[0] || in_set(last, DECOY_EXT)) ? ZC_CRITICAL : ZC_HIGH;
            char up[32]; upper(kind, up, sizeof up);
            evidence(rep, "First bytes: %s (the start of a %s program), but the name ends in '.%s'", hex, up, last[0] ? last : "(nothing)");
            add_findingf(rep, sev, "disguised-executable", name, "Content is a %s executable but the name says '.%s'", up, last[0] ? last : "(none)");
        } else if (!strcmp(kind, "lnk") && strcmp(last, "lnk")) {
            evidence(rep, "First bytes: %s (the start of a Windows shortcut), but the name ends in '.%s'", hex, last);
            add_finding(rep, ZC_CRITICAL, "disguised-executable", "Windows shortcut (LNK) content with a different extension", name);
        }
    }
    if (kind && !strcmp(kind, "shebang-script") && in_set(last, DECOY_EXT)) {
        char *q = quote_at(sample, slen, 0, 2);
        evidence(rep, "%s", q);
        free(q);
        add_finding(rep, library ? ZC_LOW : ZC_MEDIUM, "disguised-script", "File starts with '#!' (a script) but is not named as one", name);
    }

    /* text saved as UTF-16 is checked as plain text */
    uint8_t *narrow = NULL;
    size_t nlen = 0;
    if (!kind && (narrow = from_utf16(sample, slen, &nlen)) != NULL) {
        sample = narrow; slen = nlen;
        kind = sniff(sample, slen < 16 ? slen : 16);
    }

    if (kind && !strcmp(kind, "ole")) {
        static const char *marks[] = {"_VBA_PROJECT", "VBA\0", "Macros", NULL};
        static const size_t lens[] = {12, 4, 6};
        for (int i = 0; marks[i]; i++) {
            const uint8_t *hit = mem_find(sample, slen, marks[i], lens[i]);
            if (!hit) continue;
            static const char *office[] = {"doc","dot","xls","xlt","xla","ppt","pot","pps","pub","msg","rtf","",NULL};
            int doc = in_set(last, office) || in_set(last, DECOY_EXT);
            evidence(rep, "Macro storage '%.*s' found at byte offset 0x%zX", (int)strlen(marks[i]), marks[i], (size_t)(hit - sample));
            if (doc) {
                add_finding(rep, ZC_HIGH, "ole-macros", "Legacy Office/OLE file containing VBA macros", name);
                macro_dropper(rep, name, sample, slen);
            }
            else add_findingf(rep, ZC_LOW, "ole-macros", name, "A .%s file with macro storage (tools such as Visual Studio keep macros like this)", last);
            break;
        }
    }
    if (kind && !strcmp(kind, "rtf")) {
        static const char *marks[] = {"\\objdata", "\\objupdate", "\\objocx", NULL};
        for (int i = 0; marks[i]; i++) {
            long at = find_at(sample, slen, marks[i]);
            if (at < 0) continue;
            evidence(rep, "RTF control word '%s' at byte offset 0x%lX", marks[i], (unsigned long)at);
            add_finding(rep, ZC_HIGH, "rtf-object", "RTF document with embedded OLE objects (common exploit carrier)", name);
            break;
        }
    }
    if (kind && !strcmp(kind, "pdf")) {
        int js = has_token_cs(sample, slen, "/JavaScript") || has_token_cs(sample, slen, "/JS");
        int launch = has_token_cs(sample, slen, "/Launch");
        if (launch) {
            long at = find_at(sample, slen, "/Launch");
            char *q = quote_at(sample, slen, (size_t)at, (size_t)at + 7);
            evidence(rep, "/Launch at byte offset 0x%lX, %s", (unsigned long)at, q);
            free(q);
            add_finding(rep, ZC_HIGH, "pdf-launch", "PDF with a /Launch action (can start programs)", name);
        }
        if (js) {
            long at = find_at(sample, slen, "/JavaScript");
            if (at < 0) at = find_at(sample, slen, "/JS");
            char *q = quote_at(sample, slen, (size_t)at, (size_t)at + 3);
            evidence(rep, "JavaScript at byte offset 0x%lX, %s", (unsigned long)at, q);
            free(q);
            add_finding(rep, ZC_MEDIUM, "pdf-javascript", "PDF contains JavaScript", name);
        }
        int open_act = has_token_cs(sample, slen, "/OpenAction"), aa = has_token_cs(sample, slen, "/AA");
        if ((open_act || aa) && (js || launch || has_token_cs(sample, slen, "/URI"))) {
            const char *t = open_act ? "/OpenAction" : "/AA";
            long at = find_at(sample, slen, t);
            evidence(rep, "%s (runs when opened) at byte offset 0x%lX", t, (unsigned long)(at < 0 ? 0 : at));
            add_finding(rep, ZC_MEDIUM, "pdf-autoaction", "PDF runs an action automatically when opened", name);
            if (launch) {
                evidence(rep, "%s together with /Launch: the program starts as the PDF opens", t);
                threat_hint(rep, "Malicious PDF (dropper)", "Starts a program or command on your PC as soon as the PDF is opened.");
                add_finding(rep, ZC_CRITICAL, "combined-evidence", "PDF starts a program by itself when it is opened", name);
            }
        }
        if (has_token_cs(sample, slen, "/EmbeddedFile")) {
            evidence(rep, "/EmbeddedFile at byte offset 0x%lX", (unsigned long)find_at(sample, slen, "/EmbeddedFile"));
            add_finding(rep, ZC_LOW, "pdf-embedded-file", "PDF has embedded files", name);
        }
    }
    /* a shortcut is only as dangerous as what it starts */
    if (!strcmp(last, "lnk") || (kind && !strcmp(kind, "lnk"))) {
        char cmdline[256];
        const char *cmd = lnk_command(sample, slen, cmdline, sizeof cmdline);
        if (cmd) {
            evidence(rep, "Shortcut target and arguments: %s", cmdline);
            add_findingf(rep, ZC_HIGH, "shortcut-runs-command", name, "Shortcut that starts %s: a common way to run hidden commands", cmd);
            if (risky_command((const uint8_t *)cmdline, strlen(cmdline)) || ci_has((const uint8_t *)cmdline, strlen(cmdline), "-enc")) {
                evidence(rep, "Shortcut target and arguments: %s", cmdline);
                threat_hint(rep, "Downloader (shortcut/LNK)", "Double-clicking it downloads and starts a program from the internet, hidden from you.");
                add_finding(rep, ZC_CRITICAL, "download-and-run", "Shortcut that downloads or runs hidden code when double-clicked", name);
            }
        }
    }
    if (!strcmp(last, "desktop")) {
        long at = ci_find(sample, slen, 0, "exec=");
        if (at >= 0) {
            size_t e2 = (size_t)at;
            while (e2 < slen && sample[e2] != '\n') e2++;
            if (risky_command(sample + at, e2 - (size_t)at)) {
                char *q = quote_at(sample, slen, (size_t)at, e2);
                evidence(rep, "%s", q);
                free(q);
                threat_hint(rep, "Downloader (launcher file)", "Opening the launcher runs a command that downloads or runs hidden code.");
                add_finding(rep, ZC_HIGH, "shortcut-runs-command", "Linux launcher file that runs a risky command", name);
            }
        }
    }
    if (!strcmp(last, "url") && (ci_has(sample, slen, "url=file:") || ci_has(sample, slen, "url=\\\\"))) {
        long at = ci_find(sample, slen, 0, "url=");
        char *q = quote_at(sample, slen, (size_t)(at < 0 ? 0 : at), (size_t)(at < 0 ? 0 : at) + 4);
        evidence(rep, "%s", q);
        free(q);
        add_finding(rep, ZC_HIGH, "shortcut-to-file-share", "Internet shortcut that points to a file or network share instead of a website", name);
    }
    int scrambled = 0;
    if (in_set(last, SCRIPT_EXT) || in_set(last, SOURCE_EXT) || (kind && !strcmp(kind, "shebang-script"))) {
        char *why = looks_obfuscated(sample, slen);
        scrambled = why != NULL;
        if (why) {
            evidence(rep, "%s", why);
            free(why);
            add_finding(rep, library ? ZC_LOW : ZC_MEDIUM, "obfuscated-script", "Script code is deliberately scrambled or encoded, so you can't read what it does", name);
        }
    }
    check_autorun_config(rep, name, sample, slen);

    int skip = kind && (!strcmp(kind, "pdf") || !strcmp(kind, "ole") || archive_magic(kind) || exec_magic(kind));
    if (!runnable_text(last, kind)) skip = 1;
    int stealer = 0;
    char stealer_ev[200];
    if (!skip) {                                   /* a script that goes after browser passwords and wallets */
        char *ev = stealer_ev;
        if ((stealer = zc_stealer_text(sample, slen, ev, sizeof stealer_ev)) != 0) {
            evidence(rep, "%s", ev);
            add_finding(rep, library ? ZC_MEDIUM : ZC_HIGH, "steals-browser-data",
                "Script names the places where browsers and wallets keep passwords, cookies and keys: what password stealers go after", name);
        }
    }      /* a .txt or .xml that mentions PowerShell can't run it */
    int known_source = downloads_from_known_site(sample, slen);
    if (!skip) {
        int hits = 0;
        sbuf seen = {0};                            /* the techniques found, for the combined finding */
        for (size_t i = 0; i < NPATS && hits < 5; i++) {
            const script_pat *sp = &SCRIPT_PATTERNS[i];
            static const char *vba_src[] = {"bas","cls","frm","vba","vbs","vbe",NULL};
            if (sp->fn == pat_automacro && !in_set(last, vba_src)) continue;   /* web pages and docs talk about AutoOpen too */
            if (!sp->fn(sample, slen)) continue;
            char *q = pattern_quote(sp->fn, sample, slen);
            evidence(rep, "%s%s", q, narrow ? " (file is saved as UTF-16 text)" : "");
            if (known_source) {
                add_findingf(rep, ZC_LOW, "script-indicator", name, "Code pattern: %s (from a well-known official site)", sp->desc);
            } else if (library && (!in_set(last, SCRIPT_EXT) || !strcmp(last, "js"))) {   /* a code library's own source mentioning it */
                add_findingf(rep, ZC_LOW, "script-indicator", name, "Code pattern in a software package's source: %s", sp->desc);
            } else if (((report_priv *)rep->priv)->big && sp->sev == ZC_MEDIUM) {
                /* one admin-style command in one of many files of a software package: a note */
                add_findingf(rep, ZC_LOW, "script-indicator", name, "Code pattern in a large software package: %s", sp->desc);
            } else {
                threat_hint(rep, sp->type, sp->harm);
                add_findingf(rep, sp->sev, "script-indicator", name, "Suspicious code pattern: %s", sp->desc);
            }
            sb_printf(&seen, "%s- %s: %s", hits ? "\n" : "", sp->desc, q);
            free(q);
            hits++;
        }
        /* one odd line can be innocent; several attacker techniques together are not */
        if (!library && !known_source) {
            int runs_it = ci_has(sample, slen, ".run") || ci_has(sample, slen, "start ") || ci_has(sample, slen, "start-process") ||
                          ci_has(sample, slen, "shellexecute");
            if ((pat_wsh_download(sample, slen) || pat_certutil(sample, slen) || pat_bitsadmin(sample, slen)) && runs_it) {
                int (*dl)(const uint8_t *, size_t) = pat_wsh_download(sample, slen) ? pat_wsh_download
                                                   : pat_certutil(sample, slen) ? pat_certutil : pat_bitsadmin;
                char *d = pattern_quote(dl, sample, slen);
                long at = ci_find(sample, slen, 0, ".run");
                if (at < 0) at = ci_find(sample, slen, 0, "start");
                if (at < 0) at = ci_find(sample, slen, 0, "shellexecute");
                char *x = quote_at(sample, slen, (size_t)(at < 0 ? 0 : at), (size_t)(at < 0 ? 0 : at) + 4);
                evidence(rep, "Downloads: %s\nRuns it: %s", d, x);
                free(d); free(x);
                add_finding(rep, ZC_CRITICAL, "download-and-run", "Downloads a file from the internet and starts it: this is how droppers work", name);
            } else if (pat_iex(sample, slen) && pat_iwr(sample, slen)) {
                char *d = pattern_quote(pat_iwr, sample, slen), *x = pattern_quote(pat_iex, sample, slen);
                evidence(rep, "Downloads: %s\nRuns it: %s", d, x);
                free(d); free(x);
                add_finding(rep, ZC_CRITICAL, "download-and-run", "Downloads code from the internet and runs it straight away: this is how droppers work", name);
            } else if (hits >= 2 || (pat_vss(sample, slen) && backup_wipes(sample, slen) >= 2)) {
                int ransom = pat_vss(sample, slen), shell = pat_devtcp(sample, slen) || pat_netcat(sample, slen);
                evidence(rep, "%s", seen.s ? seen.s : "");
                threat_hint(rep, ransom ? "Ransomware" : shell ? "Backdoor (reverse shell)" : "Downloader / dropper",
                            ransom ? "Deletes backups and runs attacker commands: the steps ransomware takes before it encrypts your files."
                            : shell ? "Opens a remote command line for an attacker, with other attack steps around it."
                            : "Fetches, unpacks or runs hidden code using several attacker tricks at once.");
                add_finding(rep, ransom ? ZC_CRITICAL : ZC_HIGH, "combined-evidence",
                    ransom ? "Several commands that destroy backups in one file: ransomware does this before encrypting"
                           : "Several attacker techniques in one file: honest scripts rarely need these together", name);
            }
            if (stealer && (scrambled || hits)) {
                evidence(rep, "%s; plus %s", stealer_ev, scrambled ? "scrambled code" : "code that downloads or runs more code");
                threat_hint(rep, "Infostealer (password stealer)",
                            "Hidden code that collects your saved passwords, browser sessions and crypto wallets and sends them to the attacker.");
                add_finding(rep, ZC_CRITICAL, "combined-evidence",
                            "Script goes after saved passwords and wallets AND hides or fetches code: a password stealer", name);
            }
            if (interactive_revshell(sample, slen) || pat_py_revshell(sample, slen)) {
                char *q = pattern_quote(pat_py_revshell(sample, slen) ? pat_py_revshell : pat_devtcp, sample, slen);
                evidence(rep, "%s", q);
                free(q);
                threat_hint(rep, "Backdoor (reverse shell)", "Gives someone on the internet a live command line on your computer, with your rights.");
                add_finding(rep, ZC_CRITICAL, "reverse-shell", "Connects a command shell to a remote computer: a backdoor", name);
            }
        }
        free(seen.s);
    }
    free(narrow);
    return kind;
}

static int script_hits(const uint8_t *s, size_t n) {
    for (size_t i = 0; i < NPATS; i++) if (SCRIPT_PATTERNS[i].fn(s, n)) return 1;
    return 0;
}

typedef struct { uint64_t start, end; const char *name; } range_t;
static int cmp_range(const void *a, const void *b) {
    const range_t *x = (const range_t *)a, *y = (const range_t *)b;
    if (x->start != y->start) return x->start < y->start ? -1 : 1;
    if (x->end != y->end) return x->end < y->end ? -1 : 1;
    return strcmp(x->name, y->name);
}

/* Low-level checks: overlapping entries, local/central name mismatch,
 * data before or after the zip, script in the archive comment. */
static void scan_raw_structure(zc_report *rep, zsrc *src, const zarchive *a, const char *prefix, const char *arch) {
    char hb[32];
    uint64_t size = src->size, first = size;
    range_t *ranges = (range_t *)xmalloc((a->n + 1) * sizeof(range_t));
    size_t nr = 0;
    for (size_t i = 0; i < a->n; i++) {
        const zentry *z = &a->e[i];
        if (z->hdr_off < first) first = z->hdr_off;
        uint8_t hdr[30];
        if (src_read(src, z->hdr_off, hdr, 30) < 30 || memcmp(hdr, "PK\x03\x04", 4)) {
            char *nm = strfmt("%s%s", prefix, z->disp);
            add_finding(rep, ZC_HIGH, "bad-local-header", "Central directory points to an invalid local header", nm);
            free(nm);
            continue;
        }
        size_t nlen = rd16(hdr + 26), xlen = rd16(hdr + 28);
        uint8_t *lname = (uint8_t *)xmalloc(nlen + 1);
        size_t got = src_read(src, z->hdr_off + 30, lname, nlen);
        int same = got == z->rawlen && !memcmp(lname, z->raw, got);
        if (!same) {
            char *c1 = decode_cp437(lname, got), *c2 = decode_utf8(lname, got);
            same = !strcmp(c1, z->name) || !strcmp(c2, z->name);
            free(c1); free(c2);
        }
        if (!same) {
            char *shown = decode_utf8(lname, got < 80 ? got : 80);
            char *nm = strfmt("%s%s", prefix, z->disp);
            add_findingf(rep, ZC_CRITICAL, "header-name-mismatch", nm,
                 "Local header name '%s' differs from the central directory: different tools would extract different files", shown);
            free(shown); free(nm);
        }
        free(lname);
        ranges[nr].start = z->hdr_off;
        ranges[nr].end = z->hdr_off + 30 + nlen + xlen + z->csize;
        ranges[nr].name = z->name;
        nr++;
    }
    qsort(ranges, nr, sizeof(range_t), cmp_range);
    size_t overlaps = 0, ov = 0;
    for (size_t i = 0; i + 1 < nr; i++) if (ranges[i + 1].start < ranges[i].end) { if (!overlaps) ov = i; overlaps++; }
    if (overlaps)
        evidence(rep, "'%s' at byte 0x%llX..0x%llX overlaps '%s' starting at 0x%llX", ranges[ov].name,
                 (unsigned long long)ranges[ov].start, (unsigned long long)ranges[ov].end, ranges[ov + 1].name,
                 (unsigned long long)ranges[ov + 1].start);
    free(ranges);
    if (overlaps)
        add_findingf(rep, ZC_CRITICAL, "overlapping-entries", arch,
             "%zu entries share or overlap compressed data (overlapping-file zip bomb or parser confusion)", overlaps);

    if (a->n && first > 0) {
        uint8_t pre[16];
        size_t got = src_read(src, 0, pre, first < 16 ? (size_t)first : 16);
        const char *kind = sniff(pre, got);
        char hx[64];
        hex_bytes(pre, got < 8 ? got : 8, hx, sizeof hx);
        evidence(rep, "Bytes 0..0x%llX come before the zip starts; first bytes: %s", (unsigned long long)first, hx);
        if (kind && !strcmp(kind, "pe"))
            add_findingf(rep, ZC_HIGH, "prepended-executable", arch,
                 "%s of Windows executable code before the zip data (self-extracting or polyglot file)", hsize(first, hb));
        else
            add_findingf(rep, ZC_MEDIUM, "prepended-data", arch, "%s of unknown data before the first entry (polyglot file)", hsize(first, hb));
    }

    uint64_t tail_len = size < 65557 ? size : 65557;
    uint8_t *tail = (uint8_t *)xmalloc((size_t)tail_len + 1);
    size_t tl = src_read(src, size - tail_len, tail, (size_t)tail_len);
    long pos = -1;
    for (size_t i = tl >= 4 ? tl - 3 : 0; i-- > 0;) if (!memcmp(tail + i, "PK\x05\x06", 4)) { pos = (long)i; break; }
    if (pos >= 0 && (size_t)pos + 22 <= tl) {
        size_t clen = rd16(tail + pos + 20);
        long extra = (long)tl - (long)((size_t)pos + 22 + clen);
        if (extra > 0) {
            const uint8_t *after = tail + pos + 22 + clen;
            zc_sev sev = (extra > 1024 || sniff(after, (size_t)extra)) ? ZC_MEDIUM : ZC_LOW;
            add_findingf(rep, sev, "trailing-data", arch, "%s of data after the end of the archive", hsize((uint64_t)extra, hb));
        }
        size_t have = tl - ((size_t)pos + 22);
        if (clen > have) clen = have;
        if (clen && script_hits(tail + pos + 22, clen)) {
            sbuf q = {0};
            sb_puts(&q, "Zip comment: ");
            put_clean(&q, tail + pos + 22, 0, clen > 200 ? 200 : clen);
            if (clen > 200) sb_puts(&q, "...");
            evidence(rep, "%s", q.s);
            free(q.s);
            add_finding(rep, ZC_HIGH, "comment-script", "Archive comment contains script-like code", arch);
        }
    }
    free(tail);
}

/* reading one entry, in memory, with hard caps */
typedef struct {
    scanctx *cx;
    const zentry *z;
    const char *name;
    zc_sha256 sha;
    uint32_t crc;
    uint64_t produced;
    size_t slen;
    uint8_t *buf; size_t blen, bcap; int keep, decided;
    int size_lie, truncated, budget_stop, cancel;
} sink_t;

static int sink_out(void *u, const uint8_t *p, size_t n) {
    sink_t *s = (sink_t *)u;
    zc_report *rep = s->cx->rep;
    char hb[32];
    if (cancelled(s->cx)) { s->cancel = 1; return 1; }
    if (!s->decided) {                 /* only nested zips need the full bytes */
        s->decided = 1;
        int zip = n >= 4 && (!memcmp(p, "PK\x03\x04", 4) || !memcmp(p, "PK\x05\x06", 4));
        int program = n >= 2 && p[0] == 'M' && p[1] == 'Z';   /* programs are read whole to check their signature */
        if (!zip && !program) s->keep = 0;
    }
    s->produced += n;
    s->cx->budget += n;
    zc_sha256_update(&s->sha, p, n);
    s->crc = zc_crc32(s->crc, p, n);
    if (s->slen < ZC_CONTENT_SCAN_BYTES) {
        size_t take = ZC_CONTENT_SCAN_BYTES - s->slen < n ? (size_t)(ZC_CONTENT_SCAN_BYTES - s->slen) : n;
        memcpy(s->cx->sample + s->slen, p, take);
        s->slen += take;
    }
    if (s->keep) {
        if (s->blen + n <= ZC_MAX_NESTED_ARCHIVE) {
            if (s->blen + n > s->bcap) {
                s->bcap = (s->blen + n) * 2;
                if (s->bcap > ZC_MAX_NESTED_ARCHIVE) s->bcap = ZC_MAX_NESTED_ARCHIVE;
                s->buf = (uint8_t *)xrealloc(s->buf, s->bcap);
            }
            memcpy(s->buf + s->blen, p, n);
            s->blen += n;
        } else {
            s->keep = 0; free(s->buf); s->buf = NULL; s->blen = s->bcap = 0;
        }
    }
    if (s->produced > s->z->fsize + ZC_CHUNK) {
        add_findingf(rep, ZC_CRITICAL, "size-lie", s->name,
             "Entry decompresses to more than its declared size (%s): header is forged", hsize(s->z->fsize, hb));
        s->size_lie = 1;
        return 1;
    }
    if (s->produced >= ZC_MAX_ENTRY_READ) {
        add_findingf(rep, ZC_LOW, "entry-truncated", s->name, "Only the first %s were scanned", hsize(ZC_MAX_ENTRY_READ, hb));
        s->truncated = 1;
        return 1;
    }
    if (s->cx->budget >= ZC_MAX_TOTAL_READ) { s->budget_stop = 1; return 1; }
    return 0;
}

static void emit_entry(zc_report *rep, const zentry *z, const char *name, const char *prefix, int depth, size_t index, size_t total, int on_disk) {
    char mod[24];
    int y = (z->ddate >> 9) + 1980, mo = (z->ddate >> 5) & 15, d = z->ddate & 31;
    int hh = z->dtime >> 11, mi = (z->dtime >> 5) & 63;
    snprintf(mod, sizeof mod, "%04d-%02d-%02d %02d:%02d", y, mo, d, hh, mi);
    size_t nl = strlen(z->name);
    zc_entry_event ev = {name, prefix, depth, (int)index, (int)total, z->fsize, z->csize,
                         nl && z->name[nl - 1] == '/', (z->flags & 1) != 0, mod, on_disk};
    emit(rep, ZC_EV_ENTRY, &ev);
}

static int ends_with_ci(const char *s, const char *suffix) {
    size_t n = strlen(s), k = strlen(suffix);
    if (k > n) return 0;
    for (size_t i = 0; i < k; i++) if (lc((unsigned char)s[n - k + i]) != lc((unsigned char)suffix[i])) return 0;
    return 1;
}

static char *strip_chars_right(const char *s, const char *chars) {
    size_t n = strlen(s);
    while (n && strchr(chars, s[n - 1])) n--;
    return strndup_x(s, n);
}

/* ---- judging a program by what's inside it ----
 *
 * Having a program in a download is a fact, not a verdict. What counts:
 *   - who signed it, and whether the file still matches the signature
 *   - whether it pretends to be someone else (fake company, fake system file)
 *   - whether it hides its code (packing) or carries a hidden program
 *   - what it is able to do (inject into other programs, download, keylog...)
 * A trusted signature switches off the "hiding" and "able to" warnings,
 * because honest software does those things too. Disguises always count. */

typedef struct {
    int is_program;     /* a Windows program or DLL (PE) */
    int dll;
    int trusted;        /* signed, intact, publisher trusted (or not checkable here, see zc_pe.h) */
    char signer[128];   /* who signed it, "" if nobody */
    char detail[160];   /* short line for the file list */
    char *facts;        /* details pane, malloc'd */
} program_t;

static int word_ci(const char *text, const char *word) {     /* whole-word, case-insensitive */
    size_t n = strlen(text), k = strlen(word);
    for (size_t i = 0; i + k <= n; i++) {
        size_t j = 0;
        while (j < k && lc((unsigned char)text[i + j]) == lc((unsigned char)word[j])) j++;
        if (j < k) continue;
        if ((i == 0 || !is_alpha((unsigned char)text[i - 1])) && (i + k == n || !is_alpha((unsigned char)text[i + k]))) return 1;
    }
    return 0;
}

/* Big names that malware likes to pretend to be. */
static const char *BIG_VENDORS[] = {"Microsoft","Google","Adobe","Apple","Mozilla","Zoom","Oracle","Intel","NVIDIA","AMD",
    "Cisco","Dropbox","Slack","Skype","WhatsApp","Telegram","Facebook","Meta","Amazon","PayPal","LinkedIn","Logitech",
    "Realtek","VMware","Citrix","Avast","Kaspersky","Symantec","Norton","McAfee","ESET","Bitdefender","AnyDesk",
    "TeamViewer","Discord","Spotify","Valve","Steam",NULL};
static const char *WINDOWS_PROGRAMS[] = {"svchost.exe","explorer.exe","lsass.exe","csrss.exe","winlogon.exe","rundll32.exe",
    "powershell.exe","cmd.exe","conhost.exe","taskhost.exe","taskhostw.exe","services.exe","smss.exe","dllhost.exe",
    "spoolsv.exe","wininit.exe","regsvr32.exe","mshta.exe","wscript.exe","msiexec.exe",NULL};

static int lower_in_set(const char *s, const char **set) {
    char low[128];
    size_t i = 0;
    for (; s[i] && i < sizeof low - 1; i++) low[i] = (char)lc((unsigned char)s[i]);
    low[i] = 0;
    return in_set(low, set);
}

static void judge_program(zc_report *rep, const char *name, const char *last, const zc_pe_info *pe, program_t *out) {
    int sig_ok = pe->sig == ZC_SIG_TRUSTED && !pe->sig_hidden;   /* only a publisher Windows vouches for counts */
    out->trusted = sig_ok;
    const char *what = pe->dll ? "DLL" : "program";

    if (pe->broken) {
        evidence(rep, "Program header check failed: %s", pe->broken_why);
        add_findingf(rep, ZC_MEDIUM, "broken-program", name,
            "Looks like a Windows %s, but %s. Real software doesn't look like this: it's damaged, or a decoy", what, pe->broken_why);
        return;
    }

    /* 1. the signature */
    if (pe->sig_hidden) {
        /* Windows still says "valid signature", but the extra bytes aren't covered by it */
        evidence(rep, "%s", pe->ev_sighidden);
        threat_hint(rep, "Trojan (payload hidden in a signed file)",
                    "A genuine signed file has been used as a carrier: code hidden in its signature area can be read and run by a loader next to it, while the file still looks validly signed.");
        add_findingf(rep, ZC_HIGH, "data-hidden-in-signature", name,
            "Signed by %s, but %llu extra bytes are hidden inside the signature block, where the signature doesn't cover them", pe->signer,
            (unsigned long long)pe->sig_hidden);
    }
    if (pe->padded) {
        evidence(rep, "%s", pe->ev_padded);
        threat_hint(rep, "Inflated file (scanner evasion)",
                    "Blown up with filler so it's too big for many virus scanners and upload checks, which skip large files.");
        add_finding(rep, sig_ok ? ZC_MEDIUM : ZC_HIGH, "padded-program",
                    "Inflated with megabytes of filler, a trick to get past scanners that skip big files", name);
    }
    switch (pe->sig) {
    case ZC_SIG_TRUSTED:
        if (sig_ok) add_good(rep, "trusted-publisher", name, "Signed by %s, and Windows trusts that publisher", pe->signer);
        break;
    case ZC_SIG_UNVERIFIED:
        add_findingf(rep, ZC_INFO, "signed", name,
            "Signed by '%s' and unchanged since signing (whether that publisher is real is only checked on Windows)", pe->signer);
        break;
    case ZC_SIG_TAMPERED:
        if (pe->ev_sig[0]) evidence(rep, "%s", pe->ev_sig);
        add_findingf(rep, ZC_HIGH, "signature-tampered", name,
            "Signed by %s, but the file was changed after signing: someone altered it", pe->signer);
        break;
    case ZC_SIG_BROKEN:
        evidence(rep, "Signature check: %s", pe->sig_note);
        add_findingf(rep, ZC_HIGH, "bad-signature", name, "Its digital signature is not genuine: %s", pe->sig_note);
        break;
    case ZC_SIG_UNTRUSTED:
        add_findingf(rep, ZC_LOW, "untrusted-signature", name, "Signed by '%s', but %s", pe->signer, pe->sig_note);
        break;
    case ZC_SIG_EXPIRED:
        add_findingf(rep, ZC_LOW, "expired-signature", name, "Signed by %s, but %s", pe->signer, pe->sig_note);
        break;
    case ZC_SIG_UNCHECKED:
        break;
    case ZC_SIG_NONE:
        if (!pe->dll)
            add_finding(rep, ZC_LOW, "unsigned-program",
                "Not digitally signed, so you can't tell who made it. Many free tools are unsigned; big companies sign theirs", name);
        break;
    }

    /* 2. pretending to be someone else */
    for (const char **v = BIG_VENDORS; *v && !pe->dll; v++) {   /* DLLs: too many honest open-source builds of vendor libraries */
        if (!word_ci(pe->company, *v)) continue;
        int signed_by_them = (pe->sig == ZC_SIG_TRUSTED || pe->sig == ZC_SIG_UNVERIFIED) && word_ci(pe->signer, *v);
        if (signed_by_them) break;                              /* it really is them */
        evidence(rep, "Version info: CompanyName = '%s', ProductName = '%s'. Signature: %s%s%s",
                 pe->company, pe->product, zc_sig_name(pe->sig), pe->signer[0] ? ", signer: " : "", pe->signer);
        add_findingf(rep, ZC_HIGH, "impersonation", name,
            "Says it was made by '%s', but it isn't signed by %s. Real %s software is signed", pe->company, *v, *v);
        break;
    }
    if (!sig_ok && (lower_in_set(pe->original, WINDOWS_PROGRAMS) || lower_in_set(pe->internal, WINDOWS_PROGRAMS))) {
        evidence(rep, "Version info: OriginalFilename = '%s', InternalName = '%s', CompanyName = '%s'. Signature: %s",
                 pe->original, pe->internal, pe->company, zc_sig_name(pe->sig));
        add_findingf(rep, ZC_HIGH, "fake-system-file", name,
            "Calls itself '%s', a part of Windows, but it isn't signed by Microsoft", pe->original[0] ? pe->original : pe->internal);
    }
    if (!sig_ok && (!strcmp(last, "scr") || !strcmp(last, "pif") || !strcmp(last, "com") || !strcmp(last, "cpl")))
        add_findingf(rep, ZC_MEDIUM, "rare-program-type", name,
            "A .%s file is a program, an old trick to make it look like something else; real software almost never comes as .%s", last, last);

    if (sig_ok) return;            /* trusted software is allowed to be packed and powerful */

    /* DLLs are libraries: what they're able to do is only a note. A planted
     * DLL is caught by the side-loading rules instead. */
    zc_sev able = pe->dll ? ZC_LOW : ZC_MEDIUM;
    int in_library = ((report_priv *)rep->priv)->library;   /* debuggers and tools inside a code library */

    /* 3. hiding its code (.NET code is not machine code, so its randomness says nothing) */
    int packed = pe->packer[0] || (!pe->dotnet && pe->code_entropy >= 7.2) || (pe->caps & ZC_CAP_LOADER);
    if (packed) {
        if (pe->packer[0]) evidence(rep, "%s%s%s", pe->ev_packer, pe->ev_entropy[0] ? "; " : "", pe->ev_entropy);
        else if (pe->caps & ZC_CAP_LOADER) evidence(rep, "%s; %s", pe->ev_cap[5], pe->ev_entropy[0] ? pe->ev_entropy : "only a tiny import table, so its real functions are looked up at run time");
        else evidence(rep, "%s", pe->ev_entropy);
        if (pe->packer[0])
            add_findingf(rep, able, "packed", name, "Packed with %s, which hides its real code from scanners. Some honest tools do this; most malware does", pe->packer);
        else
            add_finding(rep, able, "packed", "Its code is compressed or encrypted, which hides what it does from scanners", name);
    } else if (pe->wx_section) {
        evidence(rep, "%s", pe->ev_wx);
        add_finding(rep, ZC_LOW, "writable-code", "Has code that rewrites itself while running (unusual for normal programs)", name);
    }
    if (pe->ep_outside) {
        evidence(rep, "%s", pe->ev_entry);
        add_finding(rep, ZC_LOW, "odd-entry-point", "Starts running from outside its code section, a sign of tampering or packing", name);
    }
    if (!strcmp(pe->overlay_kind, "another program")) {
        evidence(rep, "A second program header (MZ) starts at byte offset 0x%llX, after the program ends (%llu bytes appended)",
                 (unsigned long long)pe->overlay_off, (unsigned long long)pe->overlay);
        add_finding(rep, ZC_MEDIUM, "hidden-program", "Carries another program hidden at its end", name);
    }

    /* 4. what it is able to do */
    int risky = 0;
    if (pe->caps & (ZC_CAP_INJECT | ZC_CAP_HOLLOW)) {
        if ((pe->caps & ZC_CAP_INJECT) && (pe->caps & ZC_CAP_HOLLOW)) evidence(rep, "Injection: %s\nHollowing: %s", pe->ev_cap[0], pe->ev_cap[1]);
        else evidence(rep, "%s", (pe->caps & ZC_CAP_INJECT) ? pe->ev_cap[0] : pe->ev_cap[1]);
        add_findingf(rep, (pe->dll || in_library) ? ZC_LOW : ZC_HIGH, "process-injection", name, "Can write its code into other running programs (%s): how malware hides inside normal programs", pe->cap_apis);
        risky = 1;
    }
    if (pe->caps & ZC_CAP_KEYLOG) {
        /* big GUI programs hook the keyboard for shortcuts; a small program that polls
         * every key (GetAsyncKeyState) is what keyloggers look like */
        zc_sev keys = (strstr(pe->ev_cap[3], "GetAsyncKeyState") || pe->n_imports < 250) ? able : ZC_LOW;
        if (pe->caps & ZC_CAP_SCREEN) evidence(rep, "%s\nScreen capture: %s", pe->ev_cap[3], pe->ev_cap[6]);
        else evidence(rep, "%s", pe->ev_cap[3]);
        add_findingf(rep, keys, "keyboard-watching", name, "Can watch what you type (%s)", pe->cap_apis);
        risky = 1;
    }
    if (pe->caps & ZC_CAP_PASSWORDS) {
        evidence(rep, "%s", pe->ev_cap[4]);
        add_finding(rep, able, "password-access", "Can unlock passwords saved by Windows and browsers (CryptUnprotectData)", name);
        risky = 1;
    }
    if (pe->caps & ZC_CAP_DOWNLOAD) {
        evidence(rep, "%s", pe->ev_cap[2]);
        add_finding(rep, able, "downloads-files", "Downloads files from the internet straight to disk (URLDownloadToFile), typical of droppers", name);
        risky = 1;
    }
    /* what it carries inside: the targets of a stealer, the notes of ransomware */
    if (pe->caps & ZC_CAP_STEALER) {
        evidence(rep, "%s", pe->ev_cap[8]);
        add_finding(rep, pe->dll ? ZC_LOW : in_library ? ZC_MEDIUM : ZC_HIGH, "steals-browser-data",
                    "Contains the locations of other programs' saved passwords, cookies and crypto wallets: what password stealers go after", name);
        risky = 1;
    }
    if (pe->caps & ZC_CAP_RANSOM) {
        evidence(rep, "%s", pe->ev_cap[9]);
        add_finding(rep, pe->dll ? ZC_LOW : in_library ? ZC_MEDIUM : ZC_HIGH, "ransomware-text",
                    "Contains commands that delete Windows backups or a ransom message: what ransomware carries", name);
        risky = 1;
    }
    if ((pe->caps & ZC_CAP_STEALER) && (pe->caps & ZC_CAP_PASSWORDS) && !pe->dll && !in_library) {
        evidence(rep, "%s\n%s", pe->ev_cap[8], pe->ev_cap[4]);
        threat_hint(rep, "Infostealer (password stealer)",
                    "Knows where browsers and wallets keep passwords and can decrypt them: it reads them and sends them to the attacker.");
        add_finding(rep, ZC_CRITICAL, "combined-evidence", "Unsigned program that knows where saved passwords are AND can decrypt them: a password stealer", name);
    }
    /* 5. together: unsigned + hidden code + a risky ability is what malware looks like */
    if (packed && risky && !pe->dll) {
        /* the abilities say what kind of malware it is */
        const char *type = "Trojan", *harm = "Hides its code and has abilities used to take over or spy on a computer.";
        if (pe->caps & ZC_CAP_RANSOM) { type = "Ransomware"; harm = "Hidden code carrying ransomware commands: it can encrypt your files and delete the backups that would bring them back."; }
        else if (pe->caps & (ZC_CAP_PASSWORDS | ZC_CAP_STEALER)) { type = "Infostealer (password stealer)"; harm = "Hidden code that can read the passwords, cookies and card details saved on this computer and send them off."; }
        else if (pe->caps & ZC_CAP_KEYLOG) { type = "Keylogger / spyware"; harm = "Hidden code that can record what you type and see on screen."; }
        else if (pe->caps & (ZC_CAP_INJECT | ZC_CAP_HOLLOW)) { type = "Trojan / RAT (injector)"; harm = "Hidden code that hides inside other running programs, often to give an attacker remote control."; }
        else if (pe->caps & ZC_CAP_DOWNLOAD) { type = "Downloader trojan"; harm = "Hidden code that downloads and installs more malware."; }
        evidence(rep, "Unsigned + %s + %s", pe->packer[0] ? pe->ev_packer : "code that looks encrypted",
                 pe->cap_apis[0] ? pe->cap_apis : "risky imports");
        threat_hint(rep, type, harm);
        add_finding(rep, ZC_CRITICAL, "combined-evidence", "Unsigned, hides its code AND has risky abilities: this combination is typical of malware", name);
    }
}

/* Look at one file's content as a program. buf/len: what we have in memory
 * (the whole file if it was small enough); size: the real size; fp: the file
 * on disk, if there is one. */
int (*zc_test_trust)(const char *name, char *signer, size_t size) = NULL;

static void inspect_program(zc_report *rep, const char *name, const char *last, const char *kind,
                            const uint8_t *buf, size_t len, uint64_t size, FILE *fp, program_t *out) {
    memset(out, 0, sizeof *out);
    if (!kind || strcmp(kind, "pe")) {
        /* a program file we can't look inside (installer database, Linux/Mac program...) */
        if (in_set(last, EXECUTABLE_EXT) && strcmp(last, "jar") && strcmp(last, "class") && strcmp(last, "apk"))
            add_findingf(rep, ZC_LOW, "program-not-checked", name,
                "A .%s program this tool can't look inside, so its maker and signature are unknown", last);
        return;
    }
    zc_pe_info pe;
    zc_pe_analyze(buf, len, size, fp, &pe);
    if (zc_test_trust && zc_test_trust(name, pe.signer, sizeof pe.signer)) { pe.sig_present = 1; pe.sig = ZC_SIG_TRUSTED; }
    out->is_program = 1;
    if (pe.sig_present) snprintf(out->signer, sizeof out->signer, "%s", pe.signer);
    out->dll = pe.dll;
    out->facts = zc_pe_facts(&pe);
    if (pe.broken) snprintf(out->detail, sizeof out->detail, "broken %s", pe.dll ? "DLL" : "program");
    else if (pe.sig_present) snprintf(out->detail, sizeof out->detail, "%s %s, signed by %s (%s)", pe.cpu, pe.dll ? "DLL" : "program",
                                      pe.signer, zc_sig_name(pe.sig));
    else snprintf(out->detail, sizeof out->detail, "%s %s, not signed", pe.cpu, pe.dll ? "DLL" : "program");
    judge_program(rep, name, last, &pe, out);
}

/* Package members: what sits next to what. JobGuard's side-loading and decoy
 * rules look at a whole archive (or folder) at once, so we collect the files
 * as we go and judge them together at the end. */
typedef struct {
    char *name;      /* as shown, with any nesting prefix */
    char *dir;       /* lowercased folder part, "" at the top */
    char *stem;      /* lowercased file name without its last extension */
    char *base;      /* file name as shown */
    char *last;      /* last extension */
    int program, dll, doc;
    int trusted;     /* a program/DLL with a good signature */
    char signer[128]; /* who signed it, "" if nobody */
    uint64_t size;
} member_t;
typedef struct { member_t *v; size_t n, cap; } memberlist;

static const char *PROGRAM_EXT[] = {"exe","scr","com","pif","cpl","msi",NULL};
static const char *DLL_EXT[] = {"dll","ocx",NULL};
static const char *DOC_EXT[] = {"pdf","doc","docx","xls","xlsx","ppt","pptx","txt","rtf","odt","ods","csv",NULL};

static void members_add(memberlist *m, const char *name, const char *kind, int pe_dll, int trusted, const char *signer, uint64_t size) {
    if (m->n == m->cap) { m->cap = m->cap ? m->cap * 2 : 32; m->v = (member_t *)xrealloc(m->v, m->cap * sizeof(member_t)); }
    member_t *x = &m->v[m->n++];
    memset(x, 0, sizeof *x);
    x->name = xstrdup(name);
    x->size = size;
    x->trusted = trusted;
    snprintf(x->signer, sizeof x->signer, "%s", signer ? signer : "");
    char *norm = replace_bs(name);
    char *slash = strrchr(norm, '/');
    x->base = xstrdup(slash ? slash + 1 : norm);
    x->dir = slash ? strndup_x(norm, (size_t)(slash - norm)) : xstrdup("");
    for (char *c = x->dir; *c; c++) *c = (char)lc((unsigned char)*c);
    extlist e = exts(norm);
    x->last = xstrdup(e.n ? e.v[e.n - 1] : "");
    x->stem = xstrdup(x->base);
    for (char *c = x->stem; *c; c++) *c = (char)lc((unsigned char)*c);
    char *dot = strrchr(x->stem, '.');
    if (dot && dot != x->stem) *dot = 0;
    int pe = kind && !strcmp(kind, "pe");
    x->dll = in_set(x->last, DLL_EXT) || (pe && pe_dll);
    x->program = !x->dll && (in_set(x->last, PROGRAM_EXT) ||
                 (pe && !in_set(x->last, NATIVE_CODE_EXT)));   /* a PE wearing a .jpg is a program too */
    static const char *software_docs[] = {"readme","license","licence","copying","notice","thirdpartynotices",
        "third-party-notices","changelog","changes","authors","credits","install","history","news","contributing","eula",NULL};
    x->doc = in_set(x->last, DOC_EXT) && !pe && !in_set(x->stem, software_docs);
    exts_free(&e);
    free(norm);
}
static void members_free(memberlist *m) {
    for (size_t i = 0; i < m->n; i++) {
        free(m->v[i].name); free(m->v[i].dir); free(m->v[i].stem); free(m->v[i].base); free(m->v[i].last);
    }
    free(m->v);
    memset(m, 0, sizeof *m);
}

/* Does this text mention a recruitment word? "EXP_Role_Information" -> "role". */
static int word_in(const char *text, const char **words, char *found, size_t fsize) {
    char tok[64];
    size_t n = 0;
    for (const char *p = text;; p++) {
        int c = (unsigned char)*p;
        int alpha = is_alpha(c);
        if (alpha && n < sizeof tok - 1) { tok[n++] = (char)lc(c); continue; }
        if (n) {
            tok[n] = 0;
            for (const char **w = words; *w; w++)
                if (!strcmp(tok, *w)) { if (found) snprintf(found, fsize, "%.31s", tok); return 1; }
            n = 0;
        }
        if (!c) return 0;
    }
}
static const char *LURE_WORDS[] = {"role","roles","job","jobs","position","vacancy","vacancies","recruit","recruiter",
    "recruiting","recruitment","hiring","hire","offer","interview","salary","compensation","resume","cv","candidate",
    "applicant","application","jd","onboarding","career","careers","opportunity","employment","assessment","linkedin",
    "hr","benefits","payroll","headhunter","talent",NULL};
static const char *DOC_WORDS[] = {"document","documents","doc","docs","pdf","information","info","details","description",
    "invoice","resume","cv","letter","report","statement","contract","form","brief","offer","role","job","salary",
    "overview","presentation","brochure","scan","scanned","agreement","proposal","receipt","payment","requirements","jd",NULL};

static const char *system_dll_kind(const char *base) {
    static const char *vc[] = {"msvcp140.dll","msvcp140_1.dll","msvcp140_2.dll","vcruntime140.dll","vcruntime140_1.dll",
        "msvcr100.dll","msvcr110.dll","msvcr120.dll","msvcp100.dll","msvcp110.dll","msvcp120.dll","ucrtbase.dll",
        "concrt140.dll","vccorlib140.dll","msvcp140_app.dll","vcruntime140_app.dll",NULL};
    static const char *office[] = {"appvisvsubsystems32.dll","appvisvsubsystems64.dll","c2r32.dll","c2r64.dll","mso.dll",
        "mso20win32client.dll","mso30win32client.dll","mso40uiwin32client.dll",NULL};
    static const char *sys[] = {"version.dll","winmm.dll","dbghelp.dll","cryptbase.dll","wtsapi32.dll","userenv.dll",
        "uxtheme.dll","dwmapi.dll","winhttp.dll","wininet.dll","iphlpapi.dll","dnsapi.dll","netapi32.dll","secur32.dll",
        "sspicli.dll","propsys.dll","profapi.dll","dbgcore.dll","mscoree.dll","wer.dll","faultrep.dll","edputil.dll",
        "dxgi.dll","d3d11.dll","libcurl.dll","kernel32.dll","user32.dll","ntdll.dll","shell32.dll","advapi32.dll",
        "ws2_32.dll","comctl32.dll","oleaut32.dll","rpcrt4.dll",NULL};
    char low[128];
    size_t i = 0;
    for (; base[i] && i < sizeof low - 1; i++) low[i] = (char)lc((unsigned char)base[i]);
    low[i] = 0;
    if (in_set(low, vc)) return "Visual C++ runtime library";
    if (in_set(low, office)) return "Microsoft Office / App-V component";
    if (in_set(low, sys)) return "Windows system library";
    return NULL;
}

/* The rules that need to see a whole package at once (from JobGuard):
 * side-loading layouts, runtime DLL names, decoy documents, recruitment lures
 * and programs named like documents. `archive` is 0 for a lone file. */
static void package_rules(zc_report *rep, const memberlist *m, const char *pkg_name, int archive) {
    char word[32] = "";
    int lure = archive && pkg_name && word_in(pkg_name, LURE_WORDS, word, sizeof word);
    /* "Offer_Letter.pdf" next to the program. Only near the top of a small
     * package: big software has docs like "job_control.txt" deep inside. */
    for (size_t i = 0; i < m->n && archive && !lure && m->n <= 40; i++) {
        const member_t *x = &m->v[i];
        int depth = 0;
        for (const char *c = x->dir; *c; c++) depth += *c == '/';
        if ((x->doc || x->program) && depth <= 1 && word_in(x->stem, LURE_WORDS, word, sizeof word)) lure = 1;
    }

    for (size_t i = 0; i < m->n; i++) {
        const member_t *x = &m->v[i];
        char dw[32];
        if (x->program && (!x->trusted || lure) && word_in(x->stem, DOC_WORDS, dw, sizeof dw)) {
            evidence(rep, "File name: %s (a program, ending in .%s, whose name contains '%s')", x->base, x->last, dw);
            add_findingf(rep, ZC_MEDIUM, "program-named-like-document", x->name,
                         "A program with a document-like name (it says '%s'): it wants to be mistaken for a file you'd open", dw);
        }
        if (x->program && lure) {    /* even trusted software is odd here; unsigned software is the classic lure */
            evidence(rep, "Job-offer word '%s' in %s; program: %s (%s)", word,
                     pkg_name && word_in(pkg_name, LURE_WORDS, dw, sizeof dw) ? "the package name" : "a file name next to it",
                     x->base, x->trusted ? "signed by a trusted publisher" : "not signed by a trusted publisher");
            add_findingf(rep, ZC_HIGH, "recruitment-lure", x->name,
                         "Program inside a recruitment-themed package (the name mentions '%s'): recruiters never need you to run a program", word);
            if (x->trusted) {
                /* a genuine signature here is camouflage: side-loading attacks ship a real signed
                 * program that loads the attacker's DLL, so the good sign must not reassure */
                evidence(rep, "'%s' is genuinely signed by %s, inside a job-offer package ('%s')", x->base, x->signer, word);
                threat_hint(rep, "DLL side-loading loader / Trojan",
                            "Attackers ship a real, signed program because people and antivirus trust it; when it starts it loads the attacker's code from the files next to it.");
                add_findingf(rep, ZC_HIGH, "signed-camouflage", x->name,
                    "A genuinely signed program (%s) sent as part of a job offer: real signed programs are the usual cover for side-loading attacks",
                    x->signer);
            } else {
                evidence(rep, "Unsigned program '%s' + job-offer word '%s'", x->base, word);
                threat_hint(rep, "Fake job offer (developer-targeting trojan)",
                            "Running it as a 'coding test' or 'interview task' installs malware, typically one that steals passwords, browser sessions and crypto wallets.");
                add_finding(rep, ZC_HIGH, "combined-evidence",
                            "An unsigned program sent as part of a job offer: exactly how fake-recruiter attacks start", x->name);
            }
        }
    }
    if (!archive) return;

    /* In a job-offer package a genuine signature reassures nobody (on the program or
     * on its DLLs): take every "trusted publisher" good sign back. */
    int has_program = 0;
    for (size_t i = 0; i < m->n; i++) has_program |= m->v[i].program;
    for (size_t k = 0; lure && has_program && k < rep->nfindings; k++) {
        zc_finding *g = &rep->findings[k];
        if (!g->good || strcmp(g->check, "trusted-publisher")) continue;
        g->good = 0;
        char *old = g->message;
        g->message = strfmt("%s, but in a job-offer package that proves nothing: side-loading attacks use real signed files on purpose", old);
        free(old);
    }
    /* per folder inside the package */
    for (size_t i = 0; i < m->n; i++) {
        int first = 1;
        for (size_t j = 0; j < i; j++) if (!strcmp(m->v[j].dir, m->v[i].dir)) { first = 0; break; }
        if (!first) continue;
        const char *dir = m->v[i].dir;
        size_t programs = 0, dlls = 0, docs = 0, sysdlls = 0, unsigned_dlls = 0, signed_programs = 0;
        sbuf dll_names = {0};
        for (size_t j = 0; j < m->n; j++) {
            const member_t *x = &m->v[j];
            if (strcmp(x->dir, dir)) continue;
            programs += x->program;
            signed_programs += x->program && x->trusted;
            docs += x->doc && strcmp(x->last, "txt") && strcmp(x->last, "csv");   /* a decoy is a PDF or Office file */
            if (x->dll) {
                if (dlls < 6) { if (dlls) sb_puts(&dll_names, ", "); sb_puts(&dll_names, x->base); }
                else if (dlls == 6) sb_puts(&dll_names, ", ...");
                dlls++;
                /* a Microsoft name without Microsoft's signature, or signed by somebody else */
                int foreign = !x->trusted || (system_dll_kind(x->base) && !strstr(x->signer, "Microsoft"));
                if (system_dll_kind(x->base) && foreign) sysdlls++;
                if (foreign) unsigned_dlls++;
            }
        }
        if (programs && dlls) {
            /* if every DLL is properly signed, none of them can be a planted one */
            int risky = ((lure || docs || sysdlls) && unsigned_dlls > 0) || lure;   /* in a job-offer package any DLL counts */
            for (size_t j = 0; j < m->n; j++) {
                const member_t *x = &m->v[j];
                if (strcmp(x->dir, dir) || !x->program) continue;
                if (risky) {
                    evidence(rep, "Folder '%s': program %s next to %zu DLL(s): %s; %zu of them not signed by a trusted publisher%s",
                             dir[0] ? dir : "(top level)", x->base, dlls, dll_names.s, unsigned_dlls,
                             sysdlls ? ", including copies named like Windows files" : "");
                    add_findingf(rep, ZC_HIGH, "dll-sideloading", x->name,
                        "DLL side-loading layout: this program is packaged with %zu DLL(s) (%s). Windows loads DLLs from the "
                        "program's own folder first, so a planted DLL runs with the program's trust", dlls, dll_names.s);
                }
                else
                    add_findingf(rep, ZC_LOW, "bundled-dlls", x->name,
                        "Program shipped with its own DLLs (%s): normal for software, risky if you didn't expect software", dll_names.s);
            }
            for (size_t j = 0; j < m->n; j++) {
                const member_t *x = &m->v[j];
                const char *kind = x->dll && !strcmp(x->dir, dir) ? system_dll_kind(x->base) : NULL;
                if (!kind || (x->trusted && strstr(x->signer, "Microsoft"))) continue;
                if (x->trusted) evidence(rep, "File name: %s (same as the %s); this copy is signed by '%s', not Microsoft", x->base, kind, x->signer);
                else evidence(rep, "File name: %s (same as the %s); this copy is not signed by Microsoft", x->base, kind);
                add_findingf(rep, ZC_MEDIUM, "system-dll-name", x->name,
                             "'%s' is the name of a %s, but this copy isn't signed by Microsoft like the real one: "
                             "a planted DLL is how side-loading works", x->base, kind);
            }
        }
        /* The whole side-loading kit: a program (often genuinely signed, as cover) with DLLs
         * next to it, sent as a job offer or beside a decoy document. */
        if (programs && dlls && (lure || docs) && (signed_programs || unsigned_dlls)) {
            for (size_t j = 0; j < m->n; j++) {
                const member_t *x = &m->v[j];
                if (strcmp(x->dir, dir) || !x->program) continue;
                evidence(rep, "%s%s next to %zu DLL(s): %s%s%s", x->base, x->trusted ? " (genuinely signed, used as cover)" : "",
                         dlls, dll_names.s ? dll_names.s : "", lure ? "; job-offer package" : "", docs ? "; decoy document beside it" : "");
                threat_hint(rep, "DLL side-loading loader / Trojan",
                            "Starting the program makes it load the attacker's DLL from the same folder, so malware runs inside a trusted program and often installs a backdoor or password stealer.");
                add_finding(rep, ZC_CRITICAL, "combined-evidence",
                            "Side-loading kit: a program with its own DLLs, sent as a job offer or next to a decoy document", x->name);
                break;
            }
        }
        free(dll_names.s);
        /* "Offer.exe" next to "Offer.pdf": the document is the decoy */
        for (size_t j = 0; j < m->n; j++) {
            const member_t *x = &m->v[j];
            int in_library = strstr(x->dir, "node_modules") != NULL;     /* example.js next to example.txt in a code library */
            int real_program = x->program || in_set(x->last, SHORTCUT_EXT) ||
                               (in_set(x->last, SCRIPT_EXT) && script_risk(x->last) >= ZC_MEDIUM && !in_library);
            if (strcmp(x->dir, dir) || !real_program) continue;
            for (size_t k = 0; k < m->n; k++) {
                const member_t *d = &m->v[k];
                if (k == j || strcmp(d->dir, dir) || !in_set(d->last, DECOY_EXT) || !strcmp(d->last, "zip") || !strcmp(d->last, "rar") ||
                    !strcmp(d->last, "html") || !strcmp(d->last, "htm")) continue;
                if (!strcmp(d->stem, x->stem)) {
                    evidence(rep, "Same name, different type: %s (runs code) and %s (the decoy)", x->base, d->base);
                    add_findingf(rep, ZC_HIGH, "decoy-pair", x->name,
                        "Program (.%s) sits next to a document with the same name: the document is a decoy to make the program look harmless", x->last);
                    break;
                }
            }
        }
    }
}

static void analyze_zip(scanctx *cx, zsrc *src, int depth, const char *prefix) {
    zc_report *rep = cx->rep;
    char hb[32], hb2[32];
    char *arch = prefix[0] ? strip_chars_right(prefix, "/") : NULL;
    zarchive a; char err[256];
    if (parse_archive(src, &a, err, sizeof err) < 0) {
        if (depth == 0) add_findingf(rep, ZC_HIGH, "malformed", NULL, "Archive is corrupt or deliberately malformed: %s", err);
        else add_findingf(rep, ZC_MEDIUM, "nested-corrupt", arch, "Nested archive is not readable: %s", err);
        archive_free(&a); free(arch);
        return;
    }
    if (depth == 0) rep->entries = (long)a.n;
    scan_raw_structure(rep, src, &a, prefix, arch);

    zset names = {0};
    uint64_t total_declared = 0;
    for (size_t i = 0; i < a.n; i++) {
        char *key = replace_bs(a.e[i].name);
        for (char *c = key; *c; c++) *c = (char)lc((unsigned char)*c);
        if (!zset_add(&names, key)) {
            char *nm = strfmt("%s%s", prefix, a.e[i].disp);
            add_finding(rep, ZC_HIGH, "duplicate-name", "Same file name appears more than once (later copy may silently replace earlier one)", nm);
            free(nm);
        }
        free(key);
        total_declared += a.e[i].fsize;
    }
    zset_free(&names);
    /* A Java package (jar, war, apk...) is made of .class files: flagging each
     * one says nothing. We judge the package once instead, by its manifest. */
    int java = 0, java_runnable = 0;
    int wheel = 0;
    for (size_t i = 0; i < a.n; i++) {
        java |= !strcmp(a.e[i].name, "META-INF/MANIFEST.MF") || !strcmp(a.e[i].name, "classes.dex");
        wheel |= ends_with_ci(a.e[i].name, ".dist-info/RECORD") || strstr(a.e[i].name, "node_modules/") != NULL ||
                 (!strchr(a.e[i].name, '/') && ends_with_ci(a.e[i].name, ".nuspec"));   /* a NuGet package */
    }
    int library = java ? 2 : wheel ? 1 : 0;
    report_priv *rp = (report_priv *)rep->priv;
    rp->library = library != 0;
    rp->big = a.n > 50;
    rp->node = rp->software = 0;
    for (size_t i = 0; i < a.n; i++) {
        const char *b = strrchr(a.e[i].name, '/');
        if (!strcmp(b ? b + 1 : a.e[i].name, "package.json")) rp->node = 1;
        if (ends_with_ci(a.e[i].name, ".exe") || ends_with_ci(a.e[i].name, ".dll")) rp->software = 1;
    }
    if (a.n > ZC_MAX_ENTRIES) {     /* big software packages do have this many files */
        char c1[32], c2[32];
        commas((double)a.n, c1, sizeof c1); commas((double)ZC_MAX_ENTRIES, c2, sizeof c2);
        add_findingf(rep, library ? ZC_LOW : ZC_HIGH, "too-many-entries", arch, "%s entries (limit %s): possible zip bomb / DoS", c1, c2);
    }
    memberlist pkg = {0};
    uint64_t size = src->size;
    if (total_declared > ZC_MAX_TOTAL_UNCOMPRESSED)
        add_findingf(rep, ZC_CRITICAL, "zip-bomb-size", arch, "Declared uncompressed size is %s from a %s archive", hsize(total_declared, hb), hsize(size, hb2));
    if (size && (double)total_declared / (double)size > ZC_RATIO_MALICIOUS && total_declared > 50ULL * 1024 * 1024) {
        char c[48]; commas((double)total_declared / (double)size, c, sizeof c);
        add_findingf(rep, ZC_CRITICAL, "zip-bomb-ratio", arch, "Overall compression ratio %s:1 (%s -> %s)", c, hsize(size, hb), hsize(total_declared, hb2));
    }

    for (size_t index = 0; index < a.n; index++) {
        if (cancelled(cx)) break;
        const zentry *z = &a.e[index];
        char *name = strfmt("%s%s", prefix, z->disp);
        emit_entry(rep, z, name, prefix, depth, index, a.n, 0);
        check_name(rep, z, prefix, library);
        size_t znl = strlen(z->name);
        if (znl && z->name[znl - 1] == '/') { free(name); continue; }
        char *norm = replace_bs(z->name);
        extlist e = exts(norm);
        free(norm);
        const char *last = e.n ? e.v[e.n - 1] : "";

        if (z->csize && (double)z->fsize / (double)z->csize > ZC_RATIO_SUSPICIOUS && z->fsize > 1024ULL * 1024) {
            double ratio = (double)z->fsize / (double)z->csize;
            /* data files often pack 100:1; past 1000:1 only crafted files go */
            zc_sev sev = (ratio > ZC_RATIO_MALICIOUS && z->fsize > 50ULL * 1024 * 1024) ? ZC_CRITICAL
                       : ratio > ZC_RATIO_MALICIOUS ? ZC_MEDIUM : ZC_LOW;
            char c[48]; commas(ratio, c, sizeof c);
            add_findingf(rep, sev, "high-compression-ratio", name, "Compression ratio %s:1 (%s)", c, hsize(z->fsize, hb));
        }
        if (z->flags & 1) {
            if (dangerous(last) || in_set(last, MACRO_OFFICE_EXT) || in_set(last, ARCHIVE_EXT)) {
                evidence(rep, "Zip entry flag 'encrypted' is set on a .%s file (%s compressed, %s unpacked), so its content can't be checked",
                         last, hsize(z->csize, hb), hsize(z->fsize, hb2));
                add_findingf(rep, ZC_CRITICAL, "encrypted-payload", name, "Password-protected .%s file: a common way to sneak malware past scanners", last);
            } else
                add_finding(rep, ZC_MEDIUM, "encrypted", "Entry is password-protected and cannot be inspected", name);
            check_symlink(rep, z, NULL, 0, prefix);
            members_add(&pkg, name, NULL, 0, 0, NULL, z->fsize);
            exts_free(&e); free(name);
            continue;
        }
        if (cx->budget >= ZC_MAX_TOTAL_READ) {
            add_finding(rep, ZC_MEDIUM, "scan-budget", "Scan stopped early: total decompressed data limit reached", name);
            exts_free(&e); free(name);
            break;
        }

        /* open the entry the way zipfile.open does */
        uint8_t lh[30];
        const char *open_err = NULL;
        char open_msg[600];
        uint64_t data_start = 0;
        if (src_read(src, z->hdr_off, lh, 30) != 30) open_err = "Truncated file header";
        else if (memcmp(lh, "PK\x03\x04", 4)) open_err = "Bad magic number for file header";
        else {
            size_t ln = rd16(lh + 26), lx = rd16(lh + 28);
            uint8_t *lname = (uint8_t *)xmalloc(ln + 1);
            size_t got = src_read(src, z->hdr_off + 30, lname, ln);
            char *ldec = decode_name(lname, got, rd16(lh + 6));
            if (z->flags & 0x20) open_err = "compressed patched data (flag bit 5)";
            else if (z->flags & 0x40) open_err = "strong encryption (flag bit 6)";
            else if (strcmp(ldec, z->name)) {
                snprintf(open_msg, sizeof open_msg, "File name in directory '%.200s' and header '%.200s' differ.", z->name, ldec);
                open_err = open_msg;
            }
            free(ldec); free(lname);
            data_start = z->hdr_off + 30 + ln + lx;
        }
        if (open_err) {
            if (strstr(open_err, "flag bit")) add_findingf(rep, ZC_LOW, "unsupported-compression", name, "Cannot inspect: %s", open_err);
            else if (strstr(open_err, "file header")) { /* already reported as bad-local-header */ }
            else add_findingf(rep, ZC_HIGH, "malformed-entry", name, "Entry could not be read: %s", open_err);
            exts_free(&e); free(name);
            continue;
        }
        if (z->method != 0 && z->method != 8) {
            static const struct { int m; const char *n; } MN[] = {{12, "bzip2"}, {14, "LZMA"}, {9, "deflate64"}, {93, "zstandard"}, {95, "xz"}, {99, "AES encryption"}};
            const char *mn = NULL;
            for (size_t k = 0; k < sizeof MN / sizeof *MN; k++) if (MN[k].m == z->method) mn = MN[k].n;
            if (mn) add_findingf(rep, ZC_LOW, "unsupported-compression", name, "Cannot inspect: %s compression is not supported", mn);
            else add_findingf(rep, ZC_LOW, "unsupported-compression", name, "Cannot inspect: compression method %u is not supported", (unsigned)z->method);
            exts_free(&e); free(name);
            continue;
        }

        sink_t s;
        memset(&s, 0, sizeof s);
        s.cx = cx; s.z = z; s.name = name;
        zc_sha256_init(&s.sha);
        s.keep = in_set(last, ARCHIVE_EXT) || z->fsize <= ZC_MAX_NESTED_ARCHIVE;
        int rc;
        if (z->method == 0) {
            uint64_t want = z->csize < z->fsize ? z->csize : z->fsize, done = 0;
            uint8_t *chunk = (uint8_t *)xmalloc(ZC_CHUNK);
            rc = ZC_INFLATE_OK;
            while (done < want) {
                size_t n = (size_t)(want - done < ZC_CHUNK ? want - done : ZC_CHUNK);
                size_t got = src_read(src, data_start + done, chunk, n);
                if (got == 0) { rc = ZC_INFLATE_TRUNCATED; break; }
                done += got;
                if (sink_out(&s, chunk, got)) { rc = ZC_INFLATE_STOPPED; break; }
            }
            free(chunk);
        } else {
            inrd *r = (inrd *)xmalloc(sizeof(inrd));
            r->src = src; r->pos = data_start; r->end = data_start + z->csize; r->len = r->i = 0;
            uint64_t produced = 0;
            rc = zc_inflate(in_byte, r, sink_out, &s, &produced);
            free(r);
        }
        if (s.cancel) { free(s.buf); exts_free(&e); free(name); break; }
        if (rc < 0) {
            add_findingf(rep, ZC_HIGH, "malformed-entry", name, "Entry could not be decompressed: %s", zc_inflate_strerror(rc));
            free(s.buf); exts_free(&e); free(name);
            continue;
        }
        char hex[65];
        zc_sha256_hex(&s.sha, hex);
        int crc_bad = 0;
        if (rc == ZC_INFLATE_OK) {
            if (s.crc != z->crc) {
                add_finding(rep, ZC_HIGH, "crc-mismatch", "CRC check failed: content does not match the header (corrupt or tampered)", name);
                crc_bad = 1;
            } else if (s.produced > z->fsize) {
                add_findingf(rep, ZC_HIGH, "size-mismatch", name, "Entry decompresses to %s, more than the %s its header declares",
                     hsize(s.produced, hb), hsize(z->fsize, hb2));
            }
        }
        const uint8_t *sample = cx->sample;
        const char *kind = sniff(sample, s.slen < 16 ? s.slen : 16);
        if (crc_bad) {        /* like zipfile: no content checks on a failed read, but still show what it is */
            members_add(&pkg, name, kind, 0, 0, NULL, z->fsize);
            zc_info_event iv = {name, kind, NULL, sample, s.slen < ZC_PREVIEW_BYTES ? s.slen : ZC_PREVIEW_BYTES, NULL, NULL};
            emit(rep, ZC_EV_INFO, &iv);
            free(s.buf); exts_free(&e); free(name);
            continue;
        }
        int full = s.produced < ZC_MAX_ENTRY_READ;
        if (full) add_hash(rep, name, hex);
        check_symlink(rep, z, sample, s.slen < 4096 ? s.slen : 4096, prefix);
        kind = check_content(rep, name, sample, s.slen, &e, library);
        program_t prog;
        int whole = s.keep && s.buf && s.blen == s.produced && !s.truncated;   /* the whole entry is in memory */
        inspect_program(rep, name, last, kind, whole ? s.buf : sample, whole ? s.blen : s.slen,
                        s.produced, NULL, &prog);
        zc_info_event iv = {name, kind, full ? hex : NULL, sample, s.slen < ZC_PREVIEW_BYTES ? s.slen : ZC_PREVIEW_BYTES,
                            prog.detail[0] ? prog.detail : NULL, prog.facts};
        emit(rep, ZC_EV_INFO, &iv);
        members_add(&pkg, name, kind, prog.dll, prog.trusted, prog.signer, z->fsize);
        free(prog.facts);

        int is_zip = kind && !strcmp(kind, "zip");
        if (kind && archive_magic(kind) && !is_zip)
            add_findingf(rep, ZC_LOW, "nested-archive-unscanned", name, "Nested %s archive (not opened by this tool)", kind);
        if (is_zip) {
            if (!in_set(last, OOXML_EXT)) add_finding(rep, ZC_LOW, "nested-archive", "Archive inside the archive", name);
            if (depth + 1 > cx->max_depth) {
                add_findingf(rep, ZC_HIGH, "deep-nesting", name, "Archives nested more than %d levels deep", cx->max_depth);
            } else if (!s.keep || !s.buf) {
                add_finding(rep, ZC_LOW, "nested-too-large", "Nested archive too large to scan in memory", name);
            } else {
                zsrc inner = {NULL, s.buf, s.blen};
                char *np = strfmt("%s!/", name);
                report_priv saved = *rp;               /* the nested zip sets its own context */
                analyze_zip(cx, &inner, depth + 1, np);
                rp->library = saved.library; rp->big = saved.big; rp->node = saved.node; rp->software = saved.software;
                free(np);
            }
        }
        if (java && !strcmp(z->name, "META-INF/MANIFEST.MF") && ci_has(sample, s.slen, "Main-Class:")) java_runnable = 1;
        size_t rl = strlen(z->name);
        int vba = rl >= 14 && ends_with_ci(z->name, "vbaproject.bin");
        if (vba) {
            /* the macro source is compressed, but names and strings mostly survive: list the telling ones */
            static const char *words[] = {"AutoOpen","Auto_Open","Document_Open","Workbook_Open","AutoExec","Shell",
                "WScript.Shell","PowerShell","URLDownloadToFile","XMLHTTP","CreateObject","Environ","Chr(",NULL};
            sbuf w = {0};
            for (const char **k = words; *k; k++)
                if (ci_has(sample, s.slen, *k)) { sb_puts(&w, w.s ? ", " : ""); sb_puts(&w, *k); }
            char hb3[32];
            evidence(rep, "Macro storage %s (%s)%s%s", z->disp, hsize(z->fsize, hb3), w.s ? ". Words found in the macro code: " : "",
                     w.s ? w.s : "");
            free(w.s);
        }
        if (vba && prefix[0]) {
            char *owner = strip_chars_right(prefix, "!/");
            add_finding(rep, ZC_HIGH, "ooxml-macros", "Office document contains VBA macros (vbaProject.bin)", owner);
            macro_dropper(rep, owner, sample, s.slen);
            free(owner);
        }
        if (vba && !prefix[0]) add_finding(rep, ZC_MEDIUM, "vba-project", "Contains a VBA macro project", name);
        free(s.buf);
        exts_free(&e);
        free(name);
        if (s.budget_stop) continue;
    }
    {
        /* what the package is called: the zip's own file name at the top, the nested zip's name below */
        const char *pkg_name = arch;
        const char *base = rep->path + strlen(rep->path);
        while (base > rep->path && base[-1] != '/' && base[-1] != '\\') base--;
        if (depth == 0 || !pkg_name) pkg_name = base;
        package_rules(rep, &pkg, pkg_name, 1);
    }
    if (java) {
        if (java_runnable)
            add_finding(rep, ZC_LOW, "java-program", "A Java program: with Java installed, double-clicking it runs it. Fine if you expected software", arch);
        else
            add_finding(rep, ZC_LOW, "java-package", "Java code (a library or app package): only open it if you expected software", arch);
    }
    members_free(&pkg);
    archive_free(&a);
    free(arch);
}

/* public entry points */
void *zc_fopen_utf8(const char *path, const char *mode) {
#ifdef _WIN32
    wchar_t wp[32768], wm[16];
    if (!MultiByteToWideChar(CP_UTF8, 0, path, -1, wp, 32768)) return NULL;
    if (!MultiByteToWideChar(CP_UTF8, 0, mode, -1, wm, 16)) return NULL;
    return _wfopen(wp, wm);
#else
    return fopen(path, mode);
#endif
}

static int file_size(FILE *fp, uint64_t *out) {
    if (fseek64(fp, 0, SEEK_END) != 0) return -1;
#ifdef _WIN32
    int64_t n = _ftelli64(fp);
#else
    int64_t n = (int64_t)ftello(fp);
#endif
    if (n < 0) return -1;
    *out = (uint64_t)n;
    return fseek64(fp, 0, SEEK_SET);
}

int zc_sniff_zip_magic(const char *path) {
    FILE *fp = (FILE *)zc_fopen_utf8(path, "rb");
    if (!fp) return 0;
    uint8_t m[4];
    size_t n = fread(m, 1, 4, fp);
    fclose(fp);
    return n == 4 && (!memcmp(m, "PK\x03\x04", 4) || !memcmp(m, "PK\x05\x06", 4));
}

/* What the disk says about a path, without following links. */
typedef struct { int ok, is_dir, is_link; uint64_t size; long long mtime; } finfo;
static finfo stat_path(const char *path) {
    finfo f = {0};
#ifdef _WIN32
    wchar_t *w = widen(path);
    WIN32_FILE_ATTRIBUTE_DATA d;
    if (GetFileAttributesExW(w, GetFileExInfoStandard, &d)) {
        f.ok = 1;
        f.is_dir = (d.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        f.is_link = (d.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        f.size = ((uint64_t)d.nFileSizeHigh << 32) | d.nFileSizeLow;
        uint64_t t = ((uint64_t)d.ftLastWriteTime.dwHighDateTime << 32) | d.ftLastWriteTime.dwLowDateTime;
        f.mtime = (long long)(t / 10000000ULL) - 11644473600LL;
    }
    free(w);
#else
    struct stat st;
    if (lstat(path, &st) == 0) {
        f.ok = 1;
        f.is_dir = S_ISDIR(st.st_mode);
        f.is_link = S_ISLNK(st.st_mode);
        f.size = (uint64_t)st.st_size;
        f.mtime = (long long)st.st_mtime;
    }
#endif
    return f;
}

static const char *base_name(const char *path) {
    const char *b = path + strlen(path);
    while (b > path && b[-1] != '/' && b[-1] != '\\') b--;
    return b;
}

/* Mark-of-the-Web: Windows remembers where a download came from in an
 * alternate data stream. Read-only, at most 8 KiB. */
static char *read_motw(const char *path) {
#ifdef _WIN32
    char *ads = strfmt("%s:Zone.Identifier", path);
    FILE *fp = (FILE *)zc_fopen_utf8(ads, "rb");
    free(ads);
    if (!fp) return NULL;
    char buf[8193];
    size_t n = fread(buf, 1, 8192, fp);
    fclose(fp);
    buf[n] = 0;
    int zone = -1;
    char host[600] = "", ref[600] = "";
    for (char *line = buf, *next; line && *line; line = next) {      /* strtok isn't safe with two scans at once */
        next = strpbrk(line, "\r\n");
        if (next) { *next++ = 0; while (*next == '\r' || *next == '\n') next++; }
        if (!strncmp(line, "ZoneId=", 7)) zone = atoi(line + 7);
        else if (!strncmp(line, "HostUrl=", 8)) snprintf(host, sizeof host, "%.500s", line + 8);
        else if (!strncmp(line, "ReferrerUrl=", 12)) snprintf(ref, sizeof ref, "%.500s", line + 12);
    }
    static const char *zones[] = {"this computer", "the local network", "a trusted site", "the internet", "a restricted site"};
    const char *where = zone >= 0 && zone <= 4 ? zones[zone] : "an unknown zone";
    if (host[0]) return strfmt("Downloaded from %s (%s)", where, host);
    if (ref[0]) return strfmt("Downloaded from %s (via %s)", where, ref);
    return strfmt("Downloaded from %s", where);
#else
    (void)path;
    return NULL;
#endif
}

static zc_report *new_report(const char *path, zc_listener listener, void *user, volatile int *cancel) {
    zc_report *rep = (zc_report *)calloc(1, sizeof(zc_report));
    if (!rep) return NULL;
    rep->priv = calloc(1, sizeof(report_priv));
    rep->path = xstrdup(path);
    rep->listener = listener; rep->user = user; rep->cancel = cancel;
    rep->verdict = ZC_CLEAN;
    rep->av_threats = -1;
    rep->scanned_at = (long long)time(NULL);
    return rep;
}

static void dos_time(long long t, uint16_t *dtime, uint16_t *ddate) {
    time_t tt = (time_t)t;
    struct tm tmv;
#ifdef _WIN32
    if (localtime_s(&tmv, &tt)) memset(&tmv, 0, sizeof tmv);
#else
    if (!localtime_r(&tt, &tmv)) memset(&tmv, 0, sizeof tmv);
#endif
    int y = tmv.tm_year + 1900 - 1980;
    if (y < 0) y = 0;
    *ddate = (uint16_t)((y << 9) | ((tmv.tm_mon + 1) << 5) | tmv.tm_mday);
    *dtime = (uint16_t)((tmv.tm_hour << 11) | (tmv.tm_min << 5) | (tmv.tm_sec / 2));
}

/* One file on disk, checked as a file rather than opened as a zip: the name,
 * the real type behind it, what's inside it. A zip found in a folder is opened
 * at depth 1. `top` is set when this file is the whole scan. */
static void analyze_loose(scanctx *cx, const char *path, const char *name, size_t index, size_t total,
                          memberlist *pkg, int top, int library) {
    zc_report *rep = cx->rep;
    finfo fi = stat_path(path);
    zentry z;
    memset(&z, 0, sizeof z);
    z.raw = (uint8_t *)name; z.rawlen = strlen(name);
    z.name = (char *)name;
    z.disp = display_name(name);
    z.fsize = z.csize = fi.size;
    dos_time(fi.mtime, &z.dtime, &z.ddate);
    emit_entry(rep, &z, z.disp, "", 0, index, total, 1);
    check_name(rep, &z, "", library);

    FILE *fp = (FILE *)zc_fopen_utf8(path, "rb");
    if (!fp) {
        add_finding(rep, ZC_LOW, "unreadable", "Could not open this file to look inside it (in use or no permission)", z.disp);
        free(z.disp);
        return;
    }
    zc_sha256 sh; zc_sha256_init(&sh);
    size_t slen = 0;
    {
        uint8_t *buf = (uint8_t *)xmalloc(1 << 20);
        size_t n;
        while ((n = fread(buf, 1, 1 << 20, fp)) > 0) {
            if (slen < ZC_CONTENT_SCAN_BYTES) {
                size_t take = ZC_CONTENT_SCAN_BYTES - slen < n ? (size_t)(ZC_CONTENT_SCAN_BYTES - slen) : n;
                memcpy(cx->sample + slen, buf, take);
                slen += take;
            }
            zc_sha256_update(&sh, buf, n);
            if (cancelled(cx)) break;
        }
        free(buf);
    }
    char hex[65];
    zc_sha256_hex(&sh, hex);
    add_hash(rep, z.disp, hex);

    char *norm = replace_bs(name);
    extlist e = exts(norm);
    free(norm);
    const char *last = e.n ? e.v[e.n - 1] : "";
    const char *kind = sniff(cx->sample, slen < 16 ? slen : 16);
    int is_zip = kind && !strcmp(kind, "zip");
    if (is_zip && !top) {
        zc_info_event iv = {z.disp, kind, hex, cx->sample, slen < ZC_PREVIEW_BYTES ? slen : ZC_PREVIEW_BYTES, NULL, NULL};
        emit(rep, ZC_EV_INFO, &iv);
        members_add(pkg, z.disp, kind, 0, 0, NULL, fi.size);
        if (cx->max_depth < 1) {
            add_findingf(rep, ZC_HIGH, "deep-nesting", z.disp, "Archives nested more than %d levels deep", cx->max_depth);
        } else {
            zsrc src = {fp, NULL, fi.size};
            char *np = strfmt("%s!/", z.disp);
            analyze_zip(cx, &src, 1, np);
            free(np);
        }
    } else {
        kind = check_content(rep, z.disp, cx->sample, slen, &e, library);
        program_t prog;
        uint8_t *whole = NULL;
        size_t wlen = 0;
        if (kind && !strcmp(kind, "pe")) {      /* read the program (up to 64 MiB) to look at its structure */
            size_t want = fi.size < ZC_MAX_PROGRAM_READ ? (size_t)fi.size : (size_t)ZC_MAX_PROGRAM_READ;
            whole = (uint8_t *)malloc(want ? want : 1);
            if (whole && fseek64(fp, 0, SEEK_SET) == 0) wlen = fread(whole, 1, want, fp);
        }
        inspect_program(rep, z.disp, last, kind, whole && wlen ? whole : cx->sample, whole && wlen ? wlen : slen,
                        fi.size, fp, &prog);
        free(whole);
        zc_info_event iv = {z.disp, kind, hex, cx->sample, slen < ZC_PREVIEW_BYTES ? slen : ZC_PREVIEW_BYTES,
                            prog.detail[0] ? prog.detail : NULL, prog.facts};
        emit(rep, ZC_EV_INFO, &iv);
        members_add(pkg, z.disp, kind, prog.dll, prog.trusted, prog.signer, fi.size);
        free(prog.facts);
        if (kind && archive_magic(kind) && !is_zip)
            add_findingf(rep, ZC_LOW, "archive-unscanned", z.disp, "A %s archive: this tool only opens zips, so its contents were not checked", kind);
        if (top && !strcmp(last, "zip") && !is_zip && !exec_magic(kind))
            add_findingf(rep, ZC_LOW, "not-a-zip", z.disp, "Named .zip but it is not a zip archive (it is %s)", zc_kind_label(kind));
    }
    fclose(fp);
    exts_free(&e);
    free(z.disp);
}

/* Every file under a folder, as '/'-separated paths relative to it, without
 * following links. Stops at `cap`; *more is set if there were more. */
typedef struct { char **v; size_t n, cap; } pathlist;
static void pl_add(pathlist *l, char *s) {
    if (l->n == l->cap) { l->cap = l->cap ? l->cap * 2 : 64; l->v = (char **)xrealloc(l->v, l->cap * sizeof(char *)); }
    l->v[l->n++] = s;
}
static void list_files(const char *root, const char *rel, pathlist *out, size_t cap, int *more, int depth) {
    if (depth > 24) return;
#ifdef _WIN32
    char *pat = strfmt("%s\\%s%s*", root, rel, rel[0] ? "\\" : "");
    for (char *c = pat; *c; c++) if (*c == '/') *c = '\\';
    wchar_t *wp = widen(pat);
    free(pat);
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(wp, &fd);
    free(wp);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        int n = WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, NULL, 0, NULL, NULL);
        char *nm = (char *)xmalloc((size_t)n);
        WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, nm, n, NULL, NULL);
        char *child = rel[0] ? strfmt("%s/%s", rel, nm) : xstrdup(nm);
        free(nm);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { list_files(root, child, out, cap, more, depth + 1); free(child); }
        else if (out->n < cap) pl_add(out, child);
        else { *more = 1; free(child); }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
#else
    char *dir = rel[0] ? strfmt("%s/%s", root, rel) : xstrdup(root);
    DIR *d = opendir(dir);
    if (!d) { free(dir); return; }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char *child = rel[0] ? strfmt("%s/%s", rel, de->d_name) : xstrdup(de->d_name);
        char *full = strfmt("%s/%s", root, child);
        finfo fi = stat_path(full);
        free(full);
        if (!fi.ok || fi.is_link) free(child);
        else if (fi.is_dir) { list_files(root, child, out, cap, more, depth + 1); free(child); }
        else if (out->n < cap) pl_add(out, child);
        else { *more = 1; free(child); }
    }
    closedir(d);
    free(dir);
#endif
}
static int cmp_str(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

#define ZC_MAX_FOLDER_FILES 5000

static void analyze_folder(scanctx *cx, const char *path) {
    zc_report *rep = cx->rep;
    rep->is_folder = 1;
    char *root = xstrdup(path);
    size_t rl = strlen(root);
    while (rl > 1 && (root[rl - 1] == '/' || root[rl - 1] == '\\') && !(rl == 3 && root[1] == ':')) root[--rl] = 0;
    pathlist files = {0};
    int more = 0;
    list_files(root, "", &files, ZC_MAX_FOLDER_FILES, &more, 0);
    if (files.n) qsort(files.v, files.n, sizeof(char *), cmp_str);
    rep->entries = (long)files.n;
    if (more) {
        char c[32]; commas((double)ZC_MAX_FOLDER_FILES, c, sizeof c);
        add_findingf(rep, ZC_LOW, "folder-too-large", NULL, "Only the first %s files were checked", c);
    }
    if (!files.n && !more) add_finding(rep, ZC_INFO, "empty-folder", "The folder has no files in it", NULL);
    /* an installed or unpacked software package (Python package, Java app) */
    int library = 0;
    for (size_t i = 0; i < files.n; i++) {
        if (!strcmp(files.v[i], "__init__.py") || ends_with_ci(files.v[i], ".dist-info/RECORD") || strstr(files.v[i], "node_modules/"))
            library = library ? library : 1;
        if (!strcmp(files.v[i], "META-INF/MANIFEST.MF")) library = 2;
    }
    ((report_priv *)cx->rep->priv)->library = library != 0;
    ((report_priv *)cx->rep->priv)->big = files.n > 50;
    for (size_t i = 0; i < files.n; i++) {
        const char *b = strrchr(files.v[i], '/');
        if (!strcmp(b ? b + 1 : files.v[i], "package.json")) ((report_priv *)cx->rep->priv)->node = 1;
        if (ends_with_ci(files.v[i], ".exe") || ends_with_ci(files.v[i], ".dll")) ((report_priv *)cx->rep->priv)->software = 1;
    }
    memberlist pkg = {0};
    zc_sha256 all; zc_sha256_init(&all);     /* a fingerprint of the folder: hash of the file hashes */
    for (size_t i = 0; i < files.n && !cancelled(cx); i++) {
#ifdef _WIN32
        char *full = strfmt("%s\\%s", root, files.v[i]);
#else
        char *full = strfmt("%s/%s", root, files.v[i]);
#endif
        finfo fi = stat_path(full);
        rep->size += fi.size;
        size_t before = rep->nhashes;
        analyze_loose(cx, full, files.v[i], i, files.n, &pkg, 0, library);
        if (rep->nhashes > before) {
            const zc_entry_hash *h = &rep->hashes[before];
            zc_sha256_update(&all, (const uint8_t *)h->name, strlen(h->name) + 1);
            zc_sha256_update(&all, (const uint8_t *)h->sha256, 64);
        }
        free(full);
    }
    zc_sha256_hex(&all, rep->sha256);
    package_rules(rep, &pkg, base_name(root), 1);
    members_free(&pkg);
    for (size_t i = 0; i < files.n; i++) free(files.v[i]);
    free(files.v);
    free(root);
}

static void analyze_single(scanctx *cx, const char *path) {
    zc_report *rep = cx->rep;
    FILE *fp = (FILE *)zc_fopen_utf8(path, "rb");
    if (!fp) { rep->error = strfmt("Can't open the file: another program may be using it, or you don't have permission to read it"); return; }
    if (file_size(fp, &rep->size) < 0) { rep->error = strfmt("Can't read the file's size: the drive may have a problem"); fclose(fp); return; }
    {
        zc_sha256 sh; zc_sha256_init(&sh);
        uint8_t *buf = (uint8_t *)xmalloc(1 << 20);
        size_t n;
        while ((n = fread(buf, 1, 1 << 20, fp)) > 0) zc_sha256_update(&sh, buf, n);
        free(buf);
        zc_sha256_hex(&sh, rep->sha256);
    }
    zsrc src = {fp, NULL, rep->size};
    eocd_t ed; char err[256];
    int r = find_eocd(&src, &ed, err, sizeof err);
    free(ed.comment);
    uint8_t head[16];
    size_t got = src_read(&src, 0, head, 16);
    const char *kind = sniff(head, got);
    if (r == 0 && !ed.found && kind && !strcmp(kind, "zip")) {
        add_finding(rep, ZC_MEDIUM, "truncated-zip",
            "Starts like a zip but the end-of-archive record is missing: the file is truncated or damaged", NULL);
        fclose(fp);
        return;
    }
    if (r == 0 && !ed.found) {               /* not a zip: check it as a single file */
        fclose(fp);
        memberlist pkg = {0};
        rep->entries = 1;
        analyze_loose(cx, path, base_name(path), 0, 1, &pkg, 1, 0);
        package_rules(rep, &pkg, base_name(path), 0);
        members_free(&pkg);
        return;
    }
    analyze_zip(cx, &src, 0, "");
    fclose(fp);
}

static void set_case_id(zc_report *rep) {
    time_t t = (time_t)rep->scanned_at;
    struct tm tmv;
#ifdef _WIN32
    if (localtime_s(&tmv, &t)) memset(&tmv, 0, sizeof tmv);
#else
    if (!localtime_r(&t, &tmv)) memset(&tmv, 0, sizeof tmv);
#endif
    char stamp[24];
    strftime(stamp, sizeof stamp, "%Y%m%d-%H%M%S", &tmv);
    snprintf(rep->case_id, sizeof rep->case_id, "ZC-%s-%.4s", stamp, rep->sha256[0] ? rep->sha256 : "0000");
}

zc_report *zc_analyze_path(const char *path, int max_depth, zc_listener listener, void *user, volatile int *cancel) {
    zc_report *rep = new_report(path, listener, user, cancel);
    if (!rep) return NULL;
    if (max_depth <= 0) max_depth = ZC_DEFAULT_MAX_DEPTH;
    finfo fi = stat_path(path);
    scanctx cx = {rep, 0, max_depth, (uint8_t *)xmalloc(ZC_CONTENT_SCAN_BYTES)};
    if (!fi.ok) rep->error = strfmt("Not found: the file or folder doesn't exist (it may have been moved, renamed or deleted)");
    else if (fi.is_dir) analyze_folder(&cx, path);
    else {
        analyze_single(&cx, path);
        rep->motw = read_motw(path);
        if (rep->motw && !rep->error)
            add_finding(rep, ZC_INFO, "mark-of-the-web", rep->motw, NULL);
    }
    free(cx.sample);
    if (cancel && *cancel && !rep->error) rep->error = strfmt("Scan cancelled");
    set_case_id(rep);
    finish(rep);
    emit(rep, ZC_EV_DONE, rep);
    return rep;
}

zc_report *zc_analyze_file(const char *path, int max_depth, zc_listener listener, void *user, volatile int *cancel) {
    return zc_analyze_path(path, max_depth, listener, user, cancel);
}

const char *zc_level_name(int level) {
    static const char *n[] = {"Not checked", "Informational", "Low", "Medium", "High", "Confirmed antivirus detection"};
    return level >= 0 && level <= 5 ? n[level] : "?";
}

void zc_report_set_av(zc_report *r, int threats, const char *names) {
    zc_listener l = r->listener;
    r->listener = NULL;                     /* the scan is over: nobody is listening for events now */
    r->av_threats = threats;
    free(r->av_names);
    r->av_names = names && names[0] ? xstrdup(names) : NULL;
    if (threats > 0)
        add_findingf(r, ZC_CRITICAL, "antivirus-detection", NULL, "Microsoft Defender detected %d threat%s: %s",
                     threats, threats == 1 ? "" : "s", r->av_names ? r->av_names : "(no name given)");
    finish(r);
    r->listener = l;
}

/* JSON */
static void json_str(sbuf *b, const char *s) {
    if (!s) { sb_puts(b, "null"); return; }
    sb_putc(b, '"');
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '"') sb_puts(b, "\\\"");
        else if (*p == '\\') sb_puts(b, "\\\\");
        else if (*p == '\n') sb_puts(b, "\\n");
        else if (*p == '\r') sb_puts(b, "\\r");
        else if (*p == '\t') sb_puts(b, "\\t");
        else if (*p < 0x20 || *p == 0x7f) sb_printf(b, "\\u%04x", *p);
        else sb_putc(b, (char)*p);
    }
    sb_putc(b, '"');
}

static void iso_time(long long t, char *out, size_t size) {
    time_t tt = (time_t)t;
    struct tm tmv;
#ifdef _WIN32
    if (gmtime_s(&tmv, &tt)) memset(&tmv, 0, sizeof tmv);
#else
    if (!gmtime_r(&tt, &tmv)) memset(&tmv, 0, sizeof tmv);
#endif
    strftime(out, size, "%Y-%m-%dT%H:%M:%SZ", &tmv);
}

char *zc_report_json(const zc_report *r, int pretty) {
    sbuf b = {0};
    const char *nl = pretty ? "\n" : "", *i1 = pretty ? "  " : "", *i2 = pretty ? "    " : "", *i3 = pretty ? "      " : "", *sp = pretty ? " " : "";
    sb_printf(&b, "{%s%s\"path\":%s", nl, i1, sp); json_str(&b, r->path);
    sb_printf(&b, ",%s%s\"sha256\":%s\"%s\"", nl, i1, sp, r->sha256);
    sb_printf(&b, ",%s%s\"size\":%s%llu", nl, i1, sp, (unsigned long long)r->size);
    sb_printf(&b, ",%s%s\"entries\":%s%ld", nl, i1, sp, r->entries);
    sb_printf(&b, ",%s%s\"verdict\":%s\"%s\"", nl, i1, sp, zc_verdict_name(r->verdict));
    sb_printf(&b, ",%s%s\"score\":%s%d", nl, i1, sp, r->score);
    sb_printf(&b, ",%s%s\"likely_type\":%s", nl, i1, sp); json_str(&b, r->threat);
    sb_printf(&b, ",%s%s\"type_confidence\":%s", nl, i1, sp); json_str(&b, r->threat_confidence);
    sb_printf(&b, ",%s%s\"type_basis\":%s", nl, i1, sp); json_str(&b, r->threat_basis);
    sb_printf(&b, ",%s%s\"findings\":%s[", nl, i1, sp);
    for (size_t i = 0; i < r->nfindings; i++) {
        const zc_finding *f = &r->findings[i];
        sb_printf(&b, "%s%s%s{%s%s\"severity\":%s\"%s\"", i ? "," : "", nl, i2, nl, i3, sp, zc_sev_name(f->sev));
        sb_printf(&b, ",%s%s\"check\":%s", nl, i3, sp); json_str(&b, f->check);
        sb_printf(&b, ",%s%s\"message\":%s", nl, i3, sp); json_str(&b, f->message);
        sb_printf(&b, ",%s%s\"entry\":%s", nl, i3, sp); json_str(&b, f->entry);
        sb_printf(&b, ",%s%s\"good\":%s%s", nl, i3, sp, f->good ? "true" : "false");
        sb_printf(&b, ",%s%s\"evidence\":%s", nl, i3, sp); json_str(&b, f->evidence);
        sb_printf(&b, ",%s%s\"harm\":%s", nl, i3, sp); json_str(&b, f->harm);
        sb_printf(&b, ",%s%s\"likely_type\":%s", nl, i3, sp); json_str(&b, f->threat);
        sb_printf(&b, "%s%s}", nl, i2);
    }
    sb_printf(&b, "%s%s]", r->nfindings ? nl : "", r->nfindings ? i1 : "");
    sb_printf(&b, ",%s%s\"entry_hashes\":%s{", nl, i1, sp);
    for (size_t i = 0; i < r->nhashes; i++) {
        sb_printf(&b, "%s%s%s", i ? "," : "", nl, i2); json_str(&b, r->hashes[i].name);
        sb_printf(&b, ":%s\"%s\"", sp, r->hashes[i].sha256);
    }
    sb_printf(&b, "%s%s}", r->nhashes ? nl : "", r->nhashes ? i1 : "");
    sb_printf(&b, ",%s%s\"error\":%s", nl, i1, sp); json_str(&b, r->error);
    sb_printf(&b, ",%s%s\"case_id\":%s", nl, i1, sp); json_str(&b, r->case_id);
    char when[32]; iso_time(r->scanned_at, when, sizeof when);
    sb_printf(&b, ",%s%s\"scanned_at\":%s\"%s\"", nl, i1, sp, when);
    sb_printf(&b, ",%s%s\"kind\":%s\"%s\"", nl, i1, sp, r->is_folder ? "folder" : "file");
    sb_printf(&b, ",%s%s\"level\":%s%d", nl, i1, sp, r->level);
    sb_printf(&b, ",%s%s\"level_name\":%s", nl, i1, sp); json_str(&b, zc_level_name(r->level));
    sb_printf(&b, ",%s%s\"mark_of_the_web\":%s", nl, i1, sp); json_str(&b, r->motw);
    if (r->av_threats < 0) sb_printf(&b, ",%s%s\"antivirus\":%snull", nl, i1, sp);
    else {
        sb_printf(&b, ",%s%s\"antivirus\":%s{\"engine\":%s\"Microsoft Defender\",%s\"threats\":%s%d,%s\"names\":%s",
                  nl, i1, sp, sp, sp, sp, r->av_threats, sp, sp);
        json_str(&b, r->av_names);
        sb_puts(&b, "}");
    }
    sb_printf(&b, "%s}", nl);
    return sb_take(&b);
}

/* HTML case report: one self-contained page, no scripts, safe to open anywhere. */
static void html_esc(sbuf *b, const char *s) {
    if (!s) return;
    for (; *s; s++) {
        switch (*s) {
        case '&': sb_puts(b, "&amp;"); break;
        case '<': sb_puts(b, "&lt;"); break;
        case '>': sb_puts(b, "&gt;"); break;
        case '"': sb_puts(b, "&quot;"); break;
        case '\'': sb_puts(b, "&#39;"); break;
        default: sb_putc(b, *s);
        }
    }
}

static const char *ADVICE[] = {
    "Not checked: the file could not be read.",
    "Nothing risky was found. That is not a guarantee: only open files you expected to get.",
    "Minor points only. Fine if you expected this file and trust where it came from.",
    "Be careful. Check with the sender on a channel you already trust before opening anything in it.",
    "Do not open or run this. Quarantine it, and if you already opened it, disconnect from the network and get help.",
    "Microsoft Defender detected malware. Do not open it. Quarantine or delete it and run a full scan.",
};

char *zc_report_html(const zc_report *r) {
    static const char *lvl_col[] = {"#6b7280", "#16a34a", "#65a30d", "#d97706", "#dc2626", "#7f1d1d"};
    static const char *sev_col[] = {"#6b7280", "#0284c7", "#d97706", "#ea580c", "#dc2626"};
    int lv = r->level >= 0 && r->level <= 5 ? r->level : 0;
    sbuf b = {0};
    char when[32], hs[32];
    iso_time(r->scanned_at, when, sizeof when);
    zc_human(r->size, hs, sizeof hs);
    sb_puts(&b, "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
                "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Case ");
    html_esc(&b, r->case_id);
    sb_puts(&b, " - zipcheck report</title><style>"
        "body{font:15px/1.5 'Segoe UI',system-ui,sans-serif;margin:0;background:#f4f5f7;color:#1f2937}"
        ".wrap{max-width:960px;margin:0 auto;padding:32px 24px}"
        "h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 10px;color:#374151}"
        ".muted{color:#6b7280;font-size:13px}"
        ".card{background:#fff;border-radius:12px;box-shadow:0 1px 3px rgba(0,0,0,.08);padding:20px 24px;margin-top:16px}"
        ".verdict{display:flex;gap:20px;align-items:center;color:#fff;border-radius:12px;padding:20px 24px;margin-top:20px}"
        ".lvl{width:64px;height:64px;border-radius:50%;background:rgba(255,255,255,.2);display:flex;align-items:center;"
        "justify-content:center;font-size:30px;font-weight:700;flex:none}"
        ".verdict b{font-size:20px;display:block}"
        "table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:7px 10px;border-bottom:1px solid #eef0f3;"
        "vertical-align:top}th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:#6b7280}"
        ".kv td:first-child{color:#6b7280;width:170px}"
        ".sev{display:inline-block;color:#fff;border-radius:999px;padding:1px 10px;font-size:12px;font-weight:600}"
        ".ev{display:block;margin-top:6px;background:#f3f4f6;border-left:3px solid #9ca3af;padding:6px 10px;border-radius:4px;"
        "font:12px Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere}"
        ".harm{margin-top:6px;color:#374151;font-size:13px}.harm b{color:#111827}"
        ".type{font-size:13px;color:#6b7280;margin-top:4px}"
        ".threat{border-left:5px solid #dc2626}.threat b{font-size:18px}"
        "code{font:12px Consolas,monospace;word-break:break-all}.chk code{word-break:normal;white-space:nowrap}td.where{min-width:200px}td.where code{word-break:normal;overflow-wrap:anywhere}"
        "</style></head><body><div class=\"wrap\">\n<h1>zipcheck case report</h1><div class=\"muted\">Case ");
    html_esc(&b, r->case_id);
    sb_printf(&b, " &middot; %s &middot; zipcheck %s</div>\n", when, ZC_VERSION);
    sb_printf(&b, "<div class=\"verdict\" style=\"background:%s\"><div class=\"lvl\">%d</div><div><b>", lvl_col[lv], lv);
    char vname[16];
    upper(zc_verdict_name(r->verdict), vname, sizeof vname);
    sb_printf(&b, "%s &middot; level %d: %s</b>", vname, lv, zc_level_name(lv));
    sb_printf(&b, "Score %d. ", r->score);
    html_esc(&b, ADVICE[lv]);
    sb_puts(&b, "</div></div>\n<div class=\"card\"><table class=\"kv\">");
    sb_puts(&b, "<tr><td>Checked</td><td>"); html_esc(&b, r->path); sb_puts(&b, "</td></tr>");
    sb_printf(&b, "<tr><td>What</td><td>%s, %s, %ld %s</td></tr>", r->is_folder ? "Folder" : "File", hs, r->entries,
              r->is_folder ? "files" : "entries");
    if (r->sha256[0]) sb_printf(&b, "<tr><td>SHA-256%s</td><td><code>%s</code></td></tr>", r->is_folder ? " (of file hashes)" : "", r->sha256);
    if (r->motw) { sb_puts(&b, "<tr><td>Mark-of-the-Web</td><td>"); html_esc(&b, r->motw); sb_puts(&b, "</td></tr>"); }
    sb_puts(&b, "<tr><td>Microsoft Defender</td><td>");
    if (r->av_threats < 0) sb_puts(&b, "Not run");
    else if (r->av_threats == 0) sb_puts(&b, "No threats found");
    else { sb_printf(&b, "%d threat(s): ", r->av_threats); html_esc(&b, r->av_names); }
    sb_puts(&b, "</td></tr>");
    if (r->error) { sb_puts(&b, "<tr><td>Error</td><td>"); html_esc(&b, r->error); sb_puts(&b, "</td></tr>"); }
    sb_puts(&b, "</table></div>\n");

    /* what kind of malware it most likely is */
    if (r->threat) {
        sb_puts(&b, "<h2>Most likely type</h2><div class=\"card threat\"><b>");
        html_esc(&b, r->threat);
        sb_puts(&b, "</b><div class=\"type\">Confidence: ");
        html_esc(&b, r->threat_confidence);
        if (r->av_threats <= 0)
            sb_puts(&b, " &middot; worked out from behaviour, not a confirmed malware name. Run the Defender check to confirm.");
        sb_puts(&b, "</div><p>Why: ");
        html_esc(&b, r->threat_basis);
        sb_puts(&b, "</p></div>\n");
    }

    /* warning signs first, then the good signs, so both sides are on the page */
    size_t ngood = 0;
    for (size_t i = 0; i < r->nfindings; i++) ngood += r->findings[i].good != 0;
    if (ngood) {
        sb_printf(&b, "<h2>Good signs (%zu)</h2><div class=\"card\"><table><tr><th>What we found</th><th>Where</th></tr>", ngood);
        for (size_t i = 0; i < r->nfindings; i++) {
            const zc_finding *f = &r->findings[i];
            if (!f->good) continue;
            sb_puts(&b, "<tr><td>&#10003; ");
            html_esc(&b, f->message); sb_puts(&b, "</td><td class=\"where\"><code>");
            html_esc(&b, f->entry ? f->entry : "(whole item)");
            sb_puts(&b, "</code></td></tr>");
        }
        sb_puts(&b, "</table></div>\n");
    }
    sb_printf(&b, "<h2>Warning signs and notes (%zu)</h2><div class=\"card\">", r->nfindings - ngood);
    if (r->nfindings == ngood) sb_puts(&b, "<p>Nothing to warn about.</p>");
    else {
        sb_puts(&b, "<table><tr><th>Severity</th><th>What we found, the evidence, and what it can do</th><th>Where</th></tr>");
        for (size_t i = 0; i < r->nfindings; i++) {
            const zc_finding *f = &r->findings[i];
            if (f->good) continue;
            sb_printf(&b, "<tr><td><span class=\"sev\" style=\"background:%s\">%s</span><div class=\"chk\"><code>",
                      sev_col[f->sev], zc_sev_name(f->sev));
            html_esc(&b, f->check); sb_puts(&b, "</code></div></td><td>");
            html_esc(&b, f->message);
            if (f->evidence) { sb_puts(&b, "<span class=\"ev\">"); html_esc(&b, f->evidence); sb_puts(&b, "</span>"); }
            if (f->harm) { sb_puts(&b, "<div class=\"harm\"><b>What it can do:</b> "); html_esc(&b, f->harm); sb_puts(&b, "</div>"); }
            if (f->threat) { sb_puts(&b, "<div class=\"type\">Points to: "); html_esc(&b, f->threat); sb_puts(&b, "</div>"); }
            sb_puts(&b, "</td><td class=\"where\"><code>");
            html_esc(&b, f->entry ? f->entry : "(whole item)");
            sb_puts(&b, "</code></td></tr>");
        }
        sb_puts(&b, "</table>");
    }
    sb_puts(&b, "</div>\n");
    if (r->nhashes) {
        sb_printf(&b, "<h2>File hashes (%zu)</h2><div class=\"card\"><table><tr><th>File</th><th>SHA-256</th></tr>", r->nhashes);
        for (size_t i = 0; i < r->nhashes; i++) {
            sb_puts(&b, "<tr><td>"); html_esc(&b, r->hashes[i].name);
            sb_printf(&b, "</td><td><code>%s</code></td></tr>", r->hashes[i].sha256);
        }
        sb_puts(&b, "</table></div>\n");
    }
    sb_puts(&b, "<p class=\"muted\">zipcheck never extracts or runs anything: files are read and decompressed in memory only. "
                "A clean result is not a guarantee. Keep this report with the file's hash if you report the incident.</p>"
                "\n</div></body></html>\n");
    return sb_take(&b);
}

/* quarantine / delete */
#ifdef _WIN32
static wchar_t *widen(const char *s) {
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
    wchar_t *w = (wchar_t *)xmalloc((size_t)n * sizeof(wchar_t));
    MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n);
    return w;
}
#endif

static int path_exists(const char *p) {
#ifdef _WIN32
    wchar_t *w = widen(p);
    DWORD a = GetFileAttributesW(w);
    free(w);
    return a != INVALID_FILE_ATTRIBUTES;
#else
    struct stat st;
    return stat(p, &st) == 0;
#endif
}

static void make_dirs(const char *dir) {
    char *d = xstrdup(dir);
    for (char *p = d + 1; ; p++) {
        if (*p == '/' || *p == '\\' || *p == 0) {
            char c = *p; *p = 0;
#ifdef _WIN32
            if (!(p - d == 2 && d[1] == ':')) { wchar_t *w = widen(d); CreateDirectoryW(w, NULL); free(w); }
#else
            mkdir(d, 0700);
#endif
            *p = c;
            if (!c) break;
        }
    }
    free(d);
}

char *zc_quarantine(const char *path, const char *qdir) {
    make_dirs(qdir);
    const char *base = path + strlen(path);
    while (base > path && base[-1] != '/' && base[-1] != '\\') base--;
    char stamp[32];
    time_t t = time(NULL);
    struct tm tmv;
#ifdef _WIN32
    localtime_s(&tmv, &t);
#else
    localtime_r(&t, &tmv);
#endif
    strftime(stamp, sizeof stamp, "%Y%m%d-%H%M%S", &tmv);
#ifdef _WIN32
    const char *sep = "\\";
#else
    const char *sep = "/";
#endif
    char *dest = strfmt("%s%s%s_%s.quarantined", qdir, sep, stamp, base);
    for (int n = 2; path_exists(dest); n++) { free(dest); dest = strfmt("%s%s%s-%d_%s.quarantined", qdir, sep, stamp, n, base); }
#ifdef _WIN32
    wchar_t *ws = widen(path), *wd = widen(dest);
    BOOL ok = MoveFileExW(ws, wd, MOVEFILE_COPY_ALLOWED | MOVEFILE_WRITE_THROUGH);
    if (ok) SetFileAttributesW(wd, FILE_ATTRIBUTE_READONLY);
    free(ws); free(wd);
    if (!ok) { free(dest); return NULL; }
#else
    if (rename(path, dest) != 0) {
        /* different filesystem: copy then delete */
        FILE *in = fopen(path, "rb"), *out = in ? fopen(dest, "wb") : NULL;
        int ok = in && out;
        char buf[65536]; size_t n;
        while (ok && (n = fread(buf, 1, sizeof buf, in)) > 0) if (fwrite(buf, 1, n, out) != n) ok = 0;
        if (in) fclose(in);
        if (out && fclose(out) != 0) ok = 0;
        if (!ok || remove(path) != 0) { remove(dest); free(dest); return NULL; }
    }
    chmod(dest, 0400);
#endif
    return dest;
}

int zc_delete_file(const char *path) {
#ifdef _WIN32
    wchar_t *w = widen(path);
    SetFileAttributesW(w, FILE_ATTRIBUTE_NORMAL);
    BOOL ok = DeleteFileW(w);
    free(w);
    return ok ? 1 : 0;
#else
    return remove(path) == 0;
#endif
}
