/* zc_pe.c - see zc_pe.h. Plain C, no libraries; on Windows the publisher
 * check uses the system's own certificate store (crypt32). */
#define _FILE_OFFSET_BITS 64
#define _POSIX_C_SOURCE 200809L
#include "zc_pe.h"
#include "zc_sha256.h"
#include <stdarg.h>
#include <stdlib.h>
#include <ctype.h>
#include <string.h>
#include <math.h>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#endif

static uint16_t r16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint32_t r32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
/* is [off, off+n) inside a buffer of len bytes? (no overflow) */
static int in(size_t len, uint64_t off, uint64_t n) { return off <= len && n <= len - off; }

static void cpy(char *dst, size_t size, const char *src) { snprintf(dst, size, "%s", src); }
static void fmt(char *dst, size_t size, const char *f, ...) {
    va_list ap; va_start(ap, f); vsnprintf(dst, size, f, ap); va_end(ap);
}

const char *zc_sig_name(zc_sig_state s) {
    switch (s) {
    case ZC_SIG_NONE: return "not signed";
    case ZC_SIG_TRUSTED: return "valid, trusted publisher";
    case ZC_SIG_UNTRUSTED: return "signed, but not by a trusted publisher";
    case ZC_SIG_EXPIRED: return "signed with an expired certificate";
    case ZC_SIG_TAMPERED: return "changed after it was signed";
    case ZC_SIG_BROKEN: return "damaged or forged signature";
    case ZC_SIG_UNVERIFIED: return "signed, file intact (publisher not checked on this system)";
    case ZC_SIG_UNCHECKED: return "signed (could not be checked)";
    }
    return "?";
}

static double entropy(const uint8_t *p, size_t n) {
    if (!n) return 0;
    size_t cnt[256] = {0};
    for (size_t i = 0; i < n; i++) cnt[p[i]]++;
    double e = 0;
    for (int i = 0; i < 256; i++) if (cnt[i]) { double q = (double)cnt[i] / (double)n; e -= q * log2(q); }
    return e;
}

/* ---- the PE layout ---- */
typedef struct { char name[9]; uint32_t vsize, va, rawsize, rawptr, chars; } sect_t;
typedef struct {
    const uint8_t *b; size_t len; uint64_t size;
    uint32_t pe;            /* offset of "PE\0\0" */
    uint32_t opt;           /* offset of the optional header */
    int pe64;
    uint32_t dirs;          /* offset of the data directories */
    uint32_t ndirs;
    sect_t s[96]; int ns;
} pe_t;

static int dir(const pe_t *p, int i, uint32_t *rva, uint32_t *sz) {
    if ((uint32_t)i >= p->ndirs || !in(p->len, (uint64_t)p->dirs + 8u * (uint32_t)i, 8)) return 0;
    *rva = r32(p->b + p->dirs + 8 * i); *sz = r32(p->b + p->dirs + 8 * i + 4);
    return *rva != 0 && *sz != 0;
}
/* virtual address -> file offset, or UINT64_MAX */
static uint64_t rva2off(const pe_t *p, uint32_t rva) {
    for (int i = 0; i < p->ns; i++) {
        uint32_t span = p->s[i].vsize > p->s[i].rawsize ? p->s[i].vsize : p->s[i].rawsize;
        if (rva >= p->s[i].va && rva - p->s[i].va < span) {
            uint32_t d = rva - p->s[i].va;
            if (d >= p->s[i].rawsize) return UINT64_MAX;          /* in memory only, not in the file */
            return (uint64_t)p->s[i].rawptr + d;
        }
    }
    if (p->ns && rva < p->s[0].va) return rva;                    /* inside the headers */
    return UINT64_MAX;
}
/* NUL-terminated ASCII string at an RVA, copied (bounded) */
static int rva_str(const pe_t *p, uint32_t rva, char *out, size_t size) {
    uint64_t off = rva2off(p, rva);
    out[0] = 0;
    if (off == UINT64_MAX || off >= p->len) return 0;
    size_t i = 0;
    while (i + 1 < size && off + i < p->len && p->b[off + i]) {
        unsigned char c = p->b[off + i];
        out[i] = (c >= 32 && c < 127) ? (char)c : '?';
        i++;
    }
    out[i] = 0;
    return off + i < p->len;
}

static int parse_headers(pe_t *p, zc_pe_info *o) {
    const uint8_t *b = p->b;
    if (p->len < 0x40 || b[0] != 'M' || b[1] != 'Z') return 0;
    o->is_pe = 0;
    uint32_t off = r32(b + 0x3c);
    if (!in(p->len, off, 24) || memcmp(b + off, "PE\0\0", 4)) {
        o->broken = 1; cpy(o->broken_why, sizeof o->broken_why, "only an old DOS header, no Windows program header");
        return 0;
    }
    o->is_pe = 1;
    p->pe = off;
    uint16_t machine = r16(b + off + 4), nsec = r16(b + off + 6), optsize = r16(b + off + 20), ch = r16(b + off + 22);
    o->timestamp = r32(b + off + 8);
    o->cpu = machine == 0x8664 ? "x64" : machine == 0x14c ? "x86" : machine == 0xaa64 ? "ARM64" :
             machine == 0x1c4 ? "ARM" : machine == 0x200 ? "Itanium" : "unusual CPU";
    o->dll = (ch & 0x2000) != 0;
    p->opt = off + 24;
    if (optsize < 2 || !in(p->len, p->opt, optsize)) {
        o->broken = 1; cpy(o->broken_why, sizeof o->broken_why, "the program header is cut short");
        return 0;
    }
    uint16_t magic = r16(b + p->opt);
    if (magic != 0x10b && magic != 0x20b) {
        o->broken = 1; cpy(o->broken_why, sizeof o->broken_why, "the program header has an unknown format");
        return 0;
    }
    p->pe64 = magic == 0x20b;
    uint32_t nd_off = p->pe64 ? 108 : 92;
    p->dirs = p->opt + (p->pe64 ? 112 : 96);
    if (optsize >= nd_off + 4) {
        p->ndirs = r32(b + p->opt + nd_off);
        if (p->ndirs > 16) p->ndirs = 16;
        uint32_t room = optsize > (p->dirs - p->opt) ? (optsize - (p->dirs - p->opt)) / 8 : 0;
        if (p->ndirs > room) p->ndirs = room;
    }
    if (optsize >= 70) {
        uint16_t subsys = r16(b + p->opt + 68);
        o->gui = subsys == 2;
        o->driver = subsys == 1;
    }
    uint32_t st = p->opt + optsize;
    if (nsec == 0) {
        o->broken = 1; cpy(o->broken_why, sizeof o->broken_why, "it has no code sections at all, so Windows can't run it");
    }
    for (uint32_t i = 0; i < nsec && p->ns < 96; i++) {
        uint64_t so = (uint64_t)st + 40u * i;
        if (!in(p->len, so, 40)) {
            o->broken = 1; cpy(o->broken_why, sizeof o->broken_why, "its section table runs past the end of the file");
            break;
        }
        sect_t *s = &p->s[p->ns++];
        for (int k = 0; k < 8; k++) { unsigned char c = b[so + k]; s->name[k] = (c >= 32 && c < 127) ? (char)c : (c ? '?' : 0); }
        s->name[8] = 0;
        s->vsize = r32(b + so + 8); s->va = r32(b + so + 12);
        s->rawsize = r32(b + so + 16); s->rawptr = r32(b + so + 20);
        s->chars = r32(b + so + 36);
        if ((uint64_t)s->rawptr + s->rawsize > p->size && s->rawsize) {
            o->broken = 1; cpy(o->broken_why, sizeof o->broken_why, "a section points past the end of the file (cut short or forged)");
        }
    }
    o->nsections = p->ns;
    uint32_t r, z;
    o->dotnet = dir(p, 14, &r, &z);
    return 1;
}

/* ---- imports: what the program is able to do ---- */
static void parse_imports(const pe_t *p, zc_pe_info *o) {
    uint32_t rva, sz;
    if (!dir(p, 1, &rva, &sz)) return;
    uint64_t off = rva2off(p, rva);
    if (off == UINT64_MAX) return;
    enum { VAE, WPM, CRT, APC, STC, UNMAP, RESUME, DL, HOOK, KEYST, DPAPI, LOADLIB, GETPROC, BITBLT, NFLAGS };
    int seen[NFLAGS] = {0};
    char first[NFLAGS][32];          /* the first function seen for each flag, to name it later */
    char from[NFLAGS][32];           /* ...and the DLL it was imported from */
    memset(first, 0, sizeof first);
    memset(from, 0, sizeof from);
    static const struct { const char *name; int flag; } API[] = {
        {"VirtualAllocEx", VAE}, {"WriteProcessMemory", WPM}, {"CreateRemoteThread", CRT}, {"CreateRemoteThreadEx", CRT},
        {"NtCreateThreadEx", CRT}, {"RtlCreateUserThread", CRT}, {"QueueUserAPC", APC}, {"NtQueueApcThread", APC},
        {"SetThreadContext", STC}, {"Wow64SetThreadContext", STC}, {"NtUnmapViewOfSection", UNMAP},
        {"ZwUnmapViewOfSection", UNMAP}, {"ResumeThread", RESUME}, {"URLDownloadToFileA", DL}, {"URLDownloadToFileW", DL},
        {"URLDownloadToCacheFileA", DL}, {"URLDownloadToCacheFileW", DL}, {"SetWindowsHookExA", HOOK},
        {"SetWindowsHookExW", HOOK}, {"GetAsyncKeyState", KEYST}, {"GetKeyboardState", KEYST},
        {"CryptUnprotectData", DPAPI}, {"LoadLibraryA", LOADLIB}, {"LoadLibraryW", LOADLIB}, {"LoadLibraryExA", LOADLIB},
        {"LoadLibraryExW", LOADLIB}, {"GetProcAddress", GETPROC}, {"BitBlt", BITBLT},
    };
    int ndll = 0, nfn = 0;
    for (int d = 0; d < 512; d++) {
        uint64_t de = off + 20u * (uint32_t)d;
        if (!in(p->len, de, 20)) break;
        uint32_t oft = r32(p->b + de), name = r32(p->b + de + 12), ft = r32(p->b + de + 16);
        if (!oft && !name && !ft) break;
        ndll++;
        char dllname[32];
        if (!rva_str(p, name, dllname, sizeof dllname)) cpy(dllname, sizeof dllname, "?");
        uint64_t t = rva2off(p, oft ? oft : ft);
        if (t == UINT64_MAX) continue;
        size_t w = p->pe64 ? 8 : 4;
        for (int k = 0; k < 4096 && nfn < 20000; k++) {
            uint64_t to = t + (uint64_t)w * (uint32_t)k;
            if (!in(p->len, to, w)) break;
            uint64_t v = p->pe64 ? ((uint64_t)r32(p->b + to) | (uint64_t)r32(p->b + to + 4) << 32) : r32(p->b + to);
            if (!v) break;
            nfn++;
            int ordinal = p->pe64 ? (v >> 63) != 0 : (v >> 31) != 0;
            if (ordinal) continue;
            char fn[64];
            if (!rva_str(p, (uint32_t)(v & 0x7fffffff) + 2, fn, sizeof fn)) continue;
            for (size_t a = 0; a < sizeof API / sizeof *API; a++) {
                if (strcmp(API[a].name, fn) || seen[API[a].flag]) continue;
                seen[API[a].flag] = 1;
                cpy(first[API[a].flag], sizeof first[0], fn);
                cpy(from[API[a].flag], sizeof from[0], dllname);
            }
        }
    }
    o->n_import_dlls = ndll; o->n_imports = nfn;
    if (seen[VAE] && seen[WPM] && (seen[CRT] || seen[APC] || seen[STC])) o->caps |= ZC_CAP_INJECT;
    if (seen[UNMAP] && seen[STC] && seen[WPM]) o->caps |= ZC_CAP_HOLLOW;
    if (seen[DL]) o->caps |= ZC_CAP_DOWNLOAD;
    if (seen[HOOK] && seen[KEYST]) o->caps |= ZC_CAP_KEYLOG;
    if (seen[DPAPI]) o->caps |= ZC_CAP_PASSWORDS;
    if (seen[BITBLT] && seen[KEYST] && seen[HOOK]) o->caps |= ZC_CAP_SCREEN;
    if (seen[LOADLIB] && seen[GETPROC] && nfn <= 8 && !o->dotnet) o->caps |= ZC_CAP_LOADER;

    /* name the functions behind each capability that was found */
    int show[NFLAGS] = {0};
    if (o->caps & ZC_CAP_INJECT) { show[VAE] = show[WPM] = show[CRT] = show[APC] = 1; }
    if (o->caps & ZC_CAP_HOLLOW) { show[UNMAP] = show[STC] = show[WPM] = 1; }
    if (o->caps & ZC_CAP_DOWNLOAD) show[DL] = 1;
    if (o->caps & (ZC_CAP_KEYLOG | ZC_CAP_SCREEN)) { show[HOOK] = show[KEYST] = 1; }
    if (o->caps & ZC_CAP_SCREEN) show[BITBLT] = 1;
    if (o->caps & ZC_CAP_PASSWORDS) show[DPAPI] = 1;
    for (int f = 0; f < NFLAGS; f++) {
        if (!show[f] || !first[f][0]) continue;
        size_t L = strlen(o->cap_apis);
        fmt(o->cap_apis + L, sizeof o->cap_apis - L, "%s%s", L ? ", " : "", first[f]);
    }
    /* evidence for each capability: the imported functions, with the DLL they come from */
    static const struct { unsigned cap; int flags[5]; } WHY[] = {
        {ZC_CAP_INJECT, {VAE, WPM, CRT, APC, -1}}, {ZC_CAP_HOLLOW, {UNMAP, STC, WPM, RESUME, -1}},
        {ZC_CAP_DOWNLOAD, {DL, -1}}, {ZC_CAP_KEYLOG, {HOOK, KEYST, -1}}, {ZC_CAP_PASSWORDS, {DPAPI, -1}},
        {ZC_CAP_LOADER, {LOADLIB, GETPROC, -1}}, {ZC_CAP_SCREEN, {BITBLT, HOOK, KEYST, -1}},
    };
    for (size_t w = 0; w < sizeof WHY / sizeof *WHY; w++) {
        if (!(o->caps & WHY[w].cap)) continue;
        int bit = 0;
        while (!((1u << bit) & WHY[w].cap)) bit++;
        char *e = o->ev_cap[bit];
        size_t esz = sizeof o->ev_cap[0];
        e[0] = 0;
        for (int k = 0; k < 5 && WHY[w].flags[k] >= 0; k++) {
            int f = WHY[w].flags[k];
            if (!first[f][0]) continue;
            size_t L = strlen(e);
            fmt(e + L, esz - L, "%s%s!%s", L ? ", " : "imports ", from[f], first[f]);
        }
        if (WHY[w].cap == ZC_CAP_LOADER) {
            size_t L = strlen(e);
            fmt(e + L, esz - L, " (only %d imported functions in total)", nfn);
        }
    }
}

/* ---- resources: version information and the manifest ---- */
static void u16_to_utf8(const uint8_t *s, size_t nchars, char *out, size_t size) {
    size_t o = 0;
    for (size_t i = 0; i < nchars && o + 4 < size; i++) {
        uint32_t c = r16(s + 2 * i);
        if (c >= 0xd800 && c < 0xdc00 && i + 1 < nchars) {
            uint32_t c2 = r16(s + 2 * i + 2);
            if (c2 >= 0xdc00 && c2 < 0xe000) { c = 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00); i++; }
        }
        if (c < 32 || (c >= 0x200e && c <= 0x200f) || (c >= 0x202a && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069)) c = ' ';
        if (c >= 0xd800 && c < 0xe000) c = '?';
        if (c < 0x80) out[o++] = (char)c;
        else if (c < 0x800) { out[o++] = (char)(0xc0 | c >> 6); out[o++] = (char)(0x80 | (c & 63)); }
        else if (c < 0x10000) { out[o++] = (char)(0xe0 | c >> 12); out[o++] = (char)(0x80 | ((c >> 6) & 63)); out[o++] = (char)(0x80 | (c & 63)); }
        else { out[o++] = (char)(0xf0 | c >> 18); out[o++] = (char)(0x80 | ((c >> 12) & 63)); out[o++] = (char)(0x80 | ((c >> 6) & 63)); out[o++] = (char)(0x80 | (c & 63)); }
    }
    out[o] = 0;
    while (o && out[o - 1] == ' ') out[--o] = 0;
}
static void vs_value(const uint8_t *v, size_t n, const char *key, char *out, size_t size) {
    uint8_t needle[80];
    size_t k = strlen(key);
    out[0] = 0;
    if (2 * (k + 1) > sizeof needle) return;
    for (size_t i = 0; i <= k; i++) { needle[2 * i] = (uint8_t)key[i]; needle[2 * i + 1] = 0; }
    size_t nl = 2 * (k + 1);
    for (size_t i = 0; i + nl <= n; i += 2) {
        if (memcmp(v + i, needle, nl)) continue;
        /* String { wLength, wValueLength, wType, szKey, padding, Value } */
        if (i < 6) continue;
        size_t vlen = r16(v + i - 4);                   /* in characters */
        size_t pos = (i + nl + 3) & ~(size_t)3;
        if (pos >= n) return;
        size_t maxc = (n - pos) / 2;
        if (vlen > maxc) vlen = maxc;
        size_t c = 0;
        while (c < vlen && r16(v + pos + 2 * c)) c++;
        u16_to_utf8(v + pos, c, out, size);
        return;
    }
}
/* first data entry under type id `type` (any name, any language) */
static int find_res(const pe_t *p, uint32_t type, uint64_t *doff, uint32_t *dsize) {
    uint32_t rva, sz;
    if (!dir(p, 2, &rva, &sz)) return 0;
    uint64_t base = rva2off(p, rva);
    if (base == UINT64_MAX) return 0;
    uint64_t d = base;
    for (int level = 0; level < 3; level++) {
        if (!in(p->len, d, 16)) return 0;
        uint32_t nn = r16(p->b + d + 12), ni = r16(p->b + d + 14);
        uint32_t total = nn + ni;
        if (total > 4096) return 0;
        uint64_t pick = 0; int found = 0;
        for (uint32_t i = 0; i < total; i++) {
            uint64_t e = d + 16 + 8ull * i;
            if (!in(p->len, e, 8)) return 0;
            uint32_t id = r32(p->b + e), to = r32(p->b + e + 4);
            if (level == 0 && ((id & 0x80000000u) || id != type)) continue;
            pick = to; found = 1; break;
        }
        if (!found) return 0;
        if (level < 2) {
            if (!(pick & 0x80000000u)) return 0;
            d = base + (pick & 0x7fffffffu);
        } else {
            if (pick & 0x80000000u) return 0;
            uint64_t de = base + pick;
            if (!in(p->len, de, 16)) return 0;
            uint64_t o = rva2off(p, r32(p->b + de));
            uint32_t s = r32(p->b + de + 4);
            if (o == UINT64_MAX || !in(p->len, o, s)) return 0;
            *doff = o; *dsize = s;
            return 1;
        }
    }
    return 0;
}
static void parse_resources(const pe_t *p, zc_pe_info *o) {
    uint64_t off; uint32_t sz;
    if (find_res(p, 16, &off, &sz) && sz <= 65536) {
        const uint8_t *v = p->b + off;
        vs_value(v, sz, "CompanyName", o->company, sizeof o->company);
        vs_value(v, sz, "ProductName", o->product, sizeof o->product);
        vs_value(v, sz, "FileDescription", o->description, sizeof o->description);
        vs_value(v, sz, "OriginalFilename", o->original, sizeof o->original);
        vs_value(v, sz, "InternalName", o->internal, sizeof o->internal);
        vs_value(v, sz, "FileVersion", o->version, sizeof o->version);
    }
    if (find_res(p, 24, &off, &sz) && sz <= 65536) {
        const char *needle = "requireAdministrator";
        size_t k = strlen(needle);
        for (size_t i = 0; i + k <= sz; i++) if (!memcmp(p->b + off + i, needle, k)) { o->caps |= ZC_CAP_ADMIN; break; }
    }
}

/* ---- sections: packing, odd layouts, data hidden at the end ---- */
static void parse_sections(const pe_t *p, zc_pe_info *o, uint64_t cert_off, uint64_t cert_size) {
    static const char *const PACKERS[] = {"UPX0","UPX1","UPX2","UPX!",".aspack",".adata","ASPack",".MPRESS1",".MPRESS2",
        ".themida","Themida",".winlice",".vmp0",".vmp1",".vmp2",".petite","PEC2","PEC2TO","pec1",".nsp0",".nsp1",".nsp2",
        ".enigma1",".enigma2","pebundle","PEBundle","kkrunchy",".perplex","FSG!",".spack",".yP",".boom","MEW","PELOCKnt",
        ".ccg",".packed","ExeS",".ndata_",NULL};
    uint32_t ep = 0;
    if (in(p->len, p->opt + 16, 4)) ep = r32(p->b + p->opt + 16);
    int ep_code = 0;
    uint64_t end = 0;
    for (int i = 0; i < p->ns; i++) {
        const sect_t *s = &p->s[i];
        for (const char *const *k = PACKERS; *k; k++)
            if (!strcmp(s->name, *k) && !o->packer[0]) {
                cpy(o->packer, sizeof o->packer, s->name);
                fmt(o->ev_packer, sizeof o->ev_packer, "section named '%s' at file offset 0x%X: a name that packer tools give their sections", s->name, s->rawptr);
            }
        int exec = (s->chars & 0x20000000u) || (s->chars & 0x20u);
        if ((s->chars & 0x20000000u) && (s->chars & 0x80000000u) && !o->wx_section) {
            o->wx_section = 1;
            fmt(o->ev_wx, sizeof o->ev_wx, "section '%s' is marked both writable and executable", s->name);
        }
        uint32_t span = s->vsize > s->rawsize ? s->vsize : s->rawsize;
        if (ep >= s->va && ep - s->va < span && exec) ep_code = 1;
        if (s->rawsize && (uint64_t)s->rawptr + s->rawsize > end) end = (uint64_t)s->rawptr + s->rawsize;
        if (exec && s->rawsize >= 8192 && in(p->len, s->rawptr, 1)) {
            uint64_t n = s->rawsize;
            if (s->rawptr + n > p->len) n = p->len - s->rawptr;
            double e = entropy(p->b + s->rawptr, (size_t)n);
            if (e > o->code_entropy) {
                o->code_entropy = e;
                fmt(o->ev_entropy, sizeof o->ev_entropy, "code section '%s' at file offset 0x%X (%u KB): randomness %.2f of 8 (normal code is about 6)",
                    s->name, s->rawptr, (unsigned)(n / 1024), e);
            }
        }
    }
    /* blown up with filler: a big section or appended block that is almost all one byte */
    for (int i = 0; i < p->ns && !o->padded; i++) {
        const sect_t *s = &p->s[i];
        if (s->rawsize < (4u << 20) || !in(p->len, s->rawptr, s->rawsize)) continue;
        double e = entropy(p->b + s->rawptr, s->rawsize);
        if (e < 0.5) {
            o->padded = 1;
            fmt(o->ev_padded, sizeof o->ev_padded, "section '%s' at file offset 0x%X is %u MB of almost nothing (randomness %.2f of 8)",
                s->name, s->rawptr, s->rawsize >> 20, e);
        }
    }
    if (ep && p->ns && !ep_code && !o->dotnet) {
        o->ep_outside = 1;
        const char *where = "no section";
        for (int i = 0; i < p->ns; i++) {
            const sect_t *s = &p->s[i];
            uint32_t span = s->vsize > s->rawsize ? s->vsize : s->rawsize;
            if (ep >= s->va && ep - s->va < span) { where = s->name; break; }
        }
        fmt(o->ev_entry, sizeof o->ev_entry, "entry point 0x%X is in '%s', which is not marked as code", ep, where);
    }
    /* appended data, not counting the signature */
    if (end && end < p->size) {
        uint64_t tail = p->size - end;
        if (cert_off >= end && cert_off + cert_size <= p->size) tail -= cert_size > tail ? tail : cert_size;
        if (tail > 512) {
            o->overlay = tail;
            o->overlay_off = end;
            if (tail >= (4u << 20) && !o->padded && end < p->len) {
                size_t n = (size_t)(p->len - end < tail ? p->len - end : tail);
                double e = entropy(p->b + end, n);
                if (e < 0.5) {
                    o->padded = 1;
                    fmt(o->ev_padded, sizeof o->ev_padded, "%llu MB appended at file offset 0x%llX is almost all the same byte (randomness %.2f of 8)",
                        (unsigned long long)(tail >> 20), (unsigned long long)end, e);
                }
            }
            if (in(p->len, end, 64)) {
                const uint8_t *q = p->b + end;
                if (!memcmp(q + 4, "\xef\xbe\xad\xde" "Nullsoft", 12) || !memcmp(q + 8, "NullsoftInst", 12)) cpy(o->overlay_kind, sizeof o->overlay_kind, "NSIS installer");
                else if (!memcmp(q, "zlb\x1a", 4) || !memcmp(q, "idska32\x1a", 8) || !memcmp(q, "rDlPtS", 6)) cpy(o->overlay_kind, sizeof o->overlay_kind, "Inno Setup installer");
                else if (!memcmp(q, "7z\xbc\xaf\x27\x1c", 6)) cpy(o->overlay_kind, sizeof o->overlay_kind, "7-Zip archive");
                else if (!memcmp(q, "PK\x03\x04", 4)) cpy(o->overlay_kind, sizeof o->overlay_kind, "zip archive");
                else if (!memcmp(q, "MSCF", 4)) cpy(o->overlay_kind, sizeof o->overlay_kind, "cabinet archive");
                else if (q[0] == 'M' && q[1] == 'Z') cpy(o->overlay_kind, sizeof o->overlay_kind, "another program");
            }
        }
    }
}

/* ---- Authenticode ---- */
typedef struct { const uint8_t *p; size_t n; } der;
/* read one TLV from *d; val = its contents, whole = the TLV itself */
static int der_next(der *d, int *tag, der *val, der *whole) {
    if (d->n < 2) return 0;
    const uint8_t *s = d->p;
    int t = s[0];
    if ((t & 0x1f) == 0x1f) return 0;            /* multi-byte tags: not used in what we read */
    size_t i = 2, len = s[1];
    if (len & 0x80) {
        size_t k = len & 0x7f;
        if (k == 0 || k > 4 || d->n < 2 + k) return 0;
        len = 0;
        for (size_t j = 0; j < k; j++) len = (len << 8) | s[2 + j];
        i = 2 + k;
    }
    if (len > d->n - i) return 0;
    if (tag) *tag = t;
    if (val) { val->p = s + i; val->n = len; }
    if (whole) { whole->p = s; whole->n = i + len; }
    d->p += i + len; d->n -= i + len;
    return 1;
}
static int der_expect(der *d, int tag, der *val) {
    int t; der v;
    if (!der_next(d, &t, &v, NULL) || t != tag) return 0;
    if (val) *val = v;
    return 1;
}
static int oid_is(der v, const char *hex, size_t n) { return v.n == n && !memcmp(v.p, hex, n); }
#define OID(v, s) oid_is(v, s, sizeof(s) - 1)
#define OID_SIGNED_DATA "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"
#define OID_SPC_INDIRECT "\x2b\x06\x01\x04\x01\x82\x37\x02\x01\x04"
#define OID_SHA1 "\x2b\x0e\x03\x02\x1a"
#define OID_SHA256 "\x60\x86\x48\x01\x65\x03\x04\x02\x01"
#define OID_MSG_DIGEST "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x04"
#define OID_COUNTERSIG "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x06"
#define OID_RFC3161 "\x2b\x06\x01\x04\x01\x82\x37\x03\x03\x01"
#define OID_NESTED "\x2b\x06\x01\x04\x01\x82\x37\x02\x04\x01"
#define OID_CN "\x55\x04\x03"
#define OID_O "\x55\x04\x0a"

static int hash_alg(der algseq) {          /* 1 = SHA-1, 2 = SHA-256, 0 = other */
    der o;
    if (!der_expect(&algseq, 0x06, &o)) return 0;
    if (OID(o, OID_SHA1)) return 1;
    if (OID(o, OID_SHA256)) return 2;
    return 0;
}
/* Copy one part of a certificate name (CN = common name, O = organization). */
static void name_attr(der name, const char *oid, size_t oidn, char *out, size_t size) {
    der set, atv, o, v;
    int t, vt;
    while (der_next(&name, &t, &set, NULL)) {
        if (t != 0x31) continue;
        while (der_expect(&set, 0x30, &atv)) {
            if (!der_expect(&atv, 0x06, &o) || !der_next(&atv, &vt, &v, NULL)) continue;
            if (!oid_is(o, oid, oidn)) continue;
            if (vt == 0x1e) {                     /* BMPString: big-endian UTF-16, swap to little-endian */
                uint8_t tmp[512];
                size_t c = v.n / 2;
                if (c > 255) c = 255;
                for (size_t i = 0; i < c; i++) { tmp[2 * i] = v.p[2 * i + 1]; tmp[2 * i + 1] = v.p[2 * i]; }
                u16_to_utf8(tmp, c, out, size);
            } else {                              /* UTF8String, PrintableString, ... */
                size_t n = v.n < size - 1 ? v.n : size - 1;
                for (size_t i = 0; i < n; i++) out[i] = (v.p[i] < 32 || v.p[i] == 127) ? ' ' : (char)v.p[i];
                out[n] = 0;
            }
            return;
        }
    }
}

typedef struct {
    int ok;
    int alg;                         /* digest algorithm of the file hash */
    uint8_t digest[32]; size_t dlen;
    der spc_content;                 /* SpcIndirectDataContent contents (what messageDigest covers) */
    int signer_alg;
    uint8_t msg_digest[32]; size_t mdlen;
    char signer[128];
    int timestamped, nested;
} pkcs7_t;

static int parse_pkcs7(const uint8_t *p, size_t n, pkcs7_t *k) {
    memset(k, 0, sizeof *k);
    der top = {p, n}, ci, o, ex, sd;
    if (!der_expect(&top, 0x30, &ci)) return 0;
    if (!der_expect(&ci, 0x06, &o) || !OID(o, OID_SIGNED_DATA)) return 0;
    if (!der_expect(&ci, 0xa0, &ex) || !der_expect(&ex, 0x30, &sd)) return 0;
    der ver, algs, inner;
    if (!der_expect(&sd, 0x02, &ver) || !der_expect(&sd, 0x31, &algs) || !der_expect(&sd, 0x30, &inner)) return 0;
    der io, iex, spc;
    if (!der_expect(&inner, 0x06, &io) || !OID(io, OID_SPC_INDIRECT)) return 0;
    if (!der_expect(&inner, 0xa0, &iex) || !der_expect(&iex, 0x30, &spc)) return 0;
    k->spc_content = spc;
    der spcw = spc, data, dinfo, alg, dig;
    if (!der_expect(&spcw, 0x30, &data) || !der_expect(&spcw, 0x30, &dinfo)) return 0;
    if (!der_expect(&dinfo, 0x30, &alg) || !der_expect(&dinfo, 0x04, &dig)) return 0;
    k->alg = hash_alg(alg);
    if (dig.n > 32) return 0;
    memcpy(k->digest, dig.p, dig.n); k->dlen = dig.n;
    /* certificates, crls, signerInfos */
    der certs = {0}, signers = {0};
    int t; der v;
    while (der_next(&sd, &t, &v, NULL)) {
        if (t == 0xa0) certs = v;
        else if (t == 0x31) signers = v;
    }
    der si;
    if (!der_expect(&signers, 0x30, &si)) return 0;
    der siv, ias, iss_w, serial, salg;
    if (!der_expect(&si, 0x02, &siv) || !der_expect(&si, 0x30, &ias)) return 0;
    if (!der_next(&ias, &t, NULL, &iss_w) || t != 0x30 || !der_expect(&ias, 0x02, &serial)) return 0;
    if (!der_expect(&si, 0x30, &salg)) return 0;
    k->signer_alg = hash_alg(salg);
    while (der_next(&si, &t, &v, NULL)) {
        der attr;
        if (t != 0xa0 && t != 0xa1) continue;
        while (der_expect(&v, 0x30, &attr)) {
            der ao, aset;
            if (!der_expect(&attr, 0x06, &ao) || !der_expect(&attr, 0x31, &aset)) continue;
            if (t == 0xa0 && OID(ao, OID_MSG_DIGEST)) {
                der md;
                if (der_expect(&aset, 0x04, &md) && md.n <= 32) { memcpy(k->msg_digest, md.p, md.n); k->mdlen = md.n; }
            } else if (t == 0xa1 && (OID(ao, OID_COUNTERSIG) || OID(ao, OID_RFC3161))) k->timestamped = 1;
            else if (t == 0xa1 && OID(ao, OID_NESTED)) k->nested++;
        }
    }
    /* the signer's certificate: same issuer and serial number */
    der cert;
    while (der_expect(&certs, 0x30, &cert)) {
        der tbs, x, cser, sigalg, iss, validity, subj;
        if (!der_expect(&cert, 0x30, &tbs)) continue;
        der tw = tbs;
        if (!der_next(&tw, &t, &x, NULL)) continue;
        if (t == 0xa0) { if (!der_expect(&tw, 0x02, &cser)) continue; }
        else if (t == 0x02) cser = x;
        else continue;
        der issw;
        if (!der_expect(&tw, 0x30, &sigalg) || !der_next(&tw, &t, &iss, &issw) || t != 0x30) continue;
        if (!der_expect(&tw, 0x30, &validity) || !der_expect(&tw, 0x30, &subj)) continue;
        if (cser.n != serial.n || memcmp(cser.p, serial.p, serial.n)) continue;
        if (issw.n != iss_w.n || memcmp(issw.p, iss_w.p, issw.n)) continue;
        name_attr(subj, OID_O, 3, k->signer, sizeof k->signer);
        if (!k->signer[0]) name_attr(subj, OID_CN, 3, k->signer, sizeof k->signer);
        break;
    }
    k->ok = 1;
    return 1;
}

typedef struct { const uint8_t *b; size_t len; FILE *fp; } src_t;
static int seek_to(FILE *fp, uint64_t off) {
#ifdef _WIN32
    return _fseeki64(fp, (long long)off, SEEK_SET) == 0;
#else
    return fseeko(fp, (off_t)off, SEEK_SET) == 0;
#endif
}
static int src_hash(const src_t *s, uint64_t from, uint64_t to, int alg, zc_sha1 *h1, zc_sha256 *h2) {
    if (to <= from) return 1;
    if (to <= s->len) {
        if (alg == 1) zc_sha1_update(h1, s->b + from, (size_t)(to - from));
        else zc_sha256_update(h2, s->b + from, (size_t)(to - from));
        return 1;
    }
    if (!s->fp) return 0;
    uint8_t *buf = (uint8_t *)malloc(1 << 16);
    if (!buf) return 0;
    if (!seek_to(s->fp, from)) { free(buf); return 0; }
    uint64_t left = to - from;
    while (left) {
        size_t want = left < (1 << 16) ? (size_t)left : (1 << 16);
        size_t got = fread(buf, 1, want, s->fp);
        if (got != want) { free(buf); return 0; }
        if (alg == 1) zc_sha1_update(h1, buf, got); else zc_sha256_update(h2, buf, got);
        left -= got;
    }
    free(buf);
    return 1;
}

#ifdef _WIN32
/* Ask Windows: is the signer's signature genuine, and does the certificate
 * chain up to a root this PC trusts for code signing? */
static zc_sig_state win_verify(const uint8_t *der_blob, size_t n, int timestamped, char *note, size_t notesz) {
    zc_sig_state st = ZC_SIG_BROKEN;
    HCRYPTMSG msg = CryptMsgOpenToDecode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, 0, NULL, NULL);
    if (!msg) { cpy(note, notesz, "Windows could not read the signature"); return ZC_SIG_UNCHECKED; }
    HCERTSTORE store = NULL;
    PCCERT_CONTEXT cert = NULL;
    PCCERT_CHAIN_CONTEXT chain = NULL;
    CERT_INFO *ci = NULL;
    DWORD cb = 0;
    if (!CryptMsgUpdate(msg, der_blob, (DWORD)n, TRUE)) { cpy(note, notesz, "the signature data is damaged"); goto done; }
    if (!CryptMsgGetParam(msg, CMSG_SIGNER_CERT_INFO_PARAM, 0, NULL, &cb) || !cb) { cpy(note, notesz, "the signature names no signer"); goto done; }
    ci = (CERT_INFO *)malloc(cb);
    if (!ci || !CryptMsgGetParam(msg, CMSG_SIGNER_CERT_INFO_PARAM, 0, ci, &cb)) { cpy(note, notesz, "the signature names no signer"); goto done; }
    store = CertOpenStore(CERT_STORE_PROV_MSG, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, msg);
    if (store) cert = CertGetSubjectCertificateFromStore(store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, ci);
    if (!cert) { cpy(note, notesz, "the signer's certificate is missing"); goto done; }
    if (!CryptMsgControl(msg, 0, CMSG_CTRL_VERIFY_SIGNATURE, cert->pCertInfo)) {
        cpy(note, notesz, "the signer's signature does not check out (forged or damaged)");
        goto done;
    }
    {
        LPSTR usage[] = {(LPSTR)szOID_PKIX_KP_CODE_SIGNING};
        CERT_CHAIN_PARA cp;
        memset(&cp, 0, sizeof cp);
        cp.cbSize = sizeof cp;
        cp.RequestedUsage.dwType = USAGE_MATCH_TYPE_AND;
        cp.RequestedUsage.Usage.cUsageIdentifier = 1;
        cp.RequestedUsage.Usage.rgpszUsageIdentifier = usage;
        if (!CertGetCertificateChain(NULL, cert, NULL, store, &cp, 0, NULL, &chain)) {
            st = ZC_SIG_UNCHECKED; cpy(note, notesz, "Windows could not build the certificate chain"); goto done;
        }
        DWORD err = chain->TrustStatus.dwErrorStatus;
        err &= ~(DWORD)(CERT_TRUST_REVOCATION_STATUS_UNKNOWN | CERT_TRUST_IS_OFFLINE_REVOCATION);
        if (timestamped) err &= ~(DWORD)CERT_TRUST_IS_NOT_TIME_VALID;
        if (err & CERT_TRUST_IS_REVOKED) { st = ZC_SIG_BROKEN; cpy(note, notesz, "the certificate has been revoked"); }
        else if (err & CERT_TRUST_IS_NOT_SIGNATURE_VALID) { st = ZC_SIG_BROKEN; cpy(note, notesz, "a certificate in the chain is forged"); }
        else if (err & (CERT_TRUST_IS_UNTRUSTED_ROOT | CERT_TRUST_IS_PARTIAL_CHAIN)) {
            st = ZC_SIG_UNTRUSTED; cpy(note, notesz, "the certificate doesn't come from an authority this PC trusts (it may be self-made)");
        } else if (err & CERT_TRUST_IS_NOT_VALID_FOR_USAGE) {
            st = ZC_SIG_UNTRUSTED; cpy(note, notesz, "the certificate isn't meant for signing programs");
        } else if (err & CERT_TRUST_IS_NOT_TIME_VALID) {
            st = ZC_SIG_EXPIRED; cpy(note, notesz, "the certificate has expired and the signature has no timestamp");
        } else if (err) {
            st = ZC_SIG_UNTRUSTED; fmt(note, notesz, "Windows does not trust the certificate (code 0x%lx)", (unsigned long)err);
        } else {
            st = ZC_SIG_TRUSTED; cpy(note, notesz, "Windows verified the publisher's certificate");
        }
    }
done:
    if (chain) CertFreeCertificateChain(chain);
    if (cert) CertFreeCertificateContext(cert);
    if (store) CertCloseStore(store, 0);
    free(ci);
    CryptMsgClose(msg);
    return st;
}
#endif

static void check_signature(const pe_t *p, const src_t *src, zc_pe_info *o, uint64_t *cert_off, uint64_t *cert_size) {
    uint32_t coff, csz;
    *cert_off = *cert_size = 0;
    if (!dir(p, 4, &coff, &csz)) { o->sig = ZC_SIG_NONE; return; }   /* the security directory holds a file offset */
    o->sig_present = 1;
    *cert_off = coff; *cert_size = csz;
    if ((uint64_t)coff + csz > p->size || csz < 8 || csz > 16u * 1024 * 1024) {
        o->sig = ZC_SIG_BROKEN; cpy(o->sig_note, sizeof o->sig_note, "the signature block points outside the file");
        return;
    }
    /* the certificate table itself */
    uint8_t *tbl = NULL;
    const uint8_t *cert;
    if ((uint64_t)coff + csz <= p->len) cert = p->b + coff;
    else {
        if (!src->fp) { o->sig = ZC_SIG_UNCHECKED; cpy(o->sig_note, sizeof o->sig_note, "the file is too large to check its signature here"); return; }
        tbl = (uint8_t *)malloc(csz);
        if (!tbl) { o->sig = ZC_SIG_UNCHECKED; return; }
        if (!seek_to(src->fp, coff) || fread(tbl, 1, csz, src->fp) != csz) { free(tbl); o->sig = ZC_SIG_UNCHECKED; cpy(o->sig_note, sizeof o->sig_note, "could not read the signature"); return; }
        cert = tbl;
    }
    uint32_t wlen = r32(cert);
    uint16_t wtype = r16(cert + 6);
    if (wlen < 8 || wlen > csz || wtype != 2) {
        o->sig = ZC_SIG_BROKEN; cpy(o->sig_note, sizeof o->sig_note, "the signature block is not a normal code signature");
        free(tbl); return;
    }
    const uint8_t *blob = cert + 8;
    size_t blen = wlen - 8;
    /* Anything stored in the signature block after the signature itself is not
     * covered by the signature, yet Windows still calls the file validly signed.
     * Attackers hide payloads there in genuine Microsoft files. Up to 8 bytes of
     * zeros are normal alignment. */
    {
        size_t der = 0;
        if (blen >= 2 && blob[0] == 0x30) {
            if (blob[1] < 0x80) der = 2 + blob[1];
            else {
                size_t nb = blob[1] & 0x7f, v = 0;
                if (nb >= 1 && nb <= 4 && blen >= 2 + nb) { for (size_t i = 0; i < nb; i++) v = (v << 8) | blob[2 + i]; der = 2 + nb + v; }
            }
        }
        if (der && der <= blen) {
            uint64_t extra_in = blen - der, extra_after = (uint64_t)csz - wlen;
            uint64_t hidden = extra_in + extra_after;
            int nonzero = 0;
            for (size_t i = der; i < blen && !nonzero; i++) nonzero = blob[i] != 0;
            for (uint64_t i = wlen; i < csz && !nonzero; i++) nonzero = cert[i] != 0;
            if (hidden > 64 || (hidden > 8 && nonzero)) {
                o->sig_hidden = hidden;
                fmt(o->ev_sighidden, sizeof o->ev_sighidden,
                    "signature block at file offset 0x%X is %u bytes; the signature inside it ends after %zu bytes; %llu extra bytes%s follow it",
                    coff, csz, der + 8, (unsigned long long)hidden, nonzero ? " of data" : "");
            }
        }
    }
    pkcs7_t k;
    if (!parse_pkcs7(blob, blen, &k)) {
        o->sig = ZC_SIG_BROKEN; cpy(o->sig_note, sizeof o->sig_note, "the signature data is damaged");
        free(tbl); return;
    }
    cpy(o->signer, sizeof o->signer, k.signer[0] ? k.signer : "an unnamed signer");
    o->timestamped = k.timestamped; o->nested_sigs = k.nested;
    cpy(o->sig_hash, sizeof o->sig_hash, k.alg == 1 ? "SHA-1" : k.alg == 2 ? "SHA-256" : "other");
    if (!k.alg || (k.alg == 1 && k.dlen != 20) || (k.alg == 2 && k.dlen != 32)) {
        o->sig = ZC_SIG_UNCHECKED; cpy(o->sig_note, sizeof o->sig_note, "it uses a hash this tool can't check");
        free(tbl); return;
    }
    /* the file's own hash, skipping the checksum, the pointer to the signature and the signature */
    uint64_t cks = (uint64_t)p->opt + 64, sec = (uint64_t)p->dirs + 32;
    if (coff < sec + 8) {
        o->sig = ZC_SIG_BROKEN; cpy(o->sig_note, sizeof o->sig_note, "the signature overlaps the program header");
        free(tbl); return;
    }
    zc_sha1 h1; zc_sha256 h2;
    zc_sha1_init(&h1); zc_sha256_init(&h2);
    int ok = src_hash(src, 0, cks, k.alg, &h1, &h2) && src_hash(src, cks + 4, sec, k.alg, &h1, &h2) &&
             src_hash(src, sec + 8, coff, k.alg, &h1, &h2) && src_hash(src, (uint64_t)coff + csz, p->size, k.alg, &h1, &h2);
    if (!ok) {
        o->sig = ZC_SIG_UNCHECKED; cpy(o->sig_note, sizeof o->sig_note, "the file is too large to check its signature here");
        free(tbl); return;
    }
    uint8_t d[32];
    if (k.alg == 1) zc_sha1_final(&h1, d); else zc_sha256_final(&h2, d);
    if (memcmp(d, k.digest, k.dlen)) {
        o->sig = ZC_SIG_TAMPERED;
        cpy(o->sig_note, sizeof o->sig_note, "the file's contents no longer match what was signed");
        char a[65], b[65];
        for (size_t i = 0; i < k.dlen && i < 32; i++) { snprintf(a + 2 * i, 3, "%02x", k.digest[i]); snprintf(b + 2 * i, 3, "%02x", d[i]); }
        a[2 * (k.dlen < 32 ? k.dlen : 32)] = b[2 * (k.dlen < 32 ? k.dlen : 32)] = 0;
        fmt(o->ev_sig, sizeof o->ev_sig, "%s hash recorded in the signature: %s\nHash of the file as it is now:   %s",
            k.alg == 1 ? "SHA-1" : "SHA-256", a, b);
        free(tbl); return;
    }
    /* the signed attributes must cover exactly this content */
    if (k.mdlen && k.signer_alg) {
        uint8_t m[32];
        if (k.signer_alg == 1) { zc_sha1_init(&h1); zc_sha1_update(&h1, k.spc_content.p, k.spc_content.n); zc_sha1_final(&h1, m); }
        else { zc_sha256_init(&h2); zc_sha256_update(&h2, k.spc_content.p, k.spc_content.n); zc_sha256_final(&h2, m); }
        if ((k.signer_alg == 1 ? 20u : 32u) == k.mdlen && memcmp(m, k.msg_digest, k.mdlen)) {
            o->sig = ZC_SIG_BROKEN; cpy(o->sig_note, sizeof o->sig_note, "the signature's own records don't match (forged or damaged)");
            free(tbl); return;
        }
    }
#ifdef _WIN32
    o->sig = win_verify(blob, blen, k.timestamped, o->sig_note, sizeof o->sig_note);
#else
    o->sig = ZC_SIG_UNVERIFIED;
    cpy(o->sig_note, sizeof o->sig_note, "the file matches its signature; who signed it can only be confirmed on Windows");
#endif
    free(tbl);
}

/* ---- text inside the program: what it plans to touch ----
 * Infostealers carry the paths of browser password stores and wallets;
 * ransomware carries the commands that delete backups and a ransom note.
 * Both as plain text or as UTF-16 (Windows' own text format). */
static long find_text(const uint8_t *b, size_t n, const char *t) {
    size_t k = strlen(t);
    if (!k) return -1;
    int c0 = tolower((unsigned char)t[0]);
    for (size_t i = 0; i + k <= n; i++) {
        if (tolower(b[i]) != c0) continue;
        size_t j = 1;
        while (j < k && tolower(b[i + j]) == tolower((unsigned char)t[j])) j++;
        if (j == k) return (long)i;
        if (i + 2 * k <= n && b[i + 1] == 0) {       /* UTF-16: every second byte is zero */
            j = 1;
            while (j < k && b[i + 2 * j + 1] == 0 && tolower(b[i + 2 * j]) == tolower((unsigned char)t[j])) j++;
            if (j == k) return (long)i;
        }
    }
    return -1;
}
/* where the loot is: other programs' password stores and wallets. Chromium-based
 * apps carry their own "Login Data", so those names alone prove nothing. */
int zc_stealer_text(const uint8_t *b, size_t n, char *e, size_t esize) {
    static const char *targets[] = {"\\Google\\Chrome\\User Data", "\\Mozilla\\Firefox\\Profiles", "logins.json", "key4.db",
        "wallet.dat", "\\Exodus\\", "\\Electrum\\", "nkbihfbeogaeaoehlefnkodbefgpgknn" /* MetaMask */,
        "\\Telegram Desktop\\tdata", "\\discord\\Local Storage", "\\BraveSoftware\\Brave-Browser",
        "\\Microsoft\\Edge\\User Data", "\\Opera Software\\Opera Stable", "Local Extension Settings",
        "/Library/Application Support/Google/Chrome", ".config/google-chrome", "Login Keychain", "login.keychain", NULL};
    static const char *generic[] = {"Login Data", "Local State", "Web Data", "encrypted_key", "Cookies", NULL};
    int tgt = 0, gen = 0, hits = 0;
    e[0] = 0;
    for (int pass = 0; pass < 2; pass++)
        for (const char **t = pass ? generic : targets; *t; t++) {
            long at = find_text(b, n, *t);
            if (at < 0) continue;
            if (pass) gen++; else tgt++;
            size_t L = strlen(e);
            if (hits++ < 5) fmt(e + L, esize - L, "%s'%s' at 0x%lX", L ? ", " : "text inside: ", *t, (unsigned long)at);
        }
    if (tgt >= 2 && (gen >= 1 || tgt >= 3)) return 1;
    e[0] = 0;
    return 0;
}
static void scan_text(const uint8_t *b, size_t n, zc_pe_info *o) {
    size_t lim = n > (32u << 20) ? (32u << 20) : n;      /* the first 32 MB is plenty */
    if (zc_stealer_text(b, lim, o->ev_cap[8], sizeof o->ev_cap[0])) o->caps |= ZC_CAP_STEALER;
    static const char *ransom[] = {"vssadmin delete shadows", "vssadmin.exe delete shadows", "wmic shadowcopy delete",
        "bcdedit /set {default} recoveryenabled no", "wbadmin delete catalog", "your files have been encrypted",
        "all your files are encrypted", "decrypt your files", "README_TO_DECRYPT", NULL};
    int hits = 0;
    char *e = o->ev_cap[9];
    for (const char **t = ransom; *t; t++) {
        long at = find_text(b, lim, *t);
        if (at < 0) continue;
        size_t L = strlen(e);
        if (hits < 4) fmt(e + L, sizeof o->ev_cap[0] - L, "%s'%s' at 0x%lX", L ? ", " : "text inside: ", *t, (unsigned long)at);
        hits++;
    }
    if (hits >= 1) o->caps |= ZC_CAP_RANSOM; else e[0] = 0;
}

void zc_pe_analyze(const uint8_t *buf, size_t len, uint64_t size, FILE *fp, zc_pe_info *out) {
    memset(out, 0, sizeof *out);
    out->cpu = "";
    pe_t *p = (pe_t *)calloc(1, sizeof(pe_t));
    if (!p) return;
    p->b = buf; p->len = len < size ? len : (size_t)size; p->size = size;
    out->partial = len < size;
    if (!parse_headers(p, out)) { free(p); return; }
    src_t src = {buf, p->len, fp};
    uint64_t coff = 0, csz = 0;
    check_signature(p, &src, out, &coff, &csz);
    parse_imports(p, out);
    parse_resources(p, out);
    parse_sections(p, out, coff, csz);
    scan_text(p->b, p->len, out);
    free(p);
}

char *zc_pe_facts(const zc_pe_info *pe) {
    size_t cap = 2048, n = 0;
    char *s = (char *)malloc(cap);
    if (!s) return NULL;
    s[0] = 0;
#define ADD(...) do { if (n < cap) n += (size_t)snprintf(s + n, cap - n, __VA_ARGS__); } while (0)
    if (!pe->is_pe) {
        if (pe->broken) ADD("Program: broken (%s)\n", pe->broken_why);
        return s;
    }
    ADD("Program: %s %s%s%s%s\n", pe->cpu, pe->driver ? "driver" : pe->dll ? "DLL" : "program",
        pe->dotnet ? " (.NET)" : "", pe->gui ? ", windowed" : "", pe->broken ? ", BROKEN" : "");
    if (pe->broken) ADD("Problem: %s\n", pe->broken_why);
    if (!pe->sig_present) ADD("Signature: none (you can't tell who made it)\n");
    else {
        ADD("Signed by: %s\n", pe->signer[0] ? pe->signer : "?");
        ADD("Signature: %s (%s%s)\n", zc_sig_name(pe->sig), pe->sig_note, pe->timestamped ? "; timestamped" : "");
    }
    if (pe->broken) {                    /* the rest would only describe garbage */
        if (n && s[n - 1] == '\n') s[n - 1] = 0;
        return s;
    }
    if (pe->company[0] || pe->product[0] || pe->description[0]) {
        ADD("Says it is: %s%s%s%s%s\n", pe->description[0] ? pe->description : pe->product,
            pe->company[0] ? " by " : "", pe->company, pe->version[0] ? ", version " : "", pe->version);
        if (pe->original[0]) ADD("Original name: %s\n", pe->original);
    } else ADD("Says it is: (no version information)\n");
    if (pe->dotnet && pe->n_imports <= 1) ADD("Functions: a .NET program, not listed in the file\n");
    else if (pe->partial && !pe->n_import_dlls) ADD("Functions: not examined (the file is very large)\n");
    else ADD("Functions: uses %d from %d Windows libraries%s\n", pe->n_imports, pe->n_import_dlls,
             pe->cap_apis[0] ? "" : ", nothing unusual");
    if (pe->cap_apis[0]) ADD("Risky calls: %s\n", pe->cap_apis);
    if (pe->packer[0]) ADD("Packed with: %s\n", pe->packer);
    if (pe->code_entropy > 0) ADD("Randomness: %.2f of 8%s\n", pe->code_entropy, pe->code_entropy >= 7.2 ? " (compressed or encrypted)" : "");
    if (pe->overlay) {
        char hb[32];
        double v = (double)pe->overlay;
        const char *u = "bytes";
        if (v >= 1048576) { v /= 1048576; u = "MiB"; } else if (v >= 1024) { v /= 1024; u = "KiB"; }
        snprintf(hb, sizeof hb, "%.1f %s", v, u);
        ADD("Appended data: %s%s%s\n", hb, pe->overlay_kind[0] ? ", " : "", pe->overlay_kind);
    }
    if (pe->caps & ZC_CAP_ADMIN) ADD("Rights: asks for administrator rights when started\n");
    if (pe->partial) ADD("Note: only the first 64 MiB of this large file was examined\n");
    if (n && s[n - 1] == '\n') s[n - 1] = 0;
#undef ADD
    return s;
}
