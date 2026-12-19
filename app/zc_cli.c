/* zc_cli.c - zipcheck command line.
 *   zipcheck-cli [--json] [-q] [-v] [-i] [--folder] [--html DIR] [--defender] [--max-depth N] FILE_OR_DIR...
 * Exit codes: 0 clean, 1 suspicious, 2 malicious, 3 could not be analyzed. */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "zc_core.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <io.h>
#define isatty _isatty
#define fileno _fileno
#else
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

static int color = 0;
static const char *vcolor(zc_verdict v) {
    switch (v) { case ZC_CLEAN: return "\033[32m"; case ZC_SUSPICIOUS: return "\033[33m"; case ZC_MALICIOUS: return "\033[31m"; default: return "\033[35m"; }
}
static const char *scolor(zc_sev s) {
    switch (s) { case ZC_CRITICAL: return "\033[31;1m"; case ZC_HIGH: return "\033[31m"; case ZC_MEDIUM: return "\033[33m"; case ZC_LOW: return "\033[36m"; default: return "\033[2m"; }
}

static void upcase(const char *s, char *o) { while (*s) { *o++ = (char)(*s >= 'a' && *s <= 'z' ? *s - 32 : *s); s++; } *o = 0; }

/* print text indented, one output line per line of text */
static void print_lines(const char *label, const char *text) {
    printf("        %s ", label);
    for (const char *p = text; *p; p++) {
        putchar(*p);
        if (*p == '\n') printf("        %*s ", (int)strlen(label), "");
    }
    printf("\n");
}

static void print_report(const zc_report *r, int quiet, int verbose) {
    char v[16], hb[32];
    upcase(zc_verdict_name(r->verdict), v);
    if (color) printf("%s%-12s\033[0m %s\n", vcolor(r->verdict), v, r->path);
    else printf("%-12s %s\n", v, r->path);
    if (quiet) return;
    zc_human(r->size, hb, sizeof hb);
    printf("    sha256 %s  size %s  %s %ld  score %d\n", r->sha256, hb, r->is_folder ? "files" : "entries", r->entries, r->score);
    printf("    level %d (%s)  case %s\n", r->level, zc_level_name(r->level), r->case_id);
    if (r->threat) {
        if (color) printf("    likely type: \033[1m%s\033[0m  (confidence: %s)\n", r->threat, r->threat_confidence);
        else printf("    likely type: %s  (confidence: %s)\n", r->threat, r->threat_confidence);
        printf("    why: %s\n", r->threat_basis);
    }
    if (r->motw) printf("    %s\n", r->motw);
    if (r->av_threats == 0) printf("    Microsoft Defender: no threats found\n");
    if (r->error) printf("    error: %s\n", r->error);
    /* group repeats of the same (check, severity) beyond 3 */
    size_t n = r->nfindings;
    int *count = (int *)calloc(n ? n : 1, sizeof(int));
    for (size_t i = 0; i < n; i++) {
        const zc_finding *f = &r->findings[i];
        size_t key = i;
        for (size_t j = 0; j < i; j++)
            if (r->findings[j].sev == f->sev && !strcmp(r->findings[j].check, f->check)) { key = j; break; }
        if (f->sev == ZC_INFO && !f->good && !verbose) continue;     /* plain facts ("it's a program") only with -v */
        count[key]++;
        if (count[key] > 3 && !verbose) continue;
        char s[16];
        if (f->good) strcpy(s, "GOOD"); else upcase(zc_sev_name(f->sev), s);
        if (f->good && color) { printf("    + \033[32m%-9s\033[0m %s", s, f->message); if (f->entry) printf(" [%s]", f->entry); printf("\n"); continue; }
        if (f->good) { printf("    + %-9s %s", s, f->message); if (f->entry) printf(" [%s]", f->entry); printf("\n"); continue; }
        if (color) printf("    - %s%-9s\033[0m %s", scolor(f->sev), s, f->message);
        else printf("    - %-9s %s", s, f->message);
        if (f->entry) printf(" [%s]", f->entry);
        printf("\n");
        if (f->sev >= ZC_MEDIUM || verbose) {
            if (f->evidence) print_lines("evidence:", f->evidence);
            if (f->harm) print_lines("harm:    ", f->harm);
        }
    }
    for (size_t i = 0; i < n; i++)
        if (count[i] > 3 && !verbose)
            printf("      ... and %d more '%s' findings (use --verbose to list all)\n", count[i] - 3, r->findings[i].check);
    free(count);
    printf("\n");
}

typedef struct { char **v; size_t n, cap; } plist;
static void padd(plist *p, const char *s) {
    if (p->n == p->cap) { p->cap = p->cap ? p->cap * 2 : 16; p->v = (char **)realloc(p->v, p->cap * sizeof(char *)); }
    p->v[p->n] = (char *)malloc(strlen(s) + 1); strcpy(p->v[p->n], s); p->n++;
}
static int ends_zip(const char *s) { size_t n = strlen(s); return n >= 4 && (s[n-4] == '.') && (s[n-3] | 32) == 'z' && (s[n-2] | 32) == 'i' && (s[n-1] | 32) == 'p'; }
static int cmpstr(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

#ifdef _WIN32
static char *narrow(const wchar_t *w) {
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    char *s = (char *)malloc((size_t)n);
    WideCharToMultiByte(CP_UTF8, 0, w, -1, s, n, NULL, NULL);
    return s;
}
static int is_dir(const char *p) {
    wchar_t w[32768]; MultiByteToWideChar(CP_UTF8, 0, p, -1, w, 32768);
    DWORD a = GetFileAttributesW(w);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}
static void walk(const char *dir, plist *out) {
    wchar_t w[32768];
    char *pat = (char *)malloc(strlen(dir) + 3);
    sprintf(pat, "%s\\*", dir);
    MultiByteToWideChar(CP_UTF8, 0, pat, -1, w, 32768);
    free(pat);
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(w, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    plist files = {0}, dirs = {0};
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        char *nm = narrow(fd.cFileName);
        char *full = (char *)malloc(strlen(dir) + strlen(nm) + 2);
        sprintf(full, "%s\\%s", dir, nm);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) padd(&dirs, full); else padd(&files, full);
        free(nm); free(full);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    if (files.n) qsort(files.v, files.n, sizeof(char *), cmpstr);
    if (dirs.n) qsort(dirs.v, dirs.n, sizeof(char *), cmpstr);
    for (size_t i = 0; i < files.n; i++) { if (ends_zip(files.v[i]) || zc_is_zip_file(files.v[i])) padd(out, files.v[i]); free(files.v[i]); }
    for (size_t i = 0; i < dirs.n; i++) { walk(dirs.v[i], out); free(dirs.v[i]); }
    free(files.v); free(dirs.v);
}
#else
static int is_dir(const char *p) { struct stat st; return stat(p, &st) == 0 && S_ISDIR(st.st_mode); }
static void walk(const char *dir, plist *out) {
    DIR *d = opendir(dir);
    if (!d) return;
    plist files = {0}, dirs = {0};
    struct dirent *e;
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        char *full = (char *)malloc(strlen(dir) + strlen(e->d_name) + 2);
        sprintf(full, "%s/%s", dir, e->d_name);
        struct stat st;
        if (lstat(full, &st) == 0) {
            if (S_ISDIR(st.st_mode)) padd(&dirs, full);
            else if (S_ISREG(st.st_mode)) padd(&files, full);
        }
        free(full);
    }
    closedir(d);
    if (files.n) qsort(files.v, files.n, sizeof(char *), cmpstr);
    if (dirs.n) qsort(dirs.v, dirs.n, sizeof(char *), cmpstr);
    for (size_t i = 0; i < files.n; i++) { if (ends_zip(files.v[i]) || zc_is_zip_file(files.v[i])) padd(out, files.v[i]); free(files.v[i]); }
    for (size_t i = 0; i < dirs.n; i++) { walk(dirs.v[i], out); free(dirs.v[i]); }
    free(files.v); free(dirs.v);
}
#endif

static char *default_qdir(void) {
    const char *home = getenv("USERPROFILE");
    if (!home) home = getenv("HOME");
    if (!home) home = ".";
    char *q = (char *)malloc(strlen(home) + 20);
#ifdef _WIN32
    sprintf(q, "%s\\zip-quarantine", home);
#else
    sprintf(q, "%s/zip-quarantine", home);
#endif
    return q;
}

static void ask_action(const zc_report *r, const char *qdir) {
    char line[64];
    for (;;) {
        const char *base = r->path + strlen(r->path);
        while (base > r->path && base[-1] != '/' && base[-1] != '\\') base--;
        printf("  What now with %s?  [q]uarantine  [d]elete  [v]iew all details  [i]gnore  > ", base);
        fflush(stdout);
        if (!fgets(line, sizeof line, stdin)) return;
        char c = line[0] | 32;
        if (c == 'q') {
            char *dest = zc_quarantine(r->path, qdir);
            if (dest) { printf("  -> moved to %s\n\n", dest); free(dest); return; }
            printf("  !! could not move the file\n\n");
        } else if (c == 'd') {
            printf("  Delete permanently? type yes > "); fflush(stdout);
            if (fgets(line, sizeof line, stdin) && !strncmp(line, "yes", 3)) {
                if (zc_delete_file(r->path)) { printf("  -> deleted\n\n"); return; }
                printf("  !! could not delete the file\n\n");
            }
        } else if (c == 'v') {
            print_report(r, 0, 1);
            for (size_t i = 0; i < r->nhashes; i++) printf("    %s  %s\n", r->hashes[i].sha256, r->hashes[i].name);
        } else if (c == 'i' || line[0] == '\n') {
            printf("  -> left in place\n\n");
            return;
        }
    }
}

static void write_html(const zc_report *r, const char *dir) {
#ifdef _WIN32
    char *out = (char *)malloc(strlen(dir) + 48);
    sprintf(out, "%s\\%s.html", dir, r->case_id);
#else
    char *out = (char *)malloc(strlen(dir) + 48);
    sprintf(out, "%s/%s.html", dir, r->case_id);
#endif
    FILE *fp = (FILE *)zc_fopen_utf8(out, "wb");
    if (fp) {
        char *h = zc_report_html(r);
        fputs(h, fp);
        free(h);
        fclose(fp);
        fprintf(stderr, "report: %s\n", out);
    } else fprintf(stderr, "could not write %s\n", out);
    free(out);
}

static void usage(void) {
    fprintf(stderr,
        "zipcheck " ZC_VERSION " - statically check ZIP files for malicious content. Nothing is extracted or executed.\n\n"
        "usage: zipcheck-cli [options] FILE_OR_DIR [FILE_OR_DIR ...]\n\n"
        "  --json            print JSON reports\n"
        "  -q, --quiet       one verdict line per file\n"
        "  -v, --verbose     list every finding instead of grouping repeats\n"
        "  -i, --interactive ask what to do with each flagged zip (quarantine / delete / details / ignore)\n"
        "  --quarantine DIR  quarantine folder for -i (default ~/zip-quarantine)\n"
        "  --folder          check each folder as one package (side-loading layouts, decoys)\n"
        "                    instead of looking for zips inside it\n"
        "  --html DIR        also write an HTML case report for each item into DIR\n"
        "  --defender        also ask Microsoft Defender to scan each item (Windows, report only)\n"
        "  --max-depth N     how deep to follow nested zips (default 3)\n"
        "  --no-color        plain output\n\n"
        "exit codes: 0 clean, 1 suspicious, 2 malicious, 3 could not be analyzed\n");
}

#ifdef _WIN32
int wmain(int argc, wchar_t **wargv);
int wmain(int argc, wchar_t **wargv) {
    char **argv = (char **)malloc(sizeof(char *) * (size_t)(argc + 1));
    for (int i = 0; i < argc; i++) argv[i] = narrow(wargv[i]);
    argv[argc] = NULL;
    SetConsoleOutputCP(CP_UTF8);
#else
int main(int argc, char **argv) {
#endif
    int json = 0, quiet = 0, verbose = 0, interactive = 0, depth = ZC_DEFAULT_MAX_DEPTH, nocolor = 0;
    int folders = 0, defender = 0;
    char *qdir = NULL, *html_dir = NULL;
    plist targets = {0};
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--json")) json = 1;
        else if (!strcmp(a, "-q") || !strcmp(a, "--quiet")) quiet = 1;
        else if (!strcmp(a, "-v") || !strcmp(a, "--verbose")) verbose = 1;
        else if (!strcmp(a, "-i") || !strcmp(a, "--interactive")) interactive = 1;
        else if (!strcmp(a, "--no-color")) nocolor = 1;
        else if (!strcmp(a, "--folder")) folders = 1;
        else if (!strcmp(a, "--defender")) defender = 1;
        else if (!strcmp(a, "--html") && i + 1 < argc) html_dir = argv[++i];
        else if (!strcmp(a, "--max-depth") && i + 1 < argc) depth = atoi(argv[++i]);
        else if (!strcmp(a, "--quarantine") && i + 1 < argc) qdir = argv[++i];
        else if (!strcmp(a, "-h") || !strcmp(a, "--help")) { usage(); return 0; }
        else if (a[0] == '-' && a[1]) { fprintf(stderr, "unknown option %s\n", a); usage(); return 3; }
        else padd(&targets, a);
    }
    if (!targets.n) { usage(); return 3; }
    color = !nocolor && !json && isatty(fileno(stdout));
#ifdef _WIN32
    if (color) {
        HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE); DWORD m;
        if (GetConsoleMode(h, &m)) SetConsoleMode(h, m | 0x0004 /* ENABLE_VIRTUAL_TERMINAL_PROCESSING */);
    }
#endif
    plist paths = {0};
    for (size_t i = 0; i < targets.n; i++) {
        if (is_dir(targets.v[i]) && !folders) walk(targets.v[i], &paths);
        else padd(&paths, targets.v[i]);
    }
    int any_mal = 0, any_sus = 0, any_err = 0;
    char *qd = qdir ? NULL : default_qdir();
    if (json) printf("[");
    for (size_t i = 0; i < paths.n; i++) {
        zc_report *r = zc_analyze_path(paths.v[i], depth, NULL, NULL, NULL);
        if (!r) { fprintf(stderr, "out of memory\n"); return 3; }
        if (defender && r->verdict != ZC_ERROR) {
            zc_av_result av = zc_defender_scan(paths.v[i], 1);
            if (av.threats >= 0) zc_report_set_av(r, av.threats, av.names);
            else if (!json) fprintf(stderr, "Defender: %s\n", av.error ? av.error : "no result");
            zc_av_result_free(&av);
        }
        if (html_dir) write_html(r, html_dir);
        if (r->verdict == ZC_MALICIOUS) any_mal = 1;
        else if (r->verdict == ZC_SUSPICIOUS) any_sus = 1;
        else if (r->verdict == ZC_ERROR) any_err = 1;
        if (json) {
            char *j = zc_report_json(r, 1);
            printf("%s%s", i ? ",\n" : "\n", j);
            free(j);
        } else {
            print_report(r, quiet, verbose);
            if (interactive && (r->verdict == ZC_MALICIOUS || r->verdict == ZC_SUSPICIOUS)) ask_action(r, qdir ? qdir : qd);
        }
        zc_report_free(r);
    }
    if (json) printf("\n]\n");
    free(qd);
    for (size_t i = 0; i < paths.n; i++) free(paths.v[i]);
    for (size_t i = 0; i < targets.n; i++) free(targets.v[i]);
    free(paths.v); free(targets.v);
    return any_mal ? 2 : any_sus ? 1 : any_err ? 3 : 0;
}
