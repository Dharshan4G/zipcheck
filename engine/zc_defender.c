/* zc_defender.c - asks Microsoft Defender for a second opinion.
 *
 * We run Defender's own command-line scanner (MpCmdRun.exe) on the one file
 * or folder, capture what it prints and read the verdict out of it. No shell
 * is involved and nothing about Defender's settings is changed. The parser is
 * plain text handling, so the tests run it on any system. */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "zc_core.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#endif

static char *dup_n(const char *s, size_t n) {
    char *d = (char *)malloc(n + 1);
    if (!d) return NULL;
    memcpy(d, s, n);
    d[n] = 0;
    return d;
}

static int starts_ci(const char *s, const char *prefix) {
    for (; *prefix; s++, prefix++)
        if (tolower((unsigned char)*s) != tolower((unsigned char)*prefix)) return 0;
    return 1;
}

/* "Scanning C:\x.zip found 2 threats." -> 2, "found no threats" -> 0, else -1 */
static int threat_count(const char *line, size_t n) {
    const char *found = NULL;
    int has_threat = 0;
    for (size_t i = 0; i + 6 <= n; i++) {
        if (starts_ci(line + i, "found ")) found = line + i + 6;
        if (i + 6 <= n && starts_ci(line + i, "threat")) has_threat = 1;
    }
    if (!found || !has_threat) return -1;
    if (starts_ci(found, "no ")) return 0;
    int count = 0, digits = 0;
    while (isdigit((unsigned char)*found) && count < 1000000) { count = count * 10 + (*found++ - '0'); digits = 1; }
    return digits ? count : -1;
}

int zc_defender_parse(const char *output, char **names) {
    int reported = -1, finished = 0, named = 0;
    size_t cap = 256, len = 0;
    char *list = (char *)malloc(cap);
    if (!list) return -1;
    list[0] = 0;
    const char *p = output ? output : "";
    while (*p) {
        const char *end = strchr(p, '\n');
        size_t n = end ? (size_t)(end - p) : strlen(p);
        const char *t = p;
        size_t tn = n;
        while (tn && isspace((unsigned char)*t)) { t++; tn--; }
        while (tn && isspace((unsigned char)t[tn - 1])) tn--;
        char *line = dup_n(t, tn);
        if (line) {
            for (char *c = line; *c; c++) if (starts_ci(c, "scan finished")) finished = 1;
            int c = threat_count(line, tn);
            if (c > reported) reported = c;
            if (starts_ci(line, "threat ") || starts_ci(line, "threat:") || starts_ci(line, "threat\t")) {
                const char *colon = strchr(line, ':');
                const char *v = colon ? colon + 1 : "";
                while (*v == ' ' || *v == '\t') v++;
                if (*v) {
                    size_t vn = strlen(v);
                    if (!strstr(list, v)) {          /* each name once */
                        while (len + vn + 3 > cap) { cap *= 2; char *nl = (char *)realloc(list, cap); if (!nl) break; list = nl; }
                        if (len + vn + 3 <= cap) {
                            if (len) { memcpy(list + len, ", ", 2); len += 2; }
                            memcpy(list + len, v, vn); len += vn; list[len] = 0;
                        }
                    }
                    named++;
                }
            }
            free(line);
        }
        p += n;
        if (*p == '\n') p++;
    }
    int threats = reported;
    if (named && threats < 1) threats = named;
    if (threats < 0 && finished) threats = 0;
    if (names) *names = len ? list : NULL;
    if (!names || !len) free(list);
    return threats;
}

void zc_av_result_free(zc_av_result *r) {
    if (!r) return;
    free(r->names); free(r->output); free(r->error);
    memset(r, 0, sizeof *r);
}

static char *strdup_x(const char *s) { return dup_n(s, strlen(s)); }

#ifdef _WIN32
static char *narrow(const wchar_t *w) {
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    char *s = (char *)malloc(n > 0 ? (size_t)n : 1);
    if (s) { s[0] = 0; if (n > 0) WideCharToMultiByte(CP_UTF8, 0, w, -1, s, n, NULL, NULL); }
    return s;
}

/* Newest MpCmdRun.exe: the platform folder Defender updates itself into,
 * else the copy under Program Files. */
static int find_mpcmdrun(wchar_t *out, size_t size) {
    wchar_t pd[MAX_PATH], pat[MAX_PATH * 2], best[MAX_PATH] = L"";
    unsigned long bv[4] = {0};
    DWORD n = GetEnvironmentVariableW(L"ProgramData", pd, MAX_PATH);
    if (n && n < MAX_PATH) {
        _snwprintf(pat, MAX_PATH * 2, L"%ls\\Microsoft\\Windows Defender\\Platform\\*", pd);
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW(pat, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || fd.cFileName[0] == L'.') continue;
                unsigned long v[4] = {0};
                swscanf(fd.cFileName, L"%lu.%lu.%lu.%lu", &v[0], &v[1], &v[2], &v[3]);
                wchar_t cand[MAX_PATH * 2];
                _snwprintf(cand, MAX_PATH * 2, L"%ls\\Microsoft\\Windows Defender\\Platform\\%ls\\MpCmdRun.exe", pd, fd.cFileName);
                if (GetFileAttributesW(cand) == INVALID_FILE_ATTRIBUTES) continue;
                int newer = !best[0];
                for (int i = 0; i < 4 && !newer; i++) { if (v[i] != bv[i]) { newer = v[i] > bv[i]; break; } }
                if (newer) { wcsncpy(best, fd.cFileName, MAX_PATH - 1); memcpy(bv, v, sizeof v); }
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
        if (best[0]) {
            _snwprintf(out, size, L"%ls\\Microsoft\\Windows Defender\\Platform\\%ls\\MpCmdRun.exe", pd, best);
            return 1;
        }
    }
    n = GetEnvironmentVariableW(L"ProgramFiles", pd, MAX_PATH);
    if (n && n < MAX_PATH) {
        _snwprintf(out, size, L"%ls\\Windows Defender\\MpCmdRun.exe", pd);
        if (GetFileAttributesW(out) != INVALID_FILE_ATTRIBUTES) return 1;
    }
    return 0;
}

zc_av_result zc_defender_scan(const char *path, int report_only) {
    zc_av_result r;
    memset(&r, 0, sizeof r);
    r.threats = -1;
    wchar_t exe[MAX_PATH * 2];
    if (!find_mpcmdrun(exe, MAX_PATH * 2)) { r.error = strdup_x("Microsoft Defender's scanner (MpCmdRun.exe) was not found on this PC"); return r; }
    if (!path || !*path || strchr(path, '"')) { r.error = strdup_x("This path can't be passed to Defender safely"); return r; }
    for (const char *c = path; *c; c++) if ((unsigned char)*c < 0x20) { r.error = strdup_x("This path can't be passed to Defender safely"); return r; }
    int wn = MultiByteToWideChar(CP_UTF8, 0, path, -1, NULL, 0);
    wchar_t *wpath = (wchar_t *)malloc((size_t)wn * sizeof(wchar_t));
    if (!wpath) return r;
    MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath, wn);
    while (wcslen(wpath) > 3 && wpath[wcslen(wpath) - 1] == L'\\') wpath[wcslen(wpath) - 1] = 0;   /* a trailing \ would escape the quote */
    size_t cl = wcslen(exe) + wcslen(wpath) + 96;
    wchar_t *cmd = (wchar_t *)malloc(cl * sizeof(wchar_t));
    if (!cmd) { free(wpath); return r; }
    _snwprintf(cmd, cl, L"\"%ls\" -Scan -ScanType 3 -File \"%ls\"%ls", exe, wpath, report_only ? L" -DisableRemediation" : L"");
    free(wpath);

    SECURITY_ATTRIBUTES sa = {sizeof sa, NULL, TRUE};
    HANDLE rd = NULL, wr = NULL;
    if (!CreatePipe(&rd, &wr, &sa, 0)) { free(cmd); r.error = strdup_x("Could not start Defender (pipe)"); return r; }
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr; si.hStdError = wr; si.hStdInput = NULL;
    PROCESS_INFORMATION pi;
    BOOL ok = CreateProcessW(exe, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    CloseHandle(wr);
    free(cmd);
    if (!ok) { CloseHandle(rd); r.error = strdup_x("Could not start Defender's scanner"); return r; }
    r.ran = 1;
    size_t cap = 65536, len = 0;
    char *out = (char *)malloc(cap);
    ULONGLONG deadline = GetTickCount64() + 10ULL * 60 * 1000;
    int timed_out = 0;
    for (;;) {
        DWORD avail = 0, got = 0;
        if (PeekNamedPipe(rd, NULL, 0, NULL, &avail, NULL) && avail) {
            if (len + 4097 > cap && cap < 8u * 1024 * 1024) { cap *= 2; char *n2 = (char *)realloc(out, cap); if (n2) out = n2; }
            if (len + 4097 > cap) len = 0;                 /* runaway output: keep the tail */
            if (ReadFile(rd, out + len, 4096, &got, NULL)) len += got;
            continue;
        }
        if (WaitForSingleObject(pi.hProcess, 100) == WAIT_OBJECT_0) {
            while (PeekNamedPipe(rd, NULL, 0, NULL, &avail, NULL) && avail && len + 4097 <= cap &&
                   ReadFile(rd, out + len, 4096, &got, NULL) && got) len += got;
            break;
        }
        if (GetTickCount64() > deadline) { timed_out = 1; TerminateProcess(pi.hProcess, 1); break; }
    }
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(rd);
    out[len] = 0;
    /* console output is in the OEM code page */
    int n = MultiByteToWideChar(CP_OEMCP, 0, out, (int)len, NULL, 0);
    wchar_t *w = (wchar_t *)calloc((size_t)n + 1, sizeof(wchar_t));
    if (w) { MultiByteToWideChar(CP_OEMCP, 0, out, (int)len, w, n); free(out); out = narrow(w); free(w); }
    r.output = out;
    if (timed_out) { r.error = strdup_x("Defender did not finish within 10 minutes"); return r; }
    r.threats = zc_defender_parse(out, &r.names);
    if (r.threats < 0 && code == 0) r.threats = 0;
    if (r.threats < 0) {
        char msg[128];
        snprintf(msg, sizeof msg, "Defender's scanner stopped with code %lu (it may be turned off, or another antivirus is in charge)", (unsigned long)code);
        r.error = strdup_x(msg);
    }
    return r;
}
#else
zc_av_result zc_defender_scan(const char *path, int report_only) {
    (void)path; (void)report_only;
    zc_av_result r;
    memset(&r, 0, sizeof r);
    r.threats = -1;
    r.error = strdup_x("Microsoft Defender is only available on Windows");
    return r;
}
#endif
