/* zc_gui.c - the zipcheck app (Win32, plain C).
 *
 *   zipcheck.exe                  open the app
 *   zipcheck.exe file-or-folder   open the app and check it right away
 *
 * One window, five pages on the left:
 *   Scan        open or drop a file, zip or folder and watch every file in it
 *               get checked live; click one to see why it was flagged
 *   Monitor     optional (off until you turn it on): checks each new download
 *   History     every check you've run, kept between sessions
 *   Quarantine  what you've set aside, and the way to get rid of it
 *   Stay safe   how fake-recruiter and zip tricks work, and what to do
 * Nothing is ever extracted to disk or run. */
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define _WIN32_WINNT 0x0601
#define _WIN32_IE 0x0600
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <richedit.h>
#include <shellapi.h>
#include <shlobj.h>
#include <uxtheme.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>

#include "zc_core.h"

/* ids */
enum {
    IDC_SIDEBAR = 100, IDC_TITLE, IDC_SUBTITLE,
    /* scan */
    IDC_OPEN, IDC_OPENDIR, IDC_AGAIN, IDC_RECENT, IDC_BANNER, IDC_TREELABEL, IDC_TREE, IDC_TAB, IDC_DETAILS,
    IDC_PREVLABEL, IDC_PREVIEW, IDC_FINDINGS, IDC_QUAR, IDC_DELETE, IDC_REVEAL, IDC_HASH, IDC_AV, IDC_SAVE, IDC_STATUS,
    /* monitor */
    IDC_MON_STATE, IDC_MON_DIR, IDC_MON_TOGGLE, IDC_MON_AUTOQ, IDC_MON_NOTIFY, IDC_MON_FEED, IDC_MON_OPEN, IDC_MON_CLEAR,
    /* history */
    IDC_HIST_LIST, IDC_HIST_OPEN, IDC_HIST_REVEAL, IDC_HIST_CLEAR,
    /* quarantine */
    IDC_Q_LIST, IDC_Q_CHECK, IDC_Q_FOLDER, IDC_Q_DELETE, IDC_Q_REFRESH,
    /* stay safe */
    IDC_SAFE_TEXT,
    IDM_OPEN = 300, IDM_OPENDIR, IDM_AGAIN, IDM_SAVE, IDM_PAGE1, IDM_PAGE2, IDM_PAGE3, IDM_PAGE4, IDM_PAGE5
};
#define TIMER_DRAIN 1
#define MAX_RECENT 15
#define WM_APP_AV      (WM_APP + 1)
#define WM_APP_MONITOR (WM_APP + 2)
#define WM_APP_TRAY    (WM_APP + 3)

enum { PG_SCAN, PG_MONITOR, PG_HISTORY, PG_QUAR, PG_SAFE, NPAGES };

/* colours */
#define RGBHEX(h) RGB(((h) >> 16) & 255, ((h) >> 8) & 255, (h) & 255)
#define C_SIDEBAR   RGBHEX(0x111827)
#define C_SIDE_SEL  RGBHEX(0x1f2937)
#define C_SIDE_HOT  RGBHEX(0x1a2231)
#define C_SIDE_TEXT RGBHEX(0x9ca3af)
#define C_ACCENT    RGBHEX(0x3b82f6)
#define C_BG        RGBHEX(0xf3f4f6)
#define C_CARD      RGBHEX(0xffffff)
#define C_BORDER    RGBHEX(0xe5e7eb)
#define C_TEXT      RGBHEX(0x111827)
#define C_MUTED     RGBHEX(0x6b7280)
#define C_PENDING   RGBHEX(0x9ca3af)
#define C_OK        RGBHEX(0x16a34a)

typedef struct { COLORREF fg, bg; const wchar_t *title, *text; } vstyle;
enum { VS_SCANNING, VS_MALICIOUS, VS_SUSPICIOUS, VS_CLEAN, VS_ERROR, VS_IDLE };
static vstyle STYLES[6];
static void init_styles(void) {
    STYLES[VS_SCANNING] = (vstyle){RGBHEX(0xffffff), RGBHEX(0x2563eb), L"Checking\x2026", L"Reading every file. Nothing is extracted or run."};
    STYLES[VS_MALICIOUS] = (vstyle){RGBHEX(0xffffff), RGBHEX(0xdc2626), L"Malicious", L"Do not open this. Quarantine or delete it."};
    STYLES[VS_SUSPICIOUS] = (vstyle){RGBHEX(0xffffff), RGBHEX(0xd97706), L"Suspicious", L"Only open it if you trust the sender and expected exactly this."};
    STYLES[VS_CLEAN] = (vstyle){RGBHEX(0xffffff), RGBHEX(0x16a34a), L"No threats found", L"No known tricks found. That lowers the risk; it is not a guarantee."};
    STYLES[VS_ERROR] = (vstyle){RGBHEX(0xffffff), RGBHEX(0x7c3aed), L"Can't check", L"This could not be read."};
    STYLES[VS_IDLE] = (vstyle){C_TEXT, C_CARD, L"Drop a file, zip or folder here", L"or use Open file\x2026 / Open folder\x2026 above. It's checked in memory: nothing is extracted or run."};
}
static COLORREF sev_color(int sev) {
    switch (sev) {
    case ZC_CRITICAL: return RGBHEX(0xb91c1c);
    case ZC_HIGH: return RGBHEX(0xdc2626);
    case ZC_MEDIUM: return RGBHEX(0xb45309);
    case ZC_LOW: return RGBHEX(0x0e7490);
    default: return RGBHEX(0x6b7280);
    }
}
static COLORREF verdict_color(int v) {
    return v == ZC_MALICIOUS ? RGBHEX(0xdc2626) : v == ZC_SUSPICIOUS ? RGBHEX(0xb45309) : v == ZC_CLEAN ? C_OK : RGBHEX(0x7c3aed);
}
static COLORREF blend(COLORREF a, COLORREF b, int pct) {   /* pct of b over a */
    return RGB((GetRValue(a) * (100 - pct) + GetRValue(b) * pct) / 100, (GetGValue(a) * (100 - pct) + GetGValue(b) * pct) / 100,
               (GetBValue(a) * (100 - pct) + GetBValue(b) * pct) / 100);
}

/* strings */
static wchar_t *to_wide(const char *s) {
    if (!s) s = "";
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
    wchar_t *w = (wchar_t *)malloc((size_t)n * sizeof(wchar_t));
    MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n);
    return w;
}
static char *to_utf8(const wchar_t *w) {
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    char *s = (char *)malloc((size_t)n);
    WideCharToMultiByte(CP_UTF8, 0, w, -1, s, n, NULL, NULL);
    return s;
}
static char *sdup(const char *s) { if (!s) return NULL; size_t n = strlen(s) + 1; char *d = (char *)malloc(n); memcpy(d, s, n); return d; }
static const char *base_of(const char *p) {
    const char *b = p + strlen(p);
    while (b > p && b[-1] != '/' && b[-1] != '\\') b--;
    return b;
}
static void human_w(uint64_t n, wchar_t *out, size_t sz) { char b[32]; zc_human(n, b, sizeof b); swprintf(out, sz, L"%hs", b); }
static void verdict_word(int v, wchar_t *out, size_t n) {
    static const wchar_t *w[] = {L"Clean", L"Suspicious", L"Malicious", L"Error"};
    wcsncpy(out, v >= 0 && v <= 3 ? w[v] : L"?", n);
}

/* model of one scan */
typedef struct {
    char *name, *prefix, *label;
    int depth, is_dir, encrypted, pending, has_info, has_children, on_disk;
    uint64_t size, csize;
    char modified[24];
    char kind[32];
    char detail[160];
    char *facts;           /* programs: "Key: value" lines from zc_pe_facts */
    char sha[65];
    uint8_t *head; size_t head_len;
    int worst, inside;     /* -1 none, else zc_sev */
    int parent;            /* entry index or -1 */
} gentry;

typedef struct { int sev; char *check, *message, *entry; int item, good; char *evidence; const char *harm, *threat; } gfinding;

typedef struct job job;
typedef struct view {
    char *path;            /* UTF-8 */
    unsigned gen;
    job *running;
    int is_folder;
    gentry *e; size_t ne, cape;
    gfinding *f; size_t nf, capf;
    char **mkeys; int *mvals; size_t mcap, mn;      /* name -> entry index */
    int done, top_total, top_done;
    int vstate;            /* VS_* */
    wchar_t *sub;          /* banner subtitle */
    zc_report *rep;        /* the finished report */
    int gone;              /* quarantined / deleted */
    int av_running;
} view;

struct job { volatile int cancel; view *v; unsigned gen; char *path; };

static view *views[MAX_RECENT];
static int nviews = 0;
static view *cur = NULL;

static uint64_t hstr(const char *s) { uint64_t h = 1469598103934665603ULL; while (*s) { h ^= (uint8_t)*s++; h *= 1099511628211ULL; } return h; }
static void map_put(view *v, const char *k, int val) {
    if ((v->mn + 1) * 2 > v->mcap) {
        size_t nc = v->mcap ? v->mcap * 2 : 64;
        char **nk = (char **)calloc(nc, sizeof(char *)); int *nv = (int *)calloc(nc, sizeof(int));
        for (size_t i = 0; i < v->mcap; i++) if (v->mkeys[i]) {
            size_t j = hstr(v->mkeys[i]) & (nc - 1);
            while (nk[j]) j = (j + 1) & (nc - 1);
            nk[j] = v->mkeys[i]; nv[j] = v->mvals[i];
        }
        free(v->mkeys); free(v->mvals); v->mkeys = nk; v->mvals = nv; v->mcap = nc;
    }
    size_t j = hstr(k) & (v->mcap - 1);
    while (v->mkeys[j]) { if (!strcmp(v->mkeys[j], k)) { v->mvals[j] = val; return; } j = (j + 1) & (v->mcap - 1); }
    v->mkeys[j] = sdup(k); v->mvals[j] = val; v->mn++;
}
static int map_get(view *v, const char *k) {
    if (!v->mcap || !k) return -1;
    size_t j = hstr(k) & (v->mcap - 1);
    while (v->mkeys[j]) { if (!strcmp(v->mkeys[j], k)) return v->mvals[j]; j = (j + 1) & (v->mcap - 1); }
    return -1;
}

static void view_clear(view *v) {
    for (size_t i = 0; i < v->ne; i++) { free(v->e[i].name); free(v->e[i].prefix); free(v->e[i].label); free(v->e[i].head); free(v->e[i].facts); }
    free(v->e); v->e = NULL; v->ne = v->cape = 0;
    for (size_t i = 0; i < v->nf; i++) { free(v->f[i].check); free(v->f[i].message); free(v->f[i].entry); free(v->f[i].evidence); }
    free(v->f); v->f = NULL; v->nf = v->capf = 0;
    for (size_t i = 0; i < v->mcap; i++) free(v->mkeys[i]);
    free(v->mkeys); free(v->mvals); v->mkeys = NULL; v->mvals = NULL; v->mcap = v->mn = 0;
    free(v->sub); v->sub = NULL;
    zc_report_free(v->rep); v->rep = NULL;
    v->done = 0; v->top_total = v->top_done = 0; v->gone = 0;
}
static int view_alive(view *v) { for (int i = 0; i < nviews; i++) if (views[i] == v) return 1; return 0; }

/* events from the scanning thread */
typedef struct ev {
    struct ev *next;
    job *j; unsigned gen; int type;
    zc_entry_event en; zc_info_event in; zc_finding fi;
    char *s1, *s2, *s3, *s4, *s5; uint8_t *bytes;     /* owned copies */
    char modified[24];
    zc_report *rep;                              /* done */
} ev;

static CRITICAL_SECTION qlock;
static ev *qhead = NULL, *qtail = NULL;
static size_t qsize = 0;

static void push(ev *e) {
    EnterCriticalSection(&qlock);
    e->next = NULL;
    if (qtail) qtail->next = e; else qhead = e;
    qtail = e; qsize++;
    LeaveCriticalSection(&qlock);
}
static ev *pop(void) {
    EnterCriticalSection(&qlock);
    ev *e = qhead;
    if (e) { qhead = e->next; if (!qhead) qtail = NULL; qsize--; }
    LeaveCriticalSection(&qlock);
    return e;
}
static void ev_free(ev *e) { free(e->s1); free(e->s2); free(e->s3); free(e->s4); free(e->s5); free(e->bytes); zc_report_free(e->rep); free(e); }

static void listener(void *user, int type, const void *data) {
    job *j = (job *)user;
    if (type == ZC_EV_DONE) return;            /* the worker posts its own final event */
    ev *e = (ev *)calloc(1, sizeof(ev));
    e->j = j; e->gen = j->gen; e->type = type;
    if (type == ZC_EV_ENTRY) {
        const zc_entry_event *x = (const zc_entry_event *)data;
        e->en = *x;
        e->en.name = e->s1 = sdup(x->name);
        e->en.prefix = e->s2 = sdup(x->prefix);
        snprintf(e->modified, sizeof e->modified, "%s", x->modified);
        e->en.modified = e->modified;
    } else if (type == ZC_EV_INFO) {
        const zc_info_event *x = (const zc_info_event *)data;
        e->in = *x;
        e->in.name = e->s1 = sdup(x->name);
        e->in.kind = e->s2 = sdup(x->kind);
        e->in.sha256 = e->s3 = sdup(x->sha256);
        e->in.detail = e->s4 = sdup(x->detail);
        e->in.facts = e->s5 = sdup(x->facts);
        if (x->head_len) { e->bytes = (uint8_t *)malloc(x->head_len); memcpy(e->bytes, x->head, x->head_len); }
        e->in.head = e->bytes;
    } else if (type == ZC_EV_FINDING) {
        const zc_finding *x = (const zc_finding *)data;
        e->fi.sev = x->sev;
        e->fi.check = e->s1 = sdup(x->check);
        e->fi.message = e->s2 = sdup(x->message);
        e->fi.entry = e->s3 = sdup(x->entry);
        e->fi.good = x->good;
        e->fi.evidence = e->s4 = sdup(x->evidence);
        e->fi.harm = x->harm; e->fi.threat = x->threat;      /* static text inside the engine */
    }
    push(e);
}

static DWORD WINAPI worker(LPVOID arg) {
    job *j = (job *)arg;
    zc_report *r = zc_analyze_path(j->path, ZC_DEFAULT_MAX_DEPTH, listener, j, &j->cancel);
    if (r) { r->listener = NULL; r->user = NULL; r->cancel = NULL; }   /* the job goes away with this event */
    ev *e = (ev *)calloc(1, sizeof(ev));
    e->j = j; e->gen = j->gen; e->type = ZC_EV_DONE; e->rep = r;
    push(e);
    return 0;
}

/* UI state */
static HWND hMain, hSidebar, hTitle, hSubtitle;
static HWND hOpen, hOpenDir, hAgain, hRecent, hBanner, hTreeLabel, hTree, hTab, hDetails, hPrevLabel, hPreview, hFindings,
            hQuar, hDelete, hReveal, hHash, hAv, hSave, hStatus;
static HWND hMonState, hMonDir, hMonToggle, hMonAutoQ, hMonNotify, hMonFeed, hMonOpen, hMonClear, hMonFeedLabel;
static HWND hHistList, hHistOpen, hHistReveal, hHistClear;
static HWND hQList, hQCheck, hQFolder, hQDelete, hQRefresh;
static HWND hSafe;
static HFONT fUI, fBold, fPage, fBig, fCardTitle, fSub, fSmall, fMono, fSym, fSymBig, fNav, fBrand, fNavIcon, fLevel;
static HBRUSH brPreview, brBg, brCard;
static double scale = 1.0;
static int px(int v) { return (int)(v * scale + 0.5); }
static int page = PG_SCAN;
static RECT monCard;                  /* white card behind the monitor controls */

/* every control belongs to one page (or to all of them) */
typedef struct { HWND h; int page; } pctl;
static pctl ctls[96];
static int nctls = 0;

/* owner-drawn buttons: kind in GWLP_USERDATA; statics on a white card set CARD_BIT */
enum { BTN_PRIMARY = 1, BTN_SECONDARY, BTN_DANGER };
#define CARD_BIT 0x100

static HWND mkp(int pg, const wchar_t *cls, const wchar_t *text, DWORD style, int id, HFONT font) {
    HWND h = CreateWindowExW(0, cls, text, WS_CHILD | (pg < 0 || pg == page ? WS_VISIBLE : 0) | style, 0, 0, 10, 10, hMain,
                             (HMENU)(INT_PTR)id, GetModuleHandleW(NULL), NULL);
    SendMessageW(h, WM_SETFONT, (WPARAM)font, FALSE);
    if (nctls < (int)(sizeof ctls / sizeof *ctls)) { ctls[nctls].h = h; ctls[nctls].page = pg; nctls++; }
    return h;
}
static HWND mkbtn(int pg, const wchar_t *text, int id, int kind) {
    HWND h = mkp(pg, L"BUTTON", text, BS_OWNERDRAW | WS_TABSTOP, id, kind == BTN_PRIMARY ? fBold : fUI);
    SetWindowLongPtrW(h, GWLP_USERDATA, kind);
    return h;
}
static void add_col(HWND lv, int i, const wchar_t *name, int width, int fmt) {
    LVCOLUMNW c; memset(&c, 0, sizeof c);
    c.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_FMT; c.pszText = (wchar_t *)name; c.cx = px(width); c.fmt = fmt;
    SendMessageW(lv, LVM_INSERTCOLUMNW, (WPARAM)i, (LPARAM)&c);
}
static HWND mklist(int pg, int id, int owner_data) {
    HWND h = mkp(pg, WC_LISTVIEWW, L"", LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | (owner_data ? LVS_OWNERDATA : 0) | WS_TABSTOP,
                 id, fUI);
    SendMessageW(h, LVM_SETEXTENDEDLISTVIEWSTYLE, 0, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
    SetWindowTheme(h, L"Explorer", NULL);
    return h;
}

static void status(const wchar_t *s) { SetWindowTextW(hStatus, s); }

/* ------------------------------------------------------------------ */
/* history: one JSON line per check, in %LOCALAPPDATA%\zipcheck         */

typedef struct { long long when; char *path, *case_id, *source, *reason; int verdict, level, score, folder; } hitem;
static hitem *hist = NULL;
static size_t nhist = 0, caphist = 0;

static void app_dir(wchar_t *out, size_t n) {
    wchar_t base[MAX_PATH];
    if (FAILED(SHGetFolderPathW(NULL, CSIDL_LOCAL_APPDATA, NULL, 0, base))) {
        DWORD k = GetEnvironmentVariableW(L"TEMP", base, MAX_PATH);
        if (!k || k >= MAX_PATH) wcscpy(base, L".");
    }
    swprintf(out, n, L"%ls\\zipcheck", base);
    CreateDirectoryW(out, NULL);
}
static void quarantine_dir(wchar_t *out, size_t n) {
    wchar_t prof[MAX_PATH];
    if (FAILED(SHGetFolderPathW(NULL, CSIDL_PROFILE, NULL, 0, prof))) {
        DWORD k = GetEnvironmentVariableW(L"USERPROFILE", prof, MAX_PATH);
        if (!k || k >= MAX_PATH) wcscpy(prof, L".");
    }
    swprintf(out, n, L"%ls\\zip-quarantine", prof);
}

static void json_put(FILE *f, const char *s) {
    fputc('"', f);
    for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; p++) {
        if (*p == '"' || *p == '\\') { fputc('\\', f); fputc(*p, f); }
        else if (*p < 0x20) fprintf(f, "\\u%04x", *p);
        else fputc(*p, f);
    }
    fputc('"', f);
}
/* reads "key":"value" or "key":123 out of one of our own lines */
static int jfield(const char *line, const char *key, char *out, size_t n) {
    char pat[64];
    snprintf(pat, sizeof pat, "\"%s\":", key);
    const char *p = strstr(line, pat);
    if (!p) return 0;
    p += strlen(pat);
    size_t o = 0;
    if (*p == '"') {
        for (p++; *p && *p != '"' && o + 1 < n; p++) {
            if (*p == '\\' && p[1]) {
                p++;
                if (*p == 'u' && p[1] && p[2] && p[3] && p[4]) { unsigned c = 0; sscanf(p + 1, "%4x", &c); out[o++] = (char)(c < 0x80 ? c : '?'); p += 4; }
                else out[o++] = *p == 'n' ? '\n' : *p;
            } else out[o++] = *p;
        }
    } else {
        while (*p && *p != ',' && *p != '}' && o + 1 < n) out[o++] = *p++;
    }
    out[o] = 0;
    return 1;
}

#define MAX_HISTORY 5000
static void hist_append_mem(const hitem *h) {
    if (nhist == MAX_HISTORY) {              /* keep the newest */
        free(hist[0].path); free(hist[0].case_id); free(hist[0].source); free(hist[0].reason);
        memmove(hist, hist + 1, (nhist - 1) * sizeof(hitem));
        nhist--;
    }
    if (nhist == caphist) { caphist = caphist ? caphist * 2 : 64; hist = (hitem *)realloc(hist, caphist * sizeof(hitem)); }
    hist[nhist++] = *h;
}
static void hist_load(void) {
    wchar_t dir[MAX_PATH], file[MAX_PATH + 32];
    app_dir(dir, MAX_PATH);
    swprintf(file, MAX_PATH + 32, L"%ls\\history.jsonl", dir);
    FILE *f = _wfopen(file, L"rb");
    if (!f) return;
    char line[8192], v[4096];
    while (fgets(line, sizeof line, f)) {
        hitem h; memset(&h, 0, sizeof h);
        if (!jfield(line, "path", v, sizeof v)) continue;
        h.path = sdup(v);
        if (jfield(line, "time", v, sizeof v)) h.when = atoll(v);
        h.case_id = sdup(jfield(line, "case", v, sizeof v) ? v : "");
        h.source = sdup(jfield(line, "source", v, sizeof v) ? v : "scan");
        h.reason = sdup(jfield(line, "reason", v, sizeof v) ? v : "");
        h.verdict = jfield(line, "verdict", v, sizeof v) ? (!strcmp(v, "malicious") ? ZC_MALICIOUS : !strcmp(v, "suspicious") ? ZC_SUSPICIOUS : !strcmp(v, "clean") ? ZC_CLEAN : ZC_ERROR) : ZC_ERROR;
        h.level = jfield(line, "level", v, sizeof v) ? atoi(v) : 0;
        h.score = jfield(line, "score", v, sizeof v) ? atoi(v) : 0;
        h.folder = jfield(line, "folder", v, sizeof v) ? atoi(v) : 0;
        hist_append_mem(&h);
    }
    fclose(f);
}
/* The finding that best explains the verdict: the worst severity, and among
 * those a specific trick (side-loading, disguise...) over "it's a program". */
static int main_finding(const zc_report *r) {
    static const char *generic[] = {"executable", "script", "shortcut", "source-code", "nested-archive", NULL};
    if (!r->nfindings) return -1;
    if (r->findings[0].sev == ZC_INFO)            /* nothing to warn about: lead with a good sign if there is one */
        for (size_t i = 0; i < r->nfindings; i++) if (r->findings[i].good) return (int)i;
    for (size_t i = 0; i < r->nfindings && r->findings[i].sev == r->findings[0].sev; i++) {
        int g = 0;
        for (int k = 0; generic[k]; k++) if (!strcmp(r->findings[i].check, generic[k])) g = 1;
        if (!g) return (int)i;
    }
    return 0;                                     /* findings are sorted worst first */
}
static const char *main_reason(const zc_report *r) {
    if (r->error && !r->nfindings) return r->error;
    int i = main_finding(r);
    return i >= 0 ? r->findings[i].message : "";
}
static void hist_add(const zc_report *r, const char *source) {
    hitem h; memset(&h, 0, sizeof h);
    h.when = r->scanned_at; h.path = sdup(r->path); h.case_id = sdup(r->case_id); h.source = sdup(source);
    h.reason = sdup(main_reason(r)); h.verdict = r->verdict; h.level = r->level; h.score = r->score; h.folder = r->is_folder;
    hist_append_mem(&h);
    wchar_t dir[MAX_PATH], file[MAX_PATH + 32];
    app_dir(dir, MAX_PATH);
    swprintf(file, MAX_PATH + 32, L"%ls\\history.jsonl", dir);
    FILE *f = _wfopen(file, L"ab");
    if (f) {
        fprintf(f, "{\"time\":%lld,\"path\":", h.when); json_put(f, h.path);
        fprintf(f, ",\"verdict\":\"%s\",\"level\":%d,\"score\":%d,\"folder\":%d,\"case\":", zc_verdict_name((zc_verdict)h.verdict), h.level, h.score, h.folder);
        json_put(f, h.case_id);
        fputs(",\"source\":", f); json_put(f, source);
        fputs(",\"reason\":", f); json_put(f, h.reason);
        fputs("}\n", f);
        fclose(f);
    }
    if (hHistList) { SendMessageW(hHistList, LVM_SETITEMCOUNT, nhist, LVSICF_NOSCROLL); InvalidateRect(hHistList, NULL, TRUE); }
    if (hSidebar) InvalidateRect(hSidebar, NULL, FALSE);
}
static void hist_clear(void) {
    for (size_t i = 0; i < nhist; i++) { free(hist[i].path); free(hist[i].case_id); free(hist[i].source); free(hist[i].reason); }
    nhist = 0;
    wchar_t dir[MAX_PATH], file[MAX_PATH + 32];
    app_dir(dir, MAX_PATH);
    swprintf(file, MAX_PATH + 32, L"%ls\\history.jsonl", dir);
    DeleteFileW(file);
    SendMessageW(hHistList, LVM_SETITEMCOUNT, 0, 0);
    InvalidateRect(hHistList, NULL, TRUE);
}
static void fmt_when(long long t, wchar_t *out, size_t n) {
    time_t tt = (time_t)t;
    struct tm tmv;
    if (localtime_s(&tmv, &tt)) { wcsncpy(out, L"?", n); return; }
    wcsftime(out, n, L"%Y-%m-%d %H:%M", &tmv);
}

/* ------------------------------------------------------------------ */
/* sidebar                                                             */

static const wchar_t *NAV_ICON[NPAGES] = {L"\x25CE", L"\x25F7", L"\x21BA", L"\x2298", L"\x2605"};
static const wchar_t *NAV_TEXT[NPAGES] = {L"Scan", L"Monitor", L"History", L"Quarantine", L"Stay safe"};
static int nav_hot = -1;
static volatile LONG mon_on = 0;

static int nav_top(int i) { return px(96) + i * px(46); }

static LRESULT CALLBACK SidebarProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(h, &ps);
        RECT rc; GetClientRect(h, &rc);
        HDC mem = CreateCompatibleDC(dc);
        HBITMAP bmp = CreateCompatibleBitmap(dc, rc.right, rc.bottom);
        HGDIOBJ ob = SelectObject(mem, bmp);
        HBRUSH br = CreateSolidBrush(C_SIDEBAR); FillRect(mem, &rc, br); DeleteObject(br);
        SetBkMode(mem, TRANSPARENT);
        /* brand */
        RECT lg = {px(20), px(26), px(54), px(60)};
        HBRUSH ab = CreateSolidBrush(C_ACCENT);
        HPEN np = (HPEN)GetStockObject(NULL_PEN);
        HGDIOBJ op = SelectObject(mem, np), obr = SelectObject(mem, ab);
        RoundRect(mem, lg.left, lg.top, lg.right, lg.bottom, px(10), px(10));
        SelectObject(mem, obr); DeleteObject(ab);
        SetTextColor(mem, RGBHEX(0xffffff));
        SelectObject(mem, fSymBig);
        DrawTextW(mem, L"\x2713", -1, &lg, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        RECT bt = {px(64), px(24), rc.right - px(8), px(46)};
        SelectObject(mem, fBrand);
        DrawTextW(mem, L"zipcheck", -1, &bt, DT_SINGLELINE | DT_NOPREFIX);
        RECT bs = {px(64), px(46), rc.right - px(8), px(64)};
        SelectObject(mem, fSmall); SetTextColor(mem, C_SIDE_TEXT);
        DrawTextW(mem, L"Is it safe to open?", -1, &bs, DT_SINGLELINE | DT_NOPREFIX);
        /* items */
        for (int i = 0; i < NPAGES; i++) {
            RECT it = {px(10), nav_top(i), rc.right - px(10), nav_top(i) + px(40)};
            if (i == page || i == nav_hot) {
                HBRUSH sb = CreateSolidBrush(i == page ? C_SIDE_SEL : C_SIDE_HOT);
                SelectObject(mem, sb);
                RoundRect(mem, it.left, it.top, it.right, it.bottom, px(8), px(8));
                SelectObject(mem, GetStockObject(NULL_BRUSH));
                DeleteObject(sb);
            }
            if (i == page) {
                HBRUSH a2 = CreateSolidBrush(C_ACCENT);
                RECT bar = {it.left, it.top + px(10), it.left + px(3), it.bottom - px(10)};
                FillRect(mem, &bar, a2); DeleteObject(a2);
            }
            COLORREF tc = i == page ? RGBHEX(0xffffff) : RGBHEX(0xd1d5db);
            SetTextColor(mem, i == page ? C_ACCENT : C_SIDE_TEXT);
            RECT ic = {it.left + px(14), it.top, it.left + px(40), it.bottom};
            SelectObject(mem, fNavIcon);
            DrawTextW(mem, NAV_ICON[i], -1, &ic, DT_SINGLELINE | DT_VCENTER | DT_CENTER);
            SetTextColor(mem, tc);
            RECT tx = {it.left + px(48), it.top, it.right - px(8), it.bottom};
            SelectObject(mem, fNav);
            DrawTextW(mem, NAV_TEXT[i], -1, &tx, DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX);
            if (i == PG_MONITOR) {               /* on/off pill */
                const wchar_t *t = mon_on ? L"ON" : L"OFF";
                RECT pill = {it.right - px(46), it.top + px(11), it.right - px(8), it.bottom - px(11)};
                HBRUSH pb = CreateSolidBrush(mon_on ? RGBHEX(0x16a34a) : RGBHEX(0x374151));
                SelectObject(mem, pb);
                RoundRect(mem, pill.left, pill.top, pill.right, pill.bottom, px(18), px(18));
                SelectObject(mem, GetStockObject(NULL_BRUSH));
                DeleteObject(pb);
                SelectObject(mem, fSmall);
                SetTextColor(mem, mon_on ? RGBHEX(0xffffff) : C_SIDE_TEXT);
                DrawTextW(mem, t, -1, &pill, DT_SINGLELINE | DT_VCENTER | DT_CENTER);
            }
            if (i == PG_HISTORY && nhist) {
                wchar_t n[16]; swprintf(n, 16, L"%zu", nhist);
                RECT cnt = {it.right - px(60), it.top, it.right - px(12), it.bottom};
                SelectObject(mem, fSmall); SetTextColor(mem, C_SIDE_TEXT);
                DrawTextW(mem, n, -1, &cnt, DT_SINGLELINE | DT_VCENTER | DT_RIGHT);
            }
        }
        /* footer */
        RECT ft = {px(20), rc.bottom - px(62), rc.right - px(12), rc.bottom - px(12)};
        SelectObject(mem, fSmall); SetTextColor(mem, RGBHEX(0x6b7280));
        DrawTextW(mem, L"Version " ZC_VERSION L"\nNever extracts or runs anything.\nWorks offline.", -1, &ft, DT_NOPREFIX | DT_WORDBREAK);
        SelectObject(mem, op);
        BitBlt(dc, 0, 0, rc.right, rc.bottom, mem, 0, 0, SRCCOPY);
        SelectObject(mem, ob); DeleteObject(bmp); DeleteDC(mem);
        EndPaint(h, &ps);
        return 0;
    }
    case WM_ERASEBKGND: return 1;
    case WM_MOUSEMOVE: {
        int y = (short)HIWORD(lp), hot = -1;
        for (int i = 0; i < NPAGES; i++) if (y >= nav_top(i) && y < nav_top(i) + px(40)) hot = i;
        if (hot != nav_hot) { nav_hot = hot; InvalidateRect(h, NULL, FALSE); }
        TRACKMOUSEEVENT tme = {sizeof tme, TME_LEAVE, h, 0};
        TrackMouseEvent(&tme);
        SetCursor(LoadCursorW(NULL, hot >= 0 ? (LPCWSTR)IDC_HAND : (LPCWSTR)IDC_ARROW));
        return 0;
    }
    case WM_MOUSELEAVE: nav_hot = -1; InvalidateRect(h, NULL, FALSE); return 0;
    case WM_LBUTTONDOWN: {
        int y = (short)HIWORD(lp);
        for (int i = 0; i < NPAGES; i++) if (y >= nav_top(i) && y < nav_top(i) + px(40)) SendMessageW(hMain, WM_COMMAND, IDM_PAGE1 + i, 0);
        return 0;
    }
    }
    return DefWindowProcW(h, msg, wp, lp);
}

/* ------------------------------------------------------------------ */
/* scan page: verdict card                                             */

static int selected_has_hash(void);
static void set_actions(void) {
    BOOL done = cur && cur->done && cur->rep;
    BOOL on_disk = FALSE;
    if (done) {
        wchar_t *w = to_wide(cur->path);
        DWORD a = GetFileAttributesW(w);
        free(w);
        on_disk = !cur->gone && a != INVALID_FILE_ATTRIBUTES;
    }
    BOOL file = on_disk && !cur->is_folder;
    EnableWindow(hQuar, file); EnableWindow(hDelete, file);
    EnableWindow(hReveal, on_disk);
    EnableWindow(hHash, done && (cur->rep->sha256[0] || selected_has_hash()));
    EnableWindow(hAv, on_disk && !cur->av_running);
    EnableWindow(hSave, done);
    EnableWindow(hAgain, cur != NULL && !cur->running);
}

static void banner_set(int vs, const wchar_t *sub) {
    if (cur) {
        cur->vstate = vs;
        free(cur->sub);
        cur->sub = sub ? _wcsdup(sub) : NULL;
    }
    InvalidateRect(hBanner, NULL, FALSE);
}

static void fill_round(HDC dc, RECT r, int rad, COLORREF fill, COLORREF line) {
    HBRUSH b = CreateSolidBrush(fill);
    HPEN p = CreatePen(PS_SOLID, 1, line);
    HGDIOBJ ob = SelectObject(dc, b), op = SelectObject(dc, p);
    RoundRect(dc, r.left, r.top, r.right, r.bottom, rad, rad);
    SelectObject(dc, ob); SelectObject(dc, op);
    DeleteObject(b); DeleteObject(p);
}

static LRESULT CALLBACK BannerProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(h, &ps);
        RECT rc; GetClientRect(h, &rc);
        int vs = cur ? cur->vstate : VS_IDLE;
        const vstyle *st = &STYLES[vs];
        HDC mem = CreateCompatibleDC(dc);
        HBITMAP bmp = CreateCompatibleBitmap(dc, rc.right, rc.bottom);
        HGDIOBJ oldb = SelectObject(mem, bmp);
        HBRUSH bgb = CreateSolidBrush(C_BG); FillRect(mem, &rc, bgb); DeleteObject(bgb);
        SetBkMode(mem, TRANSPARENT);
        RECT card = {0, 0, rc.right - 1, rc.bottom - 1};
        if (vs == VS_IDLE) {
            fill_round(mem, card, px(16), C_CARD, C_CARD);
            HPEN dash = CreatePen(PS_DOT, 1, RGBHEX(0x9ca3af));
            HGDIOBJ op = SelectObject(mem, dash), ob = SelectObject(mem, GetStockObject(NULL_BRUSH));
            RoundRect(mem, card.left + px(8), card.top + px(8), card.right - px(8), card.bottom - px(8), px(12), px(12));
            SelectObject(mem, op); SelectObject(mem, ob); DeleteObject(dash);
            RECT ic = {0, px(16), rc.right, px(56)};
            SetTextColor(mem, C_ACCENT); SelectObject(mem, fSymBig);
            DrawTextW(mem, L"\x2B07", -1, &ic, DT_CENTER | DT_SINGLELINE | DT_VCENTER);
            RECT t = {px(20), px(56), rc.right - px(20), px(84)};
            SetTextColor(mem, C_TEXT); SelectObject(mem, fCardTitle);
            DrawTextW(mem, st->title, -1, &t, DT_CENTER | DT_SINGLELINE | DT_NOPREFIX);
            RECT s = {px(20), px(86), rc.right - px(20), rc.bottom - px(12)};
            SetTextColor(mem, C_MUTED); SelectObject(mem, fSub);
            DrawTextW(mem, st->text, -1, &s, DT_CENTER | DT_WORDBREAK | DT_NOPREFIX);
        } else {
            fill_round(mem, card, px(16), st->bg, st->bg);
            int lvl = (cur && cur->done && cur->rep) ? cur->rep->level : -1;
            /* level circle */
            int d = px(72), cx = px(24), cy = (rc.bottom - d) / 2;
            HBRUSH wb = CreateSolidBrush(blend(st->bg, RGBHEX(0xffffff), vs == VS_SCANNING ? 18 : 100));
            HGDIOBJ ob = SelectObject(mem, wb), op = SelectObject(mem, GetStockObject(NULL_PEN));
            Ellipse(mem, cx, cy, cx + d, cy + d);
            SelectObject(mem, ob); SelectObject(mem, op); DeleteObject(wb);
            RECT cr = {cx, cy - px(6), cx + d, cy + d - px(10)};
            SetTextColor(mem, vs == VS_SCANNING ? RGBHEX(0xffffff) : st->bg);
            if (lvl >= 0) {
                wchar_t n[8]; swprintf(n, 8, L"%d", lvl);
                SelectObject(mem, fLevel);
                DrawTextW(mem, n, -1, &cr, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                RECT of = {cx, cy + d - px(30), cx + d, cy + d - px(12)};
                SelectObject(mem, fSmall);
                DrawTextW(mem, L"of 5", -1, &of, DT_CENTER | DT_SINGLELINE);
            } else {
                RECT ce = {cx, cy, cx + d, cy + d};
                SelectObject(mem, fSymBig);
                DrawTextW(mem, L"\x2026", -1, &ce, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            }
            int tx = cx + d + px(22);
            RECT r = {tx, px(16), rc.right - px(20), rc.bottom - px(8)};
            SetTextColor(mem, st->fg);
            SelectObject(mem, fBig);
            RECT t = r;
            DrawTextW(mem, st->title, -1, &t, DT_SINGLELINE | DT_NOPREFIX | DT_CALCRECT);
            DrawTextW(mem, st->title, -1, &r, DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);
            if (lvl >= 0) {                      /* "Level 4 · High" after the title */
                wchar_t lv[96]; swprintf(lv, 96, L"   Level %d \x00b7 %hs", lvl, zc_level_name(lvl));
                RECT lr = {t.right, r.top + px(9), rc.right - px(20), r.top + px(32)};
                SelectObject(mem, fSub);
                DrawTextW(mem, lv, -1, &lr, DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);
            }
            r.top += t.bottom - t.top + px(4);
            SelectObject(mem, fSub);
            const wchar_t *sub = cur && cur->sub ? cur->sub : st->text;
            RECT s3 = r; s3.bottom = rc.bottom - px(30);
            DrawTextW(mem, sub, -1, &s3, DT_WORDBREAK | DT_NOPREFIX | DT_END_ELLIPSIS);
            if (vs == VS_SCANNING && cur) {     /* progress inside the card */
                RECT tr = {tx, rc.bottom - px(24), rc.right - px(24), rc.bottom - px(18)};
                fill_round(mem, tr, px(6), blend(st->bg, RGBHEX(0xffffff), 25), blend(st->bg, RGBHEX(0xffffff), 25));
                if (cur->top_total > 0) {
                    RECT fr = tr;
                    fr.right = tr.left + (int)((double)(tr.right - tr.left) * cur->top_done / cur->top_total);
                    if (fr.right > fr.left + px(6)) fill_round(mem, fr, px(6), RGBHEX(0xffffff), RGBHEX(0xffffff));
                }
            } else if (cur && cur->path) {
                wchar_t *wp2 = to_wide(cur->path);
                RECT fr = {tx, rc.bottom - px(28), rc.right - px(20), rc.bottom - px(10)};
                SelectObject(mem, fSmall);
                SetTextColor(mem, blend(st->bg, st->fg, 80));
                DrawTextW(mem, wp2, -1, &fr, DT_SINGLELINE | DT_NOPREFIX | DT_PATH_ELLIPSIS);
                free(wp2);
            }
        }
        BitBlt(dc, 0, 0, rc.right, rc.bottom, mem, 0, 0, SRCCOPY);
        SelectObject(mem, oldb);
        DeleteObject(bmp);
        DeleteDC(mem);
        EndPaint(h, &ps);
        return 0;
    }
    if (msg == WM_ERASEBKGND) return 1;
    return DefWindowProcW(h, msg, wp, lp);
}

/* ------------------------------------------------------------------ */
/* scan page: file list and details                                    */

static const wchar_t *ICON_OK = L"\x2713", *ICON_LOW = L"\x2022", *ICON_MED = L"\x26A0", *ICON_BAD = L"\x2716";

static void row_status(const gentry *g, wchar_t *out, size_t n, COLORREF *col) {
    if (g->is_dir) { out[0] = 0; *col = C_OK; return; }
    if (g->pending) { wcsncpy(out, L"checking\x2026", n); *col = C_PENDING; return; }
    int worst = g->worst, inside = g->inside;
    if (inside >= ZC_HIGH && (worst < 0 || inside > worst)) {
        swprintf(out, n, L"%ls threat inside", ICON_BAD); *col = sev_color(inside);
    } else if (worst < 0 || worst == ZC_INFO) {
        swprintf(out, n, L"%ls OK", ICON_OK); *col = C_OK;
    } else {
        const wchar_t *ic = worst == ZC_LOW ? ICON_LOW : worst == ZC_MEDIUM ? ICON_MED : ICON_BAD;
        wchar_t *nm = to_wide(zc_sev_name((zc_sev)worst));
        swprintf(out, n, L"%ls %ls", ic, nm); free(nm);
        *col = sev_color(worst);
    }
    if (g->encrypted && (worst < 0 || worst <= ZC_LOW) && !(inside >= ZC_HIGH)) swprintf(out, n, L"\x2298 locked");
}

static void rt_clear(HWND h) { SetWindowTextW(h, L""); }
static void rt_put(HWND h, const wchar_t *text, COLORREF col, int bold, int size_pt, const wchar_t *face) {
    CHARFORMAT2W cf; memset(&cf, 0, sizeof cf);
    cf.cbSize = sizeof cf;
    cf.dwMask = CFM_COLOR | CFM_BOLD | CFM_SIZE | CFM_FACE;
    cf.crTextColor = col;
    cf.dwEffects = bold ? CFE_BOLD : 0;
    cf.yHeight = size_pt * 20;
    wcscpy(cf.szFaceName, face);
    int len = GetWindowTextLengthW(h);
    SendMessageW(h, EM_SETSEL, (WPARAM)len, (LPARAM)len);
    SendMessageW(h, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    SendMessageW(h, EM_REPLACESEL, FALSE, (LPARAM)text);
}
static void rt_add(const wchar_t *text, COLORREF col, int bold, int size_pt) { rt_put(hDetails, text, col, bold, size_pt, L"Segoe UI"); }
static void rt_sym(const wchar_t *text, COLORREF col, int bold, int size_pt) { rt_put(hDetails, text, col, bold, size_pt, L"Segoe UI Symbol"); }
static void rt_addu(const char *utf8, COLORREF col, int bold, int size) { wchar_t *w = to_wide(utf8); rt_add(w, col, bold, size); free(w); }
static void rt_kv(const wchar_t *k, const wchar_t *v) {
    wchar_t kk[64]; swprintf(kk, 64, L"%ls\t", k);
    rt_add(kk, C_MUTED, 0, 10);
    rt_add(v, C_TEXT, 0, 10);
    rt_add(L"\r\n", 0, 0, 10);
}
static void rt_kvu(const wchar_t *k, const char *v) { wchar_t *w = to_wide(v); rt_kv(k, w); free(w); }
static void rt_hash(const wchar_t *k, const char *hex) {     /* too long for the value column: its own line */
    wchar_t kk[64]; swprintf(kk, 64, L"%ls\r\n", k);
    rt_add(kk, C_MUTED, 0, 10);
    wchar_t *w = to_wide(hex);
    rt_put(hDetails, w, C_TEXT, 0, 9, L"Consolas");
    free(w);
    rt_add(L"\r\n", 0, 0, 10);
}
static const wchar_t *sev_upper(int sev) {
    static const wchar_t *n[] = {L"INFO", L"LOW", L"MEDIUM", L"HIGH", L"CRITICAL"};
    return sev >= 0 && sev <= 4 ? n[sev] : L"?";
}
static void rt_finding(const gfinding *f) {
    if (f->good) {
        rt_sym(L"\x2713 GOOD  ", C_OK, 1, 9);
        rt_addu(f->message, C_TEXT, 0, 10);
        rt_add(L"\r\n", 0, 0, 10);
        return;
    }
    wchar_t s[16]; swprintf(s, 16, L"%ls  ", sev_upper(f->sev));
    rt_add(s, sev_color(f->sev), 1, 9);
    rt_addu(f->message, C_TEXT, 0, 10);
    rt_add(L"\r\n", 0, 0, 10);
    if (f->sev < ZC_LOW) return;
    if (f->evidence) {                                  /* exactly what was seen, as code */
        rt_add(L"      Evidence:  ", C_MUTED, 1, 9);
        wchar_t *w = to_wide(f->evidence);
        for (wchar_t *p = w; *p; p++) if (*p == L'\n') *p = L'\v';   /* line break inside the same paragraph */
        rt_put(hDetails, w, C_TEXT, 0, 9, L"Consolas");
        free(w);
        rt_add(L"\r\n", 0, 0, 9);
    }
    if (f->harm && f->sev >= ZC_MEDIUM) {
        rt_add(L"      What it can do:  ", C_MUTED, 1, 9);
        rt_addu(f->harm, C_TEXT, 0, 9);
        rt_add(L"\r\n", 0, 0, 9);
    }
    if (f->threat) {
        rt_add(L"      Points to:  ", C_MUTED, 1, 9);
        rt_addu(f->threat, sev_color(f->sev), 1, 9);
        rt_add(L"\r\n", 0, 0, 9);
    }
    rt_add(L"\r\n", 0, 0, 4);
}
static void rt_tabs(void) {        /* one tab stop for the "key<tab>value" lines; call on the empty control */
    PARAFORMAT2 pf; memset(&pf, 0, sizeof pf);
    pf.cbSize = sizeof pf;
    pf.dwMask = PFM_TABSTOPS;
    pf.cTabCount = 1; pf.rgxTabs[0] = 1700;           /* twips */
    SendMessageW(hDetails, EM_SETPARAFORMAT, 0, (LPARAM)&pf);
}

static void set_preview(const gentry *g) {
    if (!g || g->is_dir || g->encrypted || !g->has_info) {
        SetWindowTextW(hPreview, g && g->pending ? L"(reading\x2026)" : L"(no preview)");
        return;
    }
    if (!g->head_len) { SetWindowTextW(hPreview, L"(empty file)"); return; }
    size_t lines = (g->head_len + 15) / 16;
    wchar_t *out = (wchar_t *)malloc((lines * 90 + 8) * sizeof(wchar_t)), *p = out;
    for (size_t off = 0; off < g->head_len; off += 16) {
        p += swprintf(p, 16, L"%08zx  ", off);
        for (size_t i = 0; i < 16; i++) {
            if (off + i < g->head_len) p += swprintf(p, 8, L"%02x ", g->head[off + i]);
            else { wcscpy(p, L"   "); p += 3; }
        }
        *p++ = L' ';
        for (size_t i = 0; i < 16 && off + i < g->head_len; i++) {
            uint8_t c = g->head[off + i];
            *p++ = (c >= 0x20 && c < 0x7f) ? (wchar_t)c : L'.';
        }
        *p++ = L'\r'; *p++ = L'\n';
    }
    *p = 0;
    SetWindowTextW(hPreview, out);
    free(out);
}

static int selected_entry(void) { return (int)SendMessageW(hTree, LVM_GETNEXTITEM, (WPARAM)-1, LVNI_SELECTED); }
static int selected_has_hash(void) {
    int s = selected_entry();
    return cur && s >= 0 && (size_t)s < cur->ne && cur->e[s].sha[0];
}

static void details_intro(void) {
    SendMessageW(hDetails, WM_SETREDRAW, FALSE, 0);
    rt_clear(hDetails);
    rt_tabs();
    if (!cur || !cur->done || !cur->rep) {
        rt_add(L"How this works\r\n", C_TEXT, 1, 13);
        rt_add(L"Open a file, a zip or a whole folder. Every file appears on the left as it is checked:\r\n", C_TEXT, 0, 10);
        rt_sym(L"   \x2713 OK", C_OK, 1, 10); rt_add(L"\tnothing wrong found\r\n", C_TEXT, 0, 10);
        rt_sym(L"   \x26A0 medium", sev_color(ZC_MEDIUM), 1, 10); rt_add(L"\tworth a look\r\n", C_TEXT, 0, 10);
        rt_sym(L"   \x2716 high", sev_color(ZC_HIGH), 1, 10); rt_add(L"\tdangerous\r\n", C_TEXT, 0, 10);
        rt_add(L"\r\nClick a file to see why, its real type, its SHA-256 fingerprint and a safe preview. "
               L"When it's done you get a risk level from 1 to 5, and you can ask Microsoft Defender for a second opinion "
               L"or save a case report.\r\n\r\nNothing is ever extracted or run.", C_TEXT, 0, 10);
    } else {
        const zc_report *r = cur->rep;
        rt_add(cur->is_folder ? L"Whole folder\r\n" : L"Summary\r\n", C_TEXT, 1, 13);
        wchar_t line[256], sz[64];
        swprintf(line, 256, L"%d of 5 \x00b7 %hs", r->level, zc_level_name(r->level));
        rt_kv(L"Risk level", line);
        human_w(r->size, sz, 64);
        if (cur->is_folder) swprintf(line, 256, L"%ls in %ld file%ls", sz, r->entries, r->entries == 1 ? L"" : L"s");
        else swprintf(line, 256, L"%ls, %ld file%ls inside", sz, r->entries, r->entries == 1 ? L"" : L"s");
        rt_kv(L"Size", line);
        if (r->sha256[0]) rt_hash(cur->is_folder ? L"Fingerprint" : L"SHA-256", r->sha256);
        rt_kvu(L"Case", r->case_id);
        if (r->motw) rt_kvu(L"Came from", r->motw);
        if (r->av_threats < 0) rt_kv(L"Defender", cur->av_running ? L"scanning\x2026" : L"not asked yet (use Defender scan below)");
        else if (r->av_threats == 0) rt_kv(L"Defender", L"no threats found");
        else { swprintf(line, 256, L"%d threat%ls: %hs", r->av_threats, r->av_threats == 1 ? L"" : L"s", r->av_names ? r->av_names : ""); rt_kv(L"Defender", line); }
        if (r->threat) {                                /* what kind of malware it most likely is, and why */
            rt_add(L"\r\nMost likely type\r\n", C_TEXT, 1, 11);
            rt_addu(r->threat, sev_color(r->verdict == ZC_MALICIOUS ? ZC_CRITICAL : ZC_HIGH), 1, 12);
            rt_add(L"\r\n", 0, 0, 10);
            rt_kvu(L"Confidence", r->threat_confidence);
            rt_kvu(L"Why", r->threat_basis);
            if (r->av_threats <= 0)
                rt_add(L"Worked out from what the file does, not a confirmed malware name. Ask Defender to confirm.\r\n", C_MUTED, 0, 9);
        }
        int any = 0;
        for (size_t i = 0; i < cur->nf; i++) if (cur->f[i].item < 0) {
            if (!any) { rt_add(cur->is_folder ? L"\r\nAbout the folder as a whole:\r\n" : L"\r\nAbout the file itself:\r\n", C_TEXT, 1, 10); any = 1; }
            rt_finding(&cur->f[i]);
        }
        if (r->error) { rt_add(L"\r\n", 0, 0, 10); rt_addu(r->error, sev_color(ZC_HIGH), 0, 10); }
        rt_add(L"\r\nSelect a file on the left to see its details.", C_MUTED, 0, 10);
    }
    SendMessageW(hDetails, WM_SETREDRAW, TRUE, 0);
    SendMessageW(hDetails, WM_VSCROLL, SB_TOP, 0);
    InvalidateRect(hDetails, NULL, TRUE);
    SetWindowTextW(hPreview, L"");
}

static void show_entry(int idx) {
    if (!cur || idx < 0 || (size_t)idx >= cur->ne) { details_intro(); return; }
    const gentry *g = &cur->e[idx];
    SendMessageW(hDetails, WM_SETREDRAW, FALSE, 0);
    rt_clear(hDetails);
    rt_tabs();
    const char *base = strrchr(g->name, '!');
    base = (base && base[1] == '/') ? base + 2 : g->name;
    rt_addu(base[0] ? base : "?", C_TEXT, 1, 13);
    rt_add(L"\r\n", 0, 0, 10);
    if (g->prefix[0]) {
        /* "a.zip!/b.zip!/" -> "a.zip > b.zip" */
        char *in = sdup(g->prefix);
        size_t n = strlen(in);
        if (n >= 2) in[n - 2] = 0;
        size_t cap = strlen(in) * 3 + 8, o = 0;
        char *pretty = (char *)malloc(cap);
        for (char *c = in; *c; c++) {
            if (c[0] == '!' && c[1] == '/') { memcpy(pretty + o, " \xE2\x80\xBA ", 5); o += 5; c++; }
            else pretty[o++] = *c;
        }
        pretty[o] = 0;
        rt_kvu(L"Inside", pretty);
        free(pretty); free(in);
    }
    wchar_t v[128];
    if (!g->is_dir) {
        human_w(g->size, v, 128); rt_kv(L"Size", v);
        if (!g->on_disk) {
            wchar_t pk[64]; human_w(g->csize, pk, 64);
            if (g->csize) swprintf(v, 128, L"%ls (ratio %.1f:1)", pk, (double)g->size / (double)g->csize); else wcscpy(v, pk);
            rt_kv(L"Packed", v);
        }
    }
    rt_kvu(L"Modified", g->modified);
    if (!g->is_dir) {
        rt_kvu(L"Real type", g->has_info ? zc_kind_label(g->kind[0] ? g->kind : NULL) : (g->pending ? "checking..." : "-"));
        if (g->facts) {                 /* "Signature: valid ...", "Says it is: ...", one row each */
            char *copy = sdup(g->facts);
            for (char *line = copy, *next; line && *line; line = next) {
                next = strchr(line, '\n');
                if (next) *next++ = 0;
                char *colon = strstr(line, ": ");
                if (!colon) continue;
                *colon = 0;
                wchar_t *k = to_wide(line);
                rt_kvu(k, colon + 2);
                free(k);
            }
            free(copy);
        } else if (g->detail[0]) rt_kvu(L"Program", g->detail);
        if (!g->on_disk) rt_kv(L"Password", g->encrypted ? L"yes: contents can't be checked" : L"no");
        rt_hash(L"SHA-256", g->sha[0] ? g->sha : "-");
    }
    rt_add(L"\r\n", 0, 0, 10);
    int any = 0;
    for (int sev = ZC_CRITICAL; sev >= ZC_INFO; sev--)
        for (size_t i = 0; i < cur->nf; i++)
            if (cur->f[i].item == idx && cur->f[i].sev == sev) { rt_finding(&cur->f[i]); any = 1; }
    if (!any && !g->pending) rt_sym(L"\x2713 Nothing suspicious found in this file.\r\n", C_OK, 1, 10);
    if (g->inside >= ZC_HIGH) rt_add(L"\r\nSomething dangerous was found inside this archive: see the files under it.\r\n", sev_color(g->inside), 0, 10);
    if (g->sha[0]) rt_add(L"\r\nTip: Copy SHA-256 and search it on virustotal.com.", C_MUTED, 0, 10);
    SendMessageW(hDetails, WM_SETREDRAW, TRUE, 0);
    SendMessageW(hDetails, WM_VSCROLL, SB_TOP, 0);
    InvalidateRect(hDetails, NULL, TRUE);
    set_preview(g);
    set_actions();
}

/* applying events */
static void update_findings_tab(void) {
    wchar_t t[64]; swprintf(t, 64, L"All findings (%zu)", cur ? cur->nf : (size_t)0);
    TCITEMW ti; memset(&ti, 0, sizeof ti); ti.mask = TCIF_TEXT; ti.pszText = t;
    SendMessageW(hTab, TCM_SETITEMW, 1, (LPARAM)&ti);
}

static void redraw_row(view *v, int idx) {
    if (v == cur && idx >= 0) SendMessageW(hTree, LVM_REDRAWITEMS, (WPARAM)idx, (LPARAM)idx);
}

static void apply_entry(view *v, const zc_entry_event *x) {
    if (v->ne == v->cape) { v->cape = v->cape ? v->cape * 2 : 64; v->e = (gentry *)realloc(v->e, v->cape * sizeof(gentry)); }
    int idx = (int)v->ne++;
    gentry *g = &v->e[idx];
    memset(g, 0, sizeof *g);
    g->name = sdup(x->name); g->prefix = sdup(x->prefix);
    g->depth = x->depth; g->is_dir = x->is_dir; g->encrypted = x->encrypted; g->on_disk = x->on_disk;
    g->size = x->size; g->csize = x->csize;
    snprintf(g->modified, sizeof g->modified, "%s", x->modified);
    g->pending = !x->is_dir;
    g->worst = g->inside = -1;
    g->parent = -1;
    if (x->prefix[0]) {
        size_t n = strlen(x->prefix);
        char *pn = sdup(x->prefix); if (n >= 2) pn[n - 2] = 0;
        g->parent = map_get(v, pn);
        free(pn);
        if (g->parent >= 0 && !v->e[g->parent].has_children) { v->e[g->parent].has_children = 1; redraw_row(v, g->parent); }
    }
    /* label: indentation + name without the nesting prefix */
    const char *lab = x->name + strlen(x->prefix);
    size_t ln = strlen(lab) + (size_t)x->depth * 4 + 8;
    g->label = (char *)malloc(ln);
    size_t o = 0;
    for (int d = 0; d < x->depth; d++) { memcpy(g->label + o, "    ", 4); o += 4; }
    g->label[o] = 0;
    strcat(g->label, lab);
    map_put(v, x->name, idx);
    /* the previous entry has finished being checked */
    if (idx > 0 && v->e[idx - 1].pending && !(v->e[idx - 1].has_children)) { v->e[idx - 1].pending = 0; redraw_row(v, idx - 1); }
    if (!x->prefix[0]) { v->top_total = x->total; v->top_done = x->index + 1; }
    if (v == cur) {
        SendMessageW(hTree, LVM_SETITEMCOUNT, v->ne, LVSICF_NOINVALIDATEALL | LVSICF_NOSCROLL);
        SendMessageW(hTree, LVM_ENSUREVISIBLE, (WPARAM)idx, FALSE);
        if (!x->prefix[0]) {
            wchar_t *wl = to_wide(lab);
            wchar_t sub[400];
            swprintf(sub, 400, L"Checking file %d of %d: %.80ls", v->top_done, v->top_total, wl);
            free(wl);
            banner_set(VS_SCANNING, sub);
        }
    }
}

static void apply_info(view *v, const zc_info_event *x) {
    int idx = map_get(v, x->name);
    if (idx < 0) return;
    gentry *g = &v->e[idx];
    g->has_info = 1;
    snprintf(g->kind, sizeof g->kind, "%s", x->kind ? x->kind : "");
    snprintf(g->sha, sizeof g->sha, "%s", x->sha256 ? x->sha256 : "");
    snprintf(g->detail, sizeof g->detail, "%s", x->detail ? x->detail : "");
    free(g->facts);
    g->facts = sdup(x->facts);
    free(g->head);
    g->head = NULL; g->head_len = 0;
    if (x->head_len) { g->head = (uint8_t *)malloc(x->head_len); memcpy(g->head, x->head, x->head_len); g->head_len = x->head_len; }
    if (!(g->kind[0] && !strcmp(g->kind, "zip"))) g->pending = 0;   /* a nested zip stays "checking" until its contents are done */
    redraw_row(v, idx);
    if (v == cur && selected_entry() == idx) show_entry(idx);
}

static int find_item(view *v, const char *entry) {
    if (!entry) return -1;
    int i = map_get(v, entry);
    if (i >= 0) return i;
    size_t n = strlen(entry);
    if (n && entry[n - 1] == '!') {
        char *t = sdup(entry); t[n - 1] = 0;
        i = map_get(v, t); free(t);
    }
    return i;
}

static void apply_finding(view *v, const zc_finding *x) {
    if (v->nf == v->capf) { v->capf = v->capf ? v->capf * 2 : 32; v->f = (gfinding *)realloc(v->f, v->capf * sizeof(gfinding)); }
    gfinding *f = &v->f[v->nf++];
    f->sev = x->sev; f->check = sdup(x->check); f->message = sdup(x->message); f->entry = sdup(x->entry);
    f->good = x->good;
    f->evidence = sdup(x->evidence); f->harm = x->harm; f->threat = x->threat;
    f->item = find_item(v, x->entry);
    if (f->item >= 0) {
        gentry *g = &v->e[f->item];
        if ((int)x->sev > g->worst) g->worst = (int)x->sev;
        redraw_row(v, f->item);
        for (int p = g->parent; p >= 0; p = v->e[p].parent) {
            if ((int)x->sev > v->e[p].inside) v->e[p].inside = (int)x->sev;
            redraw_row(v, p);
        }
    }
    if (v == cur) {
        SendMessageW(hFindings, LVM_SETITEMCOUNT, v->nf, LVSICF_NOINVALIDATEALL | LVSICF_NOSCROLL);
        update_findings_tab();
        if (x->sev >= ZC_HIGH && !v->done) {
            wchar_t *m = to_wide(x->message);
            wchar_t sub[300]; swprintf(sub, 300, L"Found: %.110ls", m);
            free(m);
            banner_set(VS_SCANNING, sub);
        }
        if (f->item >= 0 && selected_entry() == f->item) show_entry(f->item);
    }
}

static int vstate_of(int verdict) {
    return verdict == ZC_MALICIOUS ? VS_MALICIOUS : verdict == ZC_SUSPICIOUS ? VS_SUSPICIOUS : verdict == ZC_CLEAN ? VS_CLEAN : VS_ERROR;
}

static wchar_t *final_sub(view *v) {
    const zc_report *r = v->rep;
    const vstyle *st = &STYLES[vstate_of(r->verdict)];
    wchar_t *out = (wchar_t *)malloc(2048 * sizeof(wchar_t));
    if (r->verdict == ZC_ERROR && r->error) {
        wchar_t *e = to_wide(r->error); swprintf(out, 2048, L"%ls", e); free(e);
        return out;
    }
    if (r->nfindings && r->findings[0].sev >= ZC_LOW) {
        char why[160];
        const char *mr = main_reason(r);
        if (r->threat)                           /* the reason should match the type named next to it */
            for (size_t i = 0; i < r->nfindings; i++)
                if (r->findings[i].threat && !strcmp(r->findings[i].threat, r->threat)) { mr = r->findings[i].message; break; }
        size_t room = r->threat ? 70 : 90;       /* keep the card to two lines */
        if (strlen(mr) > room) {
            size_t cut = room - 3;
            while (cut > room - 30 && mr[cut] != ' ') cut--;
            snprintf(why, sizeof why, "%.*s\xE2\x80\xA6", (int)cut, mr);
            mr = why;
        }
        wchar_t *m = to_wide(mr);
        size_t more = 0;
        for (size_t i = 1; i < r->nfindings; i++) more += r->findings[i].sev >= ZC_LOW;
        const wchar_t *label = r->verdict == ZC_CLEAN ? L"Note" : L"Main reason";   /* low notes on a clean file aren't "reasons" */
        if (r->threat) {                         /* lead with what it most likely is */
            wchar_t *t = to_wide(r->threat), *c = to_wide(r->threat_confidence);
            swprintf(out, 2048, L"%ls\nLikely %ls (%ls confidence)  \x00b7  %ls", st->text, t, c, m);
            free(t); free(c);
        }
        else if (more) swprintf(out, 2048, L"%ls\n%ls: %ls   (+%zu more)", st->text, label, m, more);
        else swprintf(out, 2048, L"%ls\n%ls: %ls", st->text, label, m);
        free(m);
    } else {
        int good = -1;                          /* nothing to warn about: say why it looks fine, if we know */
        for (size_t i = 0; i < r->nfindings && good < 0; i++) if (r->findings[i].good) good = (int)i;
        if (good >= 0) {
            wchar_t *m = to_wide(r->findings[good].message);
            swprintf(out, 2048, L"%ls\nGood sign: %.90ls", st->text, m);
            free(m);
        } else swprintf(out, 2048, L"%ls", st->text);
    }
    return out;
}

static void status_summary(const view *v, wchar_t *st, size_t n) {
    const zc_report *r = v->rep;
    swprintf(st, n, L"%ld file%ls  \x00b7  %zu finding%ls",
             r->entries, r->entries == 1 ? L"" : L"s", v->nf, v->nf == 1 ? L"" : L"s");
}

static void select_row(int item) {
    LVITEMW it; memset(&it, 0, sizeof it);
    it.stateMask = LVIS_SELECTED | LVIS_FOCUSED; it.state = LVIS_SELECTED | LVIS_FOCUSED;
    SendMessageW(hTree, LVM_SETITEMSTATE, (WPARAM)item, (LPARAM)&it);
    SendMessageW(hTree, LVM_ENSUREVISIBLE, (WPARAM)item, FALSE);
}

static void apply_done(view *v, ev *e) {
    v->done = 1;
    v->rep = e->rep; e->rep = NULL;
    if (!v->rep) { v->vstate = VS_ERROR; v->sub = _wcsdup(L"Out of memory"); return; }
    for (size_t i = 0; i < v->ne; i++) v->e[i].pending = 0;
    /* a whole-package rule can take a good sign back after it was shown
     * (a signed program inside a job offer): use the final wording */
    for (size_t i = 0; i < v->nf; i++) {
        gfinding *g = &v->f[i];
        if (!g->good) continue;
        for (size_t k = 0; k < v->rep->nfindings; k++) {
            const zc_finding *f = &v->rep->findings[k];
            if (strcmp(f->check, g->check) || !f->entry != !g->entry || (f->entry && strcmp(f->entry, g->entry))) continue;
            if (!f->good) { g->good = 0; free(g->message); g->message = sdup(f->message); }
            break;
        }
    }
    for (size_t i = 1; i < v->nf; i++) {          /* findings arrived as found: list them worst first now */
        gfinding t = v->f[i]; size_t j = i;
        while (j > 0 && v->f[j - 1].sev < t.sev) { v->f[j] = v->f[j - 1]; j--; }
        v->f[j] = t;
    }
    v->vstate = vstate_of(v->rep->verdict);
    free(v->sub); v->sub = final_sub(v);
    if (!(v->rep->error && !strcmp(v->rep->error, "Scan cancelled"))) hist_add(v->rep, "scan");
    InvalidateRect(hSidebar, NULL, FALSE);
    if (v != cur) return;
    SendMessageW(hTree, LVM_REDRAWITEMS, 0, v->ne ? v->ne - 1 : 0);
    InvalidateRect(hFindings, NULL, TRUE);
    InvalidateRect(hBanner, NULL, FALSE);
    set_actions();
    wchar_t st[200];
    status_summary(v, st, 200);
    status(st);
    if (v->rep->verdict == ZC_MALICIOUS || v->rep->verdict == ZC_SUSPICIOUS) {
        MessageBeep(MB_ICONWARNING);
        if (selected_entry() < 0) {
            int best = -1;
            for (size_t k = 0; k < v->nf; k++) if (v->f[k].item >= 0 && (best < 0 || v->f[k].sev > v->f[best].sev)) best = (int)k;
            if (best >= 0) select_row(v->f[best].item);
        }
    }
    if (selected_entry() < 0) details_intro();
    else show_entry(selected_entry());
}

static void drain(void) {
    size_t budget = qsize / 15;
    if (budget < 4) budget = 4;
    for (size_t k = 0; k < budget; k++) {
        ev *e = pop();
        if (!e) break;
        view *v = e->j->v;
        int live = v && e->gen == v->gen;
        if (live) {
            if (e->type == ZC_EV_ENTRY) apply_entry(v, &e->en);
            else if (e->type == ZC_EV_INFO) apply_info(v, &e->in);
            else if (e->type == ZC_EV_FINDING) apply_finding(v, &e->fi);
            else if (e->type == ZC_EV_DONE) apply_done(v, e);
        }
        if (e->type == ZC_EV_DONE) {         /* the job has ended: release it */
            if (v && v->running == e->j) { v->running = NULL; if (v == cur) set_actions(); }
            free(e->j->path); free(e->j);
        }
        ev_free(e);
    }
}

/* ------------------------------------------------------------------ */
/* pages and layout                                                    */

static const wchar_t *PAGE_TITLE[NPAGES] = {L"Scan", L"Monitor", L"History", L"Quarantine", L"Stay safe"};
static const wchar_t *PAGE_SUB[NPAGES] = {
    L"Check a download before you open it: a file, a zip, or a whole extracted folder.",
    L"Checks each new file in your Downloads folder as soon as it finishes downloading. Off until you turn it on.",
    L"Every check you've run, newest first. Double-click one to check it again.",
    L"Files set aside here are renamed and read-only, so they can't be opened by accident.",
    L"How fake-recruiter and malicious-zip attacks work, and what to do if you opened one.",
};

static void layout(void);
static void q_refresh(void);

static void show_page(int pg) {
    page = pg;
    for (int i = 0; i < nctls; i++)
        if (ctls[i].page >= 0) ShowWindow(ctls[i].h, ctls[i].page == pg ? SW_SHOW : SW_HIDE);
    if (pg == PG_SCAN) {           /* the tab decides which of its two panes shows */
        int t = TabCtrl_GetCurSel(hTab);
        ShowWindow(hDetails, t == 0 ? SW_SHOW : SW_HIDE);
        ShowWindow(hPrevLabel, t == 0 ? SW_SHOW : SW_HIDE);
        ShowWindow(hPreview, t == 0 ? SW_SHOW : SW_HIDE);
        ShowWindow(hFindings, t == 1 ? SW_SHOW : SW_HIDE);
    }
    if (pg == PG_QUAR) q_refresh();
    SetWindowTextW(hTitle, PAGE_TITLE[pg]);
    SetWindowTextW(hSubtitle, PAGE_SUB[pg]);
    InvalidateRect(hSidebar, NULL, FALSE);
    layout();
    RedrawWindow(hMain, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);
}

static void place_row(HWND *bs, const int *ws, int n, int x, int y, int h) {
    for (int i = 0; i < n; i++) { MoveWindow(bs[i], x, y, px(ws[i]), h, TRUE); x += px(ws[i]) + px(8); }
}

static void layout(void) {
    RECT rc; GetClientRect(hMain, &rc);
    int side = px(212), m = px(24), bh = px(34);
    MoveWindow(hSidebar, 0, 0, side, rc.bottom, TRUE);
    int x0 = side + m, w = rc.right - x0 - m, y = px(20);
    if (w < px(200)) w = px(200);
    int right = x0 + w;
    MoveWindow(hTitle, x0, y, w / 2, px(38), TRUE);
    MoveWindow(hSubtitle, x0, y + px(40), w - px(10), px(20), TRUE);
    int top = y + px(70);
    int bottom = rc.bottom - m;
    if (page == PG_SCAN) {
        HWND hb[] = {hOpen, hOpenDir, hAgain};
        int hw[] = {120, 124, 110};
        int bx = right - px(120 + 124 + 110 + 16);
        place_row(hb, hw, 3, bx, y + px(2), bh);
        int rw = w * 45 / 100; if (rw > px(520)) rw = px(520);
        MoveWindow(hRecent, right - rw, y + px(40), rw, px(300), TRUE);
        MoveWindow(hSubtitle, x0, y + px(40), w - rw - px(16), px(20), TRUE);
        int bannerH = px(124);
        MoveWindow(hBanner, x0, top, w, bannerH, TRUE);
        int py = top + bannerH + px(16);
        int actH = px(34), ay = bottom - actH;
        HWND acts[] = {hQuar, hDelete, hReveal, hHash, hAv, hSave};
        int aw[] = {112, 84, 118, 116, 122, 120};
        place_row(acts, aw, 6, x0, ay, actH);
        int ax = x0; for (int i = 0; i < 6; i++) ax += px(aw[i]) + px(8);
        MoveWindow(hStatus, ax + px(4), ay + px(9), right - ax - px(4), px(20), TRUE);
        int panesH = ay - px(12) - py;
        int leftW = w * 46 / 100, rightX = x0 + leftW + px(16), rightW = right - rightX;
        MoveWindow(hTreeLabel, x0, py, leftW, px(22), TRUE);
        MoveWindow(hTree, x0, py + px(26), leftW, panesH - px(26), TRUE);
        int cw = leftW - px(118) - px(80) - px(58) - GetSystemMetrics(SM_CXVSCROLL) - px(6);
        if (cw < px(120)) cw = px(120);
        SendMessageW(hTree, LVM_SETCOLUMNWIDTH, 0, cw);
        MoveWindow(hTab, rightX, py, rightW, panesH, TRUE);
        RECT tr = {0, 0, rightW, panesH};
        SendMessageW(hTab, TCM_ADJUSTRECT, FALSE, (LPARAM)&tr);
        int pane_x = rightX + tr.left + px(4), pane_y = py + tr.top + px(4), pane_w = tr.right - tr.left - px(8), pane_h = tr.bottom - tr.top - px(8);
        int details_h = pane_h * 58 / 100;
        MoveWindow(hDetails, pane_x, pane_y, pane_w, details_h, TRUE);
        MoveWindow(hPrevLabel, pane_x, pane_y + details_h + px(6), pane_w, px(18), TRUE);
        MoveWindow(hPreview, pane_x, pane_y + details_h + px(26), pane_w, pane_h - details_h - px(26), TRUE);
        MoveWindow(hFindings, pane_x, pane_y, pane_w, pane_h, TRUE);
        int fw = pane_w - px(80) - px(170) - GetSystemMetrics(SM_CXVSCROLL) - px(6);
        if (fw < px(160)) fw = px(160);
        SendMessageW(hFindings, LVM_SETCOLUMNWIDTH, 1, fw);
    } else if (page == PG_MONITOR) {
        int ch = px(150);
        SetRect(&monCard, x0, top, right, top + ch);
        int cx = x0 + px(24), cy = top + px(20);
        MoveWindow(hMonState, cx, cy, w - px(220), px(30), TRUE);
        MoveWindow(hMonDir, cx, cy + px(32), w - px(220), px(20), TRUE);
        MoveWindow(hMonToggle, right - px(24) - px(160), cy + px(4), px(160), px(40), TRUE);
        MoveWindow(hMonAutoQ, cx, cy + px(66), w - px(48), px(22), TRUE);
        MoveWindow(hMonNotify, cx, cy + px(92), w - px(48), px(22), TRUE);
        int fy = top + ch + px(20);
        MoveWindow(hMonFeedLabel, x0, fy, w, px(22), TRUE);
        int actH = px(34), ay = bottom - actH;
        MoveWindow(hMonFeed, x0, fy + px(26), w, ay - px(12) - fy - px(26), TRUE);
        HWND b[] = {hMonOpen, hMonClear}; int bw[] = {150, 110};
        place_row(b, bw, 2, x0, ay, actH);
        int lw = w - px(90 + 230 + 130 + 70) - GetSystemMetrics(SM_CXVSCROLL) - px(8);
        SendMessageW(hMonFeed, LVM_SETCOLUMNWIDTH, 4, lw > px(120) ? lw : px(120));
    } else if (page == PG_HISTORY) {
        int actH = px(34), ay = bottom - actH;
        MoveWindow(hHistList, x0, top, w, ay - px(12) - top, TRUE);
        HWND b[] = {hHistOpen, hHistReveal, hHistClear}; int bw[] = {120, 124, 120};
        place_row(b, bw, 3, x0, ay, actH);
        int lw = w - px(130 + 100 + 70 + 80 + 190) - GetSystemMetrics(SM_CXVSCROLL) - px(8);
        SendMessageW(hHistList, LVM_SETCOLUMNWIDTH, 1, lw > px(160) ? lw : px(160));
    } else if (page == PG_QUAR) {
        int actH = px(34), ay = bottom - actH;
        MoveWindow(hQList, x0, top, w, ay - px(12) - top, TRUE);
        HWND b[] = {hQCheck, hQFolder, hQDelete, hQRefresh}; int bw[] = {120, 180, 160, 90};
        place_row(b, bw, 4, x0, ay, actH);
        int lw = w - px(150 + 90) - GetSystemMetrics(SM_CXVSCROLL) - px(8);
        SendMessageW(hQList, LVM_SETCOLUMNWIDTH, 0, lw > px(200) ? lw : px(200));
    } else if (page == PG_SAFE) {
        MoveWindow(hSafe, x0, top, w, bottom - top, TRUE);
    }
}

/* ------------------------------------------------------------------ */
/* scanning                                                            */

static void refresh_recent(void) {
    SendMessageW(hRecent, CB_RESETCONTENT, 0, 0);
    for (int i = 0; i < nviews; i++) {
        wchar_t *w = to_wide(views[i]->path);
        SendMessageW(hRecent, CB_ADDSTRING, 0, (LPARAM)w);
        free(w);
    }
    for (int i = 0; i < nviews; i++) if (views[i] == cur) SendMessageW(hRecent, CB_SETCURSEL, (WPARAM)i, 0);
}

static void render_view(void) {
    SendMessageW(hTree, LVM_SETITEMCOUNT, cur ? cur->ne : 0, 0);
    SendMessageW(hFindings, LVM_SETITEMCOUNT, cur ? cur->nf : 0, 0);
    InvalidateRect(hTree, NULL, TRUE);
    InvalidateRect(hFindings, NULL, TRUE);
    update_findings_tab();
    InvalidateRect(hBanner, NULL, FALSE);
    SetWindowTextW(hTreeLabel, cur && cur->is_folder ? L"Files in the folder" : L"Files inside");
    if (cur && cur->done && cur->rep) {
        wchar_t st[200];
        status_summary(cur, st, 200);
        status(st);
    } else status(L"");
    set_actions();
    details_intro();
}

static void scan_path(const wchar_t *wpath) {
    wchar_t full[MAX_PATH * 4];
    if (!GetFullPathNameW(wpath, MAX_PATH * 4, full, NULL)) wcsncpy(full, wpath, MAX_PATH * 4 - 1);
    size_t fl = wcslen(full);
    while (fl > 3 && (full[fl - 1] == L'\\' || full[fl - 1] == L'/')) full[--fl] = 0;
    DWORD a = GetFileAttributesW(full);
    if (a == INVALID_FILE_ATTRIBUTES) {
        wchar_t msg[MAX_PATH * 4 + 64];
        swprintf(msg, MAX_PATH * 4 + 64, L"Not found:\n%ls", full);
        MessageBoxW(hMain, msg, L"zipcheck", MB_ICONERROR);
        return;
    }
    if (page != PG_SCAN) show_page(PG_SCAN);
    char *path = to_utf8(full);
    view *v = NULL;
    int at = -1;
    for (int i = 0; i < nviews; i++) if (!strcmp(views[i]->path, path)) { v = views[i]; at = i; }
    if (!v) {
        if (nviews == MAX_RECENT) {
            view *old = views[MAX_RECENT - 1];
            if (old->running) { old->running->cancel = 1; old->running->v = NULL; }
            view_clear(old); free(old->path); free(old);
            nviews--;
        }
        v = (view *)calloc(1, sizeof(view));
        v->path = sdup(path);
        at = nviews++;
    }
    for (int i = at; i > 0; i--) views[i] = views[i - 1];
    views[0] = v;
    free(path);
    for (int i = 0; i < nviews; i++) if (views[i]->running) views[i]->running->cancel = 1;
    v->gen++;
    view_clear(v);
    v->is_folder = (a & FILE_ATTRIBUTE_DIRECTORY) != 0;
    v->vstate = VS_SCANNING;
    v->av_running = 0;
    cur = v;
    refresh_recent();
    render_view();
    banner_set(VS_SCANNING, NULL);
    job *j = (job *)calloc(1, sizeof(job));
    j->v = v; j->gen = v->gen; j->path = sdup(v->path);
    v->running = j;
    set_actions();
    HANDLE th = CreateThread(NULL, 0, worker, j, 0, NULL);
    if (th) CloseHandle(th);
}
static void scan_utf8(const char *p) { wchar_t *w = to_wide(p); scan_path(w); free(w); }

static void show_recent(void) {
    int i = (int)SendMessageW(hRecent, CB_GETCURSEL, 0, 0);
    if (i < 0 || i >= nviews || views[i] == cur) return;
    view *v = views[i];
    if (!v->done && !v->running) { scan_utf8(v->path); return; }    /* an interrupted scan: check it again */
    cur = v;
    render_view();
}

/* ------------------------------------------------------------------ */
/* actions                                                             */

static void pick_file(void) {
    wchar_t file[MAX_PATH * 4] = L"";
    OPENFILENAMEW of; memset(&of, 0, sizeof of);
    of.lStructSize = sizeof of; of.hwndOwner = hMain;
    of.lpstrFilter = L"All files\0*.*\0Zip archives (*.zip;*.zipx;*.jar;*.apk;*.docm;*.xlsm)\0*.zip;*.zipx;*.jar;*.apk;*.docm;*.xlsm\0";
    of.lpstrFile = file; of.nMaxFile = MAX_PATH * 4;
    of.lpstrTitle = L"Choose a file to check";
    of.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY;
    if (GetOpenFileNameW(&of)) scan_path(file);
}

static void pick_folder(void) {
    BROWSEINFOW bi; memset(&bi, 0, sizeof bi);
    bi.hwndOwner = hMain;
    bi.lpszTitle = L"Choose a folder to check (for example an extracted download)";
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
    PIDLIST_ABSOLUTE id = SHBrowseForFolderW(&bi);
    if (!id) return;
    wchar_t path[MAX_PATH];
    if (SHGetPathFromIDListW(id, path)) scan_path(path);
    CoTaskMemFree(id);
}

static char *quarantine_file(const char *path) {
    wchar_t qd[MAX_PATH];
    quarantine_dir(qd, MAX_PATH);
    char *q = to_utf8(qd);
    char *dest = zc_quarantine(path, q);
    free(q);
    return dest;
}

static void do_quarantine(void) {
    if (!cur || !cur->done) return;
    char *dest = quarantine_file(cur->path);
    if (dest) {
        wchar_t *wd = to_wide(dest);
        wchar_t sub[MAX_PATH * 4];
        swprintf(sub, MAX_PATH * 4, L"Moved to quarantine: %ls", wd);
        free(wd); free(dest);
        banner_set(cur->vstate, sub);
        status(L"Quarantined. The file was renamed and made read-only. See the Quarantine page.");
        cur->gone = 1;
        set_actions();
    } else {
        MessageBoxW(hMain, L"Could not move the file. It may be open in another program.", L"zipcheck", MB_ICONERROR);
    }
}

static void do_delete(void) {
    if (!cur || !cur->done) return;
    wchar_t *wp = to_wide(cur->path);
    wchar_t msg[MAX_PATH * 4 + 64];
    swprintf(msg, MAX_PATH * 4 + 64, L"Delete this file permanently?\n\n%ls", wp);
    free(wp);
    if (MessageBoxW(hMain, msg, L"Delete permanently?", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) return;
    if (zc_delete_file(cur->path)) {
        banner_set(cur->vstate, L"Deleted.");
        status(L"The file was deleted.");
        cur->gone = 1;
        set_actions();
    } else {
        MessageBoxW(hMain, L"Could not delete the file. It may be open in another program.", L"zipcheck", MB_ICONERROR);
    }
}

static void reveal(const char *path) {
    wchar_t *wp = to_wide(path);
    wchar_t args[MAX_PATH * 4 + 16];
    swprintf(args, MAX_PATH * 4 + 16, L"/select,\"%ls\"", wp);
    free(wp);
    ShellExecuteW(hMain, L"open", L"explorer.exe", args, NULL, SW_SHOWNORMAL);
}

static void do_copy_hash(void) {
    if (!cur || !cur->rep) return;
    int sel = selected_entry();
    const char *h = (sel >= 0 && (size_t)sel < cur->ne && cur->e[sel].sha[0]) ? cur->e[sel].sha : cur->rep->sha256;
    if (!h || !h[0]) return;
    if (!OpenClipboard(hMain)) return;
    EmptyClipboard();
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, 65 * sizeof(wchar_t));
    if (g) {
        wchar_t *p = (wchar_t *)GlobalLock(g);
        for (int i = 0; i < 65; i++) p[i] = (wchar_t)(unsigned char)h[i];
        GlobalUnlock(g);
        SetClipboardData(CF_UNICODETEXT, g);
    }
    CloseClipboard();
    status(L"SHA-256 copied. Search it on virustotal.com for antivirus results.");
}

static void do_save(void) {
    if (!cur || !cur->rep) return;
    wchar_t file[MAX_PATH * 4];
    swprintf(file, MAX_PATH * 4, L"%hs", cur->rep->case_id);
    OPENFILENAMEW of; memset(&of, 0, sizeof of);
    of.lStructSize = sizeof of; of.hwndOwner = hMain;
    of.lpstrFilter = L"Case report, easy to read (*.html)\0*.html\0Case report, for tools (*.json)\0*.json\0";
    of.lpstrFile = file; of.nMaxFile = MAX_PATH * 4;
    of.lpstrDefExt = L"html";
    of.lpstrTitle = L"Save case report";
    of.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY;
    if (!GetSaveFileNameW(&of)) return;
    size_t n = wcslen(file);
    int json = n > 5 && !_wcsicmp(file + n - 5, L".json");
    char *text = json ? zc_report_json(cur->rep, 1) : zc_report_html(cur->rep);
    FILE *f = _wfopen(file, L"wb");
    if (!f) { free(text); MessageBoxW(hMain, L"Could not write the report.", L"zipcheck", MB_ICONERROR); return; }
    fwrite(text, 1, strlen(text), f);
    fclose(f);
    free(text);
    wchar_t st[MAX_PATH * 4 + 32];
    swprintf(st, MAX_PATH * 4 + 32, L"Report saved to %ls", file);
    status(st);
    if (!json) ShellExecuteW(hMain, L"open", file, NULL, NULL, SW_SHOWNORMAL);
}

/* Defender runs in its own thread: it can take a minute */
typedef struct { view *v; unsigned gen; char *path; zc_av_result r; } avjob;
static DWORD WINAPI av_worker(LPVOID arg) {
    avjob *a = (avjob *)arg;
    a->r = zc_defender_scan(a->path, 1);
    PostMessageW(hMain, WM_APP_AV, 0, (LPARAM)a);
    return 0;
}
static void do_defender(void) {
    if (!cur || !cur->rep || cur->av_running) return;
    avjob *a = (avjob *)calloc(1, sizeof(avjob));
    a->v = cur; a->gen = cur->gen; a->path = sdup(cur->path);
    cur->av_running = 1;
    set_actions();
    status(L"Microsoft Defender is scanning (report only: it won't delete anything)\x2026");
    if (!(cur->done && selected_entry() >= 0)) details_intro();
    HANDLE th = CreateThread(NULL, 0, av_worker, a, 0, NULL);
    if (th) CloseHandle(th);
}
static void av_done(avjob *a) {
    view *v = a->v;
    if (view_alive(v) && v->gen == a->gen && v->rep) {
        v->av_running = 0;
        if (a->r.threats >= 0) {
            size_t before = v->rep->nfindings;
            zc_report_set_av(v->rep, a->r.threats, a->r.names);
            if (v->rep->nfindings > before)
                for (size_t i = 0; i < v->rep->nfindings; i++)
                    if (!strcmp(v->rep->findings[i].check, "antivirus-detection")) { apply_finding(v, &v->rep->findings[i]); break; }
            v->vstate = vstate_of(v->rep->verdict);
            free(v->sub); v->sub = final_sub(v);
            hist_add(v->rep, "defender");
        }
        if (v == cur) {
            InvalidateRect(hBanner, NULL, FALSE);
            set_actions();
            if (a->r.threats > 0) { MessageBeep(MB_ICONHAND); status(L"Microsoft Defender found a threat. Quarantine or delete this file."); }
            else if (a->r.threats == 0) status(L"Microsoft Defender found no threats.");
            else {
                wchar_t *e = to_wide(a->r.error ? a->r.error : "Defender did not give a result");
                wchar_t msg[600]; swprintf(msg, 600, L"Defender: %ls", e); free(e);
                status(msg);
            }
            if (selected_entry() < 0) details_intro();
        }
    }
    zc_av_result_free(&a->r);
    free(a->path); free(a);
}

/* ------------------------------------------------------------------ */
/* monitor: a background thread watches Downloads                      */

typedef struct { char *path; zc_report *rep; } monmsg;
typedef struct { long long when; char *path, *reason, *qpath; int verdict, level; } feeditem;
static feeditem *feed = NULL;
static size_t nfeed = 0, capfeed = 0;
static HANDLE mon_thread = NULL;
static volatile int mon_cancel = 0;
static wchar_t mon_dir[MAX_PATH] = L"";
static NOTIFYICONDATAW tray;
static int tray_shown = 0;

static int partial_name(const wchar_t *n) {
    static const wchar_t *suf[] = {L".crdownload", L".part", L".partial", L".download", L".opdownload", L".tmp", L".!ut", L".aria2", NULL};
    size_t len = wcslen(n);
    for (int i = 0; suf[i]; i++) { size_t k = wcslen(suf[i]); if (len >= k && !_wcsicmp(n + len - k, suf[i])) return 1; }
    return n[0] == L'~' || n[0] == L'.' || !_wcsicmp(n, L"desktop.ini");
}

typedef struct { wchar_t *name; uint64_t size; FILETIME mt; int stable, done; } watched;

static DWORD WINAPI monitor_proc(LPVOID arg) {
    (void)arg;
    watched *w = NULL; size_t nw = 0, capw = 0;
    int first = 1;
    while (mon_on) {
        wchar_t pat[MAX_PATH + 4];
        swprintf(pat, MAX_PATH + 4, L"%ls\\*", mon_dir);
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW(pat, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if (fd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) continue;
                if (partial_name(fd.cFileName)) continue;
                uint64_t size = ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
                size_t i = 0;
                for (; i < nw; i++) if (!_wcsicmp(w[i].name, fd.cFileName)) break;
                if (i == nw) {
                    if (nw == capw) { capw = capw ? capw * 2 : 64; w = (watched *)realloc(w, capw * sizeof(watched)); }
                    w[nw].name = _wcsdup(fd.cFileName); w[nw].size = size; w[nw].mt = fd.ftLastWriteTime;
                    w[nw].stable = 0; w[nw].done = first;            /* files already there when we started are left alone */
                    nw++;
                    continue;
                }
                if (w[i].size != size || CompareFileTime(&w[i].mt, &fd.ftLastWriteTime)) {
                    w[i].size = size; w[i].mt = fd.ftLastWriteTime; w[i].stable = 0; w[i].done = 0;   /* changed: check it again once it settles */
                    continue;
                }
                if (w[i].done || ++w[i].stable < 2) continue;      /* same size and time for two polls: finished downloading */
                w[i].done = 1;
                wchar_t full[MAX_PATH * 2];
                swprintf(full, MAX_PATH * 2, L"%ls\\%ls", mon_dir, fd.cFileName);
                char *p = to_utf8(full);
                zc_report *r = zc_analyze_path(p, ZC_DEFAULT_MAX_DEPTH, NULL, NULL, &mon_cancel);
                if (r && !mon_cancel) {
                    monmsg *m = (monmsg *)calloc(1, sizeof(monmsg));
                    m->path = p; m->rep = r;
                    if (!PostMessageW(hMain, WM_APP_MONITOR, 0, (LPARAM)m)) { zc_report_free(r); free(p); free(m); }
                } else { zc_report_free(r); free(p); }
            } while (mon_on && FindNextFileW(h, &fd));
            FindClose(h);
        }
        first = 0;
        for (int t = 0; t < 15 && mon_on; t++) Sleep(100);
    }
    for (size_t i = 0; i < nw; i++) free(w[i].name);
    free(w);
    return 0;
}

static void mon_update_ui(void) {
    SetWindowTextW(hMonToggle, mon_on ? L"Turn off" : L"Turn on");
    SetWindowLongPtrW(hMonToggle, GWLP_USERDATA, (mon_on ? BTN_SECONDARY : BTN_PRIMARY) | CARD_BIT);
    InvalidateRect(hMonToggle, NULL, TRUE);
    SetWindowTextW(hMonState, mon_on ? L"\x25CF  Monitoring is on" : L"\x25CB  Monitoring is off");
    wchar_t d[MAX_PATH + 64];
    swprintf(d, MAX_PATH + 64, mon_on ? L"Watching %ls. New files are checked as soon as they finish downloading."
                                      : L"When on, zipcheck watches %ls and checks each new file.", mon_dir);
    SetWindowTextW(hMonDir, d);
    InvalidateRect(hMonState, NULL, TRUE);
    InvalidateRect(hSidebar, NULL, FALSE);
}

static void tray_add(void) {
    if (tray_shown) return;
    memset(&tray, 0, sizeof tray);
    tray.cbSize = sizeof tray;
    tray.hWnd = hMain; tray.uID = 1;
    tray.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
    tray.uCallbackMessage = WM_APP_TRAY;
    tray.hIcon = (HICON)GetClassLongPtrW(hMain, GCLP_HICONSM);
    wcscpy(tray.szTip, L"zipcheck is watching your downloads");
    tray_shown = Shell_NotifyIconW(NIM_ADD, &tray) != 0;
}
static void tray_remove(void) { if (tray_shown) { Shell_NotifyIconW(NIM_DELETE, &tray); tray_shown = 0; } }
static void tray_balloon(const wchar_t *title, const wchar_t *text, int error) {
    if (!tray_shown) return;
    tray.uFlags = NIF_INFO;
    wcsncpy(tray.szInfoTitle, title, 63); tray.szInfoTitle[63] = 0;
    wcsncpy(tray.szInfo, text, 255); tray.szInfo[255] = 0;
    tray.dwInfoFlags = error ? NIIF_ERROR : NIIF_WARNING;
    Shell_NotifyIconW(NIM_MODIFY, &tray);
}

static void mon_find_dir(void) {
    wchar_t prof[MAX_PATH];
    if (FAILED(SHGetFolderPathW(NULL, CSIDL_PROFILE, NULL, 0, prof))) wcscpy(prof, L".");
    swprintf(mon_dir, MAX_PATH, L"%ls\\Downloads", prof);
}

static void mon_set(int on) {
    if (on == (int)mon_on) return;
    if (on) {
        if (!mon_dir[0]) mon_find_dir();
        if (GetFileAttributesW(mon_dir) == INVALID_FILE_ATTRIBUTES) {
            MessageBoxW(hMain, L"Your Downloads folder was not found.", L"zipcheck", MB_ICONERROR);
            return;
        }
        mon_cancel = 0;
        InterlockedExchange(&mon_on, 1);
        mon_thread = CreateThread(NULL, 0, monitor_proc, NULL, 0, NULL);
        tray_add();
    } else {
        InterlockedExchange(&mon_on, 0);
        mon_cancel = 1;
        if (mon_thread) { WaitForSingleObject(mon_thread, 5000); CloseHandle(mon_thread); mon_thread = NULL; }
        tray_remove();
    }
    mon_update_ui();
}

static void mon_result(monmsg *m) {
    zc_report *r = m->rep;
    feeditem it; memset(&it, 0, sizeof it);
    it.when = r->scanned_at; it.path = sdup(m->path); it.verdict = r->verdict; it.level = r->level;
    it.reason = sdup(main_reason(r));
    hist_add(r, "monitor");
    int bad = r->verdict == ZC_MALICIOUS || r->verdict == ZC_SUSPICIOUS;
    if (r->verdict == ZC_MALICIOUS && SendMessageW(hMonAutoQ, BM_GETCHECK, 0, 0) == BST_CHECKED) {
        it.qpath = quarantine_file(m->path);
    }
    if (nfeed == capfeed) { capfeed = capfeed ? capfeed * 2 : 32; feed = (feeditem *)realloc(feed, capfeed * sizeof(feeditem)); }
    memmove(feed + 1, feed, nfeed * sizeof(feeditem));    /* newest first */
    feed[0] = it; nfeed++;
    SendMessageW(hMonFeed, LVM_SETITEMCOUNT, nfeed, 0);
    InvalidateRect(hMonFeed, NULL, TRUE);
    if (bad && SendMessageW(hMonNotify, BM_GETCHECK, 0, 0) == BST_CHECKED) {
        wchar_t title[64], text[256];
        wchar_t *b = to_wide(base_of(m->path)), *why = to_wide(it.reason);
        swprintf(title, 64, L"%ls download", r->verdict == ZC_MALICIOUS ? L"Dangerous" : L"Suspicious");
        swprintf(text, 256, L"%.80ls\n%ls%.120ls", b, it.qpath ? L"Moved to quarantine. " : L"", why);
        free(b); free(why);
        tray_balloon(title, text, r->verdict == ZC_MALICIOUS);
        FLASHWINFO fw = {sizeof fw, hMain, FLASHW_TRAY | FLASHW_TIMERNOFG, 5, 0};
        FlashWindowEx(&fw);
        MessageBeep(MB_ICONWARNING);
    }
    zc_report_free(r);
    free(m->path); free(m);
}

/* ------------------------------------------------------------------ */
/* quarantine page                                                     */

typedef struct { wchar_t *file, *shown; wchar_t when[24]; uint64_t size; } qitem;
static qitem *qitems = NULL;
static size_t nq = 0;

static void q_refresh(void) {
    for (size_t i = 0; i < nq; i++) { free(qitems[i].file); free(qitems[i].shown); }
    nq = 0;
    wchar_t qd[MAX_PATH], pat[MAX_PATH + 4];
    quarantine_dir(qd, MAX_PATH);
    swprintf(pat, MAX_PATH + 4, L"%ls\\*", qd);
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pat, &fd);
    size_t cap = 0;
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            if (nq == cap) { cap = cap ? cap * 2 : 32; qitems = (qitem *)realloc(qitems, cap * sizeof(qitem)); }
            qitem *q = &qitems[nq++];
            q->file = _wcsdup(fd.cFileName);
            q->size = ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
            /* "20261218-041503_Offer.zip.quarantined" -> "Offer.zip", "2026-12-18 04:15" */
            const wchar_t *n = fd.cFileName, *us = wcschr(n, L'_');
            q->when[0] = 0;
            if (us && us - n >= 15 && iswdigit(n[0])) {
                swprintf(q->when, 24, L"%.4ls-%.2ls-%.2ls %.2ls:%.2ls", n, n + 4, n + 6, n + 9, n + 11);
                n = us + 1;
            }
            q->shown = _wcsdup(n);
            size_t l = wcslen(q->shown);
            if (l > 12 && !wcscmp(q->shown + l - 12, L".quarantined")) q->shown[l - 12] = 0;
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    /* newest first: the file names start with the time */
    for (size_t i = 1; i < nq; i++) {
        qitem t = qitems[i]; size_t j = i;
        while (j > 0 && wcscmp(qitems[j - 1].file, t.file) < 0) { qitems[j] = qitems[j - 1]; j--; }
        qitems[j] = t;
    }
    SendMessageW(hQList, LVM_SETITEMCOUNT, nq, 0);
    InvalidateRect(hQList, NULL, TRUE);
    BOOL any = nq > 0;
    EnableWindow(hQCheck, any); EnableWindow(hQDelete, any);
}
static int list_sel(HWND lv) { return (int)SendMessageW(lv, LVM_GETNEXTITEM, (WPARAM)-1, LVNI_SELECTED); }
static void q_fullpath(int i, wchar_t *out, size_t n) {
    wchar_t qd[MAX_PATH]; quarantine_dir(qd, MAX_PATH);
    swprintf(out, n, L"%ls\\%ls", qd, qitems[i].file);
}
static void q_delete(void) {
    int i = list_sel(hQList);
    if (i < 0 || (size_t)i >= nq) { status(L""); MessageBoxW(hMain, L"Select a file in the list first.", L"zipcheck", MB_ICONINFORMATION); return; }
    wchar_t msg[MAX_PATH * 2];
    swprintf(msg, MAX_PATH * 2, L"Delete this quarantined file permanently?\n\n%ls", qitems[i].shown);
    if (MessageBoxW(hMain, msg, L"Delete permanently?", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) return;
    wchar_t full[MAX_PATH * 2]; q_fullpath(i, full, MAX_PATH * 2);
    char *p = to_utf8(full);
    if (!zc_delete_file(p)) MessageBoxW(hMain, L"Could not delete the file.", L"zipcheck", MB_ICONERROR);
    free(p);
    q_refresh();
}

/* ------------------------------------------------------------------ */
/* stay safe page                                                      */

typedef struct { const wchar_t *title; const wchar_t *points[7]; } topic;
static const topic TOPICS[] = {
    {L"Fake recruitment documents", {
        L"Attackers pose as recruiters from well-known companies and send a \"role description\", \"job offer\" or \"assessment\" as a download.",
        L"Real recruiters send PDF or Office documents, or links to the company's official careers site. They never need you to run a program to read a job description.",
        L"Warning signs: urgency, a very high salary, a role you didn't apply for, a file-sharing link instead of an attachment, and a zip you must extract to read a \"document\".",
        L"Check the role yourself on the company's official careers site, or contact the company through its published channels, not the details in the message.", NULL}},
    {L"Programs dressed up as PDFs", {
        L"Windows hides known file extensions, so \"Role_Information.pdf.exe\" shows as \"Role_Information.pdf\". Turn on File name extensions in File Explorer (View > Show).",
        L"A program can use a PDF or Word icon. The icon proves nothing.",
        L"A hidden right-to-left override character can make a program called \"Invoice[RLO]fdp.exe\" display as \"Invoiceexe.pdf\". zipcheck shows such names escaped, with the trick spelled out.",
        L"If a \"document\" shows as Application, or asks for permission to make changes, don't run it.", NULL}},
    {L"Malicious zip files", {
        L"Zips hide what's inside until opened. They're used to sneak programs past email filters and to make a program look like a document.",
        L"Password-protected zips (with the password in the message) can't be scanned by email or antivirus gateways.",
        L"Broken, deeply nested or \"zip bomb\" archives, and ones that would extract outside their folder, attack the extraction tool itself.",
        L"Check an archive before extracting it, and never run anything from inside one you didn't expect.", NULL}},
    {L"DLL side-loading", {
        L"A DLL is code that a program loads. Windows looks for DLLs in the program's own folder first, so a bad DLL placed next to a genuine, even signed, program runs with that program's trust.",
        L"A package with an EXE plus DLLs named like Windows, Office or Visual C++ files (msvcp140.dll, vcruntime140.dll, AppvIsvSubsystems32.dll) is the classic layout.",
        L"Real software installs its runtime DLLs through an installer. A job description never needs them.",
        L"zipcheck never loads the DLLs it looks at. It only reads their headers as data.", NULL}},
    {L"LinkedIn phishing", {
        L"Fake or hijacked profiles, sometimes of people you know, start a friendly chat before sending a file or link.",
        L"A message from a connection doesn't prove who sent it: accounts get taken over.",
        L"Check the profile's age, activity, mutual connections and whether the person really works there. Confirm another way (phone, company email) before opening files.",
        L"Be wary of requests to move to WhatsApp, Telegram or personal email, and of links to look-alike login pages.", NULL}},
    {L"Handling attachments safely", {
        L"Don't open attachments you didn't expect, even from people you know, until you've confirmed they sent them.",
        L"Preview documents in the browser or a cloud viewer instead of downloading them where you can.",
        L"Keep Microsoft Defender, Windows and your PDF reader up to date.",
        L"Never turn off antivirus or add an exclusion because a sender or a document asks you to.",
        L"Use a standard (non-administrator) account for everyday work.", NULL}},
    {L"If you already opened it", {
        L"Disconnect from the network (Wi-Fi off, cable out). If it's a work device, call IT before switching it off.",
        L"Don't delete the files: quarantine them and keep the zipcheck case report as evidence.",
        L"Run a full Microsoft Defender scan, then a Microsoft Defender Offline scan.",
        L"From a different, clean device, change your passwords (email first, then LinkedIn, banking and work), sign out other sessions and turn on two-step sign-in.",
        L"Tell your employer's IT or security team if a work device or account was involved, and your bank if payment details may be exposed.",
        L"Passwords saved in your browser and its session cookies are a common target: treat them as stolen.", NULL}},
    {L"Reporting it", {
        L"On LinkedIn, use More (\x2026) > Report on the profile and on the message.",
        L"If a connection's account sent it, tell them another way: their account may be compromised.",
        L"Report the impersonation to the real company through its official website (many have a recruitment-fraud page).",
        L"Report to your national fraud or cyber-crime service, for example report@phishing.gov.uk in the UK or ic3.gov in the US.",
        L"Include the case report: SHA-256 hashes let investigators identify the file without you sending the malware.", NULL}},
};

static void fill_safe(void) {
    SendMessageW(hSafe, WM_SETREDRAW, FALSE, 0);
    rt_clear(hSafe);
    rt_put(hSafe, L"Seven things to know before you open a download\r\n", C_TEXT, 1, 15, L"Segoe UI");
    rt_put(hSafe, L"Most attacks on job seekers rely on the same few tricks. If you know them you'll spot them, "
                  L"and zipcheck flags every one of them.\r\n", C_MUTED, 0, 10, L"Segoe UI");
    for (size_t t = 0; t < sizeof TOPICS / sizeof *TOPICS; t++) {
        wchar_t h[128]; swprintf(h, 128, L"\r\n%zu.  %ls\r\n", t + 1, TOPICS[t].title);
        rt_put(hSafe, h, C_ACCENT, 1, 12, L"Segoe UI");
        for (int i = 0; TOPICS[t].points[i]; i++) {
            rt_put(hSafe, L"    \x2022  ", C_MUTED, 1, 10, L"Segoe UI");
            rt_put(hSafe, TOPICS[t].points[i], C_TEXT, 0, 10, L"Segoe UI");
            rt_put(hSafe, L"\r\n", C_TEXT, 0, 10, L"Segoe UI");
        }
    }
    PARAFORMAT2 pf; memset(&pf, 0, sizeof pf);
    pf.cbSize = sizeof pf; pf.dwMask = PFM_SPACEAFTER | PFM_OFFSET; pf.dySpaceAfter = 50; pf.dxOffset = 520;
    SendMessageW(hSafe, EM_SETSEL, 0, -1);
    SendMessageW(hSafe, EM_SETPARAFORMAT, 0, (LPARAM)&pf);
    SendMessageW(hSafe, WM_SETREDRAW, TRUE, 0);
    SendMessageW(hSafe, WM_VSCROLL, SB_TOP, 0);
    InvalidateRect(hSafe, NULL, TRUE);
}

/* ------------------------------------------------------------------ */
/* list views                                                          */

static void tree_dispinfo(NMLVDISPINFOW *di) {
    LVITEMW *it = &di->item;
    if (!cur || it->iItem < 0 || (size_t)it->iItem >= cur->ne || !(it->mask & LVIF_TEXT)) return;
    const gentry *g = &cur->e[it->iItem];
    wchar_t tmp[64];
    switch (it->iSubItem) {
    case 0: {
        wchar_t *w = to_wide(g->label);
        const wchar_t *mark = g->has_children ? L"\x25BE " : L"";
        int ind = g->depth * 4;
        swprintf(it->pszText, (size_t)it->cchTextMax, L"%.*ls%ls%ls", ind, w, mark, w + ind);
        free(w);
        break; }
    case 1: { COLORREF c; row_status(g, tmp, 64, &c); wcsncpy(it->pszText, tmp, (size_t)it->cchTextMax); break; }
    case 2: if (!g->is_dir) human_w(g->size, it->pszText, (size_t)it->cchTextMax); else it->pszText[0] = 0; break;
    case 3:
        if (!g->is_dir && g->has_info && g->kind[0]) {
            static const struct { const char *k; const wchar_t *s; } S[] = {{"pe", L"program"}, {"elf", L"program"}, {"macho", L"program"},
                {"lnk", L"shortcut"}, {"zip", L"zip"}, {"pdf", L"PDF"}, {"ole", L"Office"}, {"rtf", L"RTF"}, {"rar", L"RAR"},
                {"7z", L"7z"}, {"gzip", L"gzip"}, {"cab", L"cab"}, {"shebang-script", L"script"}};
            it->pszText[0] = 0;
            for (size_t k = 0; k < sizeof S / sizeof *S; k++) if (!strcmp(S[k].k, g->kind)) wcsncpy(it->pszText, S[k].s, (size_t)it->cchTextMax);
        } else it->pszText[0] = 0;
        break;
    }
}

static void findings_dispinfo(NMLVDISPINFOW *di) {
    LVITEMW *it = &di->item;
    if (!cur || it->iItem < 0 || (size_t)it->iItem >= cur->nf || !(it->mask & LVIF_TEXT)) return;
    const gfinding *f = &cur->f[it->iItem];
    if (it->iSubItem == 0) wcsncpy(it->pszText, f->good ? L"GOOD" : sev_upper(f->sev), (size_t)it->cchTextMax);
    else {
        wchar_t *w = to_wide(it->iSubItem == 1 ? f->message : (f->entry ? f->entry : (cur->is_folder ? "(the folder)" : "(the file itself)")));
        wcsncpy(it->pszText, w, (size_t)it->cchTextMax);
        if (it->cchTextMax > 0) it->pszText[it->cchTextMax - 1] = 0;
        free(w);
    }
}

static void put_text(LVITEMW *it, const wchar_t *s) {
    wcsncpy(it->pszText, s ? s : L"", (size_t)it->cchTextMax);
    if (it->cchTextMax > 0) it->pszText[it->cchTextMax - 1] = 0;
}
static void put_utf8(LVITEMW *it, const char *s) { wchar_t *w = to_wide(s); put_text(it, w); free(w); }

static void feed_dispinfo(NMLVDISPINFOW *di) {
    LVITEMW *it = &di->item;
    if (it->iItem < 0 || (size_t)it->iItem >= nfeed || !(it->mask & LVIF_TEXT)) return;
    const feeditem *f = &feed[it->iItem];
    wchar_t t[64];
    switch (it->iSubItem) {
    case 0: { time_t tt = (time_t)f->when; struct tm tmv; if (!localtime_s(&tmv, &tt)) wcsftime(t, 64, L"%H:%M:%S", &tmv); else wcscpy(t, L"?"); put_text(it, t); break; }
    case 1: put_utf8(it, base_of(f->path)); break;
    case 2: verdict_word(f->verdict, t, 64); if (f->qpath) wcscat(t, L", quarantined"); put_text(it, t); break;
    case 3: swprintf(t, 64, L"%d of 5", f->level); put_text(it, t); break;
    case 4: put_utf8(it, f->reason); break;
    }
}
static void hist_dispinfo(NMLVDISPINFOW *di) {
    LVITEMW *it = &di->item;
    if (it->iItem < 0 || (size_t)it->iItem >= nhist || !(it->mask & LVIF_TEXT)) return;
    const hitem *h = &hist[nhist - 1 - (size_t)it->iItem];      /* newest first */
    wchar_t t[64];
    switch (it->iSubItem) {
    case 0: fmt_when(h->when, t, 64); put_text(it, t); break;
    case 1: put_utf8(it, h->path); break;
    case 2: verdict_word(h->verdict, t, 64); put_text(it, t); break;
    case 3: swprintf(t, 64, L"%d of 5", h->level); put_text(it, t); break;
    case 4: put_text(it, !strcmp(h->source, "monitor") ? L"Monitor" : !strcmp(h->source, "defender") ? L"Defender" : L"Scan"); break;
    case 5: put_utf8(it, h->case_id); break;
    }
}
static void q_dispinfo(NMLVDISPINFOW *di) {
    LVITEMW *it = &di->item;
    if (it->iItem < 0 || (size_t)it->iItem >= nq || !(it->mask & LVIF_TEXT)) return;
    const qitem *q = &qitems[it->iItem];
    wchar_t t[64];
    switch (it->iSubItem) {
    case 0: put_text(it, q->shown); break;
    case 1: put_text(it, q->when); break;
    case 2: human_w(q->size, t, 64); put_text(it, t); break;
    }
}

static LRESULT custom_draw(NMLVCUSTOMDRAW *cd, HWND from) {
    switch (cd->nmcd.dwDrawStage) {
    case CDDS_PREPAINT: return CDRF_NOTIFYITEMDRAW;
    case CDDS_ITEMPREPAINT: return CDRF_NOTIFYSUBITEMDRAW;
    case CDDS_ITEMPREPAINT | CDDS_SUBITEM: {
        size_t i = cd->nmcd.dwItemSpec;
        cd->clrText = C_TEXT;
        SelectObject(cd->nmcd.hdc, fUI);
        if (from == hTree && cur && i < cur->ne) {
            COLORREF c; wchar_t tmp[64];
            row_status(&cur->e[i], tmp, 64, &c);
            if (cd->iSubItem == 1) cd->clrText = c;
            else if (cd->iSubItem >= 2) cd->clrText = C_MUTED;
            int sym = cd->iSubItem == 1 || (cd->iSubItem == 0 && cur->e[i].has_children);
            SelectObject(cd->nmcd.hdc, sym ? fSym : fUI);
        } else if (from == hFindings && cur && i < cur->nf) {
            cd->clrText = cd->iSubItem == 0 ? (cur->f[i].good ? C_OK : sev_color(cur->f[i].sev)) : C_TEXT;
            if (cd->iSubItem == 0) SelectObject(cd->nmcd.hdc, fBold);
        } else if (from == hMonFeed && i < nfeed) {
            if (cd->iSubItem == 2 || cd->iSubItem == 3) { cd->clrText = verdict_color(feed[i].verdict); SelectObject(cd->nmcd.hdc, fBold); }
        } else if (from == hHistList && i < nhist) {
            if (cd->iSubItem == 2 || cd->iSubItem == 3) { cd->clrText = verdict_color(hist[nhist - 1 - i].verdict); SelectObject(cd->nmcd.hdc, fBold); }
            else if (cd->iSubItem >= 4) cd->clrText = C_MUTED;
        }
        return CDRF_NEWFONT;
    }
    }
    return CDRF_DODEFAULT;
}

static void jump_to_finding(void) {
    int i = list_sel(hFindings);
    if (!cur || i < 0 || (size_t)i >= cur->nf) return;
    int item = cur->f[i].item;
    TabCtrl_SetCurSel(hTab, 0);
    ShowWindow(hFindings, SW_HIDE); ShowWindow(hDetails, SW_SHOW); ShowWindow(hPrevLabel, SW_SHOW); ShowWindow(hPreview, SW_SHOW);
    if (item >= 0) { select_row(item); show_entry(item); }
    else {
        LVITEMW it; memset(&it, 0, sizeof it);
        it.stateMask = LVIS_SELECTED; it.state = 0;
        SendMessageW(hTree, LVM_SETITEMSTATE, (WPARAM)-1, (LPARAM)&it);
        details_intro();
    }
}

/* ------------------------------------------------------------------ */
/* owner-drawn buttons                                                 */

static void draw_button(DRAWITEMSTRUCT *d) {
    int kind = (int)GetWindowLongPtrW(d->hwndItem, GWLP_USERDATA);
    int on_card = kind & CARD_BIT;
    kind &= 0xff;
    RECT r = d->rcItem;
    HBRUSH bg = CreateSolidBrush(on_card ? C_CARD : C_BG);
    FillRect(d->hDC, &r, bg); DeleteObject(bg);
    int disabled = d->itemState & ODS_DISABLED, pressed = d->itemState & ODS_SELECTED;
    COLORREF fill, line, text;
    if (kind == BTN_PRIMARY) { fill = C_ACCENT; line = fill; text = RGBHEX(0xffffff); }
    else if (kind == BTN_DANGER) { fill = RGBHEX(0xffffff); line = RGBHEX(0xfca5a5); text = RGBHEX(0xdc2626); }
    else { fill = RGBHEX(0xffffff); line = RGBHEX(0xd1d5db); text = C_TEXT; }
    if (disabled) { fill = kind == BTN_PRIMARY ? RGBHEX(0x93c5fd) : RGBHEX(0xf9fafb); line = kind == BTN_PRIMARY ? fill : C_BORDER; text = kind == BTN_PRIMARY ? RGBHEX(0xffffff) : RGBHEX(0xb0b6bf); }
    else if (pressed) fill = kind == BTN_PRIMARY ? RGBHEX(0x2563eb) : RGBHEX(0xf3f4f6);
    RECT b = {r.left, r.top, r.right - 1, r.bottom - 1};
    fill_round(d->hDC, b, px(10), fill, line);
    wchar_t t[64]; GetWindowTextW(d->hwndItem, t, 64);
    SetBkMode(d->hDC, TRANSPARENT);
    SetTextColor(d->hDC, text);
    SelectObject(d->hDC, kind == BTN_PRIMARY ? fBold : fUI);
    DrawTextW(d->hDC, t, -1, &r, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    if ((d->itemState & ODS_FOCUS) && !(d->itemState & ODS_NOFOCUSRECT)) {
        RECT f = {r.left + px(3), r.top + px(3), r.right - px(3), r.bottom - px(3)};
        DrawFocusRect(d->hDC, &f);
    }
}

/* ------------------------------------------------------------------ */
/* building the window                                                 */

static HFONT font(int pt10, int weight, const wchar_t *face) {    /* pt10: tenths of a point */
    HDC dc = GetDC(NULL);
    int h = -MulDiv(pt10, GetDeviceCaps(dc, LOGPIXELSY), 720);
    ReleaseDC(NULL, dc);
    return CreateFontW(h, 0, 0, 0, weight, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, face);
}

static void create_ui(void) {
    fUI = font(95, FW_NORMAL, L"Segoe UI");
    fBold = font(95, FW_SEMIBOLD, L"Segoe UI");
    fPage = font(200, FW_BOLD, L"Segoe UI");
    fBig = font(190, FW_BOLD, L"Segoe UI");
    fCardTitle = font(140, FW_SEMIBOLD, L"Segoe UI");
    fSub = font(105, FW_NORMAL, L"Segoe UI");
    fSmall = font(85, FW_NORMAL, L"Segoe UI");
    fMono = font(90, FW_NORMAL, L"Consolas");
    fSym = font(95, FW_NORMAL, L"Segoe UI Symbol");
    fSymBig = font(170, FW_BOLD, L"Segoe UI Symbol");
    fNavIcon = font(130, FW_NORMAL, L"Segoe UI Symbol");
    fNav = font(105, FW_SEMIBOLD, L"Segoe UI");
    fBrand = font(150, FW_BOLD, L"Segoe UI");
    fLevel = font(260, FW_BOLD, L"Segoe UI");
    brPreview = CreateSolidBrush(RGBHEX(0x1f2937));
    brBg = CreateSolidBrush(C_BG);
    brCard = CreateSolidBrush(C_CARD);

    hSidebar = CreateWindowExW(0, L"ZipCheckSidebar", L"", WS_CHILD | WS_VISIBLE, 0, 0, 10, 10, hMain, (HMENU)(INT_PTR)IDC_SIDEBAR,
                               GetModuleHandleW(NULL), NULL);
    hTitle = mkp(-1, L"STATIC", L"Scan", SS_NOPREFIX, IDC_TITLE, fPage);
    hSubtitle = mkp(-1, L"STATIC", L"", SS_NOPREFIX | SS_ENDELLIPSIS, IDC_SUBTITLE, fUI);

    /* scan */
    hOpen = mkbtn(PG_SCAN, L"Open file\x2026", IDC_OPEN, BTN_PRIMARY);
    hOpenDir = mkbtn(PG_SCAN, L"Open folder\x2026", IDC_OPENDIR, BTN_SECONDARY);
    hAgain = mkbtn(PG_SCAN, L"Check again", IDC_AGAIN, BTN_SECONDARY);
    hRecent = mkp(PG_SCAN, L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP, IDC_RECENT, fUI);
    SendMessageW(hRecent, CB_SETCUEBANNER, 0, (LPARAM)L"Recent checks");
    hBanner = mkp(PG_SCAN, L"ZipCheckBanner", L"", 0, IDC_BANNER, fUI);
    hTreeLabel = mkp(PG_SCAN, L"STATIC", L"Files inside", SS_NOPREFIX, IDC_TREELABEL, fBold);
    hTree = mklist(PG_SCAN, IDC_TREE, 1);
    add_col(hTree, 0, L"Name", 250, LVCFMT_LEFT);
    add_col(hTree, 1, L"Check", 118, LVCFMT_LEFT);
    add_col(hTree, 2, L"Size", 80, LVCFMT_RIGHT);
    add_col(hTree, 3, L"Type", 58, LVCFMT_LEFT);
    hTab = mkp(PG_SCAN, WC_TABCONTROLW, L"", WS_CLIPSIBLINGS, IDC_TAB, fUI);
    TCITEMW ti; memset(&ti, 0, sizeof ti); ti.mask = TCIF_TEXT;
    ti.pszText = L"Details"; SendMessageW(hTab, TCM_INSERTITEMW, 0, (LPARAM)&ti);
    ti.pszText = L"All findings (0)"; SendMessageW(hTab, TCM_INSERTITEMW, 1, (LPARAM)&ti);
    hDetails = mkp(PG_SCAN, MSFTEDIT_CLASS, L"", ES_MULTILINE | ES_READONLY | WS_VSCROLL | ES_AUTOVSCROLL, IDC_DETAILS, fUI);
    SendMessageW(hDetails, EM_SETBKGNDCOLOR, 0, C_CARD);
    SendMessageW(hDetails, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, MAKELPARAM(px(10), px(10)));
    hPrevLabel = mkp(PG_SCAN, L"STATIC", L"First bytes of the file (read in memory, never run)", SS_NOPREFIX, IDC_PREVLABEL, fSmall);
    hPreview = mkp(PG_SCAN, L"EDIT", L"", ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL | ES_AUTOHSCROLL | ES_AUTOVSCROLL, IDC_PREVIEW, fMono);
    hFindings = mklist(PG_SCAN, IDC_FINDINGS, 1);
    add_col(hFindings, 0, L"Severity", 80, LVCFMT_LEFT);
    add_col(hFindings, 1, L"What was found", 330, LVCFMT_LEFT);
    add_col(hFindings, 2, L"Where", 170, LVCFMT_LEFT);
    ShowWindow(hFindings, SW_HIDE);
    hQuar = mkbtn(PG_SCAN, L"Quarantine", IDC_QUAR, BTN_DANGER);
    hDelete = mkbtn(PG_SCAN, L"Delete", IDC_DELETE, BTN_DANGER);
    hReveal = mkbtn(PG_SCAN, L"Show in folder", IDC_REVEAL, BTN_SECONDARY);
    hHash = mkbtn(PG_SCAN, L"Copy SHA-256", IDC_HASH, BTN_SECONDARY);
    hAv = mkbtn(PG_SCAN, L"Defender scan", IDC_AV, BTN_SECONDARY);
    hSave = mkbtn(PG_SCAN, L"Save report\x2026", IDC_SAVE, BTN_SECONDARY);
    hStatus = mkp(PG_SCAN, L"STATIC", L"", SS_RIGHT | SS_NOPREFIX, IDC_STATUS, fUI);

    /* monitor */
    hMonState = mkp(PG_MONITOR, L"STATIC", L"", SS_NOPREFIX, IDC_MON_STATE, fCardTitle);
    SetWindowLongPtrW(hMonState, GWLP_USERDATA, CARD_BIT);
    hMonDir = mkp(PG_MONITOR, L"STATIC", L"", SS_NOPREFIX | SS_PATHELLIPSIS, IDC_MON_DIR, fUI);
    SetWindowLongPtrW(hMonDir, GWLP_USERDATA, CARD_BIT);
    hMonToggle = mkbtn(PG_MONITOR, L"Turn on", IDC_MON_TOGGLE, BTN_PRIMARY);
    SetWindowLongPtrW(hMonToggle, GWLP_USERDATA, BTN_PRIMARY | CARD_BIT);
    hMonAutoQ = mkp(PG_MONITOR, L"BUTTON", L"Move malicious downloads to quarantine automatically", BS_AUTOCHECKBOX | WS_TABSTOP, IDC_MON_AUTOQ, fUI);
    SetWindowLongPtrW(hMonAutoQ, GWLP_USERDATA, CARD_BIT);
    hMonNotify = mkp(PG_MONITOR, L"BUTTON", L"Show a notification when a download is suspicious or malicious", BS_AUTOCHECKBOX | WS_TABSTOP, IDC_MON_NOTIFY, fUI);
    SetWindowLongPtrW(hMonNotify, GWLP_USERDATA, CARD_BIT);
    SendMessageW(hMonNotify, BM_SETCHECK, BST_CHECKED, 0);
    hMonFeedLabel = mkp(PG_MONITOR, L"STATIC", L"Checked while monitoring", SS_NOPREFIX, 0, fBold);
    hMonFeed = mklist(PG_MONITOR, IDC_MON_FEED, 1);
    add_col(hMonFeed, 0, L"Time", 90, LVCFMT_LEFT);
    add_col(hMonFeed, 1, L"File", 230, LVCFMT_LEFT);
    add_col(hMonFeed, 2, L"Result", 130, LVCFMT_LEFT);
    add_col(hMonFeed, 3, L"Level", 70, LVCFMT_LEFT);
    add_col(hMonFeed, 4, L"Why", 300, LVCFMT_LEFT);
    hMonOpen = mkbtn(PG_MONITOR, L"Open in Scan", IDC_MON_OPEN, BTN_SECONDARY);
    hMonClear = mkbtn(PG_MONITOR, L"Clear list", IDC_MON_CLEAR, BTN_SECONDARY);

    /* history */
    hHistList = mklist(PG_HISTORY, IDC_HIST_LIST, 1);
    add_col(hHistList, 0, L"When", 130, LVCFMT_LEFT);
    add_col(hHistList, 1, L"What was checked", 360, LVCFMT_LEFT);
    add_col(hHistList, 2, L"Result", 100, LVCFMT_LEFT);
    add_col(hHistList, 3, L"Level", 70, LVCFMT_LEFT);
    add_col(hHistList, 4, L"From", 80, LVCFMT_LEFT);
    add_col(hHistList, 5, L"Case", 190, LVCFMT_LEFT);
    hHistOpen = mkbtn(PG_HISTORY, L"Check again", IDC_HIST_OPEN, BTN_PRIMARY);
    hHistReveal = mkbtn(PG_HISTORY, L"Show in folder", IDC_HIST_REVEAL, BTN_SECONDARY);
    hHistClear = mkbtn(PG_HISTORY, L"Clear history", IDC_HIST_CLEAR, BTN_DANGER);

    /* quarantine */
    hQList = mklist(PG_QUAR, IDC_Q_LIST, 1);
    add_col(hQList, 0, L"File", 360, LVCFMT_LEFT);
    add_col(hQList, 1, L"Quarantined", 150, LVCFMT_LEFT);
    add_col(hQList, 2, L"Size", 90, LVCFMT_RIGHT);
    hQCheck = mkbtn(PG_QUAR, L"Check it", IDC_Q_CHECK, BTN_SECONDARY);
    hQFolder = mkbtn(PG_QUAR, L"Open quarantine folder", IDC_Q_FOLDER, BTN_SECONDARY);
    hQDelete = mkbtn(PG_QUAR, L"Delete permanently", IDC_Q_DELETE, BTN_DANGER);
    hQRefresh = mkbtn(PG_QUAR, L"Refresh", IDC_Q_REFRESH, BTN_SECONDARY);

    /* stay safe */
    hSafe = mkp(PG_SAFE, MSFTEDIT_CLASS, L"", ES_MULTILINE | ES_READONLY | WS_VSCROLL | ES_AUTOVSCROLL, IDC_SAFE_TEXT, fUI);
    SendMessageW(hSafe, EM_SETBKGNDCOLOR, 0, C_CARD);
    SendMessageW(hSafe, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, MAKELPARAM(px(24), px(24)));
    fill_safe();

    mon_find_dir();
    hist_load();
    SendMessageW(hHistList, LVM_SETITEMCOUNT, nhist, 0);
    mon_update_ui();
    details_intro();
    set_actions();
    show_page(PG_SCAN);
}

static void list_notify(NMHDR *nh, LPARAM lp) {
    if (nh->code == LVN_GETDISPINFOW) {
        NMLVDISPINFOW *di = (NMLVDISPINFOW *)lp;
        if (nh->hwndFrom == hTree) tree_dispinfo(di);
        else if (nh->hwndFrom == hFindings) findings_dispinfo(di);
        else if (nh->hwndFrom == hMonFeed) feed_dispinfo(di);
        else if (nh->hwndFrom == hHistList) hist_dispinfo(di);
        else if (nh->hwndFrom == hQList) q_dispinfo(di);
    }
}

static void hist_selected_path(char **out) {
    int i = list_sel(hHistList);
    *out = (i >= 0 && (size_t)i < nhist) ? hist[nhist - 1 - (size_t)i].path : NULL;
}

static LRESULT CALLBACK MainProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE:
        hMain = h;
        create_ui();
        DragAcceptFiles(h, TRUE);
        SetTimer(h, TIMER_DRAIN, 30, NULL);
        return 0;
    case WM_SIZE: layout(); RedrawWindow(h, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN); return 0;
    case WM_GETMINMAXINFO: {
        MINMAXINFO *mm = (MINMAXINFO *)lp;
        mm->ptMinTrackSize.x = px(1000); mm->ptMinTrackSize.y = px(620);
        return 0; }
    case WM_ERASEBKGND: {
        RECT rc; GetClientRect(h, &rc);
        FillRect((HDC)wp, &rc, brBg);
        if (page == PG_MONITOR) fill_round((HDC)wp, monCard, px(16), C_CARD, C_BORDER);
        return 1; }
    case WM_TIMER: if (wp == TIMER_DRAIN) drain(); return 0;
    case WM_DROPFILES: {
        HDROP d = (HDROP)wp;
        wchar_t file[MAX_PATH * 4];
        if (DragQueryFileW(d, 0, file, MAX_PATH * 4)) scan_path(file);
        DragFinish(d);
        return 0; }
    case WM_DRAWITEM: {
        DRAWITEMSTRUCT *d = (DRAWITEMSTRUCT *)lp;
        if (d->CtlType == ODT_BUTTON) { draw_button(d); return TRUE; }
        break; }
    case WM_CTLCOLORSTATIC: case WM_CTLCOLORBTN: {
        HWND c = (HWND)lp;
        HDC dc = (HDC)wp;
        if (c == hPreview) { SetTextColor(dc, RGBHEX(0xd1d5db)); SetBkColor(dc, RGBHEX(0x1f2937)); return (LRESULT)brPreview; }
        int card = (GetWindowLongPtrW(c, GWLP_USERDATA) & CARD_BIT) != 0;
        SetBkMode(dc, OPAQUE);
        SetBkColor(dc, card ? C_CARD : C_BG);
        if (c == hSubtitle || c == hPrevLabel || c == hStatus || c == hMonDir) SetTextColor(dc, C_MUTED);
        else if (c == hMonState) SetTextColor(dc, mon_on ? C_OK : C_TEXT);
        else SetTextColor(dc, C_TEXT);
        return (LRESULT)(card ? brCard : brBg); }
    case WM_APP_AV: av_done((avjob *)lp); return 0;
    case WM_APP_MONITOR: mon_result((monmsg *)lp); return 0;
    case WM_APP_TRAY:
        if (lp == WM_LBUTTONUP || lp == NIN_BALLOONUSERCLICK) {
            ShowWindow(h, SW_RESTORE); SetForegroundWindow(h);
            show_page(PG_MONITOR);
        }
        return 0;
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDC_OPEN: case IDM_OPEN: pick_file(); return 0;
        case IDC_OPENDIR: case IDM_OPENDIR: pick_folder(); return 0;
        case IDC_AGAIN: case IDM_AGAIN: if (cur) scan_utf8(cur->path); return 0;
        case IDC_RECENT: if (HIWORD(wp) == CBN_SELCHANGE) show_recent(); return 0;
        case IDC_QUAR: do_quarantine(); return 0;
        case IDC_DELETE: do_delete(); return 0;
        case IDC_REVEAL: if (cur) reveal(cur->path); return 0;
        case IDC_HASH: do_copy_hash(); return 0;
        case IDC_AV: do_defender(); return 0;
        case IDC_SAVE: case IDM_SAVE: do_save(); return 0;
        case IDC_MON_TOGGLE: mon_set(!mon_on); return 0;
        case IDC_MON_OPEN: { int i = list_sel(hMonFeed); if (i >= 0 && (size_t)i < nfeed) scan_utf8(feed[i].qpath ? feed[i].qpath : feed[i].path); return 0; }
        case IDC_MON_CLEAR:
            for (size_t i = 0; i < nfeed; i++) { free(feed[i].path); free(feed[i].reason); free(feed[i].qpath); }
            nfeed = 0; SendMessageW(hMonFeed, LVM_SETITEMCOUNT, 0, 0); InvalidateRect(hMonFeed, NULL, TRUE);
            return 0;
        case IDC_HIST_OPEN: { char *p; hist_selected_path(&p); if (p) scan_utf8(p); return 0; }
        case IDC_HIST_REVEAL: { char *p; hist_selected_path(&p); if (p) reveal(p); return 0; }
        case IDC_HIST_CLEAR:
            if (MessageBoxW(h, L"Clear the whole history?", L"zipcheck", MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) == IDYES) { hist_clear(); InvalidateRect(hSidebar, NULL, FALSE); }
            return 0;
        case IDC_Q_CHECK: { int i = list_sel(hQList); if (i >= 0 && (size_t)i < nq) { wchar_t f[MAX_PATH * 2]; q_fullpath(i, f, MAX_PATH * 2); scan_path(f); } return 0; }
        case IDC_Q_FOLDER: { wchar_t qd[MAX_PATH]; quarantine_dir(qd, MAX_PATH); CreateDirectoryW(qd, NULL); ShellExecuteW(h, L"open", qd, NULL, NULL, SW_SHOWNORMAL); return 0; }
        case IDC_Q_DELETE: q_delete(); return 0;
        case IDC_Q_REFRESH: q_refresh(); return 0;
        case IDM_PAGE1: case IDM_PAGE2: case IDM_PAGE3: case IDM_PAGE4: case IDM_PAGE5:
            show_page(LOWORD(wp) - IDM_PAGE1); return 0;
        }
        break;
    case WM_NOTIFY: {
        NMHDR *nh = (NMHDR *)lp;
        if (nh->hwndFrom == hTab && nh->code == TCN_SELCHANGE) { show_page(PG_SCAN); return 0; }
        if (nh->code == LVN_GETDISPINFOW) { list_notify(nh, lp); return 0; }
        if (nh->code == NM_CUSTOMDRAW && (nh->hwndFrom == hTree || nh->hwndFrom == hFindings || nh->hwndFrom == hMonFeed || nh->hwndFrom == hHistList))
            return custom_draw((NMLVCUSTOMDRAW *)lp, nh->hwndFrom);
        if (nh->code == LVN_ITEMCHANGED) {
            NMLISTVIEW *lv = (NMLISTVIEW *)lp;
            int newly = (lv->uChanged & LVIF_STATE) && (lv->uNewState & LVIS_SELECTED) && !(lv->uOldState & LVIS_SELECTED);
            if (newly && nh->hwndFrom == hTree) show_entry(lv->iItem);
            if (newly && nh->hwndFrom == hFindings) jump_to_finding();
            return 0;
        }
        if (nh->code == NM_DBLCLK) {
            if (nh->hwndFrom == hHistList) SendMessageW(h, WM_COMMAND, IDC_HIST_OPEN, 0);
            else if (nh->hwndFrom == hMonFeed) SendMessageW(h, WM_COMMAND, IDC_MON_OPEN, 0);
            else if (nh->hwndFrom == hQList) SendMessageW(h, WM_COMMAND, IDC_Q_CHECK, 0);
            return 0;
        }
        break; }
    case WM_DESTROY:
        for (int i = 0; i < nviews; i++) if (views[i]->running) views[i]->running->cancel = 1;
        mon_set(0);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static void set_dpi_awareness(void) {
    HMODULE u = GetModuleHandleW(L"user32.dll");
    typedef BOOL (WINAPI *ctx_fn)(HANDLE);
    ctx_fn f = u ? (ctx_fn)(void (*)(void))GetProcAddress(u, "SetProcessDpiAwarenessContext") : NULL;
    if (f && f((HANDLE)-4 /* PER_MONITOR_AWARE_V2 */)) return;
    SetProcessDPIAware();
}

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE prev, PWSTR cmd, int show) {
    (void)prev; (void)cmd;
    set_dpi_awareness();
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    INITCOMMONCONTROLSEX icc = {sizeof icc, ICC_LISTVIEW_CLASSES | ICC_TAB_CLASSES | ICC_PROGRESS_CLASS | ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&icc);
    LoadLibraryW(L"Msftedit.dll");
    InitializeCriticalSection(&qlock);
    init_styles();
    HDC dc = GetDC(NULL);
    scale = GetDeviceCaps(dc, LOGPIXELSX) / 96.0;
    ReleaseDC(NULL, dc);

    WNDCLASSEXW bc; memset(&bc, 0, sizeof bc);
    bc.cbSize = sizeof bc; bc.lpfnWndProc = BannerProc; bc.hInstance = inst;
    bc.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW); bc.lpszClassName = L"ZipCheckBanner";
    RegisterClassExW(&bc);
    WNDCLASSEXW sc = bc;
    sc.lpfnWndProc = SidebarProc; sc.lpszClassName = L"ZipCheckSidebar";
    RegisterClassExW(&sc);

    WNDCLASSEXW wc; memset(&wc, 0, sizeof wc);
    wc.cbSize = sizeof wc; wc.lpfnWndProc = MainProc; wc.hInstance = inst;
    wc.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    wc.hbrBackground = NULL;
    wc.hIcon = LoadIconW(inst, MAKEINTRESOURCEW(100));
    if (!wc.hIcon) wc.hIcon = LoadIconW(NULL, (LPCWSTR)IDI_SHIELD);
    wc.hIconSm = (HICON)LoadImageW(inst, MAKEINTRESOURCEW(100), IMAGE_ICON, GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), 0);
    if (!wc.hIconSm) wc.hIconSm = wc.hIcon;
    wc.lpszClassName = L"ZipCheckMain";
    RegisterClassExW(&wc);

    HWND h = CreateWindowExW(WS_EX_ACCEPTFILES, L"ZipCheckMain", L"zipcheck",
                             WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, CW_USEDEFAULT, CW_USEDEFAULT,
                             px(1240), px(800), NULL, NULL, inst, NULL);
    ShowWindow(h, show);
    UpdateWindow(h);

    int argc = 0;
    wchar_t **argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv && argc > 1) scan_path(argv[1]);
    if (argv) LocalFree(argv);

    ACCEL acc[] = {{FCONTROL | FVIRTKEY, 'O', IDM_OPEN}, {FCONTROL | FSHIFT | FVIRTKEY, 'O', IDM_OPENDIR}, {FVIRTKEY, VK_F5, IDM_AGAIN},
                   {FCONTROL | FVIRTKEY, 'S', IDM_SAVE}, {FCONTROL | FVIRTKEY, '1', IDM_PAGE1}, {FCONTROL | FVIRTKEY, '2', IDM_PAGE2},
                   {FCONTROL | FVIRTKEY, '3', IDM_PAGE3}, {FCONTROL | FVIRTKEY, '4', IDM_PAGE4}, {FCONTROL | FVIRTKEY, '5', IDM_PAGE5}};
    HACCEL hacc = CreateAcceleratorTableW(acc, sizeof acc / sizeof *acc);
    MSG m;
    while (GetMessageW(&m, NULL, 0, 0) > 0) {
        if (TranslateAcceleratorW(h, hacc, &m)) continue;
        if (IsDialogMessageW(h, &m)) continue;
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    CoUninitialize();
    return 0;
}
