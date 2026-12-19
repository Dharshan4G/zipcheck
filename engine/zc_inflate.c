/* zc_inflate.c - streaming inflate.
 *
 * The Huffman decoding follows Mark Adler's "puff" (the zlib reference
 * decoder). The difference is the output side: instead of one big buffer we
 * keep a 64 KiB ring and flush every 32 KiB, so memory stays flat no matter
 * what sizes the stream claims. */
#include "zc_inflate.h"
#include <setjmp.h>
#include <stdlib.h>
#include <string.h>

#define MAXBITS 15
#define MAXLCODES 286
#define MAXDCODES 30
#define MAXCODES (MAXLCODES + MAXDCODES)
#define FIXLCODES 288
#define WSIZE 65536u            /* ring buffer; back-references reach 32 KiB */
#define FLUSH_AT 32768u

typedef struct {
    zc_in_fn in; void *in_user;
    zc_out_fn out; void *out_user;
    uint32_t bitbuf; int bitcnt;
    uint8_t *win; uint64_t pos, flushed;
    jmp_buf env;
} state;

typedef struct { short *count; short *symbol; } huffman;

static void flush(state *s) {
    while (s->flushed < s->pos) {
        uint64_t start = s->flushed;
        size_t off = (size_t)(start % WSIZE);
        size_t n = (size_t)(s->pos - start);
        if (off + n > WSIZE) n = WSIZE - off;
        s->flushed += n;
        if (s->out(s->out_user, s->win + off, n)) longjmp(s->env, ZC_INFLATE_STOPPED);
    }
}

static inline void put(state *s, uint8_t b) {
    s->win[s->pos % WSIZE] = b;
    s->pos++;
    if ((s->pos & (FLUSH_AT - 1)) == 0) flush(s);
}

static int bits(state *s, int need) {
    uint32_t val = s->bitbuf;
    while (s->bitcnt < need) {
        int c = s->in(s->in_user);
        if (c < 0) longjmp(s->env, ZC_INFLATE_TRUNCATED);
        val |= (uint32_t)c << s->bitcnt;
        s->bitcnt += 8;
    }
    s->bitbuf = val >> need;
    s->bitcnt -= need;
    return (int)(val & ((1u << need) - 1));
}

static int stored(state *s) {
    s->bitbuf = 0; s->bitcnt = 0;          /* discard leftover bits */
    int b0 = s->in(s->in_user), b1 = s->in(s->in_user);
    int b2 = s->in(s->in_user), b3 = s->in(s->in_user);
    if (b0 < 0 || b1 < 0 || b2 < 0 || b3 < 0) longjmp(s->env, ZC_INFLATE_TRUNCATED);
    unsigned len = (unsigned)b0 | ((unsigned)b1 << 8);
    unsigned nlen = (unsigned)b2 | ((unsigned)b3 << 8);
    if (len != (~nlen & 0xffff)) return ZC_INFLATE_BAD_DATA;
    while (len--) {
        int c = s->in(s->in_user);
        if (c < 0) longjmp(s->env, ZC_INFLATE_TRUNCATED);
        put(s, (uint8_t)c);
    }
    return 0;
}

static int decode(state *s, const huffman *h) {
    int code = 0, first = 0, index = 0;
    uint32_t bitbuf = s->bitbuf;
    int left = s->bitcnt;
    const short *next = h->count + 1;
    for (;;) {
        while (left--) {
            code |= bitbuf & 1;
            bitbuf >>= 1;
            int count = *next++;
            if (code - count < first) {
                s->bitbuf = bitbuf;
                s->bitcnt = (s->bitcnt - (int)(next - h->count) + 1) & 7;
                return h->symbol[index + (code - first)];
            }
            index += count; first += count; first <<= 1; code <<= 1;
        }
        left = (MAXBITS + 1) - (int)(next - h->count);
        if (left == 0) break;
        int c = s->in(s->in_user);
        if (c < 0) longjmp(s->env, ZC_INFLATE_TRUNCATED);
        bitbuf = (uint32_t)c;
        if (left > 8) left = 8;
    }
    return -10;                              /* ran out of codes */
}

static int construct(huffman *h, const short *length, int n) {
    short offs[MAXBITS + 1];
    for (int len = 0; len <= MAXBITS; len++) h->count[len] = 0;
    for (int sym = 0; sym < n; sym++) h->count[length[sym]]++;
    if (h->count[0] == n) return 0;          /* no codes: complete, but decoding will fail */
    int left = 1;
    for (int len = 1; len <= MAXBITS; len++) {
        left <<= 1;
        left -= h->count[len];
        if (left < 0) return left;           /* over-subscribed */
    }
    offs[1] = 0;
    for (int len = 1; len < MAXBITS; len++) offs[len + 1] = (short)(offs[len] + h->count[len]);
    for (int sym = 0; sym < n; sym++)
        if (length[sym] != 0) h->symbol[offs[length[sym]]++] = (short)sym;
    return left;
}

static const short LBASE[29] = {3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258};
static const short LEXT[29] = {0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0};
static const short DBASE[30] = {1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577};
static const short DEXT[30] = {0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13};

static int codes(state *s, const huffman *lencode, const huffman *distcode) {
    int symbol;
    do {
        symbol = decode(s, lencode);
        if (symbol < 0) return ZC_INFLATE_BAD_DATA;
        if (symbol < 256) {
            put(s, (uint8_t)symbol);
        } else if (symbol > 256) {
            symbol -= 257;
            if (symbol >= 29) return ZC_INFLATE_BAD_DATA;
            unsigned len = (unsigned)(LBASE[symbol] + bits(s, LEXT[symbol]));
            symbol = decode(s, distcode);
            if (symbol < 0 || symbol >= 30) return ZC_INFLATE_BAD_DATA;
            unsigned dist = (unsigned)(DBASE[symbol] + bits(s, DEXT[symbol]));
            if (dist > s->pos) return ZC_INFLATE_BAD_DATA;   /* reaches before the start */
            while (len--) put(s, s->win[(s->pos - dist) % WSIZE]);
        }
    } while (symbol != 256);
    return 0;
}

static int fixed(state *s) {
    static short lencnt[MAXBITS + 1], lensym[FIXLCODES];
    static short distcnt[MAXBITS + 1], distsym[MAXDCODES];
    static huffman lencode = {lencnt, lensym}, distcode = {distcnt, distsym};
    static volatile int built = 0;
    if (!built) {                       /* idempotent, so a race only repeats work */
        short lengths[FIXLCODES];
        int sym = 0;
        for (; sym < 144; sym++) lengths[sym] = 8;
        for (; sym < 256; sym++) lengths[sym] = 9;
        for (; sym < 280; sym++) lengths[sym] = 7;
        for (; sym < FIXLCODES; sym++) lengths[sym] = 8;
        construct(&lencode, lengths, FIXLCODES);
        for (sym = 0; sym < MAXDCODES; sym++) lengths[sym] = 5;
        construct(&distcode, lengths, MAXDCODES);
        built = 1;
    }
    return codes(s, &lencode, &distcode);
}

static int dynamic(state *s) {
    static const short order[19] = {16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};
    short lengths[MAXCODES];
    short lencnt[MAXBITS + 1], lensym[MAXLCODES];
    short distcnt[MAXBITS + 1], distsym[MAXDCODES];
    huffman lencode = {lencnt, lensym}, distcode = {distcnt, distsym};
    int nlen = bits(s, 5) + 257, ndist = bits(s, 5) + 1, ncode = bits(s, 4) + 4;
    if (nlen > MAXLCODES || ndist > MAXDCODES) return ZC_INFLATE_BAD_DATA;
    int index;
    for (index = 0; index < ncode; index++) lengths[order[index]] = (short)bits(s, 3);
    for (; index < 19; index++) lengths[order[index]] = 0;
    if (construct(&lencode, lengths, 19) != 0) return ZC_INFLATE_BAD_DATA;
    index = 0;
    while (index < nlen + ndist) {
        int symbol = decode(s, &lencode), len;
        if (symbol < 0) return ZC_INFLATE_BAD_DATA;
        if (symbol < 16) { lengths[index++] = (short)symbol; continue; }
        len = 0;
        if (symbol == 16) {
            if (index == 0) return ZC_INFLATE_BAD_DATA;
            len = lengths[index - 1];
            symbol = 3 + bits(s, 2);
        } else if (symbol == 17) symbol = 3 + bits(s, 3);
        else symbol = 11 + bits(s, 7);
        if (index + symbol > nlen + ndist) return ZC_INFLATE_BAD_DATA;
        while (symbol--) lengths[index++] = (short)len;
    }
    if (lengths[256] == 0) return ZC_INFLATE_BAD_DATA;
    int err = construct(&lencode, lengths, nlen);
    if (err && (err < 0 || nlen != lencode.count[0] + lencode.count[1])) return ZC_INFLATE_BAD_DATA;
    err = construct(&distcode, lengths + nlen, ndist);
    if (err && (err < 0 || ndist != distcode.count[0] + distcode.count[1])) return ZC_INFLATE_BAD_DATA;
    return codes(s, &lencode, &distcode);
}

int zc_inflate(zc_in_fn in, void *in_user, zc_out_fn out, void *out_user, uint64_t *produced) {
    state *s = (state *)calloc(1, sizeof(state));
    if (!s) return ZC_INFLATE_NOMEM;
    s->win = (uint8_t *)malloc(WSIZE);
    if (!s->win) { free(s); return ZC_INFLATE_NOMEM; }
    s->in = in; s->in_user = in_user; s->out = out; s->out_user = out_user;
    volatile int err;
    int jr = setjmp(s->env);
    if (jr == 0) {
        int last;
        err = 0;
        do {
            last = bits(s, 1);
            int type = bits(s, 2);
            err = type == 0 ? stored(s) : type == 1 ? fixed(s) : type == 2 ? dynamic(s) : ZC_INFLATE_BAD_DATA;
            if (err) break;
        } while (!last);
        if (!err) flush(s);
    } else {
        err = jr;
    }
    if (produced) *produced = s->flushed;
    free(s->win);
    free(s);
    return err;
}

const char *zc_inflate_strerror(int code) {
    switch (code) {
    case ZC_INFLATE_OK: return "ok";
    case ZC_INFLATE_STOPPED: return "stopped";
    case ZC_INFLATE_TRUNCATED: return "compressed data ends too early";
    case ZC_INFLATE_BAD_DATA: return "invalid compressed data";
    case ZC_INFLATE_NOMEM: return "out of memory";
    }
    return "unknown error";
}
