/* zc_inflate.h - a small streaming inflate (RFC 1951).
 *
 * You hand it a byte reader and a sink. Output arrives in pieces of up to
 * 32 KiB and the sink can say "stop" at any time - that's how the scanner
 * keeps a zip bomb from ever getting big in memory. */
#ifndef ZC_INFLATE_H
#define ZC_INFLATE_H
#include <stddef.h>
#include <stdint.h>

/* Return the next input byte (0..255), or -1 when the input is exhausted. */
typedef int (*zc_in_fn)(void *user);
/* Receive decoded bytes. Return 0 to continue, non-zero to stop decoding. */
typedef int (*zc_out_fn)(void *user, const uint8_t *data, size_t len);

enum {
    ZC_INFLATE_OK = 0,          /* final block decoded */
    ZC_INFLATE_STOPPED = 1,     /* output callback asked to stop */
    ZC_INFLATE_TRUNCATED = -1,  /* input ended before the final block */
    ZC_INFLATE_BAD_DATA = -2,   /* invalid deflate stream */
    ZC_INFLATE_NOMEM = -3
};

/* Decode one raw deflate stream. *produced receives the number of bytes
 * handed to `out`. Returns one of the ZC_INFLATE_* codes. */
int zc_inflate(zc_in_fn in, void *in_user, zc_out_fn out, void *out_user,
               uint64_t *produced);

const char *zc_inflate_strerror(int code);
#endif
