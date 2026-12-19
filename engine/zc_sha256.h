/* zc_sha256.h - SHA-256 for fingerprints, SHA-1 for old signatures, CRC-32 for checking zip entries. */
#ifndef ZC_SHA256_H
#define ZC_SHA256_H
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t h[8];
    uint64_t len;
    uint8_t buf[64];
    size_t used;
} zc_sha256;

void zc_sha256_init(zc_sha256 *c);
void zc_sha256_update(zc_sha256 *c, const void *data, size_t n);
void zc_sha256_final(zc_sha256 *c, uint8_t out[32]);
void zc_sha256_hex(zc_sha256 *c, char out[65]);   /* finalizes */

/* SHA-1, only for checking older code signatures (Authenticode). */
typedef struct {
    uint32_t h[5];
    uint64_t len;
    uint8_t buf[64];
    size_t used;
} zc_sha1;
void zc_sha1_init(zc_sha1 *c);
void zc_sha1_update(zc_sha1 *c, const void *data, size_t n);
void zc_sha1_final(zc_sha1 *c, uint8_t out[20]);

uint32_t zc_crc32(uint32_t crc, const void *data, size_t n);
#endif
