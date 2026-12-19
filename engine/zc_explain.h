/* zc_explain.h - plain-language explanations for findings.
 *
 * For every check: what kind of malware usually does this, and what it
 * would do to your computer. These are lookups, nothing more. */
#ifndef ZC_EXPLAIN_H
#define ZC_EXPLAIN_H
#include <stddef.h>

/* The malware family this check points to ("Downloader", "Infostealer"...),
 * or NULL when the check doesn't point to any (notes, good signs). */
const char *zc_explain_type(const char *check);

/* One or two sentences on what it would do to the computer, or NULL. */
const char *zc_explain_harm(const char *check);

/* Turn Defender's threat names ("Trojan:Win32/Wacatac.B!ml, ...") into a
 * family in plain words: "Trojan (Defender: Trojan:Win32/Wacatac.B!ml)". */
void zc_explain_av(const char *names, char *out, size_t size);

#endif
