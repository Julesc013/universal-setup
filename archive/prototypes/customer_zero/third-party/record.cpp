/* SPDX-FileCopyrightText: 2026 Jules C
 * SPDX-License-Identifier: MIT
 */
/* An external C++ implementation that includes only the staged study header.
   Synthetic fixed-width EBCDIC cp037 record: TRIP0007/M/1 and 68 blanks.
   This is not an IBM format or OS port. One record only. */
#include "review.h"

extern "C" {
static int decode(void *context, unsigned long id, unsigned long scope,
                  struct observation *out)
{
    const unsigned char *r = static_cast<const unsigned char *>(context);
    static const unsigned char key[] =
        {0xe3,0xd9,0xc9,0xd7,0xf0,0xf0,0xf0,0xf7,0x61,0xd4,0x61};
    if (!r || id != 7 || scope != 2)
        return -1;
    for (size_t i = 0; i < sizeof key; ++i)
        if (r[i] != key[i]) return -1;
    for (size_t i = 12; i < 80; ++i)
        if (r[i] != 0x40) return -1;
    switch (r[11]) {
    case 0xf0: out->state = RECORD_ABSENT; break;
    case 0xf1: out->state = RECORD_PRESENT; break;
    case 0xf2: out->state = RECORD_PARTIAL; break;
    default: return -1;
    }
    out->instance = id; out->scope = scope; out->owner = 20;
    return 0;
}
struct source tape_source(unsigned char *data, size_t n)
{
    return { STUDY_V1, sizeof(source), 20, n == 80 ? data : nullptr, decode };
}
}
