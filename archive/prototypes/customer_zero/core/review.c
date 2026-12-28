/* SPDX-FileCopyrightText: 2026 Jules C
 * SPDX-License-Identifier: MIT
 */
#include "review.h"
static int result(struct review *out, int status, unsigned long owner)
{
    out->result = status;
    out->owner = owner;
    return status;
}
int preview(const struct source *src, size_t n, size_t allowance,
            unsigned long instance, unsigned long scope,
            unsigned long expected, struct review *out)
{
    size_t i;
    int uncertain = 0, partial = 0, conflict = 0;
    unsigned long owner = 0;
    struct observation fact;
    if (out == NULL) return VIEW_INVALID;
    if (src == NULL || !n || !instance || !scope ||
        n > (size_t)-1 / sizeof(*src))
        return result(out, VIEW_INVALID, 0);
    if (n > allowance) return result(out, VIEW_LIMIT, 0);
    for (i = 0; i < n; ++i) {
        if (src[i].revision != STUDY_V1 ||
            src[i].size != sizeof(struct source) || !src[i].owner ||
            src[i].observe == NULL ||
            (i && src[i-1].owner >= src[i].owner))
            return result(out, VIEW_INVALID, 0);
    }
    for (i = 0; i < n; ++i) {
        fact.instance = 0; fact.scope = 0; fact.owner = 0; fact.state = 0;
        if (src[i].observe(src[i].context, instance, scope, &fact) != 0) {
            uncertain = 1;
            continue;
        }
        if (fact.instance != instance || fact.scope != scope ||
            fact.owner != src[i].owner || fact.state < RECORD_ABSENT ||
            fact.state > RECORD_PARTIAL)
            return result(out, VIEW_INVALID, 0);
        if (fact.state == RECORD_PARTIAL) partial = 1;
        if (fact.state == RECORD_PRESENT) {
            if (owner) conflict = 1;
            owner = src[i].owner;
        }
    }
    if (conflict) return result(out, VIEW_AMBIGUOUS, 0);
    if (partial) return result(out, VIEW_INCOMPLETE, 0);
    if (uncertain) return result(out, VIEW_UNKNOWN, 0);
    if (expected && expected != owner) return result(out, VIEW_MOVED, 0);
    return result(out, owner ? VIEW_OWNER : VIEW_NONE, owner);
}
