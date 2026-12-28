/* SPDX-FileCopyrightText: 2026 Jules C
 * SPDX-License-Identifier: MIT
 */

#include <usk_study/select.h>

static int valid(const struct usk_fact_set *set)
{
    size_t i;
    if (set->count && (!set->ids ||
                       set->count > (size_t)-1 / sizeof(*set->ids)))
        return 0;
    for (i = 0; i < set->count; ++i)
        if (!set->ids[i] || (i && set->ids[i] <= set->ids[i - 1]))
            return 0;
    return 1;
}

/* Both lists have been validated. No allocation or word-sized bit mask. */
static int covers(const struct usk_fact_set *offer,
                  const struct usk_fact_set *need)
{
    size_t i, j = 0;
    for (i = 0; i < offer->count && j < need->count; ++i) {
        if (offer->ids[i] > need->ids[j])
            return 0;
        if (offer->ids[i] == need->ids[j])
            ++j;
    }
    return j == need->count;
}

static int eligible(const struct usk_display_request *r, enum usk_surface s)
{
    if (s == USK_MACHINE)
        return r->surface == USK_MACHINE;
    if (r->surface != USK_AUTO && r->surface != s)
        return 0;
    if (s == USK_NATIVE)
        return r->launch == USK_DESKTOP || r->surface == USK_NATIVE;
    return r->launch == USK_TTY;
}

enum usk_selection usk_display_select(
    const struct usk_display_request *r,
    const struct usk_display *choices, size_t count,
    const struct usk_display **out)
{
    const struct usk_display *best = NULL;
    enum usk_selection result = USK_UNAVAILABLE;
    size_t i;
    if (!out)
        return USK_INVALID;
    *out = NULL;
    if (!r || (!choices && count) || count > (size_t)-1 / sizeof(*choices)
        || (unsigned int)r->surface > USK_MACHINE
        || (unsigned int)r->launch > USK_REDIRECTED
        || (!r->shell && (r->variant || r->prefer))
        || (r->variant && r->prefer) || !valid(&r->required))
        return USK_INVALID;
    if (r->surface != USK_MACHINE &&
        (r->launch == USK_NO_PROMPT || r->launch == USK_REDIRECTED))
        return USK_NO_SESSION;

    for (i = 0; i < count; ++i) {
        const struct usk_display *item = &choices[i];
        if (!item->shell || !item->variant || item->surface == USK_AUTO
            || (unsigned int)item->surface > USK_MACHINE || !valid(&item->facts))
            return USK_INVALID;
        if (!eligible(r, item->surface)
            || (r->shell && r->shell != item->shell)
            || (r->variant && r->variant != item->variant))
            continue;
        if (!covers(&item->facts, &r->required)) {
            if (!best)
                result = USK_INCOMPLETE;
            continue;
        }
        if (result == USK_MATCH)
            continue;
        if (r->prefer && r->prefer != item->variant) {
            if (best)
                continue;
            result = USK_ALTERNATE;
        } else {
            result = USK_MATCH;
        }
        best = item;
    }
    *out = best;
    return result;
}
