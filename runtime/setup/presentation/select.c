/* SPDX-FileCopyrightText: 2026 Jules C
 * SPDX-License-Identifier: MIT
 */

#include "select.h"

const struct usk_display *usk_display_select(
    const struct usk_display_request *request,
    const struct usk_display *choices, size_t count)
{
    size_t i;
    if (!request || !choices || count > (size_t)-1 / sizeof(*choices))
        return NULL;
    for (i = 0; i < count; ++i) {
        const struct usk_display *item = &choices[i];
        if (request->surface != USK_AUTO && request->surface != item->surface)
            continue;
        if (!item->style || (request->style && item->style != request->style))
            continue;
        if ((item->facts & request->required) != request->required)
            continue;
        switch (item->surface) {
        case USK_MACHINE:
            if (request->surface == USK_MACHINE)
                return item;
            break;
        case USK_SCREEN:
        case USK_LINEAR:
            if (request->terminal != 1)
                break;
            /* fall through */
        case USK_NATIVE:
            if (request->interactive == 1)
                return item;
            break;
        default:
            break;
        }
    }
    return NULL;
}
