/* SPDX-FileCopyrightText: 2026 Jules C
 * SPDX-License-Identifier: MIT
 */
#include <usk_study/select.h>

/* Author chooses the native variant. Critical disclosure must be present;
 * a missing preferred variant may be explained, never silently required. */
int main()
{
    static const unsigned long facts[] = {10, 42};
    const usk_display shells[] = {
        {USK_NATIVE, 8, 3, {facts, 1}},
        {USK_NATIVE, 8, 4, {facts, 2}}
    };
    usk_display_request request = {USK_AUTO, USK_DESKTOP, 8, 0, 3, {facts, 2}};
    const usk_display *chosen = NULL;
    if (usk_display_select(&request, shells, 2, &chosen) != USK_ALTERNATE
        || chosen != &shells[1])
        return 1;
    request.prefer = 0;
    request.variant = 3;
    if (usk_display_select(&request, shells, 2, &chosen) != USK_INCOMPLETE
        || chosen != NULL)
        return 2;
    return 0;
}
