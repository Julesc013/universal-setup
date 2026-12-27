/* SPDX-FileCopyrightText: 2026 Jules C
 * SPDX-License-Identifier: MIT
 */
#include "select.h"

#define CHECK(expr) do { if (!(expr)) return __LINE__; } while (0)
#define OWNER 1UL
#define WARNING 2UL

int main(void)
{
    static const struct usk_display offers[] = {
        {USK_MACHINE, 1, OWNER | WARNING},
        {USK_NATIVE, 2, OWNER},
        {USK_NATIVE, 3, OWNER | WARNING},
        {USK_SCREEN, 4, OWNER | WARNING},
        {USK_LINEAR, 5, OWNER | WARNING}
    };
    const size_t count = sizeof(offers) / sizeof(offers[0]);
    struct usk_display_request r = {USK_AUTO, 0, OWNER | WARNING, 1, 1};
    CHECK(usk_display_select(&r, offers, count) == &offers[2]);
    r.style = 2;
    CHECK(!usk_display_select(&r, offers, count));
    r.style = 5;
    CHECK(usk_display_select(&r, offers, count) == &offers[4]);
    r.surface = USK_NATIVE;
    CHECK(!usk_display_select(&r, offers, count));
    r.style = 0;
    r.surface = USK_AUTO;
    CHECK(usk_display_select(&r, offers + 3, 2) == &offers[3]);
    r.terminal = 0;
    CHECK(!usk_display_select(&r, offers + 3, 2));
    r.interactive = 0;
    CHECK(!usk_display_select(&r, offers, count));
    r.surface = USK_MACHINE;
    CHECK(!usk_display_select(&r, offers + 1, count - 1));
    CHECK(usk_display_select(&r, offers, count) == offers);
    r.required |= 4UL;
    CHECK(!usk_display_select(&r, offers, count));
    CHECK(!usk_display_select(NULL, offers, count));
    CHECK(!usk_display_select(&r, NULL, count));
    CHECK(!usk_display_select(&r, offers, 0));
    return 0;
}
