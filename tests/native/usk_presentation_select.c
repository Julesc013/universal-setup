/* SPDX-FileCopyrightText: 2026 Jules C
 * SPDX-License-Identifier: MIT
 */
#include <usk_study/select.h>

#define CHECK(expr) do { if (!(expr)) return __LINE__; } while (0)
#define LENGTH(a) (sizeof(a) / sizeof((a)[0]))
#define SELECT() usk_display_select(&r, offers, LENGTH(offers), &out)

enum shell { MACHINE = 1, GTK, QT, TRANSCRIPT, FULL_SCREEN };
enum variant { STANDARD = 1, COMPACT, CUSTOM };

int main(void)
{
    static const unsigned long review[] = {1, 3, 4};
    static const unsigned long complete[] = {1, 2, 3, 4, 5};
    static const unsigned long incomplete[] = {1, 4, 5};
    static const struct usk_display offers[] = {
        {USK_MACHINE, MACHINE, STANDARD, {complete, LENGTH(complete)}},
        {USK_NATIVE, QT, STANDARD, {complete, LENGTH(complete)}},
        {USK_NATIVE, GTK, COMPACT, {incomplete, LENGTH(incomplete)}},
        {USK_NATIVE, GTK, STANDARD, {review, LENGTH(review)}},
        {USK_NATIVE, GTK, CUSTOM, {complete, LENGTH(complete)}},
        {USK_SCREEN, FULL_SCREEN, STANDARD, {complete, LENGTH(complete)}},
        {USK_LINEAR, TRANSCRIPT, STANDARD, {complete, LENGTH(complete)}}
    };
    struct usk_display_request r = {
        USK_AUTO, USK_DESKTOP, 0, 0, 0, {review, LENGTH(review)}
    };
    const struct usk_display *out = NULL;
    unsigned long wide[97];
    struct usk_display choice;
    size_t i;

    CHECK(SELECT() == USK_MATCH && out == &offers[1]);
    r.shell = GTK;
    r.prefer = COMPACT;
    CHECK(SELECT() == USK_ALTERNATE && out == &offers[3]);
    r.prefer = CUSTOM;
    CHECK(SELECT() == USK_MATCH && out == &offers[4]);
    r.prefer = 0;
    r.variant = COMPACT;
    CHECK(SELECT() == USK_INCOMPLETE && !out);
    r.variant = 0;
    CHECK(usk_display_select(&r, offers, 2, &out) == USK_UNAVAILABLE && !out);

    r.shell = 0;
    r.launch = USK_TTY;
    CHECK(SELECT() == USK_MATCH && out == &offers[5]);
    r.surface = USK_LINEAR;
    CHECK(SELECT() == USK_MATCH && out == &offers[6]);
    r.surface = USK_NATIVE;
    CHECK(SELECT() == USK_MATCH && out == &offers[1]);
    r.launch = USK_REDIRECTED;
    CHECK(SELECT() == USK_NO_SESSION && !out);
    r.surface = USK_AUTO;
    CHECK(SELECT() == USK_NO_SESSION && !out);
    r.launch = USK_NO_PROMPT;
    CHECK(SELECT() == USK_NO_SESSION && !out);
    r.surface = USK_MACHINE;
    CHECK(SELECT() == USK_MATCH && out == offers);
    CHECK(usk_display_select(&r, offers + 1, LENGTH(offers) - 1, &out)
          == USK_UNAVAILABLE && !out);

    choice = offers[0];
    for (i = 0; i < LENGTH(wide); ++i)
        wide[i] = (unsigned long)i + 1UL;
    r.required.ids = choice.facts.ids = wide;
    r.required.count = choice.facts.count = LENGTH(wide);
    CHECK(usk_display_select(&r, &choice, 1, &out) == USK_MATCH && out == &choice);
    --choice.facts.count;
    CHECK(usk_display_select(&r, &choice, 1, &out) == USK_INCOMPLETE && !out);
    wide[3] = wide[2];
    CHECK(SELECT() == USK_INVALID && !out);
    r.required = offers[0].facts;
    CHECK(usk_display_select(&r, &choice, 1, &out) == USK_INVALID && !out);
    CHECK(usk_display_select(&r, NULL, 0, &out) == USK_UNAVAILABLE && !out);
    CHECK(usk_display_select(&r, NULL, 1, &out) == USK_INVALID && !out);
    CHECK(usk_display_select(NULL, offers, 1, &out) == USK_INVALID && !out);
    CHECK(usk_display_select(&r, offers, 1, NULL) == USK_INVALID);
    r.variant = STANDARD;
    CHECK(SELECT() == USK_INVALID && !out);
    return 0;
}
