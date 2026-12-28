/* SPDX-FileCopyrightText: 2026 Jules C
 * SPDX-License-Identifier: MIT
 */

#ifndef USK_PRESENTATION_SELECT_H
#define USK_PRESENTATION_SELECT_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Private probe. All IDs are nonzero, host-local and comparable only within
 * this invocation. IDs and pointers never go on the wire. The host supplies
 * trusted, loadable candidates in approved order, not a directory listing.
 * Each offer is for the current snapshot; selection conveys no authority. */
enum usk_surface {
    USK_AUTO, USK_NATIVE, USK_SCREEN, USK_LINEAR, USK_MACHINE
};

enum usk_launch {
    USK_NO_PROMPT, USK_DESKTOP, USK_TTY, USK_REDIRECTED
};

/* Strictly increasing IDs. The caller owns the arrays for the entire call. */
struct usk_fact_set {
    const unsigned long *ids;
    size_t count;
};

struct usk_display {
    enum usk_surface surface;
    unsigned int shell;
    unsigned int variant;
    struct usk_fact_set facts;
};

struct usk_display_request {
    enum usk_surface surface;
    enum usk_launch launch;
    unsigned int shell;    /* Zero: any. Nonzero: required. */
    unsigned int variant;  /* Required only on a named shell. */
    unsigned int prefer;   /* Soft variant on that shell, never a fallback rule. */
    struct usk_fact_set required;
};

enum usk_selection {
    USK_MATCH, USK_ALTERNATE, USK_INVALID, USK_NO_SESSION,
    USK_UNAVAILABLE, USK_INCOMPLETE
};

/* The output is borrowed on success and cleared on failure. An alternate
 * requires the host to explain that the preference was unavailable. */
enum usk_selection usk_display_select(
    const struct usk_display_request *request,
    const struct usk_display *choices, size_t count,
    const struct usk_display **out);

#ifdef __cplusplus
}
#endif
#endif
