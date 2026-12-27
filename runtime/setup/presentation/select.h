/* SPDX-FileCopyrightText: 2026 Jules C
 * SPDX-License-Identifier: MIT
 *
 * Private 2.0 design probe. The host resolves toolkit dependencies and
 * target compatibility before supplying an ordered list of candidates.
 * No operation, consent, policy, or mutable installation state crosses here.
 */
#ifndef USK_PRESENTATION_SELECT_H
#define USK_PRESENTATION_SELECT_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

enum usk_surface {
    USK_AUTO, USK_NATIVE, USK_SCREEN, USK_LINEAR, USK_MACHINE
};

struct usk_display {
    enum usk_surface surface;
    unsigned int style;  /* Host-local nonzero identity, not a version number. */
    unsigned long facts; /* Subset of this session's required display vocabulary. */
};

struct usk_display_request {
    enum usk_surface surface;
    unsigned int style;  /* Zero accepts any compatible style. */
    unsigned long required;
    int interactive;     /* Host established an interactive session. */
    int terminal;        /* Both terminal input and output usable. */
};

/* Return a borrowed element or NULL. Explicit choices never silently degrade.
 * Machine results never negotiate an interactive display and vice versa. */
const struct usk_display *usk_display_select(
    const struct usk_display_request *request,
    const struct usk_display *choices, size_t count);

#ifdef __cplusplus
}
#endif
#endif
