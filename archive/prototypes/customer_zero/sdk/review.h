/* SPDX-FileCopyrightText: 2026 Jules C
 * SPDX-License-Identifier: MIT
 */
/* Public *source* contract of a standalone research example, not USK ABI.
   Host assigns nonzero keys after exact instance, owner and scope mapping.
   They are ephemeral; never persist these numbers or pass pointers on a wire.
   Participants share one compiler ABI. Inputs are trusted valid objects. */
#ifndef ROUTE_STUDY_H
#define ROUTE_STUDY_H
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
#define STUDY_V1 1
#define RECORD_ABSENT 1
#define RECORD_PRESENT 2
#define RECORD_PARTIAL 3
#define VIEW_NONE 0
#define VIEW_OWNER 1
#define VIEW_UNKNOWN 2
#define VIEW_AMBIGUOUS 3
#define VIEW_INCOMPLETE 4
#define VIEW_INVALID 5
#define VIEW_LIMIT 6
#define VIEW_MOVED 7
struct observation {
    unsigned long instance, scope, owner;
    int state;
};
struct source {
    unsigned int revision;
    size_t size;
    unsigned long owner; /* assigned by the host, not selected by the record */
    void *context;
    /* 0 = answer, any other value = unavailable. No retained pointers. */
    int (*observe)(void *context, unsigned long instance,
                   unsigned long scope, struct observation *out);
};
struct review { int result; unsigned long owner; };
/* Host-supplied complete, ordered registry, one trusted source per owner.
   This is an ownership preview. It never grants permission or changes files. */
int preview(const struct source *sources, size_t count, size_t allowance,
            unsigned long instance, unsigned long scope,
            unsigned long expected_owner, struct review *out);
#ifdef __cplusplus
}
#endif
#endif
