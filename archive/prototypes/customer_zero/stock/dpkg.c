/* SPDX-FileCopyrightText: 2026 Jules C
 * SPDX-License-Identifier: MIT
 */
/* Source for the example "stock" provider. Input is the output of one
   dpkg-query from a throwaway database. Recognizes only the fixed identity. */
#include <string.h>
#include "review.h"

static int read_line(void *context, unsigned long id, unsigned long scope,
                     struct observation *out)
{
    const char *s = (const char *)context;
    const char *prefix = "usk-ext-example\tall\t1.0.0\t";
    if (!s || id != 7 || scope != 2) return -1;
    if (!strcmp(s, "usk-ext-example\tall\t\tunknown ok not-installed\n")) {
        out->instance = id; out->scope = scope;
        out->owner = 10; out->state = RECORD_ABSENT;
        return 0;
    }
    if (strncmp(s, prefix, strlen(prefix))) return -1;
    s += strlen(prefix);
    if (!strcmp(s, "install ok installed\n")) out->state = RECORD_PRESENT;
    else if (!strcmp(s, "install ok unpacked\n")) out->state = RECORD_PARTIAL;
    else return -1;
    out->instance = id; out->scope = scope; out->owner = 10;
    return 0;
}

struct source query_source(char *line)
{
    struct source r;
    r.revision = STUDY_V1; r.size = sizeof r;
    r.owner = 10; r.context = line; r.observe = read_line;
    return r;
}
