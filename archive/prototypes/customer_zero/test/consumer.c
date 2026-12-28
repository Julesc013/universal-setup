/* SPDX-FileCopyrightText: 2026 Jules C
 * SPDX-License-Identifier: MIT
 */
/* Test driver for two outside implementations. Only public header and
   factory declarations are known here. Inputs are local test fixtures. */
#include "review.h"
#include <stdio.h>
#include <string.h>
struct source query_source(char *line);
struct source tape_source(unsigned char *data, size_t n);

static int wrong(void *ctx, unsigned long id, unsigned long scope,
                 struct observation *out)
{
    (void)ctx;
    out->instance = id;
    out->scope = scope;
    out->owner = 99;
    out->state = RECORD_PRESENT;
    return 0;
}
int main(int argc, char **argv)
{
    char status[128];
    unsigned char record[81];
    struct review r;
    struct source pair[2];
    unsigned long expected = 0, scope = 2;
    size_t n, count = 2, budget = 2;
    FILE *file;
    int result;
    if (argc != 4) return 2;
    file = fopen(argv[1], "rb");
    if (!file) return 3;
    if (!fgets(status, sizeof status, file) || fgetc(file) != EOF ||
        ferror(file)) return 4;
    if (fclose(file)) return 5;
    file = fopen(argv[2], "rb");
    if (!file) return 6;
    n = fread(record, 1, sizeof record, file);
    if (ferror(file) || fclose(file)) return 7;
    pair[0] = query_source(status);
    pair[1] = tape_source(record, n);
    if (!strcmp(argv[3], "stock")) count = 1;
    else if (!strcmp(argv[3], "extra")) {
        pair[0] = pair[1];
        count = 1;
    } else if (!strcmp(argv[3], "version")) pair[1].revision++;
    else if (!strcmp(argv[3], "size")) pair[1].size--;
    else if (!strcmp(argv[3], "missing")) pair[1].observe = NULL;
    else if (!strcmp(argv[3], "empty")) count = 0;
    else if (!strcmp(argv[3], "over")) budget = 1;
    else if (!strcmp(argv[3], "other-scope")) scope = 1;
    else if (!strcmp(argv[3], "duplicate")) pair[1] = pair[0];
    else if (!strcmp(argv[3], "switched")) expected = 10;
    else if (!strcmp(argv[3], "wrong")) pair[1].observe = wrong;
    else if (strcmp(argv[3], "both")) return 8;
    r.result = -1; r.owner = 12345;
    result = preview(pair, count, budget, 7, scope, expected, &r);
    if (result != r.result) return 9;
    printf("%d %lu\n", r.result, r.owner);
    return 0;
}
