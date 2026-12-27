/* SPDX-FileCopyrightText: 2026 Jules C
 * SPDX-License-Identifier: MIT
 */

#include "usk/usk_api.h"

/* Keep this leaf separate: a version-only static client needs no dispatcher. */
uint32_t USK_CALL usk_abi_version_v1(void)
{
    return ((uint32_t)USK_API_VERSION_MAJOR << 16) | (uint32_t)USK_API_VERSION_MINOR;
}
