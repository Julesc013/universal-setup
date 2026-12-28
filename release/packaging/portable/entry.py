# SPDX-FileCopyrightText: 2026 Jules C
# SPDX-License-Identifier: MIT

"""Study launcher. All product decisions are made by the existing commands."""
import sys

if sys.argv[1:2] == ["selection"]:
    from usk_bundle_selection import main
    sys.exit(main(sys.argv[2:]))

from usk_bundle_author import main
sys.exit(main(sys.argv[1:]))
