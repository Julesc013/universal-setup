# SPDX-FileCopyrightText: 2026 Jules C
# SPDX-License-Identifier: MIT

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Source guard only. Imports, binary closure and minimum OS are separate gates.
SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".cs", ".h", ".hpp", ".hxx", ".m", ".mm", ".swift"}
GUI_ADAPTERS = {"win32", "winforms", "winui", "gtk", "qt", "appkit", "swiftui"}
LANGUAGE_SCOPES = {
    ".cs": {"winforms", "winui"},
    ".m": {"appkit"}, ".mm": {"appkit"}, ".swift": {"appkit", "swiftui"},
}
TOOLKIT_SCOPES = {
    "System.Windows.Forms": {"winforms"}, "Microsoft.UI.Xaml": {"winui"},
    "SwiftUI": {"swiftui"}, "AppKit": {"appkit", "swiftui"},
    "gtk/": {"gtk"}, "QApplication": {"qt"}, "QtWidgets": {"qt"},
}


def violations(rel: Path, text: str) -> list[str]:
    adapter = None
    if len(rel.parts) >= 4 and rel.parts[:2] == ("apps", "gui"):
        adapter = rel.parts[2]
        if adapter not in GUI_ADAPTERS:
            return [f"undeclared renderer: {rel}"]
    allowed = LANGUAGE_SCOPES.get(rel.suffix.lower())
    if allowed and adapter not in allowed:
        return [f"GUI language must stay inside its declared renderer: {rel}"]
    return [f"GUI toolkit marker {name} must not leak into {rel}"
            for name, scopes in TOOLKIT_SCOPES.items() if name in text and adapter not in scopes]


def main() -> int:
    problems: list[str] = []
    for path in ROOT.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in SOURCE_SUFFIXES:
            continue
        if ".git" in path.parts:
            continue
        rel = path.relative_to(ROOT)
        problems.extend(violations(rel, path.read_text(encoding="utf-8", errors="ignore")))
    if problems:
        for problem in problems:
            print(f"language-runtime-policy-check: {problem}", file=sys.stderr)
        return 1
    print("language-runtime-policy-check: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
