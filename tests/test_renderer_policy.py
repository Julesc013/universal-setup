# SPDX-FileCopyrightText: 2026 Jules C
# SPDX-License-Identifier: MIT

from pathlib import Path
import unittest

from tools.language_runtime_policy_check import violations


class RendererPolicyTests(unittest.TestCase):
    def test_renderer_is_scoped_by_language_and_toolkit(self):
        for adapter, suffix, marker in (
            ("winforms", "cs", "System.Windows.Forms"), ("winui", "cs", "Microsoft.UI.Xaml"),
            ("appkit", "m", "AppKit"), ("swiftui", "swift", "SwiftUI"),
            ("gtk", "c", "#include <gtk/gtk.h>"), ("qt", "cpp", "#include <QtWidgets>"),
        ):
            with self.subTest(adapter=adapter):
                self.assertFalse(violations(Path(f"apps/gui/{adapter}/view.{suffix}"), marker))
                for root in ("apps/cli", "apps/daemon", "runtime/setup/model", "include",
                             "apps/gui/unknown", "apps/gui/win32"):
                    self.assertTrue(violations(Path(f"{root}/view.{suffix}"), marker))
        self.assertTrue(violations(Path("runtime/setup/session/view.hxx"), "QApplication"))
        self.assertTrue(violations(Path("apps/gui/gtk/view.cs"), ""))
