# SPDX-FileCopyrightText: 2026 Jules C
# SPDX-License-Identifier: MIT

"""Optional developer-only Qt 5 layout study. Reads only the fixed repository form."""
from itertools import product
import os
from pathlib import Path
import sys

if "--show" not in sys.argv:
    os.environ["QT_QPA_PLATFORM"] = "offscreen"

from PyQt5 import QtCore, QtWidgets, uic

HERE = Path(__file__).resolve().parent
REVIEW = (HERE.parents[3] / "spec/plan/review-study.txt").read_text(encoding="utf-8")


def preview():
    form = uic.loadUi(str(HERE / "review.ui"))
    form.details.setPlainText(REVIEW)
    return form


def frame_issues(form, width, height):
    issues = []
    if form.width() > width or form.height() > height:
        issues.append("minimum")
    for label in (form.heading, form.notice):
        if label.isVisible() and label.heightForWidth(label.width()) > label.height():
            issues.append(label.objectName())
    return issues


def compact_if_needed(form, width, height):
    """If the frame cannot fit the text, keep the *whole* review scrollable."""
    labels = form.heading, form.notice
    if not frame_issues(form, width, height):
        return False
    form.details.setPlainText(form.heading.text() + "\n\n" + form.notice.text() + "\n\n" + REVIEW)
    for label in labels:
        label.hide()
    form.layout().activate()
    form.resize(width, height)
    return True


def measure(app, width, height, points, expanded, rtl):
    form = preview()
    font = form.font()
    font.setPointSize(points)
    form.setFont(font)
    if rtl:
        form.setLayoutDirection(QtCore.Qt.RightToLeft)
    if expanded:
        for label in (form.heading, form.notice):
            label.setText(" · ".join([label.text()] * 3))
    form.resize(width, height)
    form.show()
    app.processEvents()
    original = frame_issues(form, width, height)
    compact = compact_if_needed(form, width, height)
    app.processEvents()
    problems = frame_issues(form, width, height)
    expected = (form.heading.text() + "\n\n" + form.notice.text() + "\n\n" if compact else "") + REVIEW
    if not form.details.isReadOnly() or form.details.toPlainText() != expected:
        problems.append("content")
    if form.details.viewport().height() < form.details.fontMetrics().lineSpacing():
        problems.append("no line")
    if not form.details.tabChangesFocus():
        problems.append("tab")
    if not form.isVisible():
        problems.append("visibility")
    form.buttons.button(QtWidgets.QDialogButtonBox.Close).click()
    if form.isVisible():
        problems.append("close")
    form.deleteLater()
    return original, compact, problems


def main():
    app = QtWidgets.QApplication(sys.argv)
    if "--show" in sys.argv:
        form = preview()
        return form.exec_()
    print("Qt", QtCore.qVersion(), app.style().objectName(), app.font().family())
    failed = total = compact_count = 0
    for (width, height), points, expanded, rtl in product(
            [(320, 240), (520, 350), (760, 540)], (10, 16, 22), (False, True), (False, True)):
        total += 1
        original, compact, issues = measure(app, width, height, points, expanded, rtl)
        compact_count += compact
        if original or issues:
            failed += bool(issues)
            print(width, height, points, "expanded" if expanded else "plain",
                  "rtl" if rtl else "ltr", "before:", original, "after:", issues)
    print(f"{failed}/{total} cases with issues; {compact_count} compact")
    return int(failed != 0)


if __name__ == "__main__":
    raise SystemExit(main())
