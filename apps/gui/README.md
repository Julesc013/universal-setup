# Native setup clients

No stock GUI ships yet. [The 2.0 design](../../spec/plan/foundation.md)
selects a Win32 reference client first. Each adapter owns controls, native
resources, accessibility, input and focus. It consumes the same plan,
decisions, operation IDs and results as the terminal and SDK.

Put product-neutral code only in its declared adapter directory. The source
guard recognizes win32, winforms, winui, appkit, swiftui, gtk and qt. This is
a source boundary, not platform admission. Require separate build targets,
import and dependency inspection, period-specific UX checks and no toolkit
dependency in planner, SDK, privileged worker or other shells. Third-party
front ends use the public boundary, never private runtime state.

## Editable studies (not installers)

- [Win32 RC dialog](win32/study/review.rc) with an MSVC-only hidden resource test.
- [Qt Widgets Designer form](qt/study/review.ui) and optional offscreen Qt 5 experiment.

Read the [native kit decision](../../spec/plan/shell-kits.md) and
[reproduction notes](../../docs/architecture/shell_kit_study.md). Both consume a
fixed review. Neither has an executor, qualifies a platform or enters the SDK.
