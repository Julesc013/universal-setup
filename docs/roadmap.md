# Universal Setup delivery roadmap

**28 December 2026 · 2.0 planning, not an announced release.** A developer
should be able to supply an app or an existing installer, choose how it is
distributed and get a maintainable result. The application need not link the
runtime. An embedded manager must also be installable independently.

- [Native shell kits: which parts to share, author or buy](../spec/plan/shell-kits.md)
- [Customer zero: roles, public contracts, language floors and recovery](../spec/plan/customer-zero.md)
- [Run both studies and see what remains unproved](architecture/customer_zero.md)
- [Experiments, source findings and restart decisions](architecture/shell_kit_study.md)
- [Architecture, language choices and native profiles](../spec/plan/foundation.md)
- [Author, user and integration journeys](../spec/plan/delivery.md)
- [Dependency graph, outcomes, mapping and tests](../spec/plan/roadmap.v2.json)
- [Earlier engineering milestones, frozen before this reset](https://github.com/Julesc013/universal-setup/blob/30a20bc2f4f49a7b77fb2e059e1d6a1cfb6a9ca9/docs/roadmap.md)

## First changes and next proof

The initial checkpoint changed the planning target, developer store, renderer rules
and a private, non-shipping selector test. The [boundary study](architecture/portable_boundary_study.md)
documents the version-only link split, Windows envelope correction, remaining
metadata gaps and measured planning workloads. It does **not** implement the new
builder, change published SDK symbols or resolve historical recovery failures.

The next checkpoint adds two **inert** editable resource studies, a revised private selector and eight supplementary designs. It does not qualify any engine or client. [Promotion run 52125136155](https://github.com/Julesc013/universal-setup/actions/runs/52125136155) on `162f18b` failed the registered candidate and five recovery steps. Inspect fixture receipts separately before attributing causes.

The customer-zero checkpoint adds a standalone C selector study and portable
author recipe, plus CZ0–7 and V2-41–52 test designs in the original graph.
The [pinned report](architecture/portability_blueprint.md) records an earlier
in-progress snapshot. [Run 52218220246](https://github.com/Julesc013/universal-setup/actions/runs/52218220246/job/161488549403)
on `1d8a02c` **finished** with seven successful core jobs and 16 failed
publisher steps: 23, 31, 33, 69, 71, 73, 75, 77, 79, 81, 82, 85, 87, 89,
95 and 97. These are failed steps, not 16 independent diagnoses. Preserve
the service and recovery cases separately. No admission or timeout change.

1. Freeze comparison cases and measure the five interrupted-repair routes.
   Collect independent outcomes, terminal response and post-disconnect work.
   Keep the 120-second regression contract. Separate the strong service profile
   from a new ordinary-user path.
2. Replace named consumer verification with a neutral inventory and an external
   adapter contract. Keep the old decoder behind v1 only while media need it.
   Retire the product-specific command, cancellation owner and hard-coded lab
   fixture after equivalent generic tests, exact target checks and migration.
3. Split query, planning, process client, executor and build tools. Verify link
   maps and loader dependencies. Compare the same small consumer before and after.
4. Build one independent application twice with optional help. Produce a
   portable copy and a no-write review. Compare two native layouts, CLI, machine
   and linear actions. Separately import an existing MSI for metadata-only output.
5. Add exactly one writer with independent recovery. Demonstrate update,
   interruption, reconnect, rollback and uninstall with foreign and user files
   intact, then exercise delegated Windows Installer servicing. Ship only what
   a developer can reproduce from a clean directory without private tooling.

## Release candidates by capability

These are proposed gates, not delivery dates or assigned prerelease numbers.

| Work | Result and stop condition |
|---|---|
| 01–04 Reset | Decisions, ownership, build separation and retained baseline. No loss of regression cases. |
| 05–10 Preview A | Portable subset and ABI, typed models, ownership, session and two effect-free views. |
| 11–15 Preview B | Emission, native primitives, transactional writer, independent recovery and trust on disposable targets. |
| 16 Alpha A | First external per-user install, launch, verify, Doctor, repair and removal. |
| 17–18 Alpha B | Modify, upgrade, admitted downgrade, move, retained generation, rollback, collection, old data and media. |
| 19–21 Alpha C | Source/static/shared/sidecar SDK, CLI, machine, both TUIs, native Win32 and custom client parity. |
| 22–24 Alpha D | Narrow real MSI, portable, WinGet and external trials; performance and second-port evidence. |
| 25 Beta | Freeze exact builds, supported profiles, limits and evidence. Excluded paths must be inaccessible. |
| 26 RC | Rehearse independent recovery, compatibility, signing, offline servicing, withdrawal and human acceptance. |
| 27 Supported 2.0.0 | Publish only after acceptance of the exact bytes, documentation and support matrix. |

## Beyond the first release

| Work | Candidate direction | Evidence that matters |
|---|---|---|
| 28 · 2.0.x | Service the admitted set. | Re-run affected recovery, compatibility, dependency and accessibility cases. |
| 29 · 2.1 | MSIX, wider MSI/WinGet, opt-in machine service and migrations. | Native servicing, directed handover and scoped privileges. |
| 30 · 2.2 | One named Linux release first; DEB/RPM, Flatpak, GTK and Qt separately. | Native package database, session, unattended use and sandbox data. |
| 31 · 2.3 | macOS app, DMG, PKG, AppKit; then Homebrew or SwiftUI. | Signing, relocation, receipt limitations and preservation. |
| 32 · 2.4 | Online acquisition, mirrors, catalogs and source builds. | Offline recovery, verified artifact identity, rotation and freshness. |
| 33 · 2.5 | Enterprise automation, advanced SDK and isolated extensions. | Fleet reports, policy conflict, prerequisite and restart continuation. |
| 34 · 2.6 | Designer once two native clients and external authors prove the builder. | Round-trip existing files, review diffs and reproduce CI output. |
| 35 · research | Older Windows, DOS, Mac, BSD, Solaris, AIX and mainframes. | Profile-specific readers, media and native ownership; no implied full runtime. |

Numbers are proposals. Parallel targets need their own prerequisites, not
unrelated versions. There is no calendar commitment. Forecast from a complete
real endpoint journey, measured throughput of reviewed slices, remaining
dependency paths, rework and human acceptance availability. Do not turn the
historical requirement counts into percentages.

Run `python -B spec/tools/specctl.py status` for the distinction between
current planning and the 1.x evidence record. A plan ID never authorizes work.
