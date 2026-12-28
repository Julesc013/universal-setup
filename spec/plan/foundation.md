---
type: "Engineering Specification"
title: "Universal Setup 2.0: product and architecture"
description: "Planning direction, portability, ownership, native presentation, reuse and transition gates."
tags: ["universal-setup", "planning"]
generated: {"by": "chatgpt/gpt-6-astra-pro", "at": "2026-12-28T14:13:20+11:00"}
sources: [{"id": "CONVERSATION", "resource": "urn:usk:input:current-conversation-design", "title": "Owner direction, 28 December 2026: 2.0 planning and initial separation"}]
usk_spec: {"profile": "usk-engineering/0.1.0-draft.1", "id": "USK-S-FOUNDATION", "revision": "2", "status": "proposed", "authority": "engineering-intent-only-after-adoption", "owner": "universal-setup", "layer": "design", "depends_on": ["USK-S-PORT", "USK-S-PRESENT", "USK-S-REL", "USK-S-MODULES"]}
---

# Universal Setup 2.0: product and architecture

**Current planning direction · 28 December 2026 · No qualified release.** Start with the [delivery handbook](delivery.md) and the [work graph and transition ledger](roadmap.v2.json). All proposed mechanisms and names below describe the destination unless explicitly identified as present evidence.

## 01 / Decision and precedence

The [customer-zero contract](customer-zero.md) refines this plan for ownership of tools, external kit parity, implementation choice and deployment floors. Use that contract over earlier proposals to expose private entry points, require a single language everywhere or install an implicit global runtime. For native UI work continue to use [shell kits](shell-kits.md).

Target 2.0.0 instead of building 1.1 and 2.0 in parallel. A major change can replace APIs, repository structure, defaults and data formats. Existing data, pending work and user property require explicit recognition or safe refusal. Keep the installed 1.x contract intact until a separately named replacement passes its own evidence gates.

This decision supersedes 1.1 scheduling, mandatory WinForms-first planning, blanket language mandates and product-specific adoption as a prerequisite. The [old selection](release-selection.json), [1.1 evidence model](programme-status.json), earlier task order, tests, immutable pins, and original requirements remain versioned inputs. Preserve their guarantees unless an explicit, reviewed disposition changes them. No new execution, signing, target, merge or publication authority flows from the plan. New work IDs are dependency records, never executable grants.

Make Universal Setup a way to **describe a product once, produce appropriate distribution artifacts and let any conforming client manage a specific installation through its actual owner**. A user may see a period-appropriate wizard, a small terminal dialogue, a package manager's own UI, or a programmatic result. Those should not create four installers.

**Ship a small complete product before a Designer.** One external developer should build a native guided setup and a command-line setup from a final payload, rebrand them without changing a line of engine code and maintain an old installation after the original application is broken. An additional narrow MSI/WinGet journey should force ownership and distribution decisions into the design early. No party needs a consumer checkout, its pins, a reserved drive, an agent harness or a consumer-specific key.

### Four types of outcome

| Surface | What a developer gets | Responsibility left with the developer |
|---|---|---|
| Take it off the shelf | One project document, stock controls and repeatable build profiles. The payload has zero USK dependency unless it asks for one. | Supply finished bytes, a stable identity, data policy, supported targets and publisher identity. |
| Adapt or replace the experience | Safe themes, different flows, full UI SDK or a process protocol. The same unmodified runtime still works. | Supply accessibility, localization and disclosure evidence for new presentations. |
| Use part of the code | Prepared source subset, installed library or isolated executable. A dual-use host gets a second, independent self-setup package. | Own the product's business rules and choose qualified providers. An SDK call does not automatically authorize effects. |
| Already own an installer | Register an immutable artifact and its proven identity, detection, scope, silent and maintenance interfaces. Optionally publish a channel manifest. | Keep original servicing responsibility. Re-author from payload if the requested output cannot be produced faithfully. |

## 02 / Architecture and boundaries

Use one contract vocabulary at three times: **build time** describes permitted outcomes, **planning time** chooses a route from current facts, and **execution time** only applies the reviewed route if it is still valid. Keep the existing [module direction](https://github.com/Julesc013/universal-setup/blob/d0a2bcbf1aff6beaac46b5a778fbc315ad8cf683/spec/architecture/modules.md) and [presentation principle](https://github.com/Julesc013/universal-setup/blob/d0a2bcbf1aff6beaac46b5a778fbc315ad8cf683/spec/interfaces/presentation.md). Replace their concrete coupling to a toolchain, physical directories and a single selected shell.

| Proposed source owner | Owns and exports | Forbidden dependency or action |
|---|---|---|
| `include/usk/v2`, `runtime/base` | Types, errors, bounded views, resource accounting, checked arithmetic, byte order, explicit host ABI profile. | Kernel globals, OS calls, toolkit types, allocator crossing. |
| `runtime/setup/model` | Immutable product, variants, resource identity, component requirements, scopes, source descriptors, plans and receipts. | Native paths used as universal identities; product-specific data parsers. |
| `runtime/setup/resolver` | Pure capability matching, route eligibility, exact components, ownership, preservation and conflicts. | Filesystem reads, network, active discovery, side effects. |
| `runtime/setup/session` | Reducer, mandatory disclosures, typed questions and actions, revision checks, progress and result views. | Widget names, colors, native event loops or consent by display. |
| `runtime/setup/transaction` | Pure transition logic; typed effects, preconditions, claim ordering, journal and replay rules. | Weakening policy because a provider is absent. |
| `runtime/setup/verify` | Independent predicates over fresh observations; owns no product manifest format other than generic USK formats. | Treating executor return code or a path match as proof. |
| `runtime/command` | Bounded framed protocol and client API generated or checked against one registry. Runtime service orchestrates session and typed providers. | Another solver, mutable command list, implied privilege by caller. |
| `runtime/platform/<profile>` | Observation, execution, locks, durability, native manager capabilities, credential-free trust results. | Cross-owner edits, arbitrary scripts from package data. |
| `apps/cli`, `apps/tui`, `apps/gui/<toolkit>` | Client, input, native resource mapping, accessibility, focus, windows, terminal and safe fallback. | Owning files or inventing policy, state or outcomes. |
| `apps/builder`, `tools`, `release` | Build front end, generators, imported artifacts, distribution inventories, external tool invocations and export. | Changing live target state or executing recipes as elevated installation steps. |
| `contracts`, `content`, `tests` | Versioned schemas, compiled-in neutral resources, profile data, compatibility fixtures, conformance kit. | Executable theme code or test exemptions for a named customer. |

Introduce each directory only with working code and validator changes. A domain library exports a small interface, owns its private headers and tests and has a budget for imports, memory and supported configurations. No public "utilities" dump and no repository-wide renaming campaign. Preserve one writer in any deployment; run the other implementation as a read-only comparator.

### What can be linked independently?

- **Model + plan** for preflight and repackaging. Receives immutable facts; can be compiled without a filesystem.
- **Client** for programs delegating to an installed or sidecar runtime. Stable handles, receipts and reconnect. A version query must not pull in command dispatch or compression.
- **Local runtime and recovery** for explicitly qualified targets. A dedicated privileged broker is a separate executable if required; never a side effect of importing the SDK.
- **UI adapter kit** for stock or developer interfaces. No display runtime on a headless target.
- **Builder + generators** on the authoring machine. Cross-produce data where allowed, then use platform tools on an appropriate build/signing host and qualify the bytes on the target.

Use a documented source manifest with dependencies, configuration, checksums, licenses and generated artifacts. Provide ordinary CMake targets, a plain C compile/link recipe and a prepared, minimal source export. Build host, target triplet and evidence machine are separate. Test outside the workspace; no private includes, build-time downloads or optional development infrastructure on the endpoint.

### One stable division of responsibility

The release catalog maps product → release → artifacts → channels. Each artifact declares a format, payload identity, architecture, supported target set, prerequisites and intended installer. An installation record is independent: instance, owner and native identity, user or machine scope, root identity, active generation and resource receipts. A channel can change without transferring ownership; two different installations may share a product family and release.

Use the same identifier across an upgrade **only when the owner says it is the same installation**. For each resource require a single writer or an explicit shared-resource manager. An MSI could own the application and USK own a separate plug-in set with disjoint paths; the MSI maintenance route must not remove live plug-in state. Shared registration names, services, shortcuts, update tasks, caches and user-data schemas count as potential conflicts even with distinct directories.

## 03 / Customizable native experiences

[Native shell kits](shell-kits.md) refines this design. Start by checking whether the owner needs any custom client. Prefer stock binaries and editable native project sources over runtime layout interpretation. A preset is only a saved author choice.

Design the state around **tasks and decisions**, not pages. A review must identify product and publisher, affected installation and its owner, current versus proposed version, scope, destination, selected components, expected effects, preserved and removed data, space, reboot, privileges, limitations, warnings and next steps. An absent impact is encoded as absent or unknown, never an invented zero. The same review may occupy one window, several pages, a scrollable transcript, or a machine document.

### Five independently replaceable pieces

1. **Facts and commands:** the service returns a versioned snapshot. An action has semantic ID, instance, inputs, preconditions, current disposition, reasons, required authorization and disclosure references. Separate known, implemented, provider-present, qualified, policy-allowed and currently possible.
2. **Interaction recipe:** grouped decisions, prerequisites between decisions, optional explanations and review points. Use service questions and local grouping first. No executable expressions. If a finite recipe is later needed, validate reachability of safe exits and mandatory review, including Back and interruption; do not require a second lifecycle state machine.
3. **Presentation profile:** defaults for task order, density, native vocabulary, help placement, modality, key roles and progress affordances for a particular platform, era and desktop. It maps semantics to roles, never to pixels or assumed global button order.
4. **Product overlay:** localized copy, image assets, support links, welcome and completion material and optional explanations. Do not override verified identity, privilege wording, destructive labels, consequence text or native trust dialogs. Separate product defaults that can change the plan from purely cosmetic overrides.
5. **Renderer:** actual controls, geometry, event loop, focus, input method, accessibility, accessible names, terminal capabilities and response to system settings. A developer can replace all of this using the client API. A custom UI is not a trusted enforcement point.

Prefer trusted, build-generated native resources over interpreting arbitrary UI languages. [GTK explicitly warns against untrusted UI definitions](https://docs.gtk.org/gtk4/ctor.Builder.new_from_string.html). An optional bad logo can be discarded. Missing authoritative publisher, warning or action information prevents an effect until a trusted fallback displays the complete review.

### How to select a default without a combinatorial explosion

Compose small versioned traits: execution profile, native manager, toolkit ABI, desktop conventions, locale, accessibility, style epoch and deployment mode. Advertise only tested combinations. An explicit frontend request either selects an admitted renderer or returns **unavailable** with options. Noninteractive mode is never converted into interactive mode. For automatic selection:

1. Remove unavailable binaries before loading them, including incompatible toolkit ABI, OS APIs, missing framework, wrong architecture and desktop transport. Check exact supported combinations, not just OS version strings.
2. Respect machine mode, redirection, session type and administrative policy. An unattended operation lacking a necessary choice fails with the field names. Never prompt on a pipe. Do not load a graphical framework to determine whether it exists.
3. Prefer a verified System Native profile for this target and desktop, then an explicitly approved compatible profile, then a documented accessible fallback where the launch context permits one. Built-in recovery and line mode must work without optional appearance packs. If the platform controls UI, hand off and explain the transition.
4. Merge defaults deterministically: core semantic requirements and policy are fixed, platform and era supply defaults, product overlays fill allowed slots, user and OS accessibility settings override decoration. Resolve conflicting equal-priority values at build time. No dependency on filesystem iteration order. Log the selected chain and reasons.
5. Inspect compiled assets for resource limits, unknown mandatory fields and unsafe text. A locale fallback must preserve authoritative content. React to display and setting changes by reprojecting the same review; invalidate the plan only on a material change.

Compile evaluated data into small immutable records or generated C tables for constrained targets. Neither a JSON reader nor a general-purpose interpreter is necessary on every endpoint. A layout pack must not carry dynamic library paths, scripts, shell commands, arbitrary global CSS, Qt stylesheets, GtkBuilder markup, web content or package-manager verbs.

### Native fidelity is a behavior contract

| Profile | Adapt the following | Do not force |
|---|---|---|
| Windows classic and newer Win32 | Dialog resources, standard control metrics, access keys, focus, default/cancel semantics, task dialogs only on admitted builds, native shell links and elevation. | One modern DLL import set on every Windows edition or imitation OS trust prompts. |
| WinUI / WinForms | Runtime closure, dispatcher and scaling. Keep independent bootstrap and rescue path if framework itself is serviced. | Managed framework on all Windows targets. |
| AppKit / SwiftUI | Menus, sheets and keyboard equivalents, application bundle rules, VoiceOver, native installer handoff. | Windows wizard button order or editing a sealed bundle in place. |
| GTK / Qt | Desktop conventions, icons, system font, translation catalogs, assistive technology, input method, Wayland/X11/platform plugin. Treat toolkit major versions independently. | Assuming all Linux desktops have the same toolkit or matching toolkit ABI. |
| Human CLI | Commands, actionable reasons and next steps, stable help, explicit dry review, stream discipline and plain output. | Drawing a window or screen on noninteractive invocation. |
| Full-screen and linear TUI | Focus, resize, keyboard navigation, restore terminal state, screen-reader transcripts, restrained updates, width-aware rendering. | Cursor tricks in line mode, color-only status, loss of result after interruption. |
| Machine service | Nonlocalized keys, one framed result or explicitly negotiated event stream, separate diagnostics, exact instance and operation identifiers. | Prompts, progress art, duplicate terminal responses or translated protocol identifiers. |

Use [Windows keyboard guidance](https://learn.microsoft.com/en-gb/windows/apps/design/accessibility/keyboard-accessibility), [GNOME accessibility](https://developer.gnome.org/hig/guidelines/accessibility.html), [KDE HIG](https://develop.kde.org/hig/) and [Apple HIG](https://developer.apple.com/design/human-interface-guidelines/accessibility) to build per-version checklists. Archive exact reference versions and behavior notes for historical targets. Test controls, layout under expansion, system changes, high contrast, no animation, keyboard-only, screen readers, RTL, IME and interruption. A screenshot is not sufficient. Display the actual publisher and distinguish native conventions from vendor endorsement.

### Native by default, specific by request

Maintain style separately from the minimum loadable target. A Vista presentation requested on Windows 7 cannot lower a binary's import floor. A Windows 7 style is not a promise that a setup runs on XP. Separate the controls, behavior and asset budgets of each supported era. Prefer system drawing over a collection of copied skins.

| Selection | Behavior at build and launch | Acceptance on real profiles |
|---|---|---|
| Adaptive | Use native defaults, system typography, direction, spacing and focus. Let the platform theme change. | Compare the same binary on each supported build and on a classic or high-contrast theme where available. |
| Era preferred | Choose a compatible pinned behavior pack for a named family and epoch. If absent, offer a declared fallback and explain it. | Compare default button, back/next, help, close, reboot, error and recovery with the period's conventions. |
| Era required | Restrict eligible artifacts to the approved renderer and profile. Refuse before review if the profile is unavailable. | No fallback to a newer shell; accessibility still wins. Refuse an unusable configuration rather than hiding facts. |
| Shell chosen by author | Compile trusted native resources, alternative navigation, branded copy, or an independent client. | Test with the same transcript as stock. A changed option must flow back to planning and invalidate stale review. |
| Native owner | Delegate the affected workflow to the owner. Show an honest handoff summary where permitted. | No imitated system prompts or fake progress where the native job has no progress data. |

**Windows.** Start with native Win32 and a resource compiler. Use the documented [common-controls manifest mechanism](https://learn.microsoft.com/en-us/windows/win32/controls/cookbook-overview), not hard-coded platform colors. Build test profiles for 9x/classic, XP, Vista, 7 and current Windows separately. Verify actual executable imports, subsystem floor, resources, DPI handling, IME, keyboard traversal, elevation handoff and accessibility interfaces on each admitted OS. Lazy or optional features may load only after their prerequisites. Keep WinForms, WPF or WinUI choices optional; a runtime absent on the target is a distribution cost or an unavailable choice.

**Desktop Unix.** A Debian package describes distribution, not which desktop is running. Separate packaging, toolkit ABI (including Qt/GTK major), display transport and desktop conventions. Choose a qualified installed or bundled adapter, with an explicit override. On a server with neither display nor TTY, use only an explicitly requested machine operation with all required answers. Consult [Qt style-aware widgets](https://doc.qt.io/qt-6/style-reference.html) and [GTK resources](https://docs.gtk.org/gtk4/getting_started.html). Validate a GNOME session with Qt installed, KDE with both toolkits, remote X11, Wayland, a minimal window manager and no graphical session. Environment strings are hints, never permission.

**Packaging strategy.** Offer thin, offline complete, or separate target artifacts behind one release index. Charge all resources and runtimes to the artifact actually downloaded. Do not launch an incompatible executable to discover its incompatibility. The chooser itself needs a documented floor, a non-executable catalog alternative and manual selection for another machine. A compatible multi-shell artifact carries its own identity and lists every dependent binary. Changing a pack changes artifact identity, not business rules. Old installed clients keep their applicable recovery pack.

The private C90 probe now distinguishes launch context, shell, required and preferred variants, and sorted sets of host-local disclosure IDs. It reports incomplete, unavailable and alternate results in an approved order. A production protocol still needs versioned IDs, real fact values, binding checks, capabilities and user-facing explanations. It does not load resources, determine OS support, capture consent, execute or verify a plan.

## 04 / Language follows the artifact

**Use the oldest practical common subset for the part that has to travel.** Compile a minimal, allocation-controlled library without OS or C++ dependencies. Use newer code behind a narrow boundary when it removes a real hazard, matches native APIs, eliminates a second implementation, or improves a measured cost. Neither uniform C nor adding a language for fashion meets the goal.

| Boundary | Default | Reason to change |
|---|---|---|
| Small deterministic leaves reused as source | Strict ANSI C89 / ISO C90 common subset. Byte views, checked arithmetic, bounded cursors, tables, state transitions and compact selection where proved. | If a helper requires nonportable integer or atomic semantics, move it to a generated profile or a hosted module. Keep a tiny alternative only for a demonstrated target. |
| Published interface | Versioned plain C declarations; no exposed STL, exceptions, object layout, compiler-specific ownership or system UI types. Process path for incompatible ABIs. | Use separate ABI descriptors for width, endianness, calling convention, code model and calling runtime. C source compatibility alone cannot guarantee binary compatibility. |
| Hosted libraries and services | Retain measured C++17 implementation where RAII, disciplined types and existing evidence pay for themselves. Use C99/C11 if they remove bespoke integer or concurrency code on a supported target. | Compare a memory-safe component for complex untrusted input, concurrency or state ownership. Rust is an option where toolchain, target floor and operational support pass. Never unwind across a foreign boundary. |
| Front ends | Use Win32 C or native platform bindings. C++ for Qt, C for GTK, Objective-C or Swift for Apple, C# for a managed Windows host where justified. | No managed runtime, modern libc or framework tax on the unrelated source kit or packaged product. |
| Builder, generators, CI, Designer | A modern, pinned build environment, initially the existing Python tooling and native tools. | Rich parsing and build orchestration can stay off-device. Emit canonical typed records or native artifacts. Target need not install the builder. |

### Admission test for a dependency or new language

1. Name the consumer and concrete improvement. Include the simplest incumbent, the platform API and a process or generated-data alternative. Which assurance, support cost or user task improves?
2. Reject loss of a committed platform, accessible path, recovery route, trust boundary, license obligation, or offline requirement before comparing speed. An optional target can have a different floor if imports are isolated.
3. Compare clean builds and the same outcomes: incremental runtime dependencies, loader startup, compressed and installed bytes, peak memory, stack, handles, failure paths, CPU, wall time and scratch storage. Report build-host and endpoint differences separately. Prefer the simpler maintained alternative for an inconclusive comparison.
4. Record a responsible maintainer, supported compilers, update cadence, pin, security response, replacement boundary, common vectors and removal trigger. Revisit on floor, dependency or component change. Do not duplicate a solver to make one shell easier. A measured improvement is sufficient; literal impossibility in C is not required.

### Representation and lifetime rules

- Compile-time data-model checks using limits and generated probes. Require 8-bit octets for the first binary codec, verified ASCII-compatible interchange or explicit conversion, a suitable 32-bit type or limb implementation, and tested alignment. Do not assume that long, int, wchar_t, pointers or filesystem offsets are the same width. Keep sizes used for memory separate from serialized counts. Checked split-word arithmetic on narrow profiles; reject values not representable for an operation. Do not standardize on unsigned long for offsets.
- Bounded byte spans and explicit lengths. Limit by bytes after encoding, not code points in one reader and bytes in another. Preserve native filename identity without forcing every filesystem path through lossy UTF-8 conversion. Validate path rules and collisions under the destination filesystem, including normalization and case behavior. Treat opaque native identifiers separately from display text.
- No object-layout serialization, padding or implicit endian assumptions. Public ABI uses explicit profile, calling convention, record sizes and minimums, lengths, reserved zero fields and matching release functions. Opaque handles remain within a process. Cross-model clients use an independent framed protocol.
- Caller supplies arena/scratch or bounded allocator. Check every addition, multiplication, narrowing conversion, allocation and I/O count. One cleanup path per owner. All pointer lifetimes explicit, no borrowed asynchronous buffer. No unlimited recursion, unbounded string APIs, ambient current-directory resolution or locale-dependent identity. No global error slot.
- A session advances incrementally under caller control. No toolkit callback into an active mutation. Bound event queues, make transitions durable and expose cancellation as requested, accepted, deferred, completed or too late. Preserve critical events by replay or fresh snapshot. Signal success only after verification.

C89 is a portability choice, not a safety guarantee. [CISA's memory safety guidance](https://www.cisa.gov/sites/default/files/2023-12/The-Case-for-Memory-Safe-Roadmaps-508c.pdf) is a reason to keep the unsafe surface small. Keep complex import tools and file format front ends outside privileged code, consider safer languages for untrusted host tooling, use existing platform trust libraries, and require independent reviews, checked allocation, modern sanitizer builds, deterministic regression fixtures and failure injection. No in-house replacement of an established dependency just to remove a credit line.

## 05 / SDK, compatibility and migration

Provide a **versioned functional API**, a stable process protocol and a renderer conformance kit. The names here are design vocabulary, not callable commands today. Use the same operation vocabulary for local library calls and process calls; keep token and handle representations separate.

| API family | Required semantics |
|---|---|
| Profile / query | Version, provider identity, capability prerequisites, assurance, supported targets, resource limits and reasoned unavailability. No privileged service startup for static metadata. |
| Open / observe / enumerate | Specify context, scope, principal and target. Enumerate installations and resource claims through cursors bound to a snapshot. |
| Suggest / choose / plan | Intent, exact instance, desired release, component changes and owner options. Return a typed refusal or immutable plan containing effects, assumptions, reservations, recovery and consequences. |
| Session / project | Required inputs, mandatory facts, decision IDs, reasons, revision, progress and outcome. Release snapshots explicitly. No promise that a snapshot can authorize writes. |
| Review / begin | Bind approval to actor, exact plan and policies, instance, target, selected source and expected revision. Use a unique idempotency key. Re-observe after locking. |
| Poll / cancel / reconnect | Sequence-aware events, recoverable cursors, caller deadline, operation identity and result retention. Separate transport status from operation state and final effect status. |
| Verify / Doctor / recovery | Read-only diagnostics first, followed by new authorized recovery plans. Preserve indeterminate results and expose what remains to check. |
| Builder / test | Template initialization, lint, validate, build, inspect, diff, emit outputs, validate manifests and run the same fixture suite used by adapters. |

### Compatibility is a matrix

| Pair | Proposed behavior |
|---|---|
| v1 program, v2 library | Different binary name, major version, CMake package compatibility and export set. Installation must not overwrite a v1 dependency silently. A narrow optional compatibility executable may translate proved read-only operations; keep it outside the portable core. |
| v2 program, v1 runtime | Explicit unsupported-major response before effects. No guesses using old layouts, no silent loss of required options. |
| v1 state, v2 reader | Inventory without modification. Migrate supported states via a reviewed, separately recorded conversion. Retain independent original recovery bytes, evidence and a verified restore strategy. Refuse unknown critical state. |
| v2 state, v1 executable | A v2 marker alone cannot change old code. Use disjoint storage and roots or an independently enforceable fence. Refuse conversion if the old writer could overwrite the new instance. |
| Old interrupted transaction | Complete with its qualified original recovery implementation or preserve a classified unresolved state. Never begin v2 mutation on top of an ambiguous old journal. |
| Unknown extensions | Preserve optional content on round trips within bounds, reject unknown mandatory semantics and never reinterpret bytes under a reused ID. |

Track separately product/SemVer, ABI, provider API, process protocol, author document, normalized bundle, profile language, session view, journal, installed state, trust metadata, conformance suite and release profile. Each published manifest states what a component reads, writes, preserves, refuses and can migrate. Version only changed contracts. Do not make everything 2 merely for symmetry.

## 06 / Removing the consumer dependency

No upstream code should need a consumer's checkout or its project identity to operate. The first change removes inherited environment names, default scan paths, marker ownership and a hard-coded live pin comparison. The existing receipt stays frozen. The table tracks further work against the source baseline. Live public commands, data formats and laboratory access checks require replacements before deletion; this change does not silently break existing v1 media.

| Source finding | Proposed treatment |
|---|---|
| [Public command registry](https://github.com/Julesc013/universal-setup/blob/d0a2bcbf1aff6beaac46b5a778fbc315ad8cf683/runtime/setup/kernel/usk_api.c#L112-L118) and [runtime verifier](https://github.com/Julesc013/universal-setup/blob/d0a2bcbf1aff6beaac46b5a778fbc315ad8cf683/runtime/setup/verify/usk_package_verify.cpp#L404-L528) require product-specific package fields. | Retire the v1 product-shaped verify/audit contract from v2. FacMan owns the schema, game payload restrictions, workspace proofs and associated tests. USK accepts a new neutral typed package inventory or standard manager descriptor. Keep integrity, containment and preservation tests on neutral data. |
| [Workspace ownership](https://github.com/Julesc013/universal-setup/blob/d0a2bcbf1aff6beaac46b5a778fbc315ad8cf683/tools/development_layout.py) and [build paths](https://github.com/Julesc013/universal-setup/blob/d0a2bcbf1aff6beaac46b5a778fbc315ad8cf683/CMakeLists.txt#L1208-L1214) | Replace with explicit project configuration and a separate USK-owned root and marker. No automatic ownership transfer, fallback writes, pruning or migration of foreign output. Change live instructions and CI together. |
| [SDK packaging check](https://github.com/Julesc013/universal-setup/blob/d0a2bcbf1aff6beaac46b5a778fbc315ad8cf683/tools/sdk_package_check.py#L64-L91) and [consumer-specific cancellation test ownership](https://github.com/Julesc013/universal-setup/blob/d0a2bcbf1aff6beaac46b5a778fbc315ad8cf683/tools/adversarial_coverage_check.py#L84-L93) | Downstream CI owns pins and product integration. New neutral lifecycle, cancellation and disconnect acceptance replaces product-name checks. Preserve old evidence in its original historical record. |
| [Live acceptance runner](https://github.com/Julesc013/universal-setup/blob/d0a2bcbf1aff6beaac46b5a778fbc315ad8cf683/apps/cli/usk_live_acceptance.cpp#L196-L203) | Replace the hard-coded drive and product name with an explicitly bound disposable lab identity; never loosen it to an arbitrary path. Keep the lab harness out of customer setup. |
| [Toolkit checker](https://github.com/Julesc013/universal-setup/blob/d0a2bcbf1aff6beaac46b5a778fbc315ad8cf683/tools/language_runtime_policy_check.py) | Replace global filename/substring bans with target-specific import, header, linker and installed-dependency checks. Forbid toolkits in model and worker targets. Permit them in declared shells. |

**Zero upstream business knowledge is the goal.** It is not necessary to erase authorship, changelogs or previously signed records. Remove live named dependencies for all consumers. Replace the named upstream suite with a tiny app, data-bearing desktop tool, dual-use management host, privileged-tool payload, large optional-content tree and imported native package. Product owners run their own pinning and adoption tests. Do not introduce a catch-all hook to move their private rules into the worker.

A dual-use host uses two explicitly scoped clients: self-maintenance of the host and management of other installations. Separate principals, instance identities, roots, capabilities, journal scopes and service lifetimes. The service still coordinates overlapping resources. The host must be able to stop while an independent helper services it. A launcher holding a lease may refuse a conflicting upgrade; it does not own installation truth.

## 07 / Distribution and the wrong-installer problem

Give a release one human-facing address and a machine-readable release index. It can offer a recommended artifact and an **all downloads** route, with reasons. OS or architecture hints do not prove what is installed on a different or offline machine. The running setup performs a fresh local check. Offline media can carry several artifacts. No single executable can be an appropriate loader, package manager, trust system and native wizard across all eras.

| Name | Role and implication |
|---|---|
| EXE / shell script | An entry point or bootstrapper. It might delegate to a manager, invoke a local USK runtime or launch an imported installer. Inspect its descriptor, never assume ownership from the extension. |
| ZIP / portable folder | Distribution or unmanaged copy. A USK-managed portable installation requires explicit enrollment and receipts. Never delete an unrecorded copy just because it matches. |
| MSI | Author native components and identities with Windows Installer servicing. Respect [UI levels](https://learn.microsoft.com/en-us/windows/desktop/Msi/user-interface-levels) and [major upgrade context](https://learn.microsoft.com/en-us/windows/win32/msi/major-upgrades). |
| MSIX | Separate [package identity](https://learn.microsoft.com/en-us/windows/apps/desktop/modernize/package-identity-overview) and deployment model; no assumed equivalence to an MSI or traditional EXE. |
| WinGet | Distribution and management entry point. Emit [manifests](https://learn.microsoft.com/en-us/windows/package-manager/package/manifest) only for exact artifacts and verify detection. Where matching is supported, [uninstall](https://learn.microsoft.com/en-us/windows/package-manager/winget/uninstall) is another entrance to servicing. It does not grant arbitrary file ownership. |
| DMG / PKG / app | Treat a [disk image, signed bundle and Installer package](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution) as distinct. A receipt alone is not a general uninstaller. Require a proved route for each promised operation. |
| DEB / RPM / Flatpak | Use native package semantics and data rules. Preserve separate [Flatpak user and system installations](https://docs.flatpak.org/en/latest/using-flatpak.html). Do not mutate manager-owned content behind its back. |
| Source recipe / build-on-demand | Run as a distinct build operation in a chosen build environment. Identify recipe, dependencies, toolchain, output and provenance. A locally built artifact is a new input, not silently equivalent to a signed publisher binary. |
| Existing installer | Require an explicit detection and lifecycle description. No guessing silent switches, repackaging rights or uninstall behavior. Native UI that cannot be restyled remains native. |

### The decision a user sees

For one known copy: **“Atlas 2.3 is installed for everyone by Windows Installer. Update it to 2.4 using the existing installation?”** Under *Other options*, show another copy only after overlap checks; show a change of installation method only when it has a tested handover plan. Explain a disabled request on demand. Keep manager-native consent, data preservation, disk, restart, privilege and any loss of reversibility visible.

| Observation | Default recommendation | Alternative and stop condition |
|---|---|---|
| No instance | Product's policy-compatible recommended scope and format. | Offer permitted alternatives. Never silently elevate or broaden scope. |
| One exact owned instance | Maintain through current owner. | Choose a compatible alternate entry point. Refuse if there is no verified servicing path. |
| Several installations | Ask which version, channel, scope, owner and location. | Noninteractive call must provide an instance ID or deterministic policy with one match. |
| Similar folder but unverified ownership | Inspect and explain. | Offer side-by-side only after all shared resources and data are proven disjoint or explicitly coordinated. |
| Other method requested | Show difference between keeping the owner and transferring ownership. | Permit a verified migration pair only. Do not call conversion a routine update. |
| Incomplete operation | Reconnect or offer recovery inspection. | Resolve ambiguous or stale owner state before a different writer proceeds. |
| Native manager unavailable or administrator policy forbids the change | Explain the blocked action with the proper next route. | Never simulate removal by deleting that manager's files. |

**Handover is a durable workflow.** Identify the old owner and exact instance, inventory data and integrations, verify target and availability of recovery, reserve resources, obtain a fresh decision, stage the new artifact, quiesce the old instance, perform the old owner's supported transition, verify release of claims, activate through the new owner, re-observe state, then retire backups under policy. Some pairs support coexistence and verification before removal. Others must remove first, have no reliable rollback or are impossible. Declare the order, downtime and compensation before consent. Record progress across both owners. If a process disappears after a possible effect, locate the operation and re-observe rather than issuing it again.

## 08 / The implementation to keep and the parts to change

At the [source baseline](https://github.com/Julesc013/universal-setup/tree/30a20bc2f4f49a7b77fb2e059e1d6a1cfb6a9ca9), the 157 runtime C/C++ sources and headers in the review comprise 58,629 physical lines. Five files account for 22,373 of them. That is a review priority, not proof of defects. Separate the repeated decisions, not every similar line. The [roadmap](roadmap.v2.json) carries the traceability ledger. Do not infer estimated effort from line counts or historical classification ratios.

| Keep | Extract or replace | Retire only when ready |
|---|---|---|
| Bounded streaming; archive and path refusal fixtures; integrity evidence; tested neutral authoring results. | Centralize component solving, byte limits, encoding and generic verification. Preserve native metadata or report losses before output. | Divergent Python/C++ policy after side-by-side fixture comparison. |
| Journal, custody, lease, evidence and recovery invariants. | Move pure transitions and indexes first; isolate provider-specific handles, record access, publication, cleanup and verification. | Old writable paths only after paired evidence and protected state cutover. Never ship a silent dual writer. |
| Human/machine interface intent, accessibility plans and package inventories. | Replace monolithic command table with generated descriptors plus operation-specific capabilities. Use one parser schema and result vocabulary. | Compatibility placeholders, unreachable claims, private consumer wiring and unused exports after checking all registered routes. |

### Evidence-led performance goals

Look first at [the maintenance loops](https://github.com/Julesc013/universal-setup/blob/d0a2bcbf1aff6beaac46b5a778fbc315ad8cf683/runtime/setup/lifecycle/usk_lifecycle.cpp#L3194-L3222) and [additional lookups](https://github.com/Julesc013/universal-setup/blob/d0a2bcbf1aff6beaac46b5a778fbc315ad8cf683/runtime/setup/lifecycle/usk_lifecycle.cpp#L3370-L3405). For two input sets of N and M items, repeated linear searches can make N×M comparisons. First verify order, duplicate handling and exact identity. A sorted merge is unsafe without those invariants. Retain the independent verifier and never cache mutable authority across a write. Measure verification counts per request before assigning blame. The [old recovery failures](https://github.com/Julesc013/universal-setup/pull/321) and [following qualification](https://github.com/Julesc013/universal-setup/actions/runs/39584166590/job/119176021767) remain historical regressions; neither a Linux microbenchmark nor a green rerun identifies their cause.

| Operation | Proposed design target, not yet measured | Boundary |
|---|---|---|
| Payload scan | O(B) byte work per explicitly identified pass, bounded buffers per active stream. | Account for decompression, verification passes, sparse expansion and temporary storage separately. |
| Inventory | O(N log N) bounded-key comparisons or sorted runs; O(N + M) merge for two verified ordered inputs. | Text comparisons also cost bytes. Use a spill budget or explicit profile refusal rather than hidden full retention. |
| Component resolution | O(V + E) for a fixed-choice DAG after indexing; bounded search for alternatives or conflicts. | Do not promise linear time for general dependency solving. Give deterministic conflict and exhausted-budget diagnostics. |
| UI and protocol | Bounded mandatory summary and cursor pages, with a size limit per page. | Never truncate required disclosures or authorize a different plan than the one reviewed. |
| Recovery | One validated history pass plus affected effects and necessary fresh observations; no full rescan for each row by default. | Measure actual deadlines, worker and response delivery. Wake after cancellation and power-loss tests require independent observations. |

Track bytes read/written, CPU, peak committed memory, outstanding handles, metadata comparisons, time to first review, p50/p95/maximum and failure counts. Include cold/warm cache, slow media, many names, deep trees, multiple generations and constrained memory. Reserve storage for staging, rollback, cache, journal and temporarily coexisting generations per volume. Refusal is a valid outcome when capabilities are insufficient. Baseline against the same machine and exact bytes. Keep the old 120-second regression contract unchanged. Define new product budgets only after establishing target workload evidence.

## 09 / Reuse and research notes

**Use a dependency if it has a clear job, measured cost, adequate maintenance, compatible redistribution terms and a better assurance record than the replacement.** The comparison below is a shortlist, not approval of any specific release. For adoption record exact source revision and hash, license and notices, configuration, transitive libraries, supported compiler/OS floors, maintenance policy, binary footprint and regression/failure cases. Prefer a maintained library over a fork. Use a replacement only after equivalent observable behavior and a documented reason.

| Candidate / primary source | What to do | Boundary or finding |
|---|---|---|
| [Bundled zlib](https://github.com/Julesc013/universal-setup/blob/d0a2bcbf1aff6beaac46b5a778fbc315ad8cf683/external/zlib/provenance.v1.toml), [manual](https://www.zlib.net/manual.html) | Keep the repository's pin and selection evidence for comparison. Review current maintenance before release. | Existing 1.3.2 private inflate/checksum subset; syntax study above. Decompression cannot authorize a path. |
| [yyjson source](https://github.com/ibireme/yyjson/blob/40bb8a76e6bcd9f0635bb05b467e5eb783efc3cc/src/yyjson.h#L436-L511), [pool API](https://github.com/ibireme/yyjson/blob/40bb8a76e6bcd9f0635bb05b467e5eb783efc3cc/src/yyjson.h#L698-L722) | Candidate for bounded hosted metadata with configured allocator, type checks and strict duplicate policy. | Compiled in C89 mode here. The source has integer fallbacks and extensions. Verify each non-modern data model. Do not require an in-memory document for the smallest client. |
| [jsmn](https://github.com/zserge/jsmn/blob/25647e692c7906b96ffd2b05ca54c097948e879c/jsmn.h#L135-L186) | Useful token-storage reference and constrained-profile comparator. | Tokenization does not supply typed validation. Additional grammar, Unicode, number, bounds and duplicate rules may eliminate the size advantage. Avoid a second semantic implementation. |
| [libarchive](https://github.com/libarchive/libarchive/blob/2d3a853910193791ca11e71784542603e17f4924/libarchive/archive_read.c#L159-L179) | Study callback I/O. Evaluate restricted format readers on author/import hosts. | Do not give a general unpacker direct access to the final installation root. Admit entry types and metadata explicitly. |
| [SQLite VFS](https://www.sqlite.org/c3ref/vfs.html) | Learn from versioned native service tables and object lifetimes. Optional derived index after measurement. | A database transaction is not a transaction over package managers, services and files. Keep recoverable authoritative receipts. |
| [WiX Burn source](https://github.com/wixtoolset/wix/blob/2ff75ae8837ddc5957a175ade87df5cd67e7b6f3/src/burn/engine/core.cpp#L429-L459), [CPack source](https://github.com/Kitware/CMake/blob/0833de588b5e9e30331608e83fb70459482109ce/Source/CPack/cmCPackGenerator.cxx#L1062-L1096) | Learn from detecting before planning, invalidating plans after apply, staging and separate output generators. Evaluate external build tools on controlled hosts. | Never assume these tools provide USK ownership or universal maintenance. Review each tool's licensing and installation requirements before shipping it. |
| [debconf](https://manpages.debian.org/bookworm/debconf-doc/debconf.7.en.html), [ncurses](https://invisible-island.net/ncurses/ncurses.html), [PDCurses](https://github.com/wmcbrine/PDCurses/blob/e9af89a7e7fc69d5b194b5432df57eefb6d83505/curses.h#L941-L1032) | Study replaceable question frontends and terminal session management. Optional adapters after a complete linear implementation. | Test actual terminal capabilities, character width, accessibility and restoration; no mandatory dependency for redirected CLI. |
| [libcurl multi](https://curl.se/libcurl/c/libcurl-multi.html), [TUF](https://theupdateframework.io/docs/overview/) | Later: asynchronous acquisition, cache policy and established update metadata verification. | Keep acquisition separate from permission to install. Use qualified libraries for trust; no homemade cryptography. |
| [Open Watcom memory models](https://downloads.openwatcom.org/ftp/manuals/current/cguideq.pdf#page=69) | A real segmented-memory compiler canary after the no-OS library works. | A modern -m32 object is not a 16-bit or DOS test. |

## 10 / Native, legacy and future systems

A new target profile states: build host, target OS and supported builds, architecture, ABI/data model, compiler and library, loader baseline, native strings and paths, object identity, filesystem features, scope, privilege model, deployment owner, desktop/toolkit, renderer, transport, offline trust and assurance level. A **profile** is one tested combination of these axes and a set of admitted operations. A **trait** may be reusable across many profiles. Keep exact qualified combinations in a release matrix. A matching profile does not prove support until the binary and lifecycle pass.

| Tier | Permitted claim |
|---|---|
| Defined | The target can be described. No output or runtime claim. |
| Generated | An artifact can be emitted and inspected. No claim that it loads. |
| Read-only | A qualified reader can inspect or plan on the exact environment. No mutation. |
| Delegated | An admitted native owner can perform named operations through its supported interface. |
| Managed | Specific local effects, interruption behavior and recovery have been qualified. |
| Supported | Exact distribution, accessibility, migration, maintenance and support obligations are accepted for listed operations. |

Delegated and managed are alternative delivery models; neither automatically outranks the other. A package with no independent repair mechanism must not advertise one.

| Target | First useful experiment | What it prevents us from assuming |
|---|---|---|
| NT family and historic Windows | Modern Win32 user installation, then PE import and resource audits on a downlevel reader. Qualify architectures and filesystem guarantees independently. | The OS marketing name is not the ABI or security profile. |
| Linux and BSD | Native manager observation plus a terminal review on one named distribution; compare [FreeBSD packages and Ports](https://docs.freebsd.org/en/books/handbook/ports/). | Binary manager, source recipe, desktop and libc are separate concerns. |
| macOS, older Mac OS X and classic Mac | Distinct artifact, loader, resource and metadata plans; treat classic systems as separate targets. | A POSIX pathname or plain ZIP need not preserve all required metadata. |
| [Solaris IPS and SVR4](https://docs.oracle.com/cd/E26502_01/html/E36219/gljrb.html) | Render the same intent for separate owners; model [IPS package/image and boot environment](https://docs.oracle.com/cd/E23824_01/html/E21802/ghqhm.html) separately. | A package name, update owner and immediately active installation are not interchangeable. |
| DOS / constrained targets | Precompile a small record stream on a modern host, inspect on the target, inventory path restrictions. | No assumption of protected workers, long names, a flat address space or reliable atomic replacement. |
| [AIX filesets](https://www.ibm.com/docs/en/aix/7.1.0?topic=l-lslpp-command) and [z/OS SMP/E](https://www.ibm.com/docs/en/zos-basic-skills?topic=smpe-commands) | Read-only lifecycle translation of native states and identifiers, including commit/accept steps where applicable. | A target resource need not be a local file; installed, active and committed are separate facts. |

## 11 / Release strategy

The linked work graph replaces the proposed 1.1 implementation sequence for planning purposes. Numbers are work IDs, not issue numbers, dates, commitments or published versions. The complete 2.0 gate depends transitively on all preceding 26 items. Research can proceed early while production support remains gated.

**First buildable slice:** neutral app and two releases, one optional help component and an unrelated file. Produce a portable artifact and a no-effect guided review from the same definition. Compare CLI, line mode and an alternative renderer. Change appearance without changing normalized effects. Demonstrate a missing UI, stale request, competing owner and unknown file. Then add one ordinary Windows writer with independently recoverable operations. Do not begin with the Designer or a privileged system service.

**First useful trial:** a developer who does not know this repository produces an ordinary-user installer, runs the application independently, verifies, damages, repairs, upgrades, interrupts and reconnects, removes the installation and confirms preserved data. A second trial manages a native package through a different entry point; a third embeds just the supported client. Release an experimental build only for the passed subset.

**First supported release:** proposed 2.0.0 local profile: exact Windows NT x64/local NTFS builds to be selected, managed portable and admitted per-user effects; Windows Installer delegation for a narrow package, not broad system-wide USK privilege. Offline local operation, choices and accessible CLI/TUI/Win32 shell, independent repair/recovery, ownership and verified data preservation. Include supported move, modify, update, downgrade and rollback behavior or formally rescope before beta. A claim not backed by evidence is blocked.

**Later versions:** the next entries are scheduling proposals. A Linux or macOS package need not wait on every previous feature when its own dependencies are satisfied. Keep fixes in 2.0.x; do not convert the next version into the next arbitrary toolkit. A single contractual breaking change triggers a fresh major-version decision.

**Forecast:** no calendar estimate is established. Require a full normal-endpoint journey, accurate counts of completed accepted work per iteration, recovery rework and at least two comparable slices in each critical stream before giving a bounded range. Track throughput and variability for completed gates, not lines rewritten, raw requirement counts or number of green builds.

## 12 / Work, review and evidence

The [2.0 ledger](roadmap.v2.json) binds every legacy requirement, template and decision to the new plan. It names exit and refusal/recovery criteria for every work item. `Gate` describes product coverage; `Engineering` describes an implementation or assurance obligation; `Later` remains visible but outside the 2.0 release. Both Gate and Engineering require a reviewed disposition before release. The new designs supplement the [existing acceptance catalogue](../verification/acceptance-cases.json). All are unexecuted by the validator.

Run `python -B spec/tools/specctl.py status` for current planning and historical evidence, `roadmap` to inspect the work and `validate` to reject missing coverage and graph errors. `next`, `context` and `aide-export` still operate on the legacy templates, never on successor IDs. Keep the binding process independent. Future work requires exact fresh scope; a planning milestone is not a binding or a verified completion event.
