---
type: "Engineering Specification"
title: "Customer zero and the public build boundary"
description: "Choose the smallest implementation, compose target kits, and service Universal Setup through the public contracts."
tags: ["universal-setup","planning","portability"]
generated: {"by":"chatgpt/gpt-6-astra-pro","at":"2026-12-28T19:49:33+11:00"}
sources: [{"id":"CONVERSATION","resource":"urn:usk:input:current-conversation-design","title":"Owner direction: greenfield design, oldest sufficient language per component, public customer zero"}]
usk_spec: {"profile":"usk-engineering/0.1.0-draft.1","id":"USK-S-CUSTOMER-ZERO","revision":"1","status":"proposed","authority":"engineering-intent-only-after-adoption","owner":"universal-setup","layer":"design","depends_on":["USK-S-FOUNDATION","USK-S-DELIVERY","USK-S-SHELL-KITS"]}
---

# Customer zero and the public build boundary

**2.0 design, 28 December 2026.** This is the controlling refinement for these decisions. Keep the [foundation](foundation.md) for the broader architecture, [delivery](delivery.md) for journeys, [shell kits](shell-kits.md) for native presentation and the [work graph](roadmap.v2.json) for ordering, acceptance designs and release gates. The predecessor report is a dated investigation. This document adds no product support claim. Nothing in a design grants an extension, agent or application authority to write a target.

## 1. Design from the deliverables back

Start over at the boundaries. An author hands over a product, a desired outcome and permitted choices. The compiler assembles an inventory. A target writer projects it into artifacts. When something runs, a host observes an instance. Shared rules determine the allowed operations. Its selected owner alone performs each change. Reopen the result to establish what happened.

Universal Setup is an ordinary product of this system. The command people use to package it, the kit a developer imports and the installer people run are independent outputs. No product identity check may unlock a special path for ourselves. No installation of the compiler is required to install a compiled product. No requirement to start or install a service to get help, validate, resolve components, build or inspect ordinary local material.

**First-party parity concerns roles, not every private function.** Publish what another author, port, shell or manager needs to do the same job. The stock clients, adapters and extensions consume the same versioned kit and admission rules. Core implementation, primitive handles, validator internals, system credentials and mutable transaction state remain private. A broker may use private internals to implement a public operation; a UI may not bypass that operation. A bootstrap build may use an ordinary toolchain to produce the first finished bits; it must not need a second private installer or solver.

| Developer goal | Smallest useful output | On the customer's computer |
|---|---|---|
| Already have an installer; need WinGet or another channel | Validate immutable installer identity and owner-specific metadata, emit submission inputs and read them back | The existing installer and owner. No new USK runtime or UI. Publishing is a separate authorized action. |
| Already have a portable app | Archive, directory or medium with exact payload and recorded projection | No SDK. Registration is opt-in. A copy does not silently become enrolled. |
| Want native servicing | Real MSI, MSIX, DEB, RPM, PKG or other separately supported target | Delegate to its actual native owner. A DMG is a container; EXE is a file type; a channel is a delivery route. None alone determines servicing. |
| Want stock setup | Small launcher only if needed, stock native/terminal shell and an appropriate owner | Only selected dependencies; independent maintenance route. Prefer native owner interaction if it supplies the whole journey. |
| Want to customize | Resources, editable native project, local client or process protocol | A custom client takes the same actions against the same snapshots. |
| Use part of USK | Curated source or linkable components with version and target contract | Only chosen components; no automatic global library, service, toolkit or setup enrollment. |
| Both embed and distribute | Publish the application's independent setup plus its client for other instances | Separate claims, records, authority, recovery and uninstall. Removing a manager cannot cascade into deleting what it managed. |
| Build on demand | Isolated build on an approved build host, then feed finished bytes to the same compiler | No implicit source build or privileged project script at installation. |

### What someone downloads

One release index, distinct artifacts. Offer a recommended compatible choice, explicit alternatives and offline material; never infer installed ownership from a browser. Each downloadable unit has a content identity, purpose, target tuple, minimum prerequisites, permitted scopes, maintenance owner, independently verifiable manifest, license inventory, support and withdrawal route. The index and installer distinguish build host from destination. Include the same inventory for USK itself.

- **Tools**: relocatable command and builder, optional per-user integration, optionally managed machine package. A versioned alias is a convenience; a CI lock resolves an exact tool before any ambient alias.
- **Runtime**: embeddable client, local runner or separately provisioned service only when needed. Avoid a universal background service. Include the recovery dependencies of any claimed maintenance operation even when the installed tool is absent.
- **Development**: minimal source closure, headers and static/shared kits by ABI, process client, port conformance fixtures, and separately selectable shell sources or prebuilt kits. Distinguish build-time SDK discovery from runtime loading.
- **End-user outputs**: native package, stock or custom setup, portable archive, repository record, multi-volume/offline release set, or compatible combination. A complete system is not one binary containing every OS. A graphical project designer eventually edits and round-trips the same authoring file and produces the same headless plan.

## 2. One behavior, small replaceable parts

The following are proposed contracts and function responsibilities, not symbols in the installed ABI. The left side owns the indicated data. Target implementations may combine physical files for real size or toolchain constraints. A proposed directory appears only when it has a working consumer. No parallel permanent v1/v2 tree.

| Repository owner | Function boundary and data | Do not put here |
|---|---|---|
| `contracts/`, `include/usk/` | Public semantic records and feature definitions, versioned C entry points, process frames and compatibility vectors. Check disagreement in CI. | Native object layout as a persisted format; a duplicate schema inside every language. |
| `runtime/base/` | Checked arithmetic, spans/cursors, budgets, explicit allocation. | Operating system selection, global state, policy. |
| `runtime/setup/model/`, `resolver/` | Validate common input, index identity, resolve component closure, decide ownership and eligible routes from immutable observations. | Directory traversal, launching a command, kernel handles or toolkit types. |
| `runtime/setup/session/`, `presentation/` | Reduce a revision-bound intent to a new snapshot; select a compatible renderer for required facts. | Widget coordinates, inferred consent, an independently computed lifecycle. |
| `runtime/setup/transaction/`, `verify/` | Decide the next allowed typed effect, preconditions, bounded journal and recovery transition. Independently check postconditions. | Unrestricted callbacks from the product; equating transport success with completion. |
| `runtime/command/` | Host ordering, cancellation, leases, async work, reconnect and framing. | Duplicate command lists or a Windows service name in the public API. |
| `runtime/platform/` | Discover and normalize facts; invoke native filesystem, native manager, trust, logging or other approved mechanisms. | Silently weakening required atomicity, durability, scope or authority. |
| `tools/`, future `apps/builder/`, `release/packaging/` | Bootstrap the toolchain, import and project the selected resource inventory, call approved build tools, independently reopen outputs. | A second runtime planner, arbitrary installation hooks or the customer's live state. |
| `apps/`, `content/` | Stock clients and native asset sources, localization, semantic bindings, policies and optional visual variants. | Ownership detection, skip rules for privileged operations, application-specific catalogues. |
| `tests/`, `cmake/`, `release/`, `docs/` | Independent consumers and vectors; build recipes; exact delivery evidence; tested user and porting instructions. | Shadow product logic, manual generated indexes, claim of support by directory name. |

### Function-level decomposition

Prefer a few typed values over a graph of service objects. Start as direct functions; add an interface where a second implementation or a trust, test or deployment boundary justifies it. Example functional path:

1. **decode → validate common → select resources**. Input is bounded bytes and declared features. Preserve logical role, identity, version, any conditional component dependencies and data policy. A file is not an executable solely because it was executable on the author's laptop.
2. **project → emit → reopen artifact**. Bind destination mapping, execution intent, permissions, encoding, link policy, case and alias collisions, owner metadata, loss report and tool versions to the selected inventory. Reject common structural errors anywhere. Constrain representability to requested targets; lint all intended release variants. Unrequested platform constraints cannot make a valid unrelated projection impossible.
3. **observe → reduce → review**. Host adapters acquire facts. The reducer works only on immutable values and returns candidates, conflicts, unknowns and missing guarantees. Include provenance, freshness, scope and resource identity. Never convert missing access or an incomplete registry into evidence of absence.
4. **accept revision → revalidate → prepare**. Pin exact artifact, profile, authority, adapter versions, plan, user choices, affected resources and preservation contract. An owner change, privilege change, stale snapshot or missing prerequisite invalidates review. A cosmetic variant change does not grant new actions.
5. **next effect → apply or delegate → record → reconcile**. One writer per resource. Separate initial publication from replacement; distinguish no-clobber, visibility, durability and observed outcome. A returned error after an external effect may be inconclusive. Re-observe by durable operation identity before retrying.
6. **verify → finalize or recover**. Reopen real state via independent evidence. A lost client may reconnect. A launch, successful process exit or timeout alone cannot establish installed state. Return actionable typed outcomes and keep trusted recovery material until its obligations expire.

Use one generic identity for a product family, separate release, artifact and channel identities, and separate owner-specific installation identity, user/machine scope, root and generation. Enforce conflicts on services, registrations, data format, tasks and shared caches as well as files. An owner may provide many clients. If a WinGet listing points to the installed MSI, another client can ask Windows Installer to service it. Changing installer *ownership* is a directed migration with export, source handoff, destination verification, rollback or a declared irreversible boundary. An explicit side-by-side choice needs disjoint claims. Unknown or conflicting evidence leads to diagnosis or choices, not guessing.

### Extensions use the same distribution system

Start with a frozen explicit registry. Compile it in on small systems; on hosted systems a worker can negotiate a bounded process protocol. No dynamic loader requirement. The product document may request a role and constraints; only trusted deployment configuration chooses its permitted implementation. Never load arbitrary executable material from an installer theme or product archive into the privileged process.

For each real extension family supply typed input/output and diagnostics, compatibility/ownership/lifetime rules, a public reference client and adapter, a standalone build recipe, native fixture, simulated failure or interrupted case and independent conformance runner. Publish the unit's version, dependencies, resource budgets, host/target limits, evidence and known unsupported operations. These are the same package metadata and artifact-verification rules used for other software. Early interfaces can be experimental and source-only. The first-party equivalent cannot claim stable public parity until a separately built external example passes.

| Registration role | Producer | Independent check |
|---|---|---|
| Importer / product adapter | Externalizes application-specific interpretation into an ordinary inventory | New product ID and different repository; no product switch in core. |
| Artifact / channel writer | Accepts selected inventory or existing artifact and emits target material | Read back through a separate parser or native tool; check intent and identity. |
| Observation / owner / resource provider | Normalizes native facts; separately approved effects only | Real positive fixture plus inaccessible, ambiguous, stale and interrupted states. |
| Shell kit | Presents snapshots, returns intents; third-party or stock | Same semantic outcomes, required disclosures, keyboard, terminal, localization and accessibility evidence. |
| Host binding | Calls local C or framed client operations | External compile, same receipts, cancellation boundaries, no allocator or exception crossing. |

A new port stays outside the repo until useful upstream. First use a neutral sample in the consumer's repo. Test a second materially different target. Add a new role only when semantics differ. No edits to existing stock OS switch lists for ordinary external adapters. Ship a small versioned source description with allowed files, includes, compilation inputs, definitions, transitive dependencies and notices. Derive adapters or check their agreement rather than maintaining separate inventories. No ambient discovery or build-time downloads. The host binds the approved closure and selected guarantees at plan time.

## 3. Oldest sufficient, newest necessary

Select the **smallest transitive deployment requirement** that meets the operation's correctness, support and resource contract. Apply this to each component and delivered combination. Use the oldest appropriate language subset across the intended supported set. Use a maintained compiler, SDK or interpreter where available. Old syntax is not a request to ship an obsolete runtime. A higher floor needs a named benefit: required system integration, removal of a correctness hazard, less maintained duplicate code, a quantified lower cost or a target-provided runtime. Do not spend an extra dependency just for author convenience.

Compare at least the incumbent and the simplest credible alternative. If two satisfy the need, prefer the implementation directly reused by more supported consumers. Keep an alternative for a distinct target only with ownership, shared semantics and a measured reason. Do not lower a language number if the result needs extra compatibility libraries, loses guaranteed operations, introduces fragile hand-built primitives, or raises the actual loader floor. Check the downstream dependency graph before and after.

For every artifact record **separately**:

- source dialect and extension rules; minimum compiler and build-tool features;
- required library functions, frameworks, OS APIs, imports and loader; CPU, instruction set, byte and pointer model, calling convention, ABI and supported cross-boundary ownership;
- oldest actually executed configuration, modern regression configuration, build host, target and qualification host; state whether each cell is required, compiled, linked, loaded, exercised or supported;
- evidence for the reason to raise any minimum, comparison data, affected consumers, alternate route and retirement criterion. Reject an accidental new import, compiler default or package dependency that raises an existing supported floor.

| Component | Starting choice | When to choose differently |
|---|---|---|
| Portable views, checked sizes, component and owner rules, reducers, eligible transition and verification logic | ANSI C89 / ISO C90 intersection. Explicit bounds, caller memory or budgets, no dependency on a hosted OS. | If the target cannot satisfy required representations or a safer supported primitive is necessary, use a profiled implementation. No assumption of 8-bit bytes, ASCII, flat pointers, 32-bit int or 64-bit long. |
| Wire, archive and durable records | Explicit schema and codecs. Specify octets, byte order, overflow, decoding and unknown required fields. | Use tested library or a typed alternate implementation where the target cannot express the common codec. Never persist C structures, host pointers or local lookup keys. |
| Public client | Opaque handles or lifetime-bound values; plain C where ABI is compatible. | Framed local sidecar for incompatible ABIs or isolated services. Version schema, process protocol, local ABI, receipt, provider and UI contracts independently. |
| Hosted engine and OS interaction | Existing C++17 as measured reference; no automatic 17 requirement for the new portable library. Use native C where sufficient. | C99/C11 for a named need; modern C++ or memory-safe code for appropriate hosted work. Avoid an open-ended language matrix. Avoid crossing a DLL boundary with mismatched heaps or exceptions. |
| GUI / terminal | Native toolkit and its earliest adequate supported language and framework. Win32 C, WinForms C#, Qt C++, GTK C, AppKit Objective-C, Swift where appropriate. | Toolkits, visual variants, runtime floors and OS support are separate decisions. Editable VS, Xcode or toolkit resources remain native. No generated universal pixel layout. |
| Builder and development automation | Existing Python modules and platform tools; use the lowest adequate supported APIs per shipped tool. | A dependency-free native builder profile may warrant a separate host implementation; a Python-only test never imposes Python on a target. Pin CI separately. |

### Building and proving the variants

1. **Choose the role and artifacts first.** Resolve required semantics and supported guarantees. Choose one implementation per role and target; reject collisions and unsupported required features. Source kit, library, service and installer are different outputs. Avoid a cross-product of build flags.
2. **Use CMake as an integration layer.** Set required dialect and extensions per target, private compile options unless headers require them. Declare only used languages. Clean standalone C targets cannot call the top-level C++/Python project. Provide explicit source lists and a compiler recipe for targets without CMake. A source consumer and a binary consumer exercise the same interface.
3. **Separate host and target.** Run generators and authoring tools on the build host. Use an explicit target toolchain, sysroot, compiler and dependency roots. Do not try to execute a target binary during configuration unless an approved execution environment is provided. Cross-build evidence is compile/link only. Run loader, layout, state and native acceptance on the actual profile. Use original toolchains or emulation where required and record what they cannot demonstrate.
4. **Export and relocate.** Install to a temporary prefix, move it, remove staged producer source and build tree, then configure outside clients using only that prefix. For a prepared source export, remove everything not in the manifest and use the documented plain toolchain recipe. Inspect public headers, symbols, startup imports, notices and compile/link maps. Compile the same tiny consumer before and after changes. No private include fallback, optional runtime or implicit global toolkit.
5. **Constrain alternatives by results.** Reference vectors use independent expected facts, not another call into the implementation under test. Compare actions, error classes, state transitions, preservation and visible disclosures. Permit native path, rendering and packaging differences but record losses. A second source language is a binding by default; a second solver is a last resort. Retain two implementations only when needed, and test both against the same vectors.

For portability, share POSIX mechanisms only when actual guarantees agree. An AIX fileset can have different legal transitions from a Debian package. Bind a Solaris package to its image. Test aliases, short names and media changes for DOS. For record-oriented storage use typed allocation and encoding, not merely path concatenation. A custom OS can export media first, then add a reader, planner, owner, recovery and a renderer as separate contributions. A tiny device may execute a host-prepared plan only after verifying the required local preconditions. Do not imply unsupported semantics.

## 4. The installer can be absent, damaged or busy

The host resolves immutable resources, project input, staging, outputs, preferences, scratch, installation records, cache, integration and independent rescue material exactly once into explicit locations. Unknown or missing required storage is a reasoned refusal before effects. The current directory is not authority. Permit a read-only tool, explicit output, no home, no registration and offline use for the local subset. Do not silently create a global preference file. Make optional PATH, shell completion, shortcuts and file associations separately owned registrations. Remove only if still ours.

Default to a relocatable builder and project-pinned SDK. Use a small source/static library for selected embedded code, or a private shared library where its ABI and deployment are controlled. A local process is a credible third integration when no program linkage is wanted. Global developer discovery is optional. A system runtime belongs to an explicit package owner with compatibility, dependency tracking and servicing. It must not be overwritten or removed by one unrelated application. A held shared runtime can defer removal. Two project pins and a portable sibling must survive replacement of the default launcher.

Use one self recipe per supported projection, ordinary component roles, optional tools, headers, libraries, developer assets, shell kits and documentation. Use no second installer language. A bootstrap compiler creates the initial finished bytes. A portable builder emits its own product like any other. Build twice from fixed inputs, compare selected unsigned content and independently verify any native transformation or signature. Never require the last working installed tool to make its own recovery path.

| Gate | Work | Evidence required before making that claim |
|---|---|---|
| CZ0 | 03 | Clean seed with no installed USK or recursive bootstrap, pinned inputs, dependencies and rebuild directions. |
| CZ1 | 10 | Relocate, rename, read-only tools, no implicit state, different cwd, help/build another app. |
| CZ2 | 11 | Use public commands and the ordinary project schema; reauthor identical unsigned content from a relocated self-package; separately inspect bytes. |
| CZ3 | 22 | Native owner installs, replaces, restores and removes USK. Verify real status and independent files. No invented second owner. |
| CZ4 | 16 | USK-owned ordinary per-user install of itself **and** unrelated product, no special branch. Exercise install, run, damage, verify, repair and removal. |
| CZ5 | 17 | Mapped/in-use files, failed handoff, missing application, interrupted update and restart. Independent recovery without a working installed copy. |
| CZ6 | 24 | Remove builder, exercise resulting installer and maintenance elsewhere. Preserve two pinned projects, portable sibling, foreign edits and independent application. |
| CZ7 | 26 | Rehearse prior accepted media or a declared first-release fixture, next install, changed journal/ABI, offline recovery and withdrawal. |

CZ labels refer to the report, not a dependency chain. Native delegation and own-writer tests do not substitute for each other. Tie evidence to exact inputs, bytes, implementation, ABI, OS and volume. At handoff distinguish partial, unsupported, refused, pending, unknown, recovered and verified completion. Until those tests exist the result is a study, regardless of which branch contains it.

For self-maintenance first identify the precise instance, owner and authority. Delegate where required. For an owned instance stage a verified worker outside the replacement set and enough recovery material. Bind the handoff to the exact parent, operation, scope and reviewed plan. Quiesce leases, recheck state, then switch using qualified primitives. Reconnect to the durable operation after client loss, re-observe unknown effects, run a non-elevated health check and independently verify. Never rewrite the sole working rescue copy or immediately discard the predecessor. Disclose any irreversible migration before a new decision. Cleanup waits for terminal evidence and all leases.

## 5. Change the code in this order

1. Characterize current ABI, operations, resources, negative fixtures, recovery costs and exact artifacts. Compare whole journeys, including private modules and generated code. Do not optimize the line count of a façade. Keep the 120-second regression contract and correlate observations with a terminal response.
2. Build one pure leaf and export it. Compile the existing stock test, an outside consumer and a direct source example. Make the dependency guard prove the closure, not just the directory name. Next extract owner observations and review, then plug in two heterogeneous readers using a public experimental contract.
3. Give the ordinary author a standalone entry point. Preserve deterministic v1 bundles and behavior. Implement checked, signed resource intent and target-specific projection in a new contract. Factor native primitive mechanisms only after characterizing their failure distinctions; keep independent verification. Delegate maintenance and tested upstream libraries indefinitely where they remain the better technical choice.
4. Move product-specific parsing and business decisions downstream. Remove inactive exports, duplicate routing, old packaging lists and private stock-client access when an independent successor and migration or explicit legacy refusal exist. Build from outside the workspace. Never install a second uncoordinated writer. Maintain a read-only v1 comparator for retained data until disposition.
5. Close the Windows regular user route, independent maintenance, optional native delegation and two clients using the same shipped protocol. Prove user choice, scope changes, cancellation, human accessibility and backwards compatibility with the world before adding another platform. Put the designer after native clients, round trips and external authors.

Measure component closure against vertices and edges; separate constraint search. Account for entries, key comparisons, total expanded bytes, repeated passes, transient allocator and stack, spills, temporary and retained disk, handles and loading costs. Distinguish format bounds, host limits, supported limits and operator budgets. Exercise cold and warm runs and interruption at scale. An input cannot increase an authority or host budget. Count global rescans per effect, bytes after client disconnect and time to actual reply. Avoid caching mutable facts across an invalidation boundary. Cut complexity by removing work or dependencies, not by relocating unmeasured code into generated data, helpers or a vendor library.
