# Universal Setup 2.0 | Portability, public extensions and customer zero

**Technical decision report • 28 December 2026, Melbourne**

Evidence base: [dev at 1d8a02c](https://github.com/Julesc013/universal-setup/tree/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d). Companion: the runnable Customer Zero study, SHA-256 `9e80ec8721f9c79118263dffa33e5d650e891a94e3f793121bb167be9f4efa05`. Findings describe this revision and these trials. Designs, product names for proposed components, acceptance criteria and priorities below are recommendations, not shipped interfaces.

## 1. Decision

**Universal Setup should work before it is installed, install itself when asked, and remain recoverable when its installed copy is missing.** Make self-delivery a release test, never a prerequisite to build the first package. Require a second application built with no knowledge of USK, and a third-party-style client built entirely from exported materials.

Rebuild the connections first: how a host discovers its resources, how a product is described, how a plan is produced, how an owner acts, how a client joins, and how the result is proved. Keep working implementations as candidates behind those boundaries. Do not freeze an all-purpose plug-in interface or translate every file into C first. The useful promise is that a new contributor can add an ordinary port **without forking the system, taking a dependency on private headers, or reimplementing policy**. A novel kind of resource or failure can legitimately require a public contract change.

### The design constraints that pay for themselves

1. An application sold in an installer owes USK no runtime dependency. Make the same true of USK's own authoring tools: they must work without a running USK service.
2. First-party and outside clients use the same supported interfaces. Treat a private workaround used by a stock client as a missing contract or a responsibility in the wrong process. Keep implementation internals private. Publishing an interface is separate from approving code for privileged execution.
3. One owner per mutable resource at a time. Names, icons, channels and UI selection give no right to rewrite another owner's files.
4. All fallback is explicit in the plan. Switching presentation can be harmless; changing scope, owner, preservation, reliability, online requirements or affected instances is a new decision.
5. Make a capability small enough to test separately. A target can produce media before it can execute code there; it can detect before it can repair. An unsupported action must return a reason before it mutates anything.
6. Support is a tested tuple of host, target, owner, resources, operation, prerequisites, deployment policy and guarantees. Never advertise a platform solely because a compiler accepted it or a string was added to a manifest.

## 2. What exists in the checkout

| Question | Finding and evidence |
|---|---|
| Can I run something from a clone? | Yes. Under a compatible host Python, the source [author](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/tools/usk_bundle_author.py) with its sibling modules can build and inspect bundles; this was exercised. The native project needs configuration and compilation. The checkout is not a complete portable installer distribution. |
| Can I install an SDK into a directory? | Yes. [Build setup](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/CMakeLists.txt#L4-L17), [source identification](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/CMakeLists.txt#L382-L432) and [export/install rules](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/CMakeLists.txt#L445-L501) distinguish a source build from packaging. CMake 3.21, C, C++17 and Python are relevant to the native development build. An SDK prefix is developer material. CMake placing it there does not demonstrate a USK-managed installation. |
| Can a consumer already link? | The [consumer fixture](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/tests/sdk/consumer/CMakeLists.txt) supports source and installed consumption. The existing SDK is 1.0.0 with a v1 C boundary. It provides Headers and build-dependent CoreStatic/CoreShared targets in UniversalSetup::. The [package test](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/tools/cmake_sdk_conformance.py#L247-L285) exercises relocation. CI logs for [Win32](https://github.com/Julesc013/universal-setup/actions/runs/52218220246/job/161477741276), [Windows x64](https://github.com/Julesc013/universal-setup/actions/runs/52218220246/job/161477741649), [macOS](https://github.com/Julesc013/universal-setup/actions/runs/52218220246/job/161477741606) and [Linux](https://github.com/Julesc013/universal-setup/actions/runs/52218220246/job/161477741637) show workspace, static, shared and combined checks passing in each lane. This is CI evidence, not a new local four-OS build or proof of all advertised installation operations. |
| Can outsiders rebuild all stock clients using the export? | No such proof. [usk_machine](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/CMakeLists.txt#L503-L528) has private command, base and package paths plus Windows publisher coupling. It is not installed as part of that SDK export. Distinguish a service implementation that needs private internals from a replaceable application client that should not. |
| Is self-maintenance specified? | Yes: [USK-R-BROKER-003](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/spec/security/privilege.md#L21-L48) and [acceptance](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/spec/verification/acceptance-cases.json#L2388-L2405) address damaged and in-use material. The [inventory](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/docs/architecture/specification_implementation_inventory.v1.json#L1105-L1134) records the implementation gap. The [2.0 plan](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/spec/plan/foundation.md#L189-L205) separates a host's own servicing from managing other products. These are starting points, not end-to-end evidence. |
| Are native front ends complete? | No. The [native kit work](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/apps/gui/README.md) is design and editable studies. The [roadmap](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/docs/roadmap.md) targets 2.0.0; 1.1 is historical. The work below is separate from [promotion #324](https://github.com/Julesc013/universal-setup/pull/324). |

To try existing source without the companion: from a trusted checkout run `python3 -E -s -S -B tools/usk_bundle_author.py --help`. A single copied .py file is not the tool: sibling imports matter. By contrast, the study zipapp includes those imports and runs under `python3 -I -S -B`. No supported minimum Python version was established by these two interpreters.

## 3. Experiments performed for this report

### 3.1 Self-packaging without installing

The study assembles three pinned USK Python modules and the upstream license with a new, small dispatcher. The dispatcher only chooses the authoring or selection entry point and reports study identity. Its zipapp is **41,999 bytes**. This size excludes the Python interpreter, library, OS, recipe, outer license and any native runtime. The raw author first packages the completed zipapp, license and ordinary v1 project. The harness extracts just those three expected entries after checking names and bytes. It deletes the seed directory.

The relocated copy, started from a different working directory and isolated from site packages and the source directory on its import path, builds itself again. After selection, re-inspection and another relocation, the next generation reproduces the unsigned pair. The same pair was also obtained with the second interpreter. The tools also package an unrelated two-component product. The working and input directories are checked for residue. A Unicode and whitespace host path worked. That does not imply unrestricted characters in destination names.

| Item | Observed SHA-256 |
|---|---|
| Dispatcher + original authoring modules + license (pyz) | `c6cc197425cb197b5a9a53cc9daefa673d4601e04e961e856ea9e16988d82f12` |
| Self payload | `b97fd1e5993f3fbfa656d2665cc0c889660b2ddca136d601691215848e933346` |
| Self manifest | `f1c361b91d568521b85c7f5f7bc38c9cdca15bf1adc204fef5c0bde5e32f4365` |
| Separate product, full payload | `2cc2db95f4494291febb6761c24496eed5708223d371249f7ec543153dbedbe6` |

This proves repeated packaging of finished files in a small case. It does not show that USK builds its own source, has a self-contained runtime, or can safely replace its own live executables. The [Python zipapp documentation](https://docs.python.org/3/library/zipapp.html) describes the interpreter dependency. The Python harness is a short bootstrap recipe, not a second product compiler.

### 3.2 Installation by a real independent owner

On Debian 13 x86-64 as a non-root account, the study created a temporary alternate root and package database for dpkg 1.22.22. Only test-owned files are targeted. An external packaging harness translated the verified payload into a tiny data-only DEB; there are no package maintainer scripts. The OS interpreter outside the alternate root runs the installed tool. This is a controlled delegation test, not a complete Debian distribution or a clean OS with only the package's declared dependencies installed.

| Transition | Independent observation |
|---|---|
| Install wrapper 0.0.1 | dpkg reported installed, exact three files, installed tool repackaged its own release. |
| Upgrade to wrapper 0.0.2 | Installed 0.0.1 packaged the next prepared tool; dpkg upgraded it. New bytes, installed status, unrelated file and self-package verified. |
| Lose installed tool | Test removed its own installed pyz. Reinstalling from the intact external DEB restored it. Verified installed bytes and repeated self-package. |
| Remove | dpkg no longer reported an installed fixture, the unrelated file remained intact and the independent portable copy was unchanged. |

The “versions” alter the wrapper and its receipt inputs, not the upstream USK revision. Reinstalling the DEB is the **repair mechanism of this experiment**. There was no interrupted transaction, cross-version engine migration, restart, privilege handoff, cryptographic release process or USK-owned recovery. An alternate root is not a security isolation boundary. See Debian's [dpkg](https://manpages.debian.org/trixie/dpkg/dpkg.1.en.html), [dpkg-deb](https://manpages.debian.org/trixie/dpkg/dpkg-deb.1.en.html) and [dpkg-query](https://manpages.debian.org/trixie/dpkg/dpkg-query.1.en.html). Source and observations: lab/customer_zero.py and lab/results/customer.json.

### 3.3 One inventory, several outputs

The separate example has a required command and optional documentation. Current [authoring](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/tools/usk_bundle_author.py#L110-L183) and [selection](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/tools/usk_bundle_selection.py#L181-L228) built and inspected two target variants, one named for Debian and one imaginary. The same payload digest appeared for both; only a target label had changed. Then each selection was finalized and checked by the original selection tool. External format writers consumed verified artifacts. Independent readback checked paths, membership, content, mode and relevant control fields. Each was built twice and compared within this environment.

| Output | Core | Core + help | Writer |
|---|---:|---:|---|
| Portable tar | 10,240 B | 10,240 B | Python fixture writer; archive record padding masks small differences |
| DEB | 20,672 B | 20,672 B | External adapter + dpkg-deb |

This is evidence for a public build boundary. It is not a shipped DEB backend or a Debian policy compliance test. The example wasn't installed. Two design defects for broader use surfaced:

- The input command was 0755 but [authoring](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/tools/usk_bundle_author.py#L254) and [selected ZIP emission](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/tools/usk_bundle_selection.py#L91-L103) use 0644. The fixture carries a separate mode map to prove the missing information matters. Put role, execution intent, destination policy and allowed attributes in the verified **resource contract**, bound to the selection. Never make an unauthenticated side file authoritative or infer permissions merely from the builder's working tree.
- Changing an unrequested variant's destination to `bin/café` caused the Debian build to refuse with “invalid bundle path”. The restricted v1 namespace is defensible for v1. In v2 validate syntax, identity, source confinement and common invariants globally. Check representation, encoding, reserved names, aliasing, case and collisions per requested projection. Offer “lint all targets” and require it for the exact release set. Don't silently discard inputs or normalize two resources onto one target.

### 3.4 One small rule, two radically different readers

The lab compiles a freestanding C90 ownership preview for x86 32 and 64. GCC 14.2.0, -Os, no undefined symbols, object text columns 503 and 636 bytes respectively. This excludes readers, executable startup, trust, plan storage, file access, strings, OS and runtime. It is not a measurement of installer footprint. The 32-bit result is compilation only.

For the native functional run the harness compiled the rule once, deleted the staged implementation, and linked a C reader and a separately built C++17 reader with the same public study header. The first consumes actual dpkg-query output from a synthetic database; the second decodes a synthetic 80-byte EBCDIC CP037 record. There were **32 passing cases**, including an unknown result, a partial state, conflicting claims, a changed expected owner, invalid contract size/version and a work budget. An absent Debian record can have an empty version; adapting that observation belonged in the reader. No z/OS, DOS or proprietary OS was executed.

This two-pass example costs O(P) operations over a supplied ordered list of P sources plus the actual cost of observing them, with O(1) auxiliary rule storage. It relies on the host for exact identity, valid memory and complete source enumeration. It uses host-local numeric keys and compatible compiler ABIs; neither native pointers nor unsigned long are a portable wire format. The code intentionally has no authority to apply changes. For production, collect asynchronous, time-bounded observations separately, then supply an immutable fact set to a pure reducer. Preserve all reasons, rather than collapsing several failures to one code as the toy does.

All studies were written in one investigation. They demonstrate technical separation, not usability by independent outside authors. Reproduction instructions, source, synthetic records and result JSON are in the companion kit. The final archive was reopened in a fresh Unicode path and its documented quick-start commands rerun.

## 4. Where to cut the code

An audit of Git-tracked runtime .c, .cpp, .h and .hpp paths counted 160 files. Of 86 outside runtime/platform, 33 contained a total of 142 matching preprocessor directives for selected OS macros. Of those, setup accounted for 108, base 32 and command two. The transaction session had 36, and usk_lifecycle.cpp had 22. The script and raw per-path results are in lab/audit.py and lab/results/audit.json. This matches individual directive lines; it misses indirect wrappers and other macros and includes legitimate conditional integration. It is a locator for review, **not 142 defects**. Measure progress by what a clean consumer actually compiles, links and loads.

| Evidence | Decision | How to tell it worked |
|---|---|---|
| [Kernel dispatch](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/runtime/setup/kernel/usk_api.c#L474-L514) enumerates nine named commands for one publisher. [Endpoint factory](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/runtime/setup/kernel/usk_api.c#L604-L639) validates a specific service name. | Keep the v1 bridge intact for comparison. In v2 describe each operation once: required observation, authority, preconditions, output, replay policy, request budget and suitable transport. Put endpoint syntax inside the Windows client. | The same operation fixture enters from a stock client, custom client and test transport with identical required facts and reasons. Unsupported operations cannot reach a writer. |
| [Record I/O](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/runtime/base/usk_record_io.cpp#L268-L290) and [transaction](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/runtime/setup/transaction/usk_transaction_session.cpp#L402-L426) contain variants of the platform-specific move-without-replacement primitive. | Extract a narrow operation returning normalized facts and native diagnostics. Preserve each caller's validation, retry and recovery policy. Don't unify unlike preconditions. | Existing target, cross-volume, access denied, unavailable primitive, success and indeterminate completion have distinct tests. Unsupported no-clobber never becomes check-then-overwrite. |
| [Windows fallback](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/runtime/setup/transaction/usk_transaction_session.cpp#L342-L354) passes REPLACEFILE_WRITE_THROUGH. [Microsoft](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-replacefilew) lists it as unsupported. The [native branch](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/runtime/setup/transaction/usk_transaction_session.cpp#L856-L872) takes a distinct path. | Audit precisely which profile reaches the call. Separate atomic visibility, conflict exclusion, durability and recovery after interruption. Never count that flag as proof of stable storage. | Trace the selected path, test replace versus initial create and validate crash outcomes per supported filesystem. This observation does **not** prove data loss or explain the CI timeout. |
| [Public-looking platform interface](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/include/usu/usu_platform_iface.h) and [capabilities](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/include/usu/usu_platform_caps.h) vs [SDK packaging checks](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/tools/sdk_package_check.py#L127-L133). | Don't publish a thin, unimplemented catch-all interface. Mark private, remove if unused after reverse-consumer checks, or derive a replacement from two working implementations. | A new reader builds with only installed public files. Compatibility errors are deterministic and have tests. |
| [Directory validator](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/tools/structure_policy_check.py#L82-L100) enumerates packaging families and GUI locations. | Keep rules for what ships upstream. Permit external roots via explicit manifests and a separate conformance command. Validate identities, dependency direction, provenance and declared roles. | Building an external Solaris reader requires no change to the repository's OS list. Inclusion in a supported distribution still requires review. |
| [Existing provider spec](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/spec/providers/host.md) and [capability rules](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/spec/model/capabilities.md#L30-L54) already distinguish capability, registration and guarantees. | Implement the smallest missing seam. Keep an explicit frozen registry, pinned provider selection and refusal when guarantees are absent. | A provider disappearing or changing between plan and use requires re-observation; ordering registrants differently cannot change an ambiguous choice. |

The [Linux rename manual](https://man7.org/linux/man-pages/man2/rename.2.html) documents filesystem-dependent no-replace support; [fsync](https://man7.org/linux/man-pages/man2/fsync.2.html) distinguishes file from directory persistence. One portable API named “safe_move” would hide exactly the distinction the callers need.

### Keep, replace and retire

**Keep** the v1 comparison corpus, exact manifest and package checks, component closure and selection receipts, bounded archive handling, recorded interruption cases, error evidence and OS integration with demonstrated value. Keep useful C++ under test while extracting boundaries. Name one behavioral reference for each transition; if a reference is wrong, pin both the observed failure and the corrected expectation.

**Replace** product-specific validators with a recorded generic inventory plus external product adapters. Product identity, data migration business rules, branding and installer recipes belong with their owners. Move the [FacMan-specific v1 parsing](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/runtime/setup/verify/usk_package_verify.cpp#L295) and [built-package schema](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/runtime/setup/verify/usk_package_verify.cpp#L452) there for new inputs. Break source compatibility at the v2 line where necessary; classify existing receipts and test media explicitly. A quarantined reader, documented clean reset for disposable fixtures, or supported migration are different policies. Never infer permission to erase unknown data from the absence of paying users.

**Retire** duplicate command lists, privileged client shortcuts, stale export stubs, mandatory assumptions about a workstation and old named fixtures only after replacements are proved. Keep historical evidence separate from active requirements. A one-time move is worthwhile when it removes a dependency; creating empty directories for every hypothetical OS is not.

## 5. A public architecture that can take a new port

The [foundation](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/spec/plan/foundation.md#L34-L70) already selects many of the correct boundaries. The change I recommend is to make them **enforceable by external build and behavioral tests**. Publish contracts where other people can add value. It is not necessary to document every private function as stable.

### Five things a project can contribute

| Extension | Input and output | What remains shared |
|---|---|---|
| Recipe, import or product adapter | Finished files or existing installer → typed product, optional owner descriptors and preservation rules | Validation, selection, author diagnostics and identity |
| Output or distribution adapter | Selected resource inventory → native package or catalog entry plus independently readable receipt | Artifact identity, pinned tools, output verification, release policy |
| Target or owner adapter | Native evidence → normalized facts; approved operation → native result and fresh evidence | Eligibility, explanation, claim conflicts, plan, session, recovery obligations |
| Shell kit or custom client | Versioned snapshot + events → revision-bound intents | Product rules, action availability, required disclosures, consent binding, cancellation semantics |
| Host integration | Embedded API, command adapter or process bridge → same session and result IDs | Ownership, compatibility, resource budgets, operation log, final verification |

A port can be a composition of existing adapters. A new Linux desktop may need only session detection, shell resources and qualification, not a new installer. A new distribution channel may need only a manifest writer. A new OS might start with offline artifact writing on a modern host. A genuinely different storage model can require a new resource type. Distinguish that from another implementation of an existing operation.

### The portable core

- Source-portable libraries: checked sizes and bounded views; logical identifiers and immutable observations; component and capability resolution; ownership conflicts; plan and transition rules; session reduction; verification predicates. They have no hidden I/O, threads, ambient clock, registry, dialogs, network, default target or secret dependency on a service.
- Host runtime: collect facts under budgets, schedule work, maintain snapshots, persist journal records through qualified primitives, arbitrate overlapping claims and offer reconnect. The reducer outputs requirements and permitted next effects. The writer executes a precise effect or delegates to the existing owner. The verifier reads fresh evidence.
- External tools and UI: native designers, package compilers and platform APIs handle the work they know. Build hosts can be different from endpoints. Neither designer output nor a project document can turn into privileged imperative code.
- A hosted and a tiny implementation should share the same canonical vectors when they cannot share source. On a constrained computer, pre-resolve a finite installation plan and verify the target's current prerequisites before use. If the computer cannot check something required, restrict that route to export, reading or guided manual installation. Give the reduced guarantee a different name.

### What an extension author receives

Ship the smallest public **porting kit** needed for each role: schemas, a generated or checked header for in-process consumers, a framed protocol definition for separate processes, reference vectors, a fixture host, mock observations, expected refusals, a sample external package and an offline conformance runner. The stock equivalents go through the same runner. Keep it buildable with an ordinary compiler and explicit source list outside the checkout.

Example of a **proposed** out-of-tree description for a read-only owner reader (illustrative, not a recognized USK file):

```json
{
  "id": "org.example.ips-reader",
  "role": "owner.observe",
  "contract_major": 1,
  "execution": "build-selected",
  "facts": ["owner.identity", "image.identity", "installed.version"],
  "effects": [],
  "unknown_policy": "inconclusive",
  "fixtures": ["empty-image", "wrong-image", "partial", "unavailable"]
}
```

This declares no production support. Its separate build lock binds implementation identity, target constraints, dependencies, provenance and conformance results. Local deployment policy approves it. It cannot grant itself write access. An implementation may be compiled into a static registry for a tiny target; a modern hosted extension can use an explicitly selected helper. No runtime discovery is required. Never load plug-ins from payloads, themes or ambient writable paths into a privileged worker.

**Versioning.** Version the logical product schema, selection receipt, process protocol, installed-state reader, extension contract, shell resources and compiled ABI independently. A contract major changes meaning or obligations. New optional fields must have defined absence semantics. Unknown required effects and guarantees fail closed. Preserve unknown optional authoring fields during editing or refuse lossy saves. Negotiate feature sets and limits at startup, bind the exact choices into the reviewed plan, and recheck before effects. Shared C source compatibility is not universal binary compatibility: local ABI profiles must specify width, alignment, calling convention, symbol visibility, ownership and allocation. Never persist a native struct or send a handle over the wire as an identity.

**Conformance.** Compile an external adapter after removing private source from the build context. Compare it against native fixtures and a deliberately incomplete second one. Exercise duplicate IDs, unsupported majors, unavailable facts, truncated data, wrong scope, exhaustion and stale authorization. Prove that adding only the external directory and an explicit build registration is enough. Once a mature role requires touching a central OS-name switch or a second resolver, treat that as an architecture regression. If there is a new semantic requirement, change the public model deliberately, add two counterexamples, migrate old inputs and keep unsupported routes unavailable.

## 6. How to deliver USK itself

### Separate development, runtime and ownership

| Need | Default delivery | Replacement and removal responsibility |
|---|---|---|
| Give a product an installer | Builder and stock packages on developer/CI host; application payload stays independent. | Owner of the generated installation. Removing the builder cannot break it. |
| Use USK anywhere on a development machine | Optional per-user command alias or launcher pointing at a versioned installation. | Remove only the registration and versions owned by this instance. Preserve other tools and projects. |
| Reproducible team builds | Project-local toolchain lock containing immutable identities; support offline acquisition. | Project picks version and upgrade. No use of an accidental global executable. |
| Integrate a small calculation or validation | Curated source files or static archive with explicit dependencies, headers, notices and a plain compile recipe. | Embedding project must rebuild and redistribute fixes. Compiling sources into the program also incorporates code into its binary. |
| Bind a GUI or scripting language | App-private shared library for an agreed ABI, or a versioned local process. | App owns its deployed library; consumers using process isolation own protocol compatibility. Validate actual search paths and binary dependencies. |
| Several processes in a managed fleet | Optional separately maintained service with a narrow client and explicit protocol compatibility window. | An administrator or native package owner controls provisioning, upgrades and retirement. |
| System library for a distro | An explicit distribution package only once ABI, coexistence and servicing are sustainable. | Native package manager owns dependency resolution. Never let one product replace or remove another's runtime. |

“Available globally” should usually mean discoverable CLI or a known SDK prefix. A CMake package is found during configuration. A dynamically loaded library must also be resolved when the application runs. A library is not discovered or made portable just by exporting build targets. See [CMake importing and exporting](https://cmake.org/cmake/help/latest/guide/importing-exporting/index.html), [Linux dynamic linker](https://www.man7.org/linux/man-pages/man8/ld.so.8.html), [Microsoft deployment](https://learn.microsoft.com/en-us/cpp/windows/choosing-a-deployment-method?view=msvc-170) and [Apple embedding](https://developer.apple.com/library/archive/technotes/tn2435/).

### One layout contract; several deployments

The same compiled tools should be promotable between portable and installed distributions **where the target permits the same bytes**. A native package may require distinct launchers, manifests, signatures or layout; record derived identities. Do not put “installed mode” into every method. Resolve these locations once at startup through an explicit deployment context:

| Location | Rules |
|---|---|
| Immutable tool, adapters, resources | Identify from verified product layout or native package context. Never assume current directory, source paths or a writable executable directory. |
| Project input, lock, output | Project paths are explicit; resolve declared relative inputs against the document. Use separate output/staging roots and reject overlap. |
| Preferences, cache, scratch | Allow a no-persistence profile, explicit portable state location or OS paths when installed. Unwritable optional preferences do not disable help. Explain nonoptional scratch requirements in preflight. No credentials in a redistributed folder. |
| Installed instance journal, records, locks | Owned by that instance's servicing system, independently discoverable from a new client. Do not store product repair truth in the builder's preferences, SDK prefix or portable directory. |
| Recovery materials | Trusted, identified independently of the installation being removed or replaced. Keep intact until terminal evidence, future repair needs and active leases are accounted for. |
| Registration and integration | Optional CLI shim, PATH entry, shortcuts, man pages, associations or services. Record who created each one, its expected identity and restoration policy. Respect replaced and foreign entries. |

**Additional check on the delivered portable study:** running as an ordinary non-root user, set each input file to mode 0444 and the containing tool directory to 0555. Confirm no write access. Set that directory as the working directory, pass only LC_ALL=C.UTF-8 in the child environment and launch the interpreter by absolute path with -I -S -B. Build into a separate directory. Rename the tool directory to a different Unicode name and repeat. Both generated the same expected pair, with all three inputs unchanged. This was a local permissions test, not a physically read-only disk or blanket no-write trace. The no-HOME check followed the kit build; the kit's main runner tests relocation, not that additional permission condition.

### Self-delivery ladder

| Gate | Requirement | Current evidence |
|---|---|---|
| CZ0 Bootstrap | A clean development host can produce the first portable seed from documented source, with no previous USK installation or network fetch during the pinned build. Retain an independent build route. | Small Python seed assembled using Git and Python. Full release bootstrap unproved. |
| CZ1 Portability | Extract, move, run without registration, build a different product. Exercise spaces, Unicode host paths, restricted environment, read-only inputs and no site dependencies. | Passed for the study authoring subset here. Repeat for the distributed native tools and SDK. |
| CZ2 Self-package | Use the same public author contract as any project, with ordinary component choices. Rebuild the canonical unsigned payload and verify independently from a relocated copy. | Passed on two Python versions for the study. Does not prove compiler or signed-bit reproducibility. |
| CZ3 Native delegation | Detect and install USK through a real package owner; upgrade, restore, remove and preserve foreign state. | Passed narrowly for an alternate-root dpkg fixture with an external interpreter and wrapper. Real supported profiles must pass separately. |
| CZ4 USK-owned setup | Use the normal per-user writer and stock UI to install the tool from zero. Build another app with it. Verify, repair, upgrade and remove. No USK-only command or service assumption. | Open. Required before claiming USK manages its own installation. |
| CZ5 Service while broken or busy | A verified independent worker or native owner survives missing installed executable, mapped library, held process, interrupted switchover and reboot. | Open. The repository lists a requirement; fresh installs do not meet it. |
| CZ6 Independence | Remove all authoring tools. Previously generated installer and uninstaller still work. Portable sibling, pinned SDKs, projects, user files and unrelated products still work. | Only foreign file and portable sibling checked in the study. Whole lifecycle open. |
| CZ7 Release continuity | Previous accepted version installs next; next reads retained records; old recovery tool refuses unknown formats safely. Rehearse rollback where admitted, offline repair and withdrawal. | Open. First release needs a supported upgrade fixture or a clearly scoped initial boundary. |

Do not compare signatures or timestamps as if two independent signing ceremonies had to be byte identical. Compare the deterministic pre-signing payload/manifest under pinned conditions, verify transformations and acceptance of the exact signed artifacts separately, and keep the seed and an independent verifier available. Two matching builds from one faulty implementation can agree on the same mistake.

### An updater must be able to disappear

1. Identify the exact instance, resource claims, owner, expected generation, principal, product channel, policy and requested change. Display them. If the native manager owns this instance, service it there. A portable copy is not enrolled by proximity.
2. Stage the reviewed artifact and compatible independent recovery material. Check trust, capacity, source, rollback prerequisites and old state readability **before** stopping the existing tool.
3. For USK-owned instances, hand the operation ID and reviewed target to a verified worker outside the replacement set. Authenticate the handoff. Allow only required operations. Establish a single writer across conflicting resources, including SDK files, launchers and shared registrations. Do not carry unchecked UI configuration across privilege boundaries.
4. Quiesce relevant leases and processes; defer, request restart or refuse if the host cannot safely replace in-use resources. Recheck ownership and context. A launcher pointer may select a verified staged generation where the platform can publish it safely. Use native servicing mechanisms elsewhere. A desktop platform may expose Restart Manager; [Microsoft documents its role](https://learn.microsoft.com/en-us/windows/desktop/rstmgr/about-restart-manager).
5. Reopen and verify installed state independently. Run a minimal non-elevated health check for the new tool. Commit the observed result. Retain predecessors until rollback and recovery obligations end. An irreversible data upgrade must be declared before consent.
6. On client loss, timeout, power failure or reboot, reconnect to a durable operation identity. Re-observe before repeating any operation whose completion is uncertain. Never self-update the sole recovery worker in place. Retire old material only after terminal status and no remaining dependency. A failed client response is not proof that nothing happened.

If a hosted application uses USK to manage other programs, use this same pattern twice: a self-installation with its own owner, and an independent client managing named external instances. Uninstalling the host does not uninstall those instances. If maintenance needs an external provider, retain a documented independent path before removing the host.

## 7. The experience the developer and end user should see

A developer chooses a goal. Most projects should need one recipe and a build command. The eventual designer edits that same recipe, previews against the same session protocol, shows diffs and reproduces the headless build. It must not become a second compiler.

| Goal | What USK should request | What it should produce |
|---|---|---|
| “I have a folder” | Identity, version, prepared files by target, role, user-data policy, scope choices and permitted integration | Preview, reproducible portable output or target setup, component inventory and maintenance route |
| “I have an existing installer” | Exact artifact, metadata, owner identity and demonstrated install/detection/maintenance behavior | Catalog entry, wrapper only by explicit choice, optional submission files; no invented silent or conversion behavior |
| “I just need WinGet” | Installer URLs, hashes and tested installer metadata | Locally validated manifests and review output. Submission and publishing are separate steps. See [WinGet manifest documentation](https://learn.microsoft.com/en-us/windows/package-manager/package/manifest?tabs=minschema). |
| “I want to build from source” | Pinned project build recipe or trusted build tool, isolated builder and required host profile | Verified build outputs passed to the normal author. Do not run developer build commands as privileged setup hooks. |
| “I want a native installer, stock or custom” | Target profile, optional presentation preferences and resource overrides | Build-selected stock shell, editable native project, or contract for an independent UI or command-line integration |
| “My app manages other apps” | Explicit instances, operation needs, authority and owner routes | Source/client/sidecar integration plus an independent installer for that host app |

### One front door rather than one giant file

A single release index can offer recommended compatible artifacts, an offline set and explicit alternatives. A web page does not reliably know the machine's exact installed state. Make final decisions using local evidence on the endpoint. Let the user see a plain-language summary such as “This installation is managed by Windows Installer for this computer. Update it using the same method.” Keep “advanced” for side-by-side, scope and explicit migration where feasible.

- **Single matching owner:** offer maintenance through that owner, even if the user arrived through another channel. WinGet pointing at an MSI and directly downloading that MSI need not create different installations.
- **Several instances:** list exact owner, scope, architecture, version, location and channel. Never guess from a similar name. Side-by-side requires disjoint registrations, services, associations and data compatibility as well as directories.
- **Partial, stale or unknown evidence:** distinguish “not visible” from “not installed.” Offer diagnosis, repair through the owner or a safe refusal. Do not adopt an unmanaged directory because it resembles a product.
- **Method change:** support a named direction only. Verify data export, available space, source-owner removal or transfer, destination activation, failure/rollback boundaries and postconditions. Keep the source recoverable until cutover, or explain the irreversible point and request a new decision. No generic uninstall-then-hope.
- **New context:** elevation changes principal or the list of visible users; refresh the plan. A user-only prohibition or machine-only requirement beats any UI default. Automation cannot skip unresolved choices.

### Native presentation: what belongs where

The [shell strategy](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/spec/plan/shell-kits.md) should become a tested public client kit. A **shell** is working native code and design assets. A **variant** specializes that shell's appearance or interaction for a product or era. A **build profile** picks eligible outputs; it does not implement a UI. A **session** expresses facts, consequences, actions and results, never a fixed pixel layout or universal widget catalogue.

- Design Win32 resources in a suitable resource editor, WinForms in Visual Studio, AppKit in Xcode, GTK with native resources and Qt using its UI tools. Keep source and native assets editable, with generated artifacts separate. Give third parties a minimal controller and sample snapshots. Stock prebuilt kits can save non-native authors from installing every SDK where licensing and reproducibility allow.
- Use system controls, fonts, navigation, accessibility and scaling by default. Add a specific XP, Vista or Windows 7 design only when it adds a demonstrated benefit and runs on that verified target. A visual variant cannot lower a runtime's OS floor. Prefer a compatible resource/build path; use an original IDE or isolated legacy VM only where it solves a measured incompatibility. Record exact compiler, APIs, runtime, OS image and native acceptance.
- CLI, linear terminal, full-screen TUI, GUI and custom clients render the same review. A client sends intent tied to a snapshot revision; the host rechecks the decision. Test keyboard, noninteractive pipes, focus, resize, display scaling, high contrast, screen readers, cancellation, long translations, plural forms, right-to-left layout, offline recovery and technical diagnostics. Use stable message IDs plus typed facts; never parse localized text to recover a result.
- Prefer the native package owner's own interaction where required. A package's native UI may not be freely replaceable. Do not wrap a manager merely to show a second wizard. Kit improvements can be released independently, but a signed installer already in a user's hands changes only through a separately identified, validated new artifact.

## 8. Buying, reusing and porting

### Borrow proven designs without forcing their runtimes everywhere

| Precedent | Reuse the idea | Limit |
|---|---|---|
| [SQLite VFS](https://www.sqlite.org/vfs.html) and [versioned interface](https://www.sqlite.org/c3ref/vfs.html) | Built-in and alternative OS implementations use a defined contract. Make incompatible locking or durability semantics explicit. | It does not turn unrelated package owners into interchangeable filesystems. Do not copy the whole table. |
| [Zephyr modules](https://docs.zephyrproject.org/latest/develop/modules.html) | External roots and accompanying tests can add target knowledge without a core fork. | Do not require that build system on every endpoint. |
| [Terraform provider protocol](https://developer.hashicorp.com/terraform/plugin/terraform-plugin-protocol) | A versioned process boundary makes independent implementation languages practical. | Do not require long-lived daemons, gRPC or a network stack on small targets. Process isolation alone is not authorization. |
| [Pinned zlib subset in this project](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/external/zlib/README.md) | A useful upstream implementation can stay private, pinned and replaceable. | Each redistributed component needs provenance, update responsibility, license path, regression cases and target evidence. |

### Own the distinctions that are unique to USK

Own identity and ownership rules, component selection, compatibility checks, policy, typed plans, review and refusal semantics, state transitions, evidence and the external conformance suite. Delegate OS package mutation, privilege prompts, platform signing, trust stores, compression, cryptography, text shaping, native controls and accessibility to suitable maintained implementations. Use native build tools or tested libraries where their format and distribution rules fit. A project that cannot bundle an SDK may invoke a separately installed author tool on the build host. Do not put its entire ecosystem on the endpoint.

A dependency can be permanent. Do not set a standing goal of eventually replacing all third-party code. Replace it when maintenance, fitness, support floor, measurable cost, license terms or missing semantics justify a change. Record upstream identity, allowed use, boundary, patches, notices, test corpus, servicing owner, exit route and release impact. Compare candidates on identical inputs including failures. A replacement needs evidence for the edge cases the old dependency already handled. Prefer one good implementation per need rather than maintaining many optional backends “just in case.”

### Language policy

- C89/C90-compatible, checked, data-oriented code for narrow source-portable functions where the benefit is real. Keep lengths explicit. Check conversions at the edge, test allocator failure, and avoid mandatory threads, locale dependence, globals and unbounded recursion. Set minimum properties for each ABI profile. A C90 compiler alone says nothing about byte width, encoding, alignment, large-file support or available address space.
- Existing modern C++ for functioning hosted code where ownership, containers or platform integration simplify correctness. A stable C entry point does not imply a runtime with no C++ dependencies. Check the link map of a real tiny consumer. Adopt another implementation language only for a concrete reduction in risk, cost or duplication with a maintainable toolchain.
- Python is appropriate for a portable developer trial, test tooling and isolated build adapters. A supported no-prerequisite tool should have either a qualified native binary or an explicitly packaged interpreter and its footprint. Avoid embedding Python into every generated installer. A product's choice of a C# shell should not require the C runtime core to speak .NET.
- Use native UI languages and editors when they improve fidelity, tooling or accessible behavior. Offer a thin C binding for stable local calls and a bounded process interface for other languages. Binding code converts values, lifetimes and errors. It must never decide how ownership or rollback works.

### Concrete port tests

| First contribution | Reusable work | New facts and disqualifiers to test |
|---|---|---|
| Another Unix-like system or BSD | POSIX path and file primitives only where the guarantees agree. Reuse planner, session and journals where the storage contract is met. | Filesystem and mount behavior, package authority, native registration, shell and ABI. “Unix” cannot certify all filesystems. |
| Solaris IPS | Owner observation, claims, status and delegation flow. | Bind package to the right [IPS image](https://docs.oracle.com/cd/E23824_01/html/E21802/ghqhm.html). Never infer the running image from a package name alone. Start by detecting only. |
| AIX installp | Owner protocol, selection, plan review and observation. | [APPLIED and COMMITTED](https://www.ibm.com/docs/en/aix/7.1.0?topic=l-lslpp-command) have different reject semantics. Expose native state and admit only the legal transitions. |
| DOS, OS/2, early Windows or classic Mac | Cross-built resource manifest and deterministic selection, possible small reader or linear shell. | Encoding, short name collisions, memory model, media swaps, required runtime, process model and recovery medium. A reduced install is a separately named profile. |
| z/OS or a record store | Logical identities and effects, inventory and review rules. | [Records and data sets](https://www.ibm.com/docs/en/zos-basic-skills?topic=set-data-record-formats) may need qualified record format, naming, padding and character conversion. Preserve binary data. A POSIX-path-only abstraction cannot represent all targets. |
| A new OS or no dynamic linker | The same conformance vectors and selected static components, or just target data for a native tool. | Prove the capabilities actually present, including failure modes. No assumption of pipes, filesystem hierarchy, central administration or privileged service. |

**Contribution workflow:** develop an adapter in the consuming project first with a neutral fixture. Extract a reusable contract only where necessary. Prove it against a second consumer or mismatched target. Offer the generic adapter and tests upstream or independently. Keep product-specific data, policy and release pins downstream. Acceptance by USK is optional for use through its public interface; qualification is mandatory to claim support in its release matrix.

## 9. Keep the work small enough to prove

### Cost model and failure budgets

The aim is bounded work appropriate to a real target. These are **design goals**, not claims about the current engine. A global maximum can make a small profile reliable; a silent arbitrary ceiling in every profile can make a platform unusable. Separate structural format constraints, machine-representable values, tested release limits, operator budgets and untrusted-input caps. Name each limit, give units and source, report required versus available values, and fail before effects when the plan cannot fit. An input cannot raise the host's limits.

| Work | Target behavior | Measure or break |
|---|---|---|
| Components V and dependencies E | Compute closure with visited IDs in O(V + E) after indexing in a simple explicit graph. Complex alternative constraint solving is a separate bounded problem. | Chains, cycles, duplicate edges, conflicting choices, missing targets and depth. |
| N files, B bytes | Build one indexed inventory. Sorting O(N log N) comparisons plus key lengths; stream B bytes per required pass, count decompressed size. Use bounded external sort or spill for large inventories. | Peak working set, stack, temp writes, expanded bytes, handles, file count, long common names, free space on each volume. |
| Claims and owners | Pre-index by trusted owner, root and resource identity. Batch observations; avoid spawning a process per file. Preserve unknown, conflicting, stale and incomplete facts. | Work, bytes and native calls for each owner. Wrong scope, withheld facts, case aliases and changed generation. |
| Journal J and changed state Δ | Index validated records once within a valid observation epoch. Replay the required suffix if integrity and dependencies permit. Revalidate mutable boundaries. | Journal rereads, global scans per entry, hash bytes, locks, flushes, CPU/wall, cancellation and work after detach. If every entry induces a full scan, demonstrate the growth with operation counters before changing it. |
| Deployment footprint | Separate downloads, installed files, shared prerequisites, startup, steady state and peak during staging and rollback. Measure old + new + temporary + rescue material actually live together. | Empty versus large product, portable versus installed, local helper versus service, cold versus warm, slow or removable media. No universal promise from one small object file. |

**Current Windows gate (28 December 2026, 15:55:39 AEDT snapshot).** [PR #324](https://github.com/Julesc013/universal-setup/pull/324) was open and blocked, dev at 1d8a02c and main at [d0a2bcb](https://github.com/Julesc013/universal-setup/commit/d0a2bcbf1aff6beaac46b5a778fbc315ad8cf683). The [releases list](https://github.com/Julesc013/universal-setup/releases) returned no releases. Seven core jobs succeeded. The [publisher job](https://github.com/Julesc013/universal-setup/actions/runs/52218220246/job/161488549403) was in progress and steps 23, 31 and 33 had already failed: public C SDK interrupted recovery and two interrupted repair cases without the source archive. This is a point-in-time lower bound; the live job may now have more results.

For step 23 the retained [probe artifact](https://github.com/Julesc013/universal-setup/actions/runs/52218220246/artifacts/18022166985) (archive SHA-256 8655f29db704456caaf54dcb43c6c91e040587afb5780c432acad7f01691f679) recorded a deadline failure at recovery.apply without the SDK response. The [probe](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/tests/windows_publisher_public_sdk_probe.ps1#L48) specifies 120 seconds. The other two are reported here by step status, not as having the same proven cause. The preceding successful fresh path is valuable and insufficient for interrupted recovery.

**Next diagnostic:** compare matched successful and interrupted trials with the same source, compiled images, workload and profile. Record a request identity from admission through replay, verification, durable outcome, response handoff and client receipt. Count repeated work and time after client exit separately. Check cold/warm, traced/untraced and release defaults. Preserve the regression contract. An independently good final state without a timely correlated response is still a failed contract. A long-running future API may explicitly return an accepted operation with reconnect semantics; it cannot retrospectively make a timeout a success.

### First development sequence

| Change | Concrete change set | Stop condition |
|---|---|---|
| A · Protect the baseline | Capture exact recovery fixtures, event counts and a neutral counterexample. Add a pinned recipe for USK tools and the two-component independent app. | No named business logic in the new path; old v1 examples still readable for comparison. |
| B · Portable tools | Package the existing author with one entry point or equivalent; add location context, version, inspect, help, independent readback and deterministic outputs. | CZ0–2 on a clean build agent and independent archive extraction. Publish dependencies and portable limitations. |
| C · External reader and two consumers | Introduce typed observations, unknown handling, reader registry, test harness and two independently built readers. Separate the resolver and exported client. | Remove source tree from the consumer environment. Build from installed materials; prohibit accidental toolkit, publisher or platform imports in the model. |
| D · Artifact writers | Make resource role and target projection explicit. A portable writer and native writer read the same selected inventory. Import an existing installer for channel-only output. | Independent readback checks installed intent, identity, limits, component membership, mode, owner metadata and external tool version. A new output needs no alternate solver. |
| E · Ordinary setup | One per-user Windows profile with protected resources clearly distinguished from legacy laboratory service. Verified independent recovery medium. First irreversible effect only after review. | A neutral app installs and launches without a USK development installation. Verify, damage, repair, interrupt and recover, uninstall. Foreign files and data survive. |
| F · Customer zero and public parity | Install those same builder tools through the regular writer. Stage a new version, quiesce, interrupt, recover, remove. Run a native-owner variant separately. | CZ3–6 for each shipped route. Running clients, old pinned SDKs, custom UI, user and machine installations can coexist within declared policies. |
| G · Compatibility, distribution and release | Previous/next state readers and independent support media. Rehearse signing, rollback, diagnostics, support and withdrawal. | CZ7, external adoption, human usability and accessibility evidence on exact artifacts. Unsupported operations inaccessible. |

Run A's reliability investigation in parallel with the read-only work. Keep a single writer for any one instance. Treat the external fixtures as tests of public abstractions, not a reason to publish the experimental header unchanged.

## 10. Fit with the proposed release train

The [existing roadmap](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/docs/roadmap.md) and [35-item plan](https://github.com/Julesc013/universal-setup/blob/1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d/spec/plan/roadmap.v2.json) supply the stage names below. The right column is the **proposed amendment**. The study is not a repository change, Alpha, release promise or new approval to ship.

| Existing stage | Add or strengthen |
|---|---|
| 01–04 Reset | Freeze consumer evidence, prove portable bootstrap without an installed copy, allow external extension roots, baseline SDK and real loader footprint. |
| 05–10 Preview A | Pure observations and decision logic, capability negotiation, no-write custom client against the exported kit. Prove portability and expose the layout contract. |
| 11–15 Preview B | Ordinary and self recipes, independent artifact readers, prepared native writer and verified rescue path. Name the owner and recovery contract of every deliverable. |
| 16 Alpha A | First external per-user installation plus customer-zero installation. Either can be serviced after the builder disappears. |
| 17–18 Alpha B | Interrupt every admitted transition. Handle in-use updater, rollback, generations, old media and cleanup. No loss of a separate project. |
| 19–21 Alpha C | SDK source/static/shared/process, CLI, machine, TUIs, Win32 and independent client. Build the stock client from installed public artifacts. |
| 22–24 Alpha D | Narrow MSI, channel and cross-method scenarios. Second real owner, second port and an independent contributor using public documentation. |
| 25–27 Beta → RC → supported 2.0.0 | Freeze the declared set. Reproduce the exact materials, examine costs and user acceptance, prove self-servicing and independent recovery, publish and support only those accepted. |
| 2.0.x / 2.1 | Maintain the admitted set; extend Windows owners, MSIX, WinGet, optional service and directed migrations. |
| 2.2 / 2.3 | First named Linux environment and owners; macOS app, DMG/PKG and AppKit. Individual target evidence. The Debian study is an early counterexample, not a jump to 2.2. |
| 2.4 / 2.5 | Acquisition, mirrors, catalogs, source builds; advanced SDK, enterprise control and isolated extensions. Keep recovery available offline where promised. |
| 2.6 and specialty tracks | Designer after two working native clients and external authoring experience. Historical and specialist targets enter by tested profile; no all-platform release barrier. |

There is no reliable release date from these data. Forecast the first useful preview from measured completion of clean consumer journeys and the remaining dependencies, not from a count of requirements or number of passing jobs. Track lead time and rework for comparable slices, time spent awaiting qualification, interruption failures by route, supported target tuples and percentage of advertised actions exercised externally. Keep the percentage of requirements marked “implemented” out of shipping forecasts.

**The test to optimize:** an unfamiliar developer starts from an empty folder, obtains a pinned portable tool, packages an ordinary application and the tool itself, installs both using familiar native experiences, services each through the right owner, removes the authoring tool, and still repairs or removes the other application. A second developer adds a target reader or UI externally. None of these journeys edits USK internals. If they fail, make the missing capability a shared improvement rather than a customer exception.
