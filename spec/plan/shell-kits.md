---
type: "Engineering Specification"
title: "Native shell kits and the builder boundary"
description: "Share decisions, project into editable native resources, test fidelity and keep toolkit choice out of servicing."
tags: ["universal-setup","planning","interfaces"]
generated: {"by": "chatgpt/gpt-6-astra-pro","at": "2026-12-28T14:10:00+11:00"}
sources: [{"id":"CONVERSATION","resource":"urn:usk:input:current-conversation-design","title":"Owner direction: prebuilt native installers, editable sources, era options and a clean 2.0 start"}]
usk_spec: {"profile":"usk-engineering/0.1.0-draft.1","id":"USK-S-SHELL-KITS","revision":"1","status":"proposed","authority":"engineering-intent-only-after-adoption","owner":"universal-setup","layer":"design","depends_on":["USK-S-FOUNDATION","USK-S-GUI","USK-S-PRESENT"]}
---

# Native shell kits and the builder boundary

**2.0 design decision for review, 28 December 2026.** Applies to [work 08–11, 20–24 and later ports](roadmap.v2.json). This refines [the foundation](foundation.md), not the v1 interface. Keep the three PRESENT and three GUI requirements. A test resource does not admit an OS, renderer or release.

## Decide how much software to build

The cheapest correct solution may contain no Universal Setup client. Begin with the distribution and the owner. If a provided MSI needs a WinGet listing, produce validation evidence and manifest files. If a native manager already handles the entire proposed lifecycle and interaction, use it directly. If a person needs help choosing or migrating, add a launcher that explains the handoff. Only add our own writer for resources it actually owns.

For an author with a folder, default to the shortest suitable result. Ask what should be installed, on whose behalf, where, how existing installations and data are identified, and how to service it. Infer only reversible suggestions. The ordinary author should not be asked to pick a toolkit, rendering technology, package registry, code page, journal or service architecture.

| Object | What it means | Changes independently of |
|---|---|---|
| Product definition | Identity, components, finished content, scopes, policy, preservation, servicing and outputs | IDE, languages and windows |
| Target profile | Tested facts about host OS/build, architecture, ABI, filesystem, runtime, environment, authority, limits and capability tier | Appearance |
| Shell kit | One maintained presentation family: client source, editable resources, optional prebuilt clients, supported contract range and conformance results | Installer ownership and product |
| Variant | Alternate native resource or interaction arrangement inside a kit, e.g. compact or era-specific | Target eligibility, effects and publisher |
| Theme | Optional constrained branding slots and localized non-authoritative copy | Navigation, policy and identity |
| Build preset | Optional saved selections, expanded to ordinary explicit inputs and a reproducible lock | Runtime semantics; never an independently maintained installer |
| Artifact and channel | Exact signed or unsigned output, owner evidence and references from distribution systems | Number of kits and screens |

Use **shell kit** in contributor material and **Setup appearance** or **Use the system installer** in authoring. Reserve *preset* for a convenience such as saving a common combination. A kit is a supported source and compatibility boundary. A template is a copy that the recipient now maintains. A binary is a particular build. Treating these as synonyms hides upgrades, forks and security maintenance.

## Alternatives and falsifiable choices

| Candidate | Why use it | Where it fails | Decision and reversal test |
|---|---|---|---|
| Independent complete installers by OS version | Maximum control for an unusual platform | Forked logic, unpatched repairs, translations and qualification multiplied | Share the session; fork a client only when its event, resource or compiler model actually differs. |
| Universal widget tree, pixels or portable painted widgets | One editor, rapid mockups | Framework internals reimplemented, poor native focus, IME, adaptation and accessibility; weak round trips | Generate semantics, not native widget trees. Reconsider a form generator only for a repeated simple subset if two alien toolkits pass human and maintenance comparisons. |
| One GTK, Qt, web or managed application everywhere | Can be excellent on an established fleet | Missing prerequisites and accessibility on the bootstrap or recovery path; runtime cost | Allow as a kit with measured closure; never a required endpoint dependency. |
| Native programs with no interaction contract | Quick first platform and full designer freedom | Each interprets required choices differently | Share immutable observations and domain decisions. Native code owns interaction mechanics. |
| Native package or existing installer only | Avoids additional code, databases and competing servicing | Cannot promise UI or operations the owner does not expose | Preferred when sufficient. Refuse or disclose a loss before building. |
| Native kits over a narrow common service | Editable, usable without writing a UI, shared decisions | Real cost per toolkit, cross-version testing and synchronization | Default for guided flows. Stop adding kits if the next one only changes decoration. |

Success is measured by first correct artifact from an unrelated project, target burden, recovery success and the cost to change one requirement across clients. Count developer interventions, new dependencies, divergent answers and defects after an upgrade. Compare with the owner's native tooling and a prebuilt client. A faster build with a less dependable uninstall loses.

## What is shared

Keep three contracts. Do not introduce a general workflow interpreter before two nontrivial clients prove it is necessary.

1. **Intent and evidence.** The builder resolves the product inventory, allowed ownership routes, capability losses and exact dependencies. The endpoint reobserves current facts, ownership and policy, constructs the effect plan and issues a revision. The builder cannot preapprove future effects.
2. **Interaction.** Give the client a question with typed choices, constraints and consequences, required disclosure IDs with typed values, allowed commands, recovery and event cursor. Submit choices or a command against that revision. The service alone determines readiness and safe transitions. View grouping is optional advice. A simple setup can be one review and a result. Do not encode Back/Next, modal loops or page numbers as lifecycle transitions.
3. **Native binding.** Each kit maps roles to controls, terminal regions or transcript paragraphs. It owns layout, event loop, access keys, menus, accessibility, bidi layout, navigation, window state and focus restoration. Inspectable static bindings plus scenario tests establish coverage. They cannot prove that a third-party interface honestly showed the user a warning.

Generate compact IDs, binding declarations, translation skeletons, event and replay fixtures, and target-specific constants from their authoritative registries. Never make the registry a second copy of an installed schema. Keep builder-time schemas and previews separate from runtime contracts. Design-time metadata may be verbose; a small endpoint can receive linked tables. No executable theme language, layout VM or giant always-loaded toolkit collection.

The [existing snapshot prototype](../prototypes/presentation-snapshot.schema.json) is insufficient for a full review. It has identity, installation state, actions, problems, one revision and an appearance enum. Its closed object cannot carry the complete owner, impact, loss, preservation, grouped questions, disclosure values, event history or terminal evidence. Keep it as a negative migration example. Introduce a separate version after transcript review, rather than inferring the missing facts from localized strings or adding every option to the old enum. Promote a validated draft to one owner under contracts only after the compatibility and release review.

### Three clocks, one operation

| Change | Survives | Invalidated or checked |
|---|---|---|
| Display density, language or theme | Target, selections, plan, operation identifier | Rebuild text and geometry; recheck that the entire current review is representable. Never synthesize an affirmative answer. |
| Components, scope, owner, privileges, preservation, relevant observed state | Valid drafts owned by stable question IDs | New plan and review, invalidate old consent. Stale action cannot mutate. |
| Operation advances or front end closes | Durable operation ID and last acknowledged cursor | Reattach or reconcile unknown outcome. Terminal receipt is authoritative, never a progress bar. |

Use a local view revision, material plan revision and operation cursor. A snapshot describes state at a point in time. Stream bounded, replaceable progress separately. Allow paging without changing the reviewed identity. On a cursor gap, take a new snapshot and recover durable events. Keep UI callbacks outside engine locks; marshal to the native thread. Avoid nested message pumps running operation code, and ignore late results for replaced sessions. Close, request cancel, actual cancellation, compensated failure, restart pending and unknown result are different states.

**Consent boundary.** A list of displayed IDs is an engineering assertion, not proof of human consent. Use a trusted broker or native manager for any confirmation that must survive an untrusted client. Bind requested action, principal, instance, exact plan, policy and freshness. If the host cannot produce required confirmation or a declared unattended policy, stop. Do not allow the client to invent a weaker route.

## What actually ships

Use three independent developer entry points built on the same versioned contracts:

- **Stock.** Choose an output and a system-native experience. The builder selects a reproducibly built, digest-pinned client and binds a declarative product payload. Only approved assets and roles are configurable. No SDK or IDE on the target application. Use a supported external descriptor or compose before final signing. Never patch an already signed binary or sealed bundle as if its prior signature still applies.
- **Adapt.** Override documented resources, or maintain a small kit overlay that compiles against a named base. An era-specific layout can be a distinct native resource inside the same family. Store source differences, expected binding IDs and supported base interval. Reject a lost required role or incompatible base update. Publish a new artifact if any shipped byte changes. Preserve an independent fallback.
- **Replace.** Export a native starter project with source provenance, build instructions, editable form, sample transcript and conformance harness. The fork is now a product integration, not an automatically updated theme. Use the public client ABI or framed sidecar. Embedded managers get no special engine privileges or self-replacement rights. A headless consumer can take just the planning/client source subset.

A proposed build lock binds the product and payload digests, builder and generators, selected capabilities and losses, shell source and binary digest, toolkit and runtime versions, exact resource variants, compiler/SDK, signing inputs by reference, rights/notice inventory, offline obligations, output identities and qualified combinations. Prebuild for distinct **binary compatibility classes**, not every color or OS patch. Separately identify final output bytes, release mapping and installed recovery media. Never assume an output containing every toolkit is smaller or easier to patch. Compare transfer size, offline size, expanded disk, peak working set, startup, deployment prerequisites and ongoing servicing against separate thin downloads behind one catalog.

### Native authoring workflow

Author editable platform source directly. Use a native designer for stable forms where helpful and ordinary code for variable-size lists and dynamic sections. A source editor can host build tasks; it is not the form format. The command-line build is authoritative and must work with the IDE closed.

| Family | Source of truth and build | What to test or postpone |
|---|---|---|
| Win32 reference | Visual Studio Dialog Editor or text, RC and resource IDs, standard controls, manifest, measured reflow code, Windows SDK resource compiler. | Dialog units are starting geometry. Test minimum size, dynamic errors, keyboard order, classic theme, common controls, mixed DPI and resize. A separately compiled resource variation need not mean new execution code. |
| WinForms | Visual Studio Windows Forms Designer, form partial class and resx; application events in a separate partial. | Name CLR/runtime and framework; check designer serialization, deployment and scaling. Require another rescue path if that runtime can disappear. No promise from the form name alone. |
| AppKit | Xcode Interface Builder XIB plus constraints and controller, or programmatic AppKit when collections dominate. Compile resources on the Mac build host. | Menus, sheets, keyboard equivalents, focus, VoiceOver, bundle and deployment targets. A system Installer flow keeps its own UI. SwiftUI is a different adapter. |
| GTK | Versioned composite template or GtkBuilder source, GResource, gettext and native event bindings. | Separate major toolkit, desktop conventions, accessibility bridge, display transport and dependency delivery. No product-supplied live builder XML. |
| Qt Widgets | Qt Widgets Designer form, layouts and button roles, uic or AUTOUIC for released code, translation catalogs. | Compare platform plugins, style, system dependencies and redistribution footprint. A Qt 5 experiment is not evidence for Qt 6. |
| CLI, linear and fullscreen | Structured options and stable diagnostic IDs, plain line writer, optional screen adapter with native terminal input and restoration. | Pipes, ptys, no TTY, cancellation, resize, colors off, wide glyphs and transcript. Machine requests negotiate a separate protocol. Never scrape human output. |

Keep generated files in build output by default. For toolchains that cannot regenerate them, publish an identified source export with generator versions, regeneration checks, minimal compiler recipe and notices. Where an IDE writes tracked generated source, give it an exclusive region and verify round-trip changes with the pinned designer. Native project files and imported third-party code enter through ordinary source review. Never import a whole historical machine, copied proprietary artwork, unknown project build actions, or arbitrary compiled code as a theme.

## Selection in two passes

1. **Builder.** Establish allowed artifact/owner/scope pairs, binary closure and compatible shell choices. Check the intersection of application and setup floors as well as repair and uninstall after the application is removed. Reject conflicting equal-rank definitions, unsupported combinations and unrepresentable text. Give authors the resolved list, reasons and excluded alternatives before export. Missing capability is different from an intentionally delegated experience.
2. **Endpoint.** Revalidate actual owner, target, UI availability, accessibility needs and the exact choices present. Preflight dependencies without loading incompatible binaries. Restrict by hard requests for family or variant. Apply soft preferences only inside the allowed set. Never skip required disclosures, silently choose another owner or prompt on a pipe. A shell may still fail to initialize; only before a command may the host propose another eligible route. After dispatch reattach by operation ID.

Separate graphical launch from a command-line invocation. The private probe models desktop, interactive terminal, redirected and no-prompt launches. Desktop auto selects a native offer; terminal auto chooses a terminal surface. A user at a terminal can explicitly request a prequalified GUI. Redirected input/output and no-prompt operation refuse interactive clients. Explicit machine output is always separate. Handle interactive console setup via an intentional launch, not by inferring intent from a missing console. A native manager taking the whole flow is routed before the probe; a no-UI job never needs a fake renderer.

Hard constraints cannot be silently downgraded. A corrupt optional logo falls back to the system drawing **within** a compatible shell. A missing required shell or mandatory variant is unavailable. A missing essential translation or unsupported mandatory fact blocks continuation or requires a complete new review through another admitted route. Accessibility overrides decorations; if it cannot coexist with the requested variant, offer alternatives.

### Cases that force a decision

| Request | Response |
|---|---|
| One Windows distribution from Windows 2000 to modern machines | Start with one Win32 source family. Test each build floor independently. Split at incompatible imports, CRT, signing support, service or recovery requirements. If the lowest launcher cannot work everywhere, use a catalog with manual offline selection. |
| XP colors or Windows 7 Aero details | Prefer the user's actual controls, font and settings. Offer separate XP and 7 layout/art variants if they improve a measured task or satisfy an explicit design brief. Permit two signed labeled outputs for one product and one owner. Themed modes may be absent. Do not simulate the OS chrome, require Aero or treat a variant as an OS detector. |
| Windows 7 look on modern Windows, XP binary on Windows 7 | Resolve compatibility and style separately. State what can be approximated, require exact-target testing for a fidelity claim. Decline an unavailable strict variant. |
| Debian GTK application, KDE desktop | The author can ship GTK only, choose a second standalone Qt build or rely on the package owner. A dependency in the application may not be installed before setup or after uninstall. Check the session and backend, not just the distribution or desktop name. |
| APT, pacman, WinGet | Produce a Debian package plus repository metadata if requested, an Arch package or explicit trusted build recipe plus repository metadata, or a WinGet manifest referring to a tested installer. Respect native noninteractive servicing. Do not insert an extra GUI into package-manager scripts. |
| Brand change after installation | A verified compatible client may maintain an installed generation. Preserve the owner's state and the earlier rescue media. No automatic upgrade of scope, components, SDK or transaction semantics. |
| Unknown machine, no suitable toolkit or no representable locale | Offer a declared accessible native or linear alternative where available. Otherwise emit a precise unsupported result and offline guidance. A typed refusal is more useful than launching the wrong installer. |

### Example author interface, not shipping syntax

A single release can contain these independently optional rows. A simple author chooses one row and sees the resolved facts. Advanced authors edit the same data that CI consumes. Illustrative IDs are not published profiles.

| Output | Payload | Lifecycle owner | Required kit | Variant | What the builder emits |
|---|---|---|---|---|---|
| Desktop | inventory A | USK user | Win32 | adaptive | One setup + independent maintenance source |
| Legacy | inventory B, if different | USK user if admitted | Win32 downlevel | XP preferred | Distinct build only if deliberately requested or compatibility requires it |
| Existing enterprise MSI | immutable installer C | Windows Installer | none | none | WinGet manifest and local test instructions |
| Managed Linux | inventory D | dpkg | none | none | Debian package, optional APT repository output |
| Interactive Linux | inventory D | explicitly selected user owner | GTK | desktop default | GTK build or explained refusal; separate Qt output on request |

Changing artifact eligibility is a build decision. Deliver a static index that can be used on a different machine; optionally ship a qualified small dispatcher that cannot load incompatible modules speculatively. New channels map to existing artifacts where possible. Re-signing, rewrapping or a source build creates a new artifact. A different owner or scope requires its own plan, not a renderer toggle.

## Historical targets and long-lived authoring

An old IDE is justified by a specific compiler, resource writer, ABI or designer requirement, or as a behavior reference. First try a pinned newer build host with a compatible toolchain. Build for a declared floor, inspect actual imports and dependencies, then run the exact unmodified bytes on the oldest promised environment, representative later systems and relevant real devices. Keep provenance, required patches and redistributable prerequisites. If native tools cannot be automated, record reproducible steps and an independent comparison. Do not require every developer to run every historical IDE.

An OS port begins with a short capability sheet: host tools and native package owner, executable format, calling convention, byte and character model, path and object identity, record/file and media semantics, storage durability, concurrency, interaction and trust. A media exporter, reader, plan preview, owner handoff and managed writer are independent claims. An OS/2 Presentation Manager client, DOS text setup, ReactOS test target, Solaris package-only route or a mainframe record exporter need not all share a process model. Never assume Windows compatibility through a label. TempleOS, Red Star OS and future private systems are requests for research, not scheduled ports or claims. Test one alien model early without promising a writer.

## Locale and accessibility are correctness inputs

- Keep typed amounts, paths, versions, publisher identity and operations in the service. Translate whole messages using stable IDs and typed arguments. Use plural and select rules for the locale, not English concatenation. Separate presentation language from storage encoding and manager identifiers.
- Specify fallback per catalog revision. A user may select a language they can read. Do not silently mix an untranslated destructive choice into a localized review. Validate direction, script, code page, glyph availability, mnemonic collisions and lossless path representation. Distinguish visually similar identities. Keep a complete selectable name when shortening a display; never shorten an identifier for lookup.
- Test window and text size together, theme and orientation changes during review, real Arabic or Hebrew with mixed-script paths, IME, combining marks, pseudo-localization, no color, focus order, announcements and accessible scrolling. Changing direction on English labels tests layout only. On resize restore focus by semantic ID and preserve draft answers. Keep complete text reachable at minimum usable geometry. Use a simpler presentation or refuse when essential interaction cannot fit.
- Human review on the named profile checks what the person thinks will happen, whose installation changes and how they can recover. Compare a familiar native flow against the candidate. A better screenshot alone cannot justify another maintained kit.

## Gates and reasons to revisit

Prototype with a static review today. Then make two real native layouts and a linear client consume a versioned session with one changeable selection. Introduce a required loss, reorder navigation and interrupt after dispatch. No new solver, translated identifier, installer-specific branch or effect in a renderer. The wrong result in one client fails all claims of parity for that operation.

The next experiment is a reversal test: ask an unrelated author to ship an unchanged application via stock output, modify one screen in the native designer, replace the kit version, and regenerate without overwriting edits. Compare time to first valid result, application changes, hand-written adapter code, lost information, new packages, recovery behavior and assistance required. An extension point whose users repeatedly need private headers is the wrong boundary. A renderer that cannot express a new disclosure must refuse before mutation. If two clients duplicate a decision, move the decision to the service. If they duplicate a label position, leave it native.

Reconsider a graphical Designer only after two independent families, multiple external authors and repeatable command-line builds. Its first job is editing product decisions, outputs, messages, branding and previews. Let native tools open native resources. Do not promise lossless round trips between unrelated layout systems. Keep a portable machine-readable product file usable after the graphical application disappears.

See the engineering study in the repository at `docs/architecture/shell_kit_study.md` for prototypes, limitations, official references, algorithm measurements and reset decisions.

## Provenance and status

Owner-directed design refinement and study, not acceptance, support or authorization. The [source registry](../provenance/sources.json) identifies the current engineering conversation; technical references and the exact examined base are in the study.
