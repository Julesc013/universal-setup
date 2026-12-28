---
type: "Engineering Specification"
title: "2.0 delivery and conformance handbook"
description: "Worked product, publication and integration journeys, performance and evidence protocol."
tags: ["universal-setup", "planning"]
generated: {"by": "chatgpt/gpt-6-astra-pro", "at": "2026-12-28T14:13:20+11:00"}
sources: [{"id": "CONVERSATION", "resource": "urn:usk:input:current-conversation-design", "title": "Owner direction, 28 December 2026: 2.0 planning and initial separation"}]
usk_spec: {"profile": "usk-engineering/0.1.0-draft.1", "id": "USK-S-DELIVERY", "revision": "2", "status": "proposed", "authority": "engineering-intent-only-after-adoption", "owner": "universal-setup", "layer": "design", "depends_on": ["USK-S-FOUNDATION"]}
---

# 2.0 delivery and conformance handbook

This is the operating design for the [2.0 architecture](foundation.md). Examples are proposed contracts to test with developers. Nothing on this page claims to be an installed command or a supported artifact today.

## 1. Pick an outcome, not a technology

| Input and intent | Shortest result | What must stay out |
|---|---|---|
| Here is a finished MSI; list it in WinGet | Validate exact bytes, generate a reviewable manifest set and test report. | Repackaging, an extra uninstaller, or a USK service. |
| Here is a folder; give me setup | Recipe + immutable inventory + requested native outputs + offline maintenance media. | Compiling the user's application again. |
| Here is a portable app; keep it portable | Exact archive or folder with declared metadata and optional launcher. Offer managed enrollment separately. | Claiming the app's private data or creating permanent machine state by surprise. |
| I need a different setup experience | Choose a [stock shell kit](shell-kits.md), override approved slots or supply a client over one session. | Reimplementing the executor or adding another authority database. |
| I manage other software | Link the selected planner or client, or invoke the sidecar. Build independent setup for the host. | Host lifetime becoming a prerequisite for its own recovery. |
| I build from source | Explicitly trusted recipe in an isolated build environment produces new inventoried artifacts. | Download-and-run during elevated setup. |

A quick start asks for payload or existing artifact, stable product and publisher identity, release, executable where applicable, data to preserve and target. Offer defaults with reasons, preview cost and effect changes, then export the same file that automation uses. Packaging-only work needs no runtime account. Allow manual output selection, offline destinations and building for another computer.

## 2. A worked artifact family

Illustrative author input, with a lock file produced from resolved bytes and tool versions. Syntax is deliberately not frozen yet.

```json
{
  "schema": "example/2",
  "product": "org.example.notebook",
  "release": "2.3.0",
  "publisher": "Example Engineering",
  "components": [
    {"id":"main", "from":"dist/app", "required":true},
    {"id":"help", "from":"dist/manual", "requires":["main"]}
  ],
  "data": [{"role":"user-notes", "owner":"user", "onRemove":"preserve"}],
  "outputs": [
    {"target":"win-x64", "kind":"archive", "mode":"portable"},
    {"target":"win-x64", "kind":"exe", "owner":"usk-user",
     "scope":"user", "surface":"adaptive", "prefer":["win32", "linear"]},
    {"target":"win-x64", "kind":"msi", "owner":"windows-installer", "scope":"user"}
  ]
}
```

A project chooses an output; the builder does not silently produce every variant. The same stable product can have different versions, packages and instance IDs. Different scopes require separate approvals. The MSI and managed EXE may not claim the same files concurrently.

For each output: expand deterministic inputs, solve exact component selection, preserve target metadata, reject destination collisions and unsupported policy; record selected files, normalized identity, tools and loss report. Emit unsigned intermediate, reopen it independently, sign as required, inspect the final bytes, then derive hashes for distribution. Detached and nested signatures have separate identities. A mutable channel points at immutable artifacts. Reproducibility claims refer to the explicitly measured stage. Preserve symbol/debug inventory separately.

### The WinGet-only path

Accept an existing installer by local path plus immutable distribution URL. Record exact length, SHA-256 of the final artifact, publisher verification, architecture, supported scopes, upgrade behavior and native identity. Use the [manifest contract](https://learn.microsoft.com/en-us/windows/package-manager/package/manifest) for the chosen schema. Distinguish evidence read from the artifact from author claims. Never infer unattended flags from a filename.

Generate reviewable manifest files with the applicable installer type and detection details. Verify served bytes match the inspected input, run schema and native client validation, then test actual install, detection, upgrade and removal in disposable targets. Local generation, validation, publication request and catalog acceptance are four different results. A changed CDN body invalidates validation. If the existing installer cannot be operated unattended, disclose the limitation or reject the required channel. No upload or execution by the metadata-only command.

## 3. A user opens a different installer

Resolve family, edition/channel, architecture, installed instance, principal, scope, resources, owner and native identity before recommending a route. Query the owning manager rather than treating a path or display name as evidence. Record separately who delivered the artifact, who owns application files, who owns integration and who owns user data. Unknown is a first-class answer.

| Observation | First recommendation | Settings and hard limits |
|---|---|---|
| Nothing detected with adequate coverage | Install recommended compatible artifact. | Let the user choose scope, location, version or portable when the author, owner and platform permit. |
| 2.2 installed by Windows Installer, 2.3 offered by guided EXE | “Update 2.2 to 2.3 using Windows Installer. Your notes will be kept.” | Show current owner and affected components; give repair or remove through that owner. Do not replace MSI files directly. |
| Managed copy plus an unrelated portable folder | Target the managed instance and identify its location. | Offer leaving the other alone, or a separate, disjoint copy. No recursive cleanup. |
| Several valid copies or incomplete inventory | Ask which installation; show scope, location and management method. | Unattended mode needs an unambiguous selector. Suppress an upgrade that depends on someone else's private state. |
| System-managed scope without user rights | Explain policy, request approved handoff if available, or stop. | No quiet fallback to a user install; no automatic machine elevation. |
| Another manager is required | Prefer the verified old owner until handover is explicitly chosen. | Offer migration only for this directed, tested pair. A supported A→B does not imply B→A. |
| Interrupted or disputed ownership | Offer diagnostic report and qualified recovery first. | No takeover, stale consent or blind retry. |

**Handover protocol.** Observe under the correct principals; verify expected identities and current versions. Resolve overlaps (service names, protocols, PATH, file associations, shortcuts, locks, data schema, repair sources). Reserve resources in order. Preflight compensation, independent media, consent and free space. If separate destinations work, stage and verify the new version before switching the active entry. Ask the prior owner to retire only its resources. If coexistence is impossible, require a verified export/restore plan and explicit downtime consent, or refuse. Keep a durable step record; reconcile external manager results and fresh state after disconnect or reboot. Only then retire obsolete reservations and backups. If compensation fails, say what remains installed, what data is safe, and what recovery is available. Never simulate an atomic transaction across independent managers.

## 4. One session, replaceable experience

Use the [native kit decision](shell-kits.md) for editable sources, versioning, distribution choices, launch rules and conformance. The [study transcript](review-study.txt) is fixed sample copy for layout experiments, not a runtime schema or trusted record.

Request inputs carry a schema, session, intended instance, actor context, expected revision, action ID, selected choices and idempotency key. The application service returns a revisioned immutable snapshot: current and proposed versions; available actions with refusal reasons; owner; scope; effects and losses; access and restart requirements; storage reservations; choices, constraints and disclosures; next suggested action; event cursor; terminal disposition and recovery options. Localized text decorates structured facts.

A default route exposes only real choices. A maintenance session starts with the found installation. A detailed view exposes owners, providers, versions, evidence, files and reservations. A silent run supplies the same required inputs by stable ID and returns a machine-readable disposition. Translated strings, command order, focus and layout are never identifiers. Consent binds the exact effect plan, not a button label or screenshot.

| Transition | Permitted behavior | Reject or reconcile |
|---|---|---|
| Observe → choose → plan | Change optional components, request details, switch surface, get new revision. | Missing answer never becomes consent. Recompute costs and invalidate stale review. |
| Review → begin | Recheck actor, exact source, evidence and authority after locking. | A changed plan returns to review. A repeated request with different inputs is a conflict. |
| Running → disconnect | Report bounded progress, acknowledge cancellation request, retain terminal evidence independently of UI lifetime. | No blind reapply. Resume by request ID and event position; reconcile if evidence has expired. |
| Commit → verify | Observe actual resources, state, owner, activation and preservation independently. | Unknown, partial, needs restart and requires recovery are distinct from verified success. |
| Recover → finish | Use a compatible independent entry path even if the initiating app or UI is gone. | Never require the broken application to repair itself; classify missing or incompatible media honestly. |

**Proposed stable vocabulary:** a command may return a plan, a refusal with alternatives, a durable operation token or a terminal result. Keep transport failure distinct from action state. Use explicit result ownership, deadlines, progress throttling, replayable terminal events, cancellation points and a non-reentrant boundary. A UI may skip pages, never required decisions. After changing language, focus or renderer, a snapshot remains readable without applying an effect twice.

**Conformance kit:** one transcript, neutral payload and golden outcome per case, with a native observation oracle built outside the renderer. Try line mode, full screen, CLI, machine API, two resource variants, SDK and custom shell. Compare selected identity, decisions, impact hash, refusals, durable effects and result; compare native layout separately. Test keyboard-only, assistive technology, long translation, right-to-left input, reduced motion, small display, closed pipes and a missing toolkit. Record actual people testing discoverability, understanding of data loss and recovery. Passing screenshots cannot close these gates.

## 5. Resource and failure contract

Maintain a limit ledger per artifact and operation. A limit names the dimension and unit, reason, enforcement boundary, known alternative, user-facing remedy, evidence, next review and what happens if exceeded. Separate a real representation limit from measured operational policy. A protective bound is not permission to silently discard metadata.

| Kind | Example | Response |
|---|---|---|
| Unrepresentable | Offset width, record length, filename conversion, unsupported ACL or resource fork. | Use another qualified encoding, medium or profile; otherwise stop before writing. |
| Owner restriction | System policy, fixed install path, mandatory signature. | Delegate or explain why incompatible. Never weaken the owner to satisfy a preference. |
| Resource protection | Decompressed bytes, nesting, event backlog, scratch, concurrent handles, metadata, total history. | Budget explicitly; page, spill, process incrementally, or refuse with required and available quantities. |
| Incidental code limit | Fixed output buffer, magic count, retry delay or repeated scan. | Remove or demonstrate a defensible restriction with adjacent values and recovery tests. |

For each volume compute the maximum simultaneous live allocations across phases: extraction and finalization, retained generation, migration copy, journal and metadata, cache, space for compensation, filesystem rounding and required reserve. Count shared bytes once only with evidence that they remain shared through the dangerous phase. Include the peak before deleting the old copy. Recheck at reservation and cutover. Do not assume a same-volume rename, writable scratch or atomic replace across volumes. Record memory by process and end-to-end, including mapped views and child helpers. Memory scales with stream buffers, active metadata window, event queue and checked stack, not entire payload length.

### Measurement protocol

* Freeze workload and configure toolchain, profile, CPU, storage, cache, security services, inputs, instrumentation and expected outcome. Keep host builder cost separate from runtime, recovery and shell. Compare an unmodified candidate and a challenger with alternating order. Collect time to first answer, total wall time, user and kernel CPU, working set and commit, stack high water, file counts, bytes touched, I/O amplification, handles, compressed and installed bytes. Include failures and censored timeouts, sample counts and variability. Report tails only with adequate observations.
* Exercise empty, small, 128/129/130, 4,095/4,096/4,097 and much larger inventories; vary length, depth, case, Unicode and metadata independently of payload size. Repeat a sparse or virtual very large file above 4 GiB independently of many small entries. Include low space, read-only, slow and removable media, network loss, distinct volumes, locks and interrupted generations. These are probes, not shipping limits.
* Inject interruption at intent, staging, publication, manager handoff, activation, cleanup, durable evidence write and reply. Repeat with old source missing and different client. Check an independent before/after inventory, native owner records, user file bytes, locks, abandoned resources and audit results. Test concurrent service requests and loss of lease. Fault injection, process stop, VM power loss and physical durability support different conclusions.
* For the five 120-second regressions, capture request-correlated validation count, bytes read per record, scheduling, elapsed and CPU by stage, final send and client result. Separate diagnostic SDK, private client traced/untraced and release-default service and public SDK cohorts. Compare like builds, then the release configuration, on repeated clean and loaded environments. Keep original deadlines; publish the distribution and every failure. A deliberately unsupported path must actually be unreachable. No exclusion changes promotion rules.
* Approve quantified caps only against a named hardware and workload profile. A new toolchain, parser, renderer, driver or service can invalidate its portion of the measurements. Keep negative controls that would fail if a comparison were accidentally bypassed.

## 6. Porting beyond a conventional desktop

A target description separates build host, target CPU and memory model, ABI, loader, encoding, platform primitive set, filesystem or record model, user session, privilege and trust, service manager, packaging owner, required accessibility, display, resource ceilings and supported operations. Model file identity and records as typed facts. Use tagged representation and checked reversible translations rather than inventing a universal path string. Permit media generation and independent inspection even where a resident runtime makes no sense.

* **DOS or segmented memory:** generate compact records on a modern host, test near/far pointer assumptions, short names, code pages, volume changes, bounded stack and a recovery disk. A real constrained compiler and boot environment are required.
* **Solaris or AIX:** evaluate IPS images, SVR4 packages and installp filesets as distinct owners. Treat zones, alternate roots, prerequisites, boot changes and administrative delegation as profile-specific. A native terminal or Motif adapter must not be pulled into a headless package.
* **IBM mainframe:** separate z/OS data sets, members, record formats, character conversion and systems servicing from UNIX System Services files. Study [SMP/E](https://www.ibm.com/docs/en/SSLTBW_3.1.0/pdf/gim3000_v3r1.pdf) with a platform specialist before designing mediation. Prefer generating an inspectable package with host-native authorization. Do not treat Linux on Z, z/OS and IBM i as one profile.
* **Classic Mac, later OS X and current macOS:** pin resource fork, metadata, architecture, loader and signing capabilities separately. Verify native removal and data ownership independently of media format.

A candidate can advance one capability at a time. Name unsupported combinations in generated documentation. Require tests proving a disabled capability cannot be silently reached by a different UI or machine call. Pairwise combinations can reduce ordinary presentation tests; every enabled writer, migration direction, privilege transition and recovery path needs direct evidence on the claimed class of targets.

## 7. Release evidence

Every shipped row identifies the source and build inputs, actual bytes and signatures, toolchain, profile, owner, operation, entry and recovery paths, deployment mode, compatibility, language and UI dependencies, metrics, expected result, independent observation, unresolved limitations, accountable maintainer and retest triggers. Bind prior and replacement objects before crossing versions. A blank status means unknown. An experiment, branch merge, green job or generated catalog cannot independently assert deployment support.
