# Portable boundary study · 28 December 2026

**Decision.** Isolate the static ABI query. Reject a version that the Windows
envelope's native reader cannot represent. Keep streaming. Measure the cost of
record cardinality and response construction before optimizing decompression.

## Evidence and reproduction

Comparison input: [f63f807](https://github.com/Julesc013/universal-setup/commit/f63f80705bef8d68e0fbf908e06a8c23782abba8),
Linux x86-64, GCC/G++ 14.2, GNU C17 and C++17, `-O2 -DNDEBUG -fPIC -DZ_PREFIX`.
Manual developer build of the core sources and selected inflate objects, plus
the four machine front-end units. No CMake installation or supported SDK claim.
The source head here identifies the reference, not a signed release. Both
the changes and the limitations below are part of the initial 2.0 cleanup.

### What the smallest caller paid

Build a static archive from those core objects. Compile a C main including
`usk/usk_api.h` printing `usk_abi_version_v1()` as an unsigned decimal.
Link with the same C++ driver, archive, pthread and a linker map; strip each
copy. Compare members actually extracted from the archive, output and size.

| Caller | Before | Separate version object |
|---|---:|---:|
| Print version | 1,957,608 B · 32/38 objects | 14,472 B · 1/39 objects |
| Return whether version is zero | 1,957,600 B | 14,384 B |
| Create a context | 1,957,600 B | 1,957,600 B |

Both printing callers returned the text `65536` (ABI 1.0). A C-only driver
could also link the new query with only libc in its ELF NEEDED list. The old
version function was in the same translation unit as dispatch. The new file
has no undefined references. Same implementation and version, no renamed SDK
target or export. A full context and a shared library still carry their own
dependency costs. This is not a 99% installer size reduction.

### What the planner retained

Reference build, Linux read-only portable one-shot planning. Use the neutral
authoring fixture with one required component; each logical file is a distinct
`bin/` destination with a zero-padded index and a repeated-byte input, stored
uncompressed. Vary the count, name length and file length independently.
After one excluded invocation run five fresh processes per row. A minimal
native parent measures elapsed clock and child peak RSS using `wait4` so the
Python payload generator's heap does not become the child's peak. Capture the
complete reply; require both statuses OK, commit authority false and no target
or setup-state directory. Values below are medians, not tail or cold-boot data.

| Files | Bytes each | Path bytes | Elapsed ms | Peak KiB | Reply bytes |
|---:|---:|---:|---:|---:|---:|
| 1 | 16 | 9 | 2.608 | 3,388 | 3,049 |
| 256 | 16 | 9 | 7.241 | 4,416 | 65,430 |
| 1,024 | 16 | 9 | 20.514 | 7,616 | 253,621 |
| 2,048 | 16 | 9 | 41.293 | 11,716 | 505,525 |
| 4,096 | 16 | 9 | 76.370 | 20,132 | 1,009,333 |
| 4,096 | 16 | 248 | 173.306 | 35,132 | 2,967,222 |
| 1 | 8,388,608 | 9 | 126.937 | 3,324 | 3,063 |
| 1 | 33,554,432 | 9 | 489.038 | 3,308 | 3,066 |
| 1 | 68,157,440 | 9 | 1,081.094 | 3,392 | 3,066 |

Large bytes cost CPU here, while many long names increased both response and
working set. Investigate cursor-based detail, one immutable model per revision
and checked merge/index operations. Retain all mandatory disclosures. In a
separate seven-sample synthetic loop with 4,096 ordered successful matches,
repeated scans took 32.319 ms median, sorted validation and binary lookup
0.368 ms, and building and using a tree index 0.932 ms. Verify duplicates,
order and mutable facts separately. Neither this comparison nor a local
planning run diagnoses Windows publisher recovery.

## Boundaries to retain, fix and replace

- **Fixed here:** the generic author allowed 65 copies of U+00E9; the v1
  Windows reader rejected the 130 bytes after packaging. Both Windows envelope
  formats now check the reader's 128 UTF-8 byte ceiling before emitting output
  and when reopening. ASCII 128 and 64 copies of U+00E9 fit. Mixed 129 and
  130 bytes refuse; generic document and unrelated profiles remain separate.
- **Intentional scope:** the tested portable composition accepts 4,096 short
  inputs but refuses 4,097. Machine-only and per-user-only projects cannot be
  silently composed into a portable plan. Keep refusal until a wider profile
  is implemented. Plain bundles are not Windows prefab envelopes.
- **Metadata gap:** a 0755 input becomes a 0644 ZIP entry. The current builder
  explicitly emits regular data files. Future POSIX profiles must express
  allowed execution, verify mode and links after extraction, preserve supported
  metadata and reject unacceptable loss. Never blindly copy elevated mode bits.
- **Namespace gap:** the bounded author rejected `bin/café` even in a second
  target variant, case-folded duplicates and `data/CON`. Separate inherently
  unsafe paths from representability and target-specific collisions. Retain
  safe refusals until reversible target validation exists.

These measurements are characterization only. Repeat on actual supported
toolchains and for installed, repaired and recovered systems. Preserve the
[full evidence requirements](../../spec/plan/delivery.md).
