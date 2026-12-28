# Reproduce the 28 December portability investigation

This is the **archived lab**, not another implementation to ship. The [original
report](../../../docs/architecture/portability_blueprint.md) calls this directory
`lab/`. Source files from the original kit have repository SPDX headers added.
The result JSON records that study, not changing CI status. The kit's built
zipapp, upstream source copies and binaries are omitted. Use the [current
exercise](../../../docs/architecture/customer_zero.md) for a working developer entry.

Use normal Python (no `-O`) in a disposable Debian x86-64 workspace. The C90
reader study needs GCC/G++, binutils, x86 -m32/-m64 objects and dpkg-query.
Run `python3 -B run_core.py` here. It uses synthetic records only.

For `run_outputs.py` and `customer_zero.py`, pass the absolute path to a clean
Git checkout at `1d8a02c4fa0927ab398b1fc0e9c03b6004e0a50d` as the sole
argument. They require Git, the original author modules and (for DEB output)
dpkg-deb. These are fixed trusted examples, not general input handlers.
`audit.py` is run **from** that checkout by absolute script path.

The optional `customer_zero.py CHECKOUT --disposable-debian` trial is outside
CI and requires a clean disposable lab, ordinary non-root account and known dpkg
configuration. It manages only the synthetic package in an alternate root.
The host supplies Python; no maintainer scripts. Do not use for system packages.
