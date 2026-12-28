# SPDX-FileCopyrightText: 2026 Jules C
# SPDX-License-Identifier: MIT

"""Prepare relocatable study inputs from a trusted checkout. No installed USK."""
import argparse
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parents[1]
RECIPE = ROOT / "release/packaging/portable"
MODULES = ("usk_bundle_author.py", "usk_component_resolver.py", "usk_bundle_selection.py")


def prepare(destination):
    # This is the equivalent of a compiler's build output, not a package
    # emitter. Use the ordinary author CLI to make a product from these bytes.
    sources = {"__main__.py": RECIPE / "entry.py", "LICENSE": ROOT / "LICENSE"}
    sources.update((name, ROOT / "tools" / name) for name in MODULES)
    destination.mkdir()
    for name, path in [("LICENSE", ROOT / "LICENSE"), ("author.json", RECIPE / "author.json")]:
        with (destination / name).open("xb") as output:
            output.write(path.read_bytes())
    with zipfile.ZipFile(destination / "author.pyz", "x") as archive:
        for name, path in sorted(sources.items()):
            info = zipfile.ZipInfo(name, (2000, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, path.read_bytes())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="new directory under a trusted parent")
    prepare(parser.parse_args().destination)
