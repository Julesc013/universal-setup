# SPDX-FileCopyrightText: 2026 Jules C
# SPDX-License-Identifier: MIT

"""Build a C-only kit and consume it with no staged source or build tree."""
from pathlib import Path
import argparse
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[3]
MODULE = Path("runtime/setup/presentation")


def exercise(args, work):
    def build(folder, out, *, install=False):
        command = [args.cmake, "-S", folder, "-B", out,
                   "-DCMAKE_BUILD_TYPE=" + args.config]
        targets = []
        if install:
            command.append("-DCMAKE_INSTALL_PREFIX=" + prefix.as_posix())
            targets = ["--target", "install"]
        else:
            command.append("-DSTUDY_PREFIX=" + moved.as_posix())
        if args.generator:
            command.extend(["-G", args.generator])
        if args.platform:
            command.extend(["-A", args.platform])
        subprocess.run(command, check=True)
        subprocess.run([args.cmake, "--build", out, "--config", args.config,
                        *targets], check=True)

    inputs = work / "inputs"
    producer = work / "producer"
    prefix = work / "prefix"
    moved = work / "relocated kit"
    for name in [Path("LICENSE"), MODULE / "select.c", MODULE / "CMakeLists.txt",
                 MODULE / "include/usk_study/select.h"]:
        (inputs / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, inputs / name)
    build(inputs / MODULE, producer, install=True)
    prefix.rename(moved)
    shutil.rmtree(producer)
    shutil.rmtree(inputs)

    client = work / "client"
    client.mkdir()
    shutil.copyfile(ROOT / "tests/native/usk_presentation_select.c", client / "stock.c")
    for name in ["CMakeLists.txt", "external.cpp"]:
        shutil.copyfile(Path(__file__).with_name(name), client / name)
    out = work / "consumer"
    build(client, out)
    subprocess.run([args.ctest, "-C", args.config, "--output-on-failure"],
                   cwd=out, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cmake", default="cmake")
    parser.add_argument("--ctest", default="ctest")
    parser.add_argument("--generator")
    parser.add_argument("--platform")
    parser.add_argument("--config", default="Release")
    with tempfile.TemporaryDirectory(prefix="usk-kit-") as tmp:
        exercise(parser.parse_args(), Path(tmp))
