# SPDX-FileCopyrightText: 2026 Jules C
# SPDX-License-Identifier: MIT

"""Customer zero: the ordinary author distributes itself and another product."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def run(cwd, command, *args, ok=True):
    result = subprocess.run([sys.executable, "-I", "-S", "-B", str(command), *map(str, args)],
                            cwd=cwd, text=True, capture_output=True, timeout=30)
    if result.returncode != (0 if ok else 1):
        raise AssertionError((result.returncode, result.stdout, result.stderr))
    return result.stdout.strip() if ok else result.stderr


def files(folder):
    return {p.name: p.read_bytes() for p in folder.iterdir()}


class PortableAuthor(unittest.TestCase):
    def test_portable_and_unrelated_customer(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cwd = root / "unrelated"
            cwd.mkdir()
            seed = root / "seed"
            prepare = ROOT / "tools/portable_author.py"
            run(cwd, prepare, seed)
            expected = files(seed)
            self.assertEqual(set(expected), {"author.pyz", "LICENSE", "author.json"})
            self.assertEqual(expected["LICENSE"], (ROOT / "LICENSE").read_bytes())
            tool = seed / "author.pyz"

            first = root / "first"
            first.mkdir()
            run(cwd, tool, "build", "--source", seed / "author.json", "--target",
                "python3-host", "--output-dir", first)
            manifest = first / "product.bundle.json"
            selected = root / "selected"
            selected.mkdir()
            receipt = run(cwd, tool, "selection", "finalize", "--bundle", manifest,
                          "--output-dir", selected)
            self.assertEqual(json.loads(receipt)["selected_components"], ["tools"])
            self.assertEqual(receipt, run(cwd, tool, "selection", "inspect",
                                         "--source-bundle", manifest, "--output-dir", selected))
            shutil.rmtree(seed)

            kit = root / "different folder – 旅"
            kit.mkdir()
            with zipfile.ZipFile(selected / "payload.zip") as payload:
                self.assertEqual(sorted(payload.namelist()), sorted(expected))
                for name, data in expected.items():
                    self.assertEqual(payload.read(name), data)
                    (kit / name).write_bytes(data)
            tool = kit / "author.pyz"
            second = root / "second"
            second.mkdir()
            run(cwd, tool, "build", "--source", kit / "author.json", "--target",
                "python3-host", "--output-dir", second)
            self.assertEqual(files(first), files(second))

            app = root / "app"
            final = app / "final"
            final.mkdir(parents=True)
            recipe = ROOT / "tests/fixtures/authoring/neutral_one_file/project.json"
            shutil.copyfile(recipe, app / "project.json")
            (final / "hello").write_bytes(b"standalone product")
            out = root / "app bundle"
            out.mkdir()
            run(cwd, tool, "build", "--source", app / "project.json",
                "--target", "neutral-local", "--output-dir", out)
            with zipfile.ZipFile(out / "payload.zip") as payload:
                self.assertEqual(payload.namelist(), ["bin/hello"])
                self.assertEqual(payload.read("bin/hello"), b"standalone product")
            (out / "payload.zip").write_bytes(b"incomplete")
            error = run(cwd, tool, "inspect", "--bundle", out / "product.bundle.json", ok=False)
            self.assertIn("payload archive digest mismatch", error)
            self.assertEqual(files(kit), expected)
            self.assertFalse(list(cwd.iterdir()))
