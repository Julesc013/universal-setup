# SPDX-FileCopyrightText: 2026 Jules C
# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import hashlib
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from usk_bundle_author import compile_bundle
from usk_prefab_envelope import EnvelopeError, build_envelope, inspect_envelope
import usk_prefab_envelope
from tests.test_bundle_author import project, write_project


class PrefabEnvelopeTests(unittest.TestCase):
    def _inputs(self, root: Path) -> tuple[Path, Path]:
        source = root / "external product"
        source.mkdir()
        definition = write_project(source, project())
        compiled = root / "compiled"
        compiled.mkdir()
        compile_bundle(definition, "windows-x64", compiled)
        runtime = root / "built runtime.exe"
        runtime.write_bytes(b"MZ\x00unit-test-inspect-host\n")
        return compiled / "product.bundle.json", runtime

    def test_native_version_budget_counts_encoded_bytes_before_emission(self) -> None:
        for version, fits in (("a" * 128, True), ("é" * 64, True),
                              ("é" * 64 + "1", False), ("é" * 65, False)):
            with self.subTest(length=len(version.encode())), tempfile.TemporaryDirectory() as d:
                root = Path(d)
                bundle, runtime = self._inputs(root)
                value = json.loads(bundle.read_bytes())
                value["product_version"] = version
                bundle.write_text(json.dumps(value), encoding="utf-8")
                for profile in ("sidecar", "one_file_carrier"):
                    out = root / profile
                    out.mkdir()
                    if fits:
                        result = build_envelope(bundle, runtime, profile, out)
                        self.assertEqual(result["product_version"], version)
                    else:
                        with self.assertRaisesRegex(EnvelopeError, "128 UTF-8 bytes"):
                            build_envelope(bundle, runtime, profile, out)
                        self.assertEqual(list(out.iterdir()), [])

    def test_existing_envelope_must_also_fit_the_native_reader(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle, runtime = self._inputs(root)
            out = root / "sidecar"
            out.mkdir()
            manifest = build_envelope(bundle, runtime, "sidecar", out)
            # Recreate an internally consistent pre-change envelope without
            # using the builder for the overlong version.
            path = out / bundle.name
            value = json.loads(path.read_bytes())
            value["product_version"] = manifest["product_version"] = "é" * 65
            data = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
            path.write_bytes(data)
            manifest["entries"][bundle.name] = {
                "sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data)}
            (out / "prefab.manifest.json").write_bytes(
                (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode())
            with self.assertRaisesRegex(EnvelopeError, "128 UTF-8 bytes"):
                inspect_envelope(out)

    def test_both_profiles_are_deterministic_and_reopen_exact_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle, runtime = self._inputs(root)
            for profile in ("sidecar", "one_file_carrier"):
                outputs = []
                for number in range(2):
                    output = root / f"{profile}-{number}"
                    output.mkdir()
                    manifest = build_envelope(bundle, runtime, profile, output)
                    carrier = output if profile == "sidecar" else output / "setup.carrier.zip"
                    self.assertEqual(inspect_envelope(carrier), manifest)
                    self.assertEqual(manifest["properties"]["installation_mode"], "inspect_only")
                    self.assertEqual(manifest["properties"]["runtime_dependency_closure"], "unqualified")
                    if profile == "sidecar":
                        self.assertEqual((output / "usk_machine.exe").read_bytes(), runtime.read_bytes())
                        outputs.append([(output / name).read_bytes() for name in sorted(
                            ("usk_machine.exe", "payload.zip", "product.bundle.json", "prefab.manifest.json"))])
                    else:
                        self.assertEqual(manifest["properties"]["physical_file_count"], 1)
                        self.assertEqual(manifest["properties"]["entrypoint_count"], 0)
                        self.assertTrue(manifest["properties"]["extraction_required"])
                        outputs.append((output / "setup.carrier.zip").read_bytes())
                self.assertEqual(outputs[0], outputs[1])

    def test_tamper_and_nonempty_output_are_refused_without_deleting_other_files(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle, runtime = self._inputs(root)
            sidecar = root / "sidecar"
            sidecar.mkdir()
            build_envelope(bundle, runtime, "sidecar", sidecar)
            (sidecar / "payload.zip").write_bytes(b"changed")
            with self.assertRaises(EnvelopeError):
                inspect_envelope(sidecar)
            occupied = root / "occupied"
            occupied.mkdir()
            (occupied / "keep.txt").write_text("outside", encoding="utf-8")
            with self.assertRaises(EnvelopeError):
                build_envelope(bundle, runtime, "sidecar", occupied)
            self.assertEqual((occupied / "keep.txt").read_text(encoding="utf-8"), "outside")
            carrier_dir = root / "carrier"
            carrier_dir.mkdir()
            build_envelope(bundle, runtime, "one_file_carrier", carrier_dir)
            carrier = carrier_dir / "setup.carrier.zip"
            with zipfile.ZipFile(carrier, "a") as archive:
                archive.writestr("unlisted.txt", "changed")
            with self.assertRaises(EnvelopeError):
                inspect_envelope(carrier)

    def test_manifest_properties_cannot_be_relabelled(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle, runtime = self._inputs(root)
            output = root / "output"
            output.mkdir()
            build_envelope(bundle, runtime, "sidecar", output)
            path = output / "prefab.manifest.json"
            manifest = json.loads(path.read_bytes())
            manifest["properties"]["installation_mode"] = "full_install"
            path.write_text(json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n",
                            encoding="ascii")
            with self.assertRaises(EnvelopeError):
                inspect_envelope(output)

    def test_concurrent_manifest_creation_is_never_overwritten(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle, runtime = self._inputs(root)
            output = root / "output"
            output.mkdir()
            original = usk_prefab_envelope._copy_observed

            def competing_writer(source, destination, limit=None):
                result = original(source, destination, limit)
                outsider = output / "prefab.manifest.json"
                if not outsider.exists():
                    outsider.write_bytes(b"concurrent writer")
                return result

            with mock.patch.object(usk_prefab_envelope, "_copy_observed", competing_writer):
                with self.assertRaises(FileExistsError):
                    build_envelope(bundle, runtime, "sidecar", output)
            self.assertEqual((output / "prefab.manifest.json").read_bytes(), b"concurrent writer")

    def test_valid_output_substitution_cannot_change_build_result(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle, runtime = self._inputs(root)
            alternate_runtime = root / "alternate runtime.exe"
            alternate_runtime.write_bytes(b"MZ\x00another-valid-inspect-host\n")
            original_inspect = usk_prefab_envelope.inspect_envelope
            for profile in ("sidecar", "one_file_carrier"):
                alternate = root / f"alternate-{profile}"
                alternate.mkdir()
                alternate_manifest = build_envelope(bundle, alternate_runtime, profile, alternate)
                output = root / f"output-{profile}"
                output.mkdir()

                def substitute(path: Path) -> dict:
                    if profile == "sidecar":
                        (output / "usk_machine.exe").write_bytes(
                            (alternate / "usk_machine.exe").read_bytes())
                        (output / "prefab.manifest.json").write_bytes(
                            (alternate / "prefab.manifest.json").read_bytes())
                    else:
                        (output / "setup.carrier.zip").write_bytes(
                            (alternate / "setup.carrier.zip").read_bytes())
                    return original_inspect(path)

                with mock.patch.object(usk_prefab_envelope, "inspect_envelope", substitute):
                    with self.assertRaisesRegex(EnvelopeError, "differs from its reviewed inputs"):
                        build_envelope(bundle, runtime, profile, output)
                carrier = output if profile == "sidecar" else output / "setup.carrier.zip"
                self.assertEqual(original_inspect(carrier), alternate_manifest)

    def test_hidden_carrier_prefix_and_suffix_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle, runtime = self._inputs(root)
            output = root / "carrier"
            output.mkdir()
            build_envelope(bundle, runtime, "one_file_carrier", output)
            carrier = output / "setup.carrier.zip"
            original = carrier.read_bytes()
            for tampered in (runtime.read_bytes() + original,
                             original + b"unlisted trailing bytes"):
                carrier.write_bytes(tampered)
                with self.assertRaises(EnvelopeError):
                    inspect_envelope(carrier)
            carrier.write_bytes(original)
            self.assertEqual(inspect_envelope(carrier)["profile"], "one_file_carrier")

    def test_carrier_scratch_stays_beside_carrier_and_is_removed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle, runtime = self._inputs(root)
            output = root / "carrier"
            output.mkdir()
            build_envelope(bundle, runtime, "one_file_carrier", output)
            carrier = output / "setup.carrier.zip"
            original_bytes = carrier.read_bytes()
            temporary_directory = tempfile.TemporaryDirectory
            temporary_file = tempfile.TemporaryFile
            observed: list[Path] = []

            def local_directory(*args, **kwargs):
                self.assertEqual(kwargs.get("dir"), output)
                created = temporary_directory(*args, **kwargs)
                observed.append(Path(created.name))
                return created

            def local_file(*args, **kwargs):
                self.assertIn(Path(kwargs["dir"]), observed)
                return temporary_file(*args, **kwargs)

            with mock.patch.object(usk_prefab_envelope.tempfile, "TemporaryDirectory",
                                   local_directory), mock.patch.object(
                                       usk_prefab_envelope.tempfile, "TemporaryFile", local_file):
                self.assertEqual(inspect_envelope(carrier)["profile"], "one_file_carrier")
                with mock.patch.object(usk_prefab_envelope.shutil, "disk_usage",
                                       return_value=mock.Mock(free=0)):
                    with self.assertRaisesRegex(EnvelopeError, "scratch volume lacks headroom"):
                        inspect_envelope(carrier)
                carrier.write_bytes(original_bytes + b"hidden suffix")
                with self.assertRaises(EnvelopeError):
                    inspect_envelope(carrier)
            self.assertEqual(len(observed), 2)
            self.assertTrue(all(not path.exists() for path in observed))
            self.assertEqual({item.name for item in output.iterdir()}, {carrier.name})

    def test_read_only_carrier_uses_only_explicit_writable_scratch(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle, runtime = self._inputs(root)
            output = root / "read-only media"
            output.mkdir()
            build_envelope(bundle, runtime, "one_file_carrier", output)
            carrier = output / "setup.carrier.zip"
            scratch = root / "writable scratch"
            scratch.mkdir()
            original = tempfile.TemporaryDirectory
            observed: list[Path] = []

            def read_only_parent(*args, **kwargs):
                if kwargs.get("dir") == output:
                    raise PermissionError("simulated read-only media")
                self.assertEqual(kwargs.get("dir"), scratch)
                created = original(*args, **kwargs)
                observed.append(Path(created.name))
                return created

            with mock.patch.object(usk_prefab_envelope.tempfile, "TemporaryDirectory",
                                   read_only_parent):
                with self.assertRaisesRegex(EnvelopeError, "supply --scratch-dir"):
                    inspect_envelope(carrier)
                self.assertEqual(inspect_envelope(carrier, scratch_dir=scratch)["profile"],
                                 "one_file_carrier")
            self.assertEqual(len(observed), 1)
            self.assertFalse(observed[0].exists())
            self.assertEqual({item.name for item in output.iterdir()}, {carrier.name})
            self.assertEqual(list(scratch.iterdir()), [])

    def test_self_consistent_but_invalid_bundle_is_refused_in_both_profiles(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle, runtime = self._inputs(root)
            for profile in ("sidecar", "one_file_carrier"):
                output = root / profile
                output.mkdir()
                build_envelope(bundle, runtime, profile, output)
                if profile == "sidecar":
                    files = {name: (output / name).read_bytes() for name in (
                        "usk_machine.exe", "payload.zip", "product.bundle.json", "prefab.manifest.json")}
                else:
                    with zipfile.ZipFile(output / "setup.carrier.zip") as archive:
                        files = {name: archive.read(name) for name in archive.namelist()}
                product = json.loads(files["product.bundle.json"])
                product["schema"] = "invalid.bundle.schema"
                files["product.bundle.json"] = usk_prefab_envelope._canonical(product)
                manifest = json.loads(files["prefab.manifest.json"])
                manifest["entries"]["product.bundle.json"] = {
                    "sha256": hashlib.sha256(files["product.bundle.json"]).hexdigest(),
                    "size_bytes": len(files["product.bundle.json"])}
                files["prefab.manifest.json"] = usk_prefab_envelope._canonical(manifest)
                if profile == "sidecar":
                    for name in ("product.bundle.json", "prefab.manifest.json"):
                        (output / name).write_bytes(files[name])
                    carrier = output
                else:
                    carrier = output / "setup.carrier.zip"
                    carrier.unlink()
                    with zipfile.ZipFile(carrier, "x", allowZip64=True) as archive:
                        for name in sorted(files):
                            archive.writestr(usk_prefab_envelope._zip_info(name), files[name])
                with self.assertRaises(EnvelopeError):
                    inspect_envelope(carrier)


if __name__ == "__main__":
    unittest.main()
