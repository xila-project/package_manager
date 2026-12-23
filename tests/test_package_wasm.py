"""Safety and staging regression tests for reusable package workflow inputs."""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

MODULE = Path(__file__).resolve().parents[1] / "tools" / "package_wasm.py"
spec = importlib.util.spec_from_file_location("package_wasm", MODULE)
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)


class StageTests(unittest.TestCase):
    def test_rejects_escape_absolute_path_and_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            (root / "example.wasm").write_bytes(b"\0asm\1\0\0\0")
            self.assertEqual(helper.within(root, "example.wasm"), root / "example.wasm")
            for value in ("../escape.wasm", "/tmp/escape.wasm", "./example.wasm", "bad//name"):
                with self.assertRaises(ValueError):
                    helper.within(root, value)
            (root / "linked.wasm").symlink_to(root / "example.wasm")
            with self.assertRaises(ValueError):
                helper.within(root, "linked.wasm")

    def test_rejects_legacy_runtime_manifest_instead_of_developer_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "example.wasm").write_bytes(b"\0asm\1\0\0\0")
            (root / "manifest.json").write_text(json.dumps({
                "files": [{"path": "a.wasm"}, {"path": "b.wasm"}]
            }))
            with self.assertRaisesRegex(ValueError, "developer manifests"):
                helper.pack(
                    wasm_root=root, wasm_path="example.wasm",
                    manifest_root=root, manifest_path="manifest.json",
                    staging=root / "stage", manifest_output=root / "prepared.json",
                    output=root / "dist", builder=root / "nonexistent",
                )


class DataDirectoryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.data = self.root / "data"
        self.data.mkdir()
        (self.root / "example.wasm").write_bytes(b"\0asm\1\0\0\0")
        (self.root / "manifest.json").write_text(json.dumps({
            "format_version": 3, "name": "example.xila.example",
            "version": "0.1.0", "target": "wasm32-wasip1",
        }))

    def stage(self, **arguments):
        """Stage the application; a stand-in replaces the package builder."""
        def build(command, check):
            if command[1:3] == ["bundle", "build"]:
                manifest = Path(command[4]) / ".xila" / "manifest.json"
                manifest.parent.mkdir(parents=True)
                manifest.write_text("{}")
            elif command[1:3] == ["bundle", "archive"]:
                Path(command[4]).write_bytes(b"archive")

        with mock.patch.object(helper.subprocess, "run", side_effect=build):
            helper.pack(
                wasm_root=self.root, wasm_path="example.wasm",
                manifest_root=self.root, manifest_path="manifest.json",
                staging=self.root / "stage", manifest_output=self.root / "prepared.json",
                output=self.root / "dist", builder=self.root / "builder", **arguments,
            )
        return self.root / "stage" / "data"

    def test_copies_data_files(self):
        (self.data / "model.bin").write_bytes(b"\0\1\2")
        (self.data / "words.txt").write_text("words")
        staged = self.stage(data_directory="data")
        self.assertEqual(sorted(path.name for path in staged.iterdir()), ["model.bin", "words.txt"])
        self.assertEqual((staged / "model.bin").read_bytes(), b"\0\1\2")

    def test_does_not_copy_data_files_without_the_argument(self):
        (self.data / "model.bin").write_bytes(b"\0")
        self.assertFalse(self.stage().exists())

    def test_refuses_symbolic_link_to_a_file(self):
        (self.data / "linked.bin").symlink_to(self.root / "example.wasm")
        with self.assertRaisesRegex(ValueError, "symlink"):
            self.stage(data_directory="data")

    def test_refuses_symbolic_link_to_the_directory(self):
        (self.root / "linked").symlink_to(self.data)
        with self.assertRaisesRegex(ValueError, "symlink"):
            self.stage(data_directory="linked")

    def test_refuses_subdirectory(self):
        (self.data / "nested").mkdir()
        with self.assertRaises(ValueError):
            self.stage(data_directory="data")

    def test_refuses_unsafe_filenames(self):
        for name in (".hidden", "-option", "two words", "new\nline"):
            with self.subTest(name=name):
                path = self.data / name
                path.write_bytes(b"\0")
                with self.assertRaisesRegex(ValueError, "unsafe data filename"):
                    self.stage(data_directory="data")
                path.unlink()
                (self.root / "stage").rename(self.root / f"refused-{len(list(self.root.iterdir()))}")

    def test_refuses_path_outside_the_manifest_root(self):
        for path in ("../data", "/data", "missing"):
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    self.stage(data_directory=path)
                (self.root / "stage").rename(self.root / f"refused-{len(list(self.root.iterdir()))}")


if __name__ == "__main__":
    unittest.main()
