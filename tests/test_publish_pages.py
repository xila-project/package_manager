import contextlib
import importlib.util
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location(
    "publish_pages", Path(__file__).resolve().parents[1] / "tools" / "publish_pages.py"
)
publish_pages = importlib.util.module_from_spec(SPEC)
# Data classes look up their module by name.
sys.modules[SPEC.name] = publish_pages
SPEC.loader.exec_module(publish_pages)

IDENTITY = ["-c", "user.name=Test", "-c", "user.email=test@example.com"]


def git(*arguments, directory=None):
    command = ["git", *IDENTITY]
    if directory is not None:
        command += ["-C", str(directory)]
    subprocess.run([*command, *arguments], check=True, capture_output=True)


class PublishPagesTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.remote = self.root / "remote.git"
        git("init", "--quiet", "--bare", "--initial-branch=main", str(self.remote))
        seed = self.root / "seed"
        git("init", "--quiet", "--initial-branch=gh-pages", str(seed))
        (seed / ".nojekyll").write_bytes(b"")
        git("add", ".nojekyll", directory=seed)
        git("commit", "--quiet", "-m", "Start the Pages branch", directory=seed)
        git("push", "--quiet", str(self.remote), "gh-pages", directory=seed)
        self.checkout = self.clone("checkout")
        self.archive = self.root / "dev.xila.clock-1.0.0-wasm32-wasip1.xpk"
        self.archive.write_bytes(b"archive one")
        self.output = self.root / "output"

    def tearDown(self):
        self.temporary.cleanup()

    def clone(self, name):
        directory = self.root / name
        git("clone", "--quiet", "--branch", "gh-pages", str(self.remote), str(directory))
        git("config", "user.name", "Test", directory=directory)
        git("config", "user.email", "test@example.com", directory=directory)
        return directory

    def run_script(self, *packages, directory=None, attempts=2):
        arguments = [
            "--directory", str(directory or self.checkout),
            "--base-url", "https://example.github.io/applications",
            "--attempts", str(attempts),
            "--serve-timeout", "0",
            "--github-output", str(self.output),
        ]
        for package in packages:
            arguments += ["--package", *package]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as errors:
            status = publish_pages.main(arguments)
        return status, errors.getvalue()

    def remote_file(self, path):
        return subprocess.run(
            ["git", "-C", str(self.remote), "show", f"gh-pages:{path}"],
            check=True, capture_output=True,
        ).stdout

    def test_publishes_archive_and_writes_url(self):
        status, errors = self.run_script(("dev.xila.clock", "1.0.0", str(self.archive)))
        self.assertEqual(status, 0, errors)
        path = "packages/dev.xila.clock/1.0.0/dev.xila.clock-1.0.0-wasm32-wasip1.xpk"
        self.assertEqual(self.remote_file(path), b"archive one")
        self.assertIn(
            f"url=https://example.github.io/applications/{path}\n", self.output.read_text()
        )

    def test_same_bytes_count_as_published(self):
        package = ("dev.xila.clock", "1.0.0", str(self.archive))
        self.assertEqual(self.run_script(package)[0], 0)
        status, errors = self.run_script(package, directory=self.clone("second"))
        self.assertEqual(status, 0, errors)

    def test_refuses_to_replace_published_archive(self):
        package = ("dev.xila.clock", "1.0.0", str(self.archive))
        self.assertEqual(self.run_script(package)[0], 0)
        self.archive.write_bytes(b"archive two")
        status, errors = self.run_script(package, directory=self.clone("second"))
        self.assertEqual(status, 1)
        self.assertIn("different bytes", errors)
        path = "packages/dev.xila.clock/1.0.0/dev.xila.clock-1.0.0-wasm32-wasip1.xpk"
        self.assertEqual(self.remote_file(path), b"archive one")

    def test_retries_after_rejected_push(self):
        # The first push is rejected, as when another release pushed first.
        marker = self.root / "rejected"
        hook = self.remote / "hooks" / "pre-receive"
        hook.write_text(f"#!/bin/sh\nif [ ! -e '{marker}' ]; then touch '{marker}'; exit 1; fi\n")
        hook.chmod(0o755)
        other = self.root / "dev.xila.weather-2.0.0-wasm32-wasip1.xpk"
        other.write_bytes(b"weather")
        with mock.patch.object(publish_pages.time, "sleep"):
            status, errors = self.run_script(
                ("dev.xila.clock", "1.0.0", str(self.archive)),
                ("dev.xila.weather", "2.0.0", str(other)),
            )
        self.assertEqual(status, 0, errors)
        self.assertIn("Push attempt 1 of 2 failed", errors)
        self.assertEqual(
            self.remote_file("packages/dev.xila.weather/2.0.0/dev.xila.weather-2.0.0-wasm32-wasip1.xpk"),
            b"weather",
        )

    def test_keeps_archives_pushed_by_another_release(self):
        other = self.root / "dev.xila.weather-2.0.0-wasm32-wasip1.xpk"
        other.write_bytes(b"weather")
        stale = self.clone("stale")
        self.assertEqual(self.run_script(("dev.xila.weather", "2.0.0", str(other)))[0], 0)
        status, errors = self.run_script(("dev.xila.clock", "1.0.0", str(self.archive)), directory=stale)
        self.assertEqual(status, 0, errors)
        self.assertEqual(
            self.remote_file("packages/dev.xila.weather/2.0.0/dev.xila.weather-2.0.0-wasm32-wasip1.xpk"),
            b"weather",
        )

    def test_rejects_invalid_inputs(self):
        for package in [
            ("../escape", "1.0.0", str(self.archive)),
            ("dev.xila.clock", "1.0", str(self.archive)),
            ("dev.xila.clock", "1.0.0/..", str(self.archive)),
            ("dev.xila.clock", "1.0.0", str(self.root / "missing.xpk")),
        ]:
            with self.subTest(package=package):
                self.assertEqual(self.run_script(package)[0], 1)

    def remote_head(self):
        return subprocess.run(
            ["git", "-C", str(self.remote), "rev-parse", "gh-pages"],
            check=True, capture_output=True, text=True,
        ).stdout.strip()

    def test_accepts_identifiers_of_the_manifest_rule(self):
        for identifier in ["io.github.alice.my_app", "dev.xila.a--b", "dev.xila.home-assistant", "a.b.c"]:
            with self.subTest(identifier=identifier):
                self.assertTrue(publish_pages.valid_identifier(identifier))
        archive = self.root / "io.github.alice.my_app-1.0.0-wasm32-wasip1.xpk"
        archive.write_bytes(b"underscore")
        status, errors = self.run_script(("io.github.alice.my_app", "1.0.0", str(archive)))
        self.assertEqual(status, 0, errors)

    def test_rejects_identifiers_outside_the_manifest_rule(self):
        for identifier in [
            "dev.xila", "dev.xila.Clock", "dev.xila.-clock", "dev.xila.clock_", "dev..xila.clock",
            "dev.xila." + "a" * 64, "dev.xila." + ".".join(["abcdefghij"] * 9),
        ]:
            with self.subTest(identifier=identifier):
                self.assertFalse(publish_pages.valid_identifier(identifier))

    def test_publishes_from_a_shallow_clone(self):
        self.assertEqual(self.run_script(("dev.xila.clock", "1.0.0", str(self.archive)))[0], 0)
        shallow = self.root / "shallow"
        git("clone", "--quiet", "--depth", "1", "--branch", "gh-pages", f"file://{self.remote}", str(shallow))
        git("config", "user.name", "Test", directory=shallow)
        git("config", "user.email", "test@example.com", directory=shallow)
        other = self.root / "dev.xila.weather-2.0.0-wasm32-wasip1.xpk"
        other.write_bytes(b"weather")
        status, errors = self.run_script(("dev.xila.weather", "2.0.0", str(other)), directory=shallow)
        self.assertEqual(status, 0, errors)
        self.assertEqual(
            self.remote_file("packages/dev.xila.weather/2.0.0/dev.xila.weather-2.0.0-wasm32-wasip1.xpk"),
            b"weather",
        )

    def test_refuses_a_link_in_the_path(self):
        writer = self.clone("writer")
        (writer / "packages").mkdir()
        (writer / "packages" / "dev.xila.clock").symlink_to(self.root)
        git("add", "packages", directory=writer)
        git("commit", "--quiet", "-m", "Add a link", directory=writer)
        git("push", "--quiet", "origin", "gh-pages", directory=writer)
        head = self.remote_head()
        status, errors = self.run_script(("dev.xila.clock", "1.0.0", str(self.archive)))
        self.assertEqual(status, 1)
        self.assertIn("is a link", errors)
        self.assertEqual(self.remote_head(), head)

    def test_batch_with_one_changed_archive_pushes_nothing(self):
        self.assertEqual(self.run_script(("dev.xila.clock", "1.0.0", str(self.archive)))[0], 0)
        head = self.remote_head()
        changed = self.root / "changed" / self.archive.name
        changed.parent.mkdir()
        changed.write_bytes(b"archive two")
        other = self.root / "dev.xila.weather-2.0.0-wasm32-wasip1.xpk"
        other.write_bytes(b"weather")
        status, errors = self.run_script(
            ("dev.xila.weather", "2.0.0", str(other)),
            ("dev.xila.clock", "1.0.0", str(changed)),
            directory=self.clone("second"),
        )
        self.assertEqual(status, 1)
        self.assertIn("different bytes", errors)
        self.assertEqual(self.remote_head(), head)

    def test_retries_after_failed_fetch(self):
        moved = self.root / "moved.git"
        self.remote.rename(moved)

        def restore(seconds):
            if moved.exists():
                moved.rename(self.remote)

        with mock.patch.object(publish_pages.time, "sleep", side_effect=restore):
            status, errors = self.run_script(("dev.xila.clock", "1.0.0", str(self.archive)))
        self.assertEqual(status, 0, errors)
        self.assertIn("Fetch attempt 1 of 2 failed", errors)

    def test_waits_until_pages_serves_the_archive(self):
        package = publish_pages.parse_package("dev.xila.clock", "1.0.0", str(self.archive))
        answers = [None, b"stale", b"archive one"]
        with contextlib.redirect_stdout(io.StringIO()):
            publish_pages.wait_until_served(
                "https://example.github.io/applications/", [package], timeout=60, interval=0,
                fetch=lambda url: answers.pop(0),
            )
        self.assertEqual(answers, [])

    def test_download_returns_none_on_a_dropped_connection(self):
        for error in (ConnectionResetError(), publish_pages.http.client.RemoteDisconnected("closed")):
            with mock.patch.object(publish_pages.urllib.request, "urlopen", side_effect=error):
                self.assertIsNone(publish_pages.download("https://example.github.io/applications/a.xpk"))

    def test_fails_when_pages_does_not_serve_the_archive(self):
        package = publish_pages.parse_package("dev.xila.clock", "1.0.0", str(self.archive))
        with self.assertRaises(RuntimeError):
            publish_pages.wait_until_served(
                "https://example.github.io/applications/", [package], timeout=0, interval=0,
                fetch=lambda url: b"other bytes",
            )

    def test_rejects_plain_http_site(self):
        with self.assertRaises(publish_pages.PublicationError):
            publish_pages.normalize_base_url("http://example.github.io/applications/")


if __name__ == "__main__":
    unittest.main()
