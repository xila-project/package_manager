#!/usr/bin/env python3
"""Commit package archives to a GitHub Pages branch and print their URLs.

Each archive goes to `packages/<identifier>/<version>/<file name>` on the
branch. A published archive is never replaced: a registry entry pins its
SHA-256 and size. The same bytes at the same path count as already published,
so a workflow can run again. Different bytes at that path are an error.

The directory must be a Git checkout of the branch with push access. The
script fetches the branch before each attempt, so several releases can push
at about the same time: a failed fetch or a rejected push is retried on the
new branch tip, with a jittered exponential backoff.

GitHub Pages deploys the branch after the push, asynchronously. The script
then downloads each URL until it returns the archive bytes, and fails after
--serve-timeout seconds.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import http.client
import os
from pathlib import Path
import random
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid

# The identifier rule of `valid_identifier` in crates/manifest/src/namespace.rs.
IDENTIFIER_COMPONENT_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$")
MINIMUM_IDENTIFIER_COMPONENTS = 3
MAXIMUM_IDENTIFIER_LENGTH = 96
VERSION_PATTERN = re.compile(
    r"^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)
FILE_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*\.xpk$")
BRANCH_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")
# Releases are a few hundred kilobytes. A Pages site holds at most 1 GB.
MAXIMUM_ARCHIVE_BYTES = 16 * 1024 * 1024
DEFAULT_ATTEMPTS = 8
MAXIMUM_PAUSE_SECONDS = 60.0
DEFAULT_SERVE_TIMEOUT_SECONDS = 600
SERVE_INTERVAL_SECONDS = 10.0


class PublicationError(Exception):
    """An archive cannot be published. Another attempt does not help."""


@dataclass(frozen=True)
class Package:
    identifier: str
    version: str
    archive: Path

    @property
    def relative_path(self) -> str:
        return f"packages/{self.identifier}/{self.version}/{self.archive.name}"


def valid_identifier(identifier: str) -> bool:
    """Apply the reverse-DNS identifier rule of the manifest crate."""
    components = identifier.split(".")
    return (
        len(identifier) <= MAXIMUM_IDENTIFIER_LENGTH
        and len(components) >= MINIMUM_IDENTIFIER_COMPONENTS
        and all(IDENTIFIER_COMPONENT_PATTERN.fullmatch(component) for component in components)
    )


def parse_package(identifier: str, version: str, archive: str) -> Package:
    """Validate one `--package` triplet."""
    if not valid_identifier(identifier):
        raise PublicationError(f"invalid package identifier {identifier!r}")
    if not VERSION_PATTERN.fullmatch(version):
        raise PublicationError(f"invalid package version {version!r}")
    path = Path(archive)
    if not FILE_NAME_PATTERN.fullmatch(path.name):
        raise PublicationError(f"invalid archive file name {path.name!r}")
    if path.is_symlink() or not path.is_file():
        raise PublicationError(f"{path} is not a regular file")
    if path.stat().st_size > MAXIMUM_ARCHIVE_BYTES:
        raise PublicationError(f"{path} is larger than {MAXIMUM_ARCHIVE_BYTES} bytes")
    return Package(identifier, version, path)


def normalize_base_url(url: str) -> str:
    """Return the HTTPS site URL with one trailing slash."""
    if not re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[0-9]+)?(?:/[A-Za-z0-9._~/-]*)?", url):
        raise PublicationError(f"invalid Pages site URL {url!r}; expected an HTTPS URL")
    return url.rstrip("/") + "/"


def git(directory: Path, *arguments: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(directory), *arguments],
        check=check,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )


def stage(directory: Path, packages: list[Package]) -> list[Package]:
    """Copy the archives into the checkout and return the new ones."""
    added = []
    root = directory.resolve()
    for package in packages:
        target = directory / package.relative_path
        # Refuse links anywhere on the path: they could point outside the site.
        for parent in [target, *target.parents]:
            if parent == directory:
                break
            if parent.is_symlink():
                raise PublicationError(f"{package.relative_path}: {parent} is a link")
        if target.exists():
            if not target.is_file():
                raise PublicationError(f"{package.relative_path} exists and is not a file")
            if target.read_bytes() != package.archive.read_bytes():
                raise PublicationError(
                    f"{package.relative_path} is already published with different bytes; "
                    "a published archive is never replaced, release a new version"
                )
            print(f"Already published: {package.relative_path}")
            continue
        if not target.resolve().is_relative_to(root):
            raise PublicationError(f"{package.relative_path} is outside the checkout")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(package.archive, target)
        git(directory, "add", "--", package.relative_path)
        added.append(package)
    return added


def commit_message(packages: list[Package]) -> str:
    if len(packages) == 1:
        package = packages[0]
        return f"Publish {package.identifier} {package.version}"
    lines = "".join(f"- {package.identifier} {package.version}\n" for package in packages)
    return f"Publish {len(packages)} package archives\n\n{lines}"


def backoff(attempt: int, pause: float) -> float:
    """Exponential pause with full jitter, so concurrent jobs spread out."""
    return random.uniform(0, min(MAXIMUM_PAUSE_SECONDS, pause * 2 ** attempt))


def publish(
    directory: Path,
    branch: str,
    remote: str,
    packages: list[Package],
    attempts: int,
    pause: float = 2.0,
) -> None:
    """Commit and push the archives, and retry when a fetch fails or another push wins."""
    tracking = f"refs/remotes/{remote}/{branch}"
    for attempt in range(1, attempts + 1):
        fetch = git(directory, "fetch", "--depth=1", remote, f"+refs/heads/{branch}:{tracking}", check=False)
        if fetch.returncode != 0:
            step, details = "Fetch", fetch.stdout
        else:
            git(directory, "checkout", "--quiet", "-B", branch, tracking)
            git(directory, "reset", "--quiet", "--hard", tracking)
            git(directory, "clean", "--quiet", "-d", "--force")
            added = stage(directory, packages)
            if not added:
                print("No new archive to publish")
                return
            git(directory, "commit", "--quiet", "-m", commit_message(added))
            push = git(directory, "push", "--quiet", remote, f"HEAD:refs/heads/{branch}", check=False)
            if push.returncode == 0:
                for package in added:
                    print(f"Published: {package.relative_path}")
                return
            step, details = "Push", push.stdout
        print(f"{step} attempt {attempt} of {attempts} failed:\n{details.strip()}", file=sys.stderr)
        if attempt < attempts:
            time.sleep(backoff(attempt, pause))
    raise RuntimeError(f"could not publish to {branch} after {attempts} attempts")


def download(url: str) -> bytes | None:
    """Return the body of a 200 response, or None for an error status."""
    # A unique query skips cached responses, such as a 404 before deployment.
    request = urllib.request.Request(f"{url}?check={uuid.uuid4().hex}", headers={"Cache-Control": "no-cache"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.read(MAXIMUM_ARCHIVE_BYTES + 1)
    except (OSError, http.client.HTTPException):
        # A dropped or reset connection is retried like an error status.
        # OSError includes urllib.error.URLError and TimeoutError.
        return None


def wait_until_served(
    base_url: str,
    packages: list[Package],
    timeout: float,
    interval: float = SERVE_INTERVAL_SECONDS,
    fetch=download,
) -> None:
    """Wait until GitHub Pages serves the bytes of each archive."""
    expected = {
        base_url + package.relative_path: hashlib.sha256(package.archive.read_bytes()).hexdigest()
        for package in packages
    }
    deadline = time.monotonic() + timeout
    while True:
        for url, digest in list(expected.items()):
            body = fetch(url)
            if body is not None and hashlib.sha256(body).hexdigest() == digest:
                print(f"Served: {url}")
                del expected[url]
        if not expected:
            return
        if time.monotonic() >= deadline:
            raise RuntimeError(
                f"GitHub Pages does not serve {len(expected)} archive(s) after {timeout:.0f} seconds: "
                + ", ".join(expected)
                + ". Check the Pages build of the branch, or request one with "
                "`gh api --method POST repos/<owner>/<repository>/pages/builds`"
            )
        time.sleep(interval)


def write_outputs(base_url: str, packages: list[Package], output: Path | None, summary: Path | None) -> None:
    urls = [base_url + package.relative_path for package in packages]
    for url in urls:
        print(url)
    if output is not None:
        with output.open("a", encoding="utf-8") as stream:
            stream.write(f"url={urls[0]}\n")
            stream.write("urls<<XILA_PAGES_URLS\n" + "".join(f"{url}\n" for url in urls) + "XILA_PAGES_URLS\n")
    if summary is not None:
        with summary.open("a", encoding="utf-8") as stream:
            stream.write("### Package archives on GitHub Pages\n\n")
            stream.write("Use these URLs in the registry entries.\n\n")
            for package, url in zip(packages, urls):
                stream.write(f"- `{package.identifier}` {package.version}: {url}\n")


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--directory", type=Path, required=True, help="checkout of the Pages branch")
    parser.add_argument("--base-url", required=True, help="URL of the Pages site, for example https://owner.github.io/repository/")
    parser.add_argument("--branch", default="gh-pages")
    parser.add_argument("--remote", default="origin")
    parser.add_argument("--attempts", type=int, default=DEFAULT_ATTEMPTS)
    parser.add_argument(
        "--serve-timeout",
        type=float,
        default=DEFAULT_SERVE_TIMEOUT_SECONDS,
        help="seconds to wait until Pages serves each archive (0 skips the check)",
    )
    parser.add_argument(
        "--package",
        nargs=3,
        action="append",
        required=True,
        metavar=("IDENTIFIER", "VERSION", "ARCHIVE"),
    )
    parser.add_argument("--github-output", type=Path, default=os.environ.get("GITHUB_OUTPUT") or None)
    parser.add_argument("--summary", type=Path, default=os.environ.get("GITHUB_STEP_SUMMARY") or None)
    options = parser.parse_args(arguments)
    try:
        if not BRANCH_PATTERN.fullmatch(options.branch) or ".." in options.branch:
            raise PublicationError(f"invalid branch name {options.branch!r}")
        if options.attempts < 1:
            raise PublicationError("--attempts must be at least 1")
        base_url = normalize_base_url(options.base_url)
        packages = [parse_package(*package) for package in options.package]
        paths = [package.relative_path for package in packages]
        if len(set(paths)) != len(paths):
            raise PublicationError("two archives use the same path")
        publish(options.directory, options.branch, options.remote, packages, options.attempts)
        if options.serve_timeout > 0:
            wait_until_served(base_url, packages, options.serve_timeout)
        write_outputs(base_url, packages, options.github_output, options.summary)
    except (PublicationError, RuntimeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except subprocess.CalledProcessError as error:
        print(f"error: git {' '.join(error.cmd[3:])} failed:\n{error.stdout}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
