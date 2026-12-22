#!/usr/bin/env python3
# Copyright 2026-present Orbit Contributors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Check wheel and source-distribution contents before publishing."""

from __future__ import annotations

import sys
import tarfile
import zipfile
from email.parser import Parser
from pathlib import Path

REQUIRED_FILES = {"orbit_secrets_ibm/__init__.py", "orbit_secrets_ibm/py.typed"}
FORBIDDEN_PARTS = {".git", ".venv", "__pycache__", "tests", "dist"}


def check_wheel(path: Path) -> None:
    """Require module markers and valid project metadata in a wheel."""
    with zipfile.ZipFile(path) as archive:
        names = set(archive.namelist())
        assert names >= REQUIRED_FILES, f"{path.name} is missing required package files"
        metadata_files = [name for name in names if name.endswith(".dist-info/METADATA")]
        assert len(metadata_files) == 1, f"{path.name} must contain one METADATA file"
        metadata = Parser().parsestr(archive.read(metadata_files[0]).decode("utf-8"))
        assert metadata["Name"] == "orbit-secrets-ibm", f"unexpected name in {path.name}"
        assert metadata["License-Expression"] == "Apache-2.0", f"unexpected license in {path.name}"
        check_names(path, names)


def check_sdist(path: Path) -> None:
    """Require source, project license, and metadata in a source archive."""
    with tarfile.open(path, "r:gz") as archive:
        names = {member.name for member in archive.getmembers() if member.isfile()}
        relative = {"/".join(name.split("/", 1)[1:]) for name in names if "/" in name}
        assert "LICENSE" in relative, f"{path.name} is missing LICENSE"
        assert "src/orbit_secrets_ibm/__init__.py" in relative, f"{path.name} is missing source"
        pkg_info = [name for name in names if name.endswith("/PKG-INFO")]
        assert len(pkg_info) == 1, f"{path.name} must contain one PKG-INFO file"
        metadata = Parser().parsestr(archive.extractfile(pkg_info[0]).read().decode("utf-8"))  # type: ignore[union-attr]
        assert metadata["Name"] == "orbit-secrets-ibm", f"unexpected name in {path.name}"
        assert metadata["License-Expression"] == "Apache-2.0", f"unexpected license in {path.name}"
        check_names(path, relative)


def check_names(path: Path, names: set[str]) -> None:
    """Reject local environments and test artifacts from distributions."""
    for name in names:
        parts = set(name.split("/"))
        assert not parts.intersection(FORBIDDEN_PARTS), (
            f"unexpected local content in {path.name}: {name}"
        )
        assert not name.endswith((".pyc", ".pyo")), f"bytecode in {path.name}: {name}"


def main() -> int:
    """Inspect every wheel and source archive in the supplied directory."""
    if len(sys.argv) != 2:
        print("usage: check_package.py DIST_DIRECTORY", file=sys.stderr)
        return 2
    directory = Path(sys.argv[1])
    wheels = sorted(directory.glob("*.whl"))
    sdists = sorted(directory.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        raise SystemExit("expected exactly one wheel and one .tar.gz source archive")
    check_wheel(wheels[0])
    check_sdist(sdists[0])
    print(f"Validated {wheels[0].name} and {sdists[0].name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
