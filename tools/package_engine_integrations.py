#!/usr/bin/env python3
"""Build the engine integration release assets from a Windows x64 build.

Takes the staged x64 collector package (the `anticheat-x64` build artifact:
bin/anticheat.exe, tools/telemetry_shipper.py, tools/transport_common.py and
attestation-digest.txt) and the examples in integrations/, and writes:

anticheat-unreal-plugin.zip   AnticheatTelemetry/ (drop into <Project>/Plugins/)
anticheat-godot-addon.zip     addons/anticheat_telemetry/ (extract into the project)
anticheat-unity-package.zip   io.github.amandykovxd.anticheat-telemetry/ (into Packages/)
anticheat-unity-package.tgz   package/... (UPM "Add package from tarball")

Each engine's example code looks for the collector at the path this script
puts it, and tests/test_integrations.py checks that they agree. After writing
the archives the script reopens them and fails if an expected file is
missing, so the CI smoke step and the release workflow catch a broken layout.

The archives are reproducible: entries are sorted and carry fixed
timestamps, owners and modes.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import sys
import tarfile
import zipfile
from pathlib import Path, PurePosixPath
from typing import Dict, Iterable, List, Tuple

ROOT = Path(__file__).resolve().parents[1]
INTEGRATIONS = ROOT / "integrations"

UNITY_PACKAGE_NAME = "io.github.amandykovxd.anticheat-telemetry"

# Where each engine example expects the bundled collector, relative to the
# plugin, addon or package root. The engine code repeats these literals;
# tests/test_integrations.py checks that it does.
UNREAL_BUNDLE = "Source/ThirdParty/AnticheatTelemetry/Win64"
GODOT_BUNDLE = "bin/windows"
UNITY_BUNDLE = "Collector~/windows-x64"

# Files taken from the x64 build artifact, and their path inside a bundle.
COLLECTOR_FILES: Tuple[Tuple[str, str], ...] = (
    ("bin/anticheat.exe", "anticheat.exe"),
    ("attestation-digest.txt", "attestation-digest.txt"),
    ("tools/telemetry_shipper.py", "tools/telemetry_shipper.py"),
    ("tools/transport_common.py", "tools/transport_common.py"),
)

ASSETS = (
    "anticheat-unreal-plugin.zip",
    "anticheat-godot-addon.zip",
    "anticheat-unity-package.zip",
    "anticheat-unity-package.tgz",
)

SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
ZIP_TIME = (1980, 1, 1, 0, 0, 0)
EXECUTABLE_SUFFIXES = {".exe", ".py"}

Entries = Dict[str, bytes]  # archive path -> content


class PackagingError(Exception):
    pass


def _files_under(directory: Path) -> Iterable[Tuple[str, Path]]:
    for path in sorted(directory.rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts:
            yield path.relative_to(directory).as_posix(), path


def _collector_files(collector_dir: Path) -> Dict[str, bytes]:
    files: Dict[str, bytes] = {}
    for source, target in COLLECTOR_FILES:
        path = collector_dir / source
        if not path.is_file():
            raise PackagingError(f"{path} is missing from the collector build")
        files[target] = path.read_bytes()
    digest = hashlib.sha256(files["anticheat.exe"]).hexdigest()
    identity = dict(
        line.split("=", 1)
        for line in files["attestation-digest.txt"].decode("ascii").splitlines()
        if "=" in line
    )
    for key in (
        "collector_version",
        "collector_file_sha256",
        "collector_expected_mapped_sha256",
    ):
        if key not in identity:
            raise PackagingError(f"attestation-digest.txt has no {key}")
    if identity["collector_file_sha256"] != digest:
        raise PackagingError(
            "attestation-digest.txt does not describe bin/anticheat.exe "
            f"({identity['collector_file_sha256']} != {digest})"
        )
    return files


def _readme(engine: str, version: str, bundle: str) -> bytes:
    return (
        f"Anticheat Telemetry {engine} example, release {version}\n"
        "EXAMPLE, NOT A PRODUCTION SDK. MIT licensed (see LICENSE).\n"
        "\n"
        f"{bundle}/anticheat.exe is the signed-release x64 collector.\n"
        f"{bundle}/attestation-digest.txt is its attestation identity: register it\n"
        "with your receiver (--trusted-collector), see the quickstart.\n"
        f"{bundle}/tools/ holds the optional telemetry shipper (needs Python 3.9+).\n"
        "\n"
        "Quickstart: https://github.com/amandykovxd/anticheat/blob/"
        f"v{version}/docs/indie-quickstart.md\n"
    ).encode("ascii")


def _stamp_json_version(text: bytes, key: str, version: str, indent: str) -> bytes:
    document = json.loads(text)
    if key not in document:
        raise PackagingError(f"manifest has no {key!r}")
    document[key] = version
    return (json.dumps(document, indent=indent, ensure_ascii=False) + "\n").encode(
        "utf-8"
    )


def unreal_entries(collector: Dict[str, bytes], version: str) -> Entries:
    source = INTEGRATIONS / "unreal" / "AnticheatTelemetry"
    entries: Entries = {}
    for relative, path in _files_under(source):
        entries[f"AnticheatTelemetry/{relative}"] = path.read_bytes()
    manifest = "AnticheatTelemetry/AnticheatTelemetry.uplugin"
    entries[manifest] = _stamp_json_version(
        entries[manifest], "VersionName", version, "\t"
    )
    for relative, content in collector.items():
        entries[f"AnticheatTelemetry/{UNREAL_BUNDLE}/{relative}"] = content
    entries["AnticheatTelemetry/LICENSE"] = (ROOT / "LICENSE").read_bytes()
    entries["AnticheatTelemetry/README.txt"] = _readme(
        "Unreal Engine 5", version, UNREAL_BUNDLE
    )
    return entries


def godot_entries(collector: Dict[str, bytes], version: str) -> Entries:
    source = INTEGRATIONS / "godot" / "addons" / "anticheat_telemetry"
    prefix = "addons/anticheat_telemetry"
    entries: Entries = {}
    for relative, path in _files_under(source):
        entries[f"{prefix}/{relative}"] = path.read_bytes()
    config = entries[f"{prefix}/plugin.cfg"].decode("utf-8")
    config, count = re.subn(
        r'(?m)^version="[^"]*"(?=\r?$)', f'version="{version}"', config
    )
    if count != 1:
        raise PackagingError("plugin.cfg has no version line")
    entries[f"{prefix}/plugin.cfg"] = config.encode("utf-8")
    for relative, content in collector.items():
        entries[f"{prefix}/{GODOT_BUNDLE}/{relative}"] = content
    entries[f"{prefix}/LICENSE"] = (ROOT / "LICENSE").read_bytes()
    entries[f"{prefix}/README.txt"] = _readme("Godot 4", version, GODOT_BUNDLE)
    return entries


def unity_entries(collector: Dict[str, bytes], version: str, prefix: str) -> Entries:
    """The UPM package under `prefix` (package/ for a tarball)."""
    source = INTEGRATIONS / "unity"
    entries: Entries = {}
    for relative, path in _files_under(source):
        entries[f"{prefix}/{relative}"] = path.read_bytes()
    entries[f"{prefix}/package.json"] = _stamp_json_version(
        entries[f"{prefix}/package.json"], "version", version, "  "
    )
    for relative, content in collector.items():
        entries[f"{prefix}/{UNITY_BUNDLE}/{relative}"] = content
    # Unity does not import folders whose name ends in "~", so files there
    # need no .meta and the collector is not treated as an asset.
    entries[f"{prefix}/Collector~/LICENSE"] = (ROOT / "LICENSE").read_bytes()
    entries[f"{prefix}/Collector~/README.txt"] = _readme("Unity", version, UNITY_BUNDLE)
    return entries


def _mode(name: str) -> int:
    return 0o755 if PurePosixPath(name).suffix in EXECUTABLE_SUFFIXES else 0o644


def write_zip(path: Path, entries: Entries) -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name in sorted(entries):
            info = zipfile.ZipInfo(name, date_time=ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3  # Unix, so that the mode below is honored
            info.external_attr = (0o100000 | _mode(name)) << 16
            archive.writestr(info, entries[name])


def write_tgz(path: Path, entries: Entries) -> None:
    with path.open("wb") as raw, gzip.GzipFile(
        filename="", mode="wb", fileobj=raw, mtime=0
    ) as compressed, tarfile.open(
        fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT
    ) as archive:
        for name in sorted(entries):
            info = tarfile.TarInfo(name)
            info.size = len(entries[name])
            info.mode = _mode(name)
            info.mtime = 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            archive.addfile(info, io.BytesIO(entries[name]))


def read_archive(path: Path) -> Entries:
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as archive:
            return {
                name: archive.read(name)
                for name in archive.namelist()
                if not name.endswith("/")
            }
    with tarfile.open(path, "r:gz") as archive:
        entries: Entries = {}
        for member in archive.getmembers():
            if member.isfile():
                handle = archive.extractfile(member)
                assert handle is not None
                entries[member.name] = handle.read()
        return entries


def expected_layout(asset: str) -> Tuple[str, List[str]]:
    """Package root and the files every build of `asset` must contain."""
    if asset == "anticheat-unreal-plugin.zip":
        root, bundle = "AnticheatTelemetry", UNREAL_BUNDLE
        own = [
            "AnticheatTelemetry.uplugin",
            "Source/AnticheatTelemetry/AnticheatTelemetry.Build.cs",
            "Source/AnticheatTelemetry/Public/AnticheatTelemetrySubsystem.h",
            "Source/AnticheatTelemetry/Private/AnticheatTelemetrySubsystem.cpp",
            "Source/AnticheatTelemetry/Private/AnticheatTelemetryModule.cpp",
        ]
    elif asset == "anticheat-godot-addon.zip":
        root, bundle = "addons/anticheat_telemetry", GODOT_BUNDLE
        own = [
            "plugin.cfg",
            "plugin.gd",
            "anticheat_telemetry.gd",
            "export_plugin.gd",
            "bin/.gdignore",
        ]
    elif asset in ("anticheat-unity-package.zip", "anticheat-unity-package.tgz"):
        root = "package" if asset.endswith(".tgz") else UNITY_PACKAGE_NAME
        bundle = UNITY_BUNDLE
        own = [
            "package.json",
            "Runtime/AnticheatTelemetry.Runtime.asmdef",
            "Runtime/AnticheatTelemetryClient.cs",
            "Runtime/LaunchTicket.cs",
            "Editor/AnticheatTelemetry.Editor.asmdef",
            "Editor/CopyCollectorIntoPlayer.cs",
        ]
    else:
        raise PackagingError(f"unknown asset {asset}")
    license_file = (
        "Collector~/LICENSE" if asset.startswith("anticheat-unity") else "LICENSE"
    )
    files = (
        own + [f"{bundle}/{target}" for _, target in COLLECTOR_FILES] + [license_file]
    )
    return root, [f"{root}/{name}" for name in files]


def _check_unity_package(entries: Entries, root: str, version: str) -> None:
    manifest = json.loads(entries[f"{root}/package.json"])
    if manifest.get("name") != UNITY_PACKAGE_NAME:
        raise PackagingError(f"package.json name is {manifest.get('name')!r}")
    if manifest.get("version") != version:
        raise PackagingError(
            f"package.json version is {manifest.get('version')!r}, not {version}"
        )
    # An immutable (tarball or git) package needs a .meta next to every file
    # and folder Unity imports; folders ending in "~" are not imported.
    paths = set(entries)
    folders = {str(PurePosixPath(name).parent) for name in paths}
    for name in sorted(paths | folders):
        relative = PurePosixPath(name).relative_to(root) if name != root else None
        if relative is None or str(relative) == ".":
            continue
        if any(part.endswith("~") for part in relative.parts) or name.endswith(".meta"):
            continue
        if f"{name}.meta" not in paths:
            raise PackagingError(f"{name} has no .meta file")


def verify(output: Path, collector: Dict[str, bytes], version: str) -> None:
    for asset in ASSETS:
        path = output / asset
        if not path.is_file():
            raise PackagingError(f"{asset} was not written")
        entries = read_archive(path)
        root, required = expected_layout(asset)
        missing = [name for name in required if name not in entries]
        if missing:
            raise PackagingError(f"{asset} is missing {missing}")
        outside = [name for name in entries if not name.startswith(root + "/")]
        if outside:
            raise PackagingError(f"{asset} has files outside {root}/: {outside}")
        bundled = [name for name in required if name.endswith("/anticheat.exe")]
        if len(bundled) != 1 or entries[bundled[0]] != collector["anticheat.exe"]:
            raise PackagingError(f"{asset} does not carry the built anticheat.exe")
        if asset.startswith("anticheat-unity"):
            _check_unity_package(entries, root, version)


def build(collector_dir: Path, version: str, output: Path) -> List[Path]:
    if version.startswith("v"):
        version = version[1:]
    if SEMVER_RE.fullmatch(version) is None:
        raise PackagingError(f"{version!r} is not a semantic version")
    collector = _collector_files(collector_dir)
    output.mkdir(parents=True, exist_ok=True)
    write_zip(
        output / "anticheat-unreal-plugin.zip", unreal_entries(collector, version)
    )
    write_zip(output / "anticheat-godot-addon.zip", godot_entries(collector, version))
    write_zip(
        output / "anticheat-unity-package.zip",
        unity_entries(collector, version, UNITY_PACKAGE_NAME),
    )
    write_tgz(
        output / "anticheat-unity-package.tgz",
        unity_entries(collector, version, "package"),
    )
    verify(output, collector, version)
    return [output / asset for asset in ASSETS]


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--collector-dir",
        required=True,
        type=Path,
        help="staged x64 package: bin/anticheat.exe, tools/, attestation-digest.txt",
    )
    parser.add_argument("--version", required=True, help="release version, e.g. v0.6.0")
    parser.add_argument(
        "--output", required=True, type=Path, help="directory for the archives"
    )
    arguments = parser.parse_args(argv)
    try:
        paths = build(arguments.collector_dir, arguments.version, arguments.output)
    except (PackagingError, OSError, ValueError) as error:
        print(f"engine packaging failed: {error}", file=sys.stderr)
        return 1
    for path in paths:
        entries = read_archive(path)
        print(f"{path.name}: {len(entries)} files")
        for name in sorted(entries):
            print(f"  {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
