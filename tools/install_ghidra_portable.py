#!/usr/bin/env python3
"""Opt-in portable Ghidra installer for a user-local application data prefix.

This helper is NEVER run automatically or by CI. It performs a network download only when invoked
with --approve-download and an explicit official upstream URL and SHA-256 digest supplied by the
user. It never uses sudo, never writes system directories, rejects traversal/symlink archive
members, refuses to overwrite an existing installation, and never executes files from the archive.
"""

import argparse
import datetime
import hashlib
import json
import os
import pathlib
import shutil
import sys
import tempfile
import urllib.parse
import urllib.request
import zipfile

ALLOWED_HOSTS = {"github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"}
SYSTEM_ROOTS = ("/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/opt", "/proc", "/root", "/sbin", "/sys", "/usr", "/var")


def default_prefix() -> pathlib.Path:
    data = pathlib.Path.home() / ".local" / "share"
    return data / "FirmwareScope" / "FirmwareScope" / "tools" / "ghidra"


def reject_system_path(target: pathlib.Path) -> None:
    text = str(target)
    for root in SYSTEM_ROOTS:
        if text == root or text.startswith(root + "/"):
            raise ValueError(f"refusing to install into a system directory: {target}")


def file_entry(root: pathlib.Path, relative: str) -> dict:
    path = root / relative
    data = path.read_bytes() if path.is_file() else b""
    return {
        "path": relative,
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
    }


def read_version(root: pathlib.Path) -> str:
    props = root / "Ghidra" / "application.properties"
    try:
        for line in props.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("application.version="):
                return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return ""


def load_existing_registry(registry_path: pathlib.Path) -> list[dict]:
    if not registry_path.exists() and not registry_path.is_symlink():
        return []
    if registry_path.is_symlink() or not registry_path.is_file():
        raise ValueError(f"managed tool registry is a symlink or not a regular file: {registry_path}")
    if registry_path.stat().st_size > 1024 * 1024:
        raise ValueError("managed tool registry exceeds 1 MiB")
    raw = json.loads(registry_path.read_text(encoding="utf-8"))
    if raw.get("schema") != "firmwarescope.tool-registry.v1" or not isinstance(raw.get("entries"), list):
        raise ValueError("managed tool registry has an unsupported or invalid schema")
    entries = []
    for entry in raw["entries"][:64]:
        if isinstance(entry, dict) and isinstance(entry.get("relativePath"), str):
            entries.append(entry)
    return entries


def write_registry(registry_path: pathlib.Path, entries: list[dict], new_entry: dict) -> None:
    combined = [e for e in entries if e.get("relativePath") != new_entry["relativePath"]]
    combined.append(new_entry)
    combined = combined[:64]
    payload = {
        "schema": "firmwarescope.tool-registry.v1",
        "managedRoot": str(registry_path.parent),
        "entries": combined,
    }
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    fd, temp_name = tempfile.mkstemp(prefix=".registry-", dir=str(registry_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(temp_name, 0o600)
        os.replace(temp_name, registry_path)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


def validate_url(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        raise ValueError("only HTTPS URLs are accepted")
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError(f"URL host must be an official GitHub release host ({', '.join(sorted(ALLOWED_HOSTS))})")
    if parsed.username or parsed.password:
        raise ValueError("credentials in URL are not accepted")


def safe_extract(zf: zipfile.ZipFile, destination: pathlib.Path) -> None:
    root = destination.resolve()
    for info in zf.infolist():
        name = pathlib.PurePosixPath(info.filename)
        if name.is_absolute() or ".." in name.parts:
            raise ValueError(f"unsafe archive path: {info.filename}")
        target = (destination / info.filename).resolve()
        if root != target and root not in target.parents:
            raise ValueError(f"archive entry escapes extraction root: {info.filename}")
        mode = (info.external_attr >> 16) & 0o170000
        if mode == 0o120000:
            raise ValueError(f"symlink archive entries are rejected: {info.filename}")
        if info.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(info, "r") as src, open(target, "wb") as dst:
            shutil.copyfileobj(src, dst, 1024 * 1024)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive-url", help="official Ghidra release .zip URL (explicit user choice)")
    parser.add_argument("--sha256", help="expected SHA-256 digest of the downloaded archive")
    parser.add_argument("--approve-download", action="store_true", help="explicit approval to download the archive")
    parser.add_argument("--prefix", type=pathlib.Path, default=default_prefix(),
                        help="target application-owned install directory (never system-wide)")
    parser.add_argument("--archive", type=pathlib.Path, help="use an already downloaded official archive instead of downloading")
    args = parser.parse_args()

    target = args.prefix.expanduser().resolve()
    try:
        reject_system_path(target)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if target.exists() or target.is_symlink():
        print(f"refusing to overwrite existing installation: {target}", file=sys.stderr)
        return 1
    parent = target.parent
    if parent.exists() and (parent.is_symlink() or not parent.is_dir()):
        print(f"managed installation parent is not a safe directory: {parent}", file=sys.stderr)
        return 1
    registry_path = parent / "registry.json"
    try:
        existing_entries = load_existing_registry(registry_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"refusing to modify unsafe or invalid managed tool registry: {exc}", file=sys.stderr)
        return 1
    if not args.sha256 or len(args.sha256) != 64 or any(c not in "0123456789abcdefABCDEF" for c in args.sha256):
        print("a 64-character hexadecimal --sha256 digest from the official release is required", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(prefix="firmwarescope-ghidra-install-") as tmp:
        work = pathlib.Path(tmp)
        if args.archive:
            archive_path = args.archive.expanduser().resolve()
            if not archive_path.is_file():
                print(f"archive not found: {archive_path}", file=sys.stderr)
                return 2
        else:
            if not args.approve_download:
                print("no download performed. Pass --approve-download with --archive-url and --sha256 to approve a user-space download.", file=sys.stderr)
                return 2
            if not args.archive_url:
                print("--archive-url is required with --approve-download", file=sys.stderr)
                return 2
            try:
                validate_url(args.archive_url)
            except ValueError as exc:
                print(str(exc), file=sys.stderr)
                return 2
            archive_path = work / "ghidra-release.zip"
            print(f"Downloading explicitly approved official archive to temporary storage: {args.archive_url}")
            req = urllib.request.Request(args.archive_url, headers={"User-Agent": "FirmwareScope-PortableGhidraInstaller/1"})
            with urllib.request.urlopen(req, timeout=60) as resp, open(archive_path, "wb") as out:
                total = 0
                while True:
                    chunk = resp.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > 1024 * 1024 * 1024:
                        raise ValueError("download exceeds the 1 GiB installer bound")
                    out.write(chunk)

        digest = hashlib.sha256()
        with open(archive_path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                digest.update(chunk)
        actual = digest.hexdigest()
        if actual.lower() != args.sha256.lower():
            print(f"SHA-256 mismatch: expected {args.sha256}, got {actual}", file=sys.stderr)
            return 1

        extracted = work / "extracted"
        extracted.mkdir()
        with zipfile.ZipFile(archive_path) as zf:
            safe_extract(zf, extracted)
        candidates = []
        for launcher in extracted.rglob("support/analyzeHeadless"):
            root = launcher.parent.parent
            if launcher.is_file() and (root / "Ghidra" / "application.properties").is_file():
                candidates.append(root)
        unique = sorted({c.resolve() for c in candidates})
        if len(unique) != 1:
            print("archive does not contain one recognizable Ghidra distribution (support/analyzeHeadless + Ghidra/application.properties)", file=sys.stderr)
            return 1
        launcher = unique[0] / "support" / "analyzeHeadless"
        launcher.chmod(launcher.stat().st_mode | 0o111)
        recorded = []
        for rel in ("Ghidra/application.properties", "support/analyzeHeadless", "ghidraRun"):
            if (unique[0] / rel).is_file() and not (unique[0] / rel).is_symlink():
                recorded.append(file_entry(unique[0], rel))
        version = read_version(unique[0])
        installed_at = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()
        source = args.archive_url if args.archive_url else f"user-supplied-archive:{args.archive.name}"
        provenance = ("Explicit user-approved official archive with verified SHA-256; extracted into an application-owned "
                      "user-space managed tool directory without sudo, shell startup edits or execution of archive files.")
        marker = {
            "schema": "firmwarescope.tool-manifest.v1",
            "id": "ghidra",
            "name": "Ghidra (managed portable installation)",
            "version": version,
            "archiveSha256": actual.lower(),
            "source": source,
            "provenance": provenance,
            "installedAt": installed_at,
            "files": recorded,
        }
        marker_path = unique[0] / ".firmwarescope-tool.json"
        marker_path.write_text(json.dumps(marker, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        manifest_sha = hashlib.sha256(marker_path.read_bytes()).hexdigest()
        parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(unique[0]), str(target))
        installed = dict(marker)
        installed.update({
            "relativePath": target.name,
            "installPath": str(target),
            "status": "installed",
            "statusDetail": "Verified installed manifest; not yet checked by runtime compatibility discovery.",
            "manifestSha256": manifest_sha,
            "recordedFiles": [f["path"] for f in recorded],
        })
        try:
            write_registry(registry_path, existing_entries, installed)
        except OSError as exc:
            shutil.rmtree(target, ignore_errors=True)
            print(f"could not update managed tool registry; installation rolled back: {exc}", file=sys.stderr)
            return 1
    print(f"Portable Ghidra {version} installed under {target}")
    print(f"Managed tool registry updated: {registry_path}")
    print("Run firmwareScope doctor --json or configure this directory in Settings / FIRMWARESCOPE_GHIDRA_DIR.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
