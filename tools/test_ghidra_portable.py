#!/usr/bin/env python3
"""Offline self-test for tools/install_ghidra_portable.py using synthetic archives (no network)."""

import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
INSTALLER = ROOT / "tools" / "install_ghidra_portable.py"


def make_archive(path: pathlib.Path, traversal: bool = False) -> str:
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("ghidra_10.4_PUBLIC/Ghidra/application.properties", "application.version=10.4.2-FAKE\n")
        info = zipfile.ZipInfo("ghidra_10.4_PUBLIC/support/analyzeHeadless")
        info.external_attr = 0o100755 << 16
        zf.writestr(info, "#!/bin/sh\nexit 0\n")
        if traversal:
            zf.writestr("../escape.txt", "should never be extracted")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="firmwarescope-ghidra-installer-test-") as tmp:
        temp = pathlib.Path(tmp)
        good = temp / "good.zip"
        digest = make_archive(good)
        target = temp / "portable" / "install"
        res = subprocess.run([sys.executable, str(INSTALLER), "--archive", str(good), "--sha256", digest, "--prefix", str(target)],
                             capture_output=True, text=True)
        if res.returncode != 0:
            print(res.stdout, res.stderr, file=sys.stderr)
            return 1
        assert (target / "Ghidra" / "application.properties").is_file()
        assert (target / ".firmwarescope-tool.json").is_file()
        launcher = target / "support" / "analyzeHeadless"
        assert launcher.is_file() and (launcher.stat().st_mode & 0o111)
        marker = json.loads((target / ".firmwarescope-tool.json").read_text())
        assert marker["schema"] == "firmwarescope.tool-manifest.v1" and marker["id"] == "ghidra"
        assert marker["version"] == "10.4.2-FAKE" and marker["archiveSha256"] == digest
        assert len(marker["files"]) == 2
        for entry in marker["files"]:
            data = (target / entry["path"]).read_bytes()
            assert hashlib.sha256(data).hexdigest() == entry["sha256"]
        registry = target.parent / "registry.json"
        assert registry.is_file()
        reg = json.loads(registry.read_text())
        assert reg["schema"] == "firmwarescope.tool-registry.v1"
        assert [e["relativePath"] for e in reg["entries"]] == ["install"]
        # Existing valid registry entries are preserved when another managed tool is installed.
        preserve_root = temp / "preserve"
        preserve_root.mkdir()
        seeded = {
            "schema": "firmwarescope.tool-registry.v1",
            "managedRoot": str(preserve_root),
            "entries": [{"id": "other", "relativePath": "other-tool", "status": "ok"}],
        }
        (preserve_root / "registry.json").write_text(json.dumps(seeded))
        preserved_target = preserve_root / "ghidra"
        res_seed = subprocess.run([sys.executable, str(INSTALLER), "--archive", str(good), "--sha256", digest,
                                   "--prefix", str(preserved_target)], capture_output=True, text=True)
        assert res_seed.returncode == 0, res_seed.stderr
        seeded_after = json.loads((preserve_root / "registry.json").read_text())
        assert {e["relativePath"] for e in seeded_after["entries"]} == {"other-tool", "ghidra"}
        # Existing target must never be overwritten.
        res2 = subprocess.run([sys.executable, str(INSTALLER), "--archive", str(good), "--sha256", digest, "--prefix", str(target)],
                              capture_output=True, text=True)
        assert res2.returncode != 0
        # Wrong digest is rejected before extraction.
        res3 = subprocess.run([sys.executable, str(INSTALLER), "--archive", str(good), "--sha256", "0" * 64, "--prefix", str(temp / "badhash")],
                              capture_output=True, text=True)
        assert res3.returncode != 0 and not (temp / "badhash").exists()
        # Traversal archive is rejected and nothing escapes.
        bad = temp / "bad.zip"
        bad_digest = make_archive(bad, traversal=True)
        res4 = subprocess.run([sys.executable, str(INSTALLER), "--archive", str(bad), "--sha256", bad_digest, "--prefix", str(temp / "traversal" / "install")],
                              capture_output=True, text=True)
        assert res4.returncode != 0 and not (temp / "traversal" / "escape.txt").exists()
        # Network is refused without explicit approval.
        res5 = subprocess.run([sys.executable, str(INSTALLER), "--archive-url", "https://github.com/NationalSecurityAgency/ghidra/releases/download/x/y.zip",
                               "--sha256", digest, "--prefix", str(temp / "nodownload")], capture_output=True, text=True)
        assert res5.returncode != 0 and not (temp / "nodownload").exists()
    print("portable Ghidra installer offline self-test OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
