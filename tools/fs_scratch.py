#!/usr/bin/env python3
"""Deterministic owned temporary-workspace lifecycle for FirmwareScope qualification tooling.

Scratch data defaults to the repository-local disk-backed ``.artifacts/scratch`` tree rather than
tmpfs-backed ``/tmp``. Every run creates a unique owned directory with a JSON ownership marker
including campaign, random owner token, PID, process start ticks and host boot ID. Cleanup removes
only that exact marked directory and reports failures; it runs on normal completion, handled
exceptions, Python timeouts and SIGINT/SIGTERM. Explicit retention is available with ``keep=True``
or ``FIRMWARESCOPE_KEEP_TEMP=1``. Stale owned workspaces left by SIGKILL or a host crash can be
safely recovered via ``recover_stale_owned``/``fs_scratch.py recover``: active processes are
identified by PID + /proc start ticks + boot ID (never PID existence alone), unowned/markerless
directories are never deleted, and explicitly retained or concurrently active workspaces are
skipped and reported.
"""
from __future__ import annotations

import argparse
import atexit
import datetime
import json
import os
import pathlib
import re
import shutil
import signal
import sys
import tempfile
import threading
import uuid

MARKER_NAME = ".firmwarescope-scratch-owner.json"
MARKER_SCHEMA = "firmwarescope.scratch-owner.v1"
_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,80}$")


class ScratchWorkspaceError(RuntimeError):
    """Raised when owned scratch creation or cleanup cannot be safely completed."""


def repo_root() -> pathlib.Path:
    return pathlib.Path(__file__).resolve().parent.parent


def env_keep_temp() -> bool:
    return os.environ.get("FIRMWARESCOPE_KEEP_TEMP", "").strip().lower() in ("1", "true", "yes", "on")


def default_scratch_base(repo: pathlib.Path | None = None) -> pathlib.Path:
    override = os.environ.get("FIRMWARESCOPE_SCRATCH_DIR", "").strip()
    if override:
        return pathlib.Path(override).expanduser().resolve()
    root = (repo or repo_root()).resolve()
    return root / ".artifacts" / "scratch"


def current_boot_id() -> str:
    try:
        return pathlib.Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    except OSError:
        return ""


def proc_start_ticks(pid: int) -> str:
    """Read field 22 (starttime) from /proc/<pid>/stat, tolerating spaces/parens in comm."""
    try:
        text = pathlib.Path(f"/proc/{pid}/stat").read_text(encoding="ascii", errors="replace")
        tail = text.rsplit(")", 1)[1].strip().split()
        # tail[0] is field 3 (state); starttime is field 22 -> tail[19].
        return tail[19] if len(tail) > 19 else ""
    except (OSError, IndexError):
        return ""


def owned_marker_valid(marker: object, directory: pathlib.Path) -> bool:
    if not isinstance(marker, dict):
        return False
    required = ("campaign", "ownerPid", "ownerToken", "ownerStartTicks", "bootId", "path")
    return (marker.get("schema") == MARKER_SCHEMA
            and all(k in marker and marker[k] not in (None, "") for k in required)
            and isinstance(marker.get("ownerPid"), int)
            and marker.get("path") == str(directory)
            and str(directory.name).startswith(str(marker.get("campaign")) + "-"))


def marker_is_active(marker: dict) -> bool | None:
    """Return True if the owning process is provably still the same process, False if stale, None if unknown."""
    boot = current_boot_id()
    recorded_boot = str(marker.get("bootId", ""))
    if not boot or not recorded_boot:
        return None
    if boot != recorded_boot:
        return False  # host rebooted; same project-local scratch cannot be concurrently owned by old boot
    pid = marker.get("ownerPid")
    ticks = str(marker.get("ownerStartTicks", ""))
    if not isinstance(pid, int) or pid <= 0 or not ticks:
        return None
    live_ticks = proc_start_ticks(pid)
    if not live_ticks:
        return False  # process no longer exists
    return live_ticks == ticks  # PID reused with different start ticks is stale, not active


def recover_stale_owned(base: pathlib.Path | str, campaign: str | None = None) -> dict:
    """Safely remove stale marked owned workspaces under one scratch base.

    Never deletes unmarked/tampered/unrelated directories or directories whose marker belongs to
    an active process; skips explicitly retained debug directories. Removal failures are returned
    explicitly in the report (`errors`) rather than silently ignored.
    """
    root = pathlib.Path(base).resolve()
    report = {"schema": "firmwarescope.scratch-recovery.v1", "base": str(root), "examined": 0,
              "removed": [], "activeSkipped": [], "retainedSkipped": [], "unownedSkipped": [],
              "unknownSkipped": [], "errors": []}
    if not root.is_dir() or root.is_symlink():
        return report
    try:
        children = sorted(root.iterdir())
    except OSError as exc:
        report["errors"].append({"path": str(root), "error": str(exc)})
        return report
    for child in children:
        if child.is_symlink() or not child.is_dir():
            continue
        report["examined"] += 1
        marker_path = child / MARKER_NAME
        try:
            if marker_path.is_symlink() or not marker_path.is_file():
                report["unownedSkipped"].append(str(child))
                continue
            marker = json.loads(marker_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            report["unownedSkipped"].append(str(child))
            report["errors"].append({"path": str(child), "error": f"unreadable marker: {exc}"})
            continue
        if not owned_marker_valid(marker, child.resolve()):
            report["unownedSkipped"].append(str(child))
            continue
        if campaign and marker.get("campaign") != campaign:
            report["unownedSkipped"].append(str(child))
            continue
        if marker.get("retain") is True:
            report["retainedSkipped"].append(str(child))
            continue
        active = marker_is_active(marker)
        if active is True:
            report["activeSkipped"].append(str(child))
            continue
        if active is None:
            report["unknownSkipped"].append(str(child))
            continue
        try:
            if child.is_symlink() or child.resolve().parent != root:
                raise ScratchWorkspaceError("owned path escaped base during recovery")
            shutil.rmtree(child)
            if child.exists():
                raise ScratchWorkspaceError("owned path still exists after removal")
            report["removed"].append(str(child))
        except Exception as exc:  # report failures explicitly
            report["errors"].append({"path": str(child), "error": str(exc)})
    return report


class ScratchManager:
    """Owns one unique scratch run directory and cleans only its own marked subtree."""

    def __init__(self, campaign: str, *, keep: bool = False, base: pathlib.Path | str | None = None,
                 install_signal_handlers: bool = True, recover_stale: bool = True) -> None:
        if not _SAFE_NAME.match(campaign):
            raise ScratchWorkspaceError(f"invalid scratch campaign name: {campaign!r}")
        self.campaign = campaign
        self.keep = bool(keep) or env_keep_temp()
        self.base = pathlib.Path(base).resolve() if base is not None else default_scratch_base()
        if self.base.exists() and self.base.is_symlink():
            raise ScratchWorkspaceError(f"scratch base is a symbolic link: {self.base}")
        self.base.mkdir(parents=True, exist_ok=True)
        self.base = self.base.resolve()
        self.recovery = recover_stale_owned(self.base, campaign) if recover_stale else {}
        self.token = uuid.uuid4().hex
        self.run_root = pathlib.Path(tempfile.mkdtemp(prefix=f"{campaign}-{os.getpid()}-", dir=str(self.base))).resolve()
        if self.run_root.parent != self.base or not self.run_root.name.startswith(f"{campaign}-{os.getpid()}-"):
            raise ScratchWorkspaceError("scratch creation escaped owned base")
        self.marker_path = self.run_root / MARKER_NAME
        self.marker = {
            "schema": MARKER_SCHEMA,
            "campaign": campaign,
            "ownerPid": os.getpid(),
            "ownerToken": self.token,
            "ownerStartTicks": proc_start_ticks(os.getpid()),
            "bootId": current_boot_id(),
            "retain": self.keep,
            "path": str(self.run_root),
            "createdAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        self.marker_path.write_text(json.dumps(self.marker, indent=2), encoding="utf-8")
        self._lock = threading.Lock()
        self._cleaned = False
        self._previous_handlers: dict[int, object] = {}
        self._atexit = None
        if install_signal_handlers and threading.current_thread() is threading.main_thread():
            for sig in (signal.SIGINT, signal.SIGTERM):
                self._previous_handlers[sig] = signal.getsignal(sig)
                signal.signal(sig, self._handle_signal)
        self._atexit = lambda: self._cleanup_at_exit()
        atexit.register(self._atexit)

    def workspace(self, name: str) -> pathlib.Path:
        if not _SAFE_NAME.match(name):
            raise ScratchWorkspaceError(f"invalid owned workspace name: {name!r}")
        path = (self.run_root / name).resolve()
        if path.parent != self.run_root:
            raise ScratchWorkspaceError("workspace path escaped owned run root")
        path.mkdir(parents=True, exist_ok=False)
        return path

    def path(self, *parts: str) -> pathlib.Path:
        candidate = (self.run_root.joinpath(*parts)).resolve()
        if candidate != self.run_root and self.run_root not in candidate.parents:
            raise ScratchWorkspaceError("path escaped owned run root")
        return candidate

    def _verified_owned_root(self) -> tuple[bool, str]:
        try:
            root = self.run_root
            if root.is_symlink() or not root.is_dir():
                return False, "owned scratch path missing, not a directory or symbolic"
            if root.parent.resolve() != self.base.resolve():
                return False, "owned scratch path escaped base"
            if not root.name.startswith(f"{self.campaign}-{os.getpid()}-"):
                return False, "owned scratch directory name does not match owner"
            marker = json.loads(self.marker_path.read_text(encoding="utf-8"))
            if not owned_marker_valid(marker, root):
                return False, "ownership marker invalid"
            if (marker.get("campaign") != self.campaign or marker.get("ownerPid") != os.getpid()
                    or marker.get("ownerToken") != self.token or marker.get("path") != str(root)):
                return False, "ownership marker token/pid/campaign/path mismatch"
            return True, ""
        except Exception as exc:
            return False, f"ownership verification failed: {exc}"

    def cleanup(self) -> bool:
        """Remove only this manager's verified marker-owned run directory.

        Returns True when this call removed the owned directory, False if already cleaned or
        explicitly retained. Raises ScratchWorkspaceError on verification or removal failure so
        callers never silently ignore cleanup problems.
        """
        with self._lock:
            if self._cleaned:
                return False
            if self.keep:
                self._restore_signals()
                return False
            ok, reason = self._verified_owned_root()
            if not ok:
                self._restore_signals()
                raise ScratchWorkspaceError(f"refusing unsafe scratch cleanup for {self.run_root}: {reason}")
            try:
                shutil.rmtree(self.run_root)
                if self.run_root.exists():
                    raise OSError("directory still exists after rmtree")
            except Exception as exc:
                mk = getattr(exc, "filename", None)
                raise ScratchWorkspaceError(f"failed to remove owned scratch workspace {self.run_root}: {exc} (component={mk})") from exc
            self._cleaned = True
            self._restore_signals()
            if self._atexit is not None:
                try:
                    atexit.unregister(self._atexit)
                except Exception:
                    pass
                self._atexit = None
            return True

    def _cleanup_at_exit(self) -> None:
        if self.keep or self._cleaned:
            return
        try:
            self.cleanup()
        except Exception as exc:
            print(f"CLEANUP FAILURE at exit: {exc}", file=sys.stderr)

    def _restore_signals(self) -> None:
        if threading.current_thread() is not threading.main_thread():
            return
        for sig, handler in list(self._previous_handlers.items()):
            try:
                signal.signal(sig, handler if handler is not None else signal.SIG_DFL)
            except Exception:
                pass
        self._previous_handlers.clear()

    def _handle_signal(self, signum, frame) -> None:
        try:
            if not self.keep:
                self.cleanup()
        except Exception as exc:
            print(f"CLEANUP FAILURE during signal {signum}: {exc}", file=sys.stderr)
        self._restore_signals()
        os.kill(os.getpid(), signum)
        raise SystemExit(128 + signum)

    def __enter__(self) -> "ScratchManager":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        self.cleanup()
        return False


def add_keep_temp_argument(parser) -> None:
    parser.add_argument("--keep-temp", action="store_true",
                        help="retain owned scratch workspace for debugging (also FIRMWARESCOPE_KEEP_TEMP=1)")


def cleanup_legacy_owned(base: pathlib.Path | str, prefixes: tuple[str, ...], *, apply: bool = False) -> list[str]:
    """Report/remove only allowlisted legacy FirmwareScope prefix dirs (explicit opt-in apply)."""
    root = pathlib.Path(base)
    matches: list[str] = []
    if not root.is_dir():
        return matches
    for child in sorted(root.iterdir()):
        if child.is_symlink() or not child.is_dir():
            continue
        if not any(child.name.startswith(prefix) for prefix in prefixes):
            continue
        if apply:
            shutil.rmtree(child)
        matches.append(str(child))
    return matches


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="FirmwareScope owned scratch lifecycle helper")
    sub = ap.add_subparsers(dest="command", required=True)
    rec = sub.add_parser("recover", help="safely recover stale owned workspaces")
    rec.add_argument("--base", default=str(default_scratch_base()))
    rec.add_argument("--campaign", default="")
    rec.add_argument("--json", action="store_true")
    rec.add_argument("--quiet", action="store_true")
    rec.add_argument("--allow-errors", action="store_true", help="report recovery errors but return 0")
    args = ap.parse_args(argv)
    if args.command == "recover":
        report = recover_stale_owned(args.base, args.campaign or None)
        if args.json:
            print(json.dumps(report, indent=2))
        elif not args.quiet or report["removed"] or report["errors"]:
            print(f"scratch recovery: removed={len(report['removed'])} activeSkipped={len(report['activeSkipped'])} "
                  f"retainedSkipped={len(report['retainedSkipped'])} unownedSkipped={len(report['unownedSkipped'])} "
                  f"errors={len(report['errors'])}")
            for err in report["errors"]:
                print(f"SCRATCH RECOVERY ERROR: {err['path']}: {err['error']}", file=sys.stderr)
        if report["errors"] and not args.allow_errors:
            return 1
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
