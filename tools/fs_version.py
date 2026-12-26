"""Project version, read from the single definition in CMakeLists.txt."""
import pathlib
import re


def project_version() -> str:
    cmake = pathlib.Path(__file__).resolve().parent.parent / "CMakeLists.txt"
    match = re.search(r"^project\(FirmwareScope VERSION (\d+\.\d+\.\d+)", cmake.read_text(encoding="utf-8"), re.M)
    if not match:
        raise SystemExit("project version not found in CMakeLists.txt")
    return match.group(1)
