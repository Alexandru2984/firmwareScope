#!/usr/bin/env python3
"""Validate committed Linux packaging metadata and icon files."""

import pathlib
import sys
import xml.etree.ElementTree as ET


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: check_packaging.py <repository-root>", file=sys.stderr)
        return 2
    root = pathlib.Path(sys.argv[1])
    desktop = root / "packaging/linux/org.firmwarescope.FirmwareScope.desktop"
    icon = root / "packaging/linux/icons/hicolor/scalable/apps/org.firmwarescope.FirmwareScope.svg"
    errors: list[str] = []
    if not desktop.is_file():
        errors.append(f"missing desktop entry: {desktop}")
    else:
        entries = {}
        in_main = False
        for raw in desktop.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("[") and line.endswith("]"):
                in_main = line == "[Desktop Entry]"
                continue
            if in_main and "=" in line:
                key, value = line.split("=", 1)
                entries[key] = value
        required = ["Type", "Name", "Comment", "Exec", "Icon", "Categories"]
        for key in required:
            if not entries.get(key):
                errors.append(f"desktop entry missing {key}")
        if entries.get("Type") != "Application":
            errors.append("desktop Type must be Application")
        if "firmwareScope" not in entries.get("Exec", ""):
            errors.append("desktop Exec must launch firmwareScope")
        if entries.get("Icon") != "org.firmwarescope.FirmwareScope":
            errors.append("desktop Icon must match the installed icon name")
        if entries.get("Terminal", "false").lower() != "false":
            errors.append("desktop entry must be a GUI application")
        if not entries.get("Categories", "").endswith(";"):
            errors.append("desktop Categories must end with ';'")
    if not icon.is_file() or icon.stat().st_size == 0:
        errors.append(f"missing or empty icon: {icon}")
    else:
        try:
            tree = ET.parse(icon)
            node = tree.getroot()
            if not node.tag.endswith("svg"):
                errors.append("icon root element is not svg")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"icon is not valid SVG XML: {exc}")
    readme = root / "packaging/linux/README.md"
    if not readme.is_file() or readme.stat().st_size == 0:
        errors.append("missing packaging README")
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    print("packaging metadata OK: desktop entry and original SVG icon present and structurally valid")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
