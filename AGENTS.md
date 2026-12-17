# FirmwareScope agent and contributor instructions

FirmwareScope is an offline, read-only firmware analysis workstation written in C++23 and Qt 6.

## Non-negotiable rules

- Never implement flashing, SPI access, firmware writes, boot configuration changes, `/dev/mem` access, kernel modules or privilege escalation.
- Treat every firmware image as hostile input. Validate all sizes, offsets and counts with checked arithmetic before reading.
- Never execute code, scripts or commands found inside an analyzed image.
- All extraction writes go only to an explicitly selected destination, never overwrite silently, and reject traversal, symlinks and unsafe names.
- Core parsing and analysis must not depend on the GUI and must remain usable from the headless CLI.
- Keep analysis honest: distinguish confirmed structural evidence from heuristic observations and parser limitations.
- Do not fabricate test results, screenshots, compatibility claims or real-world validation.
- User-visible strings must use Qt translation facilities. Repository text, code comments, docs and commits are in English.
- Work only inside this repository (apart from project-local caches and isolated test globals). Do not modify sibling projects.
- Do not run `sudo` or change host package configuration without explicit approval.

## Build and test

```sh
cmake --preset debug
cmake --build --preset debug
ctest --preset debug --output-on-failure
```

Optional project-local dependency prefix (used on development machines without system development packages):

```sh
cmake --preset debug -DFIRMWARESCOPE_DEPENDENCY_PREFIX=/path/to/extracted/prefix
```

Run the GUI tests with the offscreen platform plugin:

```sh
QT_QPA_PLATFORM=offscreen ctest --preset debug --output-on-failure
```

## Layout

- `src/binary`, `src/core`: bounded read-only byte sources, GUIDs, hashing, format detection.
- `src/firmware`: UEFI firmware volumes, FFS files, sections, decompression, dependency expressions.
- `src/acpi`, `src/executables`: static ACPI and executable inspection, Capstone disassembly.
- `src/analysis`, `src/comparison`, `src/search`: entropy, strings, signatures, statistics, findings, comparison.
- `src/projects`, `src/guid`, `src/extraction`, `src/reporting`: persistence, GUID labels, safe extraction, reports.
- `src/ghidra`, `src/ai`: optional headless Ghidra adapter and local-only AI assistant.
- `src/app`: Qt Quick application controller, models, native painted items.
- `qml/`: native QML interface.
- `tests/`: Catch2, Qt Test, fixtures and fuzz harnesses.

## Safety-critical code review checklist

1. Can a declared length or offset overflow or escape its parent range?
2. Is recursion or iteration bounded against hostile inputs?
3. Does decompression enforce input, output, ratio, depth and total limits?
4. Could a derived byte stream be mistaken for original physical bytes?
5. Does a write operation protect against symlinks, collisions and partial files?
6. Are worker results rejected after cancellation or image closure?
7. Does any new feature execute imported content, invoke a shell or contact a non-loopback AI endpoint?
