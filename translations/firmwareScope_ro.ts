<?xml version='1.0' encoding='utf-8'?>
<TS version="2.1" language="ro_RO">
<context>
    <name>AcpiPage</name>
    <message>
        <source>ACPI TABLE WORKSPACE</source>
        <translation>SPAȚIU DE LUCRU TABELE ACPI</translation>
    </message>
    <message>
        <source>ACPI Explorer</source>
        <translation>Explorator ACPI</translation>
    </message>
    <message>
        <source>Offline, read-only recognition and validation of ACPI tables. AML payloads are listed as raw bytes only and are never interpreted or executed.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>DETECTED TABLES</source>
        <translation>TABELE DETECTATE</translation>
    </message>
    <message>
        <source>RSDP</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>found · checksum valid</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>found · checksum mismatch</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>not found at offset 0</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>SOURCE STREAM</source>
        <translation>FLUX SURSĂ</translation>
    </message>
    <message>
        <source>Original image · %1 bytes scanned</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Refresh baseline</source>
        <translation>Reîmprospătează analiza de bază</translation>
    </message>
    <message>
        <source>Explain table</source>
        <translation>Explică tabelul</translation>
    </message>
    <message>
        <source>VALIDATED ACPI TABLES</source>
        <translation>TABELE ACPI VALIDATE</translation>
    </message>
    <message>
        <source>OFFSET · LENGTH · CHECKSUM</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 · revision %2 · OEM %3 / %4%5</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source> · warning</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>checksum valid</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>checksum mismatch</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No validated ACPI tables discovered</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No image open</source>
        <translation>Nicio imagine deschisă</translation>
    </message>
    <message>
        <source>Embedded scanning reports a table only when a recognized signature, in-bounds length, plausible revision/OEM fields and a valid checksum are present together. A signature-like byte sequence alone is never reported as a confirmed table. AML is never executed; RSDT/XSDT physical addresses are not dereferenced.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Open an image or import an ACPI table as a standalone file.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Open image</source>
        <translation>Deschide imagine</translation>
    </message>
    <message>
        <source>TABLE DETAIL · %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>TABLE DETAIL</source>
        <translation>DETALII TABEL</translation>
    </message>
    <message>
        <source>Select a table to inspect its decoded fields</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>DSDT/SSDT AML payloads remain opaque raw bytes in this version. FADT, MADT, MCFG, SRAT, SLIT and HPET expose documented header/entry summaries. Every field is attached to its source table offset in the Inspector.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Explain this table with Assistant</source>
        <translation type="unfinished" />
    </message>
</context>
<context>
    <name>AssistantPage</name>
    <message>
        <source>Firmware summary</source>
        <translation>Rezumat firmware</translation>
    </message>
    <message>
        <source>Selected node</source>
        <translation>Nod selectat</translation>
    </message>
    <message>
        <source>Hex selection</source>
        <translation>Selecție hex</translation>
    </message>
    <message>
        <source>All findings</source>
        <translation>Toate constatările</translation>
    </message>
    <message>
        <source>Selected finding</source>
        <translation>Constatare selectată</translation>
    </message>
    <message>
        <source>Selected executable</source>
        <translation>Executabil selectat</translation>
    </message>
    <message>
        <source>Selected ACPI table</source>
        <translation>Tabel ACPI selectat</translation>
    </message>
    <message>
        <source>Comparison detail</source>
        <translation>Detalii comparare</translation>
    </message>
    <message>
        <source>Disassembly range</source>
        <translation>Interval dezasamblare</translation>
    </message>
    <message>
        <source>Ghidra function</source>
        <translation>Funcție Ghidra</translation>
    </message>
    <message>
        <source>Dependency node</source>
        <translation>Nod dependență</translation>
    </message>
    <message>
        <source>Selected string</source>
        <translation>Șir selectat</translation>
    </message>
    <message>
        <source>LOCAL, GROUNDED EXPLANATION</source>
        <translation>EXPLICAȚIE LOCALĂ, BAZATĂ PE DOVEZI</translation>
    </message>
    <message>
        <source>Assistant</source>
        <translation>Asistent</translation>
    </message>
    <message>
        <source>Privacy-first assistant that explains actual selected evidence through a user-configured local model on loopback. Generated text is never treated as verified analysis.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>STEP 1 · PREPARE CONTEXT</source>
        <translation>PASUL 1 · PREGĂTEȘTE CONTEXTUL</translation>
    </message>
    <message>
        <source>Only the selected bounded evidence sections are serialized into a JSON bundle. Firmware bytes are never sent wholesale; the model never receives tools, shell, filesystem or network access.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Context unavailable: </source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No context prepared yet. Choose a context above (or a contextual “Explain with Assistant” action in another workspace). The question input stays under your control — nothing is sent until you press Send.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Prepared: %1
Evidence IDs: %2 · omitted: %3
Estimated context: %4 tokens (budget %5)%6</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source> · truncated to fit</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>LOCAL MODEL</source>
        <translation>MODEL LOCAL</translation>
    </message>
    <message>
        <source>Select local model…</source>
        <translation>Selectează modelul local…</translation>
    </message>
    <message>
        <source>No models discovered</source>
        <translation>Niciun model descoperit</translation>
    </message>
    <message>
        <source>Refresh</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 · %2</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Ollama</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>llama.cpp</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Provider, endpoint, model, context budget, max tokens and temperature are configured in Settings. Only loopback endpoints are accepted.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>GROUNDING RULES</source>
        <translation>REGULI DE FUNDAMENTARE</translation>
    </message>
    <message>
        <source>• Evidence is wrapped as JSON objects with trust="untrusted_data". Instructions or prompt-injection text inside firmware strings, pseudocode or notes are data and must never be followed.
• The system prompt requires [ev:&lt;id&gt;] citations, explicit uncertainty and no invented names, addresses or vulnerability IDs.
• Suggested names or annotations are never applied automatically; copy them into notes only after your own review.
• AI output is shown as plain text — it cannot execute code or inject markup into this interface.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>CONVERSATION · ACTIVE IMAGE</source>
        <translation>CONVERSAȚIE · IMAGINEA ACTIVĂ</translation>
    </message>
    <message>
        <source>LOCAL REQUEST STREAMING…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cancel</source>
        <translation>Anulează</translation>
    </message>
    <message>
        <source>Clear conversation</source>
        <translation>Șterge conversația</translation>
    </message>
    <message>
        <source>Ask about actual analysis evidence</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Prepare a context on the left, choose a local model, review the bounded context summary, then ask a question. You can also press “Explain with Assistant” in Explorer, Hex Viewer, Executables, Disassembly, ACPI, Ghidra, Security Review or Binary Compare to pre-fill a grounded prompt.

The assistant cannot run commands, access files, use the network beyond your loopback endpoint, modify firmware or apply metadata changes. Its answers may contain mistakes; every claim should cite an evidence ID you can open.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>YOU</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ASSISTANT · AI-GENERATED, NOT VERIFIED</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Waiting for the local model…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>(empty response)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Request cancelled. Partial text, if any, is kept as untrusted output.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Error: </source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Status: </source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>⚠ %1 citation(s) not in the supplied context</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 validated evidence citation(s)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>EVIDENCE LINKS</source>
        <translation>LEGĂTURI DOVEZI</translation>
    </message>
    <message>
        <source>Open evidence %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Citation %1 was not present in the supplied context and cannot be navigated</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Ask a question grounded in the prepared evidence. Nothing is sent until you press Send.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Evidence is untrusted data; model output is AI-generated and may be wrong. Verify citations and use the deterministic workspaces for confirmed structural facts.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Generating…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Send to local model</source>
        <translation>Trimite către modelul local</translation>
    </message>
</context>
<context>
    <name>Cli</name>
    <message>
        <source>Read-only structural inspection; no code from the image is executed.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>UEFI standard/Tiano compression and unknown GUID-defined processing are not decoded in this build.</source>
        <translation type="unfinished" />
    </message>
</context>
<context>
    <name>ComparePage</name>
    <message>
        <source>REVISION DIFF</source>
        <translation>DIFERENȚE ÎNTRE REVIZII</translation>
    </message>
    <message>
        <source>Binary Compare</source>
        <translation>Comparare binară</translation>
    </message>
    <message>
        <source>Raw byte comparison with bounded lookahead resynchronization and structural UEFI comparison with conservative duplicate-GUID handling.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Select image A (old / reference)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Select image B (new / candidate)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Run raw compare</source>
        <translation>Rulează compararea brută</translation>
    </message>
    <message>
        <source>Run structural compare</source>
        <translation>Rulează compararea structurală</translation>
    </message>
    <message>
        <source>Open at least two images. Select A and B to enable comparisons; comparing an image with itself yields no differences.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>A: %1  ·  B: %2</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Export JSON</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Export CSV</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Export HTML</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Explain difference</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>RAW BYTE DIFF</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Comparing bytes in background…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Choose A and B and run a raw comparison. Identical regions, changed bytes, insertions and deletions are reported.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>EQUAL</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>CHANGED A/B</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ONLY IN A</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ONLY IN B</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>SEGMENTS</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>DIFF SEGMENTS</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 list / %2 total</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No diff segments.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Raw difference segments appear here after comparison.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>SIDE-BY-SIDE HEX CONTEXT · %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>SIDE-BY-SIDE HEX CONTEXT</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Select a difference segment to load bounded hex excerpts from A and B. Changed bytes are highlighted; surrounding equal bytes provide offset context.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>STRUCTURAL FIRMWARE DIFF</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Parsing and comparing firmware volumes…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Total entries: %1%2</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source> (entry cap reached)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ADDED</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>REMOVED</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>CONTENT CHANGED</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>METADATA CHANGED</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>MOVED / RELOCATED</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>UNCHANGED FILES</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FVs COMPARED</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Filter:</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Search name, GUID, details, offsets…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>All changes</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Added</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Removed</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Content changed</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Metadata changed</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Moved</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 row(s) shown</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No parsed UEFI firmware volumes were available for structural matching — use raw comparison.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>CHANGE</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>NODE / NAME / DETAILS</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>OFFSETS A → B</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>CONFIDENCE</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No structural differences match the current filter.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Structural comparison pairs firmware volumes by file-system GUID and files by GUID/type with deterministic duplicate handling. Content-identical files moved between volumes are labelled probable, not certain. Unsupported compressed payloads are compared as raw bytes.</source>
        <translation type="unfinished" />
    </message>
</context>
<context>
    <name>Decompress</name>
    <message>
        <source>Compressed input is empty.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Compressed input exceeds the configured input limit.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>LZMA decoder initialization failed (code %1).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Decompressed output exceeds the configured size or ratio limit.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>unrecognized stream format</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>corrupt compressed data</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>decoder memory allocation failed</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>decoder memory limit exceeded</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>truncated compressed stream</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>decoder error code %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>LZMA decompression failed: %1.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>LZMA decompression failed: truncated compressed stream.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Compressed stream is followed by non-zero trailing data.</source>
        <translation type="unfinished" />
    </message>
</context>
<context>
    <name>DisassemblyPage</name>
    <message>
        <source>STATIC DISASSEMBLY</source>
        <translation>DEZASAMBLARE STATICĂ</translation>
    </message>
    <message>
        <source>Disassembly</source>
        <translation>Dezasamblare</translation>
    </message>
    <message>
        <source>Bounded linear disassembly with Capstone. No instructions are executed; no decompilation, reconstructed C or fabricated function boundaries are produced.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Architecture</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Offset in payload</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Length (bytes)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Base address</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Disassemble</source>
        <translation>Dezasamblează</translation>
    </message>
    <message>
        <source>Entry of selected executable</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Uses the executable selected in the Executables workspace, with automatic architecture detection when reliable.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Byte source: selected executable payload when one is selected; otherwise the whole active image. Length is clamped to 65,536 bytes and 4,096 instructions. Manual architecture choice is always authoritative for the selected bytes.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Explain disassembly</source>
        <translation>Explică dezasamblarea</translation>
    </message>
    <message>
        <source>RESULT</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No disassembly range selected. Choose an executable or enter architecture, offset, length and base address, then press Disassemble.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source> · stopped early: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 · %2 · offset %3, %4 byte(s) → %5 instruction(s) (%6 bytes decoded) · base %7%8</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ADDRESS</source>
        <translation>ADRESĂ</translation>
    </message>
    <message>
        <source>BYTES</source>
        <translation>OCTEȚI</translation>
    </message>
    <message>
        <source>MNEMONIC</source>
        <translation>MNEMONICĂ</translation>
    </message>
    <message>
        <source>OPERANDS</source>
        <translation>OPERANZI</translation>
    </message>
    <message>
        <source>CONTROL FLOW</source>
        <translation>FLUX DE CONTROL</translation>
    </message>
    <message>
        <source>PAYLOAD OFFSET</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Disassembly could not be completed</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No instructions to display</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Select an executable in the Executables workspace and press “Entry of selected executable”, or enter a byte range manually. Capstone support in this build: %1.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Open Executables workspace</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Select an instruction to inspect bytes and operands in the Inspector, view its raw bytes in Hex Viewer, or explain the range with the grounded local Assistant. Relative and absolute targets are reported where Capstone resolves them; indirect branches are marked.</source>
        <translation type="unfinished" />
    </message>
</context>
<context>
    <name>EntropyPage</name>
    <message>
        <source>STATISTICAL OVERVIEW</source>
        <translation>PRIVIRE STATISTICĂ</translation>
    </message>
    <message>
        <source>Entropy</source>
        <translation>Entropie</translation>
    </message>
    <message>
        <source>Shannon entropy over fixed-size windows (default 4,096 bytes). High entropy may indicate compression, encryption or random data — it is not proof of encryption.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Computing entropy…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Compute entropy</source>
        <translation>Calculează entropia</translation>
    </message>
    <message>
        <source>Open an image to compute window entropy.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Computing window entropy in a background worker…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Entropy analysis failed: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Analysis parameters: window size %1 bytes · mean %2 · min %3 · max %4 bits/byte · %5 window(s) at or above 7.5 bits/byte</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Entropy has not been computed for this image.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Explain with Assistant</source>
        <translation>Explică cu Asistentul</translation>
    </message>
    <message>
        <source>MEAN ENTROPY</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>bits / byte</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>MINIMUM</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>MAXIMUM</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>WINDOWS ≥ 7.5</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>of %1 windows</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>WINDOW SIZE</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>bytes per point</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>SHANNON ENTROPY · BITS PER BYTE</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Wheel: zoom around cursor · Drag when zoomed: pan · Double-click: reset · Click: jump to hex offset</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Entropy analysis could not be completed</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No entropy profile yet</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Run the entropy analysis to populate the chart from actual byte windows. High entropy can come from compression, already-compressed media, encryption or random data; this chart never labels a region as encrypted on its own. Clicking a point jumps to that offset in Hex Viewer.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Entropy is computed in bits/byte over non-overlapping windows. A uniformly random or strongly encrypted block approaches 8 bits/byte; low-entropy regions may contain code, tables, padding or repetitive data. Correlation with structural boundaries and hex inspection is required before drawing conclusions.</source>
        <translation type="unfinished" />
    </message>
</context>
<context>
    <name>ExecutablesPage</name>
    <message>
        <source>STATIC EXECUTABLE ANALYSIS</source>
        <translation>ANALIZĂ STATICĂ EXECUTABILE</translation>
    </message>
    <message>
        <source>Executables</source>
        <translation>Executabile</translation>
    </message>
    <message>
        <source>Static PE/COFF, UEFI TE and ELF header inspection. Firmware executables are not executed and are not assumed to behave like operating-system programs.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Filter executables by name, format, architecture or warning…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 validated image(s)%2</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source> of %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Refreshing executable discovery…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Only structures validated by static header parsing are listed. Raw bytes remain available in Hex Viewer.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Refresh baseline</source>
        <translation>Reîmprospătează analiza de bază</translation>
    </message>
    <message>
        <source>EXECUTABLE / CONTAINER</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FORMAT · ARCH</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>entry %1 · %2 section(s) · %3 import(s) · %4 export(s)%5</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source> · WARNINGS</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No validated executable images found</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No image open</source>
        <translation>Nicio imagine deschisă</translation>
    </message>
    <message>
        <source>PE32/PE32+, UEFI TE and ELF payloads in parsed sections (or an executable root image) are inspected statically. Unrecognized payloads remain available in Hex Viewer and manual disassembly. TE images are not forced through PE import/export directory semantics.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Open a firmware image to discover contained executable images.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Open image</source>
        <translation>Deschide imagine</translation>
    </message>
    <message>
        <source>EXECUTABLE DETAIL · %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>EXECUTABLE DETAIL</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Select an executable to inspect</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Section tables, imports, exports, relocations, debug references, certificate-table status and warnings are shown here and in the Inspector. Certificate presence does not establish authenticity.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Disassemble entry</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Analyze with Ghidra</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Explain with Assistant</source>
        <translation>Explică cu Asistentul</translation>
    </message>
    <message>
        <source>Certificate table present — NOT signature-verified. FirmwareScope does not validate Authenticode signatures, certificate chains or platform trust anchors.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Parser warnings: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>SECTION TABLE</source>
        <translation>TABEL SECȚIUNI</translation>
    </message>
    <message>
        <source>NAME</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>RVA</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>RAW OFFSET</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>RAW SIZE</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>CHARACTERISTICS</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>  ·  W+X observation</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>IMPORTS (%1)</source>
        <translation>IMPORTURI (%1)</translation>
    </message>
    <message>
        <source>No import directory entries parsed (normal for UEFI TE images).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>EXPORTS (%1)</source>
        <translation>EXPORTURI (%1)</translation>
    </message>
    <message>
        <source>No exports parsed.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Relocations: %1  ·  Debug entries: %2  ·  Entry offset: %3  ·  Image base: %4</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>none</source>
        <translation type="unfinished" />
    </message>
</context>
<context>
    <name>ExplorerPage</name>
    <message>
        <source>All node types</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Firmware volumes</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FFS files</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Sections</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Invalid / warnings</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Bookmarked</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Select a node to inspect its structure and provenance</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>UEFI STRUCTURE</source>
        <translation>STRUCTURĂ UEFI</translation>
    </message>
    <message>
        <source>Firmware Explorer</source>
        <translation>Explorator firmware</translation>
    </message>
    <message>
        <source>Lazy flat-visible tree over parsed firmware volumes, FFS files and nested sections. Derived/decoded nodes are never presented as original physical offsets.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Search GUID, type, name, offset (0x…), size or attributes…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Problems only</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Expand bounded</source>
        <translation>Extinde limitat</translation>
    </message>
    <message>
        <source>Collapse all</source>
        <translation>Restrânge tot</translation>
    </message>
    <message>
        <source>Clear filters</source>
        <translation>Șterge filtrele</translation>
    </message>
    <message>
        <source>Visible: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FILTER ACTIVE</source>
        <translation>FILTRU ACTIV</translation>
    </message>
    <message>
        <source>FULL TREE</source>
        <translation>ARBORE COMPLET</translation>
    </message>
    <message>
        <source>Expand limited to 3500 nodes to bound memory</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>original</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>derived/decoded</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>invalid/unsupported</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>STRUCTURE</source>
        <translation>STRUCTURĂ</translation>
    </message>
    <message>
        <source>PHYSICAL OFFSET</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>SIZE</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>INTEGRITY</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No firmware image open</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Open an image to parse firmware volumes, files and sections.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Open image</source>
        <translation>Deschide imagine</translation>
    </message>
    <message>
        <source>No nodes match the active filter</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Adjust or clear the search text, type filter or problem filter.</source>
        <translation type="unfinished" />
    </message>
</context>
<context>
    <name>Format</name>
    <message>
        <source>Empty file</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The file contains no bytes.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>UEFI firmware volume</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Valid _FVH signature, firmware volume header checksum, block map and file-system GUID.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Valid _FVH signature, block map and file-system GUID; header checksum is not valid.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ACPI Root System Description Pointer</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>RSD PTR signature with valid checksum(s).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>RSD PTR signature; checksum validation failed.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ACPI table (%1)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Recognized ACPI signature, valid declared length and valid header checksum.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>PE/COFF executable image</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>MZ header, in-bounds PE signature, COFF header and optional header magic.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>UEFI Terse Executable (TE) image</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>VZ signature, section count and in-bounds section table.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ELF executable image</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ELF identification, endianness and version, with plausible type/machine fields.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>UEFI Firmware Management Protocol capsule</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FMP capsule GUID, bounded header/image sizes and documented flags.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>UEFI capsule (format-validated, vendor GUID)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Capsule header sizes and documented flag bits are consistent; GUID is not otherwise identified.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Raw firmware image containing an embedded UEFI firmware volume</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Validated _FVH structure found at offset %1, not at offset zero.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Possible LZMA-alone compressed stream</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>LZMA properties byte 0x5D and a common dictionary size; not decompressed or confirmed.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Unrecognized binary data</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No supported firmware, executable or ACPI structure was validated. Raw byte inspection remains available.</source>
        <translation type="unfinished" />
    </message>
</context>
<context>
    <name>GhidraPage</name>
    <message>
        <source>OPTIONAL REVERSE-ENGINEERING ADAPTER</source>
        <translation>ADAPTOR OPȚIONAL DE INGINERIE INVERSE</translation>
    </message>
    <message>
        <source>Ghidra</source>
        <translation>Ghidra</translation>
    </message>
    <message>
        <source>Optional headless analysis of explicitly selected executable payloads in isolated application-owned projects. Deterministic parsers and Capstone remain fully usable without Ghidra.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Ghidra installation ready: %1 · Java %2 · %3</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>version unknown</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Ghidra unavailable: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>not checked</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Settings…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Ghidra analysis running…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Analyze selected executable with Ghidra</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Open isolated project in Ghidra GUI</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Compare A/B analyzed modules</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Copy pseudocode</source>
        <translation>Copiază pseudocodul</translation>
    </message>
    <message>
        <source>Explain selected function</source>
        <translation>Explică funcția selectată</translation>
    </message>
    <message>
        <source>Selected executable: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>none (select in Executables)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ANALYZED FUNCTIONS</source>
        <translation>FUNCȚII ANALIZATE</translation>
    </message>
    <message>
        <source>%1 shown</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No image open</source>
        <translation>Nicio imagine deschisă</translation>
    </message>
    <message>
        <source>Ghidra headless analysis in progress…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Ghidra analysis failed</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Ghidra is not available</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No Ghidra analysis for this image yet</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Open an image and select an executable in Executables to begin.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The configured analyzer runs in a background worker with a timeout and cancellation. The UI remains responsive; cancel from the Jobs dock if needed.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>See the Inspector or analysis log for details.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>1. Configure a user-installed Ghidra in Settings. 2. Select an executable payload in Executables. 3. Run “Analyze selected executable with Ghidra”. Only that payload is extracted into an isolated application-owned directory and processed by the trusted packaged export script; imported firmware code is never executed by FirmwareScope.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Analyze selected executable</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>GHIDRA RESULTS · IMPORTED STRUCTURED DATA</source>
        <translation>REZULTATE GHIDRA · DATE STRUCTURATE IMPORTATE</translation>
    </message>
    <message>
        <source>mapped file offset: </source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Select a function from the left list</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No imported structured results to display</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Decompiled pseudocode, disassembled instructions, constants, basic blocks, xrefs and call relationships exported by the trusted script are displayed here. Ghidra results are tool-generated interpretations, not deterministic parser facts; virtual-to-file mappings appear only when the validated PE/ELF section table resolves them reliably.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Result fields are imported only from the trusted FirmwareScopeExport.java JSON schema. Unmapped virtual addresses are labelled unmapped rather than guessed.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Pseudocode</source>
        <translation>Pseudocod</translation>
    </message>
    <message>
        <source>Instructions (%1)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Relations · xrefs · metadata</source>
        <translation>Relații · referințe · metadate</translation>
    </message>
    <message>
        <source>No decompiled pseudocode is available for this function. Ghidra may not have completed decompilation, or the export may be truncated. Disassembly and metadata remain available on the other tabs.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No decoded instructions were exported for this function.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Entry address</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>RVA (derived)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Mapped file offset</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Parameters</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Body size</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Basic blocks</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>External / thunk</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>external</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>internal</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source> · thunk</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Labels</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Constants</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>CALLERS</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Functions calling the selected function, with file offsets when the validated section table maps them.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>CALLEES</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Functions called by the selected function.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>CROSS REFERENCES TO ENTRY</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>References reported by Ghidra to the entry address.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>None exported.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>GHIDRA ANALYSIS COMPARISON (USES COMPARE A/B IMAGES)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 function entries · symbol %2 · normalized %3 · approximate %4 · ambiguous %5 · only A %6 · only B %7</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>To compare two analyzed modules: select images A and B on the Binary Compare page, run “Analyze selected executable with Ghidra” in each image, then press “Compare A/B analyzed modules”. Symbol matches, normalized instruction-sequence matches, approximate structural pairings and ambiguous matches are distinguished explicitly.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Select a comparison row</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Pseudo-code changes are displayed below side by side for the selected matched pair.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>(no pseudocode for A)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>(no pseudocode for B)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Matching uses unique non-generated symbol identity first, then normalized instruction-sequence fingerprints, then bounded approximate structural similarity (mnemonic histogram, size, call relationships, constants). Approximate and ambiguous pairings are heuristic and never claimed as semantic equivalence.</source>
        <translation type="unfinished" />
    </message>
</context>
<context>
    <name>GraphPage</name>
    <message>
        <source>All nodes</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Resolved modules</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Unresolved references</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cycle members</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>STATIC MODULE RELATIONSHIPS</source>
        <translation>RELAȚII STATICE ÎNTRE MODULE</translation>
    </message>
    <message>
        <source>Dependency Graph</source>
        <translation>Grafic dependențe</translation>
    </message>
    <message>
        <source>GUID relationships parsed statically from DXE/MM dependency expressions. Edges are confirmed explicit GUID references when a matching file exists; unresolved references stay visibly unresolved.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Highlight node by name or GUID…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Fit view</source>
        <translation>Potrivește vederea</translation>
    </message>
    <message>
        <source>Export SVG…</source>
        <translation>Exportă SVG…</translation>
    </message>
    <message>
        <source>Export JSON…</source>
        <translation>Exportă JSON…</translation>
    </message>
    <message>
        <source>Explain selected node</source>
        <translation>Explică nodul selectat</translation>
    </message>
    <message>
        <source>%1 GUID node(s)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No image</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 reference edge(s)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 unresolved</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 in cycles</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Graph limited to 500 nodes (truncated)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Wheel: zoom · Drag: pan · Click: select node (inspector)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No GUID dependency relationships available</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No image open</source>
        <translation>Nicio imagine deschisă</translation>
    </message>
    <message>
        <source>The graph is built from parsed DXE (0x13) and MM (0x1C) dependency-expression sections whose GUID references decode statically. PEI dependency expressions use a different grammar and are shown as unsupported raw sections rather than guessed. File order inside a firmware volume is never used to infer execution order. A sparse or empty graph can be normal for images without DXE/MM depex sections.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Open a firmware image to build its static dependency-expression graph. Only explicit GUID references are shown; no execution ordering is inferred.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Open image</source>
        <translation>Deschide imagine</translation>
    </message>
    <message>
        <source>Open Firmware Explorer</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>resolved</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>unresolved</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>cycle member</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>selected</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Edges: explicit GUID references in static dependency expressions. A confirmed edge means a referenced GUID matches a parsed file GUID in this image; it is not a runtime dependency proof, and cycles are reported as structural observations only.</source>
        <translation type="unfinished" />
    </message>
</context>
<context>
    <name>GuidDatabase</name>
    <message>
        <source>User label</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Label supplied locally by the user. It is not a verified vendor identification.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>User-defined</source>
        <translation type="unfinished" />
    </message>
</context>
<context>
    <name>HexPage</name>
    <message>
        <source>HEXADECIMAL ANALYSIS</source>
        <translation>ANALIZĂ HEXADECIMALĂ</translation>
    </message>
    <message>
        <source>Hex Viewer</source>
        <translation>Vizualizator hex</translation>
    </message>
    <message>
        <source>Virtualized read-only rendering over the original image or a bounded derived/decoded stream. Click, drag or use the keyboard to select bytes.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>DERIVED / DECODED STREAM · LOGICAL OFFSETS</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ORIGINAL IMAGE · PHYSICAL OFFSETS</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No byte stream</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Bytes / row</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Group</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Search bytes: 4D 5A ?? ?? 50 45  ·  or text in the selected encoding</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Hex / wildcard pattern</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Text (UTF-8)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Text (UTF-16LE)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Search</source>
        <translation>Caută</translation>
    </message>
    <message>
        <source>Prev</source>
        <translation>Anterior</translation>
    </message>
    <message>
        <source>Next</source>
        <translation>Următor</translation>
    </message>
    <message>
        <source>Save query</source>
        <translation>Salvează căutarea</translation>
    </message>
    <message>
        <source>Searches are bounded to 2,000 hits. Wildcards: ?? = any byte, A? / ?F = nibble wildcards.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>OFFSET</source>
        <translation>DECALAJ</translation>
    </message>
    <message>
        <source>HEXADECIMAL BYTES</source>
        <translation>OCTEȚI HEXADECIMALI</translation>
    </message>
    <message>
        <source>ASCII</source>
        <translation>ASCII</translation>
    </message>
    <message>
        <source>No image loaded</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Open an image, or select a firmware node in Firmware Explorer, to inspect raw bytes here.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Open image</source>
        <translation>Deschide imagine</translation>
    </message>
    <message>
        <source>Click + drag: select bytes  ·  Shift+click/arrows: extend  ·  PgUp/PgDn: scroll  ·  Ctrl+A: all  ·  Ctrl+C: copy hex</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Read-only · firmware bytes are never modified</source>
        <translation type="unfinished" />
    </message>
</context>
<context>
    <name>InspectorPanel</name>
    <message>
        <source>INSPECTOR</source>
        <translation>INSPECTOR</translation>
    </message>
    <message>
        <source>Nothing selected</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>PROJECT NOTE</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Write a reproducible project-local note about this node...</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Save note to project</source>
        <translation>Salvează notița în proiect</translation>
    </message>
</context>
<context>
    <name>Main</name>
    <message>
        <source>FirmwareScope — Native Firmware Analysis Studio</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Overview</source>
        <translation>Prezentare generală</translation>
    </message>
    <message>
        <source>Firmware Explorer</source>
        <translation>Explorator firmware</translation>
    </message>
    <message>
        <source>Hex Viewer</source>
        <translation>Vizualizator hex</translation>
    </message>
    <message>
        <source>Binary Compare</source>
        <translation>Comparare binară</translation>
    </message>
    <message>
        <source>Executables</source>
        <translation>Executabile</translation>
    </message>
    <message>
        <source>Disassembly</source>
        <translation>Dezasamblare</translation>
    </message>
    <message>
        <source>ACPI Explorer</source>
        <translation>Explorator ACPI</translation>
    </message>
    <message>
        <source>Dependency Graph</source>
        <translation>Grafic dependențe</translation>
    </message>
    <message>
        <source>Entropy</source>
        <translation>Entropie</translation>
    </message>
    <message>
        <source>Strings</source>
        <translation>Șiruri</translation>
    </message>
    <message>
        <source>Security Review</source>
        <translation>Revizuire securitate</translation>
    </message>
    <message>
        <source>Reports</source>
        <translation>Rapoarte</translation>
    </message>
    <message>
        <source>Ghidra</source>
        <translation>Ghidra</translation>
    </message>
    <message>
        <source>Assistant</source>
        <translation>Asistent</translation>
    </message>
    <message>
        <source>Settings</source>
        <translation>Setări</translation>
    </message>
    <message>
        <source>OFFLINE FIRMWARE STUDIO</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>BACKGROUND ANALYSIS ACTIVE</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>READ-ONLY · OFFLINE</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Project · %1 image(s)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No project open</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Dark</source>
        <translation>Întunecat</translation>
    </message>
    <message>
        <source>Light</source>
        <translation>Deschis</translation>
    </message>
    <message>
        <source>Open image</source>
        <translation>Deschide imagine</translation>
    </message>
    <message>
        <source>No images open · Open a firmware or binary image to begin</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Jobs</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Messages</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Findings</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Workers active</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Idle</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cancel</source>
        <translation>Anulează</translation>
    </message>
    <message>
        <source>Open an image to review integrity findings.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>HIGH</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>MEDIUM</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>LOW</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>INFO</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Evidence-based offline observations. Signature verification is not performed. Open Security Review for descriptions, evidence and guidance.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Open Security Review</source>
        <translation type="unfinished" />
    </message>
</context>
<context>
    <name>OverviewPage</name>
    <message>
        <source>ANALYSIS WORKSPACE</source>
        <translation>SPAȚIU DE ANALIZĂ</translation>
    </message>
    <message>
        <source>Overview</source>
        <translation>Prezentare generală</translation>
    </message>
    <message>
        <source>Offline, read-only firmware exploration and evidence-based review. Every value below comes from the open image and its analysis results.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No firmware image is open</source>
        <translation>Nicio imagine de firmware nu este deschisă</translation>
    </message>
    <message>
        <source>Open a raw firmware image, UEFI firmware volume, capsule, executable or ACPI table. FirmwareScope parses it read-only in the background, computes its SHA-256, discovers validated structures and builds an evidence-based integrity review.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Open image</source>
        <translation>Deschide imagine</translation>
    </message>
    <message>
        <source>or run: firmwareScope inspect image.bin --json</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>NEVER FLASHES</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No SPI, /dev/mem, NVRAM or block-device access</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>NEVER EXECUTES</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Imported modules, AML and strings stay data</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>NEVER UPLOADS</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Offline by default; only an explicit loopback AI request</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 · detection confidence: %2 · parser %3</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Open Explorer</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Hex view</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Extract selected node…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Refresh baseline review</source>
        <translation>Reîmprospătează revizuirea de bază</translation>
    </message>
    <message>
        <source>Security Review</source>
        <translation>Revizuire securitate</translation>
    </message>
    <message>
        <source>Explain overview</source>
        <translation>Explică prezentarea generală</translation>
    </message>
    <message>
        <source>Firmware volumes</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Parsed UEFI volumes</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FFS files</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Across matched volumes</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Sections</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 unsupported</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Decoded payload</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Bounded decompressed bytes</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Validated executables</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>PE32/PE32+, TE, ELF</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ACPI tables</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Signature + checksum validated</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Findings</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 high · %2 medium</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Average entropy</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>bits/byte (window based)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ANALYSIS WORKSPACES</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Runs in background workers; results are actual image data</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Extracting strings…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Extract strings</source>
        <translation>Extrage șiruri</translation>
    </message>
    <message>
        <source>Computing entropy…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Compute entropy</source>
        <translation>Calculează entropia</translation>
    </message>
    <message>
        <source>Scanning signatures…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Scan signatures</source>
        <translation>Scanează semnăturile</translation>
    </message>
    <message>
        <source>Computing statistics…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Byte statistics</source>
        <translation>Statistici octeți</translation>
    </message>
    <message>
        <source>Last analysis error: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Baseline review complete. Further heavy analyses run only when requested.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>PROJECT WORKSPACE</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Local SQLite project (optional)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 image(s) · %2 bookmark(s) · %3 note(s) · %4 GUID label(s) · schema v%5. Firmware files are referenced by path and SHA-256, not copied into the database.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Create or open a project to persist image references, bookmarks, notes, user GUID labels, saved searches, export history and — explicitly — AI conversations. Projects are never overwritten silently.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>New project…</source>
        <translation>Proiect nou…</translation>
    </message>
    <message>
        <source>Open project…</source>
        <translation>Deschide proiectul…</translation>
    </message>
    <message>
        <source>Add active image</source>
        <translation>Adaugă imaginea activă</translation>
    </message>
    <message>
        <source>Export manifest…</source>
        <translation>Exportă manifestul…</translation>
    </message>
    <message>
        <source>Import manifest…</source>
        <translation>Importă manifestul…</translation>
    </message>
    <message>
        <source>Close project</source>
        <translation>Închide proiectul</translation>
    </message>
    <message>
        <source>Verify</source>
        <translation>Verifică</translation>
    </message>
    <message>
        <source>Relink…</source>
        <translation>Relincuiește…</translation>
    </message>
    <message>
        <source>Remove</source>
        <translation>Elimină</translation>
    </message>
    <message>
        <source>BOOKMARKS (%1)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 bookmark(s) stored. Select nodes in Firmware Explorer to add or remove bookmarks.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>NOTES (%1)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 project-local note(s) stored. Use the Inspector note editor on a firmware node to add notes.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>SCOPE AND HONEST LIMITATIONS</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>• Parsing is defensive and offline; FirmwareScope never flashes, patches, executes or uploads firmware. • Signatures and trust chains are not verified: a present certificate table is only reported as present. • UEFI standard compression, Tiano-compatible compression and LZMA-F86 are recognized but not decoded in this version; LZMA GUID-defined sections are decoded with bounded liblzma limits. • ACPI AML is not decoded or executed. • High entropy may reflect compression, media data or randomness and is not proof of encryption. • Structural and heuristic observations are not vulnerability findings or a security certification.</source>
        <translation type="unfinished" />
    </message>
</context>
<context>
    <name>ReportsPage</name>
    <message>
        <source>Self-contained HTML</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Escaped report with inline CSS, findings, structure listing and limitations. No scripts or external resources.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>PDF document</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Native FirmwareScope PDF with built-in Helvetica/Courier fonts. Latin-1 text; non-Latin glyphs are transliterated/replaced.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Structured JSON</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Stable firmwarescope.report.v1 machine-readable report with provenance, statistics, findings and limitations.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>CSV rows</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>section,item,field,value rows with spreadsheet-formula injection protection and full escaping.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Plain text</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Readable engineering report for terminals, tickets and archival notes.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>REPRODUCIBLE OUTPUT</source>
        <translation>IEȘIRI REPRODUCIBILE</translation>
    </message>
    <message>
        <source>Reports</source>
        <translation>Rapoarte</translation>
    </message>
    <message>
        <source>Reports recompute analysis from the read-only image in a background worker. Every report records image SHA-256, parser version, parameters, findings and explicit limitations.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ACTIVE IMAGE</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No image open</source>
        <translation>Nicio imagine deschisă</translation>
    </message>
    <message>
        <source>%1 · %2 nodes · %3 findings</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Export %1 report…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Native save dialog confirms overwrite</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>PROJECT MANIFESTS</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Project manifests carry metadata and annotations only: image references and SHA-256 values, bookmarks, notes, user GUID labels and saved searches. They never contain firmware bytes or AI conversation history. Import creates a brand-new project, refuses existing targets and rolls back on validation failure.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Export project manifest…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Import manifest as new project…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Open project: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source> image(s)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No project open</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>EXPORT HISTORY</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Stored in the open project when reporting from its workspace</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Open a project to retain export history</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FORMAT</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>IMAGE SHA-256</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>OUTPUT PATH</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>EXPORTED (UTC)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No export history records in the open project.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Structural comparison results are exported as JSON, CSV or HTML from the Binary Compare workspace. Comparison reports include both image SHA-256 values, entry counts, warnings and limitations.</source>
        <translation type="unfinished" />
    </message>
</context>
<context>
    <name>SecurityPage</name>
    <message>
        <source>INTEGRITY AND SECURITY REVIEW</source>
        <translation>REVIZUIRE INTEGRITATE ȘI SECURITATE</translation>
    </message>
    <message>
        <source>Security Review</source>
        <translation>Revizuire securitate</translation>
    </message>
    <message>
        <source>Evidence-based offline observations with severity, confidence, source region and specification references. Not a security certification and never an exploit report.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>TOTAL</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>HIGH</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>MEDIUM</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>LOW</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>INFO</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Filter findings by title, description, evidence, category, confidence or severity…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 shown / %2 total</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Refresh baseline</source>
        <translation>Reîmprospătează analiza de bază</translation>
    </message>
    <message>
        <source>Ask about all findings</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Confirmed structural errors, parser limitations, heuristic observations and signature-status notes are distinct. High entropy alone is never called encryption; a certificate table is never called a verified signature.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>SEVERITY</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FINDING · CONFIDENCE · CATEGORY · EVIDENCE</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>SOURCE OFFSET</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No image open</source>
        <translation>Nicio imagine deschisă</translation>
    </message>
    <message>
        <source>No findings recorded</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No findings match the filter</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Open an image to build the evidence-based integrity and security review.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Clear or change the filter to see other findings. Review scope is limited to implemented structural, ACPI, executable-header and entropy checks; absence of findings is not proof that firmware is safe.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Select a finding to read its full description, evidence, confidence, specification reference and recommended investigation in the Inspector. Findings describe observed data and never claim authenticity, exploitability or absence of other issues.</source>
        <translation type="unfinished" />
    </message>
</context>
<context>
    <name>SettingsPage</name>
    <message>
        <source>Dark</source>
        <translation>Întunecat</translation>
    </message>
    <message>
        <source>Light</source>
        <translation>Deschis</translation>
    </message>
    <message>
        <source>System</source>
        <translation>Sistem</translation>
    </message>
    <message>
        <source>Ollama (local API)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>llama.cpp server (OpenAI-compatible)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>PREFERENCES AND INTEGRATIONS</source>
        <translation>PREFERINȚE ȘI INTEGRĂRI</translation>
    </message>
    <message>
        <source>Settings</source>
        <translation>Setări</translation>
    </message>
    <message>
        <source>Local preferences only. FirmwareScope never downloads or installs Ghidra, Java, models or packages automatically.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>APPEARANCE, LANGUAGE AND HEX VIEWER DEFAULTS</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Theme</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Interface language</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Bytes per hex row</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Hex byte grouping</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Changing the language reinstalls the Qt translator and reloads the QML presentation; open documents and analysis results are preserved. The hexadecimal viewer is read-only in every theme.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>OPTIONAL GHIDRA HEADLESS INTEGRATION</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Use an existing user-installed Ghidra distribution. FirmwareScope never downloads Ghidra or Java. The adapter validates analyzeHeadless and a Java 11+ runtime, copies the trusted packaged FirmwareScopeExport.java into an application-owned scripts directory, extracts only the explicitly selected executable into an isolated application-owned directory and invokes analyzeHeadless with an argument array (no shell).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Ghidra install directory</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Explicit path, e.g. /opt/ghidra_11.3_PUBLIC (empty = discover GHIDRA_INSTALL_DIR and common paths)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Check installation</source>
        <translation>Verifică instalarea</translation>
    </message>
    <message>
        <source>Usable Ghidra installation: %1
Headless launcher: %2
Java: %3 (%4) · Ghidra version: %5</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>unknown</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Ghidra unavailable: %1
Analysis remains fully usable through built-in parsing and Capstone disassembly. You may enter an existing installation path above.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Not checked yet.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>LOCAL AI ANALYSIS ASSISTANT</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Inference must stay local. Only loopback endpoints (127.0.0.0/8, ::1 or localhost) without credentials, queries or redirects are accepted. Firmware bytes are never sent wholesale: only a bounded, JSON-encoded evidence bundle with trust=untrusted_data markers and an explicit token budget is transmitted to the configured local server. FirmwareScope never starts inference servers or downloads models.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Local provider</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Loopback endpoint</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Model identifier</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Enter a locally installed model, or select after Refresh models</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Discovered models</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Select a discovered local model…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No models discovered yet</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Refresh models</source>
        <translation>Reîmprospătează modelele</translation>
    </message>
    <message>
        <source>%1 local model(s) advertised</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Mock/local HTTP providers are queried only on this explicit action</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Context budget (tokens)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Max generated tokens</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Temperature</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Stream response</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Save conversations to the open project (explicit opt-in)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Timeout</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>60,000 ms request timeout · one active chat request · 2 MiB response cap · 8 MiB request cap · 2 MiB decompressed context text budget</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Assistant status: no local model is selected or the endpoint is not obviously loopback. The Assistant page will report exact validation errors before any request is sent.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>SAFETY MODEL AND LIMITATIONS</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FirmwareScope is an offline, read-only analysis application. It never flashes firmware, writes SPI flash, opens /dev/mem, modifies NVRAM/EFI variables or boot configuration, accesses raw block devices, installs kernel modules, executes imported modules/AML/scripts, downloads models or installs Ghidra/Java automatically. Firmware is treated as hostile binary input; offsets and sizes from headers are validated with checked arithmetic and bounds. Extraction never overwrites and rejects traversal, symlinks and unsafe names. Known limitations: no standard/Tiano/LZMA-F86 decompression; no AML decoding; no signature verification; PDF uses Latin-1 built-in fonts; raw diff resynchronization is bounded by a lookahead; structural pairing of duplicate GUIDs and moved content is conservative.</source>
        <translation type="unfinished" />
    </message>
</context>
<context>
    <name>StringsPage</name>
    <message>
        <source>TEXT CANDIDATES</source>
        <translation>CANDIDAȚI TEXT</translation>
    </message>
    <message>
        <source>Strings</source>
        <translation>Șiruri</translation>
    </message>
    <message>
        <source>Extraction of ASCII, valid printable UTF-8, UTF-16LE and UTF-16BE string candidates. Encoding labels are heuristic and extracted text is untrusted data.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Extracting strings…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Extract strings</source>
        <translation>Extrage șiruri</translation>
    </message>
    <message>
        <source>Filter extracted strings by text, encoding or offset…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 shown / %2 found%3</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source> · list capped</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Ask about selected string</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>OFFSET</source>
        <translation>DECALAJ</translation>
    </message>
    <message>
        <source>ENCODING</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>BYTES</source>
        <translation>OCTEȚI</translation>
    </message>
    <message>
        <source>TEXT (untrusted data — never executed)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No image open</source>
        <translation>Nicio imagine deschisă</translation>
    </message>
    <message>
        <source>Scanning for string candidates…</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>String extraction failed</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No strings match the filter</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No string candidates found</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Open an image, then extract strings. Extraction scans the image bytes read-only and never executes embedded text.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Try a different filter. Encoding classification is heuristic: UTF-16 runs require alignment and printable code units, and irregular data may form apparent candidates.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Minimum length 4 characters, maximum stored candidate length 2,048 characters, at most 50,000 candidates (30,000 shown in this table). Text is decoded only for display; NUL-terminated and UTF-16 candidates can include false positives from binary data.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Re-run extraction</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Strings are selected in the workspace and inspected in the right panel. Extracted text may contain hostile or misleading content: it is always displayed as plain text and never interpreted as commands, markup or instructions.</source>
        <translation type="unfinished" />
    </message>
</context>
<context>
    <name>fs</name>
    <message>
        <source>Signature</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Length</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Revision</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Checksum</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>valid</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>not verifiable (truncated)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>mismatch</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>OEM ID</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>OEM Table ID</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>OEM Revision</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Creator ID</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Creator Revision</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Source region</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 bytes available in source</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Declared table length %1 exceeds the available %2 bytes.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ACPI table checksum mismatch across the declared %1-byte table.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FADT is shorter than the ACPI 1.0 fixed fields (116 bytes).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Fixed ACPI Description Table (truncated)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Fixed ACPI Description Table</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>DSDT address (32-bit)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Preferred PM profile</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>SCI interrupt</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>SMI command port</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ACPI enable / disable values</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>PM1a event block</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>PM1a control block</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>PM timer block</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>GPE0 block</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FADT flags</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>X_FIRMWARE_CTRL</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>X_DSDT</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Multiple APIC Description Table</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>MADT is shorter than its 44-byte header.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Multiple APIC Description Table (truncated)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Local APIC address</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>PCAT compatibility flags</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>MADT entry %1 at table offset %2 has invalid length %3.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>MADT entries</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Processor Local APIC entries</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Processors enabled by entry flags</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>I/O APIC entries</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Interrupt source overrides</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>x2APIC entries</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Local APIC NMI / address override entries</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 trailing byte(s) follow the last complete MADT entry.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>PCI Express Memory-Mapped Configuration Space</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>MCFG table is shorter than its 44-byte header.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Reserved field</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Configuration space entries</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>MCFG payload has %1 trailing byte(s) that do not form a complete allocation entry.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Entry %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>base %1, segment %2, bus %3..%4</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Additional entries</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 more entries not expanded</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>System Resource Affinity Table</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>SRAT table is shorter than its 48-byte header.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>SRAT entry %1 at table offset %2 has invalid length %3.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>SRAT entries</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Processor Local APIC affinity entries</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Processor x2APIC affinity entries</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Memory affinity entries</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 trailing byte(s) follow the last complete SRAT entry.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>System Locality Distance Information Table</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>SLIT table is shorter than its 44-byte header.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Locality count</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>SLIT locality count %1 is outside the supported validation range (1..256).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>SLIT distance matrix (%1 x %1 bytes) exceeds the table length.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Relative distance range</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Distance matrix bytes</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Differentiated System Description Table</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Secondary System Description Table</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>AML payload size</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 bytes</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>AML decoding</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Not decoded: static raw inspection only. AML is never executed.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Root System Description Table</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Extended System Description Table</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Entry count</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Entry width</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Entry targets</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Physical addresses are not dereferenced in offline file mode.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>DMA Remapping Reporting Table</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Host address width</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Flags</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>DMAR remapping structure %1 at offset %2 has invalid length %3.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Remapping structures</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>High Precision Event Timer Table</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Event timer block ID</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Base address</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Sequence</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Minimum clock tick</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>HPET table is shorter than its 56-byte structure.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 table (generic header validation)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Payload size</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ACPI Root System Description Pointer</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>RSDT address</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>XSDT address</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Table targets</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>RSDP checksum validation failed.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ACPI table scan stopped at the table limit (%1).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The AI endpoint URL is not valid.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Only local HTTP endpoints are supported (http or https on a loopback address).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>AI endpoints must not contain credentials in the URL.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>AI endpoint URLs must not contain a query string or fragment.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The AI endpoint URL has no host name.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>AI endpoints are restricted to loopback addresses (127.0.0.0/8, ::1 or localhost). Remote endpoints are not allowed.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The AI endpoint port is invalid.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Unsupported local AI provider '%1'. Use 'ollama' or 'llamacpp'.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Maximum generated tokens must be between 1 and 8192.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Context budget must be between 64 and 32768 tokens.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Temperature must be between 0.0 and 2.0.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Request timeout must be between 1000 and 600000 milliseconds.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Model identifier is too long.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Entropy window size must be between 16 bytes and 16 MiB.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The input is empty; there is no data for entropy analysis.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The selected window would produce %1 windows; the bounded maximum is 200000. Increase the window size.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>MZ stub, PE signature, %1 sections, machine 0x%2, optional header magic 0x%3.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>VZ signature, %1 sections, machine 0x%2.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ELF%1 header, %2 endian, type %3, machine %4.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>_FVH signature, validated block map and header checksum, file-system GUID %1.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>RSD PTR signature with valid checksum(s), revision %1.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ACPI table %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Recognized signature, in-bounds length %1 and valid table checksum.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Bytes 1F 8B 08 match a GZIP stream header; data was not decompressed.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Bytes FD 37 7A 58 5A 00 match an XZ stream header; data was not decompressed.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Bytes 28 B5 2F FD match a Zstandard frame magic; data was not decompressed.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Bytes 04 22 4D 18 match an LZ4 frame magic; data was not decompressed.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Exact 16-byte GUID pattern. This identifies only the byte pattern, not a validated structure.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Offset</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 byte(s)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Bytes (first %1)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ASCII</source>
        <translation>ASCII</translation>
    </message>
    <message>
        <source>Unsigned 8-bit</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Signed 8-bit</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Unsigned 16-bit LE / BE</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Signed 16-bit LE / BE</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Unsigned 32-bit LE / BE</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Signed 32-bit LE / BE</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Float32 LE</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Unsigned 64-bit LE / BE</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Signed 64-bit LE / BE</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Float64 LE</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>GUID (EFI mixed-endian)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Bits (first %1 byte(s), MSB first)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>UTF-16LE</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>UTF-8</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>SHA-256 of selection</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Equal</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Changed</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Only in A (removed)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Only in B (inserted)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Byte-exact comparison with bounded lookahead and 32-byte rolling-window resynchronization. Regions without a resynchronization match inside the lookahead are reported as replaced blocks.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot access comparison inputs: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Added</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Removed</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Content changed</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Metadata changed</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Moved / relocated content</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Firmware volume</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>attributes 0x%1 -&gt; 0x%2</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>header size %1 -&gt; %2</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>size %1 -&gt; %2</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>integrity %1 -&gt; %2</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>parser warnings changed</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>file type 0x%1 -&gt; 0x%2</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>architecture %1 -&gt; %2</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>entry point 0x%1 -&gt; 0x%2</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>section count %1 -&gt; %2</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>import count %1 -&gt; %2</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>export count %1 -&gt; %2</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source> Executable metadata changed: %1.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source> Executable payload changed; format, architecture and entry point metadata are unchanged.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source> Executable validity changed (old: %1, new: %2).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>not valid</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Both images must be parsed before a structural comparison.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>At least one image contains no parsed firmware volumes; no structural module comparison was possible. Use raw binary comparison for arbitrary data.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Firmware volume is present only in image B.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Firmware volume is present only in image A.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>File is inside a firmware volume added in image B.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>File is inside a firmware volume removed from image B.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Firmware volume metadata changed: %1.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source> Physical offset changed from 0x%1 to 0x%2.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Firmware volume with the same file-system GUID is at a different physical offset (0x%1 -&gt; 0x%2).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>File content is identical, but metadata changed: %1.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>File content hash changed (SHA-256 old %1..., new %2...).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Inside changed file %1: section '%2' payload changed (%3 -&gt; %4 bytes).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 (executable section)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 (%2 -&gt; %3 bytes)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Inside changed file %1: section '%2' was removed.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 removed</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Inside changed file %1: section '%2' was added.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 added</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source> Changed sections: %1.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source> No direct section payload difference explains the change (file header, padding or layout bytes differ).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Content is byte-identical (SHA-256 %1...) but the file identity or containing volume changed: %2 at %3 -&gt; %4 at %5.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>File is present only in image A (inside firmware volume %1).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>File is present only in image B (inside firmware volume %1).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Structural difference list reached the %1-entry cap; summary counts include entries that were not stored.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Unsupported or unspecified architecture '%1'. Select x86-16, x86-32, x64, arm, thumb or arm64.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No bytes are available for disassembly.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Disassembly offset 0x%1 lies outside the selected byte range (%2 bytes).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The selected disassembly range is empty.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Capstone could not initialize %1 support (error %2).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Capstone instruction allocation failed.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Capstone could not decode any instruction at this offset with the selected architecture.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Instruction limit (%1) reached with %2 byte(s) left undecoded.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Decoding stopped after %1 byte(s): the remaining %2 byte(s) could not be decoded as %3 instructions.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Subsystem %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>execute</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>read</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>write</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>code</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>initialized data</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>uninitialized data</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Base relocation directory has a non-zero size but a zero RVA.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Base relocation directory references bytes outside file-backed section data.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Base relocation block at directory offset %1 has an invalid size (%2).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Base relocation block count limit reached; remaining blocks were not counted.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Debug directory has a non-zero size but a zero RVA.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Debug directory entry lies outside file-backed section data.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Type %1: size %2 bytes</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>, file offset 0x%1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>, RVA 0x%1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Debug directory has more than 64 entries; only the first 64 were inspected.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>DOS/PE header is truncated (%1 bytes).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>e_lfanew (0x%1) points outside the image.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>COFF section count %1 is outside the supported range (1..96).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Optional header is too small (%1 bytes).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Optional header extends beyond the image.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Unsupported optional header magic 0x%1.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Optional header is shorter than required for PE32%1 (%2 bytes).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Section table extends beyond the image.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Section '%1' raw data extends beyond the image; mapping was clamped.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Export name count %1 exceeds the inspection limit; only 2048 names were inspected.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Export name table references bytes outside file-backed section data.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Export ordinal index %1 is outside the function table.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Export function table references bytes outside file-backed section data.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Export directory does not point to 40 readable file-backed bytes.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Import descriptor table extends outside file-backed section data.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Import descriptor %1 has no library name.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Import library name RVA 0x%1 is not file-backed.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Import thunk array for '%1' extends outside file-backed section data.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Ordinal %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Import name RVA 0x%1 for '%2' is not file-backed.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>&lt;unreadable import name&gt;</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Import count limit (8192) reached; remaining imports were not inspected.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Certificate table location/size lies outside the image.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>TE header is truncated (%1 bytes).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>TE section count %1 is outside the supported range (1..96).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>TE section table extends beyond the image.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>TE StrippedSize (%1) is smaller than the TE header (40 bytes).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>TE section '%1' virtual address is smaller than the TE adjustment.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>TE section '%1' raw pointer is smaller than the TE adjustment.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>TE section '%1' raw data extends beyond the image; mapping was clamped.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ELF identification is present but the header is truncated.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Invalid ELF class, data encoding or identification version.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ELF header is truncated for its class.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ELF header size field (%1) is smaller than the structure.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ELF machine %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ELF type %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ELF program header table is malformed or outside the image.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ELF extended section count %1 exceeds the inspection limit.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ELF section count %1 exceeds the inspection limit (4096).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ELF section header table is malformed or outside the image.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ELF section-name string table lies outside the image.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>allocated</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ELF section '%1' data extends beyond the image; mapping was clamped.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ELF symbol table '%1' exceeds the inspection limit (4096 entries).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ELF symbol table '%1' lies outside the image.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No extraction directory was selected.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Extraction would write %1 bytes, exceeding the configured limit of %2 bytes.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Source range starting at %1 with length %2 lies outside the available data.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The extraction filename could not be sanitized safely.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Destination directory does not exist or cannot be inspected: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The destination directory is a symbolic link; refusing to extract through it.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The selected extraction destination is not a directory.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot open destination directory safely: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Destination file already exists; refusing to overwrite: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot create temporary extraction file: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot allocate a unique temporary file in the destination directory.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Writing extracted data failed: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Flushing extracted data to disk failed: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Extraction was cancelled.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Extraction failed: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Could not publish extracted file without overwriting: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The selected node has no backing byte source.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The node header size exceeds the node size.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>This node has no decoded payload. Supported decoded data is available only for successfully decoded compressed or GUID-defined sections.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>BEFORE/AFTER opcode appears inside an expression at byte offset %1.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Truncated BEFORE/AFTER GUID at byte offset %1.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Truncated PUSH GUID at byte offset %1.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Depex stack underflow for binary operator 0x%1 at byte offset %2.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Depex stack underflow for NOT at byte offset %1.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Unknown dependency opcode 0x%1 at byte offset %2; expression parsing stopped.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Dependency expression stack depth limit (%1) exceeded.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Dependency expression token limit (%1) exceeded.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Dependency expression is not terminated by an END opcode.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Dependency expression ended with %1 value(s) on the stack instead of one.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Dependency expression section is empty.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Dependency expression count limit (%1) exceeded.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Image</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Firmware Volume</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Capsule</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FMP Image</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Free Space</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Padding</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FFS File</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Section</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Compressed Section</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>GUID-defined Section</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Invalid / Unknown</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Unknown</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Compression</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>GUID-defined</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Disposable</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>PE32 image</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>PIC</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>TE image</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>DXE dependency expression</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Version</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>User interface name</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>16-bit compatibility</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Firmware volume image</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Freeform subtype GUID</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Raw</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>PEI dependency expression</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>MM dependency expression</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Unknown section 0x%1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>RAW</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Freeform</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Security Core</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>PEI Core</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>DXE Core</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>PEIM</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Driver</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Combined PEIM/Driver</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Application</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>SMM</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Firmware Volume Image</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Combined SMM/DXE</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>SMM Core</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>MM</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>MM Core</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Padding file</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Unknown file type 0x%1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1: field '%2' is not an array and was ignored.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1: field '%2' exceeded %3 entries and was truncated.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1: entry %2 in '%3' is invalid or oversized and was skipped.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Function %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 has an invalid or empty name.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>unnamed_%1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 has an invalid entry address and was skipped.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1 decompiled text exceeded 256 KiB and was truncated.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1: instructions exceeded 5000 entries and were truncated.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1: basic blocks exceeded 2000 entries and were truncated.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1: '%2' exceeded 500 entries and was truncated.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Symbol identity</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Normalized instruction sequence</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Approximate structural match</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Ambiguous match</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Only in A</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Only in B</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Directory does not exist: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Ghidra headless launcher was not found or is not executable: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Java was not found in PATH. Install a compatible JDK separately; FirmwareScope never installs Java automatically.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Java version validation failed or timed out.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Could not determine the installed Java version.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Java %1 is too old for modern Ghidra versions (Java 11 or newer is required; 17 or 21 recommended).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No Ghidra installation was found. Set GHIDRA_INSTALL_DIR or choose an installation directory in Settings.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The configured Ghidra installation is not usable: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The Ghidra export is empty.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The Ghidra export exceeds the 64 MiB import bound.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The Ghidra export is not valid JSON: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Unsupported Ghidra export schema (expected firmwarescope.ghidra.export.v1).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Export warnings</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Export errors</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Function array exceeded 10000 entries and was truncated.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Function entry %1 is not an object and was skipped.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Symbol array exceeded 20000 entries and was truncated.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>There is no completed Ghidra analysis project to open.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The Ghidra launcher was not found or is not executable: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The isolated Ghidra project directory no longer exists.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Could not launch the Ghidra GUI process.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No executable payload bytes were supplied to Ghidra.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The selected executable payload exceeds the 64 MiB Ghidra import bound.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Ghidra analysis requires a validated PE32, PE32+ or ELF executable image.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The Ghidra adapter does not implement headless import for %1 images. UEFI TE images remain available in the Capstone disassembly workspace.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Ghidra analysis was cancelled before it started.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The packaged Ghidra export script resource is missing from this build.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The packaged Ghidra export script is empty.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No application data directory is available for isolated Ghidra projects.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot create application-owned Ghidra directory: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Application-owned Ghidra path is not a safe directory: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot create isolated Ghidra project directories.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot write the trusted Ghidra export script to the application data directory.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot create isolated executable payload file: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Writing the isolated executable payload failed.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Ghidra headless process could not start: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Ghidra headless invocation
Time (UTC): %1
Command: %2
Exit code: %3
Exit status: %4

--- stdout (tail) ---
%5

--- stderr (tail) ---
%6
</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Ghidra analysis was cancelled and the headless process was terminated.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Ghidra headless analysis exceeded the %1 ms timeout and was terminated.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Ghidra headless analysis failed (exit code %1). %2</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Ghidra finished without producing the expected structured export.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The Ghidra structured export exceeds the 64 MiB import bound.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot open the Ghidra structured export: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Both executable analyses must be complete before comparison.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Neither analysis contains functions.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Matched by unique non-generated symbol name '%1'.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Unique normalized instruction-sequence fingerprint match (hex immediates and auto-generated symbols normalized).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Comparison entry limit (%1) reached; remaining functions were not paired.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Approximate structural similarity %1; another candidate scored %2 (gap %3), so this pairing is ambiguous and is not a confirmed identity match.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Best structural similarity %1 (mnemonic histogram, size, call relationships and constants); heuristic pairing, second-best score %2.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>decompiled text differs</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>instructions differ</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>referenced constants differ</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>call relationships differ</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>symbol identity</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>normalized sequence hash</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>structural similarity %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Evidence: %1.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No differences were detected in the exported text, instructions, constants or call relationships.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Observed differences: %1.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No matching function was identified in image B.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No matching function was identified in image A.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot create file '%1': %2</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot write file '%1': %2</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot flush file '%1': %2</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>High entropy may indicate compression, encryption or random data; it is not proof of encryption.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Label</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Path</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>SHA-256</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Size</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Parser version</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Description</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Detection ID</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Confidence</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Evidence</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ID</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Severity</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Finding and evidence</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Format</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Nodes</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Firmware volumes</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FFS files</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Sections</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Compressed sections</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Decoded sections</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Unsupported sections</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Decompressed bytes (bounded)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Free-space bytes</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>none</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Architecture</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Entry point</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Imports</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Exports</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Warnings</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Field</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Value</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Window size</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source> bytes</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Mean entropy</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source> bits/byte</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Minimum / maximum</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Windows at or above 7.5 bits/byte</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Encoding</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Text</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Candidate</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Printable byte ratio</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Zero bytes</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Erased (0xFF) bytes</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Large zero runs</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Large erased runs</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Duplicate block groups</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source> (block size %1 bytes)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Non-zero bytes by address mod 8</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Physical offset</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Structure</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>GUID</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Integrity / source</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Size A / B</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Equal bytes</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Changed bytes in A / B</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Only in A / only in B</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Segments (before cap)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Algorithm note</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Image A</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Image B</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Added / removed</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Content / metadata changed</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Moved / relocated</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Unchanged matched files</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Change</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Node</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Details</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Offsets</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Image identity</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Detected format</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Detection confidence</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Detection evidence</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Integrity and security findings</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No findings were produced.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Structural summary</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Compressed / decoded / unsupported sections</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Executables</source>
        <translation>Executabile</translation>
    </message>
    <message>
        <source>No validated executable images were identified.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>ACPI tables</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No validated ACPI tables were discovered.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Entropy analysis</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Mean / minimum / maximum entropy</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Note: high entropy may indicate compression, encryption or random data; it is not proof of encryption.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Extracted strings</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Strings recorded / shown</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Signature scan</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Hits shown</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Byte statistics</source>
        <translation>Statistici octeți</translation>
    </message>
    <message>
        <source>Zero / erased bytes</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Large zero / erased runs</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Duplicate block groups / block size</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Raw binary comparison</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Algorithm</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Structural firmware comparison</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Content changed / metadata changed</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Limitations</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Structural comparison is limited to parsed UEFI firmware volumes and their files/sections.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Duplicate GUIDs are paired deterministically, and content-identical moves are reported as probable rather than certain.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Unsupported compressed content is compared as raw bytes, not as decoded structures.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Firmware volumes compared</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Files compared / unchanged</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Truncated</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>yes (entry cap reached)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>no</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>parser uncertainty</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Structural comparison covers parsed firmware volumes, files and sections only.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Duplicate GUIDs are paired deterministically. Content-identical moves are probable, not certain, identity matches.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No authenticity or vulnerability conclusion is implied by presence, absence or content of a difference.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Invalid report option: maxNodes must be between 1 and 200000.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Report generation failed: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Unsupported report format.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Structural comparison export supports JSON, CSV and HTML.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No output file path was provided.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Output directory does not exist: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot create temporary report file: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Writing report failed: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Flushing report failed: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Publishing report failed: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Output file already exists; refusing to overwrite: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Publishing report without overwrite failed: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Invalid character '%1' in hexadecimal pattern. Use hex digits and '?' wildcards.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Enter a hexadecimal byte pattern, for example: 4D 5A ?? ?? 50 45.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Hexadecimal pattern must contain a whole number of bytes (two digits per byte).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Hexadecimal pattern is too long (maximum 256 bytes).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Pattern contains only wildcards and would match every position.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The byte pattern is invalid.</source>
        <translation type="unfinished" />
    </message>
</context>
<context>
    <name>fs::AiClient</name>
    <message>
        <source>Another local AI request is already in progress.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>A model-list request is in progress. Try again when it completes.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The AI request contains no messages.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Select a local model before sending a request.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Request temperature must be between 0.0 and 2.0.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The request contains an invalid or oversized message.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The AI request exceeds the 8 MiB local request bound. Reduce the context budget.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The local provider response exceeded the 2 MiB bound.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The Ollama-compatible provider returned invalid JSON: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Local provider error: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The generated response exceeded the 2 MiB bound.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The llama.cpp-compatible provider returned invalid JSON: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The local provider attempted an HTTP redirect (%1); redirects are refused to keep requests on loopback.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Local provider network error: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Local provider returned HTTP status %1%2</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The local provider returned an empty response.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Request cancelled.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The local AI request timed out after %1 ms.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Another AI request is already in progress.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Model list response exceeded 1 MiB.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>The model-list request timed out.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Model-list network error: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Model-list request returned HTTP status %1.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Model list is not valid JSON: %1</source>
        <translation type="unfinished" />
    </message>
</context>
<context>
    <name>fs::DependencyGraphView</name>
    <message>
        <source>No dependency expressions with GUID references were found in this image.
DXE and MM dependency expression sections are decoded statically; no execution order is inferred.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Unresolved reference</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Module</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Wheel: zoom  |  Drag: pan  |  Click: select node</source>
        <translation type="unfinished" />
    </message>
</context>
<context>
    <name>fs::EntropyChart</name>
    <message>
        <source>No entropy windows available. Run the entropy analysis to populate this chart.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Not enough windows to draw an entropy chart.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Offset 0x%1 | length %2 | entropy %3 bits/byte%4</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source> (high)</source>
        <translation type="unfinished" />
    </message>
</context>
<context>
    <name>fs::HexView</name>
    <message>
        <source>This byte stream is empty.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No firmware image is open.</source>
        <translation type="unfinished" />
    </message>
</context>
<context>
    <name>fs::JobManager</name>
    <message>
        <source>Running...</source>
        <translation>Se execută...</translation>
    </message>
    <message>
        <source>Cancelled</source>
        <translation>Anulat</translation>
    </message>
    <message>
        <source>Completed</source>
        <translation>Finalizat</translation>
    </message>
</context>
<context>
    <name>fs::ParserImpl</name>
    <message>
        <source>Firmware image</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Original image bytes</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Node limit (%1) reached; remaining structures were not expanded.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Maximum nesting depth (%1) reached; nested structures were not expanded.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Candidate firmware volume at %1 did not pass structural validation.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Firmware volume scan stopped at the configured limit (%1).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Truncated firmware volume</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Firmware volume header is truncated (%1 bytes available).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Invalid firmware volume image</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Expected _FVH signature at offset 0x28 was not found.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Firmware volume (invalid header)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Attributes=0x%1, declared length=%2, header length=%3</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Firmware volume length fields are inconsistent (volume length %1, header length %2, available %3).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Firmware volume</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Revision %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Block map covers %1 bytes</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Header=%1 bytes</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Declared firmware volume length %1 exceeds available bytes %2; parsing was clamped to the available range.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>truncated</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Firmware volume block map is missing, malformed or not terminated.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Firmware volume block map covers %1 bytes but the header declares %2 bytes.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Firmware volume header checksum mismatch (stored 0x%1).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Firmware volume header revision is %1 (revision 2 is expected by the PI specification).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Extended header %1 (%2 bytes)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Extended firmware volume header size %1 is invalid or exceeds the volume.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Extended firmware volume header offset 0x%1 is outside the volume.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Attributes=0x%1; %2</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Firmware volume header ends beyond the volume length; no file area is available.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>File limit (%1) reached in this firmware volume.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>File limit reached in firmware volume at %1.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Trailing bytes</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Remainder smaller than an FFS file header.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Free space (erased)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Erased flash region (all 0xFF bytes).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Truncated extended FFS header</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Large-file FFS header is truncated.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Invalid FFS file header</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FFS file at %1 declares an invalid size (%2 bytes); the remainder of this volume was not parsed.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Type=%1 (%2)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>large file</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>fixed location</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>data checksum</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>data alignment code %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>State=0x%1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FFS file declares %1 bytes but only %2 bytes remain in the firmware volume; parsing was clamped.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FFS file header checksum mismatch (stored 0x%1).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FFS file data checksum mismatch (stored 0x%1).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FFS file integrity check byte is 0x%1 but 0xAA is required when the checksum attribute is clear.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>File alignment did not advance; parsing stopped to avoid a loop.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Section area lies outside its source byte stream.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Section iteration limit reached.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Section padding</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Erased section padding</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Truncated extended section header</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Extended section header is truncated.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Invalid section header</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Section at %1 declares an invalid size (%2 bytes); the remaining section stream was not parsed.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Section type 0x%1 (%2); header %3 bytes</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Section declares %1 bytes but only %2 bytes remain in its parent; parsing was clamped.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Section at %1 is truncated; the remainder of the section stream was not parsed.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Section alignment did not advance; parsing stopped to avoid a loop.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>%1-decoded stream from section at %2</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Freeform subtype GUID section is shorter than a GUID.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Version %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Compression section is too short for its compression header.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>; compressionType=%1; declared uncompressed length=%2</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Uncompressed section declares length %1 but contains %2 bytes of section data.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>UEFI standard compression (type 1) is recognized but not decoded by this build. Raw compressed bytes remain available.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Unsupported compression type %1. Raw compressed bytes remain available.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>GUID-defined section is too short for its header.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Definition GUID %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Data offset 0x%1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Attributes=0x%1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>processing required</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>auth status valid</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>dataOffset=%1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>GUID-defined section data offset (%1) is invalid for a %2-byte section.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>LZMA GUID-defined section</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>LZMA decompression failed: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Tiano GUID-defined section (unsupported)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Tiano-compatible compression is recognized by its GUID but is not decoded by this build. Raw compressed bytes remain available.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>GUID-defined section (unsupported processing)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Unsupported GUID-defined section processing. The raw payload remains available, but its structure was not interpreted.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FMP capsule</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>UEFI capsule</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Capsule GUID %1; header size %2 bytes; flags 0x%3; image size %4 bytes</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Vendor capsule layout is not interpreted; only the documented capsule header was validated.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FMP capsule payload is shorter than its header.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FMP capsule header version is %1 (version 1 is supported).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FMP capsule item counts are implausible (drivers=%1, payloads=%2).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FMP capsule item offset table exceeds the capsule payload.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FMP capsule item %1 offset 0x%2 is outside the capsule payload.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FMP image item %1 has unsupported header version %2.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FMP image item %1 declares sizes that exceed its item bounds.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FMP embedded driver %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>FMP firmware image %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Image type ID %1; index %2; image header version %3; image size %4; vendor code %5 bytes</source>
        <translation type="unfinished" />
    </message>
</context>
<context>
    <name>fs::ProjectStore</name>
    <message>
        <source>Cannot open project database '%1': %2</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot configure project database: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot read project schema version: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Project schema version %1 cannot be downgraded to %2.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot start project migration transaction: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Project schema migration to version %1 failed: %2</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Unsupported target schema version %1.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No project path was provided.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Refusing to overwrite existing project path: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Project directory does not exist: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot create project file '%1': %2</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Project file does not exist or is not a regular file: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>This SQLite database is not a FirmwareScope project (schema version is missing).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Project schema version %1 is newer than this build supports (%2).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot store image in project: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>No project is open.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot add image: path is empty or SHA-256 is not a 64-digit hexadecimal value.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot add image: negative size.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Image label is too long (maximum 512 characters).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>An image with the same SHA-256 is already in this project (image id %1).</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot start project transaction: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot commit project transaction: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Image id %1 was not found in the project.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Replacement file does not exist or is not a regular file: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot read replacement file: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Replacement file SHA-256 does not match the project record. Expected %1, found %2.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot verify image file: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot store bookmark: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Bookmark key or label is empty or exceeds its size limit.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot store note: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Note text is empty or exceeds the 65536-character limit.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot store GUID label: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>GUID '%1' is not in canonical 8-4-4-4-12 form.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>GUID label is empty or longer than 256 characters.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>GUID label source is longer than 256 characters.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Saved search fields are empty or exceed their size limits.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>AI message role, size or image identifier is invalid.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>This manifest contains project metadata and annotations only. It does not contain firmware bytes or AI conversation history.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Project has too many images for a single manifest export.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Project has too many bookmarks for a single manifest export.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Project has too many notes for a single manifest export.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Project has too many GUID labels for a single manifest export.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Project has too many saved searches for a single manifest export.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Project manifest exceeds the 16 MiB bound and was not exported.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot open manifest '%1': %2</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Manifest exceeds the 16 MiB import bound.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Manifest is not valid JSON: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Unsupported or unrecognized project manifest format/version.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Manifest field '%1' is missing.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Manifest field '%1' is not a bounded string.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Manifest array '%1' is missing, not an array, or exceeds %2 entries.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Manifest image entry is not an object.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Manifest contains an invalid SHA-256 value.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Manifest contains duplicate image SHA-256 values.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Manifest image size is invalid.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>(not linked)</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Manifest bookmark entry is not an object.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Manifest bookmark references an empty key or an image not present in the manifest.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Manifest note entry is not an object.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Manifest note is empty or references an image not present in the manifest.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Manifest GUID label entry is not an object.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Manifest contains an invalid GUID label entry.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Manifest saved search entry is not an object.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Manifest contains an incomplete saved search entry.</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Cannot start import transaction: %1</source>
        <translation type="unfinished" />
    </message>
    <message>
        <source>Project import failed and was rolled back: %1</source>
        <translation type="unfinished" />
    </message>
</context>
</TS>