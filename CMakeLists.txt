cmake_minimum_required(VERSION 3.24)
project(FirmwareScope VERSION 1.6.0 LANGUAGES CXX)
# The only place that sets the application, report and package version. A development build may
# append a suffix such as "-dev" here.
set(FIRMWARESCOPE_DISPLAY_VERSION "${PROJECT_VERSION}")
include(GNUInstallDirs)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type" FORCE)
endif()

option(FIRMWARESCOPE_BUILD_GUI "Build the Qt Quick desktop application" ON)
option(FIRMWARESCOPE_BUILD_TESTS "Build automated tests" ON)
option(FIRMWARESCOPE_BUILD_FUZZERS "Build libFuzzer targets (requires Clang)" OFF)
option(FIRMWARESCOPE_ENABLE_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(FIRMWARESCOPE_REPRODUCIBLE_BUILD "Normalize source/build path prefixes and link build-id for reproducible binaries" OFF)
option(FIRMWARESCOPE_STATIC_CAPSTONE "Link the static Capstone library, for packages that run on several distributions" OFF)
set(FIRMWARESCOPE_DEPENDENCY_PREFIX "" CACHE PATH "Optional project-local extracted dependency prefix (headers and libraries)")
set(FIRMWARESCOPE_PROJECT_LICENSE "" CACHE STRING "Optional user-selected project SPDX license (needed only to generate AppStream metadata)")
set(FIRMWARESCOPE_METADATA_LICENSE "" CACHE STRING "Optional user-selected AppStream metadata license")

if(FIRMWARESCOPE_ENABLE_SANITIZERS)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -g)
    add_link_options(-fsanitize=address,undefined)
    add_compile_definitions(FIRMWARESCOPE_SANITIZERS=1)
endif()
if(FIRMWARESCOPE_REPRODUCIBLE_BUILD)
    add_compile_options(
        "-ffile-prefix-map=${CMAKE_SOURCE_DIR}=."
        "-ffile-prefix-map=${CMAKE_BINARY_DIR}=."
        "-fdebug-prefix-map=${CMAKE_SOURCE_DIR}=."
        "-fdebug-prefix-map=${CMAKE_BINARY_DIR}=."
        "-fmacro-prefix-map=${CMAKE_SOURCE_DIR}=."
        "-fmacro-prefix-map=${CMAKE_BINARY_DIR}=."
    )
    add_link_options(-Wl,--build-id=sha1)
endif()

find_package(Qt6 6.4 REQUIRED COMPONENTS Core Gui Sql Network)
if(FIRMWARESCOPE_BUILD_GUI)
    find_package(Qt6 6.4 REQUIRED COMPONENTS Widgets Qml Quick Concurrent)
endif()
find_package(LibLZMA REQUIRED)
find_package(ZLIB REQUIRED)
find_package(OpenSSL REQUIRED COMPONENTS Crypto)

# Capstone: prefer an explicitly supplied project-local prefix, then the normal system search path.
set(_fs_capstone_hints)
if(FIRMWARESCOPE_DEPENDENCY_PREFIX)
    list(APPEND _fs_capstone_hints
        "${FIRMWARESCOPE_DEPENDENCY_PREFIX}"
        "${FIRMWARESCOPE_DEPENDENCY_PREFIX}/lib/x86_64-linux-gnu"
        "${FIRMWARESCOPE_DEPENDENCY_PREFIX}/lib64"
        "${FIRMWARESCOPE_DEPENDENCY_PREFIX}/lib")
endif()
find_path(FIRMWARESCOPE_CAPSTONE_INCLUDE_DIR NAMES capstone/capstone.h HINTS ${_fs_capstone_hints} PATH_SUFFIXES include)
set(_fs_capstone_names capstone)
if(FIRMWARESCOPE_STATIC_CAPSTONE)
    set(_fs_capstone_names libcapstone.a)
endif()
find_library(FIRMWARESCOPE_CAPSTONE_LIBRARY NAMES ${_fs_capstone_names} HINTS ${_fs_capstone_hints} PATH_SUFFIXES lib lib/x86_64-linux-gnu)
if(NOT FIRMWARESCOPE_CAPSTONE_INCLUDE_DIR OR NOT FIRMWARESCOPE_CAPSTONE_LIBRARY)
    message(FATAL_ERROR "Capstone development files were not found. Install libcapstone-dev or set FIRMWARESCOPE_DEPENDENCY_PREFIX.")
endif()
find_path(FIRMWARESCOPE_ZSTD_INCLUDE_DIR NAMES zstd.h HINTS ${_fs_capstone_hints} PATH_SUFFIXES include)
find_library(FIRMWARESCOPE_ZSTD_LIBRARY NAMES zstd HINTS ${_fs_capstone_hints} PATH_SUFFIXES lib lib/x86_64-linux-gnu)
if(NOT FIRMWARESCOPE_ZSTD_INCLUDE_DIR OR NOT FIRMWARESCOPE_ZSTD_LIBRARY)
    message(FATAL_ERROR "Zstandard development files were not found. Install libzstd-dev or set FIRMWARESCOPE_DEPENDENCY_PREFIX.")
endif()
add_library(FirmwareScope::Zstd UNKNOWN IMPORTED)
set_target_properties(FirmwareScope::Zstd PROPERTIES
    IMPORTED_LOCATION "${FIRMWARESCOPE_ZSTD_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${FIRMWARESCOPE_ZSTD_INCLUDE_DIR}")
message(STATUS "Zstd: ${FIRMWARESCOPE_ZSTD_LIBRARY}")

add_library(FirmwareScope::Capstone UNKNOWN IMPORTED)
set_target_properties(FirmwareScope::Capstone PROPERTIES
    IMPORTED_LOCATION "${FIRMWARESCOPE_CAPSTONE_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${FIRMWARESCOPE_CAPSTONE_INCLUDE_DIR}")
message(STATUS "Capstone: ${FIRMWARESCOPE_CAPSTONE_LIBRARY}")

add_library(firmware_core STATIC
    src/binary/Binary.cpp
    src/core/Guid.cpp
    src/core/ProcessRunner.cpp
    src/core/Hash.cpp
    src/core/FormatDetection.cpp
    src/core/Diagnostics.cpp
    src/formats/FormatProbe.cpp
    src/formats/DeviceTree.cpp
    src/formats/EmbeddedStructures.cpp
    src/formats/EmbeddedResearch.cpp
    src/formats/FilesystemParsers.cpp
    src/formats/Ubifs.cpp
    src/formats/EmbeddedParser.cpp
    src/formats/EmbeddedExtract.cpp
    src/formats/EmbeddedAnalysis.cpp
    src/firmware/Decompress.cpp
    src/firmware/UefiDecompress.cpp
    src/firmware/FirmwareParser.cpp
    src/firmware/StructureScanner.cpp
    src/firmware/Depex.cpp
    src/firmware/DependencyAnalysis.cpp
    src/acpi/Acpi.cpp
    src/acpi/Aml.cpp
    src/executables/Executable.cpp
    src/executables/ElfMetadata.cpp
    src/executables/Disassembler.cpp
    src/analysis/Analysis.cpp
    src/search/Search.cpp
    src/comparison/Compare.cpp
    src/comparison/SemanticCompare.cpp
    src/comparison/UpdateSummary.cpp
    src/comparison/ExecutableCompare.cpp
    src/guid/GuidDatabase.cpp
    src/graph/RelationshipGraph.cpp
    src/knowledge/Knowledge.cpp
    src/extraction/Extraction.cpp
    src/projects/ProjectStore.cpp
    src/intelligence/IntelligenceTypes.cpp
    src/intelligence/BinaryIntelligence.cpp
    src/intelligence/UefiIntelligence.cpp
    src/intelligence/FirmwareForensics.cpp
    src/intelligence/IntelligenceGraph.cpp
    src/intelligence/FirmwareSemanticDiff.cpp
    src/intelligence/GhidraIntelligence.cpp
    src/intelligence/SecurityAnalysis.cpp
    src/intelligence/FirmwareIngestion.cpp
    src/intelligence/FirmwareComparison.cpp
    src/intelligence/IntelligenceStore.cpp
    src/intelligence/IntelligenceReport.cpp
    src/intelligence/FirmwareIntelligenceService.cpp
    src/reporting/Reporting.cpp
    src/reporting/InvestigationBundle.cpp
    src/ai/Ai.cpp
    src/ai/Evaluation.cpp
    src/ai/Retrieval.cpp
    src/ai/BinaryResearchContext.cpp
    src/ai/DevelopmentAssistantContext.cpp
    src/tools/ToolManager.cpp
    src/security/SecurityInventory.cpp
    src/security/CryptoVerification.cpp
    src/component/ComponentInventory.cpp
    src/ghidra/Ghidra.cpp
    src/research/CorpusIndex.cpp
    src/research/CorpusIndexIndex.cpp
    src/research/BinaryResearch.cpp
    src/research/DependencyResearch.cpp
    src/research/AdvisoryResearch.cpp
    src/research/BinaryEvaluation.cpp
    src/research/SupplyChainEvaluation.cpp
    src/research/ExecutableSimilarity.cpp
    src/research/FunctionCompare.cpp
    src/research/ComponentLineage.cpp
    src/research/FilesystemEvolution.cpp
    src/research/SourceProvenance.cpp
    src/research/SbomEvolution.cpp
    src/research/ResearchDossier.cpp
    src/research/ResearchGraph.cpp
    src/research/ResearchQueries.cpp
    src/lab/LabCommon.cpp
    src/development/DevelopmentTypes.cpp
    src/development/Edk2Descriptors.cpp
    src/development/DevelopmentInspection.cpp
    src/development/DevelopmentTemplates.cpp
    src/development/DevelopmentStore.cpp
    src/development/DevelopmentToolchain.cpp
    src/development/DevelopmentWorkspace.cpp
    src/development/DevelopmentBuild.cpp
    src/development/DevelopmentCapabilities.cpp
    src/development/DevelopmentMatrix.cpp
    src/development/DevelopmentValidation.cpp
    src/development/DevelopmentIntegration.cpp
    src/lab/LabTooling.cpp
    src/lab/LabEvidence.cpp
    src/lab/LabVirtualMachine.cpp
    src/lab/LabEdk2.cpp
    src/lab/LabCampaign.cpp
    src/forensics/ExchangeCanonical.cpp
    src/forensics/InteropExchange.cpp
    src/forensics/PlatformForensics.cpp
    src/forensics/EvidenceIntegrity.cpp
    src/forensics/ChangeImpact.cpp
    src/forensics/CorpusForensics.cpp
    src/forensics/CaseWorkflow.cpp
    src/forensics/CaseTemplates.cpp
    src/forensics/ResearchCaseIntegration.cpp
    src/workspace/WorkspaceTools.cpp
    src/workspace/GlobalSearch.cpp
    src/workspace/DemoWorkspace.cpp
)
target_include_directories(firmware_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_compile_definitions(firmware_core PUBLIC FIRMWARESCOPE_VERSION="${FIRMWARESCOPE_DISPLAY_VERSION}")
target_compile_options(firmware_core PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wno-unused-parameter)
target_link_libraries(firmware_core PUBLIC
    Qt6::Core Qt6::Gui Qt6::Sql Qt6::Network
    LibLZMA::LibLZMA
    ZLIB::ZLIB
    FirmwareScope::Capstone
    FirmwareScope::Zstd
    OpenSSL::Crypto)

qt_add_resources(firmware_core "firmwareScope_component_db"
    PREFIX "/component-db"
    BASE "resources/component-db"
    FILES resources/component-db/reference-v1.json)

qt_add_resources(firmware_core "firmwareScope_ghidra"
    PREFIX "/ghidra"
    BASE "resources/ghidra"
    FILES resources/ghidra/FirmwareScopeExport.java)

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/lab/uefi/lab_observer.c")
    qt_add_resources(firmware_core "firmwareScope_lab_uefi"
        PREFIX "/lab/uefi"
        BASE "${CMAKE_CURRENT_SOURCE_DIR}/lab/uefi"
        FILES lab/uefi/efi_min.h lab/uefi/lab_observer.c lab/uefi/lab_hello.c
              lab/uefi/instrumentation/phase_markers.h)
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/src/cli/Cli.cpp")
    add_library(firmware_cli STATIC src/cli/Cli.cpp src/cli/CliOutput.cpp src/cli/ResearchCli.cpp src/cli/LabCli.cpp src/cli/ForensicsCli.cpp src/cli/DevelopmentCli.cpp src/cli/IntelligenceCli.cpp)
    target_link_libraries(firmware_cli PUBLIC firmware_core)
    target_compile_options(firmware_cli PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wno-unused-parameter)
endif()

if(FIRMWARESCOPE_BUILD_GUI AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/src/app/main.cpp")
    # Controllers, models, painted items and QML/translation resources are shared by the desktop
    # application, the GUI tests and the screenshot tool.
    add_library(firmware_app STATIC
        src/app/AppController.cpp
        src/app/AppControllerSupport.cpp
        src/app/AcpiController.cpp
        src/app/AssistantController.cpp
        src/app/CompareController.cpp
        src/app/DisassemblyController.cpp
        src/app/EmbeddedController.cpp
        src/app/GhidraController.cpp
        src/app/HexSearchController.cpp
        src/app/InspectorController.cpp
        src/app/InventoryController.cpp
        src/app/ProjectController.cpp
        src/app/RelationshipController.cpp
        src/app/ReportController.cpp
        src/app/ResearchController.cpp
        src/app/LabController.cpp
        src/app/ForensicsController.cpp
        src/app/DevelopmentController.cpp
        src/app/DevelopmentMatrixController.cpp
        src/app/IntelligenceController.cpp
        src/app/WorkspaceController.cpp
        src/app/ImageDocument.cpp
        src/app/MainWindow.cpp
        src/app/Models.cpp
        src/app/HexView.cpp
        src/app/VisualItems.cpp
        src/app/SourceEditor.cpp
        src/app/OfflineNetwork.cpp
    )
    target_link_libraries(firmware_app PUBLIC firmware_core Qt6::Quick Qt6::Qml Qt6::Network Qt6::Concurrent Qt6::Gui Qt6::Widgets Qt6::Core)
    target_compile_options(firmware_app PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wno-unused-parameter)
    file(GLOB_RECURSE FIRMWARESCOPE_QML_FILES RELATIVE "${CMAKE_CURRENT_SOURCE_DIR}" CONFIGURE_DEPENDS "qml/*.qml")
    qt_add_resources(firmware_app "firmwareScope_qml"
        PREFIX "/"
        BASE "${CMAKE_CURRENT_SOURCE_DIR}"
        FILES ${FIRMWARESCOPE_QML_FILES})
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/translations/firmwareScope_ro.qm")
        qt_add_resources(firmware_app "firmwareScope_i18n"
            PREFIX "/i18n"
            BASE "${CMAKE_CURRENT_SOURCE_DIR}/translations"
            FILES translations/firmwareScope_ro.qm)
    endif()

    add_executable(firmwareScope src/app/main.cpp)
    target_link_libraries(firmwareScope PRIVATE firmware_app firmware_cli)
    target_compile_definitions(firmwareScope PRIVATE FIRMWARESCOPE_GUI_ENABLED=1)
    target_compile_options(firmwareScope PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wno-unused-parameter)
    set_target_properties(firmwareScope PROPERTIES WIN32_EXECUTABLE TRUE MACOSX_BUNDLE TRUE)
elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/src/app/main.cpp")
    add_executable(firmwareScope src/app/main.cpp)
    target_link_libraries(firmwareScope PRIVATE firmware_cli firmware_core Qt6::Core)
    target_compile_options(firmwareScope PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wno-unused-parameter)
endif()
if(TARGET firmwareScope)
    install(TARGETS firmwareScope RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    if(FIRMWARESCOPE_BUILD_GUI)
        install(FILES packaging/linux/org.firmwarescope.FirmwareScope.desktop
                DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
        install(FILES packaging/linux/icons/hicolor/scalable/apps/org.firmwarescope.FirmwareScope.svg
                DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps)
    endif()
    install(FILES README.md CHANGELOG.md docs/limitations.md docs/third-party-components.md
            DESTINATION ${CMAKE_INSTALL_DOCDIR})
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/edk2/LICENSE.txt")
        install(FILES third_party/edk2/LICENSE.txt DESTINATION ${CMAKE_INSTALL_DOCDIR} RENAME LICENSE-EDK2.txt)
    endif()
    if(FIRMWARESCOPE_CAPSTONE_LIBRARY MATCHES "\\.a$")
        install(FILES third_party/capstone/LICENSE.txt DESTINATION ${CMAKE_INSTALL_DOCDIR} RENAME LICENSE-Capstone.txt)
    endif()
endif()

# AppStream metadata is generated only when the user explicitly supplies both license identifiers.
if(FIRMWARESCOPE_PROJECT_LICENSE AND FIRMWARESCOPE_METADATA_LICENSE)
    find_package(Python3 COMPONENTS Interpreter REQUIRED)
    set(_appstream_out "${CMAKE_BINARY_DIR}/packaging/org.firmwarescope.FirmwareScope.metainfo.xml")
    execute_process(
        COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/tools/generate_appstream_metainfo.py"
                --project-license "${FIRMWARESCOPE_PROJECT_LICENSE}"
                --metadata-license "${FIRMWARESCOPE_METADATA_LICENSE}"
                --version "${FIRMWARESCOPE_DISPLAY_VERSION}"
                --output "${_appstream_out}"
        RESULT_VARIABLE _appstream_result)
    if(NOT _appstream_result EQUAL 0)
        message(FATAL_ERROR "AppStream metadata generation failed")
    endif()
    install(FILES "${_appstream_out}" DESTINATION ${CMAKE_INSTALL_DATADIR}/metainfo)
endif()

if(FIRMWARESCOPE_BUILD_FUZZERS)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "FIRMWARESCOPE_BUILD_FUZZERS requires Clang for -fsanitize=fuzzer")
    endif()
    # The parsers live in firmware_core: without instrumentation there libFuzzer receives no coverage
    # feedback and AddressSanitizer cannot see out-of-bounds accesses.
    target_compile_options(firmware_core PRIVATE -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer -g)
    add_executable(fuzz_firmware tests/fuzz/fuzz_firmware.cpp)
    target_link_libraries(fuzz_firmware PRIVATE firmware_core)
    target_compile_options(fuzz_firmware PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -g -O1)
    target_link_options(fuzz_firmware PRIVATE -fsanitize=fuzzer,address,undefined)
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tools/WorkloadBenchmark.cpp")
    add_executable(firmware_workload tools/WorkloadBenchmark.cpp)
    target_link_libraries(firmware_workload PRIVATE firmware_core)
    target_compile_options(firmware_workload PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wno-unused-parameter)
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tools/ForensicsWorkload.cpp" AND TARGET firmware_core)
    add_executable(firmware_forensics_workload tools/ForensicsWorkload.cpp)
    target_link_libraries(firmware_forensics_workload PRIVATE firmware_core)
    target_compile_options(firmware_forensics_workload PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wno-unused-parameter)
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tools/EnduranceWorkload.cpp" AND TARGET firmware_core)
    add_executable(firmware_endurance tools/EnduranceWorkload.cpp)
    target_link_libraries(firmware_endurance PRIVATE firmware_core)
    target_compile_options(firmware_endurance PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wno-unused-parameter)
endif()

if(FIRMWARESCOPE_BUILD_TESTS)
    enable_testing()
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/CMakeLists.txt")
        add_subdirectory(tests)
    endif()
endif()

if(UNIX AND NOT APPLE)
    set(CPACK_PACKAGE_NAME "FirmwareScope")
    set(CPACK_PACKAGE_VENDOR "FirmwareScope")
    set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Offline, read-only firmware analysis workstation")
    set(CPACK_PACKAGE_VERSION "${FIRMWARESCOPE_DISPLAY_VERSION}")
    set(CPACK_PACKAGE_FILE_NAME "FirmwareScope-${FIRMWARESCOPE_DISPLAY_VERSION}-Linux-${CMAKE_SYSTEM_PROCESSOR}")
    set(CPACK_GENERATOR "TGZ")
    set(CPACK_PACKAGE_CHECKSUM "SHA256")
    set(CPACK_PACKAGING_INSTALL_PREFIX "/usr")
    include(CPack)
endif()
