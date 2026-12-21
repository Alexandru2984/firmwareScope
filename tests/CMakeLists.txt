find_package(Qt6 6.4 REQUIRED COMPONENTS Test Network)

find_package(Catch2 3 QUIET)
if(NOT Catch2_FOUND)
    include(FetchContent)
    FetchContent_Declare(
        Catch2
        GIT_REPOSITORY https://github.com/catchorg/Catch2.git
        GIT_TAG v3.8.1
        GIT_SHALLOW TRUE
        SYSTEM
    )
    set(CATCH_INSTALL_DOCS OFF CACHE BOOL "" FORCE)
    set(CATCH_INSTALL_EXTRAS OFF CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(Catch2)
    list(APPEND CMAKE_MODULE_PATH "${catch2_SOURCE_DIR}/extras")
endif()

add_executable(benign_ghidra_sample fixtures/benign_ghidra_sample.cpp)
target_compile_options(benign_ghidra_sample PRIVATE -O0 -g -fno-inline -fno-omit-frame-pointer)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE)
    target_link_options(benign_ghidra_sample PRIVATE -no-pie)
endif()
add_executable(benign_ghidra_second fixtures/benign_ghidra_second.cpp)
target_compile_options(benign_ghidra_second PRIVATE -O0 -g -fno-inline -fno-omit-frame-pointer)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE)
    target_link_options(benign_ghidra_second PRIVATE -no-pie)
endif()
find_program(FIRMWARESCOPE_MINGW_GXX x86_64-w64-mingw32-g++)
if(FIRMWARESCOPE_MINGW_GXX)
    set(FIRMWARESCOPE_BENIGN_PE_FIXTURE "${CMAKE_CURRENT_BINARY_DIR}/benign_pe_fixture.exe")
    add_custom_command(
        OUTPUT "${FIRMWARESCOPE_BENIGN_PE_FIXTURE}"
        COMMAND "${FIRMWARESCOPE_MINGW_GXX}" -O0 -g -fno-inline -no-pie
                -o "${FIRMWARESCOPE_BENIGN_PE_FIXTURE}"
                "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/benign_ghidra_sample.cpp"
        DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/benign_ghidra_sample.cpp"
        VERBATIM)
    add_custom_target(benign_pe_fixture ALL DEPENDS "${FIRMWARESCOPE_BENIGN_PE_FIXTURE}")
endif()


add_executable(research_fixture_o0 fixtures/research_source.cpp)
target_compile_options(research_fixture_o0 PRIVATE -O0 -g -fno-inline -fno-omit-frame-pointer)
add_executable(research_fixture_o2 fixtures/research_source.cpp)
target_compile_options(research_fixture_o2 PRIVATE -O2 -g)
add_executable(research_fixture_renamed fixtures/research_source.cpp)
target_compile_options(research_fixture_renamed PRIVATE -O0 -g -fno-inline -fno-omit-frame-pointer)
target_compile_definitions(research_fixture_renamed PRIVATE RESEARCH_RENAME_SYMBOL=1)
add_library(research_fixture_lib SHARED fixtures/research_source.cpp)
target_compile_options(research_fixture_lib PRIVATE -O0 -g -fno-inline -fPIC)
target_compile_definitions(research_fixture_lib PRIVATE RESEARCH_SHARED_LIB=1)
set_target_properties(research_fixture_lib PROPERTIES OUTPUT_NAME research_fixture_lib)
add_executable(research_fixture_app fixtures/research_lib_app.cpp)
target_link_libraries(research_fixture_app PRIVATE research_fixture_lib)
if(UNIX AND NOT APPLE)
    set_target_properties(research_fixture_app PROPERTIES BUILD_RPATH "$ORIGIN")
endif()
add_executable(research_fixture_o0_stripped fixtures/research_source.cpp)
target_compile_options(research_fixture_o0_stripped PRIVATE -O0 -g -fno-inline -fno-omit-frame-pointer)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE)
    target_link_options(research_fixture_o0_stripped PRIVATE -s)
endif()
add_executable(research_fixture_modified fixtures/research_source.cpp)
target_compile_options(research_fixture_modified PRIVATE -O0 -g -fno-inline -fno-omit-frame-pointer)
target_compile_definitions(research_fixture_modified PRIVATE RESEARCH_MODIFY_IMPLEMENTATION=1)
add_executable(research_fixture_added fixtures/research_source.cpp)
target_compile_options(research_fixture_added PRIVATE -O0 -g -fno-inline -fno-omit-frame-pointer)
target_compile_definitions(research_fixture_added PRIVATE RESEARCH_ADD_FUNCTION=1)
add_executable(research_fixture_nobuildid fixtures/research_source.cpp)
target_compile_options(research_fixture_nobuildid PRIVATE -O0 -g -fno-inline -fno-omit-frame-pointer)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE)
    target_link_options(research_fixture_nobuildid PRIVATE -Wl,--build-id=none)
endif()
add_executable(binary_eval_unrelated fixtures/binary_eval_unrelated.cpp)
target_compile_options(binary_eval_unrelated PRIVATE -O0 -g)
add_library(research_fixture_lib_stripped SHARED fixtures/research_source.cpp)
target_compile_options(research_fixture_lib_stripped PRIVATE -O0 -g -fno-inline -fPIC)
target_compile_definitions(research_fixture_lib_stripped PRIVATE RESEARCH_SHARED_LIB=1)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE)
    target_link_options(research_fixture_lib_stripped PRIVATE -s)
endif()
add_library(research_fixture_lib_diffdeps SHARED fixtures/research_source.cpp)
target_compile_options(research_fixture_lib_diffdeps PRIVATE -O0 -g -fno-inline -fPIC)
target_compile_definitions(research_fixture_lib_diffdeps PRIVATE RESEARCH_SHARED_LIB=1)
if(UNIX AND NOT APPLE)
    target_link_options(research_fixture_lib_diffdeps PRIVATE -Wl,--as-needed -Wl,--no-as-needed -lm)
endif()
set(research_fixture_disable_sanitize)
if(FIRMWARESCOPE_ENABLE_SANITIZERS)
    list(APPEND research_fixture_disable_sanitize -fno-sanitize=address,undefined)
endif()
if(CMAKE_CXX_FLAGS MATCHES "-fsanitize=thread")
    list(APPEND research_fixture_disable_sanitize -fno-sanitize=thread)
endif()
if(research_fixture_disable_sanitize)
    # Fixture binaries are parsed as test inputs, never executed by tests. Keep their
    # canonical code/linkage independent of the host sanitizer runtime so metadata,
    # symbol and dependency assertions exercise the same fixture layout in every build.
    foreach(research_fixture_target IN ITEMS research_fixture_o0 research_fixture_o2 research_fixture_renamed
            research_fixture_lib research_fixture_lib_stripped research_fixture_lib_diffdeps
            research_fixture_app research_fixture_o0_stripped research_fixture_modified
            research_fixture_added research_fixture_nobuildid binary_eval_unrelated)
        target_compile_options(${research_fixture_target} PRIVATE ${research_fixture_disable_sanitize})
        target_link_options(${research_fixture_target} PRIVATE ${research_fixture_disable_sanitize})
    endforeach()
endif()

add_executable(firmware_tests
    test_main.cpp
    fixtures/Fixtures.cpp
    unit/test_core.cpp
    unit/test_firmware.cpp
    unit/test_platform.cpp
    unit/test_knowledge.cpp
    unit/test_ai.cpp
    unit/test_comparison_advanced.cpp
    unit/test_properties.cpp
    unit/test_analysis.cpp
    unit/test_graph.cpp
    unit/test_tools.cpp
    unit/test_aml.cpp
    unit/test_security_components.cpp
    unit/test_semantic.cpp
    unit/test_embedded.cpp
    unit/test_embedded_research.cpp
    unit/test_crypto.cpp
    unit/test_forensics.cpp
    unit/test_workspace.cpp
    unit/test_research.cpp
    unit/test_binary_research.cpp
    unit/test_development.cpp
    unit/test_intelligence.cpp
    unit/test_uefi_forensics.cpp
    unit/test_android_boot.cpp
    unit/test_binary_dedupe.cpp
    unit/test_lab.cpp
    integration/test_workflows.cpp
)
target_include_directories(firmware_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}" "${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
target_link_libraries(firmware_tests PRIVATE firmware_core Catch2::Catch2)
target_compile_definitions(firmware_tests PRIVATE FIRMWARESCOPE_TEST_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures"
    FIRMWARESCOPE_RESEARCH_O0="$<TARGET_FILE:research_fixture_o0>"
    FIRMWARESCOPE_RESEARCH_O2="$<TARGET_FILE:research_fixture_o2>"
    FIRMWARESCOPE_RESEARCH_RENAMED="$<TARGET_FILE:research_fixture_renamed>"
    FIRMWARESCOPE_RESEARCH_LIB="$<TARGET_FILE:research_fixture_lib>"
    FIRMWARESCOPE_RESEARCH_LIB_STRIPPED="$<TARGET_FILE:research_fixture_lib_stripped>"
    FIRMWARESCOPE_RESEARCH_LIB_DIFFDEPS="$<TARGET_FILE:research_fixture_lib_diffdeps>"
    FIRMWARESCOPE_RESEARCH_O0_STRIPPED="$<TARGET_FILE:research_fixture_o0_stripped>"
    FIRMWARESCOPE_RESEARCH_MODIFIED="$<TARGET_FILE:research_fixture_modified>"
    FIRMWARESCOPE_RESEARCH_ADDED="$<TARGET_FILE:research_fixture_added>"
    FIRMWARESCOPE_RESEARCH_NOBUILDID="$<TARGET_FILE:research_fixture_nobuildid>"
    FIRMWARESCOPE_RESEARCH_APP="$<TARGET_FILE:research_fixture_app>"
    FIRMWARESCOPE_EVAL_UNRELATED="$<TARGET_FILE:binary_eval_unrelated>"
    FIRMWARESCOPE_EVAL_DATASET="${CMAKE_CURRENT_SOURCE_DIR}/fixtures/eval/binary-evaluation.json"
    FIRMWARESCOPE_SUPPLY_CHAIN_EVAL_DATASET="${CMAKE_CURRENT_SOURCE_DIR}/fixtures/eval/supply-chain-evaluation.json")
add_dependencies(firmware_tests research_fixture_o0 research_fixture_o2 research_fixture_renamed research_fixture_lib research_fixture_lib_stripped research_fixture_lib_diffdeps research_fixture_o0_stripped research_fixture_modified research_fixture_added research_fixture_nobuildid research_fixture_app binary_eval_unrelated)
target_compile_options(firmware_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wno-unused-parameter)

include(Catch)
catch_discover_tests(firmware_tests TEST_PREFIX "unit:" TEST_SPEC "~[real]" PROPERTIES TIMEOUT 120)

if(FIRMWARESCOPE_BUILD_GUI)
    find_package(Qt6 6.4 REQUIRED COMPONENTS Test Quick Qml Concurrent Gui Widgets)
    file(GLOB_RECURSE FIRMWARESCOPE_TEST_QML_FILES CONFIGURE_DEPENDS "${CMAKE_SOURCE_DIR}/qml/*.qml")
    add_executable(tst_gui
        qt/tst_gui.cpp
        fixtures/Fixtures.cpp
        ${CMAKE_SOURCE_DIR}/src/app/AppController.cpp
        ${CMAKE_SOURCE_DIR}/src/app/ResearchController.cpp
        ${CMAKE_SOURCE_DIR}/src/app/LabController.cpp
        ${CMAKE_SOURCE_DIR}/src/app/ForensicsController.cpp
        ${CMAKE_SOURCE_DIR}/src/app/DevelopmentController.cpp
        ${CMAKE_SOURCE_DIR}/src/app/DevelopmentMatrixController.cpp
        ${CMAKE_SOURCE_DIR}/src/app/IntelligenceController.cpp
        ${CMAKE_SOURCE_DIR}/src/app/WorkspaceController.cpp
        ${CMAKE_SOURCE_DIR}/src/app/ImageDocument.cpp
        ${CMAKE_SOURCE_DIR}/src/app/Models.cpp
        ${CMAKE_SOURCE_DIR}/src/app/HexView.cpp
        ${CMAKE_SOURCE_DIR}/src/app/VisualItems.cpp
        ${CMAKE_SOURCE_DIR}/src/app/SourceEditor.cpp
    )
    target_include_directories(tst_gui PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}" "${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
    target_link_libraries(tst_gui PRIVATE firmware_core firmware_cli Qt6::Test Qt6::Quick Qt6::Qml Qt6::Concurrent Qt6::Gui Qt6::Widgets Qt6::Core)
    target_compile_definitions(tst_gui PRIVATE FIRMWARESCOPE_TEST_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures" FIRMWARESCOPE_SOURCE_DIR="${CMAKE_SOURCE_DIR}")
    target_compile_options(tst_gui PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wno-unused-parameter)
    qt_add_resources(tst_gui "tst_gui_qml"
        PREFIX "/"
        BASE "${CMAKE_SOURCE_DIR}"
        FILES ${FIRMWARESCOPE_TEST_QML_FILES})
    if(EXISTS "${CMAKE_SOURCE_DIR}/translations/firmwareScope_ro.qm")
        qt_add_resources(tst_gui "tst_gui_i18n"
            PREFIX "/i18n"
            BASE "${CMAKE_SOURCE_DIR}/translations"
            FILES "${CMAKE_SOURCE_DIR}/translations/firmwareScope_ro.qm")
    endif()
    add_test(NAME gui:tst_gui COMMAND tst_gui)
    set_tests_properties(gui:tst_gui PROPERTIES TIMEOUT 180 ENVIRONMENT "QT_QPA_PLATFORM=offscreen")

    add_executable(firmware_screenshots
        ${CMAKE_SOURCE_DIR}/tools/NativeScreenshotTool.cpp
        fixtures/Fixtures.cpp
        ${CMAKE_SOURCE_DIR}/src/app/AppController.cpp
        ${CMAKE_SOURCE_DIR}/src/app/ResearchController.cpp
        ${CMAKE_SOURCE_DIR}/src/app/LabController.cpp
        ${CMAKE_SOURCE_DIR}/src/app/ForensicsController.cpp
        ${CMAKE_SOURCE_DIR}/src/app/DevelopmentController.cpp
        ${CMAKE_SOURCE_DIR}/src/app/DevelopmentMatrixController.cpp
        ${CMAKE_SOURCE_DIR}/src/app/IntelligenceController.cpp
        ${CMAKE_SOURCE_DIR}/src/app/WorkspaceController.cpp
        ${CMAKE_SOURCE_DIR}/src/app/ImageDocument.cpp
        ${CMAKE_SOURCE_DIR}/src/app/Models.cpp
        ${CMAKE_SOURCE_DIR}/src/app/HexView.cpp
        ${CMAKE_SOURCE_DIR}/src/app/VisualItems.cpp
        ${CMAKE_SOURCE_DIR}/src/app/SourceEditor.cpp
    )
    target_include_directories(firmware_screenshots PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}" "${CMAKE_CURRENT_SOURCE_DIR}/fixtures" "${CMAKE_SOURCE_DIR}/src")
    target_link_libraries(firmware_screenshots PRIVATE firmware_core firmware_cli Qt6::Quick Qt6::Qml Qt6::Concurrent Qt6::Gui Qt6::Widgets Qt6::Core)
    target_compile_definitions(firmware_screenshots PRIVATE FIRMWARESCOPE_TEST_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
    target_compile_options(firmware_screenshots PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wno-unused-parameter)
    qt_add_resources(firmware_screenshots "firmware_screenshots_qml"
        PREFIX "/"
        BASE "${CMAKE_SOURCE_DIR}"
        FILES ${FIRMWARESCOPE_TEST_QML_FILES})
    if(EXISTS "${CMAKE_SOURCE_DIR}/translations/firmwareScope_ro.qm")
        qt_add_resources(firmware_screenshots "firmware_screenshots_i18n"
            PREFIX "/i18n"
            BASE "${CMAKE_SOURCE_DIR}/translations"
            FILES "${CMAKE_SOURCE_DIR}/translations/firmwareScope_ro.qm")
    endif()
endif()

add_executable(tst_ai qt/tst_ai.cpp)
target_include_directories(tst_ai PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(tst_ai PRIVATE firmware_core Qt6::Test Qt6::Network Qt6::Core)
target_compile_options(tst_ai PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wno-unused-parameter)
add_test(NAME integration:tst_ai COMMAND tst_ai)
set_tests_properties(integration:tst_ai PROPERTIES TIMEOUT 120)

find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_Interpreter_FOUND)
    set(EVAL_ARCH_FIXTURE_DIR "${CMAKE_CURRENT_BINARY_DIR}")
    set(EVAL_ARCH_FIXTURES
        "${EVAL_ARCH_FIXTURE_DIR}/eval_arch_aarch64.elf"
        "${EVAL_ARCH_FIXTURE_DIR}/eval_arch_riscv64.elf"
        "${EVAL_ARCH_FIXTURE_DIR}/eval_arch_mips64.elf")
    add_custom_command(
        OUTPUT ${EVAL_ARCH_FIXTURES}
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/eval/generate_arch_fixtures.py"
                --output-dir "${EVAL_ARCH_FIXTURE_DIR}"
        DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/eval/generate_arch_fixtures.py"
        VERBATIM)
    add_custom_target(eval_arch_fixtures ALL DEPENDS ${EVAL_ARCH_FIXTURES})
    if(TARGET firmware_tests)
        add_dependencies(firmware_tests eval_arch_fixtures)
    endif()
    add_test(NAME localization:catalog
             COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tools/check_localization.py"
                     "${CMAKE_SOURCE_DIR}/translations/firmwareScope_ro.ts"
                     "${CMAKE_SOURCE_DIR}/translations/firmwareScope_ro.qm")
    set_tests_properties(localization:catalog PROPERTIES TIMEOUT 30)
    add_test(NAME packaging:metadata
             COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tools/check_packaging.py"
                     "${CMAKE_SOURCE_DIR}")
    set_tests_properties(packaging:metadata PROPERTIES TIMEOUT 30)
    add_test(NAME packaging:appstream-generator
             COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tools/generate_appstream_metainfo.py" --self-test)
    set_tests_properties(packaging:appstream-generator PROPERTIES TIMEOUT 60)
    add_test(NAME packaging:dependency-inventory
             COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tools/generate_dependency_inventory.py" --self-test)
    set_tests_properties(packaging:dependency-inventory PROPERTIES TIMEOUT 30)
    add_test(NAME packaging:ghidra-portable-installer
             COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tools/test_ghidra_portable.py")
    set_tests_properties(packaging:ghidra-portable-installer PROPERTIES TIMEOUT 60)
    add_test(NAME packaging:temp-lifecycle
             COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/unit/test_fs_scratch.py" -v)
    set_tests_properties(packaging:temp-lifecycle PROPERTIES TIMEOUT 60)
    if(TARGET firmwareScope)
        add_test(NAME qualification:fault-injection
                 COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tools/run_fault_injection_qualification.py"
                         --binary "$<TARGET_FILE:firmwareScope>"
                         --output "${CMAKE_BINARY_DIR}/fault-injection-qualification.json")
        set_tests_properties(qualification:fault-injection PROPERTIES TIMEOUT 120)
        add_test(NAME embedded:crosscheck
                 COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tools/crosscheck_embedded_research.py"
                         --firmware-scope "$<TARGET_FILE:firmwareScope>"
                         --fixture-dir "${CMAKE_SOURCE_DIR}/tests/fixtures"
                         --output "${CMAKE_BINARY_DIR}/embedded-crosscheck.json")
        set_tests_properties(embedded:crosscheck PROPERTIES TIMEOUT 120)
        add_test(NAME research:binary-eval
                 COMMAND firmwareScope binary-eval
                         "${CMAKE_SOURCE_DIR}/tests/fixtures/eval/binary-evaluation.json"
                         --fixture-dir "$<TARGET_FILE_DIR:research_fixture_o0>" --json)
        set_tests_properties(research:binary-eval PROPERTIES TIMEOUT 120)
        add_test(NAME research:supply-chain-eval
                 COMMAND firmwareScope supply-chain-eval
                         "${CMAKE_SOURCE_DIR}/tests/fixtures/eval/supply-chain-evaluation.json"
                         --fixture-dir "$<TARGET_FILE_DIR:research_fixture_o0>" --json)
        set_tests_properties(research:supply-chain-eval PROPERTIES TIMEOUT 180)
        add_test(NAME research:binary-similar-cli
                 COMMAND firmwareScope binary-similar "$<TARGET_FILE:research_fixture_o0>" "$<TARGET_FILE:research_fixture_o2>" --json)
        set_tests_properties(research:binary-similar-cli PROPERTIES TIMEOUT 60)
        add_test(NAME research:function-compare-markdown-cli
                 COMMAND firmwareScope function-compare "$<TARGET_FILE:research_fixture_o0>" "$<TARGET_FILE:research_fixture_renamed>" --format markdown)
        set_tests_properties(research:function-compare-markdown-cli PROPERTIES TIMEOUT 60)
        add_test(NAME integration:development_acceptance
                 COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tools/run_development_acceptance.py"
                         "$<TARGET_FILE:firmwareScope>")
        set_tests_properties(integration:development_acceptance PROPERTIES
                             TIMEOUT 300 SKIP_RETURN_CODE 77
                             LABELS "development;qemu")
    endif()
    add_test(NAME integration:intelligence_acceptance
             COMMAND python3 "${CMAKE_SOURCE_DIR}/tools/run_intelligence_acceptance.py"
                     "$<TARGET_FILE:firmwareScope>")
    set_tests_properties(integration:intelligence_acceptance PROPERTIES TIMEOUT 180)
    add_test(NAME integration:real_ghidra_acceptance
             COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tools/run_real_ghidra_acceptance.py"
                     "$<TARGET_FILE:firmware_tests>")
    set_tests_properties(integration:real_ghidra_acceptance PROPERTIES
                         TIMEOUT 300 SKIP_RETURN_CODE 77
                         LABELS "opt-in;ghidra")
    if(FIRMWARESCOPE_BUILD_GUI AND UNIX AND NOT APPLE AND NOT FIRMWARESCOPE_ENABLE_SANITIZERS AND NOT CMAKE_CXX_FLAGS MATCHES "sanitize")
        add_test(NAME integration:real_qemu_acceptance
                 COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tools/run_real_qemu_acceptance.py"
                         "$<TARGET_FILE:firmwareScope>")
        set_tests_properties(integration:real_qemu_acceptance PROPERTIES
                             TIMEOUT 300 SKIP_RETURN_CODE 77
                             LABELS "qemu;laboratory")
    endif()
    if(UNIX AND NOT APPLE AND NOT FIRMWARESCOPE_ENABLE_SANITIZERS AND NOT CMAKE_CXX_FLAGS MATCHES "sanitize")
        add_test(NAME packaging:relocatable
                 COMMAND ${CMAKE_SOURCE_DIR}/tools/check_relocatable_install.sh
                         "${CMAKE_BINARY_DIR}" "${CMAKE_SOURCE_DIR}")
        set_tests_properties(packaging:relocatable PROPERTIES TIMEOUT 60 ENVIRONMENT "FIRMWARESCOPE_EXPECT_GUI=${FIRMWARESCOPE_BUILD_GUI}")
    endif()
endif()
