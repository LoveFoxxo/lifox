if(NOT LIFOX_LIBRARY_FUSION)
    return()
endif()

set(LIFOX_BORINGSSL_SOURCE "${CMAKE_SOURCE_DIR}/lib_security/boringssl")
set(LIFOX_ARMADILLO_SOURCE "${CMAKE_SOURCE_DIR}/lib_math/armadillo-code")
if(NOT EXISTS "${LIFOX_BORINGSSL_SOURCE}/CMakeLists.txt")
    message(FATAL_ERROR "LIFOX_LIBRARY_FUSION requires the pinned lib_security/boringssl source")
endif()
if(NOT EXISTS "${LIFOX_ARMADILLO_SOURCE}/include/armadillo")
    message(FATAL_ERROR "LIFOX_LIBRARY_FUSION requires the pinned lib_math/armadillo-code source")
endif()

# These are host-side test binaries even when Kbuild cross-compiles the kernel.
enable_language(C CXX)

# BoringSSL's own tests need additional toolchains. Lifox builds only its crypto
# target and keeps the top-level BUILD_TESTING choice unchanged afterwards.
set(_lifox_saved_build_testing "${BUILD_TESTING}")
set(BUILD_TESTING OFF)
add_subdirectory("${LIFOX_BORINGSSL_SOURCE}"
                 "${CMAKE_BINARY_DIR}/fusion/boringssl" EXCLUDE_FROM_ALL)
set(BUILD_TESTING "${_lifox_saved_build_testing}")
unset(_lifox_saved_build_testing)

add_executable(lifox-fusion-verify fusion_verify.cpp)
target_compile_features(lifox-fusion-verify PRIVATE cxx_std_17)
target_compile_definitions(lifox-fusion-verify PRIVATE ARMA_DONT_USE_WRAPPER)
target_include_directories(lifox-fusion-verify SYSTEM PRIVATE
    "${LIFOX_ARMADILLO_SOURCE}/include")
target_link_libraries(lifox-fusion-verify PRIVATE crypto)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(lifox-fusion-verify PRIVATE
        -Wall -Wextra -Wpedantic -Werror -fno-strict-aliasing)
endif()
set_target_properties(lifox-fusion-verify PROPERTIES
    CXX_EXTENSIONS OFF
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/fusion/bin")

set(LIFOX_FUSION_MANIFEST "${CMAKE_SOURCE_DIR}/fusion_manifest.json")
set(LIFOX_FUSION_REPORT "${CMAKE_BINARY_DIR}/fusion/fusion-report.json")
set(LIFOX_FUSION_AUDITOR "${CMAKE_SOURCE_DIR}/scripts/lifox/audit_fusion.py")
set(lifox_fusion_audit_args
    --manifest "${LIFOX_FUSION_MANIFEST}"
    --report "${LIFOX_FUSION_REPORT}"
    --source "${CMAKE_SOURCE_DIR}"
    --minimum "${LIFOX_FUSION_MIN_COVERAGE}")

add_custom_target(lifox-fusion
    COMMAND "$<TARGET_FILE:lifox-fusion-verify>" --report "${LIFOX_FUSION_REPORT}"
    COMMAND "${Python3_EXECUTABLE}" "${LIFOX_FUSION_AUDITOR}" ${lifox_fusion_audit_args}
    DEPENDS lifox-fusion-verify
    COMMENT "Running the declared BoringSSL/Armadillo verification surface"
    USES_TERMINAL VERBATIM)

if(BUILD_TESTING)
    add_test(NAME lifox-library-fusion
        COMMAND "$<TARGET_FILE:lifox-fusion-verify>" --report "${LIFOX_FUSION_REPORT}")
    add_test(NAME lifox-fusion-audit
        COMMAND "${Python3_EXECUTABLE}" "${LIFOX_FUSION_AUDITOR}" ${lifox_fusion_audit_args})
    set_tests_properties(lifox-library-fusion PROPERTIES FIXTURES_SETUP lifox_fusion_evidence)
    set_tests_properties(lifox-fusion-audit PROPERTIES FIXTURES_REQUIRED lifox_fusion_evidence)
endif()

message(STATUS "Library fusion: host verification only, minimum declared-surface coverage=${LIFOX_FUSION_MIN_COVERAGE}%")
