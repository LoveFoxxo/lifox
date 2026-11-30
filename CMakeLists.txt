cmake_minimum_required(VERSION 3.20)

project(Lifox VERSION 0.2.0 LANGUAGES NONE)
include(CTest)
include(ProcessorCount)

set(LIFOX_ARCH "x86_64" CACHE STRING
    "Target kernel architecture. x86_64 is the currently validated architecture; other values are experimental.")
set_property(CACHE LIFOX_ARCH PROPERTY STRINGS x86_64 arm64 riscv)
set(LIFOX_CROSS_COMPILE "" CACHE STRING
    "Optional cross-compiler prefix, for example aarch64-linux-gnu-. Leave empty for native builds.")
set(LIFOX_BASE_CONFIG "${CMAKE_CURRENT_SOURCE_DIR}/linux-native-ai.config" CACHE FILEPATH
    "Baseline Kconfig used for a new build directory. Managed security policy is applied afterwards.")
set(LIFOX_JOBS "0" CACHE STRING
    "Parallel Kbuild jobs. 0 selects the host processor count; use 1 for deterministic diagnostics.")
set(LIFOX_KERNEL_COMPRESSION "XZ" CACHE STRING
    "Bootable kernel compression. Only upstream XZ/LZMA2 is accepted; a 7z archive is not a bootable kernel image.")
set_property(CACHE LIFOX_KERNEL_COMPRESSION PROPERTY STRINGS XZ)
set(LIFOX_INITRAMFS_SOURCE "" CACHE FILEPATH
    "Optional newc archive embedded into bzImage. Use only a reviewed init; a test init that powers off is not a production boot path.")
option(LIFOX_QEMU_COMPONENTS
    "Make the QEMU test execute bundled xz, mkcert and nginx binaries from the guest image." OFF)
option(LIFOX_RESET_CONFIG
    "Recreate .config from LIFOX_BASE_CONFIG on the next CMake configure. Manual menuconfig edits are otherwise preserved." OFF)
option(LIFOX_MODULE_SIG_FORCE
    "Reject every unsigned kernel module. Keep enabled for production-oriented builds." ON)
option(LIFOX_WERROR
    "Treat kernel compiler warnings as errors. Disable only while diagnosing toolchain incompatibilities." ON)
option(LIFOX_ENABLE_DEBUG_FS
    "Expose debugfs. This enlarges the kernel attack/information-disclosure surface and is not audited as hardened." OFF)
option(LIFOX_ENABLE_PROC_KCORE
    "Expose /proc/kcore. Keep disabled because it exposes kernel memory to privileged userspace." OFF)
option(LIFOX_LIBRARY_FUSION
    "Build the host-side BoringSSL and Armadillo verification surface. This does not link userspace libraries into ring0." ON)
set(LIFOX_FUSION_MIN_COVERAGE "30" CACHE STRING
    "Minimum passing percentage of fusion_manifest.json's declared verification interfaces; never a whole-library metric.")
set_property(CACHE LIFOX_FUSION_MIN_COVERAGE PROPERTY STRINGS 30 50 75 100)

find_program(LIFOX_MAKE_EXECUTABLE NAMES gmake make REQUIRED)
find_package(Python3 REQUIRED COMPONENTS Interpreter)
option(LIFOX_DEEP_KCONFIG_GUI
    "Expose every currently visible, prompted Kconfig symbol in cmake-gui with type, dependencies and original help." ON)
execute_process(COMMAND "${Python3_EXECUTABLE}" -c "import kconfiglib; print(kconfiglib.__file__)"
    OUTPUT_VARIABLE _lifox_kconfiglib_detected OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_QUIET)
set(LIFOX_KCONFIGLIB "${_lifox_kconfiglib_detected}" CACHE FILEPATH
    "Path to kconfiglib.py used for GUI metadata. The kernel's own Kconfig tools always decide the final configuration.")
if(LIFOX_DEEP_KCONFIG_GUI AND NOT EXISTS "${LIFOX_KCONFIGLIB}")
    message(FATAL_ERROR "Deep Kconfig GUI requires kconfiglib.py. Install kconfiglib or set LIFOX_KCONFIGLIB; use -DLIFOX_DEEP_KCONFIG_GUI=OFF only for the minimal interface.")
endif()

if(CMAKE_INSTALL_PREFIX_INITIALIZED_TO_DEFAULT)
    set(CMAKE_INSTALL_PREFIX "${CMAKE_BINARY_DIR}/stage" CACHE PATH
        "Staging root for the Lifox kernel, modules and configuration; never the running system by default." FORCE)
endif()
if(NOT EXISTS "${LIFOX_BASE_CONFIG}")
    message(FATAL_ERROR "LIFOX_BASE_CONFIG does not exist: ${LIFOX_BASE_CONFIG}")
endif()
if(NOT LIFOX_KERNEL_COMPRESSION STREQUAL "XZ")
    message(FATAL_ERROR "Only XZ is a supported boot image format here; 7z belongs in userspace archive tooling.")
endif()
if(NOT LIFOX_JOBS MATCHES "^[0-9]+$")
    message(FATAL_ERROR "LIFOX_JOBS must be a non-negative integer")
endif()
if(LIFOX_JOBS EQUAL 0)
    ProcessorCount(LIFOX_JOBS)
    if(NOT LIFOX_JOBS OR LIFOX_JOBS LESS 1)
        set(LIFOX_JOBS 1)
    endif()
endif()

set(LIFOX_KBUILD_DIR "${CMAKE_BINARY_DIR}/kbuild")
set(LIFOX_KCONFIG "${LIFOX_KBUILD_DIR}/.config")
set(LIFOX_SCRIPTS_CONFIG "${CMAKE_CURRENT_SOURCE_DIR}/scripts/config")
file(MAKE_DIRECTORY "${LIFOX_KBUILD_DIR}")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${LIFOX_BASE_CONFIG}")

if(LIFOX_RESET_CONFIG OR NOT EXISTS "${LIFOX_KCONFIG}")
    configure_file("${LIFOX_BASE_CONFIG}" "${LIFOX_KCONFIG}" COPYONLY)
endif()

function(lifox_kconfig state symbol)
    execute_process(
        COMMAND "${LIFOX_SCRIPTS_CONFIG}" --file "${LIFOX_KCONFIG}" "${state}" "${symbol}" ${ARGN}
        WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
        RESULT_VARIABLE result ERROR_VARIABLE error OUTPUT_VARIABLE output)
    if(NOT result EQUAL 0)
        message(FATAL_ERROR "scripts/config ${state} ${symbol} failed: ${error}${output}")
    endif()
endfunction()
function(lifox_policy_bool option symbol)
    if(${option})
        lifox_kconfig(-e "${symbol}")
    else()
        lifox_kconfig(-d "${symbol}")
    endif()
endfunction()

# Removed subsystems stay absent even when an old baseline config enables them.
foreach(symbol IN ITEMS EXT2_FS EXT3_FS IPV6 X25 DECNET IPX ATALK DCCP RDS TIPC)
    lifox_kconfig(-d "${symbol}")
endforeach()
# Reference-guide hardening: these mechanisms are not needed by Lifox workloads.
foreach(symbol IN ITEMS KEXEC KEXEC_FILE USERFAULTFD)
    lifox_kconfig(-d "${symbol}")
endforeach()
# Browser-controlled memory and LSM facilities; policy application remains allowlisted.
foreach(symbol IN ITEMS HUGETLBFS HUGETLB_PAGE TRANSPARENT_HUGEPAGE
        SECURITY_APPARMOR SECURITY_APPARMOR_INTROSPECT_POLICY
        SECURITY_APPARMOR_HASH SECURITY_APPARMOR_PARANOID_LOAD)
    lifox_kconfig(-e "${symbol}")
endforeach()
lifox_kconfig(-e TRANSPARENT_HUGEPAGE_MADVISE)
lifox_kconfig(-d TRANSPARENT_HUGEPAGE_ALWAYS)
# The control plane can manage USB authorization without preloading out-of-tree modules.
foreach(symbol IN ITEMS USB USB_COMMON USB_XHCI_HCD USB_XHCI_PCI)
    lifox_kconfig(-e "${symbol}")
endforeach()
lifox_kconfig(-d SECURITY_SELINUX)
lifox_kconfig(-d DEFAULT_SECURITY_SELINUX)
lifox_kconfig(-e DEFAULT_SECURITY_APPARMOR)
# CONFIG_LSM overrides the legacy default choice once set; keep SELinux out of that list too.
lifox_kconfig(--set-str LSM "landlock,lockdown,yama,loadpin,safesetid,apparmor,ipe,bpf")
foreach(symbol IN ITEMS KERNEL_GZIP KERNEL_BZIP2 KERNEL_LZMA KERNEL_LZO KERNEL_LZ4 KERNEL_ZSTD)
    lifox_kconfig(-d "${symbol}")
endforeach()
if(LIFOX_INITRAMFS_SOURCE)
    if(NOT EXISTS "${LIFOX_INITRAMFS_SOURCE}")
        message(FATAL_ERROR "LIFOX_INITRAMFS_SOURCE does not exist: ${LIFOX_INITRAMFS_SOURCE}")
    endif()
    foreach(symbol IN ITEMS INITRAMFS_COMPRESSION_GZIP INITRAMFS_COMPRESSION_BZIP2
            INITRAMFS_COMPRESSION_LZMA INITRAMFS_COMPRESSION_LZO
            INITRAMFS_COMPRESSION_LZ4 INITRAMFS_COMPRESSION_ZSTD
            INITRAMFS_COMPRESSION_NONE)
        lifox_kconfig(-d "${symbol}")
    endforeach()
    lifox_kconfig(-e INITRAMFS_COMPRESSION_XZ)
    lifox_kconfig(--set-str INITRAMFS_SOURCE "${LIFOX_INITRAMFS_SOURCE}")
else()
    lifox_kconfig(--set-val INITRAMFS_SOURCE "\"\"")
endif()
lifox_kconfig(-e KERNEL_XZ)
lifox_kconfig(-e MODULE_SIG)
lifox_kconfig(-e MODULE_SIG_ALL)
lifox_kconfig(-e MODULE_SIG_SHA512)
lifox_policy_bool(LIFOX_MODULE_SIG_FORCE MODULE_SIG_FORCE)
lifox_policy_bool(LIFOX_WERROR WERROR)
lifox_policy_bool(LIFOX_ENABLE_DEBUG_FS DEBUG_FS)
lifox_policy_bool(LIFOX_ENABLE_PROC_KCORE PROC_KCORE)

set(LIFOX_KBUILD_ARGS "O=${LIFOX_KBUILD_DIR}" "ARCH=${LIFOX_ARCH}")
if(LIFOX_CROSS_COMPILE)
    list(APPEND LIFOX_KBUILD_ARGS "CROSS_COMPILE=${LIFOX_CROSS_COMPILE}")
endif()
execute_process(
    COMMAND "${LIFOX_MAKE_EXECUTABLE}" ${LIFOX_KBUILD_ARGS} olddefconfig
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
if(NOT result EQUAL 0)
    message(FATAL_ERROR "Kconfig olddefconfig failed:\n${output}${error}")
endif()

if(LIFOX_DEEP_KCONFIG_GUI)
    set(LIFOX_KCONFIG_GUI_DIR "${CMAKE_BINARY_DIR}/kconfig-gui")
    set(LIFOX_KCONFIG_GUI_SNAPSHOT "${LIFOX_KCONFIG_GUI_DIR}/snapshot.json")
    set(LIFOX_KCONFIG_GUI_CACHE "${LIFOX_KCONFIG_GUI_DIR}/LifoxKconfigCache.cmake")
    file(MAKE_DIRECTORY "${LIFOX_KCONFIG_GUI_DIR}")
    set(LIFOX_KCONFIG_GUI_SYMBOLS "${LIFOX_KCONFIG_GUI_DIR}/symbols.list")
    set(LIFOX_KCONFIG_GUI_INPUT "${LIFOX_KCONFIG_GUI_DIR}/current-cache.input")
    file(MAKE_DIRECTORY "${LIFOX_KCONFIG_GUI_DIR}")
    file(WRITE "${LIFOX_KCONFIG_GUI_INPUT}" "")
    if(EXISTS "${LIFOX_KCONFIG_GUI_SYMBOLS}")
        file(STRINGS "${LIFOX_KCONFIG_GUI_SYMBOLS}" _lifox_gui_symbols)
        foreach(symbol IN LISTS _lifox_gui_symbols)
            set(variable "LIFOX_KCONFIG_${symbol}")
            if(DEFINED ${variable})
                get_property(type CACHE "${variable}" PROPERTY TYPE)
                file(APPEND "${LIFOX_KCONFIG_GUI_INPUT}" "${symbol}:${type}=${${variable}}\n")
            endif()
        endforeach()
    endif()
    execute_process(COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/scripts/lifox/kconfig_gui.py" apply
        --source "${CMAKE_CURRENT_SOURCE_DIR}" --arch "${LIFOX_ARCH}" --config "${LIFOX_KCONFIG}"
        --cmake-cache "${LIFOX_KCONFIG_GUI_INPUT}" --snapshot "${LIFOX_KCONFIG_GUI_SNAPSHOT}"
        RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
    if(NOT result EQUAL 0)
        message(FATAL_ERROR "Applying cmake-gui Kconfig edits failed:\n${output}${error}")
    endif()
    message(STATUS "${output}")
    execute_process(COMMAND "${LIFOX_MAKE_EXECUTABLE}" ${LIFOX_KBUILD_ARGS} olddefconfig
        WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
        RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
    if(NOT result EQUAL 0)
        message(FATAL_ERROR "Kconfig dependency resolution failed:\n${output}${error}")
    endif()
    execute_process(COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/scripts/lifox/kconfig_gui.py" export
        --source "${CMAKE_CURRENT_SOURCE_DIR}" --arch "${LIFOX_ARCH}" --config "${LIFOX_KCONFIG}"
        --kconfiglib "${LIFOX_KCONFIGLIB}" --snapshot "${LIFOX_KCONFIG_GUI_SNAPSHOT}"
        --output "${LIFOX_KCONFIG_GUI_CACHE}" --symbols "${LIFOX_KCONFIG_GUI_SYMBOLS}"
        RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
    if(NOT result EQUAL 0)
        message(FATAL_ERROR "Exporting Kconfig GUI metadata failed:\n${output}${error}")
    endif()
    include("${LIFOX_KCONFIG_GUI_CACHE}")
    message(STATUS "${output}")
endif()

if(LIFOX_ARCH MATCHES "^(x86_64|i386)$")
    set(LIFOX_KERNEL_IMAGE "${LIFOX_KBUILD_DIR}/arch/x86/boot/bzImage")
elseif(LIFOX_ARCH STREQUAL "arm64")
    set(LIFOX_KERNEL_IMAGE "${LIFOX_KBUILD_DIR}/arch/arm64/boot/Image")
elseif(LIFOX_ARCH STREQUAL "riscv")
    set(LIFOX_KERNEL_IMAGE "${LIFOX_KBUILD_DIR}/arch/riscv/boot/Image")
else()
    message(FATAL_ERROR "No install image mapping for LIFOX_ARCH=${LIFOX_ARCH}; add and validate it explicitly")
endif()

add_custom_target(kernel ALL
    COMMAND "${LIFOX_MAKE_EXECUTABLE}" ${LIFOX_KBUILD_ARGS} "-j${LIFOX_JOBS}"
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    COMMENT "Building Lifox through Kbuild (${LIFOX_ARCH}, ${LIFOX_JOBS} jobs)"
    USES_TERMINAL VERBATIM)
add_subdirectory(fusion)

add_custom_target(lifox-menuconfig
    COMMAND "${LIFOX_MAKE_EXECUTABLE}" ${LIFOX_KBUILD_ARGS} menuconfig
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    COMMENT "Editing unmanaged Kconfig options; CMake-managed policy is reapplied at configure"
    USES_TERMINAL VERBATIM)
add_custom_target(lifox-clean
    COMMAND "${LIFOX_MAKE_EXECUTABLE}" ${LIFOX_KBUILD_ARGS} clean
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}" VERBATIM)

set(audit_args --config "${LIFOX_KCONFIG}" --source "${CMAKE_CURRENT_SOURCE_DIR}")
if(NOT LIFOX_MODULE_SIG_FORCE)
    list(APPEND audit_args --allow-unsigned)
endif()
if(LIFOX_ENABLE_DEBUG_FS)
    list(APPEND audit_args --allow-debug-fs)
endif()
if(LIFOX_ENABLE_PROC_KCORE)
    list(APPEND audit_args --allow-proc-kcore)
endif()
add_custom_target(lifox-config-audit
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/scripts/lifox/audit_config.py" ${audit_args}
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}" VERBATIM)
if(BUILD_TESTING)
    add_test(NAME lifox-config-audit
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/scripts/lifox/audit_config.py" ${audit_args})
    add_test(NAME lifox-baseline-audit-unit
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/scripts/lifox/test_linux_baseline_audit.py")
endif()

find_program(LIFOX_QEMU_EXECUTABLE NAMES qemu-system-x86_64
    DOC "QEMU used only for an isolated, networkless x86_64 smoke test; never the running host kernel.")
find_program(LIFOX_HOST_CC NAMES cc gcc
    DOC "Host C compiler used to build the tiny static QEMU test init, not the target kernel.")
if(LIFOX_ARCH STREQUAL "x86_64" AND LIFOX_QEMU_EXECUTABLE AND LIFOX_HOST_CC)
    set(qemu_args --kernel "${LIFOX_KERNEL_IMAGE}" --work-dir "${CMAKE_BINARY_DIR}/qemu-smoke"
        --qemu "${LIFOX_QEMU_EXECUTABLE}" --cc "${LIFOX_HOST_CC}")
    if(LIFOX_QEMU_COMPONENTS)
        list(APPEND qemu_args --components)
    endif()
    if(LIFOX_INITRAMFS_SOURCE)
        list(APPEND qemu_args --builtin-initramfs)
    endif()
    add_custom_target(lifox-qemu-smoke
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/scripts/lifox/qemu_smoke.py" ${qemu_args}
        DEPENDS kernel
        COMMENT "Booting an isolated QEMU guest with no network or host drives"
        USES_TERMINAL VERBATIM)
else()
    message(STATUS "QEMU smoke target unavailable: requires x86_64, qemu-system-x86_64 and a host C compiler")
endif()

configure_file(cmake/LifoxInstall.cmake.in "${CMAKE_BINARY_DIR}/LifoxInstall.cmake" @ONLY)
install(SCRIPT "${CMAKE_BINARY_DIR}/LifoxInstall.cmake")
add_custom_target(stage
    COMMAND "${CMAKE_COMMAND}" --install "${CMAKE_BINARY_DIR}"
    DEPENDS kernel
    COMMENT "Installing into ${CMAKE_INSTALL_PREFIX}; the running system is not modified"
    USES_TERMINAL VERBATIM)

message(STATUS "Lifox ${PROJECT_VERSION}: ARCH=${LIFOX_ARCH}, jobs=${LIFOX_JOBS}")
message(STATUS "Kbuild directory: ${LIFOX_KBUILD_DIR}")
message(STATUS "Safe staging prefix: ${CMAKE_INSTALL_PREFIX}")
