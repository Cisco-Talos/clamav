# Copyright (C) 2020-2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.

# Cargo builds the scanner; no legacy C source is compiled or linked here.
add_rust_executable(TARGET clamonacc_cargo BIN clamonacc
    SOURCE_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    BINARY_DIRECTORY "${CMAKE_BINARY_DIR}"
    ENVIRONMENT "CLAMAV_BUILD_VERSION=${PACKAGE_VERSION}${VERSION_SUFFIX}"
                "CLAMAV_CONFDIR=${CONFDIR}"
    DEPENDS "${CMAKE_SOURCE_DIR}/common/optparser.c")

# An imported target alone has no `cmake --build --target clamonacc` rule.
# Use a real executable target with a directory-local copy link rule. This
# preserves TARGET_FILE, install(TARGETS), and the existing build target name.
# The Rust source is IDE metadata only; CMake never compiles it as C.
add_executable(clamonacc src/main.rs)
set_source_files_properties(src/main.rs PROPERTIES HEADER_FILE_ONLY TRUE)
set_target_properties(clamonacc PROPERTIES LINKER_LANGUAGE C
    # Cargo owns linkage; CMake must not edit its ELF RPATH during install.
    SKIP_BUILD_RPATH TRUE BUILD_WITH_INSTALL_RPATH TRUE INSTALL_RPATH ""
    LINK_DEPENDS "$<TARGET_FILE:clamonacc_cargo>")
add_dependencies(clamonacc clamonacc_cargo_target)
get_target_property(CLAMONACC_CARGO_FILE clamonacc_cargo IMPORTED_LOCATION)
set(CMAKE_C_LINK_EXECUTABLE
    "\"${CMAKE_COMMAND}\" -E copy_if_different \"${CLAMONACC_CARGO_FILE}\" <TARGET>")
install(TARGETS clamonacc DESTINATION ${CMAKE_INSTALL_SBINDIR} COMPONENT programs)

if(SYSTEMD_FOUND)
    configure_file(
        ${CMAKE_CURRENT_SOURCE_DIR}/clamav-clamonacc.service.in
        ${CMAKE_CURRENT_BINARY_DIR}/clamav-clamonacc.service @ONLY)
    install(
        FILES ${CMAKE_CURRENT_BINARY_DIR}/clamav-clamonacc.service
        DESTINATION ${SYSTEMD_UNIT_DIR} COMPONENT programs)
endif()
