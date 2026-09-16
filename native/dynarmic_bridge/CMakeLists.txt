cmake_minimum_required(VERSION 3.20)
project(armport_dynarmic_bridge LANGUAGES CXX)

# This is an out-of-tree build boundary, not a vendored Dynarmic build.  The
# source checkout is explicit and can be overridden for a separately approved
# revision; no fetch or submodule initialization is performed here.
set(DYNARMIC_SOURCE_DIR
    "${CMAKE_CURRENT_LIST_DIR}/../../samples/repos/dynarmic"
    CACHE PATH "Approved existing Dynarmic checkout")
set(DYNARMIC_APPROVED_REVISION
    "user-provided-snapshot-2026-09-16"
    CACHE STRING "Lead-approved Dynarmic revision")
set(DYNARMIC_SOURCE_REVISION_FILE "DYNARMIC_SOURCE_REVISION"
    CACHE STRING "Revision stamp used when the source archive has no .git")
set(DYNARMIC_PROTOCOL_SCHEMA_VERSION 1 CACHE STRING "Bridge protocol schema")
option(ARMPORT_DYNARMIC_SOURCE_APPROVED
       "Enable the user-approved supplied snapshot" ON)
option(ARMPORT_DYNARMIC_SETUP_ONLY
       "Validate the checkout without compiling Dynarmic" ON)

if(NOT DYNARMIC_PROTOCOL_SCHEMA_VERSION EQUAL 1)
  message(FATAL_ERROR "DYNARMIC_PROTOCOL_MISMATCH: bridge schema must be 1")
endif()
if(NOT ARMPORT_DYNARMIC_SOURCE_APPROVED)
  message(FATAL_ERROR "DYNARMIC_SOURCE_UNAPPROVED: source and revision approval are required")
endif()
if(NOT EXISTS "${DYNARMIC_SOURCE_DIR}/CMakeLists.txt")
  message(FATAL_ERROR "DYNARMIC_SOURCE_MISSING: checkout has no CMakeLists.txt")
endif()

# The user explicitly approves this supplied, data-limited snapshot as-is. Its
# internal origin and submodule history are outside the repository review
# boundary; the label below identifies the one native artifact boundary.

if(ARMPORT_DYNARMIC_SETUP_ONLY)
  message(STATUS "Dynarmic checkout validated; setup-only mode does not build a helper")
  return()
endif()

# Build only the A32 frontend and the current host backend.  Tests, LLVM
# disassembly, and unused frontends remain disabled.  Bundled externals are
# used only when their submodule revisions have been approved and initialized.
set(DYNARMIC_FRONTENDS "A32" CACHE STRING "Dynarmic frontends" FORCE)
set(DYNARMIC_TESTS OFF CACHE BOOL "Dynarmic tests" FORCE)
set(DYNARMIC_TESTS_USE_UNICORN OFF CACHE BOOL "Dynarmic Unicorn tests" FORCE)
set(DYNARMIC_USE_LLVM OFF CACHE BOOL "Dynarmic LLVM disassembly" FORCE)
set(DYNARMIC_USE_BUNDLED_EXTERNALS ON CACHE BOOL "Dynarmic bundled dependencies" FORCE)
set(DYNARMIC_WARNINGS_AS_ERRORS OFF CACHE BOOL "Dynarmic warnings as errors" FORCE)

# The cloud artifact carries a header-only Boost tree rather than a system
# package. Let Dynarmic's FindBoost locate it without requiring a global
# installation; callers may still override these cache entries explicitly.
if(EXISTS "${DYNARMIC_SOURCE_DIR}/externals/boost/include/boost/version.hpp")
  set(BOOST_ROOT "${DYNARMIC_SOURCE_DIR}/externals/boost" CACHE PATH
      "Boost root used by the isolated Dynarmic build")
  set(Boost_INCLUDE_DIR "${DYNARMIC_SOURCE_DIR}/externals/boost/include" CACHE PATH
      "Boost headers used by the isolated Dynarmic build")
  set(Boost_NO_SYSTEM_PATHS ON CACHE BOOL
      "Keep the isolated Dynarmic build on its supplied Boost headers")
endif()

# This source snapshot expects its embedding application to provide a target
# named ``common`` for logging/container glue. The bridge supplies the only
# required header privately, so keep the application target empty and local.
add_library(common INTERFACE)

add_subdirectory("${DYNARMIC_SOURCE_DIR}" dynarmic-build EXCLUDE_FROM_ALL)

# The cloud-supplied source archive references a host logging macro from its
# POSIX fault handler but does not redistribute that application header. Keep
# the narrow adapter private to this isolated bridge target.
target_include_directories(dynarmic PRIVATE
    "${DYNARMIC_SOURCE_DIR}/src/dynarmic"
    "${CMAKE_CURRENT_LIST_DIR}/include"
)

add_executable(dynarmic_bridge_smoke smoke.cpp)
target_compile_features(dynarmic_bridge_smoke PRIVATE cxx_std_20)
target_link_libraries(dynarmic_bridge_smoke PRIVATE dynarmic)

add_executable(dynarmic_bridge main.cpp)
set_target_properties(dynarmic_bridge PROPERTIES OUTPUT_NAME "dynarmic-bridge")
target_compile_features(dynarmic_bridge PRIVATE cxx_std_20)
target_include_directories(dynarmic_bridge PRIVATE
    "${DYNARMIC_SOURCE_DIR}/externals/boost/include"
)
target_compile_definitions(dynarmic_bridge PRIVATE
    ARMPORT_DYNARMIC_HELPER_BUILD="dynarmic-bridge-v1"
    ARMPORT_DYNARMIC_UPSTREAM_REVISION="${DYNARMIC_APPROVED_REVISION}"
)
target_link_libraries(dynarmic_bridge PRIVATE dynarmic)
