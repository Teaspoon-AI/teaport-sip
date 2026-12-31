# SPDX-License-Identifier: GPL-2.0-or-later
cmake_minimum_required(VERSION 3.16)
# The version is a fallback: a build from a git checkout is stamped by git describe.
project(teaport-sip VERSION 0.7.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

find_package(Threads REQUIRED)

# --- PJSIP/PJSUA2 via pkg-config (STATIC link) ---------------------------
# Point PKG_CONFIG_PATH at ~/opt/pjproject-2.18/lib/pkgconfig when invoking
# cmake. We link the STATIC variant so the gateway is a self-contained binary
# (no rpath / LD_LIBRARY_PATH juggling).
find_package(PkgConfig REQUIRED)
pkg_check_modules(PJPROJECT REQUIRED libpjproject)

# A binary linked with any of these cannot be shipped under the gateway's licence as it is:
# THIRD_PARTY_NOTICES.md.
foreach(lib ${PJPROJECT_STATIC_LIBRARIES})
  if(lib MATCHES "^(ssl|crypto|gnutls|g7221codec.*|ilbccodec.*)$")
    message(FATAL_ERROR
      "this pjproject links ${lib}, which the gateway leaves out (THIRD_PARTY_NOTICES.md). "
      "Rebuild it with scripts/build-pjproject.sh.")
  endif()
endforeach()

add_executable(teaport-sip
  src/main.cpp
  src/transfer_refusal.cpp
  src/rtp_source.cpp
  src/gateway.cpp
  src/call.cpp
  src/registrar_failover.cpp
  src/invite_screen.cpp
  src/source_allowlist.cpp
  src/trunk_auth.cpp
  src/ipc/uds_server.cpp
)

target_include_directories(teaport-sip PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_include_directories(teaport-sip SYSTEM PRIVATE ${PJPROJECT_STATIC_INCLUDE_DIRS})

target_compile_options(teaport-sip PRIVATE
  -Wall -Wextra -Wshadow -fstack-protector-strong)
# No build paths in the binary (__FILE__, asserts in PJSIP's headers): they name whoever built it.
target_compile_options(teaport-sip PRIVATE
  -ffile-prefix-map=${CMAKE_CURRENT_SOURCE_DIR}/=
  -ffile-prefix-map=${PJPROJECT_PREFIX}/=pjproject/)
target_link_options(teaport-sip PRIVATE -pie -Wl,-z,relro,-z,now)

# -DPJ_AUTOCONF=1 -DPJ_IS_LITTLE_ENDIAN=1 ... come through as CFLAGS_OTHER.
target_compile_options(teaport-sip PRIVATE ${PJPROJECT_STATIC_CFLAGS_OTHER})

# The STATIC ldflags already carry the full, correctly-ordered link line
# (-L, all -lpj*, -lopus -luuid -lm -lrt -lpthread, ...).
target_link_libraries(teaport-sip PRIVATE
  ${PJPROJECT_STATIC_LDFLAGS}
  Threads::Threads
)

# The static pjproject libraries come as -l flags: without this a rebuilt pjproject would not
# relink the gateway.
file(GLOB pj_archives ${PJPROJECT_PREFIX}/lib/lib*.a)
set_target_properties(teaport-sip PROPERTIES LINK_DEPENDS "${pj_archives}")

# --- Build stamp -------------------------------------------------------------
# The commit this binary was built from, printed at startup ("[main] teaport-sip
# <version>") and by `teaport-sip --version`, so a running gateway can say which
# code it is: `git describe --always --dirty --tags` -- a tag if HEAD has one, else
# the short sha, "-dirty" for uncommitted edits to tracked files, "unknown" outside
# a git checkout. Computed on EVERY build by cmake/version.cmake (this target has
# no outputs, so it is always out of date), which rewrites the header only when
# the stamp changes: an edit after configure reads "-dirty" on the next build, and
# a build with nothing new recompiles nothing.
find_package(Git QUIET)
set(TEAPORT_SIP_VERSION_H ${CMAKE_CURRENT_BINARY_DIR}/generated/teaport_sip_version.h)
add_custom_target(teaport-sip-version
  COMMAND ${CMAKE_COMMAND}
          -DSRC=${CMAKE_CURRENT_SOURCE_DIR}
          -DOUT=${TEAPORT_SIP_VERSION_H}
          -DGIT=${GIT_EXECUTABLE}
          -DFALLBACK=v${PROJECT_VERSION}
          -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/version.cmake
  BYPRODUCTS ${TEAPORT_SIP_VERSION_H}
  VERBATIM)
add_dependencies(teaport-sip teaport-sip-version)
target_include_directories(teaport-sip PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/generated)

install(TARGETS teaport-sip RUNTIME DESTINATION bin)

# --- Tests -------------------------------------------------------------------
# `ctest --test-dir build` runs the quick ones; .github/workflows/ci.yml runs all of
# test/, the minutes-long stress and failover suites included.
include(CTest)
if(BUILD_TESTING)
  add_executable(unit-json test/unit_json.cpp)
  target_include_directories(unit-json PRIVATE src)
  target_compile_options(unit-json PRIVATE -Wall -Wextra -Wshadow)
  add_test(NAME json COMMAND unit-json)

  add_executable(unit-playout test/unit_playout.cpp)
  target_include_directories(unit-playout PRIVATE src)
  target_compile_options(unit-playout PRIVATE -Wall -Wextra -Wshadow)
  add_test(NAME playout COMMAND unit-playout)

  add_executable(unit-digest test/unit_digest.cpp)
  target_include_directories(unit-digest SYSTEM PRIVATE ${PJPROJECT_STATIC_INCLUDE_DIRS})
  target_compile_options(unit-digest PRIVATE -Wall -Wextra -Wshadow ${PJPROJECT_STATIC_CFLAGS_OTHER})
  target_link_libraries(unit-digest PRIVATE ${PJPROJECT_STATIC_LDFLAGS} Threads::Threads)
  add_test(NAME digest COMMAND unit-digest)

  find_package(Python3 COMPONENTS Interpreter)
  add_test(NAME command-line-and-config
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/test/run_cli_args.sh -b $<TARGET_FILE:teaport-sip>)
  if(Python3_FOUND)
    foreach(t ring_before_answer transfer_refused slot_reuse)
      add_test(NAME ${t}
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test/${t}.py -b $<TARGET_FILE:teaport-sip>)
    endforeach()
  endif()
endif()
