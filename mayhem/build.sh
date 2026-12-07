#!/usr/bin/env bash
# mayhem/build.sh — build GLFW's fuzz harnesses and the functional self-test.
# Runs inside the commit image as `mayhem` in /mayhem. Uses the base image's build contract
# (CC, CXX, SANITIZER_FLAGS, LIB_FUZZING_ENGINE, DEBUG_FLAGS, STANDALONE_FUZZ_MAIN, SRC).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS
cd "$SRC"

common=(-DGLFW_BUILD_EXAMPLES=OFF -DGLFW_BUILD_TESTS=OFF -DGLFW_BUILD_DOCS=OFF
        -DGLFW_INSTALL=OFF -DGLFW_BUILD_WAYLAND=OFF -DGLFW_BUILD_X11=ON -DBUILD_SHARED_LIBS=OFF)

# 1) The library, twice (Null + X11 backends; X11 libs are dlopen'ed at run time), both with
#    $SANITIZER_FLAGS: build-fuzz adds libFuzzer coverage instrumentation for the fuzz binaries;
#    build-standalone has none, so the run-once reproducers link without the libFuzzer runtime
#    (also with an empty SANITIZER_FLAGS). Build dirs are build-* (gitignored upstream).
FUZZ_COV="-fsanitize=fuzzer-no-link"
cmake -S . -B build-fuzz "${common[@]}" -DCMAKE_BUILD_TYPE=Debug \
      -DCMAKE_C_FLAGS="$SANITIZER_FLAGS $FUZZ_COV $DEBUG_FLAGS"
cmake --build build-fuzz -j"$MAYHEM_JOBS"
cmake -S . -B build-standalone "${common[@]}" -DCMAKE_BUILD_TYPE=Debug \
      -DCMAKE_C_FLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS"
cmake --build build-standalone -j"$MAYHEM_JOBS"

$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o build-fuzz/lsan_off.o
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o build-standalone/standalone_main.o

# 2) Each harness twice: libFuzzer binary + run-once standalone reproducer.
for h in fuzz_gamepad_mappings fuzz_api_null fuzz_x11_icon_cursor fuzz_x11_clipboard fuzz_x11_drop \
         fuzz_x11_selection_owner; do
  extra=(); case $h in fuzz_x11_clipboard|fuzz_x11_drop|fuzz_x11_selection_owner) extra=(-lX11) ;; esac
  $CC $SANITIZER_FLAGS $FUZZ_COV $DEBUG_FLAGS -Iinclude -c "mayhem/$h.c" -o "build-fuzz/$h.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "build-fuzz/$h.o" build-fuzz/lsan_off.o \
       build-fuzz/src/libglfw3.a "${extra[@]}" -lm -ldl -lpthread -o "/mayhem/$h"
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS -Iinclude -c "mayhem/$h.c" -o "build-standalone/$h.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS build-standalone/standalone_main.o "build-standalone/$h.o" \
       build-fuzz/lsan_off.o build-standalone/src/libglfw3.a "${extra[@]}" -lm -ldl -lpthread \
       -o "/mayhem/$h-standalone"
done

# 3) The functional self-test, against a separate build with the project's normal flags.
cmake -S . -B build-tests "${common[@]}" -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_C_FLAGS="$COVERAGE_FLAGS"
cmake --build build-tests -j"$MAYHEM_JOBS"
$CC -O2 $COVERAGE_FLAGS -Iinclude mayhem/glfw_selftest.c build-tests/src/libglfw3.a \
    -lm -ldl -lpthread -o build-tests/glfw_selftest
