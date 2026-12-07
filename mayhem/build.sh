#!/usr/bin/env bash
#
# mayhem/build.sh — build skynet's fuzz harnesses and the functional self-test.
#
# skynet's untrusted-input parsers are C Lua modules in lualib-src/ (cluster RPC, netpack framing,
# sproto, lua-seri, mongo/bson, crypt) plus lualib/sprotoparser.lua over lpeg. Each harness is
# mayhem/harnesses/fuzz_main.c + one Lua driver (mayhem/harnesses/drivers/<t>.lua, embedded as a
# generated header) linked statically against the vendored Lua (3rd/lua), lpeg (3rd/lpeg) and the
# module sources, compiled directly so they carry sanitizers and coverage (upstream's Makefile builds
# them as .so files for the skynet executable; that build is step 3 below, for the tests).
#
# Outputs: /mayhem/fuzz_<t> and /mayhem/fuzz_<t>-standalone, and (normal flags) mayhem/build/selftest
# plus upstream's ./skynet, cservice/ and luaclib/, which mayhem/test.sh runs. Fuzz and selftest intermediates land
# in mayhem/build/ (gitignored); the Makefile's own outputs are ignored by upstream's .gitignore.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
B="$SRC/mayhem/build"
mkdir -p "$B/gen" "$B/fuzz" "$B/test"

TARGETS="cluster netpack seri mongo crypt sproto_decode sproto_bundle sprotoparser"

# --- generated headers: Lua sources embedded as byte arrays (no file reads at fuzz time) -------
embed() { # embed <c-name> <file> >> header
	printf 'static const char %s[] = {\n' "$1"
	od -An -v -tx1 "$2" | sed -e 's/ *\([0-9a-f][0-9a-f]\)/0x\1,/g'
	printf '0};\nstatic const size_t %s_len = sizeof(%s) - 1;\n' "$1" "$1"
}
{
	embed sproto_lua lualib/sproto.lua
	embed sprotoparser_lua lualib/sprotoparser.lua
	embed schema_sproto mayhem/harnesses/schema.sproto
} > "$B/gen/embedded_lua.h.tmp"
mv "$B/gen/embedded_lua.h.tmp" "$B/gen/embedded_lua.h"
for t in $TARGETS; do
	embed driver_lua "mayhem/harnesses/drivers/$t.lua" > "$B/gen/driver_$t.h.tmp"
	mv "$B/gen/driver_$t.h.tmp" "$B/gen/driver_$t.h"
done

LUA_SRC="lapi lcode lctype ldebug ldo ldump lfunc lgc llex lmem lobject lopcodes lparser lstate
	lstring ltable ltm lundump lvm lzio lauxlib lbaselib lcorolib ldblib liolib lmathlib loadlib
	loslib lstrlib ltablib lutf8lib linit"
LPEG_SRC="lpcap lpcode lpprint lptree lpvm lpcset"
MOD_SRC="lualib-src/lua-cluster.c lualib-src/lua-netpack.c lualib-src/lua-mongo.c
	lualib-src/lua-bson.c lualib-src/lua-crypt.c lualib-src/lsha1.c lualib-src/lua-seri.c
	lualib-src/sproto/sproto.c lualib-src/sproto/lsproto.c"
INC="-I3rd/lua -Iskynet-src -Ilualib-src -Ilualib-src/sproto -I3rd/lpeg -I$B/gen"
DEFS="-DNOUSE_JEMALLOC -DLUA_USE_LINUX"

# compile <outdir> <flags> <src...>: one object per source, in parallel
compile() {
	local out="$1" flags="$2"; shift 2
	printf '%s\n' "$@" | xargs -P"$MAYHEM_JOBS" -I{} sh -c \
		'o="$0/$(echo "{}" | tr / _).o"; exec $1 $2 -c "{}" -o "$o"' "$out" "$CC" "$flags $INC $DEFS"
}
lua_files() { for f in $LUA_SRC; do echo "3rd/lua/$f.c"; done; }
lpeg_files() { for f in $LPEG_SRC; do echo "3rd/lpeg/$f.c"; done; }

# 1) Fuzz build. The skynet modules are the code under test: sanitizers + coverage
#    (-fsanitize=fuzzer-no-link). Vendored Lua and lpeg get the sanitizers (so their memory is
#    checked too) but no coverage, so the fuzzer's feedback is the skynet parsers, not the VM.
# UBSan relaxation: shift-base only. skynet assembles little/big-endian integers everywhere as
# `(int)b[3] << 24` (lua-bson.c, lua-crypt.c, sproto.c, ...), which UBSan reports as a signed
# left shift into the sign bit on every input whose top byte is >= 0x80 — the seeds included —
# so it would halt each target on its first input. All other UBSan checks (incl. shift-exponent)
# and ASan stay on and halting.
RELAX="-fno-sanitize=shift-base"
COV=""
[ -n "$LIB_FUZZING_ENGINE" ] && COV="-fsanitize=fuzzer-no-link"
mkdir -p "$B/fuzz/lua" "$B/fuzz/mod"
compile "$B/fuzz/lua" "-std=gnu99 -O1 $SANITIZER_FLAGS $RELAX $DEBUG_FLAGS" $(lua_files) $(lpeg_files)
compile "$B/fuzz/mod" "-std=gnu99 -O1 $SANITIZER_FLAGS $RELAX $COV $DEBUG_FLAGS" $MOD_SRC
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$B/fuzz/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/fuzz/standalone_main.o"
LIBS="$B/fuzz/lua/*.o $B/fuzz/mod/*.o $B/fuzz/lsan_off.o -lm -ldl -lpthread"
for t in $TARGETS; do
	$CC -std=gnu99 -O1 $SANITIZER_FLAGS $RELAX $COV $DEBUG_FLAGS $INC $DEFS "-DDRIVER_HEADER=\"driver_$t.h\"" \
		-c mayhem/harnesses/fuzz_main.c -o "$B/fuzz/fuzz_$t.o"
	$CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$B/fuzz/fuzz_$t.o" $LIBS -o "/mayhem/fuzz_$t"
	$CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$B/fuzz/standalone_main.o" "$B/fuzz/fuzz_$t.o" $LIBS \
		-o "/mayhem/fuzz_$t-standalone"
done

# 2) Functional self-test runner, NORMAL flags (no sanitizers): the same modules + a Lua test
#    script (mayhem/tests/selftest.lua) with known-answer assertions.
mkdir -p "$B/test/lua" "$B/test/mod"
compile "$B/test/lua" "-std=gnu99 -O2 $COVERAGE_FLAGS" $(lua_files) $(lpeg_files)
compile "$B/test/mod" "-std=gnu99 -O2 $COVERAGE_FLAGS" $MOD_SRC
$CC -std=gnu99 -O2 $COVERAGE_FLAGS $INC $DEFS -DSELFTEST -c mayhem/harnesses/fuzz_main.c -o "$B/test/selftest.o"
$CC $COVERAGE_FLAGS "$B/test/selftest.o" "$B"/test/lua/*.o "$B"/test/mod/*.o -lm -ldl -lpthread -o "$B/selftest"
# 3) The skynet node itself, through upstream's own Makefile with NORMAL flags: the skynet binary
#    (skynet-src/), cservice/*.so (service-src/) and luaclib/*.so, which mayhem/test.sh boots with
#    mayhem/tests/config.test to run upstream's offline test/*.lua. jemalloc (a git submodule +
#    autoconf) is switched off the way platform.mk does for macosx/openbsd: an empty
#    MALLOC_STATICLIB drops it from `all` and the link line, and -DNOUSE_JEMALLOC makes
#    skynet-src/malloc_hook.c use libc malloc. All outputs are covered by upstream's .gitignore.
# COVERAGE_FLAGS go in through the environment, not the command line: a command-line MYCFLAGS
# would also override 3rd/lua/makefile's own MYCFLAGS (-I../../skynet-src) in the sub-make.
MYCFLAGS="$COVERAGE_FLAGS" LDFLAGS="$COVERAGE_FLAGS" \
	make -j"$MAYHEM_JOBS" linux CC="$CC" MALLOC_STATICLIB= SKYNET_DEFINES=-DNOUSE_JEMALLOC
echo "build.sh: built $(echo $TARGETS | wc -w) targets + selftest + skynet"
