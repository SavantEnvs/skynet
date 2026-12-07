#!/usr/bin/env bash
#
# mayhem/test.sh — run skynet's tests on the builds mayhem/build.sh produced (normal flags).
#
# 1) Upstream's offline test/*.lua on a real skynet node: ./skynet mayhem/tests/config.test boots a
#    standalone node whose start service (mayhem/tests/mayhem_runtests.lua) runs each script, logs
#    "MAYHEM-TEST ok|not ok <name>" and calls skynet.abort(). One CTRF result per script:
#      testsha (SHA1/HMAC known answers), testcrypt (DES known answers), testunpackn
#      (skynet.unpackn over lua-seri), testbson (bson encode/decode).
#    Plus testwebsocket, which needs no node: it stubs skynet/socket/crypt/http with an in-memory
#      transport and asserts websocket frame encoding and masking on the real
#      lualib/http/websocket.lua. Run as upstream documents it, ./3rd/lua/lua test/testwebsocket.lua
#      from the repo root; one CTRF result by exit status.
#    Not run (listed here so nothing is silently dropped):
#      needs a server: testmongodb (mongo), testmysql, testmysqlauth (mysql), testredis,
#        testredis2, testrediscluster, testpipeline (redis), testmemlimit (redis/mysql/mongo);
#      needs DNS or the internet: testdns, testhttp;
#      opens sockets / a second node: testsocket, testudp, testharborlink, pingserver,
#        testping;
#      never terminates by design: testdeadloop, testendless, testdeadcall, testoverload.
#      demos with no assertions (print only, would pass for any output): testcoroutine,
#        testdatacenter, testdatasheet, testecho, testhandle, testmulticast, testmulticast2,
#        testqueue, testresponse, testselect, testsharetable, testsm, teststm, testterm,
#        testtimeout, testtimer, testtobeclosed, testwarn, time.
# 2) mayhem/tests/selftest.lua through mayhem/build/selftest: known-answer and round-trip tests
#    over the C modules (crypt, cluster, netpack, lua-seri, bson/mongo, sproto, sprotoparser),
#    each printing "ok <name>" or "not ok <name>: <why>".
# A test that never reports counts as failed.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

passed=0 failed=0

# --- 1) upstream test/*.lua on a skynet node ----------------------------------------------------
UPSTREAM_TESTS="testsha testcrypt testunpackn testbson"
if [ ! -x "$SRC/skynet" ]; then
  echo "test.sh: $SRC/skynet missing — run mayhem/build.sh first" >&2
  exit 1
fi
node_out=$(timeout 300 "$SRC/skynet" mayhem/tests/config.test 2>&1); node_rc=$?
printf '%s\n' "$node_out"
for t in $UPSTREAM_TESTS; do
  if printf '%s\n' "$node_out" | grep -q "MAYHEM-TEST ok $t\$"; then
    passed=$(( passed + 1 ))
  else
    failed=$(( failed + 1 ))
    echo "test.sh: FAIL upstream test/$t.lua" >&2
  fi
done
if ! printf '%s\n' "$node_out" | grep -q "MAYHEM-TEST done"; then
  echo "test.sh: skynet node did not finish its test run (rc=$node_rc)" >&2
  failed=$(( failed + 1 ))
fi

# testwebsocket: offline, run with the lua interpreter make linux built (3rd/lua/lua).
if [ ! -x "$SRC/3rd/lua/lua" ]; then
  echo "test.sh: $SRC/3rd/lua/lua missing — run mayhem/build.sh first" >&2
  exit 1
fi
if timeout 120 "$SRC/3rd/lua/lua" test/testwebsocket.lua; then
  passed=$(( passed + 1 ))
else
  failed=$(( failed + 1 ))
  echo "test.sh: FAIL upstream test/testwebsocket.lua" >&2
fi

# --- 2) mayhem selftest over the C modules ------------------------------------------------------
runner="$SRC/mayhem/build/selftest"
script="$SRC/mayhem/tests/selftest.lua"
if [ ! -x "$runner" ]; then
  echo "test.sh: $runner missing — run mayhem/build.sh first" >&2
  exit 1
fi
expected=$(grep -c '^test("' "$script")
out=$(timeout 300 "$runner" "$script" 2>&1); rc=$?
printf '%s\n' "$out"
sp=$(printf '%s\n' "$out" | grep -c '^ok ' || true)
sf=$(printf '%s\n' "$out" | grep -c '^not ok ' || true)
missing=$(( expected - sp - sf ))
[ "$missing" -gt 0 ] && sf=$(( sf + missing ))
[ "$rc" -ne 0 ] && [ "$sf" -eq 0 ] && sf=1
passed=$(( passed + sp )); failed=$(( failed + sf ))

emit_ctrf "skynet-tests" "$passed" "$failed" 0
