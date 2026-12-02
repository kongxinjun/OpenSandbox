#!/bin/sh
# Copy the hunt fuzz targets into their packages, run each for FUZZTIME, and
# remove them again (the tree is left as it was). Crashers are kept under
# hunt/go/crashers/. Usage: hunt/go/fuzz.sh [regex-of-target]
# Linux-only targets (bash differential) need hunt/go/in_linux.sh.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
FUZZTIME=${FUZZTIME:-60s}
FILTER=${1:-.}
rc=0
cd "$ROOT/hunt/go/fuzz"
for src in $(find . -name 'hunt_fuzz_test.go'); do
  pkgdir=$(dirname "$src")
  dst="$ROOT/$pkgdir/hunt_fuzz_test.go"
  cp "$src" "$dst"
  mod=$(cd "$ROOT/$pkgdir" && go env GOMOD); moddir=$(dirname "$mod")
  rel=./$(python3 -c "import os,sys;print(os.path.relpath(sys.argv[1],sys.argv[2]))" "$ROOT/$pkgdir" "$moddir")
  for target in $(grep -o '^func Fuzz[A-Za-z0-9_]*' "$src" | sed 's/func //'); do
    echo "$target" | grep -Eq "$FILTER" || continue
    echo "== $pkgdir $target ($FUZZTIME)"
    if ! (cd "$moddir" && go test "$rel" -run '^$' -fuzz "^${target}\$" -fuzztime "$FUZZTIME" 2>&1 | tail -25); then rc=1; fi
    if [ -d "$ROOT/$pkgdir/testdata/fuzz/$target" ]; then
      mkdir -p "$ROOT/hunt/go/crashers/$pkgdir"
      cp -R "$ROOT/$pkgdir/testdata/fuzz/$target" "$ROOT/hunt/go/crashers/$pkgdir/"
      rm -rf "$ROOT/$pkgdir/testdata/fuzz/$target"
      rmdir "$ROOT/$pkgdir/testdata/fuzz" "$ROOT/$pkgdir/testdata" 2>/dev/null
    fi
  done
  rm -f "$dst"
done
exit $rc
