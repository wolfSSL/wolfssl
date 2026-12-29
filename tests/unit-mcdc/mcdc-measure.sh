#!/usr/bin/env bash
# Local MC/DC measurement, cut down from the CI MC/DC job. Builds a snapshot
# of the working tree with clang coverage instrumentation, runs the given
# tests and reports MC/DC conditions per file. A condition counts as covered
# when one program shows its independence pair, as in CI.

set -euo pipefail

usage() {
    cat <<'EOF'
usage: tests/unit-mcdc/mcdc-measure.sh [options] FILE...

Measure MC/DC coverage of library source FILEs (paths from the repo root).

  -c ARGS  configure arguments (default: --enable-all)
  -t CMD   test program in the build tree and its arguments (repeatable;
           default: tests/unit.test --api)
  -w FILE  white-box driver (tests/unit-mcdc/test_*_whitebox.c) to run too
           (repeatable)
  -W       run only the specified white-box drivers (no default API test)
  -o DIR   save successful LLVM exports in a new directory (one per profile)
  -r REV   measure revision REV instead of the working tree
  -d REF   list uncovered conditions on lines changed since REF

Builds are cached per configuration in $MCDC_CACHE (default
~/.cache/wolfssl-mcdc). Exit status: 0 ok, 1 a test failed, 2 no result.
EOF
    exit 2
}

die() { echo "mcdc-measure: $*" >&2; exit 2; }
trap 'die "line $LINENO failed"' ERR

conf="--enable-all" rev="" ref="" evidence="" wb_only=0 tests=() wbs=()
while getopts "c:t:w:Wr:d:o:h" o; do
    case $o in
        c) conf=$OPTARG ;;
        t) tests+=("$OPTARG") ;;
        w) wbs+=("$OPTARG") ;;
        W) wb_only=1 ;;
        r) rev=$OPTARG ;;
        d) ref=$OPTARG ;;
        o) evidence=$OPTARG ;;
        *) usage ;;
    esac
done
shift $((OPTIND - 1))
[ $# -gt 0 ] || usage
set -- "${@#./}"
if [ "$wb_only" -eq 1 ]; then
    [ ${#tests[@]} -eq 0 ] && [ ${#wbs[@]} -gt 0 ] ||
        die "-W requires -w and cannot be combined with -t"
elif [ ${#tests[@]} -eq 0 ]; then
    tests=("tests/unit.test --api")
fi
if [ -n "$evidence" ]; then
    mkdir -- "$evidence" || die "use a new export directory: $evidence"
    evidence=$(cd "$evidence" && pwd)
fi

flags="-fprofile-instr-generate -fcoverage-mapping -fcoverage-mcdc"
command -v clang >/dev/null && command -v python3 >/dev/null ||
    die "needs clang and python3"
profdata=${LLVM_PROFDATA:-$(clang --print-prog-name=llvm-profdata)}
cov=${LLVM_COV:-$(clang --print-prog-name=llvm-cov)}
command -v "$profdata" >/dev/null && command -v "$cov" >/dev/null ||
    die "needs llvm-profdata and llvm-cov"
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
echo 'int main(void) { return 0; }' |
    clang $flags -x c - -o "$out/probe" 2>/dev/null ||
    die "needs clang 18 or newer with its profile runtime"

# Snapshot the working tree, untracked files included.
cd "$(git rev-parse --show-toplevel)"
if [ -z "$rev" ]; then
    cp "$(git rev-parse --git-path index)" "$out/index"
    GIT_INDEX_FILE=$out/index git add -A
    rev=$(git -c user.name=mcdc -c user.email=mcdc commit-tree -m mcdc \
          "$(GIT_INDEX_FILE=$out/index git write-tree)")
fi
rev=$(git rev-parse --verify "$rev^{commit}")
[ -z "$ref" ] || ref=$(git rev-parse --verify "$ref^{commit}")

# One build tree per configuration; checkout keeps unchanged files' times so
# make only rebuilds what changed.
cache=${MCDC_CACHE:-$HOME/.cache/wolfssl-mcdc}
tree=$cache/$(printf '%s\n' "$PWD" "$conf" | cksum | cut -d' ' -f1)
mkdir -p "$cache"
# One run per build tree at a time. The lock is held on fd 9 until exit.
exec 9>"$tree.lock"
python3 - "$tree" <<'EOF'
import fcntl
import sys
try:
    fcntl.flock(9, fcntl.LOCK_EX | fcntl.LOCK_NB)
except OSError:
    print("waiting for another run in " + sys.argv[1], flush=True)
    fcntl.flock(9, fcntl.LOCK_EX)
EOF
if [ ! -e "$tree/.git" ]; then
    rm -rf "$tree"
    git worktree prune
    git worktree add -q --detach "$tree" "$rev"
fi
# Without a refresh, checkout rewrites files that configure regenerated.
git -C "$tree" update-index -q --refresh
git -C "$tree" checkout -q -f --detach "$rev"
cd "$tree"
for f in "$@"; do [ -f "$f" ] || die "$f: no such file in $rev"; done
log=$tree/mcdc-build.log
# Configure again when the build system changed. Maintainer mode would do it
# from make, but resets wolfssl/options.h to its empty template.
inputs=$(git ls-files -s -- configure.ac '*.am' '*.in' 'm4/*' | cksum)
if [ ! -f Makefile ] || [ "$inputs" != "$(cat mcdc-configured 2>/dev/null)" ]
then
    echo "configuring $tree"
    rm -f mcdc-configured
    { ./autogen.sh && eval "./configure $conf" CC=clang \
          EXTRA_CFLAGS=\"-O0 -g $flags\" EXTRA_LDFLAGS=\"$flags\" \
          --enable-static --disable-shared; } >"$log" 2>&1 ||
        { tail -20 "$log"; die "configure failed: $log"; }
    echo "$inputs" >mcdc-configured
fi
bins=()
for t in "${tests[@]}"; do bins+=("${t%% *}"); done
make -j"${MCDC_JOBS:-$(getconf _NPROCESSORS_ONLN)}" src/libwolfssl.la "${bins[@]}" \
    >"$log" 2>&1 || { tail -20 "$log"; die "build failed: $log"; }

# Programs are merged into one profile, as CI does for unit.test and
# testwolfcrypt. A white-box-only run has no main profile.
rc=0
if [ "$wb_only" -eq 0 ]; then
    mkdir "$out/main"
    for t in "${tests[@]}"; do
        echo "running $t"
        LLVM_PROFILE_FILE=$out/main/%p.profraw eval "$t" >"$tree/mcdc-test.log" \
            2>&1 || { tail -20 "$tree/mcdc-test.log"; echo "FAILED: $t"; rc=1; }
    done
    "$profdata" merge -sparse "$out"/main/*.profraw -o "$out/main.profdata" ||
        die "the tests wrote no profile"
    objs=("${bins[0]}")
    for b in "${bins[@]:1}"; do objs+=(-object "$b"); done
    "$cov" export "${objs[@]}" -instr-profile="$out/main.profdata" \
        --skip-expansions --skip-functions --skip-branches "$@" >"$out/main.json"
fi

# White-boxes include one library source; link them against the library
# without that object and keep their profiles apart.
mflags=$(sed -n 's/^AM_CFLAGS *= *//p' Makefile | tr ' ' '\n' |
             grep -E '^-m' | tr '\n' ' ' || true)
libs=$(sed -n 's/^LIBS *= *//p' Makefile)
ldflags=$(sed -n 's/^LDFLAGS *= *//p' Makefile)
for wb in "${wbs[@]+"${wbs[@]}"}"; do
    n=$(basename "$wb" .c)
    src=$(grep -oE '#include *[<"](src|wolfcrypt/src)/[a-z0-9_]+\.c' "$wb" |
              sed -n '1s/.*\/\(.*\)\.c$/\1/p') || die "$wb includes no source"
    cp src/.libs/libwolfssl.a "$out/$n.a"
    for m in $(ar t "$out/$n.a" | grep -E "_la-$src\.o$" || true); do
        ar d "$out/$n.a" "$m"
    done
    echo "running $n"
    clang -O0 -g $flags $mflags -I. -Itests -DHAVE_CONFIG_H \
        -DWOLFSSL_USE_OPTIONS_H -DUSE_CERT_BUFFERS_2048 \
        -DUSE_CERT_BUFFERS_256 -o "$out/$n" "$wb" "$out/$n.a" $ldflags \
        $libs -lm >"$tree/mcdc-test.log" 2>&1 &&
    LLVM_PROFILE_FILE=$out/$n.profraw "$out/$n" >>"$tree/mcdc-test.log" \
        2>&1 || { tail -20 "$tree/mcdc-test.log"; echo "FAILED: $n"; rc=1;
                  continue; }
    # Drivers report wrong results as text and exit 0 so CI keeps their
    # coverage.
    if grep -q "with failures" "$tree/mcdc-test.log"; then
        tail -20 "$tree/mcdc-test.log"; echo "FAILED: $n"; rc=1
    fi
    "$profdata" merge -sparse "$out/$n.profraw" -o "$out/$n.profdata"
    "$cov" export "$out/$n" -instr-profile="$out/$n.profdata" \
        --skip-expansions --skip-functions --skip-branches "$@" \
        >"$out/$n.json"
done

python3 - "$ref" "$rev" "$out" "$@" <<'EOF' || rc=2
import glob
import json
import re
import subprocess
import sys

ref, rev, out, files = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
exports = [json.load(open(p)) for p in glob.glob(out + "/*.json")]
status = 0
for f in files:
    # Union of covered bits by decision position and condition index, as CI
    # aggregates them.
    cov = {}
    seen = False
    for export in exports:
        for data in export["data"]:
            for rec in data["files"]:
                if not rec["filename"].endswith("/" + f):
                    continue
                seen = True
                for r in rec["mcdc_records"]:
                    # The condition bitmap is the last list of booleans.
                    bits = next(x for x in reversed(r) if isinstance(x, list)
                                and x and isinstance(x[0], bool))
                    for i, c in enumerate(bits):
                        key = (tuple(r[:4]), i + 1)
                        cov[key] = cov.get(key, False) or c
    if not seen:
        print(f"{f}: not built in this configuration or not linked into "
              "the tests")
        status = 2
        continue
    print(f"{f}: {list(cov.values()).count(False)} of {len(cov)} "
          "conditions not covered")

    changed = set()
    if ref:
        diff = subprocess.run(["git", "diff", "-U0", ref, rev, "--", f],
                              capture_output=True, text=True,
                              errors="replace", check=True).stdout
        for m in re.finditer(r"^@@ -\S+ \+(\d+)(?:,(\d+))? @@", diff, re.M):
            start = int(m[1])
            changed.update(range(start, start + int(m[2] or 1)))
    decisions = {}
    for (d, i), c in sorted(cov.items()):
        decisions.setdefault(d, []).append((i, c))
    text = open(f, errors="replace").read().split("\n")
    for (line, _, end, _), conds in sorted(decisions.items()):
        miss = [str(i) for i, c in conds if not c]
        if miss and changed.intersection(range(line, end + 1)):
            print(f"  {f}:{line}: condition {', '.join(miss)} of "
                  f"{len(conds)} not covered")
            for s in text[line - 1:end]:
                print("    " + s)
sys.exit(status)
EOF
if [ "$rc" -eq 0 ] && [ -n "$evidence" ]; then
    cp "$out"/*.json "$evidence/"
fi
exit $rc
