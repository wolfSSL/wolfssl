#!/bin/sh
#
# run.sh: build wycheproof_driver against the wolfSSL tree it is in, then
# run the Project Wycheproof vectors with it.
#
#     ./autogen.sh && ./configure <options> && make
#     tests/wycheproof/run.sh /path/to/wycheproof/testvectors_v1 [runner args]
#
# Run it from the top of the build tree. See tests/wycheproof/README.md for
# the configure options CI uses, and wycheproof.py --help for the runner
# arguments (-k <glob>, -v, --write-failures <file>).

set -e

if [ $# -lt 1 ] || [ ! -d "$1" ]; then
    echo "usage: $0 <wycheproof testvectors_v1 directory> [runner args]" >&2
    exit 2
fi
VECTORS=$1
shift

HERE=$(cd "$(dirname "$0")" && pwd)
TOP=$(pwd)
if [ ! -f "$TOP/wolfssl/options.h" ] || [ ! -d "$TOP/src/.libs" ]; then
    echo "$0: run from the top of a configured and built wolfSSL tree" >&2
    exit 2
fi

CC=${CC:-cc}
DRIVER="$TOP/tests/wycheproof/wycheproof_driver"
# shellcheck disable=SC2086
$CC $CFLAGS -O1 -Wall -Wextra -Wno-unused-parameter -I"$TOP" \
    -o "$DRIVER" "$HERE/wycheproof_driver.c" \
    -L"$TOP/src/.libs" -lwolfssl -Wl,-rpath,"$TOP/src/.libs" $LIBS

exec python3 -I "$HERE/wycheproof.py" --driver "$DRIVER" \
    --vectors "$VECTORS" "$@"
