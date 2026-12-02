#!/bin/sh
# run.sh
#
# Copyright (C) 2006-2026 wolfSSL Inc.
#
# This file is part of wolfSSL.
#
# wolfSSL is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 3 of the License, or
# (at your option) any later version.
#
# wolfSSL is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA

# Regression test for GCC builds of RTOS ports that reach the generic threading
# branch of wolfssl/wolfcrypt/types.h (CMSIS-RTOS v1/v2 without WOLFSSL_MDK_ARM,
# uITRON4, uT-Kernel, VxWorks, ...): it used to define WOLFSSL_THREAD as the
# MSVC-only __stdcall, so any translation unit including types.h failed to
# compile.
#
# The bug is type-level, so the test runs on a stock Linux host: the RTOS define
# selects that port's branches in wc_port.h ahead of any host threading branch,
# and the stub cmsis_os.h, cmsis_os2.h, kernel.h, tk/tkernel.h and semLib.h
# satisfy its includes without needing a real RTOS. gcc is called explicitly
# because clang accepts __stdcall on every target (only warning that it is
# ignored), so it would pass against the unfixed header.
#
# Exit 0 = every RTOS compiles. Run from the wolfssl repo root.
set -u
status=0
for rtos in WOLFSSL_CMSIS_RTOS WOLFSSL_CMSIS_RTOSv2 WOLFSSL_uITRON4 \
        WOLFSSL_uTKERNEL2 WOLFSSL_VXWORKS; do
    if gcc -DWOLFSSL_USER_SETTINGS -D"$rtos" \
            -I tests/rtos-thread-types-repro \
            -I . \
            -c tests/rtos-thread-types-repro/repro.c \
            -o /dev/null; then
        echo "OK: $rtos thread types compile with GCC."
    else
        echo "FAIL: $rtos thread types do not compile with GCC" >&2
        status=1
    fi
done
exit $status
