#!/bin/sh
#
# Create configure and makefile stuff...
#

# Check environment
if [ -n "$WSL_DISTRO_NAME" ]; then
    # we found a non-blank WSL environment distro name
    current_path="$(pwd)"
    pattern="/mnt/?"
    if [ "$(echo "$current_path" | grep -E "^$pattern")" ]; then
        # if we are in WSL and shared Windows file system, 'ln' does not work.
        no_links=true
    else
        no_links=
    fi
fi

# Git hooks should come before autoreconf. Tested with -d rather than -e so
# that a worktree, where .git is a file, is skipped instead of failing.
if [ -d .git ]; then
    if [ ! -d .git/hooks ]; then
        mkdir .git/hooks || exit $?
    fi
    if [ -n "$no_links" ]; then
        cp commit-msg.sh .git/hooks/commit-msg || exit $?
    else
        ln -s -f ../../commit-msg.sh .git/hooks/commit-msg || exit $?
    fi
fi

# if and as needed, create empty dummy versions of various files, mostly
# associated with fips/self-test:

for dir in \
        ./wolfssl/wolfcrypt/port/intel \
        ./wolfssl/wolfcrypt/port/cavium
do
    if [ ! -e "$dir" ]; then
        mkdir "$dir" || exit $?
    fi
done

for file in \
        ./wolfssl/options.h \
        ./wolfcrypt/src/fips.c \
        ./wolfcrypt/src/fips_test.c \
        ./wolfcrypt/src/wolfcrypt_first.c \
        ./wolfcrypt/src/wolfcrypt_last.c \
        ./wolfssl/wolfcrypt/fips.h \
        ./wolfcrypt/src/selftest.c
do
    if [ ! -e "$file" ]; then
        > "$file" || exit $?
    fi
done

# If this is a source checkout then call autoreconf with error as well
if [ -e .git ]; then
    export WARNINGS="all,error"
else
    export WARNINGS="all"
fi

autoreconf --install --force
