# CMakeLists.txt
#
# Copyright (C) 2006-2026 wolfSSL Inc.
#
# This file is part of wolfSSL. (formerly known as CyaSSL)
#
# Usage:
# $ mkdir build
# $ cd build
# $ cmake ..
# $ cmake --build .
#
# To build with debugging use:
# $ cmake .. -DCMAKE_BUILD_TYPE=Debug
#
# See "Building with CMake" in INSTALL for more.

####################################################
# Project
####################################################

cmake_minimum_required(VERSION 3.16)

if(${CMAKE_VERSION} VERSION_LESS "3.22")
    message(STATUS "This project recommends using CMake version 3.22 or higher. You are using ${CMAKE_VERSION}.")
else()
    cmake_policy(SET CMP0128 NEW)
endif()

if("${CMAKE_SOURCE_DIR}" STREQUAL "${CMAKE_BINARY_DIR}")
    message(FATAL_ERROR "In-source builds are not allowed.\
     Run cmake from a separate directory from where CMakeLists.txt lives.\
     NOTE: cmake will now create CMakeCache.txt and CMakeFiles/*.\
     You must delete them, or cmake will refuse to work.")
endif()

project(wolfssl VERSION 5.9.6 LANGUAGES C ASM)

# Set WOLFSSL_ROOT if not already defined
if ("${WOLFSSL_ROOT}" STREQUAL "")
    # we'll assume this CMakeLists.txt is in the root of wolfSSL
    if (EXISTS "${CMAKE_SOURCE_DIR}/wolfcrypt/src/")
        get_filename_component(WOLFSSL_ROOT "${CMAKE_SOURCE_DIR}" ABSOLUTE)
        message(STATUS "Found WOLFSSL_ROOT = ${WOLFSSL_ROOT}")
    endif()
else()
    message(STATUS "Using predefined WOLFSSL_ROOT = ${WOLFSSL_ROOT}")
endif()

# shared library versioning
# increment if interfaces have been removed or changed
set(WOLFSSL_LIBRARY_VERSION_FIRST 47)

# increment if interfaces have been added
# set to zero if WOLFSSL_LIBRARY_VERSION_FIRST is incremented
set(WOLFSSL_LIBRARY_VERSION_SECOND 0)

# increment if source code has changed
# set to zero if WOLFSSL_LIBRARY_VERSION_FIRST is incremented or
# WOLFSSL_LIBRARY_VERSION_SECOND is incremented
set(WOLFSSL_LIBRARY_VERSION_THIRD 0)

set(LIBTOOL_FULL_VERSION ${WOLFSSL_LIBRARY_VERSION_FIRST}.${WOLFSSL_LIBRARY_VERSION_SECOND}.${WOLFSSL_LIBRARY_VERSION_THIRD})

set(WOLFSSL_DEFINITIONS)
set(WOLFSSL_LINK_LIBS)
set(WOLFSSL_INCLUDE_DIRS)

# Initialize pkg-config private variables
set(PC_LIBS_PRIVATE "")

set(CMAKE_MODULE_PATH ${CMAKE_MODULE_PATH} "${CMAKE_CURRENT_SOURCE_DIR}/cmake/modules/")
include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/functions.cmake)
# Recompute, rather than reuse, option values an earlier configure chose.
wolfssl_forget_auto_options()

####################################################
# Compiler
####################################################
# Let CMake choose default compiler

# TODO: See gl_VISIBILITY in visibility.m4. Need to perform
#       the same checks.
# TODO: Turn on warnings.

if(CMAKE_C_COMPILER_ID STREQUAL "AppleClang")
    # Silence ranlib warning "has no symbols"
    set(CMAKE_C_ARCHIVE_CREATE   "<CMAKE_AR> Scr <TARGET> <LINK_FLAGS> <OBJECTS>")
    set(CMAKE_CXX_ARCHIVE_CREATE "<CMAKE_AR> Scr <TARGET> <LINK_FLAGS> <OBJECTS>")
    set(CMAKE_C_ARCHIVE_FINISH   "<CMAKE_RANLIB> -no_warning_for_no_symbols -c <TARGET>")
    set(CMAKE_CXX_ARCHIVE_FINISH "<CMAKE_RANLIB> -no_warning_for_no_symbols -c <TARGET>")
endif()

include(CheckIncludeFile)

check_include_file("arpa/inet.h" HAVE_ARPA_INET_H)
check_include_file("fcntl.h" HAVE_FCNTL_H)
check_include_file("limits.h" HAVE_LIMITS_H)
check_include_file("netdb.h" HAVE_NETDB_H)
check_include_file("netinet/in.h" HAVE_NETINET_IN_H)
check_include_file("stddef.h" HAVE_STDDEF_H)
check_include_file("time.h" HAVE_TIME_H)
check_include_file("sys/ioctl.h" HAVE_SYS_IOCTL_H)
check_include_file("sys/socket.h" HAVE_SYS_SOCKET_H)
check_include_file("sys/time.h" HAVE_SYS_TIME_H)
check_include_file("sys/un.h" HAVE_SYS_UN_H)
check_include_file("errno.h" HAVE_ERRNO_H)
check_include_file("dlfcn.h" HAVE_DLFCN_H)
check_include_file("inttypes.h" HAVE_INTTYPES_H)
check_include_file("memory.h" HAVE_MEMORY_H)
check_include_file("stdint.h" HAVE_STDINT_H)
check_include_file("stdlib.h" HAVE_STDLIB_H)
check_include_file("string.h" HAVE_STRING_H)
check_include_file("strings.h" HAVE_STRINGS_H)
check_include_file("sys/stat.h" HAVE_SYS_STAT_H)
check_include_file("sys/types.h" HAVE_SYS_TYPES_H)
check_include_file("unistd.h" HAVE_UNISTD_H)

# types.h depends on HAVE_LIMITS_H, and callbacks.h sizes WOLFSSL_TIMEVAL with
# HAVE_SYS_TIME_H. Both are defined in options.h (rather than config.h) so that
# applications consuming wolfSSL headers see the same value the library was
# built with. The in-tree build, however, is configured through
# config.h/compile definitions and does not include options.h, so define them
# here as well.
if(HAVE_LIMITS_H)
    add_definitions("-DHAVE_LIMITS_H")
endif()
if(HAVE_SYS_TIME_H)
    add_definitions("-DHAVE_SYS_TIME_H")
endif()
if(HAVE_SYS_UN_H)
    add_definitions("-DHAVE_SYS_UN_H")
endif()

include(CheckFunctionExists)

# TODO: Also check if these functions are declared by the
#       expected headers. See comments around
#       AC_CHECK_FUNCS/AC_CHECK_DECLS in configure.ac.
check_function_exists("gethostbyname" HAVE_GETHOSTBYNAME)
check_function_exists("getaddrinfo" HAVE_GETADDRINFO)
check_function_exists("gettimeofday" HAVE_GETTIMEOFDAY)
check_function_exists("gmtime_r" HAVE_GMTIME_R)
check_function_exists("inet_ntoa" HAVE_INET_NTOA)
check_function_exists("memset" HAVE_MEMSET)
check_function_exists("socket" HAVE_SOCKET)
check_function_exists("strftime" HAVE_STRFTIME)
check_function_exists("__atomic_fetch_add" HAVE_C___ATOMIC)
check_function_exists("accept4" HAVE_ACCEPT4)

include(CheckSymbolExists)
check_symbol_exists(isascii "ctype.h" HAVE_ISASCII)
check_symbol_exists(getpid "unistd.h" HAVE_GETPID)   # pid_t comes with it
if(HAVE_GETPID)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_GETPID")   # as options.h says
endif()

include(CheckTypeSize)

check_type_size("__uint128_t" __UINT128_T)
check_type_size("long long" SIZEOF_LONG_LONG)
check_type_size("long" SIZEOF_LONG)
check_type_size("time_t" SIZEOF_TIME_T)
check_type_size("uintptr_t" HAVE_UINTPTR_T)

# By default, HAVE___UINT128_T gets defined as TRUE,
# but we want it as 1.
if(HAVE___UINT128_T)
    set(HAVE___UINT128_T "1" CACHE INTERNAL "Result of TRY_COMPILE" FORCE)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE___UINT128_T")
endif()

if(CMAKE_VERSION VERSION_LESS "3.20")
    # TestBigEndian was deprecated in 3.20
    include(TestBigEndian)
    test_big_endian(IS_BIG_ENDIAN)
    set(CMAKE_C_BYTE_ORDER "LITTLE_ENDIAN")
    if(IS_BIG_ENDIAN)
        set(CMAKE_C_BYTE_ORDER "BIG_ENDIAN")
    endif()
endif()

# Thread local storage
include(CheckCSourceCompiles)

if(CMAKE_C_COMPILER_ID STREQUAL "OpenWatcom")
    if(CMAKE_SYSTEM_NAME STREQUAL "Windows")
        list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_THREAD_LS")
    endif()
else()
    set(TLS_KEYWORDS "__thread" "__declspec(thread)")
    foreach(TLS_KEYWORD IN LISTS TLS_KEYWORDS)
        set(TLS_CODE "#include <stdlib.h>
                  static void foo(void) {
                     static ${TLS_KEYWORD} int bar\;
                     exit(1)\;
                  }

                  int main() {
                    return 0\;
                  }"
        )
        check_c_source_compiles(${TLS_CODE} THREAD_LS_ON)

        if(THREAD_LS_ON)
            list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_THREAD_LS")
            break()
        else()
            # THREAD_LS_ON is cached after each call to
            # check_c_source_compiles, and the function
            # won't run subsequent times if the variable
            # is in the cache. To make it run again, we
            # need to remove the variable from the cache.
            unset(THREAD_LS_ON CACHE)
        endif()
    endforeach()
endif()

# TODO: AX_PTHREAD does a lot. Need to implement the
#       rest of its logic.
find_package(Threads)

####################################################
# Cross Compile Example
####################################################

#set(CMAKE_SYSTEM_NAME Linux)
#set(CMAKE_SYSTEM_PROCESSOR arm)
#set(CMAKE_C_COMPILER "/opt/arm-linux-musleabihf-cross/bin/arm-linux-musleabihf-gcc")
#set(CMAKE_CXX_COMPILER "/opt/arm-linux-musleabihf-cross/bin/arm-linux-musleabihf-g++")
#set(CMAKE_SYSROOT "/opt/arm-linux-musleabihf-cross/arm-linux-musleabihf/")
# Example for setting CFLAGS
#set(CMAKE_C_FLAGS "-std=gnu89 ${CMAKE_C_FLAGS}")
# Example for map file and custom linker script
#set(CMAKE_EXE_LINKER_FLAGS " -Xlinker -Map=output.map -T\"${CMAKE_CURRENT_SOURCE_DIR}/linker.ld\"")

message(STATUS "C Compiler ID: ${CMAKE_C_COMPILER_ID}")

if(DEFINED WARNING_C_FLAGS)
    set(CMAKE_C_FLAGS "${WARNING_C_FLAGS} ${CMAKE_C_FLAGS}")
endif()

if(CMAKE_C_COMPILER_ID STREQUAL "OpenWatcom")
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -wx -wcd=202")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_HAVE_MIN -DWOLFSSL_HAVE_MAX -DNO_WRITEV")
elseif(WIN32)
    # Windows cl.exe does not support the -Wextra, -Wno-unused and -Werror flags.
    set(CMAKE_C_FLAGS "-Wall ${CMAKE_C_FLAGS}")
else()
    set(CMAKE_C_FLAGS "-Wall -Wextra -Wno-unused -Werror ${CMAKE_C_FLAGS}")
endif()

####################################################
# Build Options
####################################################
# TODO: - FIPS
#       - Distro
#       - Linux Kernel Module
#       - Single precision math

# For reproducible build, gate out from the build anything that might
# introduce semantically frivolous jitter, maximizing chance of
# identical object files.

####################################################
# Feature bundles (parity with configure.ac)
####################################################
# WOLFSSL_ENTERPRISE, WOLFSSL_ALL, WOLFSSL_ALL_CRYPTO,
# WOLFSSL_ALL_QUANTUM_CRYPTO and WOLFSSL_ALL_OSP mirror the configure.ac
# options of the same names.
#
# Two ordering rules make this work, and both are why the section sits
# here rather than beside the features it turns on:
#
#   * A bundle records its choices with force_option(), and add_option()
#     consumes that record when the option is declared.  So a bundle has
#     to run ahead of every add_option() it targets -- ahead of the
#     application bundles below, and ahead of the feature options.
#   * The bundles cascade outermost first (enterprise -> all -> all-crypto
#     / all-osp / all-quantum-crypto), and default_option() keeps the
#     first choice recorded for any one option.  An outer bundle's
#     deliberate exclusion therefore survives an inner bundle's default,
#     which is how the matching `test "$enable_x" = ""` guards behave in
#     configure.ac.

add_option(WOLFSSL_ENTERPRISE
    "Enable maximum interoperability feature set, comparable to a default OpenSSL build (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_ENTERPRISE)
    default_option(WOLFSSL_ALL "yes")
    default_option(WOLFSSL_ALL_QUANTUM_CRYPTO "yes")

    # RC2, 3DES and SAKKE are the deliberate departures from OpenSSL
    # parity.  Recorded before WOLFSSL_ALL_CRYPTO runs so they stand.
    default_option(WOLFSSL_RC2 "no")
    default_option(WOLFSSL_DES3 "no")
    default_option(WOLFSSL_SAKKE "no")

    # OpenSSL still compiles TLS 1.0/1.1 in; it refuses them at run time
    # through the security level, which wolfSSL has no equivalent of.
    # TLS 1.0 pulls old TLS back on, so -DWOLFSSL_OLD_TLS=no has to
    # suppress both of these to mean anything.
    wolfssl_option_user_off(WOLFSSL_OLD_TLS _wolfssl_no_old_tls)
    if(NOT _wolfssl_no_old_tls)
        default_option(WOLFSSL_TLSV10 "yes")
    endif()
    default_option(WOLFSSL_OLD_TLS "yes")

    # configure.ac emits these next to the old-TLS version strings for the
    # OpenSSL compatibility layer; they are consumed by applications, not by
    # wolfSSL itself.
    if(NOT _wolfssl_no_old_tls)
        list(APPEND WOLFSSL_DEFINITIONS "-DSSL_TXT_TLSV1" "-DSSL_TXT_TLSV1_1")
    endif()

    # RFC 5746 renegotiation.  The two renegotiation options are mutually
    # exclusive, so renegotiation indication wins when the user asks for it.
    if(NOT WOLFSSL_RENEGOTIATION_INDICATION)
        default_option(WOLFSSL_SECURE_RENEGOTIATION "yes")
    endif()
    default_option(WOLFSSL_KEYING_MATERIAL "yes")
    default_option(WOLFSSL_HPKE "yes")

    # AES-CTS and AES-GCM-SIV are built on CBC and GCM; leave them off when
    # the user has turned the base mode off.
    wolfssl_option_user_off(WOLFSSL_AESCBC _wolfssl_no_aescbc)
    if(NOT _wolfssl_no_aescbc)
        default_option(WOLFSSL_AESCTS "yes")
    endif()
    wolfssl_option_user_off(WOLFSSL_AESGCM _wolfssl_no_aesgcm)
    if(NOT _wolfssl_no_aesgcm)
        default_option(WOLFSSL_AESGCMSIV "yes")
    endif()
    default_option(WOLFSSL_SMIME "yes")
    default_option(WOLFSSL_TSP "yes")

    # No CMake option covers these yet; emit the macros directly, the way
    # the application bundles below do for the same reason.
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_ACERT"
        "-DWOLFSSL_ALLOW_LEGACY_SERVER_CONNECT"
        "-DOPENSSL_COMPATIBLE_DEFAULTS")

    # The system-wide crypto-policy reader: the nearest thing wolfSSL has
    # to OpenSSL's security level and openssl.cnf.  Compiling it in only
    # exposes the wolfSSL_crypto_policy_*() API and bakes in the default
    # path -- nothing is read until the application asks for it.
    if(NOT DEFINED WOLFSSL_SYS_CRYPTO_POLICY_FILE)
        set(WOLFSSL_SYS_CRYPTO_POLICY_FILE
            "/etc/crypto-policies/back-ends/wolfssl.config")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_SYS_CRYPTO_POLICY"
        "-DWOLFSSL_CRYPTO_POLICY_FILE=\"${WOLFSSL_SYS_CRYPTO_POLICY_FILE}\"")
endif()

add_option(WOLFSSL_ALL
    "Enable all wolfSSL features, except SSLv3 (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_ALL)
    default_option(WOLFSSL_ALL_CRYPTO "yes")
    default_option(WOLFSSL_ALL_OSP "yes")

    # WOLFSSL_HPKE is not in configure.ac's --enable-all list: it arrives
    # there because --enable-ech implies it.  CMake's ECH has no such
    # implication and hard-errors without it, so name it explicitly.
    foreach(_o
        WOLFSSL_HPKE
        WOLFSSL_ALPN WOLFSSL_CRL_MONITOR WOLFSSL_DTLS WOLFSSL_DTLS13
        WOLFSSL_DTLS_CH_FRAG WOLFSSL_DTLS_MTU WOLFSSL_DTLS_CID WOLFSSL_EARLYDATA
        WOLFSSL_ECH WOLFSSL_HRR_COOKIE WOLFSSL_MCAST WOLFSSL_OCSP
        WOLFSSL_OCSPSTAPLING WOLFSSL_OCSPSTAPLING_V2 WOLFSSL_OPENSSLALL
        WOLFSSL_OPENSSLEXTRA WOLFSSL_POSTAUTH WOLFSSL_QUIC WOLFSSL_SAVECERT
        WOLFSSL_SAVESESSION WOLFSSL_SCEP WOLFSSL_SESSION_TICKET WOLFSSL_SNI
        WOLFSSL_SRTP WOLFSSL_TLS13 WOLFSSL_SCT
        WOLFSSL_RECORDSIZELIMIT)
        default_option(${_o} "yes")
    endforeach()

    # TLS extensions and certificate handling that have no CMake option.
    list(APPEND WOLFSSL_DEFINITIONS
        "-DHAVE_TLS_EXTENSIONS" "-DHAVE_MAX_FRAGMENT" "-DHAVE_TRUNCATED_HMAC"
        "-DHAVE_TRUSTED_CA" "-DHAVE_RPK" "-DHAVE_CRL_IO" "-DHAVE_IO_TIMEOUT"
        "-DWOLFSSL_DER_LOAD" "-DKEEP_OUR_CERT" "-DKEEP_PEER_CERT"
        "-DWOLFSSL_SUBJ_DIR_ATTR" "-DWOLFSSL_FPKI" "-DWOLFSSL_SUBJ_INFO_ACC"
        "-DWOLFSSL_CERT_NAME_ALL" "-DWOLFSSL_VERBOSE_ERRORS"
        "-DWOLFSSL_HAVE_CERT_SERVICE" "-DHAVE_OCSP_RESPONDER"
        "-DWOLFSSL_TLS_OCSP_MULTI")
endif()

add_option(WOLFSSL_ALL_CRYPTO
    "Enable all wolfCrypt algorithms except quantum-resistant asymmetric (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_ALL_CRYPTO)
    foreach(_o
        WOLFSSL_AESCBC_LENGTH_CHECKS WOLFSSL_AESCCM WOLFSSL_AESCFB WOLFSSL_AESCTR
        WOLFSSL_AESEAX WOLFSSL_AESECB WOLFSSL_AESGCM WOLFSSL_AESKEYWRAP
        WOLFSSL_AESOFB WOLFSSL_AESSIV WOLFSSL_ANON WOLFSSL_ARC4 WOLFSSL_ATOMICUSER
        WOLFSSL_BASE16 WOLFSSL_BASE64_ENCODE WOLFSSL_BLAKE2 WOLFSSL_BLAKE2S
        WOLFSSL_CAMELLIA WOLFSSL_CERTEXT WOLFSSL_CERTGEN WOLFSSL_CERTREQ
        WOLFSSL_CMAC WOLFSSL_CMAC_KDF WOLFSSL_CRL WOLFSSL_CRYPTOCB WOLFSSL_CSHAKE
        WOLFSSL_CURVE25519 WOLFSSL_CURVE448 WOLFSSL_DH_DEFAULT_PARAMS WOLFSSL_DH
        WOLFSSL_DES3 WOLFSSL_DSA WOLFSSL_ECCCUSTCURVES WOLFSSL_ECC_ENCRYPT
        WOLFSSL_ECCSI WOLFSSL_ED25519 WOLFSSL_ED448 WOLFSSL_ENCKEYS WOLFSSL_FPECC
        WOLFSSL_HASHFLAGS WOLFSSL_HKDF WOLFSSL_INDEF WOLFSSL_KEYGEN WOLFSSL_KMAC
        WOLFSSL_MD2 WOLFSSL_MD4 WOLFSSL_MD5 WOLFSSL_PKCALLBACKS WOLFSSL_PKCS7
        WOLFSSL_PWDBASED WOLFSSL_RIPEMD WOLFSSL_RNG_BANK WOLFSSL_RSA_PSS
        WOLFSSL_SAKKE WOLFSSL_SEP WOLFSSL_SESSIONCERTS WOLFSSL_SHA224 WOLFSSL_SHA3
        WOLFSSL_SHA512 WOLFSSL_SHAKE128 WOLFSSL_SHAKE256 WOLFSSL_SIPHASH WOLFSSL_SRP
        WOLFSSL_SUPPORTED_CURVES WOLFSSL_TLSX WOLFSSL_X963KDF WOLFSSL_XCHACHA)
        default_option(${_o} "yes")
    endforeach()

    list(APPEND WOLFSSL_DEFINITIONS
        "-DHAVE_AES_DECRYPT" "-DHAVE_AES_ECB" "-DWOLFSSL_ALT_NAMES"
        "-DWOLFSSL_ASN_ALL" "-DWOLFSSL_DH_EXTRA" "-DWOLFSSL_HAVE_ISSUER_NAMES"
        "-DWOLFSSL_ECDSA_DETERMINISTIC_K_VARIANT" "-DWC_KDF_NIST_SP_800_56C"
        "-DHAVE_ECC_CDH" "-DHAVE_ECC_KOBLITZ" "-DHAVE_ECC_SECPR2"
        "-DHAVE_ECC_SECPR3" "-DHAVE_ECC_BRAINPOOL" "-DHAVE_FFDHE_2048"
        "-DHAVE_FFDHE_3072" "-DHAVE_COMP_KEY" "-DHAVE_NULL_CIPHER"
        "-DHAVE_SCRYPT" "-DWOLFSSL_AESGCM_STREAM" "-DWOLFSSL_AES_XTS"
        "-DWOLFSSL_AESXTS_STREAM" "-DWC_SRTP_KDF")
    # The Ed25519/Ed448 streaming-verify defines are emitted where those
    # algorithms are resolved, so they only appear with the base algorithm.
endif()

add_option(WOLFSSL_ALL_QUANTUM_CRYPTO
    "Enable all quantum-resistant asymmetric algorithms (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_ALL_QUANTUM_CRYPTO)
    foreach(_o WOLFSSL_MLKEM WOLFSSL_MLDSA WOLFSSL_LMS WOLFSSL_XMSS WOLFSSL_SLHDSA)
        default_option(${_o} "yes")
    endforeach()
endif()

add_option(WOLFSSL_ALL_OSP
    "Enable all OSP meta feature sets (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_ALL_OSP)
    # WOLFSSL_STUNNEL is declared further down but has no block emitting its
    # macro, unlike the other application bundles, so set it here.
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_STUNNEL")

    foreach(_o
        WOLFSSL_TAILSCALE WOLFSSL_WEBSERVER WOLFSSL_SMIME WOLFSSL_OPENSSH
        WOLFSSL_LIGHTY WOLFSSL_NGINX WOLFSSL_OPENVPN WOLFSSL_ASIO
        WOLFSSL_LIBWEBSOCKETS WOLFSSL_STUNNEL WOLFSSL_CURL)
        default_option(${_o} "yes")
    endforeach()
endif()

####################################################
# Application / integration support bundles (parity with configure.ac)
####################################################

add_option("WOLFSSL_OPENSSH" "Enable OpenSSH support (default: disabled)" "no" "yes;no")
if(WOLFSSL_OPENSSH)
    foreach(_o WOLFSSL_AES WOLFSSL_ARC4 WOLFSSL_CURVE25519 WOLFSSL_DES3 WOLFSSL_DSA WOLFSSL_MD5 WOLFSSL_RIPEMD)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DFORTRESS" "-DHAVE_ED25519" "-DHAVE_EX_DATA" "-DOPENSSL_EXTRA" "-DWC_RNG_SEED_CB" "-DWOLFSSL_AES_COUNTER" "-DWOLFSSL_AES_DIRECT" "-DWOLFSSL_ALLOW_RC4" "-DWOLFSSL_ALWAYS_VERIFY_CB" "-DWOLFSSL_BASE16" "-DWOLFSSL_CERT_GEN" "-DWOLFSSL_DER_LOAD" "-DWOLFSSL_ERROR_CODE_OPENSSL" "-DWOLFSSL_KEY_GEN" "-DWOLFSSL_OPENSSH")
endif()

add_option("WOLFSSL_OPENVPN" "Enable OpenVPN support (default: disabled)" "no" "yes;no")
if(WOLFSSL_OPENVPN)
    foreach(_o WOLFSSL_AES WOLFSSL_CRL WOLFSSL_DES3 WOLFSSL_DSA WOLFSSL_MD5 WOLFSSL_OCSP)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_COMP_KEY" "-DHAVE_CRL" "-DHAVE_EX_DATA" "-DHAVE_KEYING_MATERIAL" "-DHAVE_OPENSSL_CMD" "-DOPENSSL_ALL" "-DOPENSSL_EXTRA" "-DSESSION_CERTS" "-DWC_RSA_NO_PADDING" "-DWOLFSSL_AES_COUNTER" "-DWOLFSSL_AES_DIRECT" "-DWOLFSSL_CERT_EXT" "-DWOLFSSL_CERT_GEN" "-DWOLFSSL_CERT_NAME_ALL" "-DWOLFSSL_DES_ECB" "-DWOLFSSL_EITHER_SIDE" "-DWOLFSSL_ERROR_CODE_OPENSSL" "-DWOLFSSL_KEY_GEN" "-DWOLFSSL_OPENVPN" "-DWOLFSSL_TICKET_HAVE_ID")
endif()

add_option("WOLFSSL_NGINX" "Enable nginx support (default: disabled)" "no" "yes;no")
if(WOLFSSL_NGINX)
    foreach(_o WOLFSSL_CRL WOLFSSL_DSA WOLFSSL_MD5 WOLFSSL_OCSP WOLFSSL_OCSPSTAPLING WOLFSSL_OCSPSTAPLING_V2)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_ALPN" "-DHAVE_ANON" "-DHAVE_COMP_KEY" "-DHAVE_CRL" "-DHAVE_EXT_CACHE" "-DHAVE_EX_DATA" "-DHAVE_MAX_FRAGMENT" "-DHAVE_OPENSSL_CMD" "-DHAVE_SESSION_TICKET" "-DHAVE_TRUNCATED_HMAC" "-DHAVE_TRUSTED_CA" "-DKEEP_OUR_CERT" "-DKEEP_PEER_CERT" "-DNO_SESSION_CACHE_REF" "-DOPENSSL_ALL" "-DOPENSSL_COMPATIBLE_DEFAULTS" "-DOPENSSL_EXTRA" "-DSESSION_CERTS" "-DWC_RSA_NO_PADDING" "-DWOLFSSL_ALT_CERT_CHAINS" "-DWOLFSSL_ALWAYS_KEEP_SNI" "-DWOLFSSL_ALWAYS_VERIFY_CB" "-DWOLFSSL_CERT_GEN" "-DWOLFSSL_CERT_NAME_ALL" "-DWOLFSSL_CHECK_ALERT_ON_ERR" "-DWOLFSSL_EITHER_SIDE" "-DWOLFSSL_ERROR_CODE_OPENSSL" "-DWOLFSSL_KEY_GEN" "-DWOLFSSL_NGINX" "-DWOLFSSL_PRIORITIZE_PSK" "-DWOLFSSL_SIGNER_DER_CERT" "-DWOLFSSL_TICKET_HAVE_ID" "-DWOLFSSL_TLS13_NO_PEEK_HANDSHAKE_DONE" "-DWOLFSSL_TRUST_PEER_CERT")
endif()

add_option("WOLFSSL_HAPROXY" "Enable HAProxy support (default: disabled)" "no" "yes;no")
if(WOLFSSL_HAPROXY)
    foreach(_o WOLFSSL_CRL WOLFSSL_MD5 WOLFSSL_OCSP WOLFSSL_OCSPSTAPLING WOLFSSL_OCSPSTAPLING_V2 WOLFSSL_OLD_TLS)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DFP_MAX_BITS=16384" "-DHAVE_ALPN" "-DHAVE_ANON" "-DHAVE_COMP_KEY" "-DHAVE_CRL" "-DHAVE_EXT_CACHE" "-DHAVE_EX_DATA" "-DHAVE_MAX_FRAGMENT" "-DHAVE_OPENSSL_CMD" "-DHAVE_SECURE_RENEGOTIATION" "-DHAVE_SESSION_TICKET" "-DHAVE_TRUNCATED_HMAC" "-DHAVE_TRUSTED_CA" "-DKEEP_OUR_CERT" "-DKEEP_PEER_CERT" "-DNO_SESSION_CACHE_REF" "-DOPENSSL_ALL" "-DOPENSSL_COMPATIBLE_DEFAULTS" "-DOPENSSL_EXTRA" "-DRSA_MAX_SIZE=8192" "-DSESSION_CERTS" "-DSP_INT_BITS=8192" "-DWC_RSA_NO_PADDING" "-DWOLFSSL_ALLOW_SSLV3" "-DWOLFSSL_ALT_CERT_CHAINS" "-DWOLFSSL_ALWAYS_KEEP_SNI" "-DWOLFSSL_ALWAYS_VERIFY_CB" "-DWOLFSSL_CERT_GEN" "-DWOLFSSL_CERT_NAME_ALL" "-DWOLFSSL_CERT_REQ" "-DWOLFSSL_CHECK_ALERT_ON_ERR" "-DWOLFSSL_EITHER_SIDE" "-DWOLFSSL_ERROR_CODE_OPENSSL" "-DWOLFSSL_HAPROXY" "-DWOLFSSL_KEEP_RNG_SEED_FD_OPEN" "-DWOLFSSL_KEY_GEN" "-DWOLFSSL_PRIORITIZE_PSK" "-DWOLFSSL_SIGNER_DER_CERT" "-DWOLFSSL_TICKET_HAVE_ID" "-DWOLFSSL_TLS13_NO_PEEK_HANDSHAKE_DONE" "-DWOLFSSL_TRUST_PEER_CERT")
endif()

# Note: no -DSINGLE_THREADED here.  configure.ac's --enable-lighty does not
# set it, and defining it makes the whole library non-thread-safe rather
# than just the lighttpd integration -- which surfaced when WOLFSSL_ALL_OSP
# started enabling this bundle.
add_option("WOLFSSL_LIGHTY" "Enable lighttpd/lighty support (default: disabled)" "no" "yes;no")
if(WOLFSSL_LIGHTY)
    foreach(_o WOLFSSL_CRL WOLFSSL_MD5 WOLFSSL_OCSP WOLFSSL_OCSPSTAPLING WOLFSSL_OCSPSTAPLING_V2)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_ALPN" "-DHAVE_CRL" "-DHAVE_EXT_CACHE" "-DHAVE_EX_DATA" "-DHAVE_LIGHTY" "-DHAVE_MAX_FRAGMENT" "-DHAVE_OPENSSL_CMD" "-DHAVE_SESSION_TICKET" "-DHAVE_TRUNCATED_HMAC" "-DHAVE_TRUSTED_CA" "-DHAVE_WOLFSSL_SSL_H=1" "-DKEEP_OUR_CERT" "-DKEEP_PEER_CERT" "-DOPENSSL_ALL" "-DOPENSSL_EXTRA" "-DOPENSSL_NO_COMP" "-DOPENSSL_NO_SSL2" "-DOPENSSL_NO_SSL3" "-DSESSION_CERTS" "-DWOLFSSL_ALWAYS_KEEP_SNI" "-DWOLFSSL_ALWAYS_VERIFY_CB" "-DWOLFSSL_CERT_GEN" "-DWOLFSSL_ENCRYPTED_KEYS" "-DWOLFSSL_KEY_GEN")
endif()

add_option("WOLFSSL_WPAS" "Enable wpa_supplicant support (default: disabled)" "no" "yes;no")
if(WOLFSSL_WPAS)
    foreach(_o WOLFSSL_AES WOLFSSL_ARC4 WOLFSSL_CRL WOLFSSL_DES3 WOLFSSL_DSA WOLFSSL_MD4 WOLFSSL_MD5 WOLFSSL_OCSP WOLFSSL_OCSPSTAPLING WOLFSSL_OCSPSTAPLING_V2)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DATOMIC_USER" "-DHAVE_AES_KEYWRAP" "-DHAVE_ANON" "-DHAVE_COMP_KEY" "-DHAVE_CRL" "-DHAVE_EXT_CACHE" "-DHAVE_EX_DATA" "-DHAVE_KEYING_MATERIAL" "-DHAVE_MAX_FRAGMENT" "-DHAVE_OPENSSL_CMD" "-DHAVE_SECRET_CALLBACK" "-DHAVE_SESSION_TICKET" "-DHAVE_STUNNEL" "-DHAVE_TRUNCATED_HMAC" "-DKEEP_OUR_CERT" "-DKEEP_PEER_CERT" "-DNO_SESSION_CACHE_REF" "-DOPENSSL_COMPATIBLE_DEFAULTS" "-DOPENSSL_EXTRA" "-DOPENSSL_EXTRA_X509_SMALL" "-DSESSION_CERTS" "-DWC_CTC_NAME_SIZE=128" "-DWOLFSSL_AES_DIRECT" "-DWOLFSSL_ALLOW_RC4" "-DWOLFSSL_ALT_CERT_CHAINS" "-DWOLFSSL_ALWAYS_KEEP_SNI" "-DWOLFSSL_ALWAYS_VERIFY_CB" "-DWOLFSSL_CERT_EXT" "-DWOLFSSL_CERT_GEN" "-DWOLFSSL_CHECK_ALERT_ON_ERR" "-DWOLFSSL_CMAC" "-DWOLFSSL_DER_LOAD" "-DWOLFSSL_DES_ECB" "-DWOLFSSL_EITHER_SIDE" "-DWOLFSSL_ENCRYPTED_KEYS" "-DWOLFSSL_KEY_GEN" "-DWOLFSSL_PRIORITIZE_PSK" "-DWOLFSSL_PUBLIC_ECC_ADD_DBL" "-DWOLFSSL_PUBLIC_MP" "-DWOLFSSL_SIGNER_DER_CERT" "-DWOLFSSL_TICKET_HAVE_ID" "-DWOLFSSL_TLS13_NO_PEEK_HANDSHAKE_DONE" "-DWOLFSSL_TRUST_PEER_CERT" "-DWOLFSSL_VALIDATE_ECC_IMPORT" "-DWOLFSSL_WPAS")
endif()

add_option("WOLFSSL_OPENLDAP" "Enable OpenLDAP support (default: disabled)" "no" "yes;no")
if(WOLFSSL_OPENLDAP)
    foreach(_o WOLFSSL_MD5 WOLFSSL_OCSP)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_COMP_KEY" "-DHAVE_OPENSSL_CMD" "-DOPENSSL_ALL" "-DOPENSSL_EXTRA" "-DWC_RSA_NO_PADDING" "-DWOLFSSL_CERT_GEN" "-DWOLFSSL_CERT_NAME_ALL" "-DWOLFSSL_EITHER_SIDE" "-DWOLFSSL_ERROR_CODE_OPENSSL" "-DWOLFSSL_SIGNER_DER_CERT" "-DWOLFSSL_TICKET_HAVE_ID")
endif()

add_option("WOLFSSL_NETSNMP" "Enable net-snmp support (default: disabled)" "no" "yes;no")
if(WOLFSSL_NETSNMP)
    foreach(_o WOLFSSL_CRL WOLFSSL_DES3 WOLFSSL_DTLS WOLFSSL_MD5 WOLFSSL_OCSP)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_COMP_KEY" "-DHAVE_CRL" "-DHAVE_EX_DATA" "-DHAVE_OPENSSL_CMD" "-DOPENSSL_ALL" "-DOPENSSL_EXTRA" "-DSESSION_CERTS" "-DWC_RSA_NO_PADDING" "-DWOLFSSL_AES_CFB" "-DWOLFSSL_CERT_NAME_ALL" "-DWOLFSSL_EITHER_SIDE" "-DWOLFSSL_ERROR_CODE_OPENSSL" "-DWOLFSSL_TICKET_HAVE_ID")
endif()

add_option("WOLFSSL_HITCH" "Enable Hitch support (default: disabled)" "no" "yes;no")
if(WOLFSSL_HITCH)
    foreach(_o WOLFSSL_MD5 WOLFSSL_OCSP)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_ALPN" "-DHAVE_COMP_KEY" "-DHAVE_EX_DATA" "-DHAVE_OPENSSL_CMD" "-DNO_SESSION_CACHE_REF" "-DOPENSSL_ALL" "-DOPENSSL_COMPATIBLE_DEFAULTS" "-DOPENSSL_EXTRA" "-DSESSION_CERTS" "-DWC_RSA_NO_PADDING" "-DWOLFSSL_ALT_CERT_CHAINS" "-DWOLFSSL_CERT_GEN" "-DWOLFSSL_CERT_NAME_ALL" "-DWOLFSSL_CHECK_ALERT_ON_ERR" "-DWOLFSSL_CIPHER_INTERNALNAME" "-DWOLFSSL_EITHER_SIDE" "-DWOLFSSL_ENCRYPTED_KEYS" "-DWOLFSSL_ERROR_CODE_OPENSSL" "-DWOLFSSL_HITCH" "-DWOLFSSL_KEY_GEN" "-DWOLFSSL_PRIORITIZE_PSK" "-DWOLFSSL_SIGNER_DER_CERT" "-DWOLFSSL_TICKET_HAVE_ID" "-DWOLFSSL_TLS13_NO_PEEK_HANDSHAKE_DONE" "-DWOLFSSL_TRUST_PEER_CERT")
endif()

add_option("WOLFSSL_MEMCACHED" "Enable Memcached support (default: disabled)" "no" "yes;no")
if(WOLFSSL_MEMCACHED)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_EXT_CACHE" "-DHAVE_MEMCACHED" "-DWOLFSSL_SESSION_ID_CTX")
endif()

add_option("WOLFSSL_RSYSLOG" "Enable rsyslog support (default: disabled)" "no" "yes;no")
if(WOLFSSL_RSYSLOG)
    foreach(_o WOLFSSL_MD5 WOLFSSL_OCSP)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_ANON" "-DHAVE_COMP_KEY" "-DHAVE_EX_DATA" "-DHAVE_OPENSSL_CMD" "-DNO_SESSION_CACHE_REF" "-DOPENSSL_ALL" "-DOPENSSL_COMPATIBLE_DEFAULTS" "-DOPENSSL_EXTRA" "-DWC_RSA_NO_PADDING" "-DWOLFSSL_ALT_CERT_CHAINS" "-DWOLFSSL_CERT_NAME_ALL" "-DWOLFSSL_CHECK_ALERT_ON_ERR" "-DWOLFSSL_EITHER_SIDE" "-DWOLFSSL_ERROR_CODE_OPENSSL" "-DWOLFSSL_PRIORITIZE_PSK" "-DWOLFSSL_RSYSLOG" "-DWOLFSSL_TICKET_HAVE_ID" "-DWOLFSSL_TLS13_NO_PEEK_HANDSHAKE_DONE" "-DWOLFSSL_TRUST_PEER_CERT")
endif()

add_option("WOLFSSL_BIND" "Enable BIND DNS support (default: disabled)" "no" "yes;no")
if(WOLFSSL_BIND)
    foreach(_o WOLFSSL_AES WOLFSSL_DSA WOLFSSL_MD5 WOLFSSL_OCSP)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_AES_ECB" "-DHAVE_ALPN" "-DHAVE_COMP_KEY" "-DHAVE_OPENSSL_CMD" "-DNO_SESSION_CACHE_REF" "-DOPENSSL_ALL" "-DOPENSSL_COMPATIBLE_DEFAULTS" "-DOPENSSL_EXTRA" "-DWC_RSA_NO_PADDING" "-DWOLFSSL_AES_DIRECT" "-DWOLFSSL_ALT_CERT_CHAINS" "-DWOLFSSL_BIND" "-DWOLFSSL_CERT_GEN" "-DWOLFSSL_CERT_NAME_ALL" "-DWOLFSSL_CHECK_ALERT_ON_ERR" "-DWOLFSSL_DES_ECB" "-DWOLFSSL_DSA_768_MODULUS" "-DWOLFSSL_EITHER_SIDE" "-DWOLFSSL_ERROR_CODE_OPENSSL" "-DWOLFSSL_KEY_GEN" "-DWOLFSSL_PRIORITIZE_PSK" "-DWOLFSSL_TICKET_HAVE_ID" "-DWOLFSSL_TLS13_NO_PEEK_HANDSHAKE_DONE" "-DWOLFSSL_TRUST_PEER_CERT")
endif()

add_option("WOLFSSL_NTP" "Enable ntp support (default: disabled)" "no" "yes;no")
if(WOLFSSL_NTP)
    foreach(_o WOLFSSL_AES WOLFSSL_DSA WOLFSSL_MD5 WOLFSSL_OCSP)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_COMP_KEY" "-DHAVE_OPENSSL_CMD" "-DOPENSSL_ALL" "-DOPENSSL_EXTRA" "-DWC_RSA_NO_PADDING" "-DWOLFSSL_AES_DIRECT" "-DWOLFSSL_CERT_GEN" "-DWOLFSSL_CERT_NAME_ALL" "-DWOLFSSL_CMAC" "-DWOLFSSL_EITHER_SIDE" "-DWOLFSSL_ERROR_CODE_OPENSSL" "-DWOLFSSL_KEY_GEN" "-DWOLFSSL_TICKET_HAVE_ID")
endif()

add_option("WOLFSSL_LIBSSH2" "Enable libssh2 support (default: disabled)" "no" "yes;no")
if(WOLFSSL_LIBSSH2)
    foreach(_o WOLFSSL_AES WOLFSSL_DES3 WOLFSSL_DSA WOLFSSL_MD5)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DOPENSSL_EXTRA" "-DWOLFSSL_AES_COUNTER" "-DWOLFSSL_AES_DIRECT" "-DWOLFSSL_KEY_GEN")
endif()

add_option("WOLFSSL_STRONGSWAN" "Enable strongSwan support (default: disabled)" "no" "yes;no")
if(WOLFSSL_STRONGSWAN)
    foreach(_o WOLFSSL_CRL WOLFSSL_DES3 WOLFSSL_DTLS WOLFSSL_MD5 WOLFSSL_OCSP)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_COMP_KEY" "-DHAVE_CRL" "-DHAVE_EX_DATA" "-DHAVE_OPENSSL_CMD" "-DOPENSSL_ALL" "-DOPENSSL_EXTRA" "-DSESSION_CERTS" "-DWC_RSA_NO_PADDING" "-DWOLFSSL_CERT_EXT" "-DWOLFSSL_CERT_GEN" "-DWOLFSSL_CERT_NAME_ALL" "-DWOLFSSL_CERT_REQ" "-DWOLFSSL_DES_ECB" "-DWOLFSSL_EITHER_SIDE" "-DWOLFSSL_ERROR_CODE_OPENSSL" "-DWOLFSSL_KEY_GEN" "-DWOLFSSL_LOG_PRINTF" "-DWOLFSSL_PUBLIC_MP" "-DWOLFSSL_TICKET_HAVE_ID")
endif()

add_option("WOLFSSL_QT" "Enable Qt support (default: disabled)" "no" "yes;no")
if(WOLFSSL_QT)
    foreach(_o WOLFSSL_ARC4 WOLFSSL_DES3 WOLFSSL_DSA WOLFSSL_MD5 WOLFSSL_OCSP WOLFSSL_OLD_TLS)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_ECC_BRAINPOOL" "-DHAVE_ECC_KOBLITZ" "-DHAVE_ECC_SECPR2" "-DHAVE_ECC_SECPR3" "-DHAVE_EX_DATA" "-DHAVE_OPENSSL_CMD" "-DNO_OLD_MD5_NAME" "-DNO_OLD_RNGNAME" "-DNO_OLD_SHA_NAMES" "-DNO_OLD_SSL_NAMES" "-DNO_OLD_WC_NAMES" "-DOPENSSL_ALL" "-DOPENSSL_EXTRA" "-DOPENSSL_NO_SSL2" "-DSESSION_CERTS" "-DWC_RSA_NO_PADDING" "-DWOLFSSL_ALLOW_RC4" "-DWOLFSSL_ALLOW_SSLV3" "-DWOLFSSL_ALLOW_TLSV10" "-DWOLFSSL_CERT_EXT" "-DWOLFSSL_CERT_GEN" "-DWOLFSSL_CERT_NAME_ALL" "-DWOLFSSL_CUSTOM_CURVES" "-DWOLFSSL_EITHER_SIDE" "-DWOLFSSL_ENCRYPTED_KEYS" "-DWOLFSSL_ERROR_CODE_OPENSSL" "-DWOLFSSL_KEY_GEN" "-DWOLFSSL_QT" "-DWOLFSSL_TICKET_HAVE_ID")
endif()

add_option("WOLFSSL_APACHE_HTTPD" "Enable Apache httpd support (default: disabled)" "no" "yes;no")
if(WOLFSSL_APACHE_HTTPD)
    foreach(_o WOLFSSL_CRL WOLFSSL_OCSP)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_ALPN" "-DHAVE_CRL" "-DHAVE_EX_DATA" "-DHAVE_OPENSSL_CMD" "-DHAVE_SECURE_RENEGOTIATION" "-DNO_SESSION_CACHE_REF" "-DOPENSSL_ALL" "-DOPENSSL_COMPATIBLE_DEFAULTS" "-DOPENSSL_EXTRA" "-DOPENSSL_NO_COMP" "-DOPENSSL_NO_SSL2" "-DOPENSSL_NO_SSL3" "-DSESSION_CERTS" "-DWC_RSA_NO_PADDING" "-DWOLFSSL_ALT_CERT_CHAINS" "-DWOLFSSL_ALWAYS_KEEP_SNI" "-DWOLFSSL_APACHE_HTTPD" "-DWOLFSSL_CERT_EXT" "-DWOLFSSL_CERT_GEN" "-DWOLFSSL_CERT_NAME_ALL" "-DWOLFSSL_CERT_REQ" "-DWOLFSSL_CHECK_ALERT_ON_ERR" "-DWOLFSSL_EITHER_SIDE" "-DWOLFSSL_ENCRYPTED_KEYS" "-DWOLFSSL_ERROR_CODE_OPENSSL" "-DWOLFSSL_NO_OCSP_ISSUER_CHECK" "-DWOLFSSL_PRIORITIZE_PSK" "-DWOLFSSL_SIGNER_DER_CERT" "-DWOLFSSL_TICKET_HAVE_ID" "-DWOLFSSL_TLS13_NO_PEEK_HANDSHAKE_DONE" "-DWOLFSSL_TRUST_PEER_CERT")
endif()

add_option("WOLFSSL_JNI" "Enable wolfSSL JNI support (default: disabled)" "no" "yes;no")
if(WOLFSSL_JNI)
    foreach(_o WOLFSSL_AES WOLFSSL_CRL WOLFSSL_CRL_MONITOR WOLFSSL_DTLS WOLFSSL_DTLS13 WOLFSSL_OCSP WOLFSSL_PKCALLBACKS)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DATOMIC_USER" "-DHAVE_ALPN" "-DHAVE_CRL" "-DHAVE_CTS" "-DHAVE_EX_DATA" "-DHAVE_OPENSSL_CMD" "-DKEEP_PEER_CERT" "-DNO_ERROR_QUEUE" "-DOPENSSL_ALL" "-DOPENSSL_EXTRA" "-DPERSIST_CERT_CACHE" "-DPERSIST_SESSION_CACHE" "-DSESSION_CERTS" "-DWC_RSA_NO_PADDING" "-DWOLFSSL_AES_DIRECT" "-DWOLFSSL_ALT_CERT_CHAINS" "-DWOLFSSL_ALT_NAMES" "-DWOLFSSL_ALWAYS_KEEP_SNI" "-DWOLFSSL_ALWAYS_VERIFY_CB" "-DWOLFSSL_CERT_EXT" "-DWOLFSSL_CERT_GEN" "-DWOLFSSL_CERT_NAME_ALL" "-DWOLFSSL_CERT_REQ" "-DWOLFSSL_DTLS_CH_FRAG" "-DWOLFSSL_DTLS_DROP_STATS" "-DWOLFSSL_DTLS_MTU" "-DWOLFSSL_EITHER_SIDE" "-DWOLFSSL_ENCRYPTED_KEYS" "-DWOLFSSL_ERROR_CODE_OPENSSL" "-DWOLFSSL_JNI" "-DWOLFSSL_KEY_GEN" "-DWOLFSSL_PUBLIC_MP" "-DWOLFSSL_SEND_HRR_COOKIE" "-DWOLFSSL_TICKET_HAVE_ID" "-DWOLFSSL_TLS13_MIDDLEBOX_COMPAT")
endif()

add_option("WOLFSSL_WOLFCLU" "Enable wolfCLU support (default: disabled)" "no" "yes;no")
if(WOLFSSL_WOLFCLU)
    foreach(_o WOLFSSL_AES WOLFSSL_DES3 WOLFSSL_MD5 WOLFSSL_OCSP WOLFSSL_PKCS7)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_AES_KEYWRAP" "-DHAVE_ED25519" "-DHAVE_OCSP_RESPONDER" "-DHAVE_OID_ENCODING" "-DHAVE_OPENSSL_CMD" "-DHAVE_X963_KDF" "-DOPENSSL_ALL" "-DOPENSSL_EXTRA" "-DWC_RSA_NO_PADDING" "-DWC_SIG_MIN_HASH_TYPE=WC_HASH_TYPE_MD5" "-DWOLFSSL_AES_COUNTER" "-DWOLFSSL_AES_DIRECT" "-DWOLFSSL_ALT_NAMES" "-DWOLFSSL_CERT_EXT" "-DWOLFSSL_CERT_GEN" "-DWOLFSSL_CERT_NAME_ALL" "-DWOLFSSL_CERT_REQ" "-DWOLFSSL_EITHER_SIDE" "-DWOLFSSL_ERROR_CODE_OPENSSL" "-DWOLFSSL_KEY_GEN" "-DWOLFSSL_NO_ASN_STRICT" "-DWOLFSSL_TICKET_HAVE_ID")
endif()

add_option("WOLFSSL_SBLIM_SFCB" "Enable SBLIM SFCB support (default: disabled)" "no" "yes;no")
if(WOLFSSL_SBLIM_SFCB)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_SBLIM_SFCB" "-DOPENSSL_EXTRA" "-DWOLFSSL_CERT_GEN" "-DWOLFSSL_ENCRYPTED_KEYS" "-DWOLFSSL_SIGNER_DER_CERT")
endif()

add_option("WOLFSSL_TAILSCALE" "Enable Tailscale support (default: disabled)" "no" "yes;no")
if(WOLFSSL_TAILSCALE)
    foreach(_o WOLFSSL_MD5 WOLFSSL_OCSP)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_ALPN" "-DHAVE_COMP_KEY" "-DHAVE_OPENSSL_CMD" "-DOPENSSL_ALL" "-DOPENSSL_EXTRA" "-DSESSION_CERTS" "-DWC_CTC_NAME_SIZE=128" "-DWC_RSA_NO_PADDING" "-DWOLFSSL_ACME_OID" "-DWOLFSSL_AESGCM_STREAM" "-DWOLFSSL_ALWAYS_KEEP_SNI" "-DWOLFSSL_BASE16" "-DWOLFSSL_CERT_EXT" "-DWOLFSSL_CERT_GEN" "-DWOLFSSL_CERT_NAME_ALL" "-DWOLFSSL_CERT_REQ" "-DWOLFSSL_CERT_SETUP_CB" "-DWOLFSSL_EITHER_SIDE" "-DWOLFSSL_ERROR_CODE_OPENSSL" "-DWOLFSSL_NO_INIT_CTX_KEY" "-DWOLFSSL_PUBLIC_MP" "-DWOLFSSL_TICKET_HAVE_ID")
endif()

add_option("WOLFSSL_CHRONY" "Enable chrony support (default: disabled)" "no" "yes;no")
if(WOLFSSL_CHRONY)
    foreach(_o WOLFSSL_AES WOLFSSL_MD5 WOLFSSL_OCSP)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_ALPN" "-DHAVE_COMP_KEY" "-DHAVE_ED25519" "-DHAVE_KEYING_MATERIAL" "-DHAVE_MAX_FRAGMENT" "-DHAVE_OPENSSL_CMD" "-DHAVE_TRUNCATED_HMAC" "-DHAVE_TRUSTED_CA" "-DOPENSSL_ALL" "-DOPENSSL_EXTRA" "-DWC_RSA_NO_PADDING" "-DWOLFSSL_AES_COUNTER" "-DWOLFSSL_AES_DIRECT" "-DWOLFSSL_AES_SIV" "-DWOLFSSL_ALWAYS_KEEP_SNI" "-DWOLFSSL_CERT_GEN" "-DWOLFSSL_CERT_NAME_ALL" "-DWOLFSSL_CMAC" "-DWOLFSSL_EITHER_SIDE" "-DWOLFSSL_ERROR_CODE_OPENSSL" "-DWOLFSSL_TICKET_HAVE_ID")
endif()

add_option("WOLFSSL_LIBEST" "Enable libest support (default: disabled)" "no" "yes;no")
if(WOLFSSL_LIBEST)
    foreach(_o WOLFSSL_AES WOLFSSL_CRL WOLFSSL_OCSP WOLFSSL_PKCS7 WOLFSSL_SRP)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_AES_KEYWRAP" "-DHAVE_CRL" "-DHAVE_EX_DATA" "-DHAVE_LIBEST" "-DHAVE_OPENSSL_CMD" "-DHAVE_X963_KDF" "-DOPENSSL_ALL" "-DOPENSSL_EXTRA" "-DSESSION_CERTS" "-DWC_RSA_NO_PADDING" "-DWOLFSSL_AES_DIRECT" "-DWOLFSSL_ALT_NAMES" "-DWOLFSSL_CERT_EXT" "-DWOLFSSL_CERT_GEN" "-DWOLFSSL_CERT_NAME_ALL" "-DWOLFSSL_CERT_REQ" "-DWOLFSSL_EITHER_SIDE" "-DWOLFSSL_ENCRYPTED_KEYS" "-DWOLFSSL_ERROR_CODE_OPENSSL" "-DWOLFSSL_KEY_GEN" "-DWOLFSSL_PSS_SALT_LEN_DISCOVER" "-DWOLFSSL_TICKET_HAVE_ID")
endif()

add_option("WOLFSSL_OPENRESTY" "Enable OpenResty support (default: disabled)" "no" "yes;no")
if(WOLFSSL_OPENRESTY)
    foreach(_o WOLFSSL_CRL WOLFSSL_DSA WOLFSSL_MD5 WOLFSSL_OCSP WOLFSSL_OCSPSTAPLING WOLFSSL_OCSPSTAPLING_V2)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_ALPN" "-DHAVE_ANON" "-DHAVE_COMP_KEY" "-DHAVE_CRL" "-DHAVE_EXT_CACHE" "-DHAVE_EX_DATA" "-DHAVE_MAX_FRAGMENT" "-DHAVE_OPENSSL_CMD" "-DHAVE_SESSION_TICKET" "-DHAVE_TRUNCATED_HMAC" "-DHAVE_TRUSTED_CA" "-DKEEP_OUR_CERT" "-DKEEP_PEER_CERT" "-DNO_SESSION_CACHE_REF" "-DOPENSSL_ALL" "-DOPENSSL_COMPATIBLE_DEFAULTS" "-DOPENSSL_EXTRA" "-DSESSION_CERTS" "-DWC_RSA_NO_PADDING" "-DWOLFSSL_ALT_CERT_CHAINS" "-DWOLFSSL_ALWAYS_KEEP_SNI" "-DWOLFSSL_ALWAYS_VERIFY_CB" "-DWOLFSSL_CERT_GEN" "-DWOLFSSL_CERT_NAME_ALL" "-DWOLFSSL_CHECK_ALERT_ON_ERR" "-DWOLFSSL_EITHER_SIDE" "-DWOLFSSL_ERROR_CODE_OPENSSL" "-DWOLFSSL_KEY_GEN" "-DWOLFSSL_NGINX" "-DWOLFSSL_PRIORITIZE_PSK" "-DWOLFSSL_SIGNER_DER_CERT" "-DWOLFSSL_TICKET_HAVE_ID" "-DWOLFSSL_TLS13_NO_PEEK_HANDSHAKE_DONE" "-DWOLFSSL_TRUST_PEER_CERT")
endif()

add_option("WOLFSSL_LIBWEBSOCKETS" "Enable libwebsockets support (default: disabled)" "no" "yes;no")
if(WOLFSSL_LIBWEBSOCKETS)
    foreach(_o WOLFSSL_MD5 WOLFSSL_OCSP)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_COMP_KEY" "-DHAVE_EX_DATA" "-DHAVE_OPENSSL_CMD" "-DOPENSSL_ALL" "-DOPENSSL_EXTRA" "-DOPENSSL_NO_EC" "-DWC_RSA_NO_PADDING" "-DWOLFSSL_CERT_NAME_ALL" "-DWOLFSSL_EITHER_SIDE" "-DWOLFSSL_ERROR_CODE_OPENSSL" "-DWOLFSSL_LIBWEBSOCKETS" "-DWOLFSSL_TICKET_HAVE_ID")
endif()

add_option("WOLFSSL_FORTRESS" "Enable wolfSSL fortress build (default: disabled)" "no" "yes;no")
if(WOLFSSL_FORTRESS)
    foreach(_o WOLFSSL_AES WOLFSSL_MD5)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DFORTRESS" "-DOPENSSL_EXTRA" "-DWOLFSSL_AES_COUNTER" "-DWOLFSSL_AES_DIRECT" "-DWOLFSSL_ALWAYS_VERIFY_CB" "-DWOLFSSL_DER_LOAD" "-DWOLFSSL_KEY_GEN")
endif()

add_option("WOLFSSL_BUMP" "Enable SSL bump support (default: disabled)" "no" "yes;no")
if(WOLFSSL_BUMP)
    foreach(_o WOLFSSL_MD2 WOLFSSL_MD5)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DFP_MAX_BITS=8192" "-DHUGE_SESSION_CACHE" "-DLARGE_STATIC_BUFFERS" "-DOPENSSL_EXTRA" "-DRSA_MAX_SIZE=4096" "-DSP_INT_BITS=4096" "-DWOLFSSL_ALT_NAMES" "-DWOLFSSL_CERT_GEN" "-DWOLFSSL_DER_LOAD" "-DWOLFSSL_KEY_GEN" "-DWOLFSSL_TEST_CERT")
endif()

add_option("WOLFSSL_KRB" "Enable Kerberos 5 support (default: disabled)" "no" "yes;no")
if(WOLFSSL_KRB)
    foreach(_o WOLFSSL_AES WOLFSSL_ARC4 WOLFSSL_CRL WOLFSSL_DES3 WOLFSSL_MD4 WOLFSSL_MD5 WOLFSSL_OCSP WOLFSSL_PKCS7)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_AES_KEYWRAP" "-DHAVE_COMP_KEY" "-DHAVE_CRL" "-DHAVE_EX_DATA" "-DHAVE_OPENSSL_CMD" "-DHAVE_X963_KDF" "-DOPENSSL_ALL" "-DOPENSSL_EXTRA" "-DWC_RSA_NO_PADDING" "-DWOLFSSL_AES_DIRECT" "-DWOLFSSL_ALLOW_RC4" "-DWOLFSSL_CERT_NAME_ALL" "-DWOLFSSL_DES_ECB" "-DWOLFSSL_EITHER_SIDE" "-DWOLFSSL_ERROR_CODE_OPENSSL" "-DWOLFSSL_KRB" "-DWOLFSSL_TICKET_HAVE_ID")
endif()

add_option("WOLFSSL_SMIME" "Enable S/MIME support (default: disabled)" "no" "yes;no")
if(WOLFSSL_SMIME)
    foreach(_o WOLFSSL_AES WOLFSSL_MD5 WOLFSSL_OCSP WOLFSSL_PKCS7)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_AES_KEYWRAP" "-DHAVE_COMP_KEY" "-DHAVE_OPENSSL_CMD" "-DHAVE_SMIME" "-DHAVE_X963_KDF" "-DOPENSSL_ALL" "-DOPENSSL_EXTRA" "-DWC_RSA_NO_PADDING" "-DWOLFSSL_AES_DIRECT" "-DWOLFSSL_CERT_NAME_ALL" "-DWOLFSSL_EITHER_SIDE" "-DWOLFSSL_ERROR_CODE_OPENSSL" "-DWOLFSSL_TICKET_HAVE_ID")
endif()

add_option("WOLFSSL_SCEP" "Enable wolfSCEP support (default: disabled)" "no" "yes;no")
if(WOLFSSL_SCEP)
    foreach(_o WOLFSSL_AES WOLFSSL_PKCS7)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_AES_KEYWRAP" "-DHAVE_X963_KDF" "-DWOLFSSL_AES_DIRECT" "-DWOLFSSL_CERT_EXT" "-DWOLFSSL_CERT_GEN" "-DWOLFSSL_CERT_REQ" "-DWOLFSSL_HAVE_WOLFSCEP" "-DWOLFSSL_KEY_GEN")
endif()

add_option("WOLFSSL_WPAS_DPP" "Enable wpa_supplicant DPP support (default: disabled)" "no" "yes;no")
if(WOLFSSL_WPAS_DPP)
    foreach(_o WOLFSSL_AES WOLFSSL_ARC4 WOLFSSL_CRL WOLFSSL_DES3 WOLFSSL_DSA WOLFSSL_MD4 WOLFSSL_MD5 WOLFSSL_OCSP WOLFSSL_OCSPSTAPLING WOLFSSL_OCSPSTAPLING_V2 WOLFSSL_PKCS7)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DATOMIC_USER" "-DHAVE_AES_KEYWRAP" "-DHAVE_ANON" "-DHAVE_COMP_KEY" "-DHAVE_CRL" "-DHAVE_ECC_BRAINPOOL" "-DHAVE_ECC_CDH" "-DHAVE_ECC_KOBLITZ" "-DHAVE_ECC_SECPR2" "-DHAVE_ECC_SECPR3" "-DHAVE_EXT_CACHE" "-DHAVE_EX_DATA" "-DHAVE_KEYING_MATERIAL" "-DHAVE_MAX_FRAGMENT" "-DHAVE_OPENSSL_CMD" "-DHAVE_SECRET_CALLBACK" "-DHAVE_SESSION_TICKET" "-DHAVE_STUNNEL" "-DHAVE_TRUNCATED_HMAC" "-DHAVE_X963_KDF" "-DKEEP_OUR_CERT" "-DKEEP_PEER_CERT" "-DNO_SESSION_CACHE_REF" "-DOPENSSL_ALL" "-DOPENSSL_COMPATIBLE_DEFAULTS" "-DOPENSSL_EXTRA" "-DOPENSSL_EXTRA_X509_SMALL" "-DSESSION_CERTS" "-DWC_CTC_NAME_SIZE=128" "-DWC_RSA_NO_PADDING" "-DWOLFSSL_AES_DIRECT" "-DWOLFSSL_ALLOW_RC4" "-DWOLFSSL_ALT_CERT_CHAINS" "-DWOLFSSL_ALWAYS_KEEP_SNI" "-DWOLFSSL_ALWAYS_VERIFY_CB" "-DWOLFSSL_CERT_EXT" "-DWOLFSSL_CERT_GEN" "-DWOLFSSL_CERT_NAME_ALL" "-DWOLFSSL_CERT_REQ" "-DWOLFSSL_CHECK_ALERT_ON_ERR" "-DWOLFSSL_CMAC" "-DWOLFSSL_CUSTOM_CURVES" "-DWOLFSSL_DER_LOAD" "-DWOLFSSL_DES_ECB" "-DWOLFSSL_EITHER_SIDE" "-DWOLFSSL_ENCRYPTED_KEYS" "-DWOLFSSL_ERROR_CODE_OPENSSL" "-DWOLFSSL_KEY_GEN" "-DWOLFSSL_PRIORITIZE_PSK" "-DWOLFSSL_PUBLIC_ECC_ADD_DBL" "-DWOLFSSL_PUBLIC_MP" "-DWOLFSSL_SIGNER_DER_CERT" "-DWOLFSSL_TICKET_HAVE_ID" "-DWOLFSSL_TLS13_NO_PEEK_HANDSHAKE_DONE" "-DWOLFSSL_TRUST_PEER_CERT" "-DWOLFSSL_VALIDATE_ECC_IMPORT" "-DWOLFSSL_WPAS")
endif()

add_option("WOLFSSL_QT_TEST" "Enable Qt test support (default: disabled)" "no" "yes;no")
if(WOLFSSL_QT_TEST)
    list(APPEND WOLFSSL_DEFINITIONS "-DOPENSSL_NO_SSL3" "-DWOLFSSL_STATIC_PSK" "-DWOLFSSL_STATIC_RSA")
endif()

add_option("WOLFSSL_SIGNAL" "Enable Signal Protocol support (default: disabled)" "no" "yes;no")
if(WOLFSSL_SIGNAL)
    foreach(_o WOLFSSL_AES)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_ALPN" "-DHAVE_MAX_FRAGMENT" "-DHAVE_TRUNCATED_HMAC" "-DHAVE_TRUSTED_CA" "-DOPENSSL_EXTRA" "-DWOLFSSL_AES_COUNTER" "-DWOLFSSL_AES_DIRECT" "-DWOLFSSL_ENCRYPTED_KEYS" "-DWOLFSSL_SIGNAL")
endif()

add_option("WOLFSSL_IOTSAFE" "Enable IoT-Safe support (default: disabled)" "no" "yes;no")
if(WOLFSSL_IOTSAFE)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_IOTSAFE")
endif()

add_option("WOLFSSL_VAULTIC" "Enable WISeKey/SealSQ VaultIC support (default: disabled)" "no" "yes;no")
if(WOLFSSL_VAULTIC)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_VAULTIC")
    # VaultIC port supports PK callbacks and crypto callbacks (mirror autotools
    # --enable-vaultic). These options are declared later, so force them before
    # their add_option() calls.
    force_option(WOLFSSL_PKCALLBACKS "yes")
    force_option(WOLFSSL_CRYPTOCB "yes")
endif()

add_option("WOLFSSL_WOLFSENTRY" "Enable wolfSentry support (default: disabled)" "no" "yes;no")
if(WOLFSSL_WOLFSENTRY)
    foreach(_o WOLFSSL_MD5)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_EX_DATA" "-DHAVE_EX_DATA_CLEANUP_HOOKS" "-DOPENSSL_EXTRA" "-DWOLFSSL_ENCRYPTED_KEYS" "-DWOLFSSL_WOLFSENTRY_HOOKS")
endif()

add_option("WOLFSSL_OLD_EXTDATA_FMT" "Enable old external data format (default: disabled)" "no" "yes;no")
if(WOLFSSL_OLD_EXTDATA_FMT)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_OLD_EXTDATA_FMT")
endif()

add_option("WOLFSSL_REPRODUCIBLE_BUILD"
    "Enable maximally reproducible build (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_REPRODUCIBLE_BUILD)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_REPRODUCIBLE_BUILD")
    set(CMAKE_C_ARCHIVE_CREATE "<CMAKE_AR> Dqc <TARGET> <LINK_FLAGS> <OBJECTS>")
    set(CMAKE_C_ARCHIVE_APPEND "<CMAKE_AR> Dq  <TARGET> <LINK_FLAGS> <OBJECTS>")
    set(CMAKE_C_ARCHIVE_FINISH "<CMAKE_RANLIB> -D <TARGET>")
endif()

add_option("WOLFSSL_INSTALL" "Create install target for WolfSSL project" "yes" "yes;no")

# Support for forcing 32-bit mode
# TODO: detect platform from other options
add_option("WOLFSSL_32BIT"
    "Enables 32-bit support (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_32BIT)
    list(APPEND WOLFSSL_DEFINITIONS "-DWC_32BIT_CPU")
endif()

# 16-bit compiler support
add_option("WOLFSSL_16BIT"
    "Enables 16-bit support (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_16BIT)
    list(APPEND WOLFSSL_DEFINITIONS "-DWC_16BIT_CPU")
endif()

# Support for disabling all ASM
add_option("WOLFSSL_ASM"
    "Enables option for assembly (default: enabled)"
    "yes" "yes;no")

if(NOT WOLFSSL_ASM)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DTFM_NO_ASM"
        "-DWOLFSSL_NO_ASM")
endif()

# Enable Debugging
add_option("WOLFSSL_DEBUG"
    "Enables option for debug (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_DEBUG)
    # Optional variable inspection
    if (0)
        get_cmake_property(_variableNames VARIABLES)
        list (SORT _variableNames)
        message(STATUS "")
        message(STATUS "ALL VARIABLES BEGIN")
        message(STATUS "")
        foreach (_variableName ${_variableNames})
            message(STATUS "${_variableName}=${${_variableName}}")
        endforeach()
        message(STATUS "")
        message(STATUS "ALL VARIABLES END")
        message(STATUS "")
    endif()

    if (CMAKE_C_COMPILER_ID STREQUAL "Watcom" OR CMAKE_C_COMPILER_ID STREQUAL "OpenWatcom" OR CMAKE_GENERATOR STREQUAL "Watcom WMake")
        # Open Watcom v2 does not support -g debugging
        message(STATUS "Detected Watcom compiler, using CMAKE_C_FLAGS_DEBUG -d2")
        set(CMAKE_C_FLAGS_DEBUG "-d2 ${CMAKE_C_FLAGS_DEBUG}")
    else()
        set(CMAKE_C_FLAGS "-g ${CMAKE_C_FLAGS}")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS
        "-DDEBUG_WOLFSSL"
        "-DDEBUG")
endif()

add_option("WOLFSSL_LINUXKM_DEFAULTS"
    "Alias for WOLFSSL_KERNEL_SETTINGS, matching autotools --enable-linuxkm-defaults (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_LINUXKM_DEFAULTS)
    default_option(WOLFSSL_KERNEL_SETTINGS "yes")
endif()

add_option("WOLFSSL_KERNEL_SETTINGS"
    "Enable default settings appropriate for kernel modules, matching autotools --enable-kernel-settings (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_KERNEL_SETTINGS)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_KERNEL_MODE_DEFAULTS"
        )
    set(WOLFSSL_CRYPT_ONLY_DEFAULT "yes")
else()
    set(WOLFSSL_CRYPT_ONLY_DEFAULT "no")
endif()

# wolfCrypt only (no TLS). Declared ahead of the TLS-layer options so the
# forces below land before their add_option() calls.
add_option("WOLFSSL_CRYPT_ONLY"
    "Enable wolfCrypt Only build (default: disabled unless WOLFSSL_KERNEL_SETTINGS)"
    "${WOLFSSL_CRYPT_ONLY_DEFAULT}" "yes;no")

if(WOLFSSL_CRYPT_ONLY)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFCRYPT_ONLY")
    # Mirror --enable-cryptonly so options.h describes the library built.
    # Forced, not defaulted: a reconfigure cannot tell a cache entry from an
    # explicit setting. WOLFSSL_TLS carries -DNO_TLS and the TLS-version
    # checks read it. TLS 1.2 and 1.3 stay on for their wolfCrypt-layer KDFs.
    foreach(_o WOLFSSL_TLS
               WOLFSSL_ALPN WOLFSSL_CRL_MONITOR WOLFSSL_DTLS WOLFSSL_DTLS13
               WOLFSSL_DTLS_CH_FRAG WOLFSSL_DTLS_CID WOLFSSL_DTLS_MTU
               WOLFSSL_EARLYDATA WOLFSSL_ECH WOLFSSL_MCAST WOLFSSL_OCSP
               WOLFSSL_OCSPSTAPLING WOLFSSL_OCSPSTAPLING_V2
               WOLFSSL_PKCALLBACKS WOLFSSL_QUIC
               WOLFSSL_RENEGOTIATION_INDICATION WOLFSSL_SECURE_RENEGOTIATION
               WOLFSSL_SECURE_RENEGOTIATION_INFO
               WOLFSSL_SNI WOLFSSL_SRTP WOLFSSL_TLSX WOLFSSL_SCT
               WOLFSSL_RECORDSIZELIMIT)
        force_option(${_o} "no")
    endforeach()
    message(STATUS "WOLFSSL_CRYPT_ONLY: TLS layer off, including its options")
endif()

add_option("WOLFSSL_MCAST" "Enable DTLS multicast support (default: disabled)" "no" "yes;no")
if(WOLFSSL_MCAST)
    foreach(_o WOLFSSL_DTLS)
        force_option(${_o} "yes")
    endforeach()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_NULL_CIPHER" "-DWOLFSSL_MULTICAST")
endif()

# Single threaded
add_option("WOLFSSL_SINGLE_THREADED"
    "Enable wolfSSL single threaded (default: disabled)"
    "no" "yes;no")

# TODO: Logic here isn't complete, yet (see AX_PTHREAD)
if(NOT WOLFSSL_SINGLE_THREADED)
    if(CMAKE_USE_PTHREADS_INIT)
        list(APPEND WOLFSSL_LINK_LIBS Threads::Threads)
        set(HAVE_PTHREAD 1)
        list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_PTHREAD")
    endif()
else()
    list(APPEND WOLFSSL_DEFINITIONS "-DSINGLE_THREADED")
endif()

# DTLS-SRTP
add_option("WOLFSSL_SRTP"
    "Enables wolfSSL DTLS-SRTP (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_SRTP)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_SRTP")
    set(WOLFSSL_DTLS "yes")
    set(WOLFSSL_KEYING_MATERIAL "yes")
endif()


# DTLS
add_option("WOLFSSL_DTLS"
    "Enables wolfSSL DTLS (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_DTLS)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_DTLS")
endif()


# TLS v1.3
add_option("WOLFSSL_TLS13"
    "Enable wolfSSL TLS v1.3 (default: enabled)"
    "yes" "yes;no")

if("${FIPS_VERSION}" STREQUAL "v1")
    override_cache(WOLFSSL_TLS13 "no")
endif()

# Post-handshake authentication
add_option("WOLFSSL_POSTAUTH"
    "Enable wolfSSL Post-handshake Authentication (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_POSTAUTH)
    if(NOT WOLFSSL_TLS13)
        message(WARNING "TLS 1.3 is disabled - disabling Post-handshake Authentication")
        override_cache(WOLFSSL_POSTAUTH "no")
    else()
        list(APPEND WOLFSSL_DEFINITIONS
            "-DWOLFSSL_POST_HANDSHAKE_AUTH")
    endif()
endif()

# Certificate Authentication with External PSK (RFC 8773bis)
add_option("WOLFSSL_CERT_WITH_EXTERN_PSK"
    "Enable Certificate Authentication with External PSKs for TLS 1.3 (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_CERT_WITH_EXTERN_PSK)
    if(NOT WOLFSSL_TLS13)
        message(WARNING "TLS 1.3 is disabled - disabling cert-with-extern-psk")
        override_cache(WOLFSSL_CERT_WITH_EXTERN_PSK "no")
    elseif(NOT WOLFSSL_PSK)
        message(WARNING "PSK is disabled - disabling cert-with-extern-psk")
        override_cache(WOLFSSL_CERT_WITH_EXTERN_PSK "no")
    else()
        list(APPEND WOLFSSL_DEFINITIONS
            "-DWOLFSSL_CERT_WITH_EXTERN_PSK")
    endif()
endif()

# Hello Retry Request Cookie
add_option("WOLFSSL_HRR_COOKIE"
    "Enable the server to send Cookie Extension in HRR with state. A client always echoes back a cookie it is sent (default: disabled)"
    "undefined" "yes;no;undefined")

if("${WOLFSSL_HRR_COOKIE}" STREQUAL "yes")
    if(NOT WOLFSSL_TLS13)
        message(WARNING "TLS 1.3 is disabled - disabling HRR Cookie")
        override_cache(WOLFSSL_HRR_COOKIE "no")
    else()
        list(APPEND WOLFSSL_DEFINITIONS
            "-DWOLFSSL_SEND_HRR_COOKIE")
    endif()
endif()

# SHA-512 handshake transcript for TLS v1.3. The prerequisite checks and the
# definition itself live after the WOLFSSL_CLU block, which is the last writer
# of WOLFSSL_SHA512.
add_option("WOLFSSL_TLS13_SHA512"
    "Keep the SHA-512 handshake transcript for TLS v1.3 (default: disabled)"
    "no" "yes;no")

# TLS v1.3 middlebox compatibility (RFC 8446 Appendix D.4)
add_option("WOLFSSL_TLS13_MIDDLEBOX_COMPAT"
    "Enable client-side TLS v1.3 middlebox compatibility: send a fake session id and a ChangeCipherSpec. Server-side is always on (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_TLS13_MIDDLEBOX_COMPAT)
    if(NOT WOLFSSL_TLS13)
        message(WARNING "TLS 1.3 is disabled - disabling middlebox compatibility")
        override_cache(WOLFSSL_TLS13_MIDDLEBOX_COMPAT "no")
    else()
        list(APPEND WOLFSSL_DEFINITIONS
            "-DWOLFSSL_TLS13_MIDDLEBOX_COMPAT")
    endif()
elseif("-DWOLFSSL_TLS13_MIDDLEBOX_COMPAT" IN_LIST WOLFSSL_DEFINITIONS)
    # A bundle (WOLFSSL_JNI) appends the define straight to the list. Sync the
    # option with it, otherwise the conflict checks below - ECH - test a
    # variable that is still "no" and leave both features enabled.
    if(WOLFSSL_TLS13)
        override_cache(WOLFSSL_TLS13_MIDDLEBOX_COMPAT "yes")
    else()
        message(WARNING "TLS 1.3 is disabled - disabling middlebox compatibility")
        list(REMOVE_ITEM WOLFSSL_DEFINITIONS
            "-DWOLFSSL_TLS13_MIDDLEBOX_COMPAT")
    endif()
endif()

# DTLS v1.3
add_option("WOLFSSL_DTLS13"
    "Enable wolfSSL DTLS v1.3 (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_DTLS13)
    if (NOT WOLFSSL_DTLS)
      message(FATAL_ERROR "DTLS13 requires DTLS")
    endif()
    if (NOT WOLFSSL_TLS13)
      message(FATAL_ERROR "DTLS13 requires TLS13")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_DTLS13")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_W64_WRAPPER")
    if ("${WOLFSSL_HRR_COOKIE}" STREQUAL "undefined")
      message(WARNING "DTLS1.3 is enabled - enabling HRR Cookie")
      override_cache(WOLFSSL_HRR_COOKIE "yes")
      list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SEND_HRR_COOKIE")
    endif()
    if (WOLFSSL_AES)
      list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_AES_DIRECT")
    endif()
endif()

# DTLS ConnectionID support
add_option("WOLFSSL_DTLS_CID"
    "Enables wolfSSL DTLS CID (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_DTLS_CID)
    if(NOT WOLFSSL_DTLS)
        message(FATAL_ERROR "CID requires DTLS")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_DTLS_CID")
endif()

# DTLS 1.3 ClientHello fragmentation handling
add_option("WOLFSSL_DTLS_CH_FRAG"
    "Compile DTLS 1.3 ClientHello fragmentation handling: server-side reassembly and the client key-share policy. Forced on with ML-KEM. (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_DTLS_CH_FRAG)
    if(NOT WOLFSSL_DTLS13)
        message(FATAL_ERROR "DTLS 1.3 Fragment ClientHello is supported only for DTLSv1.3")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_DTLS_CH_FRAG")
endif()

# RNG
add_option("WOLFSSL_RNG"
    "Enable compiling and using RNG (default: enabled)"
    "yes" "yes;no")

if(NOT WOLFSSL_RNG)
    list(APPEND WOLFSSL_DEFINITIONS "-DWC_NO_RNG")
endif()

# QUIC
add_option(WOLFSSL_QUIC
    "Enable QUIC support (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_QUIC)
    set(WOLFSSL_ALPN "yes")
    set(WOLFSSL_OPENSSLEXTRA "yes")
    set(WOLFSSL_AESCTR "yes")
    set(WOLFSSL_CURVE25519 "yes")
    set(WOLFSSL_SNI "yes")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_QUIC" "-DHAVE_EX_DATA")
endif()

# Curl
add_option(WOLFSSL_CURL
    "Enable CURL support (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_CURL)
    set(WOLFSSL_MD4 "yes")
    set(WOLFSSL_DES3 "yes")
    set(WOLFSSL_ALPN "yes")
    set(WOLFSSL_EX_DATA "yes")
    set(WOLFSSL_WOLFSSH "yes")
    set(WOLFSSL_OPENSSLEXTRA "yes")
    set(WOLFSSL_CRL "yes")
    set(WOLFSSL_OCSP "yes")
    set(WOLFSSL_OCSPSTAPLING "yes")
    set(WOLFSSL_OCSPSTAPLING_V2 "yes")
    # Note: OCSP sets requisite HAVE_TLS_EXTENSIONS and HAVE_CERTIFICATE_STATUS_REQUEST(_V2)
    set(WOLFSSL_SNI "yes")
    set(WOLFSSL_ALT_CERT_CHAINS "yes")
    set(WOLFSSL_IP_ALT_NAME "yes")
    set(WOLFSSL_SESSION_TICKET "yes")
    list(APPEND WOLFSSL_DEFINITIONS
        "-DNO_SESSION_CACHE_REF" "-DWOLFSSL_DES_ECB")
endif()

# ALPN
add_option(WOLFSSL_ALPN
    "Enable ALPN support (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_ALPN)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_ALPN" "-DHAVE_TLS_EXTENSIONS")
endif()

# altcertchains
add_option(WOLFSSL_ALT_CERT_CHAINS
    "Enable support for Alternate certification chains (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_ALT_CERT_CHAINS)
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_ALT_CERT_CHAINS")
endif()

# ip-alt-name
add_option(WOLFSSL_IP_ALT_NAME
    "Enable support for IP alternative name (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_IP_ALT_NAME)
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_IP_ALT_NAME")
endif()

# wolfSSH
add_option(WOLFSSL_WOLFSSH
    "Enable support for wolfSSH (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_WOLFSSH)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_WOLFSSH")
endif()


# TODO: - DTLS-SCTP
#       - DTLS multicast
#       - OpenSSH
#       - OpenVPN
#       - Nginx
#       - HAProxy
#       - wpa_supplicant
#       - Fortress
#       - libwebsockets
#       - Qt
#       - SSL bump
#       - sniffer
#       - Signal
#       - OpenSSL coexist
#       - Max strength

# Harden, enable Timing Resistance and Blinding by default
add_option("WOLFSSL_HARDEN"
    "Enable Hardened build, Enables Timing Resistance and Blinding (default: enabled)"
    "yes" "yes;no")

if(WOLFSSL_HARDEN)
    list(APPEND WOLFSSL_DEFINITIONS "-DTFM_TIMING_RESISTANT" "-DECC_TIMING_RESISTANT")

    if(WOLFSSL_RNG)
        list(APPEND WOLFSSL_DEFINITIONS "-DWC_RSA_BLINDING")
    endif()
else()
    list(APPEND WOLFSSL_DEFINITIONS "-DWC_NO_HARDEN" "-DWC_NO_CACHE_RESISTANT")
endif()

# AES table cache-line touching: aes.c turns it on for RISC-V by default, and
# "no" clears that default without the rest of WOLFSSL_HARDEN=no. Raw cache
# STRING as for WOLFSSL_HARDEN_TLS: the option shares the macro's name, so
# "default" is blanked below to keep the #cmakedefine in options.h.in from
# seeing a true value when neither macro is emitted.
set(WOLFSSL_AES_TOUCH_LINES "default" CACHE STRING
    "Touch every AES table cache line per lookup for cache-timing resistance, one of default/yes/no (default: on for RISC-V, and with WOLFSSL_CTR_DRBG for the C table AES)")
set_property(CACHE WOLFSSL_AES_TOUCH_LINES PROPERTY STRINGS "default;yes;no")
if(WOLFSSL_AES_TOUCH_LINES STREQUAL "yes")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_AES_TOUCH_LINES")
elseif(WOLFSSL_AES_TOUCH_LINES STREQUAL "no")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_AES_NO_TOUCH_LINES")
elseif(WOLFSSL_AES_TOUCH_LINES STREQUAL "default")
    set(WOLFSSL_AES_TOUCH_LINES "")
else()
    message(FATAL_ERROR "Invalid value for WOLFSSL_AES_TOUCH_LINES -- must be default, yes, or no.")
endif()

add_option(WOLFSSL_OPENSSLEXTRA
    "Enable extra OpenSSL API, size+ (default: disabled)"
    "no" "yes;no")

add_option(WOLFSSL_OPENSSLALL
    "Enable all OpenSSL API, size++ (default: disabled)"
    "no" "yes;no")

add_option(WOLFSSL_ASIO
    "Enable asio support (default: disabled)"
    "no" "yes;no")

if (WOLFSSL_ASIO)
    list(APPEND WOLFSSL_DEFINITIONS
    "-DWOLFSSL_ASIO" "-DASIO_USE_WOLFSSL"
    "-DBOOST_ASIO_USE_WOLFSSL" "-DHAVE_EX_DATA"
    "-DSSL_TXT_TLSV1_2" "-DOPENSSL_NO_SSL2" "-DOPENSSL_NO_SSL3"
    "-DHAVE_OCSP" "-DWOLFSSL_KEY_GEN")
    override_cache(WOLFSSL_OPENSSLALL "yes")
    override_cache(WOLFSSL_OPENSSLEXTRA "yes")
endif()

if (WOLFSSL_OPENSSLEXTRA AND NOT WOLFSSL_OPENSSLCOEXIST)
    list(APPEND WOLFSSL_DEFINITIONS
      "-DOPENSSL_EXTRA")
endif()

if (WOLFSSL_OPENSSLALL)
    list(APPEND WOLFSSL_DEFINITIONS
      "-DOPENSSL_ALL" "-DWOLFSSL_EITHER_SIDE" "-DWC_RSA_NO_PADDING"
      "-DWC_RSA_PSS" "-DWOLFSSL_PSS_LONG_SALT" "-DWOLFSSL_TICKET_HAVE_ID"
      "-DWOLFSSL_ERROR_CODE_OPENSSL" "-DWOLFSSL_CERT_NAME_ALL")
endif()

add_option(WOLFSSL_NO_STUB
    "Removes OpenSSL compatibility stub functions (default: disabled)"
    "no" "yes;no")

if (WOLFSSL_NO_STUB)
    list(APPEND WOLFSSL_DEFINITIONS
      "-DNO_WOLFSSL_STUB")
endif()

# TODO: - IPv6 test apps

set(WOLFSSL_SLOW_MATH "yes")

# ML-KEM/Kyber
add_option(WOLFSSL_MLKEM
    "Enable the wolfSSL PQ ML-KEM library (default: disabled)"
    "yes" "yes;no")

if (WOLFSSL_MLKEM)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_HAVE_MLKEM")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SHA3")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SHAKE128")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SHAKE256")

    set_wolfssl_definitions("WOLFSSL_HAVE_MLKEM" RESULT)
    set_wolfssl_definitions("WOLFSSL_SHA3"       RESULT)
    set_wolfssl_definitions("WOLFSSL_SHAKE128"   RESULT)
    set_wolfssl_definitions("WOLFSSL_SHAKE256"   RESULT)
endif()

# When MLKEM and DTLS 1.3 are both enabled, DTLS ClientHello fragmenting is
# required (PQC keys in ClientHello can exceed MTU), so enable it automatically.
if(WOLFSSL_MLKEM AND WOLFSSL_DTLS13 AND NOT WOLFSSL_DTLS_CH_FRAG)
    message(STATUS "MLKEM and DTLS 1.3 are enabled; enabling DTLS ClientHello fragmenting")
    override_cache(WOLFSSL_DTLS_CH_FRAG "yes")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_DTLS_CH_FRAG")
endif()

# Disable ML-KEM as standalone TLS key exchange (non-hybrid); when enabled (default), standalone is disabled
add_option(WOLFSSL_TLS_NO_MLKEM_STANDALONE
    "Disable ML-KEM as standalone TLS key exchange (non-hybrid) (default: enabled, i.e. standalone disabled)"
    "yes" "yes;no")

# PQ/T hybrid combinations
add_option(WOLFSSL_PQC_HYBRIDS
    "Enable PQ/T hybrid combinations (default: enabled)"
    "yes" "yes;no")

if (WOLFSSL_PQC_HYBRIDS)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_PQC_HYBRIDS")
endif()

# ML-DSA (FIPS 204)
add_option(WOLFSSL_MLDSA
    "Enable the wolfSSL PQ ML-DSA (FIPS 204) implementation (default: disabled)"
    "no" "yes;no")
# Legacy alias: WOLFSSL_DILITHIUM. Kept for backward compatibility.
add_option(WOLFSSL_DILITHIUM
    "Legacy alias for WOLFSSL_MLDSA (default: disabled)"
    "no" "yes;no")

if (WOLFSSL_DILITHIUM)
    message(DEPRECATION
        "WOLFSSL_DILITHIUM is the legacy alias for WOLFSSL_MLDSA and will be "
        "removed in a future release. Set -DWOLFSSL_MLDSA=yes instead.")
endif()

if (WOLFSSL_MLDSA OR WOLFSSL_DILITHIUM)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_HAVE_MLDSA")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SHA3")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SHAKE128")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SHAKE256")

    set_wolfssl_definitions("WOLFSSL_HAVE_MLDSA" RESULT)
    set_wolfssl_definitions("WOLFSSL_SHA3"       RESULT)
    set_wolfssl_definitions("WOLFSSL_SHAKE128"   RESULT)
    set_wolfssl_definitions("WOLFSSL_SHAKE256"   RESULT)
endif()

# Native Falcon. Native implementation: no liboqs dependency. Needs SHA-3 /
# SHAKE256 for hash-to-point.
add_option(WOLFSSL_FALCON
    "Enable the native wolfSSL PQ Falcon implementation (default: disabled)"
    "no" "yes;no")

if (WOLFSSL_FALCON)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_FALCON")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SHA3")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SHAKE256")

    set_wolfssl_definitions("HAVE_FALCON" RESULT)
    set_wolfssl_definitions("WOLFSSL_SHA3"       RESULT)
    set_wolfssl_definitions("WOLFSSL_SHAKE256"   RESULT)
endif()

# LMS
add_option(WOLFSSL_LMS
    "Enable the PQ LMS Stateful Hash-based Signature Scheme (default: disabled)"
    "no" "yes;no")

add_option(WOLFSSL_LMSSHA256192
    "Enable the LMS SHA_256_192 truncated variant (default: disabled)"
    "no" "yes;no")

add_option(WOLFSSL_LMSNOSHA256256
    "Disable the LMS SHA_256_256 standard variant (default: disabled)"
    "no" "yes;no")

add_option(WOLFSSL_LMSVERIFYONLY
    "Enable the LMS/HSS verify-only implementation (default: disabled)"
    "no" "yes;no")

add_option(WOLFSSL_LMSSMALL
    "Enable the smaller, slower LMS/HSS implementation (default: disabled)"
    "no" "yes;no")

add_option(WOLFSSL_LMSSHAKE256
    "Enable the LMS SHAKE256 variant (default: disabled)"
    "no" "yes;no")

if (WOLFSSL_LMS)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_HAVE_LMS")

    set_wolfssl_definitions("WOLFSSL_HAVE_LMS" RESULT)

    if (WOLFSSL_LMSSHA256192)
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_LMS_SHA256_192")

        set_wolfssl_definitions("WOLFSSL_LMS_SHA256_192"    RESULT)
    endif()

    if (WOLFSSL_LMSNOSHA256256)
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_NO_LMS_SHA256_256")

        set_wolfssl_definitions("WOLFSSL_NO_LMS_SHA256_256" RESULT)
    endif()

    if (WOLFSSL_LMSVERIFYONLY)
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_LMS_VERIFY_ONLY")

        set_wolfssl_definitions("WOLFSSL_LMS_VERIFY_ONLY"   RESULT)
    endif()

    if (WOLFSSL_LMSSMALL)
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_WC_LMS_SMALL")

        set_wolfssl_definitions("WOLFSSL_WC_LMS_SMALL"      RESULT)
    endif()

    if (WOLFSSL_LMSSHAKE256)
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_LMS_SHAKE256")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SHA3")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SHAKE256")

        set_wolfssl_definitions("WOLFSSL_LMS_SHAKE256"      RESULT)
        set_wolfssl_definitions("WOLFSSL_SHA3"              RESULT)
        set_wolfssl_definitions("WOLFSSL_SHAKE256"          RESULT)
    endif()
endif()

# Experimental features
add_option(WOLFSSL_EXPERIMENTAL
    "Enable experimental features (default: disabled)"
    "no" "yes;no")

add_option(WOLFSSL_EXTRA_PQC_HYBRIDS
    "Enable extra PQ/T hybrid combinations (requires WOLFSSL_EXPERIMENTAL) (default: disabled)"
    "no" "yes;no")

# FrodoKEM reference implementation (experimental)
add_option(WOLFSSL_FRODOKEM
    "Enable the wolfSSL FrodoKEM reference implementation (requires WOLFSSL_EXPERIMENTAL) (default: disabled)"
    "no" "yes;no")
# FrodoKEM matrix A generation with SHAKE-128 (default: enabled when FrodoKEM on)
add_option(WOLFSSL_FRODOKEM_SHAKE
    "Enable FrodoKEM SHAKE-128 matrix A generation (default: enabled)"
    "yes" "yes;no")
# FrodoKEM matrix A generation with AES-128 (default: disabled)
add_option(WOLFSSL_FRODOKEM_AES
    "Enable FrodoKEM AES-128 matrix A generation (default: disabled)"
    "no" "yes;no")
# eFrodoKEM (ephemeral, salt-less) variants (default: disabled)
add_option(WOLFSSL_FRODOKEM_EPHEMERAL
    "Enable eFrodoKEM (ephemeral) variants (default: disabled)"
    "no" "yes;no")
# FrodoKEM parameter sets (each default: enabled)
add_option(WOLFSSL_FRODOKEM_640
    "Enable the FrodoKEM-640 parameter set (default: enabled)"
    "yes" "yes;no")
add_option(WOLFSSL_FRODOKEM_976
    "Enable the FrodoKEM-976 parameter set (default: enabled)"
    "yes" "yes;no")
add_option(WOLFSSL_FRODOKEM_1344
    "Enable the FrodoKEM-1344 parameter set (default: enabled)"
    "yes" "yes;no")
# FrodoKEM operations (each default: enabled)
add_option(WOLFSSL_FRODOKEM_MAKE_KEY
    "Enable FrodoKEM key generation (default: enabled)"
    "yes" "yes;no")
add_option(WOLFSSL_FRODOKEM_ENCAPSULATE
    "Enable FrodoKEM encapsulation (default: enabled)"
    "yes" "yes;no")
add_option(WOLFSSL_FRODOKEM_DECAPSULATE
    "Enable FrodoKEM decapsulation (default: enabled)"
    "yes" "yes;no")
# Small-footprint FrodoKEM: looped (not unrolled) matrix arithmetic
# (default: disabled)
add_option(WOLFSSL_FRODOKEM_SMALL
    "Enable small-footprint FrodoKEM (default: disabled)"
    "no" "yes;no")

# FrodoKEM AArch64 SVE / SME acceleration (default: disabled; AArch64 asm only)
add_option(WOLFSSL_FRODOKEM_SVE
    "Enable FrodoKEM AArch64 SVE acceleration (default: disabled)"
    "no" "yes;no")
add_option(WOLFSSL_FRODOKEM_SME
    "Enable FrodoKEM AArch64 SME acceleration (default: disabled)"
    "no" "yes;no")

# HQC KEM (experimental: no NIST standard document yet)
add_option(WOLFSSL_HQC
    "Enable the wolfSSL HQC KEM implementation (requires WOLFSSL_EXPERIMENTAL) (default: disabled)"
    "no" "yes;no")
# HQC parameter sets (each default: enabled)
add_option(WOLFSSL_HQC_1
    "Enable the HQC-1 parameter set (default: enabled)"
    "yes" "yes;no")
add_option(WOLFSSL_HQC_3
    "Enable the HQC-3 parameter set (default: enabled)"
    "yes" "yes;no")
add_option(WOLFSSL_HQC_5
    "Enable the HQC-5 parameter set (default: enabled)"
    "yes" "yes;no")
# HQC operations (each default: enabled)
add_option(WOLFSSL_HQC_MAKE_KEY
    "Enable HQC key generation (default: enabled)"
    "yes" "yes;no")
add_option(WOLFSSL_HQC_ENCAPSULATE
    "Enable HQC encapsulation (default: enabled)"
    "yes" "yes;no")
add_option(WOLFSSL_HQC_DECAPSULATE
    "Enable HQC decapsulation (default: enabled)"
    "yes" "yes;no")
# HQC small memory key generation, encapsulation and decapsulation
add_option(WOLFSSL_HQC_SMALL_MEM
    "Enable HQC operations that use less dynamic memory (default: disabled)"
    "no" "yes;no")
# HQC code size: smallest code / smaller code that is not unrolled
add_option(WOLFSSL_HQC_SMALL
    "Enable smallest HQC code size (default: disabled)"
    "no" "yes;no")
add_option(WOLFSSL_HQC_NO_LARGE_CODE
    "Enable smaller HQC code that is not unrolled (default: disabled)"
    "no" "yes;no")
# HQC: keep h generated from the public key in the key object
add_option(WOLFSSL_HQC_CACHE_H
    "Enable keeping HQC h in the key object (default: disabled)"
    "no" "yes;no")
# HQC: keep H(ek) in the key object, calculated when the key is made or
# decoded, or on first use
add_option(WOLFSSL_HQC_CACHE_HEK
    "Enable keeping HQC H(ek) in the key object (default: enabled)"
    "yes" "yes;no")
add_option(WOLFSSL_HQC_LAZY_HEK
    "Enable calculating the kept HQC H(ek) on first use (default: disabled)"
    "no" "yes;no")
# HQC: keep the support of y in the key object, or only seed_dk and sample y
# in each decapsulation
add_option(WOLFSSL_HQC_CACHE_Y
    "Enable keeping the support of HQC y in the key object (default: enabled)"
    "yes" "yes;no")

message(STATUS "Looking for WOLFSSL_EXPERIMENTAL")
if (WOLFSSL_EXPERIMENTAL)
    message(STATUS "Looking for WOLFSSL_EXPERIMENTAL - found")

    # We've enabled the experimental environment, but let's
    # check if any experimental features are also enabled:
    set(WOLFSSL_FOUND_EXPERIMENTAL_FEATURE 0)

    set_wolfssl_definitions("WOLFSSL_EXPERIMENTAL_SETTINGS" RESULT)

    # Native Falcon is an experimental feature (unstandardized; API name
    # subject to change). It has no liboqs dependency.
    if (WOLFSSL_FALCON)
        set(WOLFSSL_FOUND_EXPERIMENTAL_FEATURE 1)
    endif()

    # Checking for experimental feature: extra PQ/T hybrid combinations
    message(STATUS "Looking for WOLFSSL_EXTRA_PQC_HYBRIDS")
    if (WOLFSSL_EXTRA_PQC_HYBRIDS)
        set(WOLFSSL_FOUND_EXPERIMENTAL_FEATURE 1)
        message(STATUS "Looking for WOLFSSL_EXTRA_PQC_HYBRIDS - found")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_EXTRA_PQC_HYBRIDS")
    else()
        message(STATUS "Looking for WOLFSSL_EXTRA_PQC_HYBRIDS - not found")
    endif()

    # Checking for experimental feature: FrodoKEM
    message(STATUS "Looking for WOLFSSL_FRODOKEM")
    if (WOLFSSL_FRODOKEM)
        set(WOLFSSL_FOUND_EXPERIMENTAL_FEATURE 1)
        message(STATUS "Looking for WOLFSSL_FRODOKEM - found")

        # At least one matrix A generation method must be enabled.
        if (NOT WOLFSSL_FRODOKEM_SHAKE AND NOT WOLFSSL_FRODOKEM_AES)
            message(FATAL_ERROR
                "WOLFSSL_FRODOKEM requires WOLFSSL_FRODOKEM_SHAKE and/or WOLFSSL_FRODOKEM_AES.")
        endif()
        # At least one parameter set must be enabled.
        if (NOT WOLFSSL_FRODOKEM_640 AND NOT WOLFSSL_FRODOKEM_976 AND
            NOT WOLFSSL_FRODOKEM_1344)
            message(FATAL_ERROR
                "WOLFSSL_FRODOKEM requires at least one of WOLFSSL_FRODOKEM_640, WOLFSSL_FRODOKEM_976 or WOLFSSL_FRODOKEM_1344.")
        endif()
        # At least one operation must be enabled.
        if (NOT WOLFSSL_FRODOKEM_MAKE_KEY AND NOT WOLFSSL_FRODOKEM_ENCAPSULATE
            AND NOT WOLFSSL_FRODOKEM_DECAPSULATE)
            message(FATAL_ERROR
                "WOLFSSL_FRODOKEM requires at least one of WOLFSSL_FRODOKEM_MAKE_KEY, WOLFSSL_FRODOKEM_ENCAPSULATE or WOLFSSL_FRODOKEM_DECAPSULATE.")
        endif()

        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_HAVE_FRODOKEM")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SHA3")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SHAKE128")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SHAKE256")

        set_wolfssl_definitions("WOLFSSL_HAVE_FRODOKEM" RESULT)
        set_wolfssl_definitions("WOLFSSL_SHA3"          RESULT)
        set_wolfssl_definitions("WOLFSSL_SHAKE128"      RESULT)
        set_wolfssl_definitions("WOLFSSL_SHAKE256"      RESULT)

        if (WOLFSSL_FRODOKEM_SHAKE)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_FRODOKEM_SHAKE")
            set_wolfssl_definitions("WOLFSSL_FRODOKEM_SHAKE" RESULT)
        endif()
        if (WOLFSSL_FRODOKEM_AES)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_FRODOKEM_AES")
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_AES_DIRECT")
            list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_AES_ECB")
            set_wolfssl_definitions("WOLFSSL_FRODOKEM_AES" RESULT)
            set_wolfssl_definitions("WOLFSSL_AES_DIRECT"   RESULT)
            set_wolfssl_definitions("HAVE_AES_ECB"         RESULT)
        endif()
        if (WOLFSSL_FRODOKEM_EPHEMERAL)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_FRODOKEM_EPHEMERAL")
            set_wolfssl_definitions("WOLFSSL_FRODOKEM_EPHEMERAL" RESULT)
        endif()
        if (WOLFSSL_FRODOKEM_SMALL)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_FRODOKEM_SMALL")
            set_wolfssl_definitions("WOLFSSL_FRODOKEM_SMALL" RESULT)
        endif()
        if (WOLFSSL_FRODOKEM_SVE)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_FRODOKEM_SVE")
            set_wolfssl_definitions("WOLFSSL_FRODOKEM_SVE" RESULT)
        endif()
        if (WOLFSSL_FRODOKEM_SME)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_FRODOKEM_SME")
            set_wolfssl_definitions("WOLFSSL_FRODOKEM_SME" RESULT)
        endif()
        # Excluded parameter sets.
        if (NOT WOLFSSL_FRODOKEM_640)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_NO_FRODOKEM_640")
            set_wolfssl_definitions("WOLFSSL_NO_FRODOKEM_640" RESULT)
        endif()
        if (NOT WOLFSSL_FRODOKEM_976)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_NO_FRODOKEM_976")
            set_wolfssl_definitions("WOLFSSL_NO_FRODOKEM_976" RESULT)
        endif()
        if (NOT WOLFSSL_FRODOKEM_1344)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_NO_FRODOKEM_1344")
            set_wolfssl_definitions("WOLFSSL_NO_FRODOKEM_1344" RESULT)
        endif()
        # Excluded operations.
        if (NOT WOLFSSL_FRODOKEM_MAKE_KEY)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_FRODOKEM_NO_MAKE_KEY")
            set_wolfssl_definitions("WOLFSSL_FRODOKEM_NO_MAKE_KEY" RESULT)
        endif()
        if (NOT WOLFSSL_FRODOKEM_ENCAPSULATE)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_FRODOKEM_NO_ENCAPSULATE")
            set_wolfssl_definitions("WOLFSSL_FRODOKEM_NO_ENCAPSULATE" RESULT)
        endif()
        if (NOT WOLFSSL_FRODOKEM_DECAPSULATE)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_FRODOKEM_NO_DECAPSULATE")
            set_wolfssl_definitions("WOLFSSL_FRODOKEM_NO_DECAPSULATE" RESULT)
        endif()
    else()
        message(STATUS "Looking for WOLFSSL_FRODOKEM - not found")
    endif()

    # Checking for experimental feature: HQC
    message(STATUS "Looking for WOLFSSL_HQC")
    if (WOLFSSL_HQC)
        set(WOLFSSL_FOUND_EXPERIMENTAL_FEATURE 1)
        message(STATUS "Looking for WOLFSSL_HQC - found")

        # At least one parameter set must be enabled.
        if (NOT WOLFSSL_HQC_1 AND NOT WOLFSSL_HQC_3 AND NOT WOLFSSL_HQC_5)
            message(FATAL_ERROR
                "WOLFSSL_HQC requires at least one of WOLFSSL_HQC_1, WOLFSSL_HQC_3 or WOLFSSL_HQC_5.")
        endif()
        # At least one operation must be enabled.
        if (NOT WOLFSSL_HQC_MAKE_KEY AND NOT WOLFSSL_HQC_ENCAPSULATE
            AND NOT WOLFSSL_HQC_DECAPSULATE)
            message(FATAL_ERROR
                "WOLFSSL_HQC requires at least one of WOLFSSL_HQC_MAKE_KEY, WOLFSSL_HQC_ENCAPSULATE or WOLFSSL_HQC_DECAPSULATE.")
        endif()

        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_HAVE_HQC")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SHA3")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SHAKE256")

        set_wolfssl_definitions("WOLFSSL_HAVE_HQC" RESULT)
        set_wolfssl_definitions("WOLFSSL_SHA3"     RESULT)
        set_wolfssl_definitions("WOLFSSL_SHAKE256" RESULT)

        # Excluded parameter sets.
        if (NOT WOLFSSL_HQC_1)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_NO_HQC_1")
            set_wolfssl_definitions("WOLFSSL_NO_HQC_1" RESULT)
        endif()
        if (NOT WOLFSSL_HQC_3)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_NO_HQC_3")
            set_wolfssl_definitions("WOLFSSL_NO_HQC_3" RESULT)
        endif()
        if (NOT WOLFSSL_HQC_5)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_NO_HQC_5")
            set_wolfssl_definitions("WOLFSSL_NO_HQC_5" RESULT)
        endif()
        # Excluded operations.
        if (NOT WOLFSSL_HQC_MAKE_KEY)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_HQC_NO_MAKE_KEY")
            set_wolfssl_definitions("WOLFSSL_HQC_NO_MAKE_KEY" RESULT)
        endif()
        if (NOT WOLFSSL_HQC_ENCAPSULATE)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_HQC_NO_ENCAPSULATE")
            set_wolfssl_definitions("WOLFSSL_HQC_NO_ENCAPSULATE" RESULT)
        endif()
        if (NOT WOLFSSL_HQC_DECAPSULATE)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_HQC_NO_DECAPSULATE")
            set_wolfssl_definitions("WOLFSSL_HQC_NO_DECAPSULATE" RESULT)
        endif()
        # Small memory operations.
        if (WOLFSSL_HQC_SMALL_MEM)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_HQC_MAKEKEY_SMALL_MEM")
            list(APPEND WOLFSSL_DEFINITIONS
                "-DWOLFSSL_HQC_ENCAPSULATE_SMALL_MEM")
            set_wolfssl_definitions("WOLFSSL_HQC_MAKEKEY_SMALL_MEM" RESULT)
            set_wolfssl_definitions("WOLFSSL_HQC_ENCAPSULATE_SMALL_MEM" RESULT)
        endif()
        # Code size.
        if (WOLFSSL_HQC_SMALL)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_HQC_SMALL")
            set_wolfssl_definitions("WOLFSSL_HQC_SMALL" RESULT)
        endif()
        if (WOLFSSL_HQC_NO_LARGE_CODE)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_HQC_NO_LARGE_CODE")
            set_wolfssl_definitions("WOLFSSL_HQC_NO_LARGE_CODE" RESULT)
        endif()
        # h is only kept for encapsulation and decapsulation that are not
        # small memory: otherwise caching h has no effect (see wc_hqc.h).
        if (WOLFSSL_HQC_CACHE_H AND (WOLFSSL_HQC_SMALL_MEM OR
            (NOT WOLFSSL_HQC_ENCAPSULATE AND NOT WOLFSSL_HQC_DECAPSULATE)))
            message(WARNING
                "WOLFSSL_HQC_CACHE_H has no effect with WOLFSSL_HQC_SMALL_MEM or without encapsulation and decapsulation: disabled.")
            override_cache(WOLFSSL_HQC_CACHE_H "no")
        endif()
        if (WOLFSSL_HQC_CACHE_H)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_HQC_CACHE_H")
            set_wolfssl_definitions("WOLFSSL_HQC_CACHE_H" RESULT)
        endif()
        # H(ek) is only calculated on first use when it is kept in the key.
        if (WOLFSSL_HQC_LAZY_HEK AND NOT WOLFSSL_HQC_CACHE_HEK)
            message(WARNING
                "WOLFSSL_HQC_LAZY_HEK has no effect without WOLFSSL_HQC_CACHE_HEK: disabled.")
            override_cache(WOLFSSL_HQC_LAZY_HEK "no")
        endif()
        if (NOT WOLFSSL_HQC_CACHE_HEK)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_HQC_NO_CACHE_HEK")
            set_wolfssl_definitions("WOLFSSL_HQC_NO_CACHE_HEK" RESULT)
        endif()
        if (WOLFSSL_HQC_LAZY_HEK)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_HQC_LAZY_HEK")
            set_wolfssl_definitions("WOLFSSL_HQC_LAZY_HEK" RESULT)
        endif()
        if (NOT WOLFSSL_HQC_CACHE_Y)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_HQC_NO_CACHE_Y")
            set_wolfssl_definitions("WOLFSSL_HQC_NO_CACHE_Y" RESULT)
        endif()
    else()
        message(STATUS "Looking for WOLFSSL_HQC - not found")
    endif()

    # Other experimental feature detection can be added here...

    # Were any experimental features found? Display a message.
    if(WOLFSSL_FOUND_EXPERIMENTAL_FEATURE)
        message(STATUS "WOLFSSL_EXPERIMENTAL enabled, experimental features enabled.")
    else()
        message(STATUS "Warning: WOLFSSL_EXPERIMENTAL enabled, but no experimental features enabled.")
    endif()

else()
    # Experimental mode not enabled, but were any experimental features enabled? Error out if so:
    message(STATUS "Looking for WOLFSSL_EXPERIMENTAL - not found")
    if (WOLFSSL_FALCON)
        message(FATAL_ERROR "Error: WOLFSSL_FALCON requires WOLFSSL_EXPERIMENTAL at this time.")
    endif()
    if (WOLFSSL_FRODOKEM)
        message(FATAL_ERROR "Error: WOLFSSL_FRODOKEM requires WOLFSSL_EXPERIMENTAL at this time.")
    endif()
    if (WOLFSSL_HQC)
        message(FATAL_ERROR "Error: WOLFSSL_HQC requires WOLFSSL_EXPERIMENTAL at this time.")
    endif()
    if (WOLFSSL_EXTRA_PQC_HYBRIDS)
        message(FATAL_ERROR "Error: WOLFSSL_EXTRA_PQC_HYBRIDS requires WOLFSSL_EXPERIMENTAL at this time.")
    endif()
endif()

# LMS
add_option(WOLFSSL_LMS
    "Enable the wolfSSL LMS implementation (default: disabled)"
    "no" "yes;no")

# XMSS
add_option(WOLFSSL_XMSS
    "Enable the wolfSSL XMSS implementation (default: disabled)"
    "no" "yes;no")

add_option(WOLFSSL_XMSSVERIFYONLY
    "Enable the XMSS/XMSS^MT verify-only implementation (default: disabled)"
    "no" "yes;no")

add_option(WOLFSSL_XMSSSMALL
    "Enable the smaller, slower XMSS/XMSS^MT implementation (default: disabled)"
    "no" "yes;no")

if (WOLFSSL_XMSS)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_HAVE_XMSS")

    set_wolfssl_definitions("WOLFSSL_HAVE_XMSS" RESULT)

    if (WOLFSSL_XMSSVERIFYONLY)
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_XMSS_VERIFY_ONLY")

        set_wolfssl_definitions("WOLFSSL_XMSS_VERIFY_ONLY" RESULT)
    endif()

    if (WOLFSSL_XMSSSMALL)
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_WC_XMSS_SMALL")

        set_wolfssl_definitions("WOLFSSL_WC_XMSS_SMALL"    RESULT)
    endif()
endif()

# SLH-DSA
add_option(WOLFSSL_SLHDSA
    "Enable the wolfSSL SLH-DSA implementation (default: disabled)"
    "no" "yes;no")

add_option(WOLFSSL_SLHDSAVERIFYONLY
    "Enable the SLH-DSA verify-only implementation (default: disabled)"
    "no" "yes;no")

if (WOLFSSL_SLHDSA)
    message(STATUS "Automatically set related requirements for SLH-DSA")
    add_definitions("-DWOLFSSL_HAVE_SLHDSA")
    add_definitions("-DWOLFSSL_WC_SLHDSA")
    add_definitions("-DWOLFSSL_SHAKE256")

    set_wolfssl_definitions("WOLFSSL_HAVE_SLHDSA" RESULT)
    set_wolfssl_definitions("WOLFSSL_WC_SLHDSA"   RESULT)
    set_wolfssl_definitions("WOLFSSL_SHAKE256"    RESULT)

    if (WOLFSSL_SLHDSAVERIFYONLY)
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SLHDSA_VERIFY_ONLY")

        set_wolfssl_definitions("WOLFSSL_SLHDSA_VERIFY_ONLY" RESULT)
    endif()

    message(STATUS "Looking for WOLFSSL_SLHDSA - found")
endif()

# TODO: - Lean PSK
#       - Lean TLS
#       - Low resource
#       - Public key callbacks
#       - Microchip/Atmel CryptoAuthLib
#       - dual-certs
# Session/cert cache sizing, persistent caches, write-dup and the atomic user
# record layer are handled in the parity block near the end of this file.

# AES-CBC
add_option("WOLFSSL_AESCBC"
    "Enable wolfSSL AES-CBC support (default: enabled)"
    "yes" "yes;no")

if(NOT WOLFSSL_AESCBC)
    list(APPEND WOLFSSL_DEFINITIONS "-DNO_AES_CBC")
endif()

# AES-GCM
add_option("WOLFSSL_AESGCM"
    "Enable wolfSSL AES-GCM support (default: enabled)"
    "yes" "yes;no;table;small;word;word32;4bit;intmul")

# leanpsk and leantls don't need gcm
if(WOLFSSL_LEAN_PSK OR (WOLFSSL_LEAN_TLS AND NOT WOLFSSL_TLS13))
    override_cache(WOLFSSL_AESGCM "no")
endif()

# Default GHASH implementation, as configure: FIPS modules before v7 don't
# have GCM_INT_MUL and keep the 4-bit table. Otherwise settings.h's choice is
# recorded in options.h once all options are known (see "Default GHASH
# implementation: when none is chosen" below).
set(_wolfssl_gcm_default_ghash FALSE)
if("${WOLFSSL_AESGCM}" STREQUAL "yes")
    if(WOLFSSL_FIPS AND ("${FIPS_VERSION}" MATCHES "^(v1|v2|rand|v5|v6)"))
        override_cache(WOLFSSL_AESGCM "4bit")
    elseif(NOT WOLFSSL_LOW_RESOURCE)
        set(_wolfssl_gcm_default_ghash TRUE)
    endif()
endif()

if(WOLFSSL_AESGCM)
    if("${WOLFSSL_AESGCM}" STREQUAL "word")
        list(APPEND WOLFSSL_DEFINITIONS "-DGCM_WORD64")
        override_cache(WOLFSSL_AESGCM "yes")
    endif()

    if("${WOLFSSL_AESGCM}" STREQUAL "word32")
        list(APPEND WOLFSSL_DEFINITIONS "-DGCM_WORD32")
        override_cache(WOLFSSL_AESGCM "yes")
    endif()

    if(("${WOLFSSL_AESGCM}" STREQUAL "small") OR WOLFSSL_LOW_RESOURCE)
        list(APPEND WOLFSSL_DEFINITIONS "-DGCM_SMALL")
        override_cache(WOLFSSL_AESGCM "yes")
    endif()

    if("${WOLFSSL_AESGCM}" STREQUAL "table")
        list(APPEND WOLFSSL_DEFINITIONS "-DGCM_TABLE")
        override_cache(WOLFSSL_AESGCM "yes")
    endif()

    if("${WOLFSSL_AESGCM}" STREQUAL "4bit")
        list(APPEND WOLFSSL_DEFINITIONS "-DGCM_TABLE_4BIT")
        override_cache(WOLFSSL_AESGCM "yes")
    endif()

    if("${WOLFSSL_AESGCM}" STREQUAL "intmul")
        # The Arm assembly GHASH is built on the 4-bit table.
        if("${CMAKE_C_FLAGS};${WOLFSSL_DEFINITIONS}" MATCHES
           "(^|[ ;])-DWOLFSSL_ARMASM([ ;=]|$)")
            message(FATAL_ERROR "WOLFSSL_AESGCM=intmul can't be used with "
                "WOLFSSL_ARMASM: the Arm assembly GHASH uses the 4-bit table "
                "(WOLFSSL_AESGCM=4bit).")
        endif()
        list(APPEND WOLFSSL_DEFINITIONS "-DGCM_INT_MUL")
        override_cache(WOLFSSL_AESGCM "yes")
    endif()

    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_AESGCM")
endif()

if(WOLFSSL_QUIC)
    if(NOT WOLFSSL_TLS13)
        message(FATAL_ERROR "TLS 1.3 is disabled - necessary for QUIC")
    endif()
    if(NOT WOLFSSL_AESGCM)
        message(FATAL_ERROR "AES-GCM is disabled - necessary for QUIC")
    endif()
endif()

# AES-SIV
add_option("WOLFSSL_AESSIV"
    "Enable wolfSSL AES-SIV support (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_AESSIV)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_AES_SIV")
endif()

# AES-GCM-SIV
add_option("WOLFSSL_AESGCMSIV"
    "Enable AES-GCM-SIV (RFC 8452) support (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_AESGCMSIV)
    if(NOT WOLFSSL_AESGCM)
        message(FATAL_ERROR "AES-GCM-SIV requires AES-GCM. Please enable WOLFSSL_AESGCM.")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_AESGCM_SIV")
endif()

# AES CTR_DRBG (SP 800-90A) -- compile-time alternative to the Hash DRBGs.
# When enabled it is the default DRBG.  "yes" uses AES-256, the 256-bit
# strength of the Hash DRBGs (AES-128 only if AES-256 is not compiled in);
# aes128 opts in to the faster AES-128 at 128-bit strength.
# add_option() would turn any other value into yes or no by CMake's if()
# rules (AES128 to no, 128 to yes), so reject it, as configure does.
if(DEFINED WOLFSSL_CTR_DRBG)
    string(TOLOWER "${WOLFSSL_CTR_DRBG}" _wolfssl_ctr_drbg)
    if(NOT WOLFSSL_CTR_DRBG MATCHES "^(aes128|aes256)$" AND
       NOT _wolfssl_ctr_drbg MATCHES "^(yes|no|on|off|true|false|1|0)$")
        message(FATAL_ERROR "Invalid WOLFSSL_CTR_DRBG value '${WOLFSSL_CTR_DRBG}': use yes, no, aes128 or aes256.")
    endif()
endif()
add_option("WOLFSSL_CTR_DRBG"
    "Enable AES CTR_DRBG as the default DRBG: yes (= aes256, 256-bit security strength), aes256, or aes128 (faster, 128-bit strength) (default: disabled)"
    "no" "yes;no;aes128;aes256")

# AES-CTR
add_option("WOLFSSL_AESCTR"
    "Enable wolfSSL AES-CTR support (default: disabled)"
    "no" "yes;no")

if(NOT WOLFSSL_CTR_DRBG STREQUAL "no")
    # CTR_DRBG output generation and Update use AES-CTR, the fastest path,
    # unless WOLFSSL_AESCTR=no was given explicitly: CTR_DRBG then builds its
    # keystream a block at a time (AES-direct, ECB or CBC).
    # Not with WOLFSSL_AES=no either, so that the CTR_DRBG check, not
    # AES-CTR's, reports the missing AES.
    wolfssl_option_user_off(WOLFSSL_AESCTR _wolfssl_no_aesctr)
    wolfssl_option_user_off(WOLFSSL_AES _wolfssl_no_aes)
    if(NOT _wolfssl_no_aesctr AND NOT _wolfssl_no_aes)
        override_cache(WOLFSSL_AESCTR "yes")
    endif()
endif()

if(WOLFSSL_OPENVPN OR
   WOLFSSL_LIBSSH2 OR
   WOLFSSL_AESSIV OR
   WOLFSSL_CLU)
    override_cache(WOLFSSL_AESCTR "yes")
endif()

if(WOLFSSL_AESCTR AND NOT WOLFSSL_FORTRESS)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_AES_COUNTER"
        "-DWOLFSSL_AES_DIRECT")
endif()

# ARIA
add_option("WOLFSSL_ARIA"
    "Enable wolfSSL ARIA support (default: disabled)"
    "no" "yes;no")

# AES-CCM
add_option("WOLFSSL_AESCCM"
    "Enable wolfSSL AES-CCM support (default: disabled)"
    "no" "yes;no")

# AES-OFB
add_option("WOLFSSL_AESOFB"
    "Enable wolfSSL AES-OFB support (default: disabled)"
    "no" "yes;no")

# AES-ECB
add_option("WOLFSSL_AESECB"
    "Enable wolfSSL AES-ECB support (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_AESECB)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_AES_ECB")
endif()

# AES-CTS
add_option("WOLFSSL_AESCTS"
    "Enable wolfSSL AES-CTS support (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_AESCTS)
    if(NOT WOLFSSL_AESCBC)
        message(FATAL_ERROR "AES-CTS requires AES-CBC.")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_AES_CTS")
endif()

# TODO: - AES-GCM stream
#       - AES-ARM
#       - Xilinx hardened crypto
#       - Intel AES-NI
#       - Intel ASM
#       - Intel RDRAND
#       - Linux af_alg
#       - Linux dev crpyto calls
#       - Camellia
#       - MD2
#       - RIPEMD
#       - BLAKE2

add_option("WOLFSSL_AESCFB"
    "Enable wolfSSL AES-CFB support (default: disabled)"
    "no" "yes;no")

# Align data
add_option("WOLFSSL_ALIGN_DATA"
    "Align data for ciphers (default: enabled)"
    "yes" "yes;no")
if(WOLFSSL_ALIGN_DATA)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_USE_ALIGN")
endif()

# SHA224
set(SHA224_DEFAULT "no")
if(("${CMAKE_SYSTEM_PROCESSOR}" MATCHES "x86_64|AMD64|arm64") OR
    ("${CMAKE_SYSTEM_PROCESSOR}" STREQUAL "aarch64"))
    if(NOT WOLFSSL_AFALG AND NOT WOLFSSL_DEVCRYPTO AND
       (NOT WOLFSSL_FIPS OR ("${FIPS_VERSION}" STREQUAL "v2")))
        set(SHA224_DEFAULT "yes")
    endif()
endif()

add_option("WOLFSSL_SHA224"
    "Enable wolfSSL SHA-224 support (default: enabled on x86_64/aarch64)"
    ${SHA224_DEFAULT} "yes;no")

# SHA3
set(SHA3_DEFAULT "no")
if(("${CMAKE_SYSTEM_PROCESSOR}" MATCHES "x86_64|AMD64|arm64") OR
    ("${CMAKE_SYSTEM_PROCESSOR}" STREQUAL "aarch64"))
    if(NOT WOLFSSL_FIPS OR ("${FIPS_VERSION}" STREQUAL "v2"))
        set(SHA3_DEFAULT "yes")
    endif()
endif()

add_option("WOLFSSL_SHA3"
    "Enable wolfSSL SHA-3 support (default: enabled on x86_64/aarch64)"
     ${SHA3_DEFAULT} "yes;no;small")

# SHAKE256
add_option("WOLFSSL_SHAKE256"
    "Enable wolfSSL SHAKE256 support (default: enabled on x86_64/aarch64)"
    "no" "yes;no;small")

# SHAKE128
add_option("WOLFSSL_SHAKE128"
    "Enable wolfSSL SHAKE128 support (default: enabled on x86_64/aarch64)"
    "no" "yes;no;small")

# cSHAKE and KMAC (NIST SP 800-185), both built on SHAKE. KMAC is built on
# cSHAKE, so enabling KMAC also enables cSHAKE; cSHAKE can be enabled on its own.
add_option("WOLFSSL_CSHAKE"
    "Enable wolfSSL cSHAKE support (default: disabled)"
    "no" "yes;no")

add_option("WOLFSSL_KMAC"
    "Enable wolfSSL KMAC support (default: disabled)"
    "no" "yes;no")

# KMAC is built on cSHAKE - enabling KMAC enables cSHAKE.
if(WOLFSSL_KMAC)
    override_cache(WOLFSSL_CSHAKE "yes")
endif()

# cSHAKE (and thus KMAC) require SHA-3 and SHAKE. Force-enable them.
if(WOLFSSL_CSHAKE)
    override_cache(WOLFSSL_SHA3 "yes")
    override_cache(WOLFSSL_SHAKE128 "yes")
    override_cache(WOLFSSL_SHAKE256 "yes")
endif()

# Generic SP800-90B noise source (wc_NoiseSrc_*); conditions with SHA3-256
add_option("WOLFSSL_NOISESRC"
    "Enable the generic SP800-90B noise source layer (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_NOISESRC)
    # wolfRand does not build SHA3.
    if("${FIPS_VERSION}" STREQUAL "rand")
        message(FATAL_ERROR "WOLFSSL_NOISESRC is not supported with FIPS rand")
    endif()
    override_cache(WOLFSSL_SHA3 "yes")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_NOISE_SRC")
endif()

# SHA512
add_option("WOLFSSL_SHA512"
    "Enable wolfSSL SHA-512 support (default: enabled)"
    "yes" "yes;no")

# options that don't require sha512
if(WOLFSSL_LEAN_PSK OR
   WOLFSSL_LEAN_TLS OR
   WOLFSSL_32BIT OR
   WOLFSSL_16BIT)
    override_cache(WOLFSSL_SHA512 "no")
endif()

# options that require sha512
if(WOLFSSL_OPENSSH OR
   WOLFSSL_WPAS OR
   WOLFSSL_FORTRESS)
    override_cache(WOLFSSL_SHA512 "yes")
endif()

if(WOLFSSL_SHA512)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SHA512")
endif()

# SHA384
add_option("WOLFSSL_SHA384"
    "Enable wolfSSL SHA-384 support (default: enabled)"
    "yes" "yes;no")

# options that don't require sha384
if(WOLFSSL_LEAN_PSK OR
   WOLFSSL_LEAN_TLS OR
   WOLFSSL_32BIT OR
   WOLFSSL_16BIT)
    override_cache(WOLFSSL_SHA384 "no")
endif()

# options that require sha384
if(WOLFSSL_OPENSSH OR
   WOLFSSL_WPAS OR
   WOLFSSL_FORTRESS)
    override_cache(WOLFSSL_SHA384 "yes")
endif()

if(WOLFSSL_SHA384)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SHA384")
endif()

# TODO: - Session certs
#       - SEP

add_option("WOLFSSL_KEYGEN"
    "Enable key generation (default: disabled)"
    "no" "yes;no")

add_option("WOLFSSL_DH_GEN_PARAMS"
    "Enable DH domain parameter generation with key generation -- protocols use the fixed FFDHE groups (default: enabled)"
    "yes" "yes;no")

add_option("WOLFSSL_CERTGEN"
    "Enable cert generation (default: disabled)"
    "no" "yes;no")

add_option("WOLFSSL_CERTREQ"
    "Enable cert request generation (default: disabled)"
    "no" "yes;no")

add_option("WOLFSSL_CERTEXT"
    "Enable cert request extensions (default: disabled)"
    "no" "yes;no")

add_option("WOLFSSL_CERTGENCACHE"
    "Enable decoded cert caching (default: disabled)"
    "no" "yes;no")

# Chain verify callback
add_option("WOLFSSL_CHAIN_VERIFY_CB"
    "Enable replacing peer certificate verification with a user callback (default: disabled)"
    "no" "yes;no")

# HKDF
add_option("WOLFSSL_HKDF"
    "Enable HKDF (HMAC-KDF) support (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_TLS13)
    override_cache(WOLFSSL_HKDF "yes")
endif()

if(WOLFSSL_HKDF)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_HKDF")
endif()

# DSA
add_option("WOLFSSL_DSA"
    "Enable DSA (default: disabled)"
    "no" "yes;no")

if(NOT WOLFSSL_DSA AND NOT WOLFSSL_OPENSSH)
    list(APPEND WOLFSSL_DEFINITIONS "-DNO_DSA")
endif()

# ECC Shamir
add_option("WOLFSSL_ECCSHAMIR"
    "Enable ECC Shamir (default: enabled)"
    "yes" "yes;no")

# ECC
add_option("WOLFSSL_ECC"
    "Enable ECC (default: enabled)"
    "yes" "yes;no;nonblock")

# lean psk doesn't need ecc
if(WOLFSSL_LEAN_PSK)
    override_cache(WOLFSSL_ECC "no")
endif()

if(WOLFSSL_OPENSSH OR
   WOLFSSL_NGINX OR
   WOLFSSL_SIGNAL)
    override_cache(WOLFSSL_ECC "yes")
endif()

if(WOLFSSL_ECC)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_ECC" "-DTFM_ECC256")

    if(WOLFSSL_ECCSHAMIR AND NOT WOLFSSL_LOW_RESOURCE)
        list(APPEND WOLFSSL_DEFINITIONS "-DECC_SHAMIR")
    endif()

    if("${WOLFSSL_ECC}" STREQUAL "nonblock")
        list(APPEND WOLFSSL_DEFINITIONS "-DWC_ECC_NONBLOCK")
    endif()
endif()

# ECCSI
add_option("WOLFSSL_ECCSI"
    "Enable ECCSI (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_ECCSI)
    if (NOT WOLFSSL_ECC)
        message(FATAL_ERROR "cannot enable ECCSI without enabling ECC.")
    endif()

    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFCRYPT_HAVE_ECCSI")
endif()

# SAKKE
add_option("WOLFSSL_SAKKE"
    "Enable SAKKE (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_SAKKE)
    if (NOT WOLFSSL_ECC)
        message(FATAL_ERROR "cannot enable SAKKE without enabling ECC.")
    endif()
    if (NOT WOLFSSL_RNG)
        message(FATAL_ERROR "cannot enable SAKKE without enabling RNG.")
    endif()

    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFCRYPT_HAVE_SAKKE")
endif()

# SipHash
# HashObject() uses it as a fast hash. Not a FIPS algorithm. Off by default
# on 16 and 32-bit CPUs, as it works on 64-bit words.
set(SIPHASH_DEFAULT "yes")
if(WOLFSSL_FIPS OR WOLFSSL_LEAN_PSK OR WOLFSSL_LEAN_TLS OR WOLFSSL_16BIT OR
   WOLFSSL_32BIT)
    set(SIPHASH_DEFAULT "no")
endif()
add_option("WOLFSSL_SIPHASH"
    "Enable SipHash (default: enabled)"
    ${SIPHASH_DEFAULT} "yes;no")

if(WOLFSSL_SIPHASH)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SIPHASH")
endif()

add_option("WOLFSSL_PUBLIC_MP"
    "Enable public MP API (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_WOLFSSH OR WOLFSSL_WPAS OR WOLFSSL_ECCSI)
    override_cache(WOLFSSL_PUBLIC_MP "yes")
endif()

if(WOLFSSL_PUBLIC_MP)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_PUBLIC_MP")
endif()

# TODO: - Compressed key
#       - FP ECC, fixed point cache ECC
#       - ECC encrypt
#       - PSK
#       - Single PSK identity

# ECC custom curves
add_option("WOLFSSL_ECCCUSTCURVES"
    "Enable ECC Custom Curves (default: disabled)"
    "no" "yes;no;all")

if(WOLFSSL_ECCCUSTCURVES)
    if("${WOLFSSL_ECCCUSTCURVES}" STREQUAL "all")
        list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_ECC_SECPR2")
        list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_ECC_SECPR3")
        list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_ECC_BRAINPOOL")
        list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_ECC_KOBLITZ")
        list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_ECC_CDH")
    endif()

    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_CUSTOM_CURVES")
endif()

# CURVE25519
set(WOLFSSL_CURVE25519_SMALL "no")
add_option("WOLFSSL_CURVE25519"
    "Enable Curve25519 (default: disabled)"
    "no" "yes;no;small;no128bit")

if(WOLFSSL_OPENSSH)
    override_cache(WOLFSSL_CURVE25519 "yes")
endif()

if(WOLFSSL_CURVE25519)
    if("${WOLFSSL_CURVE25519}" STREQUAL "small" OR WOLFSSL_LOW_RESOURCE)
        list(APPEND WOLFSSL_DEFINITIONS "-DCURVE25519_SMALL")
        set(WOLFSSL_CURVE25519_SMALL "yes")
    endif()

    if("${WOLFSSL_CURVE25519}" STREQUAL "no128bit" OR WOLFSSL_32BIT)
        list(APPEND WOLFSSL_DEFINITIONS "-DNO_CURVED25519_128BIT")
    endif()

    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_CURVE25519")
    set(WOLFSSL_FEMATH "yes")
endif()

# ED25519
set(WOLFSSL_ED25519_SMALL "no")
add_option("WOLFSSL_ED25519"
    "Enable ED25519 (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_OPENSSH OR WOLFSSL_CLU)
    override_cache(WOLFSSL_ED25519 "yes")
endif()

if(WOLFSSL_ED25519 AND NOT WOLFSSL_32BIT)
    if("${WOLFSSL_ED25519}" STREQUAL "small" OR WOLFSSL_LOW_RESOURCE)
        list(APPEND WOLFSSL_DEFINITIONS "-DED25519_SMALL")
        set(WOLFSSL_ED25519_SMALL "yes")
        set(WOLFSSL_CURVE25519_SMALL "yes")
    endif()

    if(NOT WOLFSSL_SHA512)
        message(FATAL_ERROR "cannot enable ed25519 without enabling sha512.")
    endif()

    set(WOLFSSL_FEMATH "yes")
    set(WOLFSSL_GEMATH "yes")
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_ED25519")

    # Part of WOLFSSL_ALL_CRYPTO.  Only emitted here, once Ed25519 is known to
    # be built, as settings.h rejects it without HAVE_ED25519.
    if(WOLFSSL_ALL_CRYPTO)
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_ED25519_STREAMING_VERIFY")
    endif()
endif()

# CURVE448
set(WOLFSSL_CURVE448_SMALL "no")
add_option("WOLFSSL_CURVE448"
    "Enable Curve448 (default: disabled)"
    "no" "yes;no;small")

if(WOLFSSL_CURVE448)
    if("${WOLFSSL_CURVE448}" STREQUAL "small" OR WOLFSSL_LOW_RESOURCE)
        list(APPEND WOLFSSL_DEFINITIONS "-DCURVE448_SMALL")
        set(WOLFSSL_CURVE448_SMALL "yes")
    endif()

    if("${WOLFSSL_CURVE448}" STREQUAL "no128bit" OR WOLFSSL_32BIT)
        list(APPEND WOLFSSL_DEFINITIONS "-DNO_CURVED448_128BIT")
    endif()

    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_CURVE448")
    set(WOLFSSL_FE448 "yes")
endif()

# ED448
set(WOLFSSL_ED448_SMALL "no")
add_option("WOLFSSL_ED448"
    "Enable ED448 (default: disabled)"
    "no" "yes;no;small")

if(WOLFSSL_ED448 AND NOT WOLFSSL_32BIT)
    if("${WOLFSSL_ED448}" STREQUAL "small" OR WOLFSSL_LOW_RESOURCE)
        list(APPEND WOLFSSL_DEFINITIONS "-DED448_SMALL")
        set(WOLFSSL_ED448_SMALL "yes")
        set(WOLFSSL_CURVE448_SMALL "yes")
    endif()

    if(NOT WOLFSSL_SHA512)
        message(FATAL_ERROR "cannot enable ed448 without enabling sha512.")
    endif()

    set(WOLFSSL_FE448 "yes")
    set(WOLFSSL_GE448 "yes")
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_ED448")

    # Part of WOLFSSL_ALL_CRYPTO.  Only emitted here, once Ed448 is known to
    # be built, as settings.h rejects it without HAVE_ED448.
    if(WOLFSSL_ALL_CRYPTO)
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_ED448_STREAMING_VERIFY")
    endif()

    # EdDSA448 requires SHAKE256 which requires SHA-3
    override_cache(WOLFSSL_SHAKE256 "yes")
endif()

# Error strings
add_option("WOLFSSL_ERROR_STRINGS"
    "Enable error strings table (default: enabled)"
    "yes" "yes;no")

if(NOT WOLFSSL_ERROR_STRINGS)
    list(APPEND WOLFSSL_DEFINITIONS "-DNO_ERROR_STRINGS")
else()
    # turn off error strings if leanpsk or leantls on
    if(WOLFSSL_LEAN_PSK OR WOLFSSL_LEAN_TLS)
        list(APPEND WOLFSSL_DEFINITIONS "-DNO_ERROR_STRINGS")
        override_cache(WOLFSSL_ERROR_STRINGS "no")
    endif()
endif()

# Error queue
add_option("WOLFSSL_ERROR_QUEUE"
    "Enables adding nodes to error queue when compiled with OPENSSL_EXTRA (default: enabled)"
    "yes" "yes;no")

if(NOT WOLFSSL_ERROR_QUEUE)
    list(APPEND WOLFSSL_DEFINITIONS "-DNO_ERROR_QUEUE")
endif()

# Old TLS
add_option("WOLFSSL_OLD_TLS"
    "Enable old TLS versions < 1.2 (default: disabled)"
    "no" "yes;no")

if(NOT WOLFSSL_OLD_TLS)
    list(APPEND WOLFSSL_DEFINITIONS "-DNO_OLD_TLS")
else()
    # turn off old if leanpsk or leantls on
    if(WOLFSSL_LEAN_PSK OR WOLFSSL_LEAN_TLS)
        list(APPEND WOLFSSL_DEFINITIONS "-DNO_OLD_TLS")
        override_cache(WOLFSSL_OLD_TLS "no")
    endif()
endif()

# TLS (enabled by default; disable for wolfCrypt-only)
add_option("WOLFSSL_TLS" "Enable TLS (default: enabled)" "yes" "yes;no")
if(NOT WOLFSSL_TLS)
    list(APPEND WOLFSSL_DEFINITIONS "-DNO_TLS")
    default_option(WOLFSSL_SECURE_RENEGOTIATION_INFO "no")
    # signed_certificate_timestamp needs the TLS layer.
    force_option(WOLFSSL_SCT "no")
    # record_size_limit needs the TLS layer, and its API is compiled only with it, so
    # an explicit -DWOLFSSL_RECORDSIZELIMIT=yes is overridden here, as --disable-tls does.
    force_option(WOLFSSL_RECORDSIZELIMIT "no")
endif()

# TLSv1.2
add_option("WOLFSSL_TLSV12"
    "Enable TLS versions 1.2 (default: enabled)"
    "yes" "yes;no")

# TODO: - TLSv1.0
#       - SSLv3
#       - Stack size
#       - Stack size verbose

# Memory
add_option("WOLFSSL_MEMORY"
    "Enable memory callbacks (default: enabled)"
    "yes" "yes;no")

if(NOT WOLFSSL_MEMORY)
    list(APPEND WOLFSSL_DEFINITIONS "-DNO_WOLFSSL_MEMORY")
else()
    # turn off memory cb if leanpsk or leantls on
    if(WOLFSSL_LEAN_PSK OR WOLFSSL_LEAN_TLS)
        list(APPEND WOLFSSL_DEFINITIONS "-DNO_WOLFSSL_MEMORY")
    endif()
endif()

# TODO: - Track memory
#       - Memory log
#       - Stack log

# RSA
add_option("WOLFSSL_RSA"
    "Enable RSA (default: enabled)"
    "yes" "yes;no")

if(NOT WOLFSSL_RSA)
    list(APPEND WOLFSSL_DEFINITIONS "-DNO_RSA")
else()
    if(WOLFSSL_LEAN_PSK OR WOLFSSL_LEAN_TLS)
        list(APPEND WOLFSSL_DEFINITIONS "-DNO_RSA")
        override_cache(WOLFSSL_RSA "no")
    endif()
endif()

# RSA Direct
add_option("WOLFSSL_WC_RSA_DIRECT"
    "Enable RSA Direct (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_RSA AND WOLFSSL_WC_RSA_DIRECT)
    list(APPEND WOLFSSL_DEFINITIONS "-DWC_RSA_DIRECT")
endif()

# OAEP
add_option("WOLFSSL_OAEP"
    "Enable RSA OAEP (default: enabled)"
    "yes" "yes;no")

if(NOT WOLFSSL_OAEP)
    list(APPEND WOLFSSL_DEFINITIONS "-DWC_NO_RSA_OAEP")
endif()

# TODO: - RSA public only
#       - RSA verify inline only

# RSA-PSS
add_option("WOLFSSL_RSA_PSS"
    "Enable RSA-PSS (default: disabled)"
    "no" "yes;no")

if(NOT WOLFSSL_RSA)
    override_cache(WOLFSSL_RSA_PSS "no")
else()
    if(WOLFSSL_TLS13)
        override_cache(WOLFSSL_RSA_PSS "yes")
    endif()
endif()
if(WOLFSSL_RSA_PSS)
    list(APPEND WOLFSSL_DEFINITIONS "-DWC_RSA_PSS")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_PSS_LONG_SALT")
endif()

# DH
add_option("WOLFSSL_DH"
    "Enable DH (default: enabled)"
    "yes" "yes;no;const")

if(WOLFSSL_OPENSSH)
    override_cache(WOLFSSL_DH "yes")
endif()

if(NOT WOLFSSL_DH)
    list(APPEND WOLFSSL_DEFINITIONS "-DNO_DH")
else()
    if(WOLFSSL_LEAN_PSK OR WOLFSSL_LEAN_TLS)
      list(APPEND WOLFSSL_DEFINITIONS "-DNO_DH")
      override_cache(WOLFSSL_DH "no")
    endif()
endif()

if("${WOLFSSL_DH}" STREQUAL "const")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_DH_CONST")
    set(WOLFSSL_DH_CONST "yes")
endif()

# TODO: - Anonymous

# ASN
# turn off asn, which means no certs, no rsa, no dsa, no ecc,
# and no big int (unless dh is on)
add_option("WOLFSSL_ASN"
    "Enable ASN (default: enabled)"
    "yes" "yes;no")

if(NOT WOLFSSL_ASN)
    list(APPEND WOLFSSL_DEFINITIONS "-DNO_ASN" "-DNO_CERTS")

    if(NOT WOLFSSL_DH AND NOT WOLFSSL_ECC)
        # DH and ECC need bigint
        list(APPEND WOLFSSL_DEFINITIONS "-DNO_BIG_INT")
    endif()
else()
    # turn off ASN if leanpsk on
    if(WOLFSSL_LEAN_PSK)
        list(APPEND WOLFSSL_DEFINITIONS
            "-DNO_ASN"
            "-DNO_CERTS"
            "-DNO_BIG_INT")
        override_cache(WOLFSSL_ASN "no")
    else()
        if("${WOLFSSL_ASN}" STREQUAL "nocrypt")
            list(APPEND WOLFSSL_DEFINITIONS "-DNO_ASN_CRYPT")
            # TODO: verify that this is correct
            override_cache(WOLFSSL_PWDBASED "no")
        endif()
    endif()
endif()

if(WOLFSSL_RSA AND NOT WOLFSSL_RSA_VFY AND NOT WOLFSSL_ASN)
    message(FATAL_ERROR "please disable rsa if disabling asn.")
endif()

if(WOLFSSL_DSA AND NOT WOLFSSL_ASN)
    message(FATAL_ERROR "please disable dsa if disabling asn.")
endif()

# DH and ECC need bigint
if(NOT WOLFSSL_ASN AND
   NOT WOLFSSL_DH AND
   NOT WOLFSSL_ECC AND
   NOT WOLFSSL_RSA)
    override_cache(WOLFSSL_FAST_MATH "no")
    set(WOLFSSL_SLOWMATH "no")
endif()

# AES
add_option("WOLFSSL_AES"
    "Enable AES (default: enabled)"
    "yes" "yes;no")

if(NOT WOLFSSL_AES)
    list(APPEND WOLFSSL_DEFINITIONS "-DNO_AES")

    if(WOLFSSL_FORTRESS)
        message(FATAL_ERROR "fortress requires aes")
    endif()
    if(WOLFSSL_ECC_ENCRYPT)
        message(FATAL_ERROR "cannot enable eccencrypt and hkdf without aes.")
    endif()
    if(WOLFSSL_AESGCM)
        message(FATAL_ERROR "AESGCM requires AES.")
    endif()
    if(WOLFSSL_AESCCM)
        message(FATAL_ERROR "AESCCM requires AES.")
    endif()
    if(WOLFSSL_AESCTR)
        message(FATAL_ERROR "AESCTR requires AES.")
    endif()
    if(WOLFSSL_AESECB)
        message(FATAL_ERROR "AES-ECB requires AES.")
    endif()
    if(WOLFSSL_AESCTS)
        message(FATAL_ERROR "AES-CTS requires AES.")
    endif()
else()
    if(WOLFSSL_LEAN_PSK)
        list(APPEND WOLFSSL_DEFINITIONS "-DNO_AES")
        override_cache(WOLFSSL_AES "no")
    endif()
endif()

# Coding
add_option("WOLFSSL_CODING"
    "Enable coding base 16/64 (default: enabled)"
    "yes" "yes;no")

if(NOT WOLFSSL_CODING)
    list(APPEND WOLFSSL_DEFINITIONS "-DNO_CODING")
else()
    # turn off CODING if leanpsk on
    if(WOLFSSL_LEAN_PSK)
        list(APPEND WOLFSSL_DEFINITIONS "-DNO_CODING")
        override_cache(WOLFSSL_CODING "no")
    endif()
endif()

# TODO: - Base16

# DES3
set(WOLFSSL_DES3_HELP_STRING "Enable DES3 (default: disabled)")
add_option("WOLFSSL_DES3" ${WOLFSSL_DES3_HELP_STRING} "no" "yes;no")

if(WOLFSSL_OPENSSH OR
   WOLFSSL_QT OR
   WOLFSSL_OPENVPN OR
   WOLFSSL_WPAS OR
   WOLFSSL_ASIO)
    override_cache(WOLFSSL_DES3 "yes")
endif()

# DES3 TLS Suites
set(WOLFSSL_DES3_TLS_SUITES_STRING "Enable DES3 TLS cipher suites (default: disabled)")
add_option("WOLFSSL_DES3_TLS_SUITES" ${WOLFSSL_DES3_TLS_SUITES_STRING} "no" "yes;no")

if(NOT WOLFSSL_DES3_TLS_SUITES)
    list(APPEND WOLFSSL_DEFINITIONS "-DNO_DES3_TLS_SUITES")
endif()

# ARC4
set(WOLFSSL_ARC4_HELP_STRING "Enable ARC4 (default: disabled)")
add_option("WOLFSSL_ARC4" ${WOLFSSL_ARC4_HELP_STRING} "no" "yes;no")

if(WOLFSSL_OPENSSH OR WOLFSSL_WPAS)
    override_cache(WOLFSSL_ARC4 "yes")
endif()

# MD5
set(WOLFSSL_MD5_HELP_STRING "Enable MD5 (default: disabled)")
add_option("WOLFSSL_MD5" ${WOLFSSL_MD5_HELP_STRING} "no" "yes;no")

if(WOLFSSL_WPAS OR
   WOLFSSL_HAPROXY OR
   WOLFSSL_NGINX OR
   WOLFSSL_OPENSSH OR
   WOLFSSL_OPENSSLEXTRA OR
   WOLFSSL_OPENVPN OR
   WOLFSSL_OLD_TLS OR
   WOLFSSL_FORTRESS OR
   WOLFSSL_LIGHTY OR
   WOLFSSL_DES3 OR
   WOLFSSL_OPENSSLALL)
    override_cache(WOLFSSL_MD5 "yes")
endif()

if(NOT WOLFSSL_MD5)
    list(APPEND WOLFSSL_DEFINITIONS "-DNO_MD5" "-DNO_OLD_TLS")
endif()

# SHA
add_option("WOLFSSL_SHA"
    "Enable SHA (default: enabled)"
    "yes" "yes;no")

if(NOT WOLFSSL_SHA)
    list(APPEND WOLFSSL_DEFINITIONS "-DNO_SHA" "-DNO_OLD_TLS")
else()
    # turn off SHA if leanpsk or leantls on
    if(WOLFSSL_LEAN_PSK OR WOLFSSL_LEAN_TLS)
        list(APPEND WOLFSSL_DEFINITIONS "-DNO_SHA" "-DNO_OLD_TLS")
        override_cache(WOLFSSL_SHA "no")
    endif()
endif()

# TODO: - Web server
#       - Web client
add_option("WOLFSSL_CMAC"
    "Enable CMAC (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_WPAS OR
   WOLFSSL_NTP OR
   WOLFSSL_AESSIV)
    override_cache(WOLFSSL_CMAC "yes")
endif()

if(WOLFSSL_CMAC)
    if (NOT WOLFSSL_AES)
        message(FATAL_ERROR "Cannot use CMAC without AES.")
    else()
        list(APPEND WOLFSSL_DEFINITIONS
            "-DWOLFSSL_CMAC"
            "-DWOLFSSL_AES_DIRECT")
    endif()
endif()

# SHE (Secure Hardware Extension) key update message generation
# standard: core SHE support, extended: adds custom KDF/header overrides
add_option("WOLFSSL_SHE"
    "Enable SHE key update support (standard|extended|no)"
    "no" "standard;extended;no")

if(WOLFSSL_SHE STREQUAL "standard" OR WOLFSSL_SHE STREQUAL "extended")
    if (NOT WOLFSSL_AES)
        message(FATAL_ERROR "Cannot use SHE without AES.")
    else()
        list(APPEND WOLFSSL_DEFINITIONS
            "-DWOLFSSL_SHE"
            "-DWOLFSSL_CMAC"
            "-DWOLFSSL_AES_DIRECT")
        override_cache(WOLFSSL_CMAC "yes")
        override_cache(WOLFSSL_AESCBC "yes")
    endif()
endif()

if(WOLFSSL_SHE STREQUAL "extended")
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_SHE_EXTENDED")
endif()

# TODO: - RC2
#       - FIPS, again (there's more logic for FIPS in configure.ac)
#       - Selftest

# SHA224
if(WOLFSSL_SHA224)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SHA224")
endif()

# SHA3
if("${WOLFSSL_SHA3}" STREQUAL "small")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SHA3_SMALL")
    override_cache(WOLFSSL_SHA3 "yes")
endif()

if(WOLFSSL_SHA3 AND NOT WOLFSSL_32BIT)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SHA3")
endif()

# SHAKE256
if(WOLFSSL_SHAKE256)
    if(NOT WOLFSSL_32BIT)
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SHAKE256")

        if(NOT WOLFSSL_SHA3)
            message(FATAL_ERROR "Must have SHA-3 enabled: --enable-sha3")
        endif()
    endif()
else()
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_NO_SHAKE256")
endif()

# SHAKE128
if(WOLFSSL_SHAKE128)
    if(NOT WOLFSSL_32BIT)
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SHAKE128")

        if(NOT WOLFSSL_SHA3)
            message(FATAL_ERROR "Must have SHA-3 enabled: --enable-sha3")
        endif()
    endif()
else()
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_NO_SHAKE128")
endif()

# cSHAKE / KMAC
if(WOLFSSL_CSHAKE)
    if(NOT WOLFSSL_SHA3)
        message(FATAL_ERROR "Must have SHA-3 enabled: --enable-sha3")
    endif()
    # SHA-3 (and hence SHAKE/cSHAKE/KMAC) is only emitted for non-32-bit builds;
    # keep these in step so they are never defined without SHAKE.
    if(NOT WOLFSSL_32BIT)
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_CSHAKE")
        if(WOLFSSL_KMAC)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_KMAC")
        endif()
    endif()
endif()

# POLY1305
set(POLY1305_DEFAULT "yes")
if(WOLFSSL_FIPS)
    set(POLY1305_DEFAULT "no")
endif()

set(WOLFSSL_POLY1305_HELP_STRING "Enable wolfSSL POLY1305 support (default: enabled)")
add_option("WOLFSSL_POLY1305" ${WOLFSSL_POLY1305_HELP_STRING} ${POLY1305_DEFAULT} "yes;no")

# leanpsk and leantls don't need poly1305
if(WOLFSSL_LEAN_PSK OR WOLFSSL_LEAN_TLS)
    override_cache(WOLFSSL_POLY1305 "no")
endif()

if(WOLFSSL_POLY1305)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DHAVE_POLY1305"
        "-DHAVE_ONE_TIME_AUTH")
endif()

# CHACHA
set(CHACHA_DEFAULT "yes")
if(WOLFSSL_FIPS)
    set(CHACHA_DEFAULT "no")
endif()

add_option("WOLFSSL_CHACHA"
    "Enable CHACHA (default: enabled). Use `=noasm` to disable ASM AVX/AVX2 speedups"
    ${CHACHA_DEFAULT} "yes;no;noasm")

# leanpsk and leantls don't need chacha
if(WOLFSSL_LEAN_PSK OR WOLFSSL_LEAN_TLS)
    override_cache(WOLFSSL_CHACHA "no")
endif()

if(("${WOLFSSL_CHACHA}" STREQUAL "noasm") OR NOT WOLFSSL_ASM)
    list(APPEND WOLFSSL_DEFINITIONS "-DNO_CHACHA_ASM")
endif()

if(NOT ("${WOLFSSL_CHACHA}" STREQUAL "noasm") AND WOLFSSL_CHACHA)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_CHACHA")
endif()

# TODO: - XCHACHA

# SRAM PUF
add_option("WOLFSSL_PUF"
    "Enable SRAM PUF support (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_PUF)
    # PUF BCH error-correction profile (only surfaced when PUF is enabled).
    # Other t values and WC_PUF_NUM_CODEWORDS can still be set via CFLAGS.
    add_option("WOLFSSL_PUF_PROFILE"
        "PUF BCH profile: balanced (t=10), small (t=7), strong (t=13), strongest (t=15)"
        "balanced" "balanced;small;strong;strongest")

    # Codeword count. Plain cache STRING (not add_option) so a number is kept
    # rather than reduced to yes/no. The cache name deliberately differs from
    # the C macro: the loop that turns WOLFSSL_DEFINITIONS into CMake vars
    # before configure_file() would otherwise clobber this cache entry.
    # NOTE: setting WC_PUF_NUM_CODEWORDS through raw CMAKE_C_FLAGS bypasses
    # WOLFSSL_DEFINITIONS and so can never reach the generated options.h,
    # leaving the application and library with different sizeof(wc_PufCtx).
    # Use this option instead.
    set(WOLFSSL_PUF_NUM_CODEWORDS "" CACHE STRING
        "Number of PUF BCH codewords (1-4095, default: 16)")

    # Readout health-test band, same cache-name reasoning as above. An
    # application that measures a region with wc_PufCheckSram needs the same
    # band as the library, so route it through options.h rather than CFLAGS.
    set(WOLFSSL_PUF_HW_MIN_PCT "" CACHE STRING
        "PUF readout minimum Hamming weight, percent (1-98, default: 35)")
    set(WOLFSSL_PUF_HW_MAX_PCT "" CACHE STRING
        "PUF readout maximum Hamming weight, percent (2-99, default: 65)")

    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_PUF"
        "-DWOLFSSL_PUF_SRAM"
        "-DHAVE_HKDF")
    if(WOLFSSL_PUF_NUM_CODEWORDS)
        if(NOT WOLFSSL_PUF_NUM_CODEWORDS MATCHES "^[0-9]+$" OR
           WOLFSSL_PUF_NUM_CODEWORDS LESS 1 OR
           WOLFSSL_PUF_NUM_CODEWORDS GREATER 4095)
            message(FATAL_ERROR
                "WOLFSSL_PUF_NUM_CODEWORDS must be an integer from 1 to 4095")
        endif()
        list(APPEND WOLFSSL_DEFINITIONS
            "-DWC_PUF_NUM_CODEWORDS=${WOLFSSL_PUF_NUM_CODEWORDS}")
    endif()
    foreach(pufBand MIN MAX)
        if(WOLFSSL_PUF_HW_${pufBand}_PCT)
            if(NOT WOLFSSL_PUF_HW_${pufBand}_PCT MATCHES "^[0-9]+$" OR
               WOLFSSL_PUF_HW_${pufBand}_PCT LESS 1 OR
               WOLFSSL_PUF_HW_${pufBand}_PCT GREATER 99)
                message(FATAL_ERROR
                    "WOLFSSL_PUF_HW_${pufBand}_PCT must be an integer from 1 to 99")
            endif()
            list(APPEND WOLFSSL_DEFINITIONS
                "-DWC_PUF_HW_${pufBand}_PCT=${WOLFSSL_PUF_HW_${pufBand}_PCT}")
        endif()
    endforeach()
    if(WOLFSSL_PUF_HW_MIN_PCT AND WOLFSSL_PUF_HW_MAX_PCT AND
       NOT WOLFSSL_PUF_HW_MIN_PCT LESS WOLFSSL_PUF_HW_MAX_PCT)
        message(FATAL_ERROR
            "WOLFSSL_PUF_HW_MIN_PCT must be less than WOLFSSL_PUF_HW_MAX_PCT")
    endif()
    if(WOLFSSL_PUF_PROFILE STREQUAL "small")
        list(APPEND WOLFSSL_DEFINITIONS "-DWC_PUF_BCH_T=7")
    elseif(WOLFSSL_PUF_PROFILE STREQUAL "strong")
        list(APPEND WOLFSSL_DEFINITIONS "-DWC_PUF_BCH_T=13")
    elseif(WOLFSSL_PUF_PROFILE STREQUAL "strongest")
        list(APPEND WOLFSSL_DEFINITIONS "-DWC_PUF_BCH_T=15")
    elseif(NOT WOLFSSL_PUF_PROFILE STREQUAL "balanced")
        message(FATAL_ERROR
            "WOLFSSL_PUF_PROFILE must be balanced, small, strong, or strongest")
    endif()
    override_cache(WOLFSSL_HKDF "yes")
endif()

# PUF test mode (synthetic SRAM data injection)
add_option("WOLFSSL_PUF_TEST"
    "Enable PUF test mode with synthetic data (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_PUF_TEST)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_PUF_TEST")
endif()

# Hash DRBG
add_option("WOLFSSL_HASH_DRBG"
    "Enable Hash DRBG support (default: enabled)"
    "yes" "yes;no")

if(WOLFSSL_HASH_DRBG)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_HASHDRBG")
else()
    # turn on Hash DRBG if FIPS is on
    if(WOLFSSL_FIPS)
        list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_HASHDRBG")
        override_cache(WOLFSSL_HASH_DRBG "yes")
    else()
        list(APPEND WOLFSSL_DEFINITIONS "-DWC_NO_HASHDRBG")
    endif()
endif()

# CTR_DRBG shares the DRBG framework (HAVE_HASHDRBG).
if(NOT WOLFSSL_CTR_DRBG STREQUAL "no")
    if(NOT WOLFSSL_HASH_DRBG)
        message(FATAL_ERROR "WOLFSSL_CTR_DRBG needs the DRBG framework: do not disable WOLFSSL_HASH_DRBG.")
    endif()
    if(WOLFSSL_FIPS)
        message(FATAL_ERROR "WOLFSSL_CTR_DRBG is not part of any FIPS module.")
    endif()
    if(NOT WOLFSSL_AES)
        message(FATAL_ERROR "WOLFSSL_CTR_DRBG requires AES.")
    endif()
    if(NOT WOLFSSL_AESCBC)
        message(FATAL_ERROR "WOLFSSL_CTR_DRBG requires AES-CBC (its derivation function).")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_DRBG_CTR")
    if(WOLFSSL_AES_TOUCH_LINES STREQUAL "")
        message(STATUS "CTR_DRBG turns on AES touch-lines for the C table AES (not bitsliced; 32-bit Arm asm without the crypto extensions is moved to the C table AES; the RISC-V, PowerPC and other Arm table asm is not hardened), for all AES in the build: much slower table AES (about 25x on x86_64), hardware AES unaffected. WOLFSSL_AES_TOUCH_LINES=no opts out.")
    endif()
    if(WOLFSSL_CTR_DRBG STREQUAL "aes128")
        message(WARNING "WOLFSSL_CTR_DRBG=aes128: every default WC_RNG gets 128-bit security strength, below the 256 bits of the Hash DRBGs.")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_DRBG_CTR_AES128")
    elseif(WOLFSSL_CTR_DRBG STREQUAL "aes256")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_DRBG_CTR_AES256")
    endif()
endif()

# Filesystem
if(WOLFSSL_LINUX_KM)
    set(FILESYSTEM_DEFAULT "no")
else()
    set(FILESYSTEM_DEFAULT "yes")
endif()

add_option("WOLFSSL_FILESYSTEM"
    "Enable Filesystem support (default: enabled)"
    ${FILESYSTEM_DEFAULT} "yes;no")

if(NOT WOLFSSL_FILESYSTEM)
    list(APPEND WOLFSSL_DEFINITIONS "-DNO_FILESYSTEM")
else()
    if(WOLFSSL_LEAN_PSK OR WOLFSSL_LEAN_TLS)
        list(APPEND WOLFSSL_DEFINITIONS "-DNO_FILESYSTEM")
        override_cache(WOLFSSL_FILESYSTEM "no")
    endif()
endif()

# Inline function support
add_option("WOLFSSL_INLINE"
    "Enable inline functions (default: enabled)"
    "yes" "yes;no")

if(NOT WOLFSSL_INLINE)
    list(APPEND WOLFSSL_DEFINITIONS "-DNO_INLINE")
endif()

add_option("WOLFSSL_ARMASM_INLINE"
    "Enable ARM assembly inline functions (default: disabled)"
    "no" "yes;no")

if (WOLFSSL_ARMASM_INLINE)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_ARMASM_INLINE")
endif()

# TODO:
#       - CRL monitor
#       - User crypto
#       - Max fragment length
#       - ALPN
#       - Trusted CA indication
#       - Truncated HMAC
#       - Renegotiation indication
#       - Secure renegotiation

add_option(WOLFSSL_OCSP "Enable OCSP (default: disabled)" "no" "yes;no")
add_option(WOLFSSL_OCSPSTAPLING "Enable OCSP Stapling (default: disabled)" "no" "yes;no")
add_option(WOLFSSL_OCSPSTAPLING_V2 "Enable OCSP Stapling v2 (default: disabled)" "no" "yes;no")
add_option(WOLFSSL_CRL
    "Enable CRL (Use =io for inline CRL HTTP GET) (default: disabled)"
    "no" "yes;no;io")


set(SNI_DEFAULT "no")
if(("${CMAKE_SYSTEM_PROCESSOR}" MATCHES "x86_64|x86|AMD64|arm64") OR
    ("${CMAKE_SYSTEM_PROCESSOR}" STREQUAL "aarch64"))
    set(SNI_DEFAULT "yes")
endif()
set(WOLFSSL_SNI_HELP_STRING "Enable SNI (default: disabled)")
add_option(WOLFSSL_SNI ${WOLFSSL_SNI_HELP_STRING} ${SNI_DEFAULT} "yes;no")

set(WOLFSSL_TLSX_HELP_STRING "Enable all TLS Extensions (default: disabled)")
add_option(WOLFSSL_TLSX ${WOLFSSL_TLSX_HELP_STRING} "no" "yes;no")

add_option(WOLFSSL_EX_DATA
    "Enable app data (default: disabled)"
    "no" "yes;no")

if (WOLFSSL_EX_DATA)
    list(APPEND WOLFSSL_DEFINITIONS
      "-DHAVE_EX_DATA")
endif()

# Supported elliptic curves extensions
add_option("WOLFSSL_SUPPORTED_CURVES"
    "Enable Supported Elliptic Curves (default: enabled)"
    "yes" "yes;no")

if(WOLFSSL_SUPPORTED_CURVES)
    if(NOT WOLFSSL_ECC AND NOT WOLFSSL_CURVE25519 AND NOT WOLFSSL_CURVE448)
        override_cache(WOLFSSL_SUPPORTED_CURVES "no")
    else()
        list(APPEND WOLFSSL_DEFINITIONS
            "-DHAVE_TLS_EXTENSIONS"
            "-DHAVE_SUPPORTED_CURVES")
    endif()
endif()

# Diffie-Hellman
if(WOLFSSL_DH)
    if(WOLFSSL_TLS13 OR WOLFSSL_SUPPORTED_CURVES)
        list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_FFDHE_2048")
    endif()
endif()

# TODO: - FFDHE params only

# TLS 1.3 Requires either ECC or (RSA/DH), or CURVE25519/ED25519 or CURVE448/ED448
if (NOT WOLFSSL_ECC AND
    (NOT WOLFSSL_RSA OR NOT WOLFSSL_DH) AND
    (NOT WOLFSSL_CURVE25519 OR NOT WOLFSSL_ED25519) AND
    (NOT WOLFSSL_CURVE448 AND NOT WOLFSSL_ED448) AND
    NOT WOLFSSL_MLKEM)
    override_cache(WOLFSSL_TLS13 "no")
endif()
# ML-KEM hybrids need an ECC, X25519 or X448 base.
if(WOLFSSL_TLS13 AND WOLFSSL_MLKEM AND WOLFSSL_TLS_NO_MLKEM_STANDALONE AND
   NOT WOLFSSL_ECC AND NOT WOLFSSL_CURVE25519 AND NOT WOLFSSL_CURVE448)
    message(STATUS "No ECC/Curve25519/Curve448 base for ML-KEM hybrids; "
        "enabling standalone ML-KEM for TLS 1.3")
    override_cache(WOLFSSL_TLS_NO_MLKEM_STANDALONE "no")
endif()
if(WOLFSSL_TLS_NO_MLKEM_STANDALONE)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_TLS_NO_MLKEM_STANDALONE")
endif()
if (WOLFSSL_TLS13)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DHAVE_SUPPORTED_CURVES"
        "-DWOLFSSL_TLS13"
        "-DHAVE_TLS_EXTENSIONS"
        )
endif()

# Session Ticket Extension
add_option("WOLFSSL_SESSION_TICKET"
    "Enable Session Ticket (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_NGINX OR WOLFSSL_WPAS OR WOLFSSL_HAPROXY OR WOLFSSL_LIGHTY)
    override_cache(WOLFSSL_SESSION_TICKET "yes")
endif()

if(WOLFSSL_SESSION_TICKET)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DHAVE_TLS_EXTENSIONS"
        "-DHAVE_SESSION_TICKET")
endif()

add_option("WOLFSSL_SESSION_CACHE_REF"
    "Enable deprecated wolfSSL_get_session() session cache references (default: disabled)"
    "no" "yes;no")

if(NOT WOLFSSL_SESSION_CACHE_REF)
    list(APPEND WOLFSSL_DEFINITIONS "-DNO_SESSION_CACHE_REF")
elseif(NOT "-DNO_SESSION_CACHE_REF" IN_LIST WOLFSSL_DEFINITIONS)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SESSION_CACHE_REF")
else()
    # A bundle (WOLFSSL_NGINX, WOLFSSL_CURL, ...) appends the define straight
    # to the list. Sync the option with it, as configure warns and clears
    # ENABLED_SESSION_CACHE_REF.
    message(WARNING "WOLFSSL_SESSION_CACHE_REF=yes ignored: "
        "NO_SESSION_CACHE_REF is already set by another option")
    override_cache(WOLFSSL_SESSION_CACHE_REF "no")
endif()

# Without a classic key exchange TLS 1.2 and older have no cipher suite.
set(_wolfssl_kex_flags "${WOLFSSL_DEFINITIONS} ${CMAKE_C_FLAGS}")
if(WOLFSSL_TLS AND NOT WOLFSSL_CRYPT_ONLY AND WOLFSSL_TLSV12 AND
   WOLFSSL_TLS13 AND WOLFSSL_MLKEM AND NOT WOLFSSL_DH AND NOT WOLFSSL_ECC AND
   NOT WOLFSSL_CURVE25519 AND NOT WOLFSSL_CURVE448 AND NOT WOLFSSL_PSK AND
   NOT WOLFSSL_LEAN_PSK AND NOT WOLFSSL_STUNNEL AND NOT WOLFSSL_MCAST AND
   (NOT WOLFSSL_DTLS OR WOLFSSL_DTLS13) AND
   NOT _wolfssl_kex_flags MATCHES
       "-DWOLFSSL_STATIC_RSA|-DWOLFSSL_STATIC_DH|-DWOLFSSL_ALLOW_NO_SUITES|-DHAVE_CSHARP")
    wolfssl_option_user_set(WOLFSSL_TLSV12 _wolfssl_user_tlsv12)
    if(_wolfssl_user_tlsv12 OR WOLFSSL_OLD_TLS)
        message(WARNING "TLS 1.2 kept with no cipher suite to negotiate.")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_ALLOW_NO_SUITES")
    else()
        message(STATUS "TLS 1.2 has no key exchange; disabling it.")
        override_cache(WOLFSSL_TLSV12 "no")
    endif()
endif()

if(NOT WOLFSSL_TLSV12)
    # A wolfCrypt-only build has no handshake to be left without, so only a
    # build that keeps TLS has to agree on which versions remain.
    if(WOLFSSL_TLS)
        # Compiling the pre-TLS-1.3 handshake out leaves the versions built on
        # top of it with nothing to run on, so reject them the way configure does.
        if(WOLFSSL_OLD_TLS)
            message(FATAL_ERROR
                "WOLFSSL_TLSV12=no cannot be combined with WOLFSSL_OLD_TLS=yes: "
                "TLS 1.0 and 1.1 use the TLS 1.2 handshake.")
        endif()
        if(NOT WOLFSSL_TLS13)
            message(FATAL_ERROR
                "WOLFSSL_TLSV12=no needs WOLFSSL_TLS13=yes: no TLS version "
                "would be left to negotiate.")
        endif()
        if(WOLFSSL_MCAST)
            message(FATAL_ERROR
                "WOLFSSL_TLSV12=no cannot be combined with WOLFSSL_MCAST: "
                "multicast rides on DTLS 1.2 and its NULL cipher suite.")
        endif()
        if(WOLFSSL_DTLS AND NOT WOLFSSL_DTLS13)
            message(FATAL_ERROR
                "WOLFSSL_TLSV12=no with WOLFSSL_DTLS=yes needs "
                "WOLFSSL_DTLS13=yes: DTLS 1.2 uses the TLS 1.2 handshake.")
        endif()
    endif()
    # NO_OLD_TLS is already in the list: the check above leaves
    # WOLFSSL_OLD_TLS off, which is what adds it.
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_NO_TLS12")
endif()

add_option("WOLFSSL_TICKET_NONCE_MALLOC"
    "Enable dynamic allocation of ticket nonces (default: undefined, settings.h enables it for eligible TLS 1.3 clients)"
    "undefined" "yes;no;undefined")

if("${WOLFSSL_TICKET_NONCE_MALLOC}" STREQUAL "yes")
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_TICKET_NONCE_MALLOC")
elseif("${WOLFSSL_TICKET_NONCE_MALLOC}" STREQUAL "no")
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_NO_TICKET_NONCE_MALLOC")
else()
    set(WOLFSSL_TICKET_NONCE_MALLOC OFF)   # keeps options.h to settings.h
endif()

# Extended master secret extension
add_option("WOLFSSL_EXTENDED_MASTER"
    "Enable Extended Master Secret (default: enabled)"
    "yes" "yes;no")

if(WOLFSSL_EXTENDED_MASTER)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_EXTENDED_MASTER")
endif()


if(NOT WOLFSSL_ARC4)
    list(APPEND WOLFSSL_DEFINITIONS "-DNO_RC4")
else()
    # turn off ARC4 if leanpsk or leantls on
    if(WOLFSSL_LEAN_PSK OR WOLFSSL_LEAN_TLS)
        list(APPEND WOLFSSL_DEFINITIONS "-DNO_RC4")
        override_cache(WOLFSSL_ARC4 "no")
    else()
        # Deprecated algorithm handling, as configure.ac does for ARC4.
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_ALLOW_RC4")
    endif()
endif()

# TODO: - TLS extensions
#       - Early data handshake
#       - SCEP
#       - Secure remote password
#       - Indefinite length encoded messages
#       - Small stack cache
#       - Small stack
#       - Valgrind
#       - Test certs
#       - I/O pool example
#       - Certificate service
#       - wolfSSL JNI
#       - lighttpd/lighty
#       - Asio
#       - Apache HTTPD

set(WOLFSSL_PKCS7_HELP_STRING "Enable PKCS7 (default: disabled)")
add_option(WOLFSSL_PKCS7 ${WOLFSSL_PKCS7_HELP_STRING} "no" "yes;no")

set(WOLFSSL_TSP_HELP_STRING "Enable RFC 3161 Time-Stamp Protocol (default: disabled)")
add_option(WOLFSSL_TSP ${WOLFSSL_TSP_HELP_STRING} "no" "yes;no")

set(WOLFSSL_TPM_HELP_STRING "Enable wolfTPM options (default: disabled)")
add_option(WOLFSSL_TPM ${WOLFSSL_TPM_HELP_STRING} "no" "yes;no")

set(WOLFSSL_CLU_HELP_STRING "Enable wolfCLU options (default: disabled)")
add_option(WOLFSSL_CLU ${WOLFSSL_CLU_HELP_STRING} "no" "yes;no")

set(WOLFSSL_AESKEYWRAP_HELP_STRING "Enable AES key wrap support (default: disabled)")
add_option(WOLFSSL_AESKEYWRAP ${WOLFSSL_AESKEYWRAP_HELP_STRING} "no" "yes;no")

set(WOLFSSL_X963KDF_HELP_STRING "Enable X9.63 KDF support (default: disabled)")
add_option(WOLFSSL_X963KDF ${WOLFSSL_X963KDF_HELP_STRING} "no" "yes;no")

set(WOLFSSL_NULL_CIPHER_HELP_STRING "Enable NULL cipher support (default: disabled)")
add_option(WOLFSSL_NULL_CIPHER ${WOLFSSL_NULL_CIPHER_HELP_STRING} "no" "yes;no")

# Encrypt-then-mac
add_option("WOLFSSL_ENC_THEN_MAC"
    "Enable Encryptr-Then-Mac extension (default: enabled)"
    "yes" "yes;no")

if(WOLFSSL_APACHE_HTTPD)
    override_cache(WOLFSSL_ENC_THEN_MAC "no")
endif()

if(WOLFSSL_TLSX)
    override_cache(WOLFSSL_ENC_THEN_MAC "yes")
    default_option(WOLFSSL_SCT "yes")
    # A pure extension, which is what --enable-tlsx means in configure.ac.
    default_option(WOLFSSL_RECORDSIZELIMIT "yes")
endif()

if(WOLFSSL_SNIFFER)
    override_cache(WOLFSSL_ENC_THEN_MAC "no")
endif()

# stunnel Support
# TODO: rest of stunnel support
add_option("WOLFSSL_STUNNEL"
    "Enable stunnel (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_ENC_THEN_MAC)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_ENCRYPT_THEN_MAC")
endif()

if(NOT WOLFSSL_PSK AND
   NOT WOLFSSL_LEAN_PSK AND
   NOT WOLFSSL_STUNNEL)
    list(APPEND WOLFSSL_DEFINITIONS "-DNO_PSK")
endif()

# MD4
set(WOLFSSL_MD4_HELP_STRING "Enable MD4 (default: disabled)")
add_option("WOLFSSL_MD4" ${WOLFSSL_MD4_HELP_STRING} "no" "yes;no")

if(NOT WOLFSSL_MD4)
    # turn on MD4 if using stunnel
    if(WOLFSSL_STUNNEL OR WOLFSSL_WPAS)
        override_cache(WOLFSSL_MD4 "yes")
    else()
        list(APPEND WOLFSSL_DEFINITIONS "-DNO_MD4")
    endif()
endif()

#  Encrypted keys
add_option("WOLFSSL_ENCKEYS"
    "Enable PEM encrypted key support (default: disabled)"
    "no" "yes;no")

if(NOT WOLFSSL_ENCKEYS)
    if(WOLFSSL_OPENSSLEXTRA OR
        WOLFSSL_WEBSERVER OR
        WOLFSSL_WPAS)
        # opensslextra, webserver, and WPAS  needs enckeys
        override_cache(WOLFSSL_ENCKEYS "yes")
    endif()
endif()

if(WOLFSSL_ENCKEYS)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_ENCRYPTED_KEYS")
endif()

# PKCS#12
set(WOLFSSL_PKCS12_HELP_STRING "Enable pkcs12 (default: enabled)")
add_option("WOLFSSL_PKCS12" ${WOLFSSL_PKCS12_HELP_STRING} "yes" "yes;no")
if(NOT WOLFSSL_ASN)
  override_cache(WOLFSSL_PKCS12 "no")
endif()

if(NOT WOLFSSL_PKCS12)
  list(APPEND WOLFSSL_DEFINITIONS "-DNO_PKCS12")
endif()

# PKCS#11
add_option("WOLFSSL_PKCS11"
    "Enable PKCS#11 (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_PKCS11 AND NOT WIN32)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_PKCS11 -DHAVE_WOLF_BIGINT")
    list(APPEND WOLFSSL_LINK_LIBS ${CMAKE_DL_LIBS})
endif()


# PWDBASED has to come after certservice since we want it on w/o explicit on
# PWDBASED
add_option("WOLFSSL_PWDBASED"
    "Enable PWDBASED (default: disabled)"
    "no" "yes;no")

if(NOT WOLFSSL_PWDBASED)
    if(WOLFSSL_OPENSSLEXTRA OR
        WOLFSSL_OPENSSLALL OR
        WOLFSSL_WEBSERVER OR
        WOLFSSL_ENC_KEYS OR
        WOLFSSL_PKCS12)
        # opensslextra, opensslall, webserver, and enckeys needs pwdbased
        override_cache(WOLFSSL_PWDBASED "yes")
    else()
        list(APPEND WOLFSSL_DEFINITIONS "-DNO_PWDBASED")
    endif()
endif()

# TODO: - SCRYPT
#       - wolfCrypt only

# fastmath
add_option("WOLFSSL_FAST_MATH"
    "Enable fast math ops (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_FAST_MATH)
    # turn off fastmath if leanpsk on or asn off (w/o DH and ECC)
    if(WOLFSSL_LEAN_PSK OR NOT WOLFSSL_ASN)
        if(NOT WOLFSSL_DH AND
           NOT WOLFSSL_ECC AND
           NOT WOLFSSL_RSA)
            override_cache(WOLFSSL_FAST_MATH "no")
        else()
            list(APPEND WOLFSSL_DEFINITIONS "-DUSE_FAST_MATH")
            set(WOLFSSL_SLOWMATH "no")
        endif()
    else()
        list(APPEND WOLFSSL_DEFINITIONS "-DUSE_FAST_MATH")
        set(WOLFSSL_SLOWMATH "no")
    endif()
endif()

# TODO: - Fast huge math

# Set processor-specific build macros
# On Apple platforms CMAKE_SYSTEM_PROCESSOR can report the host CPU while the
# compiler targets CMAKE_OSX_ARCHITECTURES (e.g. an arm64 iOS build on an Intel
# Mac), so use the requested architecture. Variants of one family (e.g.
# arm64;arm64e or x86_64;x86_64h) are treated as that family. When families are
# mixed (universal binary) the target is not known and no processor-specific
# code is built.
set(WOLFSSL_TARGET_PROCESSOR "${CMAKE_SYSTEM_PROCESSOR}")
if(APPLE AND CMAKE_OSX_ARCHITECTURES)
    set(WOLFSSL_TARGET_PROCESSOR "")
    set(WOLFSSL_OSX_ARCH_MIXED FALSE)
    foreach(WOLFSSL_OSX_ARCH IN LISTS CMAKE_OSX_ARCHITECTURES)
        if("${WOLFSSL_OSX_ARCH}" MATCHES "^arm64")
            set(WOLFSSL_OSX_ARCH "arm64")
        elseif("${WOLFSSL_OSX_ARCH}" MATCHES "^x86_64")
            set(WOLFSSL_OSX_ARCH "x86_64")
        endif()
        if("${WOLFSSL_TARGET_PROCESSOR}" STREQUAL "")
            set(WOLFSSL_TARGET_PROCESSOR "${WOLFSSL_OSX_ARCH}")
        elseif(NOT "${WOLFSSL_TARGET_PROCESSOR}" STREQUAL "${WOLFSSL_OSX_ARCH}")
            set(WOLFSSL_OSX_ARCH_MIXED TRUE)
        endif()
    endforeach()
    if(WOLFSSL_OSX_ARCH_MIXED)
        set(WOLFSSL_TARGET_PROCESSOR "")
    endif()
endif()
# A 32-bit userland on a 64-bit kernel still reports aarch64.
if(WOLFSSL_TARGET_PROCESSOR MATCHES "^(aarch64|arm64)$"
   AND CMAKE_SIZEOF_VOID_P EQUAL 4 AND NOT APPLE)
    check_symbol_exists(__aarch64__ "" WOLFSSL_CC_AARCH64)
    if(NOT WOLFSSL_CC_AARCH64)
        set(WOLFSSL_TARGET_PROCESSOR "armv8l")
    endif()
endif()
message(STATUS "Target processor: ${WOLFSSL_TARGET_PROCESSOR}")

if("${WOLFSSL_TARGET_PROCESSOR}" MATCHES "x86_64|AMD64")
    set(WOLFSSL_X86_64_BUILD ON)
    add_option("WOLFSSL_X86_64_BUILD_ASM" "Build ASM files" "yes" "yes;no")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_X86_64_BUILD")
elseif("${WOLFSSL_TARGET_PROCESSOR}" MATCHES "^(i[3-6]86|x86)$")
    # 32-bit x86.  The distinction matters beyond the define: the AES-GCM
    # speedup has its OWN assembly there (aes_gcm_x86_asm.S) rather than a
    # 32-bit build of the x86-64 one, which is what BUILD_X86_ASM selects
    # below - the same split autotools makes with ENABLED_X86_ASM.
    set(WOLFSSL_X86_BUILD ON)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_X86_BUILD")
elseif("${WOLFSSL_TARGET_PROCESSOR}" MATCHES "aarch64|arm64")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_AARCH64_BUILD")
endif()

# Intel assembly speedups. cmake/functions.cmake already selects the asm
# sources from this variable; declaring it makes it discoverable and gives it
# a default. USE_INTEL_SPEEDUP is what makes the C dispatch to those sources -
# without it they compile but nothing ever calls them.
add_option("WOLFSSL_INTEL_ASM"
    "Enable Intel assembly speedups (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_INTEL_ASM)
    list(APPEND WOLFSSL_DEFINITIONS "-DUSE_INTEL_SPEEDUP")
endif()

# AES-NI. Same shape: functions.cmake already reads WOLFSSL_AESNI to select
# the AES assembly, but WOLFSSL_AESNI has to reach the compiler as well or
# aes.c leaves every AES-NI path out and the assembly it does build is never
# called.  --enable-intelasm implies it in the autotools build; match that.
add_option("WOLFSSL_AESNI"
    "Enable AES-NI (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_AESNI OR WOLFSSL_INTEL_ASM)
    # x86 only.  Both the define and the -maes below are meaningless
    # elsewhere, and -maes lands on CMAKE_C_FLAGS for the library AND every
    # example and test target, so a cross compiler rejects the whole build.
    # Fail with a clear message instead, as WOLFSSL_INTELASM_INTRINSICS and
    # WOLFSSL_FALCON_ASM do below.
    if(NOT WOLFSSL_X86_64_BUILD AND NOT WOLFSSL_X86_BUILD)
        message(FATAL_ERROR
            "WOLFSSL_AESNI / WOLFSSL_INTEL_ASM are x86 only")
    endif()
    set(WOLFSSL_AESNI "yes")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_AESNI")
    # aes.c uses AES-NI intrinsics directly in the key schedule, so the
    # instructions have to be available to the compiler, not just to the
    # assembler.  A flag, not a define, so it goes on CMAKE_C_FLAGS rather
    # than WOLFSSL_DEFINITIONS.  This is an ISA the runtime dispatch already
    # requires before calling in, so it does not widen what any dispatched
    # routine may use.
    if(NOT CMAKE_C_COMPILER_ID STREQUAL "MSVC")
        set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -maes")
    endif()
endif()

# AES-XTS.  The XTS assembly is wrapped in WOLFSSL_AES_XTS, so without this
# option the file is an empty translation unit.
add_option("WOLFSSL_AESXTS"
    "Enable AES-XTS (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_AESXTS)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_AES_XTS")
    # --enable-aesxts also turns the streaming API on by default for
    # non-ARMASM builds (configure.ac defaults ENABLED_AESXTS_STREAM from
    # ENABLED_AESXTS).  Without this, cmake -DWOLFSSL_AESXTS=yes silently
    # gives a smaller API than the autotools equivalent - no
    # wc_AesXtsEncryptInit/Update/Final - which breaks the documented
    # --enable-foo == -DWOLFSSL_FOO=yes mapping.
    if(NOT WOLFSSL_ARM_ASM)
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_AESXTS_STREAM")
    endif()
endif()

# Build the Intel speedups from the generated C intrinsics rather than from
# the generated assembly. Both come out of one generator, so the two forms
# compute the same thing; the C form is visible to the optimiser, to LTO and
# to the sanitisers. Coverage is per algorithm - anything without an
# intrinsics translation keeps building from assembly.
# Falcon's floating-point backend.  Falcon needs binary64 arithmetic that is
# bit-exact everywhere it runs, so the fpr layer is written in SSE2 rather
# than left to the compiler; this is autotools' --enable-falcon=asm.  It is
# x86-64 only, and it selects a different fpr representation from the
# native-double backends, which is why those are mutually exclusive there.
add_option("WOLFSSL_FALCON_ASM"
    "Build Falcon's fpr layer from the generated x86-64 assembly (default: disabled)"
    "no" "yes;no")

if (WOLFSSL_FALCON_ASM)
    if (NOT WOLFSSL_FALCON)
        message(FATAL_ERROR "WOLFSSL_FALCON_ASM requires WOLFSSL_FALCON")
    endif()
    if (NOT WOLFSSL_X86_64_BUILD)
        message(FATAL_ERROR "WOLFSSL_FALCON_ASM is x86-64 only")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_FALCON_FPR_ASM")
    set_wolfssl_definitions("WOLFSSL_FALCON_FPR_ASM" RESULT)
endif()

add_option("WOLFSSL_INTELASM_INTRINSICS"
    "Build the x86-64 speedups from generated C intrinsics rather than assembly (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_INTELASM_INTRINSICS)
    if(NOT WOLFSSL_INTEL_ASM)
        message(FATAL_ERROR
            "WOLFSSL_INTELASM_INTRINSICS requires WOLFSSL_INTEL_ASM")
    endif()
    if(NOT WOLFSSL_X86_64_BUILD)
        message(FATAL_ERROR "WOLFSSL_INTELASM_INTRINSICS is x86-64 only")
    endif()
    # Unlike the assembly it replaces, this code is compiled, and CMake adds
    # no -O of its own unless a build type asks for one. That is handled for
    # these sources specifically by WOLFSSL_INTRIN_OPT further down, which
    # puts -O1 on each *_intrin.c whatever the build type - so there is
    # nothing to warn about here.
endif()

# SP math all
add_option("WOLFSSL_SP_MATH_ALL"
    "Enable Single Precision math implementation for full algorithm suite (default: enabled)"
    "yes" "yes;no")

# SP base point table layout.  The default table is byte transposed: the
# lookup reads one byte per block rather than scanning every entry, which is
# faster but makes the load address depend on the secret index within a cache
# line.  Turn this on to scan the entries instead, so that no address depends
# on the index at any granularity.
add_option("WOLFSSL_SP_NO_TRANSPOSED_TABLE"
    "Disable the transposed Single Precision base point table (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_SP_NO_TRANSPOSED_TABLE)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SP_NO_TRANSPOSED_TABLE")
endif()

# SP size-first P-256, as --enable-sp=tinyec256, and P-384 with
# WOLFSSL_SP_TINY_384.  The tiny code is 32-bit C (SP_WORD_SIZE=32); with
# 64-bit words the build is the small SP.
add_option("WOLFSSL_SP_TINY"
    "Enable the size-first constant-time Single Precision P-256 (default: disabled)"
    "no" "yes;no")
add_option("WOLFSSL_SP_TINY_384"
    "Also enable the size-first constant-time Single Precision P-384 (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_SP_TINY)
    if(WOLFSSL_FIPS OR "${WOLFSSL_ECC}" STREQUAL "nonblock")
        message(FATAL_ERROR
            "WOLFSSL_SP_TINY does not support FIPS or non-blocking ECC.")
    endif()
    if(WOLFSSL_ECC)
        set(WOLFSSL_SP "yes")
        list(APPEND WOLFSSL_DEFINITIONS
            "-DWOLFSSL_SP_TINY" "-DWOLFSSL_HAVE_SP_ECC")
        if(WOLFSSL_SP_TINY_384)
            list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_ECC384" "-DWOLFSSL_SP_384")
        endif()
    endif()
elseif(WOLFSSL_SP_TINY_384)
    message(FATAL_ERROR "WOLFSSL_SP_TINY_384 needs WOLFSSL_SP_TINY.")
endif()

# Enable examples, used to disable examples
if(WOLFSSL_LINUX_KM)
    set(EXAMPLES_DEFAULT "no")
else()
    set(EXAMPLES_DEFAULT "yes")
endif()

add_option("WOLFSSL_EXAMPLES"
    "Enable examples (default: enabled)"
    ${EXAMPLES_DEFAULT} "yes;no")

if(NOT WOLFSSL_FILESYSTEM OR
   NOT WOLFSSL_INLINE OR
   WOLFSSL_CRYPT_ONLY)
    override_cache(WOLFSSL_EXAMPLES "no")
endif()

# Enable wolfCrypt test and benchmark
if(WOLFSSL_LINUX_KM)
    set(CRYPT_TESTS_DEFAULT "no")
else()
    set(CRYPT_TESTS_DEFAULT "yes")
endif()

add_option("WOLFSSL_CRYPT_TESTS"
    "Enable Crypt Bench/Test (default: enabled)"
    ${CRYPT_TESTS_DEFAULT} "yes;no")

add_option("WOLFSSL_CRYPT_TESTS_LIBS"
    "Build static libraries from the wolfCrypt test and benchmark sources (default: disabled)"
    "no" "yes;no")

add_option("WOLFSSL_CRYPT_TESTS_HELP"
    "Add help text to wolfCrypt test (default: disabled)"
    "no" "yes;no")

# TODO: - LIBZ
#       - Cavium
#       - Cavium V
#       - Cavium Octeon
#       - Intel QuickAssist
#       - SP ASM (and other SP logic)
#       - Fast RSA
#       - Static memory use
#       - Microchip API
#       - Asynchronous crypto

# Asynchronous threading
add_option("WOLFSSL_ASYNC_THREADS"
    "Enable Asynchronous Threading (default: enabled)"
    "yes" "yes;no")

if(WOLFSSL_ASYNC_CRYPT AND WOLFSSL_ASYNC_THREADS)
    if(CMAKE_USE_PTHREADS_INIT)
        override_cache(WOLFSSL_ASYNC_THREADS "yes")
    else()
        override_cache(WOLFSSL_ASYNC_THREADS "no")
    endif()
else()
    override_cache(WOLFSSL_ASYNC_THREADS "no")
endif()

if(WOLFSSL_ASYNC_THREADS)
    list(APPEND WOLFSSL_LINK_LIBS Threads::Threads)
    list(APPEND WOLFSSL_DEFINITIONS "-D_GNU_SOURCE")
else()
    list(APPEND WOLFSSL_DEFINITIONS "-DWC_NO_ASYNC_THREADING")
endif()

# TODO: - Session export

add_option("WOLFSSL_ALTERA_FCS"
    "Enable Altera Agilex 5 SDM crypto offload via libfcs (default: disabled)"
    "no" "all;rng;yes;no")

add_option("WOLFSSL_CRYPTOCB"
    "Enable crypto callbacks (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_ALTERA_FCS)
    find_path(ALTERA_FCS_INCLUDE_DIR NAMES libfcs.h)
    find_path(ALTERA_FCS_OSAL_INCLUDE_DIR
        NAMES libfcs_osal_types.h)
    find_library(ALTERA_FCS_LIBRARY NAMES FCS)
    find_library(ALTERA_FDT_LIBRARY NAMES fdt)
    if(ALTERA_FCS_INCLUDE_DIR AND ALTERA_FCS_OSAL_INCLUDE_DIR AND
       ALTERA_FCS_LIBRARY AND ALTERA_FDT_LIBRARY)
        list(APPEND WOLFSSL_INCLUDE_DIRS
            ${ALTERA_FCS_INCLUDE_DIR}
            ${ALTERA_FCS_OSAL_INCLUDE_DIR})
        list(APPEND WOLFSSL_LINK_LIBS
            ${ALTERA_FCS_LIBRARY}
            ${ALTERA_FDT_LIBRARY})
        list(APPEND PC_LIBS_PRIVATE "-lFCS" "-lfdt")
    else()
        message(FATAL_ERROR "Altera FCS requires libfcs and libfdt headers "
            "and libraries")
    endif()
endif()

if(WOLFSSL_ALTERA_FCS)
    override_cache(WOLFSSL_CRYPTOCB "yes")
endif()

# NXP EdgeLock Secure Enclave, the security subsystem that replaces CAAM on
# i.MX 8ULP / 93 / 95. Implemented as a crypto callback device, so enabling it
# turns callbacks on the way --enable-ele does. It has to sit ahead of the
# WOLFSSL_CRYPTOCB consumers below for the override to be seen.
add_option("WOLFSSL_ELE"
    "Enable NXP EdgeLock Secure Enclave support (default: disabled)"
    "no" "yes;no")
if (WOLFSSL_ELE)
    override_cache(WOLFSSL_CRYPTOCB "yes")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_NXP_ELE")
endif()

add_option("WOLFSSL_CRYPTOCB_NO_SW_TEST"
    "Disable crypto callback SW testing (default: disabled)"
    "no" "yes;no")

add_option("WOLFSSL_CRYPTOCB_RSA_PAD"
    "Enable RSA padding aware crypto callbacks (default: disabled)"
    "no" "yes;no")

add_option("WOLFSSL_PKCALLBACKS"
    "Enable public key callbacks (default: disabled)"
    "no" "yes;no")

add_option("WOLFSSL_OLD_NAMES"
    "Keep backwards compat with old names (default: enabled)"
    "yes" "yes;no")

if(NOT WOLFSSL_OLD_NAMES AND NOT WOLFSSL_OPENSSL_COEXIST)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DNO_OLD_RNGNAME"
        "-DNO_OLD_WC_NAMES"
        "-DNO_OLD_SSL_NAMES"
        "-DNO_OLD_SHA_NAMES")
endif()

# TODO: - Memory tests
#       - Hash flags

# Support for enabling setting default DH parameters
add_option("WOLFSSL_DH_DEFAULT_PARAMS"
    "Enables option for default dh parameters (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_DH_DEFAULT_PARAMS OR NOT WOLFSSL_QT)
    override_cache(WOLFSSL_DH_DEFAULT_PARAMS "yes")
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_DH_DEFAULT_PARAMS")
endif()

if(NOT WOLFSSL_DES3)
    list(APPEND WOLFSSL_DEFINITIONS "-DNO_DES3")
else()
    # turn off DES3 if leanpsk or leantls on
    if(WOLFSSL_LEAN_PSK OR WOLFSSL_LEAN_TLS)
        list(APPEND WOLFSSL_DEFINITIONS "-DNO_DES3")
        override_cache(WOLFSSL_DES3 "no")
    endif()
endif()

add_option("WOLFSSL_USER_SETTINGS"
    "Use your own user_settings.h and do not add Makefile CFLAGS (default: disabled)"
    "no" "yes;no")

add_option("WOLFSSL_USER_SETTINGS_ASM"
    "Enable use of user_settings_asm.h in assembly files (default: disabled)"
    "no" "yes;no")

add_option("WOLFSSL_ARM_ASM"
    "Enable ARM assembly (default: disabled)"
    "no" "yes;no")
add_option("WOLFSSL_ARMASM_THUMB2"
    "Use the Thumb-2 ARM assembly (default: disabled)"
    "no" "yes;no")

if(WOLFSSL_ARM_ASM AND NOT WOLFSSL_ASM)
    message(WARNING "WOLFSSL_ARM_ASM needs WOLFSSL_ASM; disabling it.")
    set(WOLFSSL_ARM_ASM "no")
endif()

if(WOLFSSL_ARM_ASM)
    string(TOLOWER "${WOLFSSL_TARGET_PROCESSOR}" ARM_ASM_CPU)
    # Use a target triple that names the architecture version, as configure
    # uses --host; a bare arm or thumb keeps the processor.
    string(TOLOWER "${CMAKE_C_COMPILER_TARGET}" ARM_ASM_TRIPLE)
    if(ARM_ASM_TRIPLE MATCHES "^(aarch64|arm64|(arm|thumb)v)[^-]*")
        string(REGEX REPLACE "^thumb" "arm" ARM_ASM_CPU "${CMAKE_MATCH_0}")
    endif()
    if(WOLFSSL_OSX_ARCH_MIXED OR ARM_ASM_CPU MATCHES
       "^(x86|amd64|i[3-6]86|riscv|ppc|powerpc|s390|mips|loongarch|sparc)")
        message(FATAL_ERROR
            "WOLFSSL_ARM_ASM needs a single ARM target architecture.")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_ARMASM")

    # CPU defaults of --enable-armasm, unless the user picked the CPU.
    set(ARM_ASM_FIPS_INLINE FALSE)
    set(ARM_ASM_NO_DEFAULTS FALSE)
    get_directory_property(ARM_ASM_DIR_FLAGS COMPILE_OPTIONS)
    set(ARM_ASM_C_FLAGS "${CMAKE_C_FLAGS}")
    set(ARM_ASM_S_FLAGS "${CMAKE_ASM_FLAGS}")
    foreach(ARM_ASM_CFG IN LISTS CMAKE_BUILD_TYPE CMAKE_CONFIGURATION_TYPES)
        string(TOUPPER "${ARM_ASM_CFG}" ARM_ASM_CFG)
        string(APPEND ARM_ASM_C_FLAGS " ${CMAKE_C_FLAGS_${ARM_ASM_CFG}}")
        string(APPEND ARM_ASM_S_FLAGS " ${CMAKE_ASM_FLAGS_${ARM_ASM_CFG}}")
    endforeach()
    foreach(ARM_ASM_KIND DIR C S)
        set(ARM_ASM_${ARM_ASM_KIND}_CPU FALSE)
        if(ARM_ASM_${ARM_ASM_KIND}_FLAGS MATCHES "(^|[ ;:,])-m(cpu|fpu|arch)=")
            set(ARM_ASM_${ARM_ASM_KIND}_CPU TRUE)
        endif()
    endforeach()
    if(NOT ARM_ASM_DIR_CPU AND NOT ARM_ASM_C_CPU STREQUAL ARM_ASM_S_CPU)
        message(WARNING "Only one of CMAKE_C_FLAGS and CMAKE_ASM_FLAGS sets "
            "the CPU; set it in both so the C and assembly code agree.")
    endif()
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND NOT MSVC
       AND NOT WOLFSSL_USER_SETTINGS AND NOT ARM_ASM_DIR_CPU
       AND NOT ARM_ASM_C_CPU AND NOT ARM_ASM_S_CPU)
        if(ARM_ASM_CPU MATCHES "^(aarch64|arm64)")
            add_compile_options("-mstrict-align")
            if(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
                list(APPEND WOLFSSL_DEFINITIONS
                    "-DWOLFSSL_ARMASM_CRYPTO_SHA512"
                    "-DWOLFSSL_ARMASM_CRYPTO_SHA3")
            elseif(NOT APPLE)
                add_compile_options("-mcpu=generic+crypto")
            endif()
        elseif(ARM_ASM_CPU MATCHES "^armv7-?e?-?m")
            add_compile_options("-march=armv7-r")
            override_cache(WOLFSSL_ARMASM_THUMB2 "yes")
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_ARM_ARCH=7")
            set(ARM_ASM_FIPS_INLINE TRUE)
        elseif(ARM_ASM_CPU MATCHES "^armv(5|6s?-?m|7-?r|8(\\.[0-9])?-?[mr])")
            set(ARM_ASM_NO_DEFAULTS TRUE)
        elseif(ARM_ASM_CPU MATCHES "^armv7")
            add_compile_options("-march=armv7-a" "-mfpu=neon" "-marm")
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_ARM_ARCH=7"
                "-DWOLFSSL_ARMASM_NO_HW_CRYPTO")
            set(ARM_ASM_FIPS_INLINE TRUE)
        elseif(ARM_ASM_CPU MATCHES "^armv(4|6)")
            add_compile_options("-march=armv${CMAKE_MATCH_1}")
            list(APPEND WOLFSSL_DEFINITIONS
                "-DWOLFSSL_ARM_ARCH=${CMAKE_MATCH_1}"
                "-DWOLFSSL_ARMASM_NO_HW_CRYPTO" "-DWOLFSSL_ARMASM_NO_NEON")
        elseif(ARM_ASM_CPU MATCHES "^arm")
            add_compile_options("-march=armv8-a"
                "-mfpu=crypto-neon-fp-armv8" "-marm")
        else()
            set(ARM_ASM_NO_DEFAULTS TRUE)
        endif()
    else()
        message(STATUS "No ARM assembly CPU defaults added; using the "
            "build's own CPU flags.")
    endif()
    # Keep the user's ARM macros in options.h, as configure does with CFLAGS,
    # in place of the CPU defaults.
    get_directory_property(ARM_ASM_DIR_DEFS COMPILE_DEFINITIONS)
    list(TRANSFORM ARM_ASM_DIR_DEFS PREPEND "-D")
    set(ARM_ASM_ALL_FLAGS "${ARM_ASM_C_FLAGS} ${ARM_ASM_S_FLAGS}"
        ${ARM_ASM_DIR_FLAGS} ${ARM_ASM_DIR_DEFS})
    foreach(ARM_ASM_DEF WOLFSSL_ARM_ARCH WOLFSSL_ARMASM_CRYPTO_SHA3
            WOLFSSL_ARMASM_CRYPTO_SHA512 WOLFSSL_ARMASM_NO_HW_CRYPTO
            WOLFSSL_ARMASM_NO_NEON)
        if(ARM_ASM_ALL_FLAGS MATCHES
           "(^|[ ;])-D${ARM_ASM_DEF}(=[^ ;]*)?([ ;]|$)")
            list(FILTER WOLFSSL_DEFINITIONS EXCLUDE REGEX
                "^-D${ARM_ASM_DEF}(=|$)")
            list(APPEND WOLFSSL_DEFINITIONS "-D${ARM_ASM_DEF}${CMAKE_MATCH_2}")
        endif()
    endforeach()
    if(ARM_ASM_NO_DEFAULTS)
        message(WARNING "No ARM assembly CPU defaults for "
            "'${ARM_ASM_CPU}'; set them in CMAKE_C_FLAGS "
            "and CMAKE_ASM_FLAGS.")
    endif()

    # The 32-bit ARMv7 .S code has a known issue under FIPS.
    if(WOLFSSL_FIPS AND ARM_ASM_FIPS_INLINE AND NOT WOLFSSL_ARMASM_INLINE)
        override_cache(WOLFSSL_ARMASM_INLINE "yes")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_ARMASM_INLINE")
    endif()

    if(WOLFSSL_ARMASM_THUMB2)
        if(ARM_ASM_CPU MATCHES "^(aarch64|arm64)")
            message(FATAL_ERROR
                "WOLFSSL_ARMASM_THUMB2 needs a 32-bit ARM target.")
        endif()
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_ARMASM_THUMB2"
            "-DWOLFSSL_ARMASM_NO_HW_CRYPTO" "-DWOLFSSL_ARMASM_NO_NEON")
    endif()
else()
    set(WOLFSSL_ARMASM_THUMB2 "no")  # keeps options.h in step
endif()

add_option("WOLFSSL_OPTFLAGS"
    "Enable default optimization CFLAGS for the compiler (default: enabled)"
    "yes" "yes;no")

add_option("WOLFSSL_SYS_CA_CERTS"
    "Enable ability to load CA certs from OS (default: enabled)"
    "yes" "yes;no")

if(WOLFSSL_SYS_CA_CERTS)
    if(APPLE)
        # Headers used for MacOS default system CA certs behavior. Only MacOS SDK will have this header
        check_include_file("Security/SecTrustSettings.h" HAVE_SECURITY_SECTRUSTSETTINGS_H)
        # Headers used for Apple native cert validation. All device SDKs should have these headers
        check_include_file("Security/SecCertificate.h" HAVE_SECURITY_SECCERTIFICATE_H)
        check_include_file("Security/SecTrust.h" HAVE_SECURITY_SECTRUST_H)
        check_include_file("Security/SecPolicy.h" HAVE_SECURITY_SECPOLICY_H)
        # Either Security/SecTrustSettings (for MacOS cert loading), or the
        # trio of Security/SecCertificate.h, Security/SecTrust.h, and
        # Security/SecPolicy.h (for native trust APIs on other apple devices)
        # must be present. Default to SecTrustSettings method on MacOS.
        if(HAVE_SECURITY_SECTRUSTSETTINGS_H OR (HAVE_SECURITY_SECCERTIFICATE_H
                                                AND HAVE_SECURITY_SECTRUST_H
                                                AND HAVE_SECURITY_SECPOLICY_H))
            find_library(CORE_FOUNDATION_FRAMEWORK CoreFoundation)
            if(NOT CORE_FOUNDATION_FRAMEWORK)
                message(FATAL_ERROR "Can't enable system CA certs without CoreFoundation framework.")
            else()
                find_library(SECURITY_FRAMEWORK Security)
                if(NOT SECURITY_FRAMEWORK)
                    message(FATAL_ERROR "Can't enable system CA certs without Security framework.")
                endif()
            endif()

            # MacOS should not use native cert validation by default, but other apple devices should.
            if(NOT HAVE_SECURITY_SECTRUSTSETTINGS_H AND HAVE_SECURITY_SECCERTIFICATE_H
                                                    AND HAVE_SECURITY_SECTRUST_H
                                                    AND HAVE_SECURITY_SECPOLICY_H)
                list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_APPLE_NATIVE_CERT_VALIDATION")
            endif()

        else()
            message(FATAL_ERROR "Can't enable system CA certs without Apple Security.framework headers.")
        endif()
    elseif(NOT WIN32 AND NOT WOLFSSL_FILESYSTEM)
        message("Can't enable system CA certs without a filesystem.")
        override_cache(WOLFSSL_SYS_CA_CERTS "no")
    endif()


    if(WOLFSSL_SYS_CA_CERTS)
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SYS_CA_CERTS")
    endif()
endif()

# FLAGS operations

if(WOLFSSL_AESCCM)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_AESCCM")
endif()

if(WOLFSSL_AESOFB)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_AES_OFB" "-DWOLFSSL_AES_DIRECT")
endif()

if(WOLFSSL_TPM)
    override_cache(WOLFSSL_KEYGEN    "yes")
    override_cache(WOLFSSL_CERTGEN   "yes")
    override_cache(WOLFSSL_CRYPTOCB  "yes")
    override_cache(WOLFSSL_CERTREQ   "yes")
    override_cache(WOLFSSL_CERTEXT   "yes")
    override_cache(WOLFSSL_PKCS7     "yes")
    override_cache(WOLFSSL_AESCFB    "yes")
    override_cache(WOLFSSL_PUBLIC_MP "yes")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_ALLOW_ENCODING_CA_FALSE")
endif()

if(WOLFSSL_CLU)
    override_cache(WOLFSSL_CERTGEN  "yes")
    override_cache(WOLFSSL_CERTREQ  "yes")
    override_cache(WOLFSSL_CERTEXT  "yes")
    override_cache(WOLFSSL_MD5      "yes")
    override_cache(WOLFSSL_AESCTR   "yes")
    override_cache(WOLFSSL_KEYGEN   "yes")
    override_cache(WOLFSSL_OPENSSLALL "yes")
    override_cache(WOLFSSL_ED25519  "yes")
    override_cache(WOLFSSL_SHA512   "yes")
    override_cache(WOLFSSL_DES3     "yes")
    override_cache(WOLFSSL_PKCS7    "yes")
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_OID_ENCODING" "-DWOLFSSL_NO_ASN_STRICT" "-DWOLFSSL_ALT_NAMES")
    # Add OPENSSL_ALL definition to ensure OpenSSL compatibility functions are available
    list(APPEND WOLFSSL_DEFINITIONS "-DOPENSSL_ALL")
    # Remove NO_DES3 from WOLFSSL_DEFINITIONS to ensure DES3 is enabled
    list(REMOVE_ITEM WOLFSSL_DEFINITIONS "-DNO_DES3")
endif()

# A TLS 1.3-only build without session tickets has no session to cache.
if(NOT WOLFSSL_TLSV12 AND WOLFSSL_TLS13 AND NOT WOLFSSL_SESSION_TICKET AND
   NOT WOLFSSL_DEFINITIONS MATCHES
       "-DOPENSSL_ALL|-DWOLFSSL_NGINX|-DWOLFSSL_HAPROXY|-DHAVE_LIGHTY")
    list(APPEND WOLFSSL_DEFINITIONS "-DNO_SESSION_CACHE")
endif()

# SHA-512 handshake transcript for TLS v1.3. Settled here rather than beside
# the option: WOLFSSL_SHA512 has no value until its own add_option() has run,
# and the WOLFSSL_CLU block above can still raise it afterwards.
if(WOLFSSL_TLS13_SHA512)
    if(NOT WOLFSSL_TLS13)
        message(WARNING "TLS 1.3 is disabled - not keeping the SHA-512 handshake transcript for it")
        override_cache(WOLFSSL_TLS13_SHA512 "no")
    elseif(NOT WOLFSSL_SHA512)
        message(FATAL_ERROR "WOLFSSL_TLS13_SHA512 requires WOLFSSL_SHA512.")
    else()
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_TLS13_SHA512")
    endif()
endif()

if(WOLFSSL_AESCFB)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_AES_CFB")
endif()


if(WOLFSSL_TSP)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_TSP")
    # Requires PKCS7 for time-stamp token creation and verification
    override_cache(WOLFSSL_PKCS7 "yes")
endif()

if(WOLFSSL_PKCS7)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_PKCS7")
    override_cache(WOLFSSL_AESKEYWRAP "yes")
    # Enable prereqs if not already enabled
    if(WOLFSSL_ECC)
        override_cache(WOLFSSL_X963KDF "yes")
    endif()
endif()

if(WOLFSSL_X963KDF)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_X963_KDF")
endif()

if(WOLFSSL_AESKEYWRAP)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DHAVE_AES_KEYWRAP"
        "-DWOLFSSL_AES_DIRECT"
        )
endif()

if(WOLFSSL_NULL_CIPHER)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_NULL_CIPHER")
endif()

# Hybrid Public Key Encryption (RFC9180)
add_option("WOLFSSL_HPKE"
        "Enable wolfSSL hybrid public key encryption (default: disabled)"
        "no" "yes;no")

# Encrypted Client Hello (ECH)
add_option("WOLFSSL_ECH"
        "Enable wolfSSL encrypted client hello (default: disabled)"
        "no" "yes;no")

# Base64. After WOLFSSL_ECH, whose resolved value turns the default on.
set(BASE64_ENCODE_DEFAULT "no")
if("${CMAKE_SYSTEM_PROCESSOR}" MATCHES "x86_64|AMD64|arm64" OR WOLFSSL_ECH)
    set(BASE64_ENCODE_DEFAULT "yes")
endif()

set(WOLFSSL_BASE64_ENCODE_HELP_STRING "Enable Base64 encoding (default: enabled on x86_64)")
add_option("WOLFSSL_BASE64_ENCODE" ${WOLFSSL_BASE64_ENCODE_HELP_STRING} ${BASE64_ENCODE_DEFAULT} "yes;no")

if(WOLFSSL_BASE64_ENCODE)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_BASE64_ENCODE")
endif()

# Keying Material Exporter / TLS Exporter
add_option("WOLFSSL_KEYING_MATERIAL"
        "Enable wolfSSL keying material export (default: disabled)"
        "no" "yes;no")

if(WOLFSSL_HPKE)
    if(NOT WOLFSSL_ECC)
        message(FATAL_ERROR "HPKE supported only with ECC (WOLFSSL_ECC)")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_HPKE")
    override_cache(WOLFSSL_HKDF "yes")
endif()

if(WOLFSSL_ECH)
    if(NOT WOLFSSL_HPKE)
        message(FATAL_ERROR "ECH supported only with HPKE (WOLFSSL_HPKE)")
    endif()
    if(NOT WOLFSSL_SNI)
        message(FATAL_ERROR "ECH supported only with SNI (WOLFSSL_SNI)")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_ECH")
    if(WOLFSSL_TLS13_MIDDLEBOX_COMPAT)
        message(WARNING
            "ECH is incompatible with client-side middlebox compatibility - disabling middlebox compatibility")
        override_cache(WOLFSSL_TLS13_MIDDLEBOX_COMPAT "no")
        list(REMOVE_ITEM WOLFSSL_DEFINITIONS
            "-DWOLFSSL_TLS13_MIDDLEBOX_COMPAT")
    endif()
endif()

if(WOLFSSL_KEYING_MATERIAL)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_KEYING_MATERIAL")
endif()

if(WOLFSSL_KEYGEN)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_KEY_GEN")
    if(NOT WOLFSSL_DH_GEN_PARAMS)
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_NO_DH_GEN_PARAMS")
    endif()
endif()
if(WOLFSSL_CERTGEN)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_CERT_GEN")
endif()
if(WOLFSSL_CERTREQ)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_CERT_REQ")
endif()
if(WOLFSSL_CERTEXT)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_CERT_EXT")
endif()
if(WOLFSSL_CERTGENCACHE)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_CERT_GEN_CACHE")
endif()

if(WOLFSSL_CHAIN_VERIFY_CB)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_CHAIN_VERIFY_CB")
endif()

if(WOLFSSL_CRYPTOCB)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLF_CRYPTO_CB")
endif()

if(WOLFSSL_CRYPTOCB_NO_SW_TEST)
    list(APPEND WOLFSSL_DEFINITIONS "-DWC_TEST_NO_CRYPTOCB_SW_TEST")
endif()

if(WOLFSSL_CRYPTOCB_RSA_PAD)
    if(NOT WOLFSSL_CRYPTOCB)
        message(FATAL_ERROR "WOLFSSL_CRYPTOCB_RSA_PAD requires WOLFSSL_CRYPTOCB")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLF_CRYPTO_CB_RSA_PAD")
endif()

# Public Key Callbacks
if(WOLFSSL_PKCALLBACKS)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_PK_CALLBACKS")
endif()

if(WOLFSSL_OCSPSTAPLING)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_CERTIFICATE_STATUS_REQUEST" "-DHAVE_TLS_EXTENSIONS")
    override_cache(WOLFSSL_OCSP "yes")
endif()

if(WOLFSSL_OCSPSTAPLING_V2)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_CERTIFICATE_STATUS_REQUEST_V2" "-DHAVE_TLS_EXTENSIONS")
    override_cache(WOLFSSL_OCSP "yes")
endif()

# must be below OCSP stapling options to allow override
if (WOLFSSL_OCSP)
   list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_OCSP")
endif()

if (WOLFSSL_CRL STREQUAL "yes")
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_CRL")
elseif(WOLFSSL_CRL STREQUAL "io")
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_CRL" "-DHAVE_CRL_IO")
endif()

if (WOLFSSL_SNI)
   list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_TLS_EXTENSIONS" "-DHAVE_SNI")
endif()

if (WOLFSSL_TLSX)
  list(APPEND WOLFSSL_DEFINITIONS
    "-DHAVE_TLS_EXTENSIONS"
    "-DHAVE_SNI"
    "-DHAVE_MAX_FRAGMENT"
    "-DHAVE_TRUNCATED_HMAC"
    "-DHAVE_ALPN"
    "-DHAVE_TRUSTED_CA")
    if (WOLFSSL_ECC OR WOLFSSL_CURVE25519 OR WOLFSSL_CURVE448 OR WOLFSSL_TLS13)
       list(APPEND WOLFSSL_DEFINITIONS  "-DHAVE_SUPPORTED_CURVES")
    endif()
endif()


add_option("WOLFSSL_CAAM"
    "Enable use of CAAM with NXP (default: disabled)"
    "no" "yes;no")
if (WOLFSSL_CAAM)
   list(APPEND WOLFSSL_DEFINITIONS  "-DWOLFSSL_CAAM")
endif()

# NXP QorIQ SEC (the PowerPC T-series security engine). The value selects
# the environment backend, mirroring --enable-sec-qoriq: "yes"/"baremetal"
# for a flat physically addressed target, "linux" for user space on a
# running kernel, "sim" for the host-runnable simulated backend the in-tree
# tests use.
add_option("WOLFSSL_SEC_QORIQ"
    "Enable NXP QorIQ SEC engine, T1040/T2080 (default: disabled)"
    "no" "yes;no;baremetal;linux;sim")
if (WOLFSSL_SEC_QORIQ AND NOT WOLFSSL_SEC_QORIQ STREQUAL "no")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SEC_QORIQ")
    if (WOLFSSL_SEC_QORIQ STREQUAL "linux")
        set(WOLFSSL_SEC_QORIQ_LINUX "yes")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SEC_QORIQ_LINUX")
    elseif (WOLFSSL_SEC_QORIQ STREQUAL "sim")
        set(WOLFSSL_SEC_QORIQ_SIM "yes")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SEC_QORIQ_SIM")
    else()
        set(WOLFSSL_SEC_QORIQ_BAREMETAL "yes")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SEC_QORIQ_BAREMETAL")
    endif()
endif()

if (WOLFSSL_ARIA)
   list(APPEND WOLFSSL_DEFINITIONS  "-DHAVE_ARIA")
endif()

# ---- Additional configuration options relocated here so their WOLFSSL_* cache
# ---- vars (and any force_option() from bundles) are set BEFORE
# ---- generate_build_flags() selects source files and BEFORE the
# ---- WOLFSSL_USER_SETTINGS reset below.
####################################################
# Additional configuration options (parity with configure.ac)
####################################################

add_option("WOLFSSL_KERNEL_BENCHMARKS"
    "Enable crypto benchmarking autorun at module load time for kernel module (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_KERNEL_BENCHMARKS)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_KERNEL_BENCHMARKS"
        )
endif()

add_option("WOLFSSL_KERNEL_VERBOSE_DEBUG"
    "Enable supplementary runtime debugging messages for kernel module (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_KERNEL_VERBOSE_DEBUG)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_KERNEL_VERBOSE_DEBUG"
        )
endif()

add_option("WOLFSSL_KERNEL_STACK_DEBUG"
    "Enable runtime reporting of stack usage in kernel module (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_KERNEL_STACK_DEBUG)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_KERNEL_STACK_DEBUG"
        )
endif()

add_option("WOLFSSL_LINUXKM_PIE"
    "Alias for kernel relocation tables, requires Linux kernel module build (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_LINUXKM_PIE)
    if(WOLFSSL_LINUX_KM)
        list(APPEND WOLFSSL_DEFINITIONS "-DWC_SYM_RELOC_TABLES")
    else()
        message(WARNING "WOLFSSL_LINUXKM_PIE requires WOLFSSL_LINUX_KM; ignoring (no effect).")
    endif()
endif()

add_option("WOLFSSL_LINUXKM_BENCHMARKS"
    "Enable crypto benchmarking autorun at module load time for Linux kernel module (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_LINUXKM_BENCHMARKS)
    if(WOLFSSL_LINUX_KM)
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_LINUXKM_BENCHMARKS")
    else()
        message(WARNING "WOLFSSL_LINUXKM_BENCHMARKS requires WOLFSSL_LINUX_KM; ignoring (no effect).")
    endif()
endif()

add_option("WOLFSSL_DEBUG_CODE_POINTS"
    "Enable debug code points (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_DEBUG_CODE_POINTS)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_DEBUG_CODEPOINTS"
        )
endif()

add_option("WOLFSSL_MEMORYLOG"
    "Enable memory logging (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_MEMORYLOG)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_MEMORY_LOG"
        )
endif()

add_option("WOLFSSL_STACKLOG"
    "Enable stack logging (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_STACKLOG)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_STACK_LOG"
        )
endif()

add_option("WOLFSSL_CAMELLIA"
    "Enable wolfSSL Camellia support (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_CAMELLIA)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DHAVE_CAMELLIA"
        )
endif()

add_option("WOLFSSL_BLAKE2"
    "Enable wolfSSL BLAKE2b support (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_BLAKE2)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DHAVE_BLAKE2B"
        )
    # generate_build_flags() selects blake2b.c based on WOLFSSL_BLAKE2B.
    set(WOLFSSL_BLAKE2B "yes")
endif()

add_option("WOLFSSL_ARGON2"
    "Enable Argon2 password hashing, RFC 9106 (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_ARGON2)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DHAVE_ARGON2"
        )
    # Argon2 is specified in terms of BLAKE2b, so pull it in.
    if(NOT WOLFSSL_BLAKE2)
        list(APPEND WOLFSSL_DEFINITIONS
            "-DHAVE_BLAKE2B"
            )
    endif()
    set(WOLFSSL_BLAKE2B "yes")
endif()

add_option("WOLFSSL_ARGON2_THREADS"
    "Enable Argon2 lane parallelism using threads (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_ARGON2_THREADS)
    if(NOT WOLFSSL_ARGON2)
        message(FATAL_ERROR "WOLFSSL_ARGON2_THREADS requires WOLFSSL_ARGON2")
    endif()
    if(WOLFSSL_SINGLE_THREADED)
        message(FATAL_ERROR
            "WOLFSSL_ARGON2_THREADS requires a multi-threaded build")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_ARGON2_THREADS"
        )
endif()

add_option("WOLFSSL_BLAKE2S"
    "Enable wolfSSL BLAKE2s support (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_BLAKE2S)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DHAVE_BLAKE2S"
        )
endif()

add_option("WOLFSSL_RC2"
    "Enable RC2 encryption (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_RC2)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWC_RC2"
        )
endif()

add_option("WOLFSSL_ASCON"
    "Enable ASCON support (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_ASCON)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DHAVE_ASCON"
        )
endif()

add_option("WOLFSSL_AESEAX"
    "Enable AES-EAX support (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_AESEAX)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_AES_EAX"
        )
endif()

add_option("WOLFSSL_AESCBC_LENGTH_CHECKS"
    "Enable AES-CBC length checks (default: enabled)"
    "yes" "yes;no")
if(WOLFSSL_AESCBC_LENGTH_CHECKS)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_AES_CBC_LENGTH_CHECKS"
        )
endif()

add_option("WOLFSSL_INTELRAND"
    "Enable Intel RDRAND instruction as a seed source (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_INTELRAND)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DHAVE_INTEL_RDRAND"
        )
endif()

add_option("WOLFSSL_INTELRDSEED"
    "Enable Intel RDSEED instruction as a seed source (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_INTELRDSEED)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DHAVE_INTEL_RDSEED"
        )
endif()

add_option("WOLFSSL_AMDRAND"
    "Enable AMD RDSEED instruction as a seed source (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_AMDRAND)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DHAVE_AMD_RDSEED"
        )
endif()

add_option("WOLFSSL_TITANCACHE"
    "Enable titan session cache (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_TITANCACHE)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DTITAN_SESSION_CACHE"
        )
endif()

add_option("WOLFSSL_HUGECACHE"
    "Enable huge session cache (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_HUGECACHE)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DHUGE_SESSION_CACHE"
        )
endif()

add_option("WOLFSSL_BIGCACHE"
    "Enable big session cache (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_BIGCACHE)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DBIG_SESSION_CACHE"
        )
endif()

add_option("WOLFSSL_SMALLCACHE"
    "Enable small session cache (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_SMALLCACHE)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DSMALL_SESSION_CACHE"
        )
endif()

add_option("WOLFSSL_SAVESESSION"
    "Enable persistent session cache (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_SAVESESSION)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DPERSIST_SESSION_CACHE"
        )
endif()

add_option("WOLFSSL_SAVECERT"
    "Enable persistent cert cache (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_SAVECERT)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DPERSIST_CERT_CACHE"
        )
endif()

add_option("WOLFSSL_TLSV10"
    "Enable TLS 1.0 support (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_TLSV10)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_ALLOW_TLSV10"
        )
endif()

add_option("WOLFSSL_RENEGOTIATION_INDICATION"
    "Enable renegotiation indication SCSV (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_RENEGOTIATION_INDICATION)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DHAVE_RENEGOTIATION_INDICATION"
        )
endif()

add_option("WOLFSSL_FALLBACK_SCSV"
    "Enable TLS_FALLBACK_SCSV support (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_FALLBACK_SCSV)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DHAVE_FALLBACK_SCSV"
        )
endif()

add_option("WOLFSSL_WRITEDUP"
    "Enable write duplication of SSL objects (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_WRITEDUP)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DHAVE_WRITE_DUP"
        )
endif()

add_option("WOLFSSL_ATOMICUSER"
    "Enable atomic user record layer (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_ATOMICUSER)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DATOMIC_USER"
        )
endif()

add_option("WOLFSSL_RWLOCK"
    "Enable read/write lock support (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_RWLOCK)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_USE_RWLOCK"
        )
endif()

add_option("WOLFSSL_DTLS_MTU"
    "Enable setting the MTU size for wolfSSL DTLS (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_DTLS_MTU)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_DTLS_MTU"
        )
endif()

add_option("WOLFSSL_HMAC_COPY"
    "Enable HMAC hash-state copy support (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_HMAC_COPY)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_HMAC_COPY_HASH"
        )
endif()

add_option("WOLFSSL_CERTSIGNCB"
    "Enable certificate signing callback (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_CERTSIGNCB)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_CERT_SIGN_CB"
        )
endif()

add_option("WOLFSSL_SEP"
    "Enable SEP extensions (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_SEP)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_SEP" "-DKEEP_PEER_CERT"
        )
endif()

add_option("WOLFSSL_ASN_PRINT"
    "Enable ASN Print API (default: enabled)"
    "yes" "yes;no")
if(WOLFSSL_ASN_PRINT)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_ASN_PRINT"
        )
endif()

add_option("WOLFSSL_INDEF"
    "Enable parsing of indefinite length encoded messages (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_INDEF)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DASN_BER_TO_DER"
        )
endif()

add_option("WOLFSSL_TESTCERT"
    "Enable testing of certificate parsing structures (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_TESTCERT)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_TEST_CERT"
        )
endif()

add_option("WOLFSSL_SRP"
    "Enable Secure Remote Password (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_SRP)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFCRYPT_HAVE_SRP"
        )
endif()

add_option("WOLFSSL_MOSQUITTO"
    "Enable Mosquitto support (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_MOSQUITTO)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DHAVE_MOSQUITTO"
        )
endif()

add_option("WOLFSSL_WEBSERVER"
    "Enable Web Server support (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_WEBSERVER)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DHAVE_WEBSERVER"
        )
endif()

add_option("WOLFSSL_WEBCLIENT"
    "Enable HTTP client support (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_WEBCLIENT)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DHAVE_HTTP_CLIENT"
        )
endif()

add_option("WOLFSSL_CUDA"
    "Enable NVIDIA CUDA support (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_CUDA)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWC_CUDA" "-DHAVE_CUDA"
        )
endif()

add_option("WOLFSSL_C89"
    "Enable C89 compatibility (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_C89)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLF_C89"
        )
endif()

add_option("WOLFSSL_AUTOSAR"
    "Enable AUTOSAR support (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_AUTOSAR)
    # The Crypto driver is built around Aes and the AES APIs, and this option
    # now compiles csm.c/cryif.c/crypto.c rather than only defining a macro,
    # so AES is a prerequisite of the port itself and not just of its MAC
    # services. Without this the build reaches C compilation with Aes
    # unavailable.
    if(NOT WOLFSSL_AES)
        message(FATAL_ERROR "WOLFSSL_AUTOSAR requires AES")
    endif()
    # The cipher services are AES-CBC specifically: wc_AesCbcEncrypt() and
    # wc_AesCbcDecrypt() are compiled out with WOLFSSL_AESCBC=no, so AES alone
    # is not enough to build the driver.
    if(NOT WOLFSSL_AESCBC)
        message(FATAL_ERROR "WOLFSSL_AUTOSAR requires AES-CBC")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_AUTOSAR"
        )
endif()

add_option("WOLFSSL_AUTOSAR_CMAC"
    "Enable AUTOSAR MAC generate/verify services using AES-CMAC, requires WOLFSSL_AUTOSAR (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_AUTOSAR_CMAC)
    if(NOT WOLFSSL_AUTOSAR)
        message(FATAL_ERROR
            "WOLFSSL_AUTOSAR_CMAC requires WOLFSSL_AUTOSAR")
    endif()
    # AES is checked by the WOLFSSL_AUTOSAR block above, which this option
    # requires, so there is nothing to repeat here.
    # The driver calls wc_InitCmac()/wc_CmacUpdate()/wc_CmacFinalNoFree().
    # The WOLFSSL_CMAC block runs earlier in this file, so turning the option
    # on here also has to add the definitions it would have added --
    # WOLFSSL_AES_DIRECT included, since cmac.c compiles out its WC_CMAC_AES
    # case without it and wc_InitCmac() then fails at runtime.
    if(NOT WOLFSSL_CMAC)
        override_cache(WOLFSSL_CMAC "yes")
        list(APPEND WOLFSSL_DEFINITIONS
            "-DWOLFSSL_CMAC"
            "-DWOLFSSL_AES_DIRECT")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_AUTOSAR_CMAC"
        )
endif()

add_option("WOLFSSL_HASHFLAGS"
    "Enable support for hash flags (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_HASHFLAGS)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_HASH_FLAGS"
        )
endif()

add_option("WOLFSSL_XILINX"
    "Enable wolfSSL support for Xilinx hardened crypto (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_XILINX)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_XILINX" "-DWOLFSSL_XILINX_CRYPT"
        )
endif()

add_option("WOLFSSL_FAULTHARDEN"
    "Enable fault-hardened build (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_FAULTHARDEN)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_CHECK_SIG_FAULTS" "-DWOLFSSL_CHECK_VER_FAULTS" "-DWC_SHA3_FAULT_HARDEN" "-DWC_MLKEM_FAULT_HARDEN" "-DWC_MLDSA_FAULT_HARDEN"
        "-DWOLFSSL_EDDSA_CHECK_PRIV_ON_SIGN"
        )
endif()

add_option("WOLFSSL_SM3"
    "Enable wolfSSL SM3 support (default: disabled)"
    "no" "no;yes;small")
if(NOT WOLFSSL_SM3 STREQUAL "no")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SM3")
    if(WOLFSSL_SM3 STREQUAL "small")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SM3_SMALL")
    endif()
endif()

add_option("WOLFSSL_MEMTEST"
    "Memory testing option, for internal use (default: disabled)"
    "no" "no;yes;fail")
if(NOT WOLFSSL_MEMTEST STREQUAL "no")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_TRACK_MEMORY" "-DWOLFSSL_DEBUG_MEMORY")
    if(WOLFSSL_MEMTEST STREQUAL "fail")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_FORCE_MALLOC_FAIL_TEST")
    endif()
endif()

add_option("WOLFSSL_DEBUG_TRACE_ERRCODES"
    "Print trace messages when library errors are thrown (default: disabled)"
    "no" "no;yes;backtrace")
if(NOT WOLFSSL_DEBUG_TRACE_ERRCODES STREQUAL "no")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_DEBUG_TRACE_ERROR_CODES")
    if(WOLFSSL_DEBUG_TRACE_ERRCODES STREQUAL "backtrace")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_DEBUG_BACKTRACE_ERROR_CODES")
        set(CMAKE_C_FLAGS "-g -funwind-tables ${CMAKE_C_FLAGS}")
        list(APPEND WOLFSSL_LINK_LIBS backtrace)
    endif()
endif()

add_option("WOLFSSL_DO178"
    "Enable DO-178, will NOT work without a DO-178 license (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_DO178)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_DO178")
else()
    list(APPEND WOLFSSL_DEFINITIONS "-DNO_DO178")
endif()


####################################################
# Additional options with dependencies / values (parity with configure.ac)
####################################################

# XChaCha (depends on ChaCha)
add_option("WOLFSSL_XCHACHA"
    "Enable XChaCha support (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_XCHACHA)
    if(NOT WOLFSSL_CHACHA)
        message(FATAL_ERROR "XChaCha (WOLFSSL_XCHACHA) depends on ChaCha (WOLFSSL_CHACHA).")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_XCHACHA")
endif()

# CMAC-KDF
add_option("WOLFSSL_CMAC_KDF"
    "Enable CMAC-KDF support (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_CMAC_KDF)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_CMAC_KDF")
endif()

# Fixed Point cache ECC (depends on ECC)
add_option("WOLFSSL_FPECC"
    "Enable Fixed Point cache ECC (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_FPECC)
    if(NOT WOLFSSL_ECC)
        message(FATAL_ERROR "Cannot enable fpecc (WOLFSSL_FPECC) without enabling ECC (WOLFSSL_ECC).")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS "-DFP_ECC")
endif()

# RNG banks (depends on RNG)
add_option("WOLFSSL_RNG_BANK"
    "Enable compiling and using RNG banks (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_RNG_BANK)
    if(NOT WOLFSSL_RNG)
        message(FATAL_ERROR "WOLFSSL_RNG_BANK requires WOLFSSL_RNG.")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_WC_RNG_BANK")
    if(NOT WOLFSSL_FIPS)
        list(APPEND WOLFSSL_DEFINITIONS "-DWC_RNG_WANT_BANKREF_SUPPORT")
    endif()
endif()

# RNG lock (share one WC_RNG between threads)
add_option("WOLFSSL_RNG_AUTOLOCK"
    "Enable the lock that lets one WC_RNG be shared between threads (default: enabled where the build supports it)"
    "yes" "yes;no")
# the header leaves the lock out where threads or the RNG are absent
if(NOT WOLFSSL_RNG_AUTOLOCK)
    list(APPEND WOLFSSL_DEFINITIONS "-DWC_RNG_NO_AUTO_LOCK")
endif()

# Whether each instance gets that lock without the caller asking for it
add_option("WOLFSSL_RNG_AUTOLOCK_DEFAULT"
    "Give each WC_RNG the lock unless the caller says otherwise (default: enabled)"
    "yes" "yes;no")
if(NOT WOLFSSL_RNG_AUTOLOCK_DEFAULT)
    list(APPEND WOLFSSL_DEFINITIONS "-DWC_RNG_AUTO_LOCK_DEFAULT_OFF")
endif()

# Valgrind (for unit tests)
add_option("WOLFSSL_VALGRIND"
    "Enable valgrind for unit tests (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_VALGRIND)
    find_program(VALGRIND_PROG valgrind)
    if(NOT VALGRIND_PROG)
        message(FATAL_ERROR "Valgrind not found.")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_VALGRIND")
endif()

# CRL monitor (Linux/macOS/FreeBSD, requires threading)
add_option("WOLFSSL_CRL_MONITOR"
    "Enable CRL monitor (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_CRL_MONITOR)
    if(NOT (CMAKE_SYSTEM_NAME STREQUAL "Linux" OR
            CMAKE_SYSTEM_NAME STREQUAL "Darwin" OR
            CMAKE_SYSTEM_NAME STREQUAL "FreeBSD"))
        message(FATAL_ERROR "CRL monitor only allowed on Linux, macOS, or FreeBSD.")
    endif()
    if(WOLFSSL_SINGLE_THREADED)
        message(FATAL_ERROR "CRL monitor requires threading / pthread.")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_CRL_MONITOR")
endif()

# Track memory (no/yes/verbose, requires wolfSSL memory)
add_option("WOLFSSL_TRACKMEMORY"
    "Enable memory use info on wolfCrypt and wolfSSL cleanup (default: disabled)"
    "no" "no;yes;verbose")
if(NOT WOLFSSL_TRACKMEMORY STREQUAL "no")
    if(NOT WOLFSSL_MEMORY)
        message(FATAL_ERROR "WOLFSSL_TRACKMEMORY requires wolfSSL memory (WOLFSSL_MEMORY).")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_TRACK_MEMORY")
    if(WOLFSSL_TRACKMEMORY STREQUAL "verbose")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_TRACK_MEMORY_VERBOSE")
    endif()
endif()

# Stack size info on examples (no/yes/verbose)
add_option("WOLFSSL_STACKSIZE"
    "Enable stack size info on examples (default: disabled)"
    "no" "no;yes;verbose")
if(NOT WOLFSSL_STACKSIZE STREQUAL "no")
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_STACK_SIZE")
    if(WOLFSSL_STACKSIZE STREQUAL "verbose")
        list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_STACK_SIZE_VERBOSE")
    endif()
endif()

# Context extra user data (no/yes/<1-9999 number of slots>)
# Uses a plain cache STRING (not add_option) so a numeric value is preserved
# rather than being coerced to yes/no.
set(WOLFSSL_CONTEXT_EXTRA_USER_DATA "no" CACHE STRING
    "Enable storing user-defined data in TLS API contexts, optional value is number of slots (default: disabled)")
if(NOT WOLFSSL_CONTEXT_EXTRA_USER_DATA STREQUAL "no")
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_EX_DATA")
    if(NOT WOLFSSL_CONTEXT_EXTRA_USER_DATA STREQUAL "yes")
        if(NOT WOLFSSL_CONTEXT_EXTRA_USER_DATA MATCHES "^[1-9][0-9]?[0-9]?[0-9]?$")
            message(FATAL_ERROR "Invalid WOLFSSL_CONTEXT_EXTRA_USER_DATA -- must be yes, no, or a number from 1 to 9999.")
        endif()
        list(APPEND WOLFSSL_DEFINITIONS "-DMAX_EX_DATA=${WOLFSSL_CONTEXT_EXTRA_USER_DATA}")
    endif()
endif()

# nginx 1.31 and the OpenResty Lua modules need six ex_data slots per object.
if((WOLFSSL_NGINX OR WOLFSSL_OPENRESTY) AND
   (WOLFSSL_CONTEXT_EXTRA_USER_DATA STREQUAL "no" OR
    WOLFSSL_CONTEXT_EXTRA_USER_DATA STREQUAL "yes"))
    list(APPEND WOLFSSL_DEFINITIONS "-DMAX_EX_DATA=10")
endif()

# ECC minimum key size (bits)
if(WOLFSSL_FIPS)
    set(WOLFSSL_ECC_MIN_KEY_SZ_DEFAULT "192")
else()
    set(WOLFSSL_ECC_MIN_KEY_SZ_DEFAULT "224")
endif()
set(WOLFSSL_ECC_MIN_KEY_SZ "${WOLFSSL_ECC_MIN_KEY_SZ_DEFAULT}" CACHE STRING
    "Set the ECC minimum key size in bits (default: 224 non-FIPS / 192 FIPS)")
if(WOLFSSL_ECC AND WOLFSSL_ECC_MIN_KEY_SZ)
    list(APPEND WOLFSSL_DEFINITIONS "-DECC_MIN_KEY_SZ=${WOLFSSL_ECC_MIN_KEY_SZ}")
endif()

# RNG seed device (best effort, falls back to the default sources)
set(WOLFSSL_RNG_SEED_DEVICE "" CACHE STRING
    "Seed the RNG from this device before the default sources, e.g. /dev/hwrng (default: disabled)")
if(WOLFSSL_RNG_SEED_DEVICE)
    list(APPEND WOLFSSL_DEFINITIONS
         "-DWC_RNG_SEED_DEVICE=\"${WOLFSSL_RNG_SEED_DEVICE}\"")
endif()


####################################################
# Additional crypto/TLS feature options (parity with configure.ac)
####################################################

# MD2
add_option("WOLFSSL_MD2" "Enable MD2 (default: disabled)" "no" "yes;no")
if(WOLFSSL_MD2)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_MD2")
endif()

# RIPEMD
add_option("WOLFSSL_RIPEMD" "Enable RIPEMD-160 (default: disabled)" "no" "yes;no")
if(WOLFSSL_RIPEMD)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_RIPEMD")
endif()

# Base16 / hex encoding
add_option("WOLFSSL_BASE16" "Enable Base16/hex encoding support (default: disabled)" "no" "yes;no")
if(WOLFSSL_BASE16)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_BASE16")
endif()

# PSK with single identity
add_option("WOLFSSL_PSK_ONE_ID" "Enable PSK with a single identity (default: disabled)" "no" "yes;no")
if(WOLFSSL_PSK_ONE_ID)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_PSK_ONE_ID")
endif()

# RSA public-key-only
add_option("WOLFSSL_RSAPUB" "Enable RSA public-key-only operations (default: disabled)" "no" "yes;no")
if(WOLFSSL_RSAPUB)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_RSA_PUBLIC_ONLY")
endif()

# RSA verify-only
add_option("WOLFSSL_RSAVFY" "Enable RSA verify-only operations (default: disabled)" "no" "yes;no")
if(WOLFSSL_RSAVFY)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_RSA_PUBLIC_ONLY" "-DWOLFSSL_RSA_VERIFY_ONLY"
        "-DWOLFSSL_RSA_VERIFY_INLINE" "-DNO_SIG_WRAPPER" "-DNO_CHECK_PRIVATE_KEY")
endif()

# SSL 3.0 (insecure, off by default)
add_option("WOLFSSL_SSLV3" "Enable SSL 3.0 (insecure, default: disabled)" "no" "yes;no")
if(WOLFSSL_SSLV3)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_ALLOW_SSLV3")
endif()

# Small stack
add_option("WOLFSSL_SMALLSTACK" "Enable small stack usage (default: disabled)" "no" "yes;no")
# Small stack cache (implies small stack)
add_option("WOLFSSL_SMALLSTACKCACHE" "Enable small stack cache (default: disabled)" "no" "yes;no")
if(WOLFSSL_SMALLSTACKCACHE)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SMALL_STACK_CACHE")
    set(WOLFSSL_SMALLSTACK "yes")
endif()
if(WOLFSSL_SMALLSTACK)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SMALL_STACK")
endif()

# Session certificates
add_option("WOLFSSL_SESSIONCERTS" "Enable session certificate storing (default: disabled)" "no" "yes;no")
if(WOLFSSL_SESSIONCERTS)
    list(APPEND WOLFSSL_DEFINITIONS "-DSESSION_CERTS")
endif()

# Secure renegotiation
add_option("WOLFSSL_SECURE_RENEGOTIATION" "Enable secure renegotiation (default: disabled)" "no" "yes;no")
if(WOLFSSL_SECURE_RENEGOTIATION)
    if(WOLFSSL_RENEGOTIATION_INDICATION)
        message(FATAL_ERROR "Cannot enable renegotiation-indication and secure-renegotiation.")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS
        "-DHAVE_TLS_EXTENSIONS" "-DHAVE_SECURE_RENEGOTIATION"
        "-DHAVE_SERVER_RENEGOTIATION_INFO")
endif()

# Secure renegotiation info
add_option("WOLFSSL_SECURE_RENEGOTIATION_INFO"
    "Enable secure renegotiation info extension (default: enabled)"
    "yes" "yes;no")
if(WOLFSSL_SECURE_RENEGOTIATION_INFO AND WOLFSSL_ASN AND WOLFSSL_TLSV12
   AND NOT WOLFSSL_RENEGOTIATION_INDICATION)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DHAVE_TLS_EXTENSIONS" "-DHAVE_SERVER_RENEGOTIATION_INFO")
endif()

# Per-thread OpenSSL-compat error queue
add_option("WOLFSSL_ERROR_QUEUE_PER_THREAD" "Enable a per-thread OpenSSL-compatible error queue, falling back to the shared global queue without thread-local storage (default: disabled)" "no" "yes;no")
if(WOLFSSL_ERROR_QUEUE_PER_THREAD)
    list(APPEND WOLFSSL_DEFINITIONS "-DERROR_QUEUE_PER_THREAD")
    if(NOT WOLFSSL_SINGLE_THREADED AND
       NOT "-DHAVE_THREAD_LS" IN_LIST WOLFSSL_DEFINITIONS)
        message(WARNING "WOLFSSL_ERROR_QUEUE_PER_THREAD needs thread-local "
            "storage; using the shared, mutex protected error queue instead")
    endif()
endif()

# Anonymous cipher suites (requires DH)
add_option("WOLFSSL_ANON" "Enable anonymous cipher suites (default: disabled)" "no" "yes;no")
if(WOLFSSL_ANON)
    if(NOT WOLFSSL_DH)
        message(FATAL_ERROR "Anonymous suite (WOLFSSL_ANON) requires DH (WOLFSSL_DH).")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_ANON")
endif()

# TLS 1.3 early data (no/yes/group)
add_option("WOLFSSL_EARLYDATA" "Enable TLS 1.3 early data, use group to group with ClientHello (default: disabled)" "no" "no;yes;group")
if(NOT WOLFSSL_EARLYDATA STREQUAL "no")
    if(NOT WOLFSSL_TLS13)
        message(FATAL_ERROR "Early data (WOLFSSL_EARLYDATA) requires TLS 1.3 (WOLFSSL_TLS13).")
    endif()
    if(NOT WOLFSSL_SESSION_TICKET AND NOT WOLFSSL_PSK)
        message(FATAL_ERROR "Early data (WOLFSSL_EARLYDATA) requires session tickets (WOLFSSL_SESSION_TICKET) and/or PSK (WOLFSSL_PSK).")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_EARLY_DATA")
    if(WOLFSSL_EARLYDATA STREQUAL "group")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_EARLY_DATA_GROUP")
    endif()
endif()

# SM2 (requires ECC and external wolfsm sources)
add_option("WOLFSSL_SM2" "Enable SM2 support, requires external wolfsm sources (default: disabled)" "no" "yes;no")
if(WOLFSSL_SM2)
    if(NOT WOLFSSL_ECC)
        message(FATAL_ERROR "Cannot enable SM2 (WOLFSSL_SM2) without enabling ECC (WOLFSSL_ECC).")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SM2" "-DWOLFSSL_BASE16")
endif()

# SM4 modes (each no/yes/small; require external wolfsm sources)
foreach(SM4MODE CBC CTR ECB GCM CCM)
    add_option("WOLFSSL_SM4_${SM4MODE}" "Enable SM4-${SM4MODE}, requires external wolfsm sources (default: disabled)" "no" "no;yes;small")
    if(NOT WOLFSSL_SM4_${SM4MODE} STREQUAL "no")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SM4_${SM4MODE}" "-DWOLFSSL_SM4")
        if(WOLFSSL_SM4_${SM4MODE} STREQUAL "small")
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_SM4_SMALL")
        endif()
    endif()
endforeach()

# Static memory (no/yes/small/lean/debug)
add_option("WOLFSSL_STATICMEMORY" "Enable static memory allocation (default: disabled)" "no" "no;yes;small;lean;debug")
if(NOT WOLFSSL_STATICMEMORY STREQUAL "no")
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_STATIC_MEMORY")
    if(WOLFSSL_STATICMEMORY STREQUAL "small" OR WOLFSSL_STATICMEMORY STREQUAL "lean")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_STATIC_MEMORY_LEAN")
    endif()
    if(WOLFSSL_STATICMEMORY STREQUAL "debug")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_STATIC_MEMORY_DEBUG_CALLBACK")
    endif()
endif()

# RNG fork handlers (a forked child keeps using its WC_RNG); a build that
# cannot carry them drops them.  After the static memory option: it reads it.
add_option("WOLFSSL_RNG_AUTOFORK"
    "Enable pthread_atfork handlers so a forked child can keep using a WC_RNG (default: enabled where supported)"
    "yes" "yes;no")
if(WOLFSSL_RNG_AUTOFORK)
    set(RNG_AUTOFORK_NEEDS "")
    if(WOLFSSL_USER_SETTINGS)
        set(RNG_AUTOFORK_NEEDS "user_settings.h to define them")
    elseif(WOLFSSL_SINGLE_THREADED OR WOLFSSL_LINUX_KM)
        set(RNG_AUTOFORK_NEEDS "threads and no kernel module")
    elseif(NOT WOLFSSL_RNG OR NOT WOLFSSL_RNG_AUTOLOCK OR NOT WOLFSSL_HASH_DRBG OR
           WOLFSSL_RNG_BANK OR WOLFSSL_STATICMEMORY)
        set(RNG_AUTOFORK_NEEDS "the RNG, its lock and the Hash DRBG, and no RNG bank or static memory")
    elseif(NOT HAVE_GETPID)
        # the header gate wants it too: it is what makes the child throw away
        # the pooled and banked bytes it inherited
        set(RNG_AUTOFORK_NEEDS "getpid")
    elseif(NOT WOLFSSL_MEMTEST STREQUAL "no" OR
           NOT WOLFSSL_TRACKMEMORY STREQUAL "no")
        set(RNG_AUTOFORK_NEEDS "a build without memory tracking")
    else()
        # real link tests: a toolchain whose try-compile only builds a static
        # library reports every function as found
        set(RNG_AUTOFORK_SAVED_LIBS "${CMAKE_REQUIRED_LIBRARIES}")
        set(RNG_AUTOFORK_SAVED_TARGET "${CMAKE_TRY_COMPILE_TARGET_TYPE}")
        set(CMAKE_TRY_COMPILE_TARGET_TYPE EXECUTABLE)
        set(CMAKE_REQUIRED_LIBRARIES ${CMAKE_THREAD_LIBS_INIT})
        check_function_exists("pthread_atfork" WOLFSSL_HAVE_PTHREAD_ATFORK)
        set(CMAKE_REQUIRED_LIBRARIES ${CMAKE_DL_LIBS} ${CMAKE_THREAD_LIBS_INIT})
        check_c_source_compiles("
            #if defined(__linux__) || defined(__ANDROID__) || \
                defined(__CYGWIN__) || defined(__MSYS__)
            #define _GNU_SOURCE 1   /* as wc_port.c does */
            #endif
            #include <stddef.h>
            #include <stdint.h>
            #include <dlfcn.h>
            #include <semaphore.h>
            #include <pthread.h>
            #ifdef __APPLE__
            #error macOS has only named semaphores, which a forked child shares
            #endif
            int main(void) {
                Dl_info info;
                const char* name;
                sem_t s;
                if (sem_init(&s, 0, 1) == 0)
                    (void)sem_post(&s);
            #ifdef PTHREAD_CANCEL_DISABLE
                {
                    int old;
                    (void)pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, &old);
                }
            #endif
                if (dladdr((void*)(uintptr_t)main, &info) != 0) {
                    name = info.dli_fname;
                    if (name != NULL && name[0] != 0)
                        (void)dlopen(name, RTLD_NOLOAD | RTLD_NODELETE | RTLD_LAZY);
                }
                return 0;
            }" WOLFSSL_HAVE_DLADDR_PIN)
        set(CMAKE_REQUIRED_LIBRARIES "${RNG_AUTOFORK_SAVED_LIBS}")
        set(CMAKE_TRY_COMPILE_TARGET_TYPE "${RNG_AUTOFORK_SAVED_TARGET}")
        if(NOT WOLFSSL_HAVE_PTHREAD_ATFORK)
            set(RNG_AUTOFORK_NEEDS "pthread_atfork")
        elseif(NOT WOLFSSL_HAVE_DLADDR_PIN)
            set(RNG_AUTOFORK_NEEDS "dladdr, dlopen and unnamed semaphores")
        endif()
    endif()
    if(RNG_AUTOFORK_NEEDS)
        message(STATUS "RNG fork handlers off: they need ${RNG_AUTOFORK_NEEDS}")
    else()
        list(APPEND WOLFSSL_DEFINITIONS "-DWC_RNG_AUTOFORK")
        list(APPEND WOLFSSL_LINK_LIBS ${CMAKE_DL_LIBS})
    endif()
endif()

# SHA-256 (enabled by default)
add_option("WOLFSSL_SHA256" "Enable SHA-256 (default: enabled)" "yes" "yes;no")
if(NOT WOLFSSL_SHA256)
    list(APPEND WOLFSSL_DEFINITIONS "-DNO_SHA256")
endif()

# PKCS#8 (enabled by default)
add_option("WOLFSSL_PKCS8" "Enable PKCS#8 support (default: enabled)" "yes" "yes;no")
if(NOT WOLFSSL_PKCS8)
    list(APPEND WOLFSSL_DEFINITIONS "-DNO_PKCS8")
endif()

# Old function/type names (enabled by default)
add_option("WOLFSSL_OLDNAMES" "Keep old function and type names (default: enabled)" "yes" "yes;no")
if(NOT WOLFSSL_OLDNAMES AND NOT WOLFSSL_OPENSSL_COEXIST)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DNO_OLD_RNGNAME" "-DNO_OLD_WC_NAMES" "-DNO_OLD_SSL_NAMES"
        "-DNO_OLD_SHA_NAMES" "-DNO_OLD_MD5_NAME")
endif()


####################################################
# Additional feature options with values/deps (parity with configure.ac)
####################################################

# OpenSSL coexistence (disables old names so wolfSSL can coexist with OpenSSL)
add_option("WOLFSSL_OPENSSL_COEXIST" "Enable coexistence with OpenSSL by disabling old names (default: disabled)" "no" "yes;no")
if(WOLFSSL_OPENSSL_COEXIST)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DNO_OLD_WC_NAMES" "-DNO_OLD_SSL_NAMES"
        "-DNO_OLD_SHA_NAMES" "-DNO_OLD_MD5_NAME" "-DOPENSSL_COEXIST")
endif()

# Bit-sliced AES (constant-time)
add_option("WOLFSSL_AES_BITSLICED" "Enable bit-sliced implementation of AES (default: disabled)" "no" "yes;no")
if(WOLFSSL_AES_BITSLICED)
    list(APPEND WOLFSSL_DEFINITIONS "-DWC_AES_BITSLICED" "-DHAVE_AES_ECB" "-DWOLFSSL_AES_DIRECT")
endif()

# ECC encryption / ECIES (no/yes/old/iso18033/geniv), requires ECC and HKDF
add_option("WOLFSSL_ECC_ENCRYPT" "Enable ECC encrypt (ECIES). yes=SEC1, old=original, iso18033=ISO 18033, geniv=generate IV (default: disabled)" "no" "no;yes;old;iso18033;geniv")
if(NOT WOLFSSL_ECC_ENCRYPT STREQUAL "no")
    if(NOT WOLFSSL_ECC)
        message(FATAL_ERROR "Cannot enable eccencrypt (WOLFSSL_ECC_ENCRYPT) without enabling ECC (WOLFSSL_ECC).")
    endif()
    if(NOT WOLFSSL_HKDF)
        message(FATAL_ERROR "Cannot enable eccencrypt (WOLFSSL_ECC_ENCRYPT) without enabling HKDF (WOLFSSL_HKDF).")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_ECC_ENCRYPT")
    if(WOLFSSL_ECC_ENCRYPT STREQUAL "old")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_ECIES_OLD")
    elseif(WOLFSSL_ECC_ENCRYPT STREQUAL "iso18033")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_ECIES_ISO18033")
    elseif(WOLFSSL_ECC_ENCRYPT STREQUAL "geniv")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_ECIES_GEN_IV")
    endif()
endif()

# TLS hardening per RFC 9325 (no/yes/112/128)
# Raw cache STRING (not add_option) so an out-of-range value is preserved rather
# than being coerced to yes/no, allowing the validation below to reject it.
set(WOLFSSL_HARDEN_TLS "no" CACHE STRING
    "Enable RFC 9325 TLS hardening at the given security level in bits, one of no/yes/112/128 (default: no)")
set_property(CACHE WOLFSSL_HARDEN_TLS PROPERTY STRINGS "no;yes;112;128")
if(NOT WOLFSSL_HARDEN_TLS STREQUAL "no")
    if(WOLFSSL_HARDEN_TLS STREQUAL "yes" OR WOLFSSL_HARDEN_TLS STREQUAL "112")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_HARDEN_TLS=112")
    elseif(WOLFSSL_HARDEN_TLS STREQUAL "128")
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_HARDEN_TLS=128")
    else()
        message(FATAL_ERROR "Invalid value for WOLFSSL_HARDEN_TLS -- must be yes, no, 112, or 128.")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_EXTRA_ALERTS" "-DWOLFSSL_CHECK_ALERT_ON_ERR")
endif()

# zlib compression support
add_option("WOLFSSL_LIBZ" "Enable zlib compression support (default: disabled)" "no" "yes;no")
if(WOLFSSL_LIBZ)
    find_package(ZLIB REQUIRED)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_LIBZ")
    list(APPEND WOLFSSL_LINK_LIBS ZLIB::ZLIB)
    list(APPEND WOLFSSL_INCLUDE_DIRS ${ZLIB_INCLUDE_DIRS})
endif()

# Signed certificate timestamp (RFC 6962)
add_option("WOLFSSL_SCT"
           "Enable RFC 6962 signed_certificate_timestamp (default: disabled)"
           "no" "yes;no")
if(WOLFSSL_SCT)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_TLS_EXTENSIONS")
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_SIGNED_CERT_TIMESTAMP")
endif()

# Record size limit (RFC 8449). Applies to TLS 1.2 as well as TLS 1.3, where
# the server answers in the ServerHello rather than EncryptedExtensions, so
# it imposes no TLS 1.3 requirement.
add_option("WOLFSSL_RECORDSIZELIMIT"
           "Enable RFC 8449 record_size_limit, for TLS 1.2 and TLS 1.3 (default: disabled)"
           "no" "yes;no")
if(WOLFSSL_RECORDSIZELIMIT)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_TLS_EXTENSIONS")
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_RECORD_SIZE_LIMIT")
endif()


####################################################
# Maximum key size options (parity with configure.ac)
####################################################

# Maximum bit size for classic asymmetric (RSA/DH/DSA) keys
set(WOLFSSL_MAX_RSA_BITS "" CACHE STRING
    "Maximum bit size to support for RSA, DH, and DSA keys (1024-16384)")
# Maximum bit size for ECC algorithms
set(WOLFSSL_MAX_ECC_BITS "" CACHE STRING
    "Maximum bit size to support for ECC algorithms (112-1024)")

set(WOLFSSL_MPI_MAX_KEY_BITS "")
if(WOLFSSL_MAX_RSA_BITS)
    if(NOT WOLFSSL_MAX_RSA_BITS MATCHES "^[0-9]+$" OR
       WOLFSSL_MAX_RSA_BITS LESS 1024 OR WOLFSSL_MAX_RSA_BITS GREATER 16384)
        message(FATAL_ERROR "WOLFSSL_MAX_RSA_BITS must be an integer between 1024 and 16384 inclusive.")
    endif()
    if(NOT WOLFSSL_FIPS)
        list(APPEND WOLFSSL_DEFINITIONS "-DRSA_MAX_SIZE=${WOLFSSL_MAX_RSA_BITS}")
    endif()
    set(WOLFSSL_MPI_MAX_KEY_BITS ${WOLFSSL_MAX_RSA_BITS})
endif()
if(WOLFSSL_MAX_ECC_BITS)
    if(NOT WOLFSSL_MAX_ECC_BITS MATCHES "^[0-9]+$" OR
       WOLFSSL_MAX_ECC_BITS LESS 112 OR WOLFSSL_MAX_ECC_BITS GREATER 1024)
        message(FATAL_ERROR "WOLFSSL_MAX_ECC_BITS must be an integer between 112 and 1024 inclusive.")
    endif()
    list(APPEND WOLFSSL_DEFINITIONS "-DMAX_ECC_BITS=${WOLFSSL_MAX_ECC_BITS}")
    if(WOLFSSL_MPI_MAX_KEY_BITS STREQUAL "" OR
       WOLFSSL_MPI_MAX_KEY_BITS LESS WOLFSSL_MAX_ECC_BITS)
        set(WOLFSSL_MPI_MAX_KEY_BITS ${WOLFSSL_MAX_ECC_BITS})
    endif()
endif()
if(NOT WOLFSSL_MPI_MAX_KEY_BITS STREQUAL "" AND WOLFSSL_MPI_MAX_KEY_BITS GREATER 1024)
    math(EXPR WOLFSSL_FP_MAX_BITS "${WOLFSSL_MPI_MAX_KEY_BITS} * 2")
    list(APPEND WOLFSSL_DEFINITIONS
        "-DFP_MAX_BITS=${WOLFSSL_FP_MAX_BITS}"
        "-DSP_INT_BITS=${WOLFSSL_MPI_MAX_KEY_BITS}")
endif()


####################################################
# Assembly acceleration options (parity with configure.ac)
####################################################

# RISC-V assembly
add_option("WOLFSSL_RISCV_ASM" "Enable RISC-V assembly acceleration (default: disabled)" "no" "yes;no")
if(WOLFSSL_RISCV_ASM AND WOLFSSL_ASM)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_RISCV_ASM")
endif()

# PowerPC 32-bit assembly
add_option("WOLFSSL_PPC32_ASM" "Enable PowerPC 32-bit assembly acceleration (default: disabled)" "no" "yes;no")
if(WOLFSSL_PPC32_ASM AND WOLFSSL_ASM)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_PPC32_ASM")
endif()

# PowerPC 64-bit assembly
add_option("WOLFSSL_PPC64_ASM" "Enable PowerPC 64-bit assembly acceleration (default: disabled)" "no" "yes;no")
if(WOLFSSL_PPC64_ASM AND WOLFSSL_ASM)
    list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_PPC64_ASM")
endif()

# Default GHASH implementation: when none is chosen, settings.h picks it from
# the cache-resistance options and the CPU, whose compiler macros (__ARM_ARCH,
# __riscv_zkt, ...) depend on flags like -march, and aes.h picks the
# GCM_INT_MUL multiply variant the same way. Compile them with the library's
# compiler, flags and definitions to get the choices, and record them in
# options.h: the Gcm layout depends on them, so an application built with other
# CPU flags still agrees with the library. As configure does.
if("${WOLFSSL_DEFINITIONS}" MATCHES "(^|;)-DGCM_INT_MUL(;|$)")
    set(_wolfssl_gcm_int_mul TRUE)
else()
    set(_wolfssl_gcm_int_mul FALSE)
endif()
if((_wolfssl_gcm_default_ghash OR _wolfssl_gcm_int_mul) AND
   NOT WOLFSSL_USER_SETTINGS)
    include(CMakePushCheckState)
    cmake_push_check_state(RESET)
    string(TOUPPER "${CMAKE_BUILD_TYPE}" _wolfssl_build_type)
    set(CMAKE_REQUIRED_FLAGS "${CMAKE_C_FLAGS_${_wolfssl_build_type}}")
    # The probes take the configuration from the definitions, not options.h:
    # WOLFSSL_NO_OPTIONS_H stops settings.h warning that no configuration was
    # found, which -Werror in the C flags would turn into a failure of every
    # probe.
    set(CMAKE_REQUIRED_DEFINITIONS ${WOLFSSL_DEFINITIONS} -DWOLFSSL_NO_OPTIONS_H)
    set(CMAKE_REQUIRED_INCLUDES "${CMAKE_CURRENT_SOURCE_DIR}")
    set(CMAKE_REQUIRED_QUIET TRUE)
    set(_wolfssl_gcm_ghash "")
    if(_wolfssl_gcm_default_ghash)
        foreach(_wolfssl_ghash GCM_INT_MUL GCM_SMALL GCM_TABLE_4BIT)
            unset(WOLFSSL_GCM_DEFAULT_${_wolfssl_ghash} CACHE)
            check_c_source_compiles("
#include <wolfssl/wolfcrypt/settings.h>
#ifndef ${_wolfssl_ghash}
#error not the default GHASH
#endif
int main(void) { return 0; }" WOLFSSL_GCM_DEFAULT_${_wolfssl_ghash})
            if(WOLFSSL_GCM_DEFAULT_${_wolfssl_ghash})
                set(_wolfssl_gcm_ghash ${_wolfssl_ghash})
                break()
            endif()
        endforeach()
        if(_wolfssl_gcm_ghash)
            message(STATUS "Default AES-GCM GHASH: ${_wolfssl_gcm_ghash}")
        else()
            message(STATUS "Default AES-GCM GHASH: not determined, settings.h chooses at build time")
        endif()
    endif()
    # The GCM_INT_MUL multiply variant sizes Gcm too, whether GCM_INT_MUL was
    # chosen or is the default.
    set(_wolfssl_gcm_im "")
    if((_wolfssl_gcm_int_mul OR _wolfssl_gcm_ghash STREQUAL "GCM_INT_MUL") AND
       NOT "${WOLFSSL_DEFINITIONS}" MATCHES "(^|;)-DGCM_IM_(64|32W|32)(;|$)")
        foreach(_wolfssl_im GCM_IM_64 GCM_IM_32W GCM_IM_32)
            unset(WOLFSSL_GCM_VARIANT_${_wolfssl_im} CACHE)
            check_c_source_compiles("
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/aes.h>
#ifndef ${_wolfssl_im}
#error not the GCM_INT_MUL multiply variant
#endif
int main(void) { return 0; }" WOLFSSL_GCM_VARIANT_${_wolfssl_im})
            if(WOLFSSL_GCM_VARIANT_${_wolfssl_im})
                set(_wolfssl_gcm_im ${_wolfssl_im})
                break()
            endif()
        endforeach()
        if(_wolfssl_gcm_im)
            message(STATUS "GCM_INT_MUL multiply variant: ${_wolfssl_gcm_im}")
        else()
            message(STATUS "GCM_INT_MUL multiply variant: not determined, aes.h chooses at build time")
        endif()
    endif()
    cmake_pop_check_state()
    foreach(_wolfssl_def ${_wolfssl_gcm_ghash} ${_wolfssl_gcm_im})
        list(APPEND WOLFSSL_DEFINITIONS "-D${_wolfssl_def}")
    endforeach()
endif()

# All options are declared by this point; report any force_option() that no
# add_option() consumed (would otherwise be a silent no-op).
wolfssl_warn_unconsumed_forces()

# Generates the BUILD_* flags. These control what source files are included in
# the library. A series of AM_CONDITIONALs handle this in configure.ac.
generate_build_flags()

# FCS depends on algorithm options declared throughout this file. Derive its
# compile definitions only after all options and BUILD_* selections are final.
if(WOLFSSL_ALTERA_FCS)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_ALTERA_FCS"
        "-DWOLF_CRYPTO_CB_COPY"
        "-DWOLF_CRYPTO_CB_FREE"
        "-DWOLF_CRYPTO_CB_SETKEY")
    if(WOLFSSL_ALTERA_FCS STREQUAL "rng")
        if(BUILD_ALTERA_FCS_RNG)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_ALTERA_FCS_RNG")
        endif()
    else()
        if(BUILD_ALTERA_FCS_RNG)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_ALTERA_FCS_RNG")
        endif()
        if(BUILD_ALTERA_FCS_HASH)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_ALTERA_FCS_HASH")
        endif()
        if(BUILD_ALTERA_FCS_AES)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_ALTERA_FCS_AES")
        endif()
        if(BUILD_ALTERA_FCS_ECC)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_ALTERA_FCS_ECC")
        endif()
        if(BUILD_ALTERA_FCS_HMAC)
            list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_ALTERA_FCS_HMAC")
        endif()
    endif()
endif()

# TODO: - Bit of logic after optimization flags option (above)
#       - Check for build-type conflicts section

# USER SETTINGS
if(WOLFSSL_USER_SETTINGS)
    # Replace all options and just use WOLFSSL_USER_SETTINGS
    set(WOLFSSL_DEFINITIONS "-DWOLFSSL_USER_SETTINGS")
    set(HAVE_GETPID OFF)   # settings.h decides; keeps options.h in step
endif()

if(WOLFSSL_USER_SETTINGS_ASM)
    if(WOLFSSL_USER_SETTINGS)
        list(APPEND WOLFSSL_DEFINITIONS "-DWOLFSSL_USER_SETTINGS_ASM")
        # Create user_settings_asm.h for use in assembly files (e.g. .S files).
        if(WIN32)
            execute_process(COMMAND
            $ENV{SHELL} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/user_settings_asm.sh
            "${CMAKE_C_FLAGS} ${CMAKE_CXX_FLAGS}"
            RESULT_VARIABLE USER_SETTINGS_ASM_RET)
        else()
            execute_process(COMMAND
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/user_settings_asm.sh
            "${CMAKE_C_FLAGS} ${CMAKE_CXX_FLAGS}"
            RESULT_VARIABLE USER_SETTINGS_ASM_RET)
        endif()
        if (NOT USER_SETTINGS_ASM_RET EQUAL 0)
            message(FATAL_ERROR
            "${CMAKE_CURRENT_SOURCE_DIR}/scripts/user_settings_asm.sh failed.")
        endif()
    else()
        message(FATAL_ERROR
        "Must have WOLFSSL_USER_SETTINGS to enable WOLFSSL_USER_SETTINGS_ASM.")
    endif()
endif()

add_option("WOLFSSL_CONFIG_H"
    "Enable generation of config.h and define HAVE_CONFIG_H (default: enabled)"
    "yes" "yes;no")

if(WOLFSSL_CONFIG_H)
    add_definitions("-DHAVE_CONFIG_H")
    configure_file("${CMAKE_CURRENT_SOURCE_DIR}/cmake/config.in"
                   "${CMAKE_CURRENT_BINARY_DIR}/config.h" )
    set(abs_top_srcdir ${CMAKE_CURRENT_SOURCE_DIR})
    set(abs_top_builddir ${CMAKE_CURRENT_BINARY_DIR})
    configure_file("${CMAKE_CURRENT_SOURCE_DIR}/wolfcrypt/test/test_paths.h.in"
                   "${CMAKE_CURRENT_BINARY_DIR}/wolfcrypt/test/test_paths.h" )
endif()

# If config.h or wolfssl/options.h exists, delete it to avoid
# a mixup with build/wolfssl/options.h.
if (EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/wolfssl/options.h")
    file(REMOVE "${CMAKE_CURRENT_SOURCE_DIR}/wolfssl/options.h")
endif()

if (EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/config.h")
    file(REMOVE "${CMAKE_CURRENT_SOURCE_DIR}/config.h")
endif()

# Suppress some warnings about separate compilation, inlining
add_definitions("-DWOLFSSL_IGNORE_FILE_WARN=")

# Generate user options header
message(STATUS "Generating user options header...")
if (${CMAKE_DISABLE_SOURCE_CHANGES})
    set(WOLFSSL_BUILD_OUT_OF_TREE_DEFAULT "${CMAKE_DISABLE_SOURCE_CHANGES}")
else()
    set(WOLFSSL_BUILD_OUT_OF_TREE_DEFAULT "yes")
endif()
add_option("WOLFSSL_BUILD_OUT_OF_TREE"
    "Don't generate files in the source tree (default: ${WOLFSSL_BUILD_OUT_OF_TREE_DEFAULT})"
    "${WOLFSSL_BUILD_OUT_OF_TREE_DEFAULT}" "yes;no")
if (${WOLFSSL_BUILD_OUT_OF_TREE})
   set(WOLFSSL_OUTPUT_BASE ${CMAKE_CURRENT_BINARY_DIR})
else()
   set(WOLFSSL_OUTPUT_BASE ${CMAKE_CURRENT_SOURCE_DIR})
endif()
set(OPTION_FILE "${WOLFSSL_OUTPUT_BASE}/wolfssl/options.h")

# sccache
add_option("ENABLE_SCCACHE"
        "Enable sccache (default: disabled)"
        "no" "yes;no")

if (ENABLE_SCCACHE AND (NOT WOLFSSL_SCCACHE_ALREADY_SET_FLAG))
    find_program(SCCACHE sccache REQUIRED)
    if(SCCACHE)
        message(STATUS "Enable sccache")

        if(CMAKE_C_COMPILER_LAUNCHER)
            set(CMAKE_C_COMPILER_LAUNCHER "${CMAKE_C_COMPILER_LAUNCHER}" "${SCCACHE}")
        else()
            set(CMAKE_C_COMPILER_LAUNCHER "${SCCACHE}")
        endif()
        if(CMAKE_CXX_COMPILER_LAUNCHER)
            set(CMAKE_CXX_COMPILER_LAUNCHER "${CMAKE_CXX_COMPILER_LAUNCHER}" "${SCCACHE}")
        else()
            set(CMAKE_CXX_COMPILER_LAUNCHER "${SCCACHE}")
        endif()

        if (MSVC)
            if(CMAKE_BUILD_TYPE STREQUAL "Debug")
                string(REPLACE "/Zi" "/Z7" CMAKE_CXX_FLAGS_DEBUG "${CMAKE_CXX_FLAGS_DEBUG}")
                string(REPLACE "/Zi" "/Z7" CMAKE_C_FLAGS_DEBUG "${CMAKE_C_FLAGS_DEBUG}")
            elseif(CMAKE_BUILD_TYPE STREQUAL "Release")
                string(REPLACE "/Zi" "/Z7" CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE}")
                string(REPLACE "/Zi" "/Z7" CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE}")
            elseif(CMAKE_BUILD_TYPE STREQUAL "RelWithDebInfo")
                string(REPLACE "/Zi" "/Z7" CMAKE_CXX_FLAGS_RELWITHDEBINFO "${CMAKE_CXX_FLAGS_RELWITHDEBINFO}")
                string(REPLACE "/Zi" "/Z7" CMAKE_C_FLAGS_RELWITHDEBINFO "${CMAKE_C_FLAGS_RELWITHDEBINFO}")
            endif()
        endif()
        set(WOLFSSL_SCCACHE_ALREADY_SET_FLAG ON)
    endif()
endif()

add_option("WOLFSSL_KEYLOG_EXPORT"
    "Enable insecure export of TLS secrets to an NSS keylog file (default: disabled)"
    "no" "yes;no")
if(WOLFSSL_KEYLOG_EXPORT)
    message(WARNING "Keylog export enabled -- Sensitive key data will be stored insecurely.")
    list(APPEND WOLFSSL_DEFINITIONS
        "-DSHOW_SECRETS"
        "-DHAVE_SECRET_CALLBACK"
        "-DWOLFSSL_SSLKEYLOGFILE"
        "-DWOLFSSL_KEYLOG_EXPORT_WARNED")
endif()


file(REMOVE ${OPTION_FILE})

####################################################
# Library Target
####################################################

# TODO: - Build shared/static libs based on enables. Check CMake
#         global flag BUILD_SHARED_LIBS.
option(BUILD_SHARED_LIBS "Build shared libraries (.dll/.so) instead of static ones (.lib/.a)" ON)

set(LIB_SOURCES "")
# Generates a list of sources to include in the library.
# Corresponds to the instances of "src_libwolfssl_la_SOURCES += ..."
# in the *.am files.
generate_lib_src_list("${LIB_SOURCES}")
if(BUILD_SHARED_LIBS)
    message(STATUS "BUILD_SHARED_LIBS enabled: ${LIB_SOURCES}")
    add_library(wolfssl SHARED ${LIB_SOURCES})
else()
    message(STATUS "Static Libs: ${LIB_SOURCES}")
    add_library(wolfssl STATIC ${LIB_SOURCES})
endif()

add_library(wolfssl::wolfssl ALIAS wolfssl)

# The generated x86-64 intrinsics are a literal transliteration of the assembly
# - one C statement per instruction - so their functions are enormous.
# Unoptimised, the compiler gives every intermediate its own stack slot and
# never reuses one: mlkem_encapsulate_avx512 gets a 718KB frame on gcc and
# 1.9MB on clang, enough to overflow a thread stack. At -O1 and above the slots
# are shared and the frame drops to about 2KB. CMake emits no -O at all when
# CMAKE_BUILD_TYPE is unset, which is the default, so force the level on just
# these sources - not on the rest of the library, whose flags stay the user's.
# Override with -DWOLFSSL_INTRIN_OPT=-O2 if you want a different level.
set(WOLFSSL_INTRIN_OPT "" CACHE STRING
    "Optimisation flag for the generated *_intrin.c files (default -O1, /O1 on MSVC)")
if(NOT WOLFSSL_INTRIN_OPT)
    if(MSVC)
        set(WOLFSSL_INTRIN_OPT "/O1")
    else()
        set(WOLFSSL_INTRIN_OPT "-O1")
    endif()
endif()
foreach(_intrin_src ${LIB_SOURCES})
    if(_intrin_src MATCHES "_intrin\\.c$")
        set_source_files_properties("${_intrin_src}" PROPERTIES
            COMPILE_OPTIONS "${WOLFSSL_INTRIN_OPT}")
    endif()
endforeach()
unset(_intrin_src)

if (NOT "$ENV{ARIA_DIR}" STREQUAL "")
    message(STATUS "Found Environment variable ARIA_DIR=$ENV{ARIA_DIR}")
    if(WOLFSSL_ARIA)
        message(STATUS "wolfSSL WOLFSSL_ARIA is enabled")
    else()
        message(STATUS "wolfSSL WOLFSSL_ARIA is not enabled. To enable, specify a user_settings.h file or run: cmake .. -DWOLFSSL_ARIA=yes")
        message(STATUS "Clear the ARIA_DIR environment variable to otherwise suppress this message when not using ARIA ciphers.")
    endif()
endif()

# ARIA Check
if(WOLFSSL_ARIA)
    message(STATUS "WOLFSSL_ARIA is enabled")

    find_package(ARIA)

    if(ARIA_FOUND)
        message(STATUS "ARIA find_package() success.")
    else()
        message(FATAL_ERROR "WOLFSSL_ARIA is enabled, but find_package() did not find ARIA MagicCrypto.\n"
                            "Check ARIA_DIR environment variable and/or copy MagicCrypto directory locally.")
    endif()

    list(APPEND WOLFSSL_LINK_LIBS "${ARIA_LIB_FILE}")

    # The cmake target_include_directories() will complain about local directories,
    # so we'll handle MagicCrypto differently when found in wolfssl.
    # see below to use include_directories() instead.
    if(ARIA_IS_LOCAL)
        # there's also a wolfssl port API to include, plus local ARIA include
        include_directories("wolfssl/wolfcrypt/port/aria" "MagicCrypto/include")
    else()
        # see below for target_include_directories() instead
        include_directories("wolfssl/wolfcrypt/port/aria")
        message(STATUS "ARIA_IS_LOCAL is false, appending ${ARIA_INCLUDE_DIR} to WOLFSSL_INCLUDE_DIRS")
        list(APPEND WOLFSSL_INCLUDE_DIRS "${ARIA_INCLUDE_DIR}")
    endif()

    add_library(MagicCrypto_lib
        ${CMAKE_CURRENT_SOURCE_DIR}/wolfcrypt/src/port/aria/aria-crypt.c
        ${CMAKE_CURRENT_SOURCE_DIR}/wolfcrypt/src/port/aria/aria-cryptocb.c
    )

    set_target_properties(MagicCrypto_lib PROPERTIES OUTPUT_NAME "MagicCrypto")
    target_link_libraries(MagicCrypto_lib wolfssl)
    target_compile_options(MagicCrypto_lib PRIVATE "-DHAVE_ARIA")

    # ARIA was enabled and we successfully found it.
    set(HAVE_ARIA 1)
    list(APPEND WOLFSSL_DEFINITIONS "-DHAVE_ARIA")

    message(STATUS "ARIA Check: WOLFSSL_LINK_LIBS    = ${WOLFSSL_LINK_LIBS}")
endif()

# Resolve conflicting/duplicate build defines before they are consumed below.
# Numeric size macros can be appended by multiple sources (application bundles
# and the max-key-size options) with different values; collapse each to a single
# largest value so the compile line and the generated options.h agree and there
# is no -Wmacro-redefined / order-dependent result.
foreach(_szmacro FP_MAX_BITS SP_INT_BITS RSA_MAX_SIZE MAX_ECC_BITS)
    set(_szmax "")
    foreach(_def IN LISTS WOLFSSL_DEFINITIONS)
        if(_def MATCHES "^-D${_szmacro}=([0-9]+)$")
            if(_szmax STREQUAL "" OR CMAKE_MATCH_1 GREATER _szmax)
                set(_szmax "${CMAKE_MATCH_1}")
            endif()
        endif()
    endforeach()
    if(NOT _szmax STREQUAL "")
        list(FILTER WOLFSSL_DEFINITIONS EXCLUDE REGEX "^-D${_szmacro}=[0-9]+$")
        list(APPEND WOLFSSL_DEFINITIONS "-D${_szmacro}=${_szmax}")
    endif()
endforeach()

# OPENSSL_COMPATIBLE_DEFAULTS stands for a set of run-time behaviours, and
# configure.ac adds their defines wherever it is set: trusted peer certs,
# alternate chains, PSK priority and session cache reference semantics.
# Done here, after every bundle, so it does not depend on which one set it.
if("-DOPENSSL_COMPATIBLE_DEFAULTS" IN_LIST WOLFSSL_DEFINITIONS)
    list(APPEND WOLFSSL_DEFINITIONS
        "-DWOLFSSL_TRUST_PEER_CERT"
        "-DNO_SESSION_CACHE_REF"
        "-DWOLFSSL_TLS13_NO_PEEK_HANDSHAKE_DONE"
        "-DWOLFSSL_ALT_CERT_CHAINS"
        "-DWOLFSSL_PRIORITIZE_PSK"
        "-DWOLFSSL_CHECK_ALERT_ON_ERR"
        "-DWOLFSSL_TICKET_HAVE_ID")
endif()

# Drop exact-duplicate -D flags (e.g. a bundle and the source option it forces
# both emitting the same feature define).
list(REMOVE_DUPLICATES WOLFSSL_DEFINITIONS)

# Matches configure.ac: cryptonly and opensslall are mutually incompatible.
# The application bundles (nginx, haproxy, ...) each append -DOPENSSL_ALL
# directly, which forcing their leaf options off does not retract, so test the
# definition list as well as the option.
if(WOLFSSL_CRYPT_ONLY)
    if(WOLFSSL_OPENSSLALL OR "-DOPENSSL_ALL" IN_LIST WOLFSSL_DEFINITIONS)
        message(FATAL_ERROR
            "cryptonly and opensslall are mutually incompatible.")
    endif()
endif()

# A -D that is not a build option still satisfies the matching #cmakedefine
# below, so options.h would claim features the library lacks (for example
# WOLFSSL_STATIC_MEMORY for the WOLFSSL_STATICMEMORY option). Drop those.
get_property(WOLFSSL_DECLARED_OPTIONS GLOBAL PROPERTY WOLFSSL_DECLARED_OPTIONS)
get_cmake_property(WOLFSSL_CACHE_VARS CACHE_VARIABLES)
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/cmake/options.h.in" OPTIONS_H_LINES
    REGEX "^#cmakedefine[ \t]+[A-Za-z_]")
foreach(LINE IN LISTS OPTIONS_H_LINES)
    string(REGEX REPLACE "^#cmakedefine[ \t]+([A-Za-z_][A-Za-z0-9_]*).*$" "\\1"
        MACRO_NAME "${LINE}")
    # wolfSSL's namespace only; the rest are system probes we set ourselves.
    if(NOT MACRO_NAME MATCHES "^WOLF")
        continue()
    endif()
    if(MACRO_NAME IN_LIST WOLFSSL_DECLARED_OPTIONS)
        continue()
    endif()
    if(NOT MACRO_NAME IN_LIST WOLFSSL_CACHE_VARS)
        continue()
    endif()
    # Already compiled in, so a real option however its cache entry was made
    # (WOLFSSL_HARDEN_TLS uses a raw CACHE STRING to keep a bad value).
    set(MACRO_IN_DEFS FALSE)
    foreach(DEF IN LISTS WOLFSSL_DEFINITIONS)
        if(DEF MATCHES "^-D${MACRO_NAME}(=.*)?$")
            set(MACRO_IN_DEFS TRUE)
            break()
        endif()
    endforeach()
    if(MACRO_IN_DEFS)
        continue()
    endif()
    if(${MACRO_NAME})
        message(WARNING "${MACRO_NAME} is not a wolfSSL build option; ignoring "
            "it so that wolfssl/options.h matches the library. Run "
            "`cmake -LH` for the option list.")
        unset(${MACRO_NAME})
        unset(${MACRO_NAME} CACHE)
    endif()
endforeach()

foreach(DEF IN LISTS WOLFSSL_DEFINITIONS)
    string(REGEX MATCH "^(-D)?([^=]+)(=(.*))?$" DEF_MATCH ${DEF})
    if (NOT "${CMAKE_MATCH_4}" STREQUAL "")
        set(${CMAKE_MATCH_2} ${CMAKE_MATCH_4})
        # message("set(${CMAKE_MATCH_2} ${CMAKE_MATCH_4})")
    else()
        set(${CMAKE_MATCH_2} 1)
        # message("set(${CMAKE_MATCH_2} 1)")
    endif()
endforeach()

# WOLFSSL_CTR_DRBG=yes takes AES-256 when it is compiled in, and AES-128
# otherwise (random.h).  Whether AES-256 is compiled in is decided by the
# preprocessor (NO_AES_256, AES_MAX_KEY_SIZE), so ask it, with the final
# definitions.  The probe compiles only when the fallback is taken: a build
# the probe cannot compile at all gets no warning rather than a wrong one.
if(WOLFSSL_CTR_DRBG STREQUAL "yes" AND NOT WOLFSSL_USER_SETTINGS)
    set(CTR_DRBG_SAVED_DEFINITIONS "${CMAKE_REQUIRED_DEFINITIONS}")
    set(CTR_DRBG_SAVED_INCLUDES "${CMAKE_REQUIRED_INCLUDES}")
    set(CMAKE_REQUIRED_DEFINITIONS ${WOLFSSL_DEFINITIONS} -DBUILDING_WOLFSSL)
    set(CMAKE_REQUIRED_INCLUDES ${CMAKE_CURRENT_SOURCE_DIR})
    # not cached: the definitions can change between runs
    unset(WOLFSSL_CTR_DRBG_AES128_FALLBACK CACHE)
    check_c_source_compiles("
        #include <wolfssl/wolfcrypt/settings.h>
        #if !defined(WOLFSSL_DRBG_CTR) || !defined(WOLFSSL_AES_128)
            #error no CTR_DRBG with AES-128
        #endif
        #if defined(WOLFSSL_DRBG_CTR_AES128) || defined(WOLFSSL_DRBG_CTR_AES256)
            #error key size chosen
        #endif
        #ifdef WOLFSSL_AES_256
            #error AES-256 is compiled in
        #endif
        int main(void) { return 0; }
        " WOLFSSL_CTR_DRBG_AES128_FALLBACK)
    set(CMAKE_REQUIRED_DEFINITIONS "${CTR_DRBG_SAVED_DEFINITIONS}")
    set(CMAKE_REQUIRED_INCLUDES "${CTR_DRBG_SAVED_INCLUDES}")
    if(WOLFSSL_CTR_DRBG_AES128_FALLBACK)
        message(WARNING "WOLFSSL_CTR_DRBG=yes: AES-256 is not compiled in, so CTR_DRBG uses AES-128: every default WC_RNG gets 128-bit security strength, below the 256 bits of the Hash DRBGs.")
    endif()
    unset(WOLFSSL_CTR_DRBG_AES128_FALLBACK CACHE)
endif()

# If new build options are added please update the cmake/options.h.in
configure_file(${CMAKE_CURRENT_SOURCE_DIR}/cmake/options.h.in ${OPTION_FILE})

set_target_properties(wolfssl
    PROPERTIES
        SOVERSION ${WOLFSSL_LIBRARY_VERSION_FIRST}
        VERSION ${LIBTOOL_FULL_VERSION}
)

target_compile_definitions(wolfssl PRIVATE "BUILDING_WOLFSSL")
if(${BUILD_SHARED_LIBS})
    target_compile_definitions(wolfssl PUBLIC "WOLFSSL_DLL")
endif()
target_compile_definitions(wolfssl PRIVATE ${WOLFSSL_DEFINITIONS})

####################################################
# Include Directories
####################################################

if("${WOLFSSL_INCLUDE_DIRS}" STREQUAL "")
    message(STATUS "WOLFSSL_INCLUDE_DIRS is blank. No additional directories will be added.")
else()
    message(STATUS "WOLFSSL_INCLUDE_DIRS = ${WOLFSSL_INCLUDE_DIRS}")
endif()

target_include_directories(wolfssl
    PUBLIC
        $<INSTALL_INTERFACE:include>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}>
        ${WOLFSSL_INCLUDE_DIRS}
)

####################################################
# Link Libraries
####################################################

target_link_libraries(wolfssl PUBLIC ${WOLFSSL_LINK_LIBS})

if(CMAKE_C_COMPILER_ID STREQUAL "OpenWatcom")
    if(CMAKE_SYSTEM_NAME STREQUAL "Windows")
        target_link_libraries(wolfssl PUBLIC ws2_32 crypt32)
    endif()
elseif (WIN32 OR ${CMAKE_SYSTEM_NAME} MATCHES "^MSYS" OR ${CMAKE_SYSTEM_NAME} MATCHES "^MINGW")
    # For Windows link required libraries
    message("Building on Windows/MSYS/MINGW")
    target_link_libraries(wolfssl PUBLIC
        ws2_32 crypt32 advapi32)
elseif(APPLE)
    message("Building on Apple")
    if(WOLFSSL_SYS_CA_CERTS)
        target_link_libraries(wolfssl PUBLIC
            ${CORE_FOUNDATION_FRAMEWORK}
            ${SECURITY_FRAMEWORK})
    endif()
else()
    message("Building on Linux (or other)")
    if(WOLFSSL_DH AND NOT WOLFSSL_DH_CONST)
        # DH requires math (m) library
        target_link_libraries(wolfssl
            PUBLIC
                m)
    endif()
endif()

####################################################
# Tests and Examples
####################################################

enable_testing()
if(WOLFSSL_EXAMPLES)

    # Build wolfSSL client example
    add_executable(client
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/client/client.c)
    target_link_libraries(client wolfssl)
    target_compile_definitions(client PRIVATE ${WOLFSSL_DEFINITIONS})
    set_property(TARGET client
                 PROPERTY RUNTIME_OUTPUT_DIRECTORY
                 ${WOLFSSL_OUTPUT_BASE}/examples/client)

    # Build wolfSSL server example
    add_executable(server
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/server/server.c)
    target_link_libraries(server wolfssl)
    target_compile_definitions(server PRIVATE ${WOLFSSL_DEFINITIONS})
    set_property(TARGET server
                 PROPERTY RUNTIME_OUTPUT_DIRECTORY
                 ${WOLFSSL_OUTPUT_BASE}/examples/server)

    # Build echo client example
    add_executable(echoclient
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/echoclient/echoclient.c)
    target_include_directories(echoclient PRIVATE
        ${CMAKE_CURRENT_BINARY_DIR})
    target_link_libraries(echoclient wolfssl)
    target_compile_definitions(echoclient PRIVATE ${WOLFSSL_DEFINITIONS})
    set_property(TARGET echoclient
                 PROPERTY RUNTIME_OUTPUT_DIRECTORY
                 ${WOLFSSL_OUTPUT_BASE}/examples/echoclient)

    # Build echo server example
    add_executable(echoserver
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/echoserver/echoserver.c)
    target_include_directories(echoserver PRIVATE
        ${CMAKE_CURRENT_BINARY_DIR})
    target_link_libraries(echoserver wolfssl)
    target_compile_definitions(echoserver PRIVATE ${WOLFSSL_DEFINITIONS})
    set_property(TARGET echoserver
                 PROPERTY RUNTIME_OUTPUT_DIRECTORY
                 ${WOLFSSL_OUTPUT_BASE}/examples/echoserver)

    if(NOT WIN32 AND NOT WOLFSSL_SINGLE_THREADED)
        # Build TLS benchmark example
        add_executable(tls_bench
            ${CMAKE_CURRENT_SOURCE_DIR}/examples/benchmark/tls_bench.c)
        target_link_libraries(tls_bench wolfssl)
        target_compile_definitions(tls_bench PRIVATE ${WOLFSSL_DEFINITIONS})
        if(CMAKE_USE_PTHREADS_INIT)
            target_link_libraries(tls_bench Threads::Threads)
        endif()
        set_property(TARGET tls_bench
                 PROPERTY RUNTIME_OUTPUT_DIRECTORY
                 ${WOLFSSL_OUTPUT_BASE}/examples/benchmark)
    endif()

    # Build unit tests
    add_executable(unit_test
        tests/api.c
        tests/api/test_md2.c
        tests/api/test_md4.c
        tests/api/test_md5.c
        tests/api/test_sha.c
        tests/api/test_sha256.c
        tests/api/test_sha512.c
        tests/api/test_sha3.c
        tests/api/test_blake2.c
        tests/api/test_sm3.c
        tests/api/test_ripemd.c
        tests/api/test_hash.c
        tests/api/test_hmac.c
        tests/api/test_cmac.c
        tests/api/test_siphash.c
        tests/api/test_srp.c
        tests/api/test_eccsi.c
        tests/api/test_sakke.c
        tests/api/test_hpke.c
        tests/api/test_kdf.c
        tests/api/test_she.c
        tests/api/test_keystore.c
        tests/api/test_async.c
        tests/api/test_des3.c
        tests/api/test_chacha.c
        tests/api/test_poly1305.c
        tests/api/test_chacha20_poly1305.c
        tests/api/test_camellia.c
        tests/api/test_arc4.c
        tests/api/test_rc2.c
        tests/api/test_aes.c
        tests/api/test_ascon.c
        tests/api/test_argon2.c
        tests/api/test_sm4.c
        tests/api/test_wc_encrypt.c
        tests/api/test_coding.c
        tests/api/test_error.c
        tests/api/test_random.c
        tests/api/test_wolfentropy.c
        tests/api/test_wolfevent.c
        tests/api/test_iotsafe.c
        tests/api/test_port.c
        tests/api/test_compress.c
        tests/api/test_wolfmath.c
        tests/api/test_rsa.c
        tests/api/test_dsa.c
        tests/api/test_dh.c
        tests/api/test_ecc.c
        tests/api/test_sm2.c
        tests/api/test_curve25519.c
        tests/api/test_ed25519.c
        tests/api/test_curve448.c
        tests/api/test_ed448.c
        tests/api/test_frodokem.c
        tests/api/test_hqc.c
        tests/api/test_mlkem.c
        tests/api/test_mldsa.c
        tests/api/test_mldsa_legacy.c
        tests/api/test_slhdsa.c
        tests/api/test_falcon.c
        tests/api/test_signature.c
        tests/api/test_lms_xmss.c
        tests/api/test_pkcs11.c
        tests/api/test_dtls.c
        tests/api/test_dtls13.c
        tests/api/test_ssl_cert.c
        tests/api/test_ssl_crl_ocsp.c
        tests/api/test_ssl_pk.c
        tests/api/test_ssl_ext.c
        tests/api/test_ssl_rw.c
        tests/api/test_ssl_hs.c
        tests/api/test_ocsp.c
        tests/api/test_evp.c
        tests/api/test_tls_ext.c
        tests/api/test_tls.c
        tests/api/test_tls_bounds.c
        tests/api/test_tls_msgtype.c
        tests/api/test_tls_parse.c
        tests/api/test_session.c
        tests/api/test_x509.c
        tests/api/test_asn.c
        tests/api/test_pkcs7.c
        tests/api/test_pkcs12.c
        tests/api/test_tsp.c
        tests/api/test_ossl_tsp.c
        tests/api/test_pwdbased.c
        tests/api/test_ossl_asn1.c
        tests/api/test_ossl_bio.c
        tests/api/test_ossl_bn.c
        tests/api/test_ossl_cipher.c
        tests/api/test_ossl_dh.c
        tests/api/test_ossl_dgst.c
        tests/api/test_ossl_dsa.c
        tests/api/test_ossl_ec.c
        tests/api/test_ossl_ecx.c
        tests/api/test_ossl_mac.c
        tests/api/test_ossl_rsa.c
        tests/api/test_ossl_sk.c
        tests/api/test_ossl_x509.c
        tests/api/test_ossl_x509_ext.c
        tests/api/test_ossl_x509_name.c
        tests/api/test_ossl_x509_pk.c
        tests/api/test_ossl_x509_vp.c
        tests/api/test_ossl_x509_io.c
        tests/api/test_ossl_x509_crypto.c
        tests/api/test_ossl_x509_acert.c
        tests/api/test_ossl_x509_info.c
        tests/api/test_ossl_x509_str.c
        tests/api/test_ossl_x509_lu.c
        tests/api/test_ossl_pem.c
        tests/api/test_ossl_rand.c
        tests/api/test_ossl_obj.c
        tests/api/test_ossl_p7p12.c
        tests/api/test_evp_digest.c
        tests/api/test_evp_cipher.c
        tests/api/test_evp_pkey.c
        tests/api/test_certman.c
        tests/api/test_idevid.c
        tests/api/test_sniffer.c
        tests/api/test_tls13.c
        tests/api/test_tls13_bounds.c
        tests/api/test_tls13_features.c
        tests/srp.c
        tests/suites.c
        tests/w64wrapper.c
        tests/unit.c
        tests/quic.c
        tests/utils.c
        testsuite/utils.c
        examples/server/server.c
        examples/client/client.c
        wolfcrypt/test/test.c)
    target_include_directories(unit_test PRIVATE
        ${CMAKE_CURRENT_BINARY_DIR})
    target_compile_options(unit_test PUBLIC "-DNO_MAIN_DRIVER")
    target_link_libraries(unit_test wolfssl)
    target_compile_definitions(unit_test PRIVATE ${WOLFSSL_DEFINITIONS})
    if(CMAKE_USE_PTHREADS_INIT)
        target_link_libraries(unit_test Threads::Threads)
    endif()
    set_property(TARGET unit_test
                 PROPERTY RUNTIME_OUTPUT_DIRECTORY
                 ${WOLFSSL_OUTPUT_BASE}/tests/)
    set_property(TARGET unit_test
                 PROPERTY RUNTIME_OUTPUT_NAME
                 unit.test)
    set(UNIT_TEST_ARGS "")
    if(WOLFSSL_CRYPT_TESTS)
        set(UNIT_TEST_ARGS --no-wc)
    endif()
    add_test(NAME unit_test
             COMMAND $<TARGET_FILE:unit_test> ${UNIT_TEST_ARGS}
             WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
endif()

if(WOLFSSL_CRYPT_TESTS)
    if(WOLFSSL_CRYPT_TESTS_LIBS)
        # Build wolfCrypt test as a library. This will compile test.c and make
        # its functions available as a CMake target that other CMake targets can
        # pull in, in addition to producing the library itself. Note that this
        # feature is not enabled by default, and the API of this library and
        # wofcryptbench_lib should NOT be treated as stable.
        add_library(wolfcrypttest_lib
            ${CMAKE_CURRENT_SOURCE_DIR}/wolfcrypt/test/test.c)
        set_target_properties(wolfcrypttest_lib PROPERTIES OUTPUT_NAME "wolfcrypttest")
        target_link_libraries(wolfcrypttest_lib wolfssl)
        target_compile_definitions(wolfcrypttest_lib PRIVATE ${WOLFSSL_DEFINITIONS})
        target_compile_options(wolfcrypttest_lib PRIVATE "-DNO_MAIN_DRIVER")
        if(WOLFSSL_CRYPT_TESTS_HELP)
            target_compile_options(wolfcrypttest_lib PRIVATE "-DHAVE_WOLFCRYPT_TEST_OPTIONS")
        endif()

        # Make another library for the wolfCrypt benchmark code.
        add_library(wolfcryptbench_lib
            ${CMAKE_CURRENT_SOURCE_DIR}/wolfcrypt/benchmark/benchmark.c)
        set_target_properties(wolfcryptbench_lib PROPERTIES OUTPUT_NAME "wolfcryptbench")
        target_link_libraries(wolfcryptbench_lib wolfssl)
        target_compile_definitions(wolfcryptbench_lib PRIVATE ${WOLFSSL_DEFINITIONS})
        target_compile_options(wolfcryptbench_lib PRIVATE "-DNO_MAIN_DRIVER")
    endif()

    # Build wolfCrypt test executable.
    add_executable(wolfcrypttest
        ${CMAKE_CURRENT_SOURCE_DIR}/wolfcrypt/test/test.c)
    target_link_libraries(wolfcrypttest wolfssl)
    target_compile_definitions(wolfcrypttest PRIVATE ${WOLFSSL_DEFINITIONS})
    set_property(TARGET wolfcrypttest
                 PROPERTY RUNTIME_OUTPUT_DIRECTORY
                 ${WOLFSSL_OUTPUT_BASE}/wolfcrypt/test)
    set_property(TARGET wolfcrypttest
                 PROPERTY RUNTIME_OUTPUT_NAME
                 testwolfcrypt)
    if(WOLFSSL_CRYPT_TESTS_HELP)
        target_compile_options(wolfcrypttest PRIVATE "-DHAVE_WOLFCRYPT_TEST_OPTIONS")
    endif()
    add_test(NAME wolfcrypttest
             COMMAND $<TARGET_FILE:wolfcrypttest>
             WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})

    # Build wolfCrypt benchmark executable.
    add_executable(wolfcryptbench
        ${CMAKE_CURRENT_SOURCE_DIR}/wolfcrypt/benchmark/benchmark.c)
    target_include_directories(wolfcryptbench PRIVATE
        ${CMAKE_CURRENT_BINARY_DIR})
    target_link_libraries(wolfcryptbench wolfssl)
    target_compile_definitions(wolfcryptbench PRIVATE ${WOLFSSL_DEFINITIONS})
    set_property(TARGET wolfcryptbench
                 PROPERTY RUNTIME_OUTPUT_DIRECTORY
                 ${WOLFSSL_OUTPUT_BASE}/wolfcrypt/benchmark)
    set_property(TARGET wolfcryptbench
                 PROPERTY RUNTIME_OUTPUT_NAME
                 benchmark)
endif()

####################################################
# Installation
####################################################

include(GNUInstallDirs)

set(HEADER_EXCLUDE
  "internal.h"
  "ssl_sess.h"
  "wolfssl/wolfcrypt/port/nrf51.h"
  "wolfssl/wolfcrypt/port/arm"
  "wolfssl/wolfcrypt/port/cypress"
  "wolfssl/wolfcrypt/port/Espressif"
  "wolfssl/wolfcrypt/port/iotsafe"
  "wolfssl/wolfcrypt/port/nxp"
  "wolfssl/wolfcrypt/port/pic"
  "wolfssl/wolfcrypt/port/Renesas"
  "wolfssl/wolfcrypt/port/silabs"
  "wolfssl/wolfcrypt/port/st"
  "wolfssl/wolfcrypt/port/ti"
  "wolfssl/wolfcrypt/port/xilinx"
  )

# TODO: add support for the various ports

# For distro build don't install options.h.
# It depends on the architecture and conflicts with Multi-Arch.
if(BUILD_DISTRO)
  list(APPEND HEADER_EXCLUDE
    "options.h")
endif()

if(NOT BUILD_CRYPTOAUTHLIB)
  list(APPEND HEADER_EXCLUDE
    "wolfssl/wolfcrypt/port/atmel")
endif()

if(NOT BUILD_VAULTIC)
  list(APPEND HEADER_EXCLUDE
    "wolfssl/wolfcrypt/port/sealsq")
endif()

if(NOT BUILD_AFALG)
  list(APPEND HEADER_EXCLUDE
    "wolfssl/wolfcrypt/port/af_alg")
endif()

if(NOT BUILD_KCAPI)
  list(APPEND HEADER_EXCLUDE
    "wolfssl/wolfcrypt/port/kcapi"
    )
endif()

if(NOT BUILD_DEVCRYPTO)
  list(APPEND HEADER_EXCLUDE
    "wolfssl/wolfcrypt/port/devcrypto")
endif()

if(NOT BUILD_ASYNCCRYPT)
  list(APPEND HEADER_EXCLUDE
    "wolfssl/wolfcrypt/async.h")
endif()

if(NOT BUILD_PKCS11)
    list(APPEND HEADER_EXCLUDE
      "wolfssl/wolfcrypt/wc_pkcs11.h"
      "wolfssl/wolfcrypt/pkcs11.h"
      )
endif()

if(NOT BUILD_CAVIUM AND NOT BUILD_OCTEON_SYNC)
  list(APPEND HEADER_EXCLUDE
    "wolfssl/wolfcrypt/port/cavium")
else()
  if(NOT BUILD_CAVIUM)
    list(APPEND HEADER_EXCLUDE
      "wolfssl/wolfcrypt/port/cavium/cavium_nitrox.h")
  endif()

  if(NOT BUILD_OCTEON_SYNC)
    list(APPEND HEADER_EXCLUDE
      "wolfssl/wolfcrypt/port/cavium/cavium_octeon_sync.h"
      )
  endif()
endif()


if(NOT BUILD_INTEL_QA AND NOT BUILD_INTEL_QA_SYNC)
  list(APPEND HEADER_EXCLUDE
    "wolfssl/wolfcrypt/port/intel")
else()
  if(NOT BUILD_INTEL_QA)
    list(APPEND HEADER_EXCLUDE
      "wolfssl/wolfcrypt/port/intel/quickassist.h"
      "wolfssl/wolfcrypt/port/intel/quickassist_mem.h"
      )
  endif()

  if(NOT BUILD_INTEL_QA_SYNC)
    list(APPEND HEADER_EXCLUDE
      "wolfssl/wolfcrypt/port/intel/quickassist_sync.h")
  endif()
endif()

if(NOT BUILD_SP)
  list(APPEND HEADER_EXCLUDE
    "wolfssl/wolfcrypt/sp.h")
endif()

if(NOT BUILD_SP_INT)
  list(APPEND HEADER_EXCLUDE
    "wolfssl/wolfcrypt/sp_int.h")
endif()

if(NOT BUILD_SELFTEST)
  list(APPEND HEADER_EXCLUDE
    "wolfssl/wolfcrypt/selftest.h")
endif()

if(NOT BUILD_FIPS OR BUILD_FIPS_V1)
  list(APPEND HEADER_EXCLUDE
    "wolfssl/wolfcrypt/fips.h")
endif()

if(NOT BUILD_QNXCAAM OR BUILD_CAAM)
  list(APPEND HEADER_EXCLUDE
    "wolfssl/wolfcrypt/port/caam"
    )
endif()

list(JOIN HEADER_EXCLUDE "|" EXCLUDED_HEADERS_REGEX)

string(PREPEND EXCLUDED_HEADERS_REGEX "(")
string(APPEND  EXCLUDED_HEADERS_REGEX ")")

if(WOLFSSL_INSTALL)

    set(INSTALLED_EXAMPLES
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/echoserver/echoserver.c
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/sctp/sctp-server.c
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/sctp/sctp-client-dtls.c
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/sctp/sctp-client.c
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/sctp/sctp-server-dtls.c
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/echoclient/echoclient.c
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/server/server.c
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/benchmark/tls_bench.c
        ${CMAKE_CURRENT_SOURCE_DIR}/examples/client/client.c)


    # Install the library
    install(TARGETS wolfssl
            EXPORT wolfssl-targets
            LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
            ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
            RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
            )
    # Install the headers
    install(DIRECTORY ${WOLFSSL_OUTPUT_BASE}/wolfssl/
            DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/wolfssl
            FILES_MATCHING PATTERN "*.h"
            REGEX ${EXCLUDED_HEADERS_REGEX} EXCLUDE)
    install(DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/wolfssl/
            DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/wolfssl
            FILES_MATCHING PATTERN "*.h"
            REGEX ${EXCLUDED_HEADERS_REGEX} EXCLUDE)

    # Install the examples
    install(FILES ${INSTALLED_EXAMPLES}
            DESTINATION ${CMAKE_INSTALL_DOCDIR}/example)
    # Install README.txt and taoCert.txt
    install(FILES
            ${CMAKE_CURRENT_SOURCE_DIR}/doc/README.txt
            ${CMAKE_CURRENT_SOURCE_DIR}/certs/taoCert.txt
            DESTINATION ${CMAKE_INSTALL_DOCDIR})
    # Install the export set
    install(EXPORT wolfssl-targets
            DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/wolfssl
            FILE wolfssl-targets.cmake
            NAMESPACE wolfssl::)

    # TODO: Distro build + rules for what to include in the distro.
    #       See various include.am files.

    set(prefix ${CMAKE_INSTALL_PREFIX})
    set(exec_prefix "\${prefix}")
    set(libdir "\${exec_prefix}/lib")
    set(includedir "\${prefix}/include")
    set(VERSION ${PROJECT_VERSION})

    if(CMAKE_C_COMPILER_ID STREQUAL "OpenWatcom")
    else()
        # Setting libm in Libs.private of wolfssl.pc.
        # See "Link Libraries" in above about `m` insertion to LINK_LIBRARIES
        get_target_property(_wolfssl_dep_libs wolfssl LINK_LIBRARIES)
        list(FIND _wolfssl_dep_libs m _dep_libm)
        if ("${_dep_libm}" GREATER -1)
            set(LIBM -lm)
        else()
            set(LIBM)
        endif()
    endif()

    # Add required frameworks for static linking on Apple platforms
    if(APPLE AND NOT BUILD_SHARED_LIBS)
        if(WOLFSSL_SYS_CA_CERTS)
            list(APPEND PC_LIBS_PRIVATE "-framework CoreFoundation" "-framework Security")
        endif()
    endif()

    # Convert lists to space-separated strings for pkg-config
    string(JOIN " " PC_LIBS_PRIVATE ${PC_LIBS_PRIVATE})

    configure_file(support/wolfssl.pc.in ${CMAKE_CURRENT_BINARY_DIR}/support/wolfssl.pc @ONLY)
    install(FILES ${CMAKE_CURRENT_BINARY_DIR}/support/wolfssl.pc
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)

    include(CMakePackageConfigHelpers)
    configure_package_config_file(${CMAKE_CURRENT_SOURCE_DIR}/cmake/Config.cmake.in
    "${CMAKE_CURRENT_BINARY_DIR}/wolfssl-config.cmake"
    INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/wolfssl"
    NO_SET_AND_CHECK_MACRO
    NO_CHECK_REQUIRED_COMPONENTS_MACRO
    )

    export(EXPORT wolfssl-targets
    FILE "${CMAKE_CURRENT_BINARY_DIR}/wolfssl-targets.cmake"
    NAMESPACE wolfssl::
    )

    write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/wolfssl-config-version.cmake"
    VERSION "${wolfssl_VERSION}"
    COMPATIBILITY AnyNewerVersion
    )

    install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/wolfssl-config.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/wolfssl-config-version.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/wolfssl
    )

    # SBOM. Hashes the installed library and reads wolfssl/options.h, the same
    # inputs as `make sbom`. The helper is the vendored wolfssl-compliance-tooling
    # snapshot in tools/sbom/. It stages the install, validates the SPDX file
    # and writes the tag-value file. A missing python3 or pyspdxtools does not
    # fail configure. The sbom target fails when someone runs it.
    if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
        # A parent project owns the sbom target name.
        include(${CMAKE_CURRENT_SOURCE_DIR}/tools/sbom/build/sbom.cmake)
        if(WOLFSSL_LIBZ)
            set(_sbom_libz yes)
        else()
            set(_sbom_libz no)
        endif()
        wolfssl_compliance_tooling_add_sbom(
            NAME wolfssl
            VERSION ${wolfssl_VERSION}
            STAGE_TARGET wolfssl
            VALIDATE
            OPTIONS_H ${OPTION_FILE}
            LICENSE ${CMAKE_CURRENT_SOURCE_DIR}/LICENSING
            ROOT ${CMAKE_CURRENT_SOURCE_DIR}
            DEP_LIBZ ${_sbom_libz})
    endif()
endif()
