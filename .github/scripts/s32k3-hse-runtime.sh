#!/usr/bin/env bash
# Host mock-HSE runtime tests for the NXP S32K3 HSE-B port
# (run by s32k3-hse-compile.yml against the public hal_nxp vendor headers).

set -e
HAL="$GITHUB_WORKSPACE/hal_nxp"
RT="$GITHUB_WORKSPACE/s32k3_rt"
STUBS="$RT/stubs"
CFG="$RT/cfg"
rm -rf "$RT"
mkdir -p "$STUBS" "$CFG"

cat > "$STUBS/Cache_Ip.h" <<'EOF'
#ifndef CACHE_IP_H
#define CACHE_IP_H
#include "Std_Types.h"
typedef enum { CACHE_IP_CORE = 0 } Cache_Ip_Type;
typedef enum { CACHE_IP_DATA = 0 } Cache_Ip_BusType;
Std_ReturnType Cache_Ip_CleanByAddr(Cache_Ip_Type c, Cache_Ip_BusType b,
                                    boolean enInv, uint32 addr, uint32 len);
Std_ReturnType Cache_Ip_InvalidateByAddr(Cache_Ip_Type c, Cache_Ip_BusType b,
                                         uint32 addr, uint32 len);
#endif
EOF

cat > "$STUBS/IntCtrl_Ip.h" <<'EOF'
#ifndef INTCTRL_IP_H
#define INTCTRL_IP_H
#include "Std_Types.h"
#include "S32K344_COMMON.h"
typedef void (*IntCtrl_Ip_IrqHandlerType)(void);
void IntCtrl_Ip_InstallHandler(IRQn_Type irq,
                               IntCtrl_Ip_IrqHandlerType handler,
                               IntCtrl_Ip_IrqHandlerType* oldHandler);
void IntCtrl_Ip_SetPriority(IRQn_Type irq, uint8 prio);
void IntCtrl_Ip_EnableIrq(IRQn_Type irq);
void IntCtrl_Ip_DisableIrq(IRQn_Type irq);
#endif
EOF

cat > "$STUBS/no_fast_cmac_hse_platform.h" <<'EOF'
#include_next "hse_platform.h"
#undef HSE_SPT_FAST_CMAC
#undef HSE_SPT_EXTEND_KEY_CATALOG
EOF

BASE_INC="-I. -I$CFG -isystem $STUBS"
BASE_INC="$BASE_INC -isystem $HAL/s32/drivers/s32k3/BaseNXP/header"
BASE_INC="$BASE_INC -isystem $HAL/s32/drivers/s32k3/BaseNXP/include"
BASE_INC="$BASE_INC -isystem $HAL/s32/drivers/s32ze/HSE/interface"
BASE_INC="$BASE_INC -isystem $HAL/s32/drivers/s32ze/HSE/interface/inc_common"
BASE_INC="$BASE_INC -isystem $HAL/s32/drivers/s32ze/HSE/interface/inc_services"
BASE_INC="$BASE_INC -isystem $HAL/s32/drivers/s32ze/HSE/interface/config"
BASE_INC="$BASE_INC -isystem $HAL/s32/drivers/s32ze/HSE/interface/inc_custom"

PORT_SRCS="
wolfcrypt/src/port/nxp/s32k3_hse/hse_dma.c
wolfcrypt/src/port/nxp/s32k3_hse/hse_util.c
wolfcrypt/src/port/nxp/s32k3_hse/hse_mu.c
wolfcrypt/src/port/nxp/s32k3_hse/hse_mu_mt.c
wolfcrypt/src/port/nxp/s32k3_hse/hse_mu_st.c
wolfcrypt/src/port/nxp/s32k3_hse/hse_rng.c
wolfcrypt/src/port/nxp/s32k3_hse/hse_rng_api.c
wolfcrypt/src/port/nxp/s32k3_hse/hse_hash.c
wolfcrypt/src/port/nxp/s32k3_hse/hse_hash_api.c
wolfcrypt/src/port/nxp/s32k3_hse/hse_aes.c
wolfcrypt/src/port/nxp/s32k3_hse/hse_aes_api.c
wolfcrypt/src/port/nxp/s32k3_hse/hse_cmac.c
wolfcrypt/src/port/nxp/s32k3_hse/hse_cmac_api.c
wolfcrypt/src/port/nxp/s32k3_hse/hse_keystore.c
wolfcrypt/src/port/nxp/s32k3_hse/hse_keystore_api.c
wolfcrypt/src/port/nxp/s32k3_hse/hse_provision.c
wolfcrypt/src/port/nxp/s32k3_hse/hse_cryptocb.c
"

CORE_SRCS="
wolfcrypt/src/wc_port.c
wolfcrypt/src/memory.c
wolfcrypt/src/error.c
wolfcrypt/src/cryptocb.c
wolfcrypt/src/random.c
wolfcrypt/src/hash.c
wolfcrypt/src/sha256.c
wolfcrypt/src/aes.c
wolfcrypt/src/cmac.c
wolfcrypt/src/wc_keystore.c
"

run_leg() {
    leg_name="$1"
    extra_defs="$2"
    extra_cf="$3"

    echo "== runtime leg: $leg_name =="
    cat > "$CFG/user_settings.h" <<EOF
#ifndef CI_S32K3_RT_USER_SETTINGS_H
#define CI_S32K3_RT_USER_SETTINGS_H
#include <stddef.h>
#include <stdint.h>
uint32_t ci_hse_mu_read32(uint32_t addr);
void     ci_hse_mu_write32(uint32_t addr, uint32_t val);
void*    ci_hse_malloc(size_t n, void* heap, int type);
void     ci_hse_free(void* p, void* heap, int type);
void*    ci_hse_realloc(void* p, size_t n, void* heap, int type);

#define MU_REG_READ32(a)            ci_hse_mu_read32((uint32_t)(a))
#define MU_REG_WRITE32(a, v)        ci_hse_mu_write32((uint32_t)(a), (uint32_t)(v))
#define WC_HSE_BARRIER_DSB()        __sync_synchronize()
#define WC_HSE_BARRIER_ISB()        __sync_synchronize()
#define WC_HSE_IRQ_SAVE_DISABLE(p)  do { (p) = 0U; } while (0)
#define WC_HSE_IRQ_RESTORE(p)       do { (void)(p); } while (0)
#define WC_HSE_NO_DFLASH_WAIT
#define HSE_MU_TIMEOUT              256U
#define WC_HSE_MU_IRQ_TIMEOUT       256U

#define XMALLOC_OVERRIDE
#define XMALLOC(n, h, t)            ci_hse_malloc((n), (h), (t))
#define XFREE(p, h, t)              ci_hse_free((p), (h), (t))
#define XREALLOC(p, n, h, t)        ci_hse_realloc((p), (n), (h), (t))

#define WOLFSSL_S32
#define WOLFSSL_S32K3
#define WOLFSSL_S32K3_RNG_MULTI_DEVID
#define WOLFSSL_S32K3_KEYSTORE
#define WOLF_CRYPTO_CB
#define WOLF_CRYPTO_CB_COPY
#define WOLF_CRYPTO_CB_KEYSTORE
#define WOLF_PRIVATE_KEY_ID
#define MAX_CRYPTO_DEVID_CALLBACKS  16
#define SINGLE_THREADED
#define WOLFCRYPT_ONLY
#define NO_FILESYSTEM
#define NO_MAIN_DRIVER
#define NO_DEV_RANDOM
#define HAVE_HASHDRBG
#define HAVE_AES_ECB
#define HAVE_AES_CBC
#define HAVE_AESGCM
#define WOLFSSL_AES_DIRECT
#define WOLFSSL_CMAC
#define WOLFSSL_HASH_KEEP
#define WC_HSE_PUBLIC
#define WC_NO_HARDEN
#define NO_RSA
#define NO_DH
#define NO_DSA
#define NO_MD5
#define NO_SHA
#define NO_DES3
#define NO_RC4
#define NO_HMAC
#define NO_PWDBASED
$extra_defs
#endif
EOF

    OUT="$RT/bin_$leg_name"
    OBJ="$RT/obj_$leg_name"
    rm -rf "$OBJ" "$OUT"
    mkdir -p "$OBJ"

    CF="-std=gnu99 -O2 -g -fno-common -fno-pie -DCPU_S32K344 -DGCC"
    CF="$CF -DWOLFSSL_USER_SETTINGS -DBUILDING_WOLFSSL $extra_cf $BASE_INC"

    for s in $PORT_SRCS; do
        o="$OBJ/$(basename "$s" .c).o"
        gcc $CF -Wall -Wextra -Wpedantic -Werror -c "$s" -o "$o"
    done
    for s in $CORE_SRCS; do
        o="$OBJ/core_$(basename "$s" .c).o"
        gcc $CF -Wall -Wextra -Werror -c "$s" -o "$o"
    done
    gcc $CF -Wall -Wextra -Werror -c .github/scripts/s32k3-hse-runtime.c \
        -o "$OBJ/runtime.o"
    gcc -no-pie "$OBJ"/*.o -o "$OUT"
    "$OUT"
}

run_leg "irq-full" "" ""

mkdir -p "$RT/no_fast_cmac"
cp "$STUBS/no_fast_cmac_hse_platform.h" "$RT/no_fast_cmac/hse_platform.h"
run_leg "polling-no-fast-cmac" "#define WC_HSE_DISABLE_IRQ" \
    "-I$RT/no_fast_cmac"

echo "All S32K3 HSE mock-HSE runtime tests passed!"
