/*!
    \ingroup BuildCheck

    \brief Fills cfg with the build configuration that the wolfSSL library
    was compiled with, in the same form as wc_BuildConfig_Local() gives for
    the caller. See wc_BuildConfig_Local() for what the fingerprint holds.

    Available when WC_BUILD_CONFIG_CHECK is defined: off by default; on
    with --enable-wc-build-config-check or --enable-all-crypto (autotools),
    -DWOLFSSL_WC_BUILD_CONFIG_CHECK=yes or -DWOLFSSL_ALL_CRYPTO=yes (CMake);
    user_settings.h builds define it themselves.

    At most cfgSz bytes are written, so a library newer than the caller's
    header, with a larger wc_BuildConfig, fills only the fields the caller's
    struct has. cfg->structSz is set to the number of bytes written; read
    only the fields it covers.

    \return 0 on success.
    \return BAD_FUNC_ARG if cfg is NULL or cfgSz is less than
    WC_BUILD_CONFIG_V1_SZ, the size of the version 1 layout.

    \param cfg structure that receives the library's configuration.
    \param cfgSz size of the caller's structure in bytes, normally
    sizeof(*cfg).

    _Example_
    \code
    #include <wolfssl/options.h>
    #include <wolfssl/wolfcrypt/build_check.h>

    wc_BuildConfig libCfg;
    if (wc_GetBuildConfig(&libCfg, sizeof(libCfg)) == 0) {
        printf("library options hash: 0x%08x\n", libCfg.optionsHash);
    }
    \endcode

    \sa wc_BuildConfig_Local
    \sa wc_CompareBuildConfig
    \sa wc_CheckBuildConfig
    \sa wolfSSL_configure_args
*/
int wc_GetBuildConfig(wc_BuildConfig* cfg, word32 cfgSz);

/*!
    \ingroup BuildCheck

    \brief Fills cfg with the build configuration seen by the source file
    that calls it. This function is static inline in
    wolfssl/wolfcrypt/build_check.h, so called from an application it
    describes the application's configuration (its options.h or
    user_settings.h and compiler flags), not the library's. Pass the result
    to wc_CompareBuildConfig() or wc_BuildConfigMismatchString();
    wc_CheckBuildConfig() and wc_CheckBuildConfigEx() do both steps.

    The fingerprint, a wc_BuildConfig, holds:
     - structSz and cfgVersion: the number of bytes filled in and the layout
       version (WC_BUILD_CONFIG_VERSION). The struct is append-only, so a
       newer header's larger struct is still understood by an older library,
       and an older header's smaller struct by a newer one.
     - libVersionHex: LIBWOLFSSL_VERSION_HEX.
     - optionsHash: in a wolfCrypt-only build (WOLFCRYPT_ONLY),
       WOLFSSL_OPTIONS_HASH, a hash of the generated wolfssl/options.h
       written by configure or CMake; otherwise 0, because options.h also
       holds the TLS options and this check must not depend on them (the
       TLS layer check, wolfSSL_CheckBuildConfig(), compares the hash).
       Always 0 for user_settings.h builds.
     - features: WC_BUILD_FEATURE_WORDS words of bits, one per macro that
       changes a public struct layout, which APIs exist, or the math
       backend. Decode them with wc_BuildConfigFeatureName().
     - sizes: WC_BUILD_SIZE_COUNT sizes of public structures that
       applications allocate or read fields of: wolfCrypt keys and contexts,
       Cert, DecodedCert, wc_PKCS7, wc_CryptoInfo, the non-blocking
       contexts, driver contexts (Pkcs11Dev, wc_PufCtx, wc_SHE,
       struct wc_rng_bank) and DNS_entry; 0 for types compiled out. The
       TLS and OpenSSL compatibility structures are in the TLS layer
       fingerprint (wolfSSL_BuildConfig_Local()). sizeof(mp_digit) is
       recorded too, since a heap-math mp_int's size does not show its
       digit width. Value slots hold the values of the macros that set the
       lengths of arrays in public structs and can be overridden
       (DIGIT_BIT, WC_ASN_NAME_MAX, AES_MAX_KEY_SIZE, ...): a longer array
       can fit into a struct's padding and move the members after it
       without changing its size. Decode slots with
       wc_BuildConfigSizeName(), which gives the type or macro name. Unused
       slots are 0. A value slot is WC_BUILD_SIZE_UNKNOWN when the calling
       file cannot see its macro. A slot is
       WC_BUILD_SIZE_UNKNOWN when the
       type exists but the calling file cannot see it: DecodedCert,
       DecodedAcert and DNS_entry, when wolfssl/openssl/obj_mac.h was
       included before anything else that pulls in
       wolfssl/wolfcrypt/asn.h.

    The bit and slot assignments are in wolfssl/wolfcrypt/build_check_list.h.
    Only macros that affect wolfCrypt are listed, so the result does not
    depend on the TLS configuration.

    \return none No returns.

    \param cfg structure to fill.

    _Example_
    \code
    #include <wolfssl/options.h>
    #include <wolfssl/wolfcrypt/build_check.h>

    wc_BuildConfig appCfg;
    wc_BuildConfig_Local(&appCfg);
    // e.g. store appCfg with a crash report, or compare it later
    \endcode

    \sa wc_GetBuildConfig
    \sa wc_CompareBuildConfig
    \sa wc_CheckBuildConfig
*/
void wc_BuildConfig_Local(wc_BuildConfig* cfg);

/*!
    \ingroup BuildCheck

    \brief Compares a build configuration with the one compiled into the
    library. cfg is normally filled by wc_BuildConfig_Local(), a header
    inline function, so it describes the configuration the application was
    compiled with. Fields compared: library version, feature bits and
    structure sizes. A size slot that either side recorded as
    WC_BUILD_SIZE_UNKNOWN is skipped. The options hashes are compared only
    if both sides have one; user_settings.h builds have none.

    A larger cfg->structSz from a newer build_check.h is accepted: the
    struct is append-only, and fields this library does not know about are
    ignored.

    \return 0 if the configurations match.
    \return BUILD_CONFIG_MISMATCH_E if they differ. The details are in
    mismatch and, with DEBUG_WOLFSSL, in the debug log.
    \return BAD_FUNC_ARG if cfg is NULL, cfg->structSz is too small or
    cfg->cfgVersion is 0.

    \param cfg configuration to check, usually the application's.
    \param mismatch optional (may be NULL). Receives a bitmask of what
    differs: WC_BUILD_MISMATCH_VERSION (library version),
    WC_BUILD_MISMATCH_FEATURES (feature macros), WC_BUILD_MISMATCH_SIZES
    (structure sizes) and WC_BUILD_MISMATCH_OPTIONS_HASH (options.h hash);
    0 on a match.

    _Example_
    \code
    wc_BuildConfig appCfg;
    word32 mismatch;

    wc_BuildConfig_Local(&appCfg);
    if (wc_CompareBuildConfig(&appCfg, &mismatch) != 0) {
        // Tolerate a different library version, but not different features
        if (mismatch & ~WC_BUILD_MISMATCH_VERSION) {
            abort();
        }
    }
    \endcode

    \sa wc_CheckBuildConfig
    \sa wc_GetBuildConfig
*/
int wc_CompareBuildConfig(const wc_BuildConfig* cfg, word32* mismatch);

/*!
    \ingroup BuildCheck

    \brief Checks that the application was compiled with the same wolfSSL
    build configuration as the library it is running with. This function is
    static inline in wolfssl/wolfcrypt/build_check.h. It fingerprints the
    calling source file's view of the configuration (its options.h or
    user_settings.h and compiler flags), then passes that fingerprint to
    wc_CompareBuildConfig() in the loaded library.

    Call it once at start-up, before wolfSSL_Init(). Mismatched feature
    defines change structure layouts and API availability, and otherwise
    lead to memory corruption at run time.

    \return 0 if the configurations match.
    \return BUILD_CONFIG_MISMATCH_E if they differ.

    \param mismatch optional (may be NULL). Receives a WC_BUILD_MISMATCH_*
    bitmask; see wc_CompareBuildConfig().

    _Example_
    \code
    #include <wolfssl/options.h>
    #include <wolfssl/wolfcrypt/build_check.h>

    word32 mismatch = 0;
    if (wc_CheckBuildConfig(&mismatch) != 0) {
        fprintf(stderr, "wolfSSL build mismatch (0x%x): rebuild against the "
                        "installed wolfSSL headers\n", mismatch);
        exit(EXIT_FAILURE);
    }
    \endcode

    \sa wc_CheckBuildConfigEx
    \sa wc_CompareBuildConfig
    \sa wc_GetBuildConfig
*/
int wc_CheckBuildConfig(word32* mismatch);

/*!
    \ingroup BuildCheck

    \brief Same as wc_CheckBuildConfig(), and on a mismatch also writes a
    description of every difference to buf (see
    wc_BuildConfigMismatchString()). Static inline in
    wolfssl/wolfcrypt/build_check.h.

    Available only when WC_BUILD_CONFIG_DESCRIBE is defined, which
    build_check.h does when WC_BUILD_CONFIG_CHECK and HAVE_WC_INTROSPECTION
    are defined and NO_ERROR_STRINGS is not. Without it the check still
    works, but links in no names or strings.

    \return 0 if the configurations match. buf, if given, is set to "".
    \return BUILD_CONFIG_MISMATCH_E if they differ.

    \param mismatch optional (may be NULL). Receives a WC_BUILD_MISMATCH_*
    bitmask.
    \param buf optional (may be NULL). Receives the description.
    \param bufSz size of buf in bytes. A mismatch between two builds a few
    configure options apart runs to about 1.5 KB, so 2048 is a comfortable
    size. A longer description is cut short and ends in "..." (when bufSz
    is at least 4).

    _Example_
    \code
    #include <wolfssl/options.h>
    #include <wolfssl/wolfcrypt/build_check.h>

    char why[2048];
    if (wc_CheckBuildConfigEx(NULL, why, sizeof(why)) != 0) {
        // e.g. "WOLFSSL_SHA3: app=on lib=off; sizeof(Aes): app=880 lib=848"
        fprintf(stderr, "wolfSSL build mismatch: %s\n", why);
        exit(EXIT_FAILURE);
    }
    \endcode

    \sa wc_CheckBuildConfig
    \sa wc_BuildConfigMismatchString
*/
int wc_CheckBuildConfigEx(word32* mismatch, char* buf, word32 bufSz);

/*!
    \ingroup BuildCheck

    \brief Describes how a build configuration differs from the library's,
    naming each difference. The result is a NUL-terminated list of items
    separated by "; ":

    Available only when WC_BUILD_CONFIG_DESCRIBE is defined, which
    build_check.h does when WC_BUILD_CONFIG_CHECK and HAVE_WC_INTROSPECTION
    are defined and NO_ERROR_STRINGS is not. Without it the check still
    works, but links in no names or strings.

     - "version: app=0x05009004 lib=0x05009005"
     - "<MACRO>: app=on lib=off" for each differing feature macro, e.g.
       "OPENSSL_EXTRA: app=on lib=off"
     - "sizeof(<type>): app=<n> lib=<n>" for each differing structure size,
       e.g. "sizeof(Aes): app=880 lib=848" (0 means compiled out)
     - "options.h hash: app=0x... lib=0x..."
     - "feature word <w> bit <b>: ..." for a bit with no name, as an older
       library reports a bit only a newer header knows about

    The function doesn't use snprintf(), so it is available wherever the
    library builds. With DEBUG_WOLFSSL, wc_CompareBuildConfig() logs the same
    items one by one.

    \return The length of the description (0, with buf set to "", when the
    configurations match).
    \return BUFFER_E if buf was too small. buf then holds as many items as
    fit, NUL-terminated and ending in "..." (when bufSz is at least 4).
    \return BAD_FUNC_ARG if cfg or buf is NULL, bufSz is 0, or cfg's layout
    is not recognized.

    \param cfg configuration to describe, usually the application's (from
    wc_BuildConfig_Local()).
    \param buf receives the description.
    \param bufSz size of buf in bytes.

    _Example_
    \code
    wc_BuildConfig appCfg;
    char why[2048];

    wc_BuildConfig_Local(&appCfg);
    if (wc_CompareBuildConfig(&appCfg, NULL) != 0 &&
            wc_BuildConfigMismatchString(&appCfg, why, sizeof(why)) >= 0) {
        log_error("wolfSSL build mismatch: %s", why);
    }
    \endcode

    \sa wc_CheckBuildConfigEx
    \sa wc_BuildConfigFeatureName
    \sa wc_BuildConfigSizeName
*/
int wc_BuildConfigMismatchString(const wc_BuildConfig* cfg, char* buf,
    word32 bufSz);

/*!
    \ingroup BuildCheck

    \brief Returns the name of the macro behind a feature bit of
    wc_BuildConfig.features, e.g. "WOLFSSL_SHA3". Useful for tools that
    decode a stored or transmitted fingerprint. The bit assignments are in
    wolfssl/wolfcrypt/build_check_list.h.

    Available only when WC_BUILD_CONFIG_DESCRIBE is defined, which
    build_check.h does when WC_BUILD_CONFIG_CHECK and HAVE_WC_INTROSPECTION
    are defined and NO_ERROR_STRINGS is not. Without it the check still
    works, but links in no names or strings.

    \return The macro name.
    \return NULL for an unused bit, or a word or bit out of range.

    \param word feature word index, less than WC_BUILD_FEATURE_WORDS.
    \param bit bit index, less than 32.

    _Example_
    \code
    wc_BuildConfig cfg;
    word32 w, b;

    wc_GetBuildConfig(&cfg, sizeof(cfg));
    for (w = 0; w < WC_BUILD_FEATURE_WORDS; w++)
        for (b = 0; b < 32; b++)
            if (cfg.features[w] & WC_BUILD_BIT(b))
                printf("%s\n", wc_BuildConfigFeatureName(w, b));
    \endcode

    \sa wc_BuildConfigSizeName
    \sa wc_BuildConfigMismatchString
*/
const char* wc_BuildConfigFeatureName(word32 word, word32 bit);

/*!
    \ingroup BuildCheck

    \brief Returns the type recorded in a size slot of wc_BuildConfig.sizes,
    e.g. "Aes" or "struct WOLFSSL_EVP_MD_CTX".

    Available only when WC_BUILD_CONFIG_DESCRIBE is defined, which
    build_check.h does when WC_BUILD_CONFIG_CHECK and HAVE_WC_INTROSPECTION
    are defined and NO_ERROR_STRINGS is not. Without it the check still
    works, but links in no names or strings.

    \return The type name.
    \return NULL for an unused slot, or one not less than
    WC_BUILD_SIZE_COUNT.

    \param slot size slot index.

    _Example_
    \code
    wc_BuildConfig cfg;
    word32 i;

    wc_GetBuildConfig(&cfg, sizeof(cfg));
    for (i = 0; i < WC_BUILD_SIZE_COUNT; i++)
        if (wc_BuildConfigSizeName(i) != NULL)
            printf("sizeof(%s) = %u\n", wc_BuildConfigSizeName(i),
                cfg.sizes[i]);
    \endcode

    \sa wc_BuildConfigFeatureName
*/
const char* wc_BuildConfigSizeName(word32 slot);

/*!
    \ingroup BuildCheck

    \brief The TLS layer counterpart of wc_BuildConfig_Local(): fills cfg
    with the TLS layer build configuration seen by the calling source file.
    Static inline in wolfssl/build_check.h, which needs
    WOLFSSL_BUILD_CONFIG_CHECK (--enable-tls-build-config-check, implied by
    --enable-all; CMake WOLFSSL_TLS_BUILD_CONFIG_CHECK, implied by
    WOLFSSL_ALL) and is empty in wolfCrypt-only builds. Independent of
    WC_BUILD_CONFIG_CHECK.

    The wolfSSL_BuildConfig has the same header fields as wc_BuildConfig.
    Its features are the macros that change a public TLS or OpenSSL
    compatibility struct or API (including wolfCrypt macros that do so, such
    as NO_RSA), its sizes the OpenSSL compatibility structures
    (WOLFSSL_EVP_MD_CTX, WOLFSSL_HMAC_CTX, WOLFSSL_SHA256_CTX,
    WOLFSSL_EVP_PKEY, ...) and WOLFSSL_X509_STORE_CTX, and its optionsHash
    is always WOLFSSL_OPTIONS_HASH. The assignments are in
    wolfssl/build_check_list.h. WOLFSSL and WOLFSSL_CTX are not measured:
    they are opaque to applications and allocated by the library.

    \return none No returns.

    \param cfg structure to fill.

    \sa wolfSSL_CheckBuildConfig
    \sa wc_BuildConfig_Local
*/
void wolfSSL_BuildConfig_Local(wolfSSL_BuildConfig* cfg);

/*!
    \ingroup BuildCheck

    \brief Reports the TLS layer build configuration compiled into the
    library. As wc_GetBuildConfig().

    \return 0 on success.
    \return BAD_FUNC_ARG if cfg is NULL or cfgSz is less than
    WOLFSSL_BUILD_CONFIG_V1_SZ.

    \param cfg structure to fill.
    \param cfgSz size of *cfg in bytes, normally sizeof(*cfg).

    \sa wolfSSL_BuildConfig_Local
    \sa wolfSSL_CompareBuildConfig
*/
int wolfSSL_GetBuildConfig(wolfSSL_BuildConfig* cfg, word32 cfgSz);

/*!
    \ingroup BuildCheck

    \brief Compares a TLS layer build configuration, normally the
    application's from wolfSSL_BuildConfig_Local(), with the library's. As
    wc_CompareBuildConfig(), with the same mismatch bits.

    \return 0 if the configurations match.
    \return BUILD_CONFIG_MISMATCH_E if they differ.
    \return BAD_FUNC_ARG if cfg is NULL, cfg->structSz is too small or
    cfg->cfgVersion is 0.

    \param cfg configuration to check.
    \param mismatch optional (may be NULL); receives a WC_BUILD_MISMATCH_*
    bitmask.

    \sa wolfSSL_CheckBuildConfig
    \sa wolfSSL_BuildConfigMismatchString
*/
int wolfSSL_CompareBuildConfig(const wolfSSL_BuildConfig* cfg,
    word32* mismatch);

/*!
    \ingroup BuildCheck

    \brief Checks that the application was compiled with the same TLS layer
    configuration as the library it is running with: fills a
    wolfSSL_BuildConfig with wolfSSL_BuildConfig_Local() and passes it to
    wolfSSL_CompareBuildConfig(). Static inline in wolfssl/build_check.h.
    Call it with wc_CheckBuildConfig(), before wolfSSL_Init().

    \return 0 if the configurations match.
    \return BUILD_CONFIG_MISMATCH_E if they differ.

    \param mismatch optional (may be NULL); receives a WC_BUILD_MISMATCH_*
    bitmask.

    _Example_
    \code
    #include <wolfssl/options.h>
    #include <wolfssl/wolfcrypt/build_check.h>
    #include <wolfssl/build_check.h>

    if ((wc_CheckBuildConfig(NULL) != 0) ||
            (wolfSSL_CheckBuildConfig(NULL) != 0)) {
        // built against a different wolfSSL configuration
    }
    \endcode

    \sa wc_CheckBuildConfig
    \sa wolfSSL_CheckBuildConfigEx
*/
int wolfSSL_CheckBuildConfig(word32* mismatch);

/*!
    \ingroup BuildCheck

    \brief As wolfSSL_CheckBuildConfig(), and also describes each difference
    in buf, as wc_CheckBuildConfigEx() does. Describe tier: needs
    WOLFSSL_BUILD_CONFIG_DESCRIBE (HAVE_WC_INTROSPECTION and not
    NO_ERROR_STRINGS).

    \return 0 if the configurations match.
    \return BUILD_CONFIG_MISMATCH_E if they differ.

    \param mismatch optional (may be NULL).
    \param buf receives the description; may be NULL.
    \param bufSz size of buf in bytes.

    \sa wolfSSL_BuildConfigMismatchString
*/
int wolfSSL_CheckBuildConfigEx(word32* mismatch, char* buf, word32 bufSz);

/*!
    \ingroup BuildCheck

    \brief Describes how a TLS layer build configuration differs from the
    library's, as wc_BuildConfigMismatchString() does. Describe tier.

    \return the length of the description, 0 if the configurations match.
    \return BUFFER_E if buf is too small.
    \return BAD_FUNC_ARG on NULL arguments, a zero bufSz or an unrecognized
    layout.

    \param cfg configuration to describe.
    \param buf receives a NUL-terminated, "; "-separated description.
    \param bufSz size of buf in bytes.

    \sa wolfSSL_CheckBuildConfigEx
*/
int wolfSSL_BuildConfigMismatchString(const wolfSSL_BuildConfig* cfg,
    char* buf, word32 bufSz);

/*!
    \ingroup BuildCheck

    \brief Name of the macro behind a TLS layer feature bit. Describe tier.

    \return the macro name, or NULL for an unused or out of range bit.

    \param word feature word index.
    \param bit bit index in the word.

    \sa wolfSSL_BuildConfigSizeName
*/
const char* wolfSSL_BuildConfigFeatureName(word32 word, word32 bit);

/*!
    \ingroup BuildCheck

    \brief Type recorded in a TLS layer size slot. Describe tier.

    \return the type name, or NULL for an unused or out of range slot.

    \param slot size slot index.

    \sa wolfSSL_BuildConfigFeatureName
*/
const char* wolfSSL_BuildConfigSizeName(word32 slot);

/*!
    \ingroup BuildCheck

    \brief wolfCrypt_Init() that first compares cfg with the library's
    wolfCrypt configuration, and on a difference returns without
    initializing.

    Including wolfssl/wolfcrypt/build_check.h with WC_BUILD_CONFIG_CHECK
    defines wolfCrypt_Init() as a macro that calls this with the including
    file's configuration (wc_BuildConfig_Local()), so an application that
    includes the header cannot initialize a differently configured library
    by mistake. The macro is not defined when building the library
    (BUILDING_WOLFSSL) or when WC_BUILD_CONFIG_NO_INIT_CHECK is defined.

    \return BUILD_CONFIG_MISMATCH_E if the configurations differ; wolfCrypt
    is not initialized.
    \return BAD_FUNC_ARG if cfg is NULL or has an unrecognized layout.
    \return otherwise, the wolfCrypt_Init() result (0 on success).

    \param cfg configuration to check, usually the application's.

    _Example_
    \code
    #include <wolfssl/options.h>
    #include <wolfssl/wolfcrypt/build_check.h>

    // Calls wolfCrypt_Init_BuildCheck() with this file's configuration.
    if (wolfCrypt_Init() == BUILD_CONFIG_MISMATCH_E) {
        // built against a different wolfSSL configuration
    }
    \endcode

    \sa wolfCrypt_Init
    \sa wc_CheckBuildConfig
    \sa wolfSSL_Init_BuildCheck
*/
int wolfCrypt_Init_BuildCheck(const wc_BuildConfig* cfg);

/*!
    \ingroup BuildCheck

    \brief wolfSSL_Init() that first compares cfg with the library's TLS
    layer configuration, and on a difference returns without initializing.

    Including wolfssl/build_check.h with WOLFSSL_BUILD_CONFIG_CHECK defines
    wolfSSL_Init() as a macro that runs wc_CheckBuildConfig() (when
    WC_BUILD_CONFIG_CHECK is defined) and then calls this with the
    including file's configuration (wolfSSL_BuildConfig_Local()). The macro
    is not defined when building the library (BUILDING_WOLFSSL) or when
    WC_BUILD_CONFIG_NO_INIT_CHECK is defined. With WC_BUILD_CONFIG_CHECK but
    not WOLFSSL_BUILD_CONFIG_CHECK, the macro runs only wc_CheckBuildConfig()
    and then the plain wolfSSL_Init().

    \return BUILD_CONFIG_MISMATCH_E if the configurations differ; wolfSSL is
    not initialized.
    \return BAD_FUNC_ARG if cfg is NULL or has an unrecognized layout.
    \return otherwise, the wolfSSL_Init() result (WOLFSSL_SUCCESS on
    success).

    \param cfg configuration to check, usually the application's.

    \sa wolfSSL_Init
    \sa wolfSSL_CheckBuildConfig
    \sa wolfCrypt_Init_BuildCheck
*/
int wolfSSL_Init_BuildCheck(const wolfSSL_BuildConfig* cfg);
