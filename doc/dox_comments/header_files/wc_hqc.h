/*!
    \ingroup HQC_KEM

    \brief Allocates and initializes a new HqcKey on the heap. The returned
    pointer must be released with wc_HqcKey_Delete().

    HQC is experimental: there is no NIST standard document yet. The type
    parameter is the parameter set - WC_HQC_1 (NIST level 1), WC_HQC_3
    (level 3) or WC_HQC_5 (level 5).

    \return Pointer to a freshly allocated HqcKey on success.
    \return NULL on allocation failure, if type is invalid or not compiled
    in, or if initialization fails (see wc_HqcKey_Init()).

    \param [in] type HQC parameter set: WC_HQC_1, WC_HQC_3 or WC_HQC_5.
    \param [in] heap Heap hint for dynamic memory allocation. May be NULL.
    \param [in] devId Device identifier. Use INVALID_DEVID.

    _Example_
    \code
    HqcKey* key = wc_HqcKey_New(WC_HQC_1, NULL, INVALID_DEVID);
    if (key == NULL) {
        // allocation failed
    }
    // ... use key ...
    wc_HqcKey_Delete(key, &key);
    \endcode

    \sa wc_HqcKey_Delete
    \sa wc_HqcKey_Init
*/
HqcKey* wc_HqcKey_New(int type, void* heap, int devId);

/*!
    \ingroup HQC_KEM

    \brief Frees and zeroizes a heap-allocated HqcKey previously returned
    by wc_HqcKey_New(). When key_p is not NULL, the caller's pointer
    variable is set to NULL.

    \return 0 on success.
    \return BAD_FUNC_ARG if key is NULL.

    \param [in,out] key The HqcKey to free.
    \param [in,out] key_p Optional address of the caller's pointer
    variable; when not NULL, it is set to NULL.

    \sa wc_HqcKey_New
*/
int wc_HqcKey_Delete(HqcKey* key, HqcKey** key_p);

/*!
    \ingroup HQC_KEM

    \brief Initializes an HqcKey object for the given parameter set. Must be
    called before any other operation on the key. Release resources with
    wc_HqcKey_Free().

    With the x86_64 assembly (--enable-intelasm) or the AArch64 assembly
    (--enable-armasm), each operation uses the fastest code the CPU
    supports, from the CPU feature flags at the time of the operation.

    \return 0 on success.
    \return BAD_FUNC_ARG if key is NULL or type is not a valid parameter
    set.
    \return NOT_COMPILED_IN if the parameter set is not compiled in.
    \return Other negative value if the SHAKE256 object fails to
    initialize.

    \param [out] key HqcKey object to initialize.
    \param [in] type HQC parameter set: WC_HQC_1, WC_HQC_3 or WC_HQC_5.
    \param [in] heap Heap hint for dynamic memory allocation. May be NULL.
    \param [in] devId Device identifier. Use INVALID_DEVID.

    _Example_
    \code
    HqcKey key;
    int ret = wc_HqcKey_Init(&key, WC_HQC_3, NULL, INVALID_DEVID);
    if (ret == 0) {
        // ... use key ...
        wc_HqcKey_Free(&key);
    }
    \endcode

    \sa wc_HqcKey_Free
*/
int wc_HqcKey_Init(HqcKey* key, int type, void* heap, int devId);

/*!
    \ingroup HQC_KEM

    \brief Frees resources held by an HqcKey and zeroizes the secret
    material. The object itself is not freed.

    \return 0 on success.
    \return BAD_FUNC_ARG if key is NULL.

    \param [in,out] key HqcKey object to free.

    \sa wc_HqcKey_Init
*/
int wc_HqcKey_Free(HqcKey* key);

/*!
    \ingroup HQC_KEM

    \brief Generates a new HQC key pair using the random number generator.
    32 bytes of random data are drawn to form the KEM master seed.

    \return 0 on success.
    \return BAD_FUNC_ARG if key or rng is NULL.
    \return NOT_COMPILED_IN if the key type is not supported.
    \return MEMORY_E if dynamic memory allocation fails.
    \return Other negative value on RNG or hash failure.

    \param [in,out] key Initialized HqcKey object.
    \param [in] rng Initialized random number generator.

    _Example_
    \code
    HqcKey key;
    WC_RNG rng;
    wc_InitRng(&rng);
    wc_HqcKey_Init(&key, WC_HQC_1, NULL, INVALID_DEVID);
    if (wc_HqcKey_MakeKey(&key, &rng) != 0) {
        // key generation failed
    }
    \endcode

    \sa wc_HqcKey_MakeKeyWithRandom
*/
int wc_HqcKey_MakeKey(HqcKey* key, WC_RNG* rng);

/*!
    \ingroup HQC_KEM

    \brief Generates an HQC key pair deterministically from the given random
    data. The data is the 32-byte KEM master seed (seed_kem), which is also
    the encoded private key. Intended for testing with known answers.

    \return 0 on success.
    \return BAD_FUNC_ARG if key or rand is NULL.
    \return BUFFER_E if len is not WC_HQC_MAKEKEY_RAND_SZ.
    \return NOT_COMPILED_IN if the key type is not supported.
    \return MEMORY_E if dynamic memory allocation fails.
    \return Other negative value on hash failure.

    \param [in,out] key Initialized HqcKey object.
    \param [in] rand Random data: the KEM master seed.
    \param [in] len Length of rand in bytes: WC_HQC_MAKEKEY_RAND_SZ.

    \sa wc_HqcKey_MakeKey
*/
int wc_HqcKey_MakeKeyWithRandom(HqcKey* key, const unsigned char* rand,
    int len);

/*!
    \ingroup HQC_KEM

    \brief Gets the size in bytes of a ciphertext for the key's parameter
    set.

    \return 0 on success.
    \return BAD_FUNC_ARG if key or len is NULL.
    \return NOT_COMPILED_IN if the key type is not supported.

    \param [in] key Initialized HqcKey object.
    \param [out] len Ciphertext size in bytes.

    \sa wc_HqcKey_Encapsulate
*/
int wc_HqcKey_CipherTextSize(HqcKey* key, word32* len);

/*!
    \ingroup HQC_KEM

    \brief Gets the size in bytes of the shared secret: WC_HQC_SS_SZ.

    \return 0 on success.
    \return BAD_FUNC_ARG if key or len is NULL.
    \return NOT_COMPILED_IN if the key type is not supported.

    \param [in] key Initialized HqcKey object.
    \param [out] len Shared secret size in bytes.

    \sa wc_HqcKey_Encapsulate
*/
int wc_HqcKey_SharedSecretSize(HqcKey* key, word32* len);

/*!
    \ingroup HQC_KEM

    \brief Encapsulates a new shared secret to the public key in the key
    object, using the random number generator for the message and salt.

    The key object is modified: its SHAKE256 object is used and, with
    WOLFSSL_HQC_LAZY_HEK, H(ek) is stored in it on first use. Don't use
    the same key object in more than one thread at a time without a lock.

    \return 0 on success.
    \return BAD_FUNC_ARG if key, ct, ss or rng is NULL.
    \return BAD_STATE_E if the public key is not set.
    \return NOT_COMPILED_IN if the key type is not supported.
    \return MEMORY_E if dynamic memory allocation fails.
    \return Other negative value on RNG or hash failure.

    \param [in,out] key HqcKey object with the public key set.
    \param [out] ct Buffer to hold the ciphertext. Size from
    wc_HqcKey_CipherTextSize().
    \param [out] ss Buffer to hold the shared secret. WC_HQC_SS_SZ bytes.
    \param [in] rng Initialized random number generator.

    _Example_
    \code
    byte ct[WC_HQC_1_CIPHER_TEXT_SIZE];
    byte ss[WC_HQC_SS_SZ];
    // pub holds the peer's public key
    if (wc_HqcKey_Encapsulate(&pub, ct, ss, &rng) != 0) {
        // encapsulation failed
    }
    \endcode

    \sa wc_HqcKey_Decapsulate
    \sa wc_HqcKey_EncapsulateWithRandom
*/
int wc_HqcKey_Encapsulate(HqcKey* key, unsigned char* ct, unsigned char* ss,
    WC_RNG* rng);

/*!
    \ingroup HQC_KEM

    \brief Encapsulates a shared secret deterministically with the given
    random data: the message m (k bytes) followed by the salt
    (WC_HQC_SALT_SZ bytes). Lengths are WC_HQC_1_ENC_RAND_SZ,
    WC_HQC_3_ENC_RAND_SZ and WC_HQC_5_ENC_RAND_SZ. Intended for testing
    with known answers.

    The key object is modified: its SHAKE256 object is used and, with
    WOLFSSL_HQC_LAZY_HEK, H(ek) is stored in it on first use. Don't use
    the same key object in more than one thread at a time without a lock.

    \return 0 on success.
    \return BAD_FUNC_ARG if key, ct, ss or rand is NULL.
    \return BUFFER_E if len is not the required length.
    \return BAD_STATE_E if the public key is not set.
    \return NOT_COMPILED_IN if the key type is not supported.
    \return MEMORY_E if dynamic memory allocation fails.
    \return Other negative value on hash failure.

    \param [in,out] key HqcKey object with the public key set.
    \param [out] ct Buffer to hold the ciphertext.
    \param [out] ss Buffer to hold the shared secret. WC_HQC_SS_SZ bytes.
    \param [in] rand Random data: m || salt.
    \param [in] len Length of rand in bytes.

    \sa wc_HqcKey_Encapsulate
*/
int wc_HqcKey_EncapsulateWithRandom(HqcKey* key, unsigned char* ct,
    unsigned char* ss, const unsigned char* rand, int len);

/*!
    \ingroup HQC_KEM

    \brief Decapsulates a ciphertext with the private key in the key object.
    An invalid ciphertext is not reported as an error: implicit rejection
    produces a pseudo-random shared secret instead. The operation is
    constant time with respect to the validity of the ciphertext.

    The key object is modified: its SHAKE256 object is used and, with
    WOLFSSL_HQC_LAZY_HEK, H(ek) is stored in it on first use. Don't use
    the same key object in more than one thread at a time without a lock.

    \return 0 on success.
    \return BAD_FUNC_ARG if key, ss or ct is NULL.
    \return BUFFER_E if len is not the ciphertext size.
    \return BAD_STATE_E if the private key is not set.
    \return NOT_COMPILED_IN if the key type is not supported.
    \return MEMORY_E if dynamic memory allocation fails.
    \return Other negative value on hash failure.

    \param [in,out] key HqcKey object with the private key set.
    \param [out] ss Buffer to hold the shared secret. WC_HQC_SS_SZ bytes.
    \param [in] ct Ciphertext.
    \param [in] len Length of ct in bytes.

    _Example_
    \code
    byte ss[WC_HQC_SS_SZ];
    if (wc_HqcKey_Decapsulate(&key, ss, ct, sizeof(ct)) != 0) {
        // decapsulation failed
    }
    \endcode

    \sa wc_HqcKey_Encapsulate
*/
int wc_HqcKey_Decapsulate(HqcKey* key, unsigned char* ss,
    const unsigned char* ct, word32 len);

/*!
    \ingroup HQC_KEM

    \brief Decodes an encoded private key into the key object. The private
    key is the 32-byte KEM master seed; the public key and all derived
    values are regenerated from it, so the public key can be encoded
    afterwards.

    \return 0 on success.
    \return BAD_FUNC_ARG if key or in is NULL.
    \return BUFFER_E if len is not the private key size.
    \return NOT_COMPILED_IN if the key type is not supported.
    \return MEMORY_E if dynamic memory allocation fails.
    \return Other negative value on hash failure.

    \param [in,out] key Initialized HqcKey object.
    \param [in] in Encoded private key.
    \param [in] len Length of in in bytes: WC_HQC_SEED_SZ.

    \sa wc_HqcKey_EncodePrivateKey
*/
int wc_HqcKey_DecodePrivateKey(HqcKey* key, const unsigned char* in,
    word32 len);

/*!
    \ingroup HQC_KEM

    \brief Decodes an encoded public key (seed_ek || s) into the key object.
    The bits of s at and beyond n must be zero. Any private key in the
    object is removed.

    \return 0 on success.
    \return BAD_FUNC_ARG if key or in is NULL.
    \return BUFFER_E if len is not the public key size.
    \return PUBLIC_KEY_E if s has bits set at or beyond n.
    \return NOT_COMPILED_IN if the key type is not supported.
    \return Other negative value on hash failure.

    \param [in,out] key Initialized HqcKey object.
    \param [in] in Encoded public key.
    \param [in] len Length of in in bytes.

    \sa wc_HqcKey_EncodePublicKey
*/
int wc_HqcKey_DecodePublicKey(HqcKey* key, const unsigned char* in,
    word32 len);

/*!
    \ingroup HQC_KEM

    \brief Gets the size in bytes of an encoded private key: WC_HQC_SEED_SZ.

    \return 0 on success.
    \return BAD_FUNC_ARG if key or len is NULL.
    \return NOT_COMPILED_IN if the key type is not supported.

    \param [in] key Initialized HqcKey object.
    \param [out] len Private key size in bytes.

    \sa wc_HqcKey_EncodePrivateKey
*/
int wc_HqcKey_PrivateKeySize(HqcKey* key, word32* len);

/*!
    \ingroup HQC_KEM

    \brief Gets the size in bytes of an encoded public key for the key's
    parameter set.

    \return 0 on success.
    \return BAD_FUNC_ARG if key or len is NULL.
    \return NOT_COMPILED_IN if the key type is not supported.

    \param [in] key Initialized HqcKey object.
    \param [out] len Public key size in bytes.

    \sa wc_HqcKey_EncodePublicKey
*/
int wc_HqcKey_PublicKeySize(HqcKey* key, word32* len);

/*!
    \ingroup HQC_KEM

    \brief Encodes the private key: the 32-byte KEM master seed.

    \return 0 on success.
    \return BAD_FUNC_ARG if key or out is NULL.
    \return BAD_STATE_E if the private key is not set.
    \return BUFFER_E if len is not the private key size.
    \return NOT_COMPILED_IN if the key type is not supported.

    \param [in] key HqcKey object with the private key set.
    \param [out] out Buffer to hold the encoded private key.
    \param [in] len Length of out in bytes: WC_HQC_SEED_SZ.

    \sa wc_HqcKey_DecodePrivateKey
*/
int wc_HqcKey_EncodePrivateKey(HqcKey* key, unsigned char* out, word32 len);

/*!
    \ingroup HQC_KEM

    \brief Encodes the public key: seed_ek || s.

    \return 0 on success.
    \return BAD_FUNC_ARG if key or out is NULL.
    \return BAD_STATE_E if the public key is not set.
    \return BUFFER_E if len is not the public key size.
    \return NOT_COMPILED_IN if the key type is not supported.

    \param [in] key HqcKey object with the public key set.
    \param [out] out Buffer to hold the encoded public key.
    \param [in] len Length of out in bytes.

    \sa wc_HqcKey_DecodePublicKey
*/
int wc_HqcKey_EncodePublicKey(HqcKey* key, unsigned char* out, word32 len);
